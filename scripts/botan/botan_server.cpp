// A small TLS 1.2 / 1.3 server on the Botan C++ API, for scripts/interop_botan.sh: the `botan tls_server` command cannot request client
// certificates, issue tickets or choose an ALPN protocol; this one can, and it logs what it saw (to stderr, one fact per line).
//   botan_server PORT CERT_CHAIN.pem KEY.pem [CA.pem (request + require a client certificate)] [--tickets] [--alpn=h2] [--tls12|--tls13] [--groups=secp256r1]
// Serves connections one after the other until killed; echoes application data prefixed with "echo: ".
#include <botan/auto_rng.h>
#include <botan/certstor.h>
#include <botan/credentials_manager.h>
#include <botan/data_src.h>
#include <botan/pkcs8.h>
#include <botan/tls_alert.h>
#include <botan/tls_callbacks.h>
#include <botan/tls_messages.h>
#include <botan/tls_policy.h>
#include <botan/tls_server.h>
#include <botan/tls_session_manager_stateless.h>
#include <botan/tls_session_manager_memory.h>
#include <botan/x509cert.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

struct Opt {
   std::string ca, alpn, groups;
   bool tickets = false, tls12 = true, tls13 = true;
};

class Creds final : public Botan::Credentials_Manager {
   public:
      Creds(const std::string& chain, const std::string& key, const std::string& ca) {
         Botan::DataSource_Stream in(chain);
         while(!in.end_of_data()) {
            try { m_chain.push_back(Botan::X509_Certificate(in)); } catch(...) { break; }
         }
         Botan::DataSource_Stream kin(key);
         m_key = Botan::PKCS8::load_key(kin);
         if(!ca.empty()) {
            m_store = std::make_unique<Botan::Certificate_Store_In_Memory>();
            Botan::DataSource_Stream cin(ca);
            while(!cin.end_of_data()) {
               try { m_store->add_certificate(Botan::X509_Certificate(cin)); } catch(...) { break; }
            }
            // the CA list of the request names every certificate in the file (root and intermediate), as botan's own CLI does
         }
      }
      std::vector<Botan::Certificate_Store*> trusted_certificate_authorities(const std::string& type, const std::string&) override {
         if(type == "tls-server" && m_store) return {m_store.get()};
         return {};
      }
      std::vector<Botan::X509_Certificate> find_cert_chain(const std::vector<std::string>& algos, const std::vector<Botan::AlgorithmIdentifier>&,
                                                           const std::vector<Botan::X509_DN>&, const std::string& type, const std::string&) override {
         if(type == "tls-server" && (algos.empty() || std::find(algos.begin(), algos.end(), m_key->algo_name()) != algos.end())) return m_chain;
         return {};
      }
      std::shared_ptr<Botan::Private_Key> private_key_for(const Botan::X509_Certificate&, const std::string&, const std::string&) override { return m_key; }
      Botan::SymmetricKey psk(const std::string& type, const std::string& context, const std::string&) override {
         if(type == "tls-server" && context == "session-ticket") return Botan::SymmetricKey(std::vector<uint8_t>(32, 0x5a));
         return Botan::Credentials_Manager::psk(type, context, "");
      }
   private:
      std::vector<Botan::X509_Certificate> m_chain;
      std::shared_ptr<Botan::Private_Key> m_key;
      std::unique_ptr<Botan::Certificate_Store_In_Memory> m_store;
};

class Pol final : public Botan::TLS::Policy {
   public:
      explicit Pol(const Opt& o) : m_o(o) {}
      bool require_cert_revocation_info() const override { return false; }  // the test PKI has no OCSP/CRL
      bool allow_tls12() const override { return m_o.tls12; }
      bool allow_tls13() const override { return m_o.tls13; }
      bool request_client_certificate_authentication() const override { return !m_o.ca.empty(); }
      bool require_client_certificate_authentication() const override { return !m_o.ca.empty(); }
      std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override {
         if(!m_o.groups.empty()) return {Botan::TLS::Group_Params::from_string(m_o.groups).value()};
         return Botan::TLS::Policy::key_exchange_groups();
      }
      size_t new_session_tickets_upon_handshake_success() const override { return 1; }
   private:
      Opt m_o;
};

class Cb final : public Botan::TLS::Callbacks {
   public:
      Cb(int fd, const Opt& o) : m_fd(fd), m_o(o) {}
      void tls_emit_data(std::span<const uint8_t> d) override {
         size_t off = 0;
         while(off < d.size()) {
            ssize_t n = ::send(m_fd, d.data() + off, d.size() - off, MSG_NOSIGNAL);
            if(n <= 0) return;
            off += static_cast<size_t>(n);
         }
      }
      void tls_record_received(uint64_t, std::span<const uint8_t> d) override {
         std::string s(d.begin(), d.end());
         std::cerr << "GOT: " << s << std::endl;
         m_reply += "echo: " + s;
      }
      void tls_alert(Botan::TLS::Alert a) override { std::cerr << "ALERT: " << a.type_string() << (a.is_fatal() ? " (fatal)" : "") << std::endl; }
      void tls_session_established(const Botan::TLS::Session_Summary& s) override {
         std::cerr << "VERSION: " << s.version().to_string() << std::endl;
         std::cerr << "RESUMED: " << (s.was_resumption() ? "true" : "false") << std::endl;
         std::cerr << "CLIENT CERTS: " << s.peer_certs().size() << std::endl;
         if(!s.peer_certs().empty()) std::cerr << "CLIENT SUBJECT: " << s.peer_certs()[0].subject_dn().to_string() << std::endl;
      }
      std::string tls_server_choose_app_protocol(const std::vector<std::string>& protos) override {
         std::cerr << "ALPN OFFERED:";
         for(const auto& p : protos) std::cerr << " " << p;
         std::cerr << std::endl;
         if(!m_o.alpn.empty()) for(const auto& p : protos) if(p == m_o.alpn) { std::cerr << "ALPN CHOSEN: " << p << std::endl; return p; }
         return "";
      }
      void tls_inspect_handshake_msg(const Botan::TLS::Handshake_Message& m) override { std::cerr << "HS: " << m.type_string() << std::endl; }
      std::string m_reply;
   private:
      int m_fd;
      Opt m_o;
};

int main(int argc, char** argv) {
   if(argc < 4) { std::cerr << "usage: botan_server PORT CHAIN KEY [CA] [--tickets] [--alpn=P] [--tls12|--tls13] [--groups=G]\n"; return 2; }
   Opt o;
   int port = std::atoi(argv[1]);
   for(int i = 4; i < argc; ++i) {
      std::string a = argv[i];
      if(a == "--tickets") o.tickets = true;
      else if(a.rfind("--alpn=", 0) == 0) o.alpn = a.substr(7);
      else if(a == "--tls12") o.tls13 = false;
      else if(a == "--tls13") o.tls12 = false;
      else if(a.rfind("--groups=", 0) == 0) o.groups = a.substr(9);
      else if(a[0] != '-') o.ca = a;
   }
   auto rng = std::make_shared<Botan::AutoSeeded_RNG>();
   auto creds = std::make_shared<Creds>(argv[2], argv[3], o.ca);
   auto policy = std::make_shared<Pol>(o);
   int ls = ::socket(AF_INET, SOCK_STREAM, 0);
   int one = 1;
   ::setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
   sockaddr_in sa{};
   sa.sin_family = AF_INET;
   sa.sin_port = htons(static_cast<uint16_t>(port));
   sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   if(::bind(ls, reinterpret_cast<sockaddr*>(&sa), sizeof sa) != 0 || ::listen(ls, 8) != 0) { perror("bind"); return 1; }
   std::cerr << "listening on 127.0.0.1:" << port << std::endl;
   // one session manager for the life of the process: the stateless one issues tickets, the in-memory one keeps sessions by id
   std::shared_ptr<Botan::TLS::Session_Manager> sm;
   if(o.tickets) sm = std::make_shared<Botan::TLS::Session_Manager_Stateless>(creds, rng);
   else sm = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
   for(;;) {
      int fd = ::accept(ls, nullptr, nullptr);
      if(fd < 0) continue;
      auto cb = std::make_shared<Cb>(fd, o);
      try {
         Botan::TLS::Server srv(cb, sm, creds, policy, rng);
         uint8_t buf[4096];
         for(;;) {
            ssize_t n = ::recv(fd, buf, sizeof buf, 0);
            if(n <= 0) break;
            srv.received_data(buf, static_cast<size_t>(n));
            if(!cb->m_reply.empty() && srv.is_active()) { srv.send(cb->m_reply); cb->m_reply.clear(); }
            if(srv.is_closed()) break;
         }
      } catch(std::exception& e) { std::cerr << "ERROR: " << e.what() << std::endl; }
      std::cerr << "DONE" << std::endl;
      ::close(fd);
   }
}

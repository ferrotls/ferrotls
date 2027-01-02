// C++17 RAII wrapper over include/ferrotls.h (header-only). Errors are exceptions (ferrotls::Error); objects are move-only.
// Thread rules are those of the C ABI: one object, one thread at a time. See docs/bindings.md. Not Security-reviewed.
#ifndef FERROTLS_HPP
#define FERROTLS_HPP

#include "ferrotls.h"

#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace ferrotls {

class Error : public std::runtime_error {
public:
    Error(int status, const std::string &msg) : std::runtime_error(msg), status_(status) {}
    int status() const noexcept { return status_; }

private:
    int status_;
};

namespace detail {
inline std::string last_message() {
    size_t need = 0;
    ferrotls_last_error_message(nullptr, 0, &need);
    std::string s(need, '\0');
    if (need) ferrotls_last_error_message(reinterpret_cast<uint8_t *>(&s[0]), need, &need);
    return s;
}
inline int check(int st) {
    if (st < 0) throw Error(st, last_message());
    return st;
}
template <class T, void (*F)(T *)> struct Deleter { void operator()(T *p) const noexcept { F(p); } };

// copy-out helper for the "(buf, cap, needed)" convention
template <class Fn> std::vector<uint8_t> grow(Fn fn) {
    size_t need = 0;
    int st = fn(nullptr, size_t{0}, &need);
    if (st != FERROTLS_ERR_BUFFER_TOO_SMALL && st != FERROTLS_OK) check(st);
    std::vector<uint8_t> v(need);
    check(fn(v.data(), v.size(), &need));
    v.resize(need);
    return v;
}
inline std::string str(const std::string &s) { return s; }
}  // namespace detail

using Bytes = std::vector<uint8_t>;

class Roots {
public:
    Roots() { ferrotls_roots_t *p = nullptr; detail::check(ferrotls_roots_new(&p)); h_.reset(p); }
    static Roots system() { Roots r(nullptr); ferrotls_roots_t *p = nullptr; detail::check(ferrotls_roots_from_system(&p)); r.h_.reset(p); return r; }
    // returns the number of certificates added; throws when there is none
    size_t add_pem(const std::string &pem) {
        size_t added = 0, skipped = 0;
        detail::check(ferrotls_roots_add_pem(h_.get(), reinterpret_cast<const uint8_t *>(pem.data()), pem.size(), &added, &skipped));
        return added;
    }
    ferrotls_roots_t *get() const { return h_.get(); }

private:
    explicit Roots(std::nullptr_t) {}
    std::unique_ptr<ferrotls_roots_t, detail::Deleter<ferrotls_roots_t, ferrotls_roots_free>> h_;
};

namespace detail {
struct ProtoList {
    std::vector<const uint8_t *> ptrs;
    std::vector<size_t> lens;
    explicit ProtoList(const std::vector<std::string> &p) {
        for (auto &s : p) { ptrs.push_back(reinterpret_cast<const uint8_t *>(s.data())); lens.push_back(s.size()); }
    }
};
}  // namespace detail

class ClientConfig {
public:
    explicit ClientConfig(const Roots &roots) { ferrotls_client_config_t *p = nullptr; detail::check(ferrotls_client_config_new(roots.get(), &p)); h_.reset(p); }
    ClientConfig &alpn(const std::vector<std::string> &protos) { detail::ProtoList l(protos); detail::check(ferrotls_client_config_set_alpn(h_.get(), l.ptrs.data(), l.lens.data(), protos.size())); return *this; }
    /// TLS 1.3: tell servers this client accepts a delegated credential (RFC 9345).
    ClientConfig &offer_delegated_credentials() { detail::check(ferrotls_client_config_offer_delegated_credentials(h_.get())); return *this; }
    ClientConfig &tls13_only() { detail::check(ferrotls_client_config_set_tls13_only(h_.get())); return *this; }
    ClientConfig &identity_pem(const std::string &cert, const std::string &key) {
        detail::check(ferrotls_client_config_set_identity_pem(h_.get(), reinterpret_cast<const uint8_t *>(cert.data()), cert.size(), reinterpret_cast<const uint8_t *>(key.data()), key.size()));
        return *this;
    }
    ClientConfig &add_identity_pem(const std::string &cert, const std::string &key) {
        detail::check(ferrotls_client_config_add_identity_pem(h_.get(), reinterpret_cast<const uint8_t *>(cert.data()), cert.size(), reinterpret_cast<const uint8_t *>(key.data()), key.size()));
        return *this;
    }
    /// Choose the client certificate per CertificateRequest with a C callback (see ferrotls.h for the contract; thread-safe, quick).
    ClientConfig &cert_resolver(ferrotls_client_cert_cb cb, void *user) { detail::check(ferrotls_client_config_set_cert_resolver(h_.get(), cb, user)); return *this; }
    ClientConfig &ech_config_list(const Bytes &list) { detail::check(ferrotls_client_config_set_ech_config_list(h_.get(), list.data(), list.size())); return *this; }
    ClientConfig &ech_grease() { detail::check(ferrotls_client_config_enable_ech_grease(h_.get())); return *this; }
    ferrotls_client_config_t *get() const { return h_.get(); }

private:
    std::unique_ptr<ferrotls_client_config_t, detail::Deleter<ferrotls_client_config_t, ferrotls_client_config_free>> h_;
};

/// A server certificate chain and private key (PEM), checked when loaded; for ServerConfig::cert_resolver. Keep it alive while a resolver may return it.
class ServerIdentity {
public:
    ServerIdentity(const std::string &cert_pem, const std::string &key_pem) {
        ferrotls_server_identity_t *p = nullptr;
        detail::check(ferrotls_server_identity_from_pem(reinterpret_cast<const uint8_t *>(cert_pem.data()), cert_pem.size(), reinterpret_cast<const uint8_t *>(key_pem.data()), key_pem.size(), &p));
        h_.reset(p);
    }
    const ferrotls_server_identity_t *get() const { return h_.get(); }

private:
    std::unique_ptr<ferrotls_server_identity_t, detail::Deleter<ferrotls_server_identity_t, ferrotls_server_identity_free>> h_;
};

/// A local P-256 certificate authority that signs TLS server certificates. Holds the private key: keep it secret.
/// `permitted` limits the names it may vouch for (critical nameConstraints): DNS names ("example.com" covers everything below it) and address ranges ("10.0.0.0/8").
class CertificateAuthority {
public:
    explicit CertificateAuthority(const std::string &common_name, uint32_t days = 365, const std::vector<std::string> &permitted = {}) {
        std::vector<const char *> p;
        for (auto &s : permitted) p.push_back(s.c_str());
        ferrotls_ca_t *c = nullptr;
        detail::check(ferrotls_ca_create(common_name.c_str(), days, p.data(), p.size(), &c));
        h_.reset(c);
    }
    static CertificateAuthority from_pem(const std::string &cert_pem, const std::string &key_pem) {
        CertificateAuthority ca(nullptr);
        ferrotls_ca_t *c = nullptr;
        detail::check(ferrotls_ca_from_pem(reinterpret_cast<const uint8_t *>(cert_pem.data()), cert_pem.size(), reinterpret_cast<const uint8_t *>(key_pem.data()), key_pem.size(), &c));
        ca.h_.reset(c);
        return ca;
    }
    /// The authority certificate: what clients trust.
    std::string cert_pem() const { auto b = detail::grow([&](uint8_t *p, size_t c, size_t *n) { return ferrotls_ca_cert_pem(h_.get(), p, c, n); }); return std::string(b.begin(), b.end()); }
    /// The authority private key (PKCS#8 PEM). Secret.
    std::string key_pem() const { auto b = detail::grow([&](uint8_t *p, size_t c, size_t *n) { return ferrotls_ca_key_pem(h_.get(), p, c, n); }); return std::string(b.begin(), b.end()); }
    /// A server certificate for DNS names / IP literals; returns {cert_pem, key_pem}. Its validity ends inside the authority's.
    std::pair<std::string, std::string> issue_leaf(const std::vector<std::string> &names, uint32_t days = 3) const {
        std::vector<const char *> p;
        for (auto &s : names) p.push_back(s.c_str());
        size_t cn = 0, kn = 0;
        int st = ferrotls_ca_issue_leaf(h_.get(), p.data(), p.size(), days, nullptr, 0, &cn, nullptr, 0, &kn);
        if (st != FERROTLS_ERR_BUFFER_TOO_SMALL) detail::check(st);
        std::string c(cn, '\0'), k(kn, '\0');
        detail::check(ferrotls_ca_issue_leaf(h_.get(), p.data(), p.size(), days, reinterpret_cast<uint8_t *>(&c[0]), cn, &cn, reinterpret_cast<uint8_t *>(&k[0]), kn, &kn));
        c.resize(cn);
        k.resize(kn);
        return {c, k};
    }

private:
    explicit CertificateAuthority(std::nullptr_t) {}
    std::unique_ptr<ferrotls_ca_t, detail::Deleter<ferrotls_ca_t, ferrotls_ca_free>> h_;
};

/// RFC 9345: for a certificate carrying the DelegationUsage extension, returns {credential, delegated_key_pem}. valid_secs: at most 7 days.
inline std::pair<Bytes, std::string> issue_delegated_credential(const std::string &cert_pem, const std::string &cert_key_pem, uint32_t valid_secs) {
    auto u = [](const std::string &s) { return reinterpret_cast<const uint8_t *>(s.data()); };
    size_t cn = 0, kn = 0;
    int st = ferrotls_delegated_credential_issue(u(cert_pem), cert_pem.size(), u(cert_key_pem), cert_key_pem.size(), valid_secs, nullptr, 0, &cn, nullptr, 0, &kn);
    if (st != FERROTLS_ERR_BUFFER_TOO_SMALL) detail::check(st);
    Bytes c(cn);
    std::string k(kn, '\0');
    detail::check(ferrotls_delegated_credential_issue(u(cert_pem), cert_pem.size(), u(cert_key_pem), cert_key_pem.size(), valid_secs, c.data(), cn, &cn, reinterpret_cast<uint8_t *>(&k[0]), kn, &kn));
    c.resize(cn);
    k.resize(kn);
    return {c, k};
}

class ServerConfig {
public:
    ServerConfig(const std::string &cert_pem, const std::string &key_pem) {
        ferrotls_server_config_t *p = nullptr;
        detail::check(ferrotls_server_config_new(reinterpret_cast<const uint8_t *>(cert_pem.data()), cert_pem.size(), reinterpret_cast<const uint8_t *>(key_pem.data()), key_pem.size(), &p));
        h_.reset(p);
    }
    ServerConfig &alpn(const std::vector<std::string> &protos) { detail::ProtoList l(protos); detail::check(ferrotls_server_config_set_alpn(h_.get(), l.ptrs.data(), l.lens.data(), protos.size())); return *this; }
    ServerConfig &tls13_only() { detail::check(ferrotls_server_config_set_tls13_only(h_.get())); return *this; }
    ServerConfig &session_tickets(uint32_t lifetime_secs = 0) { detail::check(ferrotls_server_config_enable_session_tickets(h_.get(), lifetime_secs)); return *this; }
    ServerConfig &session_cache(size_t capacity, bool single_use = false, uint32_t lifetime_secs = 0) { detail::check(ferrotls_server_config_enable_session_cache(h_.get(), capacity, single_use ? 1 : 0, lifetime_secs)); return *this; }
    ServerConfig &early_data(uint32_t max_size) { detail::check(ferrotls_server_config_enable_early_data(h_.get(), max_size)); return *this; }
    /// Choose the server certificate per connection from the ClientHello. `fn(server_name, alpn)` gets the lower-case SNI name (empty when the client sent
    /// none or an IP literal) and the offered protocols; return a ServerIdentity (kept alive by you) or nullptr for "no opinion" (this config's certificate is served).
    /// Runs during the handshake, possibly on any thread driving a session of this config: quick and thread-safe. An exception is contained, counts as nullptr
    /// and is kept for resolver_error().
    using Resolver = std::function<const ServerIdentity *(const std::string &, const std::vector<std::string> &)>;
    ServerConfig &cert_resolver(Resolver fn) {
        auto st = std::make_shared<ResolverState>();
        st->fn = std::move(fn);
        detail::check(ferrotls_server_config_set_cert_resolver(h_.get(), &ServerConfig::trampoline, st.get()));
        state_ = st;
        return *this;
    }
    /// The last exception thrown inside the resolver, if any.
    std::exception_ptr resolver_error() const { return state_ ? state_->error : nullptr; }
    ServerConfig &delegated_credential(const Bytes &cred, const std::string &key_pem) {
        detail::check(ferrotls_server_config_set_delegated_credential(h_.get(), cred.data(), cred.size(), reinterpret_cast<const uint8_t *>(key_pem.data()), key_pem.size()));
        return *this;
    }
    ServerConfig &client_auth(const Roots &roots, bool optional = false) { detail::check(ferrotls_server_config_set_client_auth(h_.get(), roots.get(), optional ? 1 : 0)); return *this; }
    ferrotls_server_config_t *get() const { return h_.get(); }

private:
    struct ResolverState {
        Resolver fn;
        std::exception_ptr error;
    };
    static const ferrotls_server_identity_t *trampoline(void *user, const char *name, const uint8_t *const *alpn, const size_t *lens, size_t n) {
        auto *st = static_cast<ResolverState *>(user);
        try {  // an exception must never unwind into the library
            std::vector<std::string> list;
            for (size_t i = 0; i < n; i++) list.emplace_back(reinterpret_cast<const char *>(alpn[i]), lens[i]);
            const ServerIdentity *id = st->fn(name ? name : "", list);
            return id ? id->get() : nullptr;
        } catch (...) {
            st->error = std::current_exception();
            return nullptr;
        }
    }
    std::unique_ptr<ferrotls_server_config_t, detail::Deleter<ferrotls_server_config_t, ferrotls_server_config_free>> h_;
    std::shared_ptr<ResolverState> state_;
};

enum class ReadStatus { Data, WantInput, CleanEof };

class Session {
public:
    static Session client(ClientConfig &cfg, const std::string &server_name) {
        ferrotls_session_t *p = nullptr; detail::check(ferrotls_client_session_new(cfg.get(), server_name.c_str(), &p)); return Session(p);
    }
    static Session server(ServerConfig &cfg) { ferrotls_session_t *p = nullptr; detail::check(ferrotls_server_session_new(cfg.get(), &p)); return Session(p); }

    void feed(const uint8_t *d, size_t n) { detail::check(ferrotls_session_feed(h_.get(), d, n)); }
    void feed(const Bytes &b) { feed(b.data(), b.size()); }
    void feed_eof() { detail::check(ferrotls_session_feed_eof(h_.get())); }
    void advance() { detail::check(ferrotls_session_advance(h_.get())); }
    Bytes take_output() {
        Bytes out(ferrotls_session_output_len(h_.get()));
        size_t n = 0;
        if (!out.empty()) detail::check(ferrotls_session_take_output(h_.get(), out.data(), out.size(), &n));
        out.resize(n);
        return out;
    }
    void write(const uint8_t *d, size_t n) { detail::check(ferrotls_session_write(h_.get(), d, n)); }
    void write(const std::string &s) { write(reinterpret_cast<const uint8_t *>(s.data()), s.size()); }
    // appends what is available to `out`
    ReadStatus read(Bytes &out, size_t max = 16384) {
        size_t old = out.size(), n = 0;
        out.resize(old + max);
        int st = detail::check(ferrotls_session_read(h_.get(), out.data() + old, max, &n));
        out.resize(old + n);
        if (st == FERROTLS_WANT_INPUT) return ReadStatus::WantInput;
        if (st == FERROTLS_CLEAN_EOF) return ReadStatus::CleanEof;
        return ReadStatus::Data;
    }
    void close() { detail::check(ferrotls_session_close(h_.get())); }
    void rotate_keys() { detail::check(ferrotls_session_rotate_keys(h_.get())); }
    bool handshaking() const { return ferrotls_session_is_handshaking(h_.get()) != 0; }
    bool wants_input() const { return ferrotls_session_wants_input(h_.get()) != 0; }
    bool resumed() const { return ferrotls_session_resumed(h_.get()) != 0; }
    bool ech_accepted() const { return ferrotls_session_ech_accepted(h_.get()) != 0; }
    std::string protocol() const { const char *p = ferrotls_session_protocol(h_.get()); return p ? p : ""; }
    Bytes alpn() const { return detail::grow([&](uint8_t *b, size_t c, size_t *n) { return ferrotls_session_alpn(h_.get(), b, c, n); }); }
    /// On a server session: the SNI name the client asked for (empty when none).
    std::string server_name() const { auto b = detail::grow([&](uint8_t *p, size_t c, size_t *n) { return ferrotls_session_server_name(h_.get(), p, c, n); }); return std::string(b.begin(), b.end()); }
    /// True when a delegated credential signed the server's CertificateVerify.
    bool delegated_credential() const { return ferrotls_session_delegated_credential(h_.get()) == 1; }
    size_t peer_certificate_count() const { return ferrotls_session_peer_certificate_count(h_.get()); }
    Bytes peer_certificate(size_t i) const { return detail::grow([&](uint8_t *b, size_t c, size_t *n) { return ferrotls_session_peer_certificate(h_.get(), i, b, c, n); }); }
    Bytes export_keying_material(const std::string &label, size_t len, const Bytes *context = nullptr) const {
        Bytes out(len);
        detail::check(ferrotls_session_export_keying_material(h_.get(), reinterpret_cast<const uint8_t *>(label.data()), label.size(), context ? context->data() : nullptr, context ? context->size() : 0, out.data(), len));
        return out;
    }

private:
    explicit Session(ferrotls_session_t *p) : h_(p) {}
    std::unique_ptr<ferrotls_session_t, detail::Deleter<ferrotls_session_t, ferrotls_session_free>> h_;
};

}  // namespace ferrotls
#endif

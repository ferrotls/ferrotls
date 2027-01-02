// Tests of include/ferrotls.hpp (the C++ RAII wrapper). Run by scripts/test_cpp.sh: test_cpp CA.pem CERT.pem KEY.pem name
#include "../../include/ferrotls.hpp"

#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL  %s:%d  %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static std::string slurp(const char *p) { std::ifstream f(p, std::ios::binary); std::stringstream s; s << f.rdbuf(); return s.str(); }

static void pump(ferrotls::Session &from, ferrotls::Session &to) {
    auto b = from.take_output();
    if (!b.empty()) to.feed(b);
}

int main(int, char **argv) {
    using namespace ferrotls;
    std::string ca = slurp(argv[1]), cert = slurp(argv[2]), key = slurp(argv[3]), name = argv[4];
    Roots roots;
    CHECK(roots.add_pem(ca) == 1);
    ClientConfig cc(roots);
    cc.alpn({"h2", "http/1.1"});
    ServerConfig sc(cert, key);
    sc.alpn({"h2"}).session_tickets();
    {   // the cache and extra-identity setters of the C++ wrapper (a throwaway pair; errors throw)
        ServerConfig s2(cert, key);
        s2.session_cache(8, true);
        bool threw = false;
        try { ServerConfig s3(cert, key); s3.session_cache(0); } catch (const std::exception &) { threw = true; }
        CHECK(threw);
        ClientConfig c2(roots);
        c2.add_identity_pem(cert, key);
    }
    for (int round = 0; round < 2; round++) {
        Session c = Session::client(cc, name), s = Session::server(sc);
        for (int i = 0; i < 10 && (c.handshaking() || s.handshaking()); i++) { pump(c, s); s.advance(); pump(s, c); c.advance(); }
        CHECK(!c.handshaking() && !s.handshaking());
        CHECK(c.protocol() == "TLS 1.3");
        auto a = c.alpn();
        CHECK(std::string(a.begin(), a.end()) == "h2");
        CHECK(c.peer_certificate_count() >= 1 && c.peer_certificate(0)[0] == 0x30);
        CHECK(c.export_keying_material("EXPERIMENTAL-cpp", 32) == s.export_keying_material("EXPERIMENTAL-cpp", 32));
        c.write("hello from C++");
        pump(c, s); s.advance();
        Bytes got;
        CHECK(s.read(got) == ReadStatus::Data && std::string(got.begin(), got.end()) == "hello from C++");
        Bytes more;
        CHECK(s.read(more) == ReadStatus::WantInput);
        pump(s, c); c.advance();
        c.close(); pump(c, s); s.advance();
        Bytes eof;
        CHECK(s.read(eof) == ReadStatus::CleanEof);
        if (round == 1) CHECK(c.resumed());
    }
    // errors are exceptions that carry the status and the message
    bool threw = false;
    try { Session c = Session::client(cc, name); ServerConfig bad("junk", "junk"); }
    catch (const Error &e) { threw = true; CHECK(e.status() == FERROTLS_ERR_CONFIG); CHECK(std::string(e.what()).size() > 0); }
    CHECK(threw);
    threw = false;
    try { cc.tls13_only(); } catch (const Error &e) { threw = true; CHECK(e.status() == FERROTLS_ERR_STATE); }
    CHECK(threw);
    std::puts(failures ? "FAILED" : "PASS  C++ wrapper: handshake, data, exporter, resumption, close_notify, exceptions");
    return failures ? 1 : 0;
}

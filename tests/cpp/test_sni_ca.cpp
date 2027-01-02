// C++ wrapper: certificate authority, server certificate callback (SNI), delegated-credential entry points. Run by scripts/test_cpp.sh; needs no files.
#include "../../include/ferrotls.hpp"

#include <cstdio>
#include <map>
#include <memory>

using namespace ferrotls;

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL  %s:%d  %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)
template <class F> static bool throws(F f) { try { f(); } catch (const Error &) { return true; } return false; }

static void pump(Session &a, Session &b) {
    for (int i = 0; i < 16; i++) {
        bool moved = false;
        for (auto p : {std::make_pair(&a, &b), std::make_pair(&b, &a)}) {
            Bytes o = p.first->take_output();
            if (!o.empty()) { p.second->feed(o); p.second->advance(); moved = true; }
        }
        if (!moved) break;
    }
}

static std::pair<Session, Session> connect(ServerConfig &sc, const Roots &roots, const std::string &name) {
    ClientConfig cc(roots);
    cc.alpn({"h2", "http/1.1"});
    Session c = Session::client(cc, name);
    Session s = Session::server(sc);
    c.advance();
    pump(c, s);
    return {std::move(c), std::move(s)};
}

int main() {
    CertificateAuthority ca("cpp wrapper CA", 30, {"example.test", "10.0.0.0/8"});
    Roots roots;
    CHECK(roots.add_pem(ca.cert_pem()) == 1);
    auto again = CertificateAuthority::from_pem(ca.cert_pem(), ca.key_pem());
    auto leaf = again.issue_leaf({"www.example.test", "10.1.2.3"}, 2);
    CHECK(leaf.first.rfind("-----BEGIN CERTIFICATE-----", 0) == 0 && leaf.second.rfind("-----BEGIN PRIVATE KEY-----", 0) == 0);
    CHECK(throws([&] { ca.issue_leaf({"bad name"}); }));
    CHECK(throws([&] { CertificateAuthority("x", 1, {"10.0.0.0/99"}); }));
    CHECK(throws([&] { CertificateAuthority::from_pem(leaf.first, leaf.second); }));
    for (int i = 0; i < 100; i++) ca.issue_leaf({"www.example.test"});
    std::puts("PASS  authority: create, reload, errors, 100 retries");

    std::map<std::string, std::unique_ptr<ServerIdentity>> ids;
    for (auto n : {"a.example.test", "b.example.test"}) { auto l = ca.issue_leaf({n}); ids[n] = std::make_unique<ServerIdentity>(l.first, l.second); }
    std::vector<std::pair<std::string, std::vector<std::string>>> seen;
    auto fb = ca.issue_leaf({"fallback.example.test"});
    ServerConfig sc(fb.first, fb.second);
    sc.alpn({"http/1.1"});
    sc.cert_resolver([&](const std::string &name, const std::vector<std::string> &alpn) -> const ServerIdentity * {
        seen.push_back({name, alpn});
        auto it = ids.find(name);
        return it == ids.end() ? nullptr : it->second.get();
    });
    for (auto n : {"a.example.test", "b.example.test"}) {
        auto p = connect(sc, roots, n);
        CHECK(!p.first.handshaking() && !p.second.handshaking());
        CHECK(p.second.server_name() == n);
    }
    CHECK(seen.size() >= 2 && seen[0].first == "a.example.test" && seen[0].second == std::vector<std::string>({"h2", "http/1.1"}));
    CHECK(throws([&] { connect(sc, roots, "c.example.test"); }));
    std::puts("PASS  server certificate callback: SNI picks the identity, no opinion falls back");

    ServerConfig boom(fb.first, fb.second);
    boom.cert_resolver([](const std::string &, const std::vector<std::string> &) -> const ServerIdentity * { throw std::runtime_error("boom"); });
    CHECK(throws([&] { connect(boom, roots, "x.example.test"); }));
    bool contained = false;
    try { std::rethrow_exception(boom.resolver_error()); } catch (const std::runtime_error &e) { contained = std::string(e.what()) == "boom"; } catch (...) {}
    CHECK(contained);
    std::puts("PASS  an exception in the resolver is contained");

    CertificateAuthority other("other", 30);
    Roots oroots;
    oroots.add_pem(other.cert_pem());
    CHECK(throws([&] { connect(sc, oroots, "a.example.test"); }));
    std::puts("PASS  a client that trusts another authority refuses");

    ClientConfig cc(roots);
    cc.offer_delegated_credentials();
    CHECK(throws([&] { issue_delegated_credential(leaf.first, leaf.second, 3600); }));
    CHECK(throws([&] { ServerConfig(leaf.first, leaf.second).delegated_credential({1, 2, 3}, leaf.second); }));
    CHECK(!Session::client(cc, "a.example.test").delegated_credential());
    std::puts("PASS  delegated-credential entry points (refusal paths)");
    std::puts(failures ? "FAILED" : "ALL PASS");
    return failures ? 1 : 0;
}

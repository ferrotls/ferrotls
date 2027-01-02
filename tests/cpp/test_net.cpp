// Tests of include/ferrotls_net.hpp (C++ socket layer). Run by scripts/test_cpp.sh: test_net CA.pem CERT.pem KEY.pem name
#include "../../include/ferrotls_net.hpp"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <thread>

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL  %s:%d  %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)
static std::string slurp(const char *p) { std::ifstream f(p, std::ios::binary); std::stringstream s; s << f.rdbuf(); return s.str(); }

using namespace ferrotls;

int main(int, char **argv) {
    std::string ca = slurp(argv[1]), cert = slurp(argv[2]), key = slurp(argv[3]), name = argv[4];
    Roots roots;
    roots.add_pem(ca);
    ClientConfig cc(roots);
    cc.alpn({"http/1.1"});
    ServerConfig sc(cert, key);
    sc.alpn({"http/1.1"}).session_tickets();

    // 1. echo server: several connections, the second one resumes; read until close_notify
    {
        net::Listener l("127.0.0.1", 0);
        uint16_t port = l.port();
        std::thread srv([&] {
            for (int i = 0; i < 2; i++) {
                auto s = l.accept(sc, 5000);
                char b[1000];
                size_t n;
                while ((n = s.read(b, sizeof b)) > 0) s.write_all(b, n);
                s.shutdown();
            }
        });
        for (int round = 0; round < 2; round++) {
            auto c = net::connect("127.0.0.1", port, cc, name, 5000);
            CHECK(c.session().protocol() == "TLS 1.3");
            auto a = c.session().alpn();
            CHECK(std::string(a.begin(), a.end()) == "http/1.1");
            std::string big(100000, 'x');
            for (size_t i = 0; i < big.size(); i++) big[i] = static_cast<char>('a' + i % 26);
            c.write_all(big);   // the server echoes while we send; the echo waits in the socket buffers (100 KB fits)
            c.shutdown();
            std::string back = c.read_all();
            CHECK(back == big);
            if (round == 1) CHECK(c.session().resumed());
        }
        srv.join();
    }

    // 2. iostream: lines both ways
    {
        net::Listener l("127.0.0.1", 0);
        std::thread srv([&] {
            net::IoStream io(l.accept(sc, 5000));
            std::string line;
            while (std::getline(io, line)) io << "echo:" << line << "\n" << std::flush;
            io.stream().shutdown();
        });
        net::IoStream io(net::connect("127.0.0.1", l.port(), cc, name, 5000));
        io << "one\ntwo\n" << std::flush;
        std::string a, b;
        std::getline(io, a);
        std::getline(io, b);
        CHECK(a == "echo:one" && b == "echo:two");
        io.stream().shutdown();
        std::string rest;
        CHECK(!std::getline(io, rest));
        srv.join();
    }

    // 3. a connection that ends without close_notify is an error, not a clean end
    {
        net::Listener l("127.0.0.1", 0);
        std::thread srv([&] {
            auto s = l.accept(sc, 5000);
            s.handshake();
            s.write_all("partial");
            // destructor closes the socket without close_notify
        });
        auto c = net::connect("127.0.0.1", l.port(), cc, name, 5000);
        char b[100];
        size_t got = c.read(b, sizeof b);
        CHECK(got == 7);
        bool threw = false;
        try { c.read(b, sizeof b); } catch (const Error &) { threw = true; }
        CHECK(threw);
        srv.join();
    }

    // 4. timeouts: a server that accepts and says nothing
    {
        net::Listener l("127.0.0.1", 0);
        std::thread srv([&] { auto s = l.accept(sc, 5000); std::this_thread::sleep_for(std::chrono::milliseconds(800)); });
        bool timed_out = false;
        auto t0 = std::chrono::steady_clock::now();
        try { net::connect("127.0.0.1", l.port(), cc, name, 200); } catch (const net::Timeout &) { timed_out = true; }
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        CHECK(timed_out && ms < 700);
        srv.join();
    }
    // 5. wrong name and unreachable port are exceptions
    {
        net::Listener l("127.0.0.1", 0);
        std::thread srv([&] { try { auto s = l.accept(sc, 5000); s.handshake(); } catch (const std::exception &) {} });
        bool threw = false;
        try { net::connect("127.0.0.1", l.port(), cc, "wrong.test", 5000); } catch (const Error &) { threw = true; }
        CHECK(threw);
        srv.join();
        uint16_t dead;
        { net::Listener t("127.0.0.1", 0); dead = t.port(); }
        threw = false;
        try { net::connect("127.0.0.1", dead, cc, name, 1000); } catch (const net::IoError &) { threw = true; }
        CHECK(threw);
    }

    // 6. https_get: Content-Length, chunked and close-delimited bodies
    {
        const std::vector<std::string> bodies = {
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            "HTTP/1.1 404 Not Found\r\nX-Test: yes\r\n\r\nuntil-close",
        };
        const std::vector<std::string> want = {"hello", "hello world", "until-close"};
        net::Listener l("127.0.0.1", 0);
        std::thread srv([&] {
            for (auto &b : bodies) {
                auto s = l.accept(sc, 5000);
                std::string line;
                std::string req;
                while (true) { line = s.read_line(); req += line; if (line == "\r\n" || line.empty()) break; }
                if (req.compare(0, 11, "GET /x?y=1 ") != 0) std::printf("FAIL  request line: %s\n", req.c_str());
                s.write_all(b);
                s.shutdown();
            }
        });
        std::string url = "https://127.0.0.1:" + std::to_string(l.port()) + "/x?y=1";
        for (size_t i = 0; i < bodies.size(); i++) {
            auto r = net::https_get(cc, url, name, 5000);
            CHECK(r.body == want[i]);
            CHECK(r.status == (i == 2 ? 404 : 200));
            if (i == 2) CHECK(r.header("X-TEST") == "yes");
        }
        srv.join();
        bool threw = false;
        try { net::https_get(cc, "http://example.com/"); } catch (const std::invalid_argument &) { threw = true; }
        CHECK(threw);
    }

    if (failures == 0) std::printf("PASS  C++ socket layer\n");
    return failures ? 1 : 0;
}

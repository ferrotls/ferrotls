// FerroTLS C++ socket layer (POSIX): a TLS stream over a connected socket, connect()/Listener, a std::iostream adapter and a small
// HTTPS client, all on top of the sans-IO wrapper in ferrotls.hpp. Header-only, C++17, Linux/macOS (written and tested on Linux).
//
//   ferrotls::Roots roots; roots.add_pem(ca_pem);
//   ferrotls::ClientConfig cfg(roots);
//   auto s = ferrotls::net::connect("example.com", 443, cfg);   // TLS handshake done
//   s.write_all("hello"); char buf[512]; size_t n = s.read(buf, sizeof buf);   // 0 = the peer sent close_notify
//   auto r = ferrotls::net::https_get(cfg, "https://example.com/");
//
// Rules: a Stream is used by one thread at a time (reads and writes included). read() returns 0 only after close_notify; a connection that
// ends without it throws ferrotls::Error (truncation attack). set_timeout() bounds every wait for the socket and throws net::Timeout.
// Not here: non-blocking/event-loop use (use the sans-IO Session for that), HTTP/2, redirects, connection pools.
#pragma once

#include "ferrotls.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <istream>
#include <ostream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <utility>
#include <vector>

namespace ferrotls {
namespace net {

/// A socket call failed (the message carries errno text).
class IoError : public std::runtime_error {
public:
    explicit IoError(const std::string &m) : std::runtime_error(m) {}
};
/// A wait for the socket exceeded the timeout set with Stream::set_timeout.
class Timeout : public IoError {
public:
    Timeout() : IoError("timed out") {}
};

class Stream {
public:
    Stream(Session session, int fd) : s_(std::move(session)), fd_(fd) {
        int one = 1;
        ::setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    }
    Stream(Stream &&o) noexcept : s_(std::move(o.s_)), fd_(o.fd_), timeout_ms_(o.timeout_ms_), rbuf_(std::move(o.rbuf_)), rpos_(o.rpos_), eof_(o.eof_), closed_(o.closed_) { o.fd_ = -1; }
    Stream &operator=(Stream &&o) noexcept {
        if (this != &o) { close_fd(); s_ = std::move(o.s_); fd_ = o.fd_; timeout_ms_ = o.timeout_ms_; rbuf_ = std::move(o.rbuf_); rpos_ = o.rpos_; eof_ = o.eof_; closed_ = o.closed_; o.fd_ = -1; }
        return *this;
    }
    Stream(const Stream &) = delete;
    Stream &operator=(const Stream &) = delete;
    ~Stream() { close_fd(); }

    /// Milliseconds to wait for the socket in each read or write step; 0 or negative = wait forever (the default).
    void set_timeout(int ms) { timeout_ms_ = ms; }
    int fd() const { return fd_; }
    Session &session() { return s_; }
    const Session &session() const { return s_; }

    /// Runs the handshake to completion (read() and write_all() do it on demand).
    void handshake() {
        flush_out();
        while (s_.handshaking()) {
            recv_some();
            s_.advance();
            flush_out();
        }
        flush_out();
    }

    /// Reads up to n bytes; waits for at least one. Returns 0 after the peer's close_notify. Throws Error if the stream ends without it.
    size_t read(void *buf, size_t n) {
        if (n == 0) return 0;
        handshake();
        for (;;) {
            if (rpos_ < rbuf_.size()) {
                size_t k = std::min(n, rbuf_.size() - rpos_);
                std::memcpy(buf, rbuf_.data() + rpos_, k);
                rpos_ += k;
                if (rpos_ == rbuf_.size()) { rbuf_.clear(); rpos_ = 0; }
                return k;
            }
            ReadStatus st = s_.read(rbuf_);
            flush_out();
            if (st == ReadStatus::Data) continue;
            if (st == ReadStatus::CleanEof) return 0;
            recv_some();   // WantInput
            s_.advance();
            flush_out();
        }
    }

    /// Sends all of the data (blocks until the socket took it).
    void write_all(const void *buf, size_t n) {
        handshake();
        const uint8_t *p = static_cast<const uint8_t *>(buf);
        while (n > 0) {
            size_t k = std::min<size_t>(n, 16384);
            s_.write(p, k);
            flush_out();
            p += k;
            n -= k;
        }
    }
    void write_all(const std::string &s) { write_all(s.data(), s.size()); }

    /// Sends close_notify and half-closes the TCP connection; reading is still possible until the peer closes.
    void shutdown() {
        if (closed_) return;
        closed_ = true;
        s_.close();
        flush_out();
        ::shutdown(fd_, SHUT_WR);
    }

    /// Reads until close_notify (at most `limit` bytes; throws std::length_error when more arrives).
    std::string read_all(size_t limit = 64u << 20) {
        std::string out;
        char b[16384];
        for (size_t n; (n = read(b, sizeof b)) > 0;) {
            if (out.size() + n > limit) throw std::length_error("read_all: limit exceeded");
            out.append(b, n);
        }
        return out;
    }
    /// Reads one line (up to and including "\n"; "" at close_notify with nothing read).
    std::string read_line(size_t limit = 65536) {
        std::string out;
        char c;
        while (out.size() < limit && read(&c, 1) == 1) {
            out.push_back(c);
            if (c == '\n') break;
        }
        return out;
    }

private:
    void close_fd() { if (fd_ >= 0) { ::close(fd_); fd_ = -1; } }

    void wait(short ev) {
        for (;;) {
            struct pollfd p { fd_, ev, 0 };
            int r = ::poll(&p, 1, timeout_ms_ > 0 ? timeout_ms_ : -1);
            if (r > 0) return;
            if (r == 0) throw Timeout();
            if (errno != EINTR) throw IoError(std::string("poll: ") + std::strerror(errno));
        }
    }
    void flush_out() {
        Bytes out = s_.take_output();
        size_t off = 0;
        while (off < out.size()) {
            wait(POLLOUT);
            ssize_t k = ::send(fd_, out.data() + off, out.size() - off, MSG_NOSIGNAL);
            if (k < 0) {
                if (errno == EINTR || errno == EAGAIN) continue;
                throw IoError(std::string("send: ") + std::strerror(errno));
            }
            off += static_cast<size_t>(k);
        }
    }
    void recv_some() {
        if (eof_) return;
        uint8_t b[16384 + 64];
        for (;;) {
            wait(POLLIN);
            ssize_t k = ::recv(fd_, b, sizeof b, 0);
            if (k < 0) {
                if (errno == EINTR || errno == EAGAIN) continue;
                if (errno == ECONNRESET) { eof_ = true; s_.feed_eof(); return; }
                throw IoError(std::string("recv: ") + std::strerror(errno));
            }
            if (k == 0) { eof_ = true; s_.feed_eof(); return; }
            s_.feed(b, static_cast<size_t>(k));
            return;
        }
    }

    Session s_;
    int fd_;
    int timeout_ms_ = 0;
    Bytes rbuf_;
    size_t rpos_ = 0;
    bool eof_ = false;
    bool closed_ = false;
};

namespace detail_net {
struct AddrInfo {
    struct addrinfo *p = nullptr;
    AddrInfo() = default;
    AddrInfo(const AddrInfo &) = delete;
    AddrInfo &operator=(const AddrInfo &) = delete;
    ~AddrInfo() { if (p) ::freeaddrinfo(p); }
};
inline void resolve(AddrInfo &ai, const std::string &host, uint16_t port, bool passive) {
    struct addrinfo hints;
    std::memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = passive ? AI_PASSIVE : 0;
    std::string ps = std::to_string(port);
    int rc = ::getaddrinfo(host.empty() ? nullptr : host.c_str(), ps.c_str(), &hints, &ai.p);
    if (rc != 0) throw IoError(std::string("resolve ") + host + ": " + ::gai_strerror(rc));
}
inline std::string lower(std::string s) { std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); }); return s; }
inline std::string trim(const std::string &s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}
}  // namespace detail_net

/// Connects to host:port and runs the handshake. `server_name` is the name checked against the certificate and sent as SNI
/// (default: `host`; pass it when you connect to an address but the certificate is for a name). `timeout_ms` bounds connect and every later wait.
inline Stream connect(const std::string &host, uint16_t port, ClientConfig &cfg, const std::string &server_name = "", int timeout_ms = 0) {
    detail_net::AddrInfo ai;
    detail_net::resolve(ai, host, port, false);
    std::string last = "no address";
    for (struct addrinfo *a = ai.p; a; a = a->ai_next) {
        int fd = ::socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) { last = std::strerror(errno); continue; }
        bool ok = false;
        if (timeout_ms > 0) {   // non-blocking connect with a deadline
            int fl = ::fcntl(fd, F_GETFL, 0);
            ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            int rc = ::connect(fd, a->ai_addr, a->ai_addrlen);
            if (rc != 0 && errno == EINPROGRESS) {
                struct pollfd p { fd, POLLOUT, 0 };
                int r = ::poll(&p, 1, timeout_ms);
                int err = 0;
                socklen_t el = sizeof err;
                if (r > 0 && ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0) rc = 0;
                else last = r == 0 ? "connect timed out" : std::strerror(err ? err : errno);
            } else if (rc != 0) {
                last = std::strerror(errno);
            }
            if (rc == 0) { ::fcntl(fd, F_SETFL, fl); ok = true; }
        } else if (::connect(fd, a->ai_addr, a->ai_addrlen) == 0) {
            ok = true;
        } else {
            last = std::strerror(errno);
        }
        if (!ok) { ::close(fd); continue; }
        Stream s(Session::client(cfg, server_name.empty() ? host : server_name), fd);
        s.set_timeout(timeout_ms);
        s.handshake();
        return s;
    }
    throw IoError("connect " + host + ":" + std::to_string(port) + ": " + last);
}

/// A listening TCP socket. accept() returns a Stream whose handshake has not run yet (it runs on first read/write or handshake()),
/// so a slow or hostile client stalls only the thread that handles it.
class Listener {
public:
    /// host "" = all interfaces; port 0 = pick a free port (see port()).
    explicit Listener(const std::string &host, uint16_t port, int backlog = 128) {
        detail_net::AddrInfo ai;
        detail_net::resolve(ai, host, port, true);
        std::string last = "no address";
        for (struct addrinfo *a = ai.p; a; a = a->ai_next) {
            int fd = ::socket(a->ai_family, a->ai_socktype, a->ai_protocol);
            if (fd < 0) { last = std::strerror(errno); continue; }
            int one = 1;
            ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            if (::bind(fd, a->ai_addr, a->ai_addrlen) == 0 && ::listen(fd, backlog) == 0) { fd_ = fd; break; }
            last = std::strerror(errno);
            ::close(fd);
        }
        if (fd_ < 0) throw IoError("listen " + host + ":" + std::to_string(port) + ": " + last);
    }
    Listener(Listener &&o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
    Listener(const Listener &) = delete;
    Listener &operator=(const Listener &) = delete;
    ~Listener() { if (fd_ >= 0) ::close(fd_); }

    uint16_t port() const {
        struct sockaddr_storage ss;
        socklen_t l = sizeof ss;
        if (::getsockname(fd_, reinterpret_cast<struct sockaddr *>(&ss), &l) != 0) throw IoError("getsockname");
        return ntohs(ss.ss_family == AF_INET6 ? reinterpret_cast<struct sockaddr_in6 *>(&ss)->sin6_port : reinterpret_cast<struct sockaddr_in *>(&ss)->sin_port);
    }
    Stream accept(ServerConfig &cfg, int timeout_ms = 0) {
        for (;;) {
            int fd = ::accept(fd_, nullptr, nullptr);
            if (fd < 0) {
                if (errno == EINTR) continue;
                throw IoError(std::string("accept: ") + std::strerror(errno));
            }
            Stream s(Session::server(cfg), fd);
            s.set_timeout(timeout_ms);
            return s;
        }
    }
    /// Makes a blocked accept() in another thread fail (the listener cannot be used afterwards).
    void close() { if (fd_ >= 0) { ::shutdown(fd_, SHUT_RDWR); ::close(fd_); fd_ = -1; } }

private:
    int fd_ = -1;
};

/// std::streambuf over a Stream: lets you use << and >> / getline. The Stream must outlive it.
class StreamBuf : public std::streambuf {
public:
    explicit StreamBuf(Stream &s) : s_(s) { setp(out_, out_ + sizeof out_); }
    ~StreamBuf() override { try { sync(); } catch (...) {} }

protected:
    int_type underflow() override {
        size_t n = s_.read(in_, sizeof in_);
        if (n == 0) return traits_type::eof();
        setg(in_, in_, in_ + n);
        return traits_type::to_int_type(in_[0]);
    }
    int_type overflow(int_type c) override {
        if (sync() != 0) return traits_type::eof();
        if (!traits_type::eq_int_type(c, traits_type::eof())) { *pptr() = traits_type::to_char_type(c); pbump(1); }
        return traits_type::not_eof(c);
    }
    int sync() override {
        std::ptrdiff_t n = pptr() - pbase();
        if (n > 0) { s_.write_all(pbase(), static_cast<size_t>(n)); setp(out_, out_ + sizeof out_); }
        return 0;
    }

private:
    Stream &s_;
    char in_[4096];
    char out_[4096];
};

/// An iostream that owns a Stream: `IoStream io(connect(...)); io << "GET / ...\r\n\r\n" << std::flush; std::getline(io, line);`
class IoStream : public std::iostream {
public:
    explicit IoStream(Stream s) : std::iostream(nullptr), s_(std::move(s)), buf_(s_) { rdbuf(&buf_); }
    Stream &stream() { return s_; }

private:
    Stream s_;
    StreamBuf buf_;
};

struct Response {
    int status = 0;
    std::vector<std::pair<std::string, std::string>> headers;   // names lower-cased
    std::string body;
    /// First header with this (case-insensitive) name, or "".
    std::string header(const std::string &name) const {
        std::string n = detail_net::lower(name);
        for (auto &h : headers) if (h.first == n) return h.second;
        return "";
    }
};

/// One HTTP/1.1 request over TLS ("Connection: close"). url = "https://host[:port]/path". The body may be chunked, have a Content-Length or run until close.
/// `max_body` bounds what is accepted. For addresses that are not the certificate's name pass `server_name`.
inline Response https_request(ClientConfig &cfg, const std::string &method, const std::string &url, const std::vector<std::pair<std::string, std::string>> &headers = {},
                              const std::string &body = "", const std::string &server_name = "", int timeout_ms = 30000, size_t max_body = 64u << 20) {
    const std::string pre = "https://";
    if (url.compare(0, pre.size(), pre) != 0) throw std::invalid_argument("https_request: the URL must start with https://");
    std::string rest = url.substr(pre.size());
    size_t slash = rest.find('/');
    std::string authority = rest.substr(0, slash), path = slash == std::string::npos ? "/" : rest.substr(slash);
    std::string host = authority;
    uint16_t port = 443;
    size_t colon = authority.rfind(':');
    if (colon != std::string::npos && authority.find(']') == std::string::npos) { host = authority.substr(0, colon); port = static_cast<uint16_t>(std::stoi(authority.substr(colon + 1))); }
    auto s = connect(host, port, cfg, server_name, timeout_ms);
    std::string req = method + " " + path + " HTTP/1.1\r\nHost: " + authority + "\r\nUser-Agent: ferrotls-cpp\r\nAccept: */*\r\nConnection: close\r\n";
    for (auto &h : headers) req += h.first + ": " + h.second + "\r\n";
    if (!body.empty() || method == "POST" || method == "PUT") req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    req += "\r\n" + body;
    s.write_all(req);

    Response r;
    std::string line = s.read_line();
    if (line.compare(0, 5, "HTTP/") != 0) throw IoError("not an HTTP response");
    size_t sp = line.find(' ');
    r.status = sp == std::string::npos ? 0 : std::atoi(line.c_str() + sp + 1);
    for (int n = 0;; n++) {
        line = s.read_line();
        if (line.empty()) throw IoError("connection ended inside the headers");
        line = detail_net::trim(line);
        if (line.empty()) break;
        if (n > 200) throw IoError("too many headers");
        size_t c = line.find(':');
        if (c == std::string::npos) throw IoError("bad header line");
        r.headers.emplace_back(detail_net::lower(line.substr(0, c)), detail_net::trim(line.substr(c + 1)));
    }
    auto read_n = [&](size_t n) {
        if (n > max_body || r.body.size() + n > max_body) throw std::length_error("response body too large");
        size_t old = r.body.size();
        r.body.resize(old + n);
        size_t got = 0;
        while (got < n) {
            size_t k = s.read(&r.body[old + got], n - got);
            if (k == 0) throw IoError("body shorter than announced");
            got += k;
        }
    };
    if (detail_net::lower(r.header("transfer-encoding")).find("chunked") != std::string::npos) {
        for (;;) {
            std::string sz = detail_net::trim(s.read_line());
            size_t n = std::stoul(sz, nullptr, 16);
            if (n == 0) break;
            read_n(n);
            s.read_line();   // CRLF after the chunk
        }
        for (;;) { std::string t = detail_net::trim(s.read_line()); if (t.empty()) break; }   // trailers
    } else if (!r.header("content-length").empty()) {
        read_n(std::stoul(r.header("content-length")));
    } else {
        r.body = s.read_all(max_body);
    }
    return r;
}

inline Response https_get(ClientConfig &cfg, const std::string &url, const std::string &server_name = "", int timeout_ms = 30000) {
    return https_request(cfg, "GET", url, {}, "", server_name, timeout_ms);
}

}  // namespace net
}  // namespace ferrotls

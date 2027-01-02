// Plain test executable. Needs FERROTLS_TEST_PKI. STATUS: untested.
import FerroTLS
import Foundation

var failures = 0
func check(_ ok: Bool, _ what: String) { print((ok ? "ok   " : "FAIL ") + what); if !ok { failures += 1 } }

guard let pki = ProcessInfo.processInfo.environment["FERROTLS_TEST_PKI"] else { print("FERROTLS_TEST_PKI not set"); exit(2) }
func rd(_ n: String) -> [UInt8] { [UInt8](FileManager.default.contents(atPath: pki + "/" + n)!) }

func pump(_ a: Session, _ b: Session) throws {
    for _ in 0..<16 {
        var moved = false
        for (src, dst) in [(a, b), (b, a)] {
            let o = try src.takeOutput()
            if !o.isEmpty { try dst.feed(o); try dst.advance(); moved = true }
        }
        if !moved { break }
    }
}

func pair(_ name: String) throws -> (Session, Session) {
    let roots = try Roots(); try roots.addPEM(rd("ca.pem"))
    let cc = try ClientConfig(roots: roots); try cc.setALPN(["h2", "http/1.1"])
    let sc = try ServerConfig(certPEM: rd("cert.pem"), keyPEM: rd("key.pem")); try sc.setALPN(["http/1.1"])
    let c = try Session.client(cc, serverName: name), s = try Session.server(sc)
    try c.advance()
    return (c, s)
}

do {
    check(abiVersion() == 1 && !version().isEmpty, "version")
    let (c, s) = try pair("ferro.test")
    try pump(c, s)
    check(!c.handshaking && !s.handshaking, "handshake completes")
    check(c.protocolName == "TLS 1.3", "TLS 1.3")
    check(c.alpn.map { String(decoding: $0, as: UTF8.self) } == "http/1.1", "ALPN http/1.1")
    try c.write(Array("hello from swift".utf8)); try pump(c, s)
    let r = try s.read()
    check(String(decoding: r.data, as: UTF8.self) == "hello from swift" && r.status == .ok, "data client->server")
    try c.closeNotify(); try pump(c, s)
    check(try s.read().status == .cleanEOF, "clean EOF after close_notify")
    let (c2, s2) = try pair("other.example")
    var refused = false
    do { try pump(c2, s2) } catch let e as FerroError { refused = e.status < 0 }
    check(refused, "wrong server name is refused")
} catch { print("FAIL unexpected error: \(error)"); failures += 1 }

// DTLS (written blind, never compiled): listener -> handshake -> data -> close_notify, for 1.3 and 1.2.
do {
    for (v, want) in [(Int32(13), "DTLS 1.3"), (Int32(12), "DTLS 1.2")] {
        let roots = try Roots(); try roots.addPEM(rd("ca.pem"))
        let cc = try ClientConfig(roots: roots)
        let sc = try ServerConfig(certPEM: rd("cert.pem"), keyPEM: rd("key.pem"))
        var now: UInt64 = 0
        let peer = Array("10.0.0.1:5000".utf8)
        let l = try DtlsListener(sc, nowMs: now)
        let c = try DtlsSession.client(cc, serverName: "ferro.test", version: v, nowMs: now)
        var s: DtlsSession? = nil
        for _ in 0..<40 {
            now += 5
            for d in try c.transmitAll() {
                if let x = s { try x.handleDatagram(d, nowMs: now); continue }
                switch try l.accept(peer: peer, datagram: d, nowMs: now) {
                case .reply(let r): try c.handleDatagram(r, nowMs: now)
                case .session(let x): s = x
                case .drop: break
                }
            }
            if let x = s { for d in try x.transmitAll() { try c.handleDatagram(d, nowMs: now) } }
        }
        guard let srv = s else { check(false, "\(want) listener produced a session"); continue }
        check(!c.handshaking && !srv.handshaking && c.protocolName == want, "\(want) handshake completes")
        try c.write(Array("ping".utf8))
        for d in try c.transmitAll() { try srv.handleDatagram(d, nowMs: now) }
        let r = try srv.read()
        check(String(decoding: r.data, as: UTF8.self) == "ping" && r.status == .ok, "\(want) data client->server")
        try c.closeNotify()
        for d in try c.transmitAll() { try srv.handleDatagram(d, nowMs: now) }
        check(try srv.read().status == .cleanEOF, "\(want) clean EOF after close_notify")
    }
} catch { print("FAIL unexpected DTLS error: \(error)"); failures += 1 }
exit(failures == 0 ? 0 : 1)

// FerroTLS Swift binding over include/ferrotls.h. Sans-IO. STATUS: written, UNTESTED (no Swift toolchain here).
// Certificate verification cannot be disabled through this API. One object, one thread at a time.
import CFerroTLS
import Foundation

public enum ReadStatus: Int32 { case ok = 0, wantInput = 1, cleanEOF = 2 }

public struct FerroError: Error, CustomStringConvertible {
    public let status: Int32
    public let message: String
    public var description: String { "ferrotls: \(message) (status \(status))" }
}

private func lastMessage() -> String {
    var need = 0
    _ = ferrotls_last_error_message(nil, 0, &need)
    if need == 0 { return "" }
    var buf = [UInt8](repeating: 0, count: need)
    _ = ferrotls_last_error_message(&buf, need, &need)
    return String(decoding: buf[0..<need], as: UTF8.self)
}

@discardableResult
private func check(_ st: Int32) throws -> Int32 {
    if st < 0 { throw FerroError(status: st, message: lastMessage()) }
    return st
}

public func abiVersion() -> UInt32 { ferrotls_abi_version() }
public func version() -> String { String(cString: ferrotls_version()) }

@discardableResult
private func withProtos<R>(_ protos: [String], _ body: (UnsafePointer<UnsafePointer<UInt8>?>, UnsafePointer<Int>, Int) throws -> R) rethrows -> R {
    let blobs = protos.map { Array($0.utf8) }
    var lens = blobs.map { $0.count }
    let ptrs = blobs.map { b -> UnsafeMutablePointer<UInt8> in
        let p = UnsafeMutablePointer<UInt8>.allocate(capacity: max(b.count, 1))
        p.initialize(from: b, count: b.count)
        return p
    }
    defer { ptrs.forEach { $0.deallocate() } }
    var cptrs: [UnsafePointer<UInt8>?] = ptrs.map { UnsafePointer($0) }
    return try cptrs.withUnsafeMutableBufferPointer { pb in
        try lens.withUnsafeMutableBufferPointer { lb in
            try body(UnsafePointer(pb.baseAddress!), UnsafePointer(lb.baseAddress!), blobs.count)
        }
    }
}

public final class Roots {
    let h: OpaquePointer
    public init() throws {
        var p: OpaquePointer?
        try check(ferrotls_roots_new(&p))
        h = p!
    }
    @discardableResult public func addPEM(_ pem: [UInt8]) throws -> Int {
        var added = 0, skipped = 0
        try check(ferrotls_roots_add_pem(h, pem, pem.count, &added, &skipped))
        return added
    }
    deinit { ferrotls_roots_free(h) }
}

public final class ClientConfig {
    let h: OpaquePointer
    private let roots: Roots
    public init(roots: Roots) throws {
        var p: OpaquePointer?
        try check(ferrotls_client_config_new(roots.h, &p))
        h = p!
        self.roots = roots
    }
    public func setALPN(_ protos: [String]) throws {
        try withProtos(protos) { p, l, n in try check(ferrotls_client_config_set_alpn(h, p, l, n)) }
    }
    public func tls13Only() throws { try check(ferrotls_client_config_set_tls13_only(h)) }
    deinit { ferrotls_client_config_free(h) }
}

public final class ServerConfig {
    let h: OpaquePointer
    public init(certPEM: [UInt8], keyPEM: [UInt8]) throws {
        var p: OpaquePointer?
        try check(ferrotls_server_config_new(certPEM, certPEM.count, keyPEM, keyPEM.count, &p))
        h = p!
    }
    public func setALPN(_ protos: [String]) throws {
        try withProtos(protos) { p, l, n in try check(ferrotls_server_config_set_alpn(h, p, l, n)) }
    }
    public func tls13Only() throws { try check(ferrotls_server_config_set_tls13_only(h)) }
    public func enableSessionTickets(lifetimeSecs: UInt32 = 0) throws {
        try check(ferrotls_server_config_enable_session_tickets(h, lifetimeSecs))
    }
    deinit { ferrotls_server_config_free(h) }
}

public final class Session {
    let h: OpaquePointer
    private let keepAlive: AnyObject
    private init(_ h: OpaquePointer, _ keep: AnyObject) { self.h = h; keepAlive = keep }

    public static func client(_ cfg: ClientConfig, serverName: String) throws -> Session {
        var p: OpaquePointer?
        try check(ferrotls_client_session_new(cfg.h, serverName, &p))
        return Session(p!, cfg)
    }
    public static func server(_ cfg: ServerConfig) throws -> Session {
        var p: OpaquePointer?
        try check(ferrotls_server_session_new(cfg.h, &p))
        return Session(p!, cfg)
    }
    public func feed(_ d: [UInt8]) throws { try check(ferrotls_session_feed(h, d, d.count)) }
    public func feedEOF() throws { try check(ferrotls_session_feed_eof(h)) }
    @discardableResult public func advance() throws -> Int32 { try check(ferrotls_session_advance(h)) }
    public func takeOutput() throws -> [UInt8] {
        let n = ferrotls_session_output_len(h)
        if n == 0 { return [] }
        var buf = [UInt8](repeating: 0, count: n)
        var w = 0
        try check(ferrotls_session_take_output(h, &buf, n, &w))
        return Array(buf[0..<w])
    }
    public func write(_ d: [UInt8]) throws { try check(ferrotls_session_write(h, d, d.count)) }
    public func read(capacity: Int = 16384) throws -> (data: [UInt8], status: ReadStatus) {
        var buf = [UInt8](repeating: 0, count: capacity)
        var n = 0
        let st = try check(ferrotls_session_read(h, &buf, capacity, &n))
        return (Array(buf[0..<n]), ReadStatus(rawValue: st) ?? .ok)
    }
    public func closeNotify() throws { try check(ferrotls_session_close(h)) }
    public var handshaking: Bool { ferrotls_session_is_handshaking(h) != 0 }
    public var resumed: Bool { ferrotls_session_resumed(h) == 1 }
    public var protocolName: String? { ferrotls_session_protocol(h).map { String(cString: $0) } }
    public var alpn: [UInt8]? {
        var need = 0
        let st = ferrotls_session_alpn(h, nil, 0, &need)
        if st != 0 && st != -9 { return nil }
        if need == 0 { return nil }
        var buf = [UInt8](repeating: 0, count: need)
        if ferrotls_session_alpn(h, &buf, need, &need) < 0 { return nil }
        return buf
    }
    deinit { ferrotls_session_free(h) }
}

// MARK: - DTLS (RFC 6347 / 9147). STATUS: written, never compiled or run (no Swift toolchain where it was written).
// Datagrams, not a byte stream, and no clock inside: every call that can start or run a timer takes nowMs, a monotonic millisecond counter you
// choose. Options (SRTP, connection IDs, pinning, padding) are not exposed here; the C functions take them.
private let statusNone: Int32 = 3
private let statusReply: Int32 = 4
private let statusBufferTooSmall: Int32 = -9

public final class DtlsSession {
    let h: OpaquePointer
    private let keepAlive: AnyObject
    fileprivate init(_ h: OpaquePointer, _ keep: AnyObject) { self.h = h; keepAlive = keep }

    /// `version`: 13, 12, or 0 (offer both in one ClientHello).
    public static func client(_ cfg: ClientConfig, serverName: String, version: Int32, nowMs: UInt64) throws -> DtlsSession {
        var p: OpaquePointer?
        try check(ferrotls_dtls_client_new(cfg.h, serverName, version, nil, nowMs, &p))
        return DtlsSession(p!, cfg)
    }
    public func handleDatagram(_ d: [UInt8], nowMs: UInt64) throws { try check(ferrotls_dtls_handle_datagram(h, d, d.count, nowMs)) }
    /// Call when `pollTimeout`'s deadline has passed: retransmits, or throws status -13 (timeout) after the last retry.
    public func handleTimeout(nowMs: UInt64) throws { try check(ferrotls_dtls_handle_timeout(h, nowMs)) }
    /// The next datagram to send, or nil when none is pending.
    public func pollTransmit() throws -> [UInt8]? {
        var cap = 2048
        while true {
            var buf = [UInt8](repeating: 0, count: cap)
            var w = 0
            let st = ferrotls_dtls_poll_transmit(h, &buf, cap, &w)
            if st == statusNone { return nil }
            if st == statusBufferTooSmall { cap = w; continue }
            try check(st)
            return Array(buf[0..<w])
        }
    }
    public func transmitAll() throws -> [[UInt8]] {
        var out: [[UInt8]] = []
        while let d = try pollTransmit() { out.append(d) }
        return out
    }
    /// The deadline for `handleTimeout` (same unit as nowMs), or nil when no timer runs.
    public func pollTimeout(nowMs: UInt64) throws -> UInt64? {
        var dl: UInt64 = 0
        let st = try check(ferrotls_dtls_poll_timeout(h, nowMs, &dl))
        return st == statusNone ? nil : dl
    }
    public func write(_ d: [UInt8]) throws { try check(ferrotls_dtls_write(h, d, d.count)) }
    /// The next received datagram and a status (`.ok`, `.wantInput` or `.cleanEOF`).
    public func read() throws -> (data: [UInt8], status: ReadStatus) {
        var cap = 2048
        while true {
            var buf = [UInt8](repeating: 0, count: cap)
            var n = 0
            let st = ferrotls_dtls_read(h, &buf, cap, &n)
            if st == statusBufferTooSmall { cap = n; continue }
            try check(st)
            return (Array(buf[0..<n]), ReadStatus(rawValue: st) ?? .ok)
        }
    }
    public func closeNotify() throws { try check(ferrotls_dtls_close(h)) }
    public var handshaking: Bool { ferrotls_dtls_is_handshaking(h) != 0 }
    public var protocolName: String? { ferrotls_dtls_protocol(h).map { String(cString: $0) } }
    deinit { ferrotls_dtls_free(h) }
}

public enum DtlsAccepted {
    /// A new session that consumed the datagram: route this peer to it.
    case session(DtlsSession)
    /// Send these bytes back to the peer; no session yet.
    case reply([UInt8])
    /// Not a usable hello.
    case drop
}

/// A DTLS server: answers each peer's first hello statelessly (cookie) and creates a session only for a hello with a valid cookie.
public final class DtlsListener {
    let h: OpaquePointer
    private let cfg: ServerConfig
    public init(_ cfg: ServerConfig, nowMs: UInt64) throws {
        var p: OpaquePointer?
        try check(ferrotls_dtls_listener_new(cfg.h, nil, nowMs, &p))
        h = p!
        self.cfg = cfg
    }
    /// `peer` is an opaque sender id (e.g. the address bytes); the cookie is bound to it.
    public func accept(peer: [UInt8], datagram: [UInt8], nowMs: UInt64) throws -> DtlsAccepted {
        var cap = 2048
        while true {
            var reply = [UInt8](repeating: 0, count: cap)
            var rl = 0
            var out: OpaquePointer?
            let st = ferrotls_dtls_listener_accept(h, peer, peer.count, datagram, datagram.count, nowMs, &reply, cap, &rl, &out)
            if st == statusBufferTooSmall { cap = rl; continue }
            try check(st)
            if st == statusReply { return .reply(Array(reply[0..<rl])) }
            if st == statusNone { return .drop }
            return .session(DtlsSession(out!, cfg))
        }
    }
    deinit { ferrotls_dtls_listener_free(h) }
}

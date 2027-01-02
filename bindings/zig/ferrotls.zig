//! FerroTLS Zig binding (@cImport of include/ferrotls.h). Sans-IO.
//! STATUS: written without a toolchain; its first real run (Zig 0.17.1) found @cImport gone, so the C functions are declared by hand below. See docs/bindings.md.
//! Certificate verification cannot be disabled through this API. One object, one thread at a time.
const std = @import("std");
// The C functions, declared by hand: Zig 0.16+ removed @cImport (translate-c moved into build.zig), so this file does not depend on it.
// Keep in step with include/ferrotls.h (scripts/check_header.sh checks the header, not this block).
pub const c = struct {
    pub const roots_t = opaque {};
    pub const client_config_t = opaque {};
    pub const server_config_t = opaque {};
    pub const session_t = opaque {};
    pub const dtls_t = opaque {};
    pub const dtls_listener_t = opaque {};
    pub extern fn ferrotls_abi_version() u32;
    pub extern fn ferrotls_client_config_free(c: ?*client_config_t) void;
    pub extern fn ferrotls_client_config_new(roots: ?*roots_t, out: *?*client_config_t) c_int;
    pub extern fn ferrotls_client_config_set_alpn(c: ?*client_config_t, protos: [*]const ?[*]const u8, lens: [*]const usize, n: usize) c_int;
    pub extern fn ferrotls_client_config_set_tls13_only(c: ?*client_config_t) c_int;
    pub extern fn ferrotls_client_session_new(cfg: ?*client_config_t, name: [*:0]const u8, out: *?*session_t) c_int;
    pub extern fn ferrotls_dtls_client_new(cfg: ?*client_config_t, name: [*:0]const u8, version: c_int, options: ?*const anyopaque, now_ms: u64, out: *?*dtls_t) c_int;
    pub extern fn ferrotls_dtls_close(s: ?*dtls_t) c_int;
    pub extern fn ferrotls_dtls_free(s: ?*dtls_t) void;
    pub extern fn ferrotls_dtls_handle_datagram(s: ?*dtls_t, d: [*]const u8, n: usize, now_ms: u64) c_int;
    pub extern fn ferrotls_dtls_handle_timeout(s: ?*dtls_t, now_ms: u64) c_int;
    pub extern fn ferrotls_dtls_is_handshaking(s: ?*dtls_t) c_int;
    pub extern fn ferrotls_dtls_listener_accept(l: ?*dtls_listener_t, peer: [*]const u8, pl: usize, d: [*]const u8, n: usize, now_ms: u64, reply: [*]u8, rcap: usize, rlen: *usize, out: *?*dtls_t) c_int;
    pub extern fn ferrotls_dtls_listener_free(l: ?*dtls_listener_t) void;
    pub extern fn ferrotls_dtls_listener_new(cfg: ?*server_config_t, options: ?*const anyopaque, now_ms: u64, out: *?*dtls_listener_t) c_int;
    pub extern fn ferrotls_dtls_poll_timeout(s: ?*dtls_t, now_ms: u64, deadline: *u64) c_int;
    pub extern fn ferrotls_dtls_poll_transmit(s: ?*dtls_t, buf: [*]u8, cap: usize, written: *usize) c_int;
    pub extern fn ferrotls_dtls_protocol(s: ?*dtls_t) ?[*:0]const u8;
    pub extern fn ferrotls_dtls_read(s: ?*dtls_t, buf: [*]u8, cap: usize, n: *usize) c_int;
    pub extern fn ferrotls_dtls_write(s: ?*dtls_t, d: [*]const u8, n: usize) c_int;
    pub extern fn ferrotls_last_error_message(buf: ?[*]u8, cap: usize, needed: *usize) c_int;
    pub extern fn ferrotls_roots_add_pem(r: ?*roots_t, pem: [*]const u8, len: usize, added: *usize, skipped: *usize) c_int;
    pub extern fn ferrotls_roots_free(r: ?*roots_t) void;
    pub extern fn ferrotls_roots_new(out: *?*roots_t) c_int;
    pub extern fn ferrotls_server_config_enable_session_tickets(c: ?*server_config_t, lifetime_secs: u32) c_int;
    pub extern fn ferrotls_server_config_free(c: ?*server_config_t) void;
    pub extern fn ferrotls_server_config_new(cert: [*]const u8, cl: usize, key: [*]const u8, kl: usize, out: *?*server_config_t) c_int;
    pub extern fn ferrotls_server_config_set_alpn(c: ?*server_config_t, protos: [*]const ?[*]const u8, lens: [*]const usize, n: usize) c_int;
    pub extern fn ferrotls_server_session_new(cfg: ?*server_config_t, out: *?*session_t) c_int;
    pub extern fn ferrotls_session_advance(s: ?*session_t) c_int;
    pub extern fn ferrotls_session_close(s: ?*session_t) c_int;
    pub extern fn ferrotls_session_feed(s: ?*session_t, d: [*]const u8, n: usize) c_int;
    pub extern fn ferrotls_session_free(s: ?*session_t) void;
    pub extern fn ferrotls_session_is_handshaking(s: ?*session_t) c_int;
    pub extern fn ferrotls_session_output_len(s: ?*session_t) usize;
    pub extern fn ferrotls_session_protocol(s: ?*session_t) ?[*:0]const u8;
    pub extern fn ferrotls_session_read(s: ?*session_t, buf: [*]u8, cap: usize, n: *usize) c_int;
    pub extern fn ferrotls_session_take_output(s: ?*session_t, buf: [*]u8, cap: usize, written: *usize) c_int;
    pub extern fn ferrotls_session_write(s: ?*session_t, d: [*]const u8, n: usize) c_int;
    pub extern fn ferrotls_version() [*:0]const u8;
};

pub const Error = error{ Argument, State, Config, Certificate, PeerMisbehaved, PeerIncompatible, AlertReceived, Io, BufferTooSmall, EchRejected, Panic, Other, OutOfMemory };

fn check(st: c_int) Error!c_int {
    if (st >= 0) return st;
    return switch (st) {
        -1 => Error.Argument,
        -2 => Error.State,
        -3 => Error.Config,
        -4 => Error.Certificate,
        -5 => Error.PeerMisbehaved,
        -6 => Error.PeerIncompatible,
        -7 => Error.AlertReceived,
        -8 => Error.Io,
        -9 => Error.BufferTooSmall,
        -10 => Error.EchRejected,
        -11 => Error.Panic,
        else => Error.Other,
    };
}

/// Last error text on this thread (owned by caller).
pub fn lastError(a: std.mem.Allocator) ![]u8 {
    var need: usize = 0;
    _ = c.ferrotls_last_error_message(null, 0, &need);
    const buf = try a.alloc(u8, need);
    _ = c.ferrotls_last_error_message(buf.ptr, need, &need);
    return buf;
}

pub fn abiVersion() u32 {
    return c.ferrotls_abi_version();
}
pub fn version() []const u8 {
    return std.mem.span(c.ferrotls_version());
}

pub const Roots = struct {
    h: ?*c.roots_t,
    pub fn init() Error!Roots {
        var h: ?*c.roots_t = null;
        _ = try check(c.ferrotls_roots_new(&h));
        return .{ .h = h };
    }
    pub fn addPem(self: Roots, pem: []const u8) Error!usize {
        var added: usize = 0;
        var skipped: usize = 0;
        _ = try check(c.ferrotls_roots_add_pem(self.h, pem.ptr, pem.len, &added, &skipped));
        return added;
    }
    pub fn deinit(self: *Roots) void {
        c.ferrotls_roots_free(self.h);
        self.h = null;
    }
};

fn alpnCall(cfg: anytype, f: anytype, protos: []const []const u8, a: std.mem.Allocator) Error!void {
    const ptrs = try a.alloc(?[*]const u8, protos.len);
    defer a.free(ptrs);
    const lens = try a.alloc(usize, protos.len);
    defer a.free(lens);
    for (protos, 0..) |p, i| {
        ptrs[i] = p.ptr;
        lens[i] = p.len;
    }
    _ = try check(f(cfg, ptrs.ptr, lens.ptr, protos.len));
}

pub const ClientConfig = struct {
    h: ?*c.client_config_t,
    pub fn init(roots: Roots) Error!ClientConfig {
        var h: ?*c.client_config_t = null;
        _ = try check(c.ferrotls_client_config_new(roots.h, &h));
        return .{ .h = h };
    }
    pub fn setAlpn(self: ClientConfig, a: std.mem.Allocator, protos: []const []const u8) Error!void {
        try alpnCall(self.h, c.ferrotls_client_config_set_alpn, protos, a);
    }
    pub fn tls13Only(self: ClientConfig) Error!void {
        _ = try check(c.ferrotls_client_config_set_tls13_only(self.h));
    }
    pub fn deinit(self: *ClientConfig) void {
        c.ferrotls_client_config_free(self.h);
        self.h = null;
    }
};

pub const ServerConfig = struct {
    h: ?*c.server_config_t,
    pub fn init(cert_pem: []const u8, key_pem: []const u8) Error!ServerConfig {
        var h: ?*c.server_config_t = null;
        _ = try check(c.ferrotls_server_config_new(cert_pem.ptr, cert_pem.len, key_pem.ptr, key_pem.len, &h));
        return .{ .h = h };
    }
    pub fn setAlpn(self: ServerConfig, a: std.mem.Allocator, protos: []const []const u8) Error!void {
        try alpnCall(self.h, c.ferrotls_server_config_set_alpn, protos, a);
    }
    pub fn enableSessionTickets(self: ServerConfig, lifetime_secs: u32) Error!void {
        _ = try check(c.ferrotls_server_config_enable_session_tickets(self.h, lifetime_secs));
    }
    pub fn deinit(self: *ServerConfig) void {
        c.ferrotls_server_config_free(self.h);
        self.h = null;
    }
};

pub const ReadStatus = enum(c_int) { ok = 0, want_input = 1, clean_eof = 2 };

pub const Session = struct {
    h: ?*c.session_t,
    pub fn client(cfg: ClientConfig, server_name: [:0]const u8) Error!Session {
        var h: ?*c.session_t = null;
        _ = try check(c.ferrotls_client_session_new(cfg.h, server_name.ptr, &h));
        return .{ .h = h };
    }
    pub fn server(cfg: ServerConfig) Error!Session {
        var h: ?*c.session_t = null;
        _ = try check(c.ferrotls_server_session_new(cfg.h, &h));
        return .{ .h = h };
    }
    pub fn feed(self: Session, d: []const u8) Error!void {
        _ = try check(c.ferrotls_session_feed(self.h, d.ptr, d.len));
    }
    pub fn advance(self: Session) Error!void {
        _ = try check(c.ferrotls_session_advance(self.h));
    }
    pub fn takeOutput(self: Session, a: std.mem.Allocator) Error![]u8 {
        const n = c.ferrotls_session_output_len(self.h);
        const buf = try a.alloc(u8, n);
        var w: usize = 0;
        if (n > 0) _ = try check(c.ferrotls_session_take_output(self.h, buf.ptr, n, &w));
        return buf[0..w];
    }
    pub fn write(self: Session, d: []const u8) Error!void {
        _ = try check(c.ferrotls_session_write(self.h, d.ptr, d.len));
    }
    /// Reads decrypted data into `buf`; returns bytes read and the status.
    pub fn read(self: Session, buf: []u8) Error!struct { n: usize, status: ReadStatus } {
        var n: usize = 0;
        const st = try check(c.ferrotls_session_read(self.h, buf.ptr, buf.len, &n));
        return .{ .n = n, .status = @enumFromInt(st) };
    }
    pub fn closeNotify(self: Session) Error!void {
        _ = try check(c.ferrotls_session_close(self.h));
    }
    pub fn handshaking(self: Session) bool {
        return c.ferrotls_session_is_handshaking(self.h) != 0;
    }
    pub fn protocol(self: Session) ?[]const u8 {
        const p = c.ferrotls_session_protocol(self.h);
        return if (p == null) null else std.mem.span(p);
    }
    pub fn deinit(self: *Session) void {
        c.ferrotls_session_free(self.h);
        self.h = null;
    }
};

// ---------------------------------------------------------------------------------------------------------------------------------
// DTLS (RFC 6347 / 9147). STATUS: written, never compiled or run (no Zig toolchain where it was written).
// Datagrams, not a byte stream, and no clock inside: every call that can start or run a timer takes now_ms, a monotonic millisecond counter you
// choose. Options (SRTP, connection IDs, pinning, padding) are not exposed here; the C functions take them.
const NONE: c_int = 3;
const REPLY: c_int = 4;
const ERR_BUFFER_TOO_SMALL: c_int = -9;

pub const DtlsSession = struct {
    h: ?*c.dtls_t,

    /// `version`: 13, 12, or 0 (offer both in one ClientHello).
    pub fn client(cfg: ClientConfig, server_name: [:0]const u8, version_: c_int, now_ms: u64) Error!DtlsSession {
        var h: ?*c.dtls_t = null;
        _ = try check(c.ferrotls_dtls_client_new(cfg.h, server_name.ptr, version_, null, now_ms, &h));
        return .{ .h = h };
    }
    pub fn handleDatagram(self: DtlsSession, d: []const u8, now_ms: u64) Error!void {
        _ = try check(c.ferrotls_dtls_handle_datagram(self.h, d.ptr, d.len, now_ms));
    }
    /// Call when `pollTimeout`'s deadline has passed: retransmits, or fails (status -13) after the last retry.
    pub fn handleTimeout(self: DtlsSession, now_ms: u64) Error!void {
        _ = try check(c.ferrotls_dtls_handle_timeout(self.h, now_ms));
    }
    /// The next datagram to send (caller frees with `a`), or null when none is pending.
    pub fn pollTransmit(self: DtlsSession, a: std.mem.Allocator) Error!?[]u8 {
        var cap: usize = 2048;
        while (true) {
            const buf = try a.alloc(u8, cap);
            var w: usize = 0;
            const st = c.ferrotls_dtls_poll_transmit(self.h, buf.ptr, cap, &w);
            if (st == NONE) {
                a.free(buf);
                return null;
            }
            if (st == ERR_BUFFER_TOO_SMALL) {
                a.free(buf);
                cap = w;
                continue;
            }
            _ = check(st) catch |e| {
                a.free(buf);
                return e;
            };
            return try a.realloc(buf, w); // exact size, so the caller's a.free(d) matches the allocation
        }
    }
    /// The deadline for `handleTimeout` (same unit as `now_ms`), or null when no timer runs.
    pub fn pollTimeout(self: DtlsSession, now_ms: u64) Error!?u64 {
        var dl: u64 = 0;
        const st = try check(c.ferrotls_dtls_poll_timeout(self.h, now_ms, &dl));
        return if (st == NONE) null else dl;
    }
    pub fn write(self: DtlsSession, d: []const u8) Error!void {
        _ = try check(c.ferrotls_dtls_write(self.h, d.ptr, d.len));
    }
    /// Reads the next received datagram into `buf`; returns bytes read and the status (`ReadStatus`).
    pub fn read(self: DtlsSession, buf: []u8) Error!struct { n: usize, status: ReadStatus } {
        var n: usize = 0;
        const st = try check(c.ferrotls_dtls_read(self.h, buf.ptr, buf.len, &n));
        return .{ .n = n, .status = @enumFromInt(st) };
    }
    pub fn closeNotify(self: DtlsSession) Error!void {
        _ = try check(c.ferrotls_dtls_close(self.h));
    }
    pub fn handshaking(self: DtlsSession) bool {
        return c.ferrotls_dtls_is_handshaking(self.h) != 0;
    }
    pub fn protocol(self: DtlsSession) ?[]const u8 {
        const p = c.ferrotls_dtls_protocol(self.h);
        return if (p == null) null else std.mem.span(p);
    }
    pub fn deinit(self: *DtlsSession) void {
        c.ferrotls_dtls_free(self.h);
        self.h = null;
    }
};

pub const DtlsAccepted = union(enum) {
    /// A new session that consumed the datagram: route this peer to it.
    session: DtlsSession,
    /// Send these bytes back to the peer (caller frees); no session yet.
    reply: []u8,
    /// Not a usable hello.
    drop,
};

/// A DTLS server: answers each peer's first hello statelessly (cookie) and creates a session only for a hello with a valid cookie.
pub const DtlsListener = struct {
    h: ?*c.dtls_listener_t,
    pub fn init(cfg: ServerConfig, now_ms: u64) Error!DtlsListener {
        var h: ?*c.dtls_listener_t = null;
        _ = try check(c.ferrotls_dtls_listener_new(cfg.h, null, now_ms, &h));
        return .{ .h = h };
    }
    /// `peer` is an opaque sender id (e.g. the address bytes); the cookie is bound to it.
    pub fn accept(self: DtlsListener, a: std.mem.Allocator, peer: []const u8, datagram: []const u8, now_ms: u64) Error!DtlsAccepted {
        var cap: usize = 2048;
        while (true) {
            const buf = try a.alloc(u8, cap);
            var rl: usize = 0;
            var out: ?*c.dtls_t = null;
            const st = c.ferrotls_dtls_listener_accept(self.h, peer.ptr, peer.len, datagram.ptr, datagram.len, now_ms, buf.ptr, cap, &rl, &out);
            if (st == ERR_BUFFER_TOO_SMALL) {
                a.free(buf);
                cap = rl;
                continue;
            }
            _ = check(st) catch |e| {
                a.free(buf);
                return e;
            };
            if (st == REPLY) return .{ .reply = try a.realloc(buf, rl) };
            a.free(buf);
            if (st == NONE) return .drop;
            return .{ .session = .{ .h = out } };
        }
    }
    pub fn deinit(self: *DtlsListener) void {
        c.ferrotls_dtls_listener_free(self.h);
        self.h = null;
    }
};

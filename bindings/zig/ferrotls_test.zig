//! Run: scripts/test_zig_binding.sh  (needs FERROTLS_TEST_PKI). STATUS: untested.
const std = @import("std");
const ft = @import("ferrotls.zig");

// libc for the environment and files: std's env/file APIs changed again in Zig 0.16/0.17 (linked with -lc by scripts/test_zig_binding.sh).
extern "c" fn getenv(name: [*:0]const u8) ?[*:0]const u8;
extern "c" fn fopen(path: [*:0]const u8, mode: [*:0]const u8) ?*anyopaque;
extern "c" fn fseek(f: *anyopaque, off: c_long, whence: c_int) c_int;
extern "c" fn ftell(f: *anyopaque) c_long;
extern "c" fn fread(buf: [*]u8, size: usize, n: usize, f: *anyopaque) usize;
extern "c" fn fclose(f: *anyopaque) c_int;

fn pkiDir() ?[]const u8 {
    const p = getenv("FERROTLS_TEST_PKI") orelse return null;
    return std.mem.span(p);
}

fn readPki(a: std.mem.Allocator, dir: []const u8, name: []const u8) ![]u8 {
    var path: [1024]u8 = undefined;
    if (dir.len + 1 + name.len + 1 > path.len) return error.NameTooLong;
    @memcpy(path[0..dir.len], dir);
    path[dir.len] = '/';
    @memcpy(path[dir.len + 1 ..][0..name.len], name);
    path[dir.len + 1 + name.len] = 0;
    const f = fopen(@ptrCast(&path), "rb") orelse return error.FileNotFound;
    defer _ = fclose(f);
    _ = fseek(f, 0, 2);
    const n: usize = @intCast(ftell(f));
    _ = fseek(f, 0, 0);
    const buf = try a.alloc(u8, n);
    errdefer a.free(buf);
    if (fread(buf.ptr, 1, n, f) != n) return error.ReadFailed;
    return buf;
}

fn pump(a: std.mem.Allocator, x: ft.Session, y: ft.Session) !void {
    var i: usize = 0;
    while (i < 16) : (i += 1) {
        var moved = false;
        const o1 = try x.takeOutput(a);
        defer a.free(o1);
        if (o1.len > 0) {
            try y.feed(o1);
            try y.advance();
            moved = true;
        }
        const o2 = try y.takeOutput(a);
        defer a.free(o2);
        if (o2.len > 0) {
            try x.feed(o2);
            try x.advance();
            moved = true;
        }
        if (!moved) break;
    }
}

test "version" {
    try std.testing.expectEqual(@as(u32, 1), ft.abiVersion());
    try std.testing.expect(ft.version().len > 0);
}

test "handshake, data, close" {
    const a = std.testing.allocator;
    const dir = pkiDir() orelse return error.SkipZigTest;
    const ca = try readPki(a, dir, "ca.pem");
    defer a.free(ca);
    const cert = try readPki(a, dir, "cert.pem");
    defer a.free(cert);
    const key = try readPki(a, dir, "key.pem");
    defer a.free(key);

    var roots = try ft.Roots.init();
    defer roots.deinit();
    try std.testing.expectEqual(@as(usize, 1), try roots.addPem(ca));
    var cc = try ft.ClientConfig.init(roots);
    defer cc.deinit();
    try cc.setAlpn(a, &.{ "h2", "http/1.1" });
    var sc = try ft.ServerConfig.init(cert, key);
    defer sc.deinit();
    try sc.setAlpn(a, &.{"http/1.1"});

    var c = try ft.Session.client(cc, "ferro.test");
    defer c.deinit();
    var s = try ft.Session.server(sc);
    defer s.deinit();
    try c.advance();
    try pump(a, c, s);
    try std.testing.expect(!c.handshaking() and !s.handshaking());
    try std.testing.expectEqualStrings("TLS 1.3", c.protocol().?);

    try c.write("hello from zig");
    try pump(a, c, s);
    var buf: [64]u8 = undefined;
    const r = try s.read(&buf);
    try std.testing.expectEqualStrings("hello from zig", buf[0..r.n]);
    try c.closeNotify();
    try pump(a, c, s);
    const r2 = try s.read(&buf);
    try std.testing.expectEqual(ft.ReadStatus.clean_eof, r2.status);
}

test "wrong server name is refused" {
    const a = std.testing.allocator;
    const dir = pkiDir() orelse return error.SkipZigTest;
    const ca = try readPki(a, dir, "ca.pem");
    defer a.free(ca);
    const cert = try readPki(a, dir, "cert.pem");
    defer a.free(cert);
    const key = try readPki(a, dir, "key.pem");
    defer a.free(key);
    var roots = try ft.Roots.init();
    defer roots.deinit();
    _ = try roots.addPem(ca);
    var cc = try ft.ClientConfig.init(roots);
    defer cc.deinit();
    var sc = try ft.ServerConfig.init(cert, key);
    defer sc.deinit();
    var c = try ft.Session.client(cc, "other.example");
    defer c.deinit();
    var s = try ft.Session.server(sc);
    defer s.deinit();
    try c.advance();
    try std.testing.expect(std.meta.isError(pump(a, c, s)));
}

fn dtlsRoundtrip(version_: c_int, want: []const u8) !void {
    const a = std.testing.allocator;
    const dir = pkiDir() orelse return error.SkipZigTest;
    const ca = try readPki(a, dir, "ca.pem");
    defer a.free(ca);
    const cert = try readPki(a, dir, "cert.pem");
    defer a.free(cert);
    const key = try readPki(a, dir, "key.pem");
    defer a.free(key);
    var roots = try ft.Roots.init();
    defer roots.deinit();
    _ = try roots.addPem(ca);
    var cc = try ft.ClientConfig.init(roots);
    defer cc.deinit();
    var sc = try ft.ServerConfig.init(cert, key);
    defer sc.deinit();

    var now: u64 = 0;
    const peer = "10.0.0.1:5000";
    var l = try ft.DtlsListener.init(sc, now);
    defer l.deinit();
    var c = try ft.DtlsSession.client(cc, "ferro.test", version_, now);
    defer c.deinit();
    var s: ?ft.DtlsSession = null;
    defer if (s) |*x| x.deinit();

    var i: usize = 0;
    while (i < 40) : (i += 1) {
        now += 5;
        while (try c.pollTransmit(a)) |d| {
            defer a.free(d);
            if (s) |x| {
                try x.handleDatagram(d, now);
            } else switch (try l.accept(a, peer, d, now)) {
                .reply => |r| {
                    defer a.free(r);
                    try c.handleDatagram(r, now);
                },
                .session => |x| s = x,
                .drop => {},
            }
        }
        if (s) |x| {
            while (try x.pollTransmit(a)) |d| {
                defer a.free(d);
                try c.handleDatagram(d, now);
            }
        }
    }
    const srv = s.?;
    try std.testing.expect(!c.handshaking() and !srv.handshaking());
    try std.testing.expectEqualStrings(want, c.protocol().?);

    try c.write("ping");
    while (try c.pollTransmit(a)) |d| {
        defer a.free(d);
        try srv.handleDatagram(d, now);
    }
    var buf: [64]u8 = undefined;
    const r = try srv.read(&buf);
    try std.testing.expectEqualStrings("ping", buf[0..r.n]);
    try c.closeNotify();
    while (try c.pollTransmit(a)) |d| {
        defer a.free(d);
        try srv.handleDatagram(d, now);
    }
    const r2 = try srv.read(&buf);
    try std.testing.expectEqual(ft.ReadStatus.clean_eof, r2.status);
}

test "DTLS 1.3: listener, handshake, data, close" {
    try dtlsRoundtrip(13, "DTLS 1.3");
}

test "DTLS 1.2: listener, handshake, data, close" {
    try dtlsRoundtrip(12, "DTLS 1.2");
}

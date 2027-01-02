// FerroTLS C# binding (P/Invoke over include/ferrotls.h). Sans-IO.
// STATUS: written, UNTESTED (no .NET toolchain where it was written). See docs/bindings.md.
// Certificate verification cannot be disabled through this API. One object, one thread at a time.
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace FerroTls;

public sealed class FerroException : Exception
{
    public int Status { get; }
    public FerroException(int status, string message) : base($"ferrotls: {message} (status {status})") { Status = status; }
}

internal static class N
{
    const string L = "ferrotls";
    [DllImport(L)] public static extern uint ferrotls_abi_version();
    [DllImport(L)] public static extern IntPtr ferrotls_version();
    [DllImport(L)] public static extern int ferrotls_last_error_message(byte[]? buf, nuint cap, out nuint needed);
    [DllImport(L)] public static extern int ferrotls_roots_new(out IntPtr r);
    [DllImport(L)] public static extern int ferrotls_roots_add_pem(IntPtr r, byte[] pem, nuint len, out nuint added, out nuint skipped);
    [DllImport(L)] public static extern int ferrotls_roots_from_system(out IntPtr r);
    [DllImport(L)] public static extern void ferrotls_roots_free(IntPtr r);
    [DllImport(L)] public static extern int ferrotls_client_config_new(IntPtr roots, out IntPtr c);
    [DllImport(L)] public static extern int ferrotls_client_config_set_alpn(IntPtr c, IntPtr[] protos, nuint[] lens, nuint n);
    [DllImport(L)] public static extern int ferrotls_client_config_set_tls13_only(IntPtr c);
    [DllImport(L)] public static extern void ferrotls_client_config_free(IntPtr c);
    [DllImport(L)] public static extern int ferrotls_server_config_new(byte[] cert, nuint cl, byte[] key, nuint kl, out IntPtr c);
    [DllImport(L)] public static extern int ferrotls_server_config_set_alpn(IntPtr c, IntPtr[] protos, nuint[] lens, nuint n);
    [DllImport(L)] public static extern int ferrotls_server_config_set_tls13_only(IntPtr c);
    [DllImport(L)] public static extern int ferrotls_server_config_enable_session_tickets(IntPtr c, uint lifetime);
    [DllImport(L)] public static extern void ferrotls_server_config_free(IntPtr c);
    [DllImport(L)] public static extern int ferrotls_client_session_new(IntPtr cfg, byte[] name, out IntPtr s);
    [DllImport(L)] public static extern int ferrotls_server_session_new(IntPtr cfg, out IntPtr s);
    [DllImport(L)] public static extern void ferrotls_session_free(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_session_feed(IntPtr s, byte[] d, nuint n);
    [DllImport(L)] public static extern int ferrotls_session_feed_eof(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_session_advance(IntPtr s);
    [DllImport(L)] public static extern nuint ferrotls_session_output_len(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_session_take_output(IntPtr s, byte[] buf, nuint cap, out nuint written);
    [DllImport(L)] public static extern int ferrotls_session_read(IntPtr s, byte[] buf, nuint cap, out nuint n);
    [DllImport(L)] public static extern int ferrotls_session_write(IntPtr s, byte[] d, nuint n);
    [DllImport(L)] public static extern int ferrotls_session_close(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_session_is_handshaking(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_session_alpn(IntPtr s, byte[]? buf, nuint cap, out nuint needed);
    [DllImport(L)] public static extern IntPtr ferrotls_session_protocol(IntPtr s);
    [DllImport(L)] public static extern nuint ferrotls_session_peer_certificate_count(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_session_resumed(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_dtls_client_new(IntPtr cfg, byte[] name, int version, IntPtr options, ulong nowMs, out IntPtr s);
    [DllImport(L)] public static extern void ferrotls_dtls_free(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_dtls_handle_datagram(IntPtr s, byte[] d, nuint n, ulong nowMs);
    [DllImport(L)] public static extern int ferrotls_dtls_handle_timeout(IntPtr s, ulong nowMs);
    [DllImport(L)] public static extern int ferrotls_dtls_poll_transmit(IntPtr s, byte[] buf, nuint cap, out nuint written);
    [DllImport(L)] public static extern int ferrotls_dtls_poll_timeout(IntPtr s, ulong nowMs, out ulong deadline);
    [DllImport(L)] public static extern int ferrotls_dtls_write(IntPtr s, byte[] d, nuint n);
    [DllImport(L)] public static extern int ferrotls_dtls_read(IntPtr s, byte[] buf, nuint cap, out nuint n);
    [DllImport(L)] public static extern int ferrotls_dtls_close(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_dtls_is_handshaking(IntPtr s);
    [DllImport(L)] public static extern IntPtr ferrotls_dtls_protocol(IntPtr s);
    [DllImport(L)] public static extern int ferrotls_dtls_listener_new(IntPtr cfg, IntPtr options, ulong nowMs, out IntPtr l);
    [DllImport(L)] public static extern void ferrotls_dtls_listener_free(IntPtr l);
    [DllImport(L)] public static extern int ferrotls_dtls_listener_accept(IntPtr l, byte[] peer, nuint peerLen, byte[] datagram, nuint len, ulong nowMs,
                                                                         byte[] reply, nuint replyCap, out nuint replyLen, out IntPtr session);
}

internal static class U
{
    public static int Check(int st)
    {
        if (st >= 0) return st;
        N.ferrotls_last_error_message(null, 0, out var need);
        string msg = "";
        if (need != 0)
        {
            var b = new byte[(int)need];
            N.ferrotls_last_error_message(b, need, out need);
            msg = Encoding.UTF8.GetString(b, 0, (int)need);
        }
        throw new FerroException(st, msg);
    }

    public static void Alpn(IntPtr cfg, string[] protos, Func<IntPtr, IntPtr[], nuint[], nuint, int> f)
    {
        var ptrs = new IntPtr[protos.Length];
        var lens = new nuint[protos.Length];
        try
        {
            for (int i = 0; i < protos.Length; i++)
            {
                var b = Encoding.ASCII.GetBytes(protos[i]);
                ptrs[i] = Marshal.AllocHGlobal(Math.Max(b.Length, 1));
                Marshal.Copy(b, 0, ptrs[i], b.Length);
                lens[i] = (nuint)b.Length;
            }
            Check(f(cfg, ptrs, lens, (nuint)protos.Length));
        }
        finally { foreach (var p in ptrs) if (p != IntPtr.Zero) Marshal.FreeHGlobal(p); }
    }

    public static byte[] Z(string s) => Encoding.UTF8.GetBytes(s + "\0");
}

public static class Library
{
    public static uint AbiVersion => N.ferrotls_abi_version();
    public static string Version => Marshal.PtrToStringAnsi(N.ferrotls_version()) ?? "";
}

public sealed class Roots : IDisposable
{
    internal IntPtr H;
    public Roots() { U.Check(N.ferrotls_roots_new(out H)); }
    public static Roots FromSystem() { var r = new Roots(false); U.Check(N.ferrotls_roots_from_system(out r.H)); return r; }
    Roots(bool _) { }
    public int AddPem(byte[] pem) { U.Check(N.ferrotls_roots_add_pem(H, pem, (nuint)pem.Length, out var a, out _)); return (int)a; }
    public void Dispose() { if (H != IntPtr.Zero) { N.ferrotls_roots_free(H); H = IntPtr.Zero; } GC.SuppressFinalize(this); }
    ~Roots() => Dispose();
}

public sealed class ClientConfig : IDisposable
{
    internal IntPtr H;
    public ClientConfig(Roots roots) { U.Check(N.ferrotls_client_config_new(roots.H, out H)); }
    public void SetAlpn(params string[] protos) => U.Alpn(H, protos, N.ferrotls_client_config_set_alpn);
    public void Tls13Only() => U.Check(N.ferrotls_client_config_set_tls13_only(H));
    public void Dispose() { if (H != IntPtr.Zero) { N.ferrotls_client_config_free(H); H = IntPtr.Zero; } GC.SuppressFinalize(this); }
    ~ClientConfig() => Dispose();
}

public sealed class ServerConfig : IDisposable
{
    internal IntPtr H;
    public ServerConfig(byte[] certPem, byte[] keyPem) { U.Check(N.ferrotls_server_config_new(certPem, (nuint)certPem.Length, keyPem, (nuint)keyPem.Length, out H)); }
    public void SetAlpn(params string[] protos) => U.Alpn(H, protos, N.ferrotls_server_config_set_alpn);
    public void Tls13Only() => U.Check(N.ferrotls_server_config_set_tls13_only(H));
    public void EnableSessionTickets(uint lifetimeSecs = 0) => U.Check(N.ferrotls_server_config_enable_session_tickets(H, lifetimeSecs));
    public void Dispose() { if (H != IntPtr.Zero) { N.ferrotls_server_config_free(H); H = IntPtr.Zero; } GC.SuppressFinalize(this); }
    ~ServerConfig() => Dispose();
}

public enum ReadStatus { Ok = 0, WantInput = 1, CleanEof = 2 }

public sealed class Session : IDisposable
{
    IntPtr _h;
    Session(IntPtr h) { _h = h; }
    public static Session Client(ClientConfig c, string serverName) { U.Check(N.ferrotls_client_session_new(c.H, U.Z(serverName), out var h)); return new Session(h); }
    public static Session Server(ServerConfig c) { U.Check(N.ferrotls_server_session_new(c.H, out var h)); return new Session(h); }
    public void Feed(byte[] d) => U.Check(N.ferrotls_session_feed(_h, d, (nuint)d.Length));
    public void FeedEof() => U.Check(N.ferrotls_session_feed_eof(_h));
    public int Advance() => U.Check(N.ferrotls_session_advance(_h));
    public byte[] TakeOutput()
    {
        var n = N.ferrotls_session_output_len(_h);
        if (n == 0) return Array.Empty<byte>();
        var b = new byte[(int)n];
        U.Check(N.ferrotls_session_take_output(_h, b, n, out var w));
        Array.Resize(ref b, (int)w);
        return b;
    }
    public void Write(byte[] d) => U.Check(N.ferrotls_session_write(_h, d, (nuint)d.Length));
    public (byte[] Data, ReadStatus Status) Read(int cap = 16384)
    {
        var b = new byte[cap];
        int st = U.Check(N.ferrotls_session_read(_h, b, (nuint)cap, out var n));
        Array.Resize(ref b, (int)n);
        return (b, (ReadStatus)st);
    }
    public void CloseNotify() => U.Check(N.ferrotls_session_close(_h));
    public bool Handshaking => N.ferrotls_session_is_handshaking(_h) != 0;
    public bool Resumed => N.ferrotls_session_resumed(_h) == 1;
    public int PeerCertificateCount => (int)N.ferrotls_session_peer_certificate_count(_h);
    public string? Protocol => Marshal.PtrToStringAnsi(N.ferrotls_session_protocol(_h));
    public byte[]? Alpn
    {
        get
        {
            int st = N.ferrotls_session_alpn(_h, null, 0, out var need);
            if (st != 0 && st != -9) U.Check(st);
            if (need == 0) return null;
            var b = new byte[(int)need];
            U.Check(N.ferrotls_session_alpn(_h, b, need, out need));
            return b;
        }
    }
    public void Dispose() { if (_h != IntPtr.Zero) { N.ferrotls_session_free(_h); _h = IntPtr.Zero; } GC.SuppressFinalize(this); }
    ~Session() => Dispose();
}

// ---------------------------------------------------------------------------------------------------------------------------------
// DTLS (RFC 6347 / 9147). STATUS: written, never compiled or run (no .NET toolchain where it was written).
// Datagrams, not a byte stream, and no clock inside: every call that can start or run a timer takes nowMs, a monotonic millisecond counter you
// choose. Options (SRTP, connection IDs, pinning, padding) are not exposed here; the C functions take them.
public sealed class DtlsSession : IDisposable
{
    const int None = 3, BufferTooSmall = -9;
    IntPtr _h;
    readonly object _keep;
    internal DtlsSession(IntPtr h, object keep) { _h = h; _keep = keep; }

    /// <param name="version">13, 12, or 0 (offer both in one ClientHello).</param>
    public static DtlsSession Client(ClientConfig c, string serverName, int version, ulong nowMs)
    {
        U.Check(N.ferrotls_dtls_client_new(c.H, U.Z(serverName), version, IntPtr.Zero, nowMs, out var h));
        return new DtlsSession(h, c);
    }
    public void HandleDatagram(byte[] d, ulong nowMs) => U.Check(N.ferrotls_dtls_handle_datagram(_h, d, (nuint)d.Length, nowMs));
    /// <summary>Call when PollTimeout's deadline has passed: retransmits, or throws status -13 (timeout) after the last retry.</summary>
    public void HandleTimeout(ulong nowMs) => U.Check(N.ferrotls_dtls_handle_timeout(_h, nowMs));
    /// <summary>The next datagram to send, or null when none is pending.</summary>
    public byte[]? PollTransmit()
    {
        int cap = 2048;
        while (true)
        {
            var b = new byte[cap];
            int st = N.ferrotls_dtls_poll_transmit(_h, b, (nuint)cap, out var w);
            if (st == None) return null;
            if (st == BufferTooSmall) { cap = (int)w; continue; }
            U.Check(st);
            Array.Resize(ref b, (int)w);
            return b;
        }
    }
    public System.Collections.Generic.List<byte[]> TransmitAll()
    {
        var o = new System.Collections.Generic.List<byte[]>();
        byte[]? d;
        while ((d = PollTransmit()) != null) o.Add(d);
        return o;
    }
    /// <summary>The deadline for HandleTimeout (same unit as nowMs), or null when no timer runs.</summary>
    public ulong? PollTimeout(ulong nowMs)
    {
        int st = U.Check(N.ferrotls_dtls_poll_timeout(_h, nowMs, out var dl));
        return st == None ? null : dl;
    }
    public void Write(byte[] d) => U.Check(N.ferrotls_dtls_write(_h, d, (nuint)d.Length));
    /// <summary>The next received datagram and a status (Ok, WantInput or CleanEof).</summary>
    public (byte[] Data, ReadStatus Status) Read()
    {
        int cap = 2048;
        while (true)
        {
            var b = new byte[cap];
            int st = N.ferrotls_dtls_read(_h, b, (nuint)cap, out var n);
            if (st == BufferTooSmall) { cap = (int)n; continue; }
            U.Check(st);
            Array.Resize(ref b, (int)n);
            return (b, (ReadStatus)st);
        }
    }
    public void CloseNotify() => U.Check(N.ferrotls_dtls_close(_h));
    public bool Handshaking => N.ferrotls_dtls_is_handshaking(_h) != 0;
    public string? Protocol => Marshal.PtrToStringAnsi(N.ferrotls_dtls_protocol(_h));
    public void Dispose() { if (_h != IntPtr.Zero) { N.ferrotls_dtls_free(_h); _h = IntPtr.Zero; } GC.SuppressFinalize(this); }
    ~DtlsSession() => Dispose();
}

public enum DtlsAcceptKind { Session, Reply, Drop }

/// <summary>A DTLS server: answers each peer's first hello statelessly (cookie) and creates a session only for a hello with a valid cookie.</summary>
public sealed class DtlsListener : IDisposable
{
    IntPtr _h;
    readonly ServerConfig _cfg;
    public DtlsListener(ServerConfig cfg, ulong nowMs) { U.Check(N.ferrotls_dtls_listener_new(cfg.H, IntPtr.Zero, nowMs, out _h)); _cfg = cfg; }

    /// <summary>For a datagram from a peer without a session (peer = opaque sender id, e.g. the address bytes; the cookie is bound to it).
    /// Session: it consumed the datagram, route this peer to it. Reply: send these bytes back, no session yet. Drop: not a usable hello.</summary>
    public (DtlsAcceptKind Kind, DtlsSession? Session, byte[]? Reply) Accept(byte[] peer, byte[] datagram, ulong nowMs)
    {
        int cap = 2048;
        while (true)
        {
            var reply = new byte[cap];
            int st = N.ferrotls_dtls_listener_accept(_h, peer, (nuint)peer.Length, datagram, (nuint)datagram.Length, nowMs,
                                                     reply, (nuint)cap, out var rl, out var sess);
            if (st == -9) { cap = (int)rl; continue; }
            U.Check(st);
            if (st == 4) { Array.Resize(ref reply, (int)rl); return (DtlsAcceptKind.Reply, null, reply); }
            if (st == 3) return (DtlsAcceptKind.Drop, null, null);
            return (DtlsAcceptKind.Session, new DtlsSession(sess, _cfg), null);
        }
    }
    public void Dispose() { if (_h != IntPtr.Zero) { N.ferrotls_dtls_listener_free(_h); _h = IntPtr.Zero; } GC.SuppressFinalize(this); }
    ~DtlsListener() => Dispose();
}

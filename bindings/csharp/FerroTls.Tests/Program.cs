// Plain console test (no test framework needed). Env: FERROTLS_TEST_PKI (dir with ca.pem cert.pem key.pem for ferro.test),
// and the shared library on LD_LIBRARY_PATH / DYLD_LIBRARY_PATH / PATH. Exit code 0 = all passed.
using System;
using System.IO;
using System.Text;
using FerroTls;

var pki = Environment.GetEnvironmentVariable("FERROTLS_TEST_PKI") ?? throw new Exception("FERROTLS_TEST_PKI not set");
byte[] Rd(string n) => File.ReadAllBytes(Path.Combine(pki, n));
int failures = 0;
void Check(bool ok, string what) { Console.WriteLine((ok ? "ok   " : "FAIL ") + what); if (!ok) failures++; }

void Pump(Session a, Session b)
{
    for (int i = 0; i < 16; i++)
    {
        bool moved = false;
        foreach (var (src, dst) in new[] { (a, b), (b, a) })
        {
            var o = src.TakeOutput();
            if (o.Length > 0) { dst.Feed(o); dst.Advance(); moved = true; }
        }
        if (!moved) break;
    }
}

(Session, Session) Pair(string name)
{
    var roots = new Roots();
    roots.AddPem(Rd("ca.pem"));
    var cc = new ClientConfig(roots); cc.SetAlpn("h2", "http/1.1");
    var sc = new ServerConfig(Rd("cert.pem"), Rd("key.pem")); sc.SetAlpn("http/1.1");
    var c = Session.Client(cc, name); var s = Session.Server(sc);
    c.Advance();
    return (c, s);
}

Check(Library.AbiVersion == 1 && Library.Version.Length > 0, "version");
{
    var (c, s) = Pair("ferro.test");
    Pump(c, s);
    Check(!c.Handshaking && !s.Handshaking, "handshake completes");
    Check(c.Protocol == "TLS 1.3", "TLS 1.3");
    Check(c.Alpn != null && Encoding.ASCII.GetString(c.Alpn) == "http/1.1", "ALPN http/1.1");
    c.Write(Encoding.ASCII.GetBytes("hello from csharp")); Pump(c, s);
    var (d, st) = s.Read();
    Check(Encoding.ASCII.GetString(d) == "hello from csharp" && st == ReadStatus.Ok, "data client->server");
    c.CloseNotify(); Pump(c, s);
    Check(s.Read().Status == ReadStatus.CleanEof, "clean EOF after close_notify");
}
{
    var (c, s) = Pair("other.example");
    bool refused = false;
    try { Pump(c, s); } catch (FerroException e) { refused = e.Status < 0; }
    Check(refused, "wrong server name is refused");
}

// DTLS (written blind, never compiled): listener -> handshake -> data -> close_notify, for 1.3 and 1.2.
foreach (var (ver, want) in new[] { (13, "DTLS 1.3"), (12, "DTLS 1.2") })
{
    var roots = new Roots(); roots.AddPem(Rd("ca.pem"));
    var cc = new ClientConfig(roots);
    var sc = new ServerConfig(Rd("cert.pem"), Rd("key.pem"));
    ulong now = 0;
    var peer = Encoding.ASCII.GetBytes("10.0.0.1:5000");
    var l = new DtlsListener(sc, now);
    var c = DtlsSession.Client(cc, "ferro.test", ver, now);
    DtlsSession? s = null;
    for (int i = 0; i < 40; i++)
    {
        now += 5;
        foreach (var d in c.TransmitAll())
        {
            if (s != null) { s.HandleDatagram(d, now); continue; }
            var a = l.Accept(peer, d, now);
            if (a.Kind == DtlsAcceptKind.Reply) c.HandleDatagram(a.Reply!, now);
            else if (a.Kind == DtlsAcceptKind.Session) s = a.Session;
        }
        if (s != null) foreach (var d in s.TransmitAll()) c.HandleDatagram(d, now);
    }
    Check(s != null, want + " listener produced a session");
    if (s == null) continue;
    Check(!c.Handshaking && !s.Handshaking && c.Protocol == want, want + " handshake completes");
    c.Write(Encoding.ASCII.GetBytes("ping"));
    foreach (var d in c.TransmitAll()) s.HandleDatagram(d, now);
    var (got, gst) = s.Read();
    Check(Encoding.ASCII.GetString(got) == "ping" && gst == ReadStatus.Ok, want + " data client->server");
    c.CloseNotify();
    foreach (var d in c.TransmitAll()) s.HandleDatagram(d, now);
    Check(s.Read().Status == ReadStatus.CleanEof, want + " clean EOF after close_notify");
}
return failures == 0 ? 0 : 1;

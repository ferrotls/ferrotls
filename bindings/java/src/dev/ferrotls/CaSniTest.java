package dev.ferrotls;

import dev.ferrotls.FerroTls.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Supplier;

/** Certificate authority, server certificate callback (SNI), delegated-credential entry points. Needs only FERROTLS_LIB. */
public final class CaSniTest {
    static int failures = 0;

    static void check(boolean ok, String what) {
        System.out.println((ok ? "ok   " : "FAIL ") + what);
        if (!ok) failures++;
    }

    static boolean throwsFerro(Runnable r) {
        try { r.run(); } catch (FerroException e) { return true; }
        return false;
    }

    static void pump(Session a, Session b) {
        for (int i = 0; i < 16; i++) {
            boolean moved = false;
            for (Session[] p : new Session[][] {{a, b}, {b, a}}) {
                byte[] o = p[0].takeOutput();
                if (o.length > 0) { p[1].feed(o); p[1].advance(); moved = true; }
            }
            if (!moved) break;
        }
    }

    static Session[] connect(ServerConfig sc, Roots roots, String name) {
        ClientConfig cc = new ClientConfig(roots);
        cc.setAlpn("h2", "http/1.1");
        Session c = Session.client(cc, name), s = Session.server(sc);
        c.advance();
        pump(c, s);
        return new Session[] {c, s};
    }

    public static void main(String[] args) {
        CertificateAuthority ca = new CertificateAuthority("java binding CA", 30, "example.test", "10.0.0.0/8");
        Roots roots = new Roots();
        check(roots.addPem(ca.certPem()) == 1, "authority certificate is a trust root");
        CertificateAuthority again = CertificateAuthority.fromPem(ca.certPem(), ca.keyPem());
        byte[][] leaf = again.issueLeaf(2, "www.example.test", "10.1.2.3");
        check(new String(leaf[0], StandardCharsets.US_ASCII).startsWith("-----BEGIN CERTIFICATE-----")
                && new String(leaf[1], StandardCharsets.US_ASCII).startsWith("-----BEGIN PRIVATE KEY-----"), "reloaded authority issues PEM");
        check(throwsFerro(() -> ca.issueLeaf(3, "bad name")), "bad name refused");
        check(throwsFerro(() -> new CertificateAuthority("x", 1, "10.0.0.0/99")), "bad constraint refused");
        check(throwsFerro(() -> CertificateAuthority.fromPem(leaf[0], leaf[1])), "a leaf is not an authority");
        boolean fit = true;
        for (int i = 0; i < 100; i++) { try { ca.issueLeaf(3, "www.example.test"); } catch (FerroException e) { fit = false; } }
        check(fit, "retry size always fits (100 issues)");

        Map<String, ServerIdentity> ids = new HashMap<>();
        for (String n : new String[] {"a.example.test", "b.example.test"}) { byte[][] l = ca.issueLeaf(3, n); ids.put(n, new ServerIdentity(l[0], l[1])); }
        List<String> seen = new ArrayList<>();
        List<String> seenAlpn = new ArrayList<>();
        byte[][] fb = ca.issueLeaf(3, "fallback.example.test");
        ServerConfig sc = new ServerConfig(fb[0], fb[1]);
        sc.setAlpn("http/1.1");
        sc.setCertResolver((name, alpn) -> {
            seen.add(name);
            for (byte[] p : alpn) seenAlpn.add(new String(p, StandardCharsets.US_ASCII));
            return ids.get(name);
        });
        for (String n : new String[] {"a.example.test", "b.example.test"}) {
            Session[] cs = connect(sc, roots, n);
            check(!cs[0].handshaking() && n.equals(cs[1].serverName()), "SNI picks the identity for " + n);
        }
        check(seen.get(0).equals("a.example.test") && seenAlpn.subList(0, 2).equals(List.of("h2", "http/1.1")), "resolver sees name and offered ALPN");
        check(throwsFerro(() -> connect(sc, roots, "c.example.test")), "no opinion: fallback certificate for another name is refused");

        ServerConfig boom = new ServerConfig(fb[0], fb[1]);
        boom.setCertResolver((n, a) -> { throw new IllegalStateException("boom"); });
        check(throwsFerro(() -> connect(boom, roots, "x.example.test")) && boom.serverResolverError() instanceof IllegalStateException, "exception in resolver contained");

        CertificateAuthority other = new CertificateAuthority("other", 30);
        Roots oroots = new Roots();
        oroots.addPem(other.certPem());
        check(throwsFerro(() -> connect(sc, oroots, "a.example.test")), "client trusting another authority refuses");

        ClientConfig cc = new ClientConfig(roots);
        cc.offerDelegatedCredentials();
        check(throwsFerro(() -> FerroTls.issueDelegatedCredential(leaf[0], leaf[1], 3600)), "ordinary certificate has no DelegationUsage");
        check(throwsFerro(() -> new ServerConfig(leaf[0], leaf[1]).setDelegatedCredential(new byte[] {1, 2, 3}, leaf[1])), "junk credential refused");
        check(!Session.client(cc, "a.example.test").delegatedCredential(), "no delegated credential before a handshake");

        System.out.println(failures == 0 ? "ALL PASS" : "FAILED " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }
}

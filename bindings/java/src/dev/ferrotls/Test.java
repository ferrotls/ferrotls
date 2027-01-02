package dev.ferrotls;

import dev.ferrotls.FerroTls.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/** Plain test runner (no framework). Needs FERROTLS_TEST_PKI and FERROTLS_LIB. Exit 0 = all passed. */
public final class Test {
    static int failures = 0;
    static Path pki;

    static void check(boolean ok, String what) {
        System.out.println((ok ? "ok   " : "FAIL ") + what);
        if (!ok) failures++;
    }

    static byte[] rd(String n) throws Exception { return Files.readAllBytes(pki.resolve(n)); }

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

    static Session[] pair(String name) throws Exception {
        Roots roots = new Roots();
        roots.addPem(rd("ca.pem"));
        ClientConfig cc = new ClientConfig(roots);
        cc.setAlpn("h2", "http/1.1");
        ServerConfig sc = new ServerConfig(rd("cert.pem"), rd("key.pem"));
        sc.setAlpn("http/1.1");
        Session c = Session.client(cc, name), s = Session.server(sc);
        c.advance();
        return new Session[] {c, s};
    }

    /** Returns {handshake ok, server session, client config}. */
    static Object[] mtls(CertResolver resolver, boolean addIdentity) throws Exception {
        Roots roots = new Roots();
        roots.addPem(rd("ca.pem"));
        ClientConfig cc = new ClientConfig(roots);
        if (resolver != null) cc.setCertResolver(resolver);
        if (addIdentity) cc.addIdentity(rd("cert.pem"), rd("key.pem"));
        ServerConfig sc = new ServerConfig(rd("cert.pem"), rd("key.pem"));
        sc.setClientAuth(roots, false);
        Session c = Session.client(cc, "ferro.test"), s = Session.server(sc);
        c.advance();
        boolean ok;
        try { pump(c, s); ok = !s.handshaking(); } catch (FerroException e) { ok = false; }
        return new Object[] {ok, s, cc};
    }

    public static void main(String[] args) throws Exception {
        String dir = System.getenv("FERROTLS_TEST_PKI");
        if (dir == null) { System.err.println("FERROTLS_TEST_PKI not set"); System.exit(2); }
        pki = Path.of(dir);

        check(FerroTls.abiVersion() == 1 && !FerroTls.version().isEmpty(), "version");
        Session[] cs = pair("ferro.test");
        Session c = cs[0], s = cs[1];
        pump(c, s);
        check(!c.handshaking() && !s.handshaking(), "handshake completes");
        check("TLS 1.3".equals(c.protocol()), "TLS 1.3");
        check(Arrays.equals(c.alpn(), "http/1.1".getBytes(StandardCharsets.US_ASCII)), "ALPN http/1.1");
        c.write("hello from java".getBytes(StandardCharsets.US_ASCII));
        pump(c, s);
        ReadResult r = s.read();
        check(new String(r.data(), StandardCharsets.US_ASCII).equals("hello from java") && r.status() == FerroTls.OK, "data client->server");
        c.closeNotify();
        pump(c, s);
        check(s.read().status() == FerroTls.CLEAN_EOF, "clean EOF after close_notify");

        Session[] bad = pair("other.example");
        boolean refused = false;
        try { pump(bad[0], bad[1]); } catch (FerroException e) { refused = e.status < 0; }
        check(refused, "wrong server name is refused");

        boolean rejected = false;
        try { new ServerConfig("not pem".getBytes(), "not pem".getBytes()); }
        catch (FerroException e) { rejected = e.status < 0 && !e.getMessage().isEmpty(); }
        check(rejected, "bad PEM rejected with text");

        // ---- client certificate resolver, addIdentity, session cache
        Identity ident = new Identity(rd("cert.pem"), rd("key.pem"));
        int[] seen = {0, 0};
        Object[] r1 = mtls(((sigs, auths) -> { seen[0]++; seen[1] = sigs.length; return ident; }), false);
        check((Boolean) r1[0] && seen[0] == 1 && seen[1] > 0 && ((Session) r1[1]).peerCertificateCount() >= 1 && ((ClientConfig) r1[2]).resolverError == null,
                "resolver returns an identity: server sees the client certificate");
        check(!(Boolean) mtls((sigs, auths) -> null, false)[0], "resolver returning null: required client certificate not sent, handshake fails");
        Object[] r3 = mtls((sigs, auths) -> { throw new IllegalStateException("resolver bug"); }, false);
        check(!(Boolean) r3[0] && ((ClientConfig) r3[2]).resolverError instanceof IllegalStateException, "resolver exception: no certificate sent, error kept");
        check((Boolean) mtls(null, true)[0], "addIdentity is presented to a server that requires one");
        boolean badId = false;
        try { new Identity(rd("cert.pem"), "not a key".getBytes()); } catch (FerroException e) { badId = e.status < 0; }
        check(badId, "bad identity refused");
        {
            Roots roots = new Roots();
            roots.addPem(rd("ca.pem"));
            ClientConfig cc = new ClientConfig(roots);
            ServerConfig sc = new ServerConfig(rd("cert.pem"), rd("key.pem"));
            sc.enableSessionCache(16, true, 600);
            boolean all = true;
            for (boolean want : new boolean[] {false, true}) {
                Session c2 = Session.client(cc, "ferro.test"), s2 = Session.server(sc);
                c2.advance();
                pump(c2, s2);
                c2.write("x".getBytes());
                pump(c2, s2);
                s2.write("y".getBytes());
                pump(s2, c2);
                c2.read();
                all &= c2.resumed() == want;
            }
            check(all, "session cache resumes the second connection");
            boolean zero = false;
            try { new ServerConfig(rd("cert.pem"), rd("key.pem")).enableSessionCache(0, false, 0); } catch (FerroException e) { zero = true; }
            check(zero, "capacity 0 refused");
        }
        {
            // post-handshake client authentication over TCP
            Roots roots = new Roots();
            roots.addPem(rd("ca.pem"));
            ServerConfig sc = new ServerConfig(rd("cert.pem"), rd("key.pem"));
            sc.setClientAuthPostHandshake(roots);
            ClientConfig cc = new ClientConfig(roots);
            cc.addIdentity(rd("cert.pem"), rd("key.pem"));
            Session pc = Session.client(cc, "ferro.test"), ps = Session.server(sc);
            pc.advance();
            pump(pc, ps);
            check("none".equals(ps.postAuthState()) && pc.postAuthState() == null && ps.peerCertificateCount() == 0, "post-auth: nothing asked in the handshake");
            int st = 0;
            try { pc.requestClientAuth(); } catch (FerroException e) { st = e.status; }
            check(st == -1, "a client cannot ask");
            ps.requestClientAuth();
            check("requested".equals(ps.postAuthState()), "post-auth: requested");
            pump(pc, ps);
            check("authenticated".equals(ps.postAuthState()) && ps.peerCertificateCount() >= 1, "post-auth: client authenticated after the handshake");
            Session pc2 = Session.client(new ClientConfig(roots), "ferro.test"), ps2 = Session.server(sc);
            pc2.advance();
            pump(pc2, ps2);
            st = 0;
            try { ps2.requestClientAuth(); } catch (FerroException e) { st = e.status; }
            check(st == -6, "no extension offered: PEER_INCOMPATIBLE");
        }
        {
            // single-use tickets and HelloRetryRequest cookies
            boolean zero = false;
            try { new ServerConfig(rd("cert.pem"), rd("key.pem")).enableTicketReplayProtection(0); } catch (FerroException e) { zero = true; }
            check(zero, "replay capacity 0 refused");
            Roots roots = new Roots();
            roots.addPem(rd("ca.pem"));
            ServerConfig sc = new ServerConfig(rd("cert.pem"), rd("key.pem"));
            sc.enableSessionTickets(0);
            sc.enableTicketReplayProtection(64);
            ClientConfig cc = new ClientConfig(roots);
            boolean all = true;
            for (boolean want : new boolean[] {false, true}) {
                Session pc = Session.client(cc, "ferro.test"), ps = Session.server(sc);
                pc.advance();
                pump(pc, ps);
                pump(ps, pc);
                all &= pc.resumed() == want;
            }
            check(all, "replay protection on: the first ticket still resumes once");
            boolean badSet = true;
            try { new ServerConfig(rd("cert.pem"), rd("key.pem")).enableRetryCookies("short".getBytes(), 60, false); badSet = false; } catch (FerroException e) { }
            try { new ServerConfig(rd("cert.pem"), rd("key.pem")).enableRetryCookies(new byte[32], 0, false); badSet = false; } catch (FerroException e) { }
            check(badSet, "bad cookie settings refused");
            ServerConfig ck = new ServerConfig(rd("cert.pem"), rd("key.pem"));
            ck.enableRetryCookies(new byte[32], 60, true);
            Session pc = Session.client(new ClientConfig(roots), "ferro.test");
            pc.advance();
            byte[] hrr = ck.statelessHelloRetry(pc.takeOutput());
            check(hrr != null, "stateless front-end answers with a HelloRetryRequest");
            pc.feed(hrr);
            pc.advance();
            Session ps = Session.server(ck); // a NEW session: nothing was kept
            ps.feed(pc.takeOutput());
            ps.advance();
            pump(pc, ps);
            check(!pc.handshaking() && !ps.handshaking(), "handshake completes on a NEW session after the stateless retry");
            ServerConfig plain = new ServerConfig(rd("cert.pem"), rd("key.pem"));
            Session pc3 = Session.client(new ClientConfig(roots), "ferro.test");
            pc3.advance();
            check(plain.statelessHelloRetry(pc3.takeOutput()) == null, "no cookies configured: the front-end never retries");
        }


        dtlsTests();
        System.exit(failures == 0 ? 0 : 1);
    }

    // ---- DTLS
    static final byte[] PEER = "peer-1".getBytes();

    /** Moves datagrams client <-> listener/session; returns {client, server}. */
    static DtlsSession[] dpump(DtlsSession c, DtlsListener l, DtlsSession s, long now) {
        for (int i = 0; i < 60; i++) {
            boolean moved = false;
            for (byte[] d : c.transmitAll()) {
                moved = true;
                if (s == null) {
                    Accepted ac = l.accept(PEER, d, now);
                    if (ac.kind() == FerroTls.REPLY) c.handleDatagram(ac.reply(), now);
                    else if (ac.kind() == FerroTls.OK) s = ac.session();
                } else s.handleDatagram(d, now);
            }
            if (s != null) for (byte[] d : s.transmitAll()) { moved = true; c.handleDatagram(d, now); }
            if (!moved) break;
        }
        return new DtlsSession[] {c, s};
    }

    static DtlsSession[] dpair(ClientConfig cc, ServerConfig sc, int v, DtlsOptions co, DtlsOptions so) {
        DtlsListener l = new DtlsListener(sc, so, 1000);
        DtlsSession c = DtlsSession.client(cc, "ferro.test", v, co, 1000);
        return dpump(c, l, null, 1000);
    }

    static DtlsSession[] dpairEarly(ClientConfig cc, ServerConfig sc, byte[] early) {
        DtlsListener l = new DtlsListener(sc, null, 1000);
        DtlsSession c = DtlsSession.clientEarly(cc, "ferro.test", early, null, 1000);
        return dpump(c, l, null, 1000);
    }

    static int statusOf(Runnable r) {
        try { r.run(); return 0; } catch (FerroException e) { return e.status; }
    }

    static void dtlsTests() throws Exception {
        Roots roots = new Roots();
        roots.addPem(rd("ca.pem"));
        ClientConfig cc = new ClientConfig(roots);
        ServerConfig sc = new ServerConfig(rd("cert.pem"), rd("key.pem"));
        for (int v : new int[] {13, 12}) {
            String want = v == 13 ? "DTLS 1.3" : "DTLS 1.2";
            DtlsSession[] p = dpair(cc, sc, v, null, null);
            DtlsSession c = p[0], s = p[1];
            check(!c.handshaking() && !s.handshaking() && want.equals(c.protocol()) && want.equals(s.protocol()), want + " handshake completes");
            check(c.peerCertificates().size() >= 1 && c.peerCertificates().get(0).length > 100, want + " peer certificates");
            c.write("ping".getBytes());
            dpump(c, null, s, 1000);
            ReadResult r = s.read();
            check(new String(r.data()).equals("ping") && r.status() == FerroTls.OK, want + " data client->server");
            s.write("pong".getBytes());
            dpump(c, null, s, 1000);
            check(new String(c.read().data()).equals("pong"), want + " data server->client");
            check(c.read().status() == FerroTls.WANT_INPUT, want + " nothing waiting");
            check(Arrays.equals(c.exportKeyingMaterial("EXPERIMENTAL-java", 32, null), s.exportKeyingMaterial("EXPERIMENTAL-java", 32, null)), want + " exporter agrees");
            c.closeNotify();
            dpump(c, null, s, 1000);
            check(s.read().status() == FerroTls.CLEAN_EOF, want + " clean EOF");
        }
        {
            DtlsSession[] p = dpair(cc, sc, 13, null, null);
            p[0].keyUpdate(true);
            dpump(p[0], null, p[1], 1000);
            p[0].write("after".getBytes());
            dpump(p[0], null, p[1], 1000);
            check(new String(p[1].read().data()).equals("after"), "DTLS 1.3 KeyUpdate keeps data flowing");
            DtlsSession[] q = dpair(cc, sc, 12, null, null);
            check(statusOf(() -> q[0].keyUpdate(false)) == FerroTls.ERR_PEER_INCOMPATIBLE, "KeyUpdate on DTLS 1.2 is refused");
        }
        {
            Roots r2 = new Roots();
            r2.addPem(rd("ca.pem"));
            ClientConfig withId = new ClientConfig(r2);
            withId.addIdentity(rd("cert.pem"), rd("key.pem"));
            ServerConfig psc = new ServerConfig(rd("cert.pem"), rd("key.pem"));
            psc.setClientAuthPostHandshake(r2);
            DtlsSession[] p = dpair(withId, psc, 13, null, null);
            check("none".equals(p[1].postAuthState()) && p[0].postAuthState() == null && p[1].peerCertificates().isEmpty(), "post-handshake auth: nothing asked in the handshake");
            p[1].requestClientAuth();
            check("requested".equals(p[1].postAuthState()), "post-handshake auth: requested");
            dpump(p[0], null, p[1], 1000);
            check("authenticated".equals(p[1].postAuthState()) && p[1].peerCertificates().size() == 1, "post-handshake auth: client proved its certificate");
            DtlsSession[] q = dpair(cc, psc, 13, null, null);
            check(statusOf(() -> q[1].requestClientAuth()) == FerroTls.ERR_PEER_INCOMPATIBLE, "post-handshake auth: refused when the client did not offer it");
        }
        {
            byte[] psk = new byte[32];
            for (int i = 0; i < 32; i++) psk[i] = (byte) i;
            for (String mode : new String[] {"dhe", "ke_only"}) {
                ServerConfig ps = ServerConfig.pskOnly();
                ps.addExternalPsk("dev-1".getBytes(), psk, false, mode);
                ClientConfig pc = ClientConfig.pskOnly();
                pc.setExternalPsk("dev-1".getBytes(), psk, false, mode);
                DtlsSession[] p = dpair(pc, ps, 13, null, null);
                boolean ke = mode.equals("ke_only");
                check(p[0].usedExternalPsk() && p[0].pskKe() == ke && p[1].pskKe() == ke && Arrays.equals(p[1].pskIdentity(), "dev-1".getBytes()) && p[0].pskIdentity() == null, "external PSK (" + mode + ") between certificate-less endpoints");
                p[0].write("hi".getBytes());
                dpump(p[0], null, p[1], 1000);
                check(new String(p[1].read().data()).equals("hi"), "data over the PSK session (" + mode + ")");
            }
            check(statusOf(() -> ClientConfig.pskOnly().setExternalPsk("id".getBytes(), "short".getBytes(), false, "dhe")) != 0, "a short PSK secret is refused");
            boolean bad = false;
            try { ClientConfig.pskOnly().setExternalPsk("id".getBytes(), psk, false, "bogus"); } catch (IllegalArgumentException e) { bad = true; }
            check(bad, "an unknown PSK mode name is refused");
        }
        {
            DtlsOptions o = DtlsOptions.srtp(true, 7, 1);
            DtlsSession[] p = dpair(cc, sc, 13, o, o);
            SrtpKeys a = p[0].srtpKeys(), b = p[1].srtpKeys();
            check(p[0].srtpProfile() == 7 && p[1].srtpProfile() == 7 && a.clientWriteKey().length == 16 && a.clientWriteSalt().length == 12, "SRTP profile 7 negotiated");
            check(Arrays.equals(a.clientWriteKey(), b.clientWriteKey()) && Arrays.equals(a.serverWriteKey(), b.serverWriteKey())
                    && Arrays.equals(a.clientWriteSalt(), b.clientWriteSalt()) && Arrays.equals(a.serverWriteSalt(), b.serverWriteSalt()), "SRTP keys agree");
            check(dpair(cc, sc, 12, null, null)[0].srtpKeys() == null, "no SRTP keys without a profile");
        }
        {
            DtlsSession c = DtlsSession.client(cc, "ferro.test", 13, null, 5000);
            boolean one = c.transmitAll().size() == 1 && c.pollTransmit() == null;
            long dl = c.pollTimeout(5000);
            check(one && dl > 5000 && dl <= 6000, "first flight is one datagram and a timer runs");
            long now = 5000;
            int last = 0;
            for (int i = 0; i < 30 && last == 0; i++) {
                now = c.pollTimeout(now);
                final long n = now;
                last = statusOf(() -> c.handleTimeout(n));
                c.transmitAll();
            }
            check(last == FerroTls.ERR_TIMEOUT, "unanswered flight ends in ERR_TIMEOUT");
        }
        {
            check(statusOf(() -> DtlsSession.client(cc, "ferro.test", 11, null, 0)) == FerroTls.ERR_ARGUMENT, "bad DTLS version refused");
            DtlsListener l = new DtlsListener(sc, null, 0);
            check(l.accept("x".getBytes(), new byte[80], 0).kind() == FerroTls.NONE, "garbage datagram dropped");
        }
        {
            byte[] der = java.util.Base64.getMimeDecoder().decode(new String(rd("cert.pem")).replaceAll("-----[A-Z ]+-----", ""));
            byte[] h = java.security.MessageDigest.getInstance("SHA-256").digest(der);
            StringBuilder fp = new StringBuilder("sha-256 ");
            for (int i = 0; i < h.length; i++) fp.append(i > 0 ? ":" : "").append(String.format("%02X", h[i]));
            DtlsSession[] p = dpair(FerroTls.pinnedClientConfig(), sc, 13, DtlsOptions.pin(fp.toString()), null);
            check(!p[0].handshaking(), "pinned fingerprint handshake completes");
            boolean refused = false;
            try { dpair(FerroTls.pinnedClientConfig(), sc, 13, DtlsOptions.pin("sha-256 " + "00:".repeat(31) + "00"), null); } catch (FerroException e) { refused = e.status < 0; }
            check(refused, "wrong pin refused");
        }
        {
            DtlsSession[] p = dpair(cc, sc, 13, DtlsOptions.connectionId(4), DtlsOptions.connectionId(8));
            byte[] cIn = p[0].connectionId(), sIn = p[1].connectionId();
            check(cIn.length == 4 && sIn.length == 8 && Arrays.equals(p[0].peerConnectionId(), sIn) && Arrays.equals(p[1].peerConnectionId(), cIn), "connection IDs negotiated");
            p[0].write("via id".getBytes());
            byte[] d = p[0].pollTransmit();
            check(Arrays.equals(FerroTls.datagramConnectionId(d, 8), sIn) && FerroTls.datagramConnectionId(d, 0) == null, "a datagram names the server's ID");
            p[1].handleDatagram(d, 1000);
            check(new String(p[1].read().data()).equals("via id"), "data flows through the IDs");
            check(dpair(cc, sc, 13, null, null)[0].connectionId() == null, "no IDs unless asked");
            DtlsSession[] o = dpair(cc, sc, 12, DtlsOptions.connectionId(4), DtlsOptions.connectionId(8));
            check(o[0].connectionId().length == 4 && o[1].connectionId().length == 8, "DTLS 1.2 has connection IDs too (tls12_cid)");
            check(statusOf(() -> dpair(cc, sc, 13, DtlsOptions.connectionId(33), null)) == FerroTls.ERR_ARGUMENT, "a 33-byte ID is refused");
        }
        {
            DtlsSession[] p = dpair(cc, sc, 13, DtlsOptions.connectionId(4), DtlsOptions.connectionId(8));
            p[0].provideConnectionIds(2, false);
            dpump(p[0], null, p[1], 1000);
            check(p[1].spareConnectionIds() == 2 && p[0].retiredConnectionIds() == 0, "two spare IDs arrive, none retired");
            java.util.List<byte[]> ids = p[0].connectionIds();
            check(ids.size() == 3 && Arrays.equals(ids.get(0), p[0].connectionId()), "every issued ID is accepted");
            check(p[1].useNextConnectionId() && p[1].spareConnectionIds() == 1, "switching uses one spare");
            p[1].write("on the new id".getBytes());
            byte[] d = p[1].pollTransmit();
            check(Arrays.equals(FerroTls.datagramConnectionId(d, 4), ids.get(1)), "the datagram names the second ID");
            p[0].handleDatagram(d, 1000);
            check(new String(p[0].read().data()).equals("on the new id"), "data flows on the new ID");
            p[1].requestConnectionIds(2);
            dpump(p[0], null, p[1], 1000);
            check(p[1].spareConnectionIds() == 3, "a request is answered with spares");
            DtlsSession[] o = dpair(cc, sc, 12, DtlsOptions.connectionId(4), DtlsOptions.connectionId(8));
            check(statusOf(() -> o[0].provideConnectionIds(1, true)) == FerroTls.ERR_PEER_INCOMPATIBLE && !o[0].useNextConnectionId(), "DTLS 1.2 has no updates");
        }
        {
            for (int[] vc : new int[][] {{13, 0}, {13, 1}, {12, 1}}) {
                int[] len = new int[4];
                int[][] cases = {{0, 10}, {64, 10}, {64, 100}};
                for (int k = 0; k < 3; k++) {
                    DtlsOptions o = new DtlsOptions(new int[0], false, null, vc[1] == 1 ? 4 : -1, cases[k][0]);
                    DtlsListener l = new DtlsListener(sc, o, 1000);
                    DtlsSession c = DtlsSession.client(cc, "ferro.test", vc[0], o, 1000);
                    DtlsSession s = dpump(c, l, null, 1000)[1];
                    byte[] data = new byte[cases[k][1]];
                    java.util.Arrays.fill(data, (byte) 'x');
                    c.write(data);
                    byte[] d = c.pollTransmit();
                    s.handleDatagram(d, 1000);
                    check(java.util.Arrays.equals(s.read().data(), data), "padded data arrives unchanged");
                    len[k] = d.length;
                }
                check(len[1] == len[0] + 64 - 11 && len[2] == len[1] + 64, "record padding rounds to 64-byte blocks (v" + vc[0] + " cid=" + vc[1] + ")");
            }
        }
        {
            DtlsOptions ro = new DtlsOptions(new int[0], false, null, -1).withRandomPadding(30);
            DtlsListener l = new DtlsListener(sc, ro, 1000);
            DtlsSession c = DtlsSession.client(cc, "ferro.test", 13, ro, 1000);
            DtlsSession s = dpump(c, l, null, 1000)[1];
            java.util.Set<Integer> seen = new java.util.TreeSet<>();
            boolean intact = true;
            byte[] data = new byte[20];
            java.util.Arrays.fill(data, (byte) 'x');
            for (int i = 0; i < 60; i++) {
                c.write(data);
                byte[] d = c.pollTransmit();
                s.handleDatagram(d, 1000);
                intact &= java.util.Arrays.equals(s.read().data(), data);
                seen.add(d.length);
            }
            int lo = java.util.Collections.min(seen), hi = java.util.Collections.max(seen);
            check(intact && seen.size() >= 8 && hi - lo <= 30, "random padding varies the length within its bound");
        }
        {
            ServerConfig ez = new ServerConfig(rd("cert.pem"), rd("key.pem"));
            ez.enableSessionTickets(0);
            ez.enableEarlyData(4096);
            byte[] early = "GET /once".getBytes();
            DtlsSession[] a = dpairEarly(cc, ez, early);
            check(!a[0].earlyDataOffered() && a[1].readEarly() == null, "0-RTT: nothing goes early without a ticket");
            a[1].write("hi".getBytes());
            dpump(a[0], null, a[1], 1000);
            DtlsSession[] b = dpairEarly(cc, ez, early);
            check(b[0].earlyDataOffered() && b[0].resumed(), "0-RTT: the second connection offers early data");
            check(Boolean.TRUE.equals(b[0].earlyDataAccepted()) && Boolean.TRUE.equals(b[1].earlyDataAccepted()), "0-RTT accepted on both sides");
            byte[] got = b[1].readEarly();
            check(got != null && new String(got).equals("GET /once") && b[1].readEarly() == null, "0-RTT data read once");
            DtlsSession[] o = dpair(cc, ez, 12, null, null);
            check(!o[0].earlyDataOffered() && o[0].earlyDataAccepted() == null && o[1].readEarly() == null, "DTLS 1.2 has no early data");
        }
        {
            ServerConfig tk = new ServerConfig(rd("cert.pem"), rd("key.pem"));
            tk.enableSessionTickets(0);
            DtlsSession[] a = dpair(cc, tk, 13, null, null), b = dpair(cc, tk, 13, null, null), o = dpair(cc, tk, 12, null, null);
            check(!a[0].resumed() && !a[1].resumed() && b[0].resumed() && b[1].resumed() && !o[0].resumed() && !o[1].resumed(),
                    "DTLS 1.3 resumes from a ticket, DTLS 1.2 never");
        }
    }
}

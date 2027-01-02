package dev.ferrotls;

import dev.ferrotls.FerroTls.*;
import dev.ferrotls.Net.*;
import java.io.*;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

/** Socket layer (Net.java) over loopback TCP. Needs FERROTLS_TEST_PKI and FERROTLS_LIB. */
public final class NetTest {
    static int failures = 0;
    static void check(boolean ok, String what) { System.out.println((ok ? "ok   " : "FAIL ") + what); if (!ok) failures++; }
    static byte[] rd(String f) throws IOException { return Files.readAllBytes(Path.of(System.getenv("FERROTLS_TEST_PKI"), f)); }

    public static void main(String[] a) throws Exception {
        Roots roots = new Roots();
        roots.addPem(rd("ca.pem"));
        ClientConfig cc = new ClientConfig(roots);
        cc.setAlpn("http/1.1");
        ServerConfig sc = new ServerConfig(rd("cert.pem"), rd("key.pem"));
        sc.setAlpn("http/1.1");
        sc.enableSessionTickets(0);

        // echo, two connections (the second resumes), large payload, close_notify both ways
        try (TlsServerSocket srv = new TlsServerSocket("127.0.0.1", 0, sc)) {
            Thread t = new Thread(() -> {
                try {
                    for (int i = 0; i < 2; i++) {
                        try (TlsSocket s = srv.accept(5000)) {
                            InputStream in = s.getInputStream();
                            OutputStream out = s.getOutputStream();
                            byte[] b = new byte[7000];
                            for (int n; (n = in.read(b)) >= 0;) out.write(b, 0, n);
                            s.shutdownOutput();
                        }
                    }
                } catch (IOException e) { e.printStackTrace(); }
            });
            t.start();
            byte[] big = new byte[300_000];
            for (int i = 0; i < big.length; i++) big[i] = (byte) (i * 31 + i / 251);
            for (int round = 0; round < 2; round++) {
                try (TlsSocket c = Net.connect("127.0.0.1", srv.getLocalPort(), cc, "ferro.test", 5000)) {
                    check("TLS 1.3".equals(c.protocol()) && "http/1.1".equals(c.applicationProtocol()), "round " + round + ": TLS 1.3, ALPN http/1.1");
                    AtomicReference<byte[]> got = new AtomicReference<>();
                    Thread r = new Thread(() -> { try { got.set(c.getInputStream().readAllBytes()); } catch (IOException e) { e.printStackTrace(); } });
                    r.start();   // one reader and one writer at the same time
                    c.getOutputStream().write(big);
                    c.shutdownOutput();
                    r.join();
                    check(Arrays.equals(got.get(), big), "round " + round + ": 300 KB echoed intact, ends with close_notify");
                    if (round == 1) check(c.resumed(), "second connection resumed");
                }
            }
            t.join();
        }

        // truncation without close_notify is an error
        try (TlsServerSocket srv = new TlsServerSocket("127.0.0.1", 0, sc)) {
            Thread t = new Thread(() -> {
                try {
                    TlsSocket s = srv.accept(5000);
                    s.getOutputStream().write("partial".getBytes());
                    s.socket().close();   // no close_notify
                } catch (IOException e) { e.printStackTrace(); }
            });
            t.start();
            try (TlsSocket c = Net.connect("127.0.0.1", srv.getLocalPort(), cc, "ferro.test", 5000)) {
                byte[] b = new byte[100];
                int n = c.getInputStream().read(b);
                boolean threw = false;
                try { c.getInputStream().read(b); } catch (IOException e) { threw = true; }
                check(n == 7 && threw, "connection cut without close_notify: IOException, not end-of-stream");
            }
            t.join();
        }

        // timeout during the handshake; wrong name; refused port
        try (TlsServerSocket srv = new TlsServerSocket("127.0.0.1", 0, sc)) {
            Thread t = new Thread(() -> { try (TlsSocket s = srv.accept(0)) { Thread.sleep(800); } catch (Exception ignored) { } });
            t.start();
            long t0 = System.nanoTime();
            boolean to = false;
            try { Net.connect("127.0.0.1", srv.getLocalPort(), cc, "ferro.test", 200).close(); } catch (SocketTimeoutException e) { to = true; }
            check(to && (System.nanoTime() - t0) / 1_000_000 < 700, "silent server: SocketTimeoutException after the timeout");
            t.join();
        }
        try (TlsServerSocket srv = new TlsServerSocket("127.0.0.1", 0, sc)) {
            Thread t = new Thread(() -> { try (TlsSocket s = srv.accept(3000)) { s.handshake(); } catch (Exception ignored) { } });
            t.start();
            boolean bad = false;
            try { Net.connect("127.0.0.1", srv.getLocalPort(), cc, "wrong.test", 3000).close(); } catch (IOException e) { bad = true; }
            check(bad, "certificate for another name refused");
            t.join();
        }
        boolean refused = false;
        try { Net.connect("127.0.0.1", 1, cc, "ferro.test", 1000); } catch (IOException e) { refused = true; }
        check(refused, "closed port: IOException");

        // HTTPS server and client: GET, POST, keep-alive (two requests on one connection), 404 via handler
        try (HttpsServer http = new HttpsServer("127.0.0.1", 0, sc, req -> {
            if (req.path().split("\\?")[0].equals("/hello")) return new Response(200, Map.of("Content-Type", "text/plain"), "hello".getBytes());
            if (req.method().equals("POST")) return new Response(200, Map.of(), ("got " + req.text().length() + " bytes").getBytes());
            return new Response(404, Map.of("X-Test", "yes"), "nope".getBytes());
        })) {
            String base = "https://127.0.0.1:" + http.getLocalPort();
            Response r = Net.httpsGet(cc, base + "/hello?x=1", "ferro.test", 5000);
            check(r.status() == 200 && r.text().equals("hello") && "text/plain".equals(r.header("Content-Type")), "https GET");
            Response r2 = Net.httpsRequest(cc, "POST", base + "/up", null, new byte[50_000], "ferro.test", 5000);
            check(r2.status() == 200 && r2.text().equals("got 50000 bytes"), "https POST 50 KB");
            Response r3 = Net.httpsGet(cc, base + "/missing", "ferro.test", 5000);
            check(r3.status() == 404 && "yes".equals(r3.header("x-test")), "404 with header");
            try (TlsSocket c = Net.connect("127.0.0.1", http.getLocalPort(), cc, "ferro.test", 5000)) {
                OutputStream o = c.getOutputStream();
                BufferedReader in = new BufferedReader(new InputStreamReader(c.getInputStream(), StandardCharsets.ISO_8859_1));
                int ok = 0;
                for (int i = 0; i < 2; i++) {
                    o.write("GET /hello HTTP/1.1\r\nHost: x\r\n\r\n".getBytes());
                    o.flush();
                    String st = in.readLine();
                    int len = 0;
                    for (String l; (l = in.readLine()) != null && !l.isEmpty();) if (l.toLowerCase().startsWith("content-length:")) len = Integer.parseInt(l.substring(15).trim());
                    char[] body = new char[len];
                    in.read(body);
                    if (st.contains("200") && new String(body).equals("hello")) ok++;
                }
                check(ok == 2, "keep-alive: two requests on one TLS connection");
            }
        }
        roots.close();
        System.out.println(failures == 0 ? "ALL PASS" : failures + " FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}

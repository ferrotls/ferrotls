package dev.ferrotls;

import dev.ferrotls.FerroTls.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Function;

/**
 * Socket-style layer over the sans-IO {@link FerroTls.Session}: a TLS socket with InputStream/OutputStream, a server socket, an HTTPS
 * client and a small HTTPS server. Blocking I/O on {@link java.net.Socket}; timeouts are the socket's SO_TIMEOUT.
 *
 * <p>One reader and one writer thread per {@link TlsSocket} are safe (the session is guarded by a lock; the socket read happens outside it).
 * {@code read()} returns -1 only after the peer's close_notify; a connection that ends without it throws an {@link IOException}
 * (truncation attack). Not here: NIO/selector use, HTTP/2, redirects, connection pools.
 */
public final class Net {
    private Net() {}

    /** A TLS connection over a connected socket. */
    public static final class TlsSocket implements AutoCloseable {
        private final Socket sock;
        private final Session session;
        private final InputStream rawIn;
        private final OutputStream rawOut;
        private final Object lock = new Object();
        private final byte[] inbuf = new byte[16384 + 64];
        private byte[] pending = new byte[0];
        private int pendingPos = 0;
        private boolean eofSeen = false, sentClose = false, closed = false;
        private final TlsIn in = new TlsIn();
        private final TlsOut out = new TlsOut();

        TlsSocket(Socket sock, Session session) throws IOException {
            this.sock = sock;
            this.session = session;
            this.rawIn = sock.getInputStream();
            this.rawOut = sock.getOutputStream();
            sock.setTcpNoDelay(true);
        }

        public InputStream getInputStream() { return in; }
        public OutputStream getOutputStream() { return out; }
        /** Milliseconds a read may wait for the network (0 = forever). A timeout throws {@link SocketTimeoutException}. */
        public void setSoTimeout(int ms) throws SocketException { sock.setSoTimeout(ms); }
        public Socket socket() { return sock; }
        public Session session() { return session; }
        public String protocol() { synchronized (lock) { return session.protocol(); } }
        public boolean resumed() { synchronized (lock) { return session.resumed(); } }
        /** The negotiated ALPN protocol, or null. */
        public String applicationProtocol() {
            synchronized (lock) { byte[] a = session.alpn(); return a == null || a.length == 0 ? null : new String(a, StandardCharsets.US_ASCII); }
        }
        /** The server name the client sent (server side), or null. */
        public String serverName() { synchronized (lock) { return session.serverName(); } }

        /** Runs the handshake (read and write do it on demand). */
        public void handshake() throws IOException {
            flush();
            for (;;) {
                synchronized (lock) { if (!session.handshaking()) break; }
                receive();
            }
            flush();
        }

        private void flush() throws IOException {
            synchronized (lock) {
                try {
                    byte[] o = session.takeOutput();
                    if (o.length > 0) { rawOut.write(o); rawOut.flush(); }
                } catch (FerroException e) { throw new IOException(e.getMessage(), e); }
            }
        }

        /** Reads from the network and feeds the session. A peer that closes without close_notify becomes an error on the next session read. */
        private void receive() throws IOException {
            if (eofSeen) { synchronized (lock) { advanceLocked(); } return; }
            int n = rawIn.read(inbuf);   // outside the lock: a blocked read does not stop a writer
            synchronized (lock) {
                try {
                    if (n < 0) { eofSeen = true; session.feedEof(); }
                    else session.feed(Arrays.copyOf(inbuf, n));
                    advanceLocked();
                } catch (FerroException e) { throw new IOException(e.getMessage(), e); }
            }
        }

        private void advanceLocked() throws IOException {
            try {
                session.advance();
                byte[] o = session.takeOutput();
                if (o.length > 0) { rawOut.write(o); rawOut.flush(); }
            } catch (FerroException e) { throw new IOException(e.getMessage(), e); }
        }

        private int readInto(byte[] b, int off, int len) throws IOException {
            if (len == 0) return 0;
            handshake();
            for (;;) {
                if (pendingPos < pending.length) {
                    int k = Math.min(len, pending.length - pendingPos);
                    System.arraycopy(pending, pendingPos, b, off, k);
                    pendingPos += k;
                    return k;
                }
                ReadResult r;
                synchronized (lock) {
                    try { r = session.read(); } catch (FerroException e) { throw new IOException(e.getMessage(), e); }
                    byte[] o = session.takeOutput();
                    if (o.length > 0) { rawOut.write(o); rawOut.flush(); }
                }
                if (r.data().length > 0) { pending = r.data(); pendingPos = 0; continue; }
                if (r.status() == FerroTls.CLEAN_EOF) return -1;
                receive();   // WANT_INPUT
            }
        }

        private void writeAll(byte[] b, int off, int len) throws IOException {
            handshake();
            synchronized (lock) {
                try {
                    for (int p = 0; p < len; p += 16384) {
                        session.write(Arrays.copyOfRange(b, off + p, off + Math.min(len, p + 16384)));
                        byte[] o = session.takeOutput();
                        rawOut.write(o);
                    }
                    rawOut.flush();
                } catch (FerroException e) { throw new IOException(e.getMessage(), e); }
            }
        }

        /** Sends close_notify and half-closes the TCP connection; reading stays possible until the peer closes. */
        public void shutdownOutput() throws IOException {
            synchronized (lock) {
                if (sentClose) return;
                sentClose = true;
                try { session.closeNotify(); } catch (FerroException e) { throw new IOException(e.getMessage(), e); }
                byte[] o = session.takeOutput();
                if (o.length > 0) { rawOut.write(o); rawOut.flush(); }
                sock.shutdownOutput();
            }
        }

        /** Sends close_notify (best effort), closes the socket and frees the session. */
        @Override public void close() throws IOException {
            synchronized (lock) {
                if (closed) return;
                closed = true;
                try { if (!sentClose) { sentClose = true; if (!session.handshaking()) { session.closeNotify(); byte[] o = session.takeOutput(); if (o.length > 0) rawOut.write(o); } } } catch (Exception ignored) { }
                try { sock.close(); } finally { session.close(); }
            }
        }

        private final class TlsIn extends InputStream {
            @Override public int read() throws IOException { byte[] one = new byte[1]; int n = readInto(one, 0, 1); return n < 0 ? -1 : one[0] & 0xff; }
            @Override public int read(byte[] b, int off, int len) throws IOException { return readInto(b, off, len); }
        }
        private final class TlsOut extends OutputStream {
            @Override public void write(int b) throws IOException { writeAll(new byte[] {(byte) b}, 0, 1); }
            @Override public void write(byte[] b, int off, int len) throws IOException { writeAll(b, off, len); }
            @Override public void flush() throws IOException { Net.TlsSocket.this.flush(); }
            @Override public void close() throws IOException { shutdownOutput(); }
        }
    }

    /**
     * Connects and runs the handshake. {@code serverName} is the name checked against the certificate and sent as SNI (default: host).
     * {@code timeoutMs} bounds connect and later reads (0 = no limit).
     */
    public static TlsSocket connect(String host, int port, ClientConfig cfg, String serverName, int timeoutMs) throws IOException {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress(host, port), Math.max(0, timeoutMs));
            s.setSoTimeout(Math.max(0, timeoutMs));
            TlsSocket t = new TlsSocket(s, Session.client(cfg, serverName == null || serverName.isEmpty() ? host : serverName));
            try { t.handshake(); } catch (IOException | RuntimeException e) { t.close(); throw e; }
            return t;
        } catch (IOException | RuntimeException e) {
            s.close();
            throw e;
        }
    }
    public static TlsSocket connect(String host, int port, ClientConfig cfg) throws IOException { return connect(host, port, cfg, null, 0); }

    /** A listening socket that hands out {@link TlsSocket}s whose handshake runs on first use, so a slow client stalls only its own thread. */
    public static final class TlsServerSocket implements AutoCloseable {
        private final ServerSocket ss;
        private final ServerConfig cfg;
        public TlsServerSocket(String host, int port, ServerConfig cfg) throws IOException {
            this.cfg = cfg;
            this.ss = new ServerSocket();
            ss.setReuseAddress(true);
            ss.bind(host == null || host.isEmpty() ? new InetSocketAddress(port) : new InetSocketAddress(host, port), 128);
        }
        public int getLocalPort() { return ss.getLocalPort(); }
        public TlsSocket accept(int timeoutMs) throws IOException {
            Socket s = ss.accept();
            s.setSoTimeout(Math.max(0, timeoutMs));
            return new TlsSocket(s, Session.server(cfg));
        }
        public TlsSocket accept() throws IOException { return accept(0); }
        @Override public void close() throws IOException { ss.close(); }
    }

    // ---- HTTP

    public record Response(int status, Map<String, String> headers, byte[] body) {
        public String text() { return new String(body, StandardCharsets.UTF_8); }
        public String header(String name) { return headers.get(name.toLowerCase(Locale.ROOT)); }
    }
    public record Request(String method, String path, Map<String, String> headers, byte[] body) {
        public String text() { return new String(body, StandardCharsets.UTF_8); }
    }

    private static String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int c; (c = in.read()) >= 0 && sb.length() < 65536;) {
            sb.append((char) c);
            if (c == '\n') break;
        }
        return sb.toString();
    }
    private static byte[] readN(InputStream in, long n, long max) throws IOException {
        if (n > max) throw new IOException("body too large");
        byte[] b = new byte[(int) n];
        for (int got = 0; got < n;) { int k = in.read(b, got, (int) n - got); if (k < 0) throw new IOException("body shorter than announced"); got += k; }
        return b;
    }
    private static Map<String, String> readHeaders(InputStream in) throws IOException {
        Map<String, String> h = new LinkedHashMap<>();
        for (int i = 0;; i++) {
            String l = readLine(in);
            if (l.isEmpty()) throw new IOException("connection ended inside the headers");
            l = l.strip();
            if (l.isEmpty()) return h;
            if (i > 200) throw new IOException("too many headers");
            int c = l.indexOf(':');
            if (c < 0) throw new IOException("bad header line");
            h.putIfAbsent(l.substring(0, c).toLowerCase(Locale.ROOT), l.substring(c + 1).strip());
        }
    }
    private static byte[] readBody(InputStream in, Map<String, String> h, boolean untilCloseAllowed, long max) throws IOException {
        String te = h.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT);
        if (te.contains("chunked")) {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            for (;;) {
                String sz = readLine(in).strip();
                if (sz.isEmpty()) throw new IOException("bad chunk");
                long n = Long.parseLong(sz.split(";")[0], 16);
                if (n == 0) break;
                if (o.size() + n > max) throw new IOException("body too large");
                o.write(readN(in, n, max));
                readLine(in);
            }
            while (!readLine(in).strip().isEmpty()) { }
            return o.toByteArray();
        }
        String cl = h.get("content-length");
        if (cl != null) return readN(in, Long.parseLong(cl.strip()), max);
        if (!untilCloseAllowed) return new byte[0];
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[16384];
        for (int k; (k = in.read(b)) >= 0;) { if (o.size() + k > max) throw new IOException("body too large"); o.write(b, 0, k); }
        return o.toByteArray();
    }

    /** One HTTP/1.1 request over TLS ("Connection: close"). url = https://host[:port]/path. */
    public static Response httpsRequest(ClientConfig cfg, String method, String url, Map<String, String> headers, byte[] body, String serverName, int timeoutMs) throws IOException {
        URI u = URI.create(url);
        if (!"https".equals(u.getScheme())) throw new IllegalArgumentException("the URL must start with https://");
        int port = u.getPort() < 0 ? 443 : u.getPort();
        String path = (u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath()) + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
        try (TlsSocket t = connect(u.getHost(), port, cfg, serverName, timeoutMs)) {
            StringBuilder req = new StringBuilder(method + " " + path + " HTTP/1.1\r\nHost: " + u.getHost() + (u.getPort() < 0 ? "" : ":" + port)
                    + "\r\nUser-Agent: ferrotls-java\r\nAccept: */*\r\nConnection: close\r\n");
            if (headers != null) headers.forEach((k, v) -> req.append(k).append(": ").append(v).append("\r\n"));
            byte[] b = body == null ? new byte[0] : body;
            if (b.length > 0 || method.equals("POST") || method.equals("PUT")) req.append("Content-Length: ").append(b.length).append("\r\n");
            req.append("\r\n");
            OutputStream o = t.getOutputStream();
            o.write(req.toString().getBytes(StandardCharsets.ISO_8859_1));
            if (b.length > 0) o.write(b);
            o.flush();
            InputStream in = t.getInputStream();
            String status = readLine(in);
            if (!status.startsWith("HTTP/")) throw new IOException("not an HTTP response");
            String[] parts = status.strip().split(" ", 3);
            Map<String, String> h = readHeaders(in);
            return new Response(Integer.parseInt(parts[1]), h, readBody(in, h, true, 64L << 20));
        }
    }
    public static Response httpsGet(ClientConfig cfg, String url, String serverName, int timeoutMs) throws IOException {
        return httpsRequest(cfg, "GET", url, null, null, serverName, timeoutMs);
    }

    /** A small HTTPS/1.1 server: one thread per connection, keep-alive until the client closes or sends "Connection: close". */
    public static final class HttpsServer implements AutoCloseable {
        private final TlsServerSocket server;
        private final ExecutorService pool = Executors.newCachedThreadPool(r -> { Thread t = new Thread(r, "ferrotls-https"); t.setDaemon(true); return t; });
        private final Function<Request, Response> handler;
        private final Thread acceptor;
        private volatile boolean stopped = false;

        public HttpsServer(String host, int port, ServerConfig cfg, Function<Request, Response> handler) throws IOException {
            this.server = new TlsServerSocket(host, port, cfg);
            this.handler = handler;
            this.acceptor = new Thread(this::acceptLoop, "ferrotls-https-accept");
            acceptor.setDaemon(true);
            acceptor.start();
        }
        public int getLocalPort() { return server.getLocalPort(); }

        private void acceptLoop() {
            while (!stopped) {
                try {
                    TlsSocket t = server.accept(10_000);
                    pool.execute(() -> serve(t));
                } catch (IOException e) { if (stopped) return; }
            }
        }

        private void serve(TlsSocket t) {
            try (t) {
                InputStream in = t.getInputStream();
                OutputStream out = t.getOutputStream();
                for (;;) {
                    String line = readLine(in);
                    if (line.isEmpty()) return;
                    String[] p = line.strip().split(" ");
                    if (p.length < 3) return;
                    Map<String, String> h = readHeaders(in);
                    byte[] body = readBody(in, h, false, 16L << 20);
                    Response r;
                    try { r = handler.apply(new Request(p[0], p[1], h, body)); }
                    catch (RuntimeException e) { r = new Response(500, Map.of(), "internal error".getBytes(StandardCharsets.UTF_8)); }
                    boolean close = "close".equalsIgnoreCase(h.get("connection"));
                    StringBuilder sb = new StringBuilder("HTTP/1.1 " + r.status() + " " + (r.status() == 200 ? "OK" : "Status") + "\r\n");
                    r.headers().forEach((k, v) -> sb.append(k).append(": ").append(v).append("\r\n"));
                    sb.append("Content-Length: ").append(r.body().length).append("\r\nConnection: ").append(close ? "close" : "keep-alive").append("\r\n\r\n");
                    out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
                    out.write(r.body());
                    out.flush();
                    if (close) { t.shutdownOutput(); return; }
                }
            } catch (IOException | RuntimeException ignored) { }
        }

        @Override public void close() throws IOException { stopped = true; server.close(); pool.shutdownNow(); }
    }
}

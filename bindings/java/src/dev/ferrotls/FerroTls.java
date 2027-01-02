package dev.ferrotls;

// FerroTLS Java binding (java.lang.foreign / Panama) over include/ferrotls.h. Sans-IO.
// JDK 21 needs --enable-preview; JDK 22+ needs nothing (the API is final). No JNI, no native glue code.
// Certificate verification cannot be disabled through this API. One object, one thread at a time.

import java.lang.foreign.AddressLayout;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

public final class FerroTls {
    private FerroTls() {}

    public static final int OK = 0, WANT_INPUT = 1, CLEAN_EOF = 2, NONE = 3, REPLY = 4;
    public static final int ERR_ARGUMENT = -1, ERR_PEER_INCOMPATIBLE = -6, ERR_BUFFER_TOO_SMALL = -9, ERR_TIMEOUT = -13, ERR_TOO_LARGE = -14;

    public static final class FerroException extends RuntimeException {
        public final int status;
        public FerroException(int status, String message) {
            super("ferrotls: " + message + " (status " + status + ")");
            this.status = status;
        }
    }

    private static final ValueLayout.OfInt I = ValueLayout.JAVA_INT;
    private static final ValueLayout.OfLong Z = ValueLayout.JAVA_LONG; // size_t on 64-bit targets
    private static final AddressLayout A = ValueLayout.ADDRESS;
    private static final ValueLayout.OfLong L = ValueLayout.JAVA_LONG; // uint64_t
    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup LOOKUP = SymbolLookup.libraryLookup(libraryPath(), Arena.global());

    private static Path libraryPath() {
        String env = System.getenv("FERROTLS_LIB");
        if (env != null && !env.isEmpty()) return Path.of(env);
        String os = System.getProperty("os.name", "").toLowerCase();
        String name = os.contains("win") ? "ferrotls.dll" : os.contains("mac") ? "libferrotls.dylib" : "libferrotls.so";
        return Path.of("target", "release", name).toAbsolutePath();
    }

    private static MethodHandle fn(String name, MemoryLayout ret, MemoryLayout... args) {
        MemorySegment sym = LOOKUP.find(name).orElseThrow(() -> new UnsatisfiedLinkError(name));
        return LINKER.downcallHandle(sym, ret == null ? FunctionDescriptor.ofVoid(args) : FunctionDescriptor.of(ret, args));
    }

    private static final MethodHandle ABI = fn("ferrotls_abi_version", I);
    private static final MethodHandle VER = fn("ferrotls_version", A);
    private static final MethodHandle LAST = fn("ferrotls_last_error_message", I, A, Z, A);
    private static final MethodHandle ROOTS_NEW = fn("ferrotls_roots_new", I, A);
    private static final MethodHandle ROOTS_ADD = fn("ferrotls_roots_add_pem", I, A, A, Z, A, A);
    private static final MethodHandle ROOTS_FREE = fn("ferrotls_roots_free", null, A);
    private static final MethodHandle SID_NEW = fn("ferrotls_server_identity_from_pem", I, A, Z, A, Z, A);
    private static final MethodHandle SID_FREE = fn("ferrotls_server_identity_free", null, A);
    private static final MethodHandle SC_RESOLVER = fn("ferrotls_server_config_set_cert_resolver", I, A, A, A);
    private static final MethodHandle S_SNAME = fn("ferrotls_session_server_name", I, A, A, Z, A);
    private static final MethodHandle CA_NEW = fn("ferrotls_ca_create", I, A, I, A, Z, A);
    private static final MethodHandle CA_LOAD = fn("ferrotls_ca_from_pem", I, A, Z, A, Z, A);
    private static final MethodHandle CA_CERT = fn("ferrotls_ca_cert_pem", I, A, A, Z, A);
    private static final MethodHandle CA_KEY = fn("ferrotls_ca_key_pem", I, A, A, Z, A);
    private static final MethodHandle CA_LEAF = fn("ferrotls_ca_issue_leaf", I, A, A, Z, I, A, Z, A, A, Z, A);
    private static final MethodHandle CA_FREE = fn("ferrotls_ca_free", null, A);
    private static final MethodHandle CC_DC = fn("ferrotls_client_config_offer_delegated_credentials", I, A);
    private static final MethodHandle SC_DC = fn("ferrotls_server_config_set_delegated_credential", I, A, A, Z, A, Z);
    private static final MethodHandle DC_ISSUE = fn("ferrotls_delegated_credential_issue", I, A, Z, A, Z, I, A, Z, A, A, Z, A);
    private static final MethodHandle S_DC = fn("ferrotls_session_delegated_credential", I, A);
    private static final MethodHandle CC_NEW = fn("ferrotls_client_config_new", I, A, A);
    private static final MethodHandle CC_PSKONLY = fn("ferrotls_client_config_new_psk_only", I, A);
    private static final MethodHandle CC_PSK = fn("ferrotls_client_config_set_external_psk_ke", I, A, A, Z, A, Z, I, I);
    private static final MethodHandle SC_PSKONLY = fn("ferrotls_server_config_new_psk_only", I, A);
    private static final MethodHandle SC_PSK = fn("ferrotls_server_config_add_external_psk_ke", I, A, A, Z, A, Z, I, I);
    private static final MethodHandle D_USEDPSK = fn("ferrotls_dtls_used_external_psk", I, A);
    private static final MethodHandle D_PSKKE = fn("ferrotls_dtls_psk_ke", I, A);
    private static final MethodHandle D_PSKID = fn("ferrotls_dtls_psk_identity", I, A, A, Z, A);
    private static final MethodHandle CC_ALPN = fn("ferrotls_client_config_set_alpn", I, A, A, A, Z);
    private static final MethodHandle CC_13 = fn("ferrotls_client_config_set_tls13_only", I, A);
    private static final MethodHandle CC_ADDID = fn("ferrotls_client_config_add_identity_pem", I, A, A, Z, A, Z);
    private static final MethodHandle CC_RESOLVER = fn("ferrotls_client_config_set_cert_resolver", I, A, A, A);
    private static final MethodHandle ID_NEW = fn("ferrotls_identity_from_pem", I, A, Z, A, Z, A);
    private static final MethodHandle ID_FREE = fn("ferrotls_identity_free", null, A);
    private static final MethodHandle CC_FREE = fn("ferrotls_client_config_free", null, A);
    private static final MethodHandle SC_NEW = fn("ferrotls_server_config_new", I, A, Z, A, Z, A);
    private static final MethodHandle SC_ALPN = fn("ferrotls_server_config_set_alpn", I, A, A, A, Z);
    private static final MethodHandle SC_13 = fn("ferrotls_server_config_set_tls13_only", I, A);
    private static final MethodHandle SC_EARLY = fn("ferrotls_server_config_enable_early_data", I, A, I);
    private static final MethodHandle SC_TIX = fn("ferrotls_server_config_enable_session_tickets", I, A, I);
    private static final MethodHandle SC_CACHE = fn("ferrotls_server_config_enable_session_cache", I, A, Z, I, I);
    private static final MethodHandle SC_REPLAY = fn("ferrotls_server_config_enable_ticket_replay_protection", I, A, Z);
    private static final MethodHandle SC_COOKIES = fn("ferrotls_server_config_enable_retry_cookies", I, A, A, Z, I, I);
    private static final MethodHandle SC_STATELESS = fn("ferrotls_server_config_stateless_hello_retry", I, A, A, Z, A, Z, A);
    private static final MethodHandle S_RCA = fn("ferrotls_session_request_client_auth", I, A);
    private static final MethodHandle S_PAS = fn("ferrotls_session_post_auth_state", I, A);
    private static final MethodHandle SC_AUTH = fn("ferrotls_server_config_set_client_auth", I, A, A, I);
    private static final MethodHandle S_NCERTS = fn("ferrotls_session_peer_certificate_count", Z, A);
    private static final MethodHandle SC_FREE = fn("ferrotls_server_config_free", null, A);
    private static final MethodHandle CS_NEW = fn("ferrotls_client_session_new", I, A, A, A);
    private static final MethodHandle SS_NEW = fn("ferrotls_server_session_new", I, A, A);
    private static final MethodHandle S_FREE = fn("ferrotls_session_free", null, A);
    private static final MethodHandle S_FEED = fn("ferrotls_session_feed", I, A, A, Z);
    private static final MethodHandle S_EOF = fn("ferrotls_session_feed_eof", I, A);
    private static final MethodHandle S_ADV = fn("ferrotls_session_advance", I, A);
    private static final MethodHandle S_OUTLEN = fn("ferrotls_session_output_len", Z, A);
    private static final MethodHandle S_TAKE = fn("ferrotls_session_take_output", I, A, A, Z, A);
    private static final MethodHandle S_READ = fn("ferrotls_session_read", I, A, A, Z, A);
    private static final MethodHandle S_WRITE = fn("ferrotls_session_write", I, A, A, Z);
    private static final MethodHandle S_CLOSE = fn("ferrotls_session_close", I, A);
    private static final MethodHandle S_HS = fn("ferrotls_session_is_handshaking", I, A);
    private static final MethodHandle S_ALPN = fn("ferrotls_session_alpn", I, A, A, Z, A);
    private static final MethodHandle S_PROTO = fn("ferrotls_session_protocol", A, A);
    private static final MethodHandle S_RESUMED = fn("ferrotls_session_resumed", I, A);
    private static final MethodHandle CC_PINNED = fn("ferrotls_client_config_new_for_pinned_peers", I, A);
    private static final MethodHandle D_CLIENT = fn("ferrotls_dtls_client_new", I, A, A, I, A, L, A);
    private static final MethodHandle D_FREE = fn("ferrotls_dtls_free", null, A);
    private static final MethodHandle DL_NEW = fn("ferrotls_dtls_listener_new", I, A, A, L, A);
    private static final MethodHandle DL_FREE = fn("ferrotls_dtls_listener_free", null, A);
    private static final MethodHandle DL_ACCEPT = fn("ferrotls_dtls_listener_accept", I, A, A, Z, A, Z, L, A, Z, A, A);
    private static final MethodHandle D_HANDLE = fn("ferrotls_dtls_handle_datagram", I, A, A, Z, L);
    private static final MethodHandle D_TIMEOUT = fn("ferrotls_dtls_handle_timeout", I, A, L);
    private static final MethodHandle D_TX = fn("ferrotls_dtls_poll_transmit", I, A, A, Z, A);
    private static final MethodHandle D_DEADLINE = fn("ferrotls_dtls_poll_timeout", I, A, L, A);
    private static final MethodHandle D_WRITE = fn("ferrotls_dtls_write", I, A, A, Z);
    private static final MethodHandle D_READ = fn("ferrotls_dtls_read", I, A, A, Z, A);
    private static final MethodHandle D_CLOSE = fn("ferrotls_dtls_close", I, A);
    private static final MethodHandle D_KU = fn("ferrotls_dtls_key_update", I, A, I);
    private static final MethodHandle D_RCA = fn("ferrotls_dtls_request_client_auth", I, A);
    private static final MethodHandle D_PAS = fn("ferrotls_dtls_post_auth_state", I, A);
    private static final MethodHandle D_HS = fn("ferrotls_dtls_is_handshaking", I, A);
    private static final MethodHandle D_ALERT = fn("ferrotls_dtls_peer_alert", I, A);
    private static final MethodHandle D_CLIENT_EARLY = fn("ferrotls_dtls_client_new_early", I, A, A, A, A, Z, L, A);
    private static final MethodHandle D_EARLY_OFF = fn("ferrotls_dtls_early_data_offered", I, A);
    private static final MethodHandle D_EARLY_ACC = fn("ferrotls_dtls_early_data_accepted", I, A);
    private static final MethodHandle D_READ_EARLY = fn("ferrotls_dtls_read_early", I, A, A, Z, A);
    private static final MethodHandle D_RESUMED = fn("ferrotls_dtls_resumed", I, A);
    private static final MethodHandle D_PROTO = fn("ferrotls_dtls_protocol", A, A);
    private static final MethodHandle D_ALPN = fn("ferrotls_dtls_alpn", I, A, A, Z, A);
    private static final MethodHandle D_CID = fn("ferrotls_dtls_connection_id", I, A, A, Z, A);
    private static final MethodHandle D_PCID = fn("ferrotls_dtls_peer_connection_id", I, A, A, Z, A);
    private static final MethodHandle D_REQCID = fn("ferrotls_dtls_request_connection_ids", I, A, I);
    private static final MethodHandle D_PROVCID = fn("ferrotls_dtls_provide_connection_ids", I, A, Z, I);
    private static final MethodHandle D_SPARECID = fn("ferrotls_dtls_spare_connection_ids", Z, A);
    private static final MethodHandle D_NEXTCID = fn("ferrotls_dtls_use_next_connection_id", I, A);
    private static final MethodHandle D_RETCID = fn("ferrotls_dtls_retired_connection_ids", Z, A);
    private static final MethodHandle D_NCID = fn("ferrotls_dtls_connection_id_count", Z, A);
    private static final MethodHandle D_CIDAT = fn("ferrotls_dtls_connection_id_at", I, A, Z, A, Z, A);
    private static final MethodHandle D_DCID = fn("ferrotls_dtls_datagram_connection_id", I, A, Z, Z, A, Z, A);
    private static final MethodHandle D_NCERTS = fn("ferrotls_dtls_peer_certificate_count", Z, A);
    private static final MethodHandle D_CERT = fn("ferrotls_dtls_peer_certificate", I, A, Z, A, Z, A);
    private static final MethodHandle D_EXPORT = fn("ferrotls_dtls_export_keying_material", I, A, A, Z, A, Z, A, Z);
    private static final MethodHandle D_SRTP_PROFILE = fn("ferrotls_dtls_srtp_profile", I, A);
    private static final MethodHandle D_SRTP_KEYS = fn("ferrotls_dtls_srtp_keys", I, A, A);
    private static final MethodHandle SRTP_WIPE = fn("ferrotls_srtp_keys_wipe", null, A);

    private static Object call(MethodHandle h, Object... args) {
        try {
            return h.invokeWithArguments(args);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    private static int ci(MethodHandle h, Object... args) { return (Integer) call(h, args); }

    private static String cString(MemorySegment p) {
        if (p.equals(MemorySegment.NULL) || p.address() == 0) return null;
        MemorySegment s = p.reinterpret(4096);
        int n = 0;
        while (n < 4096 && s.get(ValueLayout.JAVA_BYTE, n) != 0) n++;
        return new String(s.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
    }

    private static MemorySegment bytes(Arena a, byte[] b) {
        MemorySegment s = a.allocate(Math.max(b.length, 1), 1);
        MemorySegment.copy(b, 0, s, ValueLayout.JAVA_BYTE, 0, b.length);
        return s;
    }

    private static MemorySegment cstr(Arena a, String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        MemorySegment seg = a.allocate(b.length + 1, 1);
        MemorySegment.copy(b, 0, seg, ValueLayout.JAVA_BYTE, 0, b.length);
        seg.set(ValueLayout.JAVA_BYTE, b.length, (byte) 0);
        return seg;
    }

    private static int check(int st) {
        if (st >= 0) return st;
        try (Arena a = Arena.ofConfined()) {
            MemorySegment need = a.allocate(8, 8);
            call(LAST, MemorySegment.NULL, 0L, need);
            long n = need.get(Z, 0);
            String msg = "";
            if (n > 0) {
                MemorySegment buf = a.allocate(n, 1);
                call(LAST, buf, n, need);
                msg = new String(buf.asSlice(0, need.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
            }
            throw new FerroException(st, msg);
        }
    }

    private static MemorySegment create(java.util.function.Function<MemorySegment, Integer> f) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(8, 8);
            check(f.apply(out));
            return out.get(A, 0);
        }
    }

    private static void alpn(MethodHandle h, MemorySegment cfg, String[] protos) {
        try (Arena a = Arena.ofConfined()) {
            int n = protos.length;
            MemorySegment ptrs = a.allocate(8L * Math.max(n, 1), 8);
            MemorySegment lens = a.allocate(8L * Math.max(n, 1), 8);
            for (int i = 0; i < n; i++) {
                byte[] b = protos[i].getBytes(StandardCharsets.US_ASCII);
                ptrs.setAtIndex(A, i, bytes(a, b));
                lens.setAtIndex(Z, i, b.length);
            }
            check(ci(h, cfg, ptrs, lens, (long) n));
        }
    }

    public static int abiVersion() { return (Integer) call(ABI); }
    public static String version() { return cString((MemorySegment) call(VER)); }

    public static final class Roots implements AutoCloseable {
        MemorySegment h;
        public Roots() { h = create(o -> ci(ROOTS_NEW, o)); }
        public int addPem(byte[] pem) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment added = a.allocate(8, 8), skipped = a.allocate(8, 8);
                check(ci(ROOTS_ADD, h, bytes(a, pem), (long) pem.length, added, skipped));
                return (int) added.get(Z, 0);
            }
        }
        @Override public void close() { if (h != null) { call(ROOTS_FREE, h); h = null; } }
    }

    /** A client certificate chain and private key (PEM), checked when loaded. Keep it reachable while a resolver may return it. */
    public static final class Identity implements AutoCloseable {
        MemorySegment h;
        public Identity(byte[] certPem, byte[] keyPem) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment c = bytes(a, certPem), k = bytes(a, keyPem);
                h = create(o -> ci(ID_NEW, c, (long) certPem.length, k, (long) keyPem.length, o));
            }
        }
        @Override public void close() { if (h != null) { call(ID_FREE, h); h = null; } }
    }

    /** Chooses the client certificate: return an Identity, or null to send no certificate (final). */
    @FunctionalInterface
    public interface CertResolver { Identity select(int[] sigAlgs, byte[][] authorities); }

    static int pskMode(String mode) {
        return switch (mode) {
            case "dhe" -> 0;
            case "dhe_or_ke" -> 1;
            case "ke_only" -> 2;
            default -> throw new IllegalArgumentException("mode must be dhe, dhe_or_ke or ke_only");
        };
    }

    /** A server certificate chain and private key (PEM), checked when loaded; for {@link ServerConfig#setCertResolver}. Keep it reachable while a resolver may return it. */
    public static final class ServerIdentity implements AutoCloseable {
        MemorySegment h;
        public ServerIdentity(byte[] certPem, byte[] keyPem) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment c = bytes(a, certPem), k = bytes(a, keyPem);
                h = create(o -> ci(SID_NEW, c, (long) certPem.length, k, (long) keyPem.length, o));
            }
        }
        @Override public void close() { if (h != null) { call(SID_FREE, h); h = null; } }
    }

    /** Chooses the server certificate from the ClientHello: serverName is the lower-case SNI name (null when the client sent none or an IP literal),
     *  alpn the protocols it offered. Return an identity, or null for "no opinion" (the config's own certificate is served). */
    @FunctionalInterface
    public interface ServerCertResolver { ServerIdentity select(String serverName, byte[][] alpn); }

    /** Output with the (buf, cap, needed) protocol, retried once with the reported size. */
    private interface SizedCall { int run(MemorySegment buf, long cap, MemorySegment need); }
    private static byte[] sized(SizedCall f) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment need = a.allocate(8, 8);
            int st = f.run(MemorySegment.NULL, 0L, need);
            if (st != 0 && st != -9) check(st);
            long n = need.get(Z, 0);
            MemorySegment buf = a.allocate(Math.max(n, 1), 1);
            check(f.run(buf, n, need));
            return buf.asSlice(0, need.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE);
        }
    }

    private static MemorySegment cstrings(Arena a, java.util.List<String> list) {
        MemorySegment arr = a.allocate(Math.max(8L * list.size(), 8), 8);
        for (int i = 0; i < list.size(); i++) arr.set(A, 8L * i, cstr(a, list.get(i)));
        return arr;
    }

    /** A local P-256 certificate authority that signs TLS server certificates. Holds the private key: keep it secret. */
    public static final class CertificateAuthority implements AutoCloseable {
        MemorySegment h;
        private CertificateAuthority(MemorySegment h) { this.h = h; }
        /** permitted limits the names it may vouch for (critical nameConstraints): DNS names ("example.com" covers everything below it) and address ranges ("10.0.0.0/8"). */
        public CertificateAuthority(String commonName, int days, String... permitted) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment cn = cstr(a, commonName), arr = cstrings(a, java.util.List.of(permitted));
                h = create(o -> ci(CA_NEW, cn, days, arr, (long) permitted.length, o));
            }
        }
        public static CertificateAuthority fromPem(byte[] certPem, byte[] keyPem) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment c = bytes(a, certPem), k = bytes(a, keyPem);
                return new CertificateAuthority(create(o -> ci(CA_LOAD, c, (long) certPem.length, k, (long) keyPem.length, o)));
            }
        }
        /** The authority certificate: what clients trust. */
        public byte[] certPem() { return sized((b, c, n) -> ci(CA_CERT, h, b, c, n)); }
        /** The authority private key (PKCS#8 PEM). Secret. */
        public byte[] keyPem() { return sized((b, c, n) -> ci(CA_KEY, h, b, c, n)); }
        /** A server certificate for DNS names / IP literals; returns {certPem, keyPem}. Its validity ends inside the authority's. */
        public byte[][] issueLeaf(int days, String... names) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment arr = cstrings(a, java.util.List.of(names)), cn = a.allocate(8, 8), kn = a.allocate(8, 8);
                int st = ci(CA_LEAF, h, arr, (long) names.length, days, MemorySegment.NULL, 0L, cn, MemorySegment.NULL, 0L, kn);
                if (st != -9) check(st);
                long cc = cn.get(Z, 0), kc = kn.get(Z, 0);
                MemorySegment cb = a.allocate(Math.max(cc, 1), 1), kb = a.allocate(Math.max(kc, 1), 1);
                check(ci(CA_LEAF, h, arr, (long) names.length, days, cb, cc, cn, kb, kc, kn));
                return new byte[][] {cb.asSlice(0, cn.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE), kb.asSlice(0, kn.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE)};
            }
        }
        @Override public void close() { if (h != null) { call(CA_FREE, h); h = null; } }
    }

    /** RFC 9345: for a certificate carrying the DelegationUsage extension, returns {credential, delegatedKeyPem}. validSecs: at most 7 days. */
    public static byte[][] issueDelegatedCredential(byte[] certPem, byte[] certKeyPem, int validSecs) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment c = bytes(a, certPem), k = bytes(a, certKeyPem), cn = a.allocate(8, 8), kn = a.allocate(8, 8);
            int st = ci(DC_ISSUE, c, (long) certPem.length, k, (long) certKeyPem.length, validSecs, MemorySegment.NULL, 0L, cn, MemorySegment.NULL, 0L, kn);
            if (st != -9) check(st);
            long cc = cn.get(Z, 0), kc = kn.get(Z, 0);
            MemorySegment cb = a.allocate(Math.max(cc, 1), 1), kb = a.allocate(Math.max(kc, 1), 1);
            check(ci(DC_ISSUE, c, (long) certPem.length, k, (long) certKeyPem.length, validSecs, cb, cc, cn, kb, kc, kn));
            return new byte[][] {cb.asSlice(0, cn.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE), kb.asSlice(0, kn.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE)};
        }
    }

    public static final class ClientConfig implements AutoCloseable {
        MemorySegment h;
        private final Roots roots;
        private MemorySegment resolverStub; // upcall stub: GC-managed arena, reachable while this config (and so its sessions) is
        /** The last exception thrown inside a resolver (swallowed: no certificate is sent). */
        public volatile Throwable resolverError;
        public ClientConfig(Roots roots) { this.roots = roots; h = roots == null ? create(o -> ci(CC_PINNED, o)) : create(o -> ci(CC_NEW, roots.h, o)); }
        private ClientConfig() { this.roots = null; h = create(o -> ci(CC_PSKONLY, o)); }
        /** A client with no trust roots, for a server reached by a pre-shared key only (see {@link #setExternalPsk}). */
        public static ClientConfig pskOnly() { return new ClientConfig(); }
        /**
         * DTLS 1.3 external pre-shared key (secret of at least 16 bytes). mode: "dhe" (default), "dhe_or_ke" (offer both) or "ke_only" (psk_ke: no key
         * exchange, NO forward secrecy). A server that does not take it runs the certificate handshake.
         */
        public void setExternalPsk(byte[] identity, byte[] secret, boolean sha384, String mode) {
            int m = pskMode(mode);
            try (Arena a = Arena.ofConfined()) {
                check(ci(CC_PSK, h, bytes(a, identity), (long) identity.length, bytes(a, secret), (long) secret.length, sha384 ? 1 : 0, m));
            }
        }
        public void setAlpn(String... protos) { alpn(CC_ALPN, h, protos); }
        public void tls13Only() { check(ci(CC_13, h)); }
        /** TLS 1.3: tell servers this client accepts a delegated credential (RFC 9345). */
        public void offerDelegatedCredentials() { check(ci(CC_DC, h)); }
        /** One more client identity; with several, the library picks by the server's signature schemes and CA hint. */
        public void addIdentity(byte[] certPem, byte[] keyPem) {
            try (Arena a = Arena.ofConfined()) {
                check(ci(CC_ADDID, h, bytes(a, certPem), (long) certPem.length, bytes(a, keyPem), (long) keyPem.length));
            }
        }
        /**
         * The resolver runs during a handshake, possibly on any thread driving a session of this configuration: keep it quick and
         * thread-safe. The Identity it returns must stay reachable while the config is in use. An exception inside it is swallowed
         * (an exception must never unwind into native code), counts as "no certificate", and is kept in {@link #resolverError}.
         */
        public void setCertResolver(CertResolver r) {
            resolverError = null;
            try {
                MethodHandle target = MethodHandles.lookup().findVirtual(ClientConfig.class, "upcall",
                        MethodType.methodType(MemorySegment.class, CertResolver.class, MemorySegment.class, MemorySegment.class, long.class,
                                MemorySegment.class, MemorySegment.class, long.class)).bindTo(this);
                target = MethodHandles.insertArguments(target, 0, r);
                resolverStub = LINKER.upcallStub(target, FunctionDescriptor.of(A, A, A, Z, A, A, Z), Arena.ofAuto());
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(e);
            }
            check(ci(CC_RESOLVER, h, resolverStub, MemorySegment.NULL));
        }
        @SuppressWarnings("unused") // called through a method handle
        private MemorySegment upcall(CertResolver r, MemorySegment user, MemorySegment sigs, long nSig, MemorySegment auths, MemorySegment lens, long nAuth) {
            try {
                int[] sl = new int[(int) nSig];
                MemorySegment sg = sigs.reinterpret(2 * nSig);
                for (int i = 0; i < nSig; i++) sl[i] = Short.toUnsignedInt(sg.get(ValueLayout.JAVA_SHORT_UNALIGNED, 2L * i));
                byte[][] al = new byte[(int) nAuth][];
                MemorySegment ap = auths.reinterpret(8 * nAuth), lp = lens.reinterpret(8 * nAuth);
                for (int i = 0; i < nAuth; i++) {
                    long len = lp.get(Z, 8L * i);
                    al[i] = ap.get(A, 8L * i).reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
                }
                Identity id = r.select(sl, al);
                return id == null || id.h == null ? MemorySegment.NULL : id.h;
            } catch (Throwable t) {
                resolverError = t;
                return MemorySegment.NULL;
            }
        }
        @Override public void close() { if (h != null) { call(CC_FREE, h); h = null; } }
    }

    public static final class ServerConfig implements AutoCloseable {
        MemorySegment h;
        private ServerConfig() { h = create(o -> ci(SC_PSKONLY, o)); }
        /** A server with NO certificate: only clients that prove a PSK added with {@link #addExternalPsk} are served (DTLS 1.3). */
        public static ServerConfig pskOnly() { return new ServerConfig(); }
        /** Accept an external PSK, once per identity. "dhe_or_ke" / "ke_only" also accept psk_ke (no forward secrecy) from a client that offers nothing better. */
        public void addExternalPsk(byte[] identity, byte[] secret, boolean sha384, String mode) {
            int m = pskMode(mode);
            try (Arena a = Arena.ofConfined()) {
                check(ci(SC_PSK, h, bytes(a, identity), (long) identity.length, bytes(a, secret), (long) secret.length, sha384 ? 1 : 0, m));
            }
        }
        public ServerConfig(byte[] certPem, byte[] keyPem) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment c = bytes(a, certPem), k = bytes(a, keyPem);
                h = create(o -> ci(SC_NEW, c, (long) certPem.length, k, (long) keyPem.length, o));
            }
        }
        public void setAlpn(String... protos) { alpn(SC_ALPN, h, protos); }
        private volatile Throwable serverResolverError;
        private MemorySegment serverResolverStub;
        /** Last exception thrown inside the server resolver (it is swallowed: an exception must never unwind into native code; it counts as "no opinion"). */
        public Throwable serverResolverError() { return serverResolverError; }
        /** The resolver runs during a handshake, possibly on any thread driving a session of this configuration: quick and thread-safe;
         *  build identities once and reuse them, and keep them reachable. */
        public void setCertResolver(ServerCertResolver r) {
            serverResolverError = null;
            try {
                MethodHandle target = MethodHandles.lookup().findVirtual(ServerConfig.class, "serverUpcall",
                        MethodType.methodType(MemorySegment.class, ServerCertResolver.class, MemorySegment.class, MemorySegment.class, MemorySegment.class,
                                MemorySegment.class, long.class)).bindTo(this);
                target = MethodHandles.insertArguments(target, 0, r);
                serverResolverStub = LINKER.upcallStub(target, FunctionDescriptor.of(A, A, A, A, A, Z), Arena.ofAuto());
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(e);
            }
            check(ci(SC_RESOLVER, h, serverResolverStub, MemorySegment.NULL));
        }
        @SuppressWarnings("unused") // called through a method handle
        private MemorySegment serverUpcall(ServerCertResolver r, MemorySegment user, MemorySegment name, MemorySegment alpn, MemorySegment lens, long n) {
            try {
                String sn = name.address() == 0 ? null : cString(name);
                byte[][] al = new byte[(int) n][];
                MemorySegment ap = alpn.reinterpret(8 * n), lp = lens.reinterpret(8 * n);
                for (int i = 0; i < n; i++) al[i] = ap.get(A, 8L * i).reinterpret(lp.get(Z, 8L * i)).toArray(ValueLayout.JAVA_BYTE);
                ServerIdentity id = r.select(sn, al);
                return id == null || id.h == null ? MemorySegment.NULL : id.h;
            } catch (Throwable t) {
                serverResolverError = t;
                return MemorySegment.NULL;
            }
        }
        /** Serve a delegated credential (from {@link #issueDelegatedCredential}) to TLS 1.3 clients that offered the extension. */
        public void setDelegatedCredential(byte[] cred, byte[] keyPem) {
            try (Arena a = Arena.ofConfined()) { check(ci(SC_DC, h, bytes(a, cred), (long) cred.length, bytes(a, keyPem), (long) keyPem.length)); }
        }
        public void tls13Only() { check(ci(SC_13, h)); }
        /** Accept up to maxSize bytes of 0-RTT data per resumed connection (needs session tickets). 0-RTT data is REPLAYABLE. */
        public void enableEarlyData(int maxSize) { check(ci(SC_EARLY, h, maxSize)); }
        public void enableSessionTickets(int lifetimeSecs) { check(ci(SC_TIX, h, lifetimeSecs)); }
        /** Server-side session cache: bounded (1..10,000,000), this process only; singleUse makes TLS 1.3 tickets redeemable once. */
        public void enableSessionCache(long capacity, boolean singleUse, int lifetimeSecs) { check(ci(SC_CACHE, h, capacity, singleUse ? 1 : 0, lifetimeSecs)); }
        /** TLS 1.3 / DTLS 1.3: nothing is asked in the handshake; the server asks later with {@code requestClientAuth()} on its session. A client that
         *  cannot do it (TLS 1.2, no post_handshake_auth extension) is asked in the handshake, as with optional client auth. */
        public void setClientAuthPostHandshake(Roots roots) { check(ci(SC_AUTH, h, roots.h, 2)); }
        /** Single-use TLS 1.3 sealed tickets (call enableSessionTickets first): a ticket redeemed once gets a full handshake the second time.
         *  In memory, per process, bounded to capacity (1..10,000,000), fails closed when full. TLS 1.2 tickets stay reusable. */
        public void enableTicketReplayProtection(long capacity) { check(ci(SC_REPLAY, h, capacity)); }
        /** TLS 1.3 HelloRetryRequest cookies: secret at least 16 bytes, lifetimeSecs at least 1; always forces a cookie-only round. Not bound to the
         *  client's address; not used with ECH. A failed call leaves this configuration unusable (as every failed edit). */
        public void enableRetryCookies(byte[] secret, int lifetimeSecs, boolean always) {
            try (Arena a = Arena.ofConfined()) { check(ci(SC_COOKIES, h, bytes(a, secret), (long) secret.length, lifetimeSecs, always ? 1 : 0)); }
        }
        /** Stateless front-end for the cookies: the bytes to send back (a HelloRetryRequest record, plus a ChangeCipherSpec record when needed; forget
         *  firstFlight, keep no state, give the client's NEXT flight to a new server session) or null when the flight belongs to a session as usual.
         *  Freezes the configuration. */
        public byte[] statelessHelloRetry(byte[] firstFlight) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment out = a.allocate(1024, 1), n = a.allocate(8, 8);
                int r = check(ci(SC_STATELESS, h, bytes(a, firstFlight), (long) firstFlight.length, out, 1024L, n));
                return r == 1 ? out.asSlice(0, n.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE) : null;
            }
        }
        public void setClientAuth(Roots roots, boolean optional) { check(ci(SC_AUTH, h, roots.h, optional ? 1 : 0)); }
        @Override public void close() { if (h != null) { call(SC_FREE, h); h = null; } }
    }

    /** Result of {@link Session#read}: decrypted bytes plus a status (OK, WANT_INPUT, CLEAN_EOF). */
    public record ReadResult(byte[] data, int status) {}

    public static final class Session implements AutoCloseable {
        private MemorySegment h;
        private final Object cfg; // keeps the configuration reachable
        private Session(MemorySegment h, Object cfg) { this.h = h; this.cfg = cfg; }

        public static Session client(ClientConfig cfg, String serverName) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment n = cstr(a, serverName);
                return new Session(create(o -> ci(CS_NEW, cfg.h, n, o)), cfg);
            }
        }
        public static Session server(ServerConfig cfg) { return new Session(create(o -> ci(SS_NEW, cfg.h, o)), cfg); }

        public void feed(byte[] d) { try (Arena a = Arena.ofConfined()) { check(ci(S_FEED, h, bytes(a, d), (long) d.length)); } }
        public void feedEof() { check(ci(S_EOF, h)); }
        public int advance() { return check(ci(S_ADV, h)); }
        public byte[] takeOutput() {
            long n = (Long) call(S_OUTLEN, h);
            if (n == 0) return new byte[0];
            try (Arena a = Arena.ofConfined()) {
                MemorySegment buf = a.allocate(n, 1), w = a.allocate(8, 8);
                check(ci(S_TAKE, h, buf, n, w));
                return buf.asSlice(0, w.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE);
            }
        }
        public void write(byte[] d) { try (Arena a = Arena.ofConfined()) { check(ci(S_WRITE, h, bytes(a, d), (long) d.length)); } }
        public ReadResult read(int cap) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment buf = a.allocate(cap, 1), n = a.allocate(8, 8);
                int st = check(ci(S_READ, h, buf, (long) cap, n));
                return new ReadResult(buf.asSlice(0, n.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE), st);
            }
        }
        public ReadResult read() { return read(16384); }
        public void closeNotify() { check(ci(S_CLOSE, h)); }
        public boolean handshaking() { return ci(S_HS, h) != 0; }
        public long peerCertificateCount() { return (Long) call(S_NCERTS, h); }
        public boolean resumed() { return ci(S_RESUMED, h) == 1; }
        /** TLS 1.3 server: ask the client for a certificate after the handshake (server config setClientAuthPostHandshake). Send the output, keep feeding;
         *  the answer is handled by advance(). FerroException status -2 (STATE) before the handshake ends or while a request is open, -6
         *  (PEER_INCOMPATIBLE) when the client did not offer post_handshake_auth (or on 1.2), -1 (ARGUMENT) on a client. */
        public void requestClientAuth() { check(ci(S_RCA, h)); }
        /** Server: "none", "requested", "authenticated" or "declined"; null on a client. */
        public String postAuthState() { return switch (ci(S_PAS, h)) { case 0 -> "none"; case 1 -> "requested"; case 2 -> "authenticated"; case 3 -> "declined"; default -> null; }; }
        public String protocol() { return cString((MemorySegment) call(S_PROTO, h)); }
        /** On a server session: the SNI name the client asked for, or null. */
        public String serverName() { byte[] b = sized((buf, c, n) -> ci(S_SNAME, h, buf, c, n)); return b.length == 0 ? null : new String(b, StandardCharsets.UTF_8); }
        /** True when a delegated credential signed the server's CertificateVerify. */
        public boolean delegatedCredential() { return ci(S_DC, h) == 1; }
        public byte[] alpn() {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment need = a.allocate(8, 8);
                int st = ci(S_ALPN, h, MemorySegment.NULL, 0L, need);
                if (st != 0 && st != -9) check(st);
                long n = need.get(Z, 0);
                if (n == 0) return null;
                MemorySegment buf = a.allocate(n, 1);
                check(ci(S_ALPN, h, buf, n, need));
                return buf.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE);
            }
        }
        @Override public void close() { if (h != null) { call(S_FREE, h); h = null; } }
    }

    // ---- DTLS 1.2 / 1.3 (sans-IO: one datagram per call; the caller passes a monotonic millisecond clock; version 0 = one ClientHello offering DTLS 1.3 and 1.2; no retry-after-failure fallback)

    private static final long T0 = System.nanoTime();
    /** A monotonic millisecond counter for the DTLS calls. */
    public static long nowMs() { return (System.nanoTime() - T0) / 1_000_000L; }

    /** A client configuration with no trust roots, only for DTLS sessions that pin the server by fingerprint. */
    public static ClientConfig pinnedClientConfig() { return new ClientConfig(null); }

    /** srtpProfiles: RFC 5764/7714 numbers (1, 2, 7, 8), most preferred first. peerFingerprint: "sha-256 AA:BB:.." or null. */
    /** connectionId: -1 (not used) or the length 0..32 of the DTLS connection ID (RFC 9146) to ask the peer to put in records to us (0 = "send yours, I need none"). */
    /** recordPadding: 0 (none) or a block size: pad every application record we send to a multiple of it (DTLS 1.3, and DTLS 1.2 with a connection ID). */
    public record DtlsOptions(int[] srtpProfiles, boolean srtpRequired, String peerFingerprint, int connectionId, int recordPadding, int recordPaddingRandom) {
        public DtlsOptions(int[] srtpProfiles, boolean srtpRequired, String peerFingerprint, int connectionId) { this(srtpProfiles, srtpRequired, peerFingerprint, connectionId, 0, 0); }
        public DtlsOptions(int[] srtpProfiles, boolean srtpRequired, String peerFingerprint, int connectionId, int recordPadding) { this(srtpProfiles, srtpRequired, peerFingerprint, connectionId, recordPadding, 0); }
        public DtlsOptions withRecordPadding(int block) { return new DtlsOptions(srtpProfiles, srtpRequired, peerFingerprint, connectionId, block, recordPaddingRandom); }
        /** Add 0..max random padding bytes to every application record on top of the block padding. */
        public DtlsOptions withRandomPadding(int max) { return new DtlsOptions(srtpProfiles, srtpRequired, peerFingerprint, connectionId, recordPadding, max); }
        public static DtlsOptions pin(String fp) { return new DtlsOptions(new int[0], false, fp, -1); }
        public static DtlsOptions srtp(boolean required, int... profiles) { return new DtlsOptions(profiles, required, null, -1); }
        public static DtlsOptions connectionId(int len) { return new DtlsOptions(new int[0], false, null, len); }
    }

    // struct layout of ferrotls_dtls_options_t on LP64: ptr 0, size_t 8, int 16, ptr 24, int 32, size_t 40 (then size_t record_padding at 48; then size_t record_padding_random at 56; 64 bytes)
    private static MemorySegment options(Arena a, DtlsOptions o) {
        if (o == null) return MemorySegment.NULL;
        MemorySegment c = a.allocate(64, 8);
        int n = o.srtpProfiles() == null ? 0 : o.srtpProfiles().length;
        if (n > 0) {
            MemorySegment p = a.allocate(2L * n, 2);
            for (int i = 0; i < n; i++) p.set(ValueLayout.JAVA_SHORT, 2L * i, (short) o.srtpProfiles()[i]);
            c.set(A, 0, p);
        } else {
            c.set(A, 0, MemorySegment.NULL);
        }
        c.set(Z, 8, n);
        c.set(I, 16, o.srtpRequired() ? 1 : 0);
        c.set(A, 24, o.peerFingerprint() == null ? MemorySegment.NULL : cstr(a, o.peerFingerprint()));
        c.set(I, 32, o.connectionId() < 0 ? 0 : 1);
        c.set(Z, 40, Math.max(o.connectionId(), 0));
        c.set(Z, 48, o.recordPadding());
        c.set(Z, 56, o.recordPaddingRandom());
        return c;
    }

    /** RFC 5764 section 4.2 keying material. Secret: it is not printed by toString. */
    // (buf, cap, needed) call where status NONE means "no such ID" (null) and an empty ID is a zero-length array
    private static byte[] cid(MethodHandle fn, Object... lead) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment buf = a.allocate(64, 1), need = a.allocate(8, 8);
            Object[] args = java.util.Arrays.copyOf(lead, lead.length + 3);
            args[lead.length] = buf;
            args[lead.length + 1] = 64L;
            args[lead.length + 2] = need;
            int st = ci(fn, args);
            if (st == NONE) return null;
            check(st);
            return buf.asSlice(0, need.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE);
        }
    }

    /** The connection ID of a DTLS datagram for a session whose IDs are cidLen bytes long (what a server routes by), or null. */
    public static byte[] datagramConnectionId(byte[] datagram, int cidLen) {
        try (Arena a = Arena.ofConfined()) {
            return cid(D_DCID, bytes(a, datagram), (long) datagram.length, (long) cidLen);
        }
    }

    public record SrtpKeys(int profile, byte[] clientWriteKey, byte[] serverWriteKey, byte[] clientWriteSalt, byte[] serverWriteSalt) {
        @Override public String toString() { return "SrtpKeys[profile=" + profile + "]"; }
    }

    /** Result of {@link DtlsListener#accept}: kind is OK (session set), REPLY (send reply back) or NONE (drop). */
    public record Accepted(int kind, byte[] reply, DtlsSession session) {}

    public static final class DtlsSession implements AutoCloseable {
        private MemorySegment h;
        private final Object cfg;
        private DtlsSession(MemorySegment h, Object cfg) { this.h = h; this.cfg = cfg; }

        public static DtlsSession client(ClientConfig cfg, String serverName, int version, DtlsOptions opts, long nowMs) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment n = cstr(a, serverName), o = options(a, opts);
                return new DtlsSession(create(out -> ci(D_CLIENT, cfg.h, n, version, o, nowMs, out)), cfg);
            }
        }

        /** A DTLS 1.3 client that sends early as 0-RTT data with its ClientHello when a ticket from an earlier connection (same ClientConfig) allows it.
         *  REPLAYABLE: only for requests that are safe to repeat. When the server refuses it, write it again. */
        public static DtlsSession clientEarly(ClientConfig cfg, String serverName, byte[] early, DtlsOptions opts, long nowMs) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment n = cstr(a, serverName), o = options(a, opts), e = bytes(a, early);
                return new DtlsSession(create(out -> ci(D_CLIENT_EARLY, cfg.h, n, o, e, (long) early.length, nowMs, out)), cfg);
            }
        }
        /** Client: early data went out with the ClientHello. */
        public boolean earlyDataOffered() { return ci(D_EARLY_OFF, h) == 1; }
        /** Client: TRUE/FALSE once the server answered, null before. Server: TRUE when this connection accepted early data. */
        public Boolean earlyDataAccepted() { int v = ci(D_EARLY_ACC, h); return v < 0 ? null : v == 1; }
        /** Server: the next 0-RTT datagram, or null. REPLAYABLE data. */
        public byte[] readEarly() {
            long cap = 2048;
            try (Arena a = Arena.ofConfined()) {
                while (true) {
                    MemorySegment buf = a.allocate(cap, 1), n = a.allocate(8, 8);
                    int st = ci(D_READ_EARLY, h, buf, cap, n);
                    if (st == ERR_BUFFER_TOO_SMALL) { cap = n.get(Z, 0); continue; }
                    if (st == WANT_INPUT) return null;
                    check(st);
                    return buf.asSlice(0, n.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE);
                }
            }
        }

        public void handleDatagram(byte[] d, long nowMs) {
            try (Arena a = Arena.ofConfined()) { check(ci(D_HANDLE, h, bytes(a, d), (long) d.length, nowMs)); }
        }
        /** Call when pollTimeout's deadline has passed: retransmits, or throws ERR_TIMEOUT after the last retry. */
        public void handleTimeout(long nowMs) { check(ci(D_TIMEOUT, h, nowMs)); }
        /** The next datagram to send, or null when none is pending. */
        public byte[] pollTransmit() {
            long cap = 2048;
            try (Arena a = Arena.ofConfined()) {
                while (true) {
                    MemorySegment buf = a.allocate(cap, 1), w = a.allocate(8, 8);
                    int st = ci(D_TX, h, buf, cap, w);
                    if (st == NONE) return null;
                    if (st == ERR_BUFFER_TOO_SMALL) { cap = w.get(Z, 0); continue; }
                    check(st);
                    return buf.asSlice(0, w.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE);
                }
            }
        }
        public java.util.List<byte[]> transmitAll() {
            java.util.ArrayList<byte[]> out = new java.util.ArrayList<>();
            for (byte[] d = pollTransmit(); d != null; d = pollTransmit()) out.add(d);
            return out;
        }
        /** The deadline for handleTimeout (same unit as nowMs), or -1 when no timer runs. */
        public long pollTimeout(long nowMs) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment dl = a.allocate(8, 8);
                int st = check(ci(D_DEADLINE, h, nowMs, dl));
                return st == NONE ? -1 : dl.get(L, 0);
            }
        }
        public void write(byte[] d) { try (Arena a = Arena.ofConfined()) { check(ci(D_WRITE, h, bytes(a, d), (long) d.length)); } }
        /** The next received datagram (status OK), or empty data with WANT_INPUT / CLEAN_EOF. */
        public ReadResult read() {
            long cap = 2048;
            try (Arena a = Arena.ofConfined()) {
                while (true) {
                    MemorySegment buf = a.allocate(cap, 1), n = a.allocate(8, 8);
                    int st = ci(D_READ, h, buf, cap, n);
                    if (st == ERR_BUFFER_TOO_SMALL) { cap = n.get(Z, 0); continue; }
                    check(st);
                    return new ReadResult(buf.asSlice(0, n.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE), st);
                }
            }
        }
        public void closeNotify() { check(ci(D_CLOSE, h)); }
        /** DTLS 1.3 only (ERR_PEER_INCOMPATIBLE on 1.2); fails while a flight or an earlier KeyUpdate is still being delivered. */
        /** DTLS 1.3 server: ask the client for a certificate after the handshake. */
        public void requestClientAuth() { check(ci(D_RCA, h)); }
        /** "none", "requested", "authenticated", "declined"; null on a client. */
        public String postAuthState() { return switch (ci(D_PAS, h)) { case 0 -> "none"; case 1 -> "requested"; case 2 -> "authenticated"; case 3 -> "declined"; default -> null; }; }
        public void keyUpdate(boolean requestPeer) { check(ci(D_KU, h, requestPeer ? 1 : 0)); }
        public boolean handshaking() { return ci(D_HS, h) != 0; }
        /** Whether the handshake resumed an earlier session from a ticket (DTLS 1.3). */
        public boolean resumed() { return ci(D_RESUMED, h) == 1; }
        /** Client: the server took our external PSK (no certificates were exchanged). */
        public boolean usedExternalPsk() { return ci(D_USEDPSK, h) == 1; }
        /** The PSK was taken in psk_ke mode: no key exchange, no forward secrecy. */
        public boolean pskKe() { return ci(D_PSKKE, h) == 1; }
        /** Server: the identity of the PSK that authenticated the client, or null. */
        public byte[] pskIdentity() { return cid(D_PSKID, h); }
        public int peerAlert() { return ci(D_ALERT, h); }
        public String protocol() { return cString((MemorySegment) call(D_PROTO, h)); }
        public byte[] alpn() {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment need = a.allocate(8, 8);
                int st = ci(D_ALPN, h, MemorySegment.NULL, 0L, need);
                if (st != 0 && st != ERR_BUFFER_TOO_SMALL) check(st);
                long n = need.get(Z, 0);
                if (n == 0) return null;
                MemorySegment buf = a.allocate(n, 1);
                check(ci(D_ALPN, h, buf, n, need));
                return buf.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE);
            }
        }
        /** The connection ID the peer puts in records to us (route datagrams by it); null when none was negotiated. */
        public byte[] connectionId() { return cid(D_CID, h); }
        /** The connection ID we put in the records we send; null when none. */
        public byte[] peerConnectionId() { return cid(D_PCID, h); }
        /** DTLS 1.3 only (ERR_PEER_INCOMPATIBLE on 1.2): ask the peer for 1..255 more IDs of ours; it answers by itself. */
        public void requestConnectionIds(int num) { check(ci(D_REQCID, h, num)); }
        /** DTLS 1.3 only: give the peer 1..8 new IDs; immediate makes it switch to the first at once. */
        public void provideConnectionIds(int count, boolean immediate) { check(ci(D_PROVCID, h, (long) count, immediate ? 1 : 0)); }
        /** Spare IDs the peer gave us that are not used yet. */
        public int spareConnectionIds() { return (int) (long) (Long) call(D_SPARECID, h); }
        /** Switch the ID we send with to the next spare; false when none is left. */
        public boolean useNextConnectionId() { return ci(D_NEXTCID, h) == 1; }
        /** How many IDs we issued have been retired (the peer moved on and left them quiet for 30 s). */
        public int retiredConnectionIds() { return (int) (long) (Long) call(D_RETCID, h); }
        /** Every ID of ours accepted in incoming records (the first is connectionId()). */
        public java.util.List<byte[]> connectionIds() {
            java.util.ArrayList<byte[]> out = new java.util.ArrayList<>();
            long n = (Long) call(D_NCID, h);
            for (long i = 0; i < n; i++) out.add(cid(D_CIDAT, h, i));
            return out;
        }
        /** DER certificates of the peer, leaf first. */
        public java.util.List<byte[]> peerCertificates() {
            java.util.ArrayList<byte[]> out = new java.util.ArrayList<>();
            long n = (Long) call(D_NCERTS, h);
            try (Arena a = Arena.ofConfined()) {
                for (long i = 0; i < n; i++) {
                    MemorySegment need = a.allocate(8, 8);
                    ci(D_CERT, h, i, MemorySegment.NULL, 0L, need);
                    long len = need.get(Z, 0);
                    MemorySegment buf = a.allocate(Math.max(len, 1), 1);
                    check(ci(D_CERT, h, i, buf, len, need));
                    out.add(buf.asSlice(0, len).toArray(ValueLayout.JAVA_BYTE));
                }
            }
            return out;
        }
        public byte[] exportKeyingMaterial(String label, int length, byte[] context) {
            try (Arena a = Arena.ofConfined()) {
                byte[] lb = label.getBytes(StandardCharsets.UTF_8);
                MemorySegment out = a.allocate(Math.max(length, 1), 1);
                MemorySegment ctx = context == null ? MemorySegment.NULL : bytes(a, context);
                check(ci(D_EXPORT, h, bytes(a, lb), (long) lb.length, ctx, context == null ? 0L : (long) context.length, out, (long) length));
                return out.asSlice(0, length).toArray(ValueLayout.JAVA_BYTE);
            }
        }
        /** The negotiated DTLS-SRTP profile number, 0 for none. */
        public int srtpProfile() { return ci(D_SRTP_PROFILE, h); }
        /** The SRTP keying material, or null when no profile was negotiated. */
        public SrtpKeys srtpKeys() {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment k = a.allocate(96, 1); // profile u16 @0, key_len @2, salt_len @3, keys @4, @36, salts @68, @82
                int st = check(ci(D_SRTP_KEYS, h, k));
                if (st == NONE) return null;
                int kl = Byte.toUnsignedInt(k.get(ValueLayout.JAVA_BYTE, 2)), sl = Byte.toUnsignedInt(k.get(ValueLayout.JAVA_BYTE, 3));
                SrtpKeys out = new SrtpKeys(Short.toUnsignedInt(k.get(ValueLayout.JAVA_SHORT, 0)),
                        k.asSlice(4, kl).toArray(ValueLayout.JAVA_BYTE), k.asSlice(36, kl).toArray(ValueLayout.JAVA_BYTE),
                        k.asSlice(68, sl).toArray(ValueLayout.JAVA_BYTE), k.asSlice(82, sl).toArray(ValueLayout.JAVA_BYTE));
                call(SRTP_WIPE, k);
                return out;
            }
        }
        @Override public void close() { if (h != null) { call(D_FREE, h); h = null; } }
    }

    /** Serves DTLS 1.2 and 1.3 clients. The first hello of each peer is answered statelessly (cookie bound to the peer id). */
    public static final class DtlsListener implements AutoCloseable {
        private MemorySegment h;
        private final ServerConfig cfg;
        public DtlsListener(ServerConfig cfg, DtlsOptions opts, long nowMs) {
            this.cfg = cfg;
            try (Arena a = Arena.ofConfined()) {
                MemorySegment o = options(a, opts);
                h = create(out -> ci(DL_NEW, cfg.h, o, nowMs, out));
            }
        }
        /** For a datagram from a peer without a session: OK = session consumed it (route this peer to it), REPLY = send reply back, NONE = drop. */
        public Accepted accept(byte[] peer, byte[] datagram, long nowMs) {
            long cap = 2048;
            try (Arena a = Arena.ofConfined()) {
                MemorySegment p = bytes(a, peer), d = bytes(a, datagram);
                while (true) {
                    MemorySegment reply = a.allocate(cap, 1), rl = a.allocate(8, 8), out = a.allocate(8, 8);
                    out.set(A, 0, MemorySegment.NULL);
                    int st = ci(DL_ACCEPT, h, p, (long) peer.length, d, (long) datagram.length, nowMs, reply, cap, rl, out);
                    if (st == ERR_BUFFER_TOO_SMALL) { cap = rl.get(Z, 0); continue; }
                    check(st);
                    if (st == REPLY) return new Accepted(REPLY, reply.asSlice(0, rl.get(Z, 0)).toArray(ValueLayout.JAVA_BYTE), null);
                    if (st == NONE) return new Accepted(NONE, null, null);
                    return new Accepted(OK, null, new DtlsSession(out.get(A, 0), cfg));
                }
            }
        }
        @Override public void close() { if (h != null) { call(DL_FREE, h); h = null; } }
    }
}

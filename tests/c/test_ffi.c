/* Tests of the C ABI through include/ferrotls.h only. Run by scripts/test_c_abi.sh: test_ffi CA.pem CERT.pem KEY.pem server-name */
#include "../../include/ferrotls.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            printf("FAIL  %s:%d  %s\n", __FILE__, __LINE__, #cond);                    \
            failures++;                                                                \
        }                                                                              \
    } while (0)
#define PASS(name) printf("PASS  %s\n", name)

static uint8_t *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { printf("cannot open %s\n", path); exit(2); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc((size_t)n + 1);
    if (fread(b, 1, (size_t)n, f) != (size_t)n) exit(2);
    fclose(f); *len = (size_t)n; return b;
}

/* moves everything one session has queued into the other */
static int pump(ferrotls_session_t *from, ferrotls_session_t *to) {
    uint8_t buf[4096]; size_t n = 0, total = 0;
    do {
        if (ferrotls_session_take_output(from, buf, sizeof buf, &n) != FERROTLS_OK) return -1;
        if (n) { if (ferrotls_session_feed(to, buf, n) != FERROTLS_OK) return -1; total += n; }
    } while (n);
    return (int)total;
}

static void unhex(const char *h, uint8_t *out) {
    for (size_t i = 0; h[2 * i]; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); out[i] = (uint8_t)v; }
}

static void errmsg(char *dst, size_t cap) {
    size_t need = 0; uint8_t tmp[512];
    if (ferrotls_last_error_message(tmp, sizeof tmp, &need) == FERROTLS_OK) {
        size_t k = need < cap - 1 ? need : cap - 1; memcpy(dst, tmp, k); dst[k] = 0;
    } else dst[0] = 0;
}

typedef struct { int calls; size_t n_sig; ferrotls_identity_t *id; int use_id; } resolver_state;
static const ferrotls_identity_t *pick_identity(void *user, const uint16_t *sig_algs, size_t n_sig, const uint8_t *const *authorities,
                                                const size_t *auth_lens, size_t n_auth) {
    resolver_state *st = user;
    (void)sig_algs; (void)authorities; (void)auth_lens; (void)n_auth;
    st->calls++; st->n_sig = n_sig;
    return st->use_id ? st->id : NULL;
}

int main(int argc, char **argv) {
    if (argc < 5) { printf("usage: test_ffi CA CERT KEY NAME\n"); return 2; }
    size_t ca_len, cert_len, key_len;
    uint8_t *ca = slurp(argv[1], &ca_len), *cert = slurp(argv[2], &cert_len), *key = slurp(argv[3], &key_len);
    const char *name = argv[4];
    char msg[600];

    CHECK(ferrotls_abi_version() == FERROTLS_ABI_VERSION);
    CHECK(ferrotls_version() != NULL && strlen(ferrotls_version()) > 0);
    PASS("abi version and library version");

    /* argument errors are statuses, never crashes */
    CHECK(ferrotls_roots_new(NULL) == FERROTLS_ERR_ARGUMENT);
    CHECK(ferrotls_session_feed(NULL, (const uint8_t *)"x", 1) == FERROTLS_ERR_ARGUMENT);
    CHECK(ferrotls_session_advance(NULL) == FERROTLS_ERR_ARGUMENT);
    ferrotls_session_free(NULL); ferrotls_roots_free(NULL); ferrotls_client_config_free(NULL); ferrotls_server_config_free(NULL); ferrotls_quic_free(NULL);
    /* the message of an error can be fetched with a size query first, and fetching it does not change it */
    {
        size_t need = 0, need2 = 0;
        CHECK(ferrotls_roots_new(NULL) == FERROTLS_ERR_ARGUMENT);
        CHECK(ferrotls_last_error_message(NULL, 0, &need) == FERROTLS_ERR_BUFFER_TOO_SMALL && need > 0);
        CHECK(ferrotls_last_error_message(NULL, 0, &need2) == FERROTLS_ERR_BUFFER_TOO_SMALL && need2 == need);
        char small[2]; CHECK(ferrotls_last_error_message((uint8_t *)small, sizeof small, &need2) == FERROTLS_ERR_BUFFER_TOO_SMALL);
    }
    PASS("NULL arguments are errors, NULL frees are no-ops, error text size query");

    ferrotls_roots_t *roots = NULL; size_t added = 0, skipped = 0;
    CHECK(ferrotls_roots_new(&roots) == FERROTLS_OK);
    CHECK(ferrotls_roots_add_pem(roots, (const uint8_t *)"not pem", 7, &added, &skipped) == FERROTLS_ERR_CONFIG);
    CHECK(ferrotls_roots_add_pem(roots, ca, ca_len, &added, &skipped) == FERROTLS_OK && added == 1);
    PASS("trust roots from PEM");

    const uint8_t *alpn_list[2] = {(const uint8_t *)"h2", (const uint8_t *)"http/1.1"};
    size_t alpn_lens[2] = {2, 8};
    const uint8_t *alpn_srv[1] = {(const uint8_t *)"http/1.1"};
    size_t alpn_srv_lens[1] = {8};

    ferrotls_server_config_t *sc = NULL;
    CHECK(ferrotls_server_config_new(cert, cert_len, key, key_len, &sc) == FERROTLS_OK);
    CHECK(ferrotls_server_config_set_alpn(sc, alpn_srv, alpn_srv_lens, 1) == FERROTLS_OK);
    CHECK(ferrotls_server_config_enable_session_tickets(sc, 0) == FERROTLS_OK);
    ferrotls_client_config_t *cc = NULL;
    CHECK(ferrotls_client_config_new(roots, &cc) == FERROTLS_OK);
    CHECK(ferrotls_client_config_set_alpn(cc, alpn_list, alpn_lens, 2) == FERROTLS_OK);

    /* ---- full TLS connection, twice: the second resumes ---- */
    for (int round = 0; round < 2; round++) {
        ferrotls_session_t *c = NULL, *s = NULL;
        CHECK(ferrotls_client_session_new(cc, name, &c) == FERROTLS_OK);
        CHECK(ferrotls_server_session_new(sc, &s) == FERROTLS_OK);
        if (round == 0) {
            /* configurations are frozen by the first session */
            CHECK(ferrotls_client_config_set_tls13_only(cc) == FERROTLS_ERR_STATE);
            CHECK(ferrotls_server_config_set_tls13_only(sc) == FERROTLS_ERR_STATE);
        }
        for (int i = 0; i < 10 && (ferrotls_session_is_handshaking(c) || ferrotls_session_is_handshaking(s)); i++) {
            CHECK(pump(c, s) >= 0); CHECK(ferrotls_session_advance(s) == FERROTLS_OK);
            CHECK(pump(s, c) >= 0); CHECK(ferrotls_session_advance(c) == FERROTLS_OK);
        }
        CHECK(!ferrotls_session_is_handshaking(c) && !ferrotls_session_is_handshaking(s));
        CHECK(ferrotls_session_protocol(c) != NULL && strcmp(ferrotls_session_protocol(c), "TLS 1.3") == 0);
        CHECK(ferrotls_session_protocol(NULL) == NULL);
        uint8_t proto[32]; size_t pl = 0;
        CHECK(ferrotls_session_alpn(c, proto, sizeof proto, &pl) == FERROTLS_OK && pl == 8 && memcmp(proto, "http/1.1", 8) == 0);
        CHECK(ferrotls_session_peer_certificate_count(c) >= 1);
        CHECK(ferrotls_session_peer_certificate_count(s) == 0);
        size_t need = 0;
        CHECK(ferrotls_session_peer_certificate(c, 0, NULL, 0, &need) == FERROTLS_ERR_BUFFER_TOO_SMALL && need > 100);
        uint8_t *der = malloc(need);
        CHECK(ferrotls_session_peer_certificate(c, 0, der, need, &need) == FERROTLS_OK && der[0] == 0x30);
        free(der);
        uint8_t e1[32], e2[32];
        CHECK(ferrotls_session_export_keying_material(c, (const uint8_t *)"EXPERIMENTAL-ffi", 16, NULL, 0, e1, 32) == FERROTLS_OK);
        CHECK(ferrotls_session_export_keying_material(s, (const uint8_t *)"EXPERIMENTAL-ffi", 16, NULL, 0, e2, 32) == FERROTLS_OK);
        CHECK(memcmp(e1, e2, 32) == 0);
        /* application data both ways */
        const char *ping = "ping over the C ABI";
        CHECK(ferrotls_session_write(c, (const uint8_t *)ping, strlen(ping)) == FERROTLS_OK);
        CHECK(pump(c, s) > 0); CHECK(ferrotls_session_advance(s) == FERROTLS_OK);
        uint8_t rb[64]; size_t n = 0;
        CHECK(ferrotls_session_read(s, rb, sizeof rb, &n) == FERROTLS_OK && n == strlen(ping) && memcmp(rb, ping, n) == 0);
        CHECK(ferrotls_session_read(s, rb, sizeof rb, &n) == FERROTLS_WANT_INPUT);
        CHECK(ferrotls_session_write(s, (const uint8_t *)"pong", 4) == FERROTLS_OK);
        CHECK(pump(s, c) > 0); CHECK(ferrotls_session_advance(c) == FERROTLS_OK);
        CHECK(ferrotls_session_read(c, rb, sizeof rb, &n) == FERROTLS_OK && n == 4);
        /* tickets arrive after the handshake: deliver them */
        pump(s, c); ferrotls_session_advance(c);
        CHECK(ferrotls_session_resumed(c) == (round == 1));
        /* KeyUpdate then data */
        CHECK(ferrotls_session_rotate_keys(c) == FERROTLS_OK);
        CHECK(ferrotls_session_write(c, (const uint8_t *)"after", 5) == FERROTLS_OK);
        CHECK(pump(c, s) > 0); CHECK(ferrotls_session_advance(s) == FERROTLS_OK);
        CHECK(ferrotls_session_read(s, rb, sizeof rb, &n) == FERROTLS_OK && n == 5);
        /* clean close, and a truncation is not a clean close */
        CHECK(ferrotls_session_close(c) == FERROTLS_OK);
        CHECK(pump(c, s) > 0); CHECK(ferrotls_session_advance(s) == FERROTLS_OK);
        CHECK(ferrotls_session_read(s, rb, sizeof rb, &n) == FERROTLS_CLEAN_EOF);
        ferrotls_session_free(c); ferrotls_session_free(s);
    }
    PASS("TLS 1.3 connection: handshake, ALPN, certificates, exporter, data, KeyUpdate, close_notify, resumption");

    /* ---- client certificate resolver callback, add_identity_pem, session cache ---- */
    {
        resolver_state st = {0, 0, NULL, 1};
        CHECK(ferrotls_identity_from_pem(cert, cert_len, key, key_len, NULL) == FERROTLS_ERR_ARGUMENT);
        CHECK(ferrotls_identity_from_pem(cert, cert_len, key, key_len, &st.id) == FERROTLS_OK && st.id != NULL);
        ferrotls_identity_free(NULL);
        for (int with_id = 1; with_id >= 0; with_id--) {
            st.calls = 0; st.n_sig = 0; st.use_id = with_id;
            ferrotls_server_config_t *s2 = NULL; ferrotls_client_config_t *c2 = NULL;
            CHECK(ferrotls_server_config_new(cert, cert_len, key, key_len, &s2) == FERROTLS_OK);
            CHECK(ferrotls_server_config_set_client_auth(s2, roots, 0) == FERROTLS_OK);
            CHECK(ferrotls_server_config_enable_session_cache(s2, 8, 1, 0) == FERROTLS_OK);
            CHECK(ferrotls_client_config_new(roots, &c2) == FERROTLS_OK);
            CHECK(ferrotls_client_config_set_cert_resolver(c2, NULL, NULL) == FERROTLS_ERR_ARGUMENT);
            CHECK(ferrotls_client_config_set_cert_resolver(c2, pick_identity, &st) == FERROTLS_OK);
            ferrotls_session_t *c = NULL, *s = NULL;
            CHECK(ferrotls_client_session_new(c2, name, &c) == FERROTLS_OK);
            CHECK(ferrotls_server_session_new(s2, &s) == FERROTLS_OK);
            int failed = 0;
            for (int i = 0; i < 10 && !failed && (ferrotls_session_is_handshaking(c) || ferrotls_session_is_handshaking(s)); i++) {
                if (pump(c, s) < 0 || ferrotls_session_advance(s) < 0) { failed = 1; break; }
                if (pump(s, c) < 0 || ferrotls_session_advance(c) < 0) { failed = 1; break; }
            }
            CHECK(st.calls == 1 && st.n_sig > 0);
            if (with_id) { CHECK(!failed && ferrotls_session_peer_certificate_count(s) >= 1); }
            else { CHECK(failed); }
            ferrotls_session_free(c); ferrotls_session_free(s);
            ferrotls_client_config_free(c2); ferrotls_server_config_free(s2);
        }
        ferrotls_identity_free(st.id);
        /* add_identity_pem and the cache argument checks */
        ferrotls_client_config_t *c3 = NULL;
        CHECK(ferrotls_client_config_new(roots, &c3) == FERROTLS_OK);
        CHECK(ferrotls_client_config_add_identity_pem(c3, cert, cert_len, key, key_len) == FERROTLS_OK);
        ferrotls_client_config_free(c3);
        CHECK(ferrotls_server_config_enable_session_cache(NULL, 8, 0, 0) == FERROTLS_ERR_ARGUMENT);
        ferrotls_server_config_t *s3 = NULL;
        CHECK(ferrotls_server_config_new(cert, cert_len, key, key_len, &s3) == FERROTLS_OK);
        CHECK(ferrotls_server_config_enable_session_cache(s3, 0, 0, 0) == FERROTLS_ERR_CONFIG);
        ferrotls_server_config_free(s3);
    }
    PASS("client certificate resolver callback (identity / no certificate), add_identity_pem, session cache arguments");

    /* truncation without close_notify is an error */
    {
        ferrotls_session_t *c = NULL, *s = NULL; uint8_t rb[16]; size_t n = 0;
        ferrotls_client_session_new(cc, name, &c); ferrotls_server_session_new(sc, &s);
        for (int i = 0; i < 6; i++) { pump(c, s); ferrotls_session_advance(s); pump(s, c); ferrotls_session_advance(c); }
        ferrotls_session_feed_eof(c);
        ferrotls_session_advance(c);
        int r = ferrotls_session_read(c, rb, sizeof rb, &n);
        CHECK(r == FERROTLS_ERR_IO);
        errmsg(msg, sizeof msg); CHECK(strstr(msg, "close_notify") != NULL);
        ferrotls_session_free(c); ferrotls_session_free(s);
    }
    PASS("a stream cut without close_notify is FERROTLS_ERR_IO, never a clean end");

    /* certificate verification: a client that does not trust the CA must fail with ERR_CERTIFICATE */
    {
        ferrotls_roots_t *empty = NULL; ferrotls_client_config_t *bad = NULL; ferrotls_session_t *c = NULL, *s = NULL;
        CHECK(ferrotls_roots_new(&empty) == FERROTLS_OK);
        CHECK(ferrotls_client_config_new(empty, &bad) != FERROTLS_OK); /* an empty trust store is refused outright */
        ferrotls_roots_free(empty);
        /* wrong name */
        ferrotls_client_config_t *c2 = NULL; ferrotls_client_config_new(roots, &c2);
        ferrotls_client_session_new(c2, "wrong.example", &c); ferrotls_server_session_new(sc, &s);
        int st = FERROTLS_OK;
        for (int i = 0; i < 6 && st == FERROTLS_OK; i++) { pump(c, s); ferrotls_session_advance(s); pump(s, c); st = ferrotls_session_advance(c); }
        CHECK(st == FERROTLS_ERR_CERTIFICATE);
        errmsg(msg, sizeof msg); CHECK(strlen(msg) > 0);
        CHECK(ferrotls_session_feed(c, (const uint8_t *)"x", 1) == FERROTLS_ERR_STATE);
        ferrotls_session_free(c); ferrotls_session_free(s); ferrotls_client_config_free(c2);
    }
    PASS("certificate name mismatch: FERROTLS_ERR_CERTIFICATE; an empty trust store is refused; a failed session refuses input");

    ferrotls_client_config_free(cc); ferrotls_server_config_free(sc);

    /* ---- QUIC hook through the C ABI ---- */
    {
        ferrotls_client_config_t *qc = NULL; ferrotls_server_config_t *qs = NULL;
        const uint8_t *h3[1] = {(const uint8_t *)"h3"}; size_t h3l[1] = {2};
        CHECK(ferrotls_client_config_new(roots, &qc) == FERROTLS_OK);
        CHECK(ferrotls_client_config_set_alpn(qc, h3, h3l, 1) == FERROTLS_OK);
        CHECK(ferrotls_server_config_new(cert, cert_len, key, key_len, &qs) == FERROTLS_OK);
        CHECK(ferrotls_server_config_set_alpn(qs, h3, h3l, 1) == FERROTLS_OK);
        ferrotls_quic_t *c = NULL, *s = NULL;
        const uint8_t ctp[] = {1, 2, 0xaa, 0xbb}, stp[] = {4, 1, 0xcc};
        CHECK(ferrotls_quic_client_new(qc, name, 0, ctp, sizeof ctp, &c) == FERROTLS_OK);
        CHECK(ferrotls_quic_server_new(qs, stp, sizeof stp, &s) == FERROTLS_OK);
        uint8_t csec[2][2][48], ssec[2][2][48]; /* [level 2/3 -> 0/1][direction] */
        int got_c[2][2] = {{0}}, got_s[2][2] = {{0}}; int complete_c = 0, complete_s = 0;
        ferrotls_quic_t *ep[2] = {c, s};
        for (int round = 0; round < 8 && !(complete_c && complete_s); round++) {
            for (int who = 0; who < 2; who++) {
                ferrotls_quic_t *me = ep[who], *peer = ep[1 - who];
                CHECK(ferrotls_quic_advance(me) == FERROTLS_OK);
                ferrotls_quic_event_t ev;
                while (ferrotls_quic_poll_event(me, &ev) == FERROTLS_OK) {
                    if (ev.kind == FERROTLS_QUIC_EVENT_SECRET) {
                        int li = ev.level - FERROTLS_QUIC_LEVEL_HANDSHAKE; /* 0 handshake, 1 one-rtt */
                        CHECK(li == 0 || li == 1);
                        CHECK(ev.suite == 0x1301 || ev.suite == 0x1302 || ev.suite == 0x1303);
                        if (who == 0) { memcpy(csec[li][ev.direction], ev.secret, 48); got_c[li][ev.direction] = (int)ev.secret_len; }
                        else { memcpy(ssec[li][ev.direction], ev.secret, 48); got_s[li][ev.direction] = (int)ev.secret_len; }
                    } else if (ev.kind == FERROTLS_QUIC_EVENT_HANDSHAKE_COMPLETE) { if (who == 0) complete_c = 1; else complete_s = 1; }
                    ferrotls_quic_event_wipe(&ev);
                    CHECK(ev.secret_len == 0 && ev.secret[0] == 0);
                }
                uint8_t buf[4096]; int level; size_t len;
                while (ferrotls_quic_next_handshake_data(me, &level, buf, sizeof buf, &len) == FERROTLS_OK)
                    CHECK(ferrotls_quic_read_handshake(peer, level, buf, len) == FERROTLS_OK);
            }
        }
        CHECK(complete_c && complete_s && ferrotls_quic_is_complete(c) && ferrotls_quic_is_complete(s));
        for (int li = 0; li < 2; li++) {
            CHECK(got_c[li][0] > 0 && got_c[li][1] > 0);
            CHECK(got_c[li][0] == got_s[li][1] && memcmp(csec[li][0], ssec[li][1], (size_t)got_c[li][0]) == 0); /* client read = server write */
            CHECK(got_c[li][1] == got_s[li][0] && memcmp(csec[li][1], ssec[li][0], (size_t)got_c[li][1]) == 0);
        }
        uint8_t tp[16]; size_t tpl = 0;
        CHECK(ferrotls_quic_peer_transport_parameters(c, tp, sizeof tp, &tpl) == FERROTLS_OK && tpl == sizeof stp && memcmp(tp, stp, tpl) == 0);
        CHECK(ferrotls_quic_peer_transport_parameters(s, tp, sizeof tp, &tpl) == FERROTLS_OK && tpl == sizeof ctp && memcmp(tp, ctp, tpl) == 0);
        uint8_t al[8]; size_t all = 0;
        CHECK(ferrotls_quic_alpn(c, al, sizeof al, &all) == FERROTLS_OK && all == 2 && memcmp(al, "h3", 2) == 0);
        CHECK(ferrotls_quic_alert(c) == -1);
        ferrotls_quic_free(c); ferrotls_quic_free(s);
        ferrotls_client_config_free(qc); ferrotls_server_config_free(qs);
    }
    PASS("QUIC hook: secrets, transport parameters and ALPN agree through the C ABI");

    /* RFC 9001 A.1 and RFC 9369 A.1 through the C ABI */
    {
        uint8_t dcid[8], cs[32], ss[32], want[32], k[16];
        unhex("8394c8f03e515708", dcid);
        CHECK(ferrotls_quic_initial_secrets(FERROTLS_QUIC_VERSION_1, dcid, 8, cs, ss) == FERROTLS_OK);
        unhex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea", want); CHECK(memcmp(cs, want, 32) == 0);
        ferrotls_quic_packet_keys_t pk;
        CHECK(ferrotls_quic_derive_packet_keys(FERROTLS_QUIC_VERSION_1, 0x1301, cs, 32, &pk) == FERROTLS_OK);
        unhex("1f369613dd76d5467730efcbe3b1a22d", k); CHECK(pk.key_len == 16 && memcmp(pk.key, k, 16) == 0);
        unhex("fa044b2f42a3fd3b46fb255c", want); CHECK(memcmp(pk.iv, want, 12) == 0);
        CHECK(ferrotls_quic_initial_secrets(FERROTLS_QUIC_VERSION_2, dcid, 8, cs, ss) == FERROTLS_OK);
        unhex("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b", want); CHECK(memcmp(cs, want, 32) == 0);
        CHECK(ferrotls_quic_derive_packet_keys(FERROTLS_QUIC_VERSION_2, 0x1301, cs, 32, &pk) == FERROTLS_OK);
        unhex("8b1a0bc121284290a29e0971b5cd045d", k); CHECK(memcmp(pk.key, k, 16) == 0);
        CHECK(ferrotls_quic_derive_packet_keys(99, 0x1301, cs, 32, &pk) == FERROTLS_ERR_ARGUMENT);
        CHECK(ferrotls_quic_derive_packet_keys(FERROTLS_QUIC_VERSION_1, 0x1301, cs, 31, &pk) == FERROTLS_ERR_ARGUMENT);
    }
    PASS("QUIC key derivation vectors (RFC 9001 A.1, RFC 9369 A.1) through the C ABI");

    /* DTLS 1.3 and 1.2 through one listener, datagram API, SRTP keys, KeyUpdate, timer, error codes */
    {
        for (int ver = 13; ver >= 12; ver--) {
            ferrotls_roots_t *dr = NULL; size_t added = 0, skipped = 0;
            CHECK(ferrotls_roots_new(&dr) == FERROTLS_OK && ferrotls_roots_add_pem(dr, ca, ca_len, &added, &skipped) == FERROTLS_OK);
            ferrotls_client_config_t *dc = NULL; ferrotls_server_config_t *ds = NULL;
            CHECK(ferrotls_client_config_new(dr, &dc) == FERROTLS_OK);
            CHECK(ferrotls_server_config_new(cert, cert_len, key, key_len, &ds) == FERROTLS_OK);
            const uint16_t prof[2] = { 7, 1 };
            ferrotls_dtls_options_t opt = { prof, 2, 1, NULL, 1, 4, 0, 0 }; /* with a 4-byte connection ID (DTLS 1.3 only) */
            ferrotls_dtls_listener_t *lst = NULL; ferrotls_dtls_t *dcl = NULL, *dsv = NULL;
            uint64_t now = 100000;
            CHECK(ferrotls_dtls_listener_new(ds, &opt, now, &lst) == FERROTLS_OK);
            CHECK(ferrotls_dtls_client_new(dc, name, ver, &opt, now, &dcl) == FERROTLS_OK);
            ferrotls_client_config_free(dc); ferrotls_server_config_free(ds); ferrotls_roots_free(dr);
            uint8_t d[2048], reply[2048]; size_t n = 0, rl = 0;
            for (int round = 0; round < 40; round++) {
                int moved = 0;
                while (ferrotls_dtls_poll_transmit(dcl, d, sizeof d, &n) == FERROTLS_OK) {
                    moved = 1;
                    if (!dsv) {
                        int rc = ferrotls_dtls_listener_accept(lst, (const uint8_t *)"peer", 4, d, n, now, reply, sizeof reply, &rl, &dsv);
                        if (rc == FERROTLS_REPLY) CHECK(ferrotls_dtls_handle_datagram(dcl, reply, rl, now) == FERROTLS_OK);
                        else CHECK(rc == FERROTLS_OK && dsv);
                    } else CHECK(ferrotls_dtls_handle_datagram(dsv, d, n, now) == FERROTLS_OK);
                }
                while (dsv && ferrotls_dtls_poll_transmit(dsv, d, sizeof d, &n) == FERROTLS_OK) {
                    moved = 1;
                    CHECK(ferrotls_dtls_handle_datagram(dcl, d, n, now) == FERROTLS_OK);
                }
                if (!moved) break;
            }
            CHECK(dsv && !ferrotls_dtls_is_handshaking(dcl) && !ferrotls_dtls_is_handshaking(dsv));
            CHECK(ferrotls_dtls_resumed(dcl) == 0 && ferrotls_dtls_resumed(dsv) == 0 && ferrotls_dtls_resumed(NULL) == 0); /* a first connection never resumes (the resuming case is in tests/ffi_dtls.rs) */
            CHECK(ferrotls_dtls_early_data_offered(dcl) == 0 && ferrotls_dtls_early_data_offered(NULL) == 0 && ferrotls_dtls_early_data_accepted(NULL) == -1);
            { uint8_t eb[8]; size_t en = 7; CHECK(ferrotls_dtls_read_early(dsv, eb, sizeof eb, &en) == FERROTLS_WANT_INPUT && en == 0); } /* no early data on a first connection */
            CHECK(strcmp(ferrotls_dtls_protocol(dcl), ver == 13 ? "DTLS 1.3" : "DTLS 1.2") == 0);
            CHECK(ferrotls_dtls_srtp_profile(dcl) == 7 && ferrotls_dtls_srtp_profile(dsv) == 7);
            {
                uint8_t c_id[64], s_id[64], p_id[64]; size_t cl = 0, sl = 0, pl = 0;
                int rc = ferrotls_dtls_connection_id(dcl, c_id, sizeof c_id, &cl), rs = ferrotls_dtls_connection_id(dsv, s_id, sizeof s_id, &sl);
                {
                    CHECK(rc == FERROTLS_OK && rs == FERROTLS_OK && cl == 4 && sl == 4);
                    CHECK(ferrotls_dtls_peer_connection_id(dcl, p_id, sizeof p_id, &pl) == FERROTLS_OK && pl == 4 && memcmp(p_id, s_id, 4) == 0);
                } /* both versions: DTLS 1.2 uses tls12_cid records */
            }
            ferrotls_srtp_keys_t ka, kb;
            CHECK(ferrotls_dtls_srtp_keys(dcl, &ka) == FERROTLS_OK && ferrotls_dtls_srtp_keys(dsv, &kb) == FERROTLS_OK);
            CHECK(ka.key_len == 16 && ka.salt_len == 12 && memcmp(ka.client_key, kb.client_key, 16) == 0 && memcmp(ka.server_salt, kb.server_salt, 12) == 0);
            ferrotls_srtp_keys_wipe(&ka); CHECK(ka.key_len == 0 && ka.client_key[0] == 0);
            ferrotls_srtp_keys_wipe(&kb);
            if (ver == 13) { CHECK(ferrotls_dtls_key_update(dcl, 1) == FERROTLS_OK); }
            else { CHECK(ferrotls_dtls_key_update(dcl, 0) == FERROTLS_ERR_PEER_INCOMPATIBLE); }
            for (int round = 0; round < 8; round++) {
                while (ferrotls_dtls_poll_transmit(dcl, d, sizeof d, &n) == FERROTLS_OK) CHECK(ferrotls_dtls_handle_datagram(dsv, d, n, now) == FERROTLS_OK);
                while (ferrotls_dtls_poll_transmit(dsv, d, sizeof d, &n) == FERROTLS_OK) CHECK(ferrotls_dtls_handle_datagram(dcl, d, n, now) == FERROTLS_OK);
            }
            CHECK(ferrotls_dtls_write(dcl, (const uint8_t *)"datagram", 8) == FERROTLS_OK);
            while (ferrotls_dtls_poll_transmit(dcl, d, sizeof d, &n) == FERROTLS_OK) CHECK(ferrotls_dtls_handle_datagram(dsv, d, n, now) == FERROTLS_OK);
            uint8_t got[64]; size_t gl = 0;
            CHECK(ferrotls_dtls_read(dsv, got, sizeof got, &gl) == FERROTLS_OK && gl == 8 && memcmp(got, "datagram", 8) == 0);
            CHECK(ferrotls_dtls_read(dsv, got, sizeof got, &gl) == FERROTLS_WANT_INPUT);
            uint64_t dl = 0; /* all flights are acknowledged by now, so no timer is running */
            CHECK(ferrotls_dtls_poll_timeout(dcl, now, &dl) == FERROTLS_NONE);
            if (ver == 13) {
                /* connection ID updates: two spares for the server, which switches to the next one and sends under it */
                CHECK(ferrotls_dtls_provide_connection_ids(dcl, 2, 0) == FERROTLS_OK);
                for (int round = 0; round < 8; round++) {
                    while (ferrotls_dtls_poll_transmit(dcl, d, sizeof d, &n) == FERROTLS_OK) CHECK(ferrotls_dtls_handle_datagram(dsv, d, n, now) == FERROTLS_OK);
                    while (ferrotls_dtls_poll_transmit(dsv, d, sizeof d, &n) == FERROTLS_OK) CHECK(ferrotls_dtls_handle_datagram(dcl, d, n, now) == FERROTLS_OK);
                }
                CHECK(ferrotls_dtls_spare_connection_ids(dsv) == 2 && ferrotls_dtls_connection_id_count(dcl) == 3 && ferrotls_dtls_retired_connection_ids(dcl) == 0);
                CHECK(ferrotls_dtls_use_next_connection_id(dsv) == 1 && ferrotls_dtls_spare_connection_ids(dsv) == 1);
                CHECK(ferrotls_dtls_write(dsv, (const uint8_t *)"moved", 5) == FERROTLS_OK);
                uint8_t second[64], on_wire[64]; size_t sl2 = 0, wl = 0;
                CHECK(ferrotls_dtls_connection_id_at(dcl, 1, second, sizeof second, &sl2) == FERROTLS_OK && sl2 == 4);
                CHECK(ferrotls_dtls_poll_transmit(dsv, d, sizeof d, &n) == FERROTLS_OK);
                CHECK(ferrotls_dtls_datagram_connection_id(d, n, 4, on_wire, sizeof on_wire, &wl) == FERROTLS_OK && wl == 4 && memcmp(on_wire, second, 4) == 0);
                CHECK(ferrotls_dtls_handle_datagram(dcl, d, n, now) == FERROTLS_OK);
                CHECK(ferrotls_dtls_read(dcl, got, sizeof got, &gl) == FERROTLS_OK && gl == 5 && memcmp(got, "moved", 5) == 0);
                CHECK(ferrotls_dtls_connection_id_at(dcl, 9, second, sizeof second, &sl2) == FERROTLS_ERR_ARGUMENT);
            } else {
                CHECK(ferrotls_dtls_provide_connection_ids(dcl, 1, 1) == FERROTLS_ERR_PEER_INCOMPATIBLE);
                CHECK(ferrotls_dtls_retired_connection_ids(dcl) == 0 && ferrotls_dtls_use_next_connection_id(dcl) == 0);
            }
            ferrotls_dtls_free(dcl); ferrotls_dtls_free(dsv); ferrotls_dtls_listener_free(lst);
        }
        ferrotls_dtls_t *none = NULL;
        CHECK(ferrotls_dtls_client_new(NULL, name, 13, NULL, 0, &none) == FERROTLS_ERR_ARGUMENT);
        ferrotls_dtls_free(NULL); ferrotls_dtls_listener_free(NULL);
    }
    PASS("DTLS 1.3 and 1.2 through the C ABI: listener, datagrams, SRTP keys, KeyUpdate, timer, errors");

    ferrotls_roots_free(roots); free(ca); free(cert); free(key);
    if (failures) { printf("%d FAILED\n", failures); return 1; }
    printf("ALL PASS\n");
    return 0;
}

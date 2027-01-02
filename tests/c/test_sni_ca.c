/* C ABI tests for the certificate authority and the server certificate callback. Run by scripts/test_c_abi.sh (no arguments: it makes its own certificates). */
#include "../../include/ferrotls.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL  %s:%d  %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)
#define PASS(name) printf("PASS  %s\n", name)

static int pump(ferrotls_session_t *from, ferrotls_session_t *to) {
    uint8_t buf[8192]; size_t n = 0;
    do {
        if (ferrotls_session_take_output(from, buf, sizeof buf, &n) != FERROTLS_OK) return -1;
        if (n && ferrotls_session_feed(to, buf, n) != FERROTLS_OK) return -1;
    } while (n);
    return 0;
}

/* returns 0 when both sides finished the handshake */
static int handshake(ferrotls_session_t *c, ferrotls_session_t *s) {
    for (int i = 0; i < 10 && (ferrotls_session_is_handshaking(c) || ferrotls_session_is_handshaking(s)); i++) {
        if (pump(c, s) < 0 || ferrotls_session_advance(s) != FERROTLS_OK) return -1;
        if (pump(s, c) < 0 || ferrotls_session_advance(c) != FERROTLS_OK) return -1;
    }
    return (!ferrotls_session_is_handshaking(c) && !ferrotls_session_is_handshaking(s)) ? 0 : -1;
}

typedef struct { int calls; char last[128]; size_t last_alpn; ferrotls_server_identity_t *ids[2]; const char *names[2]; } resolver;

static const ferrotls_server_identity_t *pick(void *user, const char *name, const uint8_t *const *alpn, const size_t *lens, size_t n) {
    resolver *r = user;
    (void)alpn; (void)lens;
    r->calls++; r->last_alpn = n;
    snprintf(r->last, sizeof r->last, "%s", name ? name : "(none)");
    if (!name) return NULL;
    for (int i = 0; i < 2; i++) if (strcmp(name, r->names[i]) == 0) return r->ids[i];
    return NULL;
}

static int issue(ferrotls_ca_t *ca, const char *name, uint8_t *cert, size_t *cl, uint8_t *key, size_t *kl, size_t cap) {
    const char *names[1] = { name };
    *cl = *kl = 0;
    return ferrotls_ca_issue_leaf(ca, names, 1, 3, cert, cap, cl, key, cap, kl);
}

/* one handshake against a resolver server; client trusts `roots`; returns status of the handshake */
static int connect_to(ferrotls_server_config_t *sc, ferrotls_roots_t *roots, const char *name, char *seen, size_t seen_cap) {
    ferrotls_client_config_t *cc = NULL; ferrotls_session_t *c = NULL, *s = NULL;
    const uint8_t *protos[1] = { (const uint8_t *)"http/1.1" }; size_t plens[1] = { 8 };
    CHECK(ferrotls_client_config_new(roots, &cc) == FERROTLS_OK);
    CHECK(ferrotls_client_config_set_alpn(cc, protos, plens, 1) == FERROTLS_OK);
    CHECK(ferrotls_client_session_new(cc, name, &c) == FERROTLS_OK);
    CHECK(ferrotls_server_session_new(sc, &s) == FERROTLS_OK);
    int rc = handshake(c, s);
    if (rc == 0 && seen) {
        size_t need = 0; uint8_t buf[128] = {0};
        CHECK(ferrotls_session_server_name(s, buf, sizeof buf - 1, &need) == FERROTLS_OK);
        snprintf(seen, seen_cap, "%.*s", (int)need, buf);
        CHECK(ferrotls_session_server_name(c, buf, sizeof buf, &need) == FERROTLS_ERR_STATE);
    }
    ferrotls_session_free(c); ferrotls_session_free(s); ferrotls_client_config_free(cc);
    return rc;
}

int main(void) {
    enum { CAP = 4096 };
    static uint8_t cert[CAP], key[CAP], cacert[CAP], cakey[CAP];
    size_t cl = 0, kl = 0, cal = 0, cakl = 0, added = 0, skipped = 0;

    /* ---- authority: create, export, reload ---- */
    const char *permitted[2] = { "example.test", "10.0.0.0/8" };
    ferrotls_ca_t *ca = NULL;
    CHECK(ferrotls_ca_create(NULL, 30, NULL, 0, &ca) == FERROTLS_ERR_ARGUMENT);
    CHECK(ferrotls_ca_create("c abi CA", 0, NULL, 0, &ca) == FERROTLS_ERR_ARGUMENT);
    CHECK(ferrotls_ca_create("c abi CA", 30, permitted, 2, &ca) == FERROTLS_OK && ca);
    CHECK(ferrotls_ca_cert_pem(ca, NULL, 0, &cal) == FERROTLS_ERR_BUFFER_TOO_SMALL && cal > 100 && cal < CAP);
    CHECK(ferrotls_ca_cert_pem(ca, cacert, CAP, &cal) == FERROTLS_OK && memcmp(cacert, "-----BEGIN CERTIFICATE-----", 27) == 0);
    CHECK(ferrotls_ca_key_pem(ca, cakey, CAP, &cakl) == FERROTLS_OK && memcmp(cakey, "-----BEGIN PRIVATE KEY-----", 27) == 0);
    ferrotls_ca_t *again = NULL;
    CHECK(ferrotls_ca_from_pem(cacert, cal, cakey, cakl, &again) == FERROTLS_OK);
    ferrotls_ca_t *junk = NULL;
    CHECK(ferrotls_ca_from_pem(cacert, cal, (const uint8_t *)"junk", 4, &junk) != FERROTLS_OK && !junk);
    ferrotls_ca_free(again); ferrotls_ca_free(NULL);
    const char *badc[1] = { "10.0.0.0/99" };
    ferrotls_ca_t *bad = NULL;
    CHECK(ferrotls_ca_create("x", 1, badc, 1, &bad) == FERROTLS_ERR_ARGUMENT && !bad);
    PASS("authority: create, PEM out, reload, bad arguments");

    /* ---- leaf: sizes, names, errors ---- */
    const char *two[2] = { "www.example.test", "10.1.2.3" };
    CHECK(ferrotls_ca_issue_leaf(ca, two, 2, 3, NULL, 0, &cl, NULL, 0, &kl) == FERROTLS_ERR_BUFFER_TOO_SMALL && cl > 100 && kl > 100);
    CHECK(ferrotls_ca_issue_leaf(ca, two, 2, 3, cert, CAP, &cl, key, CAP, &kl) == FERROTLS_OK);
    const char *badname[1] = { "bad name" };
    CHECK(ferrotls_ca_issue_leaf(ca, badname, 1, 3, cert, CAP, &cl, key, CAP, &kl) == FERROTLS_ERR_ARGUMENT);
    CHECK(ferrotls_ca_issue_leaf(ca, two, 0, 3, cert, CAP, &cl, key, CAP, &kl) == FERROTLS_ERR_ARGUMENT);
    CHECK(ferrotls_ca_issue_leaf(ca, two, 2, 9999, cert, CAP, &cl, key, CAP, &kl) == FERROTLS_ERR_ARGUMENT);
    CHECK(ferrotls_ca_issue_leaf(NULL, two, 2, 3, cert, CAP, &cl, key, CAP, &kl) == FERROTLS_ERR_ARGUMENT);
    /* every call signs a new certificate (the signature length varies): a buffer of the reported size must always do */
    for (int i = 0; i < 300; i++) {
        size_t c1 = 0, k1 = 0, c2 = 0, k2 = 0;
        CHECK(ferrotls_ca_issue_leaf(ca, two, 2, 3, NULL, 0, &c1, NULL, 0, &k1) == FERROTLS_ERR_BUFFER_TOO_SMALL);
        uint8_t *cb = malloc(c1), *kb = malloc(k1);
        CHECK(ferrotls_ca_issue_leaf(ca, two, 2, 3, cb, c1, &c2, kb, k1, &k2) == FERROTLS_OK && c2 <= c1 && k2 <= k1);
        free(cb); free(kb);
    }
    PASS("leaf certificate: size query, names, argument errors, retry with the reported size (300 times)");

    /* ---- server certificate callback: the name in the hello picks the identity ---- */
    resolver r; memset(&r, 0, sizeof r);
    r.names[0] = "a.example.test"; r.names[1] = "b.example.test";
    for (int i = 0; i < 2; i++) {
        CHECK(issue(ca, r.names[i], cert, &cl, key, &kl, CAP) == FERROTLS_OK);
        CHECK(ferrotls_server_identity_from_pem(cert, cl, key, kl, &r.ids[i]) == FERROTLS_OK);
    }
    /* the configuration's own certificate is the fallback */
    CHECK(issue(ca, "fallback.example.test", cert, &cl, key, &kl, CAP) == FERROTLS_OK);
    ferrotls_server_config_t *sc = NULL;
    CHECK(ferrotls_server_config_new(cert, cl, key, kl, &sc) == FERROTLS_OK);
    const uint8_t *protos[1] = { (const uint8_t *)"http/1.1" }; size_t plens[1] = { 8 };
    CHECK(ferrotls_server_config_set_alpn(sc, protos, plens, 1) == FERROTLS_OK);
    CHECK(ferrotls_server_config_set_cert_resolver(sc, NULL, NULL) == FERROTLS_ERR_ARGUMENT);
    CHECK(ferrotls_server_config_set_cert_resolver(sc, pick, &r) == FERROTLS_OK);
    ferrotls_roots_t *roots = NULL;
    CHECK(ferrotls_roots_new(&roots) == FERROTLS_OK && ferrotls_roots_add_pem(roots, cacert, cal, &added, &skipped) == FERROTLS_OK && added == 1);

    char seen[128] = "";
    CHECK(connect_to(sc, roots, "a.example.test", seen, sizeof seen) == 0);
    CHECK(strcmp(seen, "a.example.test") == 0 && strcmp(r.last, "a.example.test") == 0 && r.last_alpn == 1);
    CHECK(connect_to(sc, roots, "b.example.test", seen, sizeof seen) == 0 && strcmp(seen, "b.example.test") == 0);
    CHECK(r.calls == 2);
    /* a name the callback does not know: it answers NULL, the configured certificate (for another name) is served and the client refuses it */
    CHECK(connect_to(sc, roots, "c.example.test", NULL, 0) != 0 && strcmp(r.last, "c.example.test") == 0);
    /* the fallback's own name works through the "no opinion" path */
    CHECK(connect_to(sc, roots, "fallback.example.test", seen, sizeof seen) == 0);
    /* an IP literal sends no name */
    CHECK(connect_to(sc, roots, "127.0.0.1", NULL, 0) != 0 && strcmp(r.last, "(none)") == 0);
    PASS("server certificate callback: SNI picks the identity, NULL falls back, IP literal gives no name");

    /* ---- a client that trusts another authority refuses the certificate ---- */
    ferrotls_ca_t *other = NULL; ferrotls_roots_t *oroots = NULL; static uint8_t ocert[CAP];
    CHECK(ferrotls_ca_create("other CA", 30, NULL, 0, &other) == FERROTLS_OK && ferrotls_ca_cert_pem(other, ocert, CAP, &cl) == FERROTLS_OK);
    CHECK(ferrotls_roots_new(&oroots) == FERROTLS_OK && ferrotls_roots_add_pem(oroots, ocert, cl, &added, &skipped) == FERROTLS_OK);
    CHECK(connect_to(sc, oroots, "a.example.test", NULL, 0) != 0);
    PASS("a client that does not trust the authority refuses");

    ferrotls_roots_free(oroots); ferrotls_ca_free(other); ferrotls_roots_free(roots);
    ferrotls_server_config_free(sc);
    for (int i = 0; i < 2; i++) ferrotls_server_identity_free(r.ids[i]);
    ferrotls_server_identity_free(NULL);
    ferrotls_ca_free(ca);
    printf(failures ? "FAILED %d\n" : "ALL PASS\n", failures);
    return failures ? 1 : 0;
}

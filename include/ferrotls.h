/*
 * FerroTLS C ABI, version 1. See docs/bindings.md for the rules; docs/quic-integration.md for the QUIC hook.
 *
 * FerroTLS is not Security-reviewed or audited. This ABI is sans-IO: you move bytes between FerroTLS and your own sockets
 * or QUIC stack. Certificate verification cannot be turned off through this API.
 *
 * Conventions
 *  - Objects are opaque pointers made by *_new and released by *_free (NULL is accepted by every *_free).
 *  - Return values: 0 = FERROTLS_OK, small positive = a normal condition, negative = an error. The text of the last error of
 *    the calling thread: ferrotls_last_error_message().
 *  - Variable-size output goes to a caller buffer. If it is too small nothing is consumed, *needed gets the size and
 *    FERROTLS_ERR_BUFFER_TOO_SMALL is returned.
 *  - A configuration is frozen by the first session made from it (later setters return FERROTLS_ERR_STATE). Sessions keep
 *    their configuration alive: free configurations and sessions in any order.
 *  - An object must be used from one thread at a time; different objects may be used from different threads.
 *  - A Rust panic is caught at the boundary and reported as FERROTLS_ERR_PANIC; do not use the object afterwards.
 */
#ifndef FERROTLS_H
#define FERROTLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FERROTLS_ABI_VERSION 1u

/* ---- status codes ---- */
#define FERROTLS_OK 0
#define FERROTLS_WANT_INPUT 1 /* feed more network bytes (read: no application data yet) */
#define FERROTLS_CLEAN_EOF 2  /* the peer closed with close_notify */
#define FERROTLS_NONE 3       /* no more events / handshake data */
#define FERROTLS_REPLY 4      /* DTLS listener: send the reply datagram back to the peer; no session yet */
#define FERROTLS_ERR_ARGUMENT (-1)
#define FERROTLS_ERR_STATE (-2)
#define FERROTLS_ERR_CONFIG (-3)
#define FERROTLS_ERR_CERTIFICATE (-4)
#define FERROTLS_ERR_PEER_MISBEHAVED (-5)
#define FERROTLS_ERR_PEER_INCOMPATIBLE (-6)
#define FERROTLS_ERR_ALERT_RECEIVED (-7)
#define FERROTLS_ERR_IO (-8) /* includes a stream that ended without close_notify (truncation) */
#define FERROTLS_ERR_BUFFER_TOO_SMALL (-9)
#define FERROTLS_ERR_ECH_REJECTED (-10)
#define FERROTLS_ERR_PANIC (-11)
#define FERROTLS_ERR_OTHER (-12)
#define FERROTLS_ERR_TIMEOUT (-13)   /* DTLS: the flight was retransmitted the configured number of times without an answer */
#define FERROTLS_ERR_TOO_LARGE (-14) /* DTLS: the datagram would exceed the MTU */

typedef struct ferrotls_roots ferrotls_roots_t;
typedef struct ferrotls_identity ferrotls_identity_t;
typedef struct ferrotls_client_config ferrotls_client_config_t;
typedef struct ferrotls_server_config ferrotls_server_config_t;
typedef struct ferrotls_session ferrotls_session_t;
typedef struct ferrotls_quic ferrotls_quic_t;
typedef struct ferrotls_dtls ferrotls_dtls_t;
typedef struct ferrotls_dtls_listener ferrotls_dtls_listener_t;

/* ---- library information ---- */
uint32_t ferrotls_abi_version(void);
const char *ferrotls_version(void); /* NUL-terminated, static */
int ferrotls_last_error_message(uint8_t *buf, size_t cap, size_t *needed); /* UTF-8, not NUL-terminated */

/* ---- trust roots ---- */
int ferrotls_roots_new(ferrotls_roots_t **out);
int ferrotls_roots_add_pem(ferrotls_roots_t *r, const uint8_t *pem, size_t len, size_t *added, size_t *skipped);
int ferrotls_roots_from_system(ferrotls_roots_t **out);
void ferrotls_roots_free(ferrotls_roots_t *r);

/* ---- client identities ---- */
int ferrotls_identity_from_pem(const uint8_t *cert_pem, size_t cert_len, const uint8_t *key_pem, size_t key_len, ferrotls_identity_t **out);
void ferrotls_identity_free(ferrotls_identity_t *i);

/* ---- client configuration ---- */
int ferrotls_client_config_new(const ferrotls_roots_t *roots, ferrotls_client_config_t **out);
int ferrotls_client_config_set_alpn(ferrotls_client_config_t *c, const uint8_t *const *protos, const size_t *lens, size_t n);
int ferrotls_client_config_set_tls13_only(ferrotls_client_config_t *c);
/* Delegated credentials (RFC 9345, TLS 1.3 only): offer them; a server may then sign with a short-lived key its certificate authorised.
 * Self-tested, no foreign peer yet (docs/DELEGATED-CREDENTIALS.md). */
int ferrotls_client_config_offer_delegated_credentials(ferrotls_client_config_t *c);
int ferrotls_client_config_set_identity_pem(ferrotls_client_config_t *c, const uint8_t *cert_pem, size_t cert_len,
                                            const uint8_t *key_pem, size_t key_len);
int ferrotls_client_config_add_identity_pem(ferrotls_client_config_t *c, const uint8_t *cert_pem, size_t cert_len,
                                            const uint8_t *key_pem, size_t key_len);
/* Client certificate chosen by the application. The callback runs during a handshake, possibly on any thread that drives a
 * session of this configuration, and for several sessions at once: it must be thread-safe, quick, and must not call back into
 * ferrotls with the same session. `sig_algs` are the signature scheme codes the server accepts; `authorities` are the DER
 * names of the CAs it trusts (n_auth may be 0). Return an identity, or NULL to send no certificate (the answer is final).
 * The returned identity is only read during the callback (the library keeps its own reference), so it may be freed afterwards.
 * `user` must stay valid as long as the configuration or any session made from it exists. */
typedef const ferrotls_identity_t *(*ferrotls_client_cert_cb)(void *user, const uint16_t *sig_algs, size_t n_sig,
                                                             const uint8_t *const *authorities, const size_t *auth_lens, size_t n_auth);
int ferrotls_client_config_set_cert_resolver(ferrotls_client_config_t *c, ferrotls_client_cert_cb cb, void *user);

/* Server certificate chosen by the application from the ClientHello (SNI callback): per-name or on-demand certificates, hot reload.
 * Same threading rules as ferrotls_client_cert_cb. `server_name` is the lower-case name the client asked for, NULL when it sent none or an IP
 * literal; `alpn` are the protocols it offered (n_alpn may be 0). Return an identity, or NULL for "no opinion": the certificate of the server
 * configuration is used. Be quick and never block on the network; keep and reuse identities (build one per name, not per connection).
 * The returned identity is only read during the callback (the library keeps its own reference). */
typedef struct ferrotls_server_identity ferrotls_server_identity_t;
typedef const ferrotls_server_identity_t *(*ferrotls_server_cert_cb)(void *user, const char *server_name, const uint8_t *const *alpn, const size_t *alpn_lens, size_t n_alpn);
int ferrotls_server_identity_from_pem(const uint8_t *cert_pem, size_t cert_len, const uint8_t *key_pem, size_t key_len, ferrotls_server_identity_t **out);
void ferrotls_server_identity_free(ferrotls_server_identity_t *i);
int ferrotls_server_config_set_cert_resolver(ferrotls_server_config_t *c, ferrotls_server_cert_cb cb, void *user);
/* The server name (SNI) a client asked for, on a server session; *needed is 0 when it sent none or an IP literal. ERR_STATE on a client session. */
int ferrotls_session_server_name(const ferrotls_session_t *s, uint8_t *buf, size_t cap, size_t *needed);

/* A local certificate authority (ECDSA P-256) and the TLS server certificates it signs. ca_create: `days` 1..7300; `permitted` limits the names it may
 * vouch for (critical nameConstraints): each string is a DNS name ("example.com" covers the name and everything below it) or an address range
 * ("10.0.0.0/8", "2001:db8::/32"); n_permitted 0 = no limit (enforced by this library's client verifier for dNSName and iPAddress names, and by OpenSSL). The certificate is CA:TRUE pathlen:0, keyCertSign+cRLSign. ca_issue_leaf: names are DNS names,
 * "*.wildcards" or IP literals; the certificate has subjectAltName, serverAuth, a random serial; days must end inside the authority's validity. Outputs are PEM
 * follow the buffer rule (both or neither). Each call makes a NEW key and certificate and the signature length varies by a byte or two, so after ERR_BUFFER_TOO_SMALL the *_needed values are upper bounds (16 bytes of slack): retry with those; on success they are exact. Keys are secret: wipe the buffers after use. */
typedef struct ferrotls_ca ferrotls_ca_t;
int ferrotls_ca_create(const char *common_name, uint32_t days, const char *const *permitted, size_t n_permitted, ferrotls_ca_t **out);
int ferrotls_ca_from_pem(const uint8_t *cert_pem, size_t cert_len, const uint8_t *key_pem, size_t key_len, ferrotls_ca_t **out);
int ferrotls_ca_cert_pem(const ferrotls_ca_t *ca, uint8_t *buf, size_t cap, size_t *needed);
int ferrotls_ca_key_pem(const ferrotls_ca_t *ca, uint8_t *buf, size_t cap, size_t *needed);
int ferrotls_ca_issue_leaf(const ferrotls_ca_t *ca, const char *const *names, size_t n_names, uint32_t days,
                           uint8_t *cert, size_t cert_cap, size_t *cert_needed, uint8_t *key, size_t key_cap, size_t *key_needed);
void ferrotls_ca_free(ferrotls_ca_t *ca);
int ferrotls_client_config_set_ech_config_list(ferrotls_client_config_t *c, const uint8_t *list, size_t len);
int ferrotls_client_config_enable_ech_grease(ferrotls_client_config_t *c);
void ferrotls_client_config_free(ferrotls_client_config_t *c);

/* ---- server configuration ---- */
int ferrotls_server_config_new(const uint8_t *cert_pem, size_t cert_len, const uint8_t *key_pem, size_t key_len,
                               ferrotls_server_config_t **out);
int ferrotls_server_config_set_alpn(ferrotls_server_config_t *c, const uint8_t *const *protos, const size_t *lens, size_t n);
int ferrotls_server_config_set_tls13_only(ferrotls_server_config_t *c);
int ferrotls_server_config_enable_session_tickets(ferrotls_server_config_t *c, uint32_t lifetime_secs /* 0 = default */);
/* Server-side session cache: bounded (oldest evicted first), this process only. capacity 1..=10000000; lifetime_secs 0 = default. */
int ferrotls_server_config_enable_session_cache(ferrotls_server_config_t *c, size_t capacity, int single_use, uint32_t lifetime_secs);
/* Single-use TLS 1.3 sealed tickets (enable_session_tickets first): a second use gets a full handshake, not an error. In-memory, per process, bounded
 * (capacity 1..=10000000), fails closed when full; several servers would need a shared store, which the C ABI does not offer. */
int ferrotls_server_config_enable_ticket_replay_protection(ferrotls_server_config_t *c, size_t capacity);
/* TLS 1.3 HelloRetryRequest cookies (RFC 8446 4.2.2): secret >= 16 bytes, lifetime_secs >= 1, always != 0 forces a cookie-only round. Not bound to the
 * client's address; not used with ECH. */
int ferrotls_server_config_enable_retry_cookies(ferrotls_server_config_t *c, const uint8_t *secret, size_t secret_len, uint32_t lifetime_secs, int always);
/* Stateless front-end for the cookies: `data` = the first record a client sent. Returns 1 with a HelloRetryRequest (+ CCS) record in the out buffer (its size in the out_len argument):
 * send it, forget `data`, keep no state, and give the client's NEXT flight to a new server session of the same configuration. Returns 0: give `data`
 * to a session as usual. ERR_BUFFER_TOO_SMALL sets *out_len (512 always suffices). Freezes the configuration. */
int ferrotls_server_config_stateless_hello_retry(ferrotls_server_config_t *c, const uint8_t *data, size_t len, uint8_t *out, size_t cap, size_t *out_len);
/* TLS 1.3 server over TCP: ask the client for a certificate after the handshake (server config: set_client_auth with optional = 2). The request is
 * output (take_output), the answer arrives through feed/advance. ERR_PEER_INCOMPATIBLE: the client did not offer post_handshake_auth or TLS 1.2;
 * ERR_STATE before the handshake ends or while an earlier request is open; ERR_ARGUMENT on a client. Outcome: post_auth_state 0 not asked, 1 awaiting, 2 authenticated, 3 declined,
 * -1 on a client. The certificate is ferrotls_session_peer_certificate*. Not for QUIC. */
int ferrotls_session_request_client_auth(ferrotls_session_t *s);
int ferrotls_session_post_auth_state(const ferrotls_session_t *s);
int ferrotls_server_config_enable_early_data(ferrotls_server_config_t *c, uint32_t max_size); /* replayable: read docs/api.md */
int ferrotls_server_config_set_client_auth(ferrotls_server_config_t *c, const ferrotls_roots_t *roots, int optional);
void ferrotls_server_config_free(ferrotls_server_config_t *c);

/* ---- sessions (sans-IO) ---- */
int ferrotls_client_session_new(ferrotls_client_config_t *cfg, const char *server_name, ferrotls_session_t **out);
int ferrotls_server_session_new(ferrotls_server_config_t *cfg, ferrotls_session_t **out);
void ferrotls_session_free(ferrotls_session_t *s);

int ferrotls_session_feed(ferrotls_session_t *s, const uint8_t *data, size_t len); /* network bytes in */
int ferrotls_session_feed_eof(ferrotls_session_t *s);
int ferrotls_session_advance(ferrotls_session_t *s); /* handshake / decrypt; after an error the alert is in the output */
size_t ferrotls_session_output_len(ferrotls_session_t *s);
int ferrotls_session_take_output(ferrotls_session_t *s, uint8_t *buf, size_t cap, size_t *written); /* network bytes out */
int ferrotls_session_read(ferrotls_session_t *s, uint8_t *buf, size_t cap, size_t *n);  /* application data in */
int ferrotls_session_write(ferrotls_session_t *s, const uint8_t *data, size_t len);     /* application data out */
int ferrotls_session_close(ferrotls_session_t *s);                                      /* queue close_notify */
int ferrotls_session_rotate_keys(ferrotls_session_t *s);                                /* TLS 1.3 KeyUpdate */

int ferrotls_session_is_handshaking(const ferrotls_session_t *s);
int ferrotls_session_wants_input(const ferrotls_session_t *s);
int ferrotls_session_peer_alert(const ferrotls_session_t *s); /* after ERR_ALERT_RECEIVED, else -1 */
int ferrotls_session_ech_retry_configs(const ferrotls_session_t *s, uint8_t *buf, size_t cap, size_t *needed);
int ferrotls_session_alpn(const ferrotls_session_t *s, uint8_t *buf, size_t cap, size_t *needed);
const char *ferrotls_session_protocol(const ferrotls_session_t *s); /* "TLS 1.3" / "TLS 1.2" / NULL; static */
size_t ferrotls_session_peer_certificate_count(const ferrotls_session_t *s);
int ferrotls_session_peer_certificate(const ferrotls_session_t *s, size_t index, uint8_t *buf, size_t cap, size_t *needed);
int ferrotls_session_resumed(const ferrotls_session_t *s);
int ferrotls_session_delegated_credential(const ferrotls_session_t *s); /* 1 when a delegated credential (RFC 9345) signed CertificateVerify */
int ferrotls_session_ech_accepted(const ferrotls_session_t *s);
int ferrotls_session_export_keying_material(const ferrotls_session_t *s, const uint8_t *label, size_t label_len,
                                            const uint8_t *context /* NULL = none */, size_t context_len, uint8_t *out,
                                            size_t out_len);

/* ---- QUIC TLS hook (RFC 9001 / 9369; no QUIC transport) ---- */
#define FERROTLS_QUIC_LEVEL_INITIAL 0
#define FERROTLS_QUIC_LEVEL_ZERO_RTT 1
#define FERROTLS_QUIC_LEVEL_HANDSHAKE 2
#define FERROTLS_QUIC_LEVEL_ONE_RTT 3
#define FERROTLS_QUIC_EVENT_SECRET 1
#define FERROTLS_QUIC_EVENT_HANDSHAKE_COMPLETE 2
#define FERROTLS_QUIC_EVENT_EARLY_DATA_REJECTED 3 /* discard 0-RTT keys, resend the 0-RTT data at 1-RTT */
#define FERROTLS_QUIC_DIRECTION_READ 0
#define FERROTLS_QUIC_DIRECTION_WRITE 1
#define FERROTLS_QUIC_VERSION_1 1
#define FERROTLS_QUIC_VERSION_2 2

typedef struct {
    int kind;
    int level;
    int direction;
    uint32_t suite; /* TLS cipher suite code point: 0x1301, 0x1302 or 0x1303 */
    size_t secret_len;
    uint8_t secret[48];
} ferrotls_quic_event_t;

typedef struct {
    size_t key_len;
    uint8_t key[32];
    uint8_t iv[12];
    size_t hp_len;
    uint8_t hp[32];
} ferrotls_quic_packet_keys_t;

int ferrotls_quic_client_new(ferrotls_client_config_t *cfg, const char *server_name, int early_data,
                             const uint8_t *transport_params, size_t tp_len, ferrotls_quic_t **out);
int ferrotls_quic_server_new(ferrotls_server_config_t *cfg, const uint8_t *transport_params, size_t tp_len,
                             ferrotls_quic_t **out);
void ferrotls_quic_free(ferrotls_quic_t *q);
int ferrotls_quic_read_handshake(ferrotls_quic_t *q, int level, const uint8_t *data, size_t len);
int ferrotls_quic_advance(ferrotls_quic_t *q);
int ferrotls_quic_next_handshake_data(ferrotls_quic_t *q, int *level, uint8_t *buf, size_t cap, size_t *len);
int ferrotls_quic_poll_event(ferrotls_quic_t *q, ferrotls_quic_event_t *ev);
void ferrotls_quic_event_wipe(ferrotls_quic_event_t *ev);
int ferrotls_quic_is_complete(const ferrotls_quic_t *q);
int ferrotls_quic_alert(const ferrotls_quic_t *q); /* QUIC error code = 0x100 + alert; -1 if none */
int ferrotls_quic_peer_transport_parameters(const ferrotls_quic_t *q, uint8_t *buf, size_t cap, size_t *needed);
int ferrotls_quic_alpn(const ferrotls_quic_t *q, uint8_t *buf, size_t cap, size_t *needed);
int ferrotls_quic_early_data_accepted(const ferrotls_quic_t *q);
int ferrotls_quic_derive_packet_keys(int version, uint32_t suite, const uint8_t *secret, size_t secret_len,
                                     ferrotls_quic_packet_keys_t *out);
int ferrotls_quic_next_secret(int version, uint32_t suite, const uint8_t *secret, size_t secret_len, uint8_t *out48,
                              size_t *out_len);
int ferrotls_quic_initial_secrets(int version, const uint8_t *dcid, size_t dcid_len, uint8_t client_secret[32],
                                  uint8_t server_secret[32]);

/* ---- DTLS 1.2 / 1.3 (RFC 6347, RFC 9147), sans-IO ----
 * A session moves datagrams, not a byte stream: ferrotls_dtls_poll_transmit gives one UDP payload, ferrotls_dtls_handle_datagram takes one.
 * There is no clock inside: pass now_ms, a monotonic millisecond counter of your choice (only differences matter; never decreasing), to every call
 * that has it. ferrotls_dtls_poll_timeout returns the deadline in the same unit; call ferrotls_dtls_handle_timeout when it has passed.
 * The version of a client is chosen by the caller: 12, 13, or 0 for ONE ClientHello that offers both (the server decides; there is deliberately no
 * retry-after-failure fallback, a forged failure would be a downgrade lever, and a 1.3-capable server that answers in 1.2 is refused by its downgrade sentinel). A server listener accepts both. DTLS 1.3 resumption works (ferrotls_dtls_resumed); connection IDs work for DTLS 1.2 and 1.3 (options, ferrotls_dtls_connection_id); DTLS 1.3 0-RTT: ferrotls_dtls_client_new_early. See docs/DTLS.md. */
typedef struct {
    const uint16_t *srtp_profiles; /* RFC 5764/7714 numbers (1, 2, 7, 8), most preferred first; NULL/0 = no DTLS-SRTP */
    size_t srtp_count;
    int srtp_required;
    const char *peer_fingerprint; /* NULL, or "sha-256 AA:BB:.." (sha-256/384/512): accept exactly that certificate, examine no chain;
                                   * on a listener this also requests and requires a client certificate */
    int connection_id_enabled;   /* DTLS connection ID (RFC 9146, both versions); 0 (zero-initialised) = not used */
    size_t connection_id_len;    /* with the above: ask the peer to put a random ID of this many bytes (0..32) in records to us; 0 = "send yours, I need none" */
    size_t record_padding;       /* > 1: pad the protected content of every application-data record we send to a multiple of this many bytes (0..16384; DTLS 1.3 and
                                  * DTLS 1.2 with a connection ID; never beyond the MTU). 0 (zero-initialised) = none. Added in Step 85: zero-initialise the struct */
    size_t record_padding_random; /* add 0..this many random padding bytes to every application-data record on top of the above (0..16384; same limits). Added in Step 87 */
} ferrotls_dtls_options_t;

typedef struct {
    uint16_t profile;
    uint8_t key_len;
    uint8_t salt_len;
    uint8_t client_key[32];
    uint8_t server_key[32];
    uint8_t client_salt[14];
    uint8_t server_salt[14];
} ferrotls_srtp_keys_t;

/* A client configuration with no trust roots, only for sessions that pin the server by fingerprint. */
int ferrotls_client_config_new_for_pinned_peers(ferrotls_client_config_t **out);

int ferrotls_dtls_client_new(ferrotls_client_config_t *cfg, const char *server_name, int version /* 12, 13, or 0 = offer both in one ClientHello */,
                             const ferrotls_dtls_options_t *options /* may be NULL */, uint64_t now_ms,
                             ferrotls_dtls_t **out);
/* DTLS 1.3 only. Sends `early` as REPLAYABLE 0-RTT data with the ClientHello when a ticket from an earlier connection (same client config; server has tickets +
 * early data enabled) allows it. Check ferrotls_dtls_early_data_offered / _accepted; if refused, send the data again with ferrotls_dtls_write. */
int ferrotls_dtls_client_new_early(ferrotls_client_config_t *cfg, const char *server_name, const ferrotls_dtls_options_t *options /* may be NULL */,
                                   const uint8_t *early, size_t early_len, uint64_t now_ms, ferrotls_dtls_t **out);
int ferrotls_dtls_early_data_offered(const ferrotls_dtls_t *s);  /* client: 1 = early data went out with the ClientHello */
int ferrotls_dtls_early_data_accepted(const ferrotls_dtls_t *s); /* client: 1 accepted, 0 refused, -1 unknown yet; server: 1 = this connection accepted early data */
int ferrotls_dtls_read_early(ferrotls_dtls_t *s, uint8_t *buf, size_t cap, size_t *n); /* server: next 0-RTT datagram (replayable!); WANT_INPUT: none */
void ferrotls_dtls_free(ferrotls_dtls_t *s);

int ferrotls_dtls_listener_new(ferrotls_server_config_t *cfg, const ferrotls_dtls_options_t *options /* may be NULL */,
                               uint64_t now_ms, ferrotls_dtls_listener_t **out);
void ferrotls_dtls_listener_free(ferrotls_dtls_listener_t *l);
/* For a datagram from a peer without a session. peer = opaque sender id (e.g. the address bytes); the cookie is bound to it.
 * FERROTLS_OK: *out is a new session that consumed the datagram. FERROTLS_REPLY: send reply[0..*reply_len) back to the peer.
 * FERROTLS_NONE: not a usable hello, drop it. */
int ferrotls_dtls_listener_accept(ferrotls_dtls_listener_t *l, const uint8_t *peer, size_t peer_len, const uint8_t *datagram,
                                  size_t len, uint64_t now_ms, uint8_t *reply, size_t reply_cap, size_t *reply_len,
                                  ferrotls_dtls_t **out);

int ferrotls_dtls_handle_datagram(ferrotls_dtls_t *s, const uint8_t *data, size_t len, uint64_t now_ms);
int ferrotls_dtls_handle_timeout(ferrotls_dtls_t *s, uint64_t now_ms);
int ferrotls_dtls_poll_transmit(ferrotls_dtls_t *s, uint8_t *buf, size_t cap, size_t *written); /* NONE when nothing is pending */
int ferrotls_dtls_poll_timeout(const ferrotls_dtls_t *s, uint64_t now_ms, uint64_t *deadline_ms); /* NONE when no timer runs */
int ferrotls_dtls_write(ferrotls_dtls_t *s, const uint8_t *data, size_t len);
int ferrotls_dtls_read(ferrotls_dtls_t *s, uint8_t *buf, size_t cap, size_t *n); /* WANT_INPUT: none waiting; CLEAN_EOF: close_notify */
int ferrotls_dtls_close(ferrotls_dtls_t *s);
int ferrotls_dtls_key_update(ferrotls_dtls_t *s, int request_peer); /* DTLS 1.3 only */
/* DTLS 1.3 server: ask the client for a certificate after the handshake (server config: ferrotls_server_config_set_client_auth with optional = 2).
 * ERR_PEER_INCOMPATIBLE when the client did not offer post_handshake_auth, ERR_STATE before the handshake ends, ERR_OTHER while a KeyUpdate or an
 * earlier request is open. Outcome: ferrotls_dtls_post_auth_state = 0 not asked, 1 awaiting, 2 authenticated, 3 declined (-1 on a client). */
int ferrotls_dtls_request_client_auth(ferrotls_dtls_t *s);
/* DTLS 1.3 external pre-shared keys. identity names the key, secret is at least 16 bytes, sha384 != 0 binds it to SHA-384 (TLS_AES_256_GCM_SHA384),
 * else SHA-256. Client: offered when no resumption ticket is at hand. Server: call once per identity; a client that proves one needs no certificate.
 * A server that does not take it runs the certificate handshake. DTLS 1.2 and TLS ignore these. */
int ferrotls_client_config_set_external_psk(ferrotls_client_config_t *c, const uint8_t *identity, size_t identity_len, const uint8_t *secret, size_t secret_len, int sha384);
int ferrotls_server_config_add_external_psk(ferrotls_server_config_t *c, const uint8_t *identity, size_t identity_len, const uint8_t *secret, size_t secret_len, int sha384);
/* Delegated credentials, server side (RFC 9345): `cred` and `key_pem` come from ferrotls_delegated_credential_issue; renew before they expire (max 7 days).
 * issue: the certificate must carry the DelegationUsage extension; valid_secs counts from its notBefore and may reach at most 7 days past now.
 * Both output buffers are filled or neither (ERR_BUFFER_TOO_SMALL; the credential is signed anew on every call and the signature length varies, so then *_needed are
 * upper bounds with 16 bytes of slack: retry with those; on success they are exact). The key is secret: wipe it after use. */
int ferrotls_server_config_set_delegated_credential(ferrotls_server_config_t *c, const uint8_t *cred, size_t cred_len, const uint8_t *key_pem, size_t key_len);
int ferrotls_delegated_credential_issue(const uint8_t *cert_pem, size_t cert_len, const uint8_t *cert_key_pem, size_t cert_key_len, uint32_t valid_secs,
                                        uint8_t *cred, size_t cred_cap, size_t *cred_needed, uint8_t *key_pem, size_t key_cap, size_t *key_needed);
int ferrotls_dtls_used_external_psk(const ferrotls_dtls_t *s); /* client: 1 when the server took our PSK */
/* The same with a key-exchange mode. Client: 0 offer psk_dhe_ke only, 1 offer psk_dhe_ke and psk_ke, 2 offer psk_ke only. Server: 0 psk_dhe_ke only;
 * 1 or 2 also accept psk_ke from a client that offers nothing better. psk_ke has NO forward secrecy. */
int ferrotls_client_config_set_external_psk_ke(ferrotls_client_config_t *c, const uint8_t *identity, size_t identity_len, const uint8_t *secret, size_t secret_len, int sha384, int mode);
int ferrotls_server_config_add_external_psk_ke(ferrotls_server_config_t *c, const uint8_t *identity, size_t identity_len, const uint8_t *secret, size_t secret_len, int sha384, int mode);
int ferrotls_dtls_psk_ke(const ferrotls_dtls_t *s); /* 1 when the PSK was taken in psk_ke mode (client and server) */
/* Configurations without certificates, for pre-shared keys only (DTLS 1.3). The server refuses every client that does not prove a PSK it knows (and all TLS /
 * DTLS 1.2 clients); the client has no trust roots, so a server that does not take its PSK is refused. */
int ferrotls_server_config_new_psk_only(ferrotls_server_config_t **out);
int ferrotls_client_config_new_psk_only(ferrotls_client_config_t **out);
int ferrotls_dtls_psk_identity(const ferrotls_dtls_t *s, uint8_t *buf, size_t cap, size_t *needed); /* server: NONE when no PSK authenticated the client */
int ferrotls_dtls_post_auth_state(const ferrotls_dtls_t *s);
int ferrotls_dtls_is_handshaking(const ferrotls_dtls_t *s);
int ferrotls_dtls_peer_alert(const ferrotls_dtls_t *s); /* after FERROTLS_ERR_ALERT_RECEIVED; -1 if none */
int ferrotls_dtls_resumed(const ferrotls_dtls_t *s); /* 1: resumed from a ticket (DTLS 1.3; the server needs enable_session_tickets, a client config keeps tickets by default) */
const char *ferrotls_dtls_protocol(const ferrotls_dtls_t *s); /* "DTLS 1.2" / "DTLS 1.3", NULL while handshaking */
int ferrotls_dtls_alpn(const ferrotls_dtls_t *s, uint8_t *buf, size_t cap, size_t *needed);
size_t ferrotls_dtls_peer_certificate_count(const ferrotls_dtls_t *s);
int ferrotls_dtls_peer_certificate(const ferrotls_dtls_t *s, size_t index, uint8_t *buf, size_t cap, size_t *needed);
int ferrotls_dtls_export_keying_material(const ferrotls_dtls_t *s, const uint8_t *label, size_t label_len,
                                         const uint8_t *context /* NULL = none */, size_t context_len, uint8_t *out,
                                         size_t out_len);
int ferrotls_dtls_srtp_profile(const ferrotls_dtls_t *s); /* 0 = none */
int ferrotls_dtls_srtp_keys(const ferrotls_dtls_t *s, ferrotls_srtp_keys_t *out); /* NONE if no SRTP profile */
void ferrotls_srtp_keys_wipe(ferrotls_srtp_keys_t *k);
/* DTLS connection IDs (RFC 9146, DTLS 1.2 and 1.3). NONE: not negotiated; OK with *needed == 0: negotiated, empty. */
int ferrotls_dtls_connection_id(const ferrotls_dtls_t *s, uint8_t *buf, size_t cap, size_t *needed);      /* the ID the peer puts in records to us */
/* Connection ID updates (DTLS 1.3 only, RFC 9147 section 9; DTLS 1.2 gives FERROTLS_ERR_PEER_INCOMPATIBLE). Needs a negotiated ID. */
int ferrotls_dtls_request_connection_ids(ferrotls_dtls_t *s, int num);                  /* ask the peer for 1..255 more IDs of ours; it answers by itself */
int ferrotls_dtls_provide_connection_ids(ferrotls_dtls_t *s, size_t count, int immediate); /* give the peer 1..8 IDs; immediate: it switches to the first now */
size_t ferrotls_dtls_spare_connection_ids(const ferrotls_dtls_t *s);                    /* spares the peer gave us, unused */
int ferrotls_dtls_use_next_connection_id(ferrotls_dtls_t *s);                           /* 1 switched to the next spare, 0 none left */
size_t ferrotls_dtls_retired_connection_ids(const ferrotls_dtls_t *s);                  /* IDs of ours retired (peer moved on and left them quiet for 30 s) */
size_t ferrotls_dtls_connection_id_count(const ferrotls_dtls_t *s);                     /* IDs of ours we accept in incoming records */
int ferrotls_dtls_connection_id_at(const ferrotls_dtls_t *s, size_t index, uint8_t *buf, size_t cap, size_t *needed);
int ferrotls_dtls_peer_connection_id(const ferrotls_dtls_t *s, uint8_t *buf, size_t cap, size_t *needed); /* the ID we put in records to the peer */
/* The ID of a datagram (for sessions whose IDs are cid_len bytes): route by it when the source address may have changed. NONE if it carries none. */
int ferrotls_dtls_datagram_connection_id(const uint8_t *data, size_t len, size_t cid_len, uint8_t *buf, size_t cap, size_t *needed);

#ifdef __cplusplus
}
#endif
#endif /* FERROTLS_H */

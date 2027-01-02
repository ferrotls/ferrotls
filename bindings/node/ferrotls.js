'use strict';
// FerroTLS Node.js binding (koffi, an FFI package; Node itself has no built-in FFI) over include/ferrotls.h. Sans-IO.
// STATUS: tested with koffi 2.x on Node 22, Linux x86-64 (scripts/test_node_binding.sh). Other platforms/Node versions not tested. See docs/bindings.md.
// Certificate verification cannot be disabled through this API. One object, one thread at a time.
const koffi = require('koffi');
const path = require('path');

const OK = 0, WANT_INPUT = 1, CLEAN_EOF = 2, NONE = 3, REPLY = 4;
const ERR_ARGUMENT = -1, ERR_PEER_INCOMPATIBLE = -6, ERR_BUFFER_TOO_SMALL = -9, ERR_TIMEOUT = -13, ERR_TOO_LARGE = -14;
const ext = process.platform === 'win32' ? 'ferrotls.dll' : process.platform === 'darwin' ? 'libferrotls.dylib' : 'libferrotls.so';
const lib = koffi.load(process.env.FERROTLS_LIB || path.join(__dirname, '..', '..', 'target', 'release', ext));

const Roots_ = koffi.opaque('ferrotls_roots');
const CC_ = koffi.opaque('ferrotls_client_config');
const SC_ = koffi.opaque('ferrotls_server_config');
const S_ = koffi.opaque('ferrotls_session');
const D_ = koffi.opaque('ferrotls_dtls');
const DL_ = koffi.opaque('ferrotls_dtls_listener');
const SI_ = koffi.opaque('ferrotls_server_identity');
const CA_ = koffi.opaque('ferrotls_ca');
const CertCbProto = koffi.proto('const ferrotls_server_identity *ferrotls_server_cert_cb(void *user, const char *server_name, const uint8_t *const *alpn, const size_t *alpn_lens, size_t n_alpn)');
const DtlsOptionsC = koffi.struct('ferrotls_dtls_options', {
  srtp_profiles: 'const uint16_t *', srtp_count: 'size_t', srtp_required: 'int', peer_fingerprint: 'const char *',
  connection_id_enabled: 'int', connection_id_len: 'size_t', record_padding: 'size_t', record_padding_random: 'size_t',
});
const SrtpKeysC = koffi.struct('ferrotls_srtp_keys', {
  profile: 'uint16_t', key_len: 'uint8_t', salt_len: 'uint8_t',
  client_key: koffi.array('uint8_t', 32), server_key: koffi.array('uint8_t', 32),
  client_salt: koffi.array('uint8_t', 14), server_salt: koffi.array('uint8_t', 14),
});

const f = {
  abi: lib.func('uint32_t ferrotls_abi_version()'),
  version: lib.func('const char *ferrotls_version()'),
  last: lib.func('int ferrotls_last_error_message(_Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  rootsNew: lib.func('int ferrotls_roots_new(_Out_ ferrotls_roots **out)'),
  rootsAdd: lib.func('int ferrotls_roots_add_pem(ferrotls_roots *r, const uint8_t *pem, size_t len, _Out_ size_t *added, _Out_ size_t *skipped)'),
  rootsFree: lib.func('void ferrotls_roots_free(ferrotls_roots *r)'),
  ccNew: lib.func('int ferrotls_client_config_new(ferrotls_roots *roots, _Out_ ferrotls_client_config **out)'),
  ccAlpn: lib.func('int ferrotls_client_config_set_alpn(ferrotls_client_config *c, const uint8_t **protos, const size_t *lens, size_t n)'),
  cc13: lib.func('int ferrotls_client_config_set_tls13_only(ferrotls_client_config *c)'),
  ccFree: lib.func('void ferrotls_client_config_free(ferrotls_client_config *c)'),
  scNew: lib.func('int ferrotls_server_config_new(const uint8_t *cert, size_t cl, const uint8_t *key, size_t kl, _Out_ ferrotls_server_config **out)'),
  scAlpn: lib.func('int ferrotls_server_config_set_alpn(ferrotls_server_config *c, const uint8_t **protos, const size_t *lens, size_t n)'),
  sc13: lib.func('int ferrotls_server_config_set_tls13_only(ferrotls_server_config *c)'),
  scEarly: lib.func('int ferrotls_server_config_enable_early_data(ferrotls_server_config *c, uint32_t max_size)'),
  scTix: lib.func('int ferrotls_server_config_enable_session_tickets(ferrotls_server_config *c, uint32_t lifetime)'),
  scFree: lib.func('void ferrotls_server_config_free(ferrotls_server_config *c)'),
  scAuth: lib.func('int ferrotls_server_config_set_client_auth(ferrotls_server_config *c, const ferrotls_roots *r, int optional)'),
  scReplay: lib.func('int ferrotls_server_config_enable_ticket_replay_protection(ferrotls_server_config *c, size_t capacity)'),
  scCookies: lib.func('int ferrotls_server_config_enable_retry_cookies(ferrotls_server_config *c, const uint8_t *secret, size_t len, uint32_t lifetime, int always)'),
  scStateless: lib.func('int ferrotls_server_config_stateless_hello_retry(ferrotls_server_config *c, const uint8_t *data, size_t len, _Out_ uint8_t *out, size_t cap, _Out_ size_t *out_len)'),
  sRca: lib.func('int ferrotls_session_request_client_auth(ferrotls_session *s)'),
  sPas: lib.func('int ferrotls_session_post_auth_state(const ferrotls_session *s)'),
  csNew: lib.func('int ferrotls_client_session_new(ferrotls_client_config *cfg, const char *name, _Out_ ferrotls_session **out)'),
  ssNew: lib.func('int ferrotls_server_session_new(ferrotls_server_config *cfg, _Out_ ferrotls_session **out)'),
  sFree: lib.func('void ferrotls_session_free(ferrotls_session *s)'),
  sFeed: lib.func('int ferrotls_session_feed(ferrotls_session *s, const uint8_t *d, size_t n)'),
  sEof: lib.func('int ferrotls_session_feed_eof(ferrotls_session *s)'),
  sAdv: lib.func('int ferrotls_session_advance(ferrotls_session *s)'),
  sOutLen: lib.func('size_t ferrotls_session_output_len(ferrotls_session *s)'),
  sTake: lib.func('int ferrotls_session_take_output(ferrotls_session *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *written)'),
  sRead: lib.func('int ferrotls_session_read(ferrotls_session *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *n)'),
  sWrite: lib.func('int ferrotls_session_write(ferrotls_session *s, const uint8_t *d, size_t n)'),
  sClose: lib.func('int ferrotls_session_close(ferrotls_session *s)'),
  sHs: lib.func('int ferrotls_session_is_handshaking(ferrotls_session *s)'),
  sAlpn: lib.func('int ferrotls_session_alpn(ferrotls_session *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  sProto: lib.func('const char *ferrotls_session_protocol(ferrotls_session *s)'),
  sResumed: lib.func('int ferrotls_session_resumed(ferrotls_session *s)'),
  ccPskOnly: lib.func('int ferrotls_client_config_new_psk_only(_Out_ ferrotls_client_config **out)'),
  ccPsk: lib.func('int ferrotls_client_config_set_external_psk_ke(ferrotls_client_config *c, const uint8_t *id, size_t il, const uint8_t *secret, size_t sl, int sha384, int mode)'),
  scPskOnly: lib.func('int ferrotls_server_config_new_psk_only(_Out_ ferrotls_server_config **out)'),
  scPsk: lib.func('int ferrotls_server_config_add_external_psk_ke(ferrotls_server_config *c, const uint8_t *id, size_t il, const uint8_t *secret, size_t sl, int sha384, int mode)'),
  dUsedPsk: lib.func('int ferrotls_dtls_used_external_psk(const ferrotls_dtls *s)'),
  dPskKe: lib.func('int ferrotls_dtls_psk_ke(const ferrotls_dtls *s)'),
  dPskId: lib.func('int ferrotls_dtls_psk_identity(const ferrotls_dtls *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  ccPinned: lib.func('int ferrotls_client_config_new_for_pinned_peers(_Out_ ferrotls_client_config **out)'),
  dClientEarly: lib.func('int ferrotls_dtls_client_new_early(ferrotls_client_config *cfg, const char *name, const ferrotls_dtls_options *o, const uint8_t *early, size_t early_len, uint64_t now, _Out_ ferrotls_dtls **out)'),
  dEarlyOff: lib.func('int ferrotls_dtls_early_data_offered(const ferrotls_dtls *s)'),
  dEarlyAcc: lib.func('int ferrotls_dtls_early_data_accepted(const ferrotls_dtls *s)'),
  dReadEarly: lib.func('int ferrotls_dtls_read_early(ferrotls_dtls *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *n)'),
  dClient: lib.func('int ferrotls_dtls_client_new(ferrotls_client_config *cfg, const char *name, int version, const ferrotls_dtls_options *o, uint64_t now, _Out_ ferrotls_dtls **out)'),
  dFree: lib.func('void ferrotls_dtls_free(ferrotls_dtls *s)'),
  dlNew: lib.func('int ferrotls_dtls_listener_new(ferrotls_server_config *cfg, const ferrotls_dtls_options *o, uint64_t now, _Out_ ferrotls_dtls_listener **out)'),
  dlFree: lib.func('void ferrotls_dtls_listener_free(ferrotls_dtls_listener *l)'),
  dlAccept: lib.func('int ferrotls_dtls_listener_accept(ferrotls_dtls_listener *l, const uint8_t *peer, size_t pl, const uint8_t *d, size_t dl, uint64_t now, _Out_ uint8_t *reply, size_t cap, _Out_ size_t *rl, _Out_ ferrotls_dtls **out)'),
  dHandle: lib.func('int ferrotls_dtls_handle_datagram(ferrotls_dtls *s, const uint8_t *d, size_t n, uint64_t now)'),
  dTimeout: lib.func('int ferrotls_dtls_handle_timeout(ferrotls_dtls *s, uint64_t now)'),
  dTx: lib.func('int ferrotls_dtls_poll_transmit(ferrotls_dtls *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *written)'),
  dDeadline: lib.func('int ferrotls_dtls_poll_timeout(const ferrotls_dtls *s, uint64_t now, _Out_ uint64_t *deadline)'),
  dWrite: lib.func('int ferrotls_dtls_write(ferrotls_dtls *s, const uint8_t *d, size_t n)'),
  dRead: lib.func('int ferrotls_dtls_read(ferrotls_dtls *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *n)'),
  dClose: lib.func('int ferrotls_dtls_close(ferrotls_dtls *s)'),
  dKu: lib.func('int ferrotls_dtls_key_update(ferrotls_dtls *s, int request_peer)'),
  dRca: lib.func('int ferrotls_dtls_request_client_auth(ferrotls_dtls *s)'),
  dPas: lib.func('int ferrotls_dtls_post_auth_state(const ferrotls_dtls *s)'),
  dHs: lib.func('int ferrotls_dtls_is_handshaking(const ferrotls_dtls *s)'),
  dAlert: lib.func('int ferrotls_dtls_peer_alert(const ferrotls_dtls *s)'),
  dResumed: lib.func('int ferrotls_dtls_resumed(const ferrotls_dtls *s)'),
  dProto: lib.func('const char *ferrotls_dtls_protocol(const ferrotls_dtls *s)'),
  dCid: lib.func('int ferrotls_dtls_connection_id(const ferrotls_dtls *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  dPcid: lib.func('int ferrotls_dtls_peer_connection_id(const ferrotls_dtls *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  dReqCid: lib.func('int ferrotls_dtls_request_connection_ids(ferrotls_dtls *s, int num)'),
  dProvCid: lib.func('int ferrotls_dtls_provide_connection_ids(ferrotls_dtls *s, size_t count, int immediate)'),
  dSpareCid: lib.func('size_t ferrotls_dtls_spare_connection_ids(const ferrotls_dtls *s)'),
  dNextCid: lib.func('int ferrotls_dtls_use_next_connection_id(ferrotls_dtls *s)'),
  dRetCid: lib.func('size_t ferrotls_dtls_retired_connection_ids(const ferrotls_dtls *s)'),
  dNCid: lib.func('size_t ferrotls_dtls_connection_id_count(const ferrotls_dtls *s)'),
  dCidAt: lib.func('int ferrotls_dtls_connection_id_at(const ferrotls_dtls *s, size_t index, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  dDcid: lib.func('int ferrotls_dtls_datagram_connection_id(const uint8_t *d, size_t n, size_t cid_len, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  dAlpn: lib.func('int ferrotls_dtls_alpn(const ferrotls_dtls *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  dNCerts: lib.func('size_t ferrotls_dtls_peer_certificate_count(const ferrotls_dtls *s)'),
  dCert: lib.func('int ferrotls_dtls_peer_certificate(const ferrotls_dtls *s, size_t i, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  dExport: lib.func('int ferrotls_dtls_export_keying_material(const ferrotls_dtls *s, const uint8_t *label, size_t ll, const uint8_t *ctx, size_t cl, _Out_ uint8_t *out, size_t n)'),
  dSrtpProfile: lib.func('int ferrotls_dtls_srtp_profile(const ferrotls_dtls *s)'),
  dSrtpKeys: lib.func('int ferrotls_dtls_srtp_keys(const ferrotls_dtls *s, _Out_ ferrotls_srtp_keys *out)'),
  siFrom: lib.func('int ferrotls_server_identity_from_pem(const uint8_t *c, size_t cl, const uint8_t *k, size_t kl, _Out_ ferrotls_server_identity **out)'),
  siFree: lib.func('void ferrotls_server_identity_free(ferrotls_server_identity *i)'),
  scResolver: lib.func('int ferrotls_server_config_set_cert_resolver(ferrotls_server_config *c, ferrotls_server_cert_cb *cb, void *user)'),
  sName: lib.func('int ferrotls_session_server_name(const ferrotls_session *s, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  caNew: lib.func('int ferrotls_ca_create(const char *cn, uint32_t days, const char **permitted, size_t n, _Out_ ferrotls_ca **out)'),
  caFrom: lib.func('int ferrotls_ca_from_pem(const uint8_t *c, size_t cl, const uint8_t *k, size_t kl, _Out_ ferrotls_ca **out)'),
  caCert: lib.func('int ferrotls_ca_cert_pem(const ferrotls_ca *ca, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  caKey: lib.func('int ferrotls_ca_key_pem(const ferrotls_ca *ca, _Out_ uint8_t *buf, size_t cap, _Out_ size_t *needed)'),
  caIssue: lib.func('int ferrotls_ca_issue_leaf(const ferrotls_ca *ca, const char **names, size_t n, uint32_t days, _Out_ uint8_t *cert, size_t cc, _Out_ size_t *cn, _Out_ uint8_t *key, size_t kc, _Out_ size_t *kn)'),
  caFree: lib.func('void ferrotls_ca_free(ferrotls_ca *ca)'),
  ccOfferDc: lib.func('int ferrotls_client_config_offer_delegated_credentials(ferrotls_client_config *c)'),
  scSetDc: lib.func('int ferrotls_server_config_set_delegated_credential(ferrotls_server_config *c, const uint8_t *cred, size_t cl, const uint8_t *key, size_t kl)'),
  dcIssue: lib.func('int ferrotls_delegated_credential_issue(const uint8_t *c, size_t cl, const uint8_t *k, size_t kl, uint32_t secs, _Out_ uint8_t *cred, size_t cc, _Out_ size_t *cn, _Out_ uint8_t *key, size_t kc, _Out_ size_t *kn)'),
  sDc: lib.func('int ferrotls_session_delegated_credential(const ferrotls_session *s)'),
  srtpWipe: lib.func('void ferrotls_srtp_keys_wipe(ferrotls_srtp_keys *k)'),
};

class FerroError extends Error {
  constructor(status, message) { super(`ferrotls: ${message} (status ${status})`); this.status = status; }
}

function lastMessage() {
  const need = [0];
  f.last(null, 0, need);
  if (need[0] === 0) return '';
  const buf = Buffer.alloc(Number(need[0]));
  f.last(buf, buf.length, need);
  return buf.toString('utf8', 0, Number(need[0]));
}
function check(st) { if (st < 0) throw new FerroError(st, lastMessage()); return st; }
const buf = (x) => (Buffer.isBuffer(x) ? x : Buffer.from(x));

function alpnCall(fn, h, protos) {
  const bufs = protos.map((p) => Buffer.from(p, 'ascii'));
  check(fn(h, bufs, bufs.map((b) => b.length), bufs.length));
}


/** Call a (buf, cap, needed) function: query the size, then fill. `call(buf, cap, needed)` returns a status. */
function twice(call) {
  const need = [0];
  const st = call(null, 0, need);
  if (st !== 0 && st !== ERR_BUFFER_TOO_SMALL) check(st);
  if (Number(need[0]) === 0) return Buffer.alloc(0);
  const b = Buffer.alloc(Number(need[0]));
  check(call(b, b.length, need));
  return b.subarray(0, Number(need[0]));
}
/** Call a function that signs anew on every call and returns two buffers (cert/key): the reported sizes are upper bounds after BUFFER_TOO_SMALL; retry. */
function twoBuffers(call) {
  let a = 0, b = 0;
  for (let i = 0; i < 4; i++) {
    const A = Buffer.alloc(a), B = Buffer.alloc(b), na = [0], nb = [0];
    const st = call(A, a, na, B, b, nb);
    if (st === 0) return [A.subarray(0, Number(na[0])), B.subarray(0, Number(nb[0]))];
    if (st !== ERR_BUFFER_TOO_SMALL) check(st);
    a = Number(na[0]); b = Number(nb[0]);
  }
  throw new FerroError(ERR_BUFFER_TOO_SMALL, 'buffer size kept changing');
}

/** A server certificate + key (PEM) for use by a certificate resolver. */
class ServerIdentity {
  constructor(certPem, keyPem) {
    const c = buf(certPem), k = buf(keyPem), o = [null];
    check(f.siFrom(c, c.length, k, k.length, o)); this.h = o[0];
  }
  close() { if (this.h) { f.siFree(this.h); this.h = null; } }
}

/** A local certificate authority (ECDSA P-256) and the TLS server certificates it signs. `permitted`: DNS names or CIDR ranges it may vouch for. */
class CertificateAuthority {
  constructor(h) { this.h = h; }
  static create(commonName, days, permitted = []) {
    const o = [null]; check(f.caNew(commonName, days, permitted, permitted.length, o)); return new CertificateAuthority(o[0]);
  }
  static fromPem(certPem, keyPem) {
    const c = buf(certPem), k = buf(keyPem), o = [null]; check(f.caFrom(c, c.length, k, k.length, o)); return new CertificateAuthority(o[0]);
  }
  certPem() { return twice((b, c, n) => f.caCert(this.h, b, c, n)); }
  /** Secret: keep it private. */
  keyPem() { return twice((b, c, n) => f.caKey(this.h, b, c, n)); }
  /** @returns {{certPem: Buffer, keyPem: Buffer}} names: DNS names, "*.wildcards" or IP literals. */
  issueLeaf(names, days = 3) {
    if (typeof names === 'string') names = [names];
    const [certPem, keyPem] = twoBuffers((a, ac, an, b, bc, bn) => f.caIssue(this.h, names, names.length, days, a, ac, an, b, bc, bn));
    return { certPem, keyPem };
  }
  close() { if (this.h) { f.caFree(this.h); this.h = null; } }
}

/** Issue a delegated credential (RFC 9345) for a certificate that carries the DelegationUsage extension. @returns {{credential: Buffer, keyPem: Buffer}} */
function issueDelegatedCredential(certPem, certKeyPem, validSecs) {
  const c = buf(certPem), k = buf(certKeyPem);
  const [credential, keyPem] = twoBuffers((a, ac, an, b, bc, bn) => f.dcIssue(c, c.length, k, k.length, validSecs, a, ac, an, b, bc, bn));
  return { credential, keyPem };
}

class Roots {
  constructor() { const o = [null]; check(f.rootsNew(o)); this.h = o[0]; }
  addPem(pem) { const p = buf(pem), a = [0], s = [0]; check(f.rootsAdd(this.h, p, p.length, a, s)); return Number(a[0]); }
  close() { if (this.h) { f.rootsFree(this.h); this.h = null; } }
}

const PSK_MODES = { dhe: 0, dhe_or_ke: 1, ke_only: 2 };
function pskMode(m) { if (!(m in PSK_MODES)) throw new TypeError('mode must be dhe, dhe_or_ke or ke_only'); return PSK_MODES[m]; }

class ClientConfig {
  constructor(roots) {
    const o = [null];
    check(roots ? f.ccNew(roots.h, o) : f.ccPinned(o));
    this.h = o[0]; this.roots = roots;
  }
  /** No trust roots: only for DTLS sessions that pin the server by fingerprint. */
  static pinned() { return new ClientConfig(null); }
  /** No trust roots: for a server reached by a pre-shared key only (see setExternalPsk). */
  static pskOnly() { const c = Object.create(ClientConfig.prototype), o = [null]; check(f.ccPskOnly(o)); c.h = o[0]; c.roots = null; return c; }
  /** DTLS 1.3 external PSK (secret >= 16 bytes). mode: 'dhe' | 'dhe_or_ke' | 'ke_only' (no forward secrecy). */
  setExternalPsk(identity, secret, { sha384 = false, mode = 'dhe' } = {}) {
    const i = buf(identity), k = buf(secret);
    check(f.ccPsk(this.h, i, i.length, k, k.length, sha384 ? 1 : 0, pskMode(mode)));
  }
  setAlpn(...protos) { alpnCall(f.ccAlpn, this.h, protos); }
  tls13Only() { check(f.cc13(this.h)); }
  /** Offer the delegated_credential extension (RFC 9345). */
  offerDelegatedCredentials() { check(f.ccOfferDc(this.h)); }
  close() { if (this.h) { f.ccFree(this.h); this.h = null; } }
}

class ServerConfig {
  constructor(certPem, keyPem) {
    const c = buf(certPem), k = buf(keyPem), o = [null];
    check(f.scNew(c, c.length, k, k.length, o)); this.h = o[0];
  }
  /** A server with NO certificate: serves only clients that prove a PSK added with addExternalPsk. */
  static pskOnly() { const c = Object.create(ServerConfig.prototype), o = [null]; check(f.scPskOnly(o)); c.h = o[0]; return c; }
  addExternalPsk(identity, secret, { sha384 = false, mode = 'dhe' } = {}) {
    const i = buf(identity), k = buf(secret);
    check(f.scPsk(this.h, i, i.length, k, k.length, sha384 ? 1 : 0, pskMode(mode)));
  }
  setAlpn(...protos) { alpnCall(f.scAlpn, this.h, protos); }
  tls13Only() { check(f.sc13(this.h)); }
  /** Accept up to maxSize bytes of 0-RTT data per resumed connection (needs session tickets). REPLAYABLE. */
  enableEarlyData(maxSize) { check(f.scEarly(this.h, maxSize)); }
  enableSessionTickets(lifetimeSecs = 0) { check(f.scTix(this.h, lifetimeSecs)); }
  /** Ask for a client certificate checked against `roots` in the handshake (optional: the client may send none). */
  setClientAuth(roots, optional = false) { check(f.scAuth(this.h, roots.h, optional ? 1 : 0)); }
  /** TLS 1.3 / DTLS 1.3: ask nothing in the handshake; ask later with `Session#requestClientAuth()` / `DtlsSession#requestClientAuth()`. A client that
   *  cannot do it (TLS 1.2, no post_handshake_auth extension) is asked in the handshake, as with optional client auth. */
  setClientAuthPostHandshake(roots) { check(f.scAuth(this.h, roots.h, 2)); }
  /** Single-use TLS 1.3 sealed tickets (call enableSessionTickets first): a ticket redeemed once gets a full handshake the second time. In memory, per
   *  process, bounded to `capacity` (1..10,000,000), fails closed when full. TLS 1.2 tickets stay reusable. */
  enableTicketReplayProtection(capacity) { check(f.scReplay(this.h, capacity)); }
  /** TLS 1.3 HelloRetryRequest cookies: `secret` at least 16 bytes, `lifetimeSecs` at least 1; `always` forces a cookie-only round. Not bound to the
   *  client's address; not used with ECH. A failed call leaves this configuration unusable (as every failed edit). */
  enableRetryCookies(secret, lifetimeSecs, always = false) { const s = buf(secret); check(f.scCookies(this.h, s, s.length, lifetimeSecs, always ? 1 : 0)); }
  /** Stateless front-end for the cookies: the bytes to send back (a HelloRetryRequest record, plus a ChangeCipherSpec record when needed; forget the
   *  first flight, keep no state, give the client's NEXT flight to a new `Session.server`) or null when the flight belongs to a session as usual. Freezes the configuration. */
  statelessHelloRetry(firstFlight) {
    const d = buf(firstFlight), out = Buffer.alloc(1024), n = [0];
    const r = check(f.scStateless(this.h, d, d.length, out, out.length, n));
    return r === 1 ? out.subarray(0, Number(n[0])) : null;
  }
  /** Pick the certificate per connection. `fn(serverName|null, alpn[])` returns a ServerIdentity, or null for "no opinion" (the default certificate is used).
   *  An exception thrown by `fn` is contained (the default certificate is used) and kept in `resolverError`. The callback runs during `Session#advance()` on the calling thread.
   *  Keep the identities alive (and reuse them) for as long as the configuration lives. */
  setCertResolver(fn) {
    this.resolverError = null;
    if (this._cb) { koffi.unregister(this._cb); this._cb = null; }
    this._cb = koffi.register((user, name, alpnPtr, lens, n) => {
      try {
        const count = Number(n), alpn = [];
        if (count > 0) {
          const ptrs = koffi.decode(alpnPtr, 'void *', count), ls = koffi.decode(lens, 'size_t', count);
          for (let i = 0; i < count; i++) alpn.push(Buffer.from(koffi.decode(ptrs[i], 'uint8_t', Number(ls[i]))).toString('latin1'));
        }
        const id = fn(name || null, alpn);
        return id ? id.h : null;
      } catch (e) { this.resolverError = e; return null; }
    }, koffi.pointer(CertCbProto));
    check(f.scResolver(this.h, this._cb, null));
  }
  /** Serve a delegated credential (RFC 9345) from `issueDelegatedCredential`. Renew before it expires (7 days at most). */
  setDelegatedCredential(credential, keyPem) {
    const c = buf(credential), k = buf(keyPem); check(f.scSetDc(this.h, c, c.length, k, k.length));
  }
  close() { if (this._cb) { koffi.unregister(this._cb); this._cb = null; } if (this.h) { f.scFree(this.h); this.h = null; } }
}

class Session {
  constructor(h, cfg) { this.h = h; this.cfg = cfg; }
  static client(cfg, serverName) { const o = [null]; check(f.csNew(cfg.h, serverName, o)); return new Session(o[0], cfg); }
  static server(cfg) { const o = [null]; check(f.ssNew(cfg.h, o)); return new Session(o[0], cfg); }
  feed(d) { const b = buf(d); check(f.sFeed(this.h, b, b.length)); }
  feedEof() { check(f.sEof(this.h)); }
  advance() { return check(f.sAdv(this.h)); }
  takeOutput() {
    const n = Number(f.sOutLen(this.h));
    if (n === 0) return Buffer.alloc(0);
    const b = Buffer.alloc(n), w = [0];
    check(f.sTake(this.h, b, n, w));
    return b.subarray(0, Number(w[0]));
  }
  write(d) { const b = buf(d); check(f.sWrite(this.h, b, b.length)); }
  /** @returns {{data: Buffer, status: number}} status: OK, WANT_INPUT or CLEAN_EOF */
  read(cap = 16384) {
    const b = Buffer.alloc(cap), n = [0];
    const status = check(f.sRead(this.h, b, cap, n));
    return { data: b.subarray(0, Number(n[0])), status };
  }
  closeNotify() { check(f.sClose(this.h)); }
  get handshaking() { return f.sHs(this.h) !== 0; }
  get resumed() { return f.sResumed(this.h) === 1; }
  /** TLS 1.3 server: ask the client for a certificate after the handshake (server config `setClientAuthPostHandshake`). Send the output, keep feeding;
   *  the answer is handled by `advance()`. Status -2 (STATE) before the handshake ends or while a request is open, -6 (PEER_INCOMPATIBLE) when the
   *  client did not offer post_handshake_auth (or on 1.2), -1 (ARGUMENT) on a client. */
  requestClientAuth() { check(f.sRca(this.h)); }
  /** Server: 'none', 'requested', 'authenticated' or 'declined'; null on a client. */
  get postAuthState() { return ['none', 'requested', 'authenticated', 'declined'][f.sPas(this.h)] ?? null; }
  /** Server session: the name (SNI) the client asked for, or null (none sent, or an IP literal). */
  get serverName() { const b = twice((bb, c, n) => f.sName(this.h, bb, c, n)); return b.length ? b.toString('utf8') : null; }
  /** 1/true when a delegated credential signed CertificateVerify. */
  get delegatedCredential() { return f.sDc(this.h) === 1; }
  get protocol() { return f.sProto(this.h) || null; }
  get alpn() {
    const need = [0];
    const st = f.sAlpn(this.h, null, 0, need);
    if (st !== 0 && st !== -9) check(st);
    if (need[0] === 0) return null;
    const b = Buffer.alloc(Number(need[0]));
    check(f.sAlpn(this.h, b, b.length, need));
    return b;
  }
  close() { if (this.h) { f.sFree(this.h); this.h = null; } }
}

// ---- DTLS 1.2 / 1.3 (sans-IO: one datagram per call; the caller passes a monotonic millisecond clock; version 0 = one ClientHello offering DTLS 1.3 and 1.2; no retry-after-failure fallback)
const T0 = process.hrtime.bigint();
/** A monotonic millisecond counter (BigInt) for the DTLS calls. */
const nowMs = () => (process.hrtime.bigint() - T0) / 1000000n;
const big = (n) => BigInt(n);

/** @param {{srtpProfiles?: number[], srtpRequired?: boolean, peerFingerprint?: string, connectionId?: number, recordPadding?: number, recordPaddingRandom?: number}} o  profiles: RFC 5764/7714 numbers, most preferred first;
 *  recordPadding: 0 (none) or a block size: pad every application record we send to a multiple of it (DTLS 1.3, and DTLS 1.2 with a connection ID).
 *  connectionId: undefined (not used) or the length 0..32 of the DTLS connection ID to ask the peer to put in records to us (0 = "send yours, I need none") */
function optionsC(o) {
  if (!o) return null;
  const profiles = o.srtpProfiles || [];
  const arr = profiles.length ? Uint16Array.from(profiles) : null;
  return { srtp_profiles: arr, srtp_count: profiles.length, srtp_required: o.srtpRequired ? 1 : 0, peer_fingerprint: o.peerFingerprint || null,
    connection_id_enabled: o.connectionId === undefined ? 0 : 1, connection_id_len: o.connectionId || 0, record_padding: o.recordPadding || 0, record_padding_random: o.recordPaddingRandom || 0 };
}

// (buf, cap, needed) call where status NONE means "no such ID" (null) and an empty ID is an empty Buffer
function cid(call) {
  const b = Buffer.alloc(64), n = [0];
  const st = call(b, n);
  if (st === NONE) return null;
  check(st);
  return b.subarray(0, Number(n[0]));
}
/** The connection ID of a DTLS datagram for a session whose IDs are cidLen bytes long (what a server routes by), or null. */
function datagramConnectionId(datagram, cidLen) {
  const d = buf(datagram);
  return cid((b, n) => f.dDcid(d, d.length, cidLen, b, 64, n));
}

class DtlsSession {
  constructor(h, cfg) { this.h = h; this.cfg = cfg; }
  static client(cfg, serverName, version, opts, now) {
    const o = [null];
    check(f.dClient(cfg.h, serverName, version, optionsC(opts), big(now), o));
    return new DtlsSession(o[0], cfg);
  }
  /** A DTLS 1.3 client that sends `early` as 0-RTT data with its ClientHello when a ticket from an earlier connection (same config) allows it. REPLAYABLE. */
  static clientEarly(cfg, serverName, early, opts, now) {
    const o = [null], e = buf(early);
    check(f.dClientEarly(cfg.h, serverName, optionsC(opts), e, e.length, big(now), o));
    return new DtlsSession(o[0], cfg);
  }
  get earlyDataOffered() { return f.dEarlyOff(this.h) === 1; }
  /** Client: true/false once the server answered, null before. Server: true when this connection accepted early data. */
  get earlyDataAccepted() { const v = f.dEarlyAcc(this.h); return v < 0 ? null : v === 1; }
  /** Server: the next 0-RTT datagram, or null. REPLAYABLE data. */
  readEarly() {
    let cap = 2048;
    for (;;) {
      const b = Buffer.alloc(cap), n = [0];
      const st = f.dReadEarly(this.h, b, cap, n);
      if (st === ERR_BUFFER_TOO_SMALL) { cap = Number(n[0]); continue; }
      if (st === WANT_INPUT) return null;
      check(st);
      return b.subarray(0, Number(n[0]));
    }
  }
  handleDatagram(d, now) { const b = buf(d); check(f.dHandle(this.h, b, b.length, big(now))); }
  /** Call when pollTimeout's deadline has passed: retransmits, or throws ERR_TIMEOUT after the last retry. */
  handleTimeout(now) { check(f.dTimeout(this.h, big(now))); }
  /** The next datagram to send, or null when none is pending. */
  pollTransmit() {
    let cap = 2048;
    for (;;) {
      const b = Buffer.alloc(cap), w = [0];
      const st = f.dTx(this.h, b, cap, w);
      if (st === NONE) return null;
      if (st === ERR_BUFFER_TOO_SMALL) { cap = Number(w[0]); continue; }
      check(st);
      return b.subarray(0, Number(w[0]));
    }
  }
  transmitAll() { const out = []; for (let d = this.pollTransmit(); d; d = this.pollTransmit()) out.push(d); return out; }
  /** The deadline for handleTimeout (BigInt, same unit as now), or null when no timer runs. */
  pollTimeout(now) {
    const dl = [0n];
    const st = check(f.dDeadline(this.h, big(now), dl));
    return st === NONE ? null : BigInt(dl[0]);
  }
  write(d) { const b = buf(d); check(f.dWrite(this.h, b, b.length)); }
  /** @returns {{data: Buffer, status: number}} the next datagram (OK), or WANT_INPUT / CLEAN_EOF */
  read() {
    let cap = 2048;
    for (;;) {
      const b = Buffer.alloc(cap), n = [0];
      const st = f.dRead(this.h, b, cap, n);
      if (st === ERR_BUFFER_TOO_SMALL) { cap = Number(n[0]); continue; }
      check(st);
      return { data: b.subarray(0, Number(n[0])), status: st };
    }
  }
  closeNotify() { check(f.dClose(this.h)); }
  /** DTLS 1.3 only (ERR_PEER_INCOMPATIBLE on 1.2). */
  requestClientAuth() { check(f.dRca(this.h)); }
  get postAuthState() { return ['none', 'requested', 'authenticated', 'declined'][f.dPas(this.h)] ?? null; }
  keyUpdate(requestPeer = false) { check(f.dKu(this.h, requestPeer ? 1 : 0)); }
  get handshaking() { return f.dHs(this.h) !== 0; }
  get resumed() { return f.dResumed(this.h) === 1; }
  /** Client: the server took our external PSK. */
  get usedExternalPsk() { return f.dUsedPsk(this.h) === 1; }
  /** The PSK was taken in psk_ke mode (no forward secrecy). */
  get pskKe() { return f.dPskKe(this.h) === 1; }
  /** Server: identity of the PSK that authenticated the client, or null. */
  get pskIdentity() {
    const b = Buffer.alloc(65535), n = [0], st = f.dPskId(this.h, b, b.length, n);
    if (st === NONE) return null;
    check(st);
    return b.subarray(0, Number(n[0]));
  }
  get peerAlert() { return f.dAlert(this.h); }
  get protocol() { return f.dProto(this.h) || null; }
  get alpn() {
    const need = [0];
    const st = f.dAlpn(this.h, null, 0, need);
    if (st !== 0 && st !== ERR_BUFFER_TOO_SMALL) check(st);
    if (Number(need[0]) === 0) return null;
    const b = Buffer.alloc(Number(need[0]));
    check(f.dAlpn(this.h, b, b.length, need));
    return b;
  }
  /** The connection ID the peer puts in records to us (route datagrams by it); null when none was negotiated. */
  get connectionId() { return cid((b, n) => f.dCid(this.h, b, 64, n)); }
  /** The connection ID we put in the records we send; null when none. */
  get peerConnectionId() { return cid((b, n) => f.dPcid(this.h, b, 64, n)); }
  /** DTLS 1.3 only (ERR_PEER_INCOMPATIBLE on 1.2): ask the peer for 1..255 more IDs of ours; it answers by itself. */
  requestConnectionIds(num) { check(f.dReqCid(this.h, num)); }
  /** DTLS 1.3 only: give the peer 1..8 new IDs; immediate makes it switch to the first at once. */
  provideConnectionIds(count, immediate = false) { check(f.dProvCid(this.h, count, immediate ? 1 : 0)); }
  get spareConnectionIds() { return Number(f.dSpareCid(this.h)); }
  /** Switch the ID we send with to the next spare; false when none is left. */
  useNextConnectionId() { return f.dNextCid(this.h) === 1; }
  get retiredConnectionIds() { return Number(f.dRetCid(this.h)); }
  /** Every ID of ours accepted in incoming records (the first is connectionId). */
  get connectionIds() { return Array.from({ length: Number(f.dNCid(this.h)) }, (_, i) => cid((b, n) => f.dCidAt(this.h, i, b, 64, n))); }
  /** DER certificates of the peer, leaf first. */
  get peerCertificates() {
    const out = [], n = Number(f.dNCerts(this.h));
    for (let i = 0; i < n; i++) {
      const need = [0];
      f.dCert(this.h, i, null, 0, need);
      const b = Buffer.alloc(Math.max(Number(need[0]), 1));
      check(f.dCert(this.h, i, b, Number(need[0]), need));
      out.push(b.subarray(0, Number(need[0])));
    }
    return out;
  }
  exportKeyingMaterial(label, length, context = null) {
    const l = Buffer.from(label, 'utf8'), out = Buffer.alloc(length), c = context === null ? null : buf(context);
    check(f.dExport(this.h, l, l.length, c, c ? c.length : 0, out, length));
    return out;
  }
  /** The negotiated DTLS-SRTP profile number, 0 for none. */
  get srtpProfile() { return f.dSrtpProfile(this.h); }
  /** The SRTP keying material, or null when no profile was negotiated. */
  srtpKeys() {
    const k = {};
    const st = check(f.dSrtpKeys(this.h, k));
    if (st === NONE) return null;
    const take = (a, n) => Buffer.from(Array.from(a).slice(0, n));
    const out = { profile: k.profile, clientWriteKey: take(k.client_key, k.key_len), serverWriteKey: take(k.server_key, k.key_len),
      clientWriteSalt: take(k.client_salt, k.salt_len), serverWriteSalt: take(k.server_salt, k.salt_len) };
    f.srtpWipe(k);
    return out;
  }
  close() { if (this.h) { f.dFree(this.h); this.h = null; } }
}

/** Serves DTLS 1.2 and 1.3 clients; the first hello of each peer is answered statelessly (cookie bound to the peer id). */
class DtlsListener {
  constructor(cfg, opts, now) {
    const o = [null];
    check(f.dlNew(cfg.h, optionsC(opts), big(now), o));
    this.h = o[0]; this.cfg = cfg;
  }
  /** @returns {{kind: number, reply?: Buffer, session?: DtlsSession}} kind OK (session consumed the datagram), REPLY (send reply back) or NONE (drop) */
  accept(peer, datagram, now) {
    const p = buf(peer), d = buf(datagram);
    let cap = 2048;
    for (;;) {
      const reply = Buffer.alloc(cap), rl = [0], out = [null];
      const st = f.dlAccept(this.h, p, p.length, d, d.length, big(now), reply, cap, rl, out);
      if (st === ERR_BUFFER_TOO_SMALL) { cap = Number(rl[0]); continue; }
      check(st);
      if (st === REPLY) return { kind: REPLY, reply: reply.subarray(0, Number(rl[0])) };
      if (st === NONE) return { kind: NONE };
      return { kind: OK, session: new DtlsSession(out[0], this.cfg) };
    }
  }
  close() { if (this.h) { f.dlFree(this.h); this.h = null; } }
}

module.exports = { OK, WANT_INPUT, CLEAN_EOF, NONE, REPLY, ERR_ARGUMENT, ERR_PEER_INCOMPATIBLE, ERR_BUFFER_TOO_SMALL, ERR_TIMEOUT, ERR_TOO_LARGE,
  FerroError, ServerIdentity, CertificateAuthority, issueDelegatedCredential, Roots, ClientConfig, ServerConfig, Session, DtlsSession, DtlsListener, nowMs, datagramConnectionId,
  abiVersion: () => f.abi(), version: () => f.version() };

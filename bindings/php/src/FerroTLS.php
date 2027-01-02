<?php
// FerroTLS PHP binding (FFI extension) over include/ferrotls.h. Sans-IO.
// Needs PHP 8.1+ with ext-ffi and `ffi.enable=1` (CLI: php -d ffi.enable=1 ...). One object, one thread at a time.
// Certificate verification cannot be disabled through this API.
declare(strict_types=1);

namespace FerroTLS;

const OK = 0;
const WANT_INPUT = 1;
const CLEAN_EOF = 2;

final class Error extends \RuntimeException
{
    public function __construct(public readonly int $status, string $message)
    {
        parent::__construct("ferrotls: $message (status $status)");
    }
}

final class Lib
{
    private static ?\FFI $ffi = null;

    public static function ffi(): \FFI
    {
        if (self::$ffi === null) {
            $path = getenv('FERROTLS_LIB') ?: __DIR__ . '/../../../target/release/libferrotls.' . (PHP_OS_FAMILY === 'Darwin' ? 'dylib' : 'so');
            // data pointers are declared char* so PHP strings convert directly (ABI-identical to uint8_t*)
            self::$ffi = \FFI::cdef(<<<'C'
typedef unsigned int uint32_t;
typedef unsigned long size_t;
typedef unsigned short uint16_t;
typedef unsigned char uint8_t;
typedef unsigned long uint64_t;
typedef struct { const uint16_t *srtp_profiles; size_t srtp_count; int srtp_required; const char *peer_fingerprint; int connection_id_enabled; size_t connection_id_len; size_t record_padding; size_t record_padding_random; } ferrotls_dtls_options_t;
typedef struct { uint16_t profile; uint8_t key_len; uint8_t salt_len; uint8_t client_key[32]; uint8_t server_key[32]; uint8_t client_salt[14]; uint8_t server_salt[14]; } ferrotls_srtp_keys_t;
typedef void *(*ferrotls_client_cert_cb)(void *user, const uint16_t *sig_algs, size_t n_sig, char **authorities, const size_t *auth_lens, size_t n_auth);
uint32_t ferrotls_abi_version(void);
const char *ferrotls_version(void);
int ferrotls_last_error_message(char *buf, size_t cap, size_t *needed);
int ferrotls_roots_new(void **out);
int ferrotls_roots_add_pem(void *r, const char *pem, size_t len, size_t *added, size_t *skipped);
void ferrotls_roots_free(void *r);
int ferrotls_client_config_new(const void *roots, void **out);
int ferrotls_client_config_new_psk_only(void **out);
int ferrotls_client_config_set_external_psk_ke(void *c, const char *id, size_t idl, const char *secret, size_t sl, int sha384, int mode);
int ferrotls_server_config_new_psk_only(void **out);
int ferrotls_server_config_add_external_psk_ke(void *c, const char *id, size_t idl, const char *secret, size_t sl, int sha384, int mode);
int ferrotls_dtls_used_external_psk(const void *s);
int ferrotls_dtls_psk_ke(const void *s);
int ferrotls_dtls_psk_identity(const void *s, char *buf, size_t cap, size_t *needed);
int ferrotls_client_config_set_alpn(void *c, char **protos, const size_t *lens, size_t n);
int ferrotls_client_config_set_tls13_only(void *c);
int ferrotls_client_config_add_identity_pem(void *c, const char *cert, size_t cl, const char *key, size_t kl);
int ferrotls_client_config_set_cert_resolver(void *c, ferrotls_client_cert_cb cb, void *user);
int ferrotls_identity_from_pem(const char *cert, size_t cl, const char *key, size_t kl, void **out);
void ferrotls_identity_free(void *i);
void ferrotls_client_config_free(void *c);
int ferrotls_server_config_new(const char *cert, size_t cl, const char *key, size_t kl, void **out);
int ferrotls_server_config_set_alpn(void *c, char **protos, const size_t *lens, size_t n);
int ferrotls_server_config_set_tls13_only(void *c);
int ferrotls_server_config_enable_session_tickets(void *c, uint32_t lifetime);
int ferrotls_server_config_enable_early_data(void *c, uint32_t max_size);
int ferrotls_server_config_enable_session_cache(void *c, size_t capacity, int single_use, uint32_t lifetime);
int ferrotls_server_config_set_client_auth(void *c, const void *roots, int optional);
int ferrotls_server_config_enable_ticket_replay_protection(void *c, size_t capacity);
int ferrotls_server_config_enable_retry_cookies(void *c, const char *secret, size_t secret_len, uint32_t lifetime, int always);
int ferrotls_server_config_stateless_hello_retry(void *c, const char *data, size_t len, uint8_t *out, size_t cap, size_t *out_len);
int ferrotls_session_request_client_auth(void *s);
int ferrotls_session_post_auth_state(const void *s);
size_t ferrotls_session_peer_certificate_count(const void *s);
void ferrotls_server_config_free(void *c);
int ferrotls_client_session_new(const void *cfg, const char *name, void **out);
int ferrotls_server_session_new(const void *cfg, void **out);
void ferrotls_session_free(void *s);
int ferrotls_session_feed(void *s, const char *d, size_t n);
int ferrotls_session_feed_eof(void *s);
int ferrotls_session_advance(void *s);
size_t ferrotls_session_output_len(const void *s);
int ferrotls_session_take_output(void *s, char *buf, size_t cap, size_t *written);
int ferrotls_session_read(void *s, char *buf, size_t cap, size_t *n);
int ferrotls_session_write(void *s, const char *d, size_t n);
int ferrotls_session_close(void *s);
int ferrotls_session_is_handshaking(const void *s);
int ferrotls_session_alpn(const void *s, char *buf, size_t cap, size_t *needed);
const char *ferrotls_session_protocol(const void *s);
int ferrotls_session_resumed(const void *s);
int ferrotls_client_config_new_for_pinned_peers(void **out);
int ferrotls_dtls_client_new(void *cfg, const char *name, int version, const ferrotls_dtls_options_t *options, uint64_t now_ms, void **out);
void ferrotls_dtls_free(void *s);
int ferrotls_dtls_listener_new(void *cfg, const ferrotls_dtls_options_t *options, uint64_t now_ms, void **out);
void ferrotls_dtls_listener_free(void *l);
int ferrotls_dtls_listener_accept(void *l, const char *peer, size_t peer_len, const char *datagram, size_t len, uint64_t now_ms, char *reply, size_t reply_cap, size_t *reply_len, void **out);
int ferrotls_dtls_handle_datagram(void *s, const char *data, size_t len, uint64_t now_ms);
int ferrotls_dtls_handle_timeout(void *s, uint64_t now_ms);
int ferrotls_dtls_poll_transmit(void *s, char *buf, size_t cap, size_t *written);
int ferrotls_dtls_poll_timeout(const void *s, uint64_t now_ms, uint64_t *deadline_ms);
int ferrotls_dtls_write(void *s, const char *data, size_t len);
int ferrotls_dtls_read(void *s, char *buf, size_t cap, size_t *n);
int ferrotls_dtls_close(void *s);
int ferrotls_dtls_key_update(void *s, int request_peer);
int ferrotls_dtls_request_client_auth(void *s);
int ferrotls_dtls_post_auth_state(const void *s);
int ferrotls_dtls_is_handshaking(const void *s);
int ferrotls_dtls_peer_alert(const void *s);
int ferrotls_dtls_resumed(const void *s);
int ferrotls_dtls_client_new_early(void *cfg, const char *name, const ferrotls_dtls_options_t *options, const char *early, size_t early_len, uint64_t now_ms, void **out);
int ferrotls_dtls_early_data_offered(const void *s);
int ferrotls_dtls_early_data_accepted(const void *s);
int ferrotls_dtls_read_early(void *s, char *buf, size_t cap, size_t *n);
const char *ferrotls_dtls_protocol(const void *s);
int ferrotls_dtls_alpn(const void *s, char *buf, size_t cap, size_t *needed);
int ferrotls_dtls_request_connection_ids(void *s, int num);
int ferrotls_dtls_provide_connection_ids(void *s, size_t count, int immediate);
size_t ferrotls_dtls_spare_connection_ids(const void *s);
int ferrotls_dtls_use_next_connection_id(void *s);
size_t ferrotls_dtls_retired_connection_ids(const void *s);
size_t ferrotls_dtls_connection_id_count(const void *s);
int ferrotls_dtls_connection_id_at(const void *s, size_t index, char *buf, size_t cap, size_t *needed);
int ferrotls_dtls_connection_id(const void *s, char *buf, size_t cap, size_t *needed);
int ferrotls_dtls_peer_connection_id(const void *s, char *buf, size_t cap, size_t *needed);
int ferrotls_dtls_datagram_connection_id(const char *data, size_t len, size_t cid_len, char *buf, size_t cap, size_t *needed);
size_t ferrotls_dtls_peer_certificate_count(const void *s);
int ferrotls_dtls_peer_certificate(const void *s, size_t index, char *buf, size_t cap, size_t *needed);
int ferrotls_dtls_export_keying_material(const void *s, const char *label, size_t label_len, const char *context, size_t context_len, char *out, size_t out_len);
int ferrotls_dtls_srtp_profile(const void *s);
int ferrotls_dtls_srtp_keys(const void *s, ferrotls_srtp_keys_t *out);
void ferrotls_srtp_keys_wipe(ferrotls_srtp_keys_t *k);
typedef void *(*ferrotls_server_cert_cb)(void *user, const char *server_name, char **alpn, const size_t *alpn_lens, size_t n_alpn);
int ferrotls_server_identity_from_pem(const char *cert_pem, size_t cert_len, const char *key_pem, size_t key_len, void **out);
void ferrotls_server_identity_free(void *i);
int ferrotls_server_config_set_cert_resolver(void *c, ferrotls_server_cert_cb cb, void *user);
int ferrotls_session_server_name(const void *s, char *buf, size_t cap, size_t *needed);
int ferrotls_ca_create(const char *common_name, uint32_t days, char **permitted, size_t n_permitted, void **out);
int ferrotls_ca_from_pem(const char *cert_pem, size_t cert_len, const char *key_pem, size_t key_len, void **out);
int ferrotls_ca_cert_pem(const void *ca, char *buf, size_t cap, size_t *needed);
int ferrotls_ca_key_pem(const void *ca, char *buf, size_t cap, size_t *needed);
int ferrotls_ca_issue_leaf(const void *ca, char **names, size_t n_names, uint32_t days, char *cert, size_t cert_cap, size_t *cert_needed, char *key, size_t key_cap, size_t *key_needed);
void ferrotls_ca_free(void *ca);
int ferrotls_client_config_offer_delegated_credentials(void *c);
int ferrotls_server_config_set_delegated_credential(void *c, const char *cred, size_t cred_len, const char *key_pem, size_t key_len);
int ferrotls_delegated_credential_issue(const char *cert_pem, size_t cert_len, const char *cert_key_pem, size_t cert_key_len, uint32_t valid_secs, char *cred, size_t cred_cap, size_t *cred_needed, char *key_pem, size_t key_cap, size_t *key_needed);
int ferrotls_session_delegated_credential(const void *s);
C, $path);
        }
        return self::$ffi;
    }

    public static function check(int $st): int
    {
        if ($st < 0) {
            throw new Error($st, self::lastMessage());
        }
        return $st;
    }

    public static function lastMessage(): string
    {
        $f = self::ffi();
        $need = $f->new('size_t');
        $f->ferrotls_last_error_message(null, 0, \FFI::addr($need));
        if ($need->cdata === 0) {
            return '';
        }
        $buf = $f->new("char[{$need->cdata}]");
        $f->ferrotls_last_error_message($buf, $need->cdata, \FFI::addr($need));
        return \FFI::string($buf, $need->cdata);
    }

    /** @return array{0: \FFI\CData, 1: \FFI\CData} [size_t cdata, its pointer] */
    public static function sz(): array
    {
        $n = self::ffi()->new('size_t');
        return [$n, \FFI::addr($n)];
    }

    /** (buf, cap, needed) call where status NONE means "no such ID" (null) and an empty ID is "". */
    public static function cid(callable $call): ?string
    {
        $buf = self::ffi()->new('char[64]');
        [$n, $np] = self::sz();
        $st = $call($buf, 64, $np);
        if ($st === NONE) { return null; }
        self::check($st);
        return $n->cdata > 0 ? \FFI::string($buf, $n->cdata) : '';
    }

    /** The connection ID of a DTLS datagram for a session whose IDs are $cidLen bytes long (what a server routes by), or null. */
    public static function datagramConnectionId(string $datagram, int $cidLen): ?string
    {
        return self::cid(fn($buf, $cap, $np) => self::ffi()->ferrotls_dtls_datagram_connection_id($datagram, strlen($datagram), $cidLen, $buf, $cap, $np));
    }

    /** @return mixed void* handle out-parameter */
    public static function out(callable $call)
    {
        $h = self::ffi()->new('void*');
        self::check($call(\FFI::addr($h)));
        return $h;
    }

    /** @param string[] $strs NUL-terminated copies in a char*[] ; returns [array, keepalive] */
    public static function cstrings(array $strs): array
    {
        $f = self::ffi();
        $arr = $f->new('char*[' . max(count($strs), 1) . ']');
        $keep = [];
        foreach (array_values($strs) as $i => $x) {
            $b = $f->new('char[' . (strlen($x) + 1) . ']');
            \FFI::memcpy($b, $x . "\0", strlen($x) + 1);
            $keep[] = $b;
            $arr[$i] = $f->cast('char*', $b);
        }
        return [$arr, $keep];
    }

    /** Calls $call($cert, $certCap, $certNeeded, $key, $keyCap, $keyNeeded) twice (size query, then fill); returns [string, string]. */
    public static function pair(callable $call): array
    {
        $f = self::ffi();
        $cn = $f->new('size_t');
        $kn = $f->new('size_t');
        $st = $call(null, 0, \FFI::addr($cn), null, 0, \FFI::addr($kn));
        if ($st !== -9) { self::check($st); }
        $cap = $cn->cdata;
        $kcap = $kn->cdata;
        $cb = $f->new('char[' . max($cap, 1) . ']');
        $kb = $f->new('char[' . max($kcap, 1) . ']');
        self::check($call($cb, $cap, \FFI::addr($cn), $kb, $kcap, \FFI::addr($kn)));
        return [\FFI::string($cb, $cn->cdata), \FFI::string($kb, $kn->cdata)];
    }

    /** (buf, cap, needed) protocol for one output. */
    public static function sized(callable $call): string
    {
        $f = self::ffi();
        [$n, $np] = self::sz();
        $st = $call(null, 0, $np);
        if ($st !== 0 && $st !== -9) { self::check($st); }
        if ($n->cdata === 0) { return ''; }
        $buf = $f->new("char[{$n->cdata}]");
        self::check($call($buf, $n->cdata, $np));
        return \FFI::string($buf, $n->cdata);
    }

    /** @param string[] $protos */
    public static function alpn(callable $call, array $protos): void
    {
        $f = self::ffi();
        $n = count($protos);
        $keep = [];
        $ptrs = $f->new('char*[' . max($n, 1) . ']');
        $lens = $f->new('size_t[' . max($n, 1) . ']');
        foreach (array_values($protos) as $i => $p) {
            $b = $f->new('char[' . max(strlen($p), 1) . ']');
            \FFI::memcpy($b, $p, strlen($p));
            $keep[] = $b;
            $ptrs[$i] = $f->cast('char*', $b);
            $lens[$i] = strlen($p);
        }
        self::check($call($ptrs, $lens, $n));
    }
}

final class Roots
{
    public $h;
    public function __construct()
    {
        $this->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_roots_new($o));
    }
    public function addPem(string $pem): int
    {
        [$a, $ap] = Lib::sz();
        [, $sp] = Lib::sz();
        Lib::check(Lib::ffi()->ferrotls_roots_add_pem($this->h, $pem, strlen($pem), $ap, $sp));
        return $a->cdata;
    }
    public function __destruct()
    {
        if ($this->h !== null) { Lib::ffi()->ferrotls_roots_free($this->h); $this->h = null; }
    }
}

/** A client certificate chain and private key (PEM), checked when loaded. Keep it alive while a resolver may return it. */
final class Identity
{
    public $h;
    public function __construct(string $certPem, string $keyPem)
    {
        $this->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_identity_from_pem($certPem, strlen($certPem), $keyPem, strlen($keyPem), $o));
    }
    public function __destruct()
    {
        if ($this->h !== null) { Lib::ffi()->ferrotls_identity_free($this->h); $this->h = null; }
    }
}

final class ClientConfig
{
    /** The last exception thrown inside a resolver (it is swallowed: no certificate is sent). */
    public ?\Throwable $resolverError = null;
    private $resolverCb = null;

    public $h;
    public function __construct(private Roots $roots)
    {
        $this->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_client_config_new($roots->h, $o));
    }
    /** PSK key-exchange modes: 'dhe' (psk_dhe_ke, default), 'dhe_or_ke' (client offers both; server also accepts psk_ke) or 'ke_only' (psk_ke: no key exchange, NO forward secrecy). */
    public static function pskMode(string $mode): int
    {
        return ['dhe' => 0, 'dhe_or_ke' => 1, 'ke_only' => 2][$mode] ?? throw new \InvalidArgumentException("mode must be 'dhe', 'dhe_or_ke' or 'ke_only'");
    }
    /** A client with no trust roots, for a server reached by a pre-shared key only (see setExternalPsk). */
    public static function pskOnly(): self
    {
        $c = (new \ReflectionClass(self::class))->newInstanceWithoutConstructor();
        $c->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_client_config_new_psk_only($o));
        return $c;
    }
    /** DTLS 1.3 external pre-shared key (secret of at least 16 bytes). A server that does not take it runs the certificate handshake. */
    public function setExternalPsk(string $identity, string $secret, bool $sha384 = false, string $mode = 'dhe'): void
    {
        Lib::check(Lib::ffi()->ferrotls_client_config_set_external_psk_ke($this->h, $identity, strlen($identity), $secret, strlen($secret), $sha384 ? 1 : 0, self::pskMode($mode)));
    }
    /** A configuration with no trust roots, only for DTLS sessions that pin the server by fingerprint. */
    public static function forPinnedPeers(): self
    {
        $c = (new \ReflectionClass(self::class))->newInstanceWithoutConstructor();
        $c->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_client_config_new_for_pinned_peers($o));
        return $c;
    }
    public function setAlpn(string ...$protos): void
    {
        Lib::alpn(fn($p, $l, $n) => Lib::ffi()->ferrotls_client_config_set_alpn($this->h, $p, $l, $n), $protos);
    }
    /** TLS 1.3: tell servers this client accepts a delegated credential (RFC 9345). */
    public function offerDelegatedCredentials(): void { Lib::check(Lib::ffi()->ferrotls_client_config_offer_delegated_credentials($this->h)); }
    public function tls13Only(): void { Lib::check(Lib::ffi()->ferrotls_client_config_set_tls13_only($this->h)); }
    /** One more client identity; with several, the library picks by the server's signature schemes and CA hint. */
    public function addIdentity(string $certPem, string $keyPem): void
    {
        Lib::check(Lib::ffi()->ferrotls_client_config_add_identity_pem($this->h, $certPem, strlen($certPem), $keyPem, strlen($keyPem)));
    }
    /**
     * `$resolver(int[] $sigAlgs, string[] $authorities): ?Identity`. null = send no certificate (final). It runs during a handshake: keep it
     * quick. The Identity must stay alive while the config is in use. An exception inside it is swallowed and counts as null (no
     * certificate is sent); it is kept in $resolverError.
     */
    public function setCertResolver(callable $resolver): void
    {
        $this->resolverError = null;
        $this->resolverCb = function ($user, $sigs, $nSig, $auths, $lens, $nAuth) use ($resolver) {
            try {
                $sl = [];
                for ($i = 0; $i < $nSig; $i++) { $sl[] = $sigs[$i]; }
                $al = [];
                for ($i = 0; $i < $nAuth; $i++) { $al[] = \FFI::string($auths[$i], $lens[$i]); }
                $id = $resolver($sl, $al);
                return $id === null ? null : $id->h;
            } catch (\Throwable $e) {
                $this->resolverError = $e;
                return null;
            }
        };
        Lib::check(Lib::ffi()->ferrotls_client_config_set_cert_resolver($this->h, $this->resolverCb, null));
    }
    public function __destruct()
    {
        if ($this->h !== null) { Lib::ffi()->ferrotls_client_config_free($this->h); $this->h = null; }
    }
}

/** A server certificate chain and private key (PEM), checked when loaded; for ServerConfig::setCertResolver(). Keep it alive while a resolver may return it. */
final class ServerIdentity
{
    public $h;
    public function __construct(string $certPem, string $keyPem)
    {
        $this->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_server_identity_from_pem($certPem, strlen($certPem), $keyPem, strlen($keyPem), $o));
    }
    public function __destruct()
    {
        if ($this->h !== null) { Lib::ffi()->ferrotls_server_identity_free($this->h); $this->h = null; }
    }
}

/**
 * A local P-256 certificate authority that signs TLS server certificates. Holds the private key: keep it secret.
 * $permitted limits the names it may vouch for (critical nameConstraints): DNS names ("example.com" covers everything below it) and address ranges ("10.0.0.0/8").
 */
final class CertificateAuthority
{
    public $h;
    /** @param string[] $permitted */
    public function __construct(string $commonName, int $days = 365, array $permitted = [])
    {
        [$arr, $keep] = Lib::cstrings($permitted);
        $this->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_ca_create($commonName, $days, $arr, count($permitted), $o));
    }
    public static function fromPem(string $certPem, string $keyPem): self
    {
        $ca = (new \ReflectionClass(self::class))->newInstanceWithoutConstructor();
        $ca->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_ca_from_pem($certPem, strlen($certPem), $keyPem, strlen($keyPem), $o));
        return $ca;
    }
    /** The authority certificate: what clients trust. */
    public function certPem(): string { return Lib::sized(fn($b, $c, $n) => Lib::ffi()->ferrotls_ca_cert_pem($this->h, $b, $c, $n)); }
    /** The authority private key (PKCS#8 PEM). Secret. */
    public function keyPem(): string { return Lib::sized(fn($b, $c, $n) => Lib::ffi()->ferrotls_ca_key_pem($this->h, $b, $c, $n)); }
    /**
     * A server certificate for DNS names / IP literals; returns [certPem, keyPem]. Its validity ends inside the authority's.
     * @param string|string[] $names
     * @return string[]
     */
    public function issueLeaf($names, int $days = 3): array
    {
        $names = (array) $names;
        [$arr, $keep] = Lib::cstrings($names);
        return Lib::pair(fn($c, $cc, $cn, $k, $kc, $kn) => Lib::ffi()->ferrotls_ca_issue_leaf($this->h, $arr, count($names), $days, $c, $cc, $cn, $k, $kc, $kn));
    }
    public function __destruct()
    {
        if ($this->h !== null) { Lib::ffi()->ferrotls_ca_free($this->h); $this->h = null; }
    }
}

/** RFC 9345: for a certificate carrying the DelegationUsage extension, returns [credential, delegatedKeyPem]. $validSecs: at most 7 days. @return string[] */
function issueDelegatedCredential(string $certPem, string $certKeyPem, int $validSecs): array
{
    return Lib::pair(fn($c, $cc, $cn, $k, $kc, $kn) => Lib::ffi()->ferrotls_delegated_credential_issue($certPem, strlen($certPem), $certKeyPem, strlen($certKeyPem), $validSecs, $c, $cc, $cn, $k, $kc, $kn));
}

final class ServerConfig
{
    public $h;
    public $resolverError = null;
    private $resolverCb = null;
    /**
     * `$resolver(?string $serverName, string[] $alpn): ?ServerIdentity`. $serverName is the lower-case SNI name, null when the client sent none or an
     * IP literal; $alpn lists the protocols it offered. null = "no opinion": the certificate of this config is served. Runs during the handshake:
     * quick; build identities once and reuse them. An exception is swallowed, counts as null and is kept in $resolverError.
     */
    public function setCertResolver(callable $resolver): void
    {
        $this->resolverError = null;
        $this->resolverCb = function ($user, $name, $alpn, $lens, $n) use ($resolver) {
            try {
                $al = [];
                for ($i = 0; $i < $n; $i++) { $al[] = \FFI::string($alpn[$i], $lens[$i]); }
                $id = $resolver($name === null ? null : (string) $name, $al);
                return $id === null ? null : $id->h;
            } catch (\Throwable $e) {
                $this->resolverError = $e;
                return null;
            }
        };
        Lib::check(Lib::ffi()->ferrotls_server_config_set_cert_resolver($this->h, $this->resolverCb, null));
    }
    /** Serve a delegated credential (from issueDelegatedCredential) to TLS 1.3 clients that offered the extension. */
    public function setDelegatedCredential(string $cred, string $keyPem): void
    {
        Lib::check(Lib::ffi()->ferrotls_server_config_set_delegated_credential($this->h, $cred, strlen($cred), $keyPem, strlen($keyPem)));
    }
    public function __construct(string $certPem, string $keyPem)
    {
        $this->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_server_config_new($certPem, strlen($certPem), $keyPem, strlen($keyPem), $o));
    }
    /** A server with NO certificate: only clients that prove a PSK added with addExternalPsk() are served (DTLS 1.3). */
    public static function pskOnly(): self
    {
        $c = (new \ReflectionClass(self::class))->newInstanceWithoutConstructor();
        $c->h = Lib::out(fn($o) => Lib::ffi()->ferrotls_server_config_new_psk_only($o));
        return $c;
    }
    /** Accept an external PSK, once per identity. 'dhe_or_ke' / 'ke_only' also accept psk_ke (no forward secrecy) from a client that offers nothing better. */
    public function addExternalPsk(string $identity, string $secret, bool $sha384 = false, string $mode = 'dhe'): void
    {
        Lib::check(Lib::ffi()->ferrotls_server_config_add_external_psk_ke($this->h, $identity, strlen($identity), $secret, strlen($secret), $sha384 ? 1 : 0, ClientConfig::pskMode($mode)));
    }
    public function setAlpn(string ...$protos): void
    {
        Lib::alpn(fn($p, $l, $n) => Lib::ffi()->ferrotls_server_config_set_alpn($this->h, $p, $l, $n), $protos);
    }
    public function tls13Only(): void { Lib::check(Lib::ffi()->ferrotls_server_config_set_tls13_only($this->h)); }
    /** Accept up to $maxSize bytes of 0-RTT data per resumed connection (needs session tickets). 0-RTT data is REPLAYABLE. */
    public function enableEarlyData(int $maxSize): void { Lib::check(Lib::ffi()->ferrotls_server_config_enable_early_data($this->h, $maxSize)); }
    public function enableSessionTickets(int $lifetimeSecs = 0): void
    {
        Lib::check(Lib::ffi()->ferrotls_server_config_enable_session_tickets($this->h, $lifetimeSecs));
    }
    /** Server-side session cache: bounded (1..10,000,000), this process only; singleUse makes TLS 1.3 tickets redeemable once. */
    public function enableSessionCache(int $capacity, bool $singleUse = false, int $lifetimeSecs = 0): void
    {
        Lib::check(Lib::ffi()->ferrotls_server_config_enable_session_cache($this->h, $capacity, $singleUse ? 1 : 0, $lifetimeSecs));
    }
    /** TLS 1.3 / DTLS 1.3: nothing is asked in the handshake; the server asks later with Session::requestClientAuth() or DtlsSession::requestClientAuth().
     *  A client that cannot do it (TLS 1.2, no post_handshake_auth extension) is asked in the handshake, as with optional client auth. */
    public function setClientAuthPostHandshake(Roots $roots): void
    {
        Lib::check(Lib::ffi()->ferrotls_server_config_set_client_auth($this->h, $roots->h, 2));
    }
    /** Single-use TLS 1.3 sealed tickets (call enableSessionTickets first): a ticket redeemed once gets a full handshake the second time.
     *  In memory, per process, bounded to $capacity (1..10,000,000), fails closed when full. TLS 1.2 tickets stay reusable. */
    public function enableTicketReplayProtection(int $capacity): void
    {
        Lib::check(Lib::ffi()->ferrotls_server_config_enable_ticket_replay_protection($this->h, $capacity));
    }
    /** TLS 1.3 HelloRetryRequest cookies: $secret at least 16 bytes, $lifetimeSecs at least 1; $always forces a cookie-only round. Not bound to the
     *  client's address; not used with ECH. A failed call leaves this configuration unusable (as every failed edit). */
    public function enableRetryCookies(string $secret, int $lifetimeSecs, bool $always = false): void
    {
        Lib::check(Lib::ffi()->ferrotls_server_config_enable_retry_cookies($this->h, $secret, strlen($secret), $lifetimeSecs, $always ? 1 : 0));
    }
    /** Stateless front-end for the cookies: the bytes to send back (a HelloRetryRequest record, plus a ChangeCipherSpec record when needed; forget
     *  $firstFlight, keep no state, give the client's NEXT flight to a new Session::server) or null when the flight belongs to a session as usual.
     *  Freezes the configuration. */
    public function statelessHelloRetry(string $firstFlight): ?string
    {
        $f = Lib::ffi();
        $out = $f->new('uint8_t[1024]');
        [$n, $np] = Lib::sz();
        $r = Lib::check($f->ferrotls_server_config_stateless_hello_retry($this->h, $firstFlight, strlen($firstFlight), $out, 1024, $np));
        return $r === 1 ? \FFI::string($out, $n->cdata) : null;
    }
    public function setClientAuth(Roots $roots, bool $optional = false): void
    {
        Lib::check(Lib::ffi()->ferrotls_server_config_set_client_auth($this->h, $roots->h, $optional ? 1 : 0));
    }
    public function __destruct()
    {
        if ($this->h !== null) { Lib::ffi()->ferrotls_server_config_free($this->h); $this->h = null; }
    }
}

final class Session
{
    private $h;
    private function __construct($h, private object $cfg) { $this->h = $h; }

    public static function client(ClientConfig $cfg, string $serverName): self
    {
        return new self(Lib::out(fn($o) => Lib::ffi()->ferrotls_client_session_new($cfg->h, $serverName, $o)), $cfg);
    }
    public static function server(ServerConfig $cfg): self
    {
        return new self(Lib::out(fn($o) => Lib::ffi()->ferrotls_server_session_new($cfg->h, $o)), $cfg);
    }
    public function feed(string $d): void { Lib::check(Lib::ffi()->ferrotls_session_feed($this->h, $d, strlen($d))); }
    public function feedEof(): void { Lib::check(Lib::ffi()->ferrotls_session_feed_eof($this->h)); }
    public function advance(): int { return Lib::check(Lib::ffi()->ferrotls_session_advance($this->h)); }
    public function takeOutput(): string
    {
        $f = Lib::ffi();
        $n = $f->ferrotls_session_output_len($this->h);
        if ($n === 0) { return ''; }
        $buf = $f->new("char[$n]");
        [$w, $wp] = Lib::sz();
        Lib::check($f->ferrotls_session_take_output($this->h, $buf, $n, $wp));
        return \FFI::string($buf, $w->cdata);
    }
    public function write(string $d): void { Lib::check(Lib::ffi()->ferrotls_session_write($this->h, $d, strlen($d))); }
    /** @return array{0: string, 1: int} [data, status] */
    public function read(int $cap = 16384): array
    {
        $f = Lib::ffi();
        $buf = $f->new("char[$cap]");
        [$n, $np] = Lib::sz();
        $st = Lib::check($f->ferrotls_session_read($this->h, $buf, $cap, $np));
        return [$n->cdata > 0 ? \FFI::string($buf, $n->cdata) : '', $st];
    }
    public function closeNotify(): void { Lib::check(Lib::ffi()->ferrotls_session_close($this->h)); }
    public function handshaking(): bool { return Lib::ffi()->ferrotls_session_is_handshaking($this->h) !== 0; }
    public function peerCertificateCount(): int { return (int) Lib::ffi()->ferrotls_session_peer_certificate_count($this->h); }
    public function resumed(): bool { return Lib::ffi()->ferrotls_session_resumed($this->h) === 1; }
    /** TLS 1.3 server: ask the client for a certificate after the handshake (server config setClientAuthPostHandshake). Send the output, keep feeding;
     *  the answer is handled by advance(). Error status -2 (STATE) before the handshake ends or while a request is open, -6 (PEER_INCOMPATIBLE) when
     *  the client did not offer post_handshake_auth (or on 1.2), -1 (ARGUMENT) on a client. */
    public function requestClientAuth(): void { Lib::check(Lib::ffi()->ferrotls_session_request_client_auth($this->h)); }
    /** Server: 'none', 'requested', 'authenticated' or 'declined'; null on a client. */
    public function postAuthState(): ?string { return [0 => 'none', 1 => 'requested', 2 => 'authenticated', 3 => 'declined'][(int) Lib::ffi()->ferrotls_session_post_auth_state($this->h)] ?? null; }
    public function protocol(): ?string
    {
        $p = Lib::ffi()->ferrotls_session_protocol($this->h);
        return $p === null ? null : (string) $p;
    }
    /** On a server session: the SNI name the client asked for, or null. */
    public function serverName(): ?string
    {
        $v = Lib::sized(fn($b, $c, $n) => Lib::ffi()->ferrotls_session_server_name($this->h, $b, $c, $n));
        return $v === '' ? null : $v;
    }
    /** True when a delegated credential signed the server's CertificateVerify. */
    public function delegatedCredential(): bool { return Lib::ffi()->ferrotls_session_delegated_credential($this->h) === 1; }
    public function alpn(): ?string
    {
        $f = Lib::ffi();
        [$n, $np] = Lib::sz();
        $st = $f->ferrotls_session_alpn($this->h, null, 0, $np);
        if ($st !== 0 && $st !== -9) { Lib::check($st); }
        if ($n->cdata === 0) { return null; }
        $buf = $f->new("char[{$n->cdata}]");
        Lib::check($f->ferrotls_session_alpn($this->h, $buf, $n->cdata, $np));
        return \FFI::string($buf, $n->cdata);
    }
    public function __destruct()
    {
        if ($this->h !== null) { Lib::ffi()->ferrotls_session_free($this->h); $this->h = null; }
    }
}

const NONE = 3;
const REPLY = 4;
const ERR_BUFFER_TOO_SMALL = -9;
const ERR_TIMEOUT = -13;

function nowMs(): int { return intdiv(hrtime(true), 1_000_000); }

/** srtpProfiles: RFC 5764/7714 numbers (1, 2, 7, 8), most preferred first. peerFingerprint: "sha-256 AA:BB:.." - accept exactly that
 *  certificate and examine no chain (on a listener this also requires a client certificate). */
final class DtlsOptions
{
    /** $recordPadding: 0 (none) or a block size: pad every application record we send to a multiple of it (DTLS 1.3, and DTLS 1.2 with a connection ID). @param int[] $srtpProfiles  $connectionId: null (not used) or the length 0..32 of the DTLS connection ID to ask the peer to put in records to us (0 = "send yours, I need none") */
    public function __construct(public array $srtpProfiles = [], public bool $srtpRequired = false, public ?string $peerFingerprint = null, public ?int $connectionId = null, public int $recordPadding = 0, public int $recordPaddingRandom = 0) {}

    /** @return array{0: \FFI\CData, 1: array} [struct, buffers to keep alive during the call] */
    public function toC(): array
    {
        $f = Lib::ffi();
        $n = count($this->srtpProfiles);
        $prof = $f->new('uint16_t[' . max($n, 1) . ']');
        foreach (array_values($this->srtpProfiles) as $i => $p) { $prof[$i] = $p; }
        $o = $f->new('ferrotls_dtls_options_t');
        $o->srtp_profiles = $n > 0 ? $f->cast('uint16_t*', $prof) : null;
        $o->srtp_count = $n;
        $o->srtp_required = $this->srtpRequired ? 1 : 0;
        $o->connection_id_enabled = $this->connectionId === null ? 0 : 1;
        $o->connection_id_len = $this->connectionId ?? 0;
        $o->record_padding = $this->recordPadding;
        $o->record_padding_random = $this->recordPaddingRandom;
        $fp = null;
        if ($this->peerFingerprint !== null) {
            $fp = $f->new('char[' . (strlen($this->peerFingerprint) + 1) . ']');
            \FFI::memcpy($fp, $this->peerFingerprint . "\0", strlen($this->peerFingerprint) + 1);
            $o->peer_fingerprint = $f->cast('char*', $fp);
        } else {
            $o->peer_fingerprint = null;
        }
        return [$o, [$prof, $fp]];
    }
}

/** RFC 5764 section 4.2 keying material. Treat as secret. */
final class SrtpKeys
{
    public function __construct(public int $profile, public string $clientWriteKey, public string $serverWriteKey, public string $clientWriteSalt, public string $serverWriteSalt) {}
    public function __debugInfo(): array { return ['profile' => $this->profile]; } // never dumps key material
}

/** A DTLS session (client from DtlsSession::client, server from DtlsListener::accept). One datagram per call, both ways. */
final class DtlsSession
{
    private $h;
    public function __construct($h, private ?object $owner = null) { $this->h = $h; }

    /** $version is 12, 13, or 0 for ONE ClientHello that offers both (the server decides). There is no retry-after-failure fallback (it would be a downgrade lever). */
    public static function client(ClientConfig $cfg, string $serverName, int $version = 13, ?DtlsOptions $options = null, ?int $nowMs = null): self
    {
        [$o, $keep] = $options ? $options->toC() : [null, null];
        $h = Lib::out(fn($out) => Lib::ffi()->ferrotls_dtls_client_new($cfg->h, $serverName, $version, $o !== null ? \FFI::addr($o) : null, $nowMs ?? nowMs(), $out));
        unset($keep);
        return new self($h, $cfg);
    }

    /** A DTLS 1.3 client that sends $early as 0-RTT data with its ClientHello when a ticket from an earlier connection (same ClientConfig) allows it. REPLAYABLE: only for requests that are safe to repeat. When refused, write() the data again. */
    public static function clientEarly(ClientConfig $cfg, string $serverName, string $early, ?DtlsOptions $options = null, ?int $nowMs = null): self
    {
        [$o, $keep] = $options ? $options->toC() : [null, null];
        $h = Lib::out(fn($out) => Lib::ffi()->ferrotls_dtls_client_new_early($cfg->h, $serverName, $o !== null ? \FFI::addr($o) : null, $early, strlen($early), $nowMs ?? nowMs(), $out));
        unset($keep);
        return new self($h, $cfg);
    }
    /** Client: early data went out with the ClientHello. */
    public function earlyDataOffered(): bool { return Lib::ffi()->ferrotls_dtls_early_data_offered($this->h) === 1; }
    /** Client: true/false once the server answered, null before. Server: true when this connection accepted early data. */
    public function earlyDataAccepted(): ?bool { $v = Lib::ffi()->ferrotls_dtls_early_data_accepted($this->h); return $v < 0 ? null : $v === 1; }
    /** Server: the next 0-RTT datagram, or null. REPLAYABLE data. */
    public function readEarly(): ?string
    {
        $f = Lib::ffi();
        $cap = 2048;
        while (true) {
            $buf = $f->new("char[$cap]");
            [$n, $np] = Lib::sz();
            $st = $f->ferrotls_dtls_read_early($this->h, $buf, $cap, $np);
            if ($st === ERR_BUFFER_TOO_SMALL) { $cap = $n->cdata; continue; }
            if ($st === WANT_INPUT) { return null; }
            Lib::check($st);
            return $n->cdata > 0 ? \FFI::string($buf, $n->cdata) : '';
        }
    }

    public function handleDatagram(string $d, ?int $nowMs = null): void { Lib::check(Lib::ffi()->ferrotls_dtls_handle_datagram($this->h, $d, strlen($d), $nowMs ?? nowMs())); }
    /** Call when pollTimeout() has passed: retransmits, or throws Error(ERR_TIMEOUT) after the last retry. */
    public function handleTimeout(?int $nowMs = null): void { Lib::check(Lib::ffi()->ferrotls_dtls_handle_timeout($this->h, $nowMs ?? nowMs())); }

    /** The next datagram to send, or null. */
    public function pollTransmit(): ?string
    {
        $f = Lib::ffi();
        $cap = 2048;
        while (true) {
            $buf = $f->new("char[$cap]");
            [$n, $np] = Lib::sz();
            $st = $f->ferrotls_dtls_poll_transmit($this->h, $buf, $cap, $np);
            if ($st === NONE) { return null; }
            if ($st === ERR_BUFFER_TOO_SMALL) { $cap = $n->cdata; continue; }
            Lib::check($st);
            return \FFI::string($buf, $n->cdata);
        }
    }
    /** @return string[] */
    public function transmitAll(): array
    {
        $out = [];
        while (($d = $this->pollTransmit()) !== null) { $out[] = $d; }
        return $out;
    }
    /** The deadline (same unit as nowMs) for handleTimeout, or null when no timer is running. */
    public function pollTimeout(?int $nowMs = null): ?int
    {
        $f = Lib::ffi();
        $dl = $f->new('uint64_t');
        $st = Lib::check($f->ferrotls_dtls_poll_timeout($this->h, $nowMs ?? nowMs(), \FFI::addr($dl)));
        return $st === NONE ? null : (int) $dl->cdata;
    }
    public function write(string $d): void { Lib::check(Lib::ffi()->ferrotls_dtls_write($this->h, $d, strlen($d))); }
    /** @return array{0: string, 1: int} [datagram, status]: OK, WANT_INPUT (nothing waiting) or CLEAN_EOF (the peer sent close_notify) */
    public function read(): array
    {
        $f = Lib::ffi();
        $cap = 2048;
        while (true) {
            $buf = $f->new("char[$cap]");
            [$n, $np] = Lib::sz();
            $st = $f->ferrotls_dtls_read($this->h, $buf, $cap, $np);
            if ($st === ERR_BUFFER_TOO_SMALL) { $cap = $n->cdata; continue; }
            Lib::check($st);
            return [$n->cdata > 0 ? \FFI::string($buf, $n->cdata) : '', $st];
        }
    }
    public function closeNotify(): void { Lib::check(Lib::ffi()->ferrotls_dtls_close($this->h)); }
    /** DTLS 1.3 only (throws Error(-6) on 1.2); throws while a flight or an earlier KeyUpdate is still being delivered. */
    /** DTLS 1.3 server: ask the client for a certificate after the handshake. */
    public function requestClientAuth(): void { Lib::check(Lib::ffi()->ferrotls_dtls_request_client_auth($this->h)); }
    /** 'none', 'requested', 'authenticated', 'declined'; null on a client. */
    public function postAuthState(): ?string { return [0 => 'none', 1 => 'requested', 2 => 'authenticated', 3 => 'declined'][(int) Lib::ffi()->ferrotls_dtls_post_auth_state($this->h)] ?? null; }
    public function keyUpdate(bool $requestPeer = false): void { Lib::check(Lib::ffi()->ferrotls_dtls_key_update($this->h, $requestPeer ? 1 : 0)); }
    public function handshaking(): bool { return Lib::ffi()->ferrotls_dtls_is_handshaking($this->h) !== 0; }
    public function resumed(): bool { return Lib::ffi()->ferrotls_dtls_resumed($this->h) === 1; }
    /** Client: the server took our external PSK (no certificates were exchanged). */
    public function usedExternalPsk(): bool { return Lib::ffi()->ferrotls_dtls_used_external_psk($this->h) === 1; }
    /** The PSK was taken in psk_ke mode: no key exchange, no forward secrecy. */
    public function pskKe(): bool { return Lib::ffi()->ferrotls_dtls_psk_ke($this->h) === 1; }
    /** Server: the identity of the PSK that authenticated the client, or null. */
    public function pskIdentity(): ?string { return Lib::cid(fn($buf, $cap, $np) => Lib::ffi()->ferrotls_dtls_psk_identity($this->h, $buf, $cap, $np)); }
    public function peerAlert(): ?int { $a = Lib::ffi()->ferrotls_dtls_peer_alert($this->h); return $a < 0 ? null : $a; }
    public function protocol(): ?string { $p = Lib::ffi()->ferrotls_dtls_protocol($this->h); return $p === null ? null : (string) $p; }
    /** The connection ID the peer puts in records to us (route datagrams by it); null when none was negotiated. */
    public function connectionId(): ?string { return Lib::cid(fn($buf, $cap, $np) => Lib::ffi()->ferrotls_dtls_connection_id($this->h, $buf, $cap, $np)); }
    /** The connection ID we put in the records we send, or null. */
    public function peerConnectionId(): ?string { return Lib::cid(fn($buf, $cap, $np) => Lib::ffi()->ferrotls_dtls_peer_connection_id($this->h, $buf, $cap, $np)); }
    /** DTLS 1.3 only (throws Error(-6) on 1.2): ask the peer for 1..255 more IDs of ours; it answers by itself. */
    public function requestConnectionIds(int $num): void { Lib::check(Lib::ffi()->ferrotls_dtls_request_connection_ids($this->h, $num)); }
    /** DTLS 1.3 only: give the peer 1..8 new IDs; $immediate makes it switch to the first at once. */
    public function provideConnectionIds(int $count, bool $immediate = false): void { Lib::check(Lib::ffi()->ferrotls_dtls_provide_connection_ids($this->h, $count, $immediate ? 1 : 0)); }
    public function spareConnectionIds(): int { return (int) Lib::ffi()->ferrotls_dtls_spare_connection_ids($this->h); }
    /** Switch the ID we send with to the next spare; true when switched. */
    public function useNextConnectionId(): bool { return Lib::ffi()->ferrotls_dtls_use_next_connection_id($this->h) === 1; }
    /** How many IDs we issued have been retired (the peer moved on and left them quiet for 30 s). */
    public function retiredConnectionIds(): int { return (int) Lib::ffi()->ferrotls_dtls_retired_connection_ids($this->h); }
    /** Every ID of ours accepted in incoming records (the first is connectionId()). @return string[] */
    public function connectionIds(): array
    {
        $out = [];
        $n = (int) Lib::ffi()->ferrotls_dtls_connection_id_count($this->h);
        for ($i = 0; $i < $n; $i++) {
            $out[] = Lib::cid(fn($buf, $cap, $np) => Lib::ffi()->ferrotls_dtls_connection_id_at($this->h, $i, $buf, $cap, $np));
        }
        return $out;
    }
    public function alpn(): ?string
    {
        $f = Lib::ffi();
        [$n, $np] = Lib::sz();
        $st = $f->ferrotls_dtls_alpn($this->h, null, 0, $np);
        if ($st !== 0 && $st !== -9) { Lib::check($st); }
        if ($n->cdata === 0) { return null; }
        $buf = $f->new("char[{$n->cdata}]");
        Lib::check($f->ferrotls_dtls_alpn($this->h, $buf, $n->cdata, $np));
        return \FFI::string($buf, $n->cdata);
    }
    /** @return string[] */
    public function peerCertificates(): array
    {
        $f = Lib::ffi();
        $out = [];
        for ($i = 0, $c = (int) $f->ferrotls_dtls_peer_certificate_count($this->h); $i < $c; $i++) {
            [$n, $np] = Lib::sz();
            $st = $f->ferrotls_dtls_peer_certificate($this->h, $i, null, 0, $np);
            if ($st !== 0 && $st !== -9) { Lib::check($st); }
            $buf = $f->new("char[{$n->cdata}]");
            Lib::check($f->ferrotls_dtls_peer_certificate($this->h, $i, $buf, $n->cdata, $np));
            $out[] = \FFI::string($buf, $n->cdata);
        }
        return $out;
    }
    public function exportKeyingMaterial(string $label, int $length, ?string $context = null): string
    {
        $f = Lib::ffi();
        $buf = $f->new('char[' . max($length, 1) . ']');
        Lib::check($f->ferrotls_dtls_export_keying_material($this->h, $label, strlen($label), $context, $context === null ? 0 : strlen($context), $buf, $length));
        return \FFI::string($buf, $length);
    }
    public function srtpProfile(): ?int { $p = Lib::ffi()->ferrotls_dtls_srtp_profile($this->h); return $p === 0 ? null : $p; }
    public function srtpKeys(): ?SrtpKeys
    {
        $f = Lib::ffi();
        $k = $f->new('ferrotls_srtp_keys_t');
        $st = Lib::check($f->ferrotls_dtls_srtp_keys($this->h, \FFI::addr($k)));
        if ($st === NONE) { return null; }
        $kl = $k->key_len;
        $sl = $k->salt_len;
        $r = new SrtpKeys($k->profile, \FFI::string($k->client_key, $kl), \FFI::string($k->server_key, $kl), \FFI::string($k->client_salt, $sl), \FFI::string($k->server_salt, $sl));
        $f->ferrotls_srtp_keys_wipe(\FFI::addr($k));
        return $r;
    }
    public function __destruct()
    {
        if ($this->h !== null) { Lib::ffi()->ferrotls_dtls_free($this->h); $this->h = null; }
    }
}

/** Serves DTLS 1.2 and 1.3 clients. The first hello of each peer is answered statelessly (cookie bound to the peer id). */
final class DtlsListener
{
    private $h;
    public function __construct(private ServerConfig $cfg, ?DtlsOptions $options = null, ?int $nowMs = null)
    {
        [$o, $keep] = $options ? $options->toC() : [null, null];
        $this->h = Lib::out(fn($out) => Lib::ffi()->ferrotls_dtls_listener_new($cfg->h, $o !== null ? \FFI::addr($o) : null, $nowMs ?? nowMs(), $out));
        unset($keep);
    }
    /** For a datagram from a peer without a session. @return array{0: string, 1: DtlsSession|string|null} ["session", DtlsSession] (it consumed the
     *  datagram; route this peer's later datagrams to it), ["reply", bytes] (send back to the peer) or ["drop", null]. */
    public function accept(string $peer, string $datagram, ?int $nowMs = null): array
    {
        $f = Lib::ffi();
        $cap = 2048;
        while (true) {
            $reply = $f->new("char[$cap]");
            [$rl, $rlp] = Lib::sz();
            $out = $f->new('void*');
            $st = $f->ferrotls_dtls_listener_accept($this->h, $peer, strlen($peer), $datagram, strlen($datagram), $nowMs ?? nowMs(), $reply, $cap, $rlp, \FFI::addr($out));
            if ($st === ERR_BUFFER_TOO_SMALL) { $cap = $rl->cdata; continue; }
            Lib::check($st);
            if ($st === REPLY) { return ['reply', \FFI::string($reply, $rl->cdata)]; }
            if ($st === NONE) { return ['drop', null]; }
            return ['session', new DtlsSession($out, $this->cfg)];
        }
    }
    public function __destruct()
    {
        if ($this->h !== null) { Lib::ffi()->ferrotls_dtls_listener_free($this->h); $this->h = null; }
    }
}

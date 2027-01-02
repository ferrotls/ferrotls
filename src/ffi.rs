//! The C ABI (`include/ferrotls.h`). Sans-IO: the caller moves bytes between FerroTLS and its own sockets or QUIC stack.
//!
//! Rules (they are what a binding can rely on):
//! * every object is an opaque pointer created by a `*_new` function and released by its `*_free` function (NULL is accepted);
//! * configurations are *frozen* when the first session is created from them; setters then return `FERROTLS_ERR_STATE`;
//!   a session keeps its configuration alive, so configurations and sessions can be freed in any order;
//! * functions return a status: 0 = OK, small positive = a normal condition (`WANT_INPUT`, `CLEAN_EOF`, `NONE`), negative = error;
//!   the text of the last error of the calling thread is available from `ferrotls_last_error_message`;
//! * variable-length output is copied into a caller buffer: with a too small buffer nothing is consumed, the needed size is
//!   stored and `FERROTLS_ERR_BUFFER_TOO_SMALL` is returned;
//! * a Rust panic never crosses the boundary: it is caught and reported as `FERROTLS_ERR_PANIC`;
//! * objects are not thread-safe: use one object from one thread at a time (different objects may be used concurrently);
//! * certificate verification cannot be turned off through this API.
//!
//! Status: Implemented; Test-verified by tests/ffi.rs and the C program in tests/c/. Not Security-reviewed.
#![allow(clippy::missing_safety_doc)]

use crate::api::{self, pem_load, CertRequestInfo, ClientAuth, ClientCertifiedKey, ClientConfig, ClientSession, Error, PeerName, PskHash, PskKeyExchange, ResolvesClientCert, ServerConfig, ServerSession, Session, StatelessRetry, TrustRoots, MemoryTicketReplayStore};
use crate::quic::events::{Direction, Event, Level, Suite, TrafficSecret};
use crate::quic::handshake::{ClientParams, ServerParams};
use crate::quic::secrets::{self, PacketKeys, Version};
use crate::quic::QuicTls;
use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Version of the C ABI, returned by `ferrotls_abi_version`; it changes only when the header changes incompatibly.
pub const ABI_VERSION: u32 = 1;

/// Success.
pub const OK: c_int = 0;
/// The call needs more input from the network (or, for `read`, there is no application data yet).
pub const WANT_INPUT: c_int = 1;
/// The peer closed the connection cleanly (close_notify).
pub const CLEAN_EOF: c_int = 2;
/// No more items (events, handshake data).
pub const NONE: c_int = 3;
/// DTLS listener: a datagram to send back to the peer (HelloRetryRequest / HelloVerifyRequest); no session was created.
pub const REPLY: c_int = 4;
/// A null pointer, a bad length or another invalid argument was passed.
pub const ERR_ARGUMENT: c_int = -1;
/// The call is not allowed in the object's current state (for example a setter on a configuration already used by a session).
pub const ERR_STATE: c_int = -2;
/// The configuration is invalid or inconsistent.
pub const ERR_CONFIG: c_int = -3;
/// A certificate or private key was rejected (unusable, not trusted, wrong name, expired, ...). The message from `ferrotls_last_error_message` says which.
pub const ERR_CERTIFICATE: c_int = -4;
/// The peer violated the protocol.
pub const ERR_PEER_MISBEHAVED: c_int = -5;
/// The peer does not support anything this side is willing to negotiate.
pub const ERR_PEER_INCOMPATIBLE: c_int = -6;
/// The peer sent a fatal alert; its code is available from `ferrotls_session_peer_alert` / `ferrotls_dtls_peer_alert`.
pub const ERR_ALERT_RECEIVED: c_int = -7;
/// An I/O error was reported by a reader or writer used by the call.
pub const ERR_IO: c_int = -8;
/// The caller's output buffer is too small; the needed size was stored and nothing was consumed.
pub const ERR_BUFFER_TOO_SMALL: c_int = -9;
/// The server rejected Encrypted Client Hello; retry configurations (if any) are available from `ferrotls_session_ech_retry_configs`.
pub const ERR_ECH_REJECTED: c_int = -10;
/// An internal Rust panic was caught at the boundary; the object that was used should be discarded.
pub const ERR_PANIC: c_int = -11;
/// Any other error; see `ferrotls_last_error_message`.
pub const ERR_OTHER: c_int = -12;
/// DTLS: the handshake flight was retransmitted the configured number of times without an answer.
pub const ERR_TIMEOUT: c_int = -13;
/// DTLS: the datagram would exceed the MTU.
pub const ERR_TOO_LARGE: c_int = -14;

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_error(msg: impl Into<String>) {
    LAST_ERROR.with(|e| *e.borrow_mut() = msg.into());
}

fn status_of(e: &Error) -> c_int {
    set_error(e.to_string());
    match e {
        Error::AlertReceived(_) => ERR_ALERT_RECEIVED,
        Error::InvalidCertificate(_) => ERR_CERTIFICATE,
        Error::PeerMisbehaved(_) => ERR_PEER_MISBEHAVED,
        Error::PeerIncompatible(_) => ERR_PEER_INCOMPATIBLE,
        Error::General(_) => ERR_CONFIG,
        Error::EchRejected { .. } => ERR_ECH_REJECTED,
    }
}

fn fail(code: c_int, msg: &str) -> c_int {
    set_error(msg);
    code
}

/// Runs `f`, turning a panic into `ERR_PANIC`.
fn guard(f: impl FnOnce() -> c_int) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => fail(ERR_PANIC, "internal error (a panic was caught at the C boundary); the object must not be used further"),
    }
}

unsafe fn bytes<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if p.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(p, len))
    }
}

unsafe fn text<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        CStr::from_ptr(p).to_str().ok()
    }
}

/// Copies `src` to the caller's buffer; always reports the size needed.
unsafe fn copy_out(src: &[u8], dst: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    if !needed.is_null() {
        *needed = src.len();
    }
    if src.len() > cap || (dst.is_null() && !src.is_empty()) {
        return fail(ERR_BUFFER_TOO_SMALL, "output buffer too small");
    }
    if !src.is_empty() {
        std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
    }
    OK
}

unsafe fn put<T>(out: *mut *mut T, v: T) -> c_int {
    if out.is_null() {
        return fail(ERR_ARGUMENT, "null output pointer");
    }
    *out = Box::into_raw(Box::new(v));
    OK
}

// ------------------------------------------------------------------------------------------------ library information

/// The ABI version this library was built with (see `ABI_VERSION`). Bindings should compare it with the value from the header they were built against.
#[no_mangle]
pub extern "C" fn ferrotls_abi_version() -> u32 {
    ABI_VERSION
}

/// NUL-terminated, static.
#[no_mangle]
pub extern "C" fn ferrotls_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// Copies the last error message of this thread (UTF-8, not NUL-terminated); returns its length in `*needed`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_last_error_message(buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| {
        // reading the message must not overwrite it, so this does not go through `copy_out` (which records errors)
        let m = LAST_ERROR.with(|e| e.borrow().clone());
        if !needed.is_null() {
            *needed = m.len();
        }
        if m.len() > cap || (buf.is_null() && !m.is_empty()) {
            return ERR_BUFFER_TOO_SMALL;
        }
        if !m.is_empty() {
            std::ptr::copy_nonoverlapping(m.as_ptr(), buf, m.len());
        }
        OK
    })
}

// ------------------------------------------------------------------------------------------------ trust roots

/// Opaque set of trusted CA certificates (`ferrotls_roots_t` in the header). Created by `ferrotls_roots_new`, released by `ferrotls_roots_free`.
pub struct FerroTlsRoots(TrustRoots);

/// Creates an empty set of trust roots in `*out`. Free it with `ferrotls_roots_free`. Returns `OK` or `ERR_ARGUMENT` (null `out`).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_roots_new(out: *mut *mut FerroTlsRoots) -> c_int {
    guard(|| put(out, FerroTlsRoots(TrustRoots::empty())))
}

/// Adds every parsable certificate of a PEM text. `*added` / `*skipped` (optional) count the certificates taken and the
/// PEM blocks that were not usable. Fails when the text holds no certificate at all.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_roots_add_pem(r: *mut FerroTlsRoots, pem: *const u8, len: usize, added: *mut usize, skipped: *mut usize) -> c_int {
    guard(|| {
        let (Some(r), Some(p)) = (r.as_mut(), bytes(pem, len)) else { return fail(ERR_ARGUMENT, "null argument") };
        let Ok(p) = std::str::from_utf8(p) else { return fail(ERR_ARGUMENT, "PEM is not UTF-8") };
        match pem_load::certs(p) {
            Ok(c) => {
                let (ok, bad) = r.0.add_parsable_certificates(c);
                if !added.is_null() {
                    *added = ok;
                }
                if !skipped.is_null() {
                    *skipped = bad;
                }
                if ok == 0 {
                    return fail(ERR_CONFIG, "no usable certificate in the PEM text");
                }
                OK
            }
            Err(e) => status_of(&e),
        }
    })
}

/// The operating system's trust store (Linux bundle files; Windows and macOS code is untested, see docs/SUPPORT_MATRIX.md).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_roots_from_system(out: *mut *mut FerroTlsRoots) -> c_int {
    guard(|| match TrustRoots::from_system() {
        Ok(r) => put(out, FerroTlsRoots(r)),
        Err(e) => status_of(&e),
    })
}

/// Releases a set of trust roots; NULL is accepted. Configurations built from it keep their own copy, so it can be freed at any time.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_roots_free(r: *mut FerroTlsRoots) {
    if !r.is_null() {
        drop(Box::from_raw(r));
    }
}

// ------------------------------------------------------------------------------------------------ client configuration

enum Cfg<T> {
    Building(Option<T>),
    Frozen(Arc<T>),
}

/// Opaque client configuration (`ferrotls_client_config_t`). It can be changed until the first session is created from it, then it is frozen (setters return `ERR_STATE`).
pub struct FerroTlsClientConfig(Cfg<ClientConfig>);

impl FerroTlsClientConfig {
    fn edit(&mut self, f: impl FnOnce(ClientConfig) -> Result<ClientConfig, Error>) -> c_int {
        match &mut self.0 {
            Cfg::Frozen(_) => fail(ERR_STATE, "the configuration is already in use by a session"),
            Cfg::Building(slot) => match slot.take() {
                None => fail(ERR_STATE, "the configuration is unusable after an earlier error"),
                Some(c) => match f(c) {
                    Ok(c) => {
                        *slot = Some(c);
                        OK
                    }
                    Err(e) => status_of(&e),
                },
            },
        }
    }
    fn freeze(&mut self) -> Option<Arc<ClientConfig>> {
        match &mut self.0 {
            Cfg::Frozen(a) => Some(a.clone()),
            Cfg::Building(slot) => {
                let a = Arc::new(slot.take()?);
                self.0 = Cfg::Frozen(a.clone());
                Some(a)
            }
        }
    }
}

/// Creates a client configuration that trusts exactly the certificates in `roots` and stores it in `*out`. Defaults: TLS 1.2 and 1.3, certificate verification always on. Free with `ferrotls_client_config_free`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_new(roots: *const FerroTlsRoots, out: *mut *mut FerroTlsClientConfig) -> c_int {
    guard(|| {
        let Some(r) = roots.as_ref() else { return fail(ERR_ARGUMENT, "null roots") };
        match ClientConfig::new(&r.0) {
            Ok(c) => put(out, FerroTlsClientConfig(Cfg::Building(Some(c)))),
            Err(e) => status_of(&e),
        }
    })
}

unsafe fn protocol_list<'a>(protos: *const *const u8, lens: *const usize, n: usize) -> Option<Vec<&'a [u8]>> {
    if n == 0 {
        return Some(Vec::new());
    }
    if protos.is_null() || lens.is_null() {
        return None;
    }
    (0..n).map(|i| bytes(*protos.add(i), *lens.add(i))).collect()
}

/// ALPN protocols, in order of preference (arrays of pointers and lengths).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_set_alpn(c: *mut FerroTlsClientConfig, protos: *const *const u8, lens: *const usize, n: usize) -> c_int {
    guard(|| {
        let (Some(c), Some(list)) = (c.as_mut(), protocol_list(protos, lens, n)) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| cfg.with_alpn(&list))
    })
}

/// Restricts the client to TLS 1.3 (TLS 1.2 is not offered).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_set_tls13_only(c: *mut FerroTlsClientConfig) -> c_int {
    guard(|| match c.as_mut() {
        Some(c) => c.edit(|cfg| Ok(cfg.tls13_only())),
        None => fail(ERR_ARGUMENT, "null config"),
    })
}

/// Offers delegated credentials (RFC 9345, TLS 1.3): a server may then prove itself with a short-lived key its certificate authorised. Off by default.
/// `ferrotls_session_delegated_credential` tells afterwards whether it was used. See docs/DELEGATED-CREDENTIALS.md (self-tested, no foreign peer).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_offer_delegated_credentials(c: *mut FerroTlsClientConfig) -> c_int {
    guard(|| match c.as_mut() {
        Some(c) => c.edit(|cfg| Ok(cfg.offer_delegated_credentials())),
        None => fail(ERR_ARGUMENT, "null config"),
    })
}

/// A client certificate chain and key (PEM) for mutual TLS.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_set_identity_pem(c: *mut FerroTlsClientConfig, cert_pem: *const u8, cert_len: usize, key_pem: *const u8, key_len: usize) -> c_int {
    guard(|| {
        let (Some(c), Some(cp), Some(kp)) = (c.as_mut(), bytes(cert_pem, cert_len), bytes(key_pem, key_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let (Ok(cp), Ok(kp)) = (std::str::from_utf8(cp), std::str::from_utf8(kp)) else { return fail(ERR_ARGUMENT, "PEM is not UTF-8") };
        c.edit(|cfg| {
            let chain = pem_load::certs(cp)?;
            let key = pem_load::private_key(kp)?.ok_or_else(|| Error::General("no private key in the PEM text".into()))?;
            cfg.with_identity(chain, key)
        })
    })
}

/// An external pre-shared key for DTLS 1.3 (client side): `identity` names it to the server, `secret` is at least 16 bytes, `sha384` != 0 binds it
/// to SHA-384 (cipher suite TLS_AES_256_GCM_SHA384), else SHA-256. Used when no resumption ticket is at hand; a server that does not take it runs
/// the certificate handshake. DTLS 1.2 and TLS ignore it.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_set_external_psk(c: *mut FerroTlsClientConfig, identity: *const u8, identity_len: usize, secret: *const u8, secret_len: usize, sha384: c_int) -> c_int {
    guard(|| {
        let (Some(c), Some(i), Some(s)) = (c.as_mut(), bytes(identity, identity_len), bytes(secret, secret_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| cfg.with_external_psk(i, s, if sha384 != 0 { PskHash::Sha384 } else { PskHash::Sha256 }))
    })
}

fn ke_mode(mode: c_int) -> Option<PskKeyExchange> {
    match mode {
        0 => Some(PskKeyExchange::Dhe),
        1 => Some(PskKeyExchange::DheOrKe),
        2 => Some(PskKeyExchange::KeOnly),
        _ => None,
    }
}

/// As `ferrotls_client_config_set_external_psk` with a key-exchange mode: 0 psk_dhe_ke only, 1 offer psk_dhe_ke and psk_ke, 2 offer psk_ke only.
/// psk_ke has NO forward secrecy: whoever gets the PSK later can read every recorded session that used it.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_set_external_psk_ke(c: *mut FerroTlsClientConfig, identity: *const u8, identity_len: usize, secret: *const u8, secret_len: usize, sha384: c_int, mode: c_int) -> c_int {
    guard(|| {
        let (Some(c), Some(i), Some(s), Some(m)) = (c.as_mut(), bytes(identity, identity_len), bytes(secret, secret_len), ke_mode(mode)) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| cfg.with_external_psk_ke(i, s, if sha384 != 0 { PskHash::Sha384 } else { PskHash::Sha256 }, m))
    })
}

/// A client certificate chain and private key, loaded and checked once (the key must match the leaf). Handles are cheap to share:
/// the library keeps its own reference, so an identity may be freed as soon as it has been given to a configuration.
pub struct FerroTlsIdentity(Arc<ClientCertifiedKey>);

fn load_identity(cp: &[u8], kp: &[u8]) -> Result<ClientCertifiedKey, Error> {
    let (Ok(cp), Ok(kp)) = (std::str::from_utf8(cp), std::str::from_utf8(kp)) else { return Err(Error::General("PEM is not UTF-8".into())) };
    let chain = pem_load::certs(cp)?;
    let key = pem_load::private_key(kp)?.ok_or_else(|| Error::General("no private key in the PEM text".into()))?;
    ClientCertifiedKey::new(chain, key)
}

/// Parses a certificate chain and its private key (both PEM text, pointer plus length) into an identity object stored in `*out`; free it with `ferrotls_identity_free`. The identity can be shared by several configurations.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_identity_from_pem(cert_pem: *const u8, cert_len: usize, key_pem: *const u8, key_len: usize, out: *mut *mut FerroTlsIdentity) -> c_int {
    guard(|| {
        let (Some(cp), Some(kp)) = (bytes(cert_pem, cert_len), bytes(key_pem, key_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        match load_identity(cp, kp) {
            Ok(k) => put(out, FerroTlsIdentity(Arc::new(k))),
            Err(e) => status_of(&e),
        }
    })
}

/// Releases an identity; NULL is accepted. Configurations that already took it keep their own reference.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_identity_free(i: *mut FerroTlsIdentity) {
    if !i.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(i))));
    }
}

/// One more client identity next to `set_identity_pem`. With several identities the library picks by the server's accepted
/// signature schemes and CA hint; when none fits it sends no certificate.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_add_identity_pem(c: *mut FerroTlsClientConfig, cert_pem: *const u8, cert_len: usize, key_pem: *const u8, key_len: usize) -> c_int {
    guard(|| {
        let (Some(c), Some(cp), Some(kp)) = (c.as_mut(), bytes(cert_pem, cert_len), bytes(key_pem, key_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let (Ok(cp), Ok(kp)) = (std::str::from_utf8(cp), std::str::from_utf8(kp)) else { return fail(ERR_ARGUMENT, "PEM is not UTF-8") };
        c.edit(|cfg| {
            let chain = pem_load::certs(cp)?;
            let key = pem_load::private_key(kp)?.ok_or_else(|| Error::General("no private key in the PEM text".into()))?;
            cfg.add_identity(chain, key)
        })
    })
}

type ClientCertCb = unsafe extern "C" fn(*mut c_void, *const u16, usize, *const *const u8, *const usize, usize) -> *const FerroTlsIdentity;

struct CallbackResolver {
    cb: ClientCertCb,
    user: *mut c_void,
}
// The caller promises (see the header) that the callback and its user pointer may be used from any thread.
unsafe impl Send for CallbackResolver {}
unsafe impl Sync for CallbackResolver {}

impl ResolvesClientCert for CallbackResolver {
    fn select(&self, r: &CertRequestInfo<'_>) -> Option<Arc<ClientCertifiedKey>> {
        let ptrs: Vec<*const u8> = r.authorities.iter().map(|a| a.as_ptr()).collect();
        let lens: Vec<usize> = r.authorities.iter().map(|a| a.len()).collect();
        // SAFETY: the slices outlive the call; the callback is the caller's own code under the contract in the header.
        let id = unsafe { (self.cb)(self.user, r.sig_algs.as_ptr(), r.sig_algs.len(), ptrs.as_ptr(), lens.as_ptr(), ptrs.len()) };
        // The identity is only borrowed for the duration of the callback; clone our own reference before returning.
        unsafe { id.as_ref() }.map(|i| i.0.clone())
    }
}

/// Lets the application choose the client certificate for each CertificateRequest. See the header for the callback contract.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_set_cert_resolver(c: *mut FerroTlsClientConfig, cb: Option<ClientCertCb>, user: *mut c_void) -> c_int {
    guard(|| {
        let (Some(c), Some(cb)) = (c.as_mut(), cb) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| Ok(cfg.with_client_cert_resolver(Arc::new(CallbackResolver { cb, user }))))
    })
}

/// An ECHConfigList (binary, RFC 9849) for Encrypted Client Hello.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_set_ech_config_list(c: *mut FerroTlsClientConfig, list: *const u8, len: usize) -> c_int {
    guard(|| {
        let (Some(c), Some(l)) = (c.as_mut(), bytes(list, len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| cfg.with_ech(l))
    })
}

/// Makes the client send a GREASE Encrypted Client Hello extension (it does not actually hide the server name; it only makes ECH usage look the same on the wire).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_enable_ech_grease(c: *mut FerroTlsClientConfig) -> c_int {
    guard(|| match c.as_mut() {
        Some(c) => c.edit(|cfg| Ok(cfg.with_ech_grease())),
        None => fail(ERR_ARGUMENT, "null config"),
    })
}

/// Releases a client configuration; NULL is accepted. Sessions created from it keep it alive, so the order of freeing does not matter.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_free(c: *mut FerroTlsClientConfig) {
    if !c.is_null() {
        drop(Box::from_raw(c));
    }
}

// ------------------------------------------------------------------------------------------------ server configuration

/// Opaque server configuration (`ferrotls_server_config_t`). It can be changed until the first session is created from it, then it is frozen (setters return `ERR_STATE`).
pub struct FerroTlsServerConfig(Cfg<ServerConfig>);

impl FerroTlsServerConfig {
    fn edit(&mut self, f: impl FnOnce(ServerConfig) -> Result<ServerConfig, Error>) -> c_int {
        match &mut self.0 {
            Cfg::Frozen(_) => fail(ERR_STATE, "the configuration is already in use by a session"),
            Cfg::Building(slot) => match slot.take() {
                None => fail(ERR_STATE, "the configuration is unusable after an earlier error"),
                Some(c) => match f(c) {
                    Ok(c) => {
                        *slot = Some(c);
                        OK
                    }
                    Err(e) => status_of(&e),
                },
            },
        }
    }
    fn freeze(&mut self) -> Option<Arc<ServerConfig>> {
        match &mut self.0 {
            Cfg::Frozen(a) => Some(a.clone()),
            Cfg::Building(slot) => {
                let a = Arc::new(slot.take()?);
                self.0 = Cfg::Frozen(a.clone());
                Some(a)
            }
        }
    }
}

/// A server with NO certificate, for pre-shared keys only (DTLS 1.3; add keys with `ferrotls_server_config_add_external_psk*`). A client that does not
/// prove a PSK this server knows is refused, and TLS / DTLS 1.2 clients are always refused.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_new_psk_only(out: *mut *mut FerroTlsServerConfig) -> c_int {
    guard(|| put(out, FerroTlsServerConfig(Cfg::Building(Some(ServerConfig::psk_only())))))
}

/// A client with no trust roots, for a server reached by a pre-shared key only (`ferrotls_client_config_set_external_psk*`): a server that does not
/// take the key cannot be verified and is refused.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_new_psk_only(out: *mut *mut FerroTlsClientConfig) -> c_int {
    guard(|| put(out, FerroTlsClientConfig(Cfg::Building(Some(ClientConfig::psk_only())))))
}

/// A server with one identity: certificate chain and private key, both PEM.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_new(cert_pem: *const u8, cert_len: usize, key_pem: *const u8, key_len: usize, out: *mut *mut FerroTlsServerConfig) -> c_int {
    guard(|| {
        let (Some(cp), Some(kp)) = (bytes(cert_pem, cert_len), bytes(key_pem, key_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let (Ok(cp), Ok(kp)) = (std::str::from_utf8(cp), std::str::from_utf8(kp)) else { return fail(ERR_ARGUMENT, "PEM is not UTF-8") };
        let built = (|| {
            let chain = pem_load::certs(cp)?;
            let key = pem_load::private_key(kp)?.ok_or_else(|| Error::General("no private key in the PEM text".into()))?;
            ServerConfig::new(chain, key)
        })();
        match built {
            Ok(c) => put(out, FerroTlsServerConfig(Cfg::Building(Some(c)))),
            Err(e) => status_of(&e),
        }
    })
}

/// Sets the ALPN protocols the server accepts, most preferred first: `n` protocols given as pointer array `protos` and length array `lens`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_set_alpn(c: *mut FerroTlsServerConfig, protos: *const *const u8, lens: *const usize, n: usize) -> c_int {
    guard(|| {
        let (Some(c), Some(list)) = (c.as_mut(), protocol_list(protos, lens, n)) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| cfg.with_alpn(&list))
    })
}

/// Restricts the server to TLS 1.3 (TLS 1.2 is not accepted).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_set_tls13_only(c: *mut FerroTlsServerConfig) -> c_int {
    guard(|| match c.as_mut() {
        Some(c) => c.edit(|cfg| Ok(cfg.tls13_only())),
        None => fail(ERR_ARGUMENT, "null config"),
    })
}

/// Stateless resumption tickets; `lifetime_secs` 0 means the default (one hour).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_enable_session_tickets(c: *mut FerroTlsServerConfig, lifetime_secs: u32) -> c_int {
    guard(|| match c.as_mut() {
        Some(c) => c.edit(|cfg| cfg.with_session_tickets((lifetime_secs != 0).then_some(lifetime_secs))),
        None => fail(ERR_ARGUMENT, "null config"),
    })
}

/// A bounded in-memory session cache: tickets are short random ids, the state stays on the server (this process only).
/// `single_use` makes TLS 1.3 tickets redeemable once. `capacity` is 1..=10,000,000; `lifetime_secs` 0 means the default.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_enable_session_cache(c: *mut FerroTlsServerConfig, capacity: usize, single_use: c_int, lifetime_secs: u32) -> c_int {
    guard(|| match c.as_mut() {
        Some(c) => c.edit(|cfg| cfg.with_session_cache(capacity, single_use != 0, (lifetime_secs != 0).then_some(lifetime_secs))),
        None => fail(ERR_ARGUMENT, "null config"),
    })
}

/// 0-RTT early data of up to `max_size` bytes (needs session tickets). Early data can be replayed: read the security notes in
/// docs/api.md before enabling it.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_enable_early_data(c: *mut FerroTlsServerConfig, max_size: u32) -> c_int {
    guard(|| match c.as_mut() {
        Some(c) => c.edit(|cfg| cfg.with_early_data(max_size)),
        None => fail(ERR_ARGUMENT, "null config"),
    })
}

/// Attaches a delegated credential (RFC 9345) to the server's certificate: `cred` is the wire form and `key_pem` the PKCS#8 PEM of the delegated key,
/// both from `ferrotls_delegated_credential_issue`. A TLS 1.3 client that offered the extension is served with the delegated key signing
/// CertificateVerify; others are unaffected. Fails when the credential does not belong to the certificate or the key, or has expired. Renewal is the
/// application's job: build a new configuration with a fresh credential before it expires (at most 7 days).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_set_delegated_credential(c: *mut FerroTlsServerConfig, cred: *const u8, cred_len: usize, key_pem: *const u8, key_len: usize) -> c_int {
    guard(|| {
        let (Some(c), Some(w), Some(k)) = (c.as_mut(), bytes(cred, cred_len), bytes(key_pem, key_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let Ok(k) = std::str::from_utf8(k) else { return fail(ERR_ARGUMENT, "the key is not UTF-8 PEM") };
        c.edit(|cfg| cfg.with_delegated_credential(w, k))
    })
}

/// Creates a delegated credential (RFC 9345) for the certificate `cert_pem` (it must carry the DelegationUsage extension) signed with `cert_key_pem`:
/// a fresh ECDSA P-256 key valid `valid_secs` seconds counted from the certificate's notBefore, at most 7 days from now. Writes the credential's wire
/// form to `cred` and the delegated key (PKCS#8 PEM) to `key_pem`; `cred_needed` / `key_needed` receive the sizes, `ERR_BUFFER_TOO_SMALL` is returned
/// when either buffer is too small (nothing is written then, call again). The private key is secret: wipe the buffer after use.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_delegated_credential_issue(
    cert_pem: *const u8,
    cert_len: usize,
    cert_key_pem: *const u8,
    cert_key_len: usize,
    valid_secs: u32,
    cred: *mut u8,
    cred_cap: usize,
    cred_needed: *mut usize,
    key_pem: *mut u8,
    key_cap: usize,
    key_needed: *mut usize,
) -> c_int {
    guard(|| {
        let (Some(cp), Some(kp)) = (bytes(cert_pem, cert_len), bytes(cert_key_pem, cert_key_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let (Ok(cp), Ok(kp)) = (std::str::from_utf8(cp), std::str::from_utf8(kp)) else { return fail(ERR_ARGUMENT, "PEM is not UTF-8") };
        let (wire, dkey) = match crate::api::identity::delegated_credential(cp, kp, valid_secs) {
            Ok(x) => x,
            Err(e) => return status_of(&e),
        };
        let too_small = wire.len() > cred_cap || dkey.len() > key_cap || cred.is_null() || key_pem.is_null();
        // a new credential is signed on every call and the ECDSA signature length varies: sizes reported for a retry are upper bounds
        let slack = if too_small { 16 } else { 0 };
        if !cred_needed.is_null() {
            *cred_needed = wire.len() + slack;
        }
        if !key_needed.is_null() {
            *key_needed = dkey.len() + slack;
        }
        if too_small {
            return fail(ERR_BUFFER_TOO_SMALL, "output buffer too small");
        }
        std::ptr::copy_nonoverlapping(wire.as_ptr(), cred, wire.len());
        std::ptr::copy_nonoverlapping(dkey.as_ptr(), key_pem, dkey.len());
        OK
    })
}

/// A server certificate chain and private key, loaded and checked once (the key must match the leaf). The library keeps its own
/// reference when one is returned from a `ferrotls_server_cert_cb`, so the application may keep or free its handle as it likes.
pub struct FerroTlsServerIdentity(Arc<api::CertifiedKey>);

/// Parses a server certificate chain and its private key (PEM text, pointer plus length) into `*out`; free with `ferrotls_server_identity_free`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_identity_from_pem(cert_pem: *const u8, cert_len: usize, key_pem: *const u8, key_len: usize, out: *mut *mut FerroTlsServerIdentity) -> c_int {
    guard(|| {
        let (Some(cp), Some(kp)) = (bytes(cert_pem, cert_len), bytes(key_pem, key_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let (Ok(cp), Ok(kp)) = (std::str::from_utf8(cp), std::str::from_utf8(kp)) else { return fail(ERR_ARGUMENT, "PEM is not UTF-8") };
        let built = pem_load::certs(cp).and_then(|chain| {
            let key = pem_load::private_key(kp)?.ok_or_else(|| Error::General("no private key in the PEM text".into()))?;
            api::CertifiedKey::new(chain, key)
        });
        match built {
            Ok(k) => put(out, FerroTlsServerIdentity(Arc::new(k))),
            Err(e) => status_of(&e),
        }
    })
}

/// Releases a server identity; NULL is accepted.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_identity_free(i: *mut FerroTlsServerIdentity) {
    if !i.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(i))));
    }
}

type ServerCertCb = unsafe extern "C" fn(*mut c_void, *const c_char, *const *const u8, *const usize, usize) -> *const FerroTlsServerIdentity;

struct ServerCallbackResolver {
    cb: ServerCertCb,
    user: *mut c_void,
}
// The caller promises (see the header) that the callback and its user pointer may be used from any thread.
unsafe impl Send for ServerCallbackResolver {}
unsafe impl Sync for ServerCallbackResolver {}

impl api::ResolvesServerCert for ServerCallbackResolver {
    fn resolve(&self, hello: &api::ClientHelloInfo<'_>) -> Option<Arc<api::CertifiedKey>> {
        // a host name cannot contain NUL; anything that does is treated as "no name"
        let name = hello.server_name.and_then(|n| std::ffi::CString::new(n).ok());
        let ptrs: Vec<*const u8> = hello.alpn.iter().map(|a| a.as_ptr()).collect();
        let lens: Vec<usize> = hello.alpn.iter().map(|a| a.len()).collect();
        let np = name.as_ref().map_or(std::ptr::null(), |n| n.as_ptr());
        // SAFETY: the buffers outlive the call; the callback is the caller's own code under the contract in the header.
        let id = unsafe { (self.cb)(self.user, np, ptrs.as_ptr(), lens.as_ptr(), ptrs.len()) };
        unsafe { id.as_ref() }.map(|i| i.0.clone())
    }
}

/// Lets the application choose the server certificate per connection from the ClientHello. See the header for the callback contract.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_set_cert_resolver(c: *mut FerroTlsServerConfig, cb: Option<ServerCertCb>, user: *mut c_void) -> c_int {
    guard(|| {
        let (Some(c), Some(cb)) = (c.as_mut(), cb) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| Ok(cfg.with_cert_resolver(Arc::new(ServerCallbackResolver { cb, user }))))
    })
}

/// The server name (SNI) the client asked for, on a server session; `*needed` is 0 when it sent none or an IP literal.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_server_name(s: *const FerroTlsSession, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| match s.as_ref() {
        Some(FerroTlsSession { kind: Kind::Server(srv), .. }) => copy_out(srv.server_name().unwrap_or("").as_bytes(), buf, cap, needed),
        Some(_) => fail(ERR_STATE, "not a server session"),
        None => fail(ERR_ARGUMENT, "null session"),
    })
}

/// A local certificate authority (P-256) that signs TLS server certificates. Holds the private key.
pub struct FerroTlsCa(ferrocrypto::encoding::x509_build::CertificateAuthority);

fn constraints(list: *const *const c_char, n: usize) -> Option<Vec<ferrocrypto::encoding::x509_build::Constraint>> {
    use ferrocrypto::encoding::x509_build::Constraint;
    let mut out = vec![];
    for i in 0..n {
        // SAFETY: the caller passes n valid NUL-terminated strings.
        let t = unsafe { text(*list.add(i)) }?;
        match t.split_once('/') {
            Some((ip, prefix)) => out.push(Constraint::IpRange(ip.parse().ok()?, prefix.parse().ok()?)),
            None => out.push(Constraint::Dns(t.to_string())),
        }
    }
    Some(out)
}

/// Creates an authority with a fresh key: `common_name`, valid `days` days (at most 7300) from five minutes ago; `CA:TRUE pathlen:0`, keyCertSign and cRLSign.
/// `permitted` is a list of `n_permitted` strings that limit the names it may vouch for (critical nameConstraints): a DNS name (`example.com` covers the name and
/// everything below it) or an address range `a.b.c.d/len` / `x::y/len`. `n_permitted` 0 means no limit.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_ca_create(common_name: *const c_char, days: u32, permitted: *const *const c_char, n_permitted: usize, out: *mut *mut FerroTlsCa) -> c_int {
    use ferrocrypto::encoding::x509_build::{CaParams, CertificateAuthority};
    guard(|| {
        let Some(cn) = text(common_name) else { return fail(ERR_ARGUMENT, "bad argument") };
        if days == 0 || days > 7300 || (n_permitted > 0 && permitted.is_null()) {
            return fail(ERR_ARGUMENT, "bad argument");
        }
        let Some(cs) = constraints(permitted, n_permitted) else { return fail(ERR_ARGUMENT, "bad name constraint") };
        let mut p = CaParams::new(cn, days);
        p.permitted = cs;
        match CertificateAuthority::create(p) {
            Ok(ca) => put(out, FerroTlsCa(ca)),
            Err(e) => fail(ERR_ARGUMENT, &e.to_string()),
        }
    })
}

/// Loads an authority made earlier from its certificate and PKCS#8 key (PEM). Refuses a certificate that is not a CA or does not belong to the key.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_ca_from_pem(cert_pem: *const u8, cert_len: usize, key_pem: *const u8, key_len: usize, out: *mut *mut FerroTlsCa) -> c_int {
    guard(|| {
        let (Some(cp), Some(kp)) = (bytes(cert_pem, cert_len), bytes(key_pem, key_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let (Ok(cp), Ok(kp)) = (std::str::from_utf8(cp), std::str::from_utf8(kp)) else { return fail(ERR_ARGUMENT, "PEM is not UTF-8") };
        match ferrocrypto::encoding::x509_build::CertificateAuthority::from_pem(cp, kp) {
            Ok(ca) => put(out, FerroTlsCa(ca)),
            Err(e) => fail(ERR_ARGUMENT, &e.to_string()),
        }
    })
}

/// The authority's certificate (PEM): what clients put in their trust store.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_ca_cert_pem(ca: *const FerroTlsCa, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| match ca.as_ref() {
        Some(c) => copy_out(c.0.cert_pem().as_bytes(), buf, cap, needed),
        None => fail(ERR_ARGUMENT, "null authority"),
    })
}

/// The authority's private key (PKCS#8 PEM). Secret: store it safely and wipe the buffer after use.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_ca_key_pem(ca: *const FerroTlsCa, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| match ca.as_ref() {
        Some(c) => match c.0.key_pkcs8_pem() {
            Ok(k) => copy_out(k.expose(), buf, cap, needed),
            Err(e) => fail(ERR_OTHER, &e.to_string()),
        },
        None => fail(ERR_ARGUMENT, "null authority"),
    })
}

/// Issues a server certificate for `n_names` names (DNS names, `*.wildcard`, or IP literals), valid `days` days from five minutes ago (it must end inside the
/// authority's own validity). Writes the certificate (PEM) and its fresh private key (PKCS#8 PEM) to the buffers; both or neither
/// (`ERR_BUFFER_TOO_SMALL`: `*_needed` is then an upper bound, 16 bytes more than this attempt needed, because each call makes a new key and certificate and the signature length varies by a byte or two; call again with that size).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_ca_issue_leaf(
    ca: *const FerroTlsCa,
    names: *const *const c_char,
    n_names: usize,
    days: u32,
    cert: *mut u8,
    cert_cap: usize,
    cert_needed: *mut usize,
    key: *mut u8,
    key_cap: usize,
    key_needed: *mut usize,
) -> c_int {
    use ferrocrypto::encoding::x509_build::LeafParams;
    guard(|| {
        let Some(ca) = ca.as_ref() else { return fail(ERR_ARGUMENT, "null authority") };
        if names.is_null() || n_names == 0 || days == 0 || days > 7300 {
            return fail(ERR_ARGUMENT, "bad argument");
        }
        let mut list = vec![];
        for i in 0..n_names {
            let Some(n) = text(*names.add(i)) else { return fail(ERR_ARGUMENT, "bad name") };
            list.push(n);
        }
        let params = match LeafParams::for_names(&list, days) {
            Ok(p) => p,
            Err(e) => return fail(ERR_ARGUMENT, &e.to_string()),
        };
        let leaf = match ca.0.issue_leaf(&params) {
            Ok(l) => l,
            Err(e) => return fail(ERR_ARGUMENT, &e.to_string()),
        };
        let cert_pem = leaf.cert_pem();
        let Ok(key_pem) = leaf.key_pkcs8_pem() else { return fail(ERR_OTHER, "key export failed") };
        let too_small = cert_pem.len() > cert_cap || key_pem.expose().len() > key_cap || cert.is_null() || key.is_null();
        // Each call signs a new certificate and the ECDSA signature's DER length varies by a byte or two, so a size reported for a retry is an
        // upper bound (16 bytes of slack); on success the exact length is reported.
        let slack = if too_small { 16 } else { 0 };
        if !cert_needed.is_null() {
            *cert_needed = cert_pem.len() + slack;
        }
        if !key_needed.is_null() {
            *key_needed = key_pem.expose().len() + slack;
        }
        if too_small {
            return fail(ERR_BUFFER_TOO_SMALL, "output buffer too small");
        }
        std::ptr::copy_nonoverlapping(cert_pem.as_ptr(), cert, cert_pem.len());
        std::ptr::copy_nonoverlapping(key_pem.expose().as_ptr(), key, key_pem.expose().len());
        OK
    })
}

/// Releases an authority (and wipes its key); NULL is accepted.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_ca_free(ca: *mut FerroTlsCa) {
    if !ca.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(ca))));
    }
}

/// Accepts an external pre-shared key for DTLS 1.3 (server side), once per identity: a client that proves it needs no certificate. Arguments as
/// `ferrotls_client_config_set_external_psk`. The suite the server picks must have the PSK's hash (for SHA-384 list TLS_AES_256_GCM_SHA384 first).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_add_external_psk(c: *mut FerroTlsServerConfig, identity: *const u8, identity_len: usize, secret: *const u8, secret_len: usize, sha384: c_int) -> c_int {
    guard(|| {
        let (Some(c), Some(i), Some(s)) = (c.as_mut(), bytes(identity, identity_len), bytes(secret, secret_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| cfg.with_external_psk(i, s, if sha384 != 0 { PskHash::Sha384 } else { PskHash::Sha256 }))
    })
}

/// As `ferrotls_server_config_add_external_psk` with a mode: 0 psk_dhe_ke only; 1 or 2 also accept psk_ke (no forward secrecy) from a client that
/// offers nothing better (a client that offers psk_dhe_ke gets psk_dhe_ke).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_add_external_psk_ke(c: *mut FerroTlsServerConfig, identity: *const u8, identity_len: usize, secret: *const u8, secret_len: usize, sha384: c_int, mode: c_int) -> c_int {
    guard(|| {
        let (Some(c), Some(i), Some(s), Some(m)) = (c.as_mut(), bytes(identity, identity_len), bytes(secret, secret_len), ke_mode(mode)) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| cfg.with_external_psk_ke(i, s, if sha384 != 0 { PskHash::Sha384 } else { PskHash::Sha256 }, m))
    })
}

/// Mutual TLS: clients must present a certificate that chains to `roots`. `optional` 0: required; 1 (any other non-zero except 2): a client may connect
/// without one; 2: TLS 1.3 / DTLS 1.3 post-handshake authentication, nothing is asked in the handshake and the application asks later with
/// `ferrotls_session_request_client_auth` (TLS over TCP) or `ferrotls_dtls_request_client_auth`; a client that cannot do it (TLS 1.2, no
/// post_handshake_auth extension) is asked in the handshake as with 1.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_set_client_auth(c: *mut FerroTlsServerConfig, roots: *const FerroTlsRoots, optional: c_int) -> c_int {
    guard(|| {
        let (Some(c), Some(r)) = (c.as_mut(), roots.as_ref()) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| cfg.with_client_auth(&r.0, match optional { 0 => ClientAuth::Required, 2 => ClientAuth::PostHandshake, _ => ClientAuth::Optional }))
    })
}

/// Single-use TLS 1.3 sealed tickets (`ferrotls_server_config_enable_session_tickets` first): a ticket redeemed once is refused the second time (that
/// handshake becomes a full one, not an error), also across resumptions that reach this process. The store is in memory, per process, bounded to
/// `capacity` (1..=10,000,000) entries and fails closed when full; several servers need a shared store, which the C ABI does not offer. TLS 1.2 tickets
/// stay reusable.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_enable_ticket_replay_protection(c: *mut FerroTlsServerConfig, capacity: usize) -> c_int {
    guard(|| match c.as_mut() {
        Some(c) => {
            if capacity == 0 || capacity > 10_000_000 {
                return fail(ERR_CONFIG, "capacity must be 1..=10000000");
            }
            c.edit(|cfg| cfg.with_ticket_replay_store(std::sync::Arc::new(MemoryTicketReplayStore::new(capacity))))
        }
        None => fail(ERR_ARGUMENT, "null config"),
    })
}

/// TLS 1.3 HelloRetryRequest cookies (RFC 8446 section 4.2.2). `secret` (at least 16 bytes) keys the MAC; `lifetime_secs` (at least 1) is how long a
/// cookie is accepted; `always` non-zero sends a cookie-only HelloRetryRequest even to a client whose key share is usable. A wrong, altered or
/// expired cookie ends the handshake. Not bound to the client's address; not used together with Encrypted Client Hello.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_enable_retry_cookies(c: *mut FerroTlsServerConfig, secret: *const u8, secret_len: usize, lifetime_secs: u32, always: c_int) -> c_int {
    guard(|| {
        let (Some(c), Some(s)) = (c.as_mut(), bytes(secret, secret_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        c.edit(|cfg| cfg.with_hello_retry_cookies(s, lifetime_secs, always != 0))
    })
}

/// Stateless front-end for the cookies above. `data` is the first bytes a client sent on a connection (one TLS record). Returns 1 and writes a
/// HelloRetryRequest record (plus a ChangeCipherSpec record when needed) to `out`/`*out_len`: send them, forget `data` and keep no state; the
/// client's next flight is given to a new server session of the same configuration. Returns 0 (nothing written): give `data` to a session as usual.
/// `ERR_BUFFER_TOO_SMALL` with `*out_len` = the size needed (about 200 bytes plus the cookie; 512 always suffices). This freezes the configuration.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_stateless_hello_retry(c: *mut FerroTlsServerConfig, data: *const u8, len: usize, out: *mut u8, cap: usize, out_len: *mut usize) -> c_int {
    guard(|| {
        let (Some(c), Some(d)) = (c.as_mut(), bytes(data, len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        if out_len.is_null() || (out.is_null() && cap > 0) {
            return fail(ERR_ARGUMENT, "bad argument");
        }
        let Some(cfg) = c.freeze() else { return fail(ERR_STATE, "the configuration is unusable after an earlier error") };
        match cfg.stateless_hello_retry(d) {
            StatelessRetry::Proceed => {
                *out_len = 0;
                0
            }
            StatelessRetry::Retry(b) => {
                *out_len = b.len();
                if b.len() > cap {
                    return fail(ERR_BUFFER_TOO_SMALL, "output buffer too small");
                }
                std::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len());
                1
            }
        }
    })
}

/// Releases a server configuration; NULL is accepted. Sessions created from it keep it alive, so the order of freeing does not matter.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_config_free(c: *mut FerroTlsServerConfig) {
    if !c.is_null() {
        drop(Box::from_raw(c));
    }
}

// ------------------------------------------------------------------------------------------------ sessions

enum Kind {
    Client(ClientSession),
    Server(ServerSession),
}

/// Opaque TLS-over-a-byte-stream session (`ferrotls_session_t`), client or server. Sans-IO: the caller feeds bytes in and takes bytes out. Not thread-safe.
pub struct FerroTlsSession {
    kind: Kind,
    /// The alert code of the peer, when the failure was `ERR_ALERT_RECEIVED`.
    peer_alert: Option<u8>,
    retry_configs: Option<Vec<u8>>,
    failed: bool,
}

impl FerroTlsSession {
    fn s(&mut self) -> &mut Session {
        match &mut self.kind {
            Kind::Client(c) => c,
            Kind::Server(s) => s,
        }
    }
    fn r(&self) -> &Session {
        match &self.kind {
            Kind::Client(c) => c,
            Kind::Server(s) => s,
        }
    }
    fn note(&mut self, e: &Error) -> c_int {
        self.failed = true;
        match e {
            Error::AlertReceived(a) => self.peer_alert = Some(a.0),
            Error::EchRejected { retry_configs, .. } => self.retry_configs = retry_configs.clone(),
            _ => {}
        }
        status_of(e)
    }
}

/// A client session for `server_name` (NUL-terminated DNS name or IP literal). The ClientHello is queued: take it with
/// `ferrotls_session_take_output`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_session_new(cfg: *mut FerroTlsClientConfig, server_name: *const c_char, out: *mut *mut FerroTlsSession) -> c_int {
    guard(|| {
        let (Some(cfg), Some(name)) = (cfg.as_mut(), text(server_name)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let Some(arc) = cfg.freeze() else { return fail(ERR_STATE, "the configuration is unusable after an earlier error") };
        let Ok(name) = PeerName::try_from(name.to_string()) else { return fail(ERR_ARGUMENT, "invalid server name") };
        match ClientSession::new(arc, name) {
            Ok(s) => put(out, FerroTlsSession { kind: Kind::Client(s), peer_alert: None, retry_configs: None, failed: false }),
            Err(e) => status_of(&e),
        }
    })
}

/// Creates a server session from `cfg` (freezing it) and stores it in `*out`. Free with `ferrotls_session_free`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_server_session_new(cfg: *mut FerroTlsServerConfig, out: *mut *mut FerroTlsSession) -> c_int {
    guard(|| {
        let Some(cfg) = cfg.as_mut() else { return fail(ERR_ARGUMENT, "null config") };
        let Some(arc) = cfg.freeze() else { return fail(ERR_STATE, "the configuration is unusable after an earlier error") };
        match ServerSession::new(arc) {
            Ok(s) => put(out, FerroTlsSession { kind: Kind::Server(s), peer_alert: None, retry_configs: None, failed: false }),
            Err(e) => status_of(&e),
        }
    })
}

/// Releases a session; NULL is accepted.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_free(s: *mut FerroTlsSession) {
    if !s.is_null() {
        drop(Box::from_raw(s));
    }
}

/// Hands bytes received from the network to the session. Call `ferrotls_session_advance` afterwards.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_feed(s: *mut FerroTlsSession, data: *const u8, len: usize) -> c_int {
    guard(|| {
        let (Some(s), Some(d)) = (s.as_mut(), bytes(data, len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        if s.failed {
            return fail(ERR_STATE, "the session has failed");
        }
        s.s().feed(d);
        OK
    })
}

/// The peer closed its sending side without (or after) close_notify; a truncation is reported by `advance` / `read`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_feed_eof(s: *mut FerroTlsSession) -> c_int {
    guard(|| match s.as_mut() {
        Some(s) => {
            s.s().feed_eof();
            OK
        }
        None => fail(ERR_ARGUMENT, "null session"),
    })
}

/// Processes what was fed: the handshake, decryption, alerts. After an error the session is finished; its alert (if any) is in
/// the output. Returns `OK` (also when more input is needed: see `ferrotls_session_wants_input`).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_advance(s: *mut FerroTlsSession) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        match s.s().advance() {
            Ok(_) => OK,
            Err(e) => s.note(&e),
        }
    })
}

/// Number of bytes waiting to be sent to the peer.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_output_len(s: *mut FerroTlsSession) -> usize {
    catch_unwind(AssertUnwindSafe(|| s.as_mut().map_or(0, |s| s.s().out_len()))).unwrap_or(0)
}

/// Moves up to `cap` bytes of pending output into `buf`; `*written` receives the count (0 when nothing is pending).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_take_output(s: *mut FerroTlsSession, buf: *mut u8, cap: usize, written: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        if buf.is_null() && cap > 0 {
            return fail(ERR_ARGUMENT, "null buffer");
        }
        let n = if cap == 0 { 0 } else { s.s().take_out_into(std::slice::from_raw_parts_mut(buf, cap)) };
        if !written.is_null() {
            *written = n;
        }
        OK
    })
}

/// Reads application data. `OK` with `*n` > 0; `WANT_INPUT` when none is available yet; `CLEAN_EOF` after the peer's
/// close_notify. A connection that ends without close_notify is `ERR_IO` (never a clean end).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_read(s: *mut FerroTlsSession, buf: *mut u8, cap: usize, n: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        if (buf.is_null() && cap > 0) || n.is_null() {
            return fail(ERR_ARGUMENT, "bad argument");
        }
        *n = 0;
        if cap == 0 {
            return OK;
        }
        let out = std::slice::from_raw_parts_mut(buf, cap);
        let res = s.s().reader().read(out);
        match res {
            Ok(0) => CLEAN_EOF,
            Ok(k) => {
                *n = k;
                OK
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => WANT_INPUT,
            Err(e) => {
                s.failed = true;
                fail(ERR_IO, &e.to_string())
            }
        }
    })
}

/// Queues application data for sending (buffered until the handshake finishes). Take the encrypted bytes with `take_output`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_write(s: *mut FerroTlsSession, data: *const u8, len: usize) -> c_int {
    guard(|| {
        use std::io::Write;
        let (Some(s), Some(d)) = (s.as_mut(), bytes(data, len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        if s.failed {
            return fail(ERR_STATE, "the session has failed");
        }
        match s.s().writer().write_all(d) {
            Ok(()) => OK,
            Err(e) => {
                s.failed = true;
                fail(ERR_IO, &e.to_string())
            }
        }
    })
}

/// Queues close_notify.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_close(s: *mut FerroTlsSession) -> c_int {
    guard(|| match s.as_mut() {
        Some(s) => {
            s.s().close();
            OK
        }
        None => fail(ERR_ARGUMENT, "null session"),
    })
}

/// TLS 1.3 KeyUpdate: rotates our sending keys and asks the peer to rotate its own.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_rotate_keys(s: *mut FerroTlsSession) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        match s.s().rotate_keys() {
            Ok(()) => OK,
            Err(e) => s.note(&e),
        }
    })
}

/// TLS 1.3 server over TCP: ask the client for a certificate after the handshake (RFC 8446 section 4.6.2). The server configuration needs
/// `ferrotls_server_config_set_client_auth` with `optional` = 2. The request is output: send it (`ferrotls_session_take_output`), keep feeding, and the
/// client's answer is handled by `ferrotls_session_advance`; the outcome is `ferrotls_session_post_auth_state`, the certificate
/// `ferrotls_session_peer_certificate*`. `ERR_PEER_INCOMPATIBLE`: the client did not offer post_handshake_auth (or this is TLS 1.2); `ERR_STATE`
/// before the handshake ends; `ERR_ARGUMENT` on a client. A bad certificate or signature ends the session with an alert. Not for QUIC.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_request_client_auth(s: *mut FerroTlsSession) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        if matches!(s.kind, Kind::Client(_)) {
            return fail(ERR_ARGUMENT, "only a server can ask for a client certificate");
        }
        if s.r().is_handshaking() {
            return fail(ERR_STATE, "the handshake is not finished");
        }
        let r = match &mut s.kind {
            Kind::Server(x) => x.request_client_auth(),
            Kind::Client(_) => return fail(ERR_ARGUMENT, "only a server can ask for a client certificate"),
        };
        match r {
            Ok(()) => OK,
            Err(e) => {
                let _ = s.note(&e);
                // the engine's refusals are plain configuration/peer facts, not transport failures
                // (matches the engine's "... was not negotiated ..." text; any other refusal, such as a request still open, is ERR_STATE)
                fail(if e.to_string().contains("not negotiated") { ERR_PEER_INCOMPATIBLE } else { ERR_STATE }, "cannot ask for a client certificate now")
            }
        }
    })
}

/// Server: 0 not asked, 1 asked and awaiting the answer, 2 the client proved a certificate, 3 the client answered without one; -1 on a client or a
/// null session.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_post_auth_state(s: *const FerroTlsSession) -> c_int {
    catch_unwind(AssertUnwindSafe(|| match s.as_ref().map(|s| &s.kind) {
        Some(Kind::Server(x)) => x.post_auth_state() as c_int,
        _ => -1,
    }))
    .unwrap_or(-1)
}

/// 1 while the handshake is not finished, else 0 (also 0 for NULL).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_is_handshaking(s: *const FerroTlsSession) -> c_int {
    s.as_ref().map_or(0, |s| c_int::from(s.r().is_handshaking()))
}

/// 1 when the session needs more bytes from the network before it can make progress, else 0 (also 0 for NULL).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_wants_input(s: *const FerroTlsSession) -> c_int {
    s.as_ref().map_or(0, |s| c_int::from(s.r().wants_input()))
}

/// The alert code the peer sent (valid after `ERR_ALERT_RECEIVED`), else -1.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_peer_alert(s: *const FerroTlsSession) -> c_int {
    s.as_ref().and_then(|s| s.peer_alert).map_or(-1, c_int::from)
}

/// After `ERR_ECH_REJECTED`: the server's retry_configs (an ECHConfigList; empty when it sent none).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_ech_retry_configs(s: *const FerroTlsSession, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| match s.as_ref() {
        Some(s) => copy_out(s.retry_configs.as_deref().unwrap_or(&[]), buf, cap, needed),
        None => fail(ERR_ARGUMENT, "null session"),
    })
}

/// The negotiated ALPN protocol (empty when none).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_alpn(s: *const FerroTlsSession, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| match s.as_ref() {
        Some(s) => copy_out(s.r().alpn_protocol().unwrap_or(&[]), buf, cap, needed),
        None => fail(ERR_ARGUMENT, "null session"),
    })
}

/// "TLS 1.3" or "TLS 1.2" (NUL-terminated, static), NULL before the handshake finished.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_protocol(s: *const FerroTlsSession) -> *const c_char {
    match s.as_ref().and_then(|s| s.r().protocol()) {
        Some("TLS 1.3") => c"TLS 1.3".as_ptr(),
        Some("TLS 1.2") => c"TLS 1.2".as_ptr(),
        _ => std::ptr::null(),
    }
}

/// Number of certificates the peer sent (0 when none), leaf first.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_peer_certificate_count(s: *const FerroTlsSession) -> usize {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().and_then(|s| s.r().peer_certificates()).map_or(0, |c| c.len()))).unwrap_or(0)
}

/// The DER of the peer certificate number `index`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_peer_certificate(s: *const FerroTlsSession, index: usize, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_ref() else { return fail(ERR_ARGUMENT, "null session") };
        match s.r().peer_certificates().and_then(|c| c.into_iter().nth(index)) {
            Some(c) => copy_out(c.as_ref(), buf, cap, needed),
            None => fail(ERR_ARGUMENT, "no such certificate"),
        }
    })
}

/// 1 when the connection resumed a previous session, else 0.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_resumed(s: *const FerroTlsSession) -> c_int {
    s.as_ref().and_then(|s| s.r().resumed()).map_or(0, c_int::from)
}

/// 1 when the server's CertificateVerify was signed by a delegated credential (RFC 9345) in this handshake, else 0 (also before the handshake ends).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_delegated_credential(s: *const FerroTlsSession) -> c_int {
    s.as_ref().map_or(0, |s| c_int::from(s.r().delegated_credential()))
}

/// 1 when Encrypted Client Hello was accepted, else 0.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_ech_accepted(s: *const FerroTlsSession) -> c_int {
    s.as_ref().and_then(|s| s.r().ech_accepted()).map_or(0, c_int::from)
}

/// Exported keying material (RFC 8446 section 7.5). `context` may be NULL (no context).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_session_export_keying_material(s: *const FerroTlsSession, label: *const u8, label_len: usize, context: *const u8, context_len: usize, out: *mut u8, out_len: usize) -> c_int {
    guard(|| {
        let (Some(s), Some(l)) = (s.as_ref(), bytes(label, label_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let ctx = if context.is_null() { None } else { bytes(context, context_len) };
        if out.is_null() && out_len > 0 {
            return fail(ERR_ARGUMENT, "null output");
        }
        let o = if out_len == 0 { &mut [][..] } else { std::slice::from_raw_parts_mut(out, out_len) };
        match s.r().export_keying_material(l, ctx, o) {
            Ok(()) => OK,
            Err(e) => fail(ERR_STATE, &format!("cannot export keying material: {e:?}")),
        }
    })
}

// ------------------------------------------------------------------------------------------------ QUIC TLS hook (docs/quic-integration.md)

/// Opaque QUIC TLS hook (`ferrotls_quic_t`): the TLS 1.3 handshake of a QUIC connection, driven by CRYPTO frame data per encryption level. QUIC packets and transport are the caller's job. Not thread-safe.
pub struct FerroTlsQuic {
    tls: QuicTls,
    /// Handshake data taken from the hook, handed out one chunk at a time.
    out: std::collections::VecDeque<(Level, Vec<u8>)>,
    failed: bool,
}

/// Encryption levels (`ferrotls_quic_event_t.level`, `ferrotls_quic_*_data`).
pub const QUIC_LEVEL_INITIAL: c_int = 0;
/// 0-RTT (early data) level.
pub const QUIC_LEVEL_ZERO_RTT: c_int = 1;
/// Handshake packet protection level.
pub const QUIC_LEVEL_HANDSHAKE: c_int = 2;
/// 1-RTT (application data) level.
pub const QUIC_LEVEL_ONE_RTT: c_int = 3;

/// Event kind: a traffic secret for packet protection is available (`level`, `direction`, `suite` and `secret` of the event are set).
pub const QUIC_EVENT_SECRET: c_int = 1;
/// Event kind: the handshake is complete.
pub const QUIC_EVENT_HANDSHAKE_COMPLETE: c_int = 2;
/// Event kind: the server did not accept the 0-RTT data; it has to be sent again at the 1-RTT level.
pub const QUIC_EVENT_EARLY_DATA_REJECTED: c_int = 3;

/// Secret direction: for protecting what this side receives.
pub const QUIC_DIRECTION_READ: c_int = 0;
/// Secret direction: for protecting what this side sends.
pub const QUIC_DIRECTION_WRITE: c_int = 1;

/// QUIC version 1 (RFC 9000/9001 key derivation labels).
pub const QUIC_VERSION_1: c_int = 1;
/// QUIC version 2 (RFC 9369 key derivation labels).
pub const QUIC_VERSION_2: c_int = 2;

fn level_code(l: Level) -> c_int {
    match l {
        Level::Initial => QUIC_LEVEL_INITIAL,
        Level::ZeroRtt => QUIC_LEVEL_ZERO_RTT,
        Level::Handshake => QUIC_LEVEL_HANDSHAKE,
        Level::OneRtt => QUIC_LEVEL_ONE_RTT,
    }
}

fn level_from(c: c_int) -> Option<Level> {
    match c {
        QUIC_LEVEL_INITIAL => Some(Level::Initial),
        QUIC_LEVEL_ZERO_RTT => Some(Level::ZeroRtt),
        QUIC_LEVEL_HANDSHAKE => Some(Level::Handshake),
        QUIC_LEVEL_ONE_RTT => Some(Level::OneRtt),
        _ => None,
    }
}

fn version_from(c: c_int) -> Option<Version> {
    match c {
        QUIC_VERSION_1 => Some(Version::V1),
        QUIC_VERSION_2 => Some(Version::V2),
        _ => None,
    }
}

fn suite_from(code: u16) -> Option<Suite> {
    [Suite::Aes128GcmSha256, Suite::Aes256GcmSha384, Suite::ChaCha20Poly1305Sha256].into_iter().find(|s| s.code() == code)
}

/// One event for the QUIC stack. For `QUIC_EVENT_SECRET` the secret is in `secret[..secret_len]`: wipe the struct with
/// `ferrotls_quic_event_wipe` when done.
#[repr(C)]
pub struct FerroTlsQuicEvent {
    /// One of `QUIC_EVENT_SECRET`, `QUIC_EVENT_HANDSHAKE_COMPLETE`, `QUIC_EVENT_EARLY_DATA_REJECTED`.
    pub kind: c_int,
    /// Encryption level (`QUIC_LEVEL_*`); meaningful for `QUIC_EVENT_SECRET`.
    pub level: c_int,
    /// `QUIC_DIRECTION_READ` or `QUIC_DIRECTION_WRITE`; meaningful for `QUIC_EVENT_SECRET`.
    pub direction: c_int,
    /// The TLS cipher suite code point (0x1301, 0x1302, 0x1303).
    pub suite: u32,
    /// Number of valid bytes in `secret` (32 or 48).
    pub secret_len: usize,
    /// The traffic secret; only the first `secret_len` bytes are valid. Wipe the event with `ferrotls_quic_event_wipe` when done.
    pub secret: [u8; 48],
}

/// A QUIC client. `cfg` must have ALPN protocols. `early_data` != 0 offers 0-RTT when a ticket allows it.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_client_new(cfg: *mut FerroTlsClientConfig, server_name: *const c_char, early_data: c_int, transport_params: *const u8, tp_len: usize, out: *mut *mut FerroTlsQuic) -> c_int {
    guard(|| {
        let (Some(cfg), Some(name), Some(tp)) = (cfg.as_mut(), text(server_name), bytes(transport_params, tp_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let Some(arc) = cfg.freeze() else { return fail(ERR_STATE, "the configuration is unusable after an earlier error") };
        let Ok(name) = PeerName::try_from(name.to_string()) else { return fail(ERR_ARGUMENT, "invalid server name") };
        match QuicTls::client(ClientParams { config: arc, server_name: name, early_data: early_data != 0 }, tp.to_vec()) {
            Ok(t) => put(out, FerroTlsQuic { tls: t, out: Default::default(), failed: false }),
            Err(e) => status_of(&e),
        }
    })
}

/// Creates a QUIC server hook from `cfg` (freezing it); `transport_params` (pointer plus length) are the encoded QUIC transport parameters to send. Stores the hook in `*out`; free with `ferrotls_quic_free`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_server_new(cfg: *mut FerroTlsServerConfig, transport_params: *const u8, tp_len: usize, out: *mut *mut FerroTlsQuic) -> c_int {
    guard(|| {
        let (Some(cfg), Some(tp)) = (cfg.as_mut(), bytes(transport_params, tp_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let Some(arc) = cfg.freeze() else { return fail(ERR_STATE, "the configuration is unusable after an earlier error") };
        match QuicTls::server(ServerParams { config: arc }, tp.to_vec()) {
            Ok(t) => put(out, FerroTlsQuic { tls: t, out: Default::default(), failed: false }),
            Err(e) => status_of(&e),
        }
    })
}

/// Releases a QUIC hook; NULL is accepted.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_free(q: *mut FerroTlsQuic) {
    if !q.is_null() {
        drop(Box::from_raw(q));
    }
}

/// CRYPTO frame data received at `level`, in order and without gaps.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_read_handshake(q: *mut FerroTlsQuic, level: c_int, data: *const u8, len: usize) -> c_int {
    guard(|| {
        let (Some(q), Some(d), Some(l)) = (q.as_mut(), bytes(data, len), level_from(level)) else { return fail(ERR_ARGUMENT, "bad argument") };
        match q.tls.read_handshake(l, d) {
            Ok(()) => OK,
            Err(e) => {
                q.failed = true;
                status_of(&e)
            }
        }
    })
}

/// Runs the handshake with what was provided (the first call on a client produces the ClientHello).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_advance(q: *mut FerroTlsQuic) -> c_int {
    guard(|| {
        let Some(q) = q.as_mut() else { return fail(ERR_ARGUMENT, "null handle") };
        let r = q.tls.advance();
        for item in q.tls.take_handshake_data() {
            q.out.push_back(item);
        }
        match r {
            Ok(()) => OK,
            Err(e) => {
                q.failed = true;
                status_of(&e)
            }
        }
    })
}

/// The next chunk of handshake data to send as CRYPTO frames: `OK` (chunk copied, `*level` and `*len` set), `NONE` (nothing
/// pending), or `ERR_BUFFER_TOO_SMALL` (nothing consumed, `*len` is the size needed).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_next_handshake_data(q: *mut FerroTlsQuic, level: *mut c_int, buf: *mut u8, cap: usize, len: *mut usize) -> c_int {
    guard(|| {
        let Some(q) = q.as_mut() else { return fail(ERR_ARGUMENT, "null handle") };
        for item in q.tls.take_handshake_data() {
            q.out.push_back(item);
        }
        let Some((l, d)) = q.out.front() else { return NONE };
        let r = copy_out(d, buf, cap, len);
        if r == OK {
            if !level.is_null() {
                *level = level_code(*l);
            }
            q.out.pop_front();
        }
        r
    })
}

/// The next event. `OK` (event written) or `NONE`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_poll_event(q: *mut FerroTlsQuic, ev: *mut FerroTlsQuicEvent) -> c_int {
    guard(|| {
        let (Some(q), Some(ev)) = (q.as_mut(), ev.as_mut()) else { return fail(ERR_ARGUMENT, "bad argument") };
        let Some(e) = q.tls.poll_event() else { return NONE };
        *ev = FerroTlsQuicEvent { kind: 0, level: 0, direction: 0, suite: 0, secret_len: 0, secret: [0; 48] };
        match e {
            Event::Secret { level, direction, suite, secret } => {
                let s = secret.as_slice();
                ev.kind = QUIC_EVENT_SECRET;
                ev.level = level_code(level);
                ev.direction = if direction == Direction::Read { QUIC_DIRECTION_READ } else { QUIC_DIRECTION_WRITE };
                ev.suite = u32::from(suite.code());
                ev.secret_len = s.len();
                ev.secret[..s.len()].copy_from_slice(s);
            }
            Event::HandshakeComplete => ev.kind = QUIC_EVENT_HANDSHAKE_COMPLETE,
            Event::EarlyDataRejected => ev.kind = QUIC_EVENT_EARLY_DATA_REJECTED,
        }
        OK
    })
}

/// Overwrites an event (its secret) with zeros in a way the compiler may not remove.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_event_wipe(ev: *mut FerroTlsQuicEvent) {
    if let Some(ev) = ev.as_mut() {
        for b in ev.secret.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
        ev.secret_len = 0;
    }
}

/// 1 once the handshake is complete, else 0 (also 0 for NULL).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_is_complete(q: *const FerroTlsQuic) -> c_int {
    q.as_ref().map_or(0, |q| c_int::from(q.tls.is_complete()))
}

/// The TLS alert that ended the handshake (the QUIC error code is 0x100 + alert), or -1.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_alert(q: *const FerroTlsQuic) -> c_int {
    q.as_ref().and_then(|q| q.tls.alert()).map_or(-1, |a| c_int::from(a.0))
}

/// The peer's transport parameters (raw bytes), once its hello has been processed.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_peer_transport_parameters(q: *const FerroTlsQuic, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| match q.as_ref() {
        Some(q) => match q.tls.peer_transport_parameters() {
            Some(tp) => copy_out(&tp, buf, cap, needed),
            None => fail(ERR_STATE, "the peer's transport parameters are not known yet"),
        },
        None => fail(ERR_ARGUMENT, "null handle"),
    })
}

/// Copies the negotiated ALPN protocol into `buf`/`cap`, its length into `*needed`; an empty result when none was negotiated. `ERR_BUFFER_TOO_SMALL` if `cap` is too small.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_alpn(q: *const FerroTlsQuic, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| match q.as_ref() {
        Some(q) => copy_out(q.tls.alpn_protocol().unwrap_or(&[]), buf, cap, needed),
        None => fail(ERR_ARGUMENT, "null handle"),
    })
}

/// 1 when 0-RTT data was accepted (valid once complete), else 0.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_early_data_accepted(q: *const FerroTlsQuic) -> c_int {
    q.as_ref().and_then(|q| q.tls.early_data_accepted()).map_or(0, c_int::from)
}

/// Packet protection material derived from a traffic secret (RFC 9001 section 5.1, RFC 9369 section 3.3.2).
#[repr(C)]
pub struct FerroTlsQuicPacketKeys {
    /// Number of valid bytes in `key` (the AEAD key length of the suite).
    pub key_len: usize,
    /// Packet protection AEAD key; only the first `key_len` bytes are valid.
    pub key: [u8; 32],
    /// Packet protection IV (12 bytes).
    pub iv: [u8; 12],
    /// Number of valid bytes in `hp`.
    pub hp_len: usize,
    /// Header protection key; only the first `hp_len` bytes are valid.
    pub hp: [u8; 32],
}

/// Derives the packet protection key, IV and header protection key from a traffic secret (`secret`, 32 or 48 bytes) for QUIC `version` (`QUIC_VERSION_*`) and TLS cipher suite code point `suite` (0x1301, 0x1302, 0x1303). Fills `*out`; returns `ERR_ARGUMENT` for an unknown version or suite or a wrong secret length.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_derive_packet_keys(version: c_int, suite: u32, secret: *const u8, secret_len: usize, out: *mut FerroTlsQuicPacketKeys) -> c_int {
    guard(|| {
        let (Some(v), Some(s), Some(sec), Some(out)) = (version_from(version), u16::try_from(suite).ok().and_then(suite_from), bytes(secret, secret_len), out.as_mut()) else {
            return fail(ERR_ARGUMENT, "bad argument");
        };
        let Some(ts) = TrafficSecret::from_slice(sec) else { return fail(ERR_ARGUMENT, "a traffic secret has 32 or 48 bytes") };
        let k = PacketKeys::derive_for(v, s, &ts);
        *out = FerroTlsQuicPacketKeys { key_len: k.key.len(), key: [0; 32], iv: k.iv, hp_len: k.hp.len(), hp: [0; 32] };
        out.key[..k.key.len()].copy_from_slice(&k.key);
        out.hp[..k.hp.len()].copy_from_slice(&k.hp);
        OK
    })
}

/// The next 1-RTT secret for a key update (`quic ku`); `out` has room for 48 bytes, `*out_len` receives 32 or 48.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_next_secret(version: c_int, suite: u32, secret: *const u8, secret_len: usize, out: *mut u8, out_len: *mut usize) -> c_int {
    guard(|| {
        let (Some(v), Some(s), Some(sec)) = (version_from(version), u16::try_from(suite).ok().and_then(suite_from), bytes(secret, secret_len)) else {
            return fail(ERR_ARGUMENT, "bad argument");
        };
        let Some(ts) = TrafficSecret::from_slice(sec) else { return fail(ERR_ARGUMENT, "a traffic secret has 32 or 48 bytes") };
        let n = secrets::next_secret_for(v, s, &ts);
        copy_out(n.as_slice(), out, 48, out_len)
    })
}

/// Initial secrets from the client's first Destination Connection ID (32 bytes each; derive packet keys with the suite
/// 0x1301). Obfuscation, not secrecy.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_quic_initial_secrets(version: c_int, dcid: *const u8, dcid_len: usize, client_secret: *mut u8, server_secret: *mut u8) -> c_int {
    guard(|| {
        let (Some(v), Some(d)) = (version_from(version), bytes(dcid, dcid_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        if client_secret.is_null() || server_secret.is_null() {
            return fail(ERR_ARGUMENT, "null output");
        }
        let (c, s) = secrets::initial_secrets_for(v, d);
        std::ptr::copy_nonoverlapping(c.as_slice().as_ptr(), client_secret, 32);
        std::ptr::copy_nonoverlapping(s.as_slice().as_ptr(), server_secret, 32);
        OK
    })
}

#[allow(dead_code)]
fn _api_is_used(_: &api::Error) {}

// ------------------------------------------------------------------------------------------------ DTLS (RFC 6347, RFC 9147)
//
// Datagram sessions, sans-IO like everything else. FerroTLS has no clock here: every call that can start or run a timer takes `now_ms`,
// a monotonic millisecond counter of the caller's choosing (only differences matter; it must not go backwards). `ferrotls_dtls_poll_timeout`
// returns the deadline in the same unit. A datagram is one UDP payload: what `poll_transmit` returns is one datagram, what `handle_datagram` takes is one.

use crate::dtls::{AutoAccept, AutoClient, AutoListener, AutoServer, DtlsError, DtlsOptions, DtlsVersion, Fingerprint, SrtpProfile};

/// The caller's millisecond clock mapped onto the engine's `Instant`.
#[derive(Clone, Copy)]
struct Clock {
    base: Instant,
    base_ms: u64,
}

impl Clock {
    fn new(now_ms: u64) -> Clock {
        Clock { base: Instant::now(), base_ms: now_ms }
    }
    fn at(&self, now_ms: u64) -> Instant {
        self.base.checked_add(Duration::from_millis(now_ms.saturating_sub(self.base_ms))).unwrap_or(self.base)
    }
}

fn dtls_status(e: &DtlsError) -> c_int {
    set_error(e.to_string());
    match e {
        DtlsError::PeerAlert(_) => ERR_ALERT_RECEIVED,
        DtlsError::PeerMisbehaved(_) => ERR_PEER_MISBEHAVED,
        DtlsError::Incompatible(_) => ERR_PEER_INCOMPATIBLE,
        DtlsError::Certificate(_) => ERR_CERTIFICATE,
        DtlsError::Timeout => ERR_TIMEOUT,
        DtlsError::Config(_) => ERR_CONFIG,
        DtlsError::Closed | DtlsError::NotConnected => ERR_STATE,
        DtlsError::TooLarge => ERR_TOO_LARGE,
        DtlsError::Internal(_) => ERR_OTHER,
    }
}

/// Optional DTLS settings (pass NULL for none). `srtp_profiles` are RFC 5764 / 7714 profile numbers, most preferred first
/// (1, 2, 7, 8); `peer_fingerprint` is an SDP-style "sha-256 AA:BB:..." (sha-256/384/512) and makes the peer's certificate be accepted
/// only if it is exactly that one (no chain is examined; a server then also requests and requires a client certificate).
#[repr(C)]
pub struct FerroTlsDtlsOptions {
    /// Pointer to `srtp_count` SRTP profile numbers, most preferred first; NULL with count 0 for none.
    pub srtp_profiles: *const u16,
    /// Number of entries in `srtp_profiles`.
    pub srtp_count: usize,
    /// Non-zero: the handshake fails when no SRTP profile can be agreed.
    pub srtp_required: c_int,
    /// NUL-terminated SDP-style certificate fingerprint ("sha-256 AA:BB:...") the peer must present, or NULL.
    pub peer_fingerprint: *const c_char,
    /// DTLS connection ID (RFC 9146, DTLS 1.2 and 1.3): when non-zero, ask the peer to put a random ID of `connection_id_len` bytes (0 to 32) in the records
    /// it sends us (0 = "I send yours but need none back"). Zero-initialised: not used.
    pub connection_id_enabled: c_int,
    /// Length (0 to 32) of the connection ID asked from the peer when `connection_id_enabled` is non-zero.
    pub connection_id_len: usize,
    /// Record padding: when above 1, grow the protected content of every application-data record we send to a multiple of this many bytes (DTLS 1.3, and
    /// DTLS 1.2 with a connection ID; never beyond the MTU). 0 (zero-initialised): no padding.
    pub record_padding: usize,
    /// Random extra padding: 0 to this many more bytes per application-data record, on top of `record_padding` (same limits). 0 (zero-initialised): none.
    pub record_padding_random: usize,
}

unsafe fn dtls_options(o: *const FerroTlsDtlsOptions) -> Result<DtlsOptions, c_int> {
    let Some(o) = o.as_ref() else { return Ok(DtlsOptions::default()) };
    let mut out = DtlsOptions { srtp_required: o.srtp_required != 0, ..DtlsOptions::default() };
    if o.srtp_count > 0 {
        if o.srtp_profiles.is_null() || o.srtp_count > 16 {
            return Err(fail(ERR_ARGUMENT, "bad SRTP profile list"));
        }
        for c in std::slice::from_raw_parts(o.srtp_profiles, o.srtp_count) {
            match SrtpProfile::from_code(*c) {
                Some(p) => out.srtp.push(p),
                None => return Err(fail(ERR_ARGUMENT, "unknown SRTP profile")),
            }
        }
    }
    if o.connection_id_enabled != 0 {
        if o.connection_id_len > 32 {
            return Err(fail(ERR_ARGUMENT, "connection ID longer than 32 bytes"));
        }
        out.connection_id = Some(o.connection_id_len);
    }
    if o.record_padding > 16384 {
        return Err(fail(ERR_ARGUMENT, "record padding block larger than 16384"));
    }
    out.record_padding = o.record_padding;
    if o.record_padding_random > 16384 {
        return Err(fail(ERR_ARGUMENT, "random record padding larger than 16384"));
    }
    out.record_padding_random = o.record_padding_random;
    if !o.peer_fingerprint.is_null() {
        let Some(t) = text(o.peer_fingerprint) else { return Err(fail(ERR_ARGUMENT, "fingerprint is not UTF-8")) };
        match Fingerprint::parse_sdp(t) {
            Ok(f) => out.peer_fingerprint = Some(f),
            Err(e) => return Err(fail(ERR_ARGUMENT, e)),
        }
    }
    Ok(out)
}

/// A client configuration with **no** trust roots, for DTLS sessions that pin the server by fingerprint (`peer_fingerprint`). Any other
/// use rejects every server.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_client_config_new_for_pinned_peers(out: *mut *mut FerroTlsClientConfig) -> c_int {
    guard(|| put(out, FerroTlsClientConfig(Cfg::Building(Some(ClientConfig::for_pinned_peers())))))
}

enum Engine {
    Client(AutoClient),
    Server(AutoServer),
}

macro_rules! eng {
    ($s:expr, $x:ident => $e:expr) => {
        match &mut $s.eng {
            Engine::Client($x) => $e,
            Engine::Server($x) => $e,
        }
    };
}
macro_rules! eng_ref {
    ($s:expr, $x:ident => $e:expr) => {
        match &$s.eng {
            Engine::Client($x) => $e,
            Engine::Server($x) => $e,
        }
    };
}

/// Opaque DTLS session (`ferrotls_dtls_t`), client or server, DTLS 1.2 or 1.3. Sans-IO: datagrams in and out plus a clock. Not thread-safe.
pub struct FerroTlsDtls {
    eng: Engine,
    clock: Clock,
    /// A datagram taken from the engine that did not fit the caller's buffer (kept so nothing is lost).
    tx: Option<Vec<u8>>,
    rx: Option<Vec<u8>>,
    early_rx: Option<Vec<u8>>,
    peer_alert: Option<u8>,
}

impl FerroTlsDtls {
    fn note(&mut self, e: &DtlsError) -> c_int {
        if let DtlsError::PeerAlert(a) = e {
            self.peer_alert = Some(*a);
        }
        dtls_status(e)
    }
}

/// A DTLS client session for `server_name`. `version` is 12 or 13 (offer only that version; there is no silent fallback to the other),
/// or 0 to offer both DTLS 1.3 and DTLS 1.2 in one ClientHello and let the server decide. Any other value is `ERR_ARGUMENT`.
/// The first flight is queued: take it with `ferrotls_dtls_poll_transmit`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_client_new(cfg: *mut FerroTlsClientConfig, server_name: *const c_char, version: c_int, options: *const FerroTlsDtlsOptions, now_ms: u64, out: *mut *mut FerroTlsDtls) -> c_int {
    guard(|| {
        let (Some(cfg), Some(name)) = (cfg.as_mut(), text(server_name)) else { return fail(ERR_ARGUMENT, "bad argument") };
        // 0: one ClientHello that offers DTLS 1.3 and DTLS 1.2 (the server decides)
        let v = match version {
            0 => None,
            12 => Some(DtlsVersion::V12),
            13 => Some(DtlsVersion::V13),
            _ => return fail(ERR_ARGUMENT, "version must be 0 (both), 12 or 13"),
        };
        let opts = match dtls_options(options) {
            Ok(o) => o,
            Err(c) => return c,
        };
        let Some(arc) = cfg.freeze() else { return fail(ERR_STATE, "the configuration is unusable after an earlier error") };
        let Ok(name) = PeerName::try_from(name.to_string()) else { return fail(ERR_ARGUMENT, "invalid server name") };
        let clock = Clock::new(now_ms);
        let made = match v {
            Some(v) => AutoClient::new(v, arc, name, clock.at(now_ms), opts),
            None => AutoClient::new_dual(arc, name, clock.at(now_ms), opts),
        };
        match made {
            Ok(c) => put(out, FerroTlsDtls { eng: Engine::Client(c), clock, tx: None, rx: None, early_rx: None, peer_alert: None }),
            Err(e) => dtls_status(&e),
        }
    })
}

/// Releases a DTLS session; NULL is accepted.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_free(s: *mut FerroTlsDtls) {
    if !s.is_null() {
        drop(Box::from_raw(s));
    }
}

/// Opaque DTLS listener (`ferrotls_dtls_listener_t`): answers first hellos statelessly and creates sessions. Not thread-safe.
pub struct FerroTlsDtlsListener {
    l: AutoListener,
    clock: Clock,
    /// keeps the configuration alive
    _cfg: Arc<ServerConfig>,
}

/// A listener for DTLS 1.2 and 1.3 clients. It answers each peer's first hello statelessly (cookie) and creates a session only for a hello
/// that carries a valid cookie. The server configuration is frozen.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_listener_new(cfg: *mut FerroTlsServerConfig, options: *const FerroTlsDtlsOptions, now_ms: u64, out: *mut *mut FerroTlsDtlsListener) -> c_int {
    guard(|| {
        let Some(cfg) = cfg.as_mut() else { return fail(ERR_ARGUMENT, "null config") };
        let opts = match dtls_options(options) {
            Ok(o) => o,
            Err(c) => return c,
        };
        let Some(arc) = cfg.freeze() else { return fail(ERR_STATE, "the configuration is unusable after an earlier error") };
        let clock = Clock::new(now_ms);
        match AutoListener::new(&arc, clock.at(now_ms)) {
            Ok(mut l) => {
                l.set_options(opts);
                put(out, FerroTlsDtlsListener { l, clock, _cfg: arc })
            }
            Err(e) => dtls_status(&e),
        }
    })
}

/// Releases a DTLS listener; NULL is accepted. Sessions created from it stay valid.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_listener_free(l: *mut FerroTlsDtlsListener) {
    if !l.is_null() {
        drop(Box::from_raw(l));
    }
}

/// Handles a datagram from a peer that has no session yet. `peer` is an opaque identifier of the sender (for example its socket address as bytes):
/// the cookie is bound to it. Results: `FERROTLS_OK` with `*out` set: a session was created and has consumed the datagram (route this peer's later
/// datagrams to it); `FERROTLS_REPLY`: send `reply[..*reply_len]` back to the peer; `FERROTLS_NONE`: not a usable hello, drop it.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_listener_accept(l: *mut FerroTlsDtlsListener, peer: *const u8, peer_len: usize, datagram: *const u8, len: usize, now_ms: u64, reply: *mut u8, reply_cap: usize, reply_len: *mut usize, out: *mut *mut FerroTlsDtls) -> c_int {
    guard(|| {
        let (Some(l), Some(peer), Some(d)) = (l.as_mut(), bytes(peer, peer_len), bytes(datagram, len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        if out.is_null() {
            return fail(ERR_ARGUMENT, "null output pointer");
        }
        match l.l.accept(peer, d, l.clock.at(now_ms)) {
            AutoAccept::Ignore => NONE,
            AutoAccept::Reply(r) => {
                let c = copy_out(&r, reply, reply_cap, reply_len);
                if c == OK {
                    REPLY
                } else {
                    c
                }
            }
            AutoAccept::Session(s) => put(out, FerroTlsDtls { eng: Engine::Server(*s), clock: l.clock, tx: None, rx: None, early_rx: None, peer_alert: None }),
        }
    })
}

/// Hands one received datagram to the session. An error is final for the session (its alert, if any, is available from `poll_transmit`).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_handle_datagram(s: *mut FerroTlsDtls, data: *const u8, len: usize, now_ms: u64) -> c_int {
    guard(|| {
        let (Some(s), Some(d)) = (s.as_mut(), bytes(data, len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let now = s.clock.at(now_ms);
        match eng!(s, e => e.handle_datagram(d, now)) {
            Ok(()) => OK,
            Err(e) => s.note(&e),
        }
    })
}

/// Call when the deadline from `ferrotls_dtls_poll_timeout` has passed: retransmits the current flight, or fails with `ERR_TIMEOUT`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_handle_timeout(s: *mut FerroTlsDtls, now_ms: u64) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        let now = s.clock.at(now_ms);
        match eng!(s, e => e.handle_timeout(now)) {
            Ok(()) => OK,
            Err(e) => s.note(&e),
        }
    })
}

/// The next datagram to send: `OK` with `*written` bytes copied, or `NONE` when nothing is pending. With a too small buffer the datagram stays
/// pending, `*written` gets its size and `ERR_BUFFER_TOO_SMALL` is returned (an MTU-sized buffer, 1200 by default, is always enough).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_poll_transmit(s: *mut FerroTlsDtls, buf: *mut u8, cap: usize, written: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        if s.tx.is_none() {
            s.tx = eng!(s, e => e.poll_transmit());
        }
        let Some(d) = s.tx.as_ref() else {
            if !written.is_null() {
                *written = 0;
            }
            return NONE;
        };
        let c = copy_out(d, buf, cap, written);
        if c == OK {
            s.tx = None;
        }
        c
    })
}

/// The time at which `ferrotls_dtls_handle_timeout` is due, in the caller's `now_ms` unit; `NONE` when no timer is running.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_poll_timeout(s: *const FerroTlsDtls, now_ms: u64, deadline_ms: *mut u64) -> c_int {
    guard(|| {
        let (Some(s), false) = (s.as_ref(), deadline_ms.is_null()) else { return fail(ERR_ARGUMENT, "bad argument") };
        match eng_ref!(s, e => e.poll_timeout()) {
            Some(t) => {
                let wait = t.saturating_duration_since(s.clock.at(now_ms));
                *deadline_ms = now_ms.saturating_add(wait.as_millis().min(u64::MAX as u128) as u64);
                OK
            }
            None => NONE,
        }
    })
}

/// Sends one application datagram (it must fit the MTU: `ERR_TOO_LARGE` otherwise; DTLS never fragments application data).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_write(s: *mut FerroTlsDtls, data: *const u8, len: usize) -> c_int {
    guard(|| {
        let (Some(s), Some(d)) = (s.as_mut(), bytes(data, len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        match eng!(s, e => e.write(d)) {
            Ok(()) => OK,
            Err(e) => s.note(&e),
        }
    })
}

/// The next received application datagram: `OK` with `*n` bytes; `WANT_INPUT` when none is waiting; `CLEAN_EOF` once the peer sent close_notify
/// and everything before it was read. With a too small buffer the datagram stays and its size is stored in `*n`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_read(s: *mut FerroTlsDtls, buf: *mut u8, cap: usize, n: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        if n.is_null() {
            return fail(ERR_ARGUMENT, "null length pointer");
        }
        *n = 0;
        if s.rx.is_none() {
            s.rx = eng!(s, e => e.read());
        }
        let Some(d) = s.rx.as_ref() else {
            return if eng!(s, e => e.peer_closed()) { CLEAN_EOF } else { WANT_INPUT };
        };
        let c = copy_out(d, buf, cap, n);
        if c == OK {
            s.rx = None;
        }
        c
    })
}

/// Queues close_notify.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_close(s: *mut FerroTlsDtls) -> c_int {
    guard(|| match s.as_mut() {
        Some(s) => {
            eng!(s, e => e.close());
            OK
        }
        None => fail(ERR_ARGUMENT, "null session"),
    })
}

/// DTLS 1.3 KeyUpdate (RFC 9147 section 8.2); `request_peer` also asks the peer to update. `ERR_PEER_INCOMPATIBLE` on a DTLS 1.2 session,
/// `ERR_OTHER` while the handshake flight or an earlier KeyUpdate is still being delivered (try again after the next datagram), `ERR_STATE` before the handshake ends.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_key_update(s: *mut FerroTlsDtls, request_peer: c_int) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        match eng!(s, e => e.key_update(request_peer != 0)) {
            Ok(()) => OK,
            Err(e) => s.note(&e),
        }
    })
}

/// Server, DTLS 1.3: asks the client for a certificate after the handshake (RFC 8446 section 4.6.2). The server configuration needs
/// `ferrotls_server_config_set_client_auth` and the client must have offered post_handshake_auth (it does when it has an identity), else
/// `ERR_PEER_INCOMPATIBLE`; `ERR_STATE` before the handshake ends; `ERR_OTHER` while a KeyUpdate or an earlier request is open (try again after
/// the next datagram). The outcome is `ferrotls_dtls_post_auth_state`; a bad certificate ends the session with an alert. On a client: `ERR_ARGUMENT`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_request_client_auth(s: *mut FerroTlsDtls) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        let r = match &mut s.eng {
            Engine::Server(x) => x.request_client_auth(),
            Engine::Client(_) => return fail(ERR_ARGUMENT, "only a server can ask for a client certificate"),
        };
        match r {
            Ok(()) => OK,
            Err(e) => s.note(&e),
        }
    })
}

/// Server: 0 not asked, 1 asked and awaiting the answer, 2 the client proved a certificate (`ferrotls_dtls_peer_certificate*` shows it),
/// 3 the client answered without one; -1 on a client or a null session. Always 0 on DTLS 1.2.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_post_auth_state(s: *const FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| match s.as_ref().map(|s| &s.eng) {
        Some(Engine::Server(x)) => x.post_auth_state() as c_int,
        _ => -1,
    }))
    .unwrap_or(-1)
}

/// 1 while the DTLS handshake is not finished, else 0 (also 0 for NULL).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_is_handshaking(s: *const FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().map_or(0, |s| eng_ref!(s, e => e.is_handshaking()) as c_int))).unwrap_or(0)
}

/// The alert code of the peer after `ERR_ALERT_RECEIVED`, else -1.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_peer_alert(s: *const FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().and_then(|s| s.peer_alert).map_or(-1, |a| a as c_int))).unwrap_or(-1)
}

/// Like `ferrotls_dtls_client_new` for DTLS 1.3 only, but sends `early` (`early_len` bytes, may be 0) as 0-RTT data with the ClientHello when a ticket
/// from an earlier connection made with the same client configuration allows it (the server must have enabled tickets and early data). 0-RTT data
/// is REPLAYABLE: send only requests that are safe to repeat. Afterwards `ferrotls_dtls_early_data_offered` says whether it went out and
/// `ferrotls_dtls_early_data_accepted` whether the server took it; if it did not, send the data again with `ferrotls_dtls_write`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_client_new_early(cfg: *mut FerroTlsClientConfig, server_name: *const c_char, options: *const FerroTlsDtlsOptions, early: *const u8, early_len: usize, now_ms: u64, out: *mut *mut FerroTlsDtls) -> c_int {
    guard(|| {
        let (Some(cfg), Some(name)) = (cfg.as_mut(), text(server_name)) else { return fail(ERR_ARGUMENT, "bad argument") };
        if early.is_null() && early_len != 0 {
            return fail(ERR_ARGUMENT, "null early data");
        }
        let early: &[u8] = if early_len == 0 { &[] } else { std::slice::from_raw_parts(early, early_len) };
        let opts = match dtls_options(options) {
            Ok(o) => o,
            Err(c) => return c,
        };
        let Some(arc) = cfg.freeze() else { return fail(ERR_STATE, "the configuration is unusable after an earlier error") };
        let Ok(name) = PeerName::try_from(name.to_string()) else { return fail(ERR_ARGUMENT, "invalid server name") };
        let clock = Clock::new(now_ms);
        match AutoClient::new_with_early_data(arc, name, clock.at(now_ms), opts, early) {
            Ok(c) => put(out, FerroTlsDtls { eng: Engine::Client(c), clock, tx: None, rx: None, early_rx: None, peer_alert: None }),
            Err(e) => dtls_status(&e),
        }
    })
}

/// 1 when early data went out with our ClientHello (client only), else 0.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_early_data_offered(s: *const FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().map_or(0, |s| match &s.eng { Engine::Client(c) => c.early_data_offered() as c_int, Engine::Server(_) => 0 }))).unwrap_or(0)
}

/// Client: 1 when the server accepted our early data, 0 when it refused it (send it again), -1 while that is not known yet.
/// Server: 1 when this connection accepted early data, else 0.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_early_data_accepted(s: *const FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        s.as_ref().map_or(-1, |s| match &s.eng {
            Engine::Client(c) => c.early_data_accepted().map_or(-1, |b| b as c_int),
            Engine::Server(x) => x.early_data_accepted() as c_int,
        })
    }))
    .unwrap_or(-1)
}

/// Server: the next 0-RTT datagram the client sent with its ClientHello: `OK` with `*n` bytes, `WANT_INPUT` when none is waiting. REPLAYABLE data:
/// an attacker can make the server see it twice. Always `WANT_INPUT` on a client and on DTLS 1.2.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_read_early(s: *mut FerroTlsDtls, buf: *mut u8, cap: usize, n: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        if n.is_null() {
            return fail(ERR_ARGUMENT, "null length pointer");
        }
        *n = 0;
        if s.early_rx.is_none() {
            if let Engine::Server(x) = &mut s.eng {
                s.early_rx = x.read_early();
            }
        }
        let Some(d) = s.early_rx.as_ref() else { return WANT_INPUT };
        let c = copy_out(d, buf, cap, n);
        if c == OK {
            s.early_rx = None;
        }
        c
    })
}

/// Client: 1 when the server took our external PSK and no certificates were exchanged (DTLS 1.3), else 0. Always 0 on a server (see `ferrotls_dtls_psk_identity`).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_used_external_psk(s: *const FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| match s.as_ref().map(|s| &s.eng) {
        Some(Engine::Client(c)) => c.used_external_psk() as c_int,
        _ => 0,
    }))
    .unwrap_or(0)
}

/// 1 when the external PSK was taken in psk_ke mode (no key exchange, no forward secrecy), else 0. Client and server.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_psk_ke(s: *const FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| match s.as_ref().map(|s| &s.eng) {
        Some(Engine::Client(c)) => c.psk_ke() as c_int,
        Some(Engine::Server(x)) => x.psk_ke() as c_int,
        None => 0,
    }))
    .unwrap_or(0)
}

/// Server: the identity of the external PSK that authenticated the client. `NONE` when no PSK did (and on a client).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_psk_identity(s: *const FerroTlsDtls, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_ref() else { return fail(ERR_ARGUMENT, "null session") };
        match &s.eng {
            Engine::Server(x) => match x.psk_identity() {
                Some(id) => copy_out(id, buf, cap, needed),
                None => NONE,
            },
            Engine::Client(_) => NONE,
        }
    })
}

/// 1 when the handshake resumed an earlier session from a ticket (DTLS 1.3 only), else 0.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_resumed(s: *const FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().map_or(0, |s| eng_ref!(s, e => e.resumed()) as c_int))).unwrap_or(0)
}

/// DTLS 1.3 connection ID update (RFC 9147 section 9): ask the peer for `num` (1 to 255) more IDs of ours to send with. The answer arrives
/// by itself; read it with `ferrotls_dtls_spare_connection_ids`. `ERR_PEER_INCOMPATIBLE` on DTLS 1.2, `ERR_STATE` when no ID was negotiated
/// or a request is already open, `ERR_OTHER` while an earlier flight is undelivered (try again after the next datagram).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_request_connection_ids(s: *mut FerroTlsDtls, num: c_int) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        if !(1..=255).contains(&num) {
            return fail(ERR_ARGUMENT, "num must be 1 to 255");
        }
        match eng!(s, e => e.request_connection_ids(num as u8)) {
            Ok(()) => OK,
            Err(e) => s.note(&e),
        }
    })
}

/// Give the peer `count` (1 to 8) new IDs to send to us with. `immediate` non-zero: the peer switches to the first at once; zero: it keeps them
/// as spares. Errors as `ferrotls_dtls_request_connection_ids`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_provide_connection_ids(s: *mut FerroTlsDtls, count: usize, immediate: c_int) -> c_int {
    guard(|| {
        let Some(s) = s.as_mut() else { return fail(ERR_ARGUMENT, "null session") };
        match eng!(s, e => e.provide_connection_ids(count, immediate != 0)) {
            Ok(()) => OK,
            Err(e) => s.note(&e),
        }
    })
}

/// How many spare IDs the peer gave us and we have not used yet.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_spare_connection_ids(s: *const FerroTlsDtls) -> usize {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().map_or(0, |s| eng_ref!(s, e => e.spare_connection_ids())))).unwrap_or(0)
}

/// Switch the ID we send with to the next spare (use it when sending from a new address). 1 when switched, 0 when no spare is left.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_use_next_connection_id(s: *mut FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| s.as_mut().map_or(0, |s| eng!(s, e => e.use_next_connection_id()) as c_int))).unwrap_or(0)
}

/// How many of the IDs we issued have been retired: the peer went on to a later one and left this one unused for 30 seconds (DTLS 1.3; 0 on DTLS 1.2).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_retired_connection_ids(s: *const FerroTlsDtls) -> usize {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().map_or(0, |s| eng_ref!(s, e => e.retired_connection_ids())))).unwrap_or(0)
}

/// How many IDs of ours the stack accepts in incoming records (the first is `ferrotls_dtls_connection_id`).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_connection_id_count(s: *const FerroTlsDtls) -> usize {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().map_or(0, |s| eng_ref!(s, e => e.connection_ids().len())))).unwrap_or(0)
}

/// The `index`-th accepted ID of ours. As `ferrotls_dtls_connection_id`; `ERR_ARGUMENT` when out of range.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_connection_id_at(s: *const FerroTlsDtls, index: usize, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_ref() else { return fail(ERR_ARGUMENT, "null session") };
        let ids: Vec<Vec<u8>> = eng_ref!(s, e => e.connection_ids().into_iter().map(|x| x.to_vec()).collect());
        match ids.get(index) {
            Some(id) => copy_out(id, buf, cap, needed),
            None => fail(ERR_ARGUMENT, "index out of range"),
        }
    })
}

/// The connection ID (RFC 9146) the peer must put in the records it sends us: route datagrams by it. NONE when none was negotiated
/// ; OK with `*needed == 0` when negotiated but empty.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_connection_id(s: *const FerroTlsDtls, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_ref() else { return fail(ERR_ARGUMENT, "null session") };
        match eng_ref!(s, e => e.connection_id()) {
            Some(c) => copy_out(c, buf, cap, needed),
            None => NONE,
        }
    })
}

/// The connection ID we put in the records we send. As `ferrotls_dtls_connection_id`.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_peer_connection_id(s: *const FerroTlsDtls, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_ref() else { return fail(ERR_ARGUMENT, "null session") };
        match eng_ref!(s, e => e.peer_connection_id()) {
            Some(c) => copy_out(c, buf, cap, needed),
            None => NONE,
        }
    })
}

/// The connection ID of a datagram whose first record is a protected DTLS 1.3 record, for a session whose IDs are `cid_len` bytes long:
/// what a server routes by when the source address may have changed. NONE when the datagram carries none.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_datagram_connection_id(data: *const u8, len: usize, cid_len: usize, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| {
        if data.is_null() && len > 0 {
            return fail(ERR_ARGUMENT, "null datagram");
        }
        let d: &[u8] = if len == 0 { &[] } else { std::slice::from_raw_parts(data, len) };
        match crate::dtls::connection_id_of(d, cid_len) {
            Some(c) => copy_out(c, buf, cap, needed),
            None => NONE,
        }
    })
}

/// "DTLS 1.2" or "DTLS 1.3" once the handshake is done, else NULL (static string).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_protocol(s: *const FerroTlsDtls) -> *const c_char {
    catch_unwind(AssertUnwindSafe(|| match s.as_ref().and_then(|s| eng_ref!(s, e => e.protocol())) {
        Some("DTLS 1.3") => c"DTLS 1.3".as_ptr(),
        Some("DTLS 1.2") => c"DTLS 1.2".as_ptr(),
        _ => std::ptr::null(),
    }))
    .unwrap_or(std::ptr::null())
}

/// Copies the negotiated ALPN protocol into `buf`/`cap`, its length into `*needed`. Returns `NONE` when no protocol was negotiated, `ERR_BUFFER_TOO_SMALL` if `cap` is too small.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_alpn(s: *const FerroTlsDtls, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_ref() else { return fail(ERR_ARGUMENT, "null session") };
        match eng_ref!(s, e => e.alpn()) {
            Some(a) => copy_out(a, buf, cap, needed),
            None => NONE,
        }
    })
}

/// Number of certificates in the peer's chain (0 when none, or for NULL).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_peer_certificate_count(s: *const FerroTlsDtls) -> usize {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().map_or(0, |s| eng_ref!(s, e => e.peer_certificates().len())))).unwrap_or(0)
}

/// DER of certificate `index` of the peer's chain (0 = leaf).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_peer_certificate(s: *const FerroTlsDtls, index: usize, buf: *mut u8, cap: usize, needed: *mut usize) -> c_int {
    guard(|| {
        let Some(s) = s.as_ref() else { return fail(ERR_ARGUMENT, "null session") };
        match eng_ref!(s, e => e.peer_certificates().get(index)) {
            Some(c) => copy_out(c, buf, cap, needed),
            None => fail(ERR_ARGUMENT, "certificate index out of range"),
        }
    })
}

/// RFC 5705 / 8446 keying material export (DTLS 1.3 uses its own label prefix; both ends of a connection get the same bytes).
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_export_keying_material(s: *const FerroTlsDtls, label: *const u8, label_len: usize, context: *const u8, context_len: usize, out: *mut u8, out_len: usize) -> c_int {
    guard(|| {
        let (Some(s), Some(label)) = (s.as_ref(), bytes(label, label_len)) else { return fail(ERR_ARGUMENT, "bad argument") };
        let ctx = if context.is_null() { None } else { bytes(context, context_len) };
        if out.is_null() && out_len > 0 {
            return fail(ERR_ARGUMENT, "null output buffer");
        }
        let o = if out_len == 0 { &mut [][..] } else { std::slice::from_raw_parts_mut(out, out_len) };
        match eng_ref!(s, e => e.export_keying_material(label, ctx, o)) {
            Ok(()) => OK,
            Err(e) => dtls_status(&e),
        }
    })
}

/// The SRTP profile number agreed by the handshake (1, 2, 7 or 8), or 0 when none.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_srtp_profile(s: *const FerroTlsDtls) -> c_int {
    catch_unwind(AssertUnwindSafe(|| s.as_ref().and_then(|s| eng_ref!(s, e => e.srtp_profile())).map_or(0, |p| p.code() as c_int))).unwrap_or(0)
}

/// SRTP keying material (RFC 5764 section 4.2). Wipe it with `ferrotls_dtls_srtp_keys_wipe` when done.
#[repr(C)]
pub struct FerroTlsSrtpKeys {
    /// SRTP profile number (RFC 5764 / 7714) that was agreed.
    pub profile: u16,
    /// Number of valid bytes in `key` (the AEAD key length of the suite).
    pub key_len: u8,
    /// Length of each salt in bytes (14 for the profiles in use).
    pub salt_len: u8,
    /// Master key for the client-to-server direction; the first `key_len` bytes are valid.
    pub client_key: [u8; 32],
    /// Master key for the server-to-client direction; the first `key_len` bytes are valid.
    pub server_key: [u8; 32],
    /// Master salt for the client-to-server direction; the first `salt_len` bytes are valid.
    pub client_salt: [u8; 14],
    /// Master salt for the server-to-client direction; the first `salt_len` bytes are valid.
    pub server_salt: [u8; 14],
}

/// `OK` with `*out` filled, `NONE` when no SRTP profile was agreed.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_dtls_srtp_keys(s: *const FerroTlsDtls, out: *mut FerroTlsSrtpKeys) -> c_int {
    guard(|| {
        let (Some(s), false) = (s.as_ref(), out.is_null()) else { return fail(ERR_ARGUMENT, "bad argument") };
        let Some(k) = eng_ref!(s, e => e.srtp_keys()) else { return NONE };
        let o = &mut *out;
        *o = FerroTlsSrtpKeys { profile: k.profile.code(), key_len: k.client_write_key.len() as u8, salt_len: k.client_write_salt.len() as u8, client_key: [0; 32], server_key: [0; 32], client_salt: [0; 14], server_salt: [0; 14] };
        o.client_key[..k.client_write_key.len()].copy_from_slice(&k.client_write_key);
        o.server_key[..k.server_write_key.len()].copy_from_slice(&k.server_write_key);
        o.client_salt[..k.client_write_salt.len()].copy_from_slice(&k.client_write_salt);
        o.server_salt[..k.server_write_salt.len()].copy_from_slice(&k.server_write_salt);
        OK
    })
}

/// Overwrites SRTP key material with zeros; NULL is accepted. Call it when the keys are no longer needed.
#[no_mangle]
pub unsafe extern "C" fn ferrotls_srtp_keys_wipe(k: *mut FerroTlsSrtpKeys) {
    if !k.is_null() {
        std::ptr::write_volatile(k, FerroTlsSrtpKeys { profile: 0, key_len: 0, salt_len: 0, client_key: [0; 32], server_key: [0; 32], client_salt: [0; 14], server_salt: [0; 14] });
    }
}

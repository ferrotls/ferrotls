//! C ABI (called from Rust) for what Steps 108-111 added to TLS over TCP: post-handshake client authentication, external PSKs, the single-use
//! ticket store and HelloRetryRequest cookies (with the stateless front-end).

use ferrotls::api::identity;
use ferrotls::ffi::*;
use std::ffi::CString;
use std::ptr::null_mut;

unsafe fn take(from: *mut FerroTlsSession) -> Vec<u8> {
    let n = ferrotls_session_output_len(from);
    let mut buf = vec![0u8; n];
    let mut w = 0usize;
    if n > 0 {
        assert_eq!(ferrotls_session_take_output(from, buf.as_mut_ptr(), n, &mut w), OK);
    }
    buf.truncate(w);
    buf
}
unsafe fn give(to: *mut FerroTlsSession, d: &[u8]) -> i32 {
    if !d.is_empty() {
        let r = ferrotls_session_feed(to, d.as_ptr(), d.len());
        if r < OK {
            return r;
        }
    }
    ferrotls_session_advance(to)
}
/// A few rounds of moving output both ways; returns the first failing status or OK.
unsafe fn rounds(c: *mut FerroTlsSession, s: *mut FerroTlsSession, n: usize) -> i32 {
    for _ in 0..n {
        for (from, to) in [(c, s), (s, c)] {
            let d = take(from);
            let r = give(to, &d);
            if r < OK {
                return r;
            }
        }
    }
    OK
}

struct Pki {
    ca: String,
    cert: String,
    key: String,
}
fn pki() -> Pki {
    let (ca, ca_key) = identity::local_ca("ffi extras CA", &["localhost"]).unwrap();
    let (cert, key) = identity::issue(&ca, &ca_key, &["localhost"]).unwrap();
    Pki { ca, cert, key }
}
unsafe fn roots(p: &Pki) -> *mut FerroTlsRoots {
    let mut r = null_mut();
    assert_eq!(ferrotls_roots_new(&mut r), OK);
    let (mut a, mut s) = (0usize, 0usize);
    assert_eq!(ferrotls_roots_add_pem(r, p.ca.as_ptr(), p.ca.len(), &mut a, &mut s), OK);
    r
}
unsafe fn server_cfg(p: &Pki) -> *mut FerroTlsServerConfig {
    let mut c = null_mut();
    assert_eq!(ferrotls_server_config_new(p.cert.as_ptr(), p.cert.len(), p.key.as_ptr(), p.key.len(), &mut c), OK);
    c
}
unsafe fn client_cfg(r: *const FerroTlsRoots) -> *mut FerroTlsClientConfig {
    let mut c = null_mut();
    assert_eq!(ferrotls_client_config_new(r, &mut c), OK);
    c
}
fn localhost() -> CString {
    CString::new("localhost").unwrap()
}

#[test]
fn post_handshake_client_auth_over_tcp_through_the_c_abi() {
    let p = pki();
    unsafe {
        let r = roots(&p);
        let name = localhost();
        // a client with a certificate: asked after the handshake
        let scfg = server_cfg(&p);
        assert_eq!(ferrotls_server_config_set_client_auth(scfg, r, 2), OK);
        let ccfg = client_cfg(r);
        assert_eq!(ferrotls_client_config_set_identity_pem(ccfg, p.cert.as_ptr(), p.cert.len(), p.key.as_ptr(), p.key.len()), OK);
        let (mut c, mut s) = (null_mut(), null_mut());
        assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
        assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
        assert_eq!(ferrotls_session_post_auth_state(s), 0);
        assert_eq!(ferrotls_session_request_client_auth(s), ERR_STATE, "not before the handshake ends");
        assert_eq!(ferrotls_session_advance(c), OK);
        assert_eq!(rounds(c, s, 6), OK);
        assert_eq!(ferrotls_session_is_handshaking(s), 0);
        assert_eq!(ferrotls_session_peer_certificate_count(s), 0, "nothing was asked in the handshake");
        assert_eq!(ferrotls_session_request_client_auth(c), ERR_ARGUMENT, "only a server asks");
        assert_eq!(ferrotls_session_post_auth_state(c), -1);
        assert_eq!(ferrotls_session_request_client_auth(s), OK);
        assert_eq!(ferrotls_session_post_auth_state(s), 1);
        assert_eq!(rounds(c, s, 6), OK);
        assert_eq!(ferrotls_session_post_auth_state(s), 2);
        assert!(ferrotls_session_peer_certificate_count(s) >= 1);
        // the connection still carries data
        let msg = b"after post-handshake auth";
        assert_eq!(ferrotls_session_write(c, msg.as_ptr(), msg.len()), OK);
        assert_eq!(rounds(c, s, 2), OK);
        let (mut buf, mut n) = ([0u8; 64], 0usize);
        assert_eq!(ferrotls_session_read(s, buf.as_mut_ptr(), buf.len(), &mut n), OK);
        assert_eq!(&buf[..n], msg);
        for x in [c, s] {
            ferrotls_session_free(x);
        }
        ferrotls_client_config_free(ccfg);

        // a client without an identity never offers the extension: it is asked in the handshake as Optional, and later asking is refused
        let ccfg = client_cfg(r);
        let (mut c, mut s) = (null_mut(), null_mut());
        assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
        assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
        assert_eq!(ferrotls_session_advance(c), OK);
        assert_eq!(rounds(c, s, 6), OK);
        assert_eq!(ferrotls_session_request_client_auth(s), ERR_PEER_INCOMPATIBLE);
        for x in [c, s] {
            ferrotls_session_free(x);
        }
        ferrotls_client_config_free(ccfg);
        ferrotls_server_config_free(scfg);
        ferrotls_roots_free(r);
        assert_eq!(ferrotls_session_request_client_auth(null_mut()), ERR_ARGUMENT);
        assert_eq!(ferrotls_session_post_auth_state(std::ptr::null()), -1);
    }
}

#[test]
fn external_psk_over_tcp_through_the_c_abi() {
    let p = pki();
    let (id, secret) = (b"device-17", [0x5au8; 32]);
    unsafe {
        let name = localhost();
        // the client trusts NO certificate: only the PSK can make this handshake work
        let other = pki(); // a different CA: the client trusts nothing the server presents
        let empty = roots(&other);
        for (client_secret, ok) in [(secret, true), ([0x5bu8; 32], false)] {
            let scfg = server_cfg(&p);
            assert_eq!(ferrotls_server_config_add_external_psk(scfg, id.as_ptr(), id.len(), secret.as_ptr(), secret.len(), 0), OK);
            let ccfg = client_cfg(empty);
            assert_eq!(ferrotls_client_config_set_external_psk(ccfg, id.as_ptr(), id.len(), client_secret.as_ptr(), client_secret.len(), 0), OK);
            let (mut c, mut s) = (null_mut(), null_mut());
            assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
            assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
            assert_eq!(ferrotls_session_advance(c), OK);
            let r = rounds(c, s, 8);
            if ok {
                assert_eq!(r, OK);
                assert_eq!(ferrotls_session_is_handshaking(c), 0);
                assert_eq!(ferrotls_session_peer_certificate_count(c), 0, "no certificate was exchanged");
                let msg = b"psk data";
                assert_eq!(ferrotls_session_write(c, msg.as_ptr(), msg.len()), OK);
                assert_eq!(rounds(c, s, 2), OK);
                let (mut buf, mut n) = ([0u8; 16], 0usize);
                assert_eq!(ferrotls_session_read(s, buf.as_mut_ptr(), buf.len(), &mut n), OK);
                assert_eq!(&buf[..n], msg);
            } else {
                assert!(r < OK || ferrotls_session_is_handshaking(c) != 0, "a wrong PSK must not complete a handshake with an untrusted certificate");
            }
            for x in [c, s] {
                ferrotls_session_free(x);
            }
            ferrotls_client_config_free(ccfg);
            ferrotls_server_config_free(scfg);
        }
        ferrotls_roots_free(empty);
    }
}

#[test]
fn ticket_replay_protection_arguments_and_resumption() {
    let p = pki();
    unsafe {
        let r = roots(&p);
        let name = localhost();
        assert_eq!(ferrotls_server_config_enable_ticket_replay_protection(null_mut(), 8), ERR_ARGUMENT);
        let scfg = server_cfg(&p);
        assert_eq!(ferrotls_server_config_enable_ticket_replay_protection(scfg, 0), ERR_CONFIG);
        assert_eq!(ferrotls_server_config_enable_ticket_replay_protection(scfg, 10_000_001), ERR_CONFIG);
        assert_eq!(ferrotls_server_config_enable_session_tickets(scfg, 0), OK);
        assert_eq!(ferrotls_server_config_enable_ticket_replay_protection(scfg, 64), OK);
        let ccfg = client_cfg(r);
        let mut resumed = vec![];
        for _ in 0..2 {
            let (mut c, mut s) = (null_mut(), null_mut());
            assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
            assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
            assert_eq!(ferrotls_session_advance(c), OK);
            assert_eq!(rounds(c, s, 8), OK);
            resumed.push(ferrotls_session_resumed(c));
            for x in [c, s] {
                ferrotls_session_free(x);
            }
        }
        assert_eq!(resumed, [0, 1], "a single-use ticket still resumes once");
        // frozen now
        assert_eq!(ferrotls_server_config_enable_ticket_replay_protection(scfg, 8), ERR_STATE);
        ferrotls_client_config_free(ccfg);
        ferrotls_server_config_free(scfg);
        ferrotls_roots_free(r);
    }
}

const HRR_RANDOM: [u8; 8] = [0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11];
fn has_hrr(d: &[u8]) -> bool {
    d.windows(8).any(|w| w == HRR_RANDOM)
}

#[test]
fn retry_cookies_through_the_c_abi_in_the_session_and_stateless() {
    let p = pki();
    let secret = [3u8; 32];
    unsafe {
        let r = roots(&p);
        let name = localhost();
        // argument checks (an edit that fails leaves its configuration unusable, so each bad call gets its own)
        assert_eq!(ferrotls_server_config_enable_retry_cookies(null_mut(), secret.as_ptr(), 32, 60, 0), ERR_ARGUMENT);
        for (len, life) in [(15usize, 60u32), (32, 0)] {
            let bad = server_cfg(&p);
            assert_eq!(ferrotls_server_config_enable_retry_cookies(bad, secret.as_ptr(), len, life, 0), ERR_CONFIG);
            ferrotls_server_config_free(bad);
        }
        let scfg = server_cfg(&p);
        assert_eq!(ferrotls_server_config_enable_retry_cookies(scfg, secret.as_ptr(), 32, 60, 1), OK);

        // 1. inside the session: a cookie-only round happens, the handshake completes
        let ccfg = client_cfg(r);
        let (mut c, mut s) = (null_mut(), null_mut());
        assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
        assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
        assert_eq!(ferrotls_session_advance(c), OK);
        let ch1 = take(c);
        assert_eq!(give(s, &ch1), OK);
        let first_answer = take(s);
        assert!(has_hrr(&first_answer), "the server answers with a HelloRetryRequest");
        assert_eq!(give(c, &first_answer), OK);
        assert_eq!(rounds(c, s, 8), OK);
        assert_eq!(ferrotls_session_is_handshaking(c), 0);
        assert_eq!(ferrotls_session_is_handshaking(s), 0);
        for x in [c, s] {
            ferrotls_session_free(x);
        }

        // 2. stateless: the front-end answers, the first hello is forgotten, a NEW session takes the client's next flight
        let (mut c, mut s) = (null_mut(), null_mut());
        assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
        assert_eq!(ferrotls_session_advance(c), OK);
        let ch1 = take(c);
        let mut out = [0u8; 512];
        let mut n = 0usize;
        assert_eq!(ferrotls_server_config_stateless_hello_retry(scfg, ch1.as_ptr(), ch1.len(), out.as_mut_ptr(), out.len(), &mut n), 1);
        assert!(has_hrr(&out[..n]));
        // too small a buffer reports the size
        let mut need = 0usize;
        assert_eq!(ferrotls_server_config_stateless_hello_retry(scfg, ch1.as_ptr(), ch1.len(), out.as_mut_ptr(), 10, &mut need), ERR_BUFFER_TOO_SMALL);
        assert_eq!(need, n);
        assert_eq!(give(c, &out[..n]), OK);
        let ch2 = take(c);
        assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
        assert_eq!(give(s, &ch2), OK);
        assert_eq!(rounds(c, s, 8), OK);
        assert_eq!(ferrotls_session_is_handshaking(c), 0);
        assert_eq!(ferrotls_session_is_handshaking(s), 0);
        // a hello that already carries the cookie is left to the session
        assert_eq!(ferrotls_server_config_stateless_hello_retry(scfg, ch2.as_ptr(), ch2.len(), out.as_mut_ptr(), out.len(), &mut n), 0);
        assert_eq!(n, 0);
        // bad arguments
        assert_eq!(ferrotls_server_config_stateless_hello_retry(null_mut(), ch1.as_ptr(), ch1.len(), out.as_mut_ptr(), out.len(), &mut n), ERR_ARGUMENT);
        assert_eq!(ferrotls_server_config_stateless_hello_retry(scfg, ch1.as_ptr(), ch1.len(), out.as_mut_ptr(), out.len(), null_mut()), ERR_ARGUMENT);
        for x in [c, s] {
            ferrotls_session_free(x);
        }
        // the configuration is frozen after the front-end ran
        assert_eq!(ferrotls_server_config_enable_retry_cookies(scfg, secret.as_ptr(), 32, 60, 0), ERR_STATE);
        ferrotls_client_config_free(ccfg);
        ferrotls_server_config_free(scfg);

        // without cookies the front-end never retries
        let plain = server_cfg(&p);
        let ccfg = client_cfg(r);
        let mut c = null_mut();
        assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
        assert_eq!(ferrotls_session_advance(c), OK);
        let ch = take(c);
        assert_eq!(ferrotls_server_config_stateless_hello_retry(plain, ch.as_ptr(), ch.len(), out.as_mut_ptr(), out.len(), &mut n), 0);
        ferrotls_session_free(c);
        ferrotls_client_config_free(ccfg);
        ferrotls_server_config_free(plain);
        ferrotls_roots_free(r);
    }
}

//! The C ABI exercised from Rust (the same functions a C caller uses): argument checking, the frozen-configuration
//! rule, the buffer-size protocol, and an end-to-end handshake plus data in both directions. The C and C++ programs
//! in tests/c and tests/cpp cover the header itself.

use ferrotls::api::identity;
use ferrotls::ffi::*;
use std::ffi::CString;
use std::ptr::null_mut;

unsafe fn pump(from: *mut FerroTlsSession, to: *mut FerroTlsSession) {
    let n = ferrotls_session_output_len(from);
    if n == 0 {
        return;
    }
    let mut buf = vec![0u8; n];
    let mut w = 0usize;
    assert_eq!(ferrotls_session_take_output(from, buf.as_mut_ptr(), n, &mut w), OK);
    assert_eq!(ferrotls_session_feed(to, buf.as_ptr(), w), OK);
    assert!(ferrotls_session_advance(to) >= OK);
}

#[test]
fn null_and_bad_arguments_are_rejected_not_crashed() {
    unsafe {
        assert_eq!(ferrotls_roots_new(null_mut()), ERR_ARGUMENT);
        assert_eq!(ferrotls_client_session_new(null_mut(), std::ptr::null(), null_mut()), ERR_ARGUMENT);
        assert_eq!(ferrotls_session_feed(null_mut(), std::ptr::null(), 1), ERR_ARGUMENT);
        assert_eq!(ferrotls_session_read(null_mut(), null_mut(), 0, null_mut()), ERR_ARGUMENT);
        assert_eq!(ferrotls_server_config_new(std::ptr::null(), 4, std::ptr::null(), 4, null_mut()), ERR_ARGUMENT);
        // freeing NULL is always fine
        ferrotls_session_free(null_mut());
        ferrotls_roots_free(null_mut());
        ferrotls_client_config_free(null_mut());
        ferrotls_server_config_free(null_mut());
    }
}

#[test]
fn garbage_pem_is_a_config_error_and_sets_the_last_error_text() {
    unsafe {
        let junk = b"not a pem";
        let mut out = null_mut();
        let rc = ferrotls_server_config_new(junk.as_ptr(), junk.len(), junk.as_ptr(), junk.len(), &mut out);
        assert!(rc < 0 && out.is_null());
        let mut needed = 0usize;
        assert_eq!(ferrotls_last_error_message(null_mut(), 0, &mut needed), ERR_BUFFER_TOO_SMALL);
        assert!(needed > 0);
    }
}

#[test]
fn handshake_data_and_frozen_configuration() {
    let (ca, ca_key) = identity::local_ca("ffi test CA", &["localhost"]).unwrap();
    let (cert, key) = identity::issue(&ca, &ca_key, &["localhost"]).unwrap();
    unsafe {
        let mut roots = null_mut();
        assert_eq!(ferrotls_roots_new(&mut roots), OK);
        let (mut added, mut skipped) = (0usize, 0usize);
        assert_eq!(ferrotls_roots_add_pem(roots, ca.as_ptr(), ca.len(), &mut added, &mut skipped), OK);
        assert_eq!((added, skipped), (1, 0));
        let mut ccfg = null_mut();
        assert_eq!(ferrotls_client_config_new(roots, &mut ccfg), OK);
        let mut scfg = null_mut();
        assert_eq!(ferrotls_server_config_new(cert.as_ptr(), cert.len(), key.as_ptr(), key.len(), &mut scfg), OK);

        let name = CString::new("localhost").unwrap();
        let (mut c, mut s) = (null_mut(), null_mut());
        assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
        assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
        // the first session froze both configurations
        assert_eq!(ferrotls_client_config_set_tls13_only(ccfg), ERR_STATE);
        assert_eq!(ferrotls_server_config_set_tls13_only(scfg), ERR_STATE);
        // a configuration may be freed while its session lives
        ferrotls_client_config_free(ccfg);
        ferrotls_server_config_free(scfg);
        ferrotls_roots_free(roots);

        assert!(ferrotls_session_advance(c) >= OK);
        for _ in 0..8 {
            pump(c, s);
            pump(s, c);
        }
        assert_eq!(ferrotls_session_is_handshaking(c), 0);
        assert_eq!(ferrotls_session_is_handshaking(s), 0);

        let msg = b"hello over the C ABI";
        assert_eq!(ferrotls_session_write(c, msg.as_ptr(), msg.len()), OK);
        pump(c, s);
        let mut got = [0u8; 64];
        let mut n = 0usize;
        assert_eq!(ferrotls_session_read(s, got.as_mut_ptr(), got.len(), &mut n), OK);
        assert_eq!(&got[..n], msg);

        ferrotls_session_free(c);
        ferrotls_session_free(s);
    }
}

// ------------------------------------------------------------------------------------------------ session cache and client certificate resolver

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Pick {
    calls: AtomicUsize,
    sig_algs_seen: AtomicUsize,
    id: *const FerroTlsIdentity, // NULL = send no certificate
}

unsafe extern "C" fn pick_cb(user: *mut c_void, sig_algs: *const u16, n_sig: usize, _auth: *const *const u8, _lens: *const usize, _n_auth: usize) -> *const FerroTlsIdentity {
    let p = &*(user as *const Pick);
    p.calls.fetch_add(1, Ordering::SeqCst);
    if n_sig > 0 && !sig_algs.is_null() {
        p.sig_algs_seen.store(n_sig, Ordering::SeqCst);
    }
    p.id
}

/// Drives a handshake; returns the status of the first failing advance, or OK.
unsafe fn drive(c: *mut FerroTlsSession, s: *mut FerroTlsSession) -> i32 {
    for _ in 0..10 {
        for (from, to) in [(c, s), (s, c)] {
            let n = ferrotls_session_output_len(from);
            if n > 0 {
                let mut buf = vec![0u8; n];
                let mut w = 0usize;
                assert_eq!(ferrotls_session_take_output(from, buf.as_mut_ptr(), n, &mut w), OK);
                let r = ferrotls_session_feed(to, buf.as_ptr(), w);
                if r < OK {
                    return r;
                }
            }
            let r = ferrotls_session_advance(to);
            if r < OK {
                return r;
            }
        }
        if ferrotls_session_is_handshaking(c) == 0 && ferrotls_session_is_handshaking(s) == 0 {
            return OK;
        }
    }
    OK
}

#[test]
fn client_certificate_resolver_callback_and_session_cache_through_the_c_abi() {
    let (ca, ca_key) = identity::local_ca("ffi resolver CA", &["localhost"]).unwrap();
    let (cert, key) = identity::issue(&ca, &ca_key, &["localhost"]).unwrap();
    unsafe {
        let mut roots = null_mut();
        assert_eq!(ferrotls_roots_new(&mut roots), OK);
        let (mut a, mut k) = (0usize, 0usize);
        assert_eq!(ferrotls_roots_add_pem(roots, ca.as_ptr(), ca.len(), &mut a, &mut k), OK);

        // argument checks
        assert_eq!(ferrotls_identity_from_pem(cert.as_ptr(), cert.len(), key.as_ptr(), key.len(), null_mut()), ERR_ARGUMENT);
        let mut bad = null_mut();
        assert_ne!(ferrotls_identity_from_pem(b"nope".as_ptr(), 4, key.as_ptr(), key.len(), &mut bad), OK);
        assert!(bad.is_null());
        ferrotls_identity_free(null_mut());
        assert_eq!(ferrotls_server_config_enable_session_cache(null_mut(), 8, 0, 0), ERR_ARGUMENT);

        let mut id = null_mut();
        assert_eq!(ferrotls_identity_from_pem(cert.as_ptr(), cert.len(), key.as_ptr(), key.len(), &mut id), OK);

        let name = CString::new("localhost").unwrap();
        for (identity, expect_ok) in [(id as *const FerroTlsIdentity, true), (std::ptr::null(), false)] {
            let pick = Pick { calls: AtomicUsize::new(0), sig_algs_seen: AtomicUsize::new(0), id: identity };
            let mut scfg = null_mut();
            assert_eq!(ferrotls_server_config_new(cert.as_ptr(), cert.len(), key.as_ptr(), key.len(), &mut scfg), OK);
            assert_eq!(ferrotls_server_config_set_client_auth(scfg, roots, 0), OK);
            {
                // capacity 0 is refused; as with every setter, an error leaves that configuration unusable
                let mut tmp = null_mut();
                assert_eq!(ferrotls_server_config_new(cert.as_ptr(), cert.len(), key.as_ptr(), key.len(), &mut tmp), OK);
                assert_eq!(ferrotls_server_config_enable_session_cache(tmp, 0, 0, 0), ERR_CONFIG);
                assert_eq!(ferrotls_server_config_enable_session_cache(tmp, 4, 0, 0), ERR_STATE);
                ferrotls_server_config_free(tmp);
            }
            assert_eq!(ferrotls_server_config_enable_session_cache(scfg, 16, 1, 600), OK);
            let mut ccfg = null_mut();
            assert_eq!(ferrotls_client_config_new(roots, &mut ccfg), OK);
            assert_eq!(ferrotls_client_config_set_cert_resolver(ccfg, None, null_mut()), ERR_ARGUMENT);
            assert_eq!(ferrotls_client_config_set_cert_resolver(ccfg, Some(pick_cb), &pick as *const Pick as *mut c_void), OK);

            let (mut c, mut s) = (null_mut(), null_mut());
            assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
            assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
            // frozen now
            assert_eq!(ferrotls_client_config_set_cert_resolver(ccfg, Some(pick_cb), std::ptr::null_mut()), ERR_STATE);
            assert_eq!(ferrotls_server_config_enable_session_cache(scfg, 16, 1, 600), ERR_STATE);
            let r = drive(c, s);
            assert_eq!(pick.calls.load(Ordering::SeqCst), 1, "the resolver is asked exactly once");
            assert!(pick.sig_algs_seen.load(Ordering::SeqCst) > 0);
            if expect_ok {
                assert_eq!(r, OK);
                assert_eq!(ferrotls_session_is_handshaking(s), 0);
                assert!(ferrotls_session_peer_certificate_count(s) >= 1, "the server saw the client certificate");
            } else {
                assert!(r < OK, "a required client certificate that is not sent must fail the handshake");
            }
            ferrotls_session_free(c);
            ferrotls_session_free(s);
            ferrotls_client_config_free(ccfg);
            ferrotls_server_config_free(scfg);
        }
        // the identity outlives configurations; freeing it last is fine
        ferrotls_identity_free(id);
        ferrotls_roots_free(roots);
    }
}

#[test]
fn add_identity_pem_offers_an_extra_identity_and_session_cache_resumes() {
    let (ca, ca_key) = identity::local_ca("ffi add-identity CA", &["localhost"]).unwrap();
    let (cert, key) = identity::issue(&ca, &ca_key, &["localhost"]).unwrap();
    unsafe {
        let mut roots = null_mut();
        assert_eq!(ferrotls_roots_new(&mut roots), OK);
        let (mut a, mut k) = (0usize, 0usize);
        assert_eq!(ferrotls_roots_add_pem(roots, ca.as_ptr(), ca.len(), &mut a, &mut k), OK);
        let name = CString::new("localhost").unwrap();

        // 1. an identity added with add_identity_pem is presented to a server that requires one
        // (no tickets are issued when client authentication is used, so this connection does not resume)
        {
            let mut tmp = null_mut();
            assert_eq!(ferrotls_client_config_new(roots, &mut tmp), OK);
            assert_eq!(ferrotls_client_config_add_identity_pem(tmp, cert.as_ptr(), cert.len(), b"junk".as_ptr(), 4), ERR_CONFIG);
            ferrotls_client_config_free(tmp);
            let mut scfg = null_mut();
            assert_eq!(ferrotls_server_config_new(cert.as_ptr(), cert.len(), key.as_ptr(), key.len(), &mut scfg), OK);
            assert_eq!(ferrotls_server_config_set_client_auth(scfg, roots, 0), OK);
            let mut ccfg = null_mut();
            assert_eq!(ferrotls_client_config_new(roots, &mut ccfg), OK);
            assert_eq!(ferrotls_client_config_add_identity_pem(ccfg, cert.as_ptr(), cert.len(), key.as_ptr(), key.len()), OK);
            let (mut c, mut s) = (null_mut(), null_mut());
            assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
            assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
            assert_eq!(drive(c, s), OK);
            assert!(ferrotls_session_peer_certificate_count(s) >= 1);
            ferrotls_session_free(c);
            ferrotls_session_free(s);
            ferrotls_client_config_free(ccfg);
            ferrotls_server_config_free(scfg);
        }

        // 2. the server-side session cache resumes a second connection
        let mut scfg = null_mut();
        assert_eq!(ferrotls_server_config_new(cert.as_ptr(), cert.len(), key.as_ptr(), key.len(), &mut scfg), OK);
        assert_eq!(ferrotls_server_config_enable_session_cache(scfg, 4, 0, 0), OK);
        let mut ccfg = null_mut();
        assert_eq!(ferrotls_client_config_new(roots, &mut ccfg), OK);
        for round in 0..2 {
            let (mut c, mut s) = (null_mut(), null_mut());
            assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
            assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
            assert_eq!(drive(c, s), OK);
            // tickets arrive after the handshake
            pump(s, c);
            pump(c, s);
            assert_eq!(ferrotls_session_resumed(c), (round == 1) as i32, "round {round}");
            ferrotls_session_free(c);
            ferrotls_session_free(s);
        }
        ferrotls_client_config_free(ccfg);
        ferrotls_server_config_free(scfg);
        ferrotls_roots_free(roots);
    }
}

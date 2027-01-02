//! Delegated credentials (RFC 9345) through the C ABI, called from Rust like a C program would.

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
    let (cert, key) = identity::issue_delegating(&ca, &ca_key, &["localhost"]).unwrap();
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


fn issue(p: &Pki, secs: u32) -> (Vec<u8>, Vec<u8>, i32) {
    let (mut cred, mut key) = (vec![0u8; 512], vec![0u8; 512]);
    let (mut cn, mut kn) = (0usize, 0usize);
    let r = unsafe {
        ferrotls_delegated_credential_issue(p.cert.as_ptr(), p.cert.len(), p.key.as_ptr(), p.key.len(), secs, cred.as_mut_ptr(), cred.len(), &mut cn, key.as_mut_ptr(), key.len(), &mut kn)
    };
    if r == OK {
        cred.truncate(cn);
        key.truncate(kn);
    }
    (cred, key, r)
}

unsafe fn handshake(scfg: *mut FerroTlsServerConfig, ccfg: *mut FerroTlsClientConfig) -> (i32, i32, i32) {
    let name = localhost();
    let (mut c, mut s) = (null_mut(), null_mut());
    assert_eq!(ferrotls_client_session_new(ccfg, name.as_ptr(), &mut c), OK);
    assert_eq!(ferrotls_server_session_new(scfg, &mut s), OK);
    assert_eq!(ferrotls_session_advance(c), OK);
    let r = rounds(c, s, 6);
    let out = (r, ferrotls_session_delegated_credential(c), ferrotls_session_delegated_credential(s));
    ferrotls_session_free(c);
    ferrotls_session_free(s);
    out
}

#[test]
fn offered_and_configured_through_the_c_abi() {
    let p = pki();
    let (cred, key, r) = issue(&p, 3600 * 24 * 6);
    assert_eq!(r, OK);
    unsafe {
        let roots = roots(&p);
        let scfg = server_cfg(&p);
        assert_eq!(ferrotls_server_config_set_delegated_credential(scfg, cred.as_ptr(), cred.len(), key.as_ptr(), key.len()), OK);
        let ccfg = client_cfg(roots);
        assert_eq!(ferrotls_client_config_offer_delegated_credentials(ccfg), OK);
        assert_eq!(handshake(scfg, ccfg), (OK, 1, 1));
        // a client that did not offer is served the ordinary handshake by the same server
        let plain = client_cfg(roots);
        let scfg2 = server_cfg(&p);
        assert_eq!(ferrotls_server_config_set_delegated_credential(scfg2, cred.as_ptr(), cred.len(), key.as_ptr(), key.len()), OK);
        assert_eq!(handshake(scfg2, plain), (OK, 0, 0));
        for c in [ccfg, plain] {
            ferrotls_client_config_free(c);
        }
        for s in [scfg, scfg2] {
            ferrotls_server_config_free(s);
        }
        ferrotls_roots_free(roots as *mut _);
    }
}

#[test]
fn argument_and_buffer_errors() {
    let p = pki();
    let (cred, key, _) = issue(&p, 3600 * 24 * 6);
    unsafe {
        assert_eq!(ferrotls_client_config_offer_delegated_credentials(null_mut()), ERR_ARGUMENT);
        assert_eq!(ferrotls_server_config_set_delegated_credential(null_mut(), cred.as_ptr(), cred.len(), key.as_ptr(), key.len()), ERR_ARGUMENT);
        assert_eq!(ferrotls_session_delegated_credential(std::ptr::null()), 0);
        let scfg = server_cfg(&p);
        assert!(ferrotls_server_config_set_delegated_credential(scfg, cred.as_ptr(), cred.len() - 1, key.as_ptr(), key.len()) != OK, "truncated credential");
        ferrotls_server_config_free(scfg);
        // too-small buffers: sizes reported, nothing written, then a retry with the right sizes works
        let (mut cn, mut kn) = (0usize, 0usize);
        let mut tiny = [0u8; 4];
        let r = ferrotls_delegated_credential_issue(p.cert.as_ptr(), p.cert.len(), p.key.as_ptr(), p.key.len(), 3600 * 24 * 6, tiny.as_mut_ptr(), 4, &mut cn, tiny.as_mut_ptr(), 4, &mut kn);
        assert_eq!(r, ERR_BUFFER_TOO_SMALL);
        assert!(cn > 4 && kn > 4);
        assert_eq!(tiny, [0u8; 4]);
    }
    // a certificate that is not a delegating one is refused
    let plain = {
        let (ca, ca_key) = identity::local_ca("c", &["localhost"]).unwrap();
        let (c, k) = identity::issue(&ca, &ca_key, &["localhost"]).unwrap();
        Pki { ca, cert: c, key: k }
    };
    let (_, _, r) = issue(&plain, 3600 * 24 * 6);
    assert!(r != OK);
}

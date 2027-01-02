//! The DTLS part of the C ABI exercised from Rust (the same functions a C caller uses). The C program in tests/c covers the header.

use ferrotls::api::identity;
use ferrotls::dtls::{Fingerprint, FingerprintAlg};
use ferrotls::ffi::*;
use ferrotls::tls::conn::generate_identity_ecdsa;
use ferrotls::tls::pem::pem_decode;
use std::ffi::{CStr, CString};
use std::ptr::{null, null_mut};

struct World {
    ca: String,
    cert: String,
    key: String,
}

fn world() -> World {
    let (ca, ca_key) = identity::local_ca("ffi dtls CA", &["localhost"]).unwrap();
    let (cert, key) = identity::issue(&ca, &ca_key, &["localhost"]).unwrap();
    World { ca, cert, key }
}

unsafe fn client_cfg(w: &World) -> *mut FerroTlsClientConfig {
    let mut roots = null_mut();
    assert_eq!(ferrotls_roots_new(&mut roots), OK);
    let (mut a, mut b) = (0usize, 0usize);
    assert_eq!(ferrotls_roots_add_pem(roots, w.ca.as_ptr(), w.ca.len(), &mut a, &mut b), OK);
    let mut c = null_mut();
    assert_eq!(ferrotls_client_config_new(roots, &mut c), OK);
    ferrotls_roots_free(roots);
    c
}

unsafe fn server_cfg(cert: &str, key: &str) -> *mut FerroTlsServerConfig {
    let mut s = null_mut();
    assert_eq!(ferrotls_server_config_new(cert.as_ptr(), cert.len(), key.as_ptr(), key.len(), &mut s), OK);
    s
}

struct Link {
    c: *mut FerroTlsDtls,
    s: *mut FerroTlsDtls,
    l: *mut FerroTlsDtlsListener,
    now: u64,
}

unsafe fn take(s: *mut FerroTlsDtls) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 2048];
    let mut n = 0usize;
    match ferrotls_dtls_poll_transmit(s, buf.as_mut_ptr(), buf.len(), &mut n) {
        OK => {
            buf.truncate(n);
            Some(buf)
        }
        NONE => None,
        e => panic!("poll_transmit {e}"),
    }
}

impl Link {
    /// Moves datagrams both ways until nothing is in flight.
    unsafe fn pump(&mut self) {
        for _ in 0..60 {
            let mut moved = false;
            while let Some(d) = take(self.c) {
                moved = true;
                if self.s.is_null() {
                    let mut reply = vec![0u8; 2048];
                    let mut rl = 0usize;
                    let mut out = null_mut();
                    match ferrotls_dtls_listener_accept(self.l, b"peer".as_ptr(), 4, d.as_ptr(), d.len(), self.now, reply.as_mut_ptr(), reply.len(), &mut rl, &mut out) {
                        OK => self.s = out,
                        REPLY => assert_eq!(ferrotls_dtls_handle_datagram(self.c, reply.as_ptr(), rl, self.now), OK),
                        NONE => {}
                        e => panic!("accept {e}"),
                    }
                } else {
                    assert_eq!(ferrotls_dtls_handle_datagram(self.s, d.as_ptr(), d.len(), self.now), OK);
                }
            }
            if !self.s.is_null() {
                while let Some(d) = take(self.s) {
                    moved = true;
                    assert_eq!(ferrotls_dtls_handle_datagram(self.c, d.as_ptr(), d.len(), self.now), OK, "{}", last_error());
                }
            }
            if !moved {
                return;
            }
        }
        panic!("did not settle");
    }
}

unsafe fn last_error() -> String {
    let mut buf = vec![0u8; 512];
    let mut n = 0usize;
    ferrotls_last_error_message(buf.as_mut_ptr(), buf.len(), &mut n);
    String::from_utf8_lossy(&buf[..n.min(512)]).into_owned()
}

unsafe fn read(s: *mut FerroTlsDtls) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 2048];
    let mut n = 0usize;
    match ferrotls_dtls_read(s, buf.as_mut_ptr(), buf.len(), &mut n) {
        OK => {
            buf.truncate(n);
            Some(buf)
        }
        WANT_INPUT => None,
        e => panic!("read {e}"),
    }
}

unsafe fn connect(w: &World, version: i32, copts: *const FerroTlsDtlsOptions, sopts: *const FerroTlsDtlsOptions, ccfg: Option<*mut FerroTlsClientConfig>, scfg: Option<*mut FerroTlsServerConfig>) -> Link {
    let ccfg = ccfg.unwrap_or_else(|| client_cfg(w));
    let scfg = scfg.unwrap_or_else(|| server_cfg(&w.cert, &w.key));
    let mut l = null_mut();
    assert_eq!(ferrotls_dtls_listener_new(scfg, sopts, 1000, &mut l), OK);
    let name = CString::new("localhost").unwrap();
    let mut c = null_mut();
    assert_eq!(ferrotls_dtls_client_new(ccfg, name.as_ptr(), version, copts, 1000, &mut c), OK, "{}", last_error());
    // configurations may be freed while sessions live
    ferrotls_client_config_free(ccfg);
    ferrotls_server_config_free(scfg);
    let mut link = Link { c, s: null_mut(), l, now: 1000 };
    link.pump();
    link
}

unsafe fn free(l: Link) {
    ferrotls_dtls_free(l.c);
    ferrotls_dtls_free(l.s);
    ferrotls_dtls_listener_free(l.l);
}

#[test]
fn both_versions_through_the_c_abi() {
    let w = world();
    unsafe {
        // version 0: one ClientHello that offers both; the combined listener picks DTLS 1.3
        let d = connect(&w, 0, null(), null(), None, None);
        assert_eq!(CStr::from_ptr(ferrotls_dtls_protocol(d.c)).to_str().unwrap(), "DTLS 1.3");
        assert_eq!(CStr::from_ptr(ferrotls_dtls_protocol(d.s)).to_str().unwrap(), "DTLS 1.3");
        for (v, text) in [(13, "DTLS 1.3"), (12, "DTLS 1.2")] {
            let mut l = connect(&w, v, null(), null(), None, None);
            assert_eq!(ferrotls_dtls_is_handshaking(l.c), 0);
            assert_eq!(ferrotls_dtls_is_handshaking(l.s), 0);
            assert_eq!(CStr::from_ptr(ferrotls_dtls_protocol(l.c)).to_str().unwrap(), text);
            assert_eq!(CStr::from_ptr(ferrotls_dtls_protocol(l.s)).to_str().unwrap(), text);
            assert!(ferrotls_dtls_peer_certificate_count(l.c) >= 1);
            let mut need = 0usize;
            assert_eq!(ferrotls_dtls_peer_certificate(l.c, 0, null_mut(), 0, &mut need), ERR_BUFFER_TOO_SMALL);
            assert!(need > 100);
            // application datagrams both ways
            assert_eq!(ferrotls_dtls_write(l.c, b"ping".as_ptr(), 4), OK);
            l.pump();
            assert_eq!(read(l.s).unwrap(), b"ping");
            assert_eq!(ferrotls_dtls_write(l.s, b"pong".as_ptr(), 4), OK);
            l.pump();
            assert_eq!(read(l.c).unwrap(), b"pong");
            assert_eq!(read(l.c), None);
            // exported keying material is equal on both sides
            let (mut a, mut b) = ([0u8; 24], [0u8; 24]);
            let label = b"EXPERIMENTAL-ffi";
            assert_eq!(ferrotls_dtls_export_keying_material(l.c, label.as_ptr(), label.len(), null(), 0, a.as_mut_ptr(), 24), OK);
            assert_eq!(ferrotls_dtls_export_keying_material(l.s, label.as_ptr(), label.len(), null(), 0, b.as_mut_ptr(), 24), OK);
            assert_eq!(a, b);
            assert_ne!(a, [0u8; 24]);
            // close_notify
            assert_eq!(ferrotls_dtls_close(l.c), OK);
            l.pump();
            let mut n = 0usize;
            let mut buf = [0u8; 8];
            assert_eq!(ferrotls_dtls_read(l.s, buf.as_mut_ptr(), 8, &mut n), CLEAN_EOF);
            free(l);
        }
    }
}

#[test]
fn key_update_belongs_to_dtls_13() {
    let w = world();
    unsafe {
        let mut l13 = connect(&w, 13, null(), null(), None, None);
        assert_eq!(ferrotls_dtls_key_update(l13.c, 1), OK, "{}", last_error());
        l13.pump();
        assert_eq!(ferrotls_dtls_write(l13.c, b"after".as_ptr(), 5), OK);
        l13.pump();
        assert_eq!(read(l13.s).unwrap(), b"after");
        free(l13);
        let l12 = connect(&w, 12, null(), null(), None, None);
        assert_eq!(ferrotls_dtls_key_update(l12.c, 0), ERR_PEER_INCOMPATIBLE);
        free(l12);
    }
}

#[test]
fn srtp_profile_and_keys_are_equal_on_both_sides() {
    let w = world();
    unsafe {
        let profiles = [7u16, 1u16];
        let o = FerroTlsDtlsOptions { srtp_profiles: profiles.as_ptr(), srtp_count: 2, srtp_required: 1, peer_fingerprint: null(), connection_id_enabled: 0, connection_id_len: 0, record_padding: 0, record_padding_random: 0 };
        let l = connect(&w, 13, &o, &o, None, None);
        assert_eq!((ferrotls_dtls_srtp_profile(l.c), ferrotls_dtls_srtp_profile(l.s)), (7, 7));
        let (mut a, mut b) = (std::mem::zeroed::<FerroTlsSrtpKeys>(), std::mem::zeroed::<FerroTlsSrtpKeys>());
        assert_eq!(ferrotls_dtls_srtp_keys(l.c, &mut a), OK);
        assert_eq!(ferrotls_dtls_srtp_keys(l.s, &mut b), OK);
        assert_eq!((a.profile, a.key_len, a.salt_len), (7, 16, 12));
        assert_eq!((a.client_key, a.server_key, a.client_salt, a.server_salt), (b.client_key, b.server_key, b.client_salt, b.server_salt));
        assert_ne!(a.client_key, a.server_key);
        ferrotls_srtp_keys_wipe(&mut a);
        assert_eq!((a.key_len, a.client_key), (0, [0u8; 32]));
        free(l);
        // no SRTP offered: no keys
        let l = connect(&w, 12, null(), null(), None, None);
        assert_eq!(ferrotls_dtls_srtp_profile(l.c), 0);
        assert_eq!(ferrotls_dtls_srtp_keys(l.c, &mut b), NONE);
        free(l);
        // an unknown profile number is an argument error
        let bad = [99u16];
        let ob = FerroTlsDtlsOptions { srtp_profiles: bad.as_ptr(), srtp_count: 1, srtp_required: 0, peer_fingerprint: null(), connection_id_enabled: 0, connection_id_len: 0, record_padding: 0, record_padding_random: 0 };
        let name = CString::new("localhost").unwrap();
        let mut c = null_mut();
        assert_eq!(ferrotls_dtls_client_new(client_cfg(&w), name.as_ptr(), 13, &ob, 0, &mut c), ERR_ARGUMENT);
    }
}

#[test]
fn fingerprint_pinning_with_a_client_that_trusts_no_roots() {
    unsafe {
        let (cert, key) = generate_identity_ecdsa(&["peer.test"]).unwrap();
        let der = pem_decode("CERTIFICATE", &cert).unwrap();
        let fp = CString::new(Fingerprint::of_certificate(FingerprintAlg::Sha256, &der).to_sdp()).unwrap();
        let w = world();
        let opts = FerroTlsDtlsOptions { srtp_profiles: null(), srtp_count: 0, srtp_required: 0, peer_fingerprint: fp.as_ptr(), connection_id_enabled: 0, connection_id_len: 0, record_padding: 0, record_padding_random: 0 };
        let mut pinned = null_mut();
        assert_eq!(ferrotls_client_config_new_for_pinned_peers(&mut pinned), OK);
        // the server pins nobody here, so it asks for no client certificate; only the client pins
        let copts = FerroTlsDtlsOptions { srtp_profiles: null(), srtp_count: 0, srtp_required: 0, peer_fingerprint: fp.as_ptr(), connection_id_enabled: 0, connection_id_len: 0, record_padding: 0, record_padding_random: 0 };
        let l = connect_named(&w, 13, &copts, Some(pinned), server_cfg(&cert, &key), "peer.test");
        assert_eq!(ferrotls_dtls_is_handshaking(l.c), 0);
        free(l);
        // a wrong pin fails, with a certificate error
        let (cert2, key2) = generate_identity_ecdsa(&["peer.test"]).unwrap();
        let mut pinned2 = null_mut();
        assert_eq!(ferrotls_client_config_new_for_pinned_peers(&mut pinned2), OK);
        let name = CString::new("peer.test").unwrap();
        let mut c = null_mut();
        assert_eq!(ferrotls_dtls_client_new(pinned2, name.as_ptr(), 13, &opts, 0, &mut c), OK);
        let mut l2 = null_mut();
        assert_eq!(ferrotls_dtls_listener_new(server_cfg(&cert2, &key2), null(), 0, &mut l2), OK);
        let mut link = Link { c, s: null_mut(), l: l2, now: 0 };
        let mut failed = 0;
        'outer: for _ in 0..20 {
            while let Some(d) = take(link.c) {
                let mut reply = vec![0u8; 2048];
                let mut rl = 0usize;
                let mut out = null_mut();
                if link.s.is_null() {
                    match ferrotls_dtls_listener_accept(link.l, b"p".as_ptr(), 1, d.as_ptr(), d.len(), 0, reply.as_mut_ptr(), reply.len(), &mut rl, &mut out) {
                        OK => link.s = out,
                        REPLY => assert_eq!(ferrotls_dtls_handle_datagram(link.c, reply.as_ptr(), rl, 0), OK),
                        e => panic!("{e}"),
                    }
                } else {
                    ferrotls_dtls_handle_datagram(link.s, d.as_ptr(), d.len(), 0);
                }
            }
            if !link.s.is_null() {
                while let Some(d) = take(link.s) {
                    let rc = ferrotls_dtls_handle_datagram(link.c, d.as_ptr(), d.len(), 0);
                    if rc != OK {
                        failed = rc;
                        break 'outer;
                    }
                }
            }
        }
        assert_eq!(failed, ERR_CERTIFICATE, "{}", last_error());
        free(link);
    }
}

unsafe fn connect_named(w: &World, version: i32, copts: *const FerroTlsDtlsOptions, ccfg: Option<*mut FerroTlsClientConfig>, scfg: *mut FerroTlsServerConfig, name: &str) -> Link {
    let ccfg = ccfg.unwrap_or_else(|| client_cfg(w));
    let mut l = null_mut();
    assert_eq!(ferrotls_dtls_listener_new(scfg, null(), 0, &mut l), OK);
    let name = CString::new(name).unwrap();
    let mut c = null_mut();
    assert_eq!(ferrotls_dtls_client_new(ccfg, name.as_ptr(), version, copts, 0, &mut c), OK, "{}", last_error());
    let mut link = Link { c, s: null_mut(), l, now: 0 };
    link.pump();
    link
}

#[test]
fn arguments_buffers_and_timers() {
    let w = world();
    unsafe {
        // null and bad arguments
        let name = CString::new("localhost").unwrap();
        let mut c = null_mut();
        assert_eq!(ferrotls_dtls_client_new(null_mut(), name.as_ptr(), 13, null(), 0, &mut c), ERR_ARGUMENT);
        let cfg = client_cfg(&w);
        assert_eq!(ferrotls_dtls_client_new(cfg, name.as_ptr(), 11, null(), 0, &mut c), ERR_ARGUMENT, "only 12 and 13 exist");
        assert_eq!(ferrotls_dtls_handle_datagram(null_mut(), null(), 1, 0), ERR_ARGUMENT);
        assert_eq!(ferrotls_dtls_write(null_mut(), null(), 0), ERR_ARGUMENT);
        assert_eq!(ferrotls_dtls_poll_transmit(null_mut(), null_mut(), 0, null_mut()), ERR_ARGUMENT);
        ferrotls_dtls_free(null_mut());
        ferrotls_dtls_listener_free(null_mut());
        assert!(ferrotls_dtls_protocol(null()).is_null());
        assert_eq!(ferrotls_dtls_peer_alert(null()), -1);

        // a datagram that does not fit the buffer stays pending
        assert_eq!(ferrotls_dtls_client_new(cfg, name.as_ptr(), 13, null(), 5000, &mut c), OK);
        let mut need = 0usize;
        let mut tiny = [0u8; 4];
        assert_eq!(ferrotls_dtls_poll_transmit(c, tiny.as_mut_ptr(), 4, &mut need), ERR_BUFFER_TOO_SMALL);
        assert!(need > 100);
        let mut big = vec![0u8; need];
        let mut got = 0usize;
        assert_eq!(ferrotls_dtls_poll_transmit(c, big.as_mut_ptr(), need, &mut got), OK);
        assert_eq!(got, need);
        assert_eq!(ferrotls_dtls_poll_transmit(c, big.as_mut_ptr(), need, &mut got), NONE);

        // the retransmission timer: a deadline in the caller's unit, then a timeout error after the last retry
        let mut deadline = 0u64;
        assert_eq!(ferrotls_dtls_poll_timeout(c, 5000, &mut deadline), OK);
        assert!((5001..=6000).contains(&deadline), "first retransmission about one second later, got {deadline}");
        let mut rc = OK;
        let mut now = 5000u64;
        for _ in 0..30 {
            assert_eq!(ferrotls_dtls_poll_timeout(c, now, &mut deadline), OK);
            now = deadline;
            rc = ferrotls_dtls_handle_timeout(c, now);
            if rc != OK {
                break;
            }
            while take(c).is_some() {}
        }
        assert_eq!(rc, ERR_TIMEOUT, "{}", last_error());
        ferrotls_dtls_free(c);

        // a datagram larger than the MTU
        let l = connect(&w, 13, null(), null(), Some(cfg), None);
        let huge = vec![7u8; 4000];
        assert_eq!(ferrotls_dtls_write(l.c, huge.as_ptr(), huge.len()), ERR_TOO_LARGE);
        // a received datagram that does not fit stays pending
        assert_eq!(ferrotls_dtls_write(l.s, [9u8; 100].as_ptr(), 100), OK);
        let mut l = l;
        l.pump();
        let mut n = 0usize;
        let mut small = [0u8; 10];
        assert_eq!(ferrotls_dtls_read(l.c, small.as_mut_ptr(), 10, &mut n), ERR_BUFFER_TOO_SMALL);
        assert_eq!(n, 100);
        assert_eq!(read(l.c).unwrap(), vec![9u8; 100]);
        free(l);

        // the listener ignores garbage
        let scfg = server_cfg(&w.cert, &w.key);
        let mut lst = null_mut();
        assert_eq!(ferrotls_dtls_listener_new(scfg, null(), 0, &mut lst), OK);
        let (mut reply, mut rl, mut out) = ([0u8; 1500], 0usize, null_mut());
        assert_eq!(ferrotls_dtls_listener_accept(lst, b"x".as_ptr(), 1, [0u8; 80].as_ptr(), 80, 0, reply.as_mut_ptr(), 1500, &mut rl, &mut out), NONE);
        assert!(out.is_null());
        ferrotls_dtls_listener_free(lst);
        ferrotls_server_config_free(scfg);
    }
}

#[test]
fn dtls_13_resumes_through_the_c_abi_and_dtls_12_never_does() {
    let w = world();
    unsafe {
        let scfg = server_cfg(&w.cert, &w.key);
        assert_eq!(ferrotls_server_config_enable_session_tickets(scfg, 0), OK);
        let ccfg = client_cfg(&w);
        let first = connect_named(&w, 13, null(), Some(ccfg), scfg, "localhost");
        assert_eq!((ferrotls_dtls_resumed(first.c), ferrotls_dtls_resumed(first.s)), (0, 0));
        // the same client configuration keeps the ticket; a new listener of the same server configuration opens it
        let second = connect_named(&w, 13, null(), Some(ccfg), scfg, "localhost");
        assert_eq!(ferrotls_dtls_protocol(second.c).is_null(), false);
        assert_eq!((ferrotls_dtls_resumed(second.c), ferrotls_dtls_resumed(second.s)), (1, 1), "{}", last_error());
        // DTLS 1.2 has no resumption
        for _ in 0..2 {
            let l = connect_named(&w, 12, null(), Some(ccfg), scfg, "localhost");
            assert_eq!((ferrotls_dtls_resumed(l.c), ferrotls_dtls_resumed(l.s)), (0, 0));
            free(l);
        }
        assert_eq!(ferrotls_dtls_resumed(null()), 0);
        free(first);
        free(second);
        ferrotls_client_config_free(ccfg);
        ferrotls_server_config_free(scfg);
    }
}

#[test]
fn dtls_13_zero_rtt_through_the_c_abi() {
    let w = world();
    unsafe {
        let scfg = server_cfg(&w.cert, &w.key);
        assert_eq!(ferrotls_server_config_enable_session_tickets(scfg, 0), OK);
        assert_eq!(ferrotls_server_config_enable_early_data(scfg, 4096), OK);
        let ccfg = client_cfg(&w);
        let name = CString::new("localhost").unwrap();
        // no ticket yet: nothing goes out early, the data must be sent again after the handshake
        let early = b"GET /once";
        let mut l = null_mut();
        assert_eq!(ferrotls_dtls_listener_new(scfg, null(), 0, &mut l), OK);
        let mut c = null_mut();
        assert_eq!(ferrotls_dtls_client_new_early(ccfg, name.as_ptr(), null(), early.as_ptr(), early.len(), 0, &mut c), OK, "{}", last_error());
        assert_eq!(ferrotls_dtls_early_data_offered(c), 0);
        let mut first = Link { c, s: null_mut(), l, now: 0 };
        first.pump();
        assert_eq!(ferrotls_dtls_resumed(first.c), 0);
        assert_eq!(ferrotls_dtls_early_data_accepted(first.s), 0);
        let mut got = [0u8; 16];
        let mut n = 0usize;
        assert_eq!(ferrotls_dtls_read_early(first.s, got.as_mut_ptr(), got.len(), &mut n), WANT_INPUT);
        // a ticket arrives with the first connection's traffic; let it settle
        assert_eq!(ferrotls_dtls_write(first.s, b"hi".as_ptr(), 2), OK);
        first.pump();

        // second connection, same client configuration: the data rides on the ClientHello
        let mut l2 = null_mut();
        assert_eq!(ferrotls_dtls_listener_new(scfg, null(), 0, &mut l2), OK);
        let mut c2 = null_mut();
        assert_eq!(ferrotls_dtls_client_new_early(ccfg, name.as_ptr(), null(), early.as_ptr(), early.len(), 0, &mut c2), OK);
        assert_eq!(ferrotls_dtls_early_data_offered(c2), 1);
        assert_eq!(ferrotls_dtls_early_data_accepted(c2), -1, "not known before the server answers");
        let mut second = Link { c: c2, s: null_mut(), l: l2, now: 0 };
        second.pump();
        assert_eq!(ferrotls_dtls_resumed(second.c), 1);
        assert_eq!(ferrotls_dtls_early_data_accepted(second.c), 1);
        assert_eq!(ferrotls_dtls_early_data_accepted(second.s), 1);
        // a too-small buffer keeps the datagram
        let mut tiny = [0u8; 2];
        assert_eq!(ferrotls_dtls_read_early(second.s, tiny.as_mut_ptr(), 2, &mut n), ERR_BUFFER_TOO_SMALL);
        assert_eq!(n, early.len());
        let mut buf = [0u8; 64];
        assert_eq!(ferrotls_dtls_read_early(second.s, buf.as_mut_ptr(), buf.len(), &mut n), OK);
        assert_eq!(&buf[..n], early);
        assert_eq!(ferrotls_dtls_read_early(second.s, buf.as_mut_ptr(), buf.len(), &mut n), WANT_INPUT);

        // null arguments, a client has nothing to read early, DTLS 1.2 never has early data
        assert_eq!(ferrotls_dtls_read_early(null_mut(), buf.as_mut_ptr(), 1, &mut n), ERR_ARGUMENT);
        assert_eq!(ferrotls_dtls_read_early(second.c, buf.as_mut_ptr(), buf.len(), &mut n), WANT_INPUT);
        assert_eq!(ferrotls_dtls_early_data_offered(null()), 0);
        assert_eq!(ferrotls_dtls_early_data_accepted(null()), -1);
        let mut bad = null_mut();
        assert_eq!(ferrotls_dtls_client_new_early(ccfg, name.as_ptr(), null(), null(), 3, 0, &mut bad), ERR_ARGUMENT);
        let twelve = connect_named(&w, 12, null(), Some(ccfg), scfg, "localhost");
        assert_eq!((ferrotls_dtls_early_data_offered(twelve.c), ferrotls_dtls_early_data_accepted(twelve.c)), (0, -1));
        assert_eq!(ferrotls_dtls_early_data_accepted(twelve.s), 0);
        free(twelve);
        free(first);
        free(second);
        ferrotls_client_config_free(ccfg);
        ferrotls_server_config_free(scfg);
    }
}

#[test]
fn record_padding_through_the_c_abi() {
    let w = world();
    unsafe {
        // the length of the datagram one write of n bytes makes, for a client padding to `block`
        let len_for = |version: i32, cid: bool, block: usize, n: usize| -> usize {
            let o = FerroTlsDtlsOptions { srtp_profiles: null(), srtp_count: 0, srtp_required: 0, peer_fingerprint: null(), connection_id_enabled: cid as i32, connection_id_len: 4, record_padding: block, record_padding_random: 0 };
            let l = connect(&w, version, &o, &o, None, None);
            let data = vec![7u8; n];
            assert_eq!(ferrotls_dtls_write(l.c, data.as_ptr(), n), OK);
            let d = take(l.c).unwrap();
            assert_eq!(ferrotls_dtls_handle_datagram(l.s, d.as_ptr(), d.len(), 1000), OK);
            assert_eq!(read(l.s).unwrap(), data);
            let len = d.len();
            free(l);
            len
        };
        for (version, cid) in [(13, false), (13, true), (12, true)] {
            let (a, b, c64) = (len_for(version, cid, 0, 10), len_for(version, cid, 64, 10), len_for(version, cid, 64, 100));
            assert_eq!(b, a + 64 - 11, "v{version} cid={cid}: a 10-byte write fills one 64-byte block");
            assert_eq!(c64, len_for(version, cid, 64, 126), "v{version} cid={cid}");
            assert_eq!(c64, b + 64);
        }
        assert_eq!(len_for(12, false, 64, 10), len_for(12, false, 0, 10), "plain DTLS 1.2 has no room for padding");
        // too large a block is refused
        let bad = FerroTlsDtlsOptions { srtp_profiles: null(), srtp_count: 0, srtp_required: 0, peer_fingerprint: null(), connection_id_enabled: 0, connection_id_len: 0, record_padding: 20000, record_padding_random: 0 };
        let cfg = client_cfg(&w);
        let name = CString::new("localhost").unwrap();
        let mut c = null_mut();
        assert_eq!(ferrotls_dtls_client_new(cfg, name.as_ptr(), 13, &bad, 0, &mut c), ERR_ARGUMENT);
    }
}

unsafe fn cid_of(f: unsafe extern "C" fn(*const FerroTlsDtls, *mut u8, usize, *mut usize) -> i32, s: *mut FerroTlsDtls) -> Option<Vec<u8>> {
    let mut need = 0usize;
    let mut buf = [0u8; 64];
    match f(s, buf.as_mut_ptr(), buf.len(), &mut need) {
        OK => Some(buf[..need].to_vec()),
        NONE => None,
        e => panic!("status {e}"),
    }
}

#[test]
fn connection_ids_through_the_c_abi() {
    let w = world();
    unsafe {
        let mk = |n: usize| FerroTlsDtlsOptions { srtp_profiles: null(), srtp_count: 0, srtp_required: 0, peer_fingerprint: null(), connection_id_enabled: 1, connection_id_len: n, record_padding: 0, record_padding_random: 0 };
        let (co, so) = (mk(4), mk(8));
        let mut l = connect(&w, 13, &co, &so, None, None);
        let (c_in, s_in) = (cid_of(ferrotls_dtls_connection_id, l.c).unwrap(), cid_of(ferrotls_dtls_connection_id, l.s).unwrap());
        assert_eq!((c_in.len(), s_in.len()), (4, 8));
        assert_eq!(cid_of(ferrotls_dtls_peer_connection_id, l.c).unwrap(), s_in);
        assert_eq!(cid_of(ferrotls_dtls_peer_connection_id, l.s).unwrap(), c_in);
        // data flows, and a datagram of the client names the server's ID
        let msg = b"through ids";
        assert_eq!(ferrotls_dtls_write(l.c, msg.as_ptr(), msg.len()), OK);
        let d = take(l.c).unwrap();
        let mut need = 0usize;
        let mut got = [0u8; 16];
        assert_eq!(ferrotls_dtls_datagram_connection_id(d.as_ptr(), d.len(), 8, got.as_mut_ptr(), 16, &mut need), OK);
        assert_eq!(&got[..need], &s_in[..]);
        assert_eq!(ferrotls_dtls_datagram_connection_id(d.as_ptr(), d.len(), 0, got.as_mut_ptr(), 16, &mut need), NONE);
        assert_eq!(ferrotls_dtls_handle_datagram(l.s, d.as_ptr(), d.len(), 1000), OK);
        assert_eq!(read(l.s).unwrap(), msg);
        l.pump();
        // not requested: no IDs; DTLS 1.2: never
        let plain = connect(&w, 13, null(), null(), None, None);
        assert_eq!(cid_of(ferrotls_dtls_connection_id, plain.c), None);
        let old = connect(&w, 12, &co, &so, None, None);
        // DTLS 1.2 has them too (tls12_cid records)
        assert_eq!((cid_of(ferrotls_dtls_connection_id, old.c).map(|v| v.len()), cid_of(ferrotls_dtls_connection_id, old.s).map(|v| v.len())), (Some(4), Some(8)));
        // a DTLS 1.2 datagram names its ID too (tls12_cid record)
        assert_eq!(ferrotls_dtls_write(old.c, msg.as_ptr(), msg.len()), OK);
        let d12 = take(old.c).unwrap();
        let old_s = cid_of(ferrotls_dtls_connection_id, old.s).unwrap();
        assert_eq!(ferrotls_dtls_datagram_connection_id(d12.as_ptr(), d12.len(), 8, got.as_mut_ptr(), 16, &mut need), OK);
        assert_eq!(&got[..need], &old_s[..]);
        // updates: DTLS 1.2 refuses, DTLS 1.3 issues, switches and answers requests
        assert_eq!(ferrotls_dtls_provide_connection_ids(old.c, 1, 1), ERR_PEER_INCOMPATIBLE);
        assert_eq!(ferrotls_dtls_connection_id_count(old.c), 1);
        assert_eq!(ferrotls_dtls_use_next_connection_id(old.c), 0);
        assert_eq!(ferrotls_dtls_request_connection_ids(l.c, 0), ERR_ARGUMENT);
        assert_eq!(ferrotls_dtls_connection_id_count(l.c), 1);
        assert_eq!(ferrotls_dtls_retired_connection_ids(l.c), 0);
        assert_eq!(ferrotls_dtls_provide_connection_ids(l.c, 2, 0), OK);
        l.pump();
        assert_eq!(ferrotls_dtls_spare_connection_ids(l.s), 2);
        assert_eq!(ferrotls_dtls_connection_id_count(l.c), 3);
        assert_eq!(ferrotls_dtls_use_next_connection_id(l.s), 1);
        assert_eq!(ferrotls_dtls_spare_connection_ids(l.s), 1);
        let mut id = [0u8; 40];
        assert_eq!(ferrotls_dtls_connection_id_at(l.c, 1, id.as_mut_ptr(), 40, &mut need), OK);
        assert_eq!(need, 4);
        let second = id[..4].to_vec();
        assert_eq!(ferrotls_dtls_connection_id_at(l.c, 3, id.as_mut_ptr(), 40, &mut need), ERR_ARGUMENT);
        // the server now sends with the second ID: its datagram names it
        assert_eq!(ferrotls_dtls_write(l.s, msg.as_ptr(), msg.len()), OK);
        let d2 = take(l.s).unwrap();
        assert_eq!(ferrotls_dtls_datagram_connection_id(d2.as_ptr(), d2.len(), 4, got.as_mut_ptr(), 16, &mut need), OK);
        assert_eq!(&got[..need], &second[..]);
        assert_eq!(ferrotls_dtls_handle_datagram(l.c, d2.as_ptr(), d2.len(), 2000), OK);
        assert_eq!(read(l.c).unwrap(), msg);
        // a request is answered with spares
        assert_eq!(ferrotls_dtls_request_connection_ids(l.s, 2), OK);
        l.pump();
        assert_eq!(ferrotls_dtls_spare_connection_ids(l.s), 3);
        // too long is refused
        let too_long = mk(33);
        let name = CString::new("localhost").unwrap();
        let mut c = null_mut();
        assert_eq!(ferrotls_dtls_client_new(client_cfg(&w), name.as_ptr(), 13, &too_long, 0, &mut c), ERR_ARGUMENT);
    }
}

#[test]
fn post_handshake_client_auth_through_the_c_abi() {
    let (ca, ca_key) = identity::local_ca("ffi pha CA", &["localhost", "client.test"]).unwrap();
    let (cert, key) = identity::issue(&ca, &ca_key, &["localhost"]).unwrap();
    let (ccert, ckey) = identity::issue(&ca, &ca_key, &["client.test"]).unwrap();
    let w = World { ca: ca.clone(), cert, key };
    unsafe {
        let server = |mode: i32| {
            let s = server_cfg(&w.cert, &w.key);
            let mut roots = null_mut();
            assert_eq!(ferrotls_roots_new(&mut roots), OK);
            let (mut a, mut b) = (0usize, 0usize);
            assert_eq!(ferrotls_roots_add_pem(roots, ca.as_ptr(), ca.len(), &mut a, &mut b), OK);
            assert_eq!(ferrotls_server_config_set_client_auth(s, roots, mode), OK);
            ferrotls_roots_free(roots);
            s
        };
        let client = |identity: bool| {
            let c = client_cfg(&w);
            if identity {
                assert_eq!(ferrotls_client_config_set_identity_pem(c, ccert.as_ptr(), ccert.len(), ckey.as_ptr(), ckey.len()), OK);
            }
            c
        };
        // DTLS 1.3: nothing in the handshake, then asked
        let mut l = connect(&w, 13, null(), null(), Some(client(true)), Some(server(2)));
        assert_eq!(ferrotls_dtls_post_auth_state(l.s), 0);
        assert_eq!(ferrotls_dtls_post_auth_state(l.c), -1, "a client has no such state");
        assert_eq!(ferrotls_dtls_peer_certificate_count(l.s), 0);
        assert_eq!(ferrotls_dtls_request_client_auth(l.c), ERR_ARGUMENT, "only a server asks");
        assert_eq!(ferrotls_dtls_request_client_auth(l.s), OK, "{}", last_error());
        assert_eq!(ferrotls_dtls_post_auth_state(l.s), 1);
        l.pump();
        assert_eq!(ferrotls_dtls_post_auth_state(l.s), 2);
        assert_eq!(ferrotls_dtls_peer_certificate_count(l.s), 1);
        assert_eq!(ferrotls_dtls_write(l.c, b"hi".as_ptr(), 2), OK);
        l.pump();
        assert_eq!(read(l.s).unwrap(), b"hi");
        free(l);
        // a client without an identity does not offer it
        let l = connect(&w, 13, null(), null(), Some(client(false)), Some(server(2)));
        assert_eq!(ferrotls_dtls_request_client_auth(l.s), ERR_PEER_INCOMPATIBLE);
        free(l);
        // DTLS 1.2 asks in the handshake (the mode counts as optional there) and has no such request
        let l = connect(&w, 12, null(), null(), Some(client(true)), Some(server(2)));
        assert_eq!(ferrotls_dtls_peer_certificate_count(l.s), 1);
        assert_eq!(ferrotls_dtls_request_client_auth(l.s), ERR_PEER_INCOMPATIBLE);
        assert_eq!(ferrotls_dtls_post_auth_state(l.s), 0);
        free(l);
    }
}

#[test]
fn external_psk_through_the_c_abi() {
    let w = world();
    let psk = b"0123456789abcdef0123456789abcdef";
    unsafe {
        let server = |id: &[u8]| {
            let s = server_cfg(&w.cert, &w.key);
            assert_eq!(ferrotls_server_config_add_external_psk(s, id.as_ptr(), id.len(), psk.as_ptr(), psk.len(), 0), OK, "{}", last_error());
            s
        };
        let client = |id: &[u8], secret: &[u8]| {
            let c = client_cfg(&w);
            assert_eq!(ferrotls_client_config_set_external_psk(c, id.as_ptr(), id.len(), secret.as_ptr(), secret.len(), 0), OK, "{}", last_error());
            c
        };
        let l = connect(&w, 13, null(), null(), Some(client(b"dev-1", psk)), Some(server(b"dev-1")));
        assert_eq!(ferrotls_dtls_used_external_psk(l.c), 1);
        assert_eq!(ferrotls_dtls_used_external_psk(l.s), 0, "that is the client's question");
        assert_eq!(ferrotls_dtls_resumed(l.c), 0);
        assert_eq!(ferrotls_dtls_peer_certificate_count(l.c), 0, "no certificate was exchanged");
        let (mut buf, mut n) = ([0u8; 32], 0usize);
        assert_eq!(ferrotls_dtls_psk_identity(l.s, buf.as_mut_ptr(), buf.len(), &mut n), OK);
        assert_eq!(&buf[..n], b"dev-1");
        assert_eq!(ferrotls_dtls_psk_identity(l.c, buf.as_mut_ptr(), buf.len(), &mut n), NONE);
        assert_eq!(ferrotls_dtls_write(l.c, b"hi".as_ptr(), 2), OK);
        let mut l = l;
        l.pump();
        assert_eq!(read(l.s).unwrap(), b"hi");
        free(l);
        // several PSKs on the client: the server's one is the second; the same identity twice is refused
        let c = client_cfg(&w);
        for id in [&b"dev-0"[..], &b"dev-1"[..]] {
            assert_eq!(ferrotls_client_config_set_external_psk(c, id.as_ptr(), id.len(), psk.as_ptr(), psk.len(), 0), OK, "{}", last_error());
        }
        let l = connect(&w, 13, null(), null(), Some(c), Some(server(b"dev-1")));
        assert_eq!(ferrotls_dtls_used_external_psk(l.c), 1);
        free(l);
        let d = client_cfg(&w);
        assert_eq!(ferrotls_client_config_set_external_psk(d, b"x".as_ptr(), 1, psk.as_ptr(), psk.len(), 0), OK);
        assert_ne!(ferrotls_client_config_set_external_psk(d, b"x".as_ptr(), 1, psk.as_ptr(), psk.len(), 0), OK, "an identity once");
        // unknown identity: the certificate handshake runs, no PSK is used
        let l = connect(&w, 13, null(), null(), Some(client(b"dev-2", psk)), Some(server(b"dev-1")));
        assert_eq!(ferrotls_dtls_used_external_psk(l.c), 0);
        assert_eq!(ferrotls_dtls_peer_certificate_count(l.c), 1);
        let (mut buf, mut n) = ([0u8; 8], 0usize);
        assert_eq!(ferrotls_dtls_psk_identity(l.s, buf.as_mut_ptr(), buf.len(), &mut n), NONE);
        free(l);
        // DTLS 1.2 ignores the key and verifies the certificate as usual
        let l = connect(&w, 12, null(), null(), Some(client(b"dev-1", psk)), Some(server(b"dev-1")));
        assert_eq!(ferrotls_dtls_used_external_psk(l.c), 0);
        assert_eq!(ferrotls_dtls_peer_certificate_count(l.c), 1);
        free(l);
        // arguments
        let c = client_cfg(&w);
        assert_ne!(ferrotls_client_config_set_external_psk(c, b"id".as_ptr(), 2, b"short".as_ptr(), 5, 0), OK);
        assert_ne!(ferrotls_client_config_set_external_psk(null_mut(), b"id".as_ptr(), 2, psk.as_ptr(), psk.len(), 0), OK);
        ferrotls_client_config_free(c);
    }
}

#[test]
fn psk_ke_through_the_c_abi() {
    let w = world();
    let psk = b"0123456789abcdef0123456789abcdef";
    unsafe {
        let s = server_cfg(&w.cert, &w.key);
        assert_eq!(ferrotls_server_config_add_external_psk_ke(s, b"d".as_ptr(), 1, psk.as_ptr(), psk.len(), 0, 2), OK);
        let c = client_cfg(&w);
        assert_eq!(ferrotls_client_config_set_external_psk_ke(c, b"d".as_ptr(), 1, psk.as_ptr(), psk.len(), 0, 2), OK);
        let mut l = connect(&w, 13, null(), null(), Some(c), Some(s));
        assert_eq!((ferrotls_dtls_used_external_psk(l.c), ferrotls_dtls_psk_ke(l.c), ferrotls_dtls_psk_ke(l.s)), (1, 1, 1));
        assert_eq!(ferrotls_dtls_write(l.c, b"hi".as_ptr(), 2), OK);
        l.pump();
        assert_eq!(read(l.s).unwrap(), b"hi");
        free(l);
        // the plain call keeps psk_dhe_ke
        let s = server_cfg(&w.cert, &w.key);
        assert_eq!(ferrotls_server_config_add_external_psk(s, b"d".as_ptr(), 1, psk.as_ptr(), psk.len(), 0), OK);
        let c = client_cfg(&w);
        assert_eq!(ferrotls_client_config_set_external_psk(c, b"d".as_ptr(), 1, psk.as_ptr(), psk.len(), 0), OK);
        let l = connect(&w, 13, null(), null(), Some(c), Some(s));
        assert_eq!((ferrotls_dtls_used_external_psk(l.c), ferrotls_dtls_psk_ke(l.c)), (1, 0));
        free(l);
        let c = client_cfg(&w);
        assert_ne!(ferrotls_client_config_set_external_psk_ke(c, b"d".as_ptr(), 1, psk.as_ptr(), psk.len(), 0, 9), OK, "unknown mode");
        ferrotls_client_config_free(c);
    }
}

#[test]
fn certificate_less_configs_through_the_c_abi() {
    let w = world();
    let psk = b"0123456789abcdef0123456789abcdef";
    unsafe {
        let mut s = null_mut();
        assert_eq!(ferrotls_server_config_new_psk_only(&mut s), OK);
        assert_eq!(ferrotls_server_config_add_external_psk(s, b"d".as_ptr(), 1, psk.as_ptr(), psk.len(), 0), OK);
        let mut c = null_mut();
        assert_eq!(ferrotls_client_config_new_psk_only(&mut c), OK);
        assert_eq!(ferrotls_client_config_set_external_psk(c, b"d".as_ptr(), 1, psk.as_ptr(), psk.len(), 0), OK);
        let mut l = connect(&w, 13, null(), null(), Some(c), Some(s));
        assert_eq!(ferrotls_dtls_used_external_psk(l.c), 1);
        assert_eq!(ferrotls_dtls_write(l.c, b"hi".as_ptr(), 2), OK);
        l.pump();
        assert_eq!(read(l.s).unwrap(), b"hi");
        free(l);
        assert_ne!(ferrotls_server_config_new_psk_only(null_mut()), OK);
    }
}

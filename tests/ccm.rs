//! The opt-in AES-CCM TLS 1.3 suites between FerroTLS endpoints over real sockets (interop with OpenSSL: scripts/interop_ccm.sh).

use ferrotls::api::{pem_load, BorrowedStream, ClientConfig, ClientSession, PeerName, SecureStream, ServerConfig, ServerSession, Tls13Suite, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

fn run(server_suites: Option<&[Tls13Suite]>, client_suites: Option<&[Tls13Suite]>) -> Result<Option<ferrotls::tls::aead::Alg>, String> {
    run_v(server_suites, client_suites, false)
}

fn run_v(server_suites: Option<&[Tls13Suite]>, client_suites: Option<&[Tls13Suite]>, tls12: bool) -> Result<Option<ferrotls::tls::aead::Alg>, String> {
    let (ca_pem, ca_key) = generate_local_ca("ccm CA", &["localhost"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    let mut s = ServerConfig::new(pem_load::certs(&cert_pem).unwrap(), pem_load::private_key(&key_pem).unwrap().unwrap()).unwrap();
    if !tls12 {
        s = s.tls13_only();
    }
    if let Some(x) = server_suites {
        s = s.with_tls13_suites(x).unwrap();
    }
    let sc = Arc::new(s);
    let mut r = TrustRoots::empty();
    r.add_parsable_certificates(pem_load::certs(&ca_pem).unwrap());
    let mut c = ClientConfig::new(&r).unwrap();
    c = if tls12 { c.tls12_only() } else { c.tls13_only() };
    if let Some(x) = client_suites {
        c = c.with_tls13_suites(x).unwrap();
    }
    let cc = Arc::new(c);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut sock, _) = l.accept().unwrap();
        let mut conn = ServerSession::new(sc).unwrap();
        let mut tls = BorrowedStream::new(&mut conn, &mut sock);
        let mut got = Vec::new();
        let mut b = [0u8; 4096];
        while got.len() < 100_000 {
            match tls.read(&mut b) {
                Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
                _ => return None,
            }
        }
        tls.write_all(&got).ok()?;
        tls.flush().ok()?;
        Some(got.len())
    });
    let sock = TcpStream::connect(addr).unwrap();
    let name = PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap();
    let mut tls = SecureStream::new(ClientSession::new(cc, name).unwrap(), sock);
    let data: Vec<u8> = (0..100_000u32).map(|i| (i * 7 + 3) as u8).collect();
    let io = (|| -> std::io::Result<Vec<u8>> {
        tls.write_all(&data)?;
        let mut back = vec![0u8; data.len()];
        tls.read_exact(&mut back)?;
        Ok(back)
    })();
    let suite = tls.conn.cipher_suite().map(|s| s.alg());
    drop(tls);
    let served = h.join().unwrap();
    match io {
        Ok(back) => {
            assert_eq!(back, data, "100 kB must come back unchanged through many records");
            assert_eq!(served, Some(data.len()));
            Ok(suite)
        }
        Err(e) => Err(e.to_string()),
    }
}

#[test]
fn ccm_suites_carry_data_both_ways() {
    use ferrotls::tls::aead::Alg;
    let ccm = [Tls13Suite::Aes128CcmSha256];
    assert_eq!(run(Some(&ccm), Some(&ccm)).unwrap(), Some(Alg::Aes128Ccm));
    let ccm8 = [Tls13Suite::Aes128Ccm8Sha256];
    assert_eq!(run(Some(&ccm8), Some(&ccm8)).unwrap(), Some(Alg::Aes128Ccm8));
}

#[test]
fn ccm_is_used_only_when_both_sides_allow_it() {
    use ferrotls::tls::aead::Alg;
    let ccm = [Tls13Suite::Aes128CcmSha256];
    assert!(run(None, Some(&ccm)).is_err(), "a default server does not accept a CCM-only client");
    assert!(run(Some(&ccm), None).is_err(), "a default client does not offer CCM");
    // preference order decides among mutual suites
    let both = [Tls13Suite::Aes128CcmSha256, Tls13Suite::Aes128GcmSha256];
    assert_eq!(run(Some(&both), Some(&[Tls13Suite::Aes128GcmSha256, Tls13Suite::Aes128CcmSha256])).unwrap(), Some(Alg::Aes128Ccm));
}

#[test]
fn tls12_ccm_suites_carry_data_and_are_opt_in() {
    use ferrotls::tls::aead::Alg;
    let ccm = [Tls13Suite::Aes128CcmSha256];
    assert_eq!(run_v(Some(&ccm), Some(&ccm), true).unwrap(), Some(Alg::Aes128Ccm));
    let ccm8 = [Tls13Suite::Aes128Ccm8Sha256];
    assert_eq!(run_v(Some(&ccm8), Some(&ccm8), true).unwrap(), Some(Alg::Aes128Ccm8));
    assert!(run_v(None, Some(&ccm), true).is_err(), "a default server does not accept CCM-only TLS 1.2 clients");
    assert!(run_v(Some(&ccm), None, true).is_err(), "a default client does not offer CCM");
}

#[test]
fn tls12_aes256_ccm_suites_carry_data_and_stay_out_of_tls13() {
    use ferrotls::tls::aead::Alg;
    let c256 = [Tls13Suite::Aes256CcmTls12];
    assert_eq!(run_v(Some(&c256), Some(&c256), true).unwrap(), Some(Alg::Aes256Ccm));
    let c256_8 = [Tls13Suite::Aes256Ccm8Tls12];
    assert_eq!(run_v(Some(&c256_8), Some(&c256_8), true).unwrap(), Some(Alg::Aes256Ccm8));
    assert!(run_v(None, Some(&c256), true).is_err(), "a default server does not accept AES-256-CCM TLS 1.2 clients");
    assert!(run_v(Some(&c256), None, true).is_err(), "a default client does not offer it");
    // TLS 1.3 has no such suite: a TLS 1.3 connection with only this listed fails instead of sending a bogus code
    assert!(run_v(Some(&c256), Some(&c256), false).is_err(), "no TLS 1.3 suite in common");
    // next to a real TLS 1.3 suite the connection uses that one
    let mixed = [Tls13Suite::Aes256CcmTls12, Tls13Suite::Aes128GcmSha256];
    assert_eq!(run_v(Some(&mixed), Some(&mixed), false).unwrap(), Some(Alg::Aes128Gcm));
}

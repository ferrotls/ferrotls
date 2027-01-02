//! A server configuration without any certificate must refuse TLS clients cleanly (it exists for DTLS 1.3 pre-shared keys).

use ferrotls::tls::conn::{accept, connect, generate_identity, ClientConfig, ServerConfig};
use std::net::TcpListener;

#[test]
fn tls_against_a_certificate_less_server_fails_without_a_panic() {
    let (cert, _key, pin) = generate_identity("ferro.test").unwrap();
    let _ = cert;
    let scfg = ServerConfig::psk_only();
    assert!(scfg.public_key().is_none() && scfg.pin().is_none());
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        accept(s, &scfg).map(|_| ())
    });
    let s = std::net::TcpStream::connect(addr).unwrap();
    let c = connect(s, &ClientConfig::new(pin));
    assert!(c.is_err(), "the client must not get a session");
    assert!(srv.join().unwrap().is_err(), "the server must not get one either");
}

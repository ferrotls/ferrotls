//! The code shown on the website's "Cookbook" page. Run it with `cargo run --release --example web_cookbook`.
//! Each `// region:` block is copied to the page unchanged. The certificates are made on the fly by FerroCrypto's `x509_build`
//! so that the example runs on its own; in a real program you load your own PEM files (see the "server" region).
use ferrocrypto::encoding::x509_build::{CaParams, CertificateAuthority, LeafParams, LeafUsage};
use ferrotls::api::{pem_load, ClientAuth, ClientConfig, ClientSession, PeerName, SecureStream, ServerConfig, ServerSession, Session, TrustRoots};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

type R = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// A throw-away CA and leaves for the demo. Returns (ca_pem, server_cert_pem, server_key_pem, client_cert_pem, client_key_pem).
fn demo_pki() -> (String, String, String, String, String) {
    let ca = CertificateAuthority::create(CaParams::new("Example demo CA", 30)).unwrap();
    let server = ca.issue_leaf(&LeafParams::for_names(&["localhost"], 3).unwrap()).unwrap();
    let client = ca.issue_leaf(&LeafParams::for_names(&["device.example"], 3).unwrap().with_usage(LeafUsage::ClientAuth)).unwrap();
    let pem = |k: ferrocrypto::core::secret::SecretVec| String::from_utf8(k.expose().to_vec()).unwrap();
    (ca.cert_pem(), server.cert_pem(), pem(server.key_pkcs8_pem().unwrap()), client.cert_pem(), pem(client.key_pkcs8_pem().unwrap()))
}

fn main() -> R {
    let (ca_pem, server_cert, server_key, client_cert, client_key) = demo_pki();
    echo(&ca_pem, &server_cert, &server_key)?;
    wrong_name(&ca_pem, &server_cert, &server_key)?;
    mutual(&ca_pem, &server_cert, &server_key, &client_cert, &client_key)?;
    resumption(&ca_pem, &server_cert, &server_key)?;
    in_memory(&ca_pem, &server_cert, &server_key)?;
    println!("cookbook: all sections ran");
    Ok(())
}

fn echo(ca_pem: &str, server_cert: &str, server_key: &str) -> R {
    // region: server
    // Load your certificate chain and private key from PEM (a file read in a real program).
    let chain = pem_load::certs(server_cert)?;
    let key = pem_load::private_key(server_key)?.ok_or("no private key found")?;
    let config = Arc::new(ServerConfig::new(chain, key)?.with_alpn(&[b"echo/1"])?);
    // endregion
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || -> R {
        let (socket, _) = listener.accept()?;
        // region: accept
        // `accept` runs the whole handshake and returns a stream you read and write like a socket.
        let mut tls = ServerSession::accept(config.clone(), socket)?;
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf)?;
        tls.write_all(&buf[..n])?;           // echo it back
        tls.conn.close();                    // queue close_notify
        tls.flush()?;
        // endregion
        Ok(())
    });

    // region: client
    // Trust exactly the CA you name. `TrustRoots::from_system()` reads the operating system's bundle on Linux.
    let mut roots = TrustRoots::empty();
    let (usable, unusable) = roots.add_parsable_certificates(pem_load::certs(ca_pem)?);
    assert_eq!((usable, unusable), (1, 0));

    let config = Arc::new(ClientConfig::new(&roots)?.with_alpn(&[b"echo/1"])?);
    let name = PeerName::try_from("localhost")?.to_owned();     // the name the certificate must be valid for
    let socket = TcpStream::connect(addr)?;
    let mut tls = SecureStream::new(ClientSession::new(config, name)?, socket);   // the handshake runs on first use

    tls.write_all(b"hello over TLS")?;
    let mut reply = [0u8; 64];
    let n = tls.read(&mut reply)?;
    assert_eq!(&reply[..n], b"hello over TLS");
    // endregion

    // region: negotiated
    println!("protocol: {:?}", tls.conn.protocol());               // Some("TLS 1.3")
    println!("cipher:   {:?}", tls.conn.cipher_suite());
    println!("alpn:     {:?}", tls.conn.alpn_protocol().map(String::from_utf8_lossy));   // Some("echo/1")
    println!("resumed:  {:?}", tls.conn.resumed());                // Some(false) on a first connection
    assert_eq!(tls.conn.protocol(), Some("TLS 1.3"));
    assert_eq!(tls.conn.alpn_protocol(), Some(&b"echo/1"[..]));
    // endregion

    // region: close
    // The server sent close_notify: reading returns Ok(0), a clean end of the stream.
    let n = tls.read(&mut reply)?;
    assert_eq!(n, 0);
    // A stream that ends WITHOUT close_notify is an error (ErrorKind::UnexpectedEof), never a clean end:
    // an attacker who cuts the connection cannot make a truncated message look complete.
    // endregion
    server.join().unwrap()?;
    Ok(())
}

fn wrong_name(ca_pem: &str, server_cert: &str, server_key: &str) -> R {
    let chain = pem_load::certs(server_cert)?;
    let key = pem_load::private_key(server_key)?.unwrap();
    let sc = Arc::new(ServerConfig::new(chain, key)?);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let _ = ServerSession::accept(sc, socket); // fails: the client rejects the certificate and sends an alert
    });
    // region: wrong-name
    // The certificate is for "localhost". Asking for another name fails the handshake: there is no switch to skip verification.
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(ca_pem)?);
    let config = Arc::new(ClientConfig::new(&roots)?);
    let name = PeerName::try_from("not-the-right-name.example")?.to_owned();
    let socket = TcpStream::connect(addr)?;
    let mut tls = SecureStream::new(ClientSession::new(config, name)?, socket);
    let err = tls.write_all(b"x").and_then(|_| tls.flush()).unwrap_err();
    println!("refused: {err}");
    // endregion
    server.join().unwrap();
    Ok(())
}

fn mutual(ca_pem: &str, server_cert: &str, server_key: &str, client_cert: &str, client_key: &str) -> R {
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(ca_pem)?);
    let chain = pem_load::certs(server_cert)?;
    let key = pem_load::private_key(server_key)?.unwrap();
    // region: mtls-server
    // Require a client certificate issued by a CA you trust. The CA's certificate must say clientAuth (or have no restriction).
    let config = Arc::new(ServerConfig::new(chain, key)?.with_client_auth(&roots, ClientAuth::Required)?);
    // endregion
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || -> R {
        let (socket, _) = listener.accept()?;
        let mut tls = ServerSession::accept(config, socket)?;
        let mut b = [0u8; 5];
        tls.read_exact(&mut b)?;
        // region: mtls-peer
        // The chain the client presented (already verified against your roots), leaf first, as DER.
        let peer = tls.conn.peer_certificates().ok_or("no client certificate")?;
        println!("client presented {} certificate(s); the leaf is {} bytes", peer.len(), peer[0].as_ref().len());
        // endregion
        tls.write_all(b"hello")?;
        tls.conn.close();
        tls.flush()?;
        Ok(())
    });
    // region: mtls-client
    let config = Arc::new(ClientConfig::new(&roots)?.with_identity(pem_load::certs(client_cert)?, pem_load::private_key(client_key)?.unwrap())?);
    // endregion
    let name = PeerName::try_from("localhost")?.to_owned();
    let mut tls = SecureStream::new(ClientSession::new(config, name)?, TcpStream::connect(addr)?);
    tls.write_all(b"hello")?;
    let mut b = [0u8; 5];
    tls.read_exact(&mut b)?;
    server.join().unwrap()?;
    Ok(())
}

fn resumption(ca_pem: &str, server_cert: &str, server_key: &str) -> R {
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(ca_pem)?);
    let chain = pem_load::certs(server_cert)?;
    let key = pem_load::private_key(server_key)?.unwrap();
    // region: resumption-server
    // Session tickets let a returning client skip the certificate exchange. `None` = the default ticket lifetime.
    let server_config = Arc::new(ServerConfig::new(chain, key)?.with_session_tickets(None)?);
    // endregion
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || -> R {
        for _ in 0..2 {
            let (socket, _) = listener.accept()?;
            let mut tls = ServerSession::accept(server_config.clone(), socket)?;
            let mut b = [0u8; 4];
            tls.read_exact(&mut b)?;
            tls.write_all(&b)?;
            tls.conn.close();
            tls.flush()?;
        }
        Ok(())
    });
    // region: resumption-client
    // Keep ONE ClientConfig for all connections to the same server: the tickets are stored in it.
    let config = Arc::new(ClientConfig::new(&roots)?);
    let mut resumed = Vec::new();
    for _ in 0..2 {
        let name = PeerName::try_from("localhost")?.to_owned();
        let mut tls = SecureStream::new(ClientSession::new(config.clone(), name)?, TcpStream::connect(addr)?);
        tls.write_all(b"ping")?;
        let mut b = [0u8; 4];
        tls.read_exact(&mut b)?;
        // The ticket arrives after the handshake, so read until the server's close_notify before the next connection.
        let mut rest = Vec::new();
        tls.read_to_end(&mut rest)?;
        resumed.push(tls.conn.resumed());
    }
    assert_eq!(resumed, [Some(false), Some(true)]);   // first connection full, second resumed
    // endregion
    server.join().unwrap()?;
    Ok(())
}

fn in_memory(ca_pem: &str, server_cert: &str, server_key: &str) -> R {
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(ca_pem)?);
    let sc = Arc::new(ServerConfig::new(pem_load::certs(server_cert)?, pem_load::private_key(server_key)?.unwrap())?);
    let cc = Arc::new(ClientConfig::new(&roots)?);
    // region: sans-io
    // Sans-IO: the session never touches a socket. You move bytes: what `send_to` produces goes to the peer,
    // what arrives from the peer goes into `feed`. This suits your own event loop, a QUIC stack, a message queue or a test.
    let mut client = ClientSession::new(cc, PeerName::try_from("localhost")?.to_owned())?;
    let mut server = ServerSession::new(sc)?;

    fn take<S: std::ops::DerefMut<Target = Session>>(s: &mut S) -> Vec<u8> {
        s.advance().unwrap();                      // run the handshake / protect pending data
        let mut wire = Vec::new();
        while s.has_output() {
            s.send_to(&mut wire).unwrap();         // move the produced TLS bytes into `wire`
        }
        wire
    }
    for _ in 0..10 {
        let to_server = take(&mut client);
        server.feed(&to_server);                   // any amount, any chunking
        server.advance()?;
        let to_client = take(&mut server);
        client.feed(&to_client);
        client.advance()?;
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    client.writer().write_all(b"through memory")?;
    let wire = take(&mut client);
    server.feed(&wire);
    server.advance()?;
    let mut got = [0u8; 32];
    let n = server.reader().read(&mut got)?;
    assert_eq!(&got[..n], b"through memory");
    // endregion
    Ok(())
}

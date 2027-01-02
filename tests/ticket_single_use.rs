//! Single use of sealed (stateless) TLS 1.3 tickets: `TicketReplayStore`, `ServerConfig::set_ticket_replay_store`.

use ferrotls::tls::conn::{accept, connect, generate_identity, ClientConfig, ServerConfig, SessionInfo, TlsError};
use ferrotls::tls::kx::Group;
use ferrotls::tls::ticket::{MemoryTicketReplayStore, TicketReplayStore, TicketStore};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

type Outcome = Result<SessionInfo, TlsError>;

/// Serves `n` connections one after another and returns what each looked like.
fn serve(cfg: ServerConfig, n: usize) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<Outcome>>) {
    serve_with(cfg, n, true)
}

/// `ku`: rotate keys after the echo (TLS 1.3 only).
fn serve_with(cfg: ServerConfig, n: usize, ku: bool) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<Outcome>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        (0..n)
            .map(|_| {
                let (s, _) = l.accept().unwrap();
                accept(s, &cfg).and_then(|mut t| {
                    let info = t.info().clone();
                    let mut buf = [0u8; 64];
                    let k = t.read(&mut buf)?;
                    t.write_all(&buf[..k])?;
                    if ku {
                        t.writer().key_update(true)?; // also gets the NewSessionTickets to the client
                    }
                    t.write_all(b"after update")?;
                    let _ = t.read(&mut buf);
                    Ok(info)
                })
            })
            .collect()
    });
    (addr, h)
}

fn talk(addr: std::net::SocketAddr, cfg: &ClientConfig) -> Outcome {
    let mut t = connect(TcpStream::connect(addr).unwrap(), cfg)?;
    let info = t.info().clone();
    t.write_all(b"ping")?;
    let mut buf = [0u8; 64];
    let k = t.read(&mut buf)?;
    assert_eq!(&buf[..k], b"ping");
    let k = t.read(&mut buf)?;
    assert_eq!(&buf[..k], b"after update");
    let _ = t.writer().close_notify();
    Ok(info)
}

struct Setup {
    cert: String,
    key: String,
    pin: ferrotls::tls::conn::Pin,
}
fn setup() -> Setup {
    let (cert, key, pin) = generate_identity("ferro.test").unwrap();
    Setup { cert, key, pin }
}
fn server(s: &Setup, store: Option<Arc<dyn TicketReplayStore>>) -> ServerConfig {
    let mut c = ServerConfig::from_pem(&s.cert, &s.key).unwrap();
    c.set_session_ticket_keys(&[5u8; 32], None); // sealed tickets with a caller-held key (several servers can share it)
    if let Some(st) = store {
        c.set_ticket_replay_store(st).unwrap();
    }
    c
}
fn client(s: &Setup) -> (ClientConfig, Arc<TicketStore>) {
    let store = Arc::new(TicketStore::new());
    (ClientConfig::new(s.pin.clone()).with_resumption(store.clone()), store)
}
fn forked(s: &Setup, from: &TicketStore) -> ClientConfig {
    ClientConfig::new(s.pin.clone()).with_resumption(Arc::new(from.fork()))
}

#[test]
fn without_a_store_a_sealed_ticket_can_be_shown_twice() {
    let s = setup();
    let (a, store) = client(&s);
    let (addr, h) = serve(server(&s, None), 3);
    assert!(!talk(addr, &a).unwrap().resumed());
    let b = forked(&s, &store);
    let c = forked(&s, &store);
    assert!(talk(addr, &b).unwrap().resumed());
    assert!(talk(addr, &c).unwrap().resumed(), "the same ticket again: reusable, as documented");
    h.join().unwrap();
}

#[test]
fn with_a_store_the_second_use_gets_a_full_handshake() {
    let s = setup();
    let mem = Arc::new(MemoryTicketReplayStore::new(100));
    let (a, store) = client(&s);
    let (addr, h) = serve(server(&s, Some(mem.clone())), 3);
    assert!(!talk(addr, &a).unwrap().resumed());
    let b = forked(&s, &store);
    let c = forked(&s, &store); // holds the very same tickets as b
    assert!(talk(addr, &b).unwrap().resumed(), "first use works");
    assert_eq!(mem.len(), 1);
    let replay = talk(addr, &c).unwrap();
    assert!(!replay.resumed(), "the same ticket again: refused");
    assert_eq!(replay.peer_certificates().len(), 1, "a full handshake with the server certificate, no error");
    for r in h.join().unwrap() {
        r.unwrap();
    }
}

#[test]
fn a_hello_retry_request_does_not_count_the_ticket_twice() {
    let s = setup();
    let mem = Arc::new(MemoryTicketReplayStore::new(100));
    let mut sc = server(&s, Some(mem.clone()));
    sc.set_groups(&[Group::Secp384r1]).unwrap();
    let (a, _store) = client(&s);
    let a = a.with_groups(&[Group::X25519, Group::Secp384r1]);
    let (addr, h) = serve(sc, 2);
    assert!(!talk(addr, &a).unwrap().resumed());
    let second = talk(addr, &a).unwrap();
    assert!(second.used_hello_retry_request());
    assert!(second.resumed(), "the retry hello repeats the ticket; it is consumed once");
    for r in h.join().unwrap() {
        r.unwrap();
    }
}

#[test]
fn a_copied_ticket_with_a_wrong_binder_cannot_spoil_the_real_one() {
    let s = setup();
    let mem = Arc::new(MemoryTicketReplayStore::new(100));
    let (a, store) = client(&s);
    let (addr, h) = serve(server(&s, Some(mem.clone())), 3);
    assert!(!talk(addr, &a).unwrap().resumed());
    // the attacker has seen the ticket on the wire (identity) but not its secret
    let attacker_store = TicketStore::new();
    for k in store.keys() {
        let mut t = store.take(&k).unwrap();
        let real = t.clone();
        t.psk = ferrotls::tls::hashalg::Secret::from_slice(&[9u8; 32]);
        attacker_store.put(&k, t);
        store.put(&k, real);
    }
    let attacker = ClientConfig::new(s.pin.clone()).with_resumption(Arc::new(attacker_store));
    assert!(talk(addr, &attacker).is_err(), "the binder does not verify");
    assert_eq!(mem.len(), 0, "nothing was used up");
    assert!(talk(addr, &a).unwrap().resumed(), "the owner still resumes");
    let _ = h.join();
}

#[test]
fn servers_that_share_keys_need_to_share_the_store() {
    let s = setup();
    // separate stores: the same ticket works once at each server
    let (a, store) = client(&s);
    let (addr1, h1) = serve(server(&s, Some(Arc::new(MemoryTicketReplayStore::new(10)))), 2);
    let (addr2, h2) = serve(server(&s, Some(Arc::new(MemoryTicketReplayStore::new(10)))), 1);
    assert!(!talk(addr1, &a).unwrap().resumed());
    let on1 = forked(&s, &store);
    let on2 = forked(&s, &store);
    assert!(talk(addr1, &on1).unwrap().resumed());
    assert!(talk(addr2, &on2).unwrap().resumed(), "server 2 never saw it");
    let _ = (h1.join(), h2.join());
    // one shared store: the second server refuses
    let shared = Arc::new(MemoryTicketReplayStore::new(10));
    let (a, store) = client(&s);
    let (addr1, h1) = serve(server(&s, Some(shared.clone())), 2);
    let (addr2, h2) = serve(server(&s, Some(shared)), 1);
    assert!(!talk(addr1, &a).unwrap().resumed());
    let on1 = forked(&s, &store);
    let on2 = forked(&s, &store);
    assert!(talk(addr1, &on1).unwrap().resumed());
    assert!(!talk(addr2, &on2).unwrap().resumed(), "the shared store has seen it");
    let _ = (h1.join(), h2.join());
}

struct Counting(AtomicUsize, MemoryTicketReplayStore);
impl TicketReplayStore for Counting {
    fn first_use(&self, id: &[u8; 32], ttl: u64) -> bool {
        self.0.fetch_add(1, Ordering::SeqCst);
        assert!(ttl >= 60 && ttl <= 3600 + 200, "ttl {ttl}: the rest of the ticket lifetime plus slack");
        self.1.first_use(id, ttl)
    }
}

#[test]
fn a_custom_store_is_asked_once_per_resumption() {
    let s = setup();
    let c = Arc::new(Counting(AtomicUsize::new(0), MemoryTicketReplayStore::new(10)));
    let (a, _store) = client(&s);
    let (addr, h) = serve(server(&s, Some(c.clone())), 3);
    assert!(!talk(addr, &a).unwrap().resumed());
    assert_eq!(c.0.load(Ordering::SeqCst), 0, "a full handshake never asks");
    assert!(talk(addr, &a).unwrap().resumed());
    assert!(talk(addr, &a).unwrap().resumed());
    assert_eq!(c.0.load(Ordering::SeqCst), 2);
    let _ = h.join();
}

#[test]
fn the_memory_store_is_bounded_and_fails_closed() {
    let m = MemoryTicketReplayStore::new(2);
    assert!(m.first_use(&[1; 32], 100));
    assert!(!m.first_use(&[1; 32], 100), "seen");
    assert!(m.first_use(&[2; 32], 100));
    assert!(!m.first_use(&[3; 32], 100), "full: refused, not evicting a live entry");
    assert_eq!(m.len(), 2);
    let e = MemoryTicketReplayStore::new(1);
    assert!(e.first_use(&[1; 32], 1));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(e.first_use(&[2; 32], 1), "an expired entry makes room");
    assert!(e.first_use(&[1; 32], 1) == false, "full again");
}

#[test]
fn the_store_needs_sealed_tickets() {
    let s = setup();
    let mut c = ServerConfig::from_pem(&s.cert, &s.key).unwrap();
    assert!(c.set_ticket_replay_store(Arc::new(MemoryTicketReplayStore::new(1))).is_err(), "no tickets enabled");
    c.enable_session_cache(10, true).unwrap();
    assert!(c.set_ticket_replay_store(Arc::new(MemoryTicketReplayStore::new(1))).is_err(), "the cache has its own single_use");
}

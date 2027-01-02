//! The async adapter (`ferrotls::aio`) driven by a tiny executor written for these tests: in-memory transports that
//! return `Pending` and short reads/writes on purpose, and real non-blocking TCP sockets.

use ferrotls::aio::{self, AsyncRead, AsyncWrite, ReadBuf, TlsStream};
use ferrotls::api::{pem_load, ClientConfig, ClientSession, PeerName, ServerConfig, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

// ---------------------------------------------------------------- executor

fn noop_waker() -> Waker {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: the vtable functions never dereference the data pointer
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

/// Polls both futures round-robin until both are done (a transport that returns Pending always makes progress possible
/// through the other side, so a bounded number of idle rounds means a hang).
fn run2<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let (mut a, mut b) = (Box::pin(a), Box::pin(b));
    let (mut ra, mut rb) = (None, None);
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    for _ in 0..2_000_000 {
        if ra.is_none() {
            if let Poll::Ready(v) = a.as_mut().poll(&mut cx) {
                ra = Some(v);
            }
        }
        if rb.is_none() {
            if let Poll::Ready(v) = b.as_mut().poll(&mut cx) {
                rb = Some(v);
            }
        }
        if ra.is_some() && rb.is_some() {
            return (ra.unwrap(), rb.unwrap());
        }
    }
    panic!("the futures did not finish (hang)");
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = Box::pin(f);
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    for _ in 0..5_000_000 {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
    panic!("future did not finish");
}

// ---------------------------------------------------------------- in-memory duplex with hostile behaviour

#[derive(Default)]
struct Pipe {
    data: VecDeque<u8>,
    closed: bool,
}

/// One end of an in-memory connection. `chunk` caps every read/write; every `pending_every`-th call returns Pending.
struct End {
    rx: Rc<RefCell<Pipe>>,
    tx: Rc<RefCell<Pipe>>,
    chunk: usize,
    pending_every: usize,
    rng: u64,
    /// bytes the transport accepts before it reports Pending (a small buffer, to exercise back-pressure)
    capacity: usize,
}

fn duplex(chunk: usize, pending_every: usize, capacity: usize) -> (End, End) {
    let (a, b) = (Rc::new(RefCell::new(Pipe::default())), Rc::new(RefCell::new(Pipe::default())));
    let mk = |rx: &Rc<RefCell<Pipe>>, tx: &Rc<RefCell<Pipe>>| End { rx: rx.clone(), tx: tx.clone(), chunk, pending_every, rng: 0x9e37_79b9_7f4a_7c15 ^ (Rc::as_ptr(rx) as u64), capacity };
    (mk(&a, &b), mk(&b, &a))
}

impl End {
    /// Pending with probability 1/pending_every, from a per-end pseudo-random sequence (a fixed period could starve one
    /// direction forever, which says something about the test, not about the adapter).
    fn hiccup(&mut self) -> bool {
        let mut x = self.rng | 1;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        self.pending_every > 0 && x % self.pending_every as u64 == 0
    }
}

impl AsyncRead for End {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.hiccup() {
            return Poll::Pending;
        }
        let rx = self.rx.clone();
        let mut p = rx.borrow_mut();
        if p.data.is_empty() {
            return if p.closed { Poll::Ready(Ok(())) } else { Poll::Pending };
        }
        let n = p.data.len().min(buf.remaining()).min(self.chunk);
        for _ in 0..n {
            let b = p.data.pop_front().unwrap();
            buf.put_slice(&[b]);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for End {
    fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.hiccup() {
            return Poll::Pending;
        }
        let tx = self.tx.clone();
        let mut p = tx.borrow_mut();
        if p.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let room = self.capacity.saturating_sub(p.data.len());
        if room == 0 {
            return Poll::Pending;
        }
        let n = data.len().min(self.chunk).min(room);
        p.data.extend(&data[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.borrow_mut().closed = true;
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------- PKI

struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn pki() -> Pki {
    let (ca_pem, ca_key) = generate_local_ca("aio test CA", &["localhost"]).unwrap();
    let (cert_pem, key_pem) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    Pki { ca_pem, cert_pem, key_pem }
}

fn configs(p: &Pki) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    let c = Arc::new(ClientConfig::new(&roots).unwrap());
    let s = Arc::new(ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap()).unwrap());
    (c, s)
}

fn name() -> PeerName<'static> {
    PeerName::try_from("localhost".to_string()).unwrap()
}

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + i / 251) as u8).collect()
}

// ---------------------------------------------------------------- tests

/// Echo `data` through a server task, then both sides shut down cleanly.
async fn echo_roundtrip(client: TlsStream<End, ClientSession>, server: aio::TlsStream<End, ferrotls::api::ServerSession>, data: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let n = data.len();
    let c = async move {
        let mut client = client;
        let mut got = vec![0u8; n];
        for part in data.chunks(5000) {
            client.write_all(part).await.unwrap();
        }
        client.flush().await.unwrap();
        client.read_exact(&mut got).await.unwrap();
        client.shutdown().await.unwrap();
        let mut rest = [0u8; 1];
        assert_eq!(client.read(&mut rest).await.unwrap(), 0, "the server's close_notify ends the stream");
        (data, got)
    };
    let s = async move {
        let mut server = server;
        let mut got = vec![0u8; n];
        server.read_exact(&mut got).await.unwrap();
        server.write_all(&got).await.unwrap();
        let mut rest = [0u8; 1];
        assert_eq!(server.read(&mut rest).await.unwrap(), 0, "the client's close_notify ends the stream");
        server.shutdown().await.unwrap();
        got
    };
    let ((sent, back), server_saw) = run2(c, s);
    assert_eq!(sent, server_saw, "the server received what the client sent");
    (sent, back)
}

fn run_case(chunk: usize, pending_every: usize, capacity: usize, len: usize) {
    let p = pki();
    let (cc, sc) = configs(&p);
    let (ce, se) = duplex(chunk, pending_every, capacity);
    let (c, s) = run2(aio::connect(cc, name(), ce), aio::accept(sc, se));
    let (c, s) = (c.unwrap(), s.unwrap());
    assert_eq!(c.session().protocol(), Some("TLS 1.3"));
    let (sent, back) = block_on(echo_roundtrip(c, s, payload(len)));
    assert_eq!(sent, back, "chunk {chunk} pending_every {pending_every} capacity {capacity} len {len}");
}

#[test]
fn tls12_works_through_the_adapter_too() {
    let p = pki();
    let (_, sc) = configs(&p);
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    let cc = Arc::new(ClientConfig::new(&roots).unwrap().tls12_only());
    let (ce, se) = duplex(23, 3, 700);
    let (c, s) = run2(aio::connect(cc, name(), ce), aio::accept(sc, se));
    let (c, s) = (c.unwrap(), s.unwrap());
    assert_eq!(c.session().protocol(), Some("TLS 1.2"));
    let (sent, back) = block_on(echo_roundtrip(c, s, payload(20_000)));
    assert_eq!(sent, back);
}

#[test]
fn handshake_and_echo_over_a_well_behaved_transport() {
    run_case(usize::MAX, 0, usize::MAX, 70_000);
}

#[test]
fn one_byte_reads_and_writes_with_constant_pending() {
    run_case(1, 2, usize::MAX, 3_000);
}

#[test]
fn small_transport_buffer_gives_back_pressure_not_unbounded_queues() {
    run_case(37, 3, 600, 40_000);
}

#[test]
fn many_chunk_and_pending_patterns() {
    for (chunk, every, cap) in [(1, 5, 64), (2, 1_000_000, 17), (13, 2, 4096), (1500, 7, 1500), (usize::MAX, 3, usize::MAX)] {
        run_case(chunk, every, cap, 9_001);
    }
}

#[test]
fn a_peer_that_closes_without_close_notify_is_an_error_not_a_clean_end() {
    let p = pki();
    let (cc, sc) = configs(&p);
    let (ce, se) = duplex(usize::MAX, 0, usize::MAX);
    let (c, s) = run2(aio::connect(cc, name(), ce), aio::accept(sc, se));
    let (mut c, mut s) = (c.unwrap(), s.unwrap());
    block_on(async {
        s.write_all(b"partial").await.unwrap();
        s.flush().await.unwrap();
        // the server's transport is closed without a TLS close_notify
        let (mut io, _session) = s.into_parts();
        Pin::new(&mut io).poll_shutdown(&mut Context::from_waker(&noop_waker())).is_ready();
        let mut b = [0u8; 7];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"partial");
        let e = c.read(&mut [0u8; 1]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "truncation must not look like a clean end of stream");
    });
}

#[test]
fn a_handshake_against_garbage_fails_with_an_error() {
    let p = pki();
    let (_, sc) = configs(&p);
    let (ce, se) = duplex(usize::MAX, 0, usize::MAX);
    ce.tx.borrow_mut().data.extend(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let r = block_on(aio::accept(sc, se));
    assert!(r.is_err());
    // the peer is told why (a TLS alert record) instead of being left hanging
    assert!(!ce.rx.borrow().data.is_empty(), "an alert was sent");
}

#[test]
fn write_after_shutdown_is_refused() {
    let p = pki();
    let (cc, sc) = configs(&p);
    let (ce, se) = duplex(usize::MAX, 0, usize::MAX);
    let (c, s) = run2(aio::connect(cc, name(), ce), aio::accept(sc, se));
    let (mut c, _s) = (c.unwrap(), s.unwrap());
    block_on(async {
        c.shutdown().await.unwrap();
        assert_eq!(c.write_all(b"x").await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    });
}

// ---------------------------------------------------------------- real sockets

/// A non-blocking `std::net::TcpStream` as a poll transport. It asks to be polled again at once on WouldBlock, which suits
/// the busy-polling executor here.
struct Tcp(std::net::TcpStream);

impl Tcp {
    fn new(s: std::net::TcpStream) -> Tcp {
        s.set_nonblocking(true).unwrap();
        s.set_nodelay(true).unwrap();
        Tcp(s)
    }
}

impl AsyncRead for Tcp {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.0.read(buf.unfilled_mut()) {
            Ok(n) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl AsyncWrite for Tcp {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        match self.0.write(data) {
            Ok(n) => Poll::Ready(Ok(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.shutdown(std::net::Shutdown::Write))
    }
}

#[test]
fn real_tcp_sockets_with_one_thread_per_side_and_a_megabyte_each_way() {
    let p = pki();
    let (cc, sc) = configs(&p);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let data = payload(1 << 20);
    let want = data.clone();
    let server = std::thread::spawn(move || {
        let (sock, _) = l.accept().unwrap();
        block_on(async move {
            let mut s = aio::accept(sc, Tcp::new(sock)).await.unwrap();
            let mut got = vec![0u8; 1 << 20];
            s.read_exact(&mut got).await.unwrap();
            s.write_all(&got).await.unwrap();
            // wait for the client's close_notify before closing the socket (closing with unread data would reset it)
            assert_eq!(s.read(&mut [0u8; 1]).await.unwrap(), 0);
            s.shutdown().await.unwrap();
            got
        })
    });
    let back = block_on(async move {
        let mut c = aio::connect(cc, name(), Tcp::new(std::net::TcpStream::connect(addr).unwrap())).await.unwrap();
        // the server only starts answering once it has read everything, so the client reads concurrently with writing
        // by splitting the work into the two halves of one task: write everything, then read everything
        c.write_all(&data).await.unwrap();
        c.flush().await.unwrap();
        let mut got = vec![0u8; 1 << 20];
        c.read_exact(&mut got).await.unwrap();
        c.shutdown().await.unwrap();
        got
    });
    assert_eq!(back, want);
    assert_eq!(server.join().unwrap(), want);
}

// ---------------------------------------------------------------- split halves, real wake-ups, real threads

mod split {
    use super::*;
    use std::sync::{Mutex, Condvar};
    use std::task::Wake;
    use std::time::{Duration, Instant};

    /// A transport that honours the usual waker contract: ONE waker per direction, woken when that direction can proceed.
    /// A buggy adapter that lets two tasks register on the same direction loses a wake-up and hangs these tests.
    #[derive(Default)]
    struct Chan {
        data: VecDeque<u8>,
        closed: bool,
        read_waker: Option<Waker>,
        write_waker: Option<Waker>,
    }

    struct Wire {
        rx: Arc<Mutex<Chan>>,
        tx: Arc<Mutex<Chan>>,
        capacity: usize,
    }

    fn wire(capacity: usize) -> (Wire, Wire) {
        let (a, b) = (Arc::new(Mutex::new(Chan::default())), Arc::new(Mutex::new(Chan::default())));
        (Wire { rx: a.clone(), tx: b.clone(), capacity }, Wire { rx: b, tx: a, capacity })
    }

    impl AsyncRead for Wire {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let mut c = self.rx.lock().unwrap();
            if c.data.is_empty() {
                if c.closed {
                    return Poll::Ready(Ok(()));
                }
                c.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = c.data.len().min(buf.remaining()).min(777);
            for _ in 0..n {
                let b = c.data.pop_front().unwrap();
                buf.put_slice(&[b]);
            }
            if let Some(w) = c.write_waker.take() {
                w.wake(); // room again
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Wire {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
            let mut c = self.tx.lock().unwrap();
            if c.closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let room = self.capacity.saturating_sub(c.data.len());
            if room == 0 {
                c.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = data.len().min(room);
            c.data.extend(&data[..n]);
            if let Some(w) = c.read_waker.take() {
                w.wake();
            }
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut c = self.tx.lock().unwrap();
            c.closed = true;
            if let Some(w) = c.read_waker.take() {
                w.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    /// Parks the thread until woken, with a deadline: a lost wake-up shows up as a failed test, not a stuck one.
    struct Signal {
        woken: Mutex<bool>,
        cv: Condvar,
    }
    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            *self.woken.lock().unwrap() = true;
            self.cv.notify_one();
        }
    }

    fn block_on_parked<F: Future>(f: F) -> F::Output {
        let sig = Arc::new(Signal { woken: Mutex::new(false), cv: Condvar::new() });
        let waker = Waker::from(sig.clone());
        let mut cx = Context::from_waker(&waker);
        let mut f = Box::pin(f);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
            let mut w = sig.woken.lock().unwrap();
            while !*w {
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(!left.is_zero(), "lost wake-up: the task was never woken again");
                w = sig.cv.wait_timeout(w, left).unwrap().0;
            }
            *w = false;
        }
    }

    fn setup(capacity: usize) -> (aio::TlsStream<Wire, ClientSession>, aio::TlsStream<Wire, ferrotls::api::ServerSession>) {
        let p = pki();
        let (cc, sc) = configs(&p);
        let (ce, se) = wire(capacity);
        let s = std::thread::spawn(move || block_on_parked(aio::accept(sc, se)).unwrap());
        let c = block_on_parked(aio::connect(cc, name(), ce)).unwrap();
        (c, s.join().unwrap())
    }

    #[test]
    fn full_duplex_in_two_tasks_with_a_tiny_transport_buffer() {
        let (client, server) = setup(1000);
        let data = payload(1_500_000);
        let want = data.clone();
        // the server echoes in one task while the client writes in one thread and reads in another
        let srv = std::thread::spawn(move || {
            block_on_parked(async move {
                let (mut r, mut w) = server.split();
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = r.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    w.write_all(&buf[..n]).await.unwrap();
                }
                w.shutdown().await.unwrap();
            })
        });
        let (mut r, mut w) = client.split();
        let writer = std::thread::spawn(move || {
            block_on_parked(async move {
                for part in data.chunks(7_000) {
                    w.write_all(part).await.unwrap();
                }
                w.flush().await.unwrap();
                w.shutdown().await.unwrap();
                w
            })
        });
        let got = block_on_parked(async move {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 3000];
            loop {
                let n = r.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            (r, got)
        });
        let w = writer.join().unwrap();
        srv.join().unwrap();
        let (r, got) = got;
        assert_eq!(got.len(), want.len());
        assert!(got == want, "echo differs");
        // both halves still belong together and can be rejoined
        assert!(r.unsplit(w).is_some());
    }

    #[test]
    fn unsplit_refuses_halves_of_different_streams() {
        let (a, _sa) = setup(4096);
        let (b, _sb) = setup(4096);
        let ((ra, _wa), (_rb, wb)) = (a.split(), b.split());
        assert!(ra.unsplit(wb).is_none());
    }

    #[test]
    fn closing_the_write_half_leaves_the_read_half_working() {
        let (client, server) = setup(4096);
        let srv = std::thread::spawn(move || {
            block_on_parked(async move {
                let mut server = server;
                let mut got = Vec::new();
                let mut b = [0u8; 100];
                loop {
                    let n = server.read(&mut b).await.unwrap();
                    if n == 0 {
                        break; // the client's close_notify
                    }
                    got.extend_from_slice(&b[..n]);
                }
                // after the client stopped sending, the server can still answer
                server.write_all(b"reply after half close").await.unwrap();
                server.shutdown().await.unwrap();
                got
            })
        });
        let (mut r, mut w) = client.split();
        block_on_parked(async move {
            w.write_all(b"request").await.unwrap();
            w.shutdown().await.unwrap();
            let mut all = Vec::new();
            let mut b = [0u8; 64];
            loop {
                let n = r.read(&mut b).await.unwrap();
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&b[..n]);
            }
            assert_eq!(all, b"reply after half close");
        });
        assert_eq!(srv.join().unwrap(), b"request");
    }
}

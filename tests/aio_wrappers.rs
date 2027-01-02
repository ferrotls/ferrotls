//! The wrappers that put `ferrotls::aio` on a runtime's I/O traits (docs/ASYNC.md), checked here against stand-ins that copy the SIGNATURES of
//! tokio's `AsyncRead`/`AsyncWrite` and futures-io's `AsyncRead`/`AsyncWrite`. The real crates are not available offline, so this verifies the
//! wrapper logic (Pending, partial reads, shutdown, both directions), not that it compiles against tokio or futures-io: do that on first use.

use ferrotls::aio::{self, AsyncRead, AsyncWrite, ReadBuf};
use ferrotls::api::{pem_load, ClientConfig, PeerName, ServerConfig, TrustRoots};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::future::{poll_fn, Future};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

// ---- stand-ins with the exact shapes of the runtimes' traits
mod tokio_like {
    use super::*;
    pub struct ReadBuf<'a> {
        buf: &'a mut [u8],
        filled: usize,
    }
    impl<'a> ReadBuf<'a> {
        pub fn new(buf: &'a mut [u8]) -> Self {
            ReadBuf { buf, filled: 0 }
        }
        pub fn filled(&self) -> &[u8] {
            &self.buf[..self.filled]
        }
        pub fn initialize_unfilled(&mut self) -> &mut [u8] {
            &mut self.buf[self.filled..]
        }
        pub fn advance(&mut self, n: usize) {
            self.filled += n;
        }
    }
    pub trait AsyncRead {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>>;
    }
    pub trait AsyncWrite {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    }
}
mod futures_like {
    use super::*;
    pub trait AsyncRead {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    }
    pub trait AsyncWrite {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    }
}

// ---- non-blocking sockets implementing the stand-in traits
struct Nb(TcpStream);
impl Nb {
    fn new(s: TcpStream) -> Nb {
        s.set_nonblocking(true).unwrap();
        Nb(s)
    }
}
fn pend<T>(r: io::Result<T>, cx: &Context<'_>) -> Poll<io::Result<T>> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        r => Poll::Ready(r),
    }
}
impl tokio_like::AsyncRead for Nb {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio_like::ReadBuf<'_>) -> Poll<io::Result<()>> {
        let r = self.0.read(buf.initialize_unfilled());
        pend(r, cx).map_ok(|n| buf.advance(n))
    }
}
impl tokio_like::AsyncWrite for Nb {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let r = self.0.write(buf);
        pend(r, cx)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.shutdown(Shutdown::Write))
    }
}
impl futures_like::AsyncRead for Nb {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let r = self.0.read(buf);
        pend(r, cx)
    }
}
impl futures_like::AsyncWrite for Nb {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let r = self.0.write(buf);
        pend(r, cx)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.shutdown(Shutdown::Write))
    }
}

// ================================================================ the wrappers (copied into docs/ASYNC.md)

/// A tokio-style transport as a ferrotls `aio` transport.
struct FromTokio<T>(T);
impl<T: tokio_like::AsyncRead + Unpin> AsyncRead for FromTokio<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut rb = tokio_like::ReadBuf::new(buf.unfilled_mut());
        match Pin::new(&mut self.0).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}
impl<T: tokio_like::AsyncWrite + Unpin> AsyncWrite for FromTokio<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// A futures-io-style transport as a ferrotls `aio` transport.
struct FromFutures<T>(T);
impl<T: futures_like::AsyncRead + Unpin> AsyncRead for FromFutures<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.0).poll_read(cx, buf.unfilled_mut()) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}
impl<T: futures_like::AsyncWrite + Unpin> AsyncWrite for FromFutures<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}

/// A ferrotls `aio` stream as a tokio-style stream (what hyper, tonic and friends want).
struct ToTokio<S>(S);
impl<S: AsyncRead + Unpin> tokio_like::AsyncRead for ToTokio<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio_like::ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut rb = ReadBuf::new(buf.initialize_unfilled());
        match Pin::new(&mut self.0).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}
impl<S: AsyncWrite + Unpin> tokio_like::AsyncWrite for ToTokio<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

// ================================================================ tests

fn noop_waker() -> Waker {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: the vtable functions never dereference the data pointer
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = Box::pin(f);
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    for _ in 0..20_000_000 {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
    panic!("future did not finish");
}

async fn t_write_all<W: tokio_like::AsyncWrite + Unpin>(w: &mut W, mut d: &[u8]) -> io::Result<()> {
    while !d.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *w).poll_write(cx, d)).await?;
        d = &d[n..];
    }
    poll_fn(|cx| Pin::new(&mut *w).poll_flush(cx)).await
}
async fn t_read_exact<R: tokio_like::AsyncRead + Unpin>(r: &mut R, out: &mut [u8]) -> io::Result<()> {
    let mut at = 0;
    while at < out.len() {
        let mut rb = tokio_like::ReadBuf::new(&mut out[at..]);
        poll_fn(|cx| Pin::new(&mut *r).poll_read(cx, &mut rb)).await?;
        let n = rb.filled().len();
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        at += n;
    }
    Ok(())
}

fn configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let (ca_pem, ca_key) = generate_local_ca("aio wrappers CA", &["localhost"]).unwrap();
    let (cert, key) = issue_identity(&ca_pem, &ca_key, &["localhost"]).unwrap();
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&ca_pem).unwrap());
    (
        Arc::new(ClientConfig::new(&roots).unwrap()),
        Arc::new(ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap()),
    )
}
fn name() -> PeerName<'static> {
    PeerName::try_from("localhost".to_string()).unwrap()
}

#[test]
fn tokio_style_client_and_futures_style_server_talk_through_the_wrappers() {
    let (cc, sc) = configs();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 13) as u8).collect();
    let want = data.clone();
    let server = std::thread::spawn(move || {
        let (sock, _) = l.accept().unwrap();
        block_on(async move {
            let mut s = aio::accept(sc, FromFutures(Nb::new(sock))).await.unwrap();
            let mut got = vec![0u8; 300_000];
            s.read_exact(&mut got).await.unwrap();
            s.write_all(&got).await.unwrap();
            assert_eq!(s.read(&mut [0u8; 1]).await.unwrap(), 0, "the client's close_notify");
            s.shutdown().await.unwrap();
        })
    });
    block_on(async move {
        let mut c = aio::connect(cc, name(), FromTokio(Nb::new(TcpStream::connect(addr).unwrap()))).await.unwrap();
        // from here on use the stream through tokio-shaped traits, as a runtime library would
        let mut t = ToTokio(&mut c);
        t_write_all(&mut t, &data).await.unwrap();
        let mut back = vec![0u8; data.len()];
        t_read_exact(&mut t, &mut back).await.unwrap();
        assert_eq!(back, want);
        poll_fn(|cx| tokio_like::AsyncWrite::poll_shutdown(Pin::new(&mut t), cx)).await.unwrap();
        // drain to the server's close_notify so the socket is not reset
        let mut one = [0u8; 1];
        let mut rb = tokio_like::ReadBuf::new(&mut one);
        poll_fn(|cx| tokio_like::AsyncRead::poll_read(Pin::new(&mut t), cx, &mut rb)).await.unwrap();
        assert_eq!(rb.filled().len(), 0);
    });
    server.join().unwrap();
}

#[test]
fn a_transport_error_surfaces_as_an_error_through_the_wrapper() {
    let (cc, _) = configs();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.write_all(b"this is not TLS at all, not even close");
        std::thread::sleep(std::time::Duration::from_millis(200));
    });
    let r = block_on(aio::connect(cc, name(), FromTokio(Nb::new(TcpStream::connect(addr).unwrap()))));
    assert!(r.is_err());
    h.join().unwrap();
}

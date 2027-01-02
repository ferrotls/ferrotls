//! Async adapter over the poll-based I/O traits defined here: `TlsStream` runs a `ClientSession` or `ServerSession`
//! over any `AsyncRead + AsyncWrite` transport, with no runtime, no threads and no dependency.
//!
//! The traits have the same shape as the poll-based traits of the common async runtimes (`poll_read` with a `ReadBuf`,
//! `poll_write`, `poll_flush`, `poll_shutdown`), so connecting a runtime's socket takes a small wrapper that forwards the
//! four calls; nothing in this crate knows or depends on any runtime.
//!
//! How it works: the session is the same sans-IO machine as in `api` (`recv_from` / `advance` / `send_to`). Each `poll_*`
//! call runs it over the transport through a bridge that turns "the transport is not ready" (`Poll::Pending`) into
//! `WouldBlock`, which the session already handles without changing state. The transport's waker is the one registered
//! when it returned `Pending`, so wake-ups work exactly as for a plain transport.
//!
//! Behaviour worth knowing:
//! * The handshake is driven by the first read or write (or explicitly by `handshake`/`connect`/`accept`). Application
//!   data is never accepted before it is done, so nothing is buffered unboundedly while handshaking.
//! * Back-pressure: `poll_write` accepts at most 16 KiB per call and only after earlier output has reached the
//!   transport; a slow peer therefore makes writers wait instead of growing a queue.
//! * A peer that closes the transport without close_notify is an `UnexpectedEof` error on read (truncation is not silent).
//! * `poll_shutdown` sends close_notify, flushes it, then shuts the transport down (a transport that reports
//!   `NotConnected` at that point, because the peer has already gone, still counts as a completed close).
//! * One task drives one `TlsStream` (`&mut self`). To read and write from different tasks use `TlsStream::split`: both
//!   halves share the connection behind a lock held only for the duration of one non-blocking poll, and the transport is
//!   given a waker that wakes whichever halves are waiting (a transport keeps one waker per direction, so without that
//!   a second task would silently steal the first one's wake-up).

use crate::api::{ClientConfig, ClientSession, PeerName, ServerConfig, ServerSession, Session};
use std::future::poll_fn;
use std::io::{self, Read, Write};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll, Wake, Waker};

/// Most plaintext one `poll_write` accepts (one TLS record).
const WRITE_CHUNK: usize = 16 * 1024;

// ------------------------------------------------------------------------------------------------ traits

/// A buffer that `poll_read` fills; `filled()` is what has been written into it so far.
pub struct ReadBuf<'a> {
    buf: &'a mut [u8],
    filled: usize,
}

impl<'a> ReadBuf<'a> {
    /// Wraps `buf` (your byte array) as an empty read buffer; nothing is filled yet.
    pub fn new(buf: &'a mut [u8]) -> ReadBuf<'a> {
        ReadBuf { buf, filled: 0 }
    }
    /// The bytes written into the buffer so far.
    pub fn filled(&self) -> &[u8] {
        &self.buf[..self.filled]
    }
    /// How many more bytes fit in the buffer.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.filled
    }
    /// Total size of the buffer in bytes, filled or not.
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }
    /// The part not yet filled; write into it, then call `advance`.
    pub fn unfilled_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.filled..]
    }
    /// Marks `n` more bytes of `unfilled_mut` as filled.
    pub fn advance(&mut self, n: usize) {
        assert!(n <= self.remaining(), "advance past the end of the buffer");
        self.filled += n;
    }
    /// Appends `data`; panics when it does not fit.
    pub fn put_slice(&mut self, data: &[u8]) {
        assert!(data.len() <= self.remaining(), "put_slice past the end of the buffer");
        self.buf[self.filled..self.filled + data.len()].copy_from_slice(data);
        self.filled += data.len();
    }
}

/// Poll-based reading. `Ready(Ok(()))` with nothing added to `buf` means end of stream.
pub trait AsyncRead {
    /// Tries to read bytes into `buf`; returns `Poll::Pending` (and arranges a wake-up through `cx`) if none are available yet.
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>>;
}

/// Poll-based writing.
pub trait AsyncWrite {
    /// Tries to write some of `buf`; returns how many bytes were accepted, or `Poll::Pending` if the transport is full.
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    /// Tries to push any bytes buffered inside the transport out to the network.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    /// Tries to close the sending direction of the transport (like `shutdown(SHUT_WR)` on a socket).
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

impl<T: AsyncRead + Unpin + ?Sized> AsyncRead for &mut T {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **self).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin + ?Sized> AsyncWrite for &mut T {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut **self).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **self).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **self).poll_shutdown(cx)
    }
}

// ------------------------------------------------------------------------------------------------ bridge

/// `Read + Write` over a poll transport: `Pending` becomes `WouldBlock`.
struct Bridge<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
}

impl<IO: AsyncRead + Unpin> Read for Bridge<'_, '_, IO> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut rb = ReadBuf::new(out);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut rb) {
            Poll::Ready(Ok(())) => Ok(rb.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<IO: AsyncWrite + Unpin> Write for Bridge<'_, '_, IO> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, data) {
            Poll::Ready(r) => r,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(r) => r,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

/// Sends everything the session has queued. `Pending` when the transport cannot take more yet.
fn send_all<IO: AsyncRead + AsyncWrite + Unpin>(io: &mut IO, s: &mut Session, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let mut b = Bridge { io, cx };
    while s.has_output() {
        match s.send_to(&mut b) {
            Ok(0) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "the transport accepted no bytes"))),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Poll::Ready(Err(e)),
        }
    }
    Poll::Ready(Ok(()))
}

/// Reads once from the transport and processes it. `Pending` when nothing is available.
fn recv_step<IO: AsyncRead + AsyncWrite + Unpin>(io: &mut IO, s: &mut Session, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
    let n = loop {
        let mut b = Bridge { io: &mut *io, cx: &mut *cx };
        match s.recv_from(&mut b) {
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Poll::Ready(Err(e)),
        }
    };
    if let Err(e) = s.advance() {
        let _ = send_all(io, s, cx); // deliver the alert if the transport takes it right now
        return Poll::Ready(Err(s.to_io(e)));
    }
    Poll::Ready(Ok(n))
}

/// Drives the handshake to its end and gets its last flight out (for a server that is its Finished). `flush_pending` remembers
/// across calls that this last flush is still owed, so a later caller finishes it. Once the handshake is over and flushed this
/// does nothing: in particular queued application output is not waited for here (a reader must not wait for writers).
fn poll_handshake_inner<IO: AsyncRead + AsyncWrite + Unpin>(io: &mut IO, s: &mut Session, flush_pending: &mut bool, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    if s.is_handshaking() {
        *flush_pending = true;
        while s.is_handshaking() {
            // our flight goes out first; if the transport is full we still try to read, the peer may be waiting on us
            if let Poll::Ready(Err(e)) = send_all(io, s, cx) {
                return Poll::Ready(Err(e));
            }
            let n = ready!(recv_step(io, s, cx))?;
            if n == 0 && s.is_handshaking() {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "end of stream during the TLS handshake")));
            }
        }
    }
    if *flush_pending {
        ready!(send_all(io, s, cx))?;
        *flush_pending = false;
    }
    Poll::Ready(Ok(()))
}

// ------------------------------------------------------------------------------------------------ stream

/// A TLS connection over an async transport.
pub struct TlsStream<IO, S> {
    io: IO,
    session: S,
    closed: bool,
    flush_pending: bool,
}

impl<IO, S> TlsStream<IO, S>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: DerefMut + Deref<Target = Session> + Unpin,
{
    /// Wraps a fresh session; no I/O happens until the first read, write or `handshake`.
    pub fn new(io: IO, session: S) -> Self {
        TlsStream { io, session, closed: false, flush_pending: false }
    }
    /// Borrows the underlying transport (for example to read the socket's peer address).
    pub fn get_ref(&self) -> &IO {
        &self.io
    }
    /// Borrows the underlying transport mutably. Reading or writing it directly would corrupt the TLS stream.
    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.io
    }
    /// The TLS session: negotiated version, ALPN, peer certificates, exporters.
    pub fn session(&self) -> &Session {
        &self.session
    }
    /// Takes the stream apart and returns the transport and the session (including whatever the session still has buffered).
    pub fn into_parts(self) -> (IO, S) {
        (self.io, self.session)
    }

    /// Poll form of [`TlsStream::handshake`]: advances the handshake as far as the transport allows and returns
    /// `Poll::Pending` while it waits for the peer.
    pub fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_handshake_inner(&mut self.io, &mut self.session, &mut self.flush_pending, cx)
    }

    /// Completes the handshake.
    pub async fn handshake(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_handshake(cx)).await
    }
    /// Reads up to `buf.len()` bytes; `Ok(0)` is a clean end of stream (the peer sent close_notify).
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut *buf);
            ready!(Pin::new(&mut *self).poll_read(cx, &mut rb))?;
            Poll::Ready(Ok(rb.filled().len()))
        })
        .await
    }
    /// Fills `buf` completely or fails (`UnexpectedEof` if the stream ends first).
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut at = 0;
        while at < buf.len() {
            let n = self.read(&mut buf[at..]).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the stream ended before the buffer was full"));
            }
            at += n;
        }
        Ok(())
    }
    /// Writes all of `data`.
    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        let mut at = 0;
        while at < data.len() {
            let n = poll_fn(|cx| Pin::new(&mut *self).poll_write(cx, &data[at..])).await?;
            at += n;
        }
        Ok(())
    }
    /// Pushes everything queued to the transport and flushes it.
    pub async fn flush(&mut self) -> io::Result<()> {
        poll_fn(|cx| Pin::new(&mut *self).poll_flush(cx)).await
    }
    /// Sends close_notify, flushes, and shuts the transport down.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        poll_fn(|cx| Pin::new(&mut *self).poll_shutdown(cx)).await
    }
}

impl<IO, S> AsyncRead for TlsStream<IO, S>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: DerefMut + Deref<Target = Session> + Unpin,
{
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(poll_handshake_inner(&mut this.io, &mut this.session, &mut this.flush_pending, cx))?;
        loop {
            // keep our own output (KeyUpdate answers, alerts) moving; a full transport is not an error here
            if let Poll::Ready(Err(e)) = send_all(&mut this.io, &mut this.session, cx) {
                return Poll::Ready(Err(e));
            }
            match this.session.reader().read(buf.unfilled_mut()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(())); // n == 0: clean end of stream
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            ready!(recv_step(&mut this.io, &mut this.session, cx))?;
        }
    }
}

impl<IO, S> AsyncWrite for TlsStream<IO, S>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: DerefMut + Deref<Target = Session> + Unpin,
{
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.closed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "write after shutdown")));
        }
        ready!(poll_handshake_inner(&mut this.io, &mut this.session, &mut this.flush_pending, cx))?;
        // back-pressure: what we queued earlier has to be on its way before we take more
        ready!(send_all(&mut this.io, &mut this.session, cx))?;
        let n = data.len().min(WRITE_CHUNK);
        this.session.writer().write_all(&data[..n])?;
        if let Poll::Ready(Err(e)) = send_all(&mut this.io, &mut this.session, cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(send_all(&mut this.io, &mut this.session, cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(poll_handshake_inner(&mut this.io, &mut this.session, &mut this.flush_pending, cx))?;
        if !this.closed {
            this.session.close();
            this.closed = true;
        }
        ready!(send_all(&mut this.io, &mut this.session, cx))?;
        match ready!(Pin::new(&mut this.io).poll_shutdown(cx)) {
            // close_notify has been written; the peer is already gone, so there is no connection left to half-close
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Poll::Ready(Ok(())),
            r => Poll::Ready(r),
        }
    }
}

// ------------------------------------------------------------------------------------------------ split

/// What the transport is given as its waker when the stream is split: waking it wakes whichever half last said it was waiting.
#[derive(Default)]
struct FanOut {
    slots: Mutex<[Option<Waker>; 2]>,
}

impl FanOut {
    fn set(&self, which: usize, w: &Waker) {
        let mut g = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if !g[which].as_ref().is_some_and(|old| old.will_wake(w)) {
            g[which] = Some(w.clone());
        }
    }
}

impl Wake for FanOut {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        // take them out and wake outside the lock; a half that is still pending registers itself again when polled
        let ws: Vec<Waker> = {
            let mut g = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            g.iter_mut().filter_map(Option::take).collect()
        };
        for w in ws {
            w.wake();
        }
    }
}

struct Shared<IO, S> {
    stream: Mutex<TlsStream<IO, S>>,
    fan: Arc<FanOut>,
    waker: Waker,
}

impl<IO, S> Shared<IO, S>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: DerefMut + Deref<Target = Session> + Unpin,
{
    /// Runs one poll of the shared stream on behalf of half `which` (0 = read, 1 = write).
    fn with<R>(&self, which: usize, cx: &mut Context<'_>, f: impl FnOnce(Pin<&mut TlsStream<IO, S>>, &mut Context<'_>) -> Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        self.fan.set(which, cx.waker());
        let mut g = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        let mut inner_cx = Context::from_waker(&self.waker);
        f(Pin::new(&mut *g), &mut inner_cx)
    }
}

/// The reading half of a split `TlsStream`.
pub struct ReadHalf<IO, S> {
    sh: Arc<Shared<IO, S>>,
}

/// The writing half of a split `TlsStream`.
pub struct WriteHalf<IO, S> {
    sh: Arc<Shared<IO, S>>,
}

impl<IO, S> TlsStream<IO, S>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: DerefMut + Deref<Target = Session> + Unpin,
{
    /// Splits into a reading and a writing half that can live in different tasks. `ReadHalf::unsplit` joins them again.
    pub fn split(self) -> (ReadHalf<IO, S>, WriteHalf<IO, S>) {
        let fan = Arc::new(FanOut::default());
        let waker = Waker::from(fan.clone());
        let sh = Arc::new(Shared { stream: Mutex::new(self), fan, waker });
        (ReadHalf { sh: sh.clone() }, WriteHalf { sh })
    }
}

impl<IO, S> ReadHalf<IO, S>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: DerefMut + Deref<Target = Session> + Unpin,
{
    /// Joins the halves of the same stream again; `None` (and the halves are dropped) when they belong to different streams.
    pub fn unsplit(self, w: WriteHalf<IO, S>) -> Option<TlsStream<IO, S>> {
        if !Arc::ptr_eq(&self.sh, &w.sh) {
            return None;
        }
        drop(w);
        let sh = Arc::try_unwrap(self.sh).ok()?;
        Some(sh.stream.into_inner().unwrap_or_else(|e| e.into_inner()))
    }
    /// Runs `f` on the session (negotiated version, ALPN, peer certificates, exporters).
    pub fn with_session<R>(&self, f: impl FnOnce(&Session) -> R) -> R {
        let g = self.sh.stream.lock().unwrap_or_else(|e| e.into_inner());
        f(g.session())
    }
    /// Reads up to `buf.len()` bytes like [`TlsStream::read`]; `Ok(0)` is a clean end of stream (the peer sent close_notify).
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut *buf);
            ready!(Pin::new(&mut *self).poll_read(cx, &mut rb))?;
            Poll::Ready(Ok(rb.filled().len()))
        })
        .await
    }
    /// Fills `buf` completely or fails with `UnexpectedEof`, like [`TlsStream::read_exact`].
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut at = 0;
        while at < buf.len() {
            let n = self.read(&mut buf[at..]).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the stream ended before the buffer was full"));
            }
            at += n;
        }
        Ok(())
    }
}

impl<IO, S> WriteHalf<IO, S>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: DerefMut + Deref<Target = Session> + Unpin,
{
    /// Writes all of `data`, waiting as needed, like [`TlsStream::write_all`].
    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        let mut at = 0;
        while at < data.len() {
            let n = poll_fn(|cx| Pin::new(&mut *self).poll_write(cx, &data[at..])).await?;
            at += n;
        }
        Ok(())
    }
    /// Pushes everything queued to the transport and flushes it, like [`TlsStream::flush`].
    pub async fn flush(&mut self) -> io::Result<()> {
        poll_fn(|cx| Pin::new(&mut *self).poll_flush(cx)).await
    }
    /// Sends close_notify and shuts the transport's sending side down; the read half keeps working until the peer's close_notify.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        poll_fn(|cx| Pin::new(&mut *self).poll_shutdown(cx)).await
    }
}

impl<IO, S> AsyncRead for ReadHalf<IO, S>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: DerefMut + Deref<Target = Session> + Unpin,
{
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.sh.with(0, cx, |s, cx| s.poll_read(cx, buf))
    }
}

impl<IO, S> AsyncWrite for WriteHalf<IO, S>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    S: DerefMut + Deref<Target = Session> + Unpin,
{
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.sh.with(1, cx, |s, cx| s.poll_write(cx, data))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sh.with(1, cx, |s, cx| s.poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sh.with(1, cx, |s, cx| s.poll_shutdown(cx))
    }
}

// ------------------------------------------------------------------------------------------------ connect / accept

fn other<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::other(e.to_string())
}

/// Client handshake over `io`; the returned stream is ready for application data.
pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(config: Arc<ClientConfig>, name: PeerName<'static>, io: IO) -> io::Result<TlsStream<IO, ClientSession>> {
    let mut s = TlsStream::new(io, ClientSession::new(config, name).map_err(other)?);
    s.handshake().await?;
    Ok(s)
}

/// Server handshake over `io`; the returned stream is ready for application data.
pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(config: Arc<ServerConfig>, io: IO) -> io::Result<TlsStream<IO, ServerSession>> {
    let mut s = TlsStream::new(io, ServerSession::new(config).map_err(other)?);
    s.handshake().await?;
    Ok(s)
}

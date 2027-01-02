# Using `ferrotls::aio` with an async runtime

`ferrotls::aio` is poll-based and has no dependency on any runtime (the crate takes no third-party dependencies, so it cannot name tokio's or
futures-io's traits). Its `AsyncRead` / `AsyncWrite` have the shape of tokio's, so putting a runtime's socket under FerroTLS, or FerroTLS
under a runtime library, takes one small newtype each way. Copy what you need into your own crate:

```rust
use ferrotls::aio::{self, AsyncRead, AsyncWrite, ReadBuf};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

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
```

In your code replace `tokio_like::` with `tokio::io::` (`ReadBuf::new`, `filled`, `initialize_unfilled`, `advance` exist there with these
meanings) and `futures_like::` with `futures_io::` (or `futures::io::`). tokio's `ReadBuf::initialize_unfilled` zero-fills the unused part first, which is
fine here.

Typical use with tokio:

```rust
let tcp = tokio::net::TcpStream::connect(addr).await?;
let tls = aio::connect(client_config, peer_name, FromTokio(tcp)).await?;   // ferrotls handshake over the tokio socket
let mut for_hyper = ToTokio(tls);                                         // tokio::io::{AsyncRead, AsyncWrite} again
```

## What is verified, and what is not

`tests/aio_wrappers.rs` runs exactly this wrapper code (the block above is copied from it) against stand-in traits that copy the
signatures of tokio's and futures-io's: a "tokio-style" client and a "futures-style" server complete a handshake over real non-blocking
sockets, move 300 000 bytes each way, shut down cleanly with close_notify, and a garbage peer yields an error. **It has never been compiled
against the real tokio or futures-io crates** (no network here, and the dependency policy forbids them in this crate): the signatures were
written from memory of their documentation. If a signature differs, the compiler tells you at the first build. Nothing was run on a real
runtime (no reactor, no wakers other than "wake immediately"), and the wrappers add no buffering, so a runtime's cancellation rules apply:
dropping a `connect` future in the middle of the handshake abandons the connection.

A ready-made `ferrotls-tokio` crate (with the dependency) is the natural next step once the crate is published; it would be about these 80 lines.

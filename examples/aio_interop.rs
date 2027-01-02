//! Async adapter against other TLS stacks (scripts/interop_aio.sh): a client and a one-shot echo server on non-blocking
//! TCP sockets, driven by a minimal busy-polling executor.
//!
//!   aio_interop client <host:port> <ca.pem> <server-name>     sends an HTTP/1.0 request, prints the reply
//!   aio_interop server <host:port> <cert.pem> <key.pem>       accepts one connection and echoes until close_notify
use ferrotls::aio::{self, AsyncRead, AsyncWrite, ReadBuf};
use ferrotls::api::{pem_load, ClientConfig, PeerName, ServerConfig, TrustRoots};
use std::future::Future;
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

struct Tcp(std::net::TcpStream);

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
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            r => Poll::Ready(r),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.shutdown(std::net::Shutdown::Write))
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: the vtable functions never touch the data pointer
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut f = Box::pin(f);
    let start = std::time::Instant::now();
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        assert!(start.elapsed().as_secs() < 20, "timed out");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("client") => {
            let mut roots = TrustRoots::empty();
            roots.add_parsable_certificates(pem_load::certs(&std::fs::read_to_string(&a[3]).unwrap()).unwrap());
            let mut cfg = ClientConfig::new(&roots).unwrap();
            if std::env::var("FERRO_TLS12_ONLY").is_ok() {
                cfg = cfg.tls12_only();
            }
            let sock = std::net::TcpStream::connect(&a[2]).unwrap();
            sock.set_nonblocking(true).unwrap();
            let name = PeerName::try_from(a[4].clone()).unwrap();
            let out = block_on(async move {
                let mut s = aio::connect(Arc::new(cfg), name, Tcp(sock)).await.map_err(|e| format!("CONNECT FAILED: {e}"))?;
                let proto = s.session().protocol().unwrap_or("?");
                s.write_all(b"GET / HTTP/1.0\r\n\r\n").await.map_err(|e| e.to_string())?;
                let mut all = Vec::new();
                let mut b = [0u8; 4096];
                loop {
                    match s.read(&mut b).await {
                        Ok(0) => break,
                        Ok(n) => all.extend_from_slice(&b[..n]),
                        // some servers close the socket right after the response, without close_notify
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !all.is_empty() => break,
                        Err(e) => return Err(format!("READ FAILED: {e}")),
                    }
                }
                let _ = s.shutdown().await;
                Ok::<_, String>(format!("VERSION: {proto}\n{}", String::from_utf8_lossy(&all)))
            });
            match out {
                Ok(t) => println!("{t}"),
                Err(e) => {
                    println!("{e}");
                    std::process::exit(1)
                }
            }
        }
        Some("server") => {
            let chain = pem_load::certs(&std::fs::read_to_string(&a[3]).unwrap()).unwrap();
            let key = pem_load::private_key(&std::fs::read_to_string(&a[4]).unwrap()).unwrap().unwrap();
            let cfg = Arc::new(ServerConfig::new(chain, key).unwrap());
            let l = std::net::TcpListener::bind(&a[2]).unwrap();
            eprintln!("listening");
            let (sock, _) = l.accept().unwrap();
            sock.set_nonblocking(true).unwrap();
            let r = block_on(async move {
                let mut s = aio::accept(cfg, Tcp(sock)).await?;
                eprintln!("VERSION: {}", s.session().protocol().unwrap_or("?"));
                let mut b = [0u8; 4096];
                loop {
                    let n = s.read(&mut b).await?;
                    if n == 0 {
                        break;
                    }
                    s.write_all(&b[..n]).await?;
                }
                s.shutdown().await
            });
            eprintln!("{}", if r.is_ok() { "DONE".to_string() } else { format!("FAILED: {r:?}") });
        }
        _ => eprintln!("usage: aio_interop client|server ..."),
    }
}

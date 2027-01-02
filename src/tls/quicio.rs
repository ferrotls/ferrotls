//! The sans-IO core of the QUIC TLS hook (RFC 9001): the same handshake code as ordinary TLS, run without the record layer.
//! Public face: `crate::quic`.

use super::conn::{
    lock, server_future, verified_future, HandshakeFuture, QuicState, ServerConfig, SessionInfo, TlsError, VerifyConfig, Wire,
};
use super::engine::{RecvCore, RecvError};
use super::handshake::HsError;
use crate::quic::events::{Event, Level};
use std::sync::{Arc, Mutex};

/// Most handshake bytes buffered from the QUIC stack before they are consumed (a handshake flight, with a generous margin).
const MAX_PENDING_CRYPTO: usize = 256 * 1024;

pub(crate) struct QuicCore {
    wire: Arc<Mutex<Wire>>,
    fut: Option<HandshakeFuture<'static>>,
    recv: Option<RecvCore>,
    info: Option<SessionInfo>,
    failed: Option<TlsError>,
}

impl QuicCore {
    fn wire_with(tp: Vec<u8>) -> Arc<Mutex<Wire>> {
        let mut w = Wire::default();
        w.quic = Some(Box::new(QuicState { local_tp: tp, ..QuicState::default() }));
        Arc::new(Mutex::new(w))
    }

    pub(crate) fn client(cfg: Arc<VerifyConfig>, tp: Vec<u8>) -> Result<QuicCore, TlsError> {
        let wire = Self::wire_with(tp);
        let w = wire.clone();
        let fut: HandshakeFuture<'static> = Box::pin(async move { verified_future(&cfg, &w)?.await });
        Ok(QuicCore { wire, fut: Some(fut), recv: None, info: None, failed: None })
    }

    pub(crate) fn server(cfg: Arc<ServerConfig>, tp: Vec<u8>) -> Result<QuicCore, TlsError> {
        let wire = Self::wire_with(tp);
        let w = wire.clone();
        let fut: HandshakeFuture<'static> = Box::pin(async move { server_future(&cfg, &w)?.await });
        Ok(QuicCore { wire, fut: Some(fut), recv: None, info: None, failed: None })
    }

    fn fail(&mut self, e: TlsError) -> TlsError {
        let copy = match &e {
            TlsError::Protocol(p) => TlsError::Protocol(HsError { alert: p.alert, reason: p.reason }),
            TlsError::Alert(a) => TlsError::Alert(*a),
            other => TlsError::Io(std::io::Error::new(std::io::ErrorKind::Other, other.to_string())),
        };
        self.failed = Some(copy);
        self.fut = None;
        e
    }

    fn failed_err(&self) -> Option<TlsError> {
        self.failed.as_ref().map(|e| match e {
            TlsError::Protocol(p) => TlsError::Protocol(HsError { alert: p.alert, reason: p.reason }),
            TlsError::Alert(a) => TlsError::Alert(*a),
            other => TlsError::Io(std::io::Error::new(std::io::ErrorKind::Other, other.to_string())),
        })
    }

    /// Handshake data from a CRYPTO frame at `level` (in order, without gaps: reassembly is the QUIC stack's job).
    pub(crate) fn provide(&mut self, level: Level, data: &[u8]) -> Result<(), TlsError> {
        if let Some(e) = self.failed_err() {
            return Err(e);
        }
        if level == Level::ZeroRtt {
            // 0-RTT packets carry application data only, never CRYPTO frames (RFC 9001 section 4.1.3)
            self.queue_alert(10);
            return Err(self.fail(TlsError::Protocol(HsError { alert: 10, reason: "handshake data at the 0-RTT level" })));
        }
        if let Some(r) = self.recv.as_mut() {
            // after the handshake only 1-RTT data (NewSessionTicket) is acceptable
            if level != Level::OneRtt {
                let e = TlsError::Protocol(HsError { alert: 10, reason: "handshake data at a finished encryption level" });
                self.queue_alert(10);
                return Err(self.fail(e));
            }
            return match r.on_quic_crypto(data) {
                Ok(()) => Ok(()),
                Err(RecvError::Fatal(p)) => {
                    self.queue_alert(p.alert);
                    Err(self.fail(TlsError::Protocol(p)))
                }
                Err(RecvError::PeerAlert(d)) => Err(self.fail(TlsError::Alert(d))),
                Err(RecvError::Other(e)) => Err(self.fail(e)),
            };
        }
        let mut w = lock(&self.wire);
        let q = w.quic.as_mut().expect("quic wire");
        let pending: usize = q.inq.iter().map(|(_, d)| d.len()).sum();
        if pending + data.len() > MAX_PENDING_CRYPTO {
            drop(w);
            let e = TlsError::Protocol(HsError { alert: 80, reason: "too much unprocessed handshake data" });
            self.queue_alert(80);
            return Err(self.fail(e));
        }
        if !data.is_empty() {
            q.inq.push_back((level, data.to_vec()));
        }
        Ok(())
    }

    fn queue_alert(&mut self, a: u8) {
        if let Some(q) = lock(&self.wire).quic.as_mut() {
            q.alert = Some(a);
        }
    }

    /// Runs the handshake as far as the input allows.
    pub(crate) fn advance(&mut self) -> Result<(), TlsError> {
        if let Some(e) = self.failed_err() {
            return Err(e);
        }
        let Some(fut) = self.fut.as_mut() else { return Ok(()) };
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Pending => Ok(()),
            std::task::Poll::Ready(Err(e)) => Err(self.fail(e)),
            std::task::Poll::Ready(Ok(est)) => {
                self.fut = None;
                let (rx, _tx, info, resumption, post, _pha) = est.into_parts();
                let mut r = RecvCore::new(rx, resumption);
                r.quic = true;
                self.recv = Some(r);
                self.info = Some(info);
                let mut w = lock(&self.wire);
                if let Some(q) = w.quic.as_mut() {
                    for m in post {
                        q.out.push((Level::OneRtt, m));
                    }
                    q.events.push_back(Event::HandshakeComplete);
                }
                Ok(())
            }
        }
    }

    pub(crate) fn take_out(&mut self) -> Vec<(Level, Vec<u8>)> {
        lock(&self.wire).quic.as_mut().map(|q| std::mem::take(&mut q.out)).unwrap_or_default()
    }

    pub(crate) fn poll_event(&mut self) -> Option<Event> {
        lock(&self.wire).quic.as_mut().and_then(|q| q.events.pop_front())
    }

    pub(crate) fn alert(&self) -> Option<u8> {
        lock(&self.wire).quic.as_ref().and_then(|q| q.alert)
    }

    pub(crate) fn peer_transport_parameters(&self) -> Option<Vec<u8>> {
        lock(&self.wire).quic.as_ref().and_then(|q| q.peer_tp.clone())
    }

    pub(crate) fn info(&self) -> Option<&SessionInfo> {
        self.info.as_ref()
    }

    pub(crate) fn is_handshaking(&self) -> bool {
        self.fut.is_some()
    }

    pub(crate) fn is_failed(&self) -> bool {
        self.failed.is_some()
    }
}

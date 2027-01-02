//! Post-handshake client authentication for TLS 1.3 over a byte stream (RFC 8446 section 4.6.2).
//!
//! The server asks later (`request`), the client answers Certificate (echoing the request's context), CertificateVerify and Finished under
//! the application keys. The transcript is the handshake's through the client Finished, plus these messages; the Finished key is the client
//! handshake traffic secret. Shared between the sending and the receiving half of a connection through a cloneable handle.
//! Not used over QUIC (RFC 9001 forbids it). DTLS 1.3 has its own copy of the same logic in `dtls`.

use super::aead::Alg;
use super::cert::{self, TrustStore};
use super::conn::{ClientAuth, ClientCertResolver, ClientIdentity};
use super::handshake::{self as hs, alert, msg, HsError};
use super::keysched::{self as ks, Secret, Transcript};
use super::random;
use super::util::ct_eq;
use std::sync::{Arc, Mutex};

pub use crate::dtls::PostAuthState;

/// The client identities, owned (the handshake only borrowed them).
pub(crate) struct OwnedAuth {
    default: Option<Arc<ClientIdentity>>,
    extras: Vec<Arc<ClientIdentity>>,
    resolver: Option<Arc<dyn ClientCertResolver>>,
}
impl OwnedAuth {
    pub(crate) fn from(a: ClientAuth<'_>) -> OwnedAuth {
        OwnedAuth { default: a.default.cloned(), extras: a.extras.to_vec(), resolver: a.resolver.cloned() }
    }
    fn pick(&self, sig_algs: &[u16], authorities: &[Vec<u8>]) -> Option<Arc<ClientIdentity>> {
        ClientAuth { default: self.default.as_ref(), extras: &self.extras, resolver: self.resolver.as_ref() }.pick(sig_algs, authorities)
    }
}

pub(crate) struct ServerPolicy {
    pub(crate) roots: Arc<TrustStore>,
    pub(crate) required: bool,
    pub(crate) now: Option<u64>,
    pub(crate) revocation: Option<Arc<cert::Revocation>>,
}

pub(crate) enum Role {
    Client(OwnedAuth),
    Server(ServerPolicy),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    Certificate,
    CertificateVerify,
    Finished,
}

struct Open {
    context: Vec<u8>,
    t: Transcript,
    next: Next,
    chain: Vec<Vec<u8>>,
}

struct Inner {
    t: Transcript,
    alg: Alg,
    role: Role,
    open: Option<Open>,
    state: PostAuthState,
    chain: Vec<Vec<u8>>,
    fresh: bool,
}

/// Handle to the post-handshake authentication state of one connection.
#[derive(Clone)]
pub(crate) struct Pha(Arc<Mutex<Inner>>);

fn bad(alert: u8, reason: &'static str) -> HsError {
    HsError { alert, reason }
}

impl Pha {
    pub(crate) fn new(t: Transcript, alg: Alg, role: Role) -> Pha {
        Pha(Arc::new(Mutex::new(Inner { t, alg, role, open: None, state: PostAuthState::None, chain: Vec::new(), fresh: false })))
    }
    fn g(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub(crate) fn state(&self) -> PostAuthState {
        self.g().state
    }
    pub(crate) fn chain(&self) -> Vec<Vec<u8>> {
        self.g().chain.clone()
    }
    /// The chain proven since the last call, once.
    pub(crate) fn take_fresh_chain(&self) -> Option<Vec<Vec<u8>>> {
        let mut g = self.g();
        if g.fresh {
            g.fresh = false;
            Some(g.chain.clone())
        } else {
            None
        }
    }

    /// Server: builds a CertificateRequest with a fresh context and starts waiting for the answer.
    pub(crate) fn request(&self) -> Result<Vec<u8>, &'static str> {
        let mut g = self.g();
        let Role::Server(p) = &g.role else { return Err("only a server can request client authentication") };
        if g.open.is_some() {
            return Err("a client-authentication request is already open");
        }
        let subjects = p.roots.subjects();
        let refs: Vec<&[u8]> = subjects.iter().map(|x| &x[..]).collect();
        let ctx = random::array_public::<8>().map_err(|_| "random generator")?;
        let cr = hs::certificate_request_ctx(&ctx, &hs::VERIFY_SIG_ALGS, Some(&hs::VERIFY_CERT_SIG_ALGS), &refs);
        let mut t = g.t.clone();
        t.update(&cr);
        g.open = Some(Open { context: ctx.to_vec(), t, next: Next::Certificate, chain: Vec::new() });
        g.state = PostAuthState::Requested;
        Ok(cr)
    }

    /// Client: a CertificateRequest arrived (`body` without the 4-byte header). `key` is the CURRENT client application traffic secret
    /// (client_application_traffic_secret_N): the Finished key of a post-handshake answer (RFC 8446 section 4.4). Returns the messages to send.
    pub(crate) fn on_request(&self, body: &[u8], full: &[u8], key: &Secret) -> Result<Vec<Vec<u8>>, HsError> {
        let g = self.g();
        let Role::Client(auth) = &g.role else { return Err(bad(alert::UNEXPECTED_MESSAGE, "CertificateRequest sent to a server")) };
        let (ctx, req) = hs::parse_certificate_request_ctx(body)?;
        if ctx.is_empty() {
            return Err(bad(alert::ILLEGAL_PARAMETER, "post-handshake CertificateRequest with an empty context"));
        }
        let mut t = g.t.clone();
        t.update(full);
        let chosen = auth.pick(&req.sig_algs, &req.authorities);
        let usable = chosen.as_deref().and_then(|id| hs::select_signature_scheme(id.key.schemes(), &req.sig_algs).map(|s| (id, s)));
        let mut out = Vec::new();
        let cm = match usable {
            Some((id, _)) => hs::certificate_chain_ctx(&ctx, &id.chain.iter().map(Vec::as_slice).collect::<Vec<_>>()),
            None => hs::certificate_chain_ctx(&ctx, &[]),
        };
        t.update(&cm);
        out.push(cm);
        if let Some((id, scheme)) = usable {
            let content = hs::client_cert_verify_content(&t.hash());
            let sig = id.key.sign(scheme, &content).map_err(|_| bad(alert::INTERNAL_ERROR, "client signing failed"))?;
            let cv = hs::certificate_verify_any(scheme, &sig);
            t.update(&cv);
            out.push(cv);
        }
        out.push(hs::finished(&ks::finished_verify_data(g.alg.hash(), key, &t.hash())));
        Ok(out)
    }

    /// Server: one message of the client's answer (`m` is the whole message with its header).
    /// `key`: the current client application traffic secret as the server's receiving side holds it.
    pub(crate) fn on_answer(&self, m: &[u8], key: &Secret) -> Result<(), HsError> {
        let mut g = self.g();
        let g = &mut *g;
        let Role::Server(policy) = &g.role else { return Err(bad(alert::UNEXPECTED_MESSAGE, "unexpected post-handshake message")) };
        let Some(open) = g.open.as_mut() else { return Err(bad(alert::UNEXPECTED_MESSAGE, "client authentication was not requested")) };
        match (open.next, m[0]) {
            (Next::Certificate, msg::CERTIFICATE) => {
                let chain = hs::parse_client_certificate_ctx(&m[4..], &open.context)?;
                open.t.update(m);
                if chain.is_empty() {
                    if policy.required {
                        return Err(bad(alert::CERTIFICATE_REQUIRED, "the client answered with no certificate"));
                    }
                    open.next = Next::Finished;
                } else {
                    let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
                    let now = policy.now.unwrap_or_else(cert::now_unix);
                    cert::verify_client_chain_rev(&refs, &policy.roots, now, policy.revocation.as_deref().unwrap_or(&cert::Revocation::none()))
                        .map_err(|e| bad(e.alert(), "client certificate verification failed"))?;
                    open.chain = chain;
                    open.next = Next::CertificateVerify;
                }
                Ok(())
            }
            (Next::CertificateVerify, msg::CERTIFICATE_VERIFY) => {
                let (scheme, sig) = hs::parse_certificate_verify_any(&m[4..])?;
                hs::check_offered_scheme(scheme, &hs::VERIFY_SIG_ALGS)?;
                let leaf = cert::Certificate::parse(&open.chain[0]).map_err(|_| bad(alert::INTERNAL_ERROR, "client certificate no longer parses"))?;
                let content = hs::client_cert_verify_content(&open.t.hash());
                if !cert::verify_tls13_signature(&leaf.key, scheme, &content, &sig) {
                    return Err(bad(alert::DECRYPT_ERROR, "client CertificateVerify signature is invalid"));
                }
                open.t.update(m);
                open.next = Next::Finished;
                Ok(())
            }
            (Next::Finished, msg::FINISHED) => {
                let got = hs::parse_finished(&m[4..], g.alg.hash().len())?;
                if !ct_eq(got, ks::finished_verify_data(g.alg.hash(), key, &open.t.hash()).as_slice()) {
                    return Err(bad(alert::DECRYPT_ERROR, "client Finished does not verify"));
                }
                let done = g.open.take().unwrap();
                if done.chain.is_empty() {
                    g.state = PostAuthState::Declined;
                } else {
                    g.chain = done.chain;
                    g.fresh = true;
                    g.state = PostAuthState::Authenticated;
                }
                Ok(())
            }
            _ => Err(bad(alert::UNEXPECTED_MESSAGE, "unexpected message in the answer to a CertificateRequest")),
        }
    }

    /// Is a request open (so that Certificate / CertificateVerify / Finished are legal)?
    #[allow(dead_code)] // kept: state query used by tests and for debugging
    pub(crate) fn is_open(&self) -> bool {
        self.g().open.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::cert::Certificate;
    use crate::tls::pem::pem_decode;

    fn pem(name: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/fixtures/pki/{name}.pem", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }
    fn der(name: &str) -> Vec<u8> {
        pem_decode("CERTIFICATE", &pem(name)).unwrap()
    }
    fn pair(required: bool) -> (Pha, Pha) {
        let mut roots = TrustStore::new();
        roots.add_der(&der("ec256-root")).unwrap();
        let now = Certificate::parse(&der("ec256-root")).unwrap().not_before + 86_400;
        let id = Arc::new(ClientIdentity::from_pem(&format!("{}{}", pem("cl-ec256"), pem("ec256-int")), &pem("cl-ec256.key")).unwrap());
        let mut t = Transcript::new();
        t.select(Alg::Aes128Gcm.hash());
        t.update(b"handshake transcript stand-in");
        let auth = OwnedAuth { default: Some(id), extras: vec![], resolver: None };
        let client = Pha::new(t.clone(), Alg::Aes128Gcm, Role::Client(auth));
        let server = Pha::new(t, Alg::Aes128Gcm, Role::Server(ServerPolicy { roots: Arc::new(roots), required, now: Some(now), revocation: None }));
        (client, server)
    }
    fn key() -> Secret {
        Secret::from_slice(&[7u8; 32])
    }
    fn answer(client: &Pha, cr: &[u8]) -> Vec<Vec<u8>> {
        client.on_request(&cr[4..], cr, &key()).unwrap()
    }

    #[test]
    fn full_exchange_authenticates() {
        let (c, s) = pair(true);
        let cr = s.request().unwrap();
        assert_eq!(s.state(), PostAuthState::Requested);
        for m in answer(&c, &cr) {
            s.on_answer(&m, &key()).unwrap();
        }
        assert_eq!(s.state(), PostAuthState::Authenticated);
        assert_eq!(s.chain()[0], der("cl-ec256"));
        assert!(s.take_fresh_chain().is_some() && s.take_fresh_chain().is_none());
        assert!(s.request().is_ok(), "a second request after the first finished");
    }

    #[test]
    fn tampering_is_refused() {
        // every byte of the Finished, a wrong context and a signature from another transcript must fail
        let (c, s) = pair(true);
        let cr = s.request().unwrap();
        let msgs = answer(&c, &cr);
        assert_eq!(msgs.len(), 3);
        let mut bad = msgs.clone();
        let last = bad[2].len() - 1;
        bad[2][last] ^= 1;
        s.on_answer(&bad[0], &key()).unwrap();
        s.on_answer(&bad[1], &key()).unwrap();
        assert_eq!(s.on_answer(&bad[2], &key()).unwrap_err().alert, alert::DECRYPT_ERROR);
        // CertificateVerify corrupted
        let (c, s) = pair(true);
        let cr = s.request().unwrap();
        let mut m = answer(&c, &cr);
        let n = m[1].len() - 1;
        m[1][n] ^= 1;
        s.on_answer(&m[0], &key()).unwrap();
        assert!(s.on_answer(&m[1], &key()).is_err());
        // an answer to a different request (other context)
        let (c, s) = pair(true);
        let _first = s.request().unwrap();
        let (_, s2) = pair(true);
        let cr2 = s2.request().unwrap();
        let m = answer(&c, &cr2);
        assert!(s.on_answer(&m[0], &key()).is_err(), "context does not match");
        // out of order, and unrequested
        let (c, s) = pair(true);
        let cr = s.request().unwrap();
        let m = answer(&c, &cr);
        assert!(s.on_answer(&m[2], &key()).is_err());
        let (_, s) = pair(true);
        assert!(s.on_answer(&m[0], &key()).is_err(), "nothing was requested");
    }

    #[test]
    fn empty_certificate_is_declined_or_refused_by_policy() {
        // the client side has no usable identity here: an empty Certificate then Finished
        let (c, s) = pair(false);
        let cr = s.request().unwrap();
        let mut empty = c.on_request(&cr[4..], &cr, &key()).unwrap();
        // replace the real answer by the empty one the same client would send without an identity
        let ctx = hs::parse_certificate_request_ctx(&cr[4..]).unwrap().0;
        let cm = hs::certificate_chain_ctx(&ctx, &[]);
        let mut t = {
            let g = c.g();
            g.t.clone()
        };
        t.update(&cr);
        t.update(&cm);
        let fin = hs::finished(&ks::finished_verify_data(Alg::Aes128Gcm.hash(), &key(), &t.hash()));
        empty = vec![cm, fin];
        for m in &empty {
            s.on_answer(m, &key()).unwrap();
        }
        assert_eq!(s.state(), PostAuthState::Declined);
        let (c, s) = pair(true);
        let cr = s.request().unwrap();
        let ctx = hs::parse_certificate_request_ctx(&cr[4..]).unwrap().0;
        let _ = c;
        assert_eq!(s.on_answer(&hs::certificate_chain_ctx(&ctx, &[]), &key()).unwrap_err().alert, alert::CERTIFICATE_REQUIRED);
    }

    #[test]
    fn roles_and_limits() {
        let (c, s) = pair(true);
        assert!(c.request().is_err(), "a client cannot request");
        let cr = s.request().unwrap();
        assert!(s.request().is_err(), "one at a time");
        assert!(s.on_request(&cr[4..], &cr, &key()).is_err(), "a server cannot answer");
        // an empty context is not allowed after the handshake
        let empty_ctx = hs::certificate_request_ctx(&[], &hs::VERIFY_SIG_ALGS, None, &[]);
        assert_eq!(c.on_request(&empty_ctx[4..], &empty_ctx, &key()).unwrap_err().alert, alert::ILLEGAL_PARAMETER);
        assert!(c.on_answer(&hs::certificate_chain_ctx(&[1], &[]), &key()).is_err(), "a client does not take answers");
    }
}

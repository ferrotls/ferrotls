//! Session tickets for resumption (RFC 8446 sections 2.2, 4.2.11, 4.6.1): server-side stateless ticket sealing and a
//! client-side ticket store. Only `psk_dhe_ke` is supported (a fresh ephemeral key exchange on every resumption, so
//! resumed sessions keep forward secrecy), and there is no 0-RTT.

use super::aead::{self, Alg};
use super::handshake as hs;
use super::hashalg::{hkdf_expand, hkdf_extract, hmac, HashAlg, Secret};
use super::random;
use super::util::{ct_eq, zeroize};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default ticket lifetime. RFC 8446 allows at most seven days.
pub const DEFAULT_LIFETIME_SECS: u32 = 3600;
/// Tickets sent after every handshake. Clients use each ticket once.
pub const TICKETS_PER_CONNECTION: usize = 2;
/// How far a client's reported ticket age may exceed the lifetime before the ticket is refused.
const AGE_SLACK_MS: u64 = 60_000;
/// How far in the future (seconds) a ticket's issue time may lie before it is refused (clock steps).
const FUTURE_SLACK_SECS: u64 = 60;
const STATE_VERSION: u8 = 3;

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// server
// ---------------------------------------------------------------------------------------------

struct KeyEntry {
    name: [u8; 16],
    key: [u8; 32],
}

impl KeyEntry {
    fn from_secret(master: &[u8; 32]) -> KeyEntry {
        let prk = hkdf_extract(HashAlg::Sha256, b"ferrotls ticket v1", master);
        let mut key = [0u8; 32];
        hkdf_expand(HashAlg::Sha256, prk.as_slice(), b"ticket encryption key", &mut key).expect("in range");
        let tag = hmac(HashAlg::Sha256, master, b"ticket key name");
        let mut name = [0u8; 16];
        name.copy_from_slice(&tag.as_slice()[..16]);
        super::ctmark::public(&name); // the key name is sent in every ticket
        KeyEntry { name, key }
    }
}

impl Drop for KeyEntry {
    fn drop(&mut self) {
        zeroize(&mut self.key);
    }
}

/// What a server remembers inside a ticket (it keeps nothing itself).
pub struct TicketState {
    pub suite: Alg,
    pub psk: Secret,
    pub age_add: u32,
    pub issued: u64,
    pub lifetime: u32,
    pub server_name: Option<String>,
    pub alpn: Option<Vec<u8>>,
    /// 0 for a TLS 1.3 ticket (`psk` is the PSK); otherwise the TLS 1.2 cipher suite code and `psk` is the 48-byte
    /// master secret (RFC 5077). A ticket of one kind is never accepted by the other protocol version.
    pub tls12_suite: u16,
    /// Early data (0-RTT) the ticket allows, in bytes; 0 = none (RFC 8446 section 4.2.10).
    pub max_early: u32,
}

impl TicketState {
    fn encode(&self) -> Vec<u8> {
        let mut o = vec![STATE_VERSION];
        o.extend_from_slice(&hs::suite_code(self.suite).to_be_bytes());
        o.push(self.psk.len() as u8);
        o.extend_from_slice(self.psk.as_slice());
        o.extend_from_slice(&self.age_add.to_be_bytes());
        o.extend_from_slice(&self.issued.to_be_bytes());
        o.extend_from_slice(&self.lifetime.to_be_bytes());
        o.extend_from_slice(&self.tls12_suite.to_be_bytes());
        o.extend_from_slice(&self.max_early.to_be_bytes());
        for field in [self.server_name.as_deref().map(str::as_bytes), self.alpn.as_deref()] {
            let b = field.unwrap_or(&[]);
            o.push(b.len() as u8); // both are at most 255 bytes by construction; an empty field means "none"
            o.extend_from_slice(b);
        }
        o
    }

    fn decode(b: &[u8]) -> Option<TicketState> {
        let mut r = b;
        fn take<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            if r.len() < n {
                return None;
            }
            let (a, rest) = r.split_at(n);
            *r = rest;
            Some(a)
        }
        if take(&mut r, 1)?[0] != STATE_VERSION {
            return None;
        }
        let suite = hs::alg_from_suite(u16::from_be_bytes(take(&mut r, 2)?.try_into().ok()?))?;
        let n = take(&mut r, 1)?[0] as usize;
        let psk_bytes = take(&mut r, n)?;
        let age_add = u32::from_be_bytes(take(&mut r, 4)?.try_into().ok()?);
        let issued = u64::from_be_bytes(take(&mut r, 8)?.try_into().ok()?);
        let lifetime = u32::from_be_bytes(take(&mut r, 4)?.try_into().ok()?);
        let tls12_suite = u16::from_be_bytes(take(&mut r, 2)?.try_into().ok()?);
        let max_early = u32::from_be_bytes(take(&mut r, 4)?.try_into().ok()?);
        if n != if tls12_suite == 0 { suite.hash().len() } else { 48 } {
            return None;
        }
        let psk = Secret::from_slice(psk_bytes);
        let n = take(&mut r, 1)?[0] as usize;
        let sni = take(&mut r, n)?;
        let server_name = if sni.is_empty() { None } else { Some(String::from_utf8(sni.to_vec()).ok()?) };
        let n = take(&mut r, 1)?[0] as usize;
        let a = take(&mut r, n)?;
        let alpn = if a.is_empty() { None } else { Some(a.to_vec()) };
        if !r.is_empty() {
            return None;
        }
        Some(TicketState { suite, psk, age_add, issued, lifetime, server_name, alpn, tls12_suite, max_early })
    }

    /// Is the ticket within its lifetime at `now` (Unix seconds), and is the age the client reports plausible?
    /// `obfuscated_age` is the client's `obfuscated_ticket_age` (RFC 8446 section 4.2.11.1).
    pub fn is_fresh(&self, now: u64, obfuscated_age: u32) -> bool {
        if self.issued > now.saturating_add(FUTURE_SLACK_SECS) || now >= self.issued.saturating_add(u64::from(self.lifetime)) {
            return false;
        }
        let reported_ms = u64::from(obfuscated_age.wrapping_sub(self.age_add));
        reported_ms <= u64::from(self.lifetime) * 1000 + AGE_SLACK_MS
    }
}

/// Remembers the PSK binders of recently accepted 0-RTT handshakes so that a recorded ClientHello cannot be replayed
/// (RFC 8446 section 8.2). An entry lives for `ttl`, which must be longer than the window in which the server accepts a
/// ticket's reported age; when `capacity` entries are live no further early data is accepted (fail closed). The memory is
/// per process: several servers that share ticket keys do NOT share this state, so 0-RTT needs one server or sticky routing.
pub struct ReplayGuard {
    seen: Mutex<std::collections::HashMap<Vec<u8>, Instant>>,
    ttl: Duration,
    capacity: usize,
}

impl ReplayGuard {
    pub fn new(ttl: Duration, capacity: usize) -> ReplayGuard {
        ReplayGuard { seen: Mutex::new(std::collections::HashMap::new()), ttl, capacity }
    }
    /// Records `binder` and returns true if it was not seen within the TTL and there was room for it.
    pub fn first_use(&self, binder: &[u8]) -> bool {
        let now = Instant::now();
        let mut m = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= self.capacity {
            let ttl = self.ttl;
            m.retain(|_, t| now.duration_since(*t) < ttl);
        }
        match m.get(binder) {
            Some(t) if now.duration_since(*t) < self.ttl => return false,
            Some(_) => {}
            None if m.len() >= self.capacity => return false,
            None => {}
        }
        m.insert(binder.to_vec(), now);
        true
    }
}

/// Decides whether a sealed TLS 1.3 ticket may be used one more time. A sealed ticket is self-contained, so on its own it can be shown any
/// number of times; a store that remembers which tickets were already used makes each one work once (RFC 8446 section 8.1, "single-use
/// tickets"). The built-in [`MemoryTicketReplayStore`] lives inside one process; several servers that share ticket keys must share the store too
/// (implement this trait over a database or cache that has an atomic insert-if-absent with expiry).
pub trait TicketReplayStore: Send + Sync {
    /// `id` is the SHA-256 of the whole ticket; remember it for at least `ttl_secs`. Returns true if it had not been seen and was recorded
    /// (the ticket may be used), false if it was seen before or the store cannot take it (the server then does a full handshake, which is
    /// always safe). The check and the insert must be one atomic step.
    fn first_use(&self, id: &[u8; 32], ttl_secs: u64) -> bool;
}

/// A bounded in-memory [`TicketReplayStore`]: at most `capacity` live entries; when full it first drops expired ones and otherwise refuses
/// (fail closed: a full store costs resumptions, never safety). Lost on restart: tickets issued before a restart then work once more.
pub struct MemoryTicketReplayStore {
    seen: Mutex<HashMap<[u8; 32], Instant>>,
    capacity: usize,
}

impl MemoryTicketReplayStore {
    pub fn new(capacity: usize) -> MemoryTicketReplayStore {
        MemoryTicketReplayStore { seen: Mutex::new(HashMap::new()), capacity: capacity.max(1) }
    }
    /// Live entries (for tests and monitoring).
    pub fn len(&self) -> usize {
        let now = Instant::now();
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).values().filter(|t| **t > now).count()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl TicketReplayStore for MemoryTicketReplayStore {
    fn first_use(&self, id: &[u8; 32], ttl_secs: u64) -> bool {
        let now = Instant::now();
        let mut m = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(id) {
            Some(exp) if *exp > now => return false,
            Some(_) => {}
            None => {
                if m.len() >= self.capacity {
                    m.retain(|_, exp| *exp > now);
                    if m.len() >= self.capacity {
                        return false;
                    }
                }
            }
        }
        m.insert(*id, now + Duration::from_secs(ttl_secs.max(1)));
        true
    }
}

/// The key set behind `TicketKeys`.
struct KeySet {
    current: KeyEntry,
    previous: Option<KeyEntry>,
    /// Generate a fresh random key this often (the old current key stays valid for opening for one more period).
    rotate_every: Option<Duration>,
    since: Instant,
}

impl KeySet {
    fn rotate_if_due(&mut self) {
        let Some(every) = self.rotate_every else { return };
        let elapsed = self.since.elapsed();
        if elapsed < every {
            return;
        }
        // a failing random generator keeps the old keys (and the next call tries again) rather than failing handshakes
        if let Ok(mut m) = random::array::<32>() {
            let fresh = KeyEntry::from_secret(&m);
            zeroize(&mut m);
            let old = std::mem::replace(&mut self.current, fresh);
            // rotation happens lazily, on use: after an idle stretch of two periods or more even the old current key is
            // already past its extra period and must go too
            self.previous = if elapsed >= every * 2 { None } else { Some(old) };
            self.since = Instant::now();
        }
    }
}

/// First byte of a cache-backed ticket (followed by a 16-byte random identifier).
const CACHE_TICKET_MARKER: u8 = 0xC5;

struct CacheEntry {
    blob: Vec<u8>,
    expires: Instant,
}

impl Drop for CacheEntry {
    fn drop(&mut self) {
        zeroize(&mut self.blob);
    }
}

/// Server-side session store behind cache-backed tickets: the ticket is only a random identifier and the secret state stays
/// in the server (bounded, expiring). Benefits over sealed tickets: nothing secret leaves the server, removal is possible
/// (forward secrecy for resumption, optional single use). Cost: memory, and it only works inside one process.
struct SessionCache {
    map: HashMap<[u8; 16], CacheEntry>,
    order: VecDeque<[u8; 16]>,
    capacity: usize,
    single_use: bool,
}

impl SessionCache {
    fn make_room(&mut self, now: Instant) {
        if self.map.len() >= self.capacity {
            self.map.retain(|_, e| e.expires > now);
        }
        while self.map.len() >= self.capacity {
            match self.order.pop_front() {
                Some(id) => {
                    self.map.remove(&id); // oldest first; a stale id (already used or expired) removes nothing
                }
                None => break,
            }
        }
        if self.order.len() > self.capacity.saturating_mul(2).max(16) {
            let live = &self.map;
            self.order.retain(|id| live.contains_key(id));
        }
    }
}

/// The server's ticket-protection keys: the current one seals, the current and the previous one open (key rotation).
/// Keys are either caller-held (`from_secrets`, for several servers and manual rotation) or random and rotated
/// automatically (`generate_rotating`).
pub struct TicketKeys {
    keys: Mutex<KeySet>,
    lifetime: u32,
    /// `Some` = cache-backed tickets (see `generate_cached`); the sealing keys are then unused.
    cache: Option<Mutex<SessionCache>>,
    /// Single use of sealed TLS 1.3 tickets (see `set_replay_store`).
    replay: Option<std::sync::Arc<dyn TicketReplayStore>>,
}

impl TicketKeys {
    fn with(current: KeyEntry, previous: Option<KeyEntry>, rotate_every: Option<Duration>) -> TicketKeys {
        TicketKeys { keys: Mutex::new(KeySet { current, previous, rotate_every, since: Instant::now() }), lifetime: DEFAULT_LIFETIME_SECS, cache: None, replay: None }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, KeySet> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Fresh random key, default lifetime.
    pub fn generate() -> io::Result<TicketKeys> {
        let mut m = random::array::<32>()?;
        let k = TicketKeys::from_secrets(&m, None);
        zeroize(&mut m);
        Ok(k)
    }

    /// Cache-backed tickets: the ticket is a random 128-bit identifier and the session state stays in this process, at most
    /// `capacity` entries (the oldest is dropped when full, so a full cache costs resumption, never safety). With `single_use`,
    /// a TLS 1.3 ticket is deleted the first time it is presented, so it cannot be replayed (TLS 1.2 tickets are reusable
    /// by design and are not consumed). Entries expire with the ticket lifetime and are wiped when dropped. Not shared
    /// between processes: use sealed tickets (`from_secrets`) for several servers.
    pub fn generate_cached(capacity: usize, single_use: bool) -> io::Result<TicketKeys> {
        let mut k = TicketKeys::generate()?;
        k.cache = Some(Mutex::new(SessionCache { map: HashMap::new(), order: VecDeque::new(), capacity: capacity.max(1), single_use }));
        Ok(k)
    }

    /// Makes sealed TLS 1.3 tickets single-use with `store`. Cache-backed tickets have their own `single_use`; TLS 1.2 tickets are reusable
    /// by design and are not touched.
    pub fn set_replay_store(&mut self, store: std::sync::Arc<dyn TicketReplayStore>) -> Result<(), String> {
        if self.cache.is_some() {
            return Err("cache-backed tickets have their own single_use setting".into());
        }
        self.replay = Some(store);
        Ok(())
    }

    /// Called once the ticket's binder has VERIFIED (so only the holder of the ticket's secret can use it up; someone who merely copied the
    /// ticket from the wire cannot burn it). False: this sealed ticket was used before (or the store is full), so resume nothing.
    pub fn consume(&self, ticket: &[u8], st: &TicketState) -> bool {
        let Some(store) = &self.replay else { return true };
        if self.cache.is_some() || st.tls12_suite != 0 {
            return true;
        }
        let end = st.issued.saturating_add(u64::from(st.lifetime));
        let ttl = end.saturating_sub(unix_now()) + FUTURE_SLACK_SECS + AGE_SLACK_MS / 1000;
        store.first_use(&super::sha256::Sha256::digest(ticket), ttl)
    }

    /// Number of live cache entries (`None` for sealed tickets). For tests and monitoring.
    pub fn cached_len(&self) -> Option<usize> {
        let c = self.cache.as_ref()?;
        let g = c.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        Some(g.map.values().filter(|e| e.expires > now).count())
    }

    /// Random keys that replace themselves every `every`: tickets sealed under a key open for between one and two
    /// periods after sealing, then the server forgets them (forward secrecy for tickets, which the 1.2/1.3 tickets
    /// otherwise lack while one key is used forever). Only for a single process: keys are not shared with other servers.
    pub fn generate_rotating(every: Duration) -> io::Result<TicketKeys> {
        let mut m = random::array::<32>()?;
        let k = TicketKeys::with(KeyEntry::from_secret(&m), None, Some(every));
        zeroize(&mut m);
        Ok(k)
    }

    /// Keys from caller-held 32-byte secrets, so several servers can open each other's tickets and so keys can be
    /// rotated by passing the old current secret as `previous`.
    pub fn from_secrets(current: &[u8; 32], previous: Option<&[u8; 32]>) -> TicketKeys {
        TicketKeys::with(KeyEntry::from_secret(current), previous.map(KeyEntry::from_secret), None)
    }

    pub fn lifetime(&self) -> u32 {
        self.lifetime
    }

    pub fn set_lifetime(&mut self, secs: u32) -> Result<(), String> {
        if secs == 0 || secs > hs::MAX_TICKET_LIFETIME {
            return Err("ticket lifetime must be between 1 second and 7 days".into());
        }
        self.lifetime = secs;
        Ok(())
    }

    /// name(16) || nonce(12) || ChaCha20-Poly1305(state), with the key name as associated data.
    pub fn seal(&self, state: &TicketState) -> io::Result<Vec<u8>> {
        if let Some(c) = &self.cache {
            let id = random::array_public::<16>()?;
            let now = Instant::now();
            let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
            g.make_room(now);
            g.map.insert(id, CacheEntry { blob: state.encode(), expires: now + Duration::from_secs(u64::from(state.lifetime)) });
            g.order.push_back(id);
            let mut out = Vec::with_capacity(17);
            out.push(CACHE_TICKET_MARKER);
            out.extend_from_slice(&id);
            return Ok(out);
        }
        let nonce = random::array_public::<12>()?;
        let (mut key, name) = {
            let mut g = self.lock();
            g.rotate_if_due();
            (g.current.key, g.current.name)
        };
        let mut pt = state.encode();
        let ct = aead::seal(&key, &nonce, &name, &pt);
        zeroize(&mut pt);
        zeroize(&mut key);
        let ct = ct.map_err(|_| io::Error::other("ticket sealing failed"))?;
        let mut out = Vec::with_capacity(28 + ct.len());
        out.extend_from_slice(&name);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// The state inside a ticket this server issued, or `None` for anything else (wrong key, damaged, forged).
    pub fn open(&self, ticket: &[u8]) -> Option<TicketState> {
        if let Some(c) = &self.cache {
            let id: [u8; 16] = ticket.strip_prefix(&[CACHE_TICKET_MARKER])?.try_into().ok()?;
            let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let e = g.map.get(&id)?;
            if e.expires <= now {
                g.map.remove(&id);
                return None;
            }
            let st = TicketState::decode(&e.blob)?;
            if g.single_use && st.tls12_suite == 0 {
                g.map.remove(&id); // wiped by Drop
            }
            return Some(st);
        }
        if ticket.len() < 28 + 16 {
            return None;
        }
        let (name, rest) = ticket.split_at(16);
        let found = {
            let mut g = self.lock();
            g.rotate_if_due();
            let set = &*g;
            let hit = [Some(&set.current), set.previous.as_ref()].into_iter().flatten().find(|e| ct_eq(&e.name, name)).map(|e| e.key);
            hit
        };
        let mut key = found?;
        let (nonce, ct) = rest.split_at(12);
        let nonce: [u8; 12] = nonce.try_into().ok()?;
        let pt = aead::open(&key, &nonce, name, ct);
        zeroize(&mut key);
        let mut pt = pt.ok()?;
        let st = TicketState::decode(&pt);
        zeroize(&mut pt);
        st
    }
}

// ---------------------------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------------------------

/// A pre-shared key agreed outside the protocol (RFC 8446 section 4.2.11): an identity both sides know, a secret of at least 16 bytes, and
/// the hash it is bound to (SHA-256 unless said otherwise). Only a cipher suite with that hash can use it.
#[derive(Clone)]
pub struct ExternalPsk {
    pub identity: Vec<u8>,
    pub secret: Secret,
    pub sha384: bool,
    /// 0: psk_dhe_ke only (default); 1: also psk_ke; 2: psk_ke only (client side). A server treats 1 and 2 alike: it also accepts psk_ke from a client that offers nothing better.
    pub ke: u8,
}

impl ExternalPsk {
    pub fn new(identity: &[u8], secret: &[u8], sha384: bool) -> Result<ExternalPsk, String> {
        if identity.is_empty() || identity.len() > 0xffff {
            return Err("a PSK identity must be 1 to 65535 bytes".into());
        }
        if secret.len() < 16 {
            return Err("a PSK secret shorter than 16 bytes (128 bits) is refused".into());
        }
        Ok(ExternalPsk { identity: identity.to_vec(), secret: Secret::from_slice(secret), sha384, ke: 0 })
    }
    /// A cipher suite with this PSK's hash (the one a client lists for it).
    pub fn suite(&self) -> Alg {
        if self.sha384 { Alg::Aes256Gcm } else { Alg::Aes128Gcm }
    }
}

/// One ticket a client received, with everything needed to offer it again.
#[derive(Clone)]
pub struct ClientTicket {
    pub identity: Vec<u8>,
    pub age_add: u32,
    pub received: Instant,
    pub lifetime: u32,
    pub psk: Secret,
    pub suite: Alg,
    pub alpn: Option<Vec<u8>>,
    /// 0 for a TLS 1.3 ticket; otherwise the TLS 1.2 cipher suite code (then `psk` is the master secret).
    pub tls12_suite: u16,
    /// Early data the server allows with this ticket, in bytes (0 = none).
    pub max_early: u32,
    /// The certificates the server presented in the handshake that produced this ticket (leaf first).
    pub peer_chain: Vec<Vec<u8>>,
    /// An external (configured) PSK, not a ticket: no ticket age, "ext binder".
    pub external: bool,
}

impl ClientTicket {
    fn expired(&self) -> bool {
        self.received.elapsed() >= Duration::from_secs(u64::from(self.lifetime))
    }
    /// The `obfuscated_ticket_age` to send now.
    pub fn obfuscated_age(&self) -> u32 {
        if self.external {
            return 0; // RFC 8446 section 4.2.11: zero for an external PSK
        }
        let ms = self.received.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
        ms.wrapping_add(self.age_add)
    }
}

/// Tickets a client keeps between connections, per server (see `ClientConfig::with_resumption`). Each ticket is
/// used at most once. Share one store only between configurations that authenticate the server the same way: a
/// ticket carries the trust decision of the connection that produced it.
pub struct TicketStore {
    inner: Mutex<HashMap<String, VecDeque<ClientTicket>>>,
    max_per_key: usize,
}

impl Default for TicketStore {
    fn default() -> Self {
        TicketStore::new()
    }
}

impl TicketStore {
    pub fn new() -> TicketStore {
        TicketStore { inner: Mutex::new(HashMap::new()), max_per_key: 8 }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, VecDeque<ClientTicket>>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A copy of the tickets held now (for moving a client between processes, and for tests of replay protection). A ticket that is used
    /// in both copies is a replay: a server with single-use tickets refuses the second one.
    pub fn fork(&self) -> TicketStore {
        TicketStore { inner: Mutex::new(self.lock().clone()), max_per_key: self.max_per_key }
    }

    /// The keys (server identities) tickets are held for.
    pub fn keys(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    pub fn put(&self, key: &str, t: ClientTicket) {
        let mut g = self.lock();
        let q = g.entry(key.to_string()).or_default();
        q.push_back(t);
        while q.len() > self.max_per_key {
            q.pop_front();
        }
    }

    /// Removes and returns the freshest unexpired ticket for `key`.
    pub fn take(&self, key: &str) -> Option<ClientTicket> {
        let mut g = self.lock();
        let q = g.get_mut(key)?;
        q.retain(|t| !t.expired());
        let t = q.pop_back();
        if q.is_empty() {
            g.remove(key);
        }
        t
    }

    /// Number of tickets held (all servers).
    pub fn len(&self) -> usize {
        self.lock().values().map(VecDeque::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Forgets every ticket.
    pub fn clear(&self) {
        self.lock().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(psk_len: usize) -> TicketState {
        TicketState {
            suite: if psk_len == 48 { Alg::Aes256Gcm } else { Alg::ChaCha20Poly1305 },
            psk: Secret::from_slice(&vec![7u8; psk_len]),
            age_add: 0x0102_0304,
            issued: 1_000_000,
            lifetime: 3600,
            server_name: Some("example.test".into()),
            alpn: Some(b"h2".to_vec()),
            tls12_suite: 0,
            max_early: 0,
        }
    }

    #[test]
    fn seal_open_round_trip_and_tamper() {
        let k = TicketKeys::from_secrets(&[1u8; 32], None);
        for n in [32, 48] {
            let t = k.seal(&state(n)).unwrap();
            let s = k.open(&t).expect("opens");
            assert_eq!(s.psk.as_slice(), &vec![7u8; n][..]);
            assert_eq!((s.age_add, s.issued, s.lifetime), (0x0102_0304, 1_000_000, 3600));
            assert_eq!(s.server_name.as_deref(), Some("example.test"));
            assert_eq!(s.alpn.as_deref(), Some(&b"h2"[..]));
            for i in 0..t.len() {
                let mut bad = t.clone();
                bad[i] ^= 1;
                assert!(k.open(&bad).is_none(), "byte {i}");
            }
            assert!(k.open(&t[..t.len() - 1]).is_none());
            assert!(k.open(&[]).is_none());
        }
    }

    #[test]
    fn cache_backed_tickets_round_trip_and_hide_the_state() {
        let k = TicketKeys::generate_cached(8, false).unwrap();
        let t = k.seal(&state(32)).unwrap();
        assert_eq!(t.len(), 17);
        assert!(!t.windows(4).any(|w| w == [7, 7, 7, 7]), "the ticket must not contain the secret");
        for _ in 0..3 {
            assert_eq!(k.open(&t).expect("reusable without single_use").psk.as_slice(), &[7u8; 32][..]);
        }
        assert_eq!(k.cached_len(), Some(1));
        assert!(k.open(&[CACHE_TICKET_MARKER; 17]).is_none());
        assert!(k.open(&t[..16]).is_none() && k.open(&[]).is_none());
        let mut bad = t.clone();
        bad[0] ^= 1;
        assert!(k.open(&bad).is_none());
        // a ticket from another cache (or a sealed ticket) is not accepted
        let other = TicketKeys::generate_cached(8, false).unwrap();
        assert!(other.open(&t).is_none());
        assert!(TicketKeys::from_secrets(&[1; 32], None).open(&t).is_none());
    }

    #[test]
    fn single_use_consumes_tls13_tickets_only() {
        let k = TicketKeys::generate_cached(8, true).unwrap();
        let t = k.seal(&state(32)).unwrap();
        assert!(k.open(&t).is_some());
        assert!(k.open(&t).is_none(), "a second presentation must fail");
        assert_eq!(k.cached_len(), Some(0));
        let mut s12 = state(48);
        s12.tls12_suite = 0xc030;
        let t12 = k.seal(&s12).unwrap();
        assert!(k.open(&t12).is_some() && k.open(&t12).is_some(), "TLS 1.2 tickets stay reusable");
    }

    #[test]
    fn cache_is_bounded_oldest_first_and_expires() {
        let k = TicketKeys::generate_cached(3, false).unwrap();
        let tickets: Vec<_> = (0..5).map(|_| k.seal(&state(32)).unwrap()).collect();
        assert_eq!(k.cached_len(), Some(3));
        assert!(k.open(&tickets[0]).is_none() && k.open(&tickets[1]).is_none(), "the oldest were evicted");
        assert!(k.open(&tickets[4]).is_some());
        let mut short = state(32);
        short.lifetime = 1;
        let t = k.seal(&short).unwrap();
        assert!(k.open(&t).is_some());
        std::thread::sleep(Duration::from_millis(1100));
        assert!(k.open(&t).is_none(), "expired entries are gone");
    }

    #[test]
    fn many_single_use_tickets_do_not_grow_the_order_queue_without_bound() {
        let k = TicketKeys::generate_cached(4, true).unwrap();
        for _ in 0..1000 {
            let t = k.seal(&state(32)).unwrap();
            assert!(k.open(&t).is_some());
        }
        let g = k.cache.as_ref().unwrap().lock().unwrap();
        assert!(g.order.len() <= 16 + 8, "order queue length {}", g.order.len());
    }

    #[test]
    fn none_fields_survive() {
        let k = TicketKeys::from_secrets(&[1u8; 32], None);
        let mut st = state(32);
        st.server_name = None;
        st.alpn = None;
        let s = k.open(&k.seal(&st).unwrap()).unwrap();
        assert!(s.server_name.is_none() && s.alpn.is_none());
    }

    #[test]
    fn rotation_accepts_previous_but_not_unrelated_keys() {
        let old = TicketKeys::from_secrets(&[1u8; 32], None);
        let t = old.seal(&state(32)).unwrap();
        let rotated = TicketKeys::from_secrets(&[2u8; 32], Some(&[1u8; 32]));
        assert!(rotated.open(&t).is_some());
        assert!(TicketKeys::from_secrets(&[2u8; 32], None).open(&t).is_none());
        assert!(TicketKeys::from_secrets(&[3u8; 32], Some(&[2u8; 32])).open(&t).is_none());
        // a ticket from the new key does not open under the old one
        assert!(old.open(&rotated.seal(&state(32)).unwrap()).is_none());
    }

    #[test]
    fn freshness_rules() {
        let s = state(32); // issued 1_000_000, 3600 s
        let age = |ms: u32| ms.wrapping_add(s.age_add);
        assert!(s.is_fresh(1_000_100, age(100_000)));
        assert!(!s.is_fresh(1_003_600, age(0)), "expired");
        assert!(!s.is_fresh(999_000, age(0)), "issued in the future");
        assert!(s.is_fresh(999_950, age(0)), "small clock skew");
        assert!(!s.is_fresh(1_000_100, age(3_700_000)), "implausible age");
    }

    #[test]
    fn lifetime_limits() {
        let mut k = TicketKeys::from_secrets(&[1u8; 32], None);
        assert!(k.set_lifetime(0).is_err() && k.set_lifetime(604_801).is_err());
        assert!(k.set_lifetime(604_800).is_ok());
    }

    #[test]
    fn store_is_single_use_newest_first_and_bounded() {
        let st = TicketStore::new();
        let mk = |n: u8, lifetime| ClientTicket {
            identity: vec![n],
            age_add: 0,
            received: Instant::now(),
            lifetime,
            psk: Secret::from_slice(&[n; 32]),
            suite: Alg::ChaCha20Poly1305,
            alpn: None,
            peer_chain: vec![],
         tls12_suite: 0, max_early: 0, external: false };
        for n in 0..12 {
            st.put("a", mk(n, 3600));
        }
        assert_eq!(st.len(), 8);
        assert_eq!(st.take("a").unwrap().identity, vec![11]);
        assert_eq!(st.take("a").unwrap().identity, vec![10]);
        assert!(st.take("b").is_none());
        st.put("c", mk(1, 0));
        assert!(st.take("c").is_none(), "expired tickets are never offered");
        st.clear();
        assert!(st.is_empty());
    }

    #[test]
    fn tls12_state_round_trips_and_the_psk_length_rule_follows_the_kind() {
        let k = TicketKeys::from_secrets(&[1u8; 32], None);
        // a TLS 1.2 ticket: 48-byte master secret under a SHA-256 suite
        let mut st = state(48);
        st.suite = Alg::Aes128Gcm;
        st.tls12_suite = 0xc02f;
        st.psk = Secret::from_slice(&[7u8; 48]);
        let back = k.open(&k.seal(&st).unwrap()).expect("opens");
        assert_eq!((back.tls12_suite, back.psk.len(), back.suite), (0xc02f, 48, Alg::Aes128Gcm));
        // the same 48 bytes claimed as a TLS 1.3 PSK of a SHA-256 suite is malformed
        st.tls12_suite = 0;
        assert!(k.open(&k.seal(&st).unwrap()).is_none());
    }

    #[test]
    fn rotating_keys_replace_themselves_and_forget_after_two_periods() {
        let every = Duration::from_millis(150);
        let k = TicketKeys::generate_rotating(every).unwrap();
        let t0 = k.seal(&state(48)).unwrap();
        assert!(k.open(&t0).is_some());
        std::thread::sleep(every + Duration::from_millis(60));
        // one rotation later: the ticket still opens (previous key), a new one is sealed under the new key
        let t1 = k.seal(&state(48)).unwrap();
        assert_ne!(t0[..16], t1[..16], "the key name changed");
        assert!(k.open(&t0).is_some() && k.open(&t1).is_some());
        std::thread::sleep(every + Duration::from_millis(60));
        // two rotations later: the first key is gone
        let _ = k.seal(&state(48)).unwrap();
        assert!(k.open(&t0).is_none(), "the oldest key is forgotten");
        assert!(k.open(&t1).is_some());
    }

    #[test]
    fn caller_held_keys_never_rotate_by_themselves() {
        let k = TicketKeys::from_secrets(&[9u8; 32], None);
        let t = k.seal(&state(48)).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(k.seal(&state(48)).unwrap()[..16], t[..16]);
    }

    #[test]
    fn consume_is_single_use_for_tls13_sealed_tickets_only() {
        use std::sync::Arc;
        let mut k = TicketKeys::from_secrets(&[1u8; 32], None);
        let store = Arc::new(MemoryTicketReplayStore::new(10));
        k.set_replay_store(store.clone()).unwrap();
        let mut st = TicketState { psk: Secret::from_slice(&[7u8; 32]), suite: Alg::Aes128Gcm, age_add: 1, issued: unix_now(), lifetime: 3600, tls12_suite: 0, max_early: 0, server_name: None, alpn: None };
        let t = k.seal(&st).unwrap();
        let opened = k.open(&t).unwrap();
        assert!(k.consume(&t, &opened), "first use");
        assert!(!k.consume(&t, &opened), "second use");
        let t2 = k.seal(&st).unwrap();
        assert!(k.consume(&t2, &opened), "another ticket is independent");
        // TLS 1.2 tickets are reusable by design and never reach the store
        st.tls12_suite = 0xc02f;
        st.psk = Secret::from_slice(&[7u8; 48]);
        let t3 = k.seal(&st).unwrap();
        let o3 = k.open(&t3).unwrap();
        assert!(k.consume(&t3, &o3) && k.consume(&t3, &o3));
        assert_eq!(store.len(), 2);
        // without a store everything is allowed
        let k2 = TicketKeys::from_secrets(&[1u8; 32], None);
        assert!(k2.consume(&t, &opened) && k2.consume(&t, &opened));
    }
}

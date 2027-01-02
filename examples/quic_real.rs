//! TEST TOOL, not part of the library: a minimal QUIC packet layer over UDP, written only to run FerroTLS's QUIC TLS hook inside
//! real QUIC packets against an independent QUIC stack (aioquic, see `scripts/interop_real_quic.sh`).
//!
//!   quic_real client ADDR CA.pem SERVERNAME ALPN [v1|v2]    handshake, send "hello from ferrotls" on stream 0, expect the echo
//!   quic_real server ADDR CERT.pem KEY.pem ALPN [v1|v2]     handshake, echo what arrives on a stream
//!
//! What it implements: long and short headers, header protection, packet protection with the keys the hook hands out, CRYPTO
//! reassembly, ACKs, STREAM and HANDSHAKE_DONE frames. What it does NOT implement, on purpose: loss recovery and retransmission
//! (loopback only), flow control, congestion control, Retry, migration, key update, 0-RTT. It is a harness, not a transport.
use ferrotls::api::{pem_load, ClientConfig, PeerName, ServerConfig, TrustRoots};
use ferrotls::crypto::aes::Aes;
use ferrotls::quic::handshake::{ClientParams, ServerParams};
use ferrotls::quic::secrets::{initial_secrets_for, PacketKeys, Version};
use ferrotls::quic::{Direction, Event, Level, QuicTls, Suite, TrafficSecret};
use ferrotls::tls::aead::{Aead, Alg};
use ferrotls::tls::chacha20;
use ferrotls::tls::util::hex;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ------------------------------------------------------------------------------------------------ wire helpers

fn put_varint(o: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        o.push(v as u8);
    } else if v < 1 << 14 {
        o.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        o.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        o.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn get_varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *b.get(*pos)?;
    let n = 1usize << (first >> 6);
    let s = b.get(*pos..*pos + n)?;
    let mut v = u64::from(first & 0x3f);
    for x in &s[1..] {
        v = (v << 8) | u64::from(*x);
    }
    *pos += n;
    Some(v)
}

fn param(o: &mut Vec<u8>, id: u64, val: &[u8]) {
    put_varint(o, id);
    put_varint(o, val.len() as u64);
    o.extend_from_slice(val);
}

fn param_int(o: &mut Vec<u8>, id: u64, v: u64) {
    let mut b = Vec::new();
    put_varint(&mut b, v);
    param(o, id, &b);
}

fn base_params(scid: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    param_int(&mut p, 0x01, 30_000); // max_idle_timeout
    param_int(&mut p, 0x04, 1_000_000); // initial_max_data
    param_int(&mut p, 0x05, 100_000); // initial_max_stream_data_bidi_local
    param_int(&mut p, 0x06, 100_000); // initial_max_stream_data_bidi_remote
    param_int(&mut p, 0x07, 100_000); // initial_max_stream_data_uni
    param_int(&mut p, 0x08, 10); // initial_max_streams_bidi
    param_int(&mut p, 0x09, 10); // initial_max_streams_uni
    param(&mut p, 0x0f, scid); // initial_source_connection_id
    p
}

// ------------------------------------------------------------------------------------------------ protection

enum Hp {
    Aes(Aes),
    ChaCha([u8; 32]),
}

struct Prot {
    aead: Aead,
    iv: [u8; 12],
    hp: Hp,
}

fn alg_of(s: Suite) -> Alg {
    match s {
        Suite::Aes128GcmSha256 => Alg::Aes128Gcm,
        Suite::Aes256GcmSha384 => Alg::Aes256Gcm,
        Suite::ChaCha20Poly1305Sha256 => Alg::ChaCha20Poly1305,
    }
}

impl Prot {
    fn new(ver: Version, suite: Suite, secret: &TrafficSecret) -> Prot {
        let k = PacketKeys::derive_for(ver, suite, secret);
        let mut key = [0u8; 32];
        key[..k.key.len()].copy_from_slice(&k.key);
        let hp = match suite {
            Suite::ChaCha20Poly1305Sha256 => {
                let mut h = [0u8; 32];
                h.copy_from_slice(&k.hp);
                Hp::ChaCha(h)
            }
            _ => Hp::Aes(Aes::new(&k.hp)),
        };
        Prot { aead: Aead::new(alg_of(suite), &key), iv: k.iv, hp }
    }

    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let mut m = [0u8; 5];
        match &self.hp {
            Hp::Aes(a) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&sample[..16]);
                m.copy_from_slice(&a.encrypt_block(&b)[..5]);
            }
            Hp::ChaCha(k) => {
                let ctr = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut n = [0u8; 12];
                n.copy_from_slice(&sample[4..16]);
                m.copy_from_slice(&chacha20::block(k, ctr, &n)[..5]);
            }
        }
        m
    }

    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        for (i, b) in pn.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        n
    }
}

// ------------------------------------------------------------------------------------------------ endpoint

const LEVELS: [Level; 3] = [Level::Initial, Level::Handshake, Level::OneRtt];

fn idx(l: Level) -> usize {
    match l {
        Level::Initial => 0,
        Level::Handshake => 1,
        Level::OneRtt => 2,
        Level::ZeroRtt => unreachable!("0-RTT is not used by this tool"),
    }
}

#[derive(Default)]
struct LevelState {
    rx: Option<Prot>,
    tx: Option<Prot>,
    next_pn: u64,
    largest_rx: Option<u64>,
    to_ack: BTreeSet<u64>,
    ack_pending: bool,
    crypto_rx_off: u64,
    crypto_rx_pending: BTreeMap<u64, Vec<u8>>,
    crypto_tx_off: u64,
    crypto_tx_queue: Vec<u8>,
}

struct Ep {
    sock: UdpSocket,
    peer: Option<SocketAddr>,
    server: bool,
    ver: Version,
    version_code: u32,
    tls: Option<QuicTls>,
    lv: [LevelState; 3],
    dcid: Vec<u8>,
    scid: Vec<u8>,
    first_dcid: Vec<u8>,
    complete: bool,
    handshake_done_sent: bool,
    stream_rx: Vec<u8>,
    stream_fin: bool,
    stream_tx: Option<(u64, Vec<u8>)>,
    stream_sent: bool,
    closed: Option<String>,
    parked: Vec<Vec<u8>>,
    log: Vec<String>,
    server_cfg: Option<Arc<ServerConfig>>,
    dcid_is_initial: bool,
    stream_id: u64,
}

fn rand8() -> Vec<u8> {
    let mut b = [0u8; 8];
    // test tool only: connection IDs need no secrecy
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    b.copy_from_slice(&(t ^ 0x9e37_79b9_7f4a_7c15).to_be_bytes());
    b.to_vec()
}

impl Ep {
    #[allow(clippy::too_many_arguments)]
    fn new(sock: UdpSocket, peer: Option<SocketAddr>, server: bool, ver: Version, version_code: u32, tls: Option<QuicTls>, dcid: Vec<u8>, scid: Vec<u8>) -> Ep {
        Ep {
            sock,
            peer,
            server,
            ver,
            version_code,
            tls,
            lv: Default::default(),
            dcid,
            scid,
            first_dcid: Vec::new(),
            complete: false,
            handshake_done_sent: false,
            stream_rx: Vec::new(),
            stream_fin: false,
            stream_tx: None,
            stream_sent: false,
            closed: None,
            parked: Vec::new(),
            log: Vec::new(),
            server_cfg: None,
            dcid_is_initial: !server,
            stream_id: 0,
        }
    }

    fn ptype_bits(&self, l: Level) -> u8 {
        match (self.ver, l) {
            (Version::V1, Level::Initial) => 0,
            (Version::V1, Level::Handshake) => 2,
            (Version::V2, Level::Initial) => 1,
            (Version::V2, Level::Handshake) => 3,
            _ => unreachable!(),
        }
    }

    fn level_of_bits(&self, bits: u8) -> Option<Level> {
        LEVELS[..2].iter().copied().find(|l| self.ptype_bits(*l) == bits)
    }

    fn install_initial(&mut self, dcid: &[u8]) {
        let (c, s) = initial_secrets_for(self.ver, dcid);
        let (w, r) = if self.server { (s, c) } else { (c, s) };
        self.lv[0].tx = Some(Prot::new(self.ver, Suite::Aes128GcmSha256, &w));
        self.lv[0].rx = Some(Prot::new(self.ver, Suite::Aes128GcmSha256, &r));
    }

    /// Runs the TLS hook: feeds `data`, advances, installs keys from events, queues outgoing CRYPTO data.
    fn tls_step(&mut self) -> Result<(), String> {
        let tls = self.tls.as_mut().unwrap();
        tls.advance().map_err(|e| format!("tls: {e} (alert {:?})", tls.alert()))?;
        while let Some(ev) = tls.poll_event() {
            match ev {
                Event::Secret { level, direction, suite, secret } => {
                    if level == Level::ZeroRtt {
                        continue;
                    }
                    let p = Prot::new(self.ver, suite, &secret);
                    let st = &mut self.lv[idx(level)];
                    if direction == Direction::Read {
                        st.rx = Some(p);
                    } else {
                        st.tx = Some(p);
                    }
                    self.log.push(format!("keys {level:?} {direction:?} {}", hex(&secret.as_slice()[..4])));
                }
                Event::HandshakeComplete => {
                    self.complete = true;
                    self.log.push("handshake complete".into());
                }
                Event::EarlyDataRejected => {}
            }
        }
        for (l, d) in tls.take_handshake_data() {
            self.lv[idx(l)].crypto_tx_queue.extend_from_slice(&d);
        }
        Ok(())
    }

    // ---- sending

    fn ack_frame(st: &LevelState) -> Vec<u8> {
        // ranges from the highest down
        let pns: Vec<u64> = st.to_ack.iter().rev().copied().collect();
        let mut ranges: Vec<(u64, u64)> = Vec::new(); // (high, low)
        for pn in pns {
            match ranges.last_mut() {
                Some((_, low)) if pn + 1 == *low => *low = pn,
                _ => ranges.push((pn, pn)),
            }
        }
        let mut f = vec![0x02];
        put_varint(&mut f, ranges[0].0);
        put_varint(&mut f, 0); // ack delay
        put_varint(&mut f, (ranges.len() - 1) as u64);
        put_varint(&mut f, ranges[0].0 - ranges[0].1);
        for w in ranges.windows(2) {
            put_varint(&mut f, w[0].1 - w[1].0 - 2); // gap
            put_varint(&mut f, w[1].0 - w[1].1);
        }
        f
    }

    fn send_packet(&mut self, l: Level, mut frames: Vec<u8>, pad_to: usize) {
        let ver = self.version_code;
        let bits = if l == Level::OneRtt { 0 } else { self.ptype_bits(l) };
        let (dcid, scid) = (self.dcid.clone(), self.scid.clone());
        let st = &mut self.lv[idx(l)];
        let Some(tx) = st.tx.as_ref() else { return };
        let pn = st.next_pn;
        st.next_pn += 1;
        let pn_len = 4usize;
        let mut hdr = Vec::new();
        let first = if l == Level::OneRtt { 0x40 | (pn_len as u8 - 1) } else { 0xc0 | (bits << 4) | (pn_len as u8 - 1) };
        hdr.push(first);
        if l != Level::OneRtt {
            hdr.extend_from_slice(&ver.to_be_bytes());
            hdr.push(dcid.len() as u8);
            hdr.extend_from_slice(&dcid);
            hdr.push(scid.len() as u8);
            hdr.extend_from_slice(&scid);
            if l == Level::Initial {
                put_varint(&mut hdr, 0); // no token
            }
        } else {
            hdr.extend_from_slice(&dcid);
        }
        // pad so that the datagram reaches pad_to (clients' Initial packets: 1200 bytes, RFC 9000 section 14.1)
        let overhead = hdr.len() + if l == Level::OneRtt { 0 } else { 2 } + pn_len + 16;
        if overhead + frames.len() < pad_to {
            frames.resize(pad_to - overhead, 0);
        }
        if frames.len() < 4 {
            frames.resize(4, 0);
        }
        if l != Level::OneRtt {
            let len = (pn_len + frames.len() + 16) as u64;
            hdr.extend_from_slice(&((len as u16) | 0x4000).to_be_bytes()); // two-byte length
        }
        let pn_off = hdr.len();
        hdr.extend_from_slice(&(pn as u32).to_be_bytes());
        let ct = tx.aead.seal(&tx.nonce(pn), &hdr, &frames).expect("seal");
        let mut pkt = hdr;
        pkt.extend_from_slice(&ct);
        let m = tx.mask(&pkt[pn_off + 4..pn_off + 20]);
        pkt[0] ^= m[0] & if l == Level::OneRtt { 0x1f } else { 0x0f };
        for i in 0..pn_len {
            pkt[pn_off + i] ^= m[1 + i];
        }
        if let Some(p) = self.peer {
            self.sock.send_to(&pkt, p).expect("send");
        }
    }

    fn flush(&mut self) {
        for l in LEVELS {
            let i = idx(l);
            if self.lv[i].tx.is_none() {
                continue;
            }
            loop {
                let mut frames = Vec::new();
                if self.lv[i].ack_pending && !self.lv[i].to_ack.is_empty() {
                    frames.extend(Self::ack_frame(&self.lv[i]));
                    self.lv[i].ack_pending = false;
                }
                let q = self.lv[i].crypto_tx_queue.len();
                let take = q.min(1000);
                if take > 0 {
                    let off = self.lv[i].crypto_tx_off;
                    frames.push(0x06);
                    put_varint(&mut frames, off);
                    put_varint(&mut frames, take as u64);
                    frames.extend_from_slice(&self.lv[i].crypto_tx_queue[..take]);
                    self.lv[i].crypto_tx_queue.drain(..take);
                    self.lv[i].crypto_tx_off += take as u64;
                }
                if l == Level::OneRtt {
                    if self.server && self.complete && !self.handshake_done_sent {
                        frames.push(0x1e);
                        self.handshake_done_sent = true;
                    }
                    if let Some((sid, data)) = self.stream_tx.take() {
                        frames.push(0x0b); // STREAM with LEN and FIN, no offset
                        put_varint(&mut frames, sid);
                        put_varint(&mut frames, data.len() as u64);
                        frames.extend_from_slice(&data);
                        self.stream_sent = true;
                    }
                }
                if frames.is_empty() {
                    break;
                }
                let pad = if l == Level::Initial && !self.server { 1200 } else { 0 };
                self.send_packet(l, frames, pad);
                if self.lv[i].crypto_tx_queue.is_empty() {
                    break;
                }
            }
        }
    }

    // ---- receiving

    /// Handles one packet at `pkt[..]`; returns its length, or None when it could not be opened (keys missing or bad).
    fn recv_packet(&mut self, buf: &[u8]) -> Result<Option<usize>, String> {
        let first0 = buf[0];
        let (level, hdr_end, pkt_len) = if first0 & 0x80 != 0 {
            if buf.len() < 7 {
                return Err("short long header".into());
            }
            let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
            if version == 0 {
                return Err("version negotiation".into());
            }
            let mut p = 5;
            let dl = buf[p] as usize;
            p += 1;
            let dcid = buf[p..p + dl].to_vec();
            p += dl;
            let sl = buf[p] as usize;
            p += 1;
            let scid = buf[p..p + sl].to_vec();
            p += sl;
            let bits = (first0 >> 4) & 3;
            let Some(level) = self.level_of_bits(bits) else {
                return Err(format!("unsupported long packet type {bits} (Retry or 0-RTT)"));
            };
            if level == Level::Initial {
                let tl = get_varint(buf, &mut p).ok_or("token")? as usize;
                p += tl;
            }
            let len = get_varint(buf, &mut p).ok_or("length")? as usize;
            if self.server && self.tls.is_none() {
                // first Initial: the client's chosen DCID keys the Initial level; reply to its SCID
                self.first_dcid = dcid.clone();
                self.dcid = scid.clone();
                self.scid = rand8();
                self.install_initial(&dcid);
                let mut tp = base_params(&self.scid);
                param(&mut tp, 0x00, &self.first_dcid); // original_destination_connection_id
                let cfg = self.server_cfg.take().expect("server config");
                self.tls = Some(QuicTls::server(ServerParams { config: cfg }, tp).map_err(|e| e.to_string())?);
            } else if !self.server && level == Level::Initial && self.dcid_is_initial {
                self.dcid = scid; // RFC 9000 section 7.2: switch to the server's chosen connection ID
                self.dcid_is_initial = false;
            }
            (level, p, p + len)
        } else {
            (Level::OneRtt, 1 + self.scid.len(), buf.len())
        };
        if pkt_len > buf.len() {
            return Err("truncated packet".into());
        }
        let pkt = &buf[..pkt_len];
        let i = idx(level);
        let Some(rx) = self.lv[i].rx.as_ref() else { return Ok(None) };
        let pn_off = hdr_end;
        if pkt.len() < pn_off + 20 {
            return Err("packet too short for a sample".into());
        }
        let m = rx.mask(&pkt[pn_off + 4..pn_off + 20]);
        let first = first0 ^ (m[0] & if level == Level::OneRtt { 0x1f } else { 0x0f });
        let pn_len = (first & 3) as usize + 1;
        let mut hdr = pkt[..pn_off + pn_len].to_vec();
        hdr[0] = first;
        let mut trunc = 0u64;
        for k in 0..pn_len {
            hdr[pn_off + k] ^= m[1 + k];
            trunc = (trunc << 8) | u64::from(hdr[pn_off + k]);
        }
        let expected = self.lv[i].largest_rx.map_or(0, |l| l + 1);
        let win = 1u64 << (8 * pn_len);
        let mut pn = (expected & !(win - 1)) | trunc;
        if pn + win / 2 <= expected && pn + win < (1 << 62) {
            pn += win;
        } else if pn > expected + win / 2 && pn >= win {
            pn -= win;
        }
        let payload = match rx.aead.open(&rx.nonce(pn), &hdr, &pkt[pn_off + pn_len..]) {
            Ok(p) => p,
            Err(_) => return Ok(Some(pkt_len)), // undecryptable: dropped, as a QUIC stack drops it
        };
        let st = &mut self.lv[i];
        st.largest_rx = Some(st.largest_rx.map_or(pn, |l| l.max(pn)));
        self.frames(level, pn, &payload)?;
        Ok(Some(pkt_len))
    }

    fn frames(&mut self, level: Level, pn: u64, b: &[u8]) -> Result<(), String> {
        let i = idx(level);
        let mut p = 0;
        let mut eliciting = false;
        while p < b.len() {
            let t = get_varint(b, &mut p).ok_or("frame type")?;
            match t {
                0x00 => {}
                0x01 => eliciting = true,
                0x02 | 0x03 => {
                    for _ in 0..2 {
                        get_varint(b, &mut p).ok_or("ack")?; // largest acknowledged, delay
                    }
                    let n = get_varint(b, &mut p).ok_or("ack")?; // range count
                    get_varint(b, &mut p).ok_or("ack")?; // first range
                    for _ in 0..n {
                        get_varint(b, &mut p).ok_or("ack")?;
                        get_varint(b, &mut p).ok_or("ack")?;
                    }
                    if t == 0x03 {
                        for _ in 0..3 {
                            get_varint(b, &mut p).ok_or("ack")?;
                        }
                    }
                }
                0x06 => {
                    eliciting = true;
                    let off = get_varint(b, &mut p).ok_or("crypto")?;
                    let len = get_varint(b, &mut p).ok_or("crypto")? as usize;
                    let d = b.get(p..p + len).ok_or("crypto data")?.to_vec();
                    p += len;
                    self.crypto_in(level, off, d)?;
                }
                0x07 => {
                    eliciting = true;
                    let l = get_varint(b, &mut p).ok_or("token")? as usize;
                    p += l;
                }
                0x08..=0x0f => {
                    eliciting = true;
                    let sid = get_varint(b, &mut p).ok_or("stream")?;
                    let off = if t & 4 != 0 { get_varint(b, &mut p).ok_or("stream")? } else { 0 };
                    let len = if t & 2 != 0 { get_varint(b, &mut p).ok_or("stream")? as usize } else { b.len() - p };
                    let d = b.get(p..p + len).ok_or("stream data")?;
                    p += len;
                    if off as usize == self.stream_rx.len() {
                        self.stream_rx.extend_from_slice(d);
                    }
                    if t & 1 != 0 {
                        self.stream_fin = true;
                    }
                    if self.server {
                        self.stream_id = sid;
                    }
                }
                0x10 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x19 => {
                    eliciting = true;
                    get_varint(b, &mut p).ok_or("frame")?;
                }
                0x11 | 0x15 => {
                    eliciting = true;
                    get_varint(b, &mut p).ok_or("frame")?;
                    get_varint(b, &mut p).ok_or("frame")?;
                }
                0x18 => {
                    eliciting = true;
                    get_varint(b, &mut p).ok_or("ncid")?;
                    get_varint(b, &mut p).ok_or("ncid")?;
                    let l = *b.get(p).ok_or("ncid")? as usize;
                    p += 1 + l + 16;
                }
                0x1a | 0x1b => {
                    eliciting = true;
                    p += 8;
                }
                0x1c | 0x1d => {
                    let code = get_varint(b, &mut p).ok_or("close")?;
                    if t == 0x1c {
                        get_varint(b, &mut p).ok_or("close")?;
                    }
                    let rl = get_varint(b, &mut p).ok_or("close")? as usize;
                    let reason = String::from_utf8_lossy(b.get(p..p + rl).unwrap_or(&[])).to_string();
                    self.closed = Some(format!("peer closed: code {code:#x} {reason}"));
                    return Ok(());
                }
                0x1e => {
                    eliciting = true;
                    self.log.push("HANDSHAKE_DONE received".into());
                }
                other => return Err(format!("unsupported frame {other:#x}")),
            }
        }
        if eliciting {
            self.lv[i].to_ack.insert(pn);
            self.lv[i].ack_pending = true;
        }
        Ok(())
    }

    /// CRYPTO data at `off`: reassembled in order, then given to the TLS hook.
    fn crypto_in(&mut self, level: Level, off: u64, d: Vec<u8>) -> Result<(), String> {
        let i = idx(level);
        let st = &mut self.lv[i];
        if off + d.len() as u64 > st.crypto_rx_off {
            st.crypto_rx_pending.insert(off, d);
        }
        let mut ready = Vec::new();
        loop {
            let cur = st.crypto_rx_off;
            let Some((&o, _)) = st.crypto_rx_pending.range(..=cur).next() else { break };
            let chunk = st.crypto_rx_pending.remove(&o).unwrap();
            let skip = (cur - o) as usize;
            if skip < chunk.len() {
                ready.extend_from_slice(&chunk[skip..]);
                st.crypto_rx_off += (chunk.len() - skip) as u64;
            }
        }
        if !ready.is_empty() {
            let tls = self.tls.as_mut().expect("tls exists once the first packet is parsed");
            tls.read_handshake(level, &ready).map_err(|e| format!("tls read: {e} (alert {:?})", tls.alert()))?;
            self.tls_step()?;
        }
        Ok(())
    }

    fn recv_datagram(&mut self, mut d: &[u8]) -> Result<(), String> {
        while !d.is_empty() {
            match self.recv_packet(d)? {
                Some(n) => d = &d[n..],
                None => {
                    self.parked.push(d.to_vec()); // keys not here yet: try again after the next key installation
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn retry_parked(&mut self) -> Result<(), String> {
        let p = std::mem::take(&mut self.parked);
        for d in p {
            self.recv_datagram(&d)?;
        }
        Ok(())
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let role = a.get(1).map(String::as_str).unwrap_or("");
    let ver = match a.get(6).map(String::as_str) {
        Some("v2") => Version::V2,
        _ => Version::V1,
    };
    let version_code = if ver == Version::V2 { 0x6b33_43cf } else { 1 };
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut ep = match role {
        "client" => {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let peer: SocketAddr = a[2].parse().unwrap();
            let ca = std::fs::read_to_string(&a[3]).unwrap();
            let mut roots = TrustRoots::empty();
            roots.add_parsable_certificates(pem_load::certs(&ca).unwrap());
            let cc = ClientConfig::new(&roots).unwrap().with_alpn(&[a[5].as_bytes()]).unwrap();
            let scid = rand8();
            let dcid: Vec<u8> = rand8().iter().map(|b| b ^ 0x5a).collect();
            let tls = QuicTls::client(
                ClientParams { config: Arc::new(cc), server_name: PeerName::try_from(a[4].clone()).unwrap(), early_data: false },
                base_params(&scid),
            )
            .unwrap();
            let mut ep = Ep::new(sock, Some(peer), false, ver, version_code, Some(tls), dcid.clone(), scid);
            ep.first_dcid = dcid.clone();
            ep.install_initial(&dcid);
            ep.stream_tx = Some((0, b"hello from ferrotls".to_vec()));
            ep.tls_step().unwrap();
            ep.flush();
            ep
        }
        "server" => {
            let sock = UdpSocket::bind(&a[2]).unwrap();
            println!("LISTENING");
            let cert = std::fs::read_to_string(&a[3]).unwrap();
            let key = std::fs::read_to_string(&a[4]).unwrap();
            let sc = ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap().with_alpn(&[a[5].as_bytes()]).unwrap();
            let mut ep = Ep::new(sock, None, true, ver, version_code, None, Vec::new(), Vec::new());
            ep.server_cfg = Some(Arc::new(sc));
            ep
        }
        _ => {
            eprintln!("usage: quic_real client ADDR CA NAME ALPN [v1|v2] | server ADDR CERT KEY ALPN [v1|v2]");
            return;
        }
    };
    ep.sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let mut buf = vec![0u8; 2048];
    let mut finish_at: Option<Instant> = None;
    let mut result = Ok(());
    while Instant::now() < deadline && ep.closed.is_none() {
        match ep.sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if ep.peer.is_none() {
                    ep.peer = Some(from);
                }
                let before = ep.log.len();
                if let Err(e) = ep.recv_datagram(&buf[..n]) {
                    result = Err(e);
                    break;
                }
                if ep.log.len() != before || !ep.parked.is_empty() {
                    if let Err(e) = ep.retry_parked() {
                        result = Err(e);
                        break;
                    }
                }
                ep.flush();
                // the server echoes once the whole stream has arrived over 1-RTT
                if ep.server && ep.stream_fin && ep.stream_tx.is_none() && !ep.stream_sent && ep.complete {
                    ep.stream_tx = Some((ep.stream_id, ep.stream_rx.clone()));
                    ep.flush();
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => {
                result = Err(e.to_string());
                break;
            }
        }
        if !ep.server && ep.stream_fin && ep.complete {
            finish_at.get_or_insert(Instant::now() + Duration::from_millis(300));
        }
        if ep.server && ep.stream_sent {
            finish_at.get_or_insert(Instant::now() + Duration::from_millis(700));
        }
        if finish_at.is_some_and(|t| Instant::now() > t) {
            break;
        }
    }
    for l in &ep.log {
        println!("LOG {l}");
    }
    if let Some(c) = &ep.closed {
        println!("ERR {c}");
    }
    if let Err(e) = result {
        println!("ERR {e}");
        std::process::exit(1);
    }
    if let Some(t) = ep.tls.as_ref() {
        println!("ALPN {}", String::from_utf8_lossy(t.alpn_protocol().unwrap_or_default()));
        println!("PEERTP {}", t.peer_transport_parameters().map(|b| hex(&b)).unwrap_or_default());
    }
    println!("VERSION {}", if ver == Version::V2 { "v2" } else { "v1" });
    println!("COMPLETE {}", ep.complete);
    println!("ECHO {}", String::from_utf8_lossy(&ep.stream_rx));
    println!("DONE");
}

//! One injected, renumbered copy of a handshake flight must not start an endless exchange between the two endpoints.
//!
//! Records of epoch 0 carry no authentication, so a network can re-send a handshake message under a new record number: the replay
//! window does not drop it, and the endpoint takes it for a retransmission of the peer's flight. The answer to such a repeat is to
//! send our own last flight again; if that is answered the same way by the other side, one injected datagram sets off a loop that no
//! timer stops. After the injection the network here is clean and loses nothing, so a correct pair must go quiet.

use ferrotls::api::{pem_load, ClientConfig, PeerName, ServerConfig, TrustRoots};
use ferrotls::dtls::{Accept, Accept13, Dtls13Client, DtlsClient, DtlsServer, Dtls13Server, Listener, Listener13};
use ferrotls::tls::conn::{generate_local_ca, issue_identity};
use std::sync::Arc;
use std::time::Instant;

/// Add `by` to the record sequence numbers of epoch-0 handshake records (what an on-path sender can do with plaintext).
fn renumber(d: &[u8], by: u64) -> Vec<u8> {
    let mut m = d.to_vec();
    let mut i = 0;
    while i + 13 <= m.len() && (20..=22).contains(&m[i]) && m[i + 3] == 0 && m[i + 4] == 0 {
        let mut seq = [0u8; 8];
        seq[2..].copy_from_slice(&m[i + 5..i + 11]);
        let v = u64::from_be_bytes(seq).wrapping_add(by) & 0xFFFF_FFFF_FFFF;
        m[i + 5..i + 11].copy_from_slice(&v.to_be_bytes()[2..]);
        i += 13 + u16::from_be_bytes([m[i + 11], m[i + 12]]) as usize;
    }
    m
}

fn configs() -> (ServerConfig, Arc<ClientConfig>) {
    let (ca, ca_key) = generate_local_ca("ping-pong CA", &["localhost"]).unwrap();
    let (cert, key) = issue_identity(&ca, &ca_key, &["localhost"]).unwrap();
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&ca).unwrap());
    (ServerConfig::new(pem_load::certs(&cert).unwrap(), pem_load::private_key(&key).unwrap().unwrap()).unwrap(), Arc::new(ClientConfig::new(&roots).unwrap()))
}

fn name() -> PeerName<'static> {
    PeerName::try_from("localhost").map(|x| x.to_owned()).unwrap()
}

macro_rules! scenario {
    ($test:ident, $Client:ident, $Server:ident, $Listener:ident, $Accept:ident) => {
        #[test]
        fn $test() {
            let mut report = vec![];
            // which datagram is copied (the n-th that travels in that direction) and by whom it was sent
            for to_client in [true, false] {
                for inject_at in 0..5usize {
                    let (sc, cc) = configs();
                    let mut now = Instant::now();
                    let listener = $Listener::new(&sc, now).unwrap();
                    let mut c = $Client::new(cc, name(), now).unwrap();
                    let mut s: Option<$Server> = None;
                    let mut sent = [0usize; 2];
                    let mut injected = false;
                    let mut after = 0usize;
                    let mut quiet_round = None;
                    let mut to_s: Vec<Vec<u8>> = vec![];
                    let mut to_c: Vec<Vec<u8>> = vec![];
                    for round in 0..400usize {
                        while let Some(d) = c.poll_transmit() {
                            let n = sent[0];
                            sent[0] += 1;
                            to_s.push(d.clone());
                            if !to_client && n == inject_at && !injected {
                                injected = true;
                                to_s.push(renumber(&d, 100));
                            }
                        }
                        if let Some(sv) = s.as_mut() {
                            while let Some(d) = sv.poll_transmit() {
                                let n = sent[1];
                                sent[1] += 1;
                                to_c.push(d.clone());
                                if to_client && n == inject_at && !injected {
                                    injected = true;
                                    to_c.push(renumber(&d, 100));
                                }
                            }
                        }
                        if to_s.is_empty() && to_c.is_empty() {
                            // silence: either finished, or both wait for a timer (a lost flight is repaired by retransmission)
                            let done = !c.is_handshaking() && s.as_ref().map_or(false, |x| !x.is_handshaking());
                            let t = [c.poll_timeout(), s.as_ref().and_then(|x| x.poll_timeout())].into_iter().flatten().min();
                            match t {
                                Some(t) if !done => {
                                    now = t.max(now);
                                    let _ = c.handle_timeout(now);
                                    if let Some(sv) = s.as_mut() {
                                        let _ = sv.handle_timeout(now);
                                    }
                                    continue;
                                }
                                _ => {
                                    quiet_round = Some(round);
                                    break;
                                }
                            }
                        }
                        if injected {
                            after += to_s.len() + to_c.len();
                        }
                        for d in std::mem::take(&mut to_s) {
                            match s.as_mut() {
                                Some(sv) => {
                                    let _ = sv.handle_datagram(&d, now);
                                }
                                None => match listener.accept(b"peer", &d, now) {
                                    $Accept::Reply(r) => {
                                        let n = sent[1];
                                        sent[1] += 1;
                                        to_c.push(r.clone());
                                        if to_client && n == inject_at && !injected {
                                            injected = true;
                                            to_c.push(renumber(&r, 100));
                                        }
                                    }
                                    $Accept::Session(x) => s = Some(*x),
                                    $Accept::Ignore => {}
                                },
                            }
                        }
                        for d in std::mem::take(&mut to_c) {
                            let _ = c.handle_datagram(&d, now);
                        }
                    }
                    let done = !c.is_handshaking() && s.as_ref().map_or(false, |x| !x.is_handshaking());
                    report.push(format!("{} copy of datagram {inject_at}: injected={injected}, quiet after round {quiet_round:?}, {after} datagrams after the injection, handshake complete={done}", if to_client { "server->client" } else { "client->server" }));
                    if injected {
                        assert!(quiet_round.is_some(), "an endless exchange after ONE renumbered copy ({} copy of datagram {inject_at}, {after} datagrams, no timer involved)", if to_client { "server->client" } else { "client->server" });
                    }
                }
            }
            eprintln!("{}", report.join("\n"));
        }
    };
}
scenario!(dtls12_goes_quiet_after_one_renumbered_copy, DtlsClient, DtlsServer, Listener, Accept);
scenario!(dtls13_goes_quiet_after_one_renumbered_copy, Dtls13Client, Dtls13Server, Listener13, Accept13);

/// Cut the plaintext handshake message in `d` (one record, whole) into two overlapping, consistent fragments with record numbers
/// `seq` and `seq + 1`.
fn overlap_split(d: &[u8], cut: usize, ov: usize) -> Vec<Vec<u8>> {
    let n = (d[14] as usize) << 16 | (d[15] as usize) << 8 | d[16] as usize;
    let body = &d[25..25 + n];
    let frag = |off: usize, bytes: &[u8], add: u8| -> Vec<u8> {
        let mut o = d[..25].to_vec();
        o[19..22].copy_from_slice(&[(off >> 16) as u8, (off >> 8) as u8, off as u8]);
        let l = bytes.len();
        o[22..25].copy_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        o[11..13].copy_from_slice(&((l + 12) as u16).to_be_bytes());
        o[10] = o[10].wrapping_add(add);
        o.extend_from_slice(bytes);
        o
    };
    vec![frag(0, &body[..cut + ov], 0), frag(cut, &body[cut..], 1)]
}

/// The second ClientHello arrives as two overlapping, consistent fragments (one handshake message, two records): the handshake must
/// finish, and must not end in an exchange that only the network can stop.
#[test]
fn dtls12_client_hello_in_two_overlapping_fragments() {
    let mut bad = vec![];
    for (cut, ov, drop_second) in [(108, 54, false), (108, 54, true), (108, 0, false), (108, 0, true), (50, 20, false), (50, 20, true)] {
        let (moved, done) = split_run(cut, ov, drop_second);
        eprintln!("cut {cut} overlap {ov} second fragment dropped={drop_second}: {moved} datagrams, complete={done}");
        if moved >= 60 {
            bad.push((cut, ov, drop_second));
        }
    }
    assert!(bad.is_empty(), "an exchange without end after a split ClientHello: {bad:?}");
}

fn split_run(cut: usize, ov: usize, drop_second: bool) -> (usize, bool) {
    let (sc, cc) = configs();
    let now = Instant::now();
    let listener = Listener::new(&sc, now).unwrap();
    let mut c = DtlsClient::new(cc, name(), now).unwrap();
    let mut s: Option<DtlsServer> = None;
    let mut c_sent = 0usize;
    let mut shift = 0u64;
    let mut moved = 0usize;
    let mut to_s: Vec<Vec<u8>> = vec![];
    let mut to_c: Vec<Vec<u8>> = vec![];
    for _ in 0..200 {
        while let Some(d) = c.poll_transmit() {
            let d = renumber(&d, shift);
            if c_sent == 1 {
                let mut parts = overlap_split(&d, cut, ov);
                shift += 1;
                if drop_second {
                    parts.truncate(1);
                    shift -= 1;
                }
                to_s.extend(parts);
            } else {
                to_s.push(d);
            }
            c_sent += 1;
        }
        if let Some(sv) = s.as_mut() {
            while let Some(d) = sv.poll_transmit() {
                to_c.push(d);
            }
        }
        if to_s.is_empty() && to_c.is_empty() {
            break;
        }
        moved += to_s.len() + to_c.len();
        if false {
            for d in &to_s {
                eprintln!("C->S {} bytes: {}", d.len(), records(d));
            }
            for d in &to_c {
                eprintln!("S->C {} bytes: {}", d.len(), records(d));
            }
        }
        for d in std::mem::take(&mut to_s) {
            match s.as_mut() {
                Some(sv) => {
                    let r = sv.handle_datagram(&d, now);
                    let _ = r;
                }
                None => match listener.accept(b"peer", &d, now) {
                    Accept::Reply(r) => to_c.push(r),
                    Accept::Session(x) => s = Some(*x),
                    Accept::Ignore => {}
                },
            }
        }
        for d in std::mem::take(&mut to_c) {
            let _ = c.handle_datagram(&d, now);
        }
    }
    (moved, !c.is_handshaking() && s.as_ref().map_or(false, |x| !x.is_handshaking()))
}

fn records(d: &[u8]) -> String {
    let mut i = 0;
    let mut v = vec![];
    while i + 13 <= d.len() {
        let l = u16::from_be_bytes([d[i + 11], d[i + 12]]) as usize;
        let hs = if d[i] == 22 && d[i + 4] == 0 && i + 25 <= d.len() { format!(" hs{} mseq{} off{}", d[i + 13], u16::from_be_bytes([d[i + 17], d[i + 18]]), (d[i + 19] as usize) << 16 | (d[i + 20] as usize) << 8 | d[i + 21] as usize) } else { String::new() };
        v.push(format!("[t{} e{} s{}{}]", d[i], d[i + 4], d[i + 10], hs));
        i += 13 + l;
    }
    v.join("")
}

/// Every renumbered copy of the client's second ClientHello used to be answered with the server's whole flight. Now the answers are
/// spaced: at most one per quarter of the first retransmission interval, and the next one is sent once that time has passed.
macro_rules! amplification {
    ($test:ident, $Client:ident, $Server:ident, $Listener:ident, $Accept:ident) => {
        #[test]
        fn $test() {
            let (sc, cc) = configs();
            let mut now = Instant::now();
            let listener = $Listener::new(&sc, now).unwrap();
            let mut c = $Client::new(cc, name(), now).unwrap();
            let mut s: Option<$Server> = None;
            let mut sent = 0usize;
            let mut second: Option<Vec<u8>> = None;
            // the honest start: ClientHello, cookie round, second ClientHello
            for _ in 0..4 {
                let mut to_s = vec![];
                while let Some(d) = c.poll_transmit() {
                    if sent == 1 {
                        second = Some(d.clone());
                    }
                    sent += 1;
                    to_s.push(d);
                }
                let mut to_c = vec![];
                for d in to_s {
                    match s.as_mut() {
                        Some(sv) => {
                            let _ = sv.handle_datagram(&d, now);
                        }
                        None => match listener.accept(b"peer", &d, now) {
                            $Accept::Reply(r) => to_c.push(r),
                            $Accept::Session(x) => s = Some(*x),
                            $Accept::Ignore => {}
                        },
                    }
                    if let Some(sv) = s.as_mut() {
                        while let Some(o) = sv.poll_transmit() {
                            to_c.push(o);
                        }
                    }
                }
                if second.is_some() && s.is_some() {
                    break;
                }
                for d in to_c {
                    let _ = c.handle_datagram(&d, now);
                }
            }
            let second = second.expect("the client sent a second datagram");
            let sv = s.as_mut().expect("the server has a session");
            while sv.poll_transmit().is_some() {}
            let mut answered = 0usize;
            for k in 1..=200u64 {
                let _ = sv.handle_datagram(&renumber(&second, 10 * k), now);
                while sv.poll_transmit().is_some() {
                    answered += 1;
                }
            }
            eprintln!("{}: 200 renumbered copies at one instant -> {answered} datagrams", stringify!($test));
            assert!(answered <= 12, "200 injected copies made the server send {answered} datagrams");
            now += std::time::Duration::from_millis(300);
            let _ = sv.handle_datagram(&renumber(&second, 5000), now);
            let mut later = 0usize;
            while sv.poll_transmit().is_some() {
                later += 1;
            }
            assert!(later > 0, "after the quiet time a repeat is answered again (a lost flight must still be recovered)");
        }
    };
}
amplification!(dtls12_answers_repeats_at_a_limited_rate, DtlsClient, DtlsServer, Listener, Accept);
amplification!(dtls13_answers_repeats_at_a_limited_rate, Dtls13Client, Dtls13Server, Listener13, Accept13);

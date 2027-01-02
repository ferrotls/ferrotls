//! ECHConfigList parsing and selection (draft-ietf-tls-esni / RFC 9849 section 4). The wire exchange is covered by
//! scripts/interop_go_ech.sh against an independent implementation.
use ferrotls::tls::ech::{choose, parse_list, select, EchError};

fn config(id: u8, kem: u16, key: &[u8], suites: &[(u16, u16)], max: u8, name: &str, exts: &[u8]) -> Vec<u8> {
    let mut c = vec![id];
    c.extend(kem.to_be_bytes());
    c.extend((key.len() as u16).to_be_bytes());
    c.extend(key);
    c.extend(((suites.len() * 4) as u16).to_be_bytes());
    for (k, a) in suites {
        c.extend(k.to_be_bytes());
        c.extend(a.to_be_bytes());
    }
    c.push(max);
    c.push(name.len() as u8);
    c.extend(name.as_bytes());
    c.extend((exts.len() as u16).to_be_bytes());
    c.extend(exts);
    let mut w = 0xfe0du16.to_be_bytes().to_vec();
    w.extend((c.len() as u16).to_be_bytes());
    w.extend(c);
    w
}
fn list(cfgs: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = cfgs.concat();
    let mut l = (body.len() as u16).to_be_bytes().to_vec();
    l.extend(body);
    l
}
const GOOD: [(u16, u16); 1] = [(1, 1)];

#[test]
fn a_well_formed_config_is_parsed_and_selected() {
    let l = list(&[config(7, 0x20, &[9; 32], &[(1, 3), (1, 1)], 32, "public.example", &[])]);
    let cs = parse_list(&l).unwrap();
    assert_eq!(cs.len(), 1);
    assert_eq!((cs[0].config_id, cs[0].public_name.as_str(), cs[0].max_name_len), (7, "public.example", 32));
    let (c, kdf, aead) = select(&cs).unwrap();
    assert_eq!(kdf, ferrotls::tls::hpke::Kdf::Sha256);
    assert_eq!(c.config_id, 7);
    assert_eq!(aead, ferrotls::tls::aead::Alg::ChaCha20Poly1305, "the config's own preference order is followed");
    assert!(choose(&l).is_ok());
}

#[test]
fn unusable_entries_are_skipped_in_favour_of_a_usable_one() {
    let other_version = {
        let mut v = 0xfe0au16.to_be_bytes().to_vec();
        v.extend(3u16.to_be_bytes());
        v.extend([1, 2, 3]);
        v
    };
    let l = list(&[
        other_version,
        config(1, 0x40, &[1; 32], &GOOD, 0, "a.example", &[]),                           // ML-KEM-512 KEM: not implemented
        config(2, 0x20, &[1; 32], &[(0x12, 1)], 0, "b.example", &[]),                    // TurboSHAKE KDF: not implemented
        config(3, 0x20, &[1; 32], &GOOD, 0, "c.example", &[0x80, 0x01, 0x00, 0x00]),    // unknown mandatory extension
        config(4, 0x20, &[1; 32], &GOOD, 0, "127.0.0.1", &[]),                          // IP literal public name
        config(5, 0x20, &[1; 32], &GOOD, 0, "d.example", &[0x00, 0x01, 0x00, 0x00]),    // optional extension: fine
    ]);
    let c = choose(&l).unwrap();
    assert_eq!(c.config.config_id, 5);
}

#[test]
fn nothing_usable_is_an_error_not_a_silent_plaintext_fallback() {
    let l = list(&[config(1, 0x40, &[1; 32], &GOOD, 0, "a.example", &[])]);
    assert_eq!(choose(&l).unwrap_err(), EchError::NoUsableConfig);
    assert_eq!(choose(&list(&[])).unwrap_err(), EchError::NoUsableConfig);
}

#[test]
fn structural_damage_is_rejected_at_every_truncation_and_never_panics() {
    let l = list(&[config(7, 0x20, &[9; 32], &GOOD, 32, "public.example", &[0, 1, 0, 0])]);
    for n in 0..l.len() {
        assert!(parse_list(&l[..n]).is_err(), "truncated to {n}");
    }
    let mut extra = l.clone();
    extra.push(0);
    assert!(parse_list(&extra).is_err());
    // every single-byte change either parses or fails cleanly
    for i in 0..l.len() {
        for v in [0u8, 1, 0x7f, 0x80, 0xff] {
            let mut m = l.clone();
            m[i] = v;
            let _ = parse_list(&m);
        }
    }
    // empty public name, zero cipher suites
    assert!(parse_list(&list(&[config(1, 0x20, &[1; 32], &GOOD, 0, "", &[])])).is_err());
    assert!(parse_list(&list(&[config(1, 0x20, &[1; 32], &[], 0, "a.example", &[])])).is_err());
}

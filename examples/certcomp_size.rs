//! Size of a certificate chain message before and after our zlib compressor: `certcomp_size <chain.pem>...`
use ferrotls::api::pem_load;
use ferrotls::tls::{deflate::compress_zlib, handshake as hs};
fn main() {
    for f in std::env::args().skip(1) {
        let certs = pem_load::certs(&std::fs::read_to_string(&f).unwrap()).unwrap();
        let chain: Vec<Vec<u8>> = certs.iter().map(|c| c.as_ref().to_vec()).collect();
        let refs: Vec<&[u8]> = chain.iter().map(|c| c.as_slice()).collect();
        let m = hs::certificate_chain_status(&refs, None);
        let body = &m[4..];
        println!("{f}: {} certificates, Certificate body {} bytes -> zlib {} bytes ({}%)", chain.len(), body.len(), compress_zlib(body).len(), compress_zlib(body).len() * 100 / body.len());
    }
}

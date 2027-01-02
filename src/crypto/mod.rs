//! The primitives live in the FerroCrypto crate (crates.io, module `ferrocrypto::primitives`); this module only
//! re-exports them under the paths FerroTLS code and tests already use.
pub use ferrocrypto::primitives::{aes, bignum, consts, ct, ecdsa_ct, nist, nist_params, rsa, sha1, sha2};

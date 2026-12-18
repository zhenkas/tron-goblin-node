//! Post-quantum signatures of TIP-899, as the Nile branch of java-tron
//! implements them (`org.tron.common.crypto.pqc`).
//!
//! `FN_DSA_512` is Falcon-512 in its original (round 3) form — the point that
//! is checked is `SHAKE256(salt ‖ message)`, which is what BouncyCastle's
//! `FalconSigner` computes. The FIPS 206 draft hashes differently and does
//! not verify Nile's signatures; this was established on Nile block headers
//! (one of them is the test vector of `tron-types`).
//!
//! Wire form:
//!
//! * public key — 896 bytes, the encoded polynomial `h` without Falcon's
//!   one-byte header;
//! * signature — `0x39 ‖ 40-byte salt ‖ compressed s2`, 617..=667 bytes,
//!   unpadded. The padded (`0x49`) and constant-time (`0x59`) encodings are
//!   not signatures;
//! * address — `0x41 ‖ Keccak-256(public key)[12..32]`, the same shape as an
//!   ECDSA address.
//!
//! The arithmetic is PQClean's (crate `pqcrypto-falcon`).

use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};

use crate::address::{Address, ADDRESS_PREFIX_MAINNET};
use crate::hash::keccak256;

/// `Protocol.PQScheme`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqScheme {
    FnDsa512,
    MlDsa44,
}

impl PqScheme {
    /// The scheme a wire value names; `None` for `UNKNOWN_PQ_SCHEME` and for
    /// values no scheme is registered under.
    pub fn from_wire(value: i32) -> Option<PqScheme> {
        match value {
            1 => Some(PqScheme::FnDsa512),
            2 => Some(PqScheme::MlDsa44),
            _ => None,
        }
    }

    pub fn wire(self) -> i32 {
        match self {
            PqScheme::FnDsa512 => 1,
            PqScheme::MlDsa44 => 2,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            PqScheme::FnDsa512 => FN_DSA_512_PUBLIC_KEY_LEN,
            PqScheme::MlDsa44 => ML_DSA_44_PUBLIC_KEY_LEN,
        }
    }

    /// `PQSchemeRegistry.isValidSignatureLength`.
    pub fn signature_len_valid(self, len: usize) -> bool {
        match self {
            PqScheme::FnDsa512 => (FN_DSA_512_SIGNATURE_MIN_LEN..=FN_DSA_512_SIGNATURE_MAX_LEN).contains(&len),
            PqScheme::MlDsa44 => len == ML_DSA_44_SIGNATURE_LEN,
        }
    }

    /// `PQSchemeRegistry.computePQAuthSigWireSize`: the bytes one
    /// `pq_auth_sig` entry of this scheme is counted as, with the signature
    /// at its maximum length.
    pub fn auth_sig_wire_size(self) -> usize {
        fn varint(n: usize) -> usize {
            match n {
                0..=0x7f => 1,
                0x80..=0x3fff => 2,
                0x4000..=0x1f_ffff => 3,
                _ => 4,
            }
        }
        let key = self.public_key_len();
        let sig = match self {
            PqScheme::FnDsa512 => FN_DSA_512_SIGNATURE_MAX_LEN,
            PqScheme::MlDsa44 => ML_DSA_44_SIGNATURE_LEN,
        };
        let body = 2 + 1 + varint(key) + key + 1 + varint(sig) + sig;
        1 + varint(body) + body
    }
}

pub const FN_DSA_512_PUBLIC_KEY_LEN: usize = 896;
pub const FN_DSA_512_SIGNATURE_MIN_LEN: usize = 617;
pub const FN_DSA_512_SIGNATURE_MAX_LEN: usize = 667;
/// `0x30 + logn`: the compressed encoding, the only one accepted.
pub const FN_DSA_512_SIGNATURE_HEADER: u8 = 0x39;
/// Falcon's public-key header for degree 512, absent from the wire form.
const FALCON_512_KEY_HEADER: u8 = 0x09;

pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;

/// `PQSchemeRegistry.computeAddress`. The caller has checked the key length.
pub fn pq_address(public_key: &[u8]) -> Address {
    let hash = keccak256(public_key);
    let mut raw = [0u8; 21];
    raw[0] = ADDRESS_PREFIX_MAINNET;
    raw[1..].copy_from_slice(&hash[12..]);
    Address::from_raw(raw)
}

/// `FNDSA512.verify`: is `signature` a Falcon-512 signature of `message`
/// under `public_key`? Lengths outside the scheme's bounds, another header
/// byte and an undecodable key all give `false`.
pub fn fn_dsa_512_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != FN_DSA_512_PUBLIC_KEY_LEN
        || !PqScheme::FnDsa512.signature_len_valid(signature.len())
        || signature[0] != FN_DSA_512_SIGNATURE_HEADER
    {
        return false;
    }
    let mut headed = Vec::with_capacity(1 + public_key.len());
    headed.push(FALCON_512_KEY_HEADER);
    headed.extend_from_slice(public_key);
    let Ok(key) = falcon512::PublicKey::from_bytes(&headed) else {
        return false;
    };
    let Ok(sig) = falcon512::DetachedSignature::from_bytes(signature) else {
        return false;
    };
    falcon512::verify_detached_signature(&sig, message, &key).is_ok()
}

/// `PQSchemeRegistry.verify`. ML-DSA-44 is not implemented: no chain has
/// activated it, and a signature of a scheme that is not activated is refused
/// before this is reached.
pub fn pq_verify(scheme: PqScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match scheme {
        PqScheme::FnDsa512 => fn_dsa_512_verify(public_key, message, signature),
        PqScheme::MlDsa44 => false,
    }
}

/// A Falcon-512 key pair for signing in the wire form.
pub struct FnDsa512Key {
    secret: falcon512::SecretKey,
    public_key: Vec<u8>,
}

impl FnDsa512Key {
    pub fn generate() -> Self {
        let (public, secret) = falcon512::keypair();
        Self { secret, public_key: public.as_bytes()[1..].to_vec() }
    }

    /// Rebuild a key pair from PQClean's secret-key encoding and the wire
    /// public key.
    pub fn from_parts(secret: &[u8], public_key: &[u8]) -> Option<Self> {
        if public_key.len() != FN_DSA_512_PUBLIC_KEY_LEN {
            return None;
        }
        let secret = falcon512::SecretKey::from_bytes(secret).ok()?;
        Some(Self { secret, public_key: public_key.to_vec() })
    }

    pub fn secret_bytes(&self) -> &[u8] {
        self.secret.as_bytes()
    }

    /// The 896-byte wire public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn address(&self) -> Address {
        pq_address(&self.public_key)
    }

    /// `FNDSA512.sign`: a signature no longer than the wire maximum. Signing
    /// is randomized; an over-long result is discarded and drawn again, as
    /// the reference does (16 attempts).
    pub fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        (0..16)
            .map(|_| falcon512::detached_sign(message, &self.secret).as_bytes().to_vec())
            .find(|sig| PqScheme::FnDsa512.signature_len_valid(sig.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_signatures_verify_in_the_wire_form_and_nothing_else_does() {
        let key = FnDsa512Key::generate();
        assert_eq!(key.public_key().len(), 896);
        assert_eq!(key.address().as_bytes()[0], 0x41);
        for round in 0u32..20 {
            let message = crate::hash::sha256(&round.to_be_bytes());
            let sig = key.sign(&message).unwrap();
            assert_eq!(sig[0], 0x39);
            assert!(fn_dsa_512_verify(key.public_key(), &message, &sig));
            assert!(pq_verify(PqScheme::FnDsa512, key.public_key(), &message, &sig));

            let mut other = message;
            other[0] ^= 1;
            assert!(!fn_dsa_512_verify(key.public_key(), &other, &sig));
            let mut bent = sig.clone();
            bent[50] ^= 1;
            assert!(!fn_dsa_512_verify(key.public_key(), &message, &bent));
            // The padded and constant-time encodings are not signatures.
            for header in [0x49u8, 0x59] {
                let mut reheaded = sig.clone();
                reheaded[0] = header;
                assert!(!fn_dsa_512_verify(key.public_key(), &message, &reheaded));
            }
            // Nor is a signature with bytes appended.
            let mut longer = sig.clone();
            longer.push(0);
            assert!(!fn_dsa_512_verify(key.public_key(), &message, &longer));
        }
        let other_key = FnDsa512Key::generate();
        let message = [7u8; 32];
        let sig = key.sign(&message).unwrap();
        assert!(!fn_dsa_512_verify(other_key.public_key(), &message, &sig));
    }

    #[test]
    fn a_key_pair_survives_being_stored() {
        let key = FnDsa512Key::generate();
        let again = FnDsa512Key::from_parts(key.secret_bytes(), key.public_key()).unwrap();
        let sig = again.sign(b"stored").unwrap();
        assert!(fn_dsa_512_verify(key.public_key(), b"stored", &sig));
        assert!(FnDsa512Key::from_parts(key.secret_bytes(), &key.public_key()[1..]).is_none());
    }

    #[test]
    fn lengths_out_of_bounds_are_refused_without_decoding() {
        let key = FnDsa512Key::generate();
        assert!(!fn_dsa_512_verify(&key.public_key()[..895], &[0; 32], &[0x39; 650]));
        assert!(!fn_dsa_512_verify(key.public_key(), &[0; 32], &[0x39; 616]));
        assert!(!fn_dsa_512_verify(key.public_key(), &[0; 32], &[0x39; 668]));
        assert!(!fn_dsa_512_verify(key.public_key(), &[0; 32], &[]));
    }

    #[test]
    fn schemes_and_sizes_match_the_reference_registry() {
        assert_eq!(PqScheme::from_wire(0), None);
        assert_eq!(PqScheme::from_wire(1), Some(PqScheme::FnDsa512));
        assert_eq!(PqScheme::from_wire(2), Some(PqScheme::MlDsa44));
        assert_eq!(PqScheme::from_wire(3), None);
        assert!(PqScheme::FnDsa512.signature_len_valid(617));
        assert!(PqScheme::FnDsa512.signature_len_valid(667));
        assert!(!PqScheme::MlDsa44.signature_len_valid(2419));
        // tag + len(2) + [scheme 2 | key 1+2+896 | signature 1+2+667]
        assert_eq!(PqScheme::FnDsa512.auth_sig_wire_size(), 1 + 2 + 2 + 899 + 670);
        assert_eq!(PqScheme::MlDsa44.auth_sig_wire_size(), 1 + 2 + 2 + (3 + 1312) + (3 + 2420));
        // No ML-DSA-44 arithmetic yet: nothing verifies under it.
        assert!(!pq_verify(PqScheme::MlDsa44, &[0; 1312], &[0; 32], &[0; 2420]));
    }
}

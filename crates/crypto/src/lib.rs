//! Scanner Crypto - Native cryptographic primitives for secure scanner
//!
//! Provides:
//! - XChaCha20-Poly1305 AEAD (native implementation)
//! - Argon2id KDF with memory tiers
//! - HMAC-SHA3-256
//! - Seed blob encryption

pub mod blob;
pub mod error;
pub mod kdf;
pub mod mac;
pub mod primitives;

pub use error::{CryptoError, Result};
pub use primitives::{chacha20, chacha20poly1305, poly1305, sha3, tier};
pub use tier::MemoryTier;

/// Generate a secure random nonce for XChaCha20-Poly1305
pub fn generate_nonce() -> [u8; 24] {
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).expect("RNG failed");
    nonce
}

/// Generate a secure random 256-bit key
pub fn generate_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).expect("RNG failed");
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_nonce() {
        let n1 = generate_nonce();
        let n2 = generate_nonce();
        assert_ne!(n1, n2);
    }

    #[test]
    fn test_generate_key() {
        let k1 = generate_key();
        let k2 = generate_key();
        assert_ne!(k1, k2);
    }
}

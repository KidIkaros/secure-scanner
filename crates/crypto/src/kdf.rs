//! Key Derivation Functions
//!
//! Provides Argon2id for password-based key derivation.

use crate::error::{CryptoError, Result};
use crate::primitives::tier::MemoryTier;
use argon2::{
    password_hash::SaltString,
    Algorithm, Argon2, PasswordHasher, Version,
};

/// Argon2id key derivation
pub struct Argon2id;

impl Argon2id {
    /// Derive a 256-bit key from password using Argon2id with memory tier
    pub fn derive_key(password: &[u8], salt: &[u8; 16], tier: MemoryTier) -> Result<[u8; 32]> {
        let params = tier.argon2_params(32);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let salt_string =
            SaltString::encode_b64(salt).map_err(|e| CryptoError::Kdf(e.to_string()))?;

        let password_hash = argon2
            .hash_password(password, &salt_string)
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;

        let mut key = [0u8; 32];
        let hash = password_hash
            .hash
            .ok_or_else(|| CryptoError::Kdf("No hash generated".to_string()))?;
        let hash_bytes = hash.as_bytes();
        let len = hash_bytes.len().min(32);
        key[..len].copy_from_slice(&hash_bytes[..len]);

        Ok(key)
    }

    /// Derive key with custom parameters
    pub fn derive_key_with_params(
        password: &[u8],
        salt: &[u8; 16],
        m: u32,
        t: u32,
        p: u32,
        hash_len: usize,
    ) -> Result<Vec<u8>> {
        let params = argon2::Params::new(m, t, p, None)
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let salt_string =
            SaltString::encode_b64(salt).map_err(|e| CryptoError::Kdf(e.to_string()))?;

        let password_hash = argon2
            .hash_password(password, &salt_string)
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;

        let hash = password_hash
            .hash
            .ok_or_else(|| CryptoError::Kdf("No hash generated".to_string()))?;

        let hash_bytes = hash.as_bytes();
        let mut output = vec![0u8; hash_len];
        let len = hash_bytes.len().min(hash_len);
        output[..len].copy_from_slice(&hash_bytes[..len]);

        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_key_deterministic() {
        let password = b"test_password";
        let salt = [1u8; 16];

        let key1 = Argon2id::derive_key(password, &salt, MemoryTier::Nano).unwrap();
        let key2 = Argon2id::derive_key(password, &salt, MemoryTier::Nano).unwrap();

        assert_eq!(key1, key2);
    }

    #[test]
    fn test_different_passwords_different_keys() {
        let salt = [1u8; 16];

        let key1 = Argon2id::derive_key(b"password1", &salt, MemoryTier::Nano).unwrap();
        let key2 = Argon2id::derive_key(b"password2", &salt, MemoryTier::Nano).unwrap();

        assert_ne!(key1, key2);
    }

    #[test]
    fn test_different_salts_different_keys() {
        let password = b"test_password";

        let key1 = Argon2id::derive_key(password, &[1u8; 16], MemoryTier::Nano).unwrap();
        let key2 = Argon2id::derive_key(password, &[2u8; 16], MemoryTier::Nano).unwrap();

        assert_ne!(key1, key2);
    }
}

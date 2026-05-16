//! Error types for the crypto module

use thiserror::Error;

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("Encryption failed: {0}")]
    Encryption(String),

    #[error("Decryption failed: {0}")]
    Decryption(String),

    #[error("Authentication failed")]
    AuthenticationFailed,

    #[error("Key derivation failed: {0}")]
    Kdf(String),

    #[error("Invalid parameter: {0}")]
    InvalidParameter(String),

    #[error("Random number generation failed")]
    RngError,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

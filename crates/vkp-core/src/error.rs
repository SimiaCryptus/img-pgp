use alloc::string::String;
use core::fmt;

/// All errors returned by `vkp-core`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VkpError {
    InvalidArgument(String),
    InvalidPng(String),
    InvalidDimensions { width: u32, height: u32 },
    InvalidRgbaLength(usize),
    ImageTooLarge(usize),
    InvalidPoint(String),
    InvalidScalar,
    KeyDerivationRetryExhausted,
    CryptoError(String),
    OpenPgpParse(String),
    OpenPgpVerify(String),
    BadPassphrase,
    InvalidBundle(String),
    UnsupportedVersion(u8),
    UnsupportedSuite(String),
}

impl fmt::Display for VkpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VkpError::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            VkpError::InvalidPng(msg) => write!(f, "invalid PNG: {msg}"),
            VkpError::InvalidDimensions { width, height } => {
                write!(
                    f,
                    "invalid image dimensions: expected 512x512, got {width}x{height}"
                )
            }
            VkpError::InvalidRgbaLength(len) => {
                write!(f, "invalid RGBA buffer length: expected 1048576, got {len}")
            }
            VkpError::ImageTooLarge(len) => {
                write!(
                    f,
                    "image exceeds maximum allowed size (16 MiB): {len} bytes"
                )
            }
            VkpError::InvalidPoint(msg) => write!(f, "invalid P-256 point: {msg}"),
            VkpError::InvalidScalar => write!(f, "invalid or zero P-256 scalar"),
            VkpError::KeyDerivationRetryExhausted => {
                write!(f, "key derivation produced zero scalar or identity point")
            }
            VkpError::CryptoError(msg) => write!(f, "cryptographic error: {msg}"),
            VkpError::OpenPgpParse(msg) => write!(f, "OpenPGP parse error: {msg}"),
            VkpError::OpenPgpVerify(msg) => write!(f, "OpenPGP verification error: {msg}"),
            VkpError::BadPassphrase => write!(f, "invalid passphrase or corrupted secret key"),
            VkpError::InvalidBundle(msg) => write!(f, "invalid VKP bundle: {msg}"),
            VkpError::UnsupportedVersion(v) => write!(f, "unsupported VKP version: {v}"),
            VkpError::UnsupportedSuite(s) => write!(f, "unsupported VKP suite: {s}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for VkpError {}

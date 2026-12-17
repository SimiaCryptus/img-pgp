#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod bundle;
pub mod crypto;
pub mod error;
pub mod image;
pub mod openpgp;
pub mod verify;

pub use bundle::{VkpBundle, FLAG_HAS_OPENPGP_CERT, MAX_CERT_BYTES, VKP_BUNDLE_MAGIC};
pub use crypto::{
    compute_tweak_scalar, decode_p256_point, derive_keypair, ecdsa_sign_prehash,
    ecdsa_verify_prehash, encode_point_compressed, encode_point_uncompressed,
    expand_message_xmd_sha256, hash_canonical_rgba, hash_to_scalar, public_from_secret,
    verify_derivation, DerivedKeyPair, VkpSeed, DST_IMAGE_V1, DST_SEED_V1, DST_TWEAK_V1,
    SUITE_ID_BYTE, SUITE_ID_STR, VKP_VERSION,
};
pub use error::VkpError;
pub use image::{
    flatten_rgba_to_rgb_white, synthetic_test_rgba, CANONICAL_HEIGHT, CANONICAL_RGBA_LEN,
    CANONICAL_WIDTH, DEFAULT_JPEG_QUALITY, MAX_PNG_BYTES,
};
pub use openpgp::armor::{
    decode_armor, decode_armor_or_binary, encode_armor, ARMOR_PRIVATE_KEY, ARMOR_PUBLIC_KEY,
    ARMOR_SIGNATURE,
};
pub use openpgp::cert::{
    generate_identity_from_hash, parse_public_cert, unlock_secret_key, GeneratedIdentity,
    KeygenParams, ParsedPublicCert, UnlockedSecretKey, VkpNotations, NOTATION_VKP_BASE_KEY,
    NOTATION_VKP_IMAGE_SHA256, NOTATION_VKP_SUITE, NOTATION_VKP_VERSION,
};
pub use openpgp::sig::{sign_cleartext, sign_detached, verify_cleartext, verify_detached};
pub use verify::{CheckResult, VerificationReport, VerificationTier};

#[cfg(feature = "image-codecs")]
pub use image::{
    canonicalize_and_hash_png, decode_canonical_png, encode_canonical_png,
    encode_deterministic_jpeg, hash_png,
};
#[cfg(feature = "image-codecs")]
pub use openpgp::cert::generate_identity_from_png;
#[cfg(feature = "image-codecs")]
pub use verify::{verify_bundle, verify_certificate};

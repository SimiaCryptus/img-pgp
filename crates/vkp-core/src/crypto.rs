use alloc::string::ToString;
use alloc::vec::Vec;
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::{Field, FieldBytes, Group, PrimeField};
use p256::{EncodedPoint, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VkpError;

/// Domain separation tag for canonical 512x512 RGBA image hashing.
pub const DST_IMAGE_V1: &[u8] = b"VKP-v1-image";

/// Domain separation tag for RFC 9380 seed-to-scalar expansion.
pub const DST_SEED_V1: &[u8] = b"VKP-v1-seed-P256_XMD:SHA-256";

/// Domain separation tag for RFC 9380 Taproot-style key-committed tweak expansion.
pub const DST_TWEAK_V1: &[u8] = b"VKP-v1-tweak-P256_XMD:SHA-256";

/// Suite identifier string for VKP v1.0.
pub const SUITE_ID_STR: &str = "p256-sha256";

/// Suite identifier byte for binary `.vkp` bundles.
pub const SUITE_ID_BYTE: u8 = 0x01;

/// VKP protocol version.
pub const VKP_VERSION: u8 = 1;

/// 32-byte secret seed for deterministic base-scalar derivation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VkpSeed(pub [u8; 32]);

/// Result of VKP Taproot-style key derivation.
#[derive(Clone)]
pub struct DerivedKeyPair {
    /// Base public point Q = s*G (33-byte SEC1 compressed).
    pub base_public_key: [u8; 33],
    /// Derived public point P = Q + t*G (33-byte SEC1 compressed).
    pub public_key: [u8; 33],
    /// Derived public point P (65-byte SEC1 uncompressed: 0x04 || X || Y).
    pub public_key_uncompressed: [u8; 65],
    /// Effective secret scalar k = (s + t) mod n (zeroized on drop).
    pub secret_scalar: Zeroizing<[u8; 32]>,
    /// Canonical image digest H_img = SHA-256("VKP-v1-image" || RGBA).
    pub image_hash: [u8; 32],
    /// Key-committed tweak scalar t = HashToScalar(enc(Q) || H_img).
    pub tweak_scalar: [u8; 32],
}

/// RFC 9380 Section 5.3.1 `expand_message_xmd` using SHA-256.
///
/// Parameters for SHA-256: `b_in_bytes = 32`, `s_in_bytes = 64`.
pub fn expand_message_xmd_sha256(
    msg: &[u8],
    dst: &[u8],
    len_in_bytes: usize,
) -> Result<Vec<u8>, VkpError> {
    const B_IN_BYTES: usize = 32;
    const S_IN_BYTES: usize = 64;

    if dst.len() > 255 {
        return Err(VkpError::InvalidArgument(
            "DST length must be <= 255 bytes".into(),
        ));
    }
    if len_in_bytes == 0 || len_in_bytes > u16::MAX as usize {
        return Err(VkpError::InvalidArgument(
            "invalid expand_message_xmd output length".into(),
        ));
    }
    let ell = len_in_bytes.div_ceil(B_IN_BYTES);
    if ell > 255 {
        return Err(VkpError::InvalidArgument(
            "expand_message_xmd ell > 255".into(),
        ));
    }

    let dst_len_byte = dst.len() as u8;
    let l_i_b_str = (len_in_bytes as u16).to_be_bytes();

    // b_0 = H(Z_pad || msg || l_i_b_str || I2OSP(0, 1) || DST_prime)
    let mut h0 = Sha256::new();
    h0.update([0u8; S_IN_BYTES]);
    h0.update(msg);
    h0.update(l_i_b_str);
    h0.update([0u8]);
    h0.update(dst);
    h0.update([dst_len_byte]);
    let b_0: [u8; 32] = h0.finalize().into();

    // b_1 = H(b_0 || I2OSP(1, 1) || DST_prime)
    let mut h1 = Sha256::new();
    h1.update(b_0);
    h1.update([1u8]);
    h1.update(dst);
    h1.update([dst_len_byte]);
    let mut b_prev: [u8; 32] = h1.finalize().into();

    let mut uniform = Vec::with_capacity(ell * B_IN_BYTES);
    uniform.extend_from_slice(&b_prev);

    for i in 2..=ell {
        let mut xored = [0u8; 32];
        for j in 0..32 {
            xored[j] = b_0[j] ^ b_prev[j];
        }
        let mut hi = Sha256::new();
        hi.update(xored);
        hi.update([i as u8]);
        hi.update(dst);
        hi.update([dst_len_byte]);
        b_prev = hi.finalize().into();
        uniform.extend_from_slice(&b_prev);
    }

    uniform.truncate(len_in_bytes);
    Ok(uniform)
}

/// Reduce a 48-byte big-endian unsigned integer modulo the P-256 curve order `n`.
///
/// Computes `((hi * 2^256) + lo) mod n` using exact `p256::Scalar` arithmetic.
fn reduce_48_bytes_mod_n(bytes: &[u8; 48]) -> Scalar {
    // 48 bytes = upper 16 bytes (hi) * 2^256 + lower 32 bytes (lo)
    let mut hi_padded = [0u8; 32];
    hi_padded[16..32].copy_from_slice(&bytes[0..16]);
    let mut lo_bytes = [0u8; 32];
    lo_bytes.copy_from_slice(&bytes[16..48]);

    let hi_scalar = <Scalar as Reduce<U256>>::reduce_bytes(
        FieldBytes::<p256::NistP256>::from_slice(&hi_padded),
    );
    let lo_scalar =
        <Scalar as Reduce<U256>>::reduce_bytes(FieldBytes::<p256::NistP256>::from_slice(&lo_bytes));

    // 2^256 mod n = 2^256 - n (since n < 2^256 < 2n)
    // n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    // 2^256 - n = 0x00000000ffffffff00000000000000004319055258e8617b0c46353d039cdaaf
    const TWO_256_MOD_N: [u8; 32] = [
        0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x43, 0x19, 0x05, 0x52, 0x58, 0xe8, 0x61, 0x7b, 0x0c, 0x46, 0x35, 0x3d, 0x03, 0x9c,
        0xda, 0xaf,
    ];
    let shift = <Scalar as Reduce<U256>>::reduce_bytes(FieldBytes::<p256::NistP256>::from_slice(
        &TWO_256_MOD_N,
    ));

    hi_scalar * shift + lo_scalar
}

/// RFC 9380 `hash_to_scalar` for P-256 using `expand_message_xmd` (SHA-256, L = 48).
pub fn hash_to_scalar(dst: &[u8], msg: &[u8]) -> Result<Scalar, VkpError> {
    let uniform = expand_message_xmd_sha256(msg, dst, 48)?;
    let mut buf = [0u8; 48];
    buf.copy_from_slice(&uniform);
    Ok(reduce_48_bytes_mod_n(&buf))
}

/// Compute the key-committed tweak scalar `t = HashToScalar(DST_TWEAK_V1, enc(Q) || H_img)`.
pub fn compute_tweak_scalar(
    q_compressed: &[u8; 33],
    image_hash: &[u8; 32],
) -> Result<Scalar, VkpError> {
    let mut msg = [0u8; 65];
    msg[0..33].copy_from_slice(q_compressed);
    msg[33..65].copy_from_slice(image_hash);
    hash_to_scalar(DST_TWEAK_V1, &msg)
}

/// Hash a canonical 1,048,576-byte (512x512x4) RGBA pixel buffer.
pub fn hash_canonical_rgba(rgba: &[u8]) -> Result<[u8; 32], VkpError> {
    if rgba.len() != 512 * 512 * 4 {
        return Err(VkpError::InvalidRgbaLength(rgba.len()));
    }
    let mut hasher = Sha256::new();
    hasher.update(DST_IMAGE_V1);
    hasher.update(rgba);
    Ok(hasher.finalize().into())
}

/// Decode a 33-byte SEC1 compressed (or 65-byte uncompressed) P-256 point, rejecting identity.
pub fn decode_p256_point(bytes: &[u8]) -> Result<ProjectivePoint, VkpError> {
    let encoded =
        EncodedPoint::from_bytes(bytes).map_err(|e| VkpError::InvalidPoint(e.to_string()))?;
    let opt: Option<ProjectivePoint> = ProjectivePoint::from_encoded_point(&encoded).into();
    let pt = opt.ok_or_else(|| VkpError::InvalidPoint("point not on P-256 curve".into()))?;
    if bool::from(pt.is_identity()) {
        return Err(VkpError::InvalidPoint("point is identity".into()));
    }
    Ok(pt)
}

/// Encode a non-identity P-256 point to 33-byte SEC1 compressed format.
pub fn encode_point_compressed(point: &ProjectivePoint) -> Result<[u8; 33], VkpError> {
    if bool::from(point.is_identity()) {
        return Err(VkpError::InvalidPoint(
            "cannot encode identity point".into(),
        ));
    }
    let enc = point.to_affine().to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(enc.as_bytes());
    Ok(out)
}

/// Encode a non-identity P-256 point to 65-byte SEC1 uncompressed format (`0x04 || X || Y`).
pub fn encode_point_uncompressed(point: &ProjectivePoint) -> Result<[u8; 65], VkpError> {
    if bool::from(point.is_identity()) {
        return Err(VkpError::InvalidPoint(
            "cannot encode identity point".into(),
        ));
    }
    let enc = point.to_affine().to_encoded_point(false);
    let mut out = [0u8; 65];
    out.copy_from_slice(enc.as_bytes());
    Ok(out)
}

/// Derive a VKP v1.0 keypair from a 32-byte seed and canonical 32-byte image digest.
pub fn derive_keypair(seed: &VkpSeed, image_hash: &[u8; 32]) -> Result<DerivedKeyPair, VkpError> {
    let mut s = hash_to_scalar(DST_SEED_V1, &seed.0)?;
    if bool::from(s.is_zero()) {
        return Err(VkpError::KeyDerivationRetryExhausted);
    }

    let q_point = ProjectivePoint::GENERATOR * s;
    let base_public_key = encode_point_compressed(&q_point)?;

    let t = compute_tweak_scalar(&base_public_key, image_hash)?;
    if bool::from(t.is_zero()) {
        s.zeroize();
        return Err(VkpError::KeyDerivationRetryExhausted);
    }

    let mut k = s + t;
    s.zeroize();
    if bool::from(k.is_zero()) {
        return Err(VkpError::KeyDerivationRetryExhausted);
    }

    let p_point = q_point + (ProjectivePoint::GENERATOR * t);
    let public_key = encode_point_compressed(&p_point)?;
    let public_key_uncompressed = encode_point_uncompressed(&p_point)?;

    let mut secret_bytes = Zeroizing::new([0u8; 32]);
    secret_bytes.copy_from_slice(&k.to_bytes());
    k.zeroize();

    let mut tweak_bytes = [0u8; 32];
    tweak_bytes.copy_from_slice(&t.to_bytes());

    Ok(DerivedKeyPair {
        base_public_key,
        public_key,
        public_key_uncompressed,
        secret_scalar: secret_bytes,
        image_hash: *image_hash,
        tweak_scalar: tweak_bytes,
    })
}

/// Verify the VKP v1.0 Taproot-style derivation equation:
/// `P == Q + HashToScalar(DST_TWEAK_V1, enc(Q) || H_img) * G`.
pub fn verify_derivation(
    q_compressed: &[u8; 33],
    p_compressed: &[u8; 33],
    image_hash: &[u8; 32],
) -> Result<bool, VkpError> {
    let q_point = decode_p256_point(q_compressed)?;
    let p_point = decode_p256_point(p_compressed)?;

    // Ensure canonical compressed encoding of Q matches
    let q_canon = encode_point_compressed(&q_point)?;
    if &q_canon != q_compressed {
        return Ok(false);
    }

    let t = compute_tweak_scalar(q_compressed, image_hash)?;
    if bool::from(t.is_zero()) {
        return Ok(false);
    }

    let expected_p = q_point + (ProjectivePoint::GENERATOR * t);
    Ok(expected_p == p_point)
}

/// Sign a pre-computed 32-byte SHA-256 digest with a P-256 secret scalar (RFC 6979 deterministic).
/// Returns `(r, s)` as two 32-byte big-endian arrays.
pub fn ecdsa_sign_prehash(
    secret_scalar: &[u8; 32],
    digest: &[u8; 32],
) -> Result<([u8; 32], [u8; 32]), VkpError> {
    let signing_key =
        SigningKey::from_slice(secret_scalar).map_err(|e| VkpError::CryptoError(e.to_string()))?;
    let sig: Signature = signing_key
        .sign_prehash(digest)
        .map_err(|e| VkpError::CryptoError(e.to_string()))?;
    let bytes = sig.to_bytes();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&bytes[0..32]);
    s.copy_from_slice(&bytes[32..64]);
    Ok((r, s))
}

/// Verify a P-256 ECDSA signature `(r, s)` against a pre-computed 32-byte SHA-256 digest.
pub fn ecdsa_verify_prehash(
    public_key_sec1: &[u8],
    digest: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
) -> Result<bool, VkpError> {
    let verifying_key = VerifyingKey::from_sec1_bytes(public_key_sec1)
        .map_err(|e| VkpError::InvalidPoint(e.to_string()))?;
    let mut sig_bytes = [0u8; 64];
    sig_bytes[0..32].copy_from_slice(r);
    sig_bytes[32..64].copy_from_slice(s);
    let sig = match Signature::from_slice(&sig_bytes) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    Ok(verifying_key.verify_prehash(digest, &sig).is_ok())
}

/// Derive public key SEC1 encodings from a 32-byte secret scalar.
pub fn public_from_secret(secret_scalar: &[u8; 32]) -> Result<([u8; 33], [u8; 65]), VkpError> {
    let opt: Option<Scalar> =
        Scalar::from_repr(*FieldBytes::<p256::NistP256>::from_slice(secret_scalar)).into();
    let scalar = opt.ok_or(VkpError::InvalidScalar)?;
    if bool::from(scalar.is_zero()) {
        return Err(VkpError::InvalidScalar);
    }
    let pt = ProjectivePoint::GENERATOR * scalar;
    Ok((
        encode_point_compressed(&pt)?,
        encode_point_uncompressed(&pt)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9380_expand_message_xmd_sha256_vector() {
        // Official RFC 9380 Appendix K.1 test vectors for expand_message_xmd(SHA-256)
        let dst = b"QUUX-V01-CS02-with-expander-SHA256-128";
        let out_empty = expand_message_xmd_sha256(b"", dst, 32).unwrap();
        assert_eq!(
            hex::encode(&out_empty),
            "68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235"
        );

        let out_abc = expand_message_xmd_sha256(b"abc", dst, 32).unwrap();
        assert_eq!(
            hex::encode(&out_abc),
            "d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615"
        );

        let out_hex = expand_message_xmd_sha256(b"abcdef0123456789", dst, 32).unwrap();
        assert_eq!(
            hex::encode(&out_hex),
            "eff31487c770a893cfb36f912fbfcbff40d5661771ca4b2cb4eafe524333f5c1"
        );
    }

    #[test]
    fn derive_and_verify_roundtrip() {
        let seed = VkpSeed([0x42u8; 32]);
        let img_hash = [0x11u8; 32];
        let kp = derive_keypair(&seed, &img_hash).unwrap();

        assert!(verify_derivation(&kp.base_public_key, &kp.public_key, &img_hash).unwrap());

        // Flip 1 bit in image hash -> must fail
        let mut bad_hash = img_hash;
        bad_hash[0] ^= 0x01;
        assert!(!verify_derivation(&kp.base_public_key, &kp.public_key, &bad_hash).unwrap());

        // Check k*G == P
        let (derived_pub_c, derived_pub_u) = public_from_secret(&kp.secret_scalar).unwrap();
        assert_eq!(derived_pub_c, kp.public_key);
        assert_eq!(derived_pub_u, kp.public_key_uncompressed);

        // Sign & verify
        let digest: [u8; 32] = Sha256::digest(b"hello vkp").into();
        let (r, s) = ecdsa_sign_prehash(&kp.secret_scalar, &digest).unwrap();
        assert!(ecdsa_verify_prehash(&kp.public_key, &digest, &r, &s).unwrap());
        assert!(ecdsa_verify_prehash(&kp.public_key_uncompressed, &digest, &r, &s).unwrap());
    }
}

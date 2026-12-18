use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{
    decode_p256_point, derive_keypair, ecdsa_sign_prehash, ecdsa_verify_prehash,
    encode_point_compressed, public_from_secret, DerivedKeyPair, VkpSeed, SUITE_ID_STR,
    VKP_VERSION,
};
use crate::error::VkpError;
use crate::openpgp::armor::{
    decode_armor_or_binary, encode_armor, ARMOR_PRIVATE_KEY, ARMOR_PUBLIC_KEY,
};
use crate::openpgp::packet::{
    mpi_to_fixed, parse_packets, parse_subpackets, read_mpi, read_new_length, v4_fingerprint,
    write_mpi, write_new_length, write_new_packet, write_subpacket, HASH_ALGO_SHA256,
    OID_NIST_P256, PUBKEY_ALGO_ECDSA, SIG_TYPE_POSITIVE_CERT, SUBPKT_FEATURES,
    SUBPKT_ISSUER_FINGERPRINT, SUBPKT_ISSUER_KEY_ID, SUBPKT_KEY_FLAGS, SUBPKT_NOTATION_DATA,
    SUBPKT_PREF_COMP_ALGOS, SUBPKT_PREF_HASH_ALGOS, SUBPKT_PREF_SYM_ALGOS, SUBPKT_PRIMARY_USER_ID,
    SUBPKT_SIG_CREATION_TIME, TAG_PUBLIC_KEY, TAG_SECRET_KEY, TAG_SIGNATURE, TAG_USER_ATTRIBUTE,
    TAG_USER_ID,
};
use crate::openpgp::s2k::{
    decrypt_secret_material, encode_unencrypted_secret_material, encrypt_secret_material,
    DEFAULT_S2K_COUNT_BYTE,
};

/// VKP Notation Data names (user namespace, non-critical, human-readable UTF-8).
pub const NOTATION_VKP_VERSION: &str = "vkp-version@cognotik.com";
pub const NOTATION_VKP_SUITE: &str = "vkp-suite@cognotik.com";
pub const NOTATION_VKP_BASE_KEY: &str = "vkp-base-key@cognotik.com";
pub const NOTATION_VKP_IMAGE_SHA256: &str = "vkp-image-sha256@cognotik.com";

/// Notation Data human-readable flag (RFC 4880 §5.2.3.16).
pub const NOTATION_FLAG_HUMAN_READABLE: u32 = 0x8000_0000;

/// Parameters for generating a VKP OpenPGP v4 identity.
pub struct KeygenParams<'a> {
    pub user_id: &'a str,
    pub seed: VkpSeed,
    pub created_at: u32,
    pub passphrase: Option<&'a [u8]>,
    pub s2k_salt: [u8; 8],
    pub s2k_iv: [u8; 16],
    pub s2k_count_byte: u8,
}

impl<'a> KeygenParams<'a> {
    pub fn new(user_id: &'a str, seed: VkpSeed, created_at: u32) -> Self {
        Self {
            user_id,
            seed,
            created_at,
            passphrase: None,
            s2k_salt: [0u8; 8],
            s2k_iv: [0u8; 16],
            s2k_count_byte: DEFAULT_S2K_COUNT_BYTE,
        }
    }
}

/// Complete generated VKP identity artifacts.
#[derive(Clone)]
pub struct GeneratedIdentity {
    pub fingerprint: [u8; 20],
    pub key_id: [u8; 8],
    pub user_id: String,
    pub created_at: u32,
    pub base_public_key: [u8; 33],
    pub public_key: [u8; 33],
    pub public_key_uncompressed: [u8; 65],
    pub image_hash: [u8; 32],
    pub tweak_scalar: [u8; 32],
    pub public_cert_binary: Vec<u8>,
    pub public_cert_armored: String,
    pub secret_cert_binary: Zeroizing<Vec<u8>>,
    pub secret_cert_armored: Zeroizing<String>,
    pub jpeg_photo: Vec<u8>,
}

/// Extracted VKP metadata from an OpenPGP certification signature's Notation Data subpackets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VkpNotations {
    pub version: Option<String>,
    pub suite: Option<String>,
    pub base_key_hex: Option<String>,
    pub image_sha256_hex: Option<String>,
}

/// Parsed OpenPGP v4 VKP public certificate.
#[derive(Debug, Clone)]
pub struct ParsedPublicCert {
    pub pubkey_body: Vec<u8>,
    pub created_at: u32,
    pub fingerprint: [u8; 20],
    pub key_id: [u8; 8],
    pub public_key_compressed: [u8; 33],
    pub public_key_uncompressed: [u8; 65],
    pub user_id: Option<String>,
    pub user_id_sig_valid: bool,
    pub user_id_notations: VkpNotations,
    pub jpeg_photo: Option<Vec<u8>>,
    pub photo_sig_valid: bool,
    pub photo_notations: VkpNotations,
}

/// Parsed OpenPGP v4 secret key (scalar unlocked).
pub struct UnlockedSecretKey {
    pub fingerprint: [u8; 20],
    pub key_id: [u8; 8],
    pub public_key_compressed: [u8; 33],
    pub public_key_uncompressed: [u8; 65],
    pub secret_scalar: Zeroizing<[u8; 32]>,
}

/// Build the OpenPGP v4 Public-Key packet body for ECDSA NIST P-256.
pub fn build_pubkey_body(created_at: u32, pubkey_uncompressed: &[u8; 65]) -> Vec<u8> {
    let mut body = Vec::with_capacity(80);
    body.push(4); // Version 4
    body.extend_from_slice(&created_at.to_be_bytes());
    body.push(PUBKEY_ALGO_ECDSA);
    body.push(OID_NIST_P256.len() as u8);
    body.extend_from_slice(OID_NIST_P256);
    write_mpi(&mut body, pubkey_uncompressed);
    body
}

/// Build the OpenPGP User Attribute (Tag 17) body carrying a JPEG photo.
pub fn build_jpeg_user_attribute_body(jpeg_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(jpeg_bytes.len() + 32);
    let subpkt_len = 1 + 16 + jpeg_bytes.len();
    write_new_length(&mut body, subpkt_len);
    body.push(0x01); // Image Attribute Subpacket Type 1
                     // 16-byte Version 1 Image Header: length=16 (LE), version=1, encoding=1 (JPEG), 12 zero bytes
    body.extend_from_slice(&[
        0x10, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ]);
    body.extend_from_slice(jpeg_bytes);
    body
}

/// Encode a Notation Data subpacket (Type 20, non-critical, human-readable).
fn write_notation_subpacket(out: &mut Vec<u8>, name: &str, value: &str) {
    let name_bytes = name.as_bytes();
    let val_bytes = value.as_bytes();
    let mut body = Vec::with_capacity(8 + name_bytes.len() + val_bytes.len());
    body.extend_from_slice(&NOTATION_FLAG_HUMAN_READABLE.to_be_bytes());
    body.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(&(val_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(name_bytes);
    body.extend_from_slice(val_bytes);
    write_subpacket(out, SUBPKT_NOTATION_DATA, &body);
}

/// Build a v4 Positive Certification Signature (Type 0x13) over either a User ID (`0xB4`)
/// or a User Attribute (`0xD1`).
fn build_certification_signature(
    pubkey_body: &[u8],
    fingerprint: &[u8; 20],
    secret_scalar: &[u8; 32],
    created_at: u32,
    bind_tag: u8, // 0xB4 for User ID, 0xD1 for User Attribute
    bind_body: &[u8],
    is_primary_uid: bool,
    kp: &DerivedKeyPair,
) -> Result<Vec<u8>, VkpError> {
    let mut hashed_subpkts = Vec::with_capacity(256);

    // Issuer Fingerprint (Type 33): version 4 + 20-byte fingerprint
    let mut fp_body = [0u8; 21];
    fp_body[0] = 4;
    fp_body[1..21].copy_from_slice(fingerprint);
    write_subpacket(&mut hashed_subpkts, SUBPKT_ISSUER_FINGERPRINT, &fp_body);

    // Signature Creation Time (Type 2)
    write_subpacket(
        &mut hashed_subpkts,
        SUBPKT_SIG_CREATION_TIME,
        &created_at.to_be_bytes(),
    );

    // Key Flags (Type 27): 0x03 = Certify (0x01) + Sign (0x02)
    write_subpacket(&mut hashed_subpkts, SUBPKT_KEY_FLAGS, &[0x03]);

    if is_primary_uid {
        write_subpacket(&mut hashed_subpkts, SUBPKT_PRIMARY_USER_ID, &[0x01]);
    }

    // Algorithm preferences & features
    write_subpacket(&mut hashed_subpkts, SUBPKT_PREF_SYM_ALGOS, &[9, 7]); // AES-256, AES-128
    write_subpacket(&mut hashed_subpkts, SUBPKT_PREF_HASH_ALGOS, &[8, 10]); // SHA-256, SHA-512
    write_subpacket(&mut hashed_subpkts, SUBPKT_PREF_COMP_ALGOS, &[0]); // Uncompressed
    write_subpacket(&mut hashed_subpkts, SUBPKT_FEATURES, &[0x01]); // MDC

    // VKP Notation Data Subpackets (non-critical)
    write_notation_subpacket(
        &mut hashed_subpkts,
        NOTATION_VKP_VERSION,
        &format!("{VKP_VERSION}"),
    );
    write_notation_subpacket(&mut hashed_subpkts, NOTATION_VKP_SUITE, SUITE_ID_STR);
    write_notation_subpacket(
        &mut hashed_subpkts,
        NOTATION_VKP_BASE_KEY,
        &hex::encode(kp.base_public_key),
    );
    write_notation_subpacket(
        &mut hashed_subpkts,
        NOTATION_VKP_IMAGE_SHA256,
        &hex::encode(kp.image_hash),
    );

    // Build hashed signature header portion
    let mut sig_hashed = Vec::with_capacity(6 + hashed_subpkts.len());
    sig_hashed.push(4); // Version 4
    sig_hashed.push(SIG_TYPE_POSITIVE_CERT);
    sig_hashed.push(PUBKEY_ALGO_ECDSA);
    sig_hashed.push(HASH_ALGO_SHA256);
    sig_hashed.extend_from_slice(&(hashed_subpkts.len() as u16).to_be_bytes());
    sig_hashed.extend_from_slice(&hashed_subpkts);

    // RFC 4880 §5.2.4 Certification Hash
    let digest = compute_cert_digest(pubkey_body, bind_tag, bind_body, &sig_hashed);
    let (r, s) = ecdsa_sign_prehash(secret_scalar, &digest)?;

    // Unhashed subpackets: Issuer Key ID (last 8 bytes of v4 fingerprint)
    let mut unhashed_subpkts = Vec::with_capacity(12);
    write_subpacket(
        &mut unhashed_subpkts,
        SUBPKT_ISSUER_KEY_ID,
        &fingerprint[12..20],
    );

    let mut sig_body = Vec::with_capacity(sig_hashed.len() + unhashed_subpkts.len() + 80);
    sig_body.extend_from_slice(&sig_hashed);
    sig_body.extend_from_slice(&(unhashed_subpkts.len() as u16).to_be_bytes());
    sig_body.extend_from_slice(&unhashed_subpkts);
    sig_body.extend_from_slice(&digest[0..2]); // Left 16 bits of digest
    write_mpi(&mut sig_body, &r);
    write_mpi(&mut sig_body, &s);

    Ok(sig_body)
}

/// Compute the SHA-256 digest for a v4 certification signature (RFC 4880 §5.2.4).
pub fn compute_cert_digest(
    pubkey_body: &[u8],
    bind_tag: u8,
    bind_body: &[u8],
    sig_hashed: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    // 1. Primary public key packet
    hasher.update([0x99]);
    hasher.update((pubkey_body.len() as u16).to_be_bytes());
    hasher.update(pubkey_body);
    // 2. Bound User ID (0xB4) or User Attribute (0xD1)
    hasher.update([bind_tag]);
    hasher.update((bind_body.len() as u32).to_be_bytes());
    hasher.update(bind_body);
    // 3. Signature hashed portion
    hasher.update(sig_hashed);
    // 4. Final 6-octet v4 trailer
    hasher.update([0x04, 0xFF]);
    hasher.update((sig_hashed.len() as u32).to_be_bytes());
    hasher.finalize().into()
}

/// Generate a complete VKP v1.0 OpenPGP v4 identity from pre-computed `image_hash` and `jpeg_photo`.
///
/// Works in `#![no_std]` + `alloc` environments when PNG/JPEG codecs are handled externally.
pub fn generate_identity_from_hash(
    image_hash: [u8; 32],
    jpeg_photo: Vec<u8>,
    params: KeygenParams<'_>,
) -> Result<GeneratedIdentity, VkpError> {
    if params.user_id.trim().is_empty() {
        return Err(VkpError::InvalidArgument("user_id cannot be empty".into()));
    }
    let kp = derive_keypair(&params.seed, &image_hash)?;
    let pubkey_body = build_pubkey_body(params.created_at, &kp.public_key_uncompressed);
    let fingerprint = v4_fingerprint(&pubkey_body);
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&fingerprint[12..20]);

    // Build Secret-Key packet body (Tag 5)
    let mut secret_mpi = Zeroizing::new(Vec::with_capacity(34));
    write_mpi(&mut secret_mpi, &*kp.secret_scalar);
    let secret_tail = match params.passphrase {
        Some(pass) if !pass.is_empty() => encrypt_secret_material(
            &secret_mpi,
            pass,
            &params.s2k_salt,
            &params.s2k_iv,
            params.s2k_count_byte,
        ),
        _ => encode_unencrypted_secret_material(&secret_mpi),
    };
    let mut seckey_body = Zeroizing::new(Vec::with_capacity(pubkey_body.len() + secret_tail.len()));
    seckey_body.extend_from_slice(&pubkey_body);
    seckey_body.extend_from_slice(&secret_tail);

    // User ID + self-certification
    let uid_bytes = params.user_id.as_bytes();
    let uid_sig_body = build_certification_signature(
        &pubkey_body,
        &fingerprint,
        &kp.secret_scalar,
        params.created_at,
        0xB4,
        uid_bytes,
        true,
        &kp,
    )?;

    // User Attribute (JPEG photo) + self-certification
    let uat_body = build_jpeg_user_attribute_body(&jpeg_photo);
    let uat_sig_body = build_certification_signature(
        &pubkey_body,
        &fingerprint,
        &kp.secret_scalar,
        params.created_at,
        0xD1,
        &uat_body,
        false,
        &kp,
    )?;

    // Assemble Public Certificate packets
    let mut public_cert_binary = Vec::with_capacity(pubkey_body.len() + uat_body.len() + 512);
    write_new_packet(&mut public_cert_binary, TAG_PUBLIC_KEY, &pubkey_body);
    write_new_packet(&mut public_cert_binary, TAG_USER_ID, uid_bytes);
    write_new_packet(&mut public_cert_binary, TAG_SIGNATURE, &uid_sig_body);
    write_new_packet(&mut public_cert_binary, TAG_USER_ATTRIBUTE, &uat_body);
    write_new_packet(&mut public_cert_binary, TAG_SIGNATURE, &uat_sig_body);

    // Assemble Secret Certificate packets
    let mut secret_cert_binary =
        Zeroizing::new(Vec::with_capacity(seckey_body.len() + uat_body.len() + 512));
    write_new_packet(&mut secret_cert_binary, TAG_SECRET_KEY, &seckey_body);
    write_new_packet(&mut secret_cert_binary, TAG_USER_ID, uid_bytes);
    write_new_packet(&mut secret_cert_binary, TAG_SIGNATURE, &uid_sig_body);
    write_new_packet(&mut secret_cert_binary, TAG_USER_ATTRIBUTE, &uat_body);
    write_new_packet(&mut secret_cert_binary, TAG_SIGNATURE, &uat_sig_body);

    let public_cert_armored = encode_armor(ARMOR_PUBLIC_KEY, &public_cert_binary);
    let secret_cert_armored = Zeroizing::new(encode_armor(ARMOR_PRIVATE_KEY, &secret_cert_binary));

    Ok(GeneratedIdentity {
        fingerprint,
        key_id,
        user_id: params.user_id.to_string(),
        created_at: params.created_at,
        base_public_key: kp.base_public_key,
        public_key: kp.public_key,
        public_key_uncompressed: kp.public_key_uncompressed,
        image_hash,
        tweak_scalar: kp.tweak_scalar,
        public_cert_binary,
        public_cert_armored,
        secret_cert_binary,
        secret_cert_armored,
        jpeg_photo,
    })
}

/// Generate a complete VKP v1.0 OpenPGP v4 identity directly from a 512x512 PNG.
#[cfg(feature = "image-codecs")]
pub fn generate_identity_from_png(
    png_bytes: &[u8],
    params: KeygenParams<'_>,
) -> Result<GeneratedIdentity, VkpError> {
    let (rgba, image_hash) = crate::image::canonicalize_and_hash_png(png_bytes)?;
    let jpeg_photo =
        crate::image::encode_deterministic_jpeg(&rgba, crate::image::DEFAULT_JPEG_QUALITY)?;
    generate_identity_from_hash(image_hash, jpeg_photo, params)
}

/// Parse the public-key header & ECDSA P-256 point from a Tag 6 or Tag 5 packet body.
/// Returns `(created_at, compressed_point, uncompressed_point, bytes_consumed)`.
pub fn parse_ecdsa_p256_pubkey_prefix(
    body: &[u8],
) -> Result<(u32, [u8; 33], [u8; 65], usize), VkpError> {
    if body.len() < 7 {
        return Err(VkpError::OpenPgpParse("public key packet too short".into()));
    }
    if body[0] != 4 {
        return Err(VkpError::OpenPgpParse(format!(
            "unsupported OpenPGP key version: {} (expected 4)",
            body[0]
        )));
    }
    let created_at = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
    let algo = body[5];
    if algo != PUBKEY_ALGO_ECDSA {
        return Err(VkpError::OpenPgpParse(format!(
            "unsupported public-key algorithm: {algo} (expected 19 ECDSA)"
        )));
    }
    let oid_len = body[6] as usize;
    if body.len() < 7 + oid_len {
        return Err(VkpError::OpenPgpParse("truncated curve OID".into()));
    }
    let oid = &body[7..7 + oid_len];
    if oid != OID_NIST_P256 {
        return Err(VkpError::OpenPgpParse(
            "unsupported elliptic curve OID (expected NIST P-256)".into(),
        ));
    }
    let mpi_start = 7 + oid_len;
    let (point_mpi, rest) = read_mpi(&body[mpi_start..])?;
    let consumed = body.len() - rest.len();

    let pt = decode_p256_point(point_mpi)?;
    let compressed = encode_point_compressed(&pt)?;
    let uncompressed = crate::crypto::encode_point_uncompressed(&pt)?;
    Ok((created_at, compressed, uncompressed, consumed))
}

/// Extract JPEG bytes from a User Attribute packet body (Tag 17).
fn parse_jpeg_user_attribute(body: &[u8]) -> Result<Option<Vec<u8>>, VkpError> {
    let mut data = body;
    while !data.is_empty() {
        let (len, rest) = read_new_length(data)?;
        if len == 0 || rest.len() < len {
            return Err(VkpError::OpenPgpParse(
                "invalid user attribute subpacket".into(),
            ));
        }
        let sub_type = rest[0];
        let sub_body = &rest[1..len];
        if sub_type == 0x01 {
            if sub_body.len() < 16 {
                return Err(VkpError::OpenPgpParse(
                    "truncated image attribute header".into(),
                ));
            }
            let hdr_len = u16::from_le_bytes([sub_body[0], sub_body[1]]) as usize;
            let hdr_ver = sub_body[2];
            let img_fmt = sub_body[3];
            if hdr_ver == 1 && img_fmt == 1 && hdr_len <= sub_body.len() {
                return Ok(Some(sub_body[hdr_len..].to_vec()));
            }
        }
        data = &rest[len..];
    }
    Ok(None)
}

/// Verify a v4 certification signature packet and extract any VKP notations from its hashed subpackets.
fn verify_certification_sig(
    pubkey_body: &[u8],
    pubkey_uncompressed: &[u8; 65],
    bind_tag: u8,
    bind_body: &[u8],
    sig_body: &[u8],
) -> Result<(bool, VkpNotations), VkpError> {
    if sig_body.len() < 10 {
        return Err(VkpError::OpenPgpParse("signature packet too short".into()));
    }
    if sig_body[0] != 4 || sig_body[2] != PUBKEY_ALGO_ECDSA || sig_body[3] != HASH_ALGO_SHA256 {
        return Ok((false, VkpNotations::default()));
    }
    let sig_type = sig_body[1];
    if !(0x10..=0x13).contains(&sig_type) {
        return Ok((false, VkpNotations::default()));
    }

    let hashed_len = u16::from_be_bytes([sig_body[4], sig_body[5]]) as usize;
    let hashed_end = 6 + hashed_len;
    if sig_body.len() < hashed_end + 4 {
        return Err(VkpError::OpenPgpParse(
            "truncated signature hashed subpackets".into(),
        ));
    }
    let sig_hashed = &sig_body[..hashed_end];
    let hashed_subpkts = parse_subpackets(&sig_body[6..hashed_end])?;

    let unhashed_len =
        u16::from_be_bytes([sig_body[hashed_end], sig_body[hashed_end + 1]]) as usize;
    let hash16_pos = hashed_end + 2 + unhashed_len;
    if sig_body.len() < hash16_pos + 2 {
        return Err(VkpError::OpenPgpParse(
            "truncated signature unhashed subpackets".into(),
        ));
    }

    let hash_prefix = &sig_body[hash16_pos..hash16_pos + 2];
    let (r_mpi, rest) = read_mpi(&sig_body[hash16_pos + 2..])?;
    let (s_mpi, _) = read_mpi(rest)?;
    let r = mpi_to_fixed::<32>(r_mpi)?;
    let s = mpi_to_fixed::<32>(s_mpi)?;

    let digest = compute_cert_digest(pubkey_body, bind_tag, bind_body, sig_hashed);
    if &digest[0..2] != hash_prefix {
        return Ok((false, VkpNotations::default()));
    }
    let valid = ecdsa_verify_prehash(pubkey_uncompressed, &digest, &r, &s)?;

    let mut notations = VkpNotations::default();
    for sp in hashed_subpkts {
        if sp.subpacket_type == SUBPKT_NOTATION_DATA && sp.body.len() >= 8 {
            let name_len = u16::from_be_bytes([sp.body[4], sp.body[5]]) as usize;
            let val_len = u16::from_be_bytes([sp.body[6], sp.body[7]]) as usize;
            if 8 + name_len + val_len <= sp.body.len() {
                if let (Ok(name), Ok(val)) = (
                    core::str::from_utf8(&sp.body[8..8 + name_len]),
                    core::str::from_utf8(&sp.body[8 + name_len..8 + name_len + val_len]),
                ) {
                    match name {
                        NOTATION_VKP_VERSION => notations.version = Some(val.to_string()),
                        NOTATION_VKP_SUITE => notations.suite = Some(val.to_string()),
                        NOTATION_VKP_BASE_KEY => notations.base_key_hex = Some(val.to_string()),
                        NOTATION_VKP_IMAGE_SHA256 => {
                            notations.image_sha256_hex = Some(val.to_string())
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    Ok((valid, notations))
}

/// Parse and cryptographically check an OpenPGP public (or secret) certificate (armored or binary).
pub fn parse_public_cert(cert_input: &[u8]) -> Result<ParsedPublicCert, VkpError> {
    let raw = decode_armor_or_binary(cert_input)?;
    let packets = parse_packets(&raw)?;
    if packets.is_empty() {
        return Err(VkpError::OpenPgpParse("no OpenPGP packets found".into()));
    }

    let first = &packets[0];
    if first.tag != TAG_PUBLIC_KEY && first.tag != TAG_SECRET_KEY {
        return Err(VkpError::OpenPgpParse(format!(
            "expected Public-Key (6) or Secret-Key (5) first, got tag {}",
            first.tag
        )));
    }

    let (created_at, pub_c, pub_u, pub_len) = parse_ecdsa_p256_pubkey_prefix(&first.body)?;
    let pubkey_body = first.body[..pub_len].to_vec();
    let fingerprint = v4_fingerprint(&pubkey_body);
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&fingerprint[12..20]);

    let mut user_id: Option<String> = None;
    let mut user_id_sig_valid = false;
    let mut user_id_notations = VkpNotations::default();
    let mut jpeg_photo: Option<Vec<u8>> = None;
    let mut photo_sig_valid = false;
    let mut photo_notations = VkpNotations::default();

    enum LastTarget<'a> {
        None,
        Uid(&'a [u8]),
        Uat(&'a [u8]),
    }

    let mut last_target = LastTarget::None;
    for pkt in &packets[1..] {
        match pkt.tag {
            TAG_USER_ID => {
                if user_id.is_none() {
                    user_id = Some(String::from_utf8_lossy(&pkt.body).into_owned());
                }
                last_target = LastTarget::Uid(&pkt.body);
            }
            TAG_USER_ATTRIBUTE => {
                if jpeg_photo.is_none() {
                    jpeg_photo = parse_jpeg_user_attribute(&pkt.body)?;
                }
                last_target = LastTarget::Uat(&pkt.body);
            }
            TAG_SIGNATURE => match last_target {
                LastTarget::Uid(uid_body) => {
                    let (valid, nots) =
                        verify_certification_sig(&pubkey_body, &pub_u, 0xB4, uid_body, &pkt.body)?;
                    if valid {
                        user_id_sig_valid = true;
                        if nots.base_key_hex.is_some() || nots.image_sha256_hex.is_some() {
                            user_id_notations = nots;
                        }
                    }
                }
                LastTarget::Uat(uat_body) => {
                    let (valid, nots) =
                        verify_certification_sig(&pubkey_body, &pub_u, 0xD1, uat_body, &pkt.body)?;
                    if valid {
                        photo_sig_valid = true;
                        if nots.base_key_hex.is_some() || nots.image_sha256_hex.is_some() {
                            photo_notations = nots;
                        }
                    }
                }
                LastTarget::None => {}
            },
            _ => {}
        }
    }

    Ok(ParsedPublicCert {
        pubkey_body,
        created_at,
        fingerprint,
        key_id,
        public_key_compressed: pub_c,
        public_key_uncompressed: pub_u,
        user_id,
        user_id_sig_valid,
        user_id_notations,
        jpeg_photo,
        photo_sig_valid,
        photo_notations,
    })
}

/// Unlock an OpenPGP v4 ECDSA P-256 secret key (armored or binary).
pub fn unlock_secret_key(
    sec_input: &[u8],
    passphrase: Option<&[u8]>,
) -> Result<UnlockedSecretKey, VkpError> {
    let raw = decode_armor_or_binary(sec_input)?;
    let packets = parse_packets(&raw)?;
    let first = packets
        .first()
        .ok_or_else(|| VkpError::OpenPgpParse("no OpenPGP packets found".into()))?;
    if first.tag != TAG_SECRET_KEY {
        return Err(VkpError::OpenPgpParse(format!(
            "expected Secret-Key packet (tag 5), got tag {}",
            first.tag
        )));
    }

    let (_, pub_c, pub_u, pub_len) = parse_ecdsa_p256_pubkey_prefix(&first.body)?;
    let pubkey_body = &first.body[..pub_len];
    let fingerprint = v4_fingerprint(pubkey_body);
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&fingerprint[12..20]);

    let secret_tail = &first.body[pub_len..];
    let plain_mpi_buf = decrypt_secret_material(secret_tail, passphrase)?;
    let (scalar_mpi, _) = read_mpi(&plain_mpi_buf)?;
    let secret_scalar = Zeroizing::new(mpi_to_fixed::<32>(scalar_mpi)?);

    // Cross-check scalar matches public key point
    let (derived_c, _) = public_from_secret(&secret_scalar)?;
    if derived_c != pub_c {
        return Err(VkpError::BadPassphrase);
    }

    Ok(UnlockedSecretKey {
        fingerprint,
        key_id,
        public_key_compressed: pub_c,
        public_key_uncompressed: pub_u,
        secret_scalar,
    })
}

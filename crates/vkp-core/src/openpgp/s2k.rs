use aes::Aes256;
use alloc::vec::Vec;
use cfb_mode::cipher::{AsyncStreamCipher, KeyIvInit};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::VkpError;
use crate::openpgp::packet::{HASH_ALGO_SHA256, SYM_ALGO_AES256};

type Aes256CfbEnc = cfb_mode::Encryptor<Aes256>;
type Aes256CfbDec = cfb_mode::Decryptor<Aes256>;

/// S2K usage octet: unencrypted secret key material + 2-byte arithmetic checksum.
pub const S2K_USAGE_UNENCRYPTED: u8 = 0x00;

/// S2K usage octet: encrypted with S2K specifier + 20-byte SHA-1 integrity hash.
pub const S2K_USAGE_SHA1: u8 = 0xFE;

/// S2K Type 3: Iterated and Salted S2K (RFC 4880 §3.7.1.3).
pub const S2K_TYPE_ITERATED_SALTED: u8 = 3;

/// Default coded count byte (0xD0 = 4,194,304 bytes — fast in WASM while strong).
pub const DEFAULT_S2K_COUNT_BYTE: u8 = 0xD0;

/// Decode RFC 4880 §3.7.1.3 single-octet coded iteration count.
pub fn decode_s2k_count(c: u8) -> usize {
    const EXPBIAS: u32 = 6;
    (16usize + ((c & 0x0F) as usize)) << (((c >> 4) as u32) + EXPBIAS)
}

/// Derive a 32-byte AES-256 key using RFC 4880 Iterated & Salted S2K with SHA-256.
pub fn derive_s2k_key_sha256(
    passphrase: &[u8],
    salt: &[u8; 8],
    count_byte: u8,
) -> Zeroizing<[u8; 32]> {
    let target_bytes = decode_s2k_count(count_byte);
    let mut combined = Zeroizing::new(Vec::with_capacity(8 + passphrase.len()));
    combined.extend_from_slice(salt);
    combined.extend_from_slice(passphrase);

    let mut hasher = Sha256::new();
    let mut written = 0usize;
    if target_bytes <= combined.len() {
        hasher.update(&combined[..]);
    } else {
        while written < target_bytes {
            let remaining = target_bytes - written;
            if remaining >= combined.len() {
                hasher.update(&combined[..]);
                written += combined.len();
            } else {
                hasher.update(&combined[..remaining]);
                written += remaining;
            }
        }
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&hasher.finalize());
    key
}

/// Encrypt secret-key MPI bytes using S2K usage `0xFE` (AES-256-CFB + Iterated & Salted SHA-256 + SHA-1 check).
pub fn encrypt_secret_material(
    plaintext_mpi: &[u8],
    passphrase: &[u8],
    salt: &[u8; 8],
    iv: &[u8; 16],
    count_byte: u8,
) -> Vec<u8> {
    let key = derive_s2k_key_sha256(passphrase, salt, count_byte);

    // Plaintext = MPI || SHA-1(MPI)
    let sha1_hash: [u8; 20] = Sha1::digest(plaintext_mpi).into();
    let mut buf = Zeroizing::new(Vec::with_capacity(plaintext_mpi.len() + 20));
    buf.extend_from_slice(plaintext_mpi);
    buf.extend_from_slice(&sha1_hash);

    let encryptor = Aes256CfbEnc::new((&*key).into(), iv.into());
    encryptor.encrypt(&mut buf);

    let mut out = Vec::with_capacity(1 + 1 + 1 + 1 + 8 + 1 + 16 + buf.len());
    out.push(S2K_USAGE_SHA1);
    out.push(SYM_ALGO_AES256);
    out.push(S2K_TYPE_ITERATED_SALTED);
    out.push(HASH_ALGO_SHA256);
    out.extend_from_slice(salt);
    out.push(count_byte);
    out.extend_from_slice(iv);
    out.extend_from_slice(&buf);
    out
}

/// Encode unencrypted secret-key MPI bytes using S2K usage `0x00` + 2-octet checksum.
pub fn encode_unencrypted_secret_material(plaintext_mpi: &[u8]) -> Vec<u8> {
    let sum: u16 = plaintext_mpi
        .iter()
        .fold(0u16, |acc, &b| acc.wrapping_add(b as u16));
    let mut out = Vec::with_capacity(1 + plaintext_mpi.len() + 2);
    out.push(S2K_USAGE_UNENCRYPTED);
    out.extend_from_slice(plaintext_mpi);
    out.extend_from_slice(&sum.to_be_bytes());
    out
}

/// Decrypt or decode secret-key material from the tail of a Secret-Key packet (starting at S2K usage byte).
pub fn decrypt_secret_material(
    data: &[u8],
    passphrase: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, VkpError> {
    if data.is_empty() {
        return Err(VkpError::OpenPgpParse("empty secret key material".into()));
    }
    let usage = data[0];
    match usage {
        S2K_USAGE_UNENCRYPTED => {
            if data.len() < 3 {
                return Err(VkpError::OpenPgpParse(
                    "truncated unencrypted secret key".into(),
                ));
            }
            let mpi_bytes = &data[1..data.len() - 2];
            let expected_sum = u16::from_be_bytes([data[data.len() - 2], data[data.len() - 1]]);
            let actual_sum: u16 = mpi_bytes
                .iter()
                .fold(0u16, |acc, &b| acc.wrapping_add(b as u16));
            if actual_sum != expected_sum {
                return Err(VkpError::OpenPgpParse(
                    "unencrypted secret key checksum mismatch".into(),
                ));
            }
            Ok(Zeroizing::new(mpi_bytes.to_vec()))
        }
        S2K_USAGE_SHA1 => {
            // 1 (usage) + 1 (sym) + 1 (s2k_type) + 1 (hash) + 8 (salt) + 1 (count) + 16 (iv) + >=20 (sha1)
            if data.len() < 29 + 20 {
                return Err(VkpError::OpenPgpParse(
                    "truncated encrypted secret key".into(),
                ));
            }
            let sym_algo = data[1];
            let s2k_type = data[2];
            let hash_algo = data[3];
            if sym_algo != SYM_ALGO_AES256
                || s2k_type != S2K_TYPE_ITERATED_SALTED
                || hash_algo != HASH_ALGO_SHA256
            {
                return Err(VkpError::OpenPgpParse(
                    "unsupported S2K cipher/type/hash (expected AES-256 + Iterated/Salted + SHA-256)".into(),
                ));
            }
            let pass = passphrase.ok_or(VkpError::BadPassphrase)?;
            let mut salt = [0u8; 8];
            salt.copy_from_slice(&data[4..12]);
            let count_byte = data[12];
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&data[13..29]);

            let key = derive_s2k_key_sha256(pass, &salt, count_byte);
            let mut plain = Zeroizing::new(data[29..].to_vec());
            let decryptor = Aes256CfbDec::new((&*key).into(), (&iv).into());
            decryptor.decrypt(&mut plain);

            if plain.len() < 20 {
                return Err(VkpError::BadPassphrase);
            }
            let split = plain.len() - 20;
            let expected_sha1 = &plain[split..];
            let actual_sha1: [u8; 20] = Sha1::digest(&plain[..split]).into();
            if actual_sha1.as_slice() != expected_sha1 {
                return Err(VkpError::BadPassphrase);
            }
            plain.truncate(split);
            Ok(plain)
        }
        _ => Err(VkpError::OpenPgpParse("unsupported S2K usage byte".into())),
    }
}

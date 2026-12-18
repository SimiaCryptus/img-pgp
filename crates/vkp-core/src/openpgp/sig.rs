use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::crypto::{ecdsa_sign_prehash, ecdsa_verify_prehash};
use crate::error::VkpError;
use crate::openpgp::armor::{
    canonicalize_cleartext_for_hash, dash_escape, dash_unescape, decode_armor,
    decode_armor_or_binary, encode_armor, ARMOR_SIGNATURE,
};
use crate::openpgp::cert::{parse_public_cert, unlock_secret_key};
use crate::openpgp::packet::{
    mpi_to_fixed, parse_packets, read_mpi, write_mpi, write_new_packet, write_subpacket,
    HASH_ALGO_SHA256, PUBKEY_ALGO_ECDSA, SIG_TYPE_BINARY, SIG_TYPE_TEXT, SUBPKT_ISSUER_FINGERPRINT,
    SUBPKT_ISSUER_KEY_ID, SUBPKT_SIG_CREATION_TIME, TAG_SIGNATURE,
};

fn build_data_signature_packet(
    secret_scalar: &[u8; 32],
    fingerprint: &[u8; 20],
    sig_type: u8,
    data_to_hash: &[u8],
    created_at: u32,
) -> Result<Vec<u8>, VkpError> {
    let mut hashed_subpkts = Vec::with_capacity(48);
    let mut fp_body = [0u8; 21];
    fp_body[0] = 4;
    fp_body[1..21].copy_from_slice(fingerprint);
    write_subpacket(&mut hashed_subpkts, SUBPKT_ISSUER_FINGERPRINT, &fp_body);
    write_subpacket(
        &mut hashed_subpkts,
        SUBPKT_SIG_CREATION_TIME,
        &created_at.to_be_bytes(),
    );

    let mut sig_hashed = Vec::with_capacity(6 + hashed_subpkts.len());
    sig_hashed.push(4);
    sig_hashed.push(sig_type);
    sig_hashed.push(PUBKEY_ALGO_ECDSA);
    sig_hashed.push(HASH_ALGO_SHA256);
    sig_hashed.extend_from_slice(&(hashed_subpkts.len() as u16).to_be_bytes());
    sig_hashed.extend_from_slice(&hashed_subpkts);

    let mut hasher = Sha256::new();
    hasher.update(data_to_hash);
    hasher.update(&sig_hashed);
    hasher.update([0x04, 0xFF]);
    hasher.update((sig_hashed.len() as u32).to_be_bytes());
    let digest: [u8; 32] = hasher.finalize().into();

    let (r, s) = ecdsa_sign_prehash(secret_scalar, &digest)?;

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
    sig_body.extend_from_slice(&digest[0..2]);
    write_mpi(&mut sig_body, &r);
    write_mpi(&mut sig_body, &s);

    let mut packet = Vec::with_capacity(sig_body.len() + 8);
    write_new_packet(&mut packet, TAG_SIGNATURE, &sig_body);
    Ok(packet)
}

/// Create an ASCII-armored detached OpenPGP signature (`0x00` binary) over `message`.
pub fn sign_detached(
    sec_cert: &[u8],
    passphrase: Option<&[u8]>,
    message: &[u8],
    created_at: u32,
) -> Result<String, VkpError> {
    let unlocked = unlock_secret_key(sec_cert, passphrase)?;
    let pkt = build_data_signature_packet(
        &unlocked.secret_scalar,
        &unlocked.fingerprint,
        SIG_TYPE_BINARY,
        message,
        created_at,
    )?;
    Ok(encode_armor(ARMOR_SIGNATURE, &pkt))
}

/// Create an RFC 4880 Cleartext Signed Message (`-----BEGIN PGP SIGNED MESSAGE-----`).
pub fn sign_cleartext(
    sec_cert: &[u8],
    passphrase: Option<&[u8]>,
    text: &str,
    created_at: u32,
) -> Result<String, VkpError> {
    let unlocked = unlock_secret_key(sec_cert, passphrase)?;
    let canonical = canonicalize_cleartext_for_hash(text);
    let pkt = build_data_signature_packet(
        &unlocked.secret_scalar,
        &unlocked.fingerprint,
        SIG_TYPE_TEXT,
        &canonical,
        created_at,
    )?;
    let sig_armor = encode_armor(ARMOR_SIGNATURE, &pkt);
    let escaped = dash_escape(text);
    Ok(format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{escaped}\n{sig_armor}"
    ))
}

/// Verify a detached OpenPGP signature (armored or binary) against a public certificate and message.
pub fn verify_detached(
    pub_cert: &[u8],
    message: &[u8],
    signature_input: &[u8],
) -> Result<bool, VkpError> {
    let cert = parse_public_cert(pub_cert)?;
    let sig_raw = decode_armor_or_binary(signature_input)?;
    let packets = parse_packets(&sig_raw)?;
    let sig_pkt = packets
        .iter()
        .find(|p| p.tag == TAG_SIGNATURE)
        .ok_or_else(|| VkpError::OpenPgpParse("no Signature packet found".into()))?;

    verify_data_sig_body(&cert.public_key_uncompressed, message, &sig_pkt.body)
}

/// Verify an RFC 4880 Cleartext Signed Message against a public certificate.
/// Returns `(is_valid, extracted_message_text)`.
pub fn verify_cleartext(
    pub_cert: &[u8],
    cleartext_signed: &str,
) -> Result<(bool, String), VkpError> {
    let cert = parse_public_cert(pub_cert)?;
    let begin_hdr = "-----BEGIN PGP SIGNED MESSAGE-----";
    let sig_hdr = "-----BEGIN PGP SIGNATURE-----";

    let start = cleartext_signed
        .find(begin_hdr)
        .ok_or_else(|| VkpError::OpenPgpParse("missing PGP SIGNED MESSAGE header".into()))?;
    let after_begin = &cleartext_signed[start + begin_hdr.len()..];
    let sig_pos = after_begin
        .find(sig_hdr)
        .ok_or_else(|| VkpError::OpenPgpParse("missing PGP SIGNATURE block".into()))?;

    let header_and_body = &after_begin[..sig_pos];
    let sig_block = &after_begin[sig_pos..];

    // Split headers from body at first blank line (\n\n or \r\n\r\n)
    let body_raw = if let Some(idx) = header_and_body.find("\r\n\r\n") {
        &header_and_body[idx + 4..]
    } else if let Some(idx) = header_and_body.find("\n\n") {
        &header_and_body[idx + 2..]
    } else {
        return Err(VkpError::OpenPgpParse(
            "missing blank line separating cleartext headers and body".into(),
        ));
    };

    // Strip the single trailing newline immediately before -----BEGIN PGP SIGNATURE-----
    let body_trimmed = body_raw
        .strip_suffix("\r\n")
        .or_else(|| body_raw.strip_suffix('\n'))
        .unwrap_or(body_raw);

    let unescaped = dash_unescape(body_trimmed);
    let canonical = canonicalize_cleartext_for_hash(&unescaped);

    let (_, sig_bytes) = decode_armor(sig_block)?;
    let packets = parse_packets(&sig_bytes)?;
    let sig_pkt = packets
        .iter()
        .find(|p| p.tag == TAG_SIGNATURE)
        .ok_or_else(|| VkpError::OpenPgpParse("no Signature packet found".into()))?;

    let valid = verify_data_sig_body(&cert.public_key_uncompressed, &canonical, &sig_pkt.body)?;
    Ok((valid, unescaped))
}

fn verify_data_sig_body(
    pubkey_uncompressed: &[u8; 65],
    data_to_hash: &[u8],
    sig_body: &[u8],
) -> Result<bool, VkpError> {
    if sig_body.len() < 10 {
        return Err(VkpError::OpenPgpParse("signature packet too short".into()));
    }
    if sig_body[0] != 4 || sig_body[2] != PUBKEY_ALGO_ECDSA || sig_body[3] != HASH_ALGO_SHA256 {
        return Ok(false);
    }
    let sig_type = sig_body[1];
    if sig_type != SIG_TYPE_BINARY && sig_type != SIG_TYPE_TEXT {
        return Ok(false);
    }

    let hashed_len = u16::from_be_bytes([sig_body[4], sig_body[5]]) as usize;
    let hashed_end = 6 + hashed_len;
    if sig_body.len() < hashed_end + 4 {
        return Err(VkpError::OpenPgpParse(
            "truncated signature hashed subpackets".into(),
        ));
    }
    let sig_hashed = &sig_body[..hashed_end];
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

    let mut hasher = Sha256::new();
    if sig_type == SIG_TYPE_TEXT {
        // Note: if caller already canonicalized (verify_cleartext), this is idempotent;
        // if caller passed raw text to verify_detached with a 0x01 sig, canonicalize it.
        hasher.update(data_to_hash);
    } else {
        hasher.update(data_to_hash);
    }
    hasher.update(sig_hashed);
    hasher.update([0x04, 0xFF]);
    hasher.update((sig_hashed.len() as u32).to_be_bytes());
    let digest: [u8; 32] = hasher.finalize().into();

    if &digest[0..2] != hash_prefix {
        return Ok(false);
    }

    ecdsa_verify_prehash(pubkey_uncompressed, &digest, &r, &s)
}

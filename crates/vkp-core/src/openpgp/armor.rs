use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::error::VkpError;

/// Standard OpenPGP ASCII Armor block types.
pub const ARMOR_PUBLIC_KEY: &str = "PGP PUBLIC KEY BLOCK";
pub const ARMOR_PRIVATE_KEY: &str = "PGP PRIVATE KEY BLOCK";
pub const ARMOR_SIGNATURE: &str = "PGP SIGNATURE";

/// RFC 4880 Section 6.1 CRC-24 checksum.
pub fn crc24(data: &[u8]) -> u32 {
    const CRC24_INIT: u32 = 0x00B7_04CE;
    const CRC24_POLY: u32 = 0x0186_4CFB;

    let mut crc = CRC24_INIT;
    for &byte in data {
        crc ^= (byte as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= CRC24_POLY;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// Encode binary OpenPGP packets into RFC 4880 ASCII Armor.
pub fn encode_armor(block_type: &str, data: &[u8]) -> String {
    let b64 = STANDARD.encode(data);
    let crc = crc24(data);
    let crc_bytes = [
        ((crc >> 16) & 0xFF) as u8,
        ((crc >> 8) & 0xFF) as u8,
        (crc & 0xFF) as u8,
    ];
    let crc_b64 = STANDARD.encode(crc_bytes);

    let mut out = String::with_capacity(b64.len() + 128);
    out.push_str(&format!("-----BEGIN {block_type}-----\n\n"));
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push('=');
    out.push_str(&crc_b64);
    out.push('\n');
    out.push_str(&format!("-----END {block_type}-----\n"));
    out
}

/// Decode an RFC 4880 ASCII Armor block, returning `(block_type, raw_bytes)`.
pub fn decode_armor(input: &str) -> Result<(String, Vec<u8>), VkpError> {
    let mut lines = input.lines();
    let mut block_type: Option<String> = None;

    for line in lines.by_ref() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(kind) = rest.strip_suffix("-----") {
                block_type = Some(String::from(kind));
                break;
            }
        }
    }

    let kind = block_type
        .ok_or_else(|| VkpError::OpenPgpParse("missing ASCII armor BEGIN header".into()))?;
    let end_marker = format!("-----END {kind}-----");

    // Skip optional armor header lines until blank line
    let mut in_body = false;
    let mut b64_buf = String::new();
    let mut expected_crc: Option<u32> = None;
    let mut found_end = false;

    for line in lines {
        let trimmed = line.trim();
        if !in_body {
            if trimmed.is_empty() {
                in_body = true;
            }
            continue;
        }
        if trimmed == end_marker {
            found_end = true;
            break;
        }
        if let Some(crc_str) = trimmed.strip_prefix('=') {
            let crc_bytes = STANDARD
                .decode(crc_str)
                .map_err(|_| VkpError::OpenPgpParse("invalid armor CRC-24 base64".into()))?;
            if crc_bytes.len() != 3 {
                return Err(VkpError::OpenPgpParse("invalid armor CRC-24 length".into()));
            }
            expected_crc = Some(
                ((crc_bytes[0] as u32) << 16)
                    | ((crc_bytes[1] as u32) << 8)
                    | (crc_bytes[2] as u32),
            );
            continue;
        }
        b64_buf.push_str(trimmed);
    }

    if !found_end {
        return Err(VkpError::OpenPgpParse(
            "missing ASCII armor END footer".into(),
        ));
    }

    let decoded = STANDARD
        .decode(b64_buf.as_bytes())
        .map_err(|_| VkpError::OpenPgpParse("invalid ASCII armor base64 payload".into()))?;

    if let Some(exp) = expected_crc {
        let actual = crc24(&decoded);
        if actual != exp {
            return Err(VkpError::OpenPgpParse(format!(
                "ASCII armor CRC-24 mismatch: expected {exp:#08x}, got {actual:#08x}"
            )));
        }
    }

    Ok((kind, decoded))
}

/// Detect whether input is ASCII-armored or raw binary OpenPGP packets and return raw bytes.
pub fn decode_armor_or_binary(input: &[u8]) -> Result<Vec<u8>, VkpError> {
    if let Ok(text) = core::str::from_utf8(input) {
        if text.contains("-----BEGIN PGP ") {
            let (_, bytes) = decode_armor(text)?;
            return Ok(bytes);
        }
    }
    Ok(input.to_vec())
}

/// Dash-escape text lines per RFC 4880 Section 7.1 for cleartext signed messages.
pub fn dash_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    for (idx, line) in text.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let clean = line.strip_suffix('\r').unwrap_or(line);
        if clean.starts_with('-') {
            out.push_str("- ");
        }
        out.push_str(clean);
    }
    out
}

/// Undo dash-escaping from an RFC 4880 cleartext signed message body.
pub fn dash_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (idx, line) in text.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let clean = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = clean.strip_prefix("- ") {
            out.push_str(rest);
        } else {
            out.push_str(clean);
        }
    }
    out
}

/// Canonicalize text for OpenPGP Type 0x01 (Canonical Text) signature hashing:
/// strip trailing spaces/tabs per line and normalize line endings to `\r\n` (no trailing CRLF on last line for cleartext).
pub fn canonicalize_cleartext_for_hash(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 16);
    let lines: Vec<&str> = text.split('\n').collect();
    for (idx, line) in lines.iter().enumerate() {
        let without_cr = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = without_cr.trim_end_matches([' ', '\t']);
        out.extend_from_slice(trimmed.as_bytes());
        if idx + 1 < lines.len() {
            out.extend_from_slice(b"\r\n");
        }
    }
    out
}

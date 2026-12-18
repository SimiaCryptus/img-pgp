use alloc::format;
use alloc::vec::Vec;
use sha1::{Digest, Sha1};

use crate::error::VkpError;

/// OpenPGP Packet Tags (RFC 4880 / RFC 9580).
pub const TAG_SIGNATURE: u8 = 2;
pub const TAG_SECRET_KEY: u8 = 5;
pub const TAG_PUBLIC_KEY: u8 = 6;
pub const TAG_USER_ID: u8 = 13;
pub const TAG_USER_ATTRIBUTE: u8 = 17;

/// OpenPGP Public-Key Algorithm ID for ECDSA (RFC 6637 / RFC 9580).
pub const PUBKEY_ALGO_ECDSA: u8 = 19;

/// OpenPGP Hash Algorithm ID for SHA-256.
pub const HASH_ALGO_SHA256: u8 = 8;

/// OpenPGP Symmetric Algorithm ID for AES-256.
pub const SYM_ALGO_AES256: u8 = 9;

/// OpenPGP Wire-Encoded OID for NIST P-256 (1.2.840.10045.3.1.7).
pub const OID_NIST_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// OpenPGP Signature Types.
pub const SIG_TYPE_BINARY: u8 = 0x00;
pub const SIG_TYPE_TEXT: u8 = 0x01;
pub const SIG_TYPE_POSITIVE_CERT: u8 = 0x13;

/// OpenPGP Signature Subpacket Types.
pub const SUBPKT_SIG_CREATION_TIME: u8 = 2;
pub const SUBPKT_PREF_SYM_ALGOS: u8 = 11;
pub const SUBPKT_ISSUER_KEY_ID: u8 = 16;
pub const SUBPKT_NOTATION_DATA: u8 = 20;
pub const SUBPKT_PREF_HASH_ALGOS: u8 = 21;
pub const SUBPKT_PREF_COMP_ALGOS: u8 = 22;
pub const SUBPKT_PRIMARY_USER_ID: u8 = 25;
pub const SUBPKT_KEY_FLAGS: u8 = 27;
pub const SUBPKT_FEATURES: u8 = 30;
pub const SUBPKT_ISSUER_FINGERPRINT: u8 = 33;

/// A parsed OpenPGP packet (tag + body slice).
#[derive(Debug, Clone)]
pub struct RawPacket {
    pub tag: u8,
    pub body: Vec<u8>,
}

/// Encode an OpenPGP new-format packet header + body (RFC 4880 §4.2.2).
pub fn write_new_packet(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(0xC0 | (tag & 0x3F));
    write_new_length(out, body.len());
    out.extend_from_slice(body);
}

/// Encode an OpenPGP new-format body length (1, 2, or 5 octets).
pub fn write_new_length(out: &mut Vec<u8>, len: usize) {
    if len < 192 {
        out.push(len as u8);
    } else if len <= 8383 {
        let adj = len - 192;
        out.push(((adj >> 8) + 192) as u8);
        out.push((adj & 0xFF) as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

/// Parse a sequence of OpenPGP packets (supporting both old-format and new-format headers).
pub fn parse_packets(mut data: &[u8]) -> Result<Vec<RawPacket>, VkpError> {
    let mut packets = Vec::new();
    while !data.is_empty() {
        let header = data[0];
        if (header & 0x80) == 0 {
            return Err(VkpError::OpenPgpParse(
                "invalid packet header: MSB not set".into(),
            ));
        }
        let is_new = (header & 0x40) != 0;
        data = &data[1..];

        let (tag, body) = if is_new {
            let tag = header & 0x3F;
            let (len, rest) = read_new_length(data)?;
            if rest.len() < len {
                return Err(VkpError::OpenPgpParse(
                    "truncated new-format packet body".into(),
                ));
            }
            let body = rest[..len].to_vec();
            data = &rest[len..];
            (tag, body)
        } else {
            let tag = (header >> 2) & 0x0F;
            let len_type = header & 0x03;
            let (len, rest) = match len_type {
                0 => {
                    if data.is_empty() {
                        return Err(VkpError::OpenPgpParse("truncated 1-octet length".into()));
                    }
                    (data[0] as usize, &data[1..])
                }
                1 => {
                    if data.len() < 2 {
                        return Err(VkpError::OpenPgpParse("truncated 2-octet length".into()));
                    }
                    let l = u16::from_be_bytes([data[0], data[1]]) as usize;
                    (l, &data[2..])
                }
                2 => {
                    if data.len() < 4 {
                        return Err(VkpError::OpenPgpParse("truncated 4-octet length".into()));
                    }
                    let l = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
                    (l, &data[4..])
                }
                _ => (data.len(), data),
            };
            if rest.len() < len {
                return Err(VkpError::OpenPgpParse(
                    "truncated old-format packet body".into(),
                ));
            }
            let body = rest[..len].to_vec();
            data = &rest[len..];
            (tag, body)
        };

        packets.push(RawPacket { tag, body });
    }
    Ok(packets)
}

/// Read an OpenPGP new-format length (1, 2, or 5 octets; partial lengths rejected for simplicity).
pub fn read_new_length(data: &[u8]) -> Result<(usize, &[u8]), VkpError> {
    if data.is_empty() {
        return Err(VkpError::OpenPgpParse("empty length field".into()));
    }
    let first = data[0];
    if first < 192 {
        Ok((first as usize, &data[1..]))
    } else if first <= 223 {
        if data.len() < 2 {
            return Err(VkpError::OpenPgpParse(
                "truncated 2-octet new length".into(),
            ));
        }
        let len = (((first as usize) - 192) << 8) + (data[1] as usize) + 192;
        Ok((len, &data[2..]))
    } else if first == 255 {
        if data.len() < 5 {
            return Err(VkpError::OpenPgpParse(
                "truncated 5-octet new length".into(),
            ));
        }
        let len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
        Ok((len, &data[5..]))
    } else {
        Err(VkpError::OpenPgpParse(
            "partial-body-length packets are not supported".into(),
        ))
    }
}

/// Write an OpenPGP MPI (Multiprecision Integer): 2-byte big-endian bit count + minimal bytes.
pub fn write_mpi(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut start = 0;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let trimmed = &bytes[start..];
    if trimmed.is_empty() {
        out.extend_from_slice(&0u16.to_be_bytes());
        return;
    }
    let leading_zeros = trimmed[0].leading_zeros() as usize;
    let bit_len = (trimmed.len() * 8) - leading_zeros;
    out.extend_from_slice(&(bit_len as u16).to_be_bytes());
    out.extend_from_slice(trimmed);
}

/// Read an OpenPGP MPI from a slice, returning `(value_bytes, remaining_slice)`.
pub fn read_mpi(data: &[u8]) -> Result<(&[u8], &[u8]), VkpError> {
    if data.len() < 2 {
        return Err(VkpError::OpenPgpParse("truncated MPI length".into()));
    }
    let bit_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let byte_len = bit_len.div_ceil(8);
    if data.len() < 2 + byte_len {
        return Err(VkpError::OpenPgpParse("truncated MPI data".into()));
    }
    Ok((&data[2..2 + byte_len], &data[2 + byte_len..]))
}

/// Convert an MPI byte slice into a fixed-length big-endian array (left-padded with zeros).
pub fn mpi_to_fixed<const N: usize>(mpi: &[u8]) -> Result<[u8; N], VkpError> {
    if mpi.len() > N {
        return Err(VkpError::OpenPgpParse(format!(
            "MPI too large: {} bytes (max {N})",
            mpi.len()
        )));
    }
    let mut out = [0u8; N];
    out[N - mpi.len()..].copy_from_slice(mpi);
    Ok(out)
}

/// Write a Signature Subpacket (length + type + body).
pub fn write_subpacket(out: &mut Vec<u8>, subpacket_type: u8, body: &[u8]) {
    let total_len = 1 + body.len();
    write_new_length(out, total_len);
    out.push(subpacket_type);
    out.extend_from_slice(body);
}

/// Parsed signature subpacket.
#[derive(Debug, Clone)]
pub struct RawSubpacket<'a> {
    pub subpacket_type: u8,
    pub critical: bool,
    pub body: &'a [u8],
}

/// Parse a sequence of signature subpackets.
pub fn parse_subpackets(mut data: &[u8]) -> Result<Vec<RawSubpacket<'_>>, VkpError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (len, rest) = read_new_length(data)?;
        if len == 0 || rest.len() < len {
            return Err(VkpError::OpenPgpParse(
                "invalid signature subpacket length".into(),
            ));
        }
        let type_byte = rest[0];
        let critical = (type_byte & 0x80) != 0;
        let subpacket_type = type_byte & 0x7F;
        let body = &rest[1..len];
        out.push(RawSubpacket {
            subpacket_type,
            critical,
            body,
        });
        data = &rest[len..];
    }
    Ok(out)
}

/// Compute the 20-byte OpenPGP v4 fingerprint: `SHA-1(0x99 || u16_be(len) || pubkey_body)`.
pub fn v4_fingerprint(pubkey_body: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update([0x99]);
    hasher.update((pubkey_body.len() as u16).to_be_bytes());
    hasher.update(pubkey_body);
    hasher.finalize().into()
}

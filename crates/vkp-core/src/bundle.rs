use alloc::format;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::crypto::{SUITE_ID_BYTE, VKP_VERSION};
use crate::error::VkpError;
use crate::image::MAX_PNG_BYTES;

/// Magic header for canonical `.vkp` binary bundles.
pub const VKP_BUNDLE_MAGIC: &[u8; 4] = b"VKP\0";

/// Flag bit indicating an embedded binary OpenPGP public certificate is present.
pub const FLAG_HAS_OPENPGP_CERT: u16 = 0x0001;

/// Maximum embedded OpenPGP certificate size (4 MiB).
pub const MAX_CERT_BYTES: usize = 4 * 1024 * 1024;

/// Canonical self-contained `.vkp` public identity bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VkpBundle {
    pub version: u8,
    pub suite_id: u8,
    pub base_public_key: [u8; 33],
    pub public_key: [u8; 33],
    pub image_sha256: [u8; 32],
    pub png_bytes: Vec<u8>,
    pub openpgp_cert: Option<Vec<u8>>,
}

impl VkpBundle {
    /// Encode into the canonical `.vkp` binary wire format with trailing SHA-256 integrity digest.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VkpError> {
        if self.png_bytes.len() > MAX_PNG_BYTES {
            return Err(VkpError::ImageTooLarge(self.png_bytes.len()));
        }
        let cert_slice: &[u8] = self.openpgp_cert.as_deref().unwrap_or(&[]);
        if cert_slice.len() > MAX_CERT_BYTES {
            return Err(VkpError::InvalidBundle(
                "embedded OpenPGP cert exceeds 4 MiB".into(),
            ));
        }
        let flags: u16 = if self.openpgp_cert.is_some() {
            FLAG_HAS_OPENPGP_CERT
        } else {
            0
        };

        let mut out = Vec::with_capacity(
            4 + 1 + 1 + 2 + 33 + 33 + 32 + 4 + self.png_bytes.len() + 4 + cert_slice.len() + 32,
        );
        out.extend_from_slice(VKP_BUNDLE_MAGIC);
        out.push(self.version);
        out.push(self.suite_id);
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&self.base_public_key);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.image_sha256);
        out.extend_from_slice(&(self.png_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.png_bytes);
        out.extend_from_slice(&(cert_slice.len() as u32).to_be_bytes());
        out.extend_from_slice(cert_slice);

        let digest: [u8; 32] = Sha256::digest(&out).into();
        out.extend_from_slice(&digest);
        Ok(out)
    }

    /// Decode and verify structural/integrity framing of a `.vkp` binary bundle.
    pub fn from_bytes(data: &[u8]) -> Result<Self, VkpError> {
        // Minimum: 4 + 1 + 1 + 2 + 33 + 33 + 32 + 4 + 4 + 32 = 146 bytes
        if data.len() < 146 {
            return Err(VkpError::InvalidBundle("bundle too short".into()));
        }
        if &data[0..4] != VKP_BUNDLE_MAGIC {
            return Err(VkpError::InvalidBundle("invalid VKP magic header".into()));
        }

        // Verify trailing SHA-256 integrity digest
        let payload_end = data.len() - 32;
        let expected_digest = &data[payload_end..];
        let actual_digest: [u8; 32] = Sha256::digest(&data[..payload_end]).into();
        if actual_digest.as_slice() != expected_digest {
            return Err(VkpError::InvalidBundle(
                "bundle SHA-256 integrity check failed".into(),
            ));
        }

        let version = data[4];
        if version != VKP_VERSION {
            return Err(VkpError::UnsupportedVersion(version));
        }
        let suite_id = data[5];
        if suite_id != SUITE_ID_BYTE {
            return Err(VkpError::UnsupportedSuite(format!("0x{suite_id:02x}")));
        }
        let flags = u16::from_be_bytes([data[6], data[7]]);

        let mut base_public_key = [0u8; 33];
        base_public_key.copy_from_slice(&data[8..41]);
        let mut public_key = [0u8; 33];
        public_key.copy_from_slice(&data[41..74]);
        let mut image_sha256 = [0u8; 32];
        image_sha256.copy_from_slice(&data[74..106]);

        let png_len = u32::from_be_bytes([data[106], data[107], data[108], data[109]]) as usize;
        if png_len > MAX_PNG_BYTES || 110 + png_len + 4 > payload_end {
            return Err(VkpError::InvalidBundle(
                "invalid PNG length in bundle".into(),
            ));
        }
        let png_bytes = data[110..110 + png_len].to_vec();

        let cert_len_pos = 110 + png_len;
        let cert_len = u32::from_be_bytes([
            data[cert_len_pos],
            data[cert_len_pos + 1],
            data[cert_len_pos + 2],
            data[cert_len_pos + 3],
        ]) as usize;
        let cert_start = cert_len_pos + 4;
        if cert_len > MAX_CERT_BYTES || cert_start + cert_len != payload_end {
            return Err(VkpError::InvalidBundle(
                "invalid OpenPGP cert length or trailing garbage in bundle".into(),
            ));
        }
        let openpgp_cert = if (flags & FLAG_HAS_OPENPGP_CERT) != 0 && cert_len > 0 {
            Some(data[cert_start..cert_start + cert_len].to_vec())
        } else {
            None
        };

        Ok(Self {
            version,
            suite_id,
            base_public_key,
            public_key,
            image_sha256,
            png_bytes,
            openpgp_cert,
        })
    }
}

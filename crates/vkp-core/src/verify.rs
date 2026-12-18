use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "image-codecs")]
use crate::bundle::VkpBundle;
#[cfg(feature = "image-codecs")]
use crate::crypto::VKP_VERSION;
use crate::crypto::{verify_derivation, SUITE_ID_STR};
use crate::error::VkpError;
use crate::openpgp::cert::{parse_public_cert, VkpNotations};

/// Verification tier achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTier {
    /// Tier 1: Lossless 512x512 PNG was re-hashed and matched both the key derivation and OpenPGP certificate.
    Tier1FullPng,
    /// Tier 2: OpenPGP certificate self-signatures and `P = Q + tG` verified against signed `H_img` notation,
    /// but the lossless 512x512 PNG was not supplied.
    Tier2CertOnly,
    /// Verification failed one or more mandatory checks.
    Failed,
}

/// Individual verification check item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Structured report returned by `verify_certificate` and `verify_bundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub valid: bool,
    pub tier: VerificationTier,
    pub png_verified: bool,
    pub derivation_verified: bool,
    pub cert_signatures_verified: bool,
    pub fingerprint: Option<String>,
    pub key_id: Option<String>,
    pub user_id: Option<String>,
    pub created_at: Option<u32>,
    pub base_public_key_hex: Option<String>,
    pub public_key_hex: Option<String>,
    pub image_sha256_hex: Option<String>,
    pub has_embedded_jpeg: bool,
    pub checks: Vec<CheckResult>,
}

fn parse_hex_33(s: &str) -> Result<[u8; 33], VkpError> {
    let bytes =
        hex::decode(s).map_err(|_| VkpError::OpenPgpVerify("invalid base_key hex".into()))?;
    if bytes.len() != 33 {
        return Err(VkpError::OpenPgpVerify("base_key must be 33 bytes".into()));
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hex_32(s: &str) -> Result<[u8; 32], VkpError> {
    let bytes =
        hex::decode(s).map_err(|_| VkpError::OpenPgpVerify("invalid image_sha256 hex".into()))?;
    if bytes.len() != 32 {
        return Err(VkpError::OpenPgpVerify(
            "image_sha256 must be 32 bytes".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn pick_notations<'a>(uid_n: &'a VkpNotations, photo_n: &'a VkpNotations) -> &'a VkpNotations {
    if uid_n.base_key_hex.is_some() && uid_n.image_sha256_hex.is_some() {
        uid_n
    } else {
        photo_n
    }
}

/// Verify an OpenPGP VKP public certificate (armored or binary) against an optional pre-computed `H_img`
/// (works in `#![no_std]` + `alloc`).
pub fn verify_certificate_with_hash(
    cert_input: &[u8],
    optional_image_hash: Option<[u8; 32]>,
) -> Result<VerificationReport, VkpError> {
    let parsed = parse_public_cert(cert_input)?;
    let mut checks = Vec::new();

    // 1. OpenPGP certification signatures
    checks.push(CheckResult {
        name: "openpgp_uid_self_sig".into(),
        passed: parsed.user_id_sig_valid,
        detail: if parsed.user_id_sig_valid {
            "User ID v4 ECDSA P-256 self-certification valid".into()
        } else {
            "Missing or invalid User ID self-certification signature".into()
        },
    });
    checks.push(CheckResult {
        name: "openpgp_photo_self_sig".into(),
        passed: parsed.photo_sig_valid && parsed.jpeg_photo.is_some(),
        detail: if parsed.photo_sig_valid && parsed.jpeg_photo.is_some() {
            "Photographic User Attribute (Tag 17) self-certification valid".into()
        } else {
            "Missing or invalid Photographic User Attribute certification".into()
        },
    });
    let cert_signatures_verified =
        parsed.user_id_sig_valid && parsed.photo_sig_valid && parsed.jpeg_photo.is_some();

    // 2. VKP Notation metadata
    let nots = pick_notations(&parsed.user_id_notations, &parsed.photo_notations);
    let version_ok = nots.version.as_deref() == Some("1");
    let suite_ok = nots.suite.as_deref() == Some(SUITE_ID_STR);
    checks.push(CheckResult {
        name: "vkp_notations".into(),
        passed: version_ok
            && suite_ok
            && nots.base_key_hex.is_some()
            && nots.image_sha256_hex.is_some(),
        detail: format!(
            "version={}, suite={}",
            nots.version.as_deref().unwrap_or("missing"),
            nots.suite.as_deref().unwrap_or("missing")
        ),
    });

    // 3. Key-committed derivation P == Q + HashToScalar(Q || H_img) * G
    let mut derivation_verified = false;
    let mut notation_h_img: Option<[u8; 32]> = None;
    if let (Some(q_hex), Some(h_hex)) = (&nots.base_key_hex, &nots.image_sha256_hex) {
        if let (Ok(q_bytes), Ok(h_bytes)) = (parse_hex_33(q_hex), parse_hex_32(h_hex)) {
            notation_h_img = Some(h_bytes);
            derivation_verified =
                verify_derivation(&q_bytes, &parsed.public_key_compressed, &h_bytes)
                    .unwrap_or(false);
        }
    }
    checks.push(CheckResult {
        name: "vkp_derivation_equation".into(),
        passed: derivation_verified,
        detail: if derivation_verified {
            "P == Q + HashToScalar(enc(Q) || H_img) * G verified".into()
        } else {
            "Derivation equation P == Q + t*G failed".into()
        },
    });

    // 4. Optional Tier 1 image hash check
    let mut png_verified = false;
    if let Some(actual_h) = optional_image_hash {
        let matches = notation_h_img == Some(actual_h);
        png_verified = matches;
        checks.push(CheckResult {
            name: "canonical_png_hash".into(),
            passed: matches,
            detail: if matches {
                format!(
                    "512x512 PNG canonical RGBA SHA-256 matches ({})",
                    hex::encode(actual_h)
                )
            } else {
                format!(
                    "PNG hash mismatch: computed {}, certificate claims {}",
                    hex::encode(actual_h),
                    nots.image_sha256_hex.as_deref().unwrap_or("none")
                )
            },
        });
    }

    let base_ok = cert_signatures_verified && version_ok && suite_ok && derivation_verified;
    let (valid, tier) = if optional_image_hash.is_some() {
        if base_ok && png_verified {
            (true, VerificationTier::Tier1FullPng)
        } else {
            (false, VerificationTier::Failed)
        }
    } else if base_ok {
        (true, VerificationTier::Tier2CertOnly)
    } else {
        (false, VerificationTier::Failed)
    };

    Ok(VerificationReport {
        valid,
        tier,
        png_verified,
        derivation_verified,
        cert_signatures_verified,
        fingerprint: Some(hex::encode(parsed.fingerprint)),
        key_id: Some(hex::encode(parsed.key_id)),
        user_id: parsed.user_id,
        created_at: Some(parsed.created_at),
        base_public_key_hex: nots.base_key_hex.clone(),
        public_key_hex: Some(hex::encode(parsed.public_key_compressed)),
        image_sha256_hex: nots.image_sha256_hex.clone(),
        has_embedded_jpeg: parsed.jpeg_photo.is_some(),
        checks,
    })
}

/// Verify an OpenPGP VKP public certificate (armored or binary), optionally with the canonical 512x512 PNG.
#[cfg(feature = "image-codecs")]
pub fn verify_certificate(
    cert_input: &[u8],
    optional_png: Option<&[u8]>,
) -> Result<VerificationReport, VkpError> {
    if let Some(png_bytes) = optional_png {
        match crate::image::hash_png(png_bytes) {
            Ok(h) => verify_certificate_with_hash(cert_input, Some(h)),
            Err(e) => {
                let mut report = verify_certificate_with_hash(cert_input, None)?;
                report.valid = false;
                report.tier = VerificationTier::Failed;
                report.png_verified = false;
                report.checks.push(CheckResult {
                    name: "canonical_png_hash".into(),
                    passed: false,
                    detail: format!("PNG canonicalization failed: {e}"),
                });
                Ok(report)
            }
        }
    } else {
        verify_certificate_with_hash(cert_input, None)
    }
}

/// Verify a self-contained `.vkp` binary bundle (always Tier 1).
#[cfg(feature = "image-codecs")]
pub fn verify_bundle(bundle_bytes: &[u8]) -> Result<VerificationReport, VkpError> {
    let bundle = VkpBundle::from_bytes(bundle_bytes)?;
    let mut checks = Vec::new();

    checks.push(CheckResult {
        name: "bundle_integrity".into(),
        passed: true,
        detail: format!("VKP v{VKP_VERSION} bundle framing and SHA-256 checksum valid"),
    });

    // 1. Canonical 512x512 PNG hash
    let actual_h = crate::image::hash_png(&bundle.png_bytes)?;
    let png_matches = actual_h == bundle.image_sha256;
    checks.push(CheckResult {
        name: "canonical_png_hash".into(),
        passed: png_matches,
        detail: if png_matches {
            format!(
                "512x512 PNG canonical RGBA SHA-256 matches ({})",
                hex::encode(actual_h)
            )
        } else {
            "Bundle PNG hash does not match header image_sha256".into()
        },
    });

    // 2. Derivation equation P == Q + t*G
    let deriv_ok = verify_derivation(
        &bundle.base_public_key,
        &bundle.public_key,
        &bundle.image_sha256,
    )
    .unwrap_or(false);
    checks.push(CheckResult {
        name: "vkp_derivation_equation".into(),
        passed: deriv_ok,
        detail: if deriv_ok {
            "P == Q + HashToScalar(enc(Q) || H_img) * G verified".into()
        } else {
            "Derivation equation P == Q + t*G failed".into()
        },
    });

    // 3. Embedded OpenPGP certificate (if present)
    let mut fingerprint = None;
    let mut key_id = None;
    let mut user_id = None;
    let mut created_at = None;
    let mut has_embedded_jpeg = false;
    let mut cert_ok = true;

    if let Some(cert_bytes) = &bundle.openpgp_cert {
        let cert_report = verify_certificate(cert_bytes, Some(&bundle.png_bytes))?;
        let pub_matches =
            cert_report.public_key_hex.as_deref() == Some(&hex::encode(bundle.public_key));
        let q_matches = cert_report.base_public_key_hex.as_deref()
            == Some(&hex::encode(bundle.base_public_key));
        cert_ok = cert_report.valid && pub_matches && q_matches;
        checks.push(CheckResult {
            name: "embedded_openpgp_cert".into(),
            passed: cert_ok,
            detail: if cert_ok {
                "Embedded OpenPGP certificate matches bundle keys and passes Tier 1 verification"
                    .into()
            } else {
                "Embedded OpenPGP certificate verification or key match failed".into()
            },
        });
        fingerprint = cert_report.fingerprint;
        key_id = cert_report.key_id;
        user_id = cert_report.user_id;
        created_at = cert_report.created_at;
        has_embedded_jpeg = cert_report.has_embedded_jpeg;
    }

    let valid = png_matches && deriv_ok && cert_ok;
    Ok(VerificationReport {
        valid,
        tier: if valid {
            VerificationTier::Tier1FullPng
        } else {
            VerificationTier::Failed
        },
        png_verified: png_matches,
        derivation_verified: deriv_ok,
        cert_signatures_verified: cert_ok && bundle.openpgp_cert.is_some(),
        fingerprint,
        key_id,
        user_id,
        created_at,
        base_public_key_hex: Some(hex::encode(bundle.base_public_key)),
        public_key_hex: Some(hex::encode(bundle.public_key)),
        image_sha256_hex: Some(hex::encode(bundle.image_sha256)),
        has_embedded_jpeg,
        checks,
    })
}

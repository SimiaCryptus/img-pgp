#[cfg(feature = "image-codecs")]
use alloc::format;
#[cfg(feature = "image-codecs")]
use alloc::string::ToString;
#[cfg(feature = "image-codecs")]
use alloc::vec;
use alloc::vec::Vec;

#[cfg(feature = "image-codecs")]
use crate::crypto::hash_canonical_rgba;
use crate::error::VkpError;

/// Required canonical width in pixels.
pub const CANONICAL_WIDTH: u32 = 512;
/// Required canonical height in pixels.
pub const CANONICAL_HEIGHT: u32 = 512;
/// Required canonical RGBA byte length (512 * 512 * 4).
pub const CANONICAL_RGBA_LEN: usize = (CANONICAL_WIDTH as usize) * (CANONICAL_HEIGHT as usize) * 4;
/// Maximum accepted PNG byte size (16 MiB) to defend against decompression bombs.
pub const MAX_PNG_BYTES: usize = 16 * 1024 * 1024;
/// Default deterministic JPEG quality for OpenPGP User Attribute photos.
pub const DEFAULT_JPEG_QUALITY: u8 = 85;

/// Decode a PNG into its canonical 512x512 8-bit straight RGBA pixel buffer.
///
/// Rejects non-PNG inputs, images larger than 16 MiB, and any dimensions other than 512x512.
/// Ignores all ancillary metadata, gamma, and color-profile chunks for cross-platform determinism.
#[cfg(feature = "image-codecs")]
pub fn decode_canonical_png(png_bytes: &[u8]) -> Result<Vec<u8>, VkpError> {
    if png_bytes.len() > MAX_PNG_BYTES {
        return Err(VkpError::ImageTooLarge(png_bytes.len()));
    }
    if png_bytes.len() < 8 || &png_bytes[0..8] != b"\x89PNG\r\n\x1a\n" {
        return Err(VkpError::InvalidPng("missing PNG signature".into()));
    }

    let mut decoder = png::Decoder::new(png_bytes);
    // EXPAND expands palette (PLTE), tRNS transparency, and sub-8-bit depths (<8) to 8-bit.
    // STRIP_16 reduces 16-bit channels to 8-bit via MSB (val >> 8).
    // Crucially, we do NOT enable any gamma/ICC color transforms.
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);

    let mut reader = decoder
        .read_info()
        .map_err(|e| VkpError::InvalidPng(e.to_string()))?;

    let info = reader.info();
    if info.width != CANONICAL_WIDTH || info.height != CANONICAL_HEIGHT {
        return Err(VkpError::InvalidDimensions {
            width: info.width,
            height: info.height,
        });
    }

    let mut raw = vec![0u8; reader.output_buffer_size()];
    let frame_info = reader
        .next_frame(&mut raw)
        .map_err(|e| VkpError::InvalidPng(e.to_string()))?;

    if frame_info.width != CANONICAL_WIDTH || frame_info.height != CANONICAL_HEIGHT {
        return Err(VkpError::InvalidDimensions {
            width: frame_info.width,
            height: frame_info.height,
        });
    }

    let bytes = &raw[..frame_info.buffer_size()];
    let pixel_count = (CANONICAL_WIDTH as usize) * (CANONICAL_HEIGHT as usize);

    let rgba = match frame_info.color_type {
        png::ColorType::Rgba => {
            if bytes.len() != CANONICAL_RGBA_LEN {
                return Err(VkpError::InvalidPng(format!(
                    "unexpected RGBA frame size: {}",
                    bytes.len()
                )));
            }
            bytes.to_vec()
        }
        png::ColorType::Rgb => {
            if bytes.len() != pixel_count * 3 {
                return Err(VkpError::InvalidPng(format!(
                    "unexpected RGB frame size: {}",
                    bytes.len()
                )));
            }
            let mut out = Vec::with_capacity(CANONICAL_RGBA_LEN);
            for chunk in bytes.chunks_exact(3) {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        png::ColorType::Grayscale => {
            if bytes.len() != pixel_count {
                return Err(VkpError::InvalidPng(format!(
                    "unexpected Grayscale frame size: {}",
                    bytes.len()
                )));
            }
            let mut out = Vec::with_capacity(CANONICAL_RGBA_LEN);
            for &g in bytes {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            if bytes.len() != pixel_count * 2 {
                return Err(VkpError::InvalidPng(format!(
                    "unexpected GrayscaleAlpha frame size: {}",
                    bytes.len()
                )));
            }
            let mut out = Vec::with_capacity(CANONICAL_RGBA_LEN);
            for chunk in bytes.chunks_exact(2) {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        png::ColorType::Indexed => {
            return Err(VkpError::InvalidPng(
                "indexed color type remained after EXPAND".into(),
            ));
        }
    };

    Ok(rgba)
}

/// Decode a canonical 512x512 PNG and return its `(rgba, H_img)` pair.
#[cfg(feature = "image-codecs")]
pub fn canonicalize_and_hash_png(png_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32]), VkpError> {
    let rgba = decode_canonical_png(png_bytes)?;
    let hash = hash_canonical_rgba(&rgba)?;
    Ok((rgba, hash))
}

/// Compute `H_img` directly from a 512x512 PNG byte slice.
#[cfg(feature = "image-codecs")]
pub fn hash_png(png_bytes: &[u8]) -> Result<[u8; 32], VkpError> {
    let (_, hash) = canonicalize_and_hash_png(png_bytes)?;
    Ok(hash)
}

/// Deterministically flatten 512x512 straight RGBA onto opaque white (`#FFFFFF`) into 512x512 RGB.
pub fn flatten_rgba_to_rgb_white(rgba: &[u8]) -> Result<Vec<u8>, VkpError> {
    if rgba.len() != CANONICAL_RGBA_LEN {
        return Err(VkpError::InvalidRgbaLength(rgba.len()));
    }
    let mut rgb = Vec::with_capacity((CANONICAL_WIDTH as usize) * (CANONICAL_HEIGHT as usize) * 3);
    for px in rgba.chunks_exact(4) {
        let a = px[3] as u32;
        let inv_a = 255 - a;
        let r = ((px[0] as u32) * a + 255 * inv_a + 127) / 255;
        let g = ((px[1] as u32) * a + 255 * inv_a + 127) / 255;
        let b = ((px[2] as u32) * a + 255 * inv_a + 127) / 255;
        rgb.push(r as u8);
        rgb.push(g as u8);
        rgb.push(b as u8);
    }
    Ok(rgb)
}

/// Encode a canonical 512x512 RGBA buffer into a deterministic baseline JFIF JPEG (4:2:0, no metadata).
#[cfg(feature = "image-codecs")]
pub fn encode_deterministic_jpeg(rgba: &[u8], quality: u8) -> Result<Vec<u8>, VkpError> {
    let rgb = flatten_rgba_to_rgb_white(rgba)?;
    let mut out = Vec::new();
    let mut encoder = jpeg_encoder::Encoder::new(&mut out, quality);
    encoder.set_sampling_factor(jpeg_encoder::SamplingFactor::F_2_2);
    encoder
        .encode(
            &rgb,
            CANONICAL_WIDTH as u16,
            CANONICAL_HEIGHT as u16,
            jpeg_encoder::ColorType::Rgb,
        )
        .map_err(|e| VkpError::CryptoError(format!("JPEG encode failed: {e}")))?;
    Ok(out)
}

/// Encode a canonical 512x512 RGBA buffer into a clean, metadata-free 8-bit RGBA PNG.
#[cfg(feature = "image-codecs")]
pub fn encode_canonical_png(rgba: &[u8]) -> Result<Vec<u8>, VkpError> {
    if rgba.len() != CANONICAL_RGBA_LEN {
        return Err(VkpError::InvalidRgbaLength(rgba.len()));
    }
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, CANONICAL_WIDTH, CANONICAL_HEIGHT);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Default);
        let mut writer = encoder
            .write_header()
            .map_err(|e| VkpError::InvalidPng(e.to_string()))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| VkpError::InvalidPng(e.to_string()))?;
    }
    Ok(out)
}

/// Generate a deterministic synthetic 512x512 RGBA test pattern (useful for unit tests & vectors).
pub fn synthetic_test_rgba(tag: u8) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(CANONICAL_RGBA_LEN);
    for y in 0..CANONICAL_HEIGHT {
        for x in 0..CANONICAL_WIDTH {
            let r = ((x ^ y) as u8).wrapping_add(tag);
            let g = ((x.wrapping_mul(3) + y) as u8).wrapping_add(tag.wrapping_mul(7));
            let b = ((y.wrapping_mul(5) ^ (x >> 1)) as u8).wrapping_add(tag.wrapping_mul(13));
            let a = if (x + y) % 17 == 0 { 200 } else { 255 };
            rgba.extend_from_slice(&[r, g, b, a]);
        }
    }
    rgba
}

#[cfg(all(test, feature = "image-codecs"))]
mod tests {
    use super::*;

    #[test]
    fn canonical_png_roundtrip_and_metadata_invariance() {
        let rgba = synthetic_test_rgba(1);
        let png1 = encode_canonical_png(&rgba).unwrap();
        let (decoded, hash1) = canonicalize_and_hash_png(&png1).unwrap();
        assert_eq!(decoded, rgba);

        // Re-encode with different compression level and extra tEXt chunk
        let mut png2 = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png2, CANONICAL_WIDTH, CANONICAL_HEIGHT);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_compression(png::Compression::Fast);
            enc.add_text_chunk(
                "Comment".into(),
                "ancillary metadata must be ignored".into(),
            )
            .unwrap();
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&rgba).unwrap();
        }
        assert_ne!(png1, png2);
        let hash2 = hash_png(&png2).unwrap();
        assert_eq!(hash1, hash2);

        // Flip 1 LSB of pixel (0,0) red channel
        let mut flipped = rgba.clone();
        flipped[0] ^= 1;
        let png3 = encode_canonical_png(&flipped).unwrap();
        let hash3 = hash_png(&png3).unwrap();
        assert_ne!(hash1, hash3);

        // Deterministic JPEG encoding
        let jpg1 = encode_deterministic_jpeg(&rgba, DEFAULT_JPEG_QUALITY).unwrap();
        let jpg2 = encode_deterministic_jpeg(&rgba, DEFAULT_JPEG_QUALITY).unwrap();
        assert_eq!(jpg1, jpg2);
        assert_eq!(&jpg1[0..2], &[0xFF, 0xD8]); // JPEG SOI
    }

    #[test]
    fn rejects_non_512_png() {
        let mut bad_png = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut bad_png, 256, 256);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&vec![0u8; 256 * 256 * 4]).unwrap();
        }
        let err = decode_canonical_png(&bad_png).unwrap_err();
        assert_eq!(
            err,
            VkpError::InvalidDimensions {
                width: 256,
                height: 256
            }
        );
    }
}

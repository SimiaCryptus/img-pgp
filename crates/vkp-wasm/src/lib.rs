use std::alloc::{alloc, dealloc, Layout};
use std::cell::RefCell;
use std::slice;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Serialize;
use vkp_core::*;
use zeroize::Zeroize;

thread_local! {
    static RESULT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static ERROR_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn set_result(bytes: Vec<u8>) -> i32 {
    ERROR_BUF.with(|e| e.borrow_mut().clear());
    RESULT_BUF.with(|r| *r.borrow_mut() = bytes);
    0
}

fn set_error(msg: impl AsRef<str>) -> i32 {
    RESULT_BUF.with(|r| {
        r.borrow_mut().zeroize();
        r.borrow_mut().clear();
    });
    ERROR_BUF.with(|e| *e.borrow_mut() = msg.as_ref().as_bytes().to_vec());
    1
}

#[no_mangle]
pub extern "C" fn vkp_wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let layout = match Layout::from_size_align(len, 1) {
        Ok(l) => l,
        Err(_) => return std::ptr::null_mut(),
    };
    unsafe { alloc(layout) }
}

#[no_mangle]
pub unsafe extern "C" fn vkp_wasm_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // Zeroize freed input buffers defensively
    slice::from_raw_parts_mut(ptr, len).zeroize();
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        dealloc(ptr, layout);
    }
}

#[no_mangle]
pub extern "C" fn vkp_wasm_result_ptr() -> *const u8 {
    RESULT_BUF.with(|r| r.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn vkp_wasm_result_len() -> usize {
    RESULT_BUF.with(|r| r.borrow().len())
}

#[no_mangle]
pub extern "C" fn vkp_wasm_error_ptr() -> *const u8 {
    ERROR_BUF.with(|e| e.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn vkp_wasm_error_len() -> usize {
    ERROR_BUF.with(|e| e.borrow().len())
}

#[no_mangle]
pub extern "C" fn vkp_wasm_clear_result() {
    RESULT_BUF.with(|r| {
        r.borrow_mut().zeroize();
        r.borrow_mut().clear();
    });
}

/// Hash a canonical 512x512 PNG and return JSON `{ "image_sha256": "<hex>" }`.
#[no_mangle]
pub unsafe extern "C" fn vkp_wasm_hash_png(png_ptr: *const u8, png_len: usize) -> i32 {
    if png_ptr.is_null() || png_len == 0 {
        return set_error("empty PNG input");
    }
    let png = slice::from_raw_parts(png_ptr, png_len);
    match hash_png(png) {
        Ok(h) => {
            let json = serde_json::json!({
                "image_sha256": hex::encode(h),
                "width": CANONICAL_WIDTH,
                "height": CANONICAL_HEIGHT,
            });
            set_result(json.to_string().into_bytes())
        }
        Err(e) => set_error(e.to_string()),
    }
}

/// Encode a 512x512 RGBA pixel buffer (1,048,576 bytes) into a clean metadata-free canonical PNG.
/// Result buffer contains raw PNG bytes.
#[no_mangle]
pub unsafe extern "C" fn vkp_wasm_canonicalize_rgba(rgba_ptr: *const u8, rgba_len: usize) -> i32 {
    if rgba_ptr.is_null() || rgba_len != CANONICAL_RGBA_LEN {
        return set_error("RGBA buffer must be exactly 1,048,576 bytes (512x512x4)");
    }
    let rgba = slice::from_raw_parts(rgba_ptr, rgba_len);
    match encode_canonical_png(rgba) {
        Ok(png) => set_result(png),
        Err(e) => set_error(e.to_string()),
    }
}

/// Generate a synthetic 512x512 canonical test PNG for demos/tests. Result buffer contains raw PNG bytes.
#[no_mangle]
pub extern "C" fn vkp_wasm_synthetic_png(tag: u8) -> i32 {
    let rgba = synthetic_test_rgba(tag);
    match encode_canonical_png(&rgba) {
        Ok(png) => set_result(png),
        Err(e) => set_error(e.to_string()),
    }
}

#[derive(Serialize)]
struct WasmKeygenOutput {
    fingerprint: String,
    key_id: String,
    user_id: String,
    created_at: u32,
    suite: String,
    image_sha256: String,
    base_public_key: String,
    tweak_scalar: String,
    public_key: String,
    public_cert_armored: String,
    secret_cert_armored: String,
    bundle_base64: String,
    jpeg_base64: String,
}

/// Generate a VKP v1.0 identity. Host supplies `seed32`, `salt8`, `iv16` from `crypto.getRandomValues`.
#[no_mangle]
pub unsafe extern "C" fn vkp_wasm_keygen(
    png_ptr: *const u8,
    png_len: usize,
    uid_ptr: *const u8,
    uid_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    seed_ptr: *const u8,
    salt_ptr: *const u8,
    iv_ptr: *const u8,
    timestamp: u32,
) -> i32 {
    if png_ptr.is_null() || png_len == 0 || uid_ptr.is_null() || uid_len == 0 || seed_ptr.is_null()
    {
        return set_error("missing required keygen arguments");
    }
    let png = slice::from_raw_parts(png_ptr, png_len);
    let uid = match std::str::from_utf8(slice::from_raw_parts(uid_ptr, uid_len)) {
        Ok(s) => s,
        Err(_) => return set_error("user_id must be valid UTF-8"),
    };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(seed_ptr, 32));

    let mut params = KeygenParams::new(uid, VkpSeed(seed), timestamp);
    if !pass_ptr.is_null() && pass_len > 0 {
        params.passphrase = Some(slice::from_raw_parts(pass_ptr, pass_len));
        if !salt_ptr.is_null() {
            params
                .s2k_salt
                .copy_from_slice(slice::from_raw_parts(salt_ptr, 8));
        }
        if !iv_ptr.is_null() {
            params
                .s2k_iv
                .copy_from_slice(slice::from_raw_parts(iv_ptr, 16));
        }
    }

    let id = match generate_identity_from_png(png, params) {
        Ok(id) => id,
        Err(e) => return set_error(e.to_string()),
    };

    let bundle = VkpBundle {
        version: VKP_VERSION,
        suite_id: SUITE_ID_BYTE,
        base_public_key: id.base_public_key,
        public_key: id.public_key,
        image_sha256: id.image_hash,
        png_bytes: png.to_vec(),
        openpgp_cert: Some(id.public_cert_binary),
    };
    let bundle_bytes = match bundle.to_bytes() {
        Ok(b) => b,
        Err(e) => return set_error(e.to_string()),
    };

    let out = WasmKeygenOutput {
        fingerprint: hex::encode(id.fingerprint),
        key_id: hex::encode(id.key_id),
        user_id: id.user_id,
        created_at: id.created_at,
        suite: SUITE_ID_STR.into(),
        image_sha256: hex::encode(id.image_hash),
        base_public_key: hex::encode(id.base_public_key),
        tweak_scalar: hex::encode(id.tweak_scalar),
        public_key: hex::encode(id.public_key),
        public_cert_armored: id.public_cert_armored,
        secret_cert_armored: id.secret_cert_armored.to_string(),
        bundle_base64: STANDARD.encode(&bundle_bytes),
        jpeg_base64: STANDARD.encode(&id.jpeg_photo),
    };

    match serde_json::to_vec(&out) {
        Ok(bytes) => set_result(bytes),
        Err(e) => set_error(e.to_string()),
    }
}

#[derive(Serialize)]
struct WasmVerifyOutput {
    report: VerificationReport,
    jpeg_base64: Option<String>,
    png_base64: Option<String>,
}

/// Verify an OpenPGP certificate (with optional 512x512 PNG for Tier 1).
#[no_mangle]
pub unsafe extern "C" fn vkp_wasm_verify_cert(
    cert_ptr: *const u8,
    cert_len: usize,
    png_ptr: *const u8,
    png_len: usize,
) -> i32 {
    if cert_ptr.is_null() || cert_len == 0 {
        return set_error("empty certificate input");
    }
    let cert = slice::from_raw_parts(cert_ptr, cert_len);
    let png_opt = if !png_ptr.is_null() && png_len > 0 {
        Some(slice::from_raw_parts(png_ptr, png_len))
    } else {
        None
    };

    let report = match verify_certificate(cert, png_opt) {
        Ok(r) => r,
        Err(e) => return set_error(e.to_string()),
    };
    let jpeg_base64 = parse_public_cert(cert)
        .ok()
        .and_then(|p| p.jpeg_photo)
        .map(|j| STANDARD.encode(j));

    let out = WasmVerifyOutput {
        report,
        jpeg_base64,
        png_base64: png_opt.map(|p| STANDARD.encode(p)),
    };
    match serde_json::to_vec(&out) {
        Ok(bytes) => set_result(bytes),
        Err(e) => set_error(e.to_string()),
    }
}

/// Verify a self-contained `.vkp` binary bundle (Tier 1).
#[no_mangle]
pub unsafe extern "C" fn vkp_wasm_verify_bundle(bundle_ptr: *const u8, bundle_len: usize) -> i32 {
    if bundle_ptr.is_null() || bundle_len == 0 {
        return set_error("empty bundle input");
    }
    let bytes = slice::from_raw_parts(bundle_ptr, bundle_len);
    let report = match verify_bundle(bytes) {
        Ok(r) => r,
        Err(e) => return set_error(e.to_string()),
    };
    let parsed_bundle = VkpBundle::from_bytes(bytes).ok();
    let png_base64 = parsed_bundle
        .as_ref()
        .map(|b| STANDARD.encode(&b.png_bytes));
    let jpeg_base64 = parsed_bundle
        .as_ref()
        .and_then(|b| b.openpgp_cert.as_deref())
        .and_then(|c| parse_public_cert(c).ok())
        .and_then(|p| p.jpeg_photo)
        .map(|j| STANDARD.encode(j));

    let out = WasmVerifyOutput {
        report,
        jpeg_base64,
        png_base64,
    };
    match serde_json::to_vec(&out) {
        Ok(bytes) => set_result(bytes),
        Err(e) => set_error(e.to_string()),
    }
}

/// Sign a message (cleartext if `cleartext_flag != 0`, otherwise detached).
#[no_mangle]
pub unsafe extern "C" fn vkp_wasm_sign(
    sec_ptr: *const u8,
    sec_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    timestamp: u32,
    cleartext_flag: u32,
) -> i32 {
    if sec_ptr.is_null() || sec_len == 0 {
        return set_error("empty secret key");
    }
    let sec = slice::from_raw_parts(sec_ptr, sec_len);
    let pass = if !pass_ptr.is_null() && pass_len > 0 {
        Some(slice::from_raw_parts(pass_ptr, pass_len))
    } else {
        None
    };
    let msg = if !msg_ptr.is_null() && msg_len > 0 {
        slice::from_raw_parts(msg_ptr, msg_len)
    } else {
        &[]
    };

    let res = if cleartext_flag != 0 {
        match std::str::from_utf8(msg) {
            Ok(text) => sign_cleartext(sec, pass, text, timestamp),
            Err(_) => return set_error("cleartext message must be valid UTF-8"),
        }
    } else {
        sign_detached(sec, pass, msg, timestamp)
    };

    match res {
        Ok(armored) => set_result(armored.into_bytes()),
        Err(e) => set_error(e.to_string()),
    }
}

/// Verify a detached or cleartext signature against a VKP public cert or `.vkp` bundle.
/// If `msg_len == 0`, treats `sig` as a cleartext signed message.
#[no_mangle]
pub unsafe extern "C" fn vkp_wasm_verify_sig(
    cert_or_bundle_ptr: *const u8,
    cert_or_bundle_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    if cert_or_bundle_ptr.is_null() || cert_or_bundle_len == 0 || sig_ptr.is_null() || sig_len == 0
    {
        return set_error("missing certificate or signature");
    }
    let cert_input = slice::from_raw_parts(cert_or_bundle_ptr, cert_or_bundle_len);
    let sig_bytes = slice::from_raw_parts(sig_ptr, sig_len);

    let (pub_cert, id_report, jpeg_base64) =
        if cert_input.len() >= 4 && &cert_input[0..4] == VKP_BUNDLE_MAGIC {
            let b = match VkpBundle::from_bytes(cert_input) {
                Ok(b) => b,
                Err(e) => return set_error(e.to_string()),
            };
            let rep = match verify_bundle(cert_input) {
                Ok(r) => r,
                Err(e) => return set_error(e.to_string()),
            };
            let c = match b.openpgp_cert {
                Some(c) => c,
                None => return set_error("bundle has no embedded OpenPGP cert"),
            };
            let jpg = parse_public_cert(&c)
                .ok()
                .and_then(|p| p.jpeg_photo)
                .map(|j| STANDARD.encode(j));
            (c, rep, jpg)
        } else {
            let rep = match verify_certificate(cert_input, None) {
                Ok(r) => r,
                Err(e) => return set_error(e.to_string()),
            };
            let jpg = parse_public_cert(cert_input)
                .ok()
                .and_then(|p| p.jpeg_photo)
                .map(|j| STANDARD.encode(j));
            (cert_input.to_vec(), rep, jpg)
        };

    let (sig_valid, extracted_text) = if !msg_ptr.is_null() && msg_len > 0 {
        let msg = slice::from_raw_parts(msg_ptr, msg_len);
        match verify_detached(&pub_cert, msg, sig_bytes) {
            Ok(v) => (v, None),
            Err(e) => return set_error(e.to_string()),
        }
    } else {
        let text = match std::str::from_utf8(sig_bytes) {
            Ok(s) => s,
            Err(_) => return set_error("cleartext signed message must be valid UTF-8"),
        };
        match verify_cleartext(&pub_cert, text) {
            Ok((v, t)) => (v, Some(t)),
            Err(e) => return set_error(e.to_string()),
        }
    };

    let out = serde_json::json!({
        "valid": sig_valid && id_report.valid,
        "signature_valid": sig_valid,
        "extracted_text": extracted_text,
        "identity": id_report,
        "jpeg_base64": jpeg_base64,
    });
    set_result(out.to_string().into_bytes())
}

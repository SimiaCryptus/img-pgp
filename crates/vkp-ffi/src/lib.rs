use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

use vkp_core::*;
use zeroize::Zeroize;

/// Status codes returned by all `vkp_*` C-ABI functions.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VkpStatus {
    Ok = 0,
    ErrInvalidArg = 1,
    ErrInvalidPng = 2,
    ErrInvalidCert = 3,
    ErrVerifyFailed = 4,
    ErrBadPassphrase = 5,
    ErrInternal = 99,
}

/// Owned byte buffer returned across FFI. Free with `vkp_buffer_free` or `vkp_buffer_free_secret`.
#[repr(C)]
pub struct VkpBuffer {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl VkpBuffer {
    fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn from_vec(mut v: Vec<u8>) -> Self {
        let len = v.len();
        let cap = v.capacity();
        let ptr = v.as_mut_ptr();
        std::mem::forget(v);
        Self { ptr, len, cap }
    }
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new("").unwrap());
}

fn set_last_error(msg: &str) {
    let clean = msg.replace('\0', " ");
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = CString::new(clean).unwrap_or_else(|_| CString::new("error").unwrap());
    });
}

fn map_err(e: VkpError) -> VkpStatus {
    set_last_error(&e.to_string());
    match e {
        VkpError::InvalidArgument(_) => VkpStatus::ErrInvalidArg,
        VkpError::InvalidPng(_)
        | VkpError::InvalidDimensions { .. }
        | VkpError::InvalidRgbaLength(_)
        | VkpError::ImageTooLarge(_) => VkpStatus::ErrInvalidPng,
        VkpError::OpenPgpParse(_)
        | VkpError::InvalidBundle(_)
        | VkpError::UnsupportedVersion(_)
        | VkpError::UnsupportedSuite(_) => VkpStatus::ErrInvalidCert,
        VkpError::OpenPgpVerify(_) | VkpError::InvalidPoint(_) | VkpError::InvalidScalar => {
            VkpStatus::ErrVerifyFailed
        }
        VkpError::BadPassphrase => VkpStatus::ErrBadPassphrase,
        _ => VkpStatus::ErrInternal,
    }
}

fn ffi_guard<F: FnOnce() -> VkpStatus>(f: F) -> VkpStatus {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(st) => st,
        Err(_) => {
            set_last_error("unexpected panic inside vkp-ffi");
            VkpStatus::ErrInternal
        }
    }
}

/// Returns the thread-local last error message as a NUL-terminated UTF-8 string.
#[no_mangle]
pub extern "C" fn vkp_last_error() -> *const c_char {
    LAST_ERROR.with(|cell| cell.borrow().as_ptr())
}

/// Free a `VkpBuffer` returned by any `vkp_*` function.
#[no_mangle]
pub unsafe extern "C" fn vkp_buffer_free(buf: VkpBuffer) {
    if !buf.ptr.is_null() && buf.cap > 0 {
        let _ = Vec::from_raw_parts(buf.ptr, buf.len, buf.cap);
    }
}

/// Zeroize and free a `VkpBuffer` containing secret key material.
#[no_mangle]
pub unsafe extern "C" fn vkp_buffer_free_secret(buf: VkpBuffer) {
    if !buf.ptr.is_null() && buf.cap > 0 {
        let mut v = Vec::from_raw_parts(buf.ptr, buf.len, buf.cap);
        v.zeroize();
    }
}

/// Compute the canonical `H_img` SHA-256 digest of a 512x512 PNG.
#[no_mangle]
pub unsafe extern "C" fn vkp_image_hash_png(
    png_ptr: *const u8,
    png_len: usize,
    out_hash: *mut u8,
) -> VkpStatus {
    ffi_guard(|| {
        if png_ptr.is_null() || out_hash.is_null() || png_len == 0 {
            set_last_error("null pointer or zero length");
            return VkpStatus::ErrInvalidArg;
        }
        let png_bytes = slice::from_raw_parts(png_ptr, png_len);
        match hash_png(png_bytes) {
            Ok(h) => {
                ptr::copy_nonoverlapping(h.as_ptr(), out_hash, 32);
                VkpStatus::Ok
            }
            Err(e) => map_err(e),
        }
    })
}

/// Verify the VKP v1.0 derivation equation `P == Q + HashToScalar(enc(Q) || H_img) * G`.
/// Returns `VKP_OK` if valid, `VKP_ERR_VERIFY_FAILED` otherwise.
#[no_mangle]
pub unsafe extern "C" fn vkp_derive_verify(
    q33: *const u8,
    p33: *const u8,
    h32: *const u8,
) -> VkpStatus {
    ffi_guard(|| {
        if q33.is_null() || p33.is_null() || h32.is_null() {
            set_last_error("null pointer");
            return VkpStatus::ErrInvalidArg;
        }
        let mut q = [0u8; 33];
        let mut p = [0u8; 33];
        let mut h = [0u8; 32];
        ptr::copy_nonoverlapping(q33, q.as_mut_ptr(), 33);
        ptr::copy_nonoverlapping(p33, p.as_mut_ptr(), 33);
        ptr::copy_nonoverlapping(h32, h.as_mut_ptr(), 32);
        match verify_derivation(&q, &p, &h) {
            Ok(true) => VkpStatus::Ok,
            Ok(false) => {
                set_last_error("P != Q + t*G");
                VkpStatus::ErrVerifyFailed
            }
            Err(e) => map_err(e),
        }
    })
}

/// Generate a VKP v1.0 OpenPGP identity from a 512x512 PNG.
///
/// - `passphrase_opt`: nullable NUL-terminated UTF-8 passphrase (NULL or empty = unencrypted).
/// - `seed32_opt`: nullable 32-byte deterministic seed (NULL = OS CSPRNG).
/// - Any of `out_pub_asc`, `out_sec_asc`, `out_bundle` may be NULL if not needed.
#[no_mangle]
pub unsafe extern "C" fn vkp_keygen(
    png_ptr: *const u8,
    png_len: usize,
    user_id: *const c_char,
    passphrase_opt: *const c_char,
    seed32_opt: *const u8,
    timestamp: u32,
    out_pub_asc: *mut VkpBuffer,
    out_sec_asc: *mut VkpBuffer,
    out_bundle: *mut VkpBuffer,
) -> VkpStatus {
    ffi_guard(|| {
        if png_ptr.is_null() || png_len == 0 || user_id.is_null() {
            set_last_error("null pointer or zero PNG length");
            return VkpStatus::ErrInvalidArg;
        }
        let png_bytes = slice::from_raw_parts(png_ptr, png_len);
        let uid = match CStr::from_ptr(user_id).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_last_error("user_id is not valid UTF-8");
                return VkpStatus::ErrInvalidArg;
            }
        };
        let pass_bytes: Option<&[u8]> = if passphrase_opt.is_null() {
            None
        } else {
            let b = CStr::from_ptr(passphrase_opt).to_bytes();
            if b.is_empty() {
                None
            } else {
                Some(b)
            }
        };

        let mut seed = [0u8; 32];
        if !seed32_opt.is_null() {
            ptr::copy_nonoverlapping(seed32_opt, seed.as_mut_ptr(), 32);
        } else if let Err(e) = getrandom::getrandom(&mut seed) {
            set_last_error(&format!("CSPRNG failed: {e}"));
            return VkpStatus::ErrInternal;
        }

        let mut params = KeygenParams::new(uid, VkpSeed(seed), timestamp);
        if let Some(p) = pass_bytes {
            params.passphrase = Some(p);
            if getrandom::getrandom(&mut params.s2k_salt).is_err()
                || getrandom::getrandom(&mut params.s2k_iv).is_err()
            {
                set_last_error("CSPRNG failed for S2K salt/IV");
                return VkpStatus::ErrInternal;
            }
        }

        let id = match generate_identity_from_png(png_bytes, params) {
            Ok(id) => id,
            Err(e) => return map_err(e),
        };

        if !out_pub_asc.is_null() {
            *out_pub_asc = VkpBuffer::from_vec(id.public_cert_armored.into_bytes());
        }
        if !out_sec_asc.is_null() {
            *out_sec_asc = VkpBuffer::from_vec(id.secret_cert_armored.as_bytes().to_vec());
        }
        if !out_bundle.is_null() {
            let bundle = VkpBundle {
                version: VKP_VERSION,
                suite_id: SUITE_ID_BYTE,
                base_public_key: id.base_public_key,
                public_key: id.public_key,
                image_sha256: id.image_hash,
                png_bytes: png_bytes.to_vec(),
                openpgp_cert: Some(id.public_cert_binary),
            };
            match bundle.to_bytes() {
                Ok(b) => *out_bundle = VkpBuffer::from_vec(b),
                Err(e) => return map_err(e),
            }
        }
        VkpStatus::Ok
    })
}

/// Verify an OpenPGP VKP certificate (armored or binary), with optional 512x512 PNG for Tier 1.
/// Writes a UTF-8 JSON `VerificationReport` to `out_json_report` (if non-NULL).
#[no_mangle]
pub unsafe extern "C" fn vkp_verify_cert(
    cert_ptr: *const u8,
    cert_len: usize,
    png_ptr_opt: *const u8,
    png_len: usize,
    out_json_report: *mut VkpBuffer,
) -> VkpStatus {
    ffi_guard(|| {
        if cert_ptr.is_null() || cert_len == 0 {
            set_last_error("null cert pointer or zero length");
            return VkpStatus::ErrInvalidArg;
        }
        let cert_bytes = slice::from_raw_parts(cert_ptr, cert_len);
        let png_opt = if !png_ptr_opt.is_null() && png_len > 0 {
            Some(slice::from_raw_parts(png_ptr_opt, png_len))
        } else {
            None
        };
        let report = match verify_certificate(cert_bytes, png_opt) {
            Ok(r) => r,
            Err(e) => return map_err(e),
        };
        if !out_json_report.is_null() {
            let json = serde_json::to_vec(&report).unwrap_or_default();
            *out_json_report = VkpBuffer::from_vec(json);
        }
        if report.valid {
            VkpStatus::Ok
        } else {
            set_last_error("VKP certificate verification failed");
            VkpStatus::ErrVerifyFailed
        }
    })
}

/// Verify a self-contained `.vkp` binary bundle (Tier 1).
#[no_mangle]
pub unsafe extern "C" fn vkp_verify_bundle(
    bundle_ptr: *const u8,
    bundle_len: usize,
    out_json_report: *mut VkpBuffer,
) -> VkpStatus {
    ffi_guard(|| {
        if bundle_ptr.is_null() || bundle_len == 0 {
            set_last_error("null bundle pointer or zero length");
            return VkpStatus::ErrInvalidArg;
        }
        let bundle_bytes = slice::from_raw_parts(bundle_ptr, bundle_len);
        let report = match verify_bundle(bundle_bytes) {
            Ok(r) => r,
            Err(e) => return map_err(e),
        };
        if !out_json_report.is_null() {
            let json = serde_json::to_vec(&report).unwrap_or_default();
            *out_json_report = VkpBuffer::from_vec(json);
        }
        if report.valid {
            VkpStatus::Ok
        } else {
            set_last_error("VKP bundle verification failed");
            VkpStatus::ErrVerifyFailed
        }
    })
}

/// Create an ASCII-armored detached OpenPGP signature over `msg_ptr[..msg_len]`.
#[no_mangle]
pub unsafe extern "C" fn vkp_sign_detached(
    sec_ptr: *const u8,
    sec_len: usize,
    passphrase_opt: *const c_char,
    msg_ptr: *const u8,
    msg_len: usize,
    timestamp: u32,
    out_sig_asc: *mut VkpBuffer,
) -> VkpStatus {
    ffi_guard(|| {
        if sec_ptr.is_null() || sec_len == 0 || out_sig_asc.is_null() {
            set_last_error("null pointer");
            return VkpStatus::ErrInvalidArg;
        }
        *out_sig_asc = VkpBuffer::empty();
        let sec_bytes = slice::from_raw_parts(sec_ptr, sec_len);
        let msg_bytes = if msg_ptr.is_null() || msg_len == 0 {
            &[]
        } else {
            slice::from_raw_parts(msg_ptr, msg_len)
        };
        let pass = if passphrase_opt.is_null() {
            None
        } else {
            let b = CStr::from_ptr(passphrase_opt).to_bytes();
            if b.is_empty() {
                None
            } else {
                Some(b)
            }
        };
        match sign_detached(sec_bytes, pass, msg_bytes, timestamp) {
            Ok(sig) => {
                *out_sig_asc = VkpBuffer::from_vec(sig.into_bytes());
                VkpStatus::Ok
            }
            Err(e) => map_err(e),
        }
    })
}

/// Verify a detached OpenPGP signature against a public certificate and message.
/// Sets `*out_valid = 1` if valid, `0` otherwise.
#[no_mangle]
pub unsafe extern "C" fn vkp_verify_detached(
    cert_ptr: *const u8,
    cert_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
    out_valid: *mut c_int,
) -> VkpStatus {
    ffi_guard(|| {
        if cert_ptr.is_null()
            || cert_len == 0
            || sig_ptr.is_null()
            || sig_len == 0
            || out_valid.is_null()
        {
            set_last_error("null pointer");
            return VkpStatus::ErrInvalidArg;
        }
        *out_valid = 0;
        let cert_bytes = slice::from_raw_parts(cert_ptr, cert_len);
        let msg_bytes = if msg_ptr.is_null() || msg_len == 0 {
            &[]
        } else {
            slice::from_raw_parts(msg_ptr, msg_len)
        };
        let sig_bytes = slice::from_raw_parts(sig_ptr, sig_len);
        match verify_detached(cert_bytes, msg_bytes, sig_bytes) {
            Ok(true) => {
                *out_valid = 1;
                VkpStatus::Ok
            }
            Ok(false) => VkpStatus::ErrVerifyFailed,
            Err(e) => map_err(e),
        }
    })
}

//! `libsigil` — the C ABI shared-library artifact (spec §4 Delivery
//! Artifacts).
//!
//! The public ABI is the `zig_tiktoken_*` surface documented in
//! `bindings/c/sigil_tiktoken.h`: the same symbols the Python `ctypes` and
//! Go `cgo` bindings already load. This crate links the Zig tokenizer static
//! library built by `sigil-tokenizer` and re-exports its symbols from a Rust-produced cdylib,
//! so consumers get one artifact (`libsigil.{so,dylib,dll}`) built by
//! `cargo build -p sigil-ffi --release` plus `scripts/build_ffi_shared.sh`,
//! without a separate Zig toolchain invocation.
//!
//! `sigil_ffi_pin` exists only to keep the static-lib members reachable:
//! Rust emits no calls into the ABI surface, so without a reference the
//! linker would dead-strip every `zig_tiktoken_*` object out of the
//! archive. It is never meant to be called and does nothing.
//!
//! The `sigil.wasm` sibling artifact is produced from the same Zig source
//! via `scripts/build_wasm.sh` (wasm32-freestanding reactor module).

use base64::Engine as _;
use sigil_tokenizer as _;
use std::ffi::c_char;
use std::os::raw::c_int;

#[repr(C)]
pub struct ZigTokenSpan {
    pub token_id: u32,
    pub start: usize,
    pub end: usize,
}

#[repr(C)]
pub struct ZigTokenBuffer {
    pub items: *mut ZigTokenSpan,
    pub len: usize,
}

#[repr(C)]
pub struct ZigByteBuffer {
    pub items: *mut u8,
    pub len: usize,
}

#[allow(non_camel_case_types)]
pub enum zig_tiktoken_handle {}

#[allow(
    unsafe_code,
    reason = "declares the Zig ABI only so the cdylib can re-export it; never called from Rust"
)]
unsafe extern "C" {
    fn zig_tiktoken_open(
        name_ptr: *const u8,
        name_len: usize,
        out_handle: *mut *mut zig_tiktoken_handle,
    ) -> c_int;
    fn zig_tiktoken_close(handle: *mut zig_tiktoken_handle);
    fn zig_tiktoken_encode_ordinary(
        handle: *mut zig_tiktoken_handle,
        text_ptr: *const u8,
        text_len: usize,
        out: *mut ZigTokenBuffer,
    ) -> c_int;
    fn zig_tiktoken_encode_piece(
        handle: *mut zig_tiktoken_handle,
        text_ptr: *const u8,
        text_len: usize,
        out: *mut ZigTokenBuffer,
    ) -> c_int;
    fn zig_tiktoken_free_tokens(handle: *mut zig_tiktoken_handle, buffer: *mut ZigTokenBuffer);
    fn zig_tiktoken_encode_single_token(
        handle: *mut zig_tiktoken_handle,
        text_ptr: *const u8,
        text_len: usize,
        out_id: *mut u32,
    ) -> c_int;
    fn zig_tiktoken_decode_bytes(
        handle: *mut zig_tiktoken_handle,
        ids_ptr: *const u32,
        ids_len: usize,
        out: *mut ZigByteBuffer,
    ) -> c_int;
    fn zig_tiktoken_free_bytes(handle: *mut zig_tiktoken_handle, buffer: *mut ZigByteBuffer);
    fn zig_tiktoken_special_token_id(
        handle: *mut zig_tiktoken_handle,
        name_ptr: *const u8,
        name_len: usize,
        out_id: *mut u32,
    ) -> c_int;
    fn zig_tiktoken_alloc(len: usize) -> *mut u8;
    fn zig_tiktoken_free(ptr: *mut u8, len: usize);
}

/// Pin every ABI symbol into the cdylib's export table. Referencing each
/// function forces the linker to pull its archive member; the symbols are
/// then re-exported from `libsigil` unchanged.
#[allow(unsafe_code, reason = "C ABI export: the symbol name is the contract")]
#[unsafe(no_mangle)]
pub extern "C" fn sigil_ffi_pin() -> usize {
    let fns: [*const (); 12] = [
        zig_tiktoken_open as *const (),
        zig_tiktoken_close as *const (),
        zig_tiktoken_encode_ordinary as *const (),
        zig_tiktoken_encode_piece as *const (),
        zig_tiktoken_free_tokens as *const (),
        zig_tiktoken_encode_single_token as *const (),
        zig_tiktoken_decode_bytes as *const (),
        zig_tiktoken_free_bytes as *const (),
        zig_tiktoken_special_token_id as *const (),
        zig_tiktoken_alloc as *const (),
        zig_tiktoken_free as *const (),
        sigil_verify_ml_dsa_spki as *const (),
    ];
    // Without black_box, LLVM proves the contents unread and drops the
    // relocations — the archive members are never pulled and nothing is
    // re-exported.
    let keep = std::hint::black_box(fns);
    keep.iter().map(|p| *p as usize).sum()
}

/// Artifact version, NUL-terminated. Lets FFI consumers detect which
/// `libsigil` build they loaded without symbol-versioning machinery.
#[allow(unsafe_code, reason = "C ABI export: the symbol name is the contract")]
#[unsafe(no_mangle)]
pub extern "C" fn sigil_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

#[allow(unsafe_code, reason = "validates caller-provided C ABI slice pointers")]
unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is valid for reads of `len` bytes for this call.
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}

fn spki_bytes_to_inline_key(spki: &[u8]) -> Option<String> {
    if let Ok(text) = std::str::from_utf8(spki)
        && text.trim_start().starts_with("-----BEGIN PUBLIC KEY-----")
    {
        return Some(text.trim().to_string());
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(spki);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).ok()?);
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    Some(pem)
}

/// Verify an `ml-dsa-65` or `ml-dsa-87` signature against a caller-provided
/// SubjectPublicKeyInfo (DER bytes or UTF-8 PEM).
///
/// Returns `0` when valid, `1` on invalid arguments / unsupported algorithm,
/// and `2` when cryptographic verification fails.
///
/// # Safety
/// Every non-zero-length `(ptr, len)` pair MUST point to readable memory valid
/// for the duration of the call.
#[allow(
    unsafe_code,
    reason = "C ABI export verifying PQC signatures from FFI callers"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigil_verify_ml_dsa_spki(
    alg_ptr: *const u8,
    alg_len: usize,
    spki_ptr: *const u8,
    spki_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> c_int {
    // SAFETY: Caller satisfies the safety contract documented on `sigil_verify_ml_dsa_spki`.
    let (Some(alg_b), Some(spki_b), Some(msg_b), Some(sig_b)) = (
        unsafe { slice_from_raw(alg_ptr, alg_len) },
        unsafe { slice_from_raw(spki_ptr, spki_len) },
        unsafe { slice_from_raw(msg_ptr, msg_len) },
        unsafe { slice_from_raw(sig_ptr, sig_len) },
    ) else {
        return 1;
    };
    let Ok(alg) = std::str::from_utf8(alg_b) else {
        return 1;
    };
    if !matches!(
        alg,
        sigil_core::signing::ML_DSA_65_ALGORITHM | sigil_core::signing::ML_DSA_87_ALGORITHM
    ) {
        return 1;
    }
    let Some(key_inline) = spki_bytes_to_inline_key(spki_b) else {
        return 1;
    };
    let receipt_sig = sigil_core::signing::ReceiptSignature {
        algorithm: alg.to_string(),
        key_id: String::new(),
        signature: sigil_core::signing::hex_digest(sig_b),
    };
    match sigil_core::signing::verify_receipt_signature_inline_returning_key_id(
        msg_b,
        &receipt_sig,
        &key_inline,
    ) {
        Ok(_) => 0,
        Err(_) => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    #[allow(
        unsafe_code,
        reason = "reads the static NUL-terminated version string returned by sigil_version"
    )]
    fn ffi_pin_and_version_are_valid() {
        assert_ne!(sigil_ffi_pin(), 0);
        let ptr = sigil_version();
        assert!(!ptr.is_null());
        // SAFETY: `sigil_version` returns a static NUL-terminated C string literal.
        let version = unsafe { CStr::from_ptr(ptr) };
        assert_eq!(version.to_str().expect("valid utf-8 version"), "0.5.0");
    }

    #[allow(
        unsafe_code,
        reason = "calls sigil_verify_ml_dsa_spki C ABI with live slice pointers"
    )]
    fn assert_ml_dsa_abi_roundtrip(alg: &str, pem: &str, msg: &[u8], sig: &[u8]) {
        // SAFETY: Pointers and lengths point to live slices for the duration of the calls.
        let ok = unsafe {
            sigil_verify_ml_dsa_spki(
                alg.as_ptr(),
                alg.len(),
                pem.as_ptr(),
                pem.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig.len(),
            )
        };
        assert_eq!(ok, 0, "valid {alg} must verify");
        let mut tampered = sig.to_vec();
        tampered[0] ^= 0xff;
        // SAFETY: Pointers and lengths point to live slices for the duration of the call.
        let bad = unsafe {
            sigil_verify_ml_dsa_spki(
                alg.as_ptr(),
                alg.len(),
                pem.as_ptr(),
                pem.len(),
                msg.as_ptr(),
                msg.len(),
                tampered.as_ptr(),
                tampered.len(),
            )
        };
        assert_eq!(bad, 2, "tampered {alg} must fail closed");
    }

    #[test]
    #[allow(
        unsafe_code,
        reason = "exercises sigil_verify_ml_dsa_spki error return on invalid input"
    )]
    fn verify_ml_dsa_spki_c_abi_accepts_valid_and_rejects_tampered() {
        use sigil_core::signing::{MlDsa65Signer, MlDsa87Signer, ReceiptSigner as _};

        let msg = b"sigil-ffi ml-dsa test message";
        let s65 = MlDsa65Signer::from_seed(&[33u8; 32]);
        let s87 = MlDsa87Signer::from_seed(&[44u8; 32]);
        assert_ml_dsa_abi_roundtrip(
            &s65.algorithm(),
            &s65.public_key_pem().expect("p65"),
            msg,
            &s65.sign(msg),
        );
        assert_ml_dsa_abi_roundtrip(
            &s87.algorithm(),
            &s87.public_key_pem().expect("p87"),
            msg,
            &s87.sign(msg),
        );
        // SAFETY: Null key pointer with non-zero length is validated before dereference.
        let invalid = unsafe {
            sigil_verify_ml_dsa_spki(
                b"ed25519".as_ptr(),
                7,
                std::ptr::null(),
                10,
                msg.as_ptr(),
                msg.len(),
                msg.as_ptr(),
                1,
            )
        };
        assert_eq!(invalid, 1);
    }
}

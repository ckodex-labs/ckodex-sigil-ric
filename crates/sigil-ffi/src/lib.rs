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
    let fns: [*const (); 11] = [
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
}

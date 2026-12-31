//! Safe Rust wrapper over the Blood tiktoken static library (`blood/tiktoken/`).
//!
//! Shared contract from the emitted `blood_tiktoken.h` header:
//! - Every `@export` function returns `0` on both `ERR_OK` and a trapped call;
//!   `check_trap` inspects `blood_tiktoken_rt_last_trap_code()` whenever `rc == 0`.
//! - Opaque `u64` tokenizer and result-buffer handles are owned by Blood's
//!   `std.hot` registry and released once via `blood_tiktoken_close` /
//!   `blood_tiktoken_free_tokens` / `blood_tiktoken_free_bytes`.
//! - `std.hot.try_box_new_shared` grants exclusive access per call, so `BloodHandle`
//!   serializes access to its tokenizer handle with a `Mutex<u64>`.

use std::sync::Mutex;

use crate::{ZigTokenSpan, ZigTokenizerError};

// Ensure `ZigTokenSpan` matches Blood's `@repr(C) struct TokenSpan { u32, u64, u64 }`.
const _: () = assert!(std::mem::size_of::<ZigTokenSpan>() == 24);
const _: () = assert!(std::mem::align_of::<ZigTokenSpan>() == 8);

#[link(name = "blood_tiktoken", kind = "static")]
unsafe extern "C" {
    pub(crate) fn blood_tiktoken_open(
        name_ptr: *const u8,
        name_len: usize,
        out_handle: *mut u64,
    ) -> i32;
    pub(crate) fn blood_tiktoken_close(handle: u64);
    #[cfg(test)]
    pub(crate) fn blood_tiktoken_encode_ordinary(
        handle: u64,
        text_ptr: *const u8,
        text_len: usize,
        out_buf: *mut u64,
        out_len: *mut u64,
    ) -> i32;
    #[cfg(test)]
    pub(crate) fn blood_tiktoken_encode_piece(
        handle: u64,
        text_ptr: *const u8,
        text_len: usize,
        out_buf: *mut u64,
        out_len: *mut u64,
    ) -> i32;
    #[cfg(test)]
    pub(crate) fn blood_tiktoken_free_tokens(buf: u64);
    pub(crate) fn blood_tiktoken_encode_single_token(
        handle: u64,
        text_ptr: *const u8,
        text_len: usize,
        out_id: *mut u32,
    ) -> i32;
    #[cfg(test)]
    pub(crate) fn blood_tiktoken_decode_bytes(
        handle: u64,
        ids_ptr: *const u32,
        ids_len: usize,
        out_buf: *mut u64,
        out_len: *mut u64,
    ) -> i32;
    #[cfg(test)]
    pub(crate) fn blood_tiktoken_free_bytes(buf: u64);
    pub(crate) fn blood_tiktoken_encode_ordinary_into(
        handle: u64,
        text_ptr: *const u8,
        text_len: usize,
        dst_ptr: *mut ZigTokenSpan,
        dst_len: usize,
        out_len: *mut u64,
    ) -> i32;
    pub(crate) fn blood_tiktoken_encode_piece_into(
        handle: u64,
        text_ptr: *const u8,
        text_len: usize,
        dst_ptr: *mut ZigTokenSpan,
        dst_len: usize,
        out_len: *mut u64,
    ) -> i32;
    pub(crate) fn blood_tiktoken_decode_bytes_into(
        handle: u64,
        ids_ptr: *const u32,
        ids_len: usize,
        dst_ptr: *mut u8,
        dst_len: usize,
        out_len: *mut u64,
    ) -> i32;
    pub(crate) fn blood_tiktoken_special_token_id(
        handle: u64,
        name_ptr: *const u8,
        name_len: usize,
        out_id: *mut u32,
    ) -> i32;
    pub(crate) fn blood_tiktoken_rt_last_trap_code() -> i32;
}

#[derive(Debug)]
pub(crate) struct BloodHandle(Mutex<u64>);

const ERR_BUF_TOO_SMALL: i32 = 6;

pub(crate) fn check_rc(rc: i32) -> Result<(), ZigTokenizerError> {
    if rc == 0 {
        // SAFETY: reads this thread's last trap code immediately after a Blood `@export` call.
        if unsafe { blood_tiktoken_rt_last_trap_code() } != 0 {
            return Err(ZigTokenizerError::InvalidInput);
        }
        return Ok(());
    }
    Err(ZigTokenizerError::from_code(rc))
}

impl BloodHandle {
    pub(crate) fn open(name: &str) -> Result<Self, ZigTokenizerError> {
        let mut handle = 0u64;
        // SAFETY: `name` is valid for `name.len()` bytes; `handle` is a live out-pointer.
        let rc = unsafe { blood_tiktoken_open(name.as_ptr(), name.len(), &mut handle) };
        check_rc(rc)?;
        if handle == 0 {
            return Err(ZigTokenizerError::NullHandle);
        }
        Ok(Self(Mutex::new(handle)))
    }

    fn encode_into(&self, text: &str, piece: bool) -> Result<Vec<ZigTokenSpan>, ZigTokenizerError> {
        let blank = ZigTokenSpan {
            token_id: 0,
            start: 0,
            end: 0,
        };
        let mut dst = vec![blank; text.len().max(1)];
        let mut out_len = 0u64;
        let handle = self.0.lock().expect("blood tokenizer handle mutex");
        loop {
            // SAFETY: `*handle` is exclusively locked; `text`, `dst`, and `out_len` are live.
            let rc = unsafe {
                if piece {
                    blood_tiktoken_encode_piece_into(
                        *handle,
                        text.as_ptr(),
                        text.len(),
                        dst.as_mut_ptr(),
                        dst.len(),
                        &mut out_len,
                    )
                } else {
                    blood_tiktoken_encode_ordinary_into(
                        *handle,
                        text.as_ptr(),
                        text.len(),
                        dst.as_mut_ptr(),
                        dst.len(),
                        &mut out_len,
                    )
                }
            };
            if rc == ERR_BUF_TOO_SMALL {
                let need = usize::try_from(out_len).map_err(|_| ZigTokenizerError::AllocFailed)?;
                dst.resize(need, blank);
                continue;
            }
            drop(handle);
            check_rc(rc)?;
            let count = usize::try_from(out_len).map_err(|_| ZigTokenizerError::AllocFailed)?;
            dst.truncate(count);
            return Ok(dst);
        }
    }

    pub(crate) fn encode_ordinary(
        &self,
        text: &str,
    ) -> Result<Vec<ZigTokenSpan>, ZigTokenizerError> {
        self.encode_into(text, false)
    }

    pub(crate) fn encode_piece(&self, text: &str) -> Result<Vec<ZigTokenSpan>, ZigTokenizerError> {
        self.encode_into(text, true)
    }

    pub(crate) fn encode_single_token(&self, text: &str) -> Result<u32, ZigTokenizerError> {
        let handle = self.0.lock().expect("blood tokenizer handle mutex");
        let mut id = 0u32;
        // SAFETY: `*handle` is live and exclusively locked; `text` and `id` are valid.
        let rc = unsafe {
            blood_tiktoken_encode_single_token(*handle, text.as_ptr(), text.len(), &mut id)
        };
        drop(handle);
        check_rc(rc)?;
        Ok(id)
    }

    pub(crate) fn decode_bytes(&self, ids: &[u32]) -> Result<Vec<u8>, ZigTokenizerError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut bytes = vec![0u8; ids.len().saturating_mul(8).max(64)];
        let mut out_len = 0u64;
        let handle = self.0.lock().expect("blood tokenizer handle mutex");
        loop {
            // SAFETY: `*handle` is exclusively locked; `ids`, `bytes`, and `out_len` are live.
            let rc = unsafe {
                blood_tiktoken_decode_bytes_into(
                    *handle,
                    ids.as_ptr(),
                    ids.len(),
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    &mut out_len,
                )
            };
            if rc == ERR_BUF_TOO_SMALL {
                let need = usize::try_from(out_len).map_err(|_| ZigTokenizerError::AllocFailed)?;
                bytes.resize(need, 0u8);
                continue;
            }
            drop(handle);
            check_rc(rc)?;
            let count = usize::try_from(out_len).map_err(|_| ZigTokenizerError::AllocFailed)?;
            bytes.truncate(count);
            return Ok(bytes);
        }
    }

    pub(crate) fn special_token_id(&self, name: &str) -> Result<Option<u32>, ZigTokenizerError> {
        let handle = self.0.lock().expect("blood tokenizer handle mutex");
        let mut id = 0u32;
        // SAFETY: `*handle` is live and exclusively locked; `name` and `id` are valid.
        let rc =
            unsafe { blood_tiktoken_special_token_id(*handle, name.as_ptr(), name.len(), &mut id) };
        drop(handle);
        match rc {
            0 => {
                check_rc(0)?;
                Ok(Some(id))
            }
            3 => Ok(None),
            other => Err(ZigTokenizerError::from_code(other)),
        }
    }
}

impl Drop for BloodHandle {
    fn drop(&mut self) {
        let handle = *self.0.get_mut().expect("blood tokenizer handle mutex");
        if handle != 0 {
            // SAFETY: `handle` came from a successful `blood_tiktoken_open` and `Drop` runs once.
            unsafe { blood_tiktoken_close(handle) };
        }
    }
}

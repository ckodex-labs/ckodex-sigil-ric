//! Safe Rust wrapper over the Blood `vt` staticlib (`blood/vt/`).
#![allow(
    unsafe_code,
    reason = "FFI boundary to the Blood vt staticlib; each unsafe block documents its invariant"
)]

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BloodTermSpan {
    pub payload_end: u64,
    pub seq_end: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BloodRepaintSummary {
    pub has_repaint: bool,
    pub overwrite_count: u32,
    pub first_overwrite_src: u64,
    pub first_overwrite_pos: u64,
    pub degraded: bool,
}

const _: () = assert!(std::mem::size_of::<BloodTermSpan>() == 16);
const _: () = assert!(std::mem::align_of::<BloodTermSpan>() == 8);
const _: () = assert!(std::mem::size_of::<BloodRepaintSummary>() == 32);
const _: () = assert!(std::mem::align_of::<BloodRepaintSummary>() == 8);

#[link(name = "blood_vt", kind = "static")]
unsafe extern "C" {
    fn blood_vt_classify_osc(
        payload_ptr: *const u8,
        payload_len: usize,
        dst_ptr: *mut u8,
        dst_len: usize,
        out_len: *mut u64,
    ) -> i32;
    fn blood_vt_csi_command(
        seq_ptr: *const u8,
        seq_len: usize,
        dst_ptr: *mut u8,
        dst_len: usize,
        out_len: *mut u64,
    ) -> i32;
    fn blood_vt_sgr_conceals(params_ptr: *const u8, params_len: usize) -> bool;
    fn blood_vt_find_terminator(
        bytes_ptr: *const u8,
        bytes_len: usize,
        start: u64,
        stop_on_bel: bool,
        out: *mut BloodTermSpan,
    ) -> i32;
    fn blood_vt_scan_repaint(
        bytes_ptr: *const u8,
        bytes_len: usize,
        out: *mut BloodRepaintSummary,
    ) -> i32;
    fn blood_vt_rt_last_trap_code() -> i32;
}

pub fn classify_osc(payload: &[u8]) -> Result<String, i32> {
    let mut dst = [0u8; 64];
    let mut out_len = 0u64;
    // SAFETY: `payload` is valid for its length; `dst` and `out_len` are live stack locals.
    let rc = unsafe {
        blood_vt_classify_osc(
            payload.as_ptr(),
            payload.len(),
            dst.as_mut_ptr(),
            dst.len(),
            &mut out_len,
        )
    };
    // SAFETY: reads this thread's Blood trap status immediately after the call.
    if rc != 0 || unsafe { blood_vt_rt_last_trap_code() } != 0 {
        return Err(rc);
    }
    Ok(String::from_utf8(dst[..out_len as usize].to_vec()).expect("ascii osc name"))
}

pub fn csi_command(seq: &[u8]) -> Result<String, i32> {
    let mut dst = [0u8; 64];
    let mut out_len = 0u64;
    // SAFETY: `seq` is valid for its length; `dst` and `out_len` are live stack locals.
    let rc = unsafe {
        blood_vt_csi_command(
            seq.as_ptr(),
            seq.len(),
            dst.as_mut_ptr(),
            dst.len(),
            &mut out_len,
        )
    };
    // SAFETY: reads this thread's Blood trap status immediately after the call.
    if rc != 0 || unsafe { blood_vt_rt_last_trap_code() } != 0 {
        return Err(rc);
    }
    Ok(String::from_utf8(dst[..out_len as usize].to_vec()).expect("ascii csi name"))
}

pub fn sgr_conceals(params: &[u8]) -> bool {
    // SAFETY: `params` is valid for `params.len()` bytes.
    unsafe { blood_vt_sgr_conceals(params.as_ptr(), params.len()) }
}

pub fn find_terminator(bytes: &[u8], start: u64, stop_on_bel: bool) -> Result<BloodTermSpan, i32> {
    let mut out = BloodTermSpan::default();
    // SAFETY: `bytes` is valid for its length; `out` is a live out-pointer.
    let rc = unsafe {
        blood_vt_find_terminator(bytes.as_ptr(), bytes.len(), start, stop_on_bel, &mut out)
    };
    // SAFETY: reads this thread's Blood trap status immediately after the call.
    if rc != 0 || unsafe { blood_vt_rt_last_trap_code() } != 0 {
        return Err(rc);
    }
    Ok(out)
}

pub fn scan_repaint(bytes: &[u8]) -> Result<BloodRepaintSummary, i32> {
    let mut out = BloodRepaintSummary::default();
    // SAFETY: `bytes` is valid for its length; `out` is a live out-pointer.
    let rc = unsafe { blood_vt_scan_repaint(bytes.as_ptr(), bytes.len(), &mut out) };
    // SAFETY: reads this thread's Blood trap status immediately after the call.
    if rc != 0 || unsafe { blood_vt_rt_last_trap_code() } != 0 {
        return Err(rc);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{osc, parser};

    #[test]
    fn blood_osc_classification_matches_rust() {
        for payload in [
            b"52;c;SGVsbG8=".as_slice(),
            b"8;;https://example.com".as_slice(),
            b"8;id=abc;".as_slice(),
            b"8;;".as_slice(),
            b"9;7;cmd".as_slice(),
            b"9;notify".as_slice(),
            b"777;notify;hi".as_slice(),
            b"777;perl-eval;x".as_slice(),
            b"1337;Copy=abc".as_slice(),
            b"1337;CurrentDir=/tmp".as_slice(),
            b"1337;SetUserVar=x".as_slice(),
            b"133;A".as_slice(),
            b"110".as_slice(),
            b"9999;x".as_slice(),
            b"bad".as_slice(),
        ] {
            assert_eq!(
                classify_osc(payload).expect("blood classify_osc"),
                osc::classify_osc(payload),
                "mismatch on {:?}",
                String::from_utf8_lossy(payload),
            );
        }
    }

    #[test]
    fn blood_sgr_and_terminator_match_rust() {
        for p in [
            b"8".as_slice(),
            b"1;08;31".as_slice(),
            b"38;5;8".as_slice(),
            b"38;2;8;8;8".as_slice(),
            b"38:5:8".as_slice(),
        ] {
            let is_conceal = sgr_conceals(p);
            let mut seq = b"\x1b[".to_vec();
            seq.extend_from_slice(p);
            seq.push(b'm');
            let want = if is_conceal { "sgr_conceal" } else { "sgr" };
            assert_eq!(csi_command(&seq).expect("blood csi_command"), want);
        }
        assert_eq!(
            find_terminator(b"abc\x1b\\xyz", 0, false).expect("term"),
            BloodTermSpan {
                payload_end: parser::find_terminator(b"abc\x1b\\xyz", 0, false).0 as u64,
                seq_end: parser::find_terminator(b"abc\x1b\\xyz", 0, false).1 as u64,
            }
        );
        let clean = scan_repaint(b"echo hello\n").expect("clean");
        assert!(!clean.has_repaint && clean.overwrite_count == 0);
        let forged = scan_repaint(b"abc\x1b[2DXZ").expect("forged");
        assert!(forged.has_repaint && forged.overwrite_count == 2);
    }
}

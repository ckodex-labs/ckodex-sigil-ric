//! Safe Rust wrapper over the Blood `vlm` staticlib (`blood/vlm/`).
//! Struct layouts match the emitted `blood_vlm.h` static assertions.
#![allow(
    unsafe_code,
    reason = "FFI boundary to the Blood vlm staticlib; each unsafe block documents its invariant"
)]

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BloodGridThw {
    pub t: u64,
    pub h: u64,
    pub w: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BloodQwen2VlIds {
    pub vision_start: u32,
    pub image_pad: u32,
    pub vision_end: u32,
    pub patch_size: u64,
    pub merge_size: u64,
}

const _: () = assert!(std::mem::size_of::<BloodGridThw>() == 24);
const _: () = assert!(std::mem::align_of::<BloodGridThw>() == 8);
const _: () = assert!(std::mem::size_of::<BloodQwen2VlIds>() == 32);
const _: () = assert!(std::mem::align_of::<BloodQwen2VlIds>() == 8);

#[link(name = "blood_vlm", kind = "static")]
unsafe extern "C" {
    fn blood_vlm_byte_to_unicode(b: u8) -> u32;
    fn blood_vlm_grid_for_view(
        patch_size: u64,
        view_width: u64,
        view_height: u64,
        out: *mut BloodGridThw,
    ) -> i32;
    fn blood_vlm_placeholders(
        merge_size: u64,
        grid: *const BloodGridThw,
        out_count: *mut u64,
    ) -> i32;
    fn blood_vlm_image_stream(
        cfg: *const BloodQwen2VlIds,
        grid: *const BloodGridThw,
        dst_ptr: *mut u32,
        dst_len: usize,
        out_len: *mut u64,
    ) -> i32;
    fn blood_vlm_ids_sha384(
        ids_ptr: *const u32,
        ids_len: usize,
        out_digest_ptr: *mut u8,
        out_digest_len: usize,
    ) -> i32;
    fn blood_vlm_rt_last_trap_code() -> i32;
}

fn check(rc: i32) -> Result<(), i32> {
    // SAFETY: reads this thread's Blood trap status immediately after the call.
    if rc != 0 || unsafe { blood_vlm_rt_last_trap_code() } != 0 {
        return Err(rc);
    }
    Ok(())
}

pub fn byte_to_unicode(b: u8) -> u32 {
    // SAFETY: pure scalar FFI call with no pointers.
    unsafe { blood_vlm_byte_to_unicode(b) }
}

pub fn grid_for_view(
    patch_size: u64,
    view_width: u64,
    view_height: u64,
) -> Result<BloodGridThw, i32> {
    let mut out = BloodGridThw::default();
    // SAFETY: `out` is a live out-pointer.
    check(unsafe { blood_vlm_grid_for_view(patch_size, view_width, view_height, &mut out) })?;
    Ok(out)
}

pub fn placeholders(merge_size: u64, grid: BloodGridThw) -> Result<u64, i32> {
    let mut out = 0u64;
    // SAFETY: `grid` is valid for the call and `out` is a live out-pointer.
    check(unsafe { blood_vlm_placeholders(merge_size, &grid, &mut out) })?;
    Ok(out)
}

pub fn image_stream(cfg: &BloodQwen2VlIds, grid: BloodGridThw) -> Result<Vec<u32>, i32> {
    let count = placeholders(cfg.merge_size, grid)?;
    let total = usize::try_from(count)
        .map_err(|_| 1)?
        .checked_add(2)
        .ok_or(1)?;
    let mut dst = vec![0u32; total];
    let mut out_len = 0u64;
    // SAFETY: `cfg`, `grid`, `dst`, and `out_len` are valid for the duration of the call.
    check(unsafe {
        blood_vlm_image_stream(cfg, &grid, dst.as_mut_ptr(), dst.len(), &mut out_len)
    })?;
    dst.truncate(out_len as usize);
    Ok(dst)
}

pub fn ids_sha384(ids: &[u32]) -> Result<[u8; 48], i32> {
    let mut digest = [0u8; 48];
    // SAFETY: `ids` and `digest` are valid for their lengths.
    check(unsafe {
        blood_vlm_ids_sha384(ids.as_ptr(), ids.len(), digest.as_mut_ptr(), digest.len())
    })?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blood_vlm_matches_qwen2vl_specimen_and_sha384() {
        let cfg = BloodQwen2VlIds {
            vision_start: 151652,
            image_pad: 151655,
            vision_end: 151653,
            patch_size: 14,
            merge_size: 2,
        };
        let grid = grid_for_view(14, 644, 644).expect("grid");
        assert_eq!(grid, BloodGridThw { t: 1, h: 46, w: 46 });
        let ids = image_stream(&cfg, grid).expect("stream");
        assert_eq!(ids.len(), 531);
        assert_eq!(ids[0], 151652);
        assert_eq!(ids[530], 151653);

        let digest = ids_sha384(&ids).expect("blood sha384");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, crate::vlm::ids_sha384(&ids));
        assert_eq!(byte_to_unicode(b' '), 0x0120);
        assert_eq!(byte_to_unicode(b'A'), u32::from(b'A'));
        assert!(placeholders(2, BloodGridThw { t: 1, h: 3, w: 3 }).is_err());
    }

    #[test]
    fn blood_vlm_sha384_matches_rust_across_block_boundaries() {
        // 0..260+ byte lengths covering SHA-384's 112-byte padding and 128-byte block boundaries.
        for n in [0usize, 1, 27, 28, 29, 31, 32, 33, 63, 64, 65, 531] {
            let ids: Vec<u32> = (0..n)
                .map(|i| (i as u32).wrapping_mul(2654435761))
                .collect();
            let got: String = ids_sha384(&ids)
                .expect("blood sha384")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(
                got,
                crate::vlm::ids_sha384(&ids),
                "sha384 mismatch at len={n}"
            );
        }
    }
}

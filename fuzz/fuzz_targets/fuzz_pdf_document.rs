#![no_main]

use libfuzzer_sys::fuzz_target;
use sigil_multimodal::{ArtifactRef, PerceptionAdapter};
use sigil_perception::document::DocumentAdapter;

// Note: `check_pdf_nesting_bounds` in `sigil_perception::document::pdf` is `pub(crate)`
// inside a private module. Calling `DocumentAdapter::perceive` with `%PDF-` /
// `"application/pdf"` exercises `check_pdf_nesting_bounds` before `lopdf::Document::load_mem`.
fuzz_target!(|data: &[u8]| {
    let adapter = DocumentAdapter::default();

    let _ = adapter.perceive(&ArtifactRef {
        source_id: "fuzz-doc-raw".to_string(),
        bytes: data,
        media_type: None,
    });

    let mut pdf_bytes = Vec::with_capacity(5 + data.len());
    pdf_bytes.extend_from_slice(b"%PDF-");
    pdf_bytes.extend_from_slice(data);
    let _ = adapter.perceive(&ArtifactRef {
        source_id: "fuzz-doc-pdf".to_string(),
        bytes: &pdf_bytes,
        media_type: Some("application/pdf".to_string()),
    });
});

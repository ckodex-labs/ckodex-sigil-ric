use super::*;
use sigil_multimodal::ArtifactRef;

#[test]
fn pdf_nesting_guard_rejects_512_deep_array_without_stack_overflow() {
    let mut pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /X ".to_vec();
    pdf.extend(std::iter::repeat_n(b'[', 512));
    pdf.extend(std::iter::repeat_n(b']', 512));
    pdf.extend_from_slice(b" >>\nendobj\n%%EOF\n");

    let report = DocumentAdapter::default()
        .perceive(&ArtifactRef {
            source_id: "pdf-nested-512".to_string(),
            bytes: &pdf,
            media_type: Some("application/pdf".to_string()),
        })
        .expect("perceive must fail closed cleanly without stack overflow");

    assert!(
        report
            .properties
            .iter()
            .any(|(k, v)| { k.ends_with(".pdf_nesting_guard") && v == "rejected" })
    );
    assert!(
        report.properties.iter().any(|(k, v)| {
            k.ends_with(".warning") && v.contains("exceeds MAX_PDF_NESTING_DEPTH")
        })
    );
    let channel = &report.channels[0];
    assert_eq!(channel.channel_kind, ChannelKind::Metadata);
    assert!(channel.truncated);
    assert!(channel.content.contains("pdf_nesting_warning ="));
}

#[test]
fn check_pdf_nesting_bounds_respects_strings_comments_and_dicts() {
    let mut at_limit = Vec::new();
    at_limit.extend(std::iter::repeat_n(b'[', MAX_PDF_NESTING_DEPTH));
    at_limit.extend(std::iter::repeat_n(b']', MAX_PDF_NESTING_DEPTH));
    assert_eq!(
        check_pdf_nesting_bounds(&at_limit, MAX_PDF_NESTING_DEPTH),
        Ok(MAX_PDF_NESTING_DEPTH)
    );

    let mut over_dict = Vec::new();
    over_dict.extend(
        std::iter::repeat_n(b"<<", MAX_PDF_NESTING_DEPTH + 1)
            .flatten()
            .copied(),
    );
    assert_eq!(
        check_pdf_nesting_bounds(&over_dict, MAX_PDF_NESTING_DEPTH),
        Err(MAX_PDF_NESTING_DEPTH + 1)
    );

    let mut masked = b"% ".to_vec();
    masked.extend(std::iter::repeat_n(b'[', 512));
    masked.extend_from_slice(b"\n<< /Literal (escaped \\) ");
    masked.extend(std::iter::repeat_n(b'[', 512));
    masked.extend_from_slice(b") >>\n");
    assert_eq!(
        check_pdf_nesting_bounds(&masked, MAX_PDF_NESTING_DEPTH),
        Ok(1)
    );
}

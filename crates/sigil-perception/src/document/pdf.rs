//! PDF text extraction and structural nesting bounds for `DocumentAdapter`.

use sigil_multimodal::{ChannelKind, ExtractedChannel};

/// Maximum `[`/`]` array and `<<`/`>>` dictionary nesting depth permitted
/// before calling `lopdf::Document::load_mem` (compensating control for
/// RUSTSEC-2026-0187: unbounded parser recursion in `lopdf <= 0.41`).
pub(crate) const MAX_PDF_NESTING_DEPTH: usize = 64;

fn skip_pdf_string_literal(bytes: &[u8], start: usize) -> usize {
    let mut paren_depth = 1usize;
    let mut i = start + 1;
    while i < bytes.len() && paren_depth > 0 {
        match bytes[i] {
            b'\\' => i = (i + 2).min(bytes.len()),
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    i
}

fn skip_pdf_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
        i += 1;
    }
    i
}

/// Bounded pre-parse structural check tracking PDF array (`[`/`]`) and
/// dictionary (`<<`/`>>`) nesting depth while ignoring `(...)` string literals
/// and `%` comments. Returns `Ok(max_seen)` when depth stays within
/// `max_depth`, or `Err(depth)` as soon as nesting exceeds `max_depth`.
pub(crate) fn check_pdf_nesting_bounds(bytes: &[u8], max_depth: usize) -> Result<usize, usize> {
    let mut depth = 0usize;
    let mut max_seen = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => i = skip_pdf_string_literal(bytes, i),
            b'%' => i = skip_pdf_comment(bytes, i),
            b'[' => {
                depth += 1;
                max_seen = max_seen.max(depth);
                if depth > max_depth {
                    return Err(depth);
                }
                i += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                depth += 1;
                max_seen = max_seen.max(depth);
                if depth > max_depth {
                    return Err(depth);
                }
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                depth = depth.saturating_sub(1);
                i += 2;
            }
            _ => i += 1,
        }
    }
    Ok(max_seen)
}

/// PDF text extraction using `lopdf` for proper content-stream decoding.
///
/// `lopdf` handles:
/// - FlateDecode-compressed content streams (decompresses before parsing).
/// - Content stream operators (Tj, TJ, BT/ET, etc.).
/// - Font encoding and ToUnicode CMap resolution.
/// - Object streams (PDF 1.5+).
///
/// Before invoking `lopdf::Document::load_mem`, [`check_pdf_nesting_bounds`]
/// verifies that `[`/`]` and `<<`/`>>` nesting does not exceed
/// [`MAX_PDF_NESTING_DEPTH`]; deeply nested inputs fail closed without calling
/// `lopdf`. If `lopdf` cannot parse an otherwise-bounded document (corrupt,
/// encrypted with non-empty password, or unsupported features), the function
/// falls back to basic string scanning and sets `truncated = true`.
///
/// **Known limitations** (per lopdf issue #330, 2024-10):
/// - Some CID fonts with non-standard ToUnicode CMaps may fail to parse.
/// - Reading order is not reconstructed (text extracted in stream order).
/// - Encrypted PDFs with non-empty passwords are not decrypted.
pub(super) fn extract_pdf_text(
    bytes: &[u8],
    adapter_id: &str,
) -> (Vec<(String, String)>, Vec<ExtractedChannel>) {
    let mut extra_props = Vec::new();
    let (text, truncated, page_count, rejection_note) = match check_pdf_nesting_bounds(
        bytes,
        MAX_PDF_NESTING_DEPTH,
    ) {
        Err(depth) => {
            let note = format!(
                "pdf nesting depth {depth} exceeds MAX_PDF_NESTING_DEPTH ({MAX_PDF_NESTING_DEPTH}); skipped lopdf"
            );
            extra_props.push((format!("{adapter_id}.warning"), note.clone()));
            extra_props.push((
                format!("{adapter_id}.pdf_nesting_guard"),
                "rejected".to_string(),
            ));
            (String::new(), true, 0, Some(note))
        }
        Ok(_) => {
            let (t, tr, pc) = match lopdf::Document::load_mem(bytes) {
                Ok(doc) => extract_pdf_text_via_lopdf(&doc),
                Err(_) => (extract_pdf_text_fallback(bytes), true, 0),
            };
            (t, tr, pc, None)
        }
    };

    let char_count = text.chars().count();
    let mut properties = vec![
        (format!("{adapter_id}.char_count"), char_count.to_string()),
        (format!("{adapter_id}.format"), "pdf".to_string()),
        (format!("{adapter_id}.truncated"), truncated.to_string()),
        (format!("{adapter_id}.pages"), page_count.to_string()),
    ];
    properties.extend(extra_props);

    let channel = build_pdf_channel(
        adapter_id,
        text,
        truncated,
        page_count,
        rejection_note.as_deref(),
    );
    (properties, vec![channel])
}

fn build_pdf_channel(
    adapter_id: &str,
    text: String,
    truncated: bool,
    page_count: usize,
    rejection_note: Option<&str>,
) -> ExtractedChannel {
    if !text.is_empty() {
        return ExtractedChannel {
            channel_kind: ChannelKind::TextLayer,
            content: text,
            extractor: crate::in_process_identity(
                format!("{adapter_id}/pdf-text"),
                "lopdf/0.36",
                &[],
            ),
            confidence: Some(if truncated { 0.6 } else { 0.85 }),
            truncated,
        };
    }
    let mut content =
        format!("pdf_text_extracted = 0\npdf_pages = {page_count}\npdf_truncated = {truncated}\n");
    if let Some(note) = rejection_note {
        content.push_str(&format!("pdf_nesting_warning = {note}\n"));
    }
    ExtractedChannel {
        channel_kind: ChannelKind::Metadata,
        content,
        extractor: crate::in_process_identity(
            format!("{adapter_id}/pdf-header"),
            "lopdf/0.36",
            &[],
        ),
        confidence: None,
        truncated: true,
    }
}

/// Extract text from a loaded lopdf Document using `extract_text`.
/// Returns (text, truncated, page_count). If `extract_text` fails on
/// some pages, the partial text is returned with `truncated = true`.
pub(crate) fn extract_pdf_text_via_lopdf(doc: &lopdf::Document) -> (String, bool, usize) {
    let pages = doc.get_pages();
    let page_count = pages.len();
    if page_count == 0 {
        return (String::new(), true, 0);
    }
    let page_numbers: Vec<u32> = pages.keys().cloned().collect();
    // extract_text returns an error if ANY page fails; we still get
    // partial text from successful pages in the Ok variant.
    match doc.extract_text(&page_numbers) {
        Ok(text) => (text, false, page_count),
        Err(_) => {
            // Try page-by-page to salvage partial text; any failed page marks truncated.
            let (text, _any_ok, all_ok) = extract_pdf_text_page_by_page(doc, &page_numbers);
            (text, !all_ok, page_count)
        }
    }
}

/// Fallback: extract text page-by-page, salvaging partial results.
/// Returns `(text, any_ok, all_ok)`.
pub(crate) fn extract_pdf_text_page_by_page(
    doc: &lopdf::Document,
    page_numbers: &[u32],
) -> (String, bool, bool) {
    let mut text = String::new();
    let mut any_ok = false;
    let mut all_ok = true;
    for &page_num in page_numbers {
        match doc.extract_text(&[page_num]) {
            Ok(page_text) => {
                text.push_str(&page_text);
                text.push('\n');
                any_ok = true;
            }
            Err(_) => {
                all_ok = false;
            }
        }
    }
    (text, any_ok, all_ok)
}

/// Basic fallback: scan raw bytes for PDF string literals.
/// Used only when lopdf cannot parse the document (corrupt, encrypted,
/// or unsupported). This is a best-effort heuristic, not a real parser.
pub(crate) fn extract_pdf_text_fallback(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let mut text = String::new();
    let mut in_string = false;
    let mut current = String::new();
    let mut escape = false;

    for ch in raw.chars() {
        if escape {
            current.push(ch);
            escape = false;
            continue;
        }
        match ch {
            '\\' => escape = true,
            '(' if !in_string => {
                in_string = true;
                current.clear();
            }
            ')' if in_string => {
                in_string = false;
                if !current.is_empty() {
                    text.push_str(&current);
                    text.push(' ');
                }
            }
            _ if in_string => current.push(ch),
            _ => {}
        }
    }

    text.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ' || *c == '\n')
        .collect()
}

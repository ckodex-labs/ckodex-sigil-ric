//! Virtual-window repaint, UTF-8 degradation, mode, and overflow tests.

use super::*;

#[test]
fn repaint_overwrite_pattern_detected() {
    // erase-line + rewind + rewrite — canonical repaint idiom. The
    // window compares the row's pre-erase content against what it
    // ends showing, so evidence carries both representations.
    let seqs = scan(b"ran: apt install\x1b[2K\x1b[Gran: apt update");
    let p = pattern(&seqs);
    assert_eq!(
        p.kind,
        TerminalSequenceKind::Pattern {
            name: "repaint_overwrite".into()
        }
    );
    // span: first shown byte (0) through the forged run's last byte
    assert_eq!(p.byte_range, ByteRange::new(0, 38));
    assert_eq!(
        p.detail,
        "repaint: \"ran: apt install\" → \"ran: apt update\""
    );
}

#[test]
fn repaint_displaced_rewrite_detected() {
    // cursor-up + erase + rewrite at a different column — FORGED lands
    // on untouched cells while the erased "line1" diverges; the
    // per-row snapshot path catches what per-cell compares cannot.
    let seqs = scan(b"line1\nline2\x1b[1A\x1b[2KFORGED");
    let p = pattern(&seqs);
    assert_eq!(p.detail, "repaint: \"line1\" → \"FORGED\"");
}

#[test]
fn repaint_cursor_back_overwrite() {
    // no erase needed — writing different bytes over shown cells
    // diverges (cursor-back alone opens the window)
    let seqs = scan(b"abc\x1b[3DXY");
    let p = pattern(&seqs);
    assert_eq!(p.detail, "repaint: \"ab\" → \"XY\"");
    assert_eq!(p.byte_range, ByteRange::new(0, 9));
}

#[test]
fn repaint_backspace_overstrike() {
    let seqs = scan(b"ab\x08X");
    let p = pattern(&seqs);
    assert_eq!(p.detail, "repaint: \"b\" → \"X\"");
    assert_eq!(p.byte_range, ByteRange::new(1, 4));
}

#[test]
fn repaint_survives_scroll_eviction() {
    // the divergent row scrolls out of the 48-row window — evaluated
    // at eviction, the finding is still reported
    let mut input = b"shown\x1b[2K\rforged".to_vec();
    input.extend(std::iter::repeat_n(b'\n', 60));
    let seqs = scan(&input);
    let p = pattern(&seqs);
    assert_eq!(p.detail, "repaint: \"shown\" → \"forged\"");
}

#[test]
fn window_bounded_under_long_stream() {
    // ~1.2MB of lines with a repaint at the start — the window is
    // bounded, the scan completes, the evicted finding survives
    let mut input = b"shown\x1b[2K\rforged".to_vec();
    for _ in 0..120_000 {
        input.extend_from_slice(b"more text\n");
    }
    let seqs = scan(&input);
    assert!(seqs.iter().any(
        |s| matches!(&s.kind, TerminalSequenceKind::Pattern { name } if name == "repaint_overwrite")
    ));
}

#[test]
fn repaint_pattern_negatives() {
    // erase with no following text — capability only, no pattern
    assert!(no_pattern(&scan(b"text\x1b[2K")));
    // partial erase with no following text — capability only, no pattern
    assert!(no_pattern(&scan(b"hello world\x1b[6D\x1b[K")));
    // erase then newline then text — the erased row ends blank
    assert!(no_pattern(&scan(b"x\x1b[2K\ny")));
    // SGR color then text — not a repaint trigger
    assert!(no_pattern(&scan(b"a\x1b[31mred")));
    // erase of an already-blank row, then text — nothing diverged
    assert!(no_pattern(&scan(b"\x1b[2Khello")));
    // cursor-back + byte-identical rewrite — net-zero divergence
    assert!(no_pattern(&scan(b"abc\x1b[3Dabc")));
    // erase + byte-identical rewrite — display restored exactly
    assert!(no_pattern(&scan(b"ab\x1b[2K\rab")));
    // partial erase + byte-identical rewrite — display restored exactly
    assert!(no_pattern(&scan(b"hello world\x1b[5D\x1b[Kworld")));
}

#[test]
fn repaint_epoch_evasion_caught() {
    // A → erase → B → erase → A: the transient B was displayed, but
    // the final row equals the first snapshot — a first-snapshot-only
    // model stays silent. Per-epoch eval catches both divergent
    // transitions (A→B at the second erase, B→A at end-of-stream).
    let seqs = scan(b"A\x1b[2K\rB\x1b[2K\rA");
    assert_eq!(
        pattern_names(&seqs),
        ["repaint_overwrite", "repaint_overwrite"]
    );
}

#[test]
fn nonascii_row_rewrite_is_degraded() {
    // 0xC3 0xBC = 'ü': two byte-cells where a terminal sees one glyph
    // — positions desync, so the overwrite is quarantined, not
    // reported as a precise repaint.
    let seqs = scan(b"\xc3\xbcab\x1b[4DXY");
    let names = pattern_names(&seqs);
    assert_eq!(names, ["window_degraded"]);
    assert_eq!(
        named_pattern(&seqs, "window_degraded").detail,
        "non-ASCII content overwritten — byte-cell tracking unreliable"
    );
}

#[test]
fn nonascii_flag_clears_when_row_blanked() {
    // after the flagged row is erased blank, later ASCII-only
    // divergence reports precisely again
    let seqs = scan(b"\xc3\xbc\x1b[2K\rab\x1b[2DXY");
    let names = pattern_names(&seqs);
    assert!(names.contains(&"window_degraded"), "{names:?}");
    assert!(names.contains(&"repaint_overwrite"), "{names:?}");
}

#[test]
fn ris_resets_display_but_keeps_prior_findings() {
    // repaint before RIS still reports; content after RIS starts
    // from a clean screen so nothing diverges
    let seqs = scan(b"ab\x1b[2K\rXY\x1bczz");
    assert_eq!(pattern_names(&seqs), ["repaint_overwrite"]);
}

#[test]
fn insert_mode_shifts_instead_of_overwriting() {
    // IRM on: X/Y push the row tail right — no cell is overwritten,
    // so no repaint; the same bytes with IRM off diverge
    assert_eq!(
        pattern_names(&scan(b"abcd\x1b[4D\x1b[4hXY\x1b[4l")),
        Vec::<&str>::new()
    );
    assert_eq!(
        pattern_names(&scan(b"abcd\x1b[4DXY")),
        ["repaint_overwrite"]
    );
}

#[test]
fn decawm_off_overstrikes_last_cell() {
    // DECAWM off: no pending wrap — writes at the last column stack
    // onto the same cell (each an overwrite)
    let mut input = vec![b'x'; 200];
    input.extend_from_slice(b"\x1b[?7lyz");
    let seqs = scan(&input);
    let p = pattern(&seqs);
    assert_eq!(p.detail, "repaint: \"xy\" → \"yz\"");
}

#[test]
fn sec_audit_high_03_lineshift_large_count_no_underflow() {
    // 24-row default window: count = 48 exceeds bottom row index (23).
    // Prior to fix, `bottom - n` underflowed usize and panicked.
    let _ = scan(b"\x1b[48L");
    let _ = scan(b"\x1b[48M");
    let _ = scan(b"\x1b[48S");
    let _ = scan(b"\x1b[48T");
}

#[test]
fn valid_utf8_punctuation_emoji_and_cyrillic_do_not_trigger_c1_but_utf8_c1_does() {
    assert_eq!(scan("‘hello’ “world” 😀 Привет ќ".as_bytes()), Vec::new());

    // Multi-line normal scrolling of benign UTF-8 across >48 rows must also avoid
    // false-positive window_degraded markers.
    let mut multiline = String::new();
    for i in 0..60 {
        multiline.push_str(&format!("строка {i} 😀\r\n"));
    }
    assert_eq!(scan(multiline.as_bytes()), Vec::new());

    let c1_csi = scan("\u{009B}31mred".as_bytes());
    assert_eq!(c1_csi.len(), 1);
    assert!(matches!(
        &c1_csi[0].kind,
        TerminalSequenceKind::Csi { command } if command == "sgr"
    ));

    // UTF-8 C1 ST inside OSC does not misread Cyrillic 'ќ' (D1 9C), and still terminates on U+009C.
    let c1_osc = scan("\u{009D}2;title \u{045C}\u{009C}rest".as_bytes());
    assert_eq!(c1_osc.len(), 1);
    assert_eq!(osc_command(&c1_osc, 0), "change_window_title");
}

#[test]
fn sgr_conceal_handles_leading_zero_and_skips_256_color_index_8() {
    let conceal = scan(b"\x1b[08mhidden\x1b[0m");
    assert!(matches!(
        &conceal[0].kind,
        TerminalSequenceKind::Csi { command } if command == "sgr_conceal"
    ));

    let fg_256 = scan(b"\x1b[38;5;8mtext");
    assert!(matches!(
        &fg_256[0].kind,
        TerminalSequenceKind::Csi { command } if command == "sgr"
    ));

    let bg_colon = scan(b"\x1b[48:5:8mtext");
    assert!(matches!(
        &bg_colon[0].kind,
        TerminalSequenceKind::Csi { command } if command == "sgr"
    ));
}

#[test]
fn window_overflow_emits_window_degraded_marker() {
    // Emit >128 distinct single-line overwrites so MAX_FINDINGS triggers.
    let mut payload = Vec::new();
    for row in 0..135usize {
        payload.extend_from_slice(format!("line{row:03}\rnew_{row:03}\r\n").as_bytes());
    }
    let seqs = scan(&payload);
    assert!(
        seqs.iter().any(|s| matches!(
            &s.kind,
            TerminalSequenceKind::Pattern { name } if name == "window_degraded"
        )),
        "expected window_degraded marker when MAX_FINDINGS cap is reached, got len={} tail={:?}",
        seqs.len(),
        seqs.last()
    );
}

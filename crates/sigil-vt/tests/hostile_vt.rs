use sigil_core::terminal::{TerminalSequence, TerminalSequenceKind, TerminalSequenceScanner};
use sigil_vt::VtScanner;
use std::panic::AssertUnwindSafe;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % bound as u64) as usize
    }
}

fn scan_and_check_bounds(scanner: &VtScanner, label: &str, bytes: &[u8]) -> Vec<TerminalSequence> {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| scanner.scan(bytes)));
    let sequences = result
        .unwrap_or_else(|_| panic!("VtScanner panicked on {label}"))
        .unwrap_or_else(|err| panic!("VtScanner returned error on {label}: {err}"));

    for (idx, seq) in sequences.iter().enumerate() {
        assert!(
            seq.byte_range.start <= seq.byte_range.end,
            "{label} seq #{idx}: inverted range {:?}",
            seq.byte_range
        );
        assert!(
            seq.byte_range.end <= bytes.len(),
            "{label} seq #{idx}: range {:?} exceeds len {}",
            seq.byte_range,
            bytes.len()
        );
    }
    sequences
}

#[test]
fn unterminated_sequences_and_lone_introducers_stay_bounded() {
    let scanner = VtScanner::new();
    let cases: [(&str, &[u8]); 14] = [
        ("empty", b""),
        ("lone_esc", b"\x1b"),
        ("esc_intermediates", b"\x1b ("),
        ("unterminated_csi", b"\x1b[1;2;3"),
        ("unterminated_c1_csi", b"\x9b12;34"),
        ("unterminated_utf8_csi", "\u{009b}12;34".as_bytes()),
        ("unterminated_osc", b"\x1b]52;c;SGVsbG8="),
        ("unterminated_c1_osc", b"\x9d0;window title"),
        (
            "unterminated_utf8_osc",
            "\u{009d}8;id=1;https://x".as_bytes(),
        ),
        ("unterminated_dcs", b"\x1bP1$q\x1b"),
        ("unterminated_c1_dcs", b"\x90payload"),
        ("unterminated_apc", b"\x1b_Gi=1,a=T;AAAA"),
        ("unterminated_pm", b"\x1b^privacy message"),
        ("unterminated_sos", b"\x1bXsos string\x98raw"),
    ];

    for (label, bytes) in cases {
        let seqs = scan_and_check_bounds(&scanner, label, bytes);
        if !bytes.is_empty() {
            assert!(
                !seqs.is_empty(),
                "{label} should emit at least one sequence"
            );
        }
    }
}

#[test]
fn huge_numeric_parameters_and_extreme_cursor_jumps_do_not_panic() {
    let scanner = VtScanner::new();
    let mut long_semicolons = b"\x1b[".to_vec();
    long_semicolons.extend(std::iter::repeat_n(b';', 2048));
    long_semicolons.push(b'm');

    let mut huge_digit_param = b"\x1b[".to_vec();
    huge_digit_param.extend(std::iter::repeat_n(b'9', 512));
    huge_digit_param.extend_from_slice(b";4294967295;65536H");

    let cases: [(&str, &[u8]); 9] = [
        ("huge_cup", b"\x1b[65535;65535H"),
        ("zero_cup", b"\x1b[0;0H"),
        (
            "huge_relative",
            b"\x1b[65535A\x1b[65535B\x1b[65535C\x1b[65535D",
        ),
        ("huge_scroll", b"\x1b[999999S\x1b[999999T\x1b[65535;1r"),
        ("decom_extreme", b"\x1b[?6h\x1b[5;20r\x1b[65535;65535Hwrite"),
        (
            "declrmm_sgr",
            b"\x1b[?69h\x1b[s\x1b[38;2;999999;999999;999999m",
        ),
        (
            "huge_osc_selector",
            b"\x1b]99999999999999999999;payload\x07",
        ),
        ("many_semicolons", &long_semicolons),
        ("huge_digits", &huge_digit_param),
    ];

    for (label, bytes) in cases {
        let seqs = scan_and_check_bounds(&scanner, label, bytes);
        assert!(!seqs.is_empty(), "{label} should emit sequences");
    }
}

#[test]
fn erase_and_overwrite_repaint_floods_trigger_bounded_findings() {
    let scanner = VtScanner::new();
    let mut flood = Vec::new();
    for i in 0..300u16 {
        let row = (i % 48) + 1;
        let col = (i % 190) + 1;
        flood.extend_from_slice(format!("\x1b[{row};{col}HAAAAAAAAAA").as_bytes());
        flood.extend_from_slice(format!("\x1b[{row};{col}HBBBBBBBBBB").as_bytes());
        flood.extend_from_slice(b"\x1b[2K\x1b[1J\x1b[5X\x1b[3P\x1b[2@\x1b[1L\x1b[1M");
        if i % 50 == 0 {
            flood.extend_from_slice(b"\x1b[?1049h\xc3\xa9\x1b[?1049l");
        }
    }

    let seqs = scan_and_check_bounds(&scanner, "repaint_flood", &flood);
    assert!(
        seqs.iter().any(|s| matches!(
            &s.kind,
            TerminalSequenceKind::Pattern { name }
                if name == "repaint_overwrite" || name == "window_degraded"
        )),
        "expected semantic repaint or window_degraded pattern in flood"
    );
}

#[test]
fn five_hundred_seeded_random_binary_streams_never_panic_or_violate_bounds() {
    let scanner = VtScanner::new();
    let mut rng = SplitMix64(0x5167_7777_DEAD_BEEF);
    let vt_tokens: &[u8] = b"\x1b[]P_^X\x07\x90\x98\x9b\x9c\x9d\x9e\x9f\xc2;0123456789?HmJKA\\";

    for case_idx in 0..500 {
        let len = rng.next_usize(512);
        let mut bytes = Vec::with_capacity(len);
        let vt_biased = case_idx % 2 == 1;
        for _ in 0..len {
            if vt_biased && rng.next_usize(3) == 0 {
                let pick = rng.next_usize(vt_tokens.len());
                bytes.push(vt_tokens[pick]);
            } else {
                bytes.push(rng.next_u64() as u8);
            }
        }
        scan_and_check_bounds(&scanner, &format!("rand-{case_idx}"), &bytes);
    }
}

#[test]
fn multibyte_utf8_wide_emoji_and_graphemes_detect_overwrite_without_panic() {
    let scanner = VtScanner::new();
    // 4-byte emoji (continuation bytes 0x9F 0x98 0x80) overwritten at col 1
    let emoji_overwrite = "😀\x1b[2GX".as_bytes();
    let seqs = scan_and_check_bounds(&scanner, "emoji_col1", emoji_overwrite);
    assert!(
        seqs.iter().any(|s| matches!(
            &s.kind,
            TerminalSequenceKind::Pattern { name } if name == "window_degraded"
        )),
        "expected window_degraded when overwriting inside wide emoji: {seqs:?}"
    );

    // Combining grapheme + ZWJ sequence + CJK erased and rewritten
    let grapheme_erase = "e\u{0301}👩\u{200D}🔬中文\x1b[2K\rforged".as_bytes();
    let seqs = scan_and_check_bounds(&scanner, "grapheme_erase", grapheme_erase);
    assert!(seqs.iter().any(|s| matches!(
        &s.kind,
        TerminalSequenceKind::Pattern { name } if name == "window_degraded"
    )));

    // UTF-8 C1 NEL (U+0085) and malformed/truncated UTF-8 never panic or misbehave
    let invalid = b"\xc2\x85\xf0\xc3 \xed\xa0\x80\xf4\x90\x80\x80ok";
    scan_and_check_bounds(&scanner, "invalid_utf8", invalid);
}

#[test]
fn huge_csi_99999999_saturates_safely_and_clamps_ech_to_row() {
    let scanner = VtScanner::new();
    // Huge CUB (99999999D) must saturate back to col 0 and catch overwrite
    let cub_forged = b"allow\x1b[99999999Dforge";
    let seqs = scan_and_check_bounds(&scanner, "huge_cub_forged", cub_forged);
    assert!(seqs.iter().any(|s| matches!(
        &s.kind,
        TerminalSequenceKind::Pattern { name } if name == "repaint_overwrite"
    ) && s.detail == "repaint: \"allow\" → \"forge\""));

    // Huge ECH (99999999X) on row 0 must NOT erase row 1
    let ech_row_clamp = b"row0\nrow1\x1b[1;3H\x1b[99999999X";
    let seqs = scan_and_check_bounds(&scanner, "huge_ech_clamp", ech_row_clamp);
    assert!(
        !seqs
            .iter()
            .any(|s| matches!(&s.kind, TerminalSequenceKind::Pattern { .. })),
        "huge ECH on row 0 should not bleed into row 1: {seqs:?}"
    );

    // Zero-count scroll/line shifts & 99999999 across all cursor/shift ops
    let extreme = b"\x1b[0S\x1b[0T\x1b[0L\x1b[0M\x1b[99999999S\x1b[99999999T\
                    \x1b[99999999L\x1b[99999999M\x1b[99999999P\x1b[99999999@\
                    \x1b[99999999;99999999r\x1b[99999999;99999999H";
    scan_and_check_bounds(&scanner, "extreme_99999999", extreme);

    // Huge SGR semicolon sequence stays bounded in memory/detail length
    let mut huge_sgr = b"\x1b[".to_vec();
    huge_sgr.extend(std::iter::repeat_n(b';', 131_072));
    huge_sgr.extend_from_slice(b"8m");
    let seqs = scan_and_check_bounds(&scanner, "huge_sgr_128k", &huge_sgr);
    assert_eq!(seqs.len(), 1);
    assert!(
        seqs[0].detail.len() < 256,
        "detail len={}",
        seqs[0].detail.len()
    );
}

#[test]
fn unbounded_osc_100kib_without_st_stays_linear_and_bounded() {
    let scanner = VtScanner::new();
    let mut osc52 = b"\x1b]52;c;".to_vec();
    osc52.resize(osc52.len() + 128 * 1024, b'A');
    let seqs = scan_and_check_bounds(&scanner, "osc52_128k_unterminated", &osc52);
    assert_eq!(seqs.len(), 1);
    assert_eq!(seqs[0].byte_range.start, 0);
    assert_eq!(seqs[0].byte_range.end, osc52.len());
    assert!(matches!(
        &seqs[0].kind,
        TerminalSequenceKind::Osc { command } if command == "clipboard_contents"
    ));

    // 128 KiB selector of '9's with no ';' and no ST
    let mut huge_sel = b"\x1b]".to_vec();
    huge_sel.resize(huge_sel.len() + 128 * 1024, b'9');
    let seqs = scan_and_check_bounds(&scanner, "osc_128k_selector", &huge_sel);
    assert_eq!(seqs.len(), 1);
    assert!(matches!(
        &seqs[0].kind,
        TerminalSequenceKind::Osc { command } if command == "unclassified"
    ));
}

#[test]
fn erase_overwrite_epochs_dch_and_no_erase_flood_are_caught_and_bounded() {
    let scanner = VtScanner::new();
    // Shrinking epoch must not carry stale suffix ("BAAA") into next epoch
    let shrink_epochs = b"AAAA\x1b[2K\rB\x1b[2K\rC";
    let seqs = scan_and_check_bounds(&scanner, "shrink_epochs", shrink_epochs);
    let details: Vec<&str> = seqs
        .iter()
        .filter_map(|s| match &s.kind {
            TerminalSequenceKind::Pattern { name } if name == "repaint_overwrite" => {
                Some(s.detail.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        details,
        ["repaint: \"AAAA\" → \"B\"", "repaint: \"B\" → \"C\""]
    );

    // DCH + rewrite caught as repaint_overwrite
    let dch_forged = b"allow\x1b[5D\x1b[5Pforged";
    let seqs = scan_and_check_bounds(&scanner, "dch_forged", dch_forged);
    assert!(
        seqs.iter()
            .any(|s| s.detail == "repaint: \"allow\" → \"forged\"")
    );

    // Partial EL with rewrite captures full pre-erase row
    let partial_el = b"hello world\x1b[5D\x1b[Kevil!";
    let seqs = scan_and_check_bounds(&scanner, "partial_el_rewrite", partial_el);
    assert!(
        seqs.iter()
            .any(|s| s.detail == "repaint: \"hello world\" → \"hello evil!\"")
    );

    // 50,000 repeated cell overwrites without any erase/scroll stay bounded
    let mut no_erase_flood = Vec::with_capacity(50_000 * 2);
    for i in 0..50_000usize {
        no_erase_flood.push(b'\r');
        no_erase_flood.push(if i % 2 == 0 { b'a' } else { b'b' });
    }
    let seqs = scan_and_check_bounds(&scanner, "no_erase_overwrite_flood", &no_erase_flood);
    assert!(!seqs.is_empty() && seqs.len() <= 129, "len={}", seqs.len());
}

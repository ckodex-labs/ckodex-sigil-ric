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

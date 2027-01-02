//! Zero-dependency terminal-scanner microbenchmarks for `sigil-vt`.

#[path = "../../../bench/rust_harness.rs"]
mod harness;

use harness::{bench, print_reports};
use sigil_core::terminal::TerminalSequenceScanner;
use sigil_vt::VtScanner;

fn plain_ascii(len: usize) -> Vec<u8> {
    let unit = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ  \n";
    unit.iter().copied().cycle().take(len).collect()
}

fn ansi_sgr_colored(target_len: usize) -> Vec<u8> {
    let unit = b"\x1b[32mPASS\x1b[0m \x1b[1;34mmodule::case\x1b[0m ok\n";
    let mut out = Vec::with_capacity(target_len + unit.len());
    while out.len() < target_len {
        out.extend_from_slice(unit);
    }
    out.truncate(target_len);
    out
}

fn repaint_attack() -> Vec<u8> {
    let unit = b"echo hello world\x1b[2K\x1b[Grm -rf /tmp/example\n";
    unit.repeat(16)
}

fn osc_sequences() -> Vec<u8> {
    let unit = b"\x1b]8;;https://example.com\x07click\x1b]8;;\x07 \x1b]52;c;ZXZpbA==\x07\n";
    unit.repeat(16)
}

fn main() {
    let cfg = harness::parse_args();
    let scanner = VtScanner::new();
    let plain = plain_ascii(4096);
    let colored = ansi_sgr_colored(4096);
    let repaint = repaint_attack();
    let osc = osc_sequences();
    let cases = [
        ("vt/plain_ascii_4KB", plain.as_slice()),
        ("vt/ansi_sgr_colored_4KB", colored.as_slice()),
        ("vt/screen_repaint_attack", repaint.as_slice()),
        ("vt/osc_hyperlink_and_clipboard", osc.as_slice()),
    ];
    let mut reports = Vec::new();
    for (name, bytes) in cases {
        if let Some(r) = bench(&cfg, name, bytes.len(), || {
            scanner.scan(bytes).expect("scan succeeds").len()
        }) {
            reports.push(r);
        }
    }
    print_reports("sigil-vt", &cfg, &reports);
}

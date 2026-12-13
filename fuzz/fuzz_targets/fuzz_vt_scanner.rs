#![no_main]

use libfuzzer_sys::fuzz_target;
use sigil_core::terminal::{TerminalSequenceScanner, detect_terminal_escapes};
use sigil_vt::VtScanner;

fuzz_target!(|data: &[u8]| {
    let scanner = VtScanner::new();
    if let Ok(sequences) = scanner.scan(data) {
        let _ = detect_terminal_escapes(&sequences, scanner.name(), 512);
    }
});

#![no_main]

use libfuzzer_sys::fuzz_target;
use sigil_core::policy::{IntakePolicy, Mode, Policy};
use sigil_core::types::{ByteSegment, Provenance, TextSegment};
use sigil_core::{Sigil, Vocab};
use std::cell::OnceCell;

fn build_engine(mode: Mode) -> Sigil {
    let mut policy = Policy::default();
    policy.sigil.mode = mode;
    policy.intake = IntakePolicy::default();
    Sigil::new(Vocab::tiktoken("cl100k_base"), policy).expect("default policy is valid")
}

fuzz_target!(|data: &[u8]| {
    thread_local! {
        static ENGINES: OnceCell<(Sigil, Sigil)> = const { OnceCell::new() };
    }

    ENGINES.with(|cell| {
        let (monitor, strict) =
            cell.get_or_init(|| (build_engine(Mode::Monitor), build_engine(Mode::Strict)));

        let byte_segments = [ByteSegment {
            bytes: data,
            provenance: Provenance::User,
        }];
        let _ = monitor.process_bytes_segments(&byte_segments);
        let _ = strict.process_bytes_segments(&byte_segments);

        if let Ok(text) = std::str::from_utf8(data) {
            let _ = monitor.scan_text(text);
            let _ = strict.scan_text(text);
            let _ = strict.process_text_segments(&[TextSegment {
                text,
                provenance: Provenance::McpTool,
            }]);
        }
    });
});

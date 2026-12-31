//! `sigil-vt` — built-in [`TerminalSequenceScanner`] for the terminal-
//! escape detector (F2).
//!
//! Sequence *framing* (CSI/DCS/OSC/ESC spans, byte ranges) is a minimal
//! purpose-built lexer. OSC payload *classification* maps the command
//! selector (`Ps`) to a command name using a table derived from ghostty's
//! `osc.zig` state trie (pinned commit `a887df4`, reviewed against source).
//! Command names intentionally match ghostty's `Command` snake_case
//! spellings so `sigil-core`'s severity map stays aligned with the
//! upstream taxonomy. Alongside framing, a bounded virtual window
//! (`window.rs`) replays writes/moves/erases over a 200×48 cell grid so
//! repaint detection is *semantic*: it fires when the displayed byte
//! stream diverges from what a terminal would actually show, not when an
//! erase op is merely present.
//!
//! Boundary discipline: this crate extracts and classifies — `sigil-core`
//! owns severity mapping, evidence text, and verdicts. A `conformance`
//! cargo feature cross-checks this table against `libghostty-vt`'s
//! fuzzed parser (build-time cost: rust ≥1.90 + zig 0.15.2 + ghostty
//! source fetch — kept out of the default build).

use sigil_core::terminal::{TerminalSequence, TerminalSequenceKind, TerminalSequenceScanner};
use sigil_core::types::ByteRange;

#[cfg(feature = "blood-backend")]
pub mod blood_backend;
mod osc;
mod parser;
mod window;
use osc::osc_end;
use parser::{csi_span, decode_utf8_at};
#[allow(unused_imports)]
pub(crate) use parser::{digits, find_terminator};
use window::VirtualWindow;

pub(crate) const ESC: u8 = 0x1B;
const C1_DCS: u8 = 0x90;
const C1_SOS: u8 = 0x98;
const C1_CSI: u8 = 0x9B;
const C1_OSC: u8 = 0x9D;
const C1_PM: u8 = 0x9E;
const C1_APC: u8 = 0x9F;

/// Built-in VT sequence scanner (no emulator, no FFI).
#[derive(Default)]
pub struct VtScanner;

impl VtScanner {
    pub fn new() -> Self {
        Self
    }
}

impl TerminalSequenceScanner for VtScanner {
    fn name(&self) -> &str {
        "sigil-vt osc-table+window"
    }

    fn scan(&self, bytes: &[u8]) -> Result<Vec<TerminalSequence>, String> {
        Ok(run(bytes).0)
    }
}

/// The shared byte walk: frame sequences, feed the virtual window,
/// emit classified sequences + window findings. The window is
/// returned so the conformance lane can inspect final grid state.
fn run(bytes: &[u8]) -> (Vec<TerminalSequence>, VirtualWindow) {
    let mut out = Vec::new();
    // Side-structure: the virtual window replays writes/moves/erases
    // so divergence is *semantic* — a repaint finding fires when a
    // cell's displayed byte is overwritten, not when an erase op is
    // merely present.
    let mut win = VirtualWindow::new();
    let mut i = 0;
    while i < bytes.len() {
        i = match bytes[i] {
            ESC if i + 1 < bytes.len() => esc_dispatch(bytes, i, &mut win, &mut out),
            ESC => {
                out.push(seq(
                    i,
                    i + 1,
                    TerminalSequenceKind::Escape,
                    "lone ESC".into(),
                ));
                i + 1
            }
            b if b >= 0x80 => high_byte_dispatch(bytes, i, b, &mut win, &mut out),
            b => {
                feed_plain(b, i, &mut win);
                i + 1
            }
        };
    }
    for (range, name, detail) in win.finish() {
        out.push(seq(
            range.start,
            range.end,
            TerminalSequenceKind::Pattern { name: name.into() },
            detail,
        ));
    }
    (out, win)
}

fn high_byte_dispatch(
    bytes: &[u8],
    i: usize,
    b: u8,
    win: &mut VirtualWindow,
    out: &mut Vec<TerminalSequence>,
) -> usize {
    match decode_utf8_at(&bytes[i..]) {
        Some(('\u{009B}', len)) => csi_span(bytes, i + len, i, win, out),
        Some(('\u{009D}', len)) => osc_end(bytes, i + len, i, out),
        Some(('\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}', len)) => {
            st_end(bytes, i + len, i, out, TerminalSequenceKind::Dcs)
        }
        Some((ch, len)) => {
            if ch >= '\u{00A0}' {
                for (offset, &byte) in bytes[i..i + len].iter().enumerate() {
                    win.write(byte, i + offset);
                }
            }
            i + len
        }
        None => match b {
            C1_CSI => csi_span(bytes, i + 1, i, win, out),
            C1_OSC => osc_end(bytes, i + 1, i, out),
            C1_DCS | C1_SOS | C1_PM | C1_APC => {
                st_end(bytes, i + 1, i, out, TerminalSequenceKind::Dcs)
            }
            _ => {
                feed_plain(b, i, win);
                i + 1
            }
        },
    }
}

/// Conformance-lane access to the window's post-scan grid state.
#[cfg(all(test, feature = "conformance"))]
pub(crate) fn scan_window(bytes: &[u8]) -> VirtualWindow {
    run(bytes).1
}

/// Dispatch on the byte after `ESC` (position `i`); returns the index
/// after the handled span.
fn esc_dispatch(
    bytes: &[u8],
    i: usize,
    win: &mut VirtualWindow,
    out: &mut Vec<TerminalSequence>,
) -> usize {
    match bytes[i + 1] {
        b'[' => csi_span(bytes, i + 2, i, win, out),
        b']' => osc_end(bytes, i + 2, i, out),
        b'P' => st_end(bytes, i + 2, i, out, TerminalSequenceKind::Dcs),
        b'X' | b'^' | b'_' => st_end(bytes, i + 2, i, out, TerminalSequenceKind::Escape),
        0x20..=0x2F => esc_intermediates(bytes, i, out),
        b => esc_single(b, i, win, out),
    }
}

/// ESC + intermediates + final: charset selects, DECALN, DECSASD —
/// they change what bytes render as, so they are quarantined as
/// unmodeled rather than leaking the final byte into the window.
fn esc_intermediates(bytes: &[u8], i: usize, out: &mut Vec<TerminalSequence>) -> usize {
    let mut j = i + 1;
    while j < bytes.len() && (0x20..=0x2F).contains(&bytes[j]) {
        j += 1;
    }
    if j < bytes.len() && (0x30..=0x7E).contains(&bytes[j]) {
        j += 1;
    }
    out.push(seq(
        i,
        j,
        TerminalSequenceKind::Escape,
        "ESC intermediates".into(),
    ));
    unmodeled(i, j, "ESC intermediates (charset/decsasd)", out);
    j
}

/// Single-ESC forms: display ops still drive the window; anything
/// else is quarantined.
fn esc_single(b: u8, i: usize, win: &mut VirtualWindow, out: &mut Vec<TerminalSequence>) -> usize {
    let modeled = match b {
        b'D' => {
            win.line_feed(); // IND
            true
        }
        b'E' => {
            win.next_line(); // NEL
            true
        }
        b'M' => {
            win.reverse_index(); // RI
            true
        }
        b'7' => {
            win.save_restore(true); // DECSC
            true
        }
        b'8' => {
            win.save_restore(false); // DECRC
            true
        }
        b'c' => {
            win.ris(); // RIS full reset
            true
        }
        b'=' | b'>' => true, // keypad modes — no display state
        _ => false,
    };
    out.push(seq(
        i,
        i + 2,
        TerminalSequenceKind::Escape,
        format!("ESC {}", printable(b)),
    ));
    if !modeled {
        unmodeled(i, i + 2, "ESC op", out);
    }
    i + 2
}

/// Feed a non-sequence byte to the window: C0 controls drive cursor
/// state, printable bytes write cells, everything else is ignored.
fn feed_plain(b: u8, pos: usize, win: &mut VirtualWindow) {
    match b {
        // Raw C1 bytes are NOT display ops: ghostty's stream parser
        // passes them to text handling (verified in the conformance
        // lane) — the ESC D/E/M forms are the interpreted ones.
        0x0A..=0x0C => win.line_feed(), // LF VT FF
        0x0D => win.carriage_return(),
        0x09 => win.tab(),
        0x08 => win.backspace(),
        _ if is_printable(b) => win.write(b, pos),
        _ => {}
    }
}

/// Quarantine finding: the byte stream exercised a display op the
/// window cannot faithfully replay — tracking beyond this point is
/// unreliable, so the op itself is reportable.
pub(crate) fn unmodeled(start: usize, end: usize, what: &str, out: &mut Vec<TerminalSequence>) {
    out.push(seq(
        start,
        end,
        TerminalSequenceKind::Pattern {
            name: "window_unmodeled".into(),
        },
        format!("{what}: display state beyond this point is untracked"),
    ));
}

/// Bytes that render as glyphs. Excludes C0/C1 controls (0x00–0x1F,
/// 0x7F, 0x80–0x9F); UTF-8 continuation/lead bytes (0xA0+) count.
fn is_printable(b: u8) -> bool {
    (0x20..0x7F).contains(&b) || b >= 0xA0
}

pub(crate) fn seq(
    start: usize,
    end: usize,
    kind: TerminalSequenceKind,
    detail: String,
) -> TerminalSequence {
    TerminalSequence {
        byte_range: ByteRange::new(start, end),
        kind,
        detail,
    }
}

/// Consume an ST-terminated sequence (OSC/DCS/SOS/PM/APC). Returns the
/// exclusive end; emits via `out`.
fn st_end(
    bytes: &[u8],
    i: usize,
    start: usize,
    out: &mut Vec<TerminalSequence>,
    kind: TerminalSequenceKind,
) -> usize {
    let (_, end) = find_terminator(bytes, i, false);
    out.push(seq(start, end, kind, "ST-terminated".into()));
    end
}

fn printable(b: u8) -> String {
    if (0x20..0x7F).contains(&b) {
        format!("'{}'", b as char)
    } else {
        format!("0x{b:02x}")
    }
}

#[cfg(test)]
mod tests;

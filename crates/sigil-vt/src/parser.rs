use crate::window::VirtualWindow;
use crate::{ESC, seq, unmodeled};
use sigil_core::terminal::{TerminalSequence, TerminalSequenceKind};

const BEL: u8 = 0x07;
const C1_ST: u8 = 0x9C;

/// Frame a CSI sequence, decode its op, apply it to the window, and
/// emit the classified sequence. `params_at` is where the body starts
/// (after `ESC [` or the single C1 byte); `start` is the span start.
pub(crate) fn csi_span(
    bytes: &[u8],
    params_at: usize,
    start: usize,
    win: &mut VirtualWindow,
    out: &mut Vec<TerminalSequence>,
) -> usize {
    csi_end(bytes, params_at, |e| {
        let span = &bytes[start..e];
        // The same bytes are a different op under private modes —
        // `CSI s` is DECSLRM under `?69h`, CUP is region-relative
        // under `?6h` — so dispatch through the mode-aware gate.
        let command = win.effective_op(csi_command(span));
        win.apply_csi(command, csi_params(span), span.last() == Some(&b'l'));
        out.push(seq(
            start,
            e,
            TerminalSequenceKind::Csi {
                command: command.to_string(),
            },
            csi_detail(span, command),
        ));
        if !is_modeled(command) {
            unmodeled(start, e, &format!("unmodeled CSI op {command}"), out);
        }
    })
}

/// CSI ops the window replays (or that are verified no-ops for display
/// state — SGR, cursor visibility, generic mode sets). Anything else —
/// `csi_unknown`, origin mode, DECLRMM left/right margins, LNM, 132-col —
/// can silently desync the model, so it is quarantined as a finding.
fn is_modeled(command: &str) -> bool {
    matches!(
        command,
        "cursor_up"
            | "cursor_down"
            | "cursor_forward"
            | "cursor_back"
            | "cursor_next_line"
            | "cursor_prev_line"
            | "cursor_column"
            | "cursor_row"
            | "cursor_position"
            | "erase_line"
            | "erase_display"
            | "erase_chars"
            | "delete_chars"
            | "insert_chars"
            | "delete_lines"
            | "insert_lines"
            | "scroll_up"
            | "scroll_down"
            | "scroll_region"
            | "save_cursor"
            | "restore_cursor"
            | "alt_screen"
            | "insert_mode"
            | "decawm"
            | "sgr"
            | "sgr_conceal"
            | "cursor_visibility"
            | "erase_scrollback"
            | "set_reset_mode"
    )
}

/// Consume a CSI sequence: params (0x30–0x3F), intermediates (0x20–0x2F),
/// final byte (0x40–0x7E). `emit` receives the exclusive end.
fn csi_end(bytes: &[u8], mut i: usize, mut emit: impl FnMut(usize)) -> usize {
    while i < bytes.len() && (0x30..=0x3F).contains(&bytes[i]) {
        i += 1;
    }
    while i < bytes.len() && (0x20..=0x2F).contains(&bytes[i]) {
        i += 1;
    }
    if i < bytes.len() && (0x40..=0x7E).contains(&bytes[i]) {
        i += 1;
    }
    emit(i);
    i
}

pub(crate) fn decode_utf8_at(bytes: &[u8]) -> Option<(char, usize)> {
    let b0 = *bytes.first()?;
    if b0 < 0x80 {
        return None;
    }
    let width = if b0 & 0xE0 == 0xC0 {
        2
    } else if b0 & 0xF0 == 0xE0 {
        3
    } else if b0 & 0xF8 == 0xF0 {
        4
    } else {
        return None;
    };
    let slice = bytes.get(..width)?;
    let ch = std::str::from_utf8(slice).ok()?.chars().next()?;
    Some((ch, width))
}

/// Scans until ST (`ESC \`, raw invalid-UTF-8 `0x9C`, or UTF-8 `U+009C`),
/// plus `BEL` when `stop_on_bel` is true. Returns `(payload_end, seq_end)`.
pub(crate) fn find_terminator(bytes: &[u8], mut i: usize, stop_on_bel: bool) -> (usize, usize) {
    while i < bytes.len() {
        if stop_on_bel && bytes[i] == BEL {
            return (i, i + 1);
        }
        if bytes[i] == ESC && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
            return (i, (i + 2).min(bytes.len()));
        }
        if let Some((ch, len)) = decode_utf8_at(&bytes[i..]) {
            if ch == '\u{009C}' {
                return (i, (i + len).min(bytes.len()));
            }
            i += len;
            continue;
        }
        if bytes[i] == C1_ST {
            return (i, i + 1);
        }
        i += 1;
    }
    (bytes.len(), bytes.len())
}

/// Parse a field of pure ASCII digits into a u16 (None on empty/overflow).
pub(crate) fn digits(field: &[u8]) -> Option<u16> {
    if field.is_empty() {
        return None;
    }
    field.iter().try_fold(0u16, |acc, &b| {
        if !b.is_ascii_digit() {
            return None;
        }
        acc.checked_mul(10)?.checked_add((b - b'0') as u16)
    })
}

/// Parse a CSI numeric parameter, saturating overflow to `u16::MAX`
/// (None on empty or non-digit fields so callers still apply defaults).
pub(crate) fn csi_param(field: &[u8]) -> Option<usize> {
    if field.is_empty() {
        return None;
    }
    let mut acc = 0u16;
    for &b in field {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.saturating_mul(10).saturating_add((b - b'0') as u16);
    }
    Some(acc as usize)
}

fn csi_introducer_len(seq_bytes: &[u8]) -> usize {
    if seq_bytes.starts_with(&[ESC, b'[']) || seq_bytes.starts_with(&[0xC2, 0x9B]) {
        2
    } else {
        1
    }
}

/// Decode a CSI sequence's operation from params + final byte. Table
/// authored from ECMA-48/xterm — the upstream C API exposes no CSI
/// taxonomy (`osc::Parser` covers OSC only). `seq_bytes` is the full
/// span including introducer and final byte.
fn csi_command(seq_bytes: &[u8]) -> &'static str {
    // Strip the introducer (ESC [ or UTF-8 C2 9B = 2 bytes, raw C1 CSI = 1)
    // and split params+intermediates from the final byte.
    let skip = csi_introducer_len(seq_bytes);
    let body = seq_bytes.get(skip..).unwrap_or(&[]);
    let Some((&final_b, params)) = body.split_last() else {
        return "csi_unknown";
    };
    match final_b {
        b'K' => "erase_line",
        b'J' if params == b"3" => "erase_scrollback",
        b'J' => "erase_display",
        b'X' => "erase_chars",
        b'm' if sgr_conceals(params) => "sgr_conceal",
        b'm' => "sgr",
        b'H' | b'f' => "cursor_position",
        b'A' => "cursor_up",
        b'B' => "cursor_down",
        b'C' => "cursor_forward",
        b'D' => "cursor_back",
        b'E' => "cursor_next_line",
        b'F' => "cursor_prev_line",
        b'G' | b'`' => "cursor_column",
        b'd' => "cursor_row",
        b'S' => "scroll_up",
        b'T' => "scroll_down",
        b'L' => "insert_lines",
        b'M' => "delete_lines",
        b'P' => "delete_chars",
        b'@' => "insert_chars",
        b'r' => "scroll_region", // DECSTBM
        b'h' | b'l' => mode_command(params),
        b's' => "save_cursor",
        b'u' => "restore_cursor",
        _ => "csi_unknown",
    }
}

/// SGR param 8 / 08 = conceal (renders following text invisible).
/// Skips extended color arguments (`38;5;N`, `38;2;R;G;B`, etc.) and
/// colon-subparameterized groups (`38:5:8`).
fn sgr_conceals(params: &[u8]) -> bool {
    let mut parts = params.split(|&b| b == b';').peekable();
    while let Some(p) = parts.next() {
        if p.contains(&b':') {
            continue;
        }
        match digits(p) {
            Some(8) => return true,
            Some(38 | 48 | 58) => match parts.peek().copied().and_then(digits) {
                Some(5) => {
                    parts.next();
                    parts.next();
                }
                Some(2) => {
                    for _ in 0..4 {
                        parts.next();
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    false
}

/// `h`/`l` mode ops worth naming. Modeled: `4` insert mode, `?7`
/// DECAWM, `?25` visibility (no-op), alt screens. Display-state modes
/// we do NOT replay get their own names so they are quarantined as
/// unmodeled: `?6` origin, `?69` DECLRMM, `?3` 132-col, `20` LNM.
/// Everything else (visual-only modes) stays `set_reset_mode`.
fn mode_command(params: &[u8]) -> &'static str {
    match params {
        b"4" => "insert_mode",
        b"?7" => "decawm",
        b"?6" => "origin_mode",
        b"?69" => "declrmm",
        b"?3" => "column_mode",
        b"20" => "linefeed_mode",
        b"?25" => "cursor_visibility",
        b"?47" | b"?1047" | b"?1049" => "alt_screen",
        _ => "set_reset_mode",
    }
}

/// Raw CSI parameter bytes (between introducer and final byte) —
/// `?`-private markers and intermediates included.
fn csi_params(seq: &[u8]) -> &[u8] {
    let skip = csi_introducer_len(seq);
    let body = seq.get(skip..).unwrap_or(&[]);
    &body[..body.len().saturating_sub(1)]
}

fn csi_detail(seq: &[u8], command: &str) -> String {
    const MAX_DETAIL_PARAMS: usize = 128;
    let params = csi_params(seq);
    if params.is_empty() {
        command.to_string()
    } else if params.len() > MAX_DETAIL_PARAMS {
        format!(
            "{command} params \"{}…\"",
            String::from_utf8_lossy(&params[..MAX_DETAIL_PARAMS])
        )
    } else {
        format!("{command} params \"{}\"", String::from_utf8_lossy(params))
    }
}

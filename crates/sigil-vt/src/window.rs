//! Bounded virtual window — a sliding-screen model of how a terminal
//! would interpret the byte stream.
//!
//! Not an emulator: just enough state (bounded cell grid, cursor,
//! scroll region, alternate screen, per-row snapshots) to detect
//! *semantic* divergence — cells overwritten by different bytes or
//! rows erased and repainted differently (`repaint_overwrite`).
//!
//! Known limitations — each is a warning inside the system, never a
//! crash or silent state: ops the model cannot replay emit
//! `window_unmodeled` (DECLRMM margins, DECOM-relative addressing,
//! LNM, 132-col, charsets); rewritten non-ASCII rows emit
//! `window_degraded` (byte cells desync from glyph cells); the
//! 128-finding cap reports its first drop as `window_degraded`.
//! Bounded by design: byte-granular cells, no scrollback (rows
//! evaluate at eviction), raw-stream semantics (LF ≠ CR+LF).

mod findings;
mod grid;
mod ops;

use findings::{Overwrite, RowState};
use sigil_core::types::ByteRange;

/// Window geometry: a sliding 200×48 grid. Anything older has already
/// scrolled off — replaying further is emulator territory, which the
/// runtime path deliberately does not enter.
pub(crate) const COLS: usize = 200;
pub(crate) const ROWS: usize = 48;

const NO_SRC: usize = usize::MAX;

#[derive(Clone, Copy, Default)]
struct Cell {
    ch: u8,     // current byte (0 = blank)
    src: usize, // stream offset that wrote it
}

/// Per-screen saved cursor (DECSC/`?1049`): position plus the mode
/// bits DECSC carries — pending-wrap and origin (ghostty `SavedCursor`).
#[derive(Clone, Copy, Default)]
struct Saved {
    row: usize,
    col: usize,
    wrap: bool,
    decom: bool,
}

pub(crate) struct VirtualWindow {
    cells: Vec<Cell>,
    alt: Vec<Cell>,
    on_alt: bool,
    row: usize,
    col: usize,
    /// DECAWM deferred wrap (ghostty `pending_wrap`): a write at the
    /// last column leaves the cursor put; the next printable wraps.
    /// Cursor moves and LF clear it; erases leave it untouched.
    pending_wrap: bool,
    saved: Saved,
    saved_alt: Saved,
    /// DECSTBM scroll region (inclusive row bounds, default full).
    scroll_top: usize,
    scroll_bottom: usize,
    insert_mode: bool, // IRM (`CSI 4 h`)
    autowrap: bool,    // DECAWM (`CSI ? 7 h/l`, default on)
    /// DECOM (`?6`) / DECLRMM (`?69`) flags — the modes are
    /// quarantined, but the flags change what later ops *mean*:
    /// `CSI s` is SCOSC only while DECLRMM is off; CUP/VPA are
    /// region-relative under DECOM.
    decom: bool,
    declrmm: bool,
    rows: Vec<RowState>,
    alt_rows: Vec<RowState>,
    overwrites: Vec<Overwrite>,
    findings: Vec<(ByteRange, &'static str, String)>,
    /// First dropped finding's range once the cap is hit — finish()
    /// reports it as `window_degraded` so suppression stays visible.
    overflow: Option<ByteRange>,
}

impl VirtualWindow {
    pub(crate) fn new() -> Self {
        Self {
            cells: vec![Cell::default(); ROWS * COLS],
            alt: vec![Cell::default(); ROWS * COLS],
            on_alt: false,
            row: 0,
            col: 0,
            pending_wrap: false,
            saved: Saved::default(),
            saved_alt: Saved::default(),
            scroll_top: 0,
            scroll_bottom: ROWS - 1,
            insert_mode: false,
            autowrap: true,
            decom: false,
            declrmm: false,
            rows: std::iter::repeat_with(RowState::default)
                .take(ROWS)
                .collect(),
            alt_rows: std::iter::repeat_with(RowState::default)
                .take(ROWS)
                .collect(),
            overwrites: Vec::new(),
            findings: Vec::new(),
            overflow: None,
        }
    }

    fn grid(&mut self) -> &mut Vec<Cell> {
        if self.on_alt {
            &mut self.alt
        } else {
            &mut self.cells
        }
    }

    fn grid_ref(&self, alt: bool) -> &[Cell] {
        if alt { &self.alt } else { &self.cells }
    }

    /// Row-state vec for the *active* grid.
    fn rows_mut(&mut self) -> &mut Vec<RowState> {
        self.rows_at(self.on_alt)
    }

    /// Row-state vec for an explicit grid (eval paths use `alt`).
    fn rows_at(&mut self, alt: bool) -> &mut Vec<RowState> {
        if alt {
            &mut self.alt_rows
        } else {
            &mut self.rows
        }
    }

    fn rows_ref(&self, alt: bool) -> &[RowState] {
        if alt { &self.alt_rows } else { &self.rows }
    }

    /// Write a printable byte at the cursor (DECAWM wrap); fires an
    /// overwrite event when the cell showed a different byte. Insert
    /// mode shifts the row tail right first; bytes ≥0x80 flag the row
    /// as non-ASCII (byte-cell tracking degrades to `window_degraded`).
    pub(crate) fn write(&mut self, b: u8, pos: usize) {
        // pending_wrap is only honored while DECAWM is on — ghostty
        // keeps the flag set across `?7l` but never acts on it.
        if self.pending_wrap && self.autowrap {
            self.pending_wrap = false;
            self.col = 0;
            self.advance_row();
        }
        // IRM: blanks are inserted before the glyph (not at last col).
        if self.insert_mode && self.col + 1 < COLS {
            self.shift_cells(1, true);
        }
        let idx = self.row * COLS + self.col;
        let (old, old_src) = {
            let cell = &mut self.grid()[idx];
            let o = (cell.ch, cell.src);
            cell.ch = b;
            cell.src = pos;
            o
        };
        if old != 0 && old != b && old_src != NO_SRC {
            self.record_overwrite(self.row, self.col, old, old_src, b, pos);
        }
        let r = self.row;
        let st = &mut self.rows_mut()[r];
        if st.snap.is_some() {
            st.rewritten = true;
        }
        if b >= 0x80 {
            st.nonascii = true;
        }
        self.col += 1;
        if self.col == COLS {
            self.col = COLS - 1;
            if self.autowrap {
                self.pending_wrap = true;
            }
        }
    }

    /// LF/VT/FF move down only — CR is the column reset.
    pub(crate) fn line_feed(&mut self) {
        self.pending_wrap = false;
        self.advance_row();
    }

    /// NEL (`ESC E`): down one row and column zero.
    pub(crate) fn next_line(&mut self) {
        self.pending_wrap = false;
        self.col = 0;
        self.advance_row();
    }

    pub(crate) fn carriage_return(&mut self) {
        self.pending_wrap = false;
        self.col = 0;
    }

    /// HT advances to the next tabstop, capped at the right margin.
    pub(crate) fn tab(&mut self) {
        self.pending_wrap = false;
        self.col = ((self.col + 8) & !7).min(COLS - 1);
    }

    /// BS (0x08) moves back one — the classic overstrike enabler.
    pub(crate) fn backspace(&mut self) {
        self.pending_wrap = false;
        self.col = self.col.saturating_sub(1);
    }

    /// RI (`ESC M`): up one, scroll down at the top margin (scroll
    /// preserves pending-wrap; the cursor-up path clears it).
    pub(crate) fn reverse_index(&mut self) {
        if self.row == self.scroll_top {
            self.slide(1, true, true);
        } else {
            self.pending_wrap = false;
            self.row = self.row.saturating_sub(1);
        }
    }

    /// Down one row (ghostty `index`): at the bottom margin the scroll
    /// region slides; outside/below the region the cursor just moves.
    fn advance_row(&mut self) {
        if self.row == self.scroll_bottom {
            self.slide(1, false, false);
        } else {
            self.row = (self.row + 1).min(ROWS - 1);
        }
    }

    /// `CSI s`/`CSI u` and `ESC 7`/`ESC 8` — cursor save/restore,
    /// tracked per grid. Like xterm's DECSC the slot carries
    /// pending-wrap and origin mode, not just position.
    pub(crate) fn save_restore(&mut self, save: bool) {
        let alt = self.on_alt;
        if save {
            let s = self.saved_state();
            if alt {
                self.saved_alt = s;
            } else {
                self.saved = s;
            }
        } else {
            let s = if alt { self.saved_alt } else { self.saved };
            self.restore_state(s);
        }
    }

    /// `?47`/`?1047`/`?1049` alt-screen ops — xterm `charproc.c`
    /// semantics (ghostty `switchScreenMode`): mode effects are
    /// unconditional — `1049h` always saves the active screen's
    /// cursor and erases the alt grid (even already on it), `1049l`
    /// always restores the primary saved cursor; `1047l` erases the
    /// alt grid only when leaving it. Cursor copies on a real screen
    /// change carry pending-wrap, so the flag survives 47/1047.
    fn toggle_alt(&mut self, exit: bool, mode: u16) {
        match (mode, exit, self.on_alt) {
            (1049, false, true) => self.saved_alt = self.saved_state(),
            (1049, false, false) => self.saved = self.saved_state(),
            (1047, true, true) => self.clear_alt(),
            _ => {}
        }
        if exit == self.on_alt {
            self.on_alt = !exit;
        }
        match (mode, exit) {
            (1049, false) => self.clear_alt(),
            (1049, true) => self.restore_state(self.saved),
            _ => {}
        }
    }

    fn saved_state(&self) -> Saved {
        Saved {
            row: self.row,
            col: self.col,
            wrap: self.pending_wrap,
            decom: self.decom,
        }
    }

    fn restore_state(&mut self, s: Saved) {
        (self.row, self.col, self.pending_wrap, self.decom) = (s.row, s.col, s.wrap, s.decom);
    }

    /// Wipe the alt grid; rows are evaluated first so repaints on a
    /// previous alt session still report.
    fn clear_alt(&mut self) {
        for r in 0..ROWS {
            self.eval_row(true, r, true);
        }
        self.flush_events(true);
        self.alt.fill(Cell::default());
        for s in &mut self.alt_rows {
            *s = RowState::default();
        }
    }

    /// RIS (`ESC c`) — ghostty `fullReset`: back to primary screen,
    /// alt destroyed, grid cleared, cursor home, modes and scroll
    /// region reset. Pre-reset divergence still reports.
    pub(crate) fn ris(&mut self) {
        for alt in [false, true] {
            for r in 0..ROWS {
                self.eval_row(alt, r, true);
            }
            self.flush_events(alt);
        }
        let findings = std::mem::take(&mut self.findings);
        let overflow = self.overflow.take();
        *self = Self::new();
        self.findings = findings;
        self.overflow = overflow;
    }

    /// Active-grid cell byte — conformance lane only (grid parity vs
    /// ghostty `Terminal`/`Screen`).
    #[cfg(all(test, feature = "conformance"))]
    pub(crate) fn cell_byte(&self, row: usize, col: usize) -> u8 {
        self.grid_ref(self.on_alt)[row * COLS + col].ch
    }

    /// Cursor row/col/pending-wrap — conformance lane only.
    #[cfg(all(test, feature = "conformance"))]
    pub(crate) fn cursor_state(&self) -> (usize, usize, bool) {
        (self.row, self.col, self.pending_wrap)
    }
}

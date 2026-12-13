//! Grid and row/cell manipulation primitives for [`VirtualWindow`]:
//! scrolling (`slide`), erases (`erase_range`, `erase_display`), and
//! character/line shifts (`shift_cells`, `shift_lines`).

use super::findings::RowSnap;
use super::{COLS, Cell, NO_SRC, ROWS, VirtualWindow};

impl VirtualWindow {
    /// Shift rows inside the scroll region only. `down` inserts blanks
    /// at the region top (SU drops top rows; SD bottom). Rows leaving
    /// the region are evaluated; row state moves with its content.
    pub(super) fn slide(&mut self, n: usize, down: bool, destructive: bool) {
        let (top, bottom) = (self.scroll_top, self.scroll_bottom);
        let n = n.min(bottom + 1 - top);
        if n == 0 {
            return;
        }
        let alt = self.on_alt;
        if down {
            for r in (bottom + 1 - n)..=bottom {
                self.eval_row(alt, r, destructive);
            }
        } else {
            for r in top..top + n {
                self.eval_row(alt, r, destructive);
            }
        }
        self.flush_events(alt);
        self.shift_row_block(top, bottom, n, down);
    }

    /// Clear cells in [start, end) into their row snapshots. All
    /// erase ops clear pending-wrap (ghostty `cursorResetWrap`).
    /// Each affected row is evaluated first — every erase is an epoch
    /// boundary, so `A → erase → B → erase → A` cannot launder the
    /// transient `B`.
    pub(super) fn erase_range(&mut self, start: usize, end: usize) {
        self.pending_wrap = false;
        let alt = self.on_alt;
        let end = end.min(self.grid().len());
        if start >= end {
            return;
        }
        self.flush_events(alt);
        let (r0, r1) = (start / COLS, ((end - 1) / COLS).min(ROWS - 1));
        for r in r0..=r1 {
            self.eval_row(alt, r, true);
        }
        for r in r0..=r1 {
            let lo = start.max(r * COLS);
            let hi = end.min((r + 1) * COLS);
            if self.grid_ref(alt)[lo..hi].iter().any(|c| c.ch != 0) {
                self.snapshot_row(r);
            }
        }
        for cell in &mut self.grid()[start..end] {
            cell.ch = 0;
        }
        self.clear_blank_nonascii(alt, r0, r1);
    }

    pub(super) fn erase_display(&mut self, mode: usize) {
        let at = self.row * COLS + self.col;
        match mode {
            0 => self.erase_range(at, ROWS * COLS),
            1 => self.erase_range(0, at + 1),
            2 => self.erase_range(0, ROWS * COLS),
            _ => {}
        }
    }

    /// DCH pulls the row's tail left; ICH (`right`) pushes blanks in.
    /// Both clear pending-wrap via `cursorResetWrap`.
    pub(super) fn shift_cells(&mut self, count: usize, right: bool) {
        self.pending_wrap = false;
        let (row, col, alt) = (self.row, self.col, self.on_alt);
        let n = count.min(COLS - col);
        if n == 0 {
            return;
        }
        let (at, re) = (row * COLS + col, row * COLS + COLS);
        if !right && self.grid_ref(alt)[at..re].iter().any(|c| c.ch != 0) {
            self.flush_events(alt);
            self.eval_row(alt, row, true);
            self.snapshot_row(row);
        }
        let g = self.grid();
        if right {
            g.copy_within(at..re - n, at + n);
            g[at..at + n].fill(Cell::default());
        } else {
            g.copy_within(at + n..re, at);
            g[re - n..re].fill(Cell::default());
        }
        if !right {
            self.clear_blank_nonascii(alt, row, row);
        }
    }

    /// DL/IL shift rows inside the scroll region — a no-op when the
    /// cursor is outside it (ghostty `insertLines`/`deleteLines`).
    /// Evicted rows are evaluated first; row state moves with content.
    /// The cursor lands on the left margin of its row (xterm/DEC).
    pub(super) fn shift_lines(&mut self, count: usize, insert: bool) {
        if self.row < self.scroll_top || self.row > self.scroll_bottom {
            return;
        }
        self.col = 0;
        self.pending_wrap = false;
        let (row, alt, bottom) = (self.row, self.on_alt, self.scroll_bottom);
        let n = count.min(bottom + 1 - row);
        if n == 0 {
            return;
        }
        if insert {
            for r in (bottom + 1 - n)..=bottom {
                self.eval_row(alt, r, true);
            }
        } else {
            for r in row..row + n {
                self.eval_row(alt, r, true);
            }
        }
        self.flush_events(alt);
        self.shift_row_block(row, bottom, n, insert);
    }

    /// Shared cell + row-state shift for `[top..=bottom]` by `n > 0` rows.
    fn shift_row_block(&mut self, top: usize, bottom: usize, n: usize, down: bool) {
        let (a, b) = (top * COLS, (bottom + 1) * COLS);
        let g = self.grid();
        if down {
            g.copy_within(a..b - n * COLS, a + n * COLS);
            g[a..a + n * COLS].fill(Cell::default());
        } else {
            g.copy_within(a + n * COLS..b, a);
            g[b - n * COLS..b].fill(Cell::default());
        }
        let s = self.rows_mut();
        if bottom >= n && bottom - n >= top {
            if down {
                for r in (top..=bottom - n).rev() {
                    s[r + n] = std::mem::take(&mut s[r]);
                }
            } else {
                for r in top..=bottom - n {
                    s[r] = std::mem::take(&mut s[r + n]);
                }
            }
        }
    }

    /// Capture the full live row into `snap` if an epoch snapshot is
    /// not yet active.
    fn snapshot_row(&mut self, row: usize) {
        if self.rows_mut()[row].snap.is_some() {
            return;
        }
        let alt = self.on_alt;
        let cells = &self.grid_ref(alt)[row * COLS..(row + 1) * COLS];
        let mut text = vec![0; COLS];
        let mut srcs = vec![NO_SRC; COLS];
        for (col, cell) in cells.iter().enumerate() {
            text[col] = cell.ch;
            srcs[col] = cell.src;
        }
        let st = &mut self.rows_at(alt)[row];
        st.snap = Some(RowSnap { text, srcs });
        st.rewritten = false;
    }

    /// A non-ASCII row gone fully blank sheds its non-ASCII flag and
    /// snapshot (already reported as `window_degraded`), so fresh
    /// ASCII content written afterwards is byte-trackable again.
    fn clear_blank_nonascii(&mut self, alt: bool, r0: usize, r1: usize) {
        for r in r0..=r1 {
            if self.grid_ref(alt)[r * COLS..(r + 1) * COLS]
                .iter()
                .all(|c| c.ch == 0)
            {
                let st = &mut self.rows_at(alt)[r];
                if st.nonascii {
                    st.nonascii = false;
                    st.deg_fired = false;
                    st.snap = None;
                    st.rewritten = false;
                }
            }
        }
    }
}

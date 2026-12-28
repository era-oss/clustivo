//! Thread-safe `alacritty_terminal 0.26.0` VT100/xterm emulator wrapper, snapshot
//! exporter, and keyboard-to-VT sequence encoder.

use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event as AlacEvent, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags as CellFlags;
use alacritty_terminal::term::{Config as TermConfig, Term, TermMode};
use alacritty_terminal::vte::ansi::{Color as AlacColor, CursorShape, NamedColor, Processor};
use clustivo_types::{TerminalSize, VtCell, VtCellFlags, VtColor, VtCursor, VtGridSnapshot};

/// Default scrollback history lines retained per terminal session.
pub const DEFAULT_SCROLLBACK_LINES: usize = 5_000;

/// Cursor glyph shape reported in [`TerminalGridSnapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TerminalCursorShape {
    #[default]
    Block,
    Underline,
    Beam,
    HollowBlock,
    Hidden,
}

/// Active selection coordinates in viewport-relative `(col, row)` positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalSelection {
    pub start_col: u16,
    pub start_row: u16,
    pub end_col: u16,
    pub end_row: u16,
}

/// Rich render-ready grid snapshot extending [`VtGridSnapshot`] with cursor shape,
/// selection bounds, scrollback metrics, and bracketed-paste mode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TerminalGridSnapshot {
    pub size: TerminalSize,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cursor_visible: bool,
    pub cursor_shape: TerminalCursorShape,
    pub title: String,
    pub alt_screen: bool,
    pub app_cursor: bool,
    pub bracketed_paste: bool,
    pub scrollback_len: usize,
    pub display_offset: usize,
    pub selection: Option<TerminalSelection>,
    pub rows: Vec<Vec<VtCell>>,
}

impl TerminalGridSnapshot {
    /// Converts into the compact wire-serializable [`VtGridSnapshot`] DTO.
    #[must_use]
    pub fn into_vt_snapshot(self) -> VtGridSnapshot {
        let total = usize::from(self.size.cols).saturating_mul(usize::from(self.size.rows));
        let mut cells = Vec::with_capacity(total);
        for row in self.rows {
            cells.extend(row);
        }
        VtGridSnapshot {
            size: self.size,
            cursor: VtCursor {
                col: self.cursor_col,
                row: self.cursor_row,
                visible: self.cursor_visible,
            },
            title: self.title,
            alt_screen: self.alt_screen,
            bracketed_paste: self.bracketed_paste,
            app_cursor: self.app_cursor,
            cells,
        }
    }

    /// Returns a plain-text rendering of a single grid row (trailing spaces trimmed).
    #[must_use]
    pub fn row_text(&self, row: usize) -> String {
        self.rows
            .get(row)
            .map(|cells| {
                let s: String = cells.iter().map(|c| c.ch).collect();
                s.trim_end().to_owned()
            })
            .unwrap_or_default()
    }
}

/// Keyboard modifier bitflags for [`encode_key`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyModifiers {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
}

/// Logical key pressed by the user for VT sequence encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalKey {
    Char(char),
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    F(u8),
}

/// Encodes a [`TerminalKey`] + [`KeyModifiers`] chord into VT/xterm input bytes.
#[must_use]
pub fn encode_key(key: TerminalKey, mods: KeyModifiers, app_cursor: bool) -> Vec<u8> {
    let mod_param = modifier_param(mods);

    match key {
        TerminalKey::Char(ch) => {
            let mut out = Vec::new();
            if mods.alt {
                out.push(0x1b);
            }
            if mods.ctrl {
                if let Some(ctrl_byte) = encode_ctrl_char(ch) {
                    out.push(ctrl_byte);
                } else {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            out
        }
        TerminalKey::Enter => {
            if mods.alt {
                b"\x1b\r".to_vec()
            } else {
                b"\r".to_vec()
            }
        }
        TerminalKey::Backspace => {
            if mods.alt {
                b"\x1b\x7f".to_vec()
            } else if mods.ctrl {
                b"\x08".to_vec()
            } else {
                b"\x7f".to_vec()
            }
        }
        TerminalKey::Tab => {
            if mods.shift {
                b"\x1b[Z".to_vec()
            } else {
                b"\t".to_vec()
            }
        }
        TerminalKey::Escape => b"\x1b".to_vec(),
        TerminalKey::Up => encode_cursor_key('A', mod_param, app_cursor),
        TerminalKey::Down => encode_cursor_key('B', mod_param, app_cursor),
        TerminalKey::Right => encode_cursor_key('C', mod_param, app_cursor),
        TerminalKey::Left => encode_cursor_key('D', mod_param, app_cursor),
        TerminalKey::Home => encode_cursor_key('H', mod_param, app_cursor),
        TerminalKey::End => encode_cursor_key('F', mod_param, app_cursor),
        TerminalKey::Insert => encode_tilde_key(2, mod_param),
        TerminalKey::Delete => encode_tilde_key(3, mod_param),
        TerminalKey::PageUp => encode_tilde_key(5, mod_param),
        TerminalKey::PageDown => encode_tilde_key(6, mod_param),
        TerminalKey::F(n) => encode_fn_key(n, mod_param),
    }
}

/// Encodes pasted text, wrapping with DEC bracketed-paste markers (`ESC[200~` / `ESC[201~`)
/// when `bracketed_paste_mode` is active.
///
/// Strips any embedded `ESC[201~` or `ESC[200~` markers from `text` (iteratively to prevent
/// nested re-assembly) so pasted payloads cannot break out of bracketed paste mode.
#[must_use]
pub fn encode_bracketed_paste(text: &str, bracketed_paste_mode: bool) -> Vec<u8> {
    if !bracketed_paste_mode {
        return text.as_bytes().to_vec();
    }
    let has_marker = text.contains("\x1b[201~") || text.contains("\x1b[200~");
    if !has_marker {
        let mut out = Vec::with_capacity(text.len() + 12);
        out.extend_from_slice(b"\x1b[200~");
        out.extend_from_slice(text.as_bytes());
        out.extend_from_slice(b"\x1b[201~");
        return out;
    }
    let mut sanitized = text.to_owned();
    while sanitized.contains("\x1b[201~") || sanitized.contains("\x1b[200~") {
        sanitized = sanitized.replace("\x1b[201~", "").replace("\x1b[200~", "");
    }
    let mut out = Vec::with_capacity(sanitized.len() + 12);
    out.extend_from_slice(b"\x1b[200~");
    out.extend_from_slice(sanitized.as_bytes());
    out.extend_from_slice(b"\x1b[201~");
    out
}

fn modifier_param(mods: KeyModifiers) -> u8 {
    let mut val = 1u8;
    if mods.shift {
        val += 1;
    }
    if mods.alt {
        val += 2;
    }
    if mods.ctrl {
        val += 4;
    }
    val
}

fn encode_ctrl_char(ch: char) -> Option<u8> {
    match ch {
        'a'..='z' => Some((ch as u8) - b'a' + 1),
        'A'..='Z' => Some((ch as u8) - b'A' + 1),
        '@' | ' ' | '2' => Some(0x00),
        '[' | '3' => Some(0x1b),
        '\\' | '4' => Some(0x1c),
        ']' | '5' => Some(0x1d),
        '^' | '6' => Some(0x1e),
        '_' | '/' | '7' => Some(0x1f),
        '?' | '8' => Some(0x7f),
        _ => None,
    }
}

fn encode_cursor_key(final_ch: char, mod_param: u8, app_cursor: bool) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[1;{mod_param}{final_ch}").into_bytes()
    } else if app_cursor {
        format!("\x1bO{final_ch}").into_bytes()
    } else {
        format!("\x1b[{final_ch}").into_bytes()
    }
}

fn encode_tilde_key(code: u8, mod_param: u8) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[{code};{mod_param}~").into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

fn encode_fn_key(n: u8, mod_param: u8) -> Vec<u8> {
    match n {
        1..=4 => {
            let final_ch = match n {
                1 => 'P',
                2 => 'Q',
                3 => 'R',
                _ => 'S',
            };
            if mod_param > 1 {
                format!("\x1b[1;{mod_param}{final_ch}").into_bytes()
            } else {
                format!("\x1bO{final_ch}").into_bytes()
            }
        }
        5 => encode_tilde_key(15, mod_param),
        6 => encode_tilde_key(17, mod_param),
        7 => encode_tilde_key(18, mod_param),
        8 => encode_tilde_key(19, mod_param),
        9 => encode_tilde_key(20, mod_param),
        10 => encode_tilde_key(21, mod_param),
        11 => encode_tilde_key(23, mod_param),
        12 => encode_tilde_key(24, mod_param),
        _ => Vec::new(),
    }
}

#[derive(Clone, Copy)]
struct TermSizeDims {
    cols: usize,
    rows: usize,
}

impl TermSizeDims {
    fn from_terminal_size(size: TerminalSize) -> Self {
        Self {
            cols: usize::from(size.cols.max(1)),
            rows: usize::from(size.rows.max(1)),
        }
    }
}

impl Dimensions for TermSizeDims {
    fn total_lines(&self) -> usize {
        self.rows
    }

    fn screen_lines(&self) -> usize {
        self.rows
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

/// Maximum queued PTY write-back replies (e.g. DSR `\x1b[6n`) buffered per drain cycle.
const MAX_PENDING_PTY_WRITES: usize = 64;

#[derive(Clone, Default)]
struct EventState {
    title: String,
    pty_writes: Vec<Vec<u8>>,
    bell_count: u64,
    exited: bool,
}

#[derive(Clone, Default)]
struct CapturingEventProxy {
    state: Arc<Mutex<EventState>>,
}

impl EventListener for CapturingEventProxy {
    fn send_event(&self, event: AlacEvent) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        match event {
            AlacEvent::Title(title) => state.title = title,
            AlacEvent::ResetTitle => state.title.clear(),
            AlacEvent::PtyWrite(text) => {
                if state.pty_writes.len() < MAX_PENDING_PTY_WRITES {
                    state.pty_writes.push(text.into_bytes());
                }
            }
            AlacEvent::Bell => state.bell_count += 1,
            AlacEvent::Exit => state.exited = true,
            _ => {}
        }
    }
}

struct EmulatorInner {
    term: Term<CapturingEventProxy>,
    processor: Processor,
    size: TerminalSize,
    events: Arc<Mutex<EventState>>,
    revision: u64,
}

/// Thread-safe terminal emulator backed by `alacritty_terminal 0.26.0`.
#[derive(Clone)]
pub struct TerminalSession {
    inner: Arc<Mutex<EmulatorInner>>,
}

impl std::fmt::Debug for TerminalSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Ok(inner) = self.inner.lock() {
            let title = inner
                .events
                .lock()
                .map(|ev| ev.title.clone())
                .unwrap_or_default();
            let alt_screen = inner.term.mode().contains(TermMode::ALT_SCREEN);
            f.debug_struct("TerminalSession")
                .field("size", &inner.size)
                .field("title", &title)
                .field("alt_screen", &alt_screen)
                .finish()
        } else {
            f.debug_struct("TerminalSession")
                .field("poisoned", &true)
                .finish()
        }
    }
}

impl TerminalSession {
    /// Creates a new terminal emulator session with the given viewport dimensions.
    #[must_use]
    pub fn new(size: TerminalSize) -> Self {
        Self::with_scrollback(size, DEFAULT_SCROLLBACK_LINES)
    }

    /// Creates a new terminal emulator session with an explicit scrollback line cap.
    #[must_use]
    pub fn with_scrollback(size: TerminalSize, scrolling_history: usize) -> Self {
        let normalized = TerminalSize {
            cols: size.cols.max(1),
            rows: size.rows.max(1),
        };
        let events = Arc::new(Mutex::new(EventState::default()));
        let proxy = CapturingEventProxy {
            state: Arc::clone(&events),
        };
        let config = TermConfig {
            scrolling_history,
            ..TermConfig::default()
        };
        let dims = TermSizeDims::from_terminal_size(normalized);
        let term = Term::new(config, &dims, proxy);
        Self {
            inner: Arc::new(Mutex::new(EmulatorInner {
                term,
                processor: Processor::new(),
                size: normalized,
                events,
                revision: 1,
            })),
        }
    }

    /// Feeds raw VT/ANSI output bytes into the emulator state machine.
    pub fn process_bytes(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            let EmulatorInner {
                term,
                processor,
                revision,
                ..
            } = &mut *inner;
            processor.advance(term, bytes);
            *revision = revision.wrapping_add(1);
        }
    }

    /// Returns the monotonic mutation revision counter for change-gated snapshot polling.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.inner.lock().map(|inner| inner.revision).unwrap_or(0)
    }

    /// Resizes the emulator grid cleanly.
    pub fn resize(&self, size: TerminalSize) {
        let normalized = TerminalSize {
            cols: size.cols.max(1),
            rows: size.rows.max(1),
        };
        if let Ok(mut inner) = self.inner.lock()
            && inner.size != normalized
        {
            inner.size = normalized;
            inner
                .term
                .resize(TermSizeDims::from_terminal_size(normalized));
            inner.revision = inner.revision.wrapping_add(1);
        }
    }

    /// Scrolls the viewport relative to scrollback (`> 0` scrolls up into history).
    pub fn scroll_display(&self, delta_lines: i32) {
        if delta_lines == 0 {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            inner.term.scroll_display(Scroll::Delta(delta_lines));
            inner.revision = inner.revision.wrapping_add(1);
        }
    }

    /// Resets viewport scrollback offset to the live bottom row.
    pub fn scroll_to_bottom(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.term.scroll_display(Scroll::Bottom);
            inner.revision = inner.revision.wrapping_add(1);
        }
    }

    /// Starts or updates a simple character selection using viewport `(col, row)` coordinates.
    ///
    /// Coordinates are clamped to `(cols - 1, rows - 1)` so out-of-viewport pointer coordinates
    /// or races against a shrinking `resize()` can never panic `alacritty_terminal`'s grid.
    pub fn set_selection(&self, start_col: u16, start_row: u16, end_col: u16, end_row: u16) {
        if let Ok(mut inner) = self.inner.lock() {
            let max_col = inner.size.cols.saturating_sub(1);
            let max_row = inner.size.rows.saturating_sub(1);
            let start_col = start_col.min(max_col);
            let start_row = start_row.min(max_row);
            let end_col = end_col.min(max_col);
            let end_row = end_row.min(max_row);
            let offset = i32::try_from(inner.term.grid().display_offset()).unwrap_or(0);
            let start = Point::new(
                Line(i32::from(start_row) - offset),
                Column(usize::from(start_col)),
            );
            let end = Point::new(
                Line(i32::from(end_row) - offset),
                Column(usize::from(end_col)),
            );
            let mut sel = Selection::new(SelectionType::Simple, start, Side::Left);
            sel.update(end, Side::Right);
            inner.term.selection = Some(sel);
            inner.revision = inner.revision.wrapping_add(1);
        }
    }

    /// Clears any active selection.
    pub fn clear_selection(&self) {
        if let Ok(mut inner) = self.inner.lock()
            && inner.term.selection.take().is_some()
        {
            inner.revision = inner.revision.wrapping_add(1);
        }
    }

    /// Extracts the currently selected text, if any.
    #[must_use]
    pub fn selection_text(&self) -> Option<String> {
        self.inner.lock().ok()?.term.selection_to_string()
    }

    /// Returns whether bracketed paste mode (`CSI ?2004h`) is currently enabled.
    #[must_use]
    pub fn bracketed_paste_enabled(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|inner| inner.term.mode().contains(TermMode::BRACKETED_PASTE))
    }

    /// Returns whether application cursor key mode (`DECCKM`) is currently enabled.
    #[must_use]
    pub fn app_cursor_enabled(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|inner| inner.term.mode().contains(TermMode::APP_CURSOR))
    }

    /// Encodes a key press respecting the terminal's current `DECCKM` mode.
    #[must_use]
    pub fn encode_key(&self, key: TerminalKey, mods: KeyModifiers) -> Vec<u8> {
        encode_key(key, mods, self.app_cursor_enabled())
    }

    /// Encodes pasted text respecting the terminal's current bracketed-paste mode.
    #[must_use]
    pub fn encode_paste(&self, text: &str) -> Vec<u8> {
        encode_bracketed_paste(text, self.bracketed_paste_enabled())
    }

    /// Drains any response bytes emitted by the emulator (e.g., DSR cursor-position replies).
    #[must_use]
    pub fn drain_pty_writes(&self) -> Vec<Vec<u8>> {
        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };
        let Ok(mut events) = inner.events.lock() else {
            return Vec::new();
        };
        std::mem::take(&mut events.pty_writes)
    }

    /// Exports a rich render-ready [`TerminalGridSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> TerminalGridSnapshot {
        let Ok(inner) = self.inner.lock() else {
            return TerminalGridSnapshot::default();
        };
        let grid = inner.term.grid();
        let cols = usize::from(inner.size.cols);
        let rows_count = usize::from(inner.size.rows);
        let display_offset = grid.display_offset();
        let scrollback_len = grid.history_size();
        let mode = inner.term.mode();

        let mut rows = Vec::with_capacity(rows_count);
        for row_idx in 0..rows_count {
            let line_idx = Line(
                i32::try_from(row_idx).unwrap_or(0) - i32::try_from(display_offset).unwrap_or(0),
            );
            let grid_row = &grid[line_idx];
            let mut row = Vec::with_capacity(cols);
            for col_idx in 0..cols {
                let cell = &grid_row[Column(col_idx)];
                row.push(VtCell {
                    ch: cell.c,
                    fg: map_color(cell.fg, true),
                    bg: map_color(cell.bg, false),
                    flags: map_flags(cell.flags, cell.fg),
                });
            }
            rows.push(row);
        }

        let render_cursor = inner.term.renderable_content().cursor;
        let cursor_point = render_cursor.point;
        let cursor_shape = map_cursor_shape(render_cursor.shape);
        let cursor_col = u16::try_from(cursor_point.column.0).unwrap_or(0);
        let cursor_row = u16::try_from(
            (cursor_point.line.0 + i32::try_from(display_offset).unwrap_or(0)).max(0),
        )
        .unwrap_or(0);

        let selection = inner
            .term
            .selection
            .as_ref()
            .and_then(|sel| sel.to_range(&inner.term))
            .map(|range| {
                let off = i32::try_from(display_offset).unwrap_or(0);
                TerminalSelection {
                    start_col: u16::try_from(range.start.column.0).unwrap_or(0),
                    start_row: u16::try_from((range.start.line.0 + off).max(0)).unwrap_or(0),
                    end_col: u16::try_from(range.end.column.0).unwrap_or(0),
                    end_row: u16::try_from((range.end.line.0 + off).max(0)).unwrap_or(0),
                }
            });

        let title = inner
            .events
            .lock()
            .map(|ev| ev.title.clone())
            .unwrap_or_default();

        TerminalGridSnapshot {
            size: inner.size,
            cursor_col,
            cursor_row,
            cursor_visible: mode.contains(TermMode::SHOW_CURSOR)
                && cursor_shape != TerminalCursorShape::Hidden,
            cursor_shape,
            title,
            alt_screen: mode.contains(TermMode::ALT_SCREEN),
            app_cursor: mode.contains(TermMode::APP_CURSOR),
            bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
            scrollback_len,
            display_offset,
            selection,
            rows,
        }
    }

    /// Exports the compact [`VtGridSnapshot`] only if the emulator's revision differs from
    /// `last_revision`, avoiding full `cols * rows` grid clones on idle ticks.
    #[must_use]
    pub fn vt_snapshot_if_changed(&self, last_revision: u64) -> Option<(u64, VtGridSnapshot)> {
        let inner = self.inner.lock().ok()?;
        if inner.revision == last_revision {
            return None;
        }
        Some((inner.revision, build_vt_snapshot(&inner)))
    }

    /// Exports the compact [`VtGridSnapshot`] DTO suitable for `CoreEvent::TerminalFrameUpdated`,
    /// skipping fields discarded by [`VtGridSnapshot`] (selection range, scrollback metrics,
    /// and cursor shape mapping).
    #[must_use]
    pub fn vt_snapshot(&self) -> VtGridSnapshot {
        let Ok(inner) = self.inner.lock() else {
            return VtGridSnapshot::default();
        };
        build_vt_snapshot(&inner)
    }
}

fn build_vt_snapshot(inner: &EmulatorInner) -> VtGridSnapshot {
    let grid = inner.term.grid();
    let cols = usize::from(inner.size.cols);
    let rows_count = usize::from(inner.size.rows);
    let display_offset = grid.display_offset();
    let mode = inner.term.mode();

    let mut cells = if cols == 0 || rows_count == 0 {
        Vec::new()
    } else {
        Vec::with_capacity(rows_count.saturating_mul(cols))
    };
    if cols > 0 && rows_count > 0 {
        for row_idx in 0..rows_count {
            let line_idx = Line(
                i32::try_from(row_idx).unwrap_or(0) - i32::try_from(display_offset).unwrap_or(0),
            );
            let grid_row = &grid[line_idx];
            for col_idx in 0..cols {
                let cell = &grid_row[Column(col_idx)];
                cells.push(VtCell {
                    ch: cell.c,
                    fg: map_color(cell.fg, true),
                    bg: map_color(cell.bg, false),
                    flags: map_flags(cell.flags, cell.fg),
                });
            }
        }
    }

    let render_cursor = inner.term.renderable_content().cursor;
    let cursor_point = render_cursor.point;
    let cursor_col = u16::try_from(cursor_point.column.0).unwrap_or(0);
    let cursor_row =
        u16::try_from((cursor_point.line.0 + i32::try_from(display_offset).unwrap_or(0)).max(0))
            .unwrap_or(0);
    let cursor_visible =
        mode.contains(TermMode::SHOW_CURSOR) && render_cursor.shape != CursorShape::Hidden;

    let title = inner
        .events
        .lock()
        .map(|ev| ev.title.clone())
        .unwrap_or_default();

    VtGridSnapshot {
        size: inner.size,
        cursor: VtCursor {
            col: cursor_col,
            row: cursor_row,
            visible: cursor_visible,
        },
        title,
        alt_screen: mode.contains(TermMode::ALT_SCREEN),
        bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
        app_cursor: mode.contains(TermMode::APP_CURSOR),
        cells,
    }
}

fn map_color(color: AlacColor, _is_fg: bool) -> VtColor {
    match color {
        AlacColor::Named(named) => match named {
            NamedColor::Black => VtColor::Indexed(0),
            NamedColor::Red => VtColor::Indexed(1),
            NamedColor::Green => VtColor::Indexed(2),
            NamedColor::Yellow => VtColor::Indexed(3),
            NamedColor::Blue => VtColor::Indexed(4),
            NamedColor::Magenta => VtColor::Indexed(5),
            NamedColor::Cyan => VtColor::Indexed(6),
            NamedColor::White => VtColor::Indexed(7),
            NamedColor::BrightBlack => VtColor::Indexed(8),
            NamedColor::BrightRed => VtColor::Indexed(9),
            NamedColor::BrightGreen => VtColor::Indexed(10),
            NamedColor::BrightYellow => VtColor::Indexed(11),
            NamedColor::BrightBlue => VtColor::Indexed(12),
            NamedColor::BrightMagenta => VtColor::Indexed(13),
            NamedColor::BrightCyan => VtColor::Indexed(14),
            NamedColor::BrightWhite => VtColor::Indexed(15),
            NamedColor::DimBlack => VtColor::Indexed(0),
            NamedColor::DimRed => VtColor::Indexed(1),
            NamedColor::DimGreen => VtColor::Indexed(2),
            NamedColor::DimYellow => VtColor::Indexed(3),
            NamedColor::DimBlue => VtColor::Indexed(4),
            NamedColor::DimMagenta => VtColor::Indexed(5),
            NamedColor::DimCyan => VtColor::Indexed(6),
            NamedColor::DimWhite => VtColor::Indexed(7),
            NamedColor::Foreground
            | NamedColor::Cursor
            | NamedColor::BrightForeground
            | NamedColor::DimForeground => VtColor::DefaultFg,
            NamedColor::Background => VtColor::DefaultBg,
        },
        AlacColor::Indexed(idx) => VtColor::Indexed(idx),
        AlacColor::Spec(rgb) => VtColor::Rgb([rgb.r, rgb.g, rgb.b]),
    }
}

fn is_dim_named_color(color: AlacColor) -> bool {
    matches!(
        color,
        AlacColor::Named(
            NamedColor::DimBlack
                | NamedColor::DimRed
                | NamedColor::DimGreen
                | NamedColor::DimYellow
                | NamedColor::DimBlue
                | NamedColor::DimMagenta
                | NamedColor::DimCyan
                | NamedColor::DimWhite
                | NamedColor::DimForeground
        )
    )
}

fn map_flags(flags: CellFlags, fg: AlacColor) -> VtCellFlags {
    VtCellFlags::from_bools(
        flags.contains(CellFlags::BOLD),
        flags.contains(CellFlags::DIM) || is_dim_named_color(fg),
        flags.contains(CellFlags::ITALIC),
        flags.intersects(
            CellFlags::UNDERLINE
                | CellFlags::DOUBLE_UNDERLINE
                | CellFlags::UNDERCURL
                | CellFlags::DOTTED_UNDERLINE
                | CellFlags::DASHED_UNDERLINE,
        ),
        flags.contains(CellFlags::INVERSE),
    )
    .with_wide(
        flags.contains(CellFlags::WIDE_CHAR),
        flags.contains(CellFlags::WIDE_CHAR_SPACER),
    )
}

fn map_cursor_shape(shape: CursorShape) -> TerminalCursorShape {
    match shape {
        CursorShape::Block => TerminalCursorShape::Block,
        CursorShape::Underline => TerminalCursorShape::Underline,
        CursorShape::Beam => TerminalCursorShape::Beam,
        CursorShape::HollowBlock => TerminalCursorShape::HollowBlock,
        CursorShape::Hidden => TerminalCursorShape::Hidden,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alacritty_terminal::vte::ansi::Rgb;

    #[test]
    fn map_color_handles_all_named_colors_without_u8_truncation() {
        // Default / semantic colors (discriminants 256..=268 must never truncate via `as u8`).
        for is_fg in [true, false] {
            assert_eq!(
                map_color(AlacColor::Named(NamedColor::Foreground), is_fg),
                VtColor::DefaultFg
            );
            assert_eq!(
                map_color(AlacColor::Named(NamedColor::Background), is_fg),
                VtColor::DefaultBg
            );
            assert_eq!(
                map_color(AlacColor::Named(NamedColor::Cursor), is_fg),
                VtColor::DefaultFg
            );
            assert_eq!(
                map_color(AlacColor::Named(NamedColor::BrightForeground), is_fg),
                VtColor::DefaultFg
            );
            assert_eq!(
                map_color(AlacColor::Named(NamedColor::DimForeground), is_fg),
                VtColor::DefaultFg
            );
        }

        // All 16 standard + bright ANSI colors.
        let ansi16 = [
            NamedColor::Black,
            NamedColor::Red,
            NamedColor::Green,
            NamedColor::Yellow,
            NamedColor::Blue,
            NamedColor::Magenta,
            NamedColor::Cyan,
            NamedColor::White,
            NamedColor::BrightBlack,
            NamedColor::BrightRed,
            NamedColor::BrightGreen,
            NamedColor::BrightYellow,
            NamedColor::BrightBlue,
            NamedColor::BrightMagenta,
            NamedColor::BrightCyan,
            NamedColor::BrightWhite,
        ];
        for (idx, color) in ansi16.into_iter().enumerate() {
            assert_eq!(
                map_color(AlacColor::Named(color), true),
                VtColor::Indexed(idx as u8)
            );
            assert_eq!(
                map_color(AlacColor::Named(color), false),
                VtColor::Indexed(idx as u8)
            );
        }

        // Dim ANSI variants map to base ANSI 0..=7 rather than truncating into bright slots.
        let dim8 = [
            NamedColor::DimBlack,
            NamedColor::DimRed,
            NamedColor::DimGreen,
            NamedColor::DimYellow,
            NamedColor::DimBlue,
            NamedColor::DimMagenta,
            NamedColor::DimCyan,
            NamedColor::DimWhite,
        ];
        for (idx, color) in dim8.into_iter().enumerate() {
            assert_eq!(
                map_color(AlacColor::Named(color), true),
                VtColor::Indexed(idx as u8)
            );
            assert!(
                map_flags(CellFlags::empty(), AlacColor::Named(color)).dim(),
                "Dim ANSI color {color:?} must preserve VtCellFlags::DIM"
            );
        }
        assert!(
            map_flags(
                CellFlags::empty(),
                AlacColor::Named(NamedColor::DimForeground)
            )
            .dim(),
            "DimForeground must preserve VtCellFlags::DIM"
        );
        assert!(
            !map_flags(CellFlags::empty(), AlacColor::Named(NamedColor::Red)).dim(),
            "regular ANSI color without CellFlags::DIM must not set DIM"
        );

        assert_eq!(
            map_color(AlacColor::Indexed(196), true),
            VtColor::Indexed(196)
        );
        assert_eq!(
            map_color(
                AlacColor::Spec(Rgb {
                    r: 12,
                    g: 34,
                    b: 56
                }),
                false
            ),
            VtColor::Rgb([12, 34, 56])
        );
    }

    #[test]
    fn default_terminal_cells_keep_default_fg_and_bg() {
        let session = TerminalSession::new(TerminalSize { cols: 20, rows: 4 });
        session.process_bytes(b"hello\x1b[31m!\x1b[0m ");
        let snap = session.vt_snapshot();
        let h = snap.cell(0, 0).expect("h cell");
        assert_eq!(h.ch, 'h');
        assert_eq!(h.fg, VtColor::DefaultFg);
        assert_eq!(h.bg, VtColor::DefaultBg);

        let bang = snap.cell(0, 5).expect("! cell");
        assert_eq!(bang.ch, '!');
        assert_eq!(bang.fg, VtColor::Indexed(1));
        assert_eq!(bang.bg, VtColor::DefaultBg);

        let blank = snap.cell(2, 10).expect("blank cell");
        assert_eq!(blank.fg, VtColor::DefaultFg);
        assert_eq!(blank.bg, VtColor::DefaultBg);
    }

    #[test]
    fn vt_snapshot_if_changed_skips_idle_copies() {
        let session = TerminalSession::new(TerminalSize { cols: 20, rows: 4 });
        let (rev1, _snap1) = session
            .vt_snapshot_if_changed(0)
            .expect("initial snapshot must be emitted");
        assert!(session.vt_snapshot_if_changed(rev1).is_none());

        session.process_bytes(b"");
        assert!(session.vt_snapshot_if_changed(rev1).is_none());

        session.process_bytes(b"x");
        let (rev2, snap2) = session
            .vt_snapshot_if_changed(rev1)
            .expect("mutation must advance revision");
        assert_ne!(rev1, rev2);
        assert_eq!(snap2.cell(0, 0).expect("x").ch, 'x');
        assert!(session.vt_snapshot_if_changed(rev2).is_none());
    }

    #[test]
    fn pty_writes_are_capped_per_drain_cycle() {
        let session = TerminalSession::new(TerminalSize { cols: 20, rows: 4 });
        let flood = b"\x1b[6n".repeat(MAX_PENDING_PTY_WRITES + 40);
        session.process_bytes(&flood);
        let first_drain = session.drain_pty_writes();
        assert_eq!(first_drain.len(), MAX_PENDING_PTY_WRITES);
        assert!(session.drain_pty_writes().is_empty());
        session.process_bytes(b"\x1b[6n");
        assert_eq!(session.drain_pty_writes().len(), 1);
    }
}

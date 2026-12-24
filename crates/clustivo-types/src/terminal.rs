//! Embedded terminal session and VT cell grid snapshot DTOs.

use serde::{Deserialize, Serialize};

use crate::identity::ClusterId;

/// Unique identifier for a local shell, pod exec, attach, or node debug terminal session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TerminalSessionId(pub String);

impl TerminalSessionId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

/// Terminal viewport size in character cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TerminalSize {
    pub cols: u16,
    pub rows: u16,
}

impl Default for TerminalSize {
    fn default() -> Self {
        Self {
            cols: 120,
            rows: 32,
        }
    }
}

/// Target endpoint for opening a terminal session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TerminalTarget {
    LocalContextShell {
        cluster_id: ClusterId,
        namespace: Option<String>,
        shell: Option<String>,
    },
    PodExec {
        cluster_id: ClusterId,
        namespace: String,
        pod: String,
        container: String,
        command: Vec<String>,
    },
    PodAttach {
        cluster_id: ClusterId,
        namespace: String,
        pod: String,
        container: String,
    },
    NodeDebugShell {
        cluster_id: ClusterId,
        node_name: String,
        image: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_name: Option<String>,
    },
    /// Lens-style interactive AI CLI agent tab backed by a Read-Only Loopback K8s API Proxy
    /// and optional scoped MCP configuration (zero real credentials written to disk).
    AiAgentShell {
        cluster_id: ClusterId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_prompt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_resume_id: Option<String>,
    },
}

/// Color specification for a rendered VT terminal cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum VtColor {
    #[default]
    DefaultFg,
    DefaultBg,
    Indexed(u8),
    Rgb([u8; 3]),
}

/// Compact styling attributes for a single VT cell, packed into 1 byte (`VtCell` is 16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct VtCellFlags(pub u8);

impl VtCellFlags {
    pub const BOLD: u8 = 1 << 0;
    pub const DIM: u8 = 1 << 1;
    pub const ITALIC: u8 = 1 << 2;
    pub const UNDERLINE: u8 = 1 << 3;
    pub const INVERSE: u8 = 1 << 4;
    pub const WIDE_CHAR: u8 = 1 << 5;
    pub const WIDE_CHAR_SPACER: u8 = 1 << 6;

    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn from_bools(
        bold: bool,
        dim: bool,
        italic: bool,
        underline: bool,
        inverse: bool,
    ) -> Self {
        let mut bits = 0u8;
        if bold {
            bits |= Self::BOLD;
        }
        if dim {
            bits |= Self::DIM;
        }
        if italic {
            bits |= Self::ITALIC;
        }
        if underline {
            bits |= Self::UNDERLINE;
        }
        if inverse {
            bits |= Self::INVERSE;
        }
        Self(bits)
    }

    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn bold(self) -> bool {
        (self.0 & Self::BOLD) != 0
    }

    #[must_use]
    pub const fn dim(self) -> bool {
        (self.0 & Self::DIM) != 0
    }

    #[must_use]
    pub const fn italic(self) -> bool {
        (self.0 & Self::ITALIC) != 0
    }

    #[must_use]
    pub const fn underline(self) -> bool {
        (self.0 & Self::UNDERLINE) != 0
    }

    #[must_use]
    pub const fn inverse(self) -> bool {
        (self.0 & Self::INVERSE) != 0
    }

    #[must_use]
    pub const fn wide_char(self) -> bool {
        (self.0 & Self::WIDE_CHAR) != 0
    }

    #[must_use]
    pub const fn wide_char_spacer(self) -> bool {
        (self.0 & Self::WIDE_CHAR_SPACER) != 0
    }

    /// Returns a copy with wide-character layout flags applied (still 1 byte in `VtCellFlags`).
    #[must_use]
    pub const fn with_wide(mut self, wide_char: bool, wide_char_spacer: bool) -> Self {
        if wide_char {
            self.0 |= Self::WIDE_CHAR;
        } else {
            self.0 &= !Self::WIDE_CHAR;
        }
        if wide_char_spacer {
            self.0 |= Self::WIDE_CHAR_SPACER;
        } else {
            self.0 &= !Self::WIDE_CHAR_SPACER;
        }
        self
    }
}

#[derive(Serialize, Deserialize)]
struct VtCellFlagsWire {
    #[serde(default)]
    bold: bool,
    #[serde(default)]
    dim: bool,
    #[serde(default)]
    italic: bool,
    #[serde(default)]
    underline: bool,
    #[serde(default)]
    inverse: bool,
    #[serde(default)]
    wide_char: bool,
    #[serde(default)]
    wide_char_spacer: bool,
}

impl Serialize for VtCellFlags {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        VtCellFlagsWire {
            bold: self.bold(),
            dim: self.dim(),
            italic: self.italic(),
            underline: self.underline(),
            inverse: self.inverse(),
            wide_char: self.wide_char(),
            wide_char_spacer: self.wide_char_spacer(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VtCellFlags {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = VtCellFlagsWire::deserialize(deserializer)?;
        Ok(
            Self::from_bools(w.bold, w.dim, w.italic, w.underline, w.inverse)
                .with_wide(w.wide_char, w.wide_char_spacer),
        )
    }
}

/// Single character cell exported from the VT emulator grid (`16` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtCell {
    pub ch: char,
    pub fg: VtColor,
    pub bg: VtColor,
    pub flags: VtCellFlags,
}

impl Default for VtCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            fg: VtColor::DefaultFg,
            bg: VtColor::DefaultBg,
            flags: VtCellFlags::default(),
        }
    }
}

/// Cursor coordinates and visibility state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtCursor {
    pub col: u16,
    pub row: u16,
    pub visible: bool,
}

/// Frame snapshot exported at <=60 fps from `clustivo-terminal` to `clustivo-gui`.
///
/// Stored as a single row-major `cells` buffer (`size.cols * size.rows`) to eliminate
/// per-row heap allocations. Deserializes both `"cells"` and legacy 2D `"rows"` JSON payloads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct VtGridSnapshot {
    pub size: TerminalSize,
    pub cursor: VtCursor,
    pub title: String,
    pub alt_screen: bool,
    #[serde(default)]
    pub bracketed_paste: bool,
    #[serde(default)]
    pub app_cursor: bool,
    pub cells: Vec<VtCell>,
}

impl VtGridSnapshot {
    /// Constructs a flat row-major snapshot from 2D row vectors (useful for tests/mocks).
    ///
    /// Ragged rows are padded with [`VtCell::default()`] or truncated to `size.cols` so row-major
    /// indexing stays aligned; when `size.cols == 0`, `cells` is empty.
    #[must_use]
    pub fn from_rows(size: TerminalSize, rows: Vec<Vec<VtCell>>) -> Self {
        let cols = usize::from(size.cols);
        if cols == 0 {
            return Self {
                size,
                cells: Vec::new(),
                ..Self::default()
            };
        }
        let target_rows = usize::from(size.rows).max(rows.len());
        let mut cells = Vec::with_capacity(cols.saturating_mul(target_rows));
        for mut row in rows {
            row.truncate(cols);
            let pad = cols.saturating_sub(row.len());
            cells.extend(row);
            cells.resize(cells.len() + pad, VtCell::default());
        }
        Self {
            size,
            cells,
            ..Self::default()
        }
    }

    /// Returns the cell slice for `row`, or an empty slice if out of bounds.
    #[must_use]
    pub fn row(&self, row: usize) -> &[VtCell] {
        let cols = usize::from(self.size.cols);
        if cols == 0 {
            return &[];
        }
        let start = row.saturating_mul(cols);
        let end = start.saturating_add(cols);
        if end <= self.cells.len() {
            &self.cells[start..end]
        } else if start < self.cells.len() {
            &self.cells[start..]
        } else {
            &[]
        }
    }

    /// Returns the cell at `(row, col)` if present.
    #[must_use]
    pub fn cell(&self, row: usize, col: usize) -> Option<&VtCell> {
        let cols = usize::from(self.size.cols);
        if col >= cols {
            return None;
        }
        self.cells.get(row.checked_mul(cols)?.checked_add(col)?)
    }

    /// Returns the number of populated rows in `cells`.
    #[must_use]
    pub fn row_count(&self) -> usize {
        let cols = usize::from(self.size.cols);
        if cols == 0 {
            return 0;
        }
        self.cells.len().div_ceil(cols)
    }

    /// Iterates over row slices in row-major order (empty when `size.cols == 0`).
    pub fn rows(&self) -> std::slice::Chunks<'_, VtCell> {
        let cols = usize::from(self.size.cols);
        if cols == 0 {
            [].chunks(1)
        } else {
            self.cells.chunks(cols)
        }
    }
}

#[derive(Deserialize)]
struct VtGridSnapshotWire {
    #[serde(default)]
    size: TerminalSize,
    #[serde(default)]
    cursor: VtCursor,
    #[serde(default)]
    title: String,
    #[serde(default)]
    alt_screen: bool,
    #[serde(default)]
    bracketed_paste: bool,
    #[serde(default)]
    app_cursor: bool,
    #[serde(default)]
    cells: Option<Vec<VtCell>>,
    #[serde(default)]
    rows: Option<Vec<Vec<VtCell>>>,
}

impl<'de> Deserialize<'de> for VtGridSnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = VtGridSnapshotWire::deserialize(deserializer)?;
        let cells = if let Some(flat) = wire.cells {
            flat
        } else if let Some(rows) = wire.rows {
            let total: usize = rows.iter().map(Vec::len).sum();
            let mut flat = Vec::with_capacity(total);
            for row in rows {
                flat.extend(row);
            }
            flat
        } else {
            Vec::new()
        };
        Ok(Self {
            size: wire.size,
            cursor: wire.cursor,
            title: wire.title,
            alt_screen: wire.alt_screen,
            bracketed_paste: wire.bracketed_paste,
            app_cursor: wire.app_cursor,
            cells,
        })
    }
}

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

/// Compact styling attributes for a single VT cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VtCellFlags {
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
}

/// Single character cell exported from the VT emulator grid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtGridSnapshot {
    pub size: TerminalSize,
    pub cursor: VtCursor,
    pub title: String,
    pub alt_screen: bool,
    #[serde(default)]
    pub bracketed_paste: bool,
    #[serde(default)]
    pub app_cursor: bool,
    pub rows: Vec<Vec<VtCell>>,
}

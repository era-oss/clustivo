//! Pure Layer 0 DTOs for the Clustivo Cross-Platform User-Space Daemon (`F-19`).

use serde::{Deserialize, Serialize};

/// Identifies the client role connected to the local User-Space Daemon (`F-19`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonClientKind {
    #[default]
    Gui,
    Cli,
    Mcp,
    Inspector,
}

/// Live diagnostics snapshot for the Clustivo background User-Space Daemon (`F-19`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusInfo {
    /// `true` when connected to a live background daemon; `false` in standalone / demo mode.
    #[serde(default)]
    pub running: bool,
    /// OS process ID of the daemon (`None` when not running).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Negotiated NDJSON IPC wire protocol version.
    #[serde(default)]
    pub protocol_version: u32,
    /// SemVer application version reported by the daemon binary.
    #[serde(default)]
    pub app_version: String,
    /// Shared core build fingerprint for mismatch detection.
    #[serde(default)]
    pub build_id: String,
    /// Resolved IPC endpoint string (Unix socket path or Windows `\\.\pipe\...` path).
    #[serde(default)]
    pub endpoint: String,
    /// Daemon process uptime in whole seconds.
    #[serde(default)]
    pub uptime_secs: u64,
    /// Number of currently connected IPC clients.
    #[serde(default)]
    pub connected_clients: usize,
    /// Number of live Kubernetes clusters currently connected in the shared `ClusterPool`.
    #[serde(default)]
    pub connected_clusters: usize,
    /// Number of active daemon-owned local Port-Forward tunnels.
    #[serde(default)]
    pub active_port_forwards: usize,
    /// Number of active managed SSH bastion tunnels in `ClusterPool`.
    #[serde(default)]
    pub active_ssh_tunnels: usize,
    /// Whether the opt-in localhost read-only MCP server is currently listening.
    #[serde(default)]
    pub mcp_running: bool,
    /// Effective `AppConfig.daemon_keep_alive_on_close` setting on the daemon.
    #[serde(default)]
    pub keep_alive_on_gui_close: bool,
    /// Number of in-flight foreground RPC requests currently executing on the daemon.
    #[serde(default)]
    pub active_commands: usize,
    /// Number of active terminal sessions currently hosted by the daemon.
    #[serde(default)]
    pub active_terminals: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_status_info_serde_round_trip_and_minimal_defaults() {
        let info = DaemonStatusInfo {
            running: true,
            pid: Some(4242),
            protocol_version: 1,
            app_version: "0.1.0".to_owned(),
            build_id: "core:0.1.0-p1-abcdef0123456789".to_owned(),
            endpoint: "/run/user/1000/clustivo/daemon.sock".to_owned(),
            uptime_secs: 3600,
            connected_clients: 2,
            connected_clusters: 3,
            active_port_forwards: 4,
            active_ssh_tunnels: 1,
            mcp_running: true,
            keep_alive_on_gui_close: true,
            active_commands: 1,
            active_terminals: 2,
        };

        let json = serde_json::to_string(&info).expect("serialize DaemonStatusInfo");
        let decoded: DaemonStatusInfo =
            serde_json::from_str(&json).expect("deserialize DaemonStatusInfo");
        assert_eq!(info, decoded);

        let minimal: DaemonStatusInfo =
            serde_json::from_str("{}").expect("deserialize minimal DaemonStatusInfo");
        assert_eq!(minimal, DaemonStatusInfo::default());
        assert!(!minimal.running);
        assert_eq!(minimal.pid, None);
    }

    #[test]
    fn daemon_client_kind_serde_round_trip() {
        let cases = [
            (DaemonClientKind::Gui, "\"gui\""),
            (DaemonClientKind::Cli, "\"cli\""),
            (DaemonClientKind::Mcp, "\"mcp\""),
            (DaemonClientKind::Inspector, "\"inspector\""),
        ];

        for (variant, expected_json) in cases {
            let encoded = serde_json::to_string(&variant).expect("serialize DaemonClientKind");
            assert_eq!(encoded, expected_json);
            let decoded: DaemonClientKind =
                serde_json::from_str(&encoded).expect("deserialize DaemonClientKind");
            assert_eq!(decoded, variant);
        }
    }
}

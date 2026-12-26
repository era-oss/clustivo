//! Compile-time static EN/VI localization catalog and strongly-typed [`MsgKey`] enum
//! with 100% EN/VI parity enforced by tests.

use clustivo_types::Language;

macro_rules! define_i18n_catalog {
    (
        $( $variant:ident => ($key:literal, $en:literal, $vi:literal) ),+ $(,)?
    ) => {
        /// Strongly-typed localization message key covering all Clustivo M1/M2/M3 surfaces.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum MsgKey {
            $( $variant, )+
        }

        impl MsgKey {
            /// Exhaustive list of every registered [`MsgKey`] variant.
            pub const ALL: &'static [Self] = &[
                $( Self::$variant, )+
            ];

            /// Canonical dot-separated string key matching [`ENTRIES`].
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $key, )+
                }
            }

            /// O(1) compile-time lookup for `(self, lang)`.
            #[must_use]
            pub const fn translate(self, lang: Language) -> &'static str {
                match self {
                    $(
                        Self::$variant => match lang {
                            Language::En => $en,
                            Language::Vi => $vi,
                        },
                    )+
                }
            }
        }

        /// Canonical `(key, en, vi)` table covering all Clustivo IDE surfaces and actions.
        pub const ENTRIES: &[(&str, &str, &str)] = &[
            $( ($key, $en, $vi), )+
        ];
    };
}

define_i18n_catalog! {
    // App & shell
    AppName => ("app.name", "Clustivo", "Clustivo"),
    AppTagline => (
        "app.tagline",
        "Native Kubernetes Desktop IDE",
        "IDE Kubernetes Desktop Thuần Native"
    ),
    ShellHotbar => ("shell.hotbar", "Clusters", "Cụm"),
    ShellAllNamespaces => ("shell.all_namespaces", "All Namespaces", "Tất cả Namespace"),
    ShellReadOnlyBadge => ("shell.read_only_badge", "READ-ONLY", "CHỈ ĐỌC"),
    ShellProdBadge => ("shell.prod_badge", "PROD", "SẢN XUẤT"),
    ShellToggleSidebar => ("shell.toggle_sidebar", "Toggle Sidebar", "Ẩn/Hiện Thanh Bên"),
    ShellToggleDock => ("shell.toggle_dock", "Toggle Bottom Dock", "Ẩn/Hiện Khay Dưới"),
    ShellCommandPalette => ("shell.command_palette", "Command Palette", "Bảng Lệnh"),
    ShellCommandPalettePlaceholder => (
        "shell.command_palette_placeholder",
        "Jump to cluster, resource, or action…",
        "Đi tới cụm, tài nguyên hoặc thao tác…"
    ),
    ShellCommandModePlaceholder => (
        "shell.command_mode_placeholder",
        ":po, :dp, :ns, :ctx, :helm, :topo, :pf, :cap",
        ":po, :dp, :ns, :ctx, :helm, :topo, :pf, :cap"
    ),
    ShellFilterPlaceholder => (
        "shell.filter_placeholder",
        "Filter: status = Running restarts > 0 age < 1h",
        "Lọc: status = Running restarts > 0 age < 1h"
    ),
    ShellErrorZoom => ("shell.error_zoom", "Error Zoom", "Chỉ Hiện Lỗi"),
    ShellRefresh => ("shell.refresh", "Refresh", "Làm mới"),
    ShellShortcutsTitle => ("shell.shortcuts_title", "Keyboard Shortcuts", "Phím Tắt"),
    ShellSplitPane => ("shell.split_pane", "Split Pane", "Chia Khung"),
    ShellIconRail => ("shell.icon_rail", "Compact Icon Rail", "Thanh Biểu Tượng Gọn"),
    ShellTrayQuickSwitcher => (
        "shell.tray_quick_switcher",
        "Tray Quick-Switcher",
        "Chuyển Nhanh Khay Hệ Thống"
    ),

    // Navigation sections (M1 + M2 + M3)
    NavCatalog => ("nav.catalog", "Cluster Catalog", "Danh Mục Cụm"),
    NavFleet => ("nav.fleet", "Fleet Overview", "Tổng Quan Đội Cụm"),
    NavPulse => ("nav.pulse", "Cluster Pulse", "Tổng Quan Cụm"),
    NavWorkloads => ("nav.workloads", "Workloads", "Khối Lượng Công Việc"),
    NavPods => ("nav.pods", "Pods", "Pods"),
    NavDeployments => ("nav.deployments", "Deployments", "Deployments"),
    NavStatefulSets => ("nav.statefulsets", "StatefulSets", "StatefulSets"),
    NavDaemonSets => ("nav.daemonsets", "DaemonSets", "DaemonSets"),
    NavJobs => ("nav.jobs", "Jobs & CronJobs", "Jobs & CronJobs"),
    NavNetworking => ("nav.networking", "Networking", "Mạng"),
    NavGatewayApi => ("nav.gateway_api", "Gateway API", "Gateway API"),
    NavServices => ("nav.services", "Services", "Services"),
    NavIngresses => ("nav.ingresses", "Ingresses", "Ingresses"),
    NavReachability => ("nav.reachability", "Reachability Matrix", "Ma Trận Kết Nối"),
    NavStorage => ("nav.storage", "Storage", "Lưu Trữ"),
    NavConfig => ("nav.config", "Config & Secrets", "Cấu Hình & Secrets"),
    NavRbac => ("nav.rbac", "Access Control (RBAC)", "Phân Quyền (RBAC)"),
    NavCluster => ("nav.cluster", "Cluster & Nodes", "Cụm & Nodes"),
    NavCrds => ("nav.crds", "Custom Resources (CRDs)", "Tài Nguyên Tùy Biến (CRDs)"),
    NavCrdsFilterPlaceholder => ("nav.crds_filter_placeholder", "Filter CRDs...", "Lọc CRD..."),
    NavCrdsNoMatches => ("nav.crds_no_matches", "No matching CRDs", "Không có CRD phù hợp"),
    NavHelm => ("nav.helm", "Helm Releases", "Bản Phát Hành Helm"),
    NavGitOps => ("nav.gitops", "GitOps (Argo / Flux)", "GitOps (Argo / Flux)"),
    NavTopology => ("nav.topology", "Resource Map", "Bản Đồ Tài Nguyên"),
    NavNodeTopology => ("nav.node_topology", "Node Topology", "Sơ Đồ Node"),
    NavHeatmap => ("nav.heatmap", "Pod Heatmap", "Bản Đồ Nhiệt Pod"),
    NavXRay => ("nav.xray", "XRay Tree", "Cây XRay"),
    NavTimeline => ("nav.timeline", "Change Timeline", "Dòng Thời Gian Biến Động"),
    NavEvents => ("nav.events", "Live Events", "Sự Kiện Trực Tiếp"),
    NavPromQl => ("nav.promql", "PromQL Explorer", "Trình Truy Vấn PromQL"),
    NavAlerts => ("nav.alerts", "Prometheus Alerts", "Cảnh Báo Prometheus"),
    NavSanitizer => ("nav.sanitizer", "Cluster Sanitizer", "Kiểm Toán Cụm"),
    NavUpgrade => ("nav.upgrade", "Upgrade Readiness", "Sẵn Sàng Nâng Cấp"),
    NavSecurity => ("nav.security", "Security Center", "Trung Tâm Bảo Mật"),
    NavCapacity => ("nav.capacity", "Capacity Matrix", "Ma Trận Tài Nguyên"),
    NavRightsizing => ("nav.rightsizing", "FinOps & Rightsizing", "FinOps & Tối Ưu Cỡ"),
    NavPortForwards => ("nav.port_forwards", "Port Forwards", "Chuyển Tiếp Cổng"),
    NavLogs => ("nav.logs", "Logs", "Nhật Ký"),
    NavTerminal => ("nav.terminal", "Terminal", "Thiết Bị Đầu Cuối"),
    NavProjects => ("nav.projects", "App Projects", "Dự Án Ứng Dụng"),
    NavSnapshots => ("nav.snapshots", "Snapshot Time-Machine", "Ảnh Chụp Cấu Hình"),
    NavAiAgent => ("nav.ai_agent", "AI Agent", "Trợ Lý AI"),
    NavUpdates => ("nav.updates", "Updates", "Cập nhật"),
    NavSettings => ("nav.settings", "Settings", "Cài Đặt"),

    // Connection states & Catalog
    ClusterConnected => ("cluster.connected", "Connected", "Đã kết nối"),
    ClusterConnecting => ("cluster.connecting", "Connecting…", "Đang kết nối…"),
    ClusterDisconnected => ("cluster.disconnected", "Disconnected", "Đã ngắt kết nối"),
    ClusterSignInNeeded => ("cluster.sign_in_needed", "Sign-in needed", "Cần đăng nhập lại"),
    ClusterReauth => ("cluster.reauth", "Sign In / Re-authenticate", "Đăng Nhập Lại"),
    ClusterConnect => ("cluster.connect", "Connect", "Kết nối"),
    ClusterDisconnect => ("cluster.disconnect", "Disconnect", "Ngắt kết nối"),
    ClusterControlPlane => ("cluster.control_plane", "Control Plane", "Mặt Phẳng Điều Khiển"),
    ClusterNotVisible => (
        "cluster.not_visible",
        "Not visible (managed or restricted)",
        "Không khả dụng (quản trị hoặc hạn chế quyền)"
    ),
    CatalogSearchPlaceholder => (
        "catalog.search_placeholder",
        "Search clusters, folders, or contexts…",
        "Tìm cụm, thư mục hoặc context…"
    ),
    CatalogExecPluginBadge => ("catalog.exec_plugin_badge", "Exec plugin", "Plugin xác thực"),
    CatalogTlsInsecureBadge => (
        "catalog.tls_insecure_badge",
        "TLS not verified",
        "TLS chưa xác minh"
    ),
    CatalogLocalDevBadge => ("catalog.local_dev_badge", "Local Dev", "Cụm Cục Bộ"),
    CatalogFolders => ("catalog.folders", "Folders", "Thư mục"),
    FleetHealthyClusters => (
        "fleet.healthy_clusters",
        "{healthy} of {total} clusters healthy",
        "{healthy} trên {total} cụm ổn định"
    ),
    FleetGitOpsMatrix => ("fleet.gitops_matrix", "GitOps Fleet Matrix", "Ma Trận GitOps Đội Cụm"),

    // Table columns
    ColName => ("col.name", "Name", "Tên"),
    ColNamespace => ("col.namespace", "Namespace", "Namespace"),
    ColCluster => ("col.cluster", "Cluster", "Cụm"),
    ColStatus => ("col.status", "Status", "Trạng thái"),
    ColContainers => ("col.containers", "Containers", "Container"),
    ColReady => ("col.ready", "Ready", "Sẵn sàng"),
    ColRestarts => ("col.restarts", "Restarts", "Khởi động lại"),
    ColControlledBy => ("col.controlled_by", "Controlled By", "Quản lý bởi"),
    ColNode => ("col.node", "Node", "Node"),
    ColIp => ("col.ip", "IP", "IP"),
    ColCpu => ("col.cpu", "CPU", "CPU"),
    ColMemory => ("col.memory", "Memory", "Bộ nhớ"),
    ColAge => ("col.age", "Age", "Tuổi"),

    // Inspector & core actions
    InspectorOverview => ("inspector.overview", "Overview", "Tổng quan"),
    InspectorYaml => ("inspector.yaml", "YAML", "YAML"),
    InspectorDiff => ("inspector.diff", "Diff", "So sánh"),
    InspectorEvents => ("inspector.events", "Events", "Sự kiện"),
    InspectorUsedBy => ("inspector.used_by", "Used By", "Được dùng bởi"),
    InspectorEgoMap => ("inspector.ego_map", "Object Map", "Sơ Đồ Quan Hệ"),
    InspectorTlsCert => ("inspector.tls_cert", "TLS Certificate", "Chứng Chỉ TLS"),
    InspectorMinimizeToDock => (
        "inspector.minimize_to_dock",
        "Minimize to Dock",
        "Thu gọn xuống Khay"
    ),
    InspectorOpenAsDrawer => (
        "inspector.open_as_drawer",
        "Open as Drawer",
        "Mở dạng Ngăn Kéo"
    ),
    InspectorHideManagedFields => (
        "inspector.hide_managed_fields",
        "Hide managedFields",
        "Ẩn managedFields"
    ),
    ActionScale => ("action.scale", "Scale", "Điều chỉnh số bản sao"),
    ActionRestart => ("action.restart", "Rollout Restart", "Khởi động lại Rollout"),
    ActionRolloutPause => ("action.rollout_pause", "Pause Rollout", "Tạm Dừng Rollout"),
    ActionRolloutResume => ("action.rollout_resume", "Resume Rollout", "Tiếp Tục Rollout"),
    ActionRolloutRollback => ("action.rollout_rollback", "Rollback Rollout", "Hoàn Tác Rollout"),
    ActionTriggerCronJob => ("action.trigger_cronjob", "Trigger Now", "Chạy Ngay"),
    ActionSuspend => ("action.suspend", "Suspend", "Tạm Ngừng"),
    ActionResume => ("action.resume", "Resume", "Khôi Phục"),
    ActionEvictPod => ("action.evict_pod", "Evict Pod", "Trục Xuất Pod"),
    ActionSetDefaultIngressClass => (
        "action.set_default_ingress_class",
        "Set as Default",
        "Đặt Làm Mặc Định"
    ),
    ActionDelete => ("action.delete", "Delete", "Xóa"),
    ActionForceFinalize => ("action.force_finalize", "Force Finalize", "Gỡ Finalizer Cưỡng Bức"),
    ActionEditYaml => ("action.edit_yaml", "Edit YAML", "Sửa YAML"),
    ActionSaveYaml => ("action.save_yaml", "Save YAML…", "Lưu YAML…"),
    ActionDryRun => ("action.dry_run", "Dry-Run Diff", "Chạy Thử & So Sánh"),
    ActionApply => ("action.apply", "Apply", "Áp dụng"),
    ActionLogs => ("action.logs", "Stream Logs", "Xem Nhật Ký"),
    ActionExec => ("action.exec", "Exec Shell", "Mở Shell"),
    ActionAttachPod => ("action.attach_pod", "Attach", "Gắn Kết Terminal"),
    ActionDebugEphemeral => (
        "action.debug_ephemeral",
        "Debug Container",
        "Gắn Container Gỡ Lỗi"
    ),
    ActionPortForward => ("action.port_forward", "Port Forward", "Chuyển Tiếp Cổng"),
    ActionOpenBrowser => ("action.open_browser", "Open in Browser", "Mở Trình Duyệt"),
    ActionRevealSecret => ("action.reveal_secret", "Reveal Secret", "Hiện Giá Trị Secret"),
    ActionHideSecret => ("action.hide_secret", "Mask Secret", "Che Giá Trị Secret"),
    ActionSweepAll => ("action.sweep_all", "Sweep All Resources", "Quét Toàn Bộ Tài Nguyên"),
    ActionJsonPathQuery => ("action.jsonpath_query", "JSONPath Query", "Truy Vấn JSONPath"),
    ActionExport => ("action.export", "Export…", "Xuất Tệp…"),
    ActionCancel => ("action.cancel", "Cancel", "Hủy"),
    ActionConfirm => ("action.confirm", "Confirm", "Xác nhận"),
    ActionCopy => ("action.copy", "Copy", "Sao chép"),
    ActionClose => ("action.close", "Close", "Đóng"),

    // Node Cordon / Drain / Taints & PVC Resize & Secret Edit
    NodeCordon => ("node.cordon", "Cordon Node", "Chặn Lập Lịch Node"),
    NodeUncordon => ("node.uncordon", "Uncordon Node", "Mở Lập Lịch Node"),
    NodeDrain => ("node.drain", "Drain Node", "Rút Pod Khỏi Node"),
    NodeDrainDialogTitle => (
        "node.drain_dialog_title",
        "Drain Node `{name}`",
        "Rút Pod Khỏi Node `{name}`"
    ),
    NodeDrainIgnoreDaemonSets => (
        "node.drain_ignore_daemonsets",
        "Ignore DaemonSets",
        "Bỏ Qua DaemonSets"
    ),
    NodeDrainDeleteEmptyDir => (
        "node.drain_delete_emptydir",
        "Delete emptyDir Data",
        "Xóa Dữ Liệu emptyDir"
    ),
    NodeDrainGracePeriod => (
        "node.drain_grace_period",
        "Grace Period (s)",
        "Thời Gian Chờ (giây)"
    ),
    NodeDrainPreview => ("node.drain_preview", "Preview PDB Impact", "Xem Trước Tác Động PDB"),
    NodeDrainPdbRisk => (
        "node.drain_pdb_risk",
        "PDB / Single-Replica Risk",
        "Rủi Ro PDB / Bản Sao Đơn"
    ),
    NodeTaintsLabels => ("node.taints_labels", "Taints & Labels", "Taints & Nhãn"),

    PvcResize => ("pvc.resize", "Resize PVC", "Mở Rộng PVC"),
    PvcResizeDialogTitle => (
        "pvc.resize_dialog_title",
        "Resize PersistentVolumeClaim `{name}`",
        "Mở Rộng PersistentVolumeClaim `{name}`"
    ),
    PvcCurrentCapacity => ("pvc.current_capacity", "Current Capacity", "Dung Lượng Hiện Tại"),
    PvcNewSize => ("pvc.new_size", "Requested New Size", "Dung Lượng Mới"),
    PvcExpansionUnsupported => (
        "pvc.expansion_unsupported",
        "StorageClass does not allow volume expansion",
        "StorageClass không hỗ trợ mở rộng ổ đĩa"
    ),

    SecretEdit => ("secret.edit", "Edit Secret", "Sửa Secret"),
    SecretRawUtf8 => ("secret.raw_utf8", "UTF-8 Text", "Văn Bản UTF-8"),
    SecretBase64 => ("secret.base64", "Base64", "Base64"),
    SecretAddKey => ("secret.add_key", "Add Key", "Thêm Khóa"),
    SecretUndoDelete => ("secret.undo_delete", "Undo Delete", "Hoàn Tác Xóa"),
    SecretClipboardAutoClear => (
        "secret.clipboard_auto_clear",
        "Copied — clipboard clears automatically in {seconds}s",
        "Đã sao chép — bộ nhớ tạm tự xóa sau {seconds} giây"
    ),

    // Container File Browser & HTTP Benchmark
    FilesTitle => ("files.title", "Container File Browser", "Trình Duyệt Tệp Container"),
    FilesDownload => ("files.download", "Download File", "Tải Tệp Về"),
    FilesExecNotice => (
        "files.exec_notice",
        "Opt-in via Pod exec (requires pods/exec RBAC)",
        "Tùy chọn qua Pod exec (yêu cầu quyền pods/exec)"
    ),
    FilesTruncated => (
        "files.truncated",
        "Preview truncated ({bytes} bytes total)",
        "Bản xem trước bị cắt gọn (tổng {bytes} byte)"
    ),

    BenchmarkTitle => ("benchmark.title", "HTTP Burst Benchmark", "Đo Hiệu Năng HTTP"),
    BenchmarkRun => ("benchmark.run", "Run Benchmark", "Chạy Đo Hiệu Năng"),
    BenchmarkRequests => ("benchmark.requests", "Total Requests", "Tổng Yêu Cầu"),
    BenchmarkConcurrency => ("benchmark.concurrency", "Concurrency", "Đồng Thời"),
    BenchmarkRps => ("benchmark.rps", "Requests / sec", "Yêu cầu / giây"),
    BenchmarkLatencyPercentiles => (
        "benchmark.latency_percentiles",
        "Latency p50 / p95 / p99",
        "Độ trễ p50 / p95 / p99"
    ),

    // Safety, RBAC & Audit
    SafetyReadOnlyBlocked => (
        "safety.read_only_blocked",
        "Blocked: cluster or global Read-Only mode is active",
        "Đã chặn: chế độ Chỉ Đọc đang bật"
    ),
    SafetyConfirmProdDelete => (
        "safety.confirm_prod_delete",
        "Type `{name}` to confirm deleting this Production resource",
        "Nhập `{name}` để xác nhận xóa tài nguyên Sản Xuất này"
    ),
    SafetyRbacDenied => (
        "safety.rbac_denied",
        "Disabled: insufficient Kubernetes RBAC permission",
        "Đã vô hiệu: không đủ quyền Kubernetes RBAC"
    ),
    AuditHistoryTitle => ("audit.history_title", "Write-Audit History", "Lịch Sử Ghi Kiểm Toán"),
    AuditEmpty => ("audit.empty", "No recorded mutations yet", "Chưa có chỉnh sửa nào được ghi"),

    // Logs, Terminal, Topology, Heatmap, PromQL, Alerts, Snapshots
    LogsFollow => ("logs.follow", "Follow", "Theo dõi"),
    LogsPrevious => ("logs.previous", "Previous", "Container trước"),
    LogsTimestamps => ("logs.timestamps", "Timestamps", "Mốc thời gian"),
    LogsWrap => ("logs.wrap", "Wrap", "Xuống dòng"),
    LogsCopyRaw => ("logs.copy_raw", "Copy Raw Lines", "Sao Chép Dòng Thô"),
    LogsExcludeRegex => ("logs.exclude_regex", "Exclude regex…", "Loại trừ regex…"),
    LogsStreamsCapped => (
        "logs.streams_capped",
        "{active} of {total} pods streaming",
        "Đang xem {active} trên {total} pod"
    ),

    TopologyLayoutArchitecture => ("topology.layout.architecture", "Architecture", "Kiến trúc"),
    TopologyLayoutLanes => ("topology.layout.lanes", "Lanes", "Làn"),
    TopologyLayoutGrouped => ("topology.layout.grouped", "Grouped", "Nhóm"),
    TopologyLayoutForce => ("topology.layout.force", "Force", "Lực"),
    TopologyEgo1Hop => ("topology.ego_1hop", "1-Hop Ego", "Vùng 1 bước"),
    TopologyEgo2Hop => ("topology.ego_2hop", "2-Hop Ego", "Vùng 2 bước"),
    TopologyBlastRadius => ("topology.blast_radius", "Blast Radius", "Phạm Vi Ảnh Hưởng"),
    TopologyExportPng => ("topology.export_png", "Export PNG", "Xuất PNG"),
    TopologyExportSvg => ("topology.export_svg", "Export SVG", "Xuất SVG"),
    TopologyExportPdf => ("topology.export_pdf", "Export PDF", "Xuất PDF"),

    HeatmapTitle => ("heatmap.title", "Pod & Node Tile Heatmap", "Bản Đồ Nhiệt Pod & Node"),
    HeatmapGroupBy => ("heatmap.group_by", "Group By", "Nhóm Theo"),
    HeatmapColorBy => ("heatmap.color_by", "Color By", "Tô Màu Theo"),

    PromQlTitle => ("promql.title", "PromQL Metrics Explorer", "Trình Truy Vấn PromQL"),
    PromQlRun => ("promql.run", "Run Query", "Chạy Truy Vấn"),
    PromQlInstant => ("promql.instant", "Instant", "Tức Thời"),
    PromQlRange => ("promql.range", "Range", "Khoảng Thời Gian"),
    PromQlSnippets => ("promql.snippets", "Saved Snippets", "Mẫu Truy Vấn Đã Lưu"),
    PromQlEmptySamples => (
        "promql.empty_samples",
        "Query succeeded with zero samples",
        "Truy vấn thành công nhưng không có mẫu dữ liệu"
    ),
    PromQlAccessibleTable => (
        "promql.accessible_table",
        "Accessible Table View",
        "Chế Độ Bảng Trợ Năng"
    ),
    AlertsTitle => ("alerts.title", "Active Prometheus Alerts", "Cảnh Báo Prometheus Đang Bật"),
    AlertsFiring => ("alerts.firing", "Firing", "Đang Cảnh Báo"),
    AlertsPending => ("alerts.pending", "Pending", "Đang Chờ"),

    SnapshotsTitle => (
        "snapshots.title",
        "Config Snapshot Time-Machine",
        "Máy Thời Gian Ảnh Chụp Cấu Hình"
    ),
    SnapshotsSave => ("snapshots.save", "Capture Snapshot", "Lưu Ảnh Chụp"),
    SnapshotsDiff => ("snapshots.diff", "Diff Snapshots", "So Sánh Ảnh Chụp"),
    SnapshotsAdded => ("snapshots.added", "Added", "Đã Thêm"),
    SnapshotsRemoved => ("snapshots.removed", "Removed", "Đã Xóa"),
    SnapshotsModified => ("snapshots.modified", "Modified", "Đã Sửa"),

    // Helm & GitOps
    HelmRevision => ("helm.revision", "Revision", "Phiên bản"),
    HelmValues => ("helm.values", "Values", "Giá trị"),
    HelmManifest => ("helm.manifest", "Manifest", "Bản kê"),
    HelmDiffRevisions => ("helm.diff_revisions", "Diff Revisions", "So Sánh Phiên Bản"),
    HelmRepos => ("helm.repos", "Chart Repositories", "Kho Biểu Đồ Helm"),
    HelmAddRepo => ("helm.add_repo", "Add Repo", "Thêm Kho"),
    HelmUpdateRepos => ("helm.update_repos", "Update Repos", "Cập Nhật Kho"),
    HelmInstall => ("helm.install", "Install Chart", "Cài Đặt Biểu Đồ"),
    HelmUpgrade => ("helm.upgrade", "Upgrade Release", "Nâng Cấp Bản Phát Hành"),
    HelmRollback => ("helm.rollback", "Rollback Release", "Hoàn Tác Bản Phát Hành"),
    HelmUninstall => ("helm.uninstall", "Uninstall Release", "Gỡ Cài Đặt"),
    HelmReadme => ("helm.readme", "Chart README", "Tài Liệu README"),
    GitOpsSync => ("gitops.sync", "Sync Application", "Đồng Bộ Ứng Dụng"),
    GitOpsReconcile => ("gitops.reconcile", "Reconcile Now", "Đối Chiếu Ngay"),
    GitOpsSuspend => ("gitops.suspend", "Suspend Sync", "Tạm Ngừng Đồng Bộ"),
    GitOpsSyncPrune => ("gitops.sync_prune", "Prune Resources", "Dọn Tài Nguyên Dư"),
    GitOpsSyncDryRun => ("gitops.sync_dry_run", "Dry-Run", "Chạy Thử"),
    GitOpsSyncApplyOnly => ("gitops.sync_apply_only", "Apply Only", "Chỉ Áp Dụng"),
    GitOpsSyncForce => ("gitops.sync_force", "Force Replace", "Ghi Đè Cưỡng Bức"),

    // Sanitizer, Upgrade Readiness, Security/Trivy, OpenAPI, Templates, FinOps
    SanitizerScore => ("sanitizer.score", "Health Score", "Điểm Sức Khỏe"),
    SanitizerRun => ("sanitizer.run", "Run Sanitizer", "Chạy Kiểm Toán"),

    UpgradeTitle => ("upgrade.title", "Upgrade Readiness Scanner", "Kiểm Tra Sẵn Sàng Nâng Cấp"),
    UpgradeTargetVersion => ("upgrade.target_version", "Target Version", "Phiên Bản Đích"),
    UpgradeRunScan => ("upgrade.run_scan", "Scan Cluster", "Quét Cụm"),
    UpgradeReady => ("upgrade.ready", "Ready to Upgrade", "Sẵn Sàng Nâng Cấp"),
    UpgradeBlocked => ("upgrade.blocked", "Blockers Found", "Phát Hiện Vật Cản"),
    UpgradeApiRemoved => ("upgrade.api_removed", "Removed API", "API Đã Bị Gỡ"),
    UpgradeApiDeprecated => ("upgrade.api_deprecated", "Deprecated API", "API Sắp Ngừng Hỗ Trợ"),
    UpgradeKubeletSkew => ("upgrade.kubelet_skew", "Kubelet Skew", "Lệch Phiên Bản Kubelet"),

    SecurityTitle => ("security.title", "Security & Trivy Center", "Trung Tâm Bảo Mật & Trivy"),
    SecurityRunTrivy => ("security.run_trivy", "Run Trivy Scan", "Chạy Quét Trivy"),
    SecurityCloudIam => ("security.cloud_iam", "Cloud IAM Insights", "Liên Kết Cloud IAM"),
    SecurityExportSaKubeconfig => (
        "security.export_sa_kubeconfig",
        "Export SA Kubeconfig",
        "Xuất Kubeconfig ServiceAccount"
    ),
    SecurityPolicyPacks => ("security.policy_packs", "Policy Packs", "Gói Chính Sách"),
    SecurityExportSarif => ("security.export_sarif", "Export SARIF", "Xuất Báo Cáo SARIF"),
    SecuritySbom => ("security.sbom", "SBOM Components", "Thành Phần SBOM"),

    OpenApiTitle => ("openapi.title", "OpenAPI Field Docs", "Tài Liệu Trường OpenAPI"),
    OpenApiSearchPlaceholder => (
        "openapi.search_placeholder",
        "Search schema fields…",
        "Tìm trường lược đồ…"
    ),
    OpenApiRequired => ("openapi.required", "Required", "Bắt buộc"),
    OpenApiDeprecated => ("openapi.deprecated", "Deprecated", "Ngừng khuyến nghị"),

    TemplatesTitle => ("templates.title", "YAML Templates", "Mẫu YAML Có Sẵn"),
    TemplatesUnsupported => (
        "templates.unsupported",
        "API not served by this cluster",
        "Cụm này không hỗ trợ API này"
    ),
    TemplatesInsert => ("templates.insert", "Insert Template", "Chèn Mẫu"),

    RightsizingTitle => (
        "rightsizing.title",
        "Rightsizing Recommendations",
        "Gợi Ý Tối Ưu Tài Nguyên"
    ),
    RightsizingCopyPatch => (
        "rightsizing.copy_patch",
        "Copy Strategic-Merge Patch",
        "Sao Chép Bản Vá YAML"
    ),
    FinOpsEstimatedBadge => ("finops.estimated_badge", "Estimated", "Ước Tính"),
    OpenCostTitle => ("opencost.title", "OpenCost Allocation", "Phân Bổ Chi Phí OpenCost"),

    // Cloud Wizards, Network Profiles, SSH Picker, Plugins, Presets, Projects
    CloudWizardsTitle => ("cloud.wizards_title", "Cloud Cluster Import", "Nhập Cụm Đám Mây"),
    CloudDiscover => ("cloud.discover", "Discover Clusters", "Tìm Cụm"),
    CloudImport => ("cloud.import", "Import to Kubeconfig", "Nhập Vào Kubeconfig"),
    CloudEks => ("cloud.eks", "AWS EKS", "AWS EKS"),
    CloudAks => ("cloud.aks", "Azure AKS", "Azure AKS"),
    CloudGke => ("cloud.gke", "GCP GKE", "GCP GKE"),

    NetworkProfilesTitle => (
        "network.profiles_title",
        "Proxy & SSH Bastion Profiles",
        "Hồ Sơ Proxy & SSH Bastion"
    ),
    NetworkAddProfile => ("network.add_profile", "Add Profile", "Thêm Hồ Sơ"),
    NetworkDirect => ("network.direct", "Direct Connection", "Kết Nối Trực Tiếp"),
    NetworkHttpProxy => ("network.http_proxy", "HTTP / HTTPS Proxy", "Proxy HTTP / HTTPS"),
    NetworkSocks5 => ("network.socks5", "SOCKS5 Proxy", "Proxy SOCKS5"),
    NetworkSshBastion => ("network.ssh_bastion", "SSH Bastion / Coder", "SSH Bastion / Coder"),

    SshPickerTitle => ("ssh.picker_title", "Choose an SSH Host", "Chọn Máy Chủ SSH"),
    SshPickerEmpty => (
        "ssh.picker_empty",
        "No hosts found in ~/.ssh/config or VS Code Remote-SSH",
        "Không tìm thấy máy chủ trong ~/.ssh/config hoặc VS Code Remote-SSH"
    ),

    PluginsTitle => ("plugins.title", "Action Plugins", "Tiện Ích Hành Động"),
    PluginsRun => ("plugins.run", "Run Plugin", "Chạy Tiện Ích"),
    PluginsReload => ("plugins.reload", "Reload plugins.toml", "Tải Lại plugins.toml"),

    PresetsTitle => ("presets.title", "Workspace Presets", "Gói Cấu Hình Làm Việc"),
    PresetsExport => (
        "presets.export",
        "Export Sanitized Preset",
        "Xuất Gói Đã Lọc Bí Mật"
    ),
    PresetsImport => ("presets.import", "Import Preset", "Nhập Gói Cấu Hình"),
    PresetsSanitizedNote => (
        "presets.sanitized_note",
        "Secrets, tokens, and kubeconfig paths are never exported",
        "Bí mật, token và đường dẫn kubeconfig không bao giờ được xuất"
    ),

    ProjectsTitle => ("projects.title", "Application Projects", "Dự Án Ứng Dụng"),
    ProjectsNew => ("projects.new", "New Project", "Tạo Dự Án"),

    // AI Agent ("Ask First") & Local Read-Only MCP Server
    AiTitle => ("ai.title", "AI Troubleshooting Agent", "Trợ Lý Chẩn Đoán AI"),
    AiAskFirstBadge => ("ai.ask_first_badge", "Ask First", "Hỏi Trước Khi Chạy"),
    AiDisabledNotice => (
        "ai.disabled_notice",
        "Opt-in only: enable an ACP CLI, Ollama, or BYOK key in Settings",
        "Tùy chọn bật: cấu hình ACP CLI, Ollama hoặc khóa BYOK trong Cài Đặt"
    ),
    AiPromptPlaceholder => (
        "ai.prompt_placeholder",
        "Ask about failing pods, YAML diffs, or cluster health…",
        "Hỏi về pod lỗi, chênh lệch YAML hoặc sức khỏe cụm…"
    ),
    AiSend => ("ai.send", "Send", "Gửi"),
    AiApproveAction => ("ai.approve_action", "Approve Action", "Chấp Thuận Thao Tác"),
    AiDenyAction => ("ai.deny_action", "Deny Action", "Từ Chối Thao Tác"),
    AiRedactedDiffTitle => (
        "ai.redacted_diff_title",
        "Proposed Diff (Secrets Redacted)",
        "Bản So Sánh Đề Xuất (Đã Che Bí Mật)"
    ),
    AiAskInTerminal => ("ai.ask_in_terminal", "+ Ask AI", "+ Hỏi AI"),
    AiOpenTerminalTab => (
        "ai.open_terminal_tab",
        "Open in Terminal Tab",
        "Mở trong Tab Terminal"
    ),
    AiReadOnlyProxyBadge => (
        "ai.ro_proxy_badge",
        "Read-Only K8s Proxy",
        "Proxy K8s Chỉ Đọc"
    ),
    AiAnalyzeLogs => ("ai.analyze_logs", "Ask AI", "Hỏi AI"),
    AiExplainError => ("ai.explain_error", "Explain with AI", "Giải Thích Bằng AI"),
    AiDiagnoseSelected => ("ai.diagnose_selected", "Ask AI", "Hỏi AI"),

    McpTitle => ("mcp.title", "Local Read-Only MCP Server", "Máy Chủ MCP Chỉ Đọc Cục Bộ"),
    McpStart => ("mcp.start", "Start MCP Server", "Khởi Động MCP"),
    McpStop => ("mcp.stop", "Stop MCP Server", "Dừng MCP"),
    McpRunning => ("mcp.running", "Listening on {addr}", "Đang lắng nghe tại {addr}"),
    McpStopped => ("mcp.stopped", "Stopped", "Đã dừng"),
    McpReadOnlyBadge => ("mcp.read_only_badge", "127.0.0.1 Read-Only", "127.0.0.1 Chỉ Đọc"),

    // Themes & Settings
    ThemeAdaptive => ("theme.adaptive", "Adaptive Dark", "Tối Thích Ứng"),
    ThemeStudioLight => ("theme.studio_light", "Studio Light", "Sáng Studio"),
    ThemeHighContrast => ("theme.high_contrast", "High Contrast (AAA)", "Tương Phản Cao (AAA)"),
    ThemeK9sDense => ("theme.k9s_dense", "k9s Dense", "Siêu Gọn k9s"),
    SettingsLanguage => ("settings.language", "Language", "Ngôn ngữ"),
    SettingsTheme => ("settings.theme", "Theme", "Giao diện"),
    SettingsFontScale => ("settings.font_scale", "Font Scale", "Cỡ chữ"),
    SettingsGlobalReadOnly => (
        "settings.global_read_only",
        "Global Read-Only Mode",
        "Chế Độ Chỉ Đọc Toàn Cục"
    ),
    SettingsReducedMotion => (
        "settings.reduced_motion",
        "Reduce Motion",
        "Giảm Hiệu Ứng Chuyển Động"
    ),
    SettingsPersona => ("settings.persona", "Sidebar Persona", "Chế Độ Thanh Bên"),
    SettingsPersonaOperator => ("settings.persona.operator", "Operator", "Vận Hành"),
    SettingsPersonaDeveloper => ("settings.persona.developer", "Developer", "Phát Triển"),
    SettingsPricing => ("settings.pricing", "Cloud Pricing Sheet", "Bảng Giá Đám Mây"),
    SettingsExternalLinks => (
        "settings.external_links",
        "External Tracing & Log Links",
        "Liên Kết Tracing & Nhật Ký Ngoài"
    ),
    SettingsKeymaps => ("settings.keymaps", "Custom Keymaps", "Tùy Chỉnh Phím Tắt"),
    SettingsTrayEnabled => (
        "settings.tray_enabled",
        "Enable System Tray Quick-Switcher",
        "Bật Khay Hệ Thống Chuyển Cụm Nhanh"
    ),
    SettingsSave => ("settings.save", "Save Settings", "Lưu Cài Đặt"),

    // Auto-Updater (F-17)
    UpdateTitle => ("update.title", "Software Updates", "Cập Nhật Phần Mềm"),
    UpdateChecking => ("update.checking", "Checking for updates…", "Đang kiểm tra cập nhật…"),
    UpdateUpdaterTitle => ("update.updater_title", "Clustivo Updater", "Trình Cập Nhật Clustivo"),
    UpdateUpToDate => ("update.up_to_date", "Clustivo is up to date", "Clustivo đang ở phiên bản mới nhất"),
    UpdateAvailable => ("update.available", "Update available: v{ver}", "Có bản cập nhật mới: v{ver}"),
    UpdateUnavailable => ("update.unavailable", "Update check unavailable (offline or rate-limited)", "Không thể kiểm tra cập nhật (ngoại tuyến hoặc bị giới hạn tốc độ)"),
    UpdateCheckBtn => ("update.check_btn", "Check for Updates", "Kiểm Tra Cập Nhật"),
    UpdateDownloadAndRestartBtn => ("update.download_and_restart_btn", "Download & Restart", "Tải Về & Khởi Động Lại"),
    UpdateDownloadBtn => ("update.download_btn", "Download Update", "Tải Bản Cập Nhật"),
    UpdateRestartNowBtn => ("update.restart_now_btn", "Restart Now", "Khởi Động Lại Ngay"),
    UpdateCancelBtn => ("update.cancel_btn", "Cancel", "Hủy"),
    UpdateSkipVersionBtn => ("update.skip_version_btn", "Skip This Version", "Bỏ Qua Phiên Bản Này"),
    UpdateRemindLaterBtn => ("update.remind_later_btn", "Remind Me Later", "Nhắc Lại Sau"),
    UpdateClearSkippedBtn => ("update.clear_skipped_btn", "Clear Skipped Version", "Xóa Phiên Bản Đã Bỏ Qua"),
    UpdateOpenReleaseBtn => ("update.open_release_btn", "Open Release Page", "Mở Trang Phát Hành"),
    UpdateCopyCommandBtn => ("update.copy_command_btn", "Copy Upgrade Command", "Sao Chép Lệnh Nâng Cấp"),
    UpdateReleaseNotes => ("update.release_notes", "Release Notes", "Ghi Chú Phát Hành"),
    UpdateNoReleaseNotes => ("update.no_release_notes", "No release notes published for this release.", "Không có ghi chú phát hành cho phiên bản này."),
    UpdateChannelLabel => ("update.channel_label", "Update Channel", "Kênh Cập Nhật"),
    UpdateChannelStable => ("update.channel.stable", "Stable", "Ổn Định"),
    UpdateChannelBeta => ("update.channel.beta", "Beta", "Thử Nghiệm"),
    UpdateAutoCheck => ("update.auto_check", "Automatically check for updates", "Tự động kiểm tra cập nhật"),
    UpdateAutoCheckDesc => ("update.auto_check_desc", "Checks GitHub Releases at most every 12 hours using conditional ETag caching.", "Kiểm tra GitHub Releases tối đa mỗi 12 giờ với bộ nhớ đệm ETag có điều kiện."),
    UpdateExternallyManagedTitle => ("update.external_title", "Managed by {manager}", "Được quản lý bởi {manager}"),
    UpdateExternallyManagedHint => ("update.external_hint", "In-app binary replacement is disabled for externally managed installs. Run the command below to upgrade safely:", "Cập nhật trực tiếp bị tắt cho bản cài qua trình quản lý gói. Chạy lệnh bên dưới để nâng cấp an toàn:"),
    UpdateStageChecking => ("update.stage.checking", "Checking releases", "Đang kiểm tra phát hành"),
    UpdateStageDownloading => ("update.stage.downloading", "Downloading update", "Đang tải bản cập nhật"),
    UpdateStageVerifying => ("update.stage.verifying", "Verifying Minisign & SHA-256", "Đang xác minh Minisign & SHA-256"),
    UpdateStageInstalling => ("update.stage.installing", "Staging update", "Đang chuẩn bị cài đặt"),
    UpdateStageFinalizing => ("update.stage.finalizing", "Finalizing handoff", "Đang hoàn tất bàn giao"),
    UpdateStageCompleted => ("update.stage.completed", "Ready to restart", "Sẵn sàng khởi động lại"),
    UpdateActiveSessionsTitle => ("update.active_sessions_title", "Active Kubernetes Sessions", "Phiên Kubernetes Đang Hoạt Động"),
    UpdateActiveSessionsBody => ("update.active_sessions_body", "{warning} Restart anyway?", "{warning} Vẫn khởi động lại?"),
    UpdateRollbackTitle => ("update.rollback_title", "Automatic Update Rollback", "Tự Động Khôi Phục Bản Cập Nhật"),
    UpdateRollbackBody => ("update.rollback_body", "Clustivo v{ver} exited unexpectedly during startup ({reason}) and was automatically rolled back.", "Clustivo v{ver} thoát bất thường khi khởi động ({reason}) và đã tự động khôi phục."),
    UpdateConfirmedToast => ("update.confirmed_toast", "Updated to Clustivo v{ver}", "Đã cập nhật lên Clustivo v{ver}"),
    UpdateCancelDownloadBtn => (
        "update.cancel_download_btn",
        "Cancel Download",
        "Hủy Tải Xuống"
    ),
    UpdateInstallOriginLabel => (
        "update.install_origin_label",
        "Install Origin",
        "Nguồn Cài Đặt"
    ),
    UpdateLastCheckedLabel => (
        "update.last_checked_label",
        "Last Checked",
        "Kiểm Tra Gần Nhất"
    ),
    UpdateNextCheckLabel => (
        "update.next_check_label",
        "Next Automatic Check",
        "Lần Kiểm Tra Tự Động Tiếp Theo"
    ),
    UpdateSigningWarningTitle => (
        "update.signing_warning_title",
        "macOS Code-Signing Notice",
        "Cảnh Báo Chữ Ký Mã macOS"
    ),
    UpdateOpenModalBtn => (
        "update.open_modal_btn",
        "Open Update Details",
        "Mở Chi Tiết Cập Nhật"
    ),
    UpdateCurrentVersionLabel => (
        "update.current_version",
        "Current version",
        "Phiên bản hiện tại"
    ),
    UpdateLatestVersionLabel => (
        "update.latest_version",
        "Latest release",
        "Bản phát hành mới nhất"
    ),
    UpdateNotChecked => (
        "update.not_checked",
        "Not checked yet",
        "Chưa kiểm tra"
    ),
    UpdateErrorTitle => (
        "update.error_title",
        "Update check failed",
        "Kiểm tra cập nhật thất bại"
    ),
    UpdateRetryBtn => (
        "update.retry_btn",
        "Retry",
        "Thử Lại"
    ),
    UpdateAssetLabel => (
        "update.asset_label",
        "Download asset",
        "Gói tải xuống"
    ),
    UpdateChecksumLabel => (
        "update.checksum_label",
        "SHA-256 / Minisign",
        "SHA-256 / Minisign"
    ),
    UpdateNotPublished => (
        "update.not_published",
        "Not published",
        "Chưa có"
    ),
    UpdateVerifiedNote => (
        "update.verified_note",
        "Every download is verified with Ed25519 Minisign + SHA-256 before install.",
        "Mọi gói tải xuống đều được xác minh bằng Ed25519 Minisign + SHA-256 trước khi cài."
    ),
    UpdateCheckIntervalLabel => (
        "update.check_interval_label",
        "Check every {hours}h",
        "Kiểm tra mỗi {hours} giờ"
    ),
    UpdateUpToDateCheckedAt => (
        "update.up_to_date_checked_at",
        "Latest version v{ver} checked {age} ago",
        "Phiên bản mới nhất v{ver} đã kiểm tra {age} trước"
    ),
    UpdateInstallProgressTitle => (
        "update.install_progress_title",
        "Update progress",
        "Tiến trình cập nhật"
    ),
    UpdateCancelledToast => (
        "update.cancelled_toast",
        "Update cancelled",
        "Đã hủy cập nhật"
    ),
    UpdateDownloadingTitle => (
        "update.downloading_title",
        "Downloading Clustivo v{ver}",
        "Đang tải Clustivo v{ver}"
    ),
    UpdateStagedTitle => (
        "update.staged_title",
        "Clustivo v{ver} is staged and verified",
        "Clustivo v{ver} đã được xác minh và chuẩn bị"
    ),
    UpdateVerifiedBadge => (
        "update.verified_badge",
        "Signed & verified",
        "Đã ký và xác minh"
    ),
    UpdateReleaseNotesEmptyHint => (
        "update.release_notes_empty_hint",
        "See the GitHub release page for details.",
        "Xem trang phát hành GitHub để biết chi tiết."
    ),

    // Admission Webhooks & ValidatingAdmissionPolicy Inspector (F-05.8)
    NavWebhooks => ("nav.webhooks", "Admission Webhooks", "Webhook Tiếp Nhận"),
    WebhooksTitle => (
        "webhooks.title",
        "Admission Webhooks & Policies",
        "Webhook Tiếp Nhận & Chính Sách"
    ),
    WebhooksInspect => ("webhooks.inspect", "Inspect Webhooks", "Kiểm Tra Webhook"),
    WebhooksFailurePolicyFail => (
        "webhooks.failure_policy_fail",
        "failurePolicy: Fail",
        "failurePolicy: Fail"
    ),
    WebhooksZeroEndpoints => (
        "webhooks.zero_endpoints",
        "0 Ready Endpoints (API Write Risk)",
        "0 Endpoint Sẵn Sàng (Nguy Cơ Chặn Ghi API)"
    ),
    WebhooksMissingService => (
        "webhooks.missing_service",
        "Backing Service Missing",
        "Thiếu Service Hậu Thuẫn"
    ),
    WebhooksHealthy => ("webhooks.healthy", "Healthy", "Ổn Định"),

    // Ecosystem Operator Micro-Views (F-05.6)
    NavOperators => ("nav.operators", "Ecosystem Operators", "Operator Hệ Sinh Thái"),
    OperatorsTitle => (
        "operators.title",
        "Ecosystem Operator Micro-Views",
        "Chế Độ Xem Chuyên Biệt Operator"
    ),
    OperatorsInspect => ("operators.inspect", "Scan Operators", "Quét Operator"),
    OperatorsNoneDetected => (
        "operators.none_detected",
        "No supported ecosystem operator CRDs detected in this cluster.",
        "Không phát hiện CRD của operator hệ sinh thái nào được hỗ trợ trong cụm này."
    ),
    OperatorsCrdsDetected => (
        "operators.crds_detected",
        "{count} CRDs detected",
        "Phát hiện {count} CRD"
    ),

    // Bidirectional Form <-> YAML & Local Drift Diff (F-06.9)
    InspectorForm => ("inspector.form", "Form", "Biểu Mẫu"),
    FormSyncToYaml => ("form.sync_to_yaml", "Sync Form to YAML", "Đồng Bộ Biểu Mẫu Sang YAML"),
    FormSyncFromYaml => (
        "form.sync_from_yaml",
        "Reload From YAML",
        "Tải Lại Từ YAML"
    ),
    FormReplicas => ("form.replicas", "Replicas", "Số Bản Sao"),
    FormContainerImage => ("form.container_image", "Container Image", "Ảnh Container"),
    FormUnsupportedKind => (
        "form.unsupported_kind",
        "Structured form editing is available for Deployments, Services, Ingresses, and ConfigMaps.",
        "Chỉnh sửa dạng biểu mẫu hỗ trợ cho Deployment, Service, Ingress và ConfigMap."
    ),
    DriftTitle => (
        "drift.title",
        "Local Git / Kustomize / Helm Drift Diff",
        "So Sánh Sai Lệch Git / Kustomize / Helm Cục Bộ"
    ),
    DriftRun => ("drift.run", "Diff Against Cluster", "So Sánh Với Cụm"),
    DriftPathPlaceholder => (
        "drift.path_placeholder",
        "Local folder path (YAML, Kustomize overlay, or Helm chart)…",
        "Đường dẫn thư mục cục bộ (YAML, Kustomize overlay hoặc Helm chart)…"
    ),
    DriftInSync => ("drift.in_sync", "In Sync", "Đồng Bộ"),
    DriftDrifted => ("drift.drifted", "Drifted", "Sai Lệch"),
    DriftLocalOnly => ("drift.local_only", "Local Only", "Chỉ Có Cục Bộ"),
    DriftClusterOnly => ("drift.cluster_only", "Cluster Only", "Chỉ Có Trên Cụm"),

    // Clean GitOps-Ready Neat Manifest Export (F-06.10)
    ActionExportNeatYaml => (
        "action.export_neat_yaml",
        "Export Neat YAML",
        "Xuất YAML Sạch (Neat)"
    ),
    ExportNeatToggle => (
        "export.neat_toggle",
        "Neat GitOps Export",
        "Xuất Chuẩn GitOps (Neat)"
    ),
    ExportNeatHint => (
        "export.neat_hint",
        "Strips status, uid, resourceVersion, generation, creationTimestamp, managedFields, and clusterIP",
        "Loại bỏ status, uid, resourceVersion, generation, creationTimestamp, managedFields và clusterIP"
    ),

    // Live Traffic Flow Overlay (F-11.10)
    TopologyTrafficOverlay => (
        "topology.traffic_overlay",
        "Traffic Overlay (Hubble / Istio)",
        "Lớp Lưu Lượng (Hubble / Istio)"
    ),
    TopologyTrafficRps => ("topology.traffic_rps", "{rps} req/s", "{rps} yêu cầu/giây"),
    TopologyTrafficErrorRate => (
        "topology.traffic_error_rate",
        "{rate}% err",
        "{rate}% lỗi"
    ),
    TopologyTrafficLatency => (
        "topology.traffic_latency",
        "p95 {ms}ms",
        "p95 {ms}ms"
    ),
    TopologyTrafficUnavailable => (
        "topology.traffic_unavailable",
        "No Hubble or Istio traffic metrics available for this namespace",
        "Không có chỉ số lưu lượng Hubble hoặc Istio cho namespace này"
    ),

    // Sandboxed WASM Extensions (F-15.4)
    WasmExtensionsTitle => (
        "wasm.extensions_title",
        "Sandboxed WASM Extensions",
        "Tiện Ích Mở Rộng WASM Hộp Cát"
    ),
    WasmExtensionsEmpty => (
        "wasm.extensions_empty",
        "No WASM extensions installed under extensions/ (ABI v1 ready).",
        "Chưa cài tiện ích WASM nào trong thư mục extensions/ (ABI v1 sẵn sàng)."
    ),
    WasmExtensionsReload => (
        "wasm.extensions_reload",
        "Reload Extensions",
        "Tải Lại Tiện Ích"
    ),
    WasmExtensionsCapabilities => (
        "wasm.extensions_capabilities",
        "Capabilities",
        "Quyền Hạn"
    ),
    WasmExtensionsInvalid => (
        "wasm.extensions_invalid",
        "Invalid manifest or binary",
        "Manifest hoặc tệp nhị phân không hợp lệ"
    ),

    // Settings sub-tabs & section labels (GUI-13)
    SettingsTabGeneral => ("settings.tab.general", "General", "Chung"),
    SettingsTabSafety => ("settings.tab.safety", "Safety & Audit", "An Toàn & Kiểm Toán"),
    SettingsTabNetwork => ("settings.tab.network", "Network & SSH", "Mạng & SSH"),
    SettingsTabCloud => ("settings.tab.cloud", "Cloud Wizards", "Trợ Lý Đám Mây"),
    SettingsTabKeymaps => ("settings.tab.keymaps", "Keymaps & Links", "Phím Tắt & Liên Kết"),
    SettingsTabEcosystem => ("settings.tab.ecosystem", "Plugins & MCP", "Tiện Ích & MCP"),
    SettingsTabUpdates => ("settings.tab.updates", "Updates", "Cập Nhật"),
    SettingsSectionAppearance => ("settings.section.appearance", "Appearance", "Giao Diện"),
    SettingsSectionBehavior => ("settings.section.behavior", "Behavior", "Hành Vi"),
    SettingsSectionSafetyLocks => (
        "settings.section.safety_locks",
        "Read-Only & Production Safety Locks",
        "Khóa Chỉ Đọc & Bảo Vệ Sản Xuất"
    ),
    SettingsSectionAuditTrail => (
        "settings.section.audit_trail",
        "Local Write-Audit Trail",
        "Nhật Ký Kiểm Toán Cục Bộ"
    ),
    SettingsSectionPrometheus => (
        "settings.section.prometheus",
        "External Prometheus / Mimir",
        "Prometheus / Mimir Bên Ngoài"
    ),
    SettingsSectionProxies => (
        "settings.section.proxies",
        "Network Proxies & Bastions",
        "Proxy Mạng & Bastion"
    ),
    SettingsSectionCaBundle => (
        "settings.section.ca_bundle",
        "Custom CA Bundle Override",
        "Ghi Đè Gói CA Tùy Chỉnh"
    ),
    SettingsSectionCliOverrides => (
        "settings.section.cli_overrides",
        "CLI Binary Overrides",
        "Ghi Đè Đường Dẫn CLI"
    ),
    SettingsSectionUpdatesPrefs => (
        "settings.section.updates_prefs",
        "Update Preferences",
        "Tùy Chọn Cập Nhật"
    ),
    SettingsNeverChecked => ("settings.never_checked", "Never checked", "Chưa từng kiểm tra"),
    SettingsEmptyList => ("settings.empty_list", "None configured", "Chưa cấu hình"),

    // Heatmap group/color selectors (GUI-13)
    HeatmapGroupNode => ("heatmap.group.node", "Node", "Node"),
    HeatmapGroupNamespace => ("heatmap.group.namespace", "Namespace", "Namespace"),
    HeatmapGroupZone => ("heatmap.group.zone", "Zone", "Vùng (Zone)"),
    HeatmapGroupLabel => ("heatmap.group.label", "Label (app)", "Nhãn (app)"),
    HeatmapColorStatus => ("heatmap.color.status", "Status", "Trạng Thái"),
    HeatmapColorCpuPct => ("heatmap.color.cpu_pct", "CPU %", "CPU %"),
    HeatmapColorMemoryPct => ("heatmap.color.memory_pct", "Memory %", "Bộ Nhớ %"),
    HeatmapColorRestarts => ("heatmap.color.restarts", "Restarts", "Khởi Động Lại"),

    // Timeline & Snapshot Time-Machine view (GUI-13)
    TimelineTitle => ("timeline.title", "Change & Event Timeline", "Dòng Thời Gian Biến Động & Sự Kiện"),
    TimelineLiveTab => ("timeline.live_tab", "Live Timeline", "Dòng Thời Gian Trực Tiếp"),
    TimelineSnapshotsTab => ("timeline.snapshots_tab", "Config Snapshots", "Ảnh Chụp Cấu Hình"),
    TimelineFilterAll => ("timeline.filter_all", "All", "Tất cả"),
    TimelineFilterK8sEvent => ("timeline.filter_k8s_event", "K8s Events", "Sự kiện K8s"),
    TimelineFilterHelm => ("timeline.filter_helm", "Helm", "Helm"),
    TimelineFilterRollout => ("timeline.filter_rollout", "Rollouts", "Rollout"),
    TimelineFilterAudit => ("timeline.filter_audit", "Audit", "Kiểm toán"),
    TimelineEmpty => (
        "timeline.empty",
        "No timeline events match the active filter.",
        "Không có sự kiện dòng thời gian nào khớp bộ lọc hiện tại."
    ),
    TimelineNoSnapshots => (
        "timeline.no_snapshots",
        "No snapshots captured yet. Enter a label and click Capture Snapshot.",
        "Chưa có ảnh chụp nào. Nhập nhãn và nhấn Lưu Ảnh Chụp."
    ),
    TimelineCapturePlaceholder => (
        "timeline.capture_placeholder",
        "Snapshot label (e.g. pre-deploy)…",
        "Nhãn ảnh chụp (vd: pre-deploy)…"
    ),
    TimelineCompareLeft => ("timeline.compare_left", "Baseline (Left)", "Mốc Gốc (Trái)"),
    TimelineCompareRight => ("timeline.compare_right", "Target (Right)", "Đích So Sánh (Phải)"),
    TimelineSelectTwoSnapshots => (
        "timeline.select_two_snapshots",
        "Select two snapshots to compute a structural diff.",
        "Chọn hai ảnh chụp để so sánh biến đổi cấu trúc."
    ),
    TimelineSyncCursor => ("timeline.sync_cursor", "Sync Time Cursor", "Đồng Bộ Mốc Thời Gian"),
    TimelineClearCursor => ("timeline.clear_cursor", "Clear Cursor", "Xóa Mốc Thời Gian"),

    // Inspector additional tabs & labels (GUI-13)
    InspectorFiles => ("inspector.files", "Files", "Tệp"),
    InspectorSecrets => ("inspector.secrets", "Secrets", "Secrets"),
    InspectorActions => ("inspector.actions", "Actions", "Thao Tác"),
    InspectorPinDrawer => ("inspector.pin_drawer", "Pin Drawer", "Ghim Ngăn Kéo"),
    InspectorUnpinDrawer => ("inspector.unpin_drawer", "Unpin Drawer", "Bỏ Ghim Ngăn Kéo"),
    InspectorAskAi => ("inspector.ask_ai", "Ask AI", "Hỏi AI"),
    InspectorValidateYaml => ("inspector.validate_yaml", "Validate YAML", "Kiểm Tra YAML"),
    InspectorNoEvents => ("inspector.no_events", "No related events found", "Không có sự kiện liên quan"),
    InspectorNoUsedBy => ("inspector.no_used_by", "No referencing resources found", "Không có tài nguyên liên kết"),
    InspectorUnsavedDiscarded => (
        "inspector.unsaved_discarded",
        "Unsaved YAML edits were discarded when closing the inspector.",
        "Các chỉnh sửa YAML chưa lưu đã bị hủy khi đóng ngăn kiểm tra."
    ),

    // AccessKit accessible labels for glyph-only & interactive controls (GUI-21)
    A11yMinimizeInspector => ("a11y.minimize_inspector", "Minimize inspector to bottom dock", "Thu gọn ngăn kiểm tra xuống khay dưới"),
    A11yCloseInspector => ("a11y.close_inspector", "Close inspector drawer", "Đóng ngăn kiểm tra"),
    A11yZoomIn => ("a11y.zoom_in", "Zoom in", "Phóng to"),
    A11yZoomOut => ("a11y.zoom_out", "Zoom out", "Thu nhỏ"),
    A11yZoomReset => ("a11y.zoom_reset", "Reset zoom", "Đặt lại tỷ lệ thu phóng"),
    A11yCollapseSidebar => ("a11y.collapse_sidebar", "Collapse sidebar", "Thu gọn thanh bên"),
    A11yExpandSidebar => ("a11y.expand_sidebar", "Expand sidebar", "Mở rộng thanh bên"),
    A11yCloseTab => ("a11y.close_tab", "Close tab", "Đóng thẻ"),
    A11yNewTab => ("a11y.new_tab", "New workspace tab", "Mở thẻ làm việc mới"),
    A11yCloseDialog => ("a11y.close_dialog", "Close dialog", "Đóng hộp thoại"),
    A11yDismissToast => ("a11y.dismiss_toast", "Dismiss notification", "Đóng thông báo"),
    A11yClusterMenu => ("a11y.cluster_menu", "Cluster quick menu", "Menu nhanh cụm"),
    A11yHotbarBrand => ("a11y.hotbar_brand", "Open Cluster Catalog", "Mở Danh Mục Cụm"),
    A11yReachabilityCell => ("a11y.reachability_cell", "Inspect reachability cell", "Kiểm tra ô kết nối mạng"),
    A11yRbacSubject => ("a11y.rbac_subject", "Inspect RBAC subject", "Kiểm tra chủ thể RBAC"),
    A11yTopologyNode => ("a11y.topology_node", "Inspect topology node", "Kiểm tra nút sơ đồ"),
    A11yXrayNode => ("a11y.xray_node", "Toggle XRay node", "Đóng/mở nút XRay"),
    A11yCloseDock => ("a11y.close_dock", "Close bottom dock", "Đóng khay dưới"),

    // Localized enum badge labels replacing raw Debug `{:?}` formatting (GUI-27)
    EnumCloudEks => ("enum.cloud.aws_eks", "AWS EKS", "AWS EKS"),
    EnumCloudAks => ("enum.cloud.azure_aks", "Azure AKS", "Azure AKS"),
    EnumCloudGke => ("enum.cloud.gcp_gke", "GCP GKE", "GCP GKE"),
    EnumIamAwsIrsa => ("enum.iam.aws_irsa", "AWS IRSA", "AWS IRSA"),
    EnumIamAwsPodIdentity => ("enum.iam.aws_pod_identity", "AWS Pod Identity", "AWS Pod Identity"),
    EnumIamAwsAuthConfigMap => ("enum.iam.aws_auth_configmap", "aws-auth ConfigMap", "aws-auth ConfigMap"),
    EnumIamGcpWorkloadIdentity => ("enum.iam.gcp_workload_identity", "GCP Workload Identity", "GCP Workload Identity"),
    EnumIamAzureWorkloadIdentity => ("enum.iam.azure_workload_identity", "Azure Workload Identity", "Azure Workload Identity"),
    EnumAlertFiring => ("enum.alert.firing", "Firing", "Đang Cảnh Báo"),
    EnumAlertPending => ("enum.alert.pending", "Pending", "Đang Chờ"),
    EnumAlertInactive => ("enum.alert.inactive", "Inactive", "Không Hoạt Động"),
    EnumCapacityCluster => ("enum.capacity.cluster", "Cluster", "Cụm"),
    EnumCapacityNodePool => ("enum.capacity.node_pool", "Node Pool", "Nhóm Node"),
    EnumCapacityNode => ("enum.capacity.node", "Node", "Node"),
    EnumCapacityPod => ("enum.capacity.pod", "Pod", "Pod"),
    EnumCapacityContainer => ("enum.capacity.container", "Container", "Container"),
    EnumRightsizingIdle => ("enum.rightsizing.idle", "Idle", "Nhàn Rỗi"),
    EnumRightsizingOverprovisioned => ("enum.rightsizing.overprovisioned", "Overprovisioned", "Cấp Dư Tài Nguyên"),
    EnumRightsizingOomRisk => ("enum.rightsizing.oom_risk", "OOM Risk", "Nguy Cơ Hết Bộ Nhớ"),
    EnumRightsizingMissingRequests => ("enum.rightsizing.missing_requests", "Missing Requests", "Thiếu Yêu Cầu Tài Nguyên"),
    EnumSshUserConfig => ("enum.ssh.user_config", "~/.ssh/config", "~/.ssh/config"),
    EnumSshIncludedConfig => ("enum.ssh.included_config", "SSH Include", "SSH Include"),
    EnumSshVsCodeRemote => ("enum.ssh.vscode_remote", "VS Code Remote-SSH", "VS Code Remote-SSH"),
    EnumSshCoder => ("enum.ssh.coder", "Coder", "Coder"),
    EnumTimeAgo => ("enum.time.ago", "{age} ago", "{age} trước"),

    // Shell, Inspector, Table, PromQL & Catalog localization parity (XPLAT-12)
    ShellOverviewInsights => (
        "shell.overview_insights",
        "Overview & Insights",
        "Tổng Quan & Phân Tích"
    ),
    ShellWhatsNewUpdate => (
        "shell.whats_new_update",
        "What's New & Update",
        "Tính Năng Mới & Cập Nhật"
    ),
    ShellOpenSignInPage => (
        "shell.open_sign_in_page",
        "Open Sign-In Page",
        "Mở Trang Đăng Nhập"
    ),
    ShellSplitPaneLabel => ("shell.split_pane_label", "Split Pane:", "Khung Chia Đôi:"),
    ShellResourceKindsFlyout => (
        "shell.resource_kinds_flyout",
        "Resource Kinds Flyout",
        "Danh Sách Loại Tài Nguyên"
    ),
    ShellFilterNamespacesPlaceholder => (
        "shell.filter_namespaces_placeholder",
        "Filter namespaces…",
        "Lọc namespace…"
    ),
    ShellSelectNamespace => ("shell.select_namespace", "Select Namespace", "Chọn Namespace"),
    ShellPrevNamespace => (
        "shell.prev_namespace",
        "⇄ Previous Namespace (-)",
        "⇄ Namespace Trước (-)"
    ),
    ShellNsScopeHint => (
        "shell.ns_scope_hint",
        "Check one or more namespaces to load only those from the cluster API.",
        "Chọn một hoặc nhiều namespace để chỉ tải dữ liệu của các namespace đó."
    ),
    ShellNsClearFilter => (
        "shell.ns_clear_filter",
        "Clear Filter",
        "Bỏ Lọc"
    ),
    ShellNsAllLoaded => (
        "shell.ns_all_loaded",
        "Loading all namespaces",
        "Đang tải tất cả namespace"
    ),
    ShellNsFilterAll => ("shell.ns_filter_all", "NS: All ▾", "NS: Tất cả ▾"),
    ShellNsAddBtn => ("shell.ns_add_btn", "+ NS ▾", "+ NS ▾"),
    ShellNsDone => ("shell.ns_done", "Done", "Xong"),
    ShellNoNamespacesLoaded => (
        "shell.no_namespaces_loaded",
        "No namespaces loaded yet. Type a namespace name above and press Enter to filter.",
        "Chưa có namespace nào được tải. Nhập tên namespace ở trên rồi nhấn Enter để lọc."
    ),
    ShellNsOpenPods => ("shell.ns_open_pods", "Pods →", "Pods →"),
    InspectorBack => ("inspector.back", "Back", "Quay Lại"),
    InspectorTlsExpiry => (
        "inspector.tls_expiry",
        "TLS Certificate Expiry",
        "Hạn Chứng Chỉ TLS"
    ),
    InspectorInspectTlsCerts => (
        "inspector.inspect_tls_certs",
        "Inspect TLS Certs",
        "Kiểm Tra Chứng Chỉ TLS"
    ),
    InspectorDerivedPodHealth => (
        "inspector.derived_pod_health",
        "Derived Child Pod Health",
        "Tình Trạng Pod Con Suy Diễn"
    ),
    InspectorMetadata => ("inspector.metadata", "Metadata", "Siêu Dữ Liệu"),
    InspectorFindInYamlPlaceholder => (
        "inspector.find_in_yaml_placeholder",
        "Find in YAML…",
        "Tìm trong YAML…"
    ),
    TableFilterDslLabel => (
        "table.filter_dsl_label",
        "Property Filter DSL",
        "Bộ Lọc Thuộc Tính DSL"
    ),
    TableAutoFit => ("table.auto_fit", "Auto-Fit", "Tự Căn Cột"),
    TableResetCols => ("table.reset_cols", "Reset Cols", "Đặt Lại Cột"),
    TableClear => ("table.clear", "Clear", "Xóa Lọc"),
    TableExportCsv => ("table.export_csv", "Export CSV", "Xuất CSV"),
    TableExportJson => ("table.export_json", "Export JSON", "Xuất JSON"),
    TableInspect => ("table.inspect", "Inspect", "Kiểm Tra"),
    TableSuggest => ("table.suggest", "Suggest ▾", "Gợi Ý ▾"),
    TableSuggestions => ("table.suggestions", "Suggestions:", "Gợi Ý:"),
    TableExclude => ("table.exclude", "Exclude:", "Loại Trừ:"),
    TableRun => ("table.run", "Run", "Chạy"),
    PromQlChartView => ("promql.chart_view", "Chart View", "Chế Độ Biểu Đồ"),
    PromQlRefreshAlerts => ("promql.refresh_alerts", "Refresh Alerts", "Làm Mới Cảnh Báo"),
    CatalogOpen => ("catalog.open", "Open", "Mở"),
    CatalogOpenActive => ("catalog.open_active", "Open (Active)", "Mở (Đang Chọn)"),
    CatalogPin => ("catalog.pin", "Pin", "Ghim"),
    CatalogUnpin => ("catalog.unpin", "Unpin", "Bỏ Ghim"),
    CatalogLockRo => ("catalog.lock_ro", "Lock RO", "Khóa Chỉ Đọc"),
    CatalogUnlockRw => ("catalog.unlock_rw", "Unlock RW", "Mở Ghi"),

    // Application Activity, Error Logs & Diagnostics
    NavErrorLogs => ("nav.error_logs", "Activity & Log", "Hoạt Động & Nhật Ký"),
    ErrorLogsTitle => (
        "error_logs.title",
        "Application Error & Diagnostic Logs",
        "Nhật Ký Lỗi & Chẩn Đoán Ứng Dụng"
    ),
    ErrorLogsSubtitle => (
        "error_logs.subtitle",
        "Captured runtime errors, warnings, panics, and sanitized bug reports",
        "Lỗi khi chạy, cảnh báo, panic và báo cáo lỗi đã ẩn bí mật"
    ),
    ErrorLogsFilterAll => ("error_logs.filter_all", "All", "Tất cả"),
    ErrorLogsFilterErrors => ("error_logs.filter_errors", "Errors", "Lỗi"),
    ErrorLogsFilterWarnings => ("error_logs.filter_warnings", "Warnings", "Cảnh báo"),
    ErrorLogsFilterInfo => ("error_logs.filter_info", "Info", "Thông tin"),
    ErrorLogsSessionLabel => ("error_logs.session_label", "Session", "Phiên"),
    ErrorLogsSessionAll => ("error_logs.session_all", "All Sessions", "Tất cả phiên"),
    ErrorLogsSessionLive => ("error_logs.session_live", "Current Session", "Phiên hiện tại"),
    ErrorLogsSessionHistory => ("error_logs.session_history", "History", "Lịch sử"),
    ErrorLogsSourceLabel => ("error_logs.source_label", "Source", "Nguồn"),
    ErrorLogsSourceAll => ("error_logs.source_all", "All Sources", "Mọi nguồn"),
    ErrorLogsSearchPlaceholder => (
        "error_logs.search_placeholder",
        "Filter error logs by message, code, cluster, or target…",
        "Lọc nhật ký lỗi theo thông báo, mã lỗi, cụm hoặc nguồn…"
    ),
    ErrorLogsEmptyTitle => ("error_logs.empty_title", "No Error Logs", "Không Có Nhật Ký Lỗi"),
    ErrorLogsEmptyBody => (
        "error_logs.empty_body",
        "No diagnostic entries match the current filter.",
        "Không có mục chẩn đoán nào khớp bộ lọc hiện tại."
    ),
    ErrorLogsBadgeLive => ("error_logs.badge_live", "Live", "Trực tiếp"),
    ErrorLogsBadgeDb => ("error_logs.badge_db", "Stored", "Đã lưu"),
    ErrorLogsBadgeFile => ("error_logs.badge_file", "Log File", "Tệp nhật ký"),
    ErrorLogsBtnCopyReport => ("error_logs.btn_copy_report", "Copy Bug Report", "Chép Báo Lỗi"),
    ErrorLogsBtnCopyAll => (
        "error_logs.btn_copy_all",
        "Copy All ({count})",
        "Chép Tất Cả ({count})"
    ),
    ErrorLogsBtnExportMd => ("error_logs.btn_export_md", "Export Markdown", "Xuất Markdown"),
    ErrorLogsBtnExportJson => ("error_logs.btn_export_json", "Export JSON", "Xuất JSON"),
    ErrorLogsBtnOpenFile => ("error_logs.btn_open_file", "Open Log File", "Mở Tệp Nhật Ký"),
    ErrorLogsBtnReload => ("error_logs.btn_reload", "Reload", "Nạp lại"),
    ErrorLogsBtnClear => ("error_logs.btn_clear", "Clear Logs", "Xóa Nhật Ký"),
    ErrorLogsBtnGithubIssue => (
        "error_logs.btn_github_issue",
        "Open GitHub Issue (Prefilled)",
        "Mở GitHub Issue (Điền Sẵn)"
    ),
    ErrorLogsBtnCopyRaw => ("error_logs.btn_copy_raw", "Copy Raw", "Chép Thô"),
    ErrorLogsDetailTitle => (
        "error_logs.detail_title",
        "Diagnostic Entry Inspector",
        "Chi Tiết Mục Chẩn Đoán"
    ),
    ErrorLogsFieldMessage => ("error_logs.field_message", "Message", "Thông báo"),
    ErrorLogsFieldSeverity => ("error_logs.field_severity", "Severity", "Mức độ"),
    ErrorLogsFieldSource => ("error_logs.field_source", "Subsystem", "Phân hệ"),
    ErrorLogsFieldTarget => ("error_logs.field_target", "Target", "Mô-đun"),
    ErrorLogsFieldOrigin => ("error_logs.field_origin", "Origin", "Nguồn gốc"),
    ErrorLogsFieldCluster => ("error_logs.field_cluster", "Cluster", "Cụm"),
    ErrorLogsFieldTimestamp => ("error_logs.field_timestamp", "Timestamp", "Thời điểm"),
    ErrorLogsFieldErrorCode => ("error_logs.field_error_code", "Error Code", "Mã lỗi"),
    ErrorLogsFieldOsErrno => ("error_logs.field_os_errno", "OS Error", "Mã lỗi HĐH"),
    ErrorLogsFieldCallsite => ("error_logs.field_callsite", "Callsite", "Vị trí mã nguồn"),
    ErrorLogsFieldThread => ("error_logs.field_thread", "Thread", "Luồng xử lý"),
    ErrorLogsFieldSpans => ("error_logs.field_spans", "Span Trace", "Chuỗi ngữ cảnh"),
    ErrorLogsFieldSessionVer => (
        "error_logs.field_session_ver",
        "Session / Build",
        "Phiên / Phiên bản"
    ),
    ErrorLogsFieldOccurrences => ("error_logs.field_occurrences", "Occurrences", "Số lần lặp"),
    ErrorLogsOccurrencesRange => (
        "error_logs.occurrences_range",
        "{count}x ({first} — {last})",
        "{count} lần ({first} — {last})"
    ),
    ErrorLogsFieldDetail => ("error_logs.field_detail", "Raw Detail", "Chi tiết gốc"),
    ErrorLogsFieldReportPreview => (
        "error_logs.field_report_preview",
        "Sanitized Bug Report (Redacted)",
        "Báo Cáo Lỗi Đã Ẩn Dữ Liệu Nhạy Cảm"
    ),
    ErrorLogsToastCopied => (
        "error_logs.toast_copied",
        "Sanitized bug report copied to clipboard.",
        "Đã chép báo cáo lỗi đã ẩn bí mật vào bộ nhớ tạm."
    ),
    ErrorLogsToastCopiedAll => (
        "error_logs.toast_copied_all",
        "Copied {count} redacted error log entries.",
        "Đã chép {count} mục nhật ký lỗi đã ẩn bí mật."
    ),
    ErrorLogsToastCopiedRaw => (
        "error_logs.toast_copied_raw",
        "Copied diagnostic detail to clipboard.",
        "Đã chép chi tiết chẩn đoán vào bộ nhớ tạm."
    ),
    ErrorLogsToastExported => (
        "error_logs.toast_exported",
        "Diagnostic bundle saved to {path}",
        "Đã lưu gói chẩn đoán tại {path}"
    ),
    ErrorLogsToastCleared => (
        "error_logs.toast_cleared",
        "Cleared {count} application error log entries.",
        "Đã xóa {count} mục nhật ký lỗi ứng dụng."
    ),
    ErrorLogsToastOpenedFile => (
        "error_logs.toast_opened_file",
        "Opened clustivo.log in default system viewer.",
        "Đã mở clustivo.log bằng ứng dụng mặc định."
    ),
    ErrorLogsToastOpeningIssue => (
        "error_logs.toast_opening_issue",
        "Opening prefilled GitHub issue in browser…",
        "Đang mở trang tạo GitHub Issue điền sẵn…"
    ),
    ErrorLogsSrcCore => ("error_logs.src.core", "Core", "Lõi"),
    ErrorLogsSrcK8s => ("error_logs.src.k8s", "Kubernetes", "Kubernetes"),
    ErrorLogsSrcHelm => ("error_logs.src.helm", "Helm", "Helm"),
    ErrorLogsSrcTerminal => ("error_logs.src.terminal", "Terminal", "Thiết bị đầu cuối"),
    ErrorLogsSrcPlatform => ("error_logs.src.platform", "Platform", "Nền tảng"),
    ErrorLogsSrcGui => ("error_logs.src.gui", "GUI", "Giao diện"),
    ErrorLogsSrcUpdater => ("error_logs.src.updater", "Updater", "Cập nhật"),
    ErrorLogsSrcMcp => ("error_logs.src.mcp", "MCP", "MCP"),
    ErrorLogsSrcAi => ("error_logs.src.ai", "AI Agent", "Trợ lý AI"),
    ErrorLogsSrcPlugin => ("error_logs.src.plugin", "Plugin", "Tiện ích"),
    ErrorLogsSrcTracing => ("error_logs.src.tracing", "Runtime", "Vận hành"),
    ErrorLogsSrcPanic => ("error_logs.src.panic", "Panic", "Lỗi nghiêm trọng"),
    SettingsDiagnosticsCard => (
        "settings.diagnostics_card",
        "Diagnostics & Error Logs",
        "Chẩn Đoán & Nhật Ký Lỗi"
    ),
    SettingsDiagnosticsDesc => (
        "settings.diagnostics_desc",
        "Inspect captured runtime errors, open clustivo.log, or export a secret-redacted diagnostic bundle.",
        "Xem lỗi khi chạy đã ghi nhận, mở clustivo.log hoặc xuất gói chẩn đoán đã ẩn bí mật."
    ),

    // Cross-Platform User-Space Daemon (F-19)
    DaemonCardTitle => ("daemon.card_title", "Background Daemon", "Dịch Vụ Nền (Daemon)"),
    DaemonCardSubtitle => (
        "daemon.card_subtitle",
        "Shares warm cluster caches, port-forwards, SSH tunnels, and local MCP across GUI & CLI",
        "Chia sẻ bộ nhớ đệm cụm, chuyển tiếp cổng, hầm SSH và MCP cục bộ giữa GUI & CLI"
    ),
    DaemonStatusRunning => ("daemon.status.running", "Running", "Đang chạy"),
    DaemonStatusStopped => ("daemon.status.stopped", "Stopped", "Đã dừng"),
    DaemonStatusStandalone => ("daemon.status.standalone", "Standalone", "Độc lập"),
    DaemonStatusBarRunning => ("daemon.status_bar.running", "Daemon", "Daemon"),
    DaemonStatusBarStandalone => ("daemon.status_bar.standalone", "Standalone", "Độc lập"),
    DaemonEnableToggle => (
        "daemon.enable_toggle",
        "Enable background daemon",
        "Bật dịch vụ nền (Daemon)"
    ),
    DaemonKeepAliveToggle => (
        "daemon.keep_alive_toggle",
        "Keep running when window closes",
        "Giữ chạy nền khi đóng cửa sổ"
    ),
    DaemonFieldPid => ("daemon.field.pid", "PID", "PID"),
    DaemonFieldUptime => ("daemon.field.uptime", "Uptime", "Thời gian hoạt động"),
    DaemonFieldEndpoint => ("daemon.field.endpoint", "Endpoint", "Điểm kết nối"),
    DaemonFieldClients => ("daemon.field.clients", "Clients", "Kết nối"),
    DaemonFieldClusters => ("daemon.field.clusters", "Clusters", "Cụm"),
    DaemonFieldPortForwards => ("daemon.field.port_forwards", "Port Forwards", "Chuyển tiếp cổng"),
    DaemonFieldSshTunnels => ("daemon.field.ssh_tunnels", "SSH Tunnels", "Hầm SSH"),
    DaemonFieldMcp => ("daemon.field.mcp", "Local MCP", "MCP Cục Bộ"),
    DaemonBtnStart => ("daemon.btn.start", "Start Daemon", "Khởi Động"),
    DaemonBtnRestart => ("daemon.btn.restart", "Restart", "Khởi Động Lại"),
    DaemonBtnStop => ("daemon.btn.stop", "Stop", "Dừng"),
    DaemonBtnRefresh => ("daemon.btn.refresh", "Refresh", "Làm mới"),
    DaemonToastStarted => (
        "daemon.toast.started",
        "Background daemon running (PID {pid})",
        "Dịch vụ nền đang chạy (PID {pid})"
    ),
    DaemonToastStopped => (
        "daemon.toast.stopped",
        "Background daemon stopped",
        "Đã dừng dịch vụ nền"
    ),
    DaemonToastRestarted => (
        "daemon.toast.restarted",
        "Background daemon restarted (PID {pid})",
        "Đã khởi động lại dịch vụ nền (PID {pid})"
    ),

    // F-20.1: managedFields YAML Blame & SSA Conflict Inspector
    BlameToggle => ("blame.toggle", "Blame", "Nguồn gốc"),
    BlameManagerFilter => ("blame.manager_filter", "Filter by manager…", "Lọc theo trình quản lý…"),
    BlameConflictsTitle => ("blame.conflicts_title", "SSA Conflicts", "Xung đột SSA"),
    BlameNoManagedFields => (
        "blame.no_managed_fields",
        "No managedFields recorded on this object",
        "Đối tượng này không có dữ liệu managedFields"
    ),
    BlameOpApply => ("blame.op_apply", "Apply", "Áp dụng (SSA)"),
    BlameOpUpdate => ("blame.op_update", "Update", "Cập nhật"),

    // F-20.2: Orphan Sweeper (kor-style)
    NavOrphans => ("nav.orphans", "Orphan Sweeper", "Dọn Tài Nguyên Thừa"),
    OrphansNav => ("orphans.nav", "Orphan Sweeper", "Dọn Tài Nguyên Thừa"),
    OrphansTitle => ("orphans.title", "Orphaned & Unused Resources", "Tài Nguyên Thừa & Không Dùng"),
    OrphansSweepBtn => ("orphans.sweep_btn", "Sweep Orphans", "Quét Tài Nguyên Thừa"),
    OrphansReclaimable => ("orphans.reclaimable", "Reclaimable Storage", "Dung Lượng Thu Hồi"),
    OrphansBackupNotice => (
        "orphans.backup_notice",
        "Backup saved before delete",
        "Đã lưu bản sao lưu trước khi xóa"
    ),
    OrphansDeleteSelected => ("orphans.delete_selected", "Delete Selected", "Xóa Mục Đã Chọn"),
    OrphansConfirmProdTitle => (
        "orphans.confirm_prod_title",
        "Confirm Production Orphan Delete",
        "Xác Nhận Xóa Tài Nguyên Thừa Trên Production"
    ),
    OrphansKeptAnnotation => (
        "orphans.kept_annotation",
        "Protected by keep annotation",
        "Được bảo vệ bởi annotation giữ lại"
    ),

    // F-20.3: Unified PolicyReport Viewer & MutatingAdmissionPolicy
    NavPolicyReports => ("nav.policy_reports", "Policy Reports", "Báo Cáo Chính Sách"),
    PolicyReportsNav => ("policy_reports.nav", "Policy Reports", "Báo Cáo Chính Sách"),
    PolicyReportsTitle => (
        "policy_reports.title",
        "Cluster Policy Reports",
        "Báo Cáo Chính Sách Cụm"
    ),
    PolicyReportsPass => ("policy_reports.pass", "Pass", "Đạt"),
    PolicyReportsFail => ("policy_reports.fail", "Fail", "Không đạt"),
    PolicyReportsWarn => ("policy_reports.warn", "Warn", "Cảnh báo"),
    PolicyReportsSourceFilter => (
        "policy_reports.source_filter",
        "Filter by policy engine…",
        "Lọc theo công cụ chính sách…"
    ),
    PolicyReportsMutatingAdmission => (
        "policy_reports.mutating_admission",
        "Mutating Admission Policies",
        "Chính Sách Mutating Admission"
    ),

    // F-20.4: DevSec Attack-Path Graph & Topology Overlay
    NavAttackPaths => ("nav.attack_paths", "Attack Paths", "Đường Tấn Công"),
    AttackPathsNav => ("attack_paths.nav", "Attack Paths", "Đường Tấn Công"),
    AttackPathsTitle => (
        "attack_paths.title",
        "DevSec Attack-Path Analysis",
        "Phân Tích Đường Tấn Công DevSec"
    ),
    AttackPathsDevsecOverlay => (
        "attack_paths.devsec_overlay",
        "DevSec Overlay",
        "Lớp Phủ DevSec"
    ),
    AttackPathsPublicEntrypoint => (
        "attack_paths.public_entrypoint",
        "Public Entrypoint",
        "Điểm Vào Công Khai"
    ),
    AttackPathsScore => ("attack_paths.score", "Risk Score", "Điểm Rủi Ro"),
    AttackPathsRemediation => ("attack_paths.remediation", "Remediation", "Khắc Phục"),
    AttackPathsEmpty => (
        "attack_paths.empty",
        "No high-risk attack paths detected",
        "Không phát hiện đường tấn công rủi ro cao"
    ),

    // F-20.5: K8s 1.33-1.35 Native First-Class Support
    ResizeBtn => ("resize.btn", "Resize In-Place", "Đổi Tài Nguyên Trực Tiếp"),
    ResizeDialogTitle => (
        "resize.dialog_title",
        "In-Place Pod Vertical Resize",
        "Điều Chỉnh CPU/RAM Pod Trực Tiếp"
    ),
    ResizeDryRunPreview => (
        "resize.dry_run_preview",
        "Server Dry-Run Preview",
        "Xem Trước Dry-Run Trên Máy Chủ"
    ),
    ResizePolicyNoRestart => (
        "resize.policy_no_restart",
        "NotRequired (No Restart)",
        "Không cần khởi động lại"
    ),
    ResizePolicyRestart => (
        "resize.policy_restart",
        "RestartContainer",
        "Khởi động lại Container"
    ),
    ResizeUnsupported => (
        "resize.unsupported",
        "In-place Pod resize is not supported on this cluster",
        "Cụm này không hỗ trợ điều chỉnh tài nguyên Pod trực tiếp"
    ),
    ResizeConfirmProd => (
        "resize.confirm_prod",
        "Type Pod name to confirm production resize",
        "Nhập tên Pod để xác nhận đổi tài nguyên trên Production"
    ),
    PodRoleSidecar => ("pod.role_sidecar", "Sidecar", "Sidecar"),
    NavVolumeAttributesClasses => (
        "nav.volume_attributes_classes",
        "VolumeAttributesClasses",
        "VolumeAttributesClasses"
    ),
    NavServiceCidrs => ("nav.service_cidrs", "ServiceCIDRs", "ServiceCIDRs"),

    // F-20.6: Pod Startup Latency Waterfall & Correlated Incidents
    WaterfallTitle => (
        "waterfall.title",
        "Startup Waterfall",
        "Tiến Trình Khởi Động"
    ),
    WaterfallTotal => ("waterfall.total", "Total Startup", "Tổng Thời Gian Khởi Động"),
    WaterfallBottleneck => ("waterfall.bottleneck", "Bottleneck", "Điểm Nghẽn"),
    WaterfallPhaseScheduling => ("waterfall.phase_scheduling", "Scheduling", "Lập Lịch"),
    WaterfallPhaseVolumeAttach => (
        "waterfall.phase_volume_attach",
        "Volume Attach",
        "Gắn Ổ Đĩa"
    ),
    WaterfallPhaseImagePull => ("waterfall.phase_image_pull", "Image Pull", "Tải Image"),
    WaterfallPhaseInitContainers => (
        "waterfall.phase_init_containers",
        "Init Containers",
        "Container Khởi Tạo"
    ),
    WaterfallPhaseContainerStart => (
        "waterfall.phase_container_start",
        "Container Start",
        "Khởi Chạy Container"
    ),
    WaterfallPhaseReadinessProbe => (
        "waterfall.phase_readiness_probe",
        "Readiness Probe",
        "Kiểm Tra Sẵn Sàng"
    ),
    WaterfallPhaseReady => ("waterfall.phase_ready", "Ready", "Sẵn Sàng"),
    IncidentsTitle => ("incidents.title", "Incidents", "Sự Cố Liên Kết"),
    IncidentsRootCandidate => (
        "incidents.root_candidate",
        "Root Candidate",
        "Nguyên Nhân Gốc Dự Kiến"
    ),
    IncidentsAlertsCount => (
        "incidents.alerts_count",
        "{count} alerts",
        "{count} cảnh báo"
    ),
    IncidentsEventsCount => (
        "incidents.events_count",
        "{count} warning events",
        "{count} sự kiện cảnh báo"
    ),

    // F-20.7: Mounted PVC Disk Usage Dashboard (df-pv)
    NavVolumeUsage => (
        "nav.volume_usage",
        "Volume Usage (df-pv)",
        "Dung Lượng Ổ Đĩa (df-pv)"
    ),
    DfpvNav => ("dfpv.nav", "Volume Usage (df-pv)", "Dung Lượng Ổ Đĩa (df-pv)"),
    DfpvTitle => (
        "dfpv.title",
        "Mounted PVC Disk Usage (df-pv)",
        "Dung Lượng Đĩa PVC Đang Gắn (df-pv)"
    ),
    DfpvUsed => ("dfpv.used", "Used", "Đã dùng"),
    DfpvAvailable => ("dfpv.available", "Available", "Còn trống"),
    DfpvInodes => ("dfpv.inodes", "Inodes", "Inodes"),
    DfpvResizeBtn => ("dfpv.resize_btn", "Expand PVC", "Mở Rộng PVC"),
    DfpvRbacFallback => (
        "dfpv.rbac_fallback",
        "Kubelet proxy restricted (RBAC); using fallback metrics",
        "Kubelet proxy bị hạn chế quyền (RBAC); đang dùng chỉ số dự phòng"
    ),

    // F-20.8: Multi-Cluster Workspaces, Cross-Cluster Global Search & Break-Glass Prod Unlock
    WorkspaceTitle => ("workspace.title", "Workspaces", "Không Gian Làm Việc"),
    WorkspaceNew => ("workspace.new", "New Workspace", "Tạo Không Gian Mới"),
    WorkspaceSwitch => ("workspace.switch", "Switch Workspace", "Chuyển Không Gian"),
    GlobalSearchTitle => (
        "global_search.title",
        "Global Cross-Cluster Search",
        "Tìm Kiếm Toàn Cụm"
    ),
    GlobalSearchPlaceholder => (
        "global_search.placeholder",
        "Search pods, services, images across all connected clusters…",
        "Tìm pod, service, image trên tất cả cụm đã kết nối…"
    ),
    GlobalSearchShortcut => (
        "global_search.shortcut",
        "Cmd/Ctrl+Shift+F",
        "Cmd/Ctrl+Shift+F"
    ),
    BreakGlassUnlockBtn => (
        "break_glass.unlock_btn",
        "Break-Glass Unlock",
        "Mở Khóa Khẩn Cấp"
    ),
    BreakGlassDialogTitle => (
        "break_glass.dialog_title",
        "Temporary Break-Glass Production Unlock",
        "Mở Khóa Khẩn Cấp Tạm Thời Cho Production"
    ),
    BreakGlassTypeClusterHint => (
        "break_glass.type_cluster_hint",
        "Type cluster name to confirm temporary unlock",
        "Nhập tên cụm để xác nhận mở khóa tạm thời"
    ),
    BreakGlassDuration => ("break_glass.duration", "Duration", "Thời Lượng"),
    BreakGlassReason => ("break_glass.reason", "Audit Reason", "Lý Do Kiểm Toán"),
    BreakGlassCountdownPill => (
        "break_glass.countdown_pill",
        "Unlocked {time} · Re-lock",
        "Mở khóa {time} · Khóa lại"
    ),
    BreakGlassRelockNow => ("break_glass.relock_now", "Re-lock Now", "Khóa Lại Ngay"),
    BreakGlassGlobalRoBlocked => (
        "break_glass.global_ro_blocked",
        "Global Read-Only mode cannot be bypassed by Break-Glass unlock",
        "Chế độ Chỉ Đọc Toàn Cục không thể bị vượt qua bởi Mở Khóa Khẩn Cấp"
    ),

    // T4-42: Shell banner, theme switcher & pagination accessibility parity
    UpdateBannerAvailableDetail => (
        "update.banner_available_detail",
        "v{current} → v{latest} • Verified via Minisign Ed25519 + SHA-256",
        "v{current} → v{latest} • Đã xác minh qua Minisign Ed25519 + SHA-256"
    ),
    UpdateBannerStagedDetail => (
        "update.banner_staged_detail",
        "Clustivo v{ver} verified & staged. Ready to restart.",
        "Clustivo v{ver} đã xác minh và chuẩn bị sẵn. Sẵn sàng khởi động lại."
    ),
    UpdatePackageManagerFallback => (
        "update.package_manager_fallback",
        "package manager",
        "trình quản lý gói"
    ),
    UpdateBannerExternalAvailable => (
        "update.banner_external_available",
        "Clustivo v{ver} available",
        "Đã có Clustivo v{ver}"
    ),
    UpdateCopyCommandToast => (
        "update.copy_command_toast",
        "Upgrade command copied to clipboard",
        "Đã sao chép lệnh nâng cấp vào khay nhớ tạm"
    ),
    ThemeShortAdaptive => ("theme.short.adaptive", "Dark", "Tối"),
    ThemeShortStudioLight => ("theme.short.studio_light", "Light", "Sáng"),
    ThemeShortHighContrast => ("theme.short.high_contrast", "AAA", "AAA"),
    ThemeShortK9sDense => ("theme.short.k9s_dense", "k9s", "k9s"),
    A11yPreviousPage => ("a11y.previous_page", "Previous page", "Trang trước"),
    A11yNextPage => ("a11y.next_page", "Next page", "Trang sau"),

    // F-23 Pillar 3.21 Navigation entries
    NavPipelines => ("nav.pipelines", "CI/CD Pipelines", "Quy Trình CI/CD"),
    NavRuntimeSecurity => (
        "nav.runtime_sec",
        "Runtime Security",
        "Bảo Mật Thời Gian Thực"
    ),
    NavFederation => (
        "nav.federation",
        "Multi-Cluster Federation",
        "Liên Kết Đa Cụm"
    ),
    NavGitOpsPr => (
        "nav.gitops_pr",
        "GitOps PR Optimizer",
        "Tối Ưu & Tạo PR GitOps"
    ),
    NavTemplatesPreview => (
        "nav.templates_preview",
        "Template Preview",
        "Xem Trước Mẫu"
    ),
    NavTeamSync => (
        "nav.team_sync",
        "Encrypted Team Sync",
        "Đồng Bộ Nhóm Mã Hóa"
    ),
    NavLocalClusters => (
        "nav.local_clusters",
        "Local Clusters & CAPI",
        "Cụm Cục Bộ & CAPI"
    ),

    // F-23.1: Encrypted Team/Org Sync & Shared Spaces
    SyncNav => ("sync.nav", "Team Sync", "Đồng Bộ Nhóm"),
    SyncTitle => (
        "sync.title",
        "Encrypted Team Sync",
        "Đồng Bộ Nhóm Mã Hóa"
    ),
    SyncBackend => ("sync.backend", "Sync Backend", "Kho Lưu Trữ Đồng Bộ"),
    SyncSpaceId => ("sync.space_id", "Space ID", "Mã Không Gian"),
    SyncPassphrase => ("sync.passphrase", "Encryption Passphrase", "Mật Khẩu Mã Hóa"),
    SyncPull => ("sync.pull", "Pull Space", "Tải Về"),
    SyncPush => ("sync.push", "Push Space", "Đẩy Lên"),
    SyncPreview => ("sync.preview", "Preview Diff", "Xem Trước Khác Biệt"),
    SyncConflictTitle => (
        "sync.conflict_title",
        "Conflict Detected",
        "Phát Hiện Xung Đột"
    ),
    SyncAcceptRemote => (
        "sync.accept_remote",
        "Accept Remote",
        "Chấp Nhận Bản Từ Xa"
    ),
    SyncKeepLocal => (
        "sync.keep_local",
        "Keep Local (Force Push)",
        "Giữ Bản Cục Bộ (Ghi Đè)"
    ),
    SyncMerge => (
        "sync.merge",
        "Merge Non-Conflicting",
        "Gộp Phần Không Xung Đột"
    ),
    SyncAllowPluginsWarn => (
        "sync.allow_plugins_warn",
        "Importing plugins from shared spaces executes local commands; enable only for trusted teams.",
        "Nhập plugin từ không gian dùng chung có thể chạy lệnh cục bộ; chỉ bật với nhóm tin cậy."
    ),
    SyncEncryptedBadge => (
        "sync.encrypted_badge",
        "E2E Encrypted",
        "Mã Hóa Đầu Cuối"
    ),

    // F-23.2: Self-Hosted Multi-Tenant Web Mode
    WebServerCardTitle => (
        "web_server.card_title",
        "Self-Hosted Web Server",
        "Máy Chủ Web Tự Lưu Trữ"
    ),
    WebServerStatusRunning => (
        "web_server.status_running",
        "Running",
        "Đang Chạy"
    ),
    WebServerStatusStopped => (
        "web_server.status_stopped",
        "Stopped",
        "Đã Dừng"
    ),
    WebServerBindAddr => (
        "web_server.bind_addr",
        "Bind Address",
        "Địa Chỉ Lắng Nghe"
    ),
    WebServerAllowRemote => (
        "web_server.allow_remote",
        "Allow Remote Bind",
        "Cho Phép Kết Nối Từ Xa"
    ),
    WebServerReadOnly => (
        "web_server.read_only",
        "Read-Only Mode",
        "Chế Độ Chỉ Đọc"
    ),
    WebServerTlsBadge => (
        "web_server.tls_badge",
        "TLS Enabled",
        "Đã Bật TLS"
    ),
    WebServerAuthMode => (
        "web_server.auth_mode",
        "Authentication Mode",
        "Chế Độ Xác Thực"
    ),
    WebServerStartBtn => (
        "web_server.start_btn",
        "Start Web Server",
        "Khởi Động Máy Chủ Web"
    ),
    WebServerStopBtn => (
        "web_server.stop_btn",
        "Stop Web Server",
        "Dừng Máy Chủ Web"
    ),
    WebServerRemoteAuthRequired => (
        "web_server.remote_auth_required",
        "Remote bind requires auth",
        "Mở từ xa cần xác thực"
    ),

    // F-23.3: eBPF / Cilium Hubble Relay & L7 Flow Inspector
    HubbleNav => ("hubble.nav", "Hubble L7 Flows", "Luồng L7 Hubble"),
    HubbleTitle => (
        "hubble.title",
        "Hubble L7 Flow Inspector",
        "Trình Kiểm Tra Luồng L7 Hubble"
    ),
    HubbleStartStream => (
        "hubble.start_stream",
        "Start Live Flows",
        "Bắt Đầu Luồng Trực Tiếp"
    ),
    HubbleStopStream => (
        "hubble.stop_stream",
        "Stop Flows",
        "Dừng Luồng"
    ),
    HubbleVerdictForwarded => (
        "hubble.verdict_forwarded",
        "Forwarded",
        "Chuyển Tiếp"
    ),
    HubbleVerdictDropped => (
        "hubble.verdict_dropped",
        "Dropped",
        "Bị Chặn"
    ),
    HubbleVerdictAudit => ("hubble.verdict_audit", "Audit", "Kiểm Toán"),
    HubbleP50 => ("hubble.p50", "p50", "p50"),
    HubbleP95 => ("hubble.p95", "p95", "p95"),
    HubbleP99 => ("hubble.p99", "p99", "p99"),
    HubbleErrorRate => ("hubble.error_rate", "Error Rate", "Tỷ Lệ Lỗi"),
    HubbleL7Overlay => (
        "hubble.l7_overlay",
        "L7 Overlay",
        "Lớp Phủ L7"
    ),

    // F-23.4: Autonomous Optimization & Diff-Gated GitOps PR Generator
    GitOpsPrNav => (
        "gitops_pr.nav",
        "GitOps PR Optimizer",
        "Tối Ưu & Tạo PR GitOps"
    ),
    GitOpsPrTitle => (
        "gitops_pr.title",
        "GitOps Optimization & PR Generator",
        "Tối Ưu Hóa & Tạo PR GitOps"
    ),
    GitOpsPrGeneratePlan => (
        "gitops_pr.generate_plan",
        "Generate Optimization Plan",
        "Tạo Kế Hoạch Tối Ưu"
    ),
    GitOpsPrMonthlySavings => (
        "gitops_pr.monthly_savings",
        "Est. Monthly Savings",
        "Tiết Kiệm Ước Tính / Tháng"
    ),
    GitOpsPrRepoPath => (
        "gitops_pr.repo_path",
        "Local Git Repository",
        "Kho Git Cục Bộ"
    ),
    GitOpsPrBranch => ("gitops_pr.branch", "Target Branch", "Nhánh Đích"),
    GitOpsPrDraftPr => ("gitops_pr.draft_pr", "Draft PR", "PR Nháp"),
    GitOpsPrDryRunBtn => (
        "gitops_pr.dry_run_btn",
        "Dry-Run Preview",
        "Xem Trước Dry-Run"
    ),
    GitOpsPrCreatePrBtn => (
        "gitops_pr.create_pr_btn",
        "Create Draft PR",
        "Tạo PR Nháp"
    ),
    GitOpsPrProtectedBranchErr => (
        "gitops_pr.protected_branch_err",
        "Direct push to protected branch is blocked",
        "Chặn đẩy trực tiếp vào nhánh được bảo vệ"
    ),

    // F-23.5: Local K8s Lifecycle & Cluster API (CAPI)
    LocalClustersNav => (
        "local_clusters.nav",
        "Local Clusters & CAPI",
        "Cụm Cục Bộ & CAPI"
    ),
    LocalClustersTitle => (
        "local_clusters.title",
        "Local Clusters & Cluster API (CAPI)",
        "Cụm Cục Bộ & Cluster API (CAPI)"
    ),
    LocalClustersProviders => (
        "local_clusters.providers",
        "Detected Providers",
        "Trình Quản Lý Cụm Phát Hiện"
    ),
    LocalClustersCreate => ("local_clusters.create", "Create Cluster", "Tạo Cụm"),
    LocalClustersStart => ("local_clusters.start", "Start", "Khởi Chạy"),
    LocalClustersStop => ("local_clusters.stop", "Stop", "Dừng"),
    LocalClustersReset => ("local_clusters.reset", "Reset", "Đặt Lại"),
    LocalClustersDelete => ("local_clusters.delete", "Delete", "Xóa"),
    LocalClustersImportKubeconfig => (
        "local_clusters.import_kubeconfig",
        "Import Kubeconfig",
        "Nhập Kubeconfig"
    ),
    LocalClustersConfirmDelete => (
        "local_clusters.confirm_delete",
        "Type cluster name to confirm delete/reset",
        "Nhập tên cụm để xác nhận xóa/đặt lại"
    ),
    CapiSectionTitle => (
        "capi.section_title",
        "Cluster API (CAPI) Inventory",
        "Danh Mục Cluster API (CAPI)"
    ),
    CapiControlPlane => ("capi.control_plane", "Control Plane", "Mặt Phẳng Điều Khiển"),
    CapiMachines => ("capi.machines", "Machines", "Máy Chủ (Machines)"),
    CapiPhase => ("capi.phase", "Phase", "Giai Đoạn"),

    // F-23.6: Staging Traffic Intercept & Queue/Header Isolation
    InterceptBtn => (
        "intercept.btn",
        "Traffic Intercept",
        "Chặn & Phản Chiếu Lưu Lượng"
    ),
    InterceptDialogTitle => (
        "intercept.dialog_title",
        "Launch Traffic Intercept Session",
        "Khởi Chạy Phiên Chặn/Phản Chiếu Lưu Lượng"
    ),
    InterceptTool => ("intercept.tool", "Intercept Tool", "Công Cụ"),
    InterceptModeMirror => (
        "intercept.mode_mirror",
        "Mirror (Copy)",
        "Phản Chiếu (Sao Chép)"
    ),
    InterceptModeSteal => (
        "intercept.mode_steal",
        "Steal (Intercept)",
        "Chặn Trực Tiếp (Steal)"
    ),
    InterceptStealWarning => (
        "intercept.steal_warning",
        "Steal Mode Warning: live traffic matching this filter will be diverted from the cluster pod to your local workstation.",
        "Cảnh Báo Chế Độ Chặn: lưu lượng khớp bộ lọc sẽ được chuyển hướng khỏi pod trên cụm về máy cục bộ của bạn."
    ),
    InterceptHeaderFilter => (
        "intercept.header_filter",
        "HTTP Header Filter",
        "Bộ Lọc HTTP Header"
    ),
    InterceptPathFilter => (
        "intercept.path_filter",
        "HTTP Path Filter",
        "Bộ Lọc Đường Dẫn HTTP"
    ),
    InterceptQueueSplit => (
        "intercept.queue_split",
        "Queue Split Filters",
        "Bộ Lọc Tách Hàng Đợi"
    ),
    InterceptBpfFilter => (
        "intercept.bpf_filter",
        "BPF Capture Filter",
        "Bộ Lọc Bắt Gói BPF"
    ),
    InterceptLaunchBtn => (
        "intercept.launch_btn",
        "Launch in Terminal",
        "Chạy Trong Terminal"
    ),
    InterceptProdConfirm => (
        "intercept.prod_confirm",
        "Type target workload name to confirm production intercept",
        "Nhập tên workload để xác nhận chặn lưu lượng trên Production"
    ),

    // F-23.7: In-Cluster CI/CD Pipelines & IDP Status Cards
    PipelinesNav => ("pipelines.nav", "CI/CD Pipelines", "Quy Trình CI/CD"),
    PipelinesTitle => (
        "pipelines.title",
        "In-Cluster CI/CD Pipelines",
        "Quy Trình CI/CD Trong Cụm"
    ),
    PipelinesTekton => ("pipelines.tekton", "Tekton", "Tekton"),
    PipelinesArgoWorkflows => (
        "pipelines.argo_workflows",
        "Argo Workflows",
        "Argo Workflows"
    ),
    PipelinesSteps => ("pipelines.steps", "Steps", "Các Bước"),
    PipelinesDuration => ("pipelines.duration", "Duration", "Thời Lượng"),
    PipelinesOpenStepLogs => (
        "pipelines.open_step_logs",
        "Open Step Logs",
        "Mở Nhật Ký Bước"
    ),
    PipelinesIdpLinks => (
        "pipelines.idp_links",
        "IDP Deep Links",
        "Liên Kết Nhanh IDP"
    ),
    PipelinesHttpsOnlyNote => (
        "pipelines.https_only_note",
        "Only verified https:// external IDP links are shown",
        "Chỉ hiển thị các liên kết IDP bên ngoài sử dụng https:// hợp lệ"
    ),

    // F-23.8: Live Runtime Security Streams (Falco / Tetragon)
    RuntimeSecNav => (
        "runtime_sec.nav",
        "Runtime Security",
        "Bảo Mật Thời Gian Thực"
    ),
    RuntimeSecTitle => (
        "runtime_sec.title",
        "Runtime Security (Falco & Tetragon)",
        "Bảo Mật Thời Gian Thực (Falco & Tetragon)"
    ),
    RuntimeSecFalco => ("runtime_sec.falco", "Falco", "Falco"),
    RuntimeSecTetragon => ("runtime_sec.tetragon", "Tetragon", "Tetragon"),
    RuntimeSecTracingPolicies => (
        "runtime_sec.tracing_policies",
        "Tracing Policies",
        "Chính Sách Theo Dõi"
    ),
    RuntimeSecWebhookStart => (
        "runtime_sec.webhook_start",
        "Start Loopback Webhook",
        "Bật Webhook Cục Bộ"
    ),
    RuntimeSecWebhookStop => (
        "runtime_sec.webhook_stop",
        "Stop Webhook",
        "Tắt Webhook"
    ),
    RuntimeSecActiveAlertBadge => (
        "runtime_sec.active_alert_badge",
        "Active Runtime Alert",
        "Cảnh Báo Thời Gian Thực"
    ),
    RuntimeSecAttackPathBoost => (
        "runtime_sec.attack_path_boost",
        "Boosts Attack Path risk score",
        "Tăng điểm rủi ro Đường Tấn Công"
    ),

    // F-23.9: Multi-Cluster Fleet & Federation Controllers
    FederationNav => (
        "federation.nav",
        "Multi-Cluster Federation",
        "Liên Kết Đa Cụm"
    ),
    FederationTitle => (
        "federation.title",
        "Multi-Cluster Federation Hub",
        "Trung Tâm Liên Kết Đa Cụm"
    ),
    FederationKarmada => ("federation.karmada", "Karmada", "Karmada"),
    FederationOcm => (
        "federation.ocm",
        "Open Cluster Management",
        "Open Cluster Management"
    ),
    FederationRancherFleet => (
        "federation.rancher_fleet",
        "Rancher Fleet",
        "Rancher Fleet"
    ),
    FederationMemberClusters => (
        "federation.member_clusters",
        "Member Clusters",
        "Cụm Thành Viên"
    ),
    FederationBindings => (
        "federation.bindings",
        "Propagation Bindings",
        "Liên Kết Phân Phối"
    ),
    FederationReadyClusters => (
        "federation.ready_clusters",
        "Ready Clusters",
        "Cụm Sẵn Sàng"
    ),

    // F-23.10: Helm/Kustomize Template Preview & WASM Extension Registry
    TemplatesPreviewNav => (
        "templates_preview.nav",
        "Template Preview",
        "Xem Trước Mẫu"
    ),
    TemplatesPreviewTitle => (
        "templates_preview.title",
        "Helm / Kustomize Template Preview",
        "Xem Trước Mẫu Helm / Kustomize"
    ),
    TemplatesPreviewSourcePath => (
        "templates_preview.source_path",
        "Chart or Kustomize Directory",
        "Thư Mục Chart Hoặc Kustomize"
    ),
    TemplatesPreviewRenderBtn => (
        "templates_preview.render_btn",
        "Render Preview",
        "Kết Xuất Xem Trước"
    ),
    TemplatesPreviewDiffLive => (
        "templates_preview.diff_live",
        "Diff Against Live Cluster",
        "So Sánh Với Cụm Trực Tiếp"
    ),
    TemplatesPreviewDiagnostics => (
        "templates_preview.diagnostics",
        "Static Diagnostics",
        "Chẩn Đoán Tĩnh"
    ),
    TemplatesPreviewValuesFile => (
        "templates_preview.values_file",
        "Values File",
        "Tệp Values"
    ),
    WasmRegistryTitle => (
        "wasm.registry_title",
        "WASM Extension Registry",
        "Kho Tiện Ích WASM"
    ),
    WasmInstallBtn => (
        "wasm.install_btn",
        "Install Extension",
        "Cài Đặt Tiện Ích"
    ),
    WasmEnable => ("wasm.enable", "Enable", "Bật"),
    WasmDisable => ("wasm.disable", "Disable", "Tắt"),
    WasmRemove => ("wasm.remove", "Remove", "Gỡ Bỏ"),
    WasmSha256Verified => (
        "wasm.sha256_verified",
        "SHA-256 Verified",
        "Đã Xác Minh SHA-256"
    ),
    WasmAbiV1Dispatch => (
        "wasm.abi_v1_dispatch",
        "Run Read-Only ABI v1 Check",
        "Chạy Kiểm Tra Chỉ Đọc ABI v1"
    ),

    // Additional EN/VI labels wired across F-19/F-20/F-23 views, modals & settings
    DaemonBtnQuitAllStop => (
        "daemon.btn.quit_all_stop",
        "Quit All & Stop Daemon",
        "Thoát Tất Cả & Dừng Daemon"
    ),
    InspectorNewManifestDraft => (
        "inspector.new_manifest_draft",
        "New Manifest Draft",
        "Bản Nháp Manifest Mới"
    ),
    InspectorNewManifestTitle => (
        "inspector.new_manifest_title",
        "New Kubernetes Manifest",
        "Tạo Manifest Kubernetes Mới"
    ),
    InspectorUnsavedYamlTitle => (
        "inspector.unsaved_yaml_title",
        "Unsaved YAML Edits",
        "Chỉnh Sửa YAML Chưa Lưu"
    ),
    InspectorUnsavedYamlPrompt => (
        "inspector.unsaved_yaml_prompt",
        "You have unsaved YAML draft changes. Discard them or keep editing?",
        "Bạn có các chỉnh sửa bản nháp YAML chưa lưu. Hủy bỏ hay tiếp tục chỉnh sửa?"
    ),
    PvcVacTitle => (
        "pvc.vac_title",
        "VolumeAttributesClass",
        "VolumeAttributesClass"
    ),
    PvcVacApply => (
        "pvc.vac_apply",
        "Update Class",
        "Cập Nhật Class"
    ),
    OrphansTotal => ("orphans.total", "Total Orphans", "Tổng Tài Nguyên Dư"),
    OrphansSelected => ("orphans.selected", "Selected", "Đã Chọn"),
    OrphansProtected => (
        "orphans.protected",
        "kor/used Protected",
        "Được Bảo Vệ (kor/used)"
    ),
    ResizeStatusLabel => ("resize.status_label", "Resize Status", "Trạng Thái Điều Chỉnh"),
    ResizeCpuRequest => ("resize.cpu_request", "CPU Request", "Yêu Cầu CPU"),
    ResizeCpuLimit => ("resize.cpu_limit", "CPU Limit", "Giới Hạn CPU"),
    ResizeMemRequest => ("resize.mem_request", "Memory Request", "Yêu Cầu Bộ Nhớ"),
    ResizeMemLimit => ("resize.mem_limit", "Memory Limit", "Giới Hạn Bộ Nhớ"),
    InterceptLocalPort => ("intercept.local_port", "Local Port", "Cổng Cục Bộ"),
    InterceptRemotePort => ("intercept.remote_port", "Remote Port", "Cổng Từ Xa"),
    InterceptPreviewBtn => ("intercept.preview_btn", "Preview Command", "Xem Trước Lệnh"),
    TemplatesPreviewSetOverrides => (
        "templates_preview.set_overrides",
        "--set Overrides (key=value)",
        "Ghi Đè --set (key=value)"
    ),
    TemplatesPreviewLiveDriftTitle => (
        "templates_preview.live_drift_title",
        "Live Cluster Drift",
        "Sai Lệch So Với Cụm Trực Tiếp"
    ),
    SyncBackendLocation => (
        "sync.backend_location",
        "Backend Path / Endpoint URL",
        "Đường Dẫn / Địa Chỉ Backend"
    ),
    SyncBackendExtra => (
        "sync.backend_extra",
        "Branch / Username / Bucket",
        "Nhánh / Tên Đăng Nhập / Bucket"
    ),
    SyncBackendSecret => (
        "sync.backend_secret",
        "Backend Credential (OS Keychain)",
        "Mật Khẩu / Khóa Backend (OS Keychain)"
    ),
    SyncSaveConfigBtn => ("sync.save_config_btn", "Save Config", "Lưu Cấu Hình"),
    RuntimeSecWebhookToken => (
        "runtime_sec.webhook_token",
        "Bearer Token (optional, auto-generated if empty)",
        "Bearer Token (tùy chọn, tự sinh nếu để trống)"
    ),
    RuntimeSecStartStream => ("runtime_sec.start_stream", "Start Stream", "Bật Luồng"),
    RuntimeSecStopStream => ("runtime_sec.stop_stream", "Stop Stream", "Dừng Luồng"),
    LocalClustersNameLabel => (
        "local_clusters.name_label",
        "Cluster Name",
        "Tên Cụm"
    ),
    LocalClustersVclusterHostHint => (
        "local_clusters.vcluster_host_hint",
        "vcluster requires a connected writable active host cluster",
        "vcluster yêu cầu một cụm chủ đang chọn có quyền ghi"
    ),
    SettingsKubeconfigCardTitle => (
        "settings.kubeconfig_card_title",
        "Kubeconfig Paths & API Rate Limits",
        "Đường Dẫn Kubeconfig & Giới Hạn Tốc Độ API"
    ),
    SettingsExtraKubeconfigLabel => (
        "settings.extra_kubeconfig_label",
        "Extra Kubeconfig Path",
        "Đường Dẫn Kubeconfig Bổ Sung"
    ),
    SettingsAddPathBtn => ("settings.add_path_btn", "+ Add Path", "+ Thêm Đường Dẫn"),
    SettingsReloadBtn => ("settings.reload_btn", "Reload", "Tải Lại"),
    SettingsAiEndpointLabel => (
        "settings.ai_endpoint_label",
        "AI Endpoint URL",
        "Địa Chỉ API AI"
    ),
    SettingsAiModelLabel => ("settings.ai_model_label", "AI Model", "Mô Hình AI"),
    SettingsAiApiKeyLabel => ("settings.ai_api_key_label", "AI API Key", "Khóa API AI"),
    SettingsSaveAiBtn => ("settings.save_ai_btn", "Save AI", "Lưu Cấu Hình AI"),

    // Wave 1B: Sidebar Phase 1 + Phase 2 redesign
    NavDra => ("nav.dra", "DRA & Accelerators", "DRA & Bộ Tăng Tốc"),
    SidebarFilterPlaceholder => (
        "sidebar.filter_placeholder",
        "Filter nav & CRDs...",
        "Lọc mục & CRD..."
    ),
    SidebarPinned => ("sidebar.pinned", "Pinned", "Đã Ghim"),
    SidebarPinAction => ("sidebar.pin", "Pin to sidebar", "Ghim lên thanh bên"),
    SidebarUnpinAction => (
        "sidebar.unpin",
        "Unpin from sidebar",
        "Bỏ ghim khỏi thanh bên"
    ),
    SidebarWorkspaceTools => (
        "sidebar.workspace_tools",
        "Workspace Tools",
        "Công Cụ Phân Tích"
    ),
    SidebarGroupObserve => (
        "sidebar.group.observe",
        "Observe & Maps",
        "Quan Sát & Bản Đồ"
    ),
    SidebarGroupDelivery => (
        "sidebar.group.delivery",
        "Delivery & GitOps",
        "Triển Khai & GitOps"
    ),
    SidebarGroupSecurity => (
        "sidebar.group.security",
        "Security & Audit",
        "Bảo Mật & Kiểm Toán"
    ),
    SidebarGroupCapacity => (
        "sidebar.group.capacity",
        "Capacity & FinOps",
        "Tài Nguyên & FinOps"
    ),
    SidebarGroupPlatform => (
        "sidebar.group.platform",
        "Fleet & Platform",
        "Đội Cụm & Nền Tảng"
    ),
    SidebarMoreKinds => ("sidebar.more_kinds", "More ({count})", "Thêm ({count})"),
    SidebarLessKinds => ("sidebar.less_kinds", "Show less", "Thu gọn"),
    SidebarNoMatches => (
        "sidebar.no_matches",
        "No matching navigation items",
        "Không có mục điều hướng phù hợp"
    ),
    SidebarPersonaOpsShort => ("sidebar.persona.ops_short", "Ops", "Vận Hành"),
    SidebarPersonaDevShort => ("sidebar.persona.dev_short", "Dev", "Dev"),

    // Wave 1B: Global-vs-Per-Cluster & Lens-Style Cluster Overview
    ShellAllClusters => ("shell.all_clusters", "All Clusters", "Tất Cả Cụm"),
    ShellBackAllClusters => ("shell.back_all_clusters", "All Clusters", "Tất Cả Cụm"),
    ShellGlobalTools => (
        "shell.global_tools",
        "Tools & Preferences",
        "Công Cụ & Cài Đặt"
    ),
    NavClusterOverview => (
        "nav.cluster_overview",
        "Cluster Overview",
        "Tổng Quan Cụm"
    ),
    OverviewCpu => ("overview.cpu", "CPU", "CPU"),
    OverviewMemory => ("overview.memory", "Memory", "Bộ Nhớ"),
    OverviewPods => ("overview.pods", "Pods", "Pods"),
    OverviewUsage => ("overview.usage", "Usage", "Đang Dùng"),
    OverviewRequests => ("overview.requests", "Requests", "Yêu Cầu"),
    OverviewLimits => ("overview.limits", "Limits", "Giới Hạn"),
    OverviewAllocatable => ("overview.allocatable", "Allocatable", "Cấp Phát Được"),
    OverviewCapacity => ("overview.capacity", "Capacity", "Tổng Dung Lượng"),
    OverviewEventsTitle => ("overview.events_title", "Cluster Events", "Sự Kiện Cụm"),
    OverviewEventsWarningsOnly => (
        "overview.events_warnings_only",
        "Warnings & Errors",
        "Cảnh Báo & Lỗi"
    ),
    OverviewEventsAll => ("overview.events_all", "All Events", "Tất Cả Sự Kiện"),
    OverviewCoresUnit => ("overview.cores_unit", "cores", "lõi"),
    OverviewUsageNaReqAlloc => (
        "overview.usage_na_req_alloc",
        "Usage N/A (Req/Alloc)",
        "Chưa Có Mức Dùng (YC/Cấp Phát)"
    ),
    OverviewPodsActiveRatio => (
        "overview.pods_active_ratio",
        "{active} / {cap} active",
        "{active} / {cap} đang hoạt động"
    ),
    OverviewPodsFreeSlots => (
        "overview.pods_free_slots",
        "{count} free slots",
        "{count} chỗ trống"
    ),

    // Wave 1B: Dock / Logs Modal / Updater
    DockPopoutLogs => ("dock.popout_logs", "Pop Out Modal", "Mở Cửa Sổ Lớn"),
    DockReturnToDock => (
        "dock.return_to_dock",
        "Dock to Bottom",
        "Thu Về Thanh Dưới"
    ),
    DockMaximize => ("dock.maximize", "Maximize", "Phóng To"),
    DockRestore => ("dock.restore", "Restore", "Thu Nhỏ"),
    DockDragResizeHint => (
        "dock.drag_resize_hint",
        "Drag edge to resize dock",
        "Kéo viền trên để đổi kích thước"
    ),
    LogsInitContainers => (
        "logs.init_containers",
        "Init Containers",
        "Init Containers"
    ),
    UpdateConfirmRestartAnyway => (
        "update.confirm_restart_anyway",
        "Confirm Restart Anyway",
        "Xác Nhận Khởi Động Lại"
    ),
    UpdateSmokeProbePassed => (
        "update.smoke_probe_passed",
        "Smoke probe passed",
        "Kiểm tra khởi chạy đạt"
    ),

    // Wave 1B: Inspector Declutter, Resizable Dock, Multi-Mode Logs & Port-Forward UX
    InspectorExpandModal => (
        "inspector.expand_modal",
        "Expand to Wide View",
        "Mở rộng toàn khung"
    ),
    InspectorDockSide => (
        "inspector.dock_side",
        "Dock to Side",
        "Thu về ngăn bên"
    ),
    InspectorConditions => (
        "inspector.conditions",
        "Conditions",
        "Trạng thái điều kiện"
    ),
    InspectorConditionsAllHealthy => (
        "inspector.conditions.all_healthy",
        "All Healthy",
        "Bình thường"
    ),
    InspectorConditionsActiveIssues => (
        "inspector.conditions.active_issues",
        "Active Issues",
        "Đang xảy ra"
    ),
    InspectorConditionsHealthy => (
        "inspector.conditions.healthy",
        "Healthy",
        "Ổn định"
    ),
    InspectorConditionsNotOccurring => (
        "inspector.conditions.not_occurring",
        "Not Occurring",
        "Chưa xảy ra"
    ),
    InspectorConditionsStateActive => (
        "inspector.conditions.state_active",
        "Active",
        "Đang xảy ra"
    ),
    InspectorConditionsStateFalse => (
        "inspector.conditions.state_false",
        "Not Met",
        "Không đạt"
    ),
    InspectorConditionsStateUnknown => (
        "inspector.conditions.state_unknown",
        "Unknown",
        "Không rõ"
    ),
    InspectorConditionsNoneActive => (
        "inspector.conditions.none_active",
        "No active pressure conditions",
        "Không có cảnh báo áp lực tài nguyên"
    ),
    InspectorContainers => (
        "inspector.containers",
        "Containers",
        "Các Container"
    ),
    InspectorLabelsAnnotations => (
        "inspector.labels_annotations",
        "Labels & Annotations",
        "Nhãn & Chú thích"
    ),
    InspectorRelationships => (
        "inspector.relationships",
        "Relationships",
        "Quan hệ tài nguyên"
    ),
    InspectorOpenObjectMap => (
        "inspector.open_object_map",
        "Open Object Map",
        "Mở sơ đồ quan hệ"
    ),
    InspectorTabData => ("inspector.data", "Data", "Dữ liệu"),
    InspectorYamlModeManifest => (
        "inspector.yaml_mode_manifest",
        "Manifest",
        "Manifest"
    ),
    InspectorYamlModeBlame => (
        "inspector.yaml_mode_blame",
        "Blame",
        "Nguồn sửa"
    ),
    InspectorConfigureLinks => (
        "inspector.configure_links",
        "Configure deep links in Settings…",
        "Cấu hình liên kết ngoài trong Cài đặt…"
    ),
    DockResizeHandleLabel => (
        "dock.resize_handle_label",
        "Resize bottom dock",
        "Kéo đổi chiều cao khung dưới"
    ),
    DockResizeHandleHelp => (
        "dock.resize_handle_help",
        "Drag to resize · Double-click to reset",
        "Kéo để đổi cỡ · Nhấp đúp để đặt lại"
    ),
    LogsPopOutModal => (
        "logs.pop_out_modal",
        "Pop Out Modal",
        "Mở dạng cửa sổ nổi"
    ),
    LogsDockToBottom => (
        "logs.dock_to_bottom",
        "Dock to Bottom",
        "Gắn xuống khung dưới"
    ),
    LogsAllContainers => (
        "logs.all_containers",
        "All containers",
        "Tất cả container"
    ),
    LogsClear => ("logs.clear", "Clear", "Xóa"),
    LogsExcludeToggle => ("logs.exclude_toggle", "Exclude", "Loại trừ"),
    LogsPoppedOutNotice => (
        "logs.popped_out_notice",
        "Logs are open in Pop-Out Modal",
        "Nhật ký đang mở ở cửa sổ nổi"
    ),
    PortForwardRemove => ("pf.remove", "Remove", "Xóa"),
    PortForwardClearStopped => ("pf.clear_stopped", "Clear Stopped", "Xóa Mục Đã Dừng"),

    // Lens 2026 Sprints 2-3: Auto Scaling, Device Resources, Argo CD, Flux CD, External Secrets
    NavAutoScaling => ("nav.autoscaling", "Auto Scaling", "Tự Động Mở Rộng"),
    NavDeviceResources => ("nav.device_resources", "Device Resources", "Tài Nguyên Thiết Bị"),
    NavArgoCd => ("nav.argocd", "Argo CD", "Argo CD"),
    NavFluxCd => ("nav.fluxcd", "Flux CD", "Flux CD"),
    NavExternalSecrets => ("nav.external_secrets", "External Secrets", "External Secrets"),
    NavCnpg => ("nav.cnpg", "CloudNativePG", "CloudNativePG"),
    NavOpenEverest => ("nav.openeverest", "OpenEverest", "OpenEverest"),

    // Auto Scaling Dashboard
    AutoScalingTitle => (
        "autoscaling.title",
        "Auto Scaling Dashboard",
        "Bảng Điều Khiển Tự Động Mở Rộng"
    ),
    AutoScalingStatusHealthy => ("autoscaling.status_healthy", "Healthy", "Ổn định"),
    AutoScalingStatusDegraded => ("autoscaling.status_degraded", "Degraded", "Suy giảm"),
    AutoScalingStatusBlocked => ("autoscaling.status_blocked", "Blocked", "Bị chặn"),
    AutoScalingKpiScaledObjects => ("autoscaling.kpi_scaled_objects", "Scaled Objects", "Scaled Objects"),
    AutoScalingKpiHpas => ("autoscaling.kpi_hpas", "HPAs", "HPAs"),
    AutoScalingKpiPendingPods => ("autoscaling.kpi_pending_pods", "Pending Pods", "Pods Đang Chờ"),
    AutoScalingKpiNodePools => ("autoscaling.kpi_node_pools", "Node Pools", "Node Pools"),
    AutoScalingKpiNodeClaims => ("autoscaling.kpi_node_claims", "Node Claims", "Node Claims"),
    AutoScalingNodePoolsTitle => ("autoscaling.node_pools", "Node Pools", "Node Pools"),
    AutoScalingNeedsAttention => ("autoscaling.needs_attention", "Needs Attention", "Cần Chú Ý"),
    AutoScalingRecentActivity => (
        "autoscaling.recent_activity",
        "Recent Scaling Activity",
        "Hoạt Động Mở Rộng Gần Đây"
    ),
    AutoScalingPauseKeda => ("autoscaling.pause_keda", "Pause", "Tạm dừng"),
    AutoScalingResumeKeda => ("autoscaling.resume_keda", "Resume", "Tiếp tục"),
    AutoScalingTriage => ("autoscaling.triage", "Triage", "Chẩn đoán"),
    AutoScalingEmptyAttention => (
        "autoscaling.empty_attention",
        "No scaling blockers detected.",
        "Không phát hiện điểm nghẽn mở rộng nào."
    ),
    AutoScalingOpRunning => ("autoscaling.op_running", "running", "đang chạy"),
    AutoScalingOpDegraded => ("autoscaling.op_degraded", "degraded", "suy giảm"),
    AutoScalingOpCrdsOnly => ("autoscaling.op_crds_only", "CRDs only", "chỉ có CRD"),
    AutoScalingOpNotInstalled => ("autoscaling.op_not_installed", "not installed", "chưa cài"),
    AutoScalingVirtualPool => ("autoscaling.virtual_pool", "Virtual Pool", "Nhóm Node Ảo"),

    // Device Resources (DRA & GPUs)
    DraTitle => (
        "dra.title",
        "Device Resources (DRA & Accelerators)",
        "Tài Nguyên Thiết Bị (DRA & Bộ Tăng Tốc)"
    ),
    DraTabOverview => ("dra.tab_overview", "Overview", "Tổng quan"),
    DraTabClaims => ("dra.tab_claims", "Resource Claims", "Resource Claims"),
    DraTabTemplates => ("dra.tab_templates", "Claim Templates", "Mẫu Claim"),
    DraTabClasses => ("dra.tab_classes", "Device Classes", "Device Classes"),
    DraTabSlices => ("dra.tab_slices", "Resource Slices", "Resource Slices"),
    DraKpiGpus => ("dra.kpi_gpus", "Extended GPUs", "GPU Mở Rộng"),
    DraKpiDevices => ("dra.kpi_devices", "DRA Devices", "Thiết Bị DRA"),
    DraKpiPendingClaims => ("dra.kpi_pending_claims", "Pending Claims", "Claims Đang Chờ"),
    DraKpiOrphanedClaims => ("dra.kpi_orphaned_claims", "Orphaned Claims", "Claims Mồ Côi"),
    DraNotInstalledTitle => (
        "dra.not_installed_title",
        "No DRA APIs or GPU nodes detected",
        "Không phát hiện API DRA hoặc Node GPU"
    ),
    DraNotInstalledDetail => (
        "dra.not_installed_detail",
        "This cluster does not expose resource.k8s.io APIs or extended accelerator resources.",
        "Cụm này chưa cung cấp API resource.k8s.io hoặc tài nguyên bộ tăng tốc mở rộng."
    ),

    // Argo CD (+ Rollouts & Settings)
    ArgoTabDashboard => ("argo.tab_dashboard", "Dashboard", "Tổng quan"),
    ArgoTabApplications => ("argo.tab_applications", "Applications", "Applications"),
    ArgoTabAppSets => ("argo.tab_app_sets", "Application Sets", "Application Sets"),
    ArgoTabProjects => ("argo.tab_projects", "Projects", "Projects"),
    ArgoTabRollouts => ("argo.tab_rollouts", "Rollouts", "Rollouts"),
    ArgoTabSettings => ("argo.tab_settings", "Settings", "Cài đặt"),
    ArgoActionSync => ("argo.action_sync", "Sync", "Đồng bộ"),
    ArgoActionRefresh => ("argo.action_refresh", "Refresh", "Làm mới"),
    ArgoActionHardRefresh => ("argo.action_hard_refresh", "Hard Refresh", "Làm mới sâu"),
    ArgoActionTerminate => ("argo.action_terminate", "Terminate", "Hủy thao tác"),
    ArgoRolloutPromoteStep => ("argo.rollout_promote_step", "Promote Step", "Đẩy bước tiếp"),
    ArgoRolloutPromoteFull => ("argo.rollout_promote_full", "Promote Full", "Đẩy toàn bộ"),
    ArgoRolloutAbort => ("argo.rollout_abort", "Abort", "Hủy rollout"),
    ArgoRolloutRetry => ("argo.rollout_retry", "Retry", "Thử lại"),
    ArgoRolloutRestart => ("argo.rollout_restart", "Restart", "Khởi động lại"),
    ArgoSettingsReadOnlyNote => (
        "argo.settings_readonly_note",
        "Read-only snapshot from Kubernetes Secrets & ConfigMaps. Secret tokens and private keys remain redacted.",
        "Ảnh chụp chỉ đọc từ Kubernetes Secrets & ConfigMaps. Token và khóa riêng tư luôn được che."
    ),
    ArgoNotInstalledTitle => (
        "argo.not_installed_title",
        "Argo CD is not installed on this cluster",
        "Argo CD chưa được cài trên cụm này"
    ),

    // Flux CD
    FluxTabDashboard => ("flux.tab_dashboard", "Dashboard", "Tổng quan"),
    FluxTabFavorites => ("flux.tab_favorites", "★ Favorites", "★ Yêu thích"),
    FluxTabHelmReleases => ("flux.tab_helm_releases", "Helm Releases", "Helm Releases"),
    FluxTabKustomizations => ("flux.tab_kustomizations", "Kustomizations", "Kustomizations"),
    FluxTabResourceSets => ("flux.tab_resource_sets", "ResourceSets", "ResourceSets"),
    FluxTabImageAuto => ("flux.tab_image_auto", "Image Auto", "Ảnh tự động"),
    FluxTabNotifications => ("flux.tab_notifications", "Notifications", "Thông báo"),
    FluxTabSources => ("flux.tab_sources", "Sources", "Nguồn (Sources)"),
    FluxTabGraph => ("flux.tab_graph", "Graph", "Đồ thị DAG"),
    FluxLineageTitle => (
        "flux.lineage_title",
        "Source → Reconciler Lineage",
        "Luồng Nguồn → Bộ Đồng Bộ"
    ),
    FluxActionReconcile => ("flux.action_reconcile", "Reconcile", "Đồng bộ lại"),
    FluxActionPullSource => ("flux.action_pull_source", "Pull Source", "Kéo nguồn"),
    FluxActionForceSync => ("flux.action_force_sync", "Force-Sync", "Ép đồng bộ kèm nguồn"),
    FluxActionSuspend => ("flux.action_suspend", "Suspend", "Tạm dừng"),
    FluxActionResume => ("flux.action_resume", "Resume", "Tiếp tục"),
    FluxOpenDecodedHelm => ("flux.open_decoded_helm", "Open Helm Release", "Mở Helm Release"),
    FluxControllersTitle => ("flux.controllers_title", "Flux Controllers", "Flux Controllers"),
    FluxInventoryTitle => ("flux.inventory_title", "Managed Inventory", "Tài nguyên quản lý"),
    FluxDeepDiveTitle => (
        "flux.deep_dive_title",
        "Conditions, History & Values",
        "Điều kiện, Lịch sử & Values"
    ),
    GitOpsProvenanceTitle => (
        "gitops.provenance_title",
        "GitOps Provenance",
        "Nguồn gốc GitOps"
    ),
    ArgoTabFavorites => ("argo.tab_favorites", "★ Favorites", "★ Yêu thích"),
    FluxNotInstalledTitle => (
        "flux.not_installed_title",
        "Flux CD is not installed on this cluster",
        "Flux CD chưa được cài trên cụm này"
    ),

    // External Secrets (ESO)
    EsoTabDashboard => ("eso.tab_dashboard", "Dashboard", "Tổng quan"),
    EsoTabExternalSecrets => ("eso.tab_external_secrets", "External Secrets", "External Secrets"),
    EsoTabSecretStores => ("eso.tab_secret_stores", "Secret Stores", "Secret Stores"),
    EsoTabClusterExternalSecrets => (
        "eso.tab_cluster_external_secrets",
        "Cluster External Secrets",
        "Cluster External Secrets"
    ),
    EsoTabPushSecrets => ("eso.tab_push_secrets", "Push Secrets", "Push Secrets"),
    EsoTabGenerators => ("eso.tab_generators", "Generators", "Generators"),
    EsoActionForceRefresh => ("eso.action_force_refresh", "Force Refresh", "Ép làm mới"),
    EsoActionOpenTargetSecret => (
        "eso.action_open_target_secret",
        "Target Secret",
        "Secret đích"
    ),
    EsoRedactionNote => (
        "eso.redaction_note",
        "Target Secrets and generator credentials stay redacted until explicitly revealed.",
        "Secret đích và thông tin nhạy cảm của generator luôn được che cho tới khi bạn chủ động mở."
    ),
    EsoNotInstalledTitle => (
        "eso.not_installed_title",
        "External Secrets Operator is not installed on this cluster",
        "External Secrets Operator chưa được cài trên cụm này"
    ),

    // CloudNativePG (CNPG)
    CnpgTabDashboard => ("cnpg.tab_dashboard", "Dashboard", "Tổng quan"),
    CnpgTabClusters => ("cnpg.tab_clusters", "Clusters", "Clusters"),
    CnpgTabBackups => ("cnpg.tab_backups", "Backups", "Sao lưu"),
    CnpgTabPoolers => ("cnpg.tab_poolers", "Poolers", "Poolers"),
    CnpgTabDatabases => ("cnpg.tab_databases", "Databases", "Cơ sở dữ liệu"),
    CnpgNotInstalledTitle => (
        "cnpg.not_installed_title",
        "CloudNativePG is not installed on this cluster",
        "CloudNativePG chưa được cài trên cụm này"
    ),
    CnpgScheduledTitle => ("cnpg.scheduled_title", "Scheduled Backups", "Lịch sao lưu"),
    CnpgCatalogsTitle => ("cnpg.catalogs_title", "Image Catalogs", "Danh mục Image"),

    // OpenEverest v2
    EverestTabDashboard => ("everest.tab_dashboard", "Dashboard", "Tổng quan"),
    EverestTabInstances => ("everest.tab_instances", "Instances", "Instances"),
    EverestTabProviders => ("everest.tab_providers", "Providers", "Providers"),
    EverestTabBackups => ("everest.tab_backups", "Backups & Restores", "Sao lưu & Khôi phục"),
    EverestTabExtensions => ("everest.tab_extensions", "Monitoring & Plugins", "Giám sát & Plugin"),
    EverestNotInstalledTitle => (
        "everest.not_installed_title",
        "OpenEverest is not installed on this cluster",
        "OpenEverest chưa được cài trên cụm này"
    ),
    EverestStoragesTitle => ("everest.storages_title", "Backup Storages", "Kho sao lưu"),
    EverestRestoresTitle => ("everest.restores_title", "Restores", "Khôi phục"),

    // Shared conditional module helper
    ModuleOpenOverview => (
        "module.open_overview",
        "Open Cluster Overview",
        "Mở Tổng Quan Cụm"
    ),

    // v0.2.0 Navigation & Features (F-21.1–F-21.8, F-22.1–F-22.4, UX Phase 2)
    NavImages => ("nav.images", "Images & Charts", "Images & Charts"),
    NavCompliance => ("nav.compliance", "Compliance Scorecard", "Điểm tuân thủ"),
    ImagesTitle => (
        "images.title",
        "Container Image & Helm Chart Inventory",
        "Kho Container Image & Helm Chart"
    ),
    ImagesCheckFreshness => (
        "images.check_freshness",
        "Check Upstream Freshness",
        "Kiểm tra phiên bản mới"
    ),
    ImagesOfflineNote => (
        "images.offline_note",
        "Inventory is 100% offline. Freshness checks only run when you click the button.",
        "Thống kê chạy 100% offline. Kiểm tra bản mới chỉ chạy khi bạn bấm nút."
    ),
    ImagesTagSkew => ("images.tag_skew", "Tag Skew", "Lệch phiên bản tag"),
    ImagesMutable => ("images.mutable", "Mutable Tag", "Tag thay đổi được"),
    ComplianceTitle => (
        "compliance.title",
        "Hardening Compliance Scorecard",
        "Bảng điểm Tuân thủ Bảo mật"
    ),
    ComplianceExportSarif => (
        "compliance.export_sarif",
        "Export SARIF 2.1.0",
        "Xuất SARIF 2.1.0"
    ),
    CompliancePreviewFix => (
        "compliance.preview_fix",
        "Preview Fix Diff",
        "Xem trước bản vá"
    ),
    StrandedTitle => (
        "capacity.stranded_title",
        "Stranded Capacity & Scheduling Blockers",
        "Tài nguyên bị kẹt & Vật cản lập lịch"
    ),
    AiWorkloadsTitle => (
        "ai_workloads.title",
        "AI / LLM Workloads & Idle GPUs",
        "Workload AI / LLM & GPU nhàn rỗi"
    ),
    VClusterLineageTitle => (
        "vcluster.lineage_title",
        "vCluster Host ↔ Virtual Lineage",
        "Liên kết vCluster Host ↔ Virtual"
    ),
    SliceExportAction => (
        "slice.export_action",
        "Export GitOps Directory",
        "Xuất thư mục GitOps (Sliced)"
    ),
    FilesFollowTail => ("files.follow_tail", "Follow (tail -F)", "Theo dõi (tail -F)"),
    FilesDownloadTar => ("files.download_tar", "Download .tar", "Tải .tar"),
    FilesUpload => ("files.upload", "Upload File", "Tải tệp lên"),
    ViewsWideMode => ("views.wide_mode", "Wide", "Rộng"),
    ViewsCustomColumns => ("views.custom_columns", "Custom Columns", "Cột tuỳ chỉnh"),
    ThemesCustomTitle => ("themes.custom_title", "Community Theme Packs", "Gói giao diện cộng đồng"),
    ThemesVibrancy => ("themes.vibrancy", "Sidebar Vibrancy", "Hiệu ứng mờ Sidebar"),
    NotifyTitle => (
        "notify.title",
        "Background Desktop Notifications",
        "Thông báo nền hệ điều hành"
    ),
    NotifyEnabled => (
        "notify.enabled",
        "Enable opt-in desktop alerts",
        "Bật thông báo cảnh báo desktop"
    ),
    NotifyTest => ("notify.test", "Send Test Alert", "Gửi thông báo thử"),
    SidebarPinnedTitle => ("sidebar.pinned_section", "PINNED", "ĐÃ GHIM"),
    SidebarAddonsSection => (
        "sidebar.addons_section",
        "Add-ons & Ecosystem",
        "Tiện Ích & Hệ Sinh Thái"
    ),
    InspectorOverflowMenu => ("inspector.more_actions", "More", "Thêm"),
    InspectorTearOut => ("inspector.tear_out", "Pop out window", "Tách cửa sổ riêng"),
    LogsClearBuffer => ("logs.clear_buffer", "Clear", "Xoá log"),
    LogsContainerSelect => ("logs.container", "Container", "Container"),

    // Cluster Catalog Redesign
    CatalogTabClusters => ("catalog.tab_clusters", "Clusters", "Cụm"),
    CatalogTabProjects => ("catalog.tab_projects", "Projects", "Dự án"),
    CatalogTabWorkspaces => ("catalog.tab_workspaces", "Workspaces", "Không gian làm việc"),
    CatalogKpiTotal => ("catalog.kpi_total", "Total", "Tổng"),
    CatalogKpiConnected => ("catalog.kpi_connected", "Connected", "Đã kết nối"),
    CatalogKpiAttention => ("catalog.kpi_attention", "Attention", "Cần chú ý"),
    CatalogKpiProd => ("catalog.kpi_prod", "Prod / Locked", "Prod / Khoá"),
    CatalogKpiLocal => ("catalog.kpi_local", "Local Dev", "Cục bộ"),
    CatalogFilterAll => ("catalog.filter_all", "All", "Tất cả"),
    CatalogFilterPinned => ("catalog.filter_pinned", "Pinned", "Đã ghim"),
    CatalogViewGrid => ("catalog.view_grid", "Grid", "Lưới"),
    CatalogViewTable => ("catalog.view_table", "Table", "Bảng"),
    CatalogSortName => ("catalog.sort_name", "Name", "Tên"),
    CatalogSortEnv => ("catalog.sort_env", "Env", "Môi trường"),
    CatalogSortStatus => ("catalog.sort_status", "Status", "Trạng thái"),
    CatalogSortVersion => ("catalog.sort_version", "Version", "Phiên bản"),
    CatalogAddKubeconfig => ("catalog.add_kubeconfig", "+ Kubeconfig", "+ Kubeconfig"),
    CatalogConnectAll => ("catalog.connect_all", "Connect All", "Kết nối tất cả"),
    CatalogQuickEdit => ("catalog.quick_edit", "Edit", "Sửa"),
    CatalogSaveMeta => ("catalog.save_meta", "Save", "Lưu"),
    CatalogCancelEdit => ("catalog.cancel_edit", "Cancel", "Huỷ"),
    CatalogFieldName => ("catalog.field_name", "Display Name", "Tên hiển thị"),
    CatalogFieldFolder => ("catalog.field_folder", "Folder", "Thư mục"),
    CatalogFieldEnv => ("catalog.field_env", "Environment", "Môi trường"),
    CatalogEmptyTitle => ("catalog.empty_title", "No Matching Clusters", "Không tìm thấy cụm"),
    CatalogEmptyBody => (
        "catalog.empty_body",
        "Adjust your filters or add a kubeconfig path in Settings.",
        "Thay đổi bộ lọc hoặc thêm đường dẫn kubeconfig trong Cài đặt."
    ),
    CatalogUngrouped => ("catalog.ungrouped", "General", "Chung"),
    CatalogRemoveProject => ("catalog.remove_project", "Remove", "Xoá"),
    CatalogProjectNamePlaceholder => (
        "catalog.project_name_placeholder",
        "Project name (e.g. Payments Platform)",
        "Tên dự án (vd: Nền tảng Thanh toán)"
    ),
    CatalogProjectDescPlaceholder => (
        "catalog.project_desc_placeholder",
        "Description (optional)",
        "Mô tả (tuỳ chọn)"
    ),
    CatalogWorkspacesEmpty => (
        "catalog.workspaces_empty",
        "No saved multi-cluster workspaces yet. Group clusters in Settings to open them in one click.",
        "Chưa có không gian làm việc đa cụm. Gom nhóm cụm trong Cài đặt để mở nhanh bằng 1 cú nhấp."
    ),

    // Inspector Actions Tab Redesign (Pod & Workload clarity)
    ActionsGroupLogs => ("actions.group_logs", "Observability & Logs", "Theo dõi & Log"),
    ActionsGroupDebug => ("actions.group_debug", "Interactive Debugging", "Gỡ lỗi tương tác"),
    ActionsGroupNetwork => ("actions.group_network", "Networking", "Mạng & Kết nối"),
    ActionsGroupLifecycle => ("actions.group_lifecycle", "Resource & Lifecycle", "Tài nguyên & Vòng đời"),
    ActionsGroupDanger => ("actions.group_danger", "Danger Zone (SafetyGuard)", "Vùng nguy hiểm (SafetyGuard)"),
    ActionsLogsDesc => (
        "actions.logs_desc",
        "Stream live stdout/stderr from running containers.",
        "Xem log stdout/stderr trực tiếp từ các container đang chạy."
    ),
    ActionsPrevLogsDesc => (
        "actions.prev_logs_desc",
        "Inspect logs from the last terminated container instance.",
        "Xem log của container vừa bị khởi động lại / dừng trước đó."
    ),
    ActionsExecDesc => (
        "actions.exec_desc",
        "Open an interactive shell (bash / sh / ash) inside the container.",
        "Mở shell tương tác (bash / sh / ash) bên trong container."
    ),
    ActionsAttachDesc => (
        "actions.attach_desc",
        "Attach stdin/stdout directly to PID 1 without starting a shell.",
        "Gắn trực tiếp vào luồng stdin/stdout của PID 1 (không mở shell mới)."
    ),
    ActionsDebugDesc => (
        "actions.debug_desc",
        "Inject a temporary debug container (ideal for distroless images).",
        "Chèn container gỡ lỗi tạm thời (hữu ích cho image distroless)."
    ),
    ActionsPfDesc => (
        "actions.pf_desc",
        "Tunnel a local loopback port to this pod or service.",
        "Mở tunnel cổng cục bộ (localhost) tới pod hoặc service này."
    ),
    ActionsInterceptDesc => (
        "actions.intercept_desc",
        "Mirror or intercept live traffic locally via MirrorD / Telepresence.",
        "Phản chiếu hoặc chặn luồng traffic về máy cục bộ qua MirrorD / Telepresence."
    ),
    ActionsResizeDesc => (
        "actions.resize_desc",
        "Adjust CPU/Memory requests & limits in place (K8s 1.35).",
        "Điều chỉnh CPU/Memory requests & limits trực tiếp (K8s 1.35)."
    ),
    ActionsEvictDesc => (
        "actions.evict_desc",
        "Gracefully evict the pod while respecting PodDisruptionBudgets.",
        "Di tản pod an toàn, tuân thủ PodDisruptionBudget."
    ),
    ActionsDeleteDesc => (
        "actions.delete_desc",
        "Request graceful termination respecting terminationGracePeriodSeconds.",
        "Xoá pod an toàn theo thời gian chờ terminationGracePeriodSeconds."
    ),
    ActionsForceDeleteLabel => ("actions.force_delete", "Force Delete", "Xoá cưỡng bức"),
    ActionsForceDeleteDesc => (
        "actions.force_delete_desc",
        "Remove immediately with gracePeriodSeconds=0 (typed confirmation).",
        "Xoá ngay lập tức với gracePeriodSeconds=0 (yêu cầu gõ tên xác nhận)."
    ),
    ActionsForceFinalizeDesc => (
        "actions.force_finalize_desc",
        "Strip stuck metadata.finalizers so terminating objects clear (typed confirm).",
        "Gỡ bỏ metadata.finalizers bị kẹt để giải phóng tài nguyên (yêu cầu xác nhận)."
    ),
    ActionsDangerNote => (
        "actions.danger_note",
        "Protected by SafetyGuard: blocked in Read-Only mode; Production requires typing the resource name.",
        "Được bảo vệ bởi SafetyGuard: bị khoá ở chế độ Chỉ-đọc; Production bắt buộc nhập tên tài nguyên."
    ),

    // v0.3.0 Crossplane Composition DAG (:crossplane) & Pre-Flight What-If Impact Card (:what-if)
    NavCrossplane => ("nav.crossplane", "Crossplane DAG", "Crossplane DAG"),
    NavWhatIf => ("nav.what_if", "What-If Impact", "Mô Phỏng Tác Động"),
    CrossplaneSubtitle => (
        "crossplane.subtitle",
        "Claim -> XR -> Composition -> Pipeline Functions -> Managed Resource DAG",
        "DAG Claim -> XR -> Composition -> Pipeline Function -> Managed Resource"
    ),
    CrossplaneTabDag => ("crossplane.tab_dag", "DAG Canvas", "Sơ Đồ DAG"),
    CrossplaneTabPipeline => ("crossplane.tab_pipeline", "Pipelines & Packages", "Pipeline & Gói"),
    CrossplaneTabXrds => ("crossplane.tab_xrds", "XRDs & Compositions", "XRD & Composition"),
    CrossplaneNotInstalledTitle => (
        "crossplane.not_installed_title",
        "Crossplane CRDs not detected on this cluster",
        "Không phát hiện CRD Crossplane trên cụm này"
    ),
    CrossplaneNotInstalledBody => (
        "crossplane.not_installed_body",
        "Install Crossplane (apiextensions.crossplane.io / pkg.crossplane.io) to visualize Claim -> XR -> Composition -> Function -> Managed Resource DAGs.",
        "Cài đặt Crossplane (apiextensions.crossplane.io / pkg.crossplane.io) để trực quan hóa DAG Claim -> XR -> Composition -> Function -> Managed Resource."
    ),
    WhatIfSubtitle => (
        "what_if.subtitle",
        "Pre-flight 6-dimension simulation before any mutation hits the cluster",
        "Mô phỏng trước 6 chiều trước khi thay đổi chạm tới cụm"
    ),
    WhatIfRunBtn => ("what_if.run", "Run Simulation", "Chạy Mô Phỏng"),
    WhatIfActionApply => ("what_if.action_apply", "Apply YAML", "Áp Dụng YAML"),
    WhatIfActionScale => ("what_if.action_scale", "Scale Workload", "Thay Đổi Replica"),
    WhatIfActionDelete => ("what_if.action_delete", "Delete Resource", "Xóa Tài Nguyên"),
    WhatIfMitigationTitle => ("what_if.mitigations", "Actionable Mitigation Tips", "Gợi Ý Giảm Thiểu Rủi Ro"),
    WhatIfAffectedTitle => ("what_if.affected", "Affected Downstream Resources", "Tài Nguyên Hạ Lưu Bị Ảnh Hưởng"),

    // v0.3.0 Observability & Networking (:traces, :dns-probe, :auth-health)
    NavTraces => ("nav.traces", "OTLP Traces", "OTLP Traces"),
    NavDnsProbe => ("nav.dns_probe", "DNS & Net Probe", "Kiểm Tra DNS & Mạng"),
    NavAuthHealth => ("nav.auth_health", "Auth Health", "Sức Khỏe Xác Thực"),

    TracesTitle => (
        "traces.title",
        "Local OTLP Traces & Waterfall",
        "OTLP Traces Cục Bộ & Waterfall"
    ),
    TracesSubtitle => (
        "traces.subtitle",
        "Opt-in loopback-only OTLP gRPC (:4317) + HTTP/JSON (:4318) receiver — OFF by default (zero listening sockets)",
        "Trình nhận OTLP gRPC (:4317) + HTTP/JSON (:4318) chỉ loopback — TẮT mặc định (không mở cổng)"
    ),
    TracesStartReceiver => ("traces.start_receiver", "Start Receiver", "Bật Trình Nhận"),
    TracesStopReceiver => ("traces.stop_receiver", "Stop Receiver", "Dừng Trình Nhận"),
    TracesClear => ("traces.clear", "Clear Traces", "Xoá Traces"),
    TracesExportJson => ("traces.export_json", "Export JSON", "Xuất JSON"),
    TracesListening => ("traces.listening", "Listening (127.0.0.1)", "Đang Lắng Nghe (127.0.0.1)"),
    TracesStopped => ("traces.stopped", "Stopped (Zero Sockets)", "Đã Dừng (0 Cổng Mở)"),
    TracesErrorsOnly => ("traces.errors_only", "Errors Only", "Chỉ Lỗi"),
    TracesAllServices => ("traces.all_services", "All Services", "Mọi Dịch Vụ"),
    TracesEmptyTitle => (
        "traces.empty_title",
        "No OTLP traces buffered yet",
        "Chưa có OTLP trace nào trong bộ đệm"
    ),
    TracesEmptyDetail => (
        "traces.empty_detail",
        "Click Start Receiver to bind 127.0.0.1:4317 (gRPC) and 127.0.0.1:4318 (HTTP /v1/traces), then point OTEL_EXPORTER_OTLP_ENDPOINT at localhost.",
        "Nhấn Bật Trình Nhận để mở 127.0.0.1:4317 (gRPC) và 127.0.0.1:4318 (HTTP /v1/traces), sau đó trỏ OTEL_EXPORTER_OTLP_ENDPOINT về localhost."
    ),

    DnsProbeTitle => (
        "dns_probe.title",
        "DNS & Connectivity Prober",
        "Kiểm Tra DNS & Kết Nối"
    ),
    DnsProbeSubtitle => (
        "dns_probe.subtitle",
        "100% read-only CoreDNS, Service -> Endpoints -> NetworkPolicy -> Pod readiness matrix & ndots audit (+ opt-in SafetyGuard active probe)",
        "Phân tích 100% chỉ-đọc CoreDNS, ma trận Service -> Endpoints -> NetworkPolicy -> Pod & ndots (+ probe chủ động qua SafetyGuard)"
    ),
    DnsProbeTabMatrix => ("dns_probe.tab_matrix", "Readiness Matrix", "Ma Trận Sẵn Sàng"),
    DnsProbeTabNdots => ("dns_probe.tab_ndots", "ndots & Search", "ndots & Tìm Kiếm"),
    DnsProbeTabFindings => ("dns_probe.tab_findings", "Findings", "Phát Hiện"),
    DnsProbeActiveTitle => (
        "dns_probe.active_title",
        "Optional Active In-Cluster Probe (Ephemeral Debug Pod)",
        "Probe Chủ Động Trong Cụm (Debug Pod Tạm Thời)"
    ),
    DnsProbeRunActive => ("dns_probe.run_active", "Run Active Probe", "Chạy Probe Chủ Động"),
    DnsProbeEmptyTitle => (
        "dns_probe.empty_title",
        "DNS & Connectivity Analysis Ready",
        "Sẵn Sàng Phân Tích DNS & Kết Nối"
    ),
    DnsProbeEmptyDetail => (
        "dns_probe.empty_detail",
        "Select a connected cluster and click Refresh to inspect CoreDNS, Service selectors, EndpointSlices, NetworkPolicies, and ndots.",
        "Chọn một cụm đã kết nối và nhấn Làm mới để kiểm tra CoreDNS, selector Service, EndpointSlice, NetworkPolicy và ndots."
    ),

    AuthHealthTitle => (
        "auth_health.title",
        "Multi-Cluster Kubeconfig Auth Health",
        "Sức Khỏe Xác Thực Kubeconfig Đa Cụm"
    ),
    AuthHealthSubtitle => (
        "auth_health.subtitle",
        "100% offline read-only X.509 cert expiry, exec binary PATH & TLS hygiene audit — never mutates kubeconfig or runs binaries",
        "Kiểm toán 100% ngoại tuyến chỉ-đọc hạn chứng chỉ X.509, binary exec trên PATH & TLS — không bao giờ sửa kubeconfig hay chạy binary"
    ),
    AuthHealthRescan => ("auth_health.rescan", "Re-Scan Kubeconfigs", "Quét Lại Kubeconfig"),
    AuthHealthCopyRemediation => ("auth_health.copy_cmd", "Copy Command", "Sao Chép Lệnh"),
    AuthHealthEmptyTitle => (
        "auth_health.empty_title",
        "No kubeconfig contexts scanned",
        "Chưa quét được context kubeconfig nào"
    ),
    AuthHealthEmptyDetail => (
        "auth_health.empty_detail",
        "Click Re-Scan Kubeconfigs to audit ~/.kube/ and $KUBECONFIG offline without executing credential plugins.",
        "Nhấn Quét Lại Kubeconfig để kiểm toán ~/.kube/ và $KUBECONFIG ngoại tuyến mà không chạy plugin xác thực."
    ),

    // Updates & About
    UpdatesTitle => ("updates.title", "Updates & About", "Cập nhật & Giới thiệu"),
    UpdatesAboutSection => ("updates.about_section", "About Clustivo", "Giới thiệu Clustivo"),
    UpdatesCheckNow => ("updates.check_now", "Check for Updates", "Kiểm tra cập nhật"),
    UpdatesNextCheck => ("updates.next_check", "Next check", "Kiểm tra tiếp theo"),
    UpdatesNotifyAvailable => (
        "updates.notify_available",
        "Update available: v{version}",
        "Có bản cập nhật mới: v{version}"
    ),
    UpdatesOpenTab => ("updates.open_tab", "Open Updates", "Mở trang Cập nhật"),
    UpdatesCopySystemInfo => (
        "updates.copy_system_info",
        "Copy System Info",
        "Sao chép thông tin hệ thống"
    ),
}

/// Looks up a static localized string by key in O(1) via a lazily built hash index.
#[must_use]
pub fn lookup(lang: Language, key: &str) -> Option<&'static str> {
    static INDEX: std::sync::OnceLock<
        std::collections::HashMap<&'static str, (&'static str, &'static str)>,
    > = std::sync::OnceLock::new();
    let map = INDEX.get_or_init(|| {
        let mut m = std::collections::HashMap::with_capacity(ENTRIES.len());
        for &(k, en, vi) in ENTRIES {
            m.insert(k, (en, vi));
        }
        m
    });
    map.get(key).map(|&(en, vi)| match lang {
        Language::En => en,
        Language::Vi => vi,
    })
}

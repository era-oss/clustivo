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
    ActionEdit => ("action.edit", "Edit", "Sửa"),
    ActionClear => ("action.clear", "Clear", "Xóa"),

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
    SettingsPricingCpuLabel => (
        "settings.pricing_cpu_label",
        "CPU ($/vCPU-hr)",
        "CPU ($/vCPU-giờ)"
    ),
    SettingsPricingMemLabel => (
        "settings.pricing_mem_label",
        "Memory ($/GiB-hr)",
        "Bộ nhớ ($/GiB-giờ)"
    ),
    SettingsPricingMultLabel => (
        "settings.pricing_mult_label",
        "GPU ($/GPU-hr)",
        "GPU ($/GPU-giờ)"
    ),
    SettingsPricingUpdateBtn => (
        "settings.pricing_update_btn",
        "Update Prices",
        "Cập Nhật Giá"
    ),
    SettingsPricingUpdatedToast => (
        "settings.pricing_updated_toast",
        "Updated local pricing sheet assumptions.",
        "Đã cập nhật bảng giá ước tính cục bộ."
    ),
    SettingsPricingInvalidErr => (
        "settings.pricing_invalid_err",
        "Invalid price `{value}`",
        "Giá trị giá không hợp lệ `{value}`"
    ),
    SettingsPricingNonNegativeErr => (
        "settings.pricing_non_negative_err",
        "Price `{value}` must be a finite non-negative number.",
        "Giá `{value}` phải là số hữu hạn không âm."
    ),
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
    WebhooksInfo => ("webhooks.info", "Info", "Thông Tin"),
    WebhooksShowInfo => ("webhooks.show_info", "Show Info", "Hiện Thông Tin"),
    WebhooksHideInfo => ("webhooks.hide_info", "Hide Info", "Ẩn Thông Tin"),
    WebhooksScopeLabel => ("webhooks.scope_label", "Scope", "Phạm Vi"),
    WebhooksExistingInKubeSystem => (
        "webhooks.existing_in_kube_system",
        "Existing objects in kube-system",
        "Tài nguyên hiện có trong kube-system"
    ),
    WebhooksClusterScopedNote => (
        "webhooks.cluster_scoped_note",
        "Cluster-scoped resource note",
        "Ghi chú tài nguyên cấp cụm"
    ),
    WebhooksObjectSelector => (
        "webhooks.object_selector",
        "Object Selector",
        "Bộ Lọc Đối Tượng"
    ),
    WebhooksFailPolicySplit => (
        "webhooks.fail_policy_split",
        "Webhook Fail: {webhook_fail} / Policy Fail: {policy_fail} / Ignore: {ignore}",
        "Webhook Fail: {webhook_fail} / Policy Fail: {policy_fail} / Bỏ qua: {ignore}"
    ),
    WebhooksFailIgnoreSummary => (
        "webhooks.fail_ignore_summary",
        "Fail: {fail} / Ignore: {ignore}",
        "Fail: {fail} / Bỏ qua: {ignore}"
    ),
    WebhooksAuditedCount => (
        "webhooks.audited_count",
        "{count} audited",
        "{count} đã kiểm toán"
    ),
    WebhooksCritical => (
        "webhooks.critical",
        "CRITICAL",
        "NGHIÊM TRỌNG"
    ),
    WebhooksWarning => (
        "webhooks.warning",
        "WARNING",
        "CẢNH BÁO"
    ),
    WebhooksCelInProcess => (
        "webhooks.cel_in_process",
        "CEL (in-process)",
        "CEL (nội tiến trình)"
    ),
    WebhooksReadyEpCount => (
        "webhooks.ready_ep_count",
        "{count} ready ep",
        "{count} ep sẵn sàng"
    ),
    WebhooksNamespaceSelector => (
        "webhooks.namespace_selector",
        "Namespace Selector",
        "Bộ Chọn Namespace"
    ),
    WebhooksBindingSelector => (
        "webhooks.binding_selector",
        "Binding Selector",
        "Bộ Chọn Binding"
    ),
    WebhooksMatchConditions => (
        "webhooks.match_conditions",
        "Match Conditions",
        "Điều Kiện Khớp"
    ),
    WebhooksValidationActions => (
        "webhooks.validation_actions",
        "Validation Actions",
        "Hành Động Kiểm Tra"
    ),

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
    OperatorsEmptyScanHint => (
        "operators.empty_scan_hint",
        "Scanning or no ecosystem operators detected on this cluster (Cert-Manager, Istio, Cilium, Prometheus, Kyverno, etc.). Click Rescan to check again.",
        "Đang quét hoặc chưa phát hiện operator hệ sinh thái nào trên cụm này (Cert-Manager, Istio, Cilium, Prometheus, Kyverno, v.v.). Nhấn Quét lại để kiểm tra."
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
    TableFilterDslError => (
        "table.filter_dsl_error",
        "Filter DSL error: {err}",
        "Lỗi Filter DSL: {err}"
    ),
    TableHoverChildPods => (
        "table.hover_child_pods",
        "{name} — Child Pods",
        "{name} — Pod Con"
    ),
    TableBulkAndMore => (
        "table.bulk_and_more",
        "… and {count} more",
        "… và {count} mục khác"
    ),
    TableBulkTypeToConfirm => (
        "table.bulk_type_to_confirm",
        "Type `{expected}` to confirm:",
        "Nhập `{expected}` để xác nhận:"
    ),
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
    UpdateEtagCacheBadge => (
        "update.etag_cache_badge",
        "12h ETag Cache",
        "Đệm ETag 12h"
    ),
    UpdateFreshBadge => (
        "update.fresh_badge",
        "Fresh",
        "Mới"
    ),
    UpdateVerifiedArchive => (
        "update.verified_archive",
        "Verified archive",
        "Gói đã xác minh"
    ),
    UpdateVerifiedSha256 => (
        "update.verified_sha256",
        "Verified SHA-256: {hash}",
        "SHA-256 đã xác minh: {hash}"
    ),
    UpdateRestartInterruptWarning => (
        "update.restart_interrupt_warning",
        "Active Kubernetes terminals, port-forwards, or unsaved YAML edits will be interrupted. Click 'Confirm Restart Anyway' to proceed.",
        "Các terminal Kubernetes, chuyển tiếp cổng hoặc bản sửa YAML chưa lưu sẽ bị gián đoạn. Nhấn 'Xác Nhận Khởi Động Lại' để tiếp tục."
    ),
    UpdateUpgradeViaPkgMgr => (
        "update.upgrade_via_pkg_mgr",
        "Upgrade via your package manager",
        "Nâng cấp qua trình quản lý gói của bạn"
    ),
    InspectorPodTemplate => (
        "inspector.pod_template",
        "Pod Template",
        "Mẫu Pod"
    ),
    InspectorContainerCount => (
        "inspector.container_count",
        "{count} container(s)",
        "{count} container"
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
    ArgoTabAppSets => ("argo.tab_app_sets", "Application Sets", "Bộ Ứng Dụng"),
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

    // Phase 2 Shell Redesign (Single-Source Chrome, Quick Prefs, Audit, Palette & Overlay)
    ShellQuickPrefs => ("shell.quick_prefs", "Preferences", "Tùy Chọn"),
    ShellQuickPrefsTitle => ("shell.quick_prefs_title", "Quick Preferences", "Tùy Chọn Nhanh"),
    ShellQuickPrefsTheme => ("shell.quick_prefs_theme", "Theme", "Giao Diện"),
    ShellQuickPrefsLanguage => ("shell.quick_prefs_language", "Language", "Ngôn Ngữ"),
    ShellQuickPrefsFontScale => ("shell.quick_prefs_font_scale", "Font Scale", "Cỡ Chữ"),
    ShellQuickPrefsDensity => ("shell.quick_prefs_density", "Density", "Mật Độ"),
    ShellQuickPrefsDensityStandard => (
        "shell.quick_prefs_density_standard",
        "Standard",
        "Tiêu Chuẩn"
    ),
    ShellQuickPrefsDensityDense => (
        "shell.quick_prefs_density_dense",
        "Dense (k9s)",
        "Gọn (k9s)"
    ),
    ShellRoRw => ("shell.ro_rw", "RW", "RW"),
    ShellRoCluster => ("shell.ro_cluster", "Cluster RO", "Cụm Chỉ Đọc"),
    ShellRoGlobal => ("shell.ro_global", "Global RO", "Toàn Cục Chỉ Đọc"),
    ShellNoCluster => ("shell.no_cluster", "No Cluster", "Chưa Chọn Cụm"),
    ShellNewManifest => ("shell.new_manifest", "New Manifest", "Tạo Manifest Mới"),
    ShellNewManifestShort => ("shell.new_manifest_short", "+ YAML", "+ YAML"),
    ShellKeepEditing => ("shell.keep_editing", "Keep Editing", "Tiếp Tục Sửa"),
    ShellDiscardEdits => ("shell.discard_edits", "Discard Edits", "Hủy Thay Đổi"),
    ShellBlankYamlManifest => (
        "shell.blank_yaml_manifest",
        "Blank YAML Manifest",
        "Manifest YAML Trống"
    ),
    ShellApiNaSuffix => ("shell.api_na_suffix", "(API N/A)", "(API không có)"),
    ShellGlobalSearchLoading => (
        "shell.global_search_loading",
        "Searching connected clusters…",
        "Đang tìm trên các cụm đã kết nối…"
    ),
    ShellGlobalSearchHint => (
        "shell.global_search_hint",
        "Type a query (e.g. `image:nginx`, `label.app=api`, or pod name).",
        "Nhập truy vấn (vd: `image:nginx`, `label.app=api` hoặc tên pod)."
    ),
    ShellBreakGlassReasonPlaceholder => (
        "shell.break_glass_reason_placeholder",
        "Incident / ticket reference (recorded in SQLite audit_log)",
        "Mã sự cố / ticket (ghi vào SQLite audit_log)"
    ),
    ShellAllNsShort => ("shell.all_ns_short", "All NS", "Tất cả NS"),
    ShellSearchShortcut => ("shell.search_shortcut", "Search…", "Tìm…"),
    ShellImpersonationExit => (
        "shell.impersonation_exit",
        "Exit Impersonation",
        "Thoát Mạo Danh"
    ),
    ShellImpersonationSwitch => (
        "shell.impersonation_switch",
        "Switch Identity",
        "Đổi Danh Tính"
    ),
    ShellTabAllResources => ("shell.tab_all_resources", ":all Resources", ":all Tài Nguyên"),
    ShellSystemContextAria => (
        "shell.system_context_aria",
        "System context notices",
        "Thông báo ngữ cảnh hệ thống"
    ),
    AuditTab => ("audit.tab", "Audit", "Kiểm Toán"),
    AuditColTime => ("audit.col.time", "TIME", "THỜI GIAN"),
    AuditColStatus => ("audit.col.status", "STATUS", "TRẠNG THÁI"),
    AuditColAction => ("audit.col.action", "ACTION", "HÀNH ĐỘNG"),
    AuditColTarget => ("audit.col.target", "TARGET", "ĐỐI TƯỢNG"),
    AuditColSummary => ("audit.col.summary", "SUMMARY", "TÓM TẮT"),
    AuditStatusOk => ("audit.status_ok", "OK", "OK"),
    AuditStatusBlocked => ("audit.status_blocked", "BLOCKED", "BỊ CHẶN"),
    AuditEmptyDetail => (
        "audit.empty_detail",
        "Every mutation or SafetyGuard block persisted in SQLite is recorded here.",
        "Mọi chỉnh sửa hoặc chặn SafetyGuard lưu trong SQLite đều hiển thị tại đây."
    ),
    PaletteFooterHint => (
        "palette.footer_hint",
        "↑/↓ navigate & history · Enter run · Prefixes: > actions  @ clusters  # ns  ! plugins · :po -A /regex · :logs · :pf · :scale",
        "↑/↓ chọn & lịch sử · Enter chạy · Tiền tố: > thao tác  @ cụm  # ns  ! plugin · :po -A /regex · :logs · :pf · :scale"
    ),
    PaletteConfirmInputLabel => (
        "palette.confirm_input_label",
        "Confirmation resource name",
        "Tên tài nguyên xác nhận"
    ),
    PaletteConfirmTypeHint => (
        "palette.confirm_type_hint",
        "Type `{name}`",
        "Nhập `{name}`"
    ),
    InspectorOverlayLabel => (
        "inspector.overlay_label",
        "Inspector overlay",
        "Bảng chi tiết nổi"
    ),
    InspectorOverlayClose => (
        "inspector.overlay_close",
        "Close inspector overlay",
        "Đóng bảng chi tiết nổi"
    ),
    // Phase 3+ Polish: Table tools, bulk actions, columns, webhooks (#80)
    TableTools => ("table.tools", "Tools ▾", "Công Cụ ▾"),
    TableToolsA11y => (
        "table.tools_a11y",
        "Table tools and options",
        "Công cụ và tùy chọn bảng"
    ),
    TableSelectAll => ("table.select_all", "Select All", "Chọn Tất Cả"),
    TableUnselectAll => ("table.unselect_all", "Unselect All", "Bỏ Chọn Tất Cả"),
    TableSelectAllVisible => (
        "table.select_all_visible",
        "Select all visible rows",
        "Chọn tất cả dòng đang hiện"
    ),
    TableUnselectAllVisible => (
        "table.unselect_all_visible",
        "Unselect all visible rows",
        "Bỏ chọn tất cả dòng đang hiện"
    ),
    TableLiveNewest => ("table.live_newest", "Live: Newest", "Trực Tiếp: Mới Nhất"),
    TableLiveNewestOn => (
        "table.live_newest_on",
        "Live: Newest (ON)",
        "Trực Tiếp: Mới Nhất (BẬT)"
    ),
    TableStickTop => ("table.stick_top", "Stick Top ●", "Ghim Đầu ●"),
    TableJumpTop => ("table.jump_top", "↑ Top", "↑ Đầu"),
    TablePauseStream => ("table.pause_stream", "Pause stream", "Tạm dừng luồng"),
    TableResumeStream => ("table.resume_stream", "Stream", "Tiếp tục luồng"),
    TableEmptyFilteredHint => (
        "table.empty_filtered_hint",
        "Try switching namespace, disabling Error Zoom (Ctrl+Shift+Z / Alt+Z), or clearing the Property Filter DSL.",
        "Thử đổi namespace, tắt Error Zoom (Ctrl+Shift+Z / Alt+Z), hoặc xóa bộ lọc DSL."
    ),
    TableEmptyHint => (
        "table.empty_hint",
        "The active cluster returned no resources for this kind.",
        "Cụm đang chọn không trả về tài nguyên nào cho loại này."
    ),
    TableEmptyKindTitle => (
        "table.empty_kind_title",
        "No {kind} match the current scope",
        "Không có {kind} khớp phạm vi hiện tại"
    ),
    TableEmptyKindDetail => (
        "table.empty_kind_detail",
        "The active cluster returned no resources for this kind.",
        "Cụm đang chọn không trả về tài nguyên loại này."
    ),
    WebhooksSelectIssues => ("webhooks.select_issues", "Select Issues", "Chọn Vấn Đề"),
    WebhooksCopySelected => ("webhooks.copy_selected", "Copy Selected", "Sao Chép Đã Chọn"),
    WebhooksSendSelectedAi => (
        "webhooks.send_selected_ai",
        "Send Selected to AI",
        "Gửi Đã Chọn Tới AI"
    ),
    WebhooksCopyAllIssues => (
        "webhooks.copy_all_issues",
        "Copy All Issues",
        "Sao Chép Mọi Vấn Đề"
    ),
    WebhooksManagedBy => ("webhooks.managed_by", "Managed by", "Quản lý bởi"),
    WebhooksRemediation => ("webhooks.remediation", "Remediation", "Khắc phục"),
    WebhooksCollapse => ("webhooks.collapse", "Collapse", "Thu Gọn"),
    WebhooksDetails => ("webhooks.details", "Details", "Chi Tiết"),
    BulkProdConfirmMultiHint => (
        "bulk.prod_confirm_multi_hint",
        "Type every Production cluster name below (comma-separated, any order) to confirm:",
        "Nhập tên mọi cụm Production bên dưới (cách nhau bởi dấu phẩy, bất kỳ thứ tự nào) để xác nhận:"
    ),
    BulkProdConfirmLabel => (
        "bulk.prod_confirm_label",
        "Production cluster confirmation",
        "Xác nhận cụm Production"
    ),
    ColKind => ("col.kind", "Kind", "Loại"),
    ColSchedule => ("col.schedule", "Schedule", "Lịch Trình"),
    ColEndpoints => ("col.endpoints", "Endpoints", "Điểm Cuối"),
    ColReason => ("col.reason", "Reason", "Lý Do"),
    ColObject => ("col.object", "Object", "Đối Tượng"),
    ColCount => ("col.count", "Count", "Số Lần"),
    ColMessage => ("col.message", "Message", "Thông Điệp"),
    ColRuntime => ("col.runtime", "Runtime", "Runtime"),
    ColOs => ("col.os", "OS", "Hệ Điều Hành"),
    ColDisk => ("col.disk", "Disk", "Ổ Đĩa"),
    ColLastExit => ("col.last_exit", "LastExit", "Thoát Cuối"),
    ColEphemeral => ("col.ephemeral", "Ephemeral", "Tạm Thời"),
    ColCpuAlloc => ("col.cpu_alloc", "CPU Alloc", "CPU Cấp Phát"),
    ColMemAlloc => ("col.mem_alloc", "Mem Alloc", "Bộ Nhớ Cấp Phát"),
    // Phase 3+ Polish: Inspector empty/loading/dirty-banner/action labels (#81)
    InspectorNoSelectionTitle => (
        "inspector.no_selection_title",
        "No Resource Selected",
        "Chưa Chọn Tài Nguyên"
    ),
    InspectorNoSelectionHint => (
        "inspector.no_selection_hint",
        "Click any row in a table or press Enter / `d` to inspect its summary, triage card, YAML, diff, Ego Map, and actions.",
        "Nhấn vào bất kỳ dòng nào trong bảng hoặc nhấn Enter / `d` để xem tóm tắt, chẩn đoán, YAML, diff, Ego Map và thao tác."
    ),
    InspectorNotSecretTitle => (
        "inspector.not_secret_title",
        "Not a Secret Resource",
        "Không Phải Tài Nguyên Secret"
    ),
    InspectorNotSecretHint => (
        "inspector.not_secret_hint",
        "Select a Kubernetes Secret (`:sec`) to decode, copy with auto-clear, or edit keys in place.",
        "Chọn một Kubernetes Secret (`:sec`) để giải mã, sao chép tự xóa, hoặc chỉnh sửa trực tiếp."
    ),
    InspectorNoDiffTitle => (
        "inspector.no_diff_title",
        "No Active Manifest Diff",
        "Chưa Có Diff Manifest"
    ),
    InspectorNoDiffLocalHint => (
        "inspector.no_diff_local_hint",
        "Enter a local Git / Kustomize / Helm directory path above and click Diff Against Cluster.",
        "Nhập đường dẫn thư mục Git / Kustomize / Helm cục bộ ở trên và nhấn Diff Against Cluster."
    ),
    InspectorNoDiffPeerHint => (
        "inspector.no_diff_peer_hint",
        "Pick a peer resource above for Cross-Resource Drift Diff, or edit YAML and click Dry-Run Diff.",
        "Chọn tài nguyên đối chiếu ở trên để xem Drift Diff, hoặc sửa YAML và nhấn Dry-Run Diff."
    ),
    InspectorLoadingDetails => (
        "inspector.loading_details",
        "Loading resource details",
        "Đang tải chi tiết tài nguyên"
    ),
    InspectorLoadingYaml => (
        "inspector.loading_yaml",
        "Loading live YAML manifest",
        "Đang tải manifest YAML trực tiếp"
    ),
    InspectorLoadingOpenApi => (
        "inspector.loading_openapi",
        "Loading OpenAPI schema documentation",
        "Đang tải tài liệu schema OpenAPI"
    ),
    InspectorLoadingFiles => (
        "inspector.loading_files",
        "Loading container files",
        "Đang tải tệp trong container"
    ),
    InspectorLoadingBlame => (
        "inspector.loading_blame",
        "Computing managedFields ownership blame",
        "Đang tính toán quyền sở hữu managedFields"
    ),
    InspectorLoadingEgoMap => (
        "inspector.loading_ego_map",
        "Building Object Ego Map",
        "Đang dựng sơ đồ Object Ego Map"
    ),
    InspectorEventsConnectHint => (
        "inspector.events_connect_hint",
        "Connect to the cluster to view events.",
        "Kết nối tới cụm để xem sự kiện."
    ),
    InspectorEventsExpireHint => (
        "inspector.events_expire_hint",
        "Kubernetes events expire after 1 hour. Switch to `:ev` for all cluster events.",
        "Sự kiện Kubernetes hết hạn sau 1 giờ. Chuyển sang `:ev` để xem mọi sự kiện của cụm."
    ),
    InspectorFilesBrowseHint => (
        "inspector.files_browse_hint",
        "Click List to browse container filesystem paths via opt-in Pod exec.",
        "Nhấn Danh sách để duyệt thư mục container qua Pod exec."
    ),
    InspectorEgoMapHint => (
        "inspector.ego_map_hint",
        "Click 1-Hop or 2-Hop above to map owners, services, configmaps, secrets, and pods.",
        "Nhấn 1-Hop hoặc 2-Hop ở trên để lập sơ đồ chủ sở hữu, service, configmap, secret và pod."
    ),
    InspectorDocsMode => ("inspector.docs_mode", "Docs", "Tài liệu"),
    InspectorRevert => ("inspector.revert", "Revert", "Hoàn Tác"),
    InspectorParentDir => ("inspector.parent_dir", "Parent directory", "Thư mục cha"),
    InspectorListFiles => ("inspector.list_files", "List", "Danh sách"),
    InspectorFavAdd => (
        "inspector.fav_add",
        "Add to Favorites watchlist",
        "Thêm vào danh sách Yêu thích"
    ),
    InspectorFavRemove => (
        "inspector.fav_remove",
        "Remove from Favorites watchlist",
        "Xóa khỏi danh sách Yêu thích"
    ),
    InspectorPullReconcile => ("inspector.pull_reconcile", "Pull & Reconcile", "Kéo & Đồng Bộ"),
    InspectorConflictDiffTitle => (
        "inspector.conflict_diff_title",
        "Manifest & 409 Conflict Diff",
        "Manifest & Xung Đột 409 Diff"
    ),
    InspectorExecuteDrain => ("inspector.execute_drain", "Execute Drain", "Thực Hiện Drain"),
    InspectorKeepMineForceSsa => (
        "inspector.keep_mine_force_ssa",
        "Keep Mine & Force SSA Apply",
        "Giữ Bản Của Tôi & Ép Áp Dụng SSA"
    ),
    InspectorAcceptLatestLive => (
        "inspector.accept_latest_live",
        "Accept Latest Live",
        "Chấp Nhận Bản Mới Nhất"
    ),
    InspectorDismiss => ("inspector.dismiss", "Dismiss", "Đóng"),
    PaletteCommandModeTitle => (
        "palette.command_mode_title",
        "k9s Command Mode (:)",
        "Chế Độ Lệnh k9s (:)"
    ),
    PaletteEmptyHint => (
        "palette.empty_hint",
        "No matching commands. Press Enter to run raw `:command`.",
        "Không có lệnh phù hợp. Nhấn Enter để chạy `:command` trực tiếp."
    ),
    SettingsProxyKeychainPlaceholder => (
        "settings.proxy_keychain_placeholder",
        "Keychain password (optional)",
        "Mật khẩu keychain (tùy chọn)"
    ),
    SettingsProxyUrlLabel => ("settings.proxy_url_label", "Proxy URL", "URL Proxy"),
    SettingsProxyKeychainLabel => (
        "settings.proxy_keychain_label",
        "Proxy Keychain Password",
        "Mật Khẩu Keychain Proxy"
    ),

    // Inline VI branch migrations (non-Tier-1 views)
    RuntimeSecWebhookRunning => (
        "runtime_sec.webhook_running",
        "Webhook Running",
        "Webhook Đang Chạy"
    ),
    RuntimeSecWebhookStopped => (
        "runtime_sec.webhook_stopped",
        "Webhook Stopped",
        "Webhook Đã Dừng"
    ),
    RuntimeSecCopyWebhookToken => (
        "runtime_sec.copy_webhook_token",
        "Copy Webhook Token",
        "Sao Chép Token Webhook"
    ),
    RuntimeSecWebhookPortLabel => (
        "runtime_sec.webhook_port_label",
        "Webhook Port (1024-65535)",
        "Cổng Webhook (1024-65535)"
    ),
    RuntimeSecWebhookPortInvalid => (
        "runtime_sec.webhook_port_invalid",
        "Webhook port must be a valid non-privileged port in 1024..=65535.",
        "Cổng webhook phải là số nguyên không đặc quyền trong khoảng 1024..=65535."
    ),
    RuntimeSecFalcoHeaderHint => (
        "runtime_sec.falco_header_hint",
        "Configure Falco http_output.custom_headers: Authorization: Bearer <token> (click Copy Webhook Token to copy into auto-clearing clipboard).",
        "Cấu hình Falco http_output.custom_headers: Authorization: Bearer <token> (bấm Sao Chép Token Webhook để sao chép vào khay nhớ tạm tự xóa)."
    ),
    GitOpsPrForgeLocalOnly => (
        "gitops_pr.forge_local_only",
        "Local Git Only",
        "Chỉ Git Cục Bộ"
    ),
    GitOpsPrForgeCliLabel => (
        "gitops_pr.forge_cli_label",
        "Forge CLI:",
        "Nền tảng Git:"
    ),
    GitOpsPrBaseBranchLabel => (
        "gitops_pr.base_branch_label",
        "Base Branch",
        "Nhánh Gốc (Base Branch)"
    ),
    GitOpsPrCommandPreviewLabel => (
        "gitops_pr.command_preview_label",
        "Command Preview (exact commands to execute):",
        "Xem trước lệnh sẽ chạy (Command Preview):"
    ),
    GitOpsPrOpenPr => (
        "gitops_pr.open_pr",
        "Open PR",
        "Mở PR"
    ),
    PromQlSnippetNamePlaceholder => (
        "promql.snippet_name_placeholder",
        "Snippet name…",
        "Tên mẫu truy vấn…"
    ),
    PromQlSaveSnippetBtn => (
        "promql.save_snippet_btn",
        "Save Snippet (promql.toml)",
        "Lưu Mẫu (promql.toml)"
    ),
    PromQlModeLabel => (
        "promql.mode_label",
        "Mode",
        "Chế độ"
    ),
    LocalClustersVclusterProdConfirmed => (
        "local_clusters.vcluster_prod_confirmed",
        "SafetyGuard confirmed for Production host `{host}` (vcluster: `{target}`).",
        "Đã xác nhận SafetyGuard cho cụm Sản xuất `{host}` (tên vcluster: `{target}`)."
    ),
    LocalClustersVclusterProdGuardrail => (
        "local_clusters.vcluster_prod_guardrail",
        "Production Host Guardrail: `{host}` is a Production cluster. Type `{target}` in the confirmation input above to unlock vcluster Create/Start/Stop/Reset/Delete.",
        "Cảnh báo Sản xuất: cụm chủ `{host}` là Production. Nhập chính xác `{target}` vào ô xác nhận phía trên để mở khóa Tạo/Chạy/Dừng/Đặt Lại/Xóa vcluster."
    ),
    PvcNoVacDetected => (
        "pvc.no_vac_detected",
        "No VolumeAttributesClass objects detected on this cluster (VAC modification disabled). Create a VolumeAttributesClass before assigning one to a PVC.",
        "Không tìm thấy VolumeAttributesClass nào trên cụm này (chỉnh sửa VAC bị vô hiệu hóa). Tạo VolumeAttributesClass trước khi gán cho PVC."
    ),
    PvcNoVacAvailable => (
        "pvc.no_vac_available",
        "No VolumeAttributesClass available on cluster",
        "Không có VolumeAttributesClass trên cụm"
    ),
    AuthHealthSearchPlaceholder => (
        "auth_health.search_placeholder",
        "Filter context, cluster, kubeconfig file...",
        "Tìm context, cluster, file kubeconfig..."
    ),
    DnsProbeSearchPlaceholder => (
        "dns_probe.search_placeholder",
        "Filter service, namespace, FQDN...",
        "Lọc service, namespace, FQDN..."
    ),
    TemplatesPreviewOffline => (
        "templates_preview.offline_preview",
        "Offline Preview",
        "Xem Trước Ngoại Tuyến"
    ),
    TracesSearchPlaceholder => (
        "traces.search_placeholder",
        "Filter trace ID, service, operation, pod...",
        "Tìm trace ID, service, operation, pod..."
    ),

    // Tier 1: terminal.rs
    TerminalNoOpenSessions => (
        "terminal.no_open_sessions",
        "No open sessions",
        "Không có phiên nào đang mở"
    ),
    TerminalNodeTooltip => (
        "terminal.node_tooltip",
        "Node: {node}",
        "Node: {node}"
    ),
    TerminalNoNodesAvailable => (
        "terminal.no_nodes_available",
        "No nodes available in active cluster",
        "Không có Node nào khả dụng trong cụm đang chọn"
    ),
    TerminalLocalShellBtn => (
        "terminal.local_shell_btn",
        "+ Local Shell",
        "+ Shell Cục Bộ"
    ),
    TerminalNodeDebugBtn => (
        "terminal.node_debug_btn",
        "+ Node Debug",
        "+ Gỡ Lỗi Node"
    ),
    TerminalStateClosed => (
        "terminal.state_closed",
        "closed",
        "đã đóng"
    ),
    TerminalStateLive => (
        "terminal.state_live",
        "live",
        "trực tiếp"
    ),
    TerminalStateIdle => (
        "terminal.state_idle",
        "idle",
        "chờ"
    ),
    TerminalCtxChip => (
        "terminal.ctx_chip",
        "ctx: {ctx}",
        "ctx: {ctx}"
    ),
    TerminalNsChip => (
        "terminal.ns_chip",
        "ns: {ns}",
        "ns: {ns}"
    ),
    TerminalRawTtyOn => (
        "terminal.raw_tty_on",
        "Raw TTY: ON",
        "Raw TTY: BẬT"
    ),
    TerminalRawTty => (
        "terminal.raw_tty",
        "Raw TTY",
        "Raw TTY"
    ),
    TerminalContainerLabel => (
        "terminal.container_label",
        "Container:",
        "Container:"
    ),
    TerminalResizeA11y => (
        "terminal.resize_a11y",
        "Resize terminal ({size})",
        "Đổi cỡ terminal ({size})"
    ),
    TerminalResizeTooltip => (
        "terminal.resize_tooltip",
        "Cycle terminal grid size ({cols}x{rows})",
        "Chuyển kích thước lưới terminal ({cols}x{rows})"
    ),
    TerminalEmptyTitle => (
        "terminal.empty_title",
        "No Active Terminal Session",
        "Chưa Có Phiên Terminal Nào"
    ),
    TerminalEmptyDetail => (
        "terminal.empty_detail",
        "Click `+ Local Shell`, `+ Node Debug`, or select a Pod and press `s`. When Raw TTY is ON, arrows, Tab, Ctrl+C/D, and paste forward directly.",
        "Nhấn `+ Shell Cục Bộ`, `+ Gỡ Lỗi Node`, hoặc chọn một Pod rồi nhấn `s`. Khi bật Raw TTY, phím mũi tên, Tab, Ctrl+C/D và dán được chuyển thẳng."
    ),
    TerminalInputPlaceholderRaw => (
        "terminal.input_placeholder_raw",
        "Raw TTY active (type directly on grid or send line here)…",
        "Raw TTY đang bật (gõ trực tiếp trên lưới hoặc gửi dòng tại đây)…"
    ),
    TerminalInputPlaceholderLine => (
        "terminal.input_placeholder_line",
        "Type shell command and press Enter…",
        "Nhập lệnh shell và nhấn Enter…"
    ),
    TerminalCommandLabel => (
        "terminal.command_label",
        "Terminal Command",
        "Lệnh Terminal"
    ),

    // Tier 1: ai_panel.rs
    AiEnabledPill => ("ai.enabled_pill", "AI Enabled", "AI Đang Bật"),
    AiDisabledPill => ("ai.disabled_pill", "AI Disabled (Opt-In)", "AI Đang Tắt (Tự Chọn)"),
    AiEnabledSubtitle => (
        "ai.enabled_subtitle",
        "Opt-in troubleshooting with automatic secret redaction and explicit human Approve/Deny.",
        "Chẩn đoán tự chọn có tự động che Secret và yêu cầu Chấp Thuận/Từ Chối thủ công."
    ),
    AiOptInBody => (
        "ai.opt_in_body",
        "Clustivo keeps AI off by default for local-first privacy. When enabled, secrets are automatically redacted before prompts leave the app and every proposed cluster mutation requires explicit human Approve/Deny through SafetyGuard.",
        "Clustivo tắt AI mặc định để bảo vệ quyền riêng tư cục bộ. Khi bật, Secret sẽ tự động được che trước khi gửi khỏi ứng dụng và mọi thay đổi đề xuất đều phải được Chấp Thuận/Từ Chối qua SafetyGuard."
    ),
    AiEnablePanelBtn => (
        "ai.enable_panel_btn",
        "Enable AI Agent Panel",
        "Bật Bảng Trợ Lý AI"
    ),
    AiConfigureInSettingsBtn => (
        "ai.configure_in_settings_btn",
        "Configure in Settings",
        "Cấu Hình Trong Cài Đặt"
    ),
    AiTrustSummary => (
        "ai.trust_summary",
        "Local-First · Secrets Redacted · {ro_badge} · {ask_badge}",
        "Cục Bộ · Đã Che Secret · {ro_badge} · {ask_badge}"
    ),
    AiContextFileNote => (
        "ai.context_file_note",
        "Prompts >16 KiB staged via 0o600 CLUSTIVO_AI_CONTEXT_FILE and deleted on exit.",
        "Prompt >16 KiB được lưu tạm qua 0o600 CLUSTIVO_AI_CONTEXT_FILE và xóa khi thoát."
    ),
    AiDiscoverAgentsBtn => (
        "ai.discover_agents_btn",
        "Discover Agents",
        "Tìm Trợ Lý AI"
    ),
    AiAgentMissingSuffix => (
        "ai.agent_missing_suffix",
        " (missing)",
        " (chưa cài)"
    ),
    AiPromptLabel => ("ai.prompt_label", "AI Prompt", "Câu Lệnh AI"),
    AiDiffBeforeRedacted => (
        "ai.diff_before_redacted",
        "Before (redacted)",
        "Trước (đã che)"
    ),
    AiDiffAfterProposed => (
        "ai.diff_after_proposed",
        "After (proposed)",
        "Sau (đề xuất)"
    ),
    AiProdConfirmPrompt => (
        "ai.prod_confirm_prompt",
        "Production confirmation{destructive} — type resource name `{name}` to enable Approve:",
        "Xác nhận Sản xuất{destructive} — nhập tên tài nguyên `{name}` để mở khóa Chấp Thuận:"
    ),
    AiProdConfirmDestructive => (
        "ai.prod_confirm_destructive",
        " (Destructive action)",
        " (Thao tác phá hủy)"
    ),
    AiProdConfirmLabel => (
        "ai.prod_confirm_label",
        "Production resource confirmation",
        "Xác nhận tên tài nguyên Sản xuất"
    ),
    AiEmptyTitle => (
        "ai.empty_title",
        "Ask First Troubleshooting",
        "Chẩn Đoán Hỏi Trước Khi Chạy"
    ),
    AiEmptyDetail => (
        "ai.empty_detail",
        "Secrets are redacted automatically. Every proposed mutation requires explicit human Approve/Deny.",
        "Secret được tự động che. Mọi thay đổi đề xuất đều cần bạn Chấp Thuận hoặc Từ Chối."
    ),
    AiModelChip => (
        "ai.model_chip",
        "Model ({agent}): {model}",
        "Mô hình ({agent}): {model}"
    ),
    AiCustomModelPlaceholder => (
        "ai.custom_model_placeholder",
        "custom model id",
        "mã mô hình tùy chỉnh"
    ),
    AiCustomModelLabel => (
        "ai.custom_model_label",
        "Custom Model",
        "Mô Hình Tùy Chỉnh"
    ),
    AiSaveModelBtn => (
        "ai.save_model_btn",
        "Save Model",
        "Lưu Mô Hình"
    ),

    // Tier 1: port_forward.rs
    PfTargetResourceLabel => (
        "pf.target_resource_label",
        "Target resource",
        "Tài nguyên đích"
    ),
    PfRemotePortLabel => (
        "pf.remote_port_label",
        "Remote port",
        "Cổng đích"
    ),
    PfLocalPortPlaceholder => (
        "pf.local_port_placeholder",
        "0=auto",
        "0=tự động"
    ),
    PfLocalPortLabel => (
        "pf.local_port_label",
        "Local port",
        "Cổng cục bộ"
    ),
    PfActiveCount => (
        "pf.active_count",
        "{count} active",
        "{count} đang chạy"
    ),
    PfIpv6On => ("pf.ipv6_on", "[::1] ON", "[::1] BẬT"),
    PfSavedPresetsLabel => (
        "pf.saved_presets_label",
        "Saved Presets:",
        "Cấu hình đã lưu:"
    ),
    PfLaunchPresetA11y => (
        "pf.launch_preset_a11y",
        "Launch preset {label}",
        "Mở cấu hình {label}"
    ),
    PfDeletePresetA11y => (
        "pf.delete_preset_a11y",
        "Delete preset {label}",
        "Xóa cấu hình {label}"
    ),
    PfHttpStatusChip => (
        "pf.http_status_chip",
        "HTTP {code}: {count}",
        "HTTP {code}: {count}"
    ),
    PfBenchPercentiles => (
        "pf.bench_percentiles",
        "p50 {p50}ms • p95 {p95}ms • p99 {p99}ms",
        "p50 {p50}ms • p95 {p95}ms • p99 {p99}ms"
    ),
    PfBenchOkRatio => (
        "pf.bench_ok_ratio",
        "{ok}/{total} ok ({ms}ms)",
        "{ok}/{total} đạt ({ms}ms)"
    ),
    PfChartBtn => ("pf.chart_btn", "Chart", "Biểu đồ"),
    PfColLatencyBucket => ("pf.col_latency_bucket", "LATENCY BUCKET", "KHOẢNG ĐỘ TRỄ"),
    PfColCount => ("pf.col_count", "COUNT", "SỐ LƯỢNG"),
    PfColShare => ("pf.col_share", "SHARE", "TỶ LỆ"),
    PfHistogramLabel => (
        "pf.histogram_label",
        "HTTP benchmark latency histogram",
        "Biểu đồ phân bố độ trễ HTTP benchmark"
    ),
    PfEmptyTitle => (
        "pf.empty_title",
        "No Active Port-Forwards",
        "Chưa Có Chuyển Tiếp Cổng Nào"
    ),
    PfEmptyDetail => (
        "pf.empty_detail",
        "Use the Quick Create bar above or press `f` on any Pod/Service to launch an auto-reconnecting tunnel.",
        "Dùng thanh Tạo Nhanh ở trên hoặc nhấn `f` trên bất kỳ Pod/Service nào để mở tunnel tự kết nối lại."
    ),
    PfBenchmarkPathLabel => (
        "pf.benchmark_path_label",
        "Benchmark path",
        "Đường dẫn đo"
    ),
    PfBenchmarkBarLabel => (
        "pf.benchmark_bar_label",
        "Benchmark (Ctrl+Shift+B): path",
        "Đo hiệu năng (Ctrl+Shift+B): đường dẫn"
    ),
    PfStateActive => ("pf.state_active", "Active", "Đang chạy"),
    PfStateStarting => ("pf.state_starting", "Starting", "Đang khởi động"),
    PfStateRebinding => ("pf.state_rebinding", "Rebinding: {reason}", "Đang kết nối lại: {reason}"),
    PfStateError => ("pf.state_error", "Error", "Lỗi"),
    PfConnRatio => (
        "pf.conn_ratio",
        "{active} active / {total} total",
        "{active} đang mở / {total} tổng"
    ),
    PfFailedDials => (
        "pf.failed_dials",
        "{count} failed dials",
        "{count} lần kết nối lỗi"
    ),
    PfCopyAlias => (
        "pf.copy_alias",
        "Copy {url}",
        "Sao chép {url}"
    ),
    PfRestartTunnel => (
        "pf.restart_tunnel",
        "Restart tunnel",
        "Khởi động lại tunnel"
    ),
    PfSavePresetBtn => (
        "pf.save_preset_btn",
        "Save Preset",
        "Lưu Cấu Hình"
    ),
    PfStopTunnel => (
        "pf.stop_tunnel",
        "Stop tunnel",
        "Dừng tunnel"
    ),

    // Tier 1: logs.rs
    LogsSidecarTag => ("logs.sidecar_tag", "{name} [sidecar]", "{name} [sidecar]"),
    LogsInitTag => ("logs.init_tag", "{name} [init]", "{name} [init]"),
    LogsToggleOn => ("logs.toggle_on", "{label} ON", "{label} BẬT"),
    LogsTailLabel => ("logs.tail_label", "Tail", "Dòng cuối"),
    LogsSinceAll => ("logs.since_all", "Since:All", "Từ: Tất cả"),
    LogsSince5m => ("logs.since_5m", "Since:5m", "Từ: 5p"),
    LogsSince15m => ("logs.since_15m", "Since:15m", "Từ: 15p"),
    LogsSince1h => ("logs.since_1h", "Since:1h", "Từ: 1g"),
    LogsSince24h => ("logs.since_24h", "Since:24h", "Từ: 24g"),
    LogsRolloutOn => ("logs.rollout_on", "Rollout ON", "Rollout BẬT"),
    LogsRollout => ("logs.rollout", "Rollout", "Rollout"),
    LogsStopStream => ("logs.stop_stream", "Stop stream", "Dừng luồng"),
    LogsIncludeSubstr => ("logs.include_substr", "Include (substr)…", "Bao gồm (chuỗi)…"),
    LogsIncludeRegex => ("logs.include_regex", "Include (/regex/)…", "Bao gồm (/regex/)…"),
    LogsIncludeFuzzy => ("logs.include_fuzzy", "Include (fuzzy)…", "Bao gồm (gần đúng)…"),
    LogsIncludeFilterLabel => (
        "logs.include_filter_label",
        "Log Include Filter",
        "Bộ Lọc Bao Gồm Log"
    ),
    LogsExcludeFilterLabel => (
        "logs.exclude_filter_label",
        "Log Exclude Filter",
        "Bộ Lọc Loại Trừ Log"
    ),
    LogsIncludeRegexErr => (
        "logs.include_regex_err",
        "Include regex: {err}",
        "Regex bao gồm: {err}"
    ),
    LogsExcludeRegexErr => (
        "logs.exclude_regex_err",
        "Exclude regex: {err}",
        "Regex loại trừ: {err}"
    ),
    LogsInvalidRegex => (
        "logs.invalid_regex",
        "Invalid regex",
        "Regex không hợp lệ"
    ),
    LogsTailCapBanner => (
        "logs.tail_cap_banner",
        "Showing latest {shown} of {total} matched lines (tail {tail} buffered & filtered; Copy/Export include all matched lines; UI render cap {cap})",
        "Hiển thị {shown} trên {total} dòng khớp mới nhất (đã lọc {tail} dòng đệm; Sao chép/Xuất gồm toàn bộ dòng khớp; giới hạn hiển thị {cap})"
    ),
    LogsTailNarrowBanner => (
        "logs.tail_narrow_banner",
        "Showing latest {shown} of {total} matched lines — raise Tail or narrow filters to inspect earlier lines",
        "Hiển thị {shown} trên {total} dòng khớp mới nhất — tăng số dòng cuối hoặc thu hẹp bộ lọc để xem dòng cũ hơn"
    ),
    LogsPinTimeCursorA11y => (
        "logs.pin_time_cursor_a11y",
        "Pin time cursor {ts}",
        "Ghim mốc thời gian {ts}"
    ),
    LogsTerminatedTag => (
        "logs.terminated_tag",
        "{pod}/{container} [term]",
        "{pod}/{container} [đã tắt]"
    ),
    LogsEmptyTitle => (
        "logs.empty_title",
        "No Matching Log Lines",
        "Không Có Dòng Nhật Ký Phù Hợp"
    ),
    LogsEmptyDetail => (
        "logs.empty_detail",
        "Press `l` on any Pod or Deployment (or relax severity/include/exclude filters) to tail Stern multi-pod logs.",
        "Nhấn `l` trên bất kỳ Pod hoặc Deployment nào (hoặc nới bộ lọc mức độ/bao gồm/loại trừ) để theo dõi log đa pod kiểu Stern."
    ),
    LogsJsonInspectorTitle => (
        "logs.json_inspector_title",
        "JSON Log Inspector",
        "Trình Kiểm Tra JSON Log"
    ),
    LogsJsonCopyLabel => ("logs.json_copy_label", "JSON Log", "JSON Log"),
    LogsFooterSummary => (
        "logs.footer_summary",
        "Showing {shown} of {matched} matched ({buffered} buffered · Tail {tail})",
        "Hiển thị {shown}/{matched} dòng khớp ({buffered} đệm · Dòng cuối {tail})"
    ),
    LogsPrevContainer => (
        "logs.prev_container",
        "previous container",
        "container trước"
    ),
    LogsCurrentContainer => (
        "logs.current_container",
        "current container",
        "container hiện tại"
    ),
    LogsEscDockHint => (
        "logs.esc_dock_hint",
        "Esc: Dock to Bottom",
        "Esc: Thu về khay dưới"
    ),
    LogsCursorMatched => (
        "logs.cursor_matched",
        "{count} lines within ±60s",
        "{count} dòng trong khoảng ±60s"
    ),
    LogsFilter60sOn => ("logs.filter_60s_on", "Filter ±60s ON", "Lọc ±60s BẬT"),
    LogsFilter60s => ("logs.filter_60s", "Filter ±60s", "Lọc ±60s"),

    // Tier 1: security.rs
    SecuritySubtitle => (
        "security.subtitle",
        "Local Trivy CLI & Operator CRDs, Cloud IAM ↔ RBAC Insights & Policy Guardrail SARIF 2.1.0",
        "Trivy CLI & Operator CRDs cục bộ, Liên kết Cloud IAM ↔ RBAC & Báo cáo Chính sách SARIF 2.1.0"
    ),
    SecurityTabTrivyCrds => ("security.tab_trivy_crds", "Trivy & CRDs", "Trivy & CRDs"),
    SecurityScanModeLabel => ("security.scan_mode_label", "Scan Mode:", "Chế độ quét:"),
    SecurityModeSbomOnly => (
        "security.mode_sbom_only",
        "SBOM Only (CycloneDX)",
        "Chỉ SBOM (CycloneDX)"
    ),
    SecuritySkipCveHint => (
        "security.skip_cve_hint",
        "skip_cve: CycloneDX SBOM only",
        "skip_cve: chỉ tạo CycloneDX SBOM"
    ),
    SecurityGenSbomBtn => (
        "security.gen_sbom_btn",
        "Generate CycloneDX SBOM",
        "Tạo CycloneDX SBOM"
    ),
    SecurityScanCveSbomBtn => (
        "security.scan_cve_sbom_btn",
        "Scan CVE + SBOM",
        "Quét CVE + SBOM"
    ),
    SecurityScanCveCliBtn => (
        "security.scan_cve_cli_btn",
        "Scan CVEs (Trivy CLI)",
        "Quét CVE (Trivy CLI)"
    ),
    SecurityImagePlaceholder => (
        "security.image_placeholder",
        "Container image (e.g. nginx:1.27) or leave blank to scan active YAML",
        "Ảnh container (vd: nginx:1.27) hoặc để trống để quét YAML đang mở"
    ),
    SecurityImageLabel => (
        "security.image_label",
        "Trivy CLI Image Target",
        "Ảnh Mục Tiêu Trivy CLI"
    ),
    SecuritySbomOnlyBtn => (
        "security.sbom_only_btn",
        "SBOM-Only Scan",
        "Chỉ SBOM (Không CVE)"
    ),
    SecurityLoadingReports => (
        "security.loading_reports",
        "Loading security reports…",
        "Đang tải báo cáo bảo mật…"
    ),
    SecurityEmptyTitle => (
        "security.empty_title",
        "No Security Reports Loaded",
        "Chưa Có Báo Cáo Bảo Mật"
    ),
    SecurityEmptyDetail => (
        "security.empty_detail",
        "Run a local Trivy CLI scan above or click Refresh CRDs to load Trivy Operator reports.",
        "Chạy quét Trivy CLI cục bộ ở trên hoặc nhấn Làm mới để tải báo cáo từ Trivy Operator."
    ),
    SecurityKpiReports => ("security.kpi_reports", "REPORTS", "BÁO CÁO"),
    SecurityKpiCritical => ("security.kpi_critical", "CRITICAL", "NGHIÊM TRỌNG"),
    SecurityKpiHigh => ("security.kpi_high", "HIGH", "CAO"),
    SecurityKpiMedLow => ("security.kpi_med_low", "MED / LOW", "TB / THẤP"),
    SecurityKindCliImage => ("security.kind_cli_image", "Trivy CLI Image", "Ảnh Trivy CLI"),
    SecurityKindCliManifest => ("security.kind_cli_manifest", "Trivy CLI Manifest", "Manifest Trivy CLI"),
    SecurityBadgeCrit => ("security.badge_crit", "CRIT {count}", "NT {count}"),
    SecurityBadgeHigh => ("security.badge_high", "HIGH {count}", "CAO {count}"),
    SecurityBadgeMed => ("security.badge_med", "MED {count}", "TB {count}"),
    SecurityBadgeLow => ("security.badge_low", "LOW {count}", "THẤP {count}"),
    SecurityImageLine => ("security.image_line", "Image: {image}", "Ảnh: {image}"),
    SecurityAnalyzeIamBtn => (
        "security.analyze_iam_btn",
        "Analyze Cloud IAM",
        "Phân Tích Cloud IAM"
    ),
    SecurityLoadingIam => (
        "security.loading_iam",
        "Loading Cloud IAM analysis…",
        "Đang tải phân tích Cloud IAM…"
    ),
    SecurityIamEmptyTitle => (
        "security.iam_empty_title",
        "No Cloud IAM Analysis Loaded",
        "Chưa Có Phân Tích Cloud IAM"
    ),
    SecurityIamEmptyDetail => (
        "security.iam_empty_detail",
        "Inspect EKS IRSA / Pod Identity / aws-auth, GKE WIF, and AKS Workload Identity bindings.",
        "Kiểm tra các liên kết EKS IRSA / Pod Identity / aws-auth, GKE WIF và AKS Workload Identity."
    ),
    SecurityIamScoped => ("security.iam_scoped", "scoped", "giới hạn"),
    SecurityIamLine => ("security.iam_line", "IAM: {id}", "IAM: {id}"),
    SecurityRolesLine => ("security.roles_line", "Roles: {roles}", "Vai trò: {roles}"),
    SecurityRunDefaultPack => (
        "security.run_default_pack",
        "Run Default Guardrail Pack",
        "Chạy Gói Chính Sách Mặc Định"
    ),
    SecurityGenerateSarif => (
        "security.generate_sarif",
        "Generate SARIF 2.1.0",
        "Tạo SARIF 2.1.0"
    ),
    SecuritySaveSarif => (
        "security.save_sarif",
        "Save .sarif.json",
        "Lưu .sarif.json"
    ),
    SecurityPackLine => ("security.pack_line", "Pack: {pack}", "Gói: {pack}"),
    SecurityCheckedCount => ("security.checked_count", "{count} checked", "{count} đã kiểm tra"),
    SecurityViolationsCount => ("security.violations_count", "{count} violations", "{count} vi phạm"),
    SecuritySarifPreviewTitle => (
        "security.sarif_preview_title",
        "SARIF 2.1.0 Export Preview",
        "Xem Trước Xuất SARIF 2.1.0"
    ),

    // Tier 1: helm.rs
    HelmSubtitle => (
        "helm.subtitle",
        "Zero-CLI Helm v3 inspector, Repo browser, Argo Sync dialog & multi-cluster GitOps matrix",
        "Trình kiểm tra Helm v3 không cần CLI, trình duyệt kho, hộp thoại đồng bộ Argo & ma trận GitOps đa cụm"
    ),
    HelmConnectHint => (
        "helm.connect_hint",
        "Connect to a cluster to inspect Helm v3 releases and GitOps applications.",
        "Kết nối tới một cụm để kiểm tra các bản phát hành Helm v3 và ứng dụng GitOps."
    ),
    HelmKpiReleases => ("helm.kpi_releases", "RELEASES", "BẢN PHÁT HÀNH"),
    HelmKpiDeployed => ("helm.kpi_deployed", "DEPLOYED", "ĐÃ TRIỂN KHAI"),
    HelmKpiFailed => ("helm.kpi_failed", "FAILED", "THẤT BẠI"),
    HelmKpiPendingOther => ("helm.kpi_pending_other", "PENDING / OTHER", "ĐANG CHỜ / KHÁC"),
    HelmEmptyTitle => (
        "helm.empty_title",
        "No Helm Releases Found",
        "Không Tìm Thấy Bản Phát Hành Helm"
    ),
    HelmEmptyDetail => (
        "helm.empty_detail",
        "Click Refresh or switch to Repo Browser to browse charts.",
        "Nhấn Làm mới hoặc chuyển sang Kho Biểu Đồ Helm để duyệt chart."
    ),
    HelmReleaseA11y => (
        "helm.release_a11y",
        "Helm release {ns}/{name}",
        "Bản phát hành Helm {ns}/{name}"
    ),
    HelmRevChip => ("helm.rev_chip", "rev {rev}", "rev {rev}"),
    HelmAppChip => ("helm.app_chip", "app {ver}", "app {ver}"),
    HelmChartLine => ("helm.chart_line", "chart: {name}-{ver}", "chart: {name}-{ver}"),
    HelmGitOpsStatusTitle => (
        "helm.gitops_status_title",
        "GitOps Sync Status",
        "Trạng Thái Đồng Bộ GitOps"
    ),
    HelmGitOpsNoneBody => (
        "helm.gitops_none_body",
        "No Argo CD (argoproj.io) or Flux CD (toolkit.fluxcd.io) CRDs detected on this cluster. Clustivo remains 100% agentless and activates GitOps controls automatically when those controllers exist.",
        "Không phát hiện CRD Argo CD (argoproj.io) hoặc Flux CD (toolkit.fluxcd.io) trên cụm này. Clustivo vẫn 100% không cần agent và sẽ tự bật điều khiển GitOps khi phát hiện các controller này."
    ),
    HelmArgoNotInstalled => (
        "helm.argo_not_installed",
        "Argo CD: Not installed",
        "Argo CD: Chưa cài đặt"
    ),
    HelmFluxNotInstalled => (
        "helm.flux_not_installed",
        "Flux CD: Not installed",
        "Flux CD: Chưa cài đặt"
    ),
    HelmArgoSelectHint => (
        "helm.argo_select_hint",
        "Select an Argo CD Application and click Sync to configure sync options.",
        "Chọn một Argo CD Application và nhấn Đồng Bộ để cấu hình tùy chọn."
    ),
    HelmTargetLine => ("helm.target_line", "Target: {target}", "Đích: {target}"),
    HelmRepoNamePlaceholder => ("helm.repo_name_placeholder", "repo name", "tên kho"),
    HelmRepoNameLabel => ("helm.repo_name_label", "Repo Name", "Tên Kho"),
    HelmRepoUrlLabel => ("helm.repo_url_label", "Repo URL", "URL Kho"),
    HelmInstallReleasePlaceholder => (
        "helm.install_release_placeholder",
        "Release name for Install/Upgrade (defaults to chart name)",
        "Tên release khi Cài đặt/Nâng cấp (mặc định theo tên chart)"
    ),
    HelmInstallReleaseLabel => ("helm.install_release_label", "Release Name", "Tên Release"),
    HelmValuesYamlPlaceholder => (
        "helm.values_yaml_placeholder",
        "values.yaml overrides (e.g. replicaCount: 2)",
        "Ghi đè values.yaml (vd: replicaCount: 2)"
    ),
    HelmValuesYamlLabel => ("helm.values_yaml_label", "Values YAML", "Values YAML"),
    HelmSearchChartsPlaceholder => (
        "helm.search_charts_placeholder",
        "Search charts (e.g. nginx, postgres)",
        "Tìm chart (vd: nginx, postgres)"
    ),
    HelmSearchChartsLabel => ("helm.search_charts_label", "Search Charts", "Tìm Chart"),
    HelmSearchBtn => ("helm.search_btn", "Search", "Tìm kiếm"),
    HelmSearchEmptyTitle => (
        "helm.search_empty_title",
        "Search Helm Charts",
        "Tìm Kiếm Chart Helm"
    ),
    HelmSearchEmptyDetail => (
        "helm.search_empty_detail",
        "Run a chart search above to inspect READMEs, values.schema.json forms, and dry-run templates.",
        "Tìm kiếm chart ở trên để xem README, biểu mẫu values.schema.json và bản render dry-run."
    ),
    HelmReadmeHeader => ("helm.readme_header", "README: {chart}", "README: {chart}"),
    HelmSchemaFormTitle => (
        "helm.schema_form_title",
        "Dynamic values.schema.json Form",
        "Biểu Mẫu values.schema.json Động"
    ),
    HelmValChip => ("helm.val_chip", "val={val}", "giá trị={val}"),
    HelmApplyDefaultBtn => ("helm.apply_default_btn", "Apply Default", "Áp Dụng Mặc Định"),
    HelmInstallWithSchemaBtn => (
        "helm.install_with_schema_btn",
        "Install with Schema Values",
        "Cài Đặt Theo Schema"
    ),
    HelmUpgradeWithSchemaBtn => (
        "helm.upgrade_with_schema_btn",
        "Upgrade with Schema Values",
        "Nâng Cấp Theo Schema"
    ),
    HelmBuildMatrixBtn => ("helm.build_matrix_btn", "Build Matrix", "Tạo Ma Trận"),
    HelmFleetMatrixTitle => (
        "helm.fleet_matrix_title",
        "Multi-Cluster GitOps Fleet Matrix",
        "Ma Trận GitOps Đa Cụm"
    ),
    HelmFleetMatrixEmptyTitle => (
        "helm.fleet_matrix_empty_title",
        "Fleet Matrix Not Loaded",
        "Chưa Tải Ma Trận Đội Cụm"
    ),
    HelmFleetMatrixEmptyDetail => (
        "helm.fleet_matrix_empty_detail",
        "Click Build Matrix to compare Argo CD and Flux sync status across all connected clusters.",
        "Nhấn Tạo Ma Trận để so sánh trạng thái đồng bộ Argo CD và Flux trên tất cả các cụm đã kết nối."
    ),
    HelmSelectReleaseTitle => (
        "helm.select_release_title",
        "Select a Helm Release",
        "Chọn Một Bản Phát Hành Helm"
    ),
    HelmSelectReleaseDetail => (
        "helm.select_release_detail",
        "Choose a release on the left to inspect revision diffs, computed values, manifests, and release notes.",
        "Chọn một release bên trái để xem khác biệt phiên bản, giá trị tính toán, manifest và ghi chú phát hành."
    ),
    HelmSafetyGuardLabel => ("helm.safety_guard_label", "SafetyGuard", "SafetyGuard"),
    HelmUpgradeChartRefLabel => (
        "helm.upgrade_chart_ref_label",
        "Upgrade Chart Ref:",
        "Chart Tham Chiếu Nâng Cấp:"
    ),
    HelmUpgradeChartRefPlaceholder => (
        "helm.upgrade_chart_ref_placeholder",
        "{chart_ref} (repo/chart or oci://…)",
        "{chart_ref} (repo/chart hoặc oci://…)"
    ),
    HelmUpgradeChartRefA11y => (
        "helm.upgrade_chart_ref_a11y",
        "Upgrade Chart Reference",
        "Chart Tham Chiếu Nâng Cấp"
    ),
    HelmRevCompareChip => (
        "helm.rev_compare_chip",
        "Rev {from} vs Rev {to}",
        "Rev {from} so với Rev {to}"
    ),
    HelmNotesTab => ("helm.notes_tab", "Notes", "Ghi chú"),
    HelmHooksTabCount => ("helm.hooks_tab_count", "Hooks ({count})", "Hooks ({count})"),
    HelmManifestDiffBtn => ("helm.manifest_diff_btn", "Manifest Diff", "Diff Manifest"),
    HelmValuesDiffBtn => ("helm.values_diff_btn", "Values Diff", "Diff Giá Trị"),
    HelmNoHooksTitle => ("helm.no_hooks_title", "No Helm Hooks", "Không Có Helm Hook"),
    HelmNoHooksDetail => (
        "helm.no_hooks_detail",
        "No lifecycle hooks (pre-install, post-upgrade, test, etc.) were recorded for this revision.",
        "Không có hook vòng đời nào (pre-install, post-upgrade, test, v.v.) được ghi nhận cho phiên bản này."
    ),
    HelmHookTest => ("helm.hook_test", "test hook", "hook kiểm thử"),
    HelmHookDelete => ("helm.hook_delete", "delete hook", "hook xóa"),
    HelmHookLifecycle => ("helm.hook_lifecycle", "lifecycle", "vòng đời"),
    HelmHookWeight => ("helm.hook_weight", "weight {weight}", "trọng số {weight}"),
    HelmHookMeta => (
        "helm.hook_meta",
        "Events: {events}  •  Path: {path}",
        "Sự kiện: {events}  •  Đường dẫn: {path}"
    ),
    HelmHooksNotLoadedTitle => (
        "helm.hooks_not_loaded_title",
        "Hooks Not Loaded",
        "Chưa Tải Hooks"
    ),
    HelmHooksNotLoadedDetail => (
        "helm.hooks_not_loaded_detail",
        "Select a release on the left to inspect its Helm lifecycle hooks.",
        "Chọn một release bên trái để kiểm tra các Helm lifecycle hook."
    ),
    HelmDiffManifestAdded => ("helm.diff_manifest_added", "+{count} manifest", "+{count} manifest"),
    HelmDiffManifestRemoved => ("helm.diff_manifest_removed", "-{count} manifest", "-{count} manifest"),
    HelmDiffValuesAdded => ("helm.diff_values_added", "+{count} values", "+{count} giá trị"),
    HelmDiffValuesRemoved => ("helm.diff_values_removed", "-{count} values", "-{count} giá trị"),
    HelmDiffEmptyTitle => (
        "helm.diff_empty_title",
        "No Revision Diff Loaded",
        "Chưa Có Diff Phiên Bản"
    ),
    HelmDiffEmptyDetail => (
        "helm.diff_empty_detail",
        "Select a release with 2+ revisions or click Diff to compare rendered manifests and values.",
        "Chọn release có từ 2 phiên bản trở lên hoặc nhấn So sánh để đối chiếu manifest và giá trị."
    ),
    HelmNoUserValues => (
        "helm.no_user_values",
        "# No user-supplied values recorded for this revision.\n",
        "# Không có giá trị do người dùng cung cấp trong phiên bản này.\n"
    ),
    HelmNoDefaultValues => (
        "helm.no_default_values",
        "# No chart default values recorded for this revision.\n",
        "# Không có giá trị mặc định của chart trong phiên bản này.\n"
    ),
    HelmNoComputedValues => (
        "helm.no_computed_values",
        "# No computed values recorded for this revision.\n",
        "# Không có giá trị tính toán nào được ghi nhận trong phiên bản này.\n"
    ),
    HelmValuesModeUser => ("helm.values_mode_user", "User", "Người dùng"),
    HelmValuesModeDefault => ("helm.values_mode_default", "Default", "Mặc định"),
    HelmValuesModeComputed => ("helm.values_mode_computed", "Computed", "Đã tính toán"),
    HelmValuesNotLoadedTitle => (
        "helm.values_not_loaded_title",
        "Values Not Loaded",
        "Chưa Tải Giá Trị"
    ),
    HelmValuesNotLoadedDetail => (
        "helm.values_not_loaded_detail",
        "Click a release to decode its values.",
        "Nhấn vào một release để giải mã giá trị."
    ),
    HelmManifestNotLoadedTitle => (
        "helm.manifest_not_loaded_title",
        "Manifest Not Loaded",
        "Chưa Tải Manifest"
    ),
    HelmManifestNotLoadedDetail => (
        "helm.manifest_not_loaded_detail",
        "Click a release to inspect its rendered YAML manifests.",
        "Nhấn vào một release để xem các manifest YAML đã render."
    ),
    HelmNoNotesRecorded => (
        "helm.no_notes_recorded",
        "No release NOTES.txt recorded for this revision.",
        "Không có NOTES.txt nào được ghi nhận cho phiên bản này."
    ),
    HelmNotesHeader => (
        "helm.notes_header",
        "NOTES.txt (Post-Install Instructions)",
        "NOTES.txt (Hướng Dẫn Sau Cài Đặt)"
    ),
    HelmNotesRedacted => (
        "helm.notes_redacted",
        "{count} redacted",
        "{count} đã che"
    ),
    HelmCopyNotesBtn => ("helm.copy_notes_btn", "Copy NOTES.txt", "Sao chép NOTES.txt"),
    HelmNotesNotLoadedTitle => (
        "helm.notes_not_loaded_title",
        "Notes Not Loaded",
        "Chưa Tải Ghi Chú"
    ),
    HelmNotesNotLoadedDetail => (
        "helm.notes_not_loaded_detail",
        "Click a release to view NOTES.txt.",
        "Nhấn vào một release để xem NOTES.txt."
    ),

    // Tier 1: pulse.rs (overview.*)
    OverviewEmptySelectCluster => (
        "overview.empty_select_cluster",
        "Select or connect a cluster from the Hotbar to inspect Cluster Overview, resource allocation, and events.",
        "Chọn hoặc kết nối một cụm từ thanh Hotbar để xem Tổng Quan Cụm, phân bổ tài nguyên và sự kiện."
    ),
    OverviewControlPlanePending => (
        "overview.control_plane_pending",
        "control plane pending",
        "đang chờ control plane"
    ),
    OverviewKpiUnhealthyPods => (
        "overview.kpi_unhealthy_pods",
        "UNHEALTHY PODS",
        "POD LỖI"
    ),
    OverviewKpiPendingWarn => (
        "overview.kpi_pending_warn",
        "PENDING / WARN",
        "CHỜ / CẢNH BÁO"
    ),
    OverviewKpiRestarts => (
        "overview.kpi_restarts",
        "RESTARTS",
        "KHỞI ĐỘNG LẠI"
    ),
    OverviewKpiWarnEvents6m => (
        "overview.kpi_warn_events_6m",
        "WARN EVENTS (6M)",
        "CẢNH BÁO (6P)"
    ),
    OverviewKpiNodesReady => (
        "overview.kpi_nodes_ready",
        "NODES READY",
        "NODE SẴN SÀNG"
    ),
    OverviewCompHealthy => (
        "overview.comp_healthy",
        "{name}: Healthy",
        "{name}: Ổn định"
    ),
    OverviewCompDegraded => (
        "overview.comp_degraded",
        "{name}: Degraded",
        "{name}: Suy giảm"
    ),
    OverviewCompUnhealthy => (
        "overview.comp_unhealthy",
        "{name}: Unhealthy",
        "{name}: Lỗi"
    ),
    OverviewCompNotVisible => (
        "overview.comp_not_visible",
        "{name}: N/A (RBAC)",
        "{name}: Không khả dụng (RBAC)"
    ),
    OverviewNodesReadyPill => (
        "overview.nodes_ready_pill",
        "Nodes: {ready}/{total} Ready",
        "Nodes: {ready}/{total} Sẵn sàng"
    ),
    OverviewNodesUnschedulable => (
        "overview.nodes_unschedulable",
        "{count} Unschedulable",
        "{count} Không lập lịch"
    ),
    OverviewNodesPressure => (
        "overview.nodes_pressure",
        "{count} Pressure",
        "{count} Quá tải"
    ),
    OverviewHaVersionSkew => (
        "overview.ha_version_skew",
        "HA version skew",
        "Lệch phiên bản HA"
    ),
    OverviewFailingProbes => (
        "overview.failing_probes",
        "Failing probes: {probes}",
        "Probe lỗi: {probes}"
    ),
    OverviewActivePromAlerts => (
        "overview.active_prom_alerts",
        "Active Prometheus Alerts ({count})",
        "Cảnh Báo Prometheus Đang Bật ({count})"
    ),
    OverviewOpenPromQlBtn => (
        "overview.open_promql_btn",
        "Open PromQL",
        "Mở PromQL"
    ),
    OverviewRunbookBtn => (
        "overview.runbook_btn",
        "Runbook ↗",
        "Sổ tay ↗"
    ),
    OverviewChartCpuMemLabel => (
        "overview.chart_cpu_mem_label",
        "Cluster CPU and Memory utilization (% of allocatable)",
        "Mức sử dụng CPU và Bộ nhớ của cụm (% cấp phát được)"
    ),
    OverviewSeriesCpuPct => ("overview.series_cpu_pct", "CPU %", "CPU %"),
    OverviewSeriesMemPct => ("overview.series_mem_pct", "Memory %", "Bộ nhớ %"),
    OverviewChartCpuAbsLabel => (
        "overview.chart_cpu_abs_label",
        "Cluster CPU usage (absolute)",
        "Mức sử dụng CPU của cụm (tuyệt đối)"
    ),
    OverviewSeriesCpuAbs => ("overview.series_cpu_abs", "CPU (m)", "CPU (m)"),
    OverviewChartMemAbsLabel => (
        "overview.chart_mem_abs_label",
        "Cluster Memory usage (absolute)",
        "Mức sử dụng Bộ nhớ của cụm (tuyệt đối)"
    ),
    OverviewSeriesMemAbs => ("overview.series_mem_abs", "Memory (MiB)", "Bộ nhớ (MiB)"),
    OverviewTrendTitle => (
        "overview.trend_title",
        "CPU & Memory Utilization Trend",
        "Xu Hướng Sử Dụng CPU & Bộ Nhớ"
    ),
    OverviewPctOfAlloc => ("overview.pct_of_alloc", "% of alloc", "% cấp phát"),
    OverviewAbsoluteUnits => ("overview.absolute_units", "absolute units", "đơn vị tuyệt đối"),
    OverviewColSeries => ("overview.col_series", "SERIES", "CHUỖI"),
    OverviewColPoints => ("overview.col_points", "POINTS", "ĐIỂM"),
    OverviewColMinMax => ("overview.col_min_max", "MIN / MAX", "THẤP / CAO"),
    OverviewColLatest => ("overview.col_latest", "LATEST", "MỚI NHẤT"),
    OverviewPtsCount => ("overview.pts_count", "{count} pts", "{count} điểm"),
    OverviewReqLimFallback => (
        "overview.req_lim_fallback",
        "Requests/Limits fallback",
        "Dự phòng Requests/Limits"
    ),
    OverviewMetricsFallbackBody => (
        "overview.metrics_fallback_body",
        "Live time-series metrics (metrics.k8s.io / Prometheus) are not active on this cluster yet. Allocation cards above reflect live Requests, Limits, and Node Allocatable capacity.",
        "Số liệu chuỗi thời gian trực tiếp (metrics.k8s.io / Prometheus) chưa hoạt động trên cụm này. Các thẻ phân bổ ở trên phản ánh Requests, Limits và Node Allocatable thực tế."
    ),
    OverviewPodHealthLabel => (
        "overview.pod_health_label",
        "Pod health breakdown",
        "Phân bố sức khỏe Pod"
    ),
    OverviewSanitizerScoreA11y => (
        "overview.sanitizer_score_a11y",
        "Cluster Sanitizer Score",
        "Điểm Kiểm Toán Cụm"
    ),
    OverviewSanitizerGrade => (
        "overview.sanitizer_grade",
        "Grade {grade}",
        "Hạng {grade}"
    ),
    OverviewSanitizerFindings => (
        "overview.sanitizer_findings",
        "{count} findings reported",
        "{count} phát hiện"
    ),
    OverviewSanitizerNotRun => (
        "overview.sanitizer_not_run",
        "Sanitizer not yet run",
        "Chưa chạy kiểm toán"
    ),
    OverviewSanitizerScanBtn => ("overview.sanitizer_scan_btn", "Scan", "Quét"),
    OverviewWorkloadHealthTitle => (
        "overview.workload_health_title",
        "Workload Health & Sanitizer",
        "Sức Khỏe Khối Lượng & Kiểm Toán"
    ),
    OverviewDegradedTriageTitle => (
        "overview.degraded_triage_title",
        "Degraded Workloads Triage",
        "Phân Loại Khối Lượng Lỗi"
    ),
    OverviewAllPodsHealthy => (
        "overview.all_pods_healthy",
        "All observed pods are healthy.",
        "Tất cả pod quan sát được đều ổn định."
    ),
    OverviewIncidentsEmpty => (
        "overview.incidents_empty",
        "No correlated incidents detected. Click Refresh to correlate alerts, warning events, and topology.",
        "Chưa phát hiện sự cố liên kết nào. Nhấn Làm mới để liên kết cảnh báo, sự kiện và sơ đồ."
    ),
    OverviewSeverityCritical => ("overview.severity_critical", "CRITICAL", "NGHIÊM TRỌNG"),
    OverviewSeverityWarning => ("overview.severity_warning", "WARNING", "CẢNH BÁO"),
    OverviewIncResourcesCount => (
        "overview.inc_resources_count",
        "{count} resources",
        "{count} tài nguyên"
    ),
    OverviewProbeOk => ("overview.probe_ok", "{endpoint} OK", "{endpoint} OK"),
    OverviewProbeFail => ("overview.probe_fail", "{endpoint} FAIL", "{endpoint} LỖI"),
    OverviewProbeNotVisible => (
        "overview.probe_not_visible",
        "{endpoint} N/A (RBAC)",
        "{endpoint} không khả dụng (RBAC)"
    ),
    OverviewGaugeUse => ("overview.gauge_use", "USE", "DÙNG"),
    OverviewGaugeReq => ("overview.gauge_req", "REQ", "YC"),
    OverviewGaugeTotal => ("overview.gauge_total", "TOTAL", "TỔNG"),
    OverviewCpuGaugeA11y => (
        "overview.cpu_gauge_a11y",
        "CPU allocation dual-ring gauge",
        "Biểu đồ vòng đôi phân bổ CPU"
    ),
    OverviewMemGaugeA11y => (
        "overview.mem_gauge_a11y",
        "Memory allocation dual-ring gauge",
        "Biểu đồ vòng đôi phân bổ Bộ nhớ"
    ),
    OverviewPodsGaugeA11y => (
        "overview.pods_gauge_a11y",
        "Pod phase breakdown donut gauge",
        "Biểu đồ donut phân bố trạng thái Pod"
    ),
    OverviewBadgeLive => ("overview.badge_live", "Live", "Trực tiếp"),
    OverviewBadgeReqAlloc => ("overview.badge_req_alloc", "Req/Alloc", "YC/CP"),
    OverviewPodCapPending => (
        "overview.pod_cap_pending",
        "Node pod capacity pending",
        "Đang chờ dung lượng pod của node"
    ),
    OverviewPodsTotalChip => ("overview.pods_total_chip", "{count} total", "{count} tổng"),
    OverviewPodsTotalLine => ("overview.pods_total_line", "{count} total pods", "{count} pod tổng cộng"),
    OverviewPhaseSucceeded => ("overview.phase_succeeded", "Succeeded", "Hoàn thành"),
    OverviewGpuOne => ("overview.gpu_one", "1 GPU", "1 GPU"),
    OverviewGpuCount => ("overview.gpu_count", "{count} GPUs", "{count} GPU"),
    OverviewCpuPool => ("overview.cpu_pool", "CPU Pool", "Cụm CPU"),
    OverviewDraSlices => ("overview.dra_slices", "{count} DRA Slices", "{count} lát cắt DRA"),
    OverviewEventsPauseHelp => (
        "overview.events_pause_help",
        "Event stream paused — click to resume live updates and catch up",
        "Luồng sự kiện đã tạm dừng — nhấn để tiếp tục nhận cập nhật trực tiếp"
    ),
    OverviewEventsLiveHelp => (
        "overview.events_live_help",
        "Streaming live Kubernetes Events — click to pause updates",
        "Đang phát trực tiếp Sự kiện Kubernetes — nhấn để tạm dừng"
    ),
    OverviewTimelineBtn => ("overview.timeline_btn", "Timeline", "Dòng thời gian"),
    OverviewEventsBurstMeta => (
        "overview.events_burst_meta",
        "Last 6m: {warn} warn · {normal} normal",
        "6 phút qua: {warn} cảnh báo · {normal} thường"
    ),
    OverviewBurstDetected => (
        "overview.burst_detected",
        "Burst detected",
        "Phát hiện bùng phát"
    ),
    OverviewBurstTopReason => (
        "overview.burst_top_reason",
        "top: {reason} ({count})",
        "nhiều nhất: {reason} ({count})"
    ),
    OverviewEventsEmptyWarn => (
        "overview.events_empty_warn",
        "No warning or error events observed in the current scope. Switch to All Events to view normal cluster activity.",
        "Không có sự kiện cảnh báo hoặc lỗi nào trong phạm vi hiện tại. Chuyển sang Tất Cả Sự Kiện để xem hoạt động bình thường."
    ),
    OverviewEventsEmptyAll => (
        "overview.events_empty_all",
        "Cluster events will stream here as watches receive updates.",
        "Sự kiện của cụm sẽ xuất hiện tại đây khi luồng theo dõi nhận cập nhật."
    ),
    OverviewBurstHistA11y => (
        "overview.burst_hist_a11y",
        "Event burst histogram (recent 6m window)",
        "Biểu đồ bùng phát sự kiện (6 phút gần nhất)"
    ),
    OverviewEvReasonWarning => ("overview.ev_reason_warning", "Warning", "Cảnh báo"),
    OverviewEvReasonNormal => ("overview.ev_reason_normal", "Normal", "Bình thường"),
    OverviewSrcPromProxy => ("overview.src_prom_proxy", "Prometheus Proxy", "Proxy Prometheus"),
    OverviewSrcReqLimits => ("overview.src_req_limits", "Requests/Limits", "Requests/Limits"),
    OverviewSrcKubeletStats => ("overview.src_kubelet_stats", "Kubelet Stats", "Số liệu Kubelet"),

    // P0 Navigation & Inspector tab
    NavCompare => ("nav.compare", "Compare", "So sánh"),
    NavRca => ("nav.rca", "RCA Playbooks", "Chẩn đoán RCA"),
    NavKueue => ("nav.kueue", "Kueue & JobSet", "Kueue & JobSet"),
    InspectorTabLayers => ("inspector.tab_layers", "Layers", "Lớp Ảnh"),

    // P0-1: Ephemeral Session RBAC Impersonation (impersonation.*)
    ImpersonationBannerPrefix => (
        "impersonation.banner_prefix",
        "Viewing as {identity}",
        "Đang xem với tư cách {identity}"
    ),
    ImpersonationReadOnlyEnforced => (
        "impersonation.read_only_enforced",
        "Read-Only enforced",
        "Bắt buộc Chỉ Đọc"
    ),
    ImpersonationMutationsAllowed => (
        "impersonation.mutations_allowed",
        "Mutations allowed",
        "Cho phép ghi"
    ),
    ImpersonationSwitchIdentity => (
        "impersonation.switch_identity",
        "Switch Identity",
        "Đổi Danh Tính"
    ),
    ImpersonationExit => ("impersonation.exit", "Exit", "Thoát"),
    ImpersonationModalTitle => (
        "impersonation.modal_title",
        "Impersonate Identity (RBAC)",
        "Mạo Danh Danh Tính (RBAC)"
    ),
    ImpersonationModalSubtitle => (
        "impersonation.modal_subtitle",
        "Session-only — never saved to kubeconfig or disk. Resets on disconnect.",
        "Chỉ trong phiên — không ghi vào kubeconfig hay ổ đĩa. Tự đặt lại khi ngắt kết nối."
    ),
    ImpersonationUserLabel => (
        "impersonation.user_label",
        "User / ServiceAccount",
        "Người dùng / ServiceAccount"
    ),
    ImpersonationUserPlaceholder => (
        "impersonation.user_placeholder",
        "alice@corp.com or system:serviceaccount:ns:name",
        "alice@corp.com hoặc system:serviceaccount:ns:name"
    ),
    ImpersonationGroupsLabel => (
        "impersonation.groups_label",
        "Groups (comma-separated)",
        "Nhóm (phân cách bằng dấu phẩy)"
    ),
    ImpersonationGroupsPlaceholder => (
        "impersonation.groups_placeholder",
        "system:authenticated, developers",
        "system:authenticated, developers"
    ),
    ImpersonationUidLabel => (
        "impersonation.uid_label",
        "UID (optional)",
        "UID (tùy chọn)"
    ),
    ImpersonationExtraLabel => (
        "impersonation.extra_label",
        "Extra headers (key=v1,v2)",
        "Header bổ sung (khóa=v1,v2)"
    ),
    ImpersonationAllowMutationsLabel => (
        "impersonation.allow_mutations_label",
        "Allow mutations while impersonating",
        "Cho phép thao tác ghi khi mạo danh"
    ),
    ImpersonationAllowMutationsWarning => (
        "impersonation.allow_mutations_warning",
        "Disabled by default so impersonation stays strictly Read-Only even on non-Prod clusters.",
        "Mặc định tắt để mạo danh luôn ở chế độ Chỉ Đọc ngay cả trên cụm không phải Prod."
    ),
    ImpersonationViewAsSa => ("impersonation.view_as_sa", "View As", "Xem Với Tư Cách"),
    ImpersonationQuickStart => (
        "impersonation.quick_start",
        "Start Impersonation",
        "Bắt Đầu Mạo Danh"
    ),
    ImpersonationPermissionDenied => (
        "impersonation.permission_denied",
        "Your base identity lacks RBAC `impersonate` permission for this target.",
        "Danh tính gốc của bạn không có quyền RBAC `impersonate` cho đối tượng này."
    ),
    ImpersonationBaseIdentity => (
        "impersonation.base_identity",
        "Base: {identity}",
        "Gốc: {identity}"
    ),
    ImpersonationAuditColumn => (
        "impersonation.audit_column",
        "Impersonated As",
        "Mạo Danh Thành"
    ),
    ImpersonationErrEmptyUser => (
        "impersonation.err_empty_user",
        "User or ServiceAccount is required.",
        "Bắt buộc nhập User hoặc ServiceAccount."
    ),
    ImpersonationErrInvalidExtra => (
        "impersonation.err_invalid_extra",
        "Extra headers must use key=value format.",
        "Extra header phải có định dạng key=value."
    ),
    ImpersonationErrControlChars => (
        "impersonation.err_control_chars",
        "Identity fields cannot contain control characters.",
        "Thông tin định danh không được chứa ký tự điều khiển."
    ),

    // P0-2: Air-Gapped Mode (air_gapped.*)
    AirGappedBannerTitle => (
        "air_gapped.banner_title",
        "Air-Gapped Mode",
        "Chế Độ Cách Ly Mạng"
    ),
    AirGappedBannerDetail => (
        "air_gapped.banner_detail",
        "Outbound non-cluster network calls (remote OCI pulls, updates, cloud discovery, Helm repos, external AI) are disabled.",
        "Mọi kết nối ra ngoài cụm (kéo ảnh OCI từ xa, cập nhật, khám phá đám mây, kho Helm, AI ngoài) đều bị vô hiệu hóa."
    ),
    AirGappedSettingsToggle => (
        "air_gapped.settings_toggle",
        "Air-Gapped Mode (Block External Egress)",
        "Chế Độ Cách Ly Mạng (Chặn Kết Nối Ngoài)"
    ),
    AirGappedSettingsHelp => (
        "air_gapped.settings_help",
        "Disables remote OCI registry pulls, update checks, cloud discovery, Helm repo fetches, and cloud AI APIs. Local OCI tar archives, Ollama loopback, and cluster API access remain available.",
        "Vô hiệu hóa kéo ảnh OCI từ xa, kiểm tra cập nhật, khám phá đám mây, tải kho Helm và AI đám mây. Kho lưu trữ OCI tar cục bộ, Ollama loopback và truy cập API cụm vẫn hoạt động."
    ),
    AirGappedBlockedNotice => (
        "air_gapped.blocked_notice",
        "Blocked by Air-Gapped mode — use a local archive or disable it in Settings.",
        "Bị chặn bởi chế độ Cách Ly Mạng — hãy dùng tệp lưu trữ cục bộ hoặc tắt trong Cài Đặt."
    ),
    AirGappedLocalAllowedBadge => (
        "air_gapped.local_allowed_badge",
        "Offline Allowed",
        "Cho Phép Ngoại Tuyến"
    ),
    AirGappedReenabledDetail => (
        "air_gapped.reenabled_detail",
        "Outbound non-cluster network access re-enabled.",
        "Đã bật lại kết nối mạng ngoài cụm."
    ),

    // P0-2: Dive-Style OCI Image Layer Inspector (layers.*)
    LayersTabTitle => ("layers.tab_title", "Layers", "Lớp Ảnh"),
    LayersTitle => (
        "layers.title",
        "OCI Image Layer Inspector",
        "Trình Kiểm Tra Lớp Ảnh OCI"
    ),
    LayersSubtitle => (
        "layers.subtitle",
        "Dive-style read-only filesystem, whiteout & bloat analysis — zero pods/exec required.",
        "Phân tích hệ thống tệp, whiteout & dung lượng dư kiểu Dive — chỉ đọc, không cần pods/exec."
    ),
    LayersInspectBtn => (
        "layers.inspect_btn",
        "Pull & Inspect Layers",
        "Kéo & Phân Tích Lớp"
    ),
    LayersLocalArchiveBtn => (
        "layers.local_archive_btn",
        "Open Local Archive (.tar)",
        "Mở Tệp Lưu Trữ (.tar)"
    ),
    LayersLocalPathPlaceholder => (
        "layers.local_path_placeholder",
        "/path/to/image-save.tar",
        "/duong/dan/toi/image-save.tar"
    ),
    LayersContainerSelector => (
        "layers.container_selector",
        "Container Image",
        "Ảnh Container"
    ),
    LayersEfficiencyScore => ("layers.efficiency_score", "Efficiency", "Hiệu Quả"),
    LayersTotalSize => ("layers.total_size", "Total Size", "Tổng Dung Lượng"),
    LayersCompressedSize => ("layers.compressed_size", "Compressed", "Đã Nén"),
    LayersFinalFsSize => ("layers.final_fs_size", "Final Image FS", "Dung Lượng Cuối"),
    LayersWastedBytes => ("layers.wasted_bytes", "Wasted", "Lãng Phí"),
    LayersOverwrittenBytes => ("layers.overwritten_bytes", "Overwritten", "Bị Ghi Đè"),
    LayersWhiteoutBytes => ("layers.whiteout_bytes", "Whiteouts", "Bị Xóa (Whiteout)"),
    LayersDuplicateBytes => ("layers.duplicate_bytes", "Duplicates", "Trùng Lặp"),
    LayersRootUserWarning => (
        "layers.root_user_warning",
        "Image runs as root (UID 0)",
        "Ảnh chạy với quyền root (UID 0)"
    ),
    LayersNonRootBadge => (
        "layers.non_root_badge",
        "User: {user}",
        "Người dùng: {user}"
    ),
    LayersDistrolessNoExecNote => (
        "layers.distroless_no_exec_note",
        "Inspects distroless/scratch images directly from OCI layers without pods/exec.",
        "Kiểm tra ảnh distroless/scratch trực tiếp từ lớp OCI mà không cần pods/exec."
    ),
    LayersListTitle => ("layers.list_title", "Layers ({count})", "Các Lớp ({count})"),
    LayersEmptyLayer => ("layers.empty_layer", "Metadata / Empty", "Siêu dữ liệu / Rỗng"),
    LayersFilesTree => ("layers.files_tree", "File Tree", "Cây Tệp"),
    LayersLayerDiff => ("layers.layer_diff", "Layer Diff", "Thay Đổi Lớp"),
    LayersDuplicates => ("layers.duplicates", "Duplicate Files", "Tệp Trùng Lặp"),
    LayersAirgapBlocked => (
        "layers.airgap_blocked",
        "Remote registry pulls are blocked in Air-Gapped mode. Inspect a local Docker/OCI .tar archive instead.",
        "Kéo ảnh từ registry bị chặn ở chế độ Cách Ly Mạng. Hãy kiểm tra tệp Docker/OCI .tar cục bộ."
    ),
    LayersZstdSkippedNotice => (
        "layers.zstd_skipped_notice",
        "Zstd layer decompression failed or exceeded safety limit; manifest metadata preserved.",
        "Giải nén lớp zstd thất bại hoặc vượt giới hạn an toàn; giữ nguyên siêu dữ liệu manifest."
    ),
    LayersChangeAdded => ("layers.change_added", "Added", "Đã thêm"),
    LayersChangeModified => ("layers.change_modified", "Modified", "Đã sửa"),
    LayersChangeRemoved => ("layers.change_removed", "Removed", "Đã xóa"),
    LayersEmptyTitle => (
        "layers.empty_title",
        "No Image Layers Loaded",
        "Chưa Tải Lớp Ảnh"
    ),
    LayersEmptyDetail => (
        "layers.empty_detail",
        "Select a container image to pull read-only or open a local OCI/Docker .tar archive.",
        "Chọn ảnh container để kéo ở chế độ chỉ đọc hoặc mở tệp lưu trữ OCI/Docker .tar cục bộ."
    ),
    LayersNoDuplicates => (
        "layers.no_duplicates",
        "No duplicate files detected across layers.",
        "Không phát hiện tệp trùng lặp giữa các lớp."
    ),
    LayersDuplicatePathsCount => (
        "layers.duplicate_paths_count",
        "{count} copies",
        "{count} bản sao"
    ),
    LayersMetadataEnvRedacted => (
        "layers.metadata_env_redacted",
        "Env vars (redacted)",
        "Biến môi trường (đã che)"
    ),
    LayersPorts => ("layers.ports", "Exposed Ports", "Cổng Mở"),
    LayersPlatform => (
        "layers.platform",
        "Platform: {os}/{arch}",
        "Nền tảng: {os}/{arch}"
    ),
    LayersInspectAction => ("layers.inspect_action", "Inspect Layers", "Kiểm Tra Lớp"),
    LayersInspecting => (
        "layers.inspecting",
        "Inspecting OCI layers…",
        "Đang phân tích lớp OCI…"
    ),

    // P0-3: Multi-Cluster Environment Compare Matrix (compare.*)
    CompareTitle => (
        "compare.title",
        "Environment Compare Matrix",
        "Ma Trận So Sánh Môi Trường"
    ),
    CompareSubtitle => (
        "compare.subtitle",
        "Compare Dev, Staging, and Production snapshots side by side for image skew, replica drift, and missing keys.",
        "So sánh song song ảnh chụp Dev, Staging và Production để phát hiện lệch ảnh, lệch replica và thiếu khóa."
    ),
    CompareAddEnv => ("compare.add_env", "Add Environment", "Thêm Môi Trường"),
    CompareRemoveEnv => ("compare.remove_env", "Remove", "Gỡ Bỏ"),
    CompareRunBtn => ("compare.run_btn", "Compare Environments", "So Sánh Môi Trường"),
    CompareOnlyDrifted => ("compare.only_drifted", "Only Drifted", "Chỉ Hiện Chênh Lệch"),
    CompareFilterPlaceholder => (
        "compare.filter_placeholder",
        "Filter by resource name…",
        "Lọc theo tên tài nguyên…"
    ),
    CompareOpenDiff => ("compare.open_diff", "Open YAML Diff", "Mở So Sánh YAML"),
    CompareExportMd => ("compare.export_md", "Export Markdown", "Xuất Markdown"),
    CompareExportCsv => ("compare.export_csv", "Export CSV", "Xuất CSV"),
    CompareSecretKeysOnlyNotice => (
        "compare.secret_keys_only_notice",
        "Secrets show key names only — values are never read, hashed, or exposed.",
        "Secrets chỉ hiển thị tên khóa — giá trị không bao giờ được đọc, băm hoặc lộ ra."
    ),
    CompareKpiTotal => ("compare.kpi_total", "Total Resources", "Tổng Tài Nguyên"),
    CompareKpiSynced => ("compare.kpi_synced", "Synced", "Đồng Bộ"),
    CompareKpiDrifted => ("compare.kpi_drifted", "Drifted", "Lệch"),
    CompareKpiImageSkew => ("compare.kpi_image_skew", "Image Skew", "Lệch Phiên Bản Ảnh"),
    CompareKpiMissing => ("compare.kpi_missing", "Missing", "Thiếu"),
    CompareKpiSecretKeySkew => (
        "compare.kpi_secret_key_skew",
        "Secret Key Skew",
        "Lệch Khóa Secret"
    ),
    CompareColResource => ("compare.col_resource", "Resource", "Tài Nguyên"),
    CompareColStatus => ("compare.col_status", "Drift Status", "Trạng Thái Lệch"),
    CompareColSummary => ("compare.col_summary", "Summary", "Tóm Tắt"),
    CompareStatusSynced => ("compare.status_synced", "Synced", "Đồng Bộ"),
    CompareStatusImageSkew => ("compare.status_image_skew", "Image Skew", "Lệch Ảnh"),
    CompareStatusReplicaSkew => (
        "compare.status_replica_skew",
        "Replica Skew",
        "Lệch Replica"
    ),
    CompareStatusLimitsDrift => (
        "compare.status_limits_drift",
        "Limits Drift",
        "Lệch Giới Hạn"
    ),
    CompareStatusConfigSkew => (
        "compare.status_config_skew",
        "Config Key Skew",
        "Lệch Khóa Config"
    ),
    CompareStatusSecretKeySkew => (
        "compare.status_secret_key_skew",
        "Secret Key Skew",
        "Lệch Khóa Secret"
    ),
    CompareStatusMissing => ("compare.status_missing", "Missing", "Thiếu"),
    CompareStatusExtra => ("compare.status_extra", "Extra", "Dư"),
    CompareStatusSpecDrift => ("compare.status_spec_drift", "Spec Drift", "Lệch Spec"),
    CompareMissingKeys => (
        "compare.missing_keys",
        "Missing keys: {keys}",
        "Khóa bị thiếu: {keys}"
    ),
    CompareSecretKeyCount => (
        "compare.secret_key_count",
        "{count} keys",
        "{count} khóa"
    ),
    CompareNeedTwoTargets => (
        "compare.need_two_targets",
        "Select at least 2 connected clusters to build a comparison matrix.",
        "Chọn ít nhất 2 cụm đã kết nối để tạo ma trận so sánh."
    ),
    CompareEmptyTitle => (
        "compare.empty_title",
        "No Drift Found",
        "Không Phát Hiện Chênh Lệch"
    ),
    CompareEmptyDetail => (
        "compare.empty_detail",
        "All compared resources match across the selected environments.",
        "Tất cả tài nguyên được so sánh đều khớp giữa các môi trường đã chọn."
    ),
    CompareAllNamespaces => ("compare.all_namespaces", "Any Namespace", "Mọi Namespace"),
    CompareBaselineBadge => ("compare.baseline_badge", "Baseline", "Mốc Chuẩn"),
    CompareExportedToast => (
        "compare.exported_toast",
        "Environment Compare",
        "So sánh môi trường"
    ),

    // P0-4: Deterministic Offline RCA Playbooks (rca.*)
    RcaTitle => ("rca.title", "RCA Playbooks", "Chẩn Đoán RCA"),
    RcaSubtitle => (
        "rca.subtitle",
        "100% offline deterministic incident playbooks with cited evidence, ranked hypotheses, and redacted postmortem dossiers.",
        "Kịch bản chẩn đoán sự cố xác định 100% ngoại tuyến với bằng chứng trích dẫn, giả thuyết xếp hạng và hồ sơ hậu kiểm đã che bí mật."
    ),
    RcaRunPlaybook => ("rca.run_playbook", "Run RCA", "Chạy RCA"),
    RcaRunning => ("rca.running", "Running playbook…", "Đang chạy kịch bản…"),
    RcaOfflineBadge => (
        "rca.offline_badge",
        "100% Offline Deterministic",
        "100% Ngoại Tuyến Xác Định"
    ),
    RcaPlaybookAuto => ("rca.playbook_auto", "Auto-Detect", "Tự Phát Hiện"),
    RcaPlaybookCrashLoop => (
        "rca.playbook_crashloop",
        "CrashLoop & OOM",
        "CrashLoop & OOM"
    ),
    RcaPlaybookPending => (
        "rca.playbook_pending",
        "Pending & Scheduling",
        "Pending & Lập Lịch"
    ),
    RcaPlaybookImagePull => (
        "rca.playbook_image_pull",
        "Image Pull Failure",
        "Lỗi Kéo Ảnh"
    ),
    RcaPlaybookReachability => (
        "rca.playbook_reachability",
        "Service & DNS",
        "Service & DNS"
    ),
    RcaPlaybookNode => ("rca.playbook_node", "Node NotReady", "Node Chưa Sẵn Sàng"),
    RcaPlaybookWebhook => (
        "rca.playbook_webhook",
        "Admission Webhook",
        "Webhook Tiếp Nhận"
    ),
    RcaPlaybookGeneric => (
        "rca.playbook_generic",
        "Workload Triage",
        "Phân Loại Workload"
    ),
    RcaEvidenceSteps => (
        "rca.evidence_steps",
        "Evidence Checklist",
        "Danh Sách Bằng Chứng"
    ),
    RcaHypotheses => (
        "rca.hypotheses",
        "Ranked Hypotheses",
        "Giả Thuyết Xếp Hạng"
    ),
    RcaConfidence => (
        "rca.confidence",
        "{pct}% confidence",
        "Độ tin cậy {pct}%"
    ),
    RcaCitedSteps => (
        "rca.cited_steps",
        "Evidence: {steps}",
        "Bằng chứng: {steps}"
    ),
    RcaNextActions => (
        "rca.next_actions",
        "Recommended Actions",
        "Hành Động Đề Xuất"
    ),
    RcaExportMd => ("rca.export_md", "Export Markdown", "Xuất Markdown"),
    RcaExportJson => ("rca.export_json", "Export JSON", "Xuất JSON"),
    RcaExportedToast => (
        "rca.exported_toast",
        "Exported RCA dossier to {path}",
        "Đã xuất hồ sơ RCA tới {path}"
    ),
    RcaHandoffAi => (
        "rca.handoff_ai",
        "Synthesize with AI / ACP",
        "Tổng Hợp Bằng AI / ACP"
    ),
    RcaLogExcerptRedacted => (
        "rca.log_excerpt_redacted",
        "Redacted Log Excerpt ({count} lines)",
        "Trích Đoạn Nhật Ký Đã Che Bí Mật ({count} dòng)"
    ),
    RcaLogsRbacDenied => (
        "rca.logs_rbac_denied",
        "Pod logs skipped (RBAC denied).",
        "Bỏ qua nhật ký pod (không đủ quyền RBAC)."
    ),
    RcaEmptyTitle => ("rca.empty_title", "Ready to Diagnose", "Sẵn Sàng Chẩn Đoán"),
    RcaEmptyDetail => (
        "rca.empty_detail",
        "Select a playbook or click Run RCA on any degraded workload or correlated incident.",
        "Chọn kịch bản hoặc nhấn Chạy RCA trên bất kỳ workload lỗi hay sự cố liên kết nào."
    ),
    RcaStepPass => ("rca.step_pass", "Pass", "Đạt"),
    RcaStepInfo => ("rca.step_info", "Info", "Thông tin"),
    RcaStepWarning => ("rca.step_warning", "Warning", "Cảnh báo"),
    RcaStepCritical => ("rca.step_critical", "Critical", "Nghiêm trọng"),
    RcaStepSkippedRbac => ("rca.step_skipped_rbac", "Skipped (RBAC)", "Bỏ qua (RBAC)"),
    RcaStepUnavailable => ("rca.step_unavailable", "Unavailable", "Không khả dụng"),
    RcaTargetLabel => ("rca.target_label", "Target", "Đối Tượng"),
    RcaRunFromIncident => ("rca.run_from_incident", "Run RCA", "Chạy RCA"),

    // P0-5: K8s 1.35-1.36 Kueue & JobSet Queues (kueue.*)
    KueueTitle => ("kueue.title", "Kueue & JobSet Queues", "Hàng Đợi Kueue & JobSet"),
    KueueSubtitle => (
        "kueue.subtitle",
        "AI/ML GPU quota reservations, workload admission status, preemption explanations, and JobSet orchestration.",
        "Đặt trước hạn ngạch GPU AI/ML, trạng thái tiếp nhận workload, giải thích chiếm quyền và điều phối JobSet."
    ),
    KueueClusterQueues => ("kueue.cluster_queues", "ClusterQueues", "ClusterQueues"),
    KueueLocalQueues => ("kueue.local_queues", "LocalQueues", "LocalQueues"),
    KueueWorkloads => ("kueue.workloads", "Workloads", "Workloads"),
    KueueJobSets => ("kueue.jobsets", "JobSets", "JobSets"),
    KueueWhyPending => (
        "kueue.why_pending",
        "Why Pending / Status",
        "Lý Do Chờ / Trạng Thái"
    ),
    KueueKpiAdmitted => ("kueue.kpi_admitted", "Admitted", "Đã Tiếp Nhận"),
    KueueKpiPending => ("kueue.kpi_pending", "Pending", "Đang Chờ"),
    KueueKpiEvicted => (
        "kueue.kpi_evicted",
        "Evicted / Preempted",
        "Bị Trục Xuất / Chiếm Quyền"
    ),
    KueueKpiJobSets => ("kueue.kpi_jobsets", "JobSets", "JobSets"),
    KueueColCohort => ("kueue.col_cohort", "Cohort", "Cohort"),
    KueueColNominal => (
        "kueue.col_nominal",
        "Nominal Quota",
        "Hạn Ngạch Danh Nghĩa"
    ),
    KueueColBorrowing => (
        "kueue.col_borrowing",
        "Borrowing Limit",
        "Giới Hạn Mượn"
    ),
    KueueColUsed => ("kueue.col_used", "Used", "Đã Dùng"),
    KueueColPriority => ("kueue.col_priority", "Priority", "Ưu Tiên"),
    KueueColGpus => ("kueue.col_gpus", "GPUs", "GPU"),
    KueueColQueue => ("kueue.col_queue", "Queue", "Hàng Đợi"),
    KueueColReplicatedJobs => (
        "kueue.col_replicated_jobs",
        "Replicated Jobs",
        "Job Nhân Bản"
    ),
    KueueStatePending => ("kueue.state_pending", "Pending", "Đang chờ"),
    KueueStateQuotaReserved => (
        "kueue.state_quota_reserved",
        "Quota Reserved",
        "Đã giữ hạn ngạch"
    ),
    KueueStateAdmitted => ("kueue.state_admitted", "Admitted", "Đã tiếp nhận"),
    KueueStateEvicted => ("kueue.state_evicted", "Evicted", "Bị trục xuất"),
    KueueStatePreempted => ("kueue.state_preempted", "Preempted", "Bị chiếm quyền"),
    KueueStateFinished => ("kueue.state_finished", "Finished", "Hoàn tất"),
    KueueStateSuspended => ("kueue.state_suspended", "Suspended", "Tạm ngưng"),
    KueueNotInstalledTitle => (
        "kueue.not_installed_title",
        "Kueue or JobSet Not Detected",
        "Không Phát Hiện Kueue Hoặc JobSet"
    ),
    KueueNotInstalledDetail => (
        "kueue.not_installed_detail",
        "Install kueue.x-k8s.io or jobset.x-k8s.io CRDs to monitor AI/ML GPU queues and distributed training jobs.",
        "Cài đặt CRD kueue.x-k8s.io hoặc jobset.x-k8s.io để theo dõi hàng đợi GPU AI/ML và tác vụ huấn luyện phân tán."
    ),
    KueueInactive => ("kueue.inactive", "Inactive", "Ngừng hoạt động"),

    // P0-5: K8s 1.35-1.36 PodCertificateRequest (pcr.*)
    PcrTabTitle => ("pcr.tab_title", "Pod Certs (PCR)", "Chứng Chỉ Pod (PCR)"),
    PcrTitle => ("pcr.title", "PodCertificateRequests", "PodCertificateRequests"),
    PcrSubtitle => (
        "pcr.subtitle",
        "Short-lived K8s 1.35+ workload certificates and SPIFFE identity issuance.",
        "Chứng chỉ workload ngắn hạn K8s 1.35+ và cấp phát danh tính SPIFFE."
    ),
    PcrSpiffeId => ("pcr.spiffe_id", "SPIFFE ID", "SPIFFE ID"),
    PcrSigner => ("pcr.signer", "Signer", "Bên Ký"),
    PcrPodBinding => ("pcr.pod_binding", "Pod / Node / SA", "Pod / Node / SA"),
    PcrExpiry => ("pcr.expiry", "Expires In", "Hết Hạn Sau"),
    PcrDaysRemaining => ("pcr.days_remaining", "{days}d left", "Còn {days} ngày"),
    PcrStatePending => ("pcr.state_pending", "Pending", "Đang chờ"),
    PcrStateIssued => ("pcr.state_issued", "Issued", "Đã cấp"),
    PcrStateDenied => ("pcr.state_denied", "Denied", "Bị từ chối"),
    PcrStateFailed => ("pcr.state_failed", "Failed", "Thất bại"),
    PcrStateExpired => ("pcr.state_expired", "Expired", "Đã hết hạn"),
    PcrEmptyTitle => (
        "pcr.empty_title",
        "No PodCertificateRequests Found",
        "Không Có PodCertificateRequest"
    ),
    PcrEmptyDetail => (
        "pcr.empty_detail",
        "This cluster has no active certificates.k8s.io PodCertificateRequest objects (or RBAC denies listing them).",
        "Cụm này không có đối tượng certificates.k8s.io PodCertificateRequest nào (hoặc RBAC chặn liệt kê)."
    ),
    PcrRefreshBtn => ("pcr.refresh_btn", "Inspect PCRs", "Kiểm Tra PCR"),

    // P0-5: K8s 1.35-1.36 DRA Device Health / Taints / MIG Partitions (dra.*)
    DraDeviceHealth => ("dra.device_health", "Device Health", "Sức Khỏe Thiết Bị"),
    DraHealthHealthy => ("dra.health_healthy", "Healthy", "Ổn định"),
    DraHealthUnhealthy => (
        "dra.health_unhealthy",
        "Unhealthy",
        "Lỗi phần cứng"
    ),
    DraHealthUnknown => ("dra.health_unknown", "Unknown", "Chưa rõ"),
    DraDeviceTaints => ("dra.device_taints", "Device Taints", "Taints Thiết Bị"),
    DraTaintedDevices => (
        "dra.tainted_devices",
        "Tainted Devices",
        "Thiết Bị Có Taint"
    ),
    DraUnhealthyDevices => (
        "dra.unhealthy_devices",
        "Unhealthy Devices",
        "Thiết Bị Lỗi"
    ),
    DraMigPartitions => ("dra.mig_partitions", "MIG Partitions", "Phân Vùng MIG"),
    DraMigAllocatedOfTotal => (
        "dra.mig_allocated_of_total",
        "{allocated}/{total} allocated",
        "Đã cấp {allocated}/{total}"
    ),
    DraSharedCounterSets => (
        "dra.shared_counter_sets",
        "{count} counter sets",
        "{count} bộ đếm chung"
    ),

    // Settings inline VI migration
    SettingsHelperGeneral => (
        "settings.helper.general",
        "Appearance, language, font scale, background daemon, and local diagnostics.",
        "Giao diện, ngôn ngữ, tỷ lệ chữ, daemon nền và công cụ chẩn đoán cục bộ."
    ),
    SettingsHelperSafety => (
        "settings.helper.safety",
        "Global and per-cluster read-only locks, Production confirmation gates, and audit history.",
        "Khóa chỉ đọc toàn cục/theo cụm, cổng xác nhận Production và nhật ký kiểm toán."
    ),
    SettingsHelperNetwork => (
        "settings.helper.network",
        "HTTP/SOCKS5 proxy profiles, SSH bastion tunnels, and NO_PROXY routing rules.",
        "Hồ sơ proxy HTTP/SOCKS5, đường hầm SSH bastion và ngoại lệ NO_PROXY."
    ),
    SettingsHelperCloud => (
        "settings.helper.cloud",
        "Discover and import AWS EKS, Azure AKS, and GCP GKE clusters via local CLIs.",
        "Khám phá và nhập cụm AWS EKS, Azure AKS và GCP GKE bằng CLI cục bộ."
    ),
    SettingsHelperKeymaps => (
        "settings.helper.keymaps",
        "Custom keybindings, external links, CLI binaries, and k9s-style aliases.",
        "Phím tắt tùy chỉnh, liên kết ngoài, binary CLI và bí danh kiểu k9s."
    ),
    SettingsHelperEcosystem => (
        "settings.helper.ecosystem",
        "Opt-in AI agent settings, sandboxed WASM plugins, presets, pricing, and MCP server.",
        "Trợ lý AI chọn tham gia (opt-in), plugin WASM sandbox, preset và máy chủ MCP."
    ),
    SettingsHelperUpdates => (
        "settings.helper.updates",
        "Release channel, automatic update checks, and detected installation origin.",
        "Kênh phát hành, kiểm tra cập nhật tự động và nguồn cài đặt hiện tại."
    ),
    SettingsCopyBearerToken => (
        "settings.copy_bearer_token",
        "Copy Bearer Token",
        "Sao Chép Bearer Token"
    ),
    SettingsAliasesTitle => (
        "settings.aliases_title",
        "K9s Command Aliases (aliases.toml)",
        "Bí Danh Lệnh k9s (aliases.toml)"
    ),
    SettingsAliasesSaveBtn => (
        "settings.aliases_save_btn",
        "Save aliases.toml",
        "Lưu aliases.toml"
    ),
    SettingsAliasesScopeGlobal => (
        "settings.aliases_scope_global",
        "Global ([global])",
        "Toàn Cục ([global])"
    ),
    SettingsAliasLabel => ("settings.alias_label", "Alias", "Bí danh"),
    SettingsAliasTargetLabel => (
        "settings.alias_target_label",
        "Target Kind / Command",
        "Lệnh đích"
    ),
    SettingsAliasAddBtn => ("settings.alias_add_btn", "+ Add Alias", "+ Thêm Bí Danh"),
    SettingsAliasesEmpty => (
        "settings.aliases_empty",
        "No custom aliases loaded from aliases.toml yet (e.g. :pp → pods, :gw → gateways).",
        "Chưa có bí danh tùy chỉnh trong aliases.toml (ví dụ: :pp → pods, :gw → gateways)."
    ),
    SettingsMcpCopyClientJson => (
        "settings.mcp_copy_client_json",
        "Copy MCP Client JSON",
        "Sao Chép MCP Client JSON"
    ),

    // Shared Tier 3 security / governance helpers
    SecuritySevMedium => ("security.sev_medium", "Medium", "Trung bình"),
    SecuritySevLow => ("security.sev_low", "Low", "Thấp"),
    SecuritySevMediumUpper => ("security.sev_medium_upper", "MEDIUM", "TRUNG BÌNH"),
    SecuritySevLowUpper => ("security.sev_low_upper", "LOW", "THẤP"),
    SecurityKpiCriticalHigh => (
        "security.kpi_critical_high",
        "CRITICAL / HIGH",
        "NGHIÊM TRỌNG / CAO"
    ),
    SecurityFilterAllCount => (
        "security.filter_all_count",
        "All ({count})",
        "Tất cả ({count})"
    ),
    SecurityRemediationDetail => (
        "security.remediation_detail",
        "Remediation: {detail}",
        "Khắc phục: {detail}"
    ),
    SecurityNoRestart => ("security.no_restart", "No Restart", "Không cần khởi động lại"),
    SecurityCopyPatchYaml => (
        "security.copy_patch_yaml",
        "Copy Patch YAML",
        "Sao chép Patch YAML"
    ),
    SecurityAutofixPatchLabel => (
        "security.autofix_patch_label",
        "Auto-Fix Patch YAML",
        "Patch YAML tự động khắc phục"
    ),
    SecurityClusterScoped => ("security.cluster_scoped", "Cluster-scoped", "Phạm vi cụm"),
    SecurityNoMatchingFindings => (
        "security.no_matching_findings",
        "No Matching Findings",
        "Không Có Phát Hiện Khớp"
    ),
    SecurityPlusMore => ("security.plus_more", "+{count} more", "+{count} mục nữa"),
    SecurityShowFewer => ("security.show_fewer", "Show fewer", "Thu gọn"),
    SecurityResetFilters => ("security.reset_filters", "Reset Filters", "Đặt Lại Bộ Lọc"),
    SecuritySkip => ("security.skip", "Skip", "Bỏ qua"),

    // Auth Health view (`:auth-health`)
    AuthHealthCertExpiredAgo => (
        "auth_health.cert_expired_ago",
        "Cert Expired {days}d ago",
        "Chứng chỉ hết hạn {days} ngày trước"
    ),
    AuthHealthCertExpiresIn => (
        "auth_health.cert_expires_in",
        "Cert Expires in {days}d",
        "Chứng chỉ hết hạn sau {days} ngày"
    ),
    AuthHealthCertValid => (
        "auth_health.cert_valid",
        "Cert Valid {days}d",
        "Chứng chỉ còn hạn {days} ngày"
    ),
    AuthHealthKpiContexts => ("auth_health.kpi_contexts", "CONTEXTS", "CONTEXTS"),
    AuthHealthKpiHealthy => ("auth_health.kpi_healthy", "HEALTHY", "ỔN ĐỊNH"),
    AuthHealthKpiExpired => (
        "auth_health.kpi_expired",
        "EXPIRED CERTS",
        "CHỨNG CHỈ HẾT HẠN"
    ),
    AuthHealthKpiExpiringSoon => (
        "auth_health.kpi_expiring_soon",
        "EXPIRING <30D",
        "SẮP HẾT HẠN <30N"
    ),
    AuthHealthKpiMissingExec => (
        "auth_health.kpi_missing_exec",
        "MISSING EXEC",
        "THIẾU EXEC"
    ),
    AuthHealthKpiInsecureTls => (
        "auth_health.kpi_insecure_tls",
        "INSECURE TLS",
        "TLS KHÔNG AN TOÀN"
    ),
    AuthHealthFilterCertExpiry => (
        "auth_health.filter_cert_expiry",
        "Cert Expiry",
        "Hạn chứng chỉ"
    ),
    AuthHealthFilterExecBinaries => (
        "auth_health.filter_exec_binaries",
        "Exec Binaries",
        "Binary Exec"
    ),
    AuthHealthFilterInsecureTls => (
        "auth_health.filter_insecure_tls",
        "Insecure TLS",
        "TLS không an toàn"
    ),
    AuthHealthEmptyFilterTitle => (
        "auth_health.empty_filter_title",
        "No contexts match filter",
        "Không có context nào khớp bộ lọc"
    ),
    AuthHealthEmptyFilterDetail => (
        "auth_health.empty_filter_detail",
        "Clear search or switch filter pills to inspect all kubeconfig contexts.",
        "Xóa tìm kiếm hoặc chuyển bộ lọc để xem toàn bộ context kubeconfig."
    ),
    AuthHealthScannedContexts => (
        "auth_health.scanned_contexts",
        "Scanned Contexts ({count})",
        "Context đã quét ({count})"
    ),
    AuthHealthFilesCount => ("auth_health.files_count", "Files: {count}", "Tệp: {count}"),
    AuthHealthCurrentSuffix => (
        "auth_health.current_suffix",
        "{name} (current)",
        "{name} (hiện tại)"
    ),
    AuthHealthExecStatus => (
        "auth_health.exec_status",
        "exec:{bin} {status}",
        "exec:{bin} {status}"
    ),
    AuthHealthExecMissing => ("auth_health.exec_missing", "MISSING", "THIẾU"),
    AuthHealthContextDetail => (
        "auth_health.context_detail",
        "Context Detail: {name}",
        "Chi tiết Context: {name}"
    ),
    AuthHealthKvKubeconfig => ("auth_health.kv_kubeconfig", "Kubeconfig", "Kubeconfig"),
    AuthHealthKvServer => ("auth_health.kv_server", "Server", "Máy chủ"),
    AuthHealthKvAuth => ("auth_health.kv_auth", "Auth", "Xác thực"),
    AuthHealthKvCertSubject => (
        "auth_health.kv_cert_subject",
        "Cert Subject",
        "Chủ thể chứng chỉ"
    ),
    AuthHealthKvExecPath => ("auth_health.kv_exec_path", "Exec Path", "Đường dẫn Exec"),
    AuthHealthAllPassed => (
        "auth_health.all_passed",
        "All credential & certificate hygiene checks passed",
        "Tất cả kiểm tra vệ sinh chứng chỉ & xác thực đều đạt"
    ),
    AuthHealthFindingsCount => (
        "auth_health.findings_count",
        "Hygiene Findings & Copyable Remediations ({count})",
        "Phát hiện vệ sinh & lệnh khắc phục sao chép được ({count})"
    ),
    AuthHealthRemediationCmdLabel => (
        "auth_health.remediation_cmd_label",
        "Remediation command",
        "Lệnh khắc phục"
    ),

    // Runtime Security view (`:runtime-sec`)
    RuntimeSecLoopbackAddr => (
        "runtime_sec.loopback_addr",
        "Loopback {addr}",
        "Loopback {addr}"
    ),
    RuntimeSecBearerActive => (
        "runtime_sec.bearer_active",
        "Bearer Token: Active",
        "Bearer Token: Đang hoạt động"
    ),
    RuntimeSecBearerRequired => (
        "runtime_sec.bearer_required",
        "Bearer Token: Required (input or auto-gen)",
        "Bearer Token: Bắt buộc (nhập hoặc tự sinh)"
    ),
    RuntimeSecEventsCount => (
        "runtime_sec.events_count",
        "Events: {count}",
        "Sự kiện: {count}"
    ),
    RuntimeSecClusterLabel => (
        "runtime_sec.cluster_label",
        "Cluster: {name}",
        "Cụm: {name}"
    ),
    RuntimeSecTokenPlaceholder => (
        "runtime_sec.token_placeholder",
        "•••••••••••• (min 16 chars, optional)",
        "•••••••••••• (tối thiểu 16 ký tự, tùy chọn)"
    ),
    RuntimeSecLoading => (
        "runtime_sec.loading",
        "Loading runtime security alerts…",
        "Đang tải cảnh báo bảo mật runtime…"
    ),
    RuntimeSecEmptyDetail => (
        "runtime_sec.empty_detail",
        "No Falco or Tetragon alerts captured yet. Click Refresh or start the loopback webhook.",
        "Chưa ghi nhận cảnh báo Falco hoặc Tetragon nào. Nhấn Làm mới hoặc khởi động webhook loopback."
    ),
    RuntimeSecKpiAlerts => ("runtime_sec.kpi_alerts", "ALERTS", "CẢNH BÁO"),
    RuntimeSecKpiSigkill => (
        "runtime_sec.kpi_sigkill",
        "SIGKILL ENFORCED",
        "ÁP DỤNG SIGKILL"
    ),
    RuntimeSecNoAlertsTitle => (
        "runtime_sec.no_alerts_title",
        "No Runtime Alerts",
        "Không Có Cảnh Báo Runtime"
    ),
    RuntimeSecNoAlertsDetail => (
        "runtime_sec.no_alerts_detail",
        "Falco and Tetragon alert stream is quiet.",
        "Luồng cảnh báo Falco và Tetragon hiện yên tĩnh."
    ),
    RuntimeSecNoPolicies => (
        "runtime_sec.no_policies",
        "No Tetragon TracingPolicy or TracingPolicyNamespaced CRDs discovered.",
        "Không tìm thấy CRD Tetragon TracingPolicy hoặc TracingPolicyNamespaced nào."
    ),
    RuntimeSecInspectPod => (
        "runtime_sec.inspect_pod",
        "Inspect Pod",
        "Kiểm tra Pod"
    ),
    RuntimeSecNamespaced => (
        "runtime_sec.namespaced",
        "Namespaced",
        "Theo Namespace"
    ),
    RuntimeSecKprobesCount => (
        "runtime_sec.kprobes_count",
        "kprobes: {count}",
        "kprobes: {count}"
    ),
    RuntimeSecTracepointsCount => (
        "runtime_sec.tracepoints_count",
        "tracepoints: {count}",
        "tracepoints: {count}"
    ),
    RuntimeSecSigkill => ("runtime_sec.sigkill", "Sigkill", "Sigkill"),
    RuntimeSecAuditMonitor => (
        "runtime_sec.audit_monitor",
        "Audit / Monitor",
        "Kiểm toán / Giám sát"
    ),

    // Hardening Compliance view (`:compliance`)
    ComplianceSarifLabel => (
        "compliance.sarif_label",
        "SARIF 2.1.0 Scorecard",
        "Bảng điểm SARIF 2.1.0"
    ),
    ComplianceLoading => (
        "compliance.loading",
        "Loading compliance scorecard…",
        "Đang tải bảng điểm tuân thủ…"
    ),
    ComplianceEmptyDetail => (
        "compliance.empty_detail",
        "Select a benchmark framework above to evaluate cluster hardening offline.",
        "Chọn một bộ chuẩn ở trên để đánh giá độ cứng cáp của cụm ngoại tuyến."
    ),
    ComplianceScoreA11y => (
        "compliance.score_a11y",
        "Compliance Score",
        "Điểm Tuân Thủ"
    ),
    CompliancePassedCount => (
        "compliance.passed_count",
        "{count} Passed",
        "{count} Đạt"
    ),
    ComplianceFailedCount => (
        "compliance.failed_count",
        "{count} Failed",
        "{count} Chưa đạt"
    ),
    ComplianceTotalCount => (
        "compliance.total_count",
        "{count} Total",
        "{count} Tổng"
    ),
    ComplianceKpiScore => ("compliance.kpi_score", "SCORE", "ĐIỂM"),
    ComplianceKpiPassed => ("compliance.kpi_passed", "PASSED", "ĐẠT"),
    ComplianceKpiTotalControls => (
        "compliance.kpi_total_controls",
        "TOTAL CONTROLS",
        "TỔNG KIỂM SOÁT"
    ),
    ComplianceControlsHeading => (
        "compliance.controls_heading",
        "CONTROLS ({count})",
        "KIỂM SOÁT ({count})"
    ),
    ComplianceReadonlyHint => (
        "compliance.readonly_hint",
        "Read-only evaluation — patches are previewed before copy",
        "Đánh giá chỉ đọc — patch được xem trước khi sao chép"
    ),
    CompliancePassCount => (
        "compliance.pass_count",
        "{count} pass",
        "{count} đạt"
    ),
    ComplianceFailCount => (
        "compliance.fail_count",
        "{count} fail",
        "{count} lỗi"
    ),
    ComplianceAffectedHeading => (
        "compliance.affected_heading",
        "Affected ({count}):",
        "Bị ảnh hưởng ({count}):"
    ),
    ComplianceFixBtn => ("compliance.fix_btn", "Fix", "Sửa"),

    // Cluster Sanitizer view (`:san`)
    SanitizerSubtitle => (
        "sanitizer.subtitle",
        "Pure-Rust agentless cluster linter (CLV-101..CLV-599) — zero in-cluster agents",
        "Công cụ rà soát cụm thuần Rust không agent (CLV-101..CLV-599) — không cần agent trong cụm"
    ),
    SanitizerLoading => (
        "sanitizer.loading",
        "Running cluster sanitizer…",
        "Đang chạy kiểm toán cụm…"
    ),
    SanitizerEmptyTitle => (
        "sanitizer.empty_title",
        "Sanitizer Report Not Run",
        "Chưa Chạy Báo Cáo Kiểm Toán"
    ),
    SanitizerEmptyDetail => (
        "sanitizer.empty_detail",
        "Click `Run Sanitizer` or run `:san` to audit your active cluster.",
        "Nhấn `Chạy Kiểm Toán` hoặc chạy `:san` để kiểm toán cụm đang chọn."
    ),
    SanitizerFindingsCount => (
        "sanitizer.findings_count",
        "{count} findings",
        "{count} phát hiện"
    ),
    SanitizerSuppressedCount => (
        "sanitizer.suppressed_count",
        "{count} suppressed rules",
        "{count} quy tắc đã ẩn"
    ),
    SanitizerKpiHealthScore => (
        "sanitizer.kpi_health_score",
        "HEALTH SCORE",
        "ĐIỂM SỨC KHỎE"
    ),
    SanitizerKpiErrors => ("sanitizer.kpi_errors", "ERRORS", "LỖI"),
    SanitizerKpiWarnings => ("sanitizer.kpi_warnings", "WARNINGS", "CẢNH BÁO"),
    SanitizerKpiInfo => ("sanitizer.kpi_info", "INFO", "THÔNG TIN"),
    SanitizerSevErrorUpper => ("sanitizer.sev_error_upper", "ERROR", "LỖI"),
    SanitizerSevWarnUpper => ("sanitizer.sev_warn_upper", "WARN", "CẢNH BÁO"),
    SanitizerFilterErrorCount => (
        "sanitizer.filter_error_count",
        "Error ({count})",
        "Lỗi ({count})"
    ),
    SanitizerFilterWarnCount => (
        "sanitizer.filter_warn_count",
        "Warning ({count})",
        "Cảnh báo ({count})"
    ),
    SanitizerFilterInfoCount => (
        "sanitizer.filter_info_count",
        "Info ({count})",
        "Thông tin ({count})"
    ),
    SanitizerCategoryLabel => ("sanitizer.category_label", "Category:", "Danh mục:"),
    SanitizerNamespaceLabel => ("sanitizer.namespace_label", "Namespace:", "Namespace:"),
    SanitizerEmptyFilterDetail => (
        "sanitizer.empty_filter_detail",
        "Relax the severity filter above to inspect all sanitizer results.",
        "Nới lỏng bộ lọc mức độ ở trên để xem toàn bộ kết quả kiểm toán."
    ),
    SanitizerFindingsHeading => (
        "sanitizer.findings_heading",
        "FINDINGS ({count})",
        "PHÁT HIỆN ({count})"
    ),
    SanitizerInspectHint => (
        "sanitizer.inspect_hint",
        "Click Inspect to open resource drawer",
        "Nhấn Kiểm Tra để mở khung chi tiết tài nguyên"
    ),
    SanitizerDisplayCapNotice => (
        "sanitizer.display_cap_notice",
        "Showing {shown} of {total} findings. Use severity, category, or namespace filters above to narrow results.",
        "Đang hiển thị {shown} / {total} phát hiện. Dùng bộ lọc mức độ, danh mục hoặc namespace ở trên để thu hẹp kết quả."
    ),

    // RBAC Explorer view (`:rbac`)
    RbacSubtitle => (
        "rbac.subtitle",
        "Subjects (Users / Groups / ServiceAccounts) → Bindings → Roles → Rules",
        "Chủ thể (Users / Groups / ServiceAccounts) → Bindings → Roles → Rules"
    ),
    RbacLoading => (
        "rbac.loading",
        "Loading RBAC subject tree…",
        "Đang tải cây chủ thể RBAC…"
    ),
    RbacEmptyTitle => (
        "rbac.empty_title",
        "RBAC Subject Tree Not Loaded",
        "Chưa Tải Cây Chủ Thể RBAC"
    ),
    RbacEmptyDetail => (
        "rbac.empty_detail",
        "Click Refresh or press `:rbac` to evaluate effective permissions.",
        "Nhấn Làm mới hoặc gõ `:rbac` để đánh giá quyền hiệu lực."
    ),
    RbacWhoCanPlaceholder => (
        "rbac.who_can_placeholder",
        "Who can… e.g. delete pods, get secrets, create pods/exec",
        "Ai có quyền… ví dụ: delete pods, get secrets, create pods/exec"
    ),
    RbacWhoCanLabel => ("rbac.who_can_label", "Who Can query", "Truy vấn Who Can"),
    RbacHighRiskOnly => (
        "rbac.high_risk_only",
        "High-Risk / Wildcard Only",
        "Chỉ Rủi Ro Cao / Wildcard"
    ),
    RbacKpiSubjects => ("rbac.kpi_subjects", "SUBJECTS", "CHỦ THỂ"),
    RbacKpiClusterAdmin => ("rbac.kpi_cluster_admin", "CLUSTER-ADMIN", "CLUSTER-ADMIN"),
    RbacKpiWildcard => ("rbac.kpi_wildcard", "WILDCARD *", "WILDCARD *"),
    RbacKpiEscalate => ("rbac.kpi_escalate", "RBAC-ESCALATE", "RBAC-ESCALATE"),
    RbacKpiExec => ("rbac.kpi_exec", "RBAC-EXEC", "RBAC-EXEC"),
    RbacEmptyFilterTitle => (
        "rbac.empty_filter_title",
        "No Matching RBAC Subjects",
        "Không Có Chủ Thể RBAC Khớp"
    ),
    RbacEmptyFilterDetail => (
        "rbac.empty_filter_detail",
        "Try clearing the Who Can query or disabling the High-Risk-only filter.",
        "Hãy thử xóa truy vấn Who Can hoặc tắt bộ lọc chỉ rủi ro cao."
    ),
    RbacGroup => ("rbac.group", "Group", "Nhóm"),
    RbacBindingsCount => (
        "rbac.bindings_count",
        "{count} bindings",
        "{count} bindings"
    ),
    RbacInspectSa => ("rbac.inspect_sa", "Inspect SA", "Kiểm tra SA"),
    RbacExportKubeconfig => (
        "rbac.export_kubeconfig",
        "Export Kubeconfig",
        "Xuất Kubeconfig"
    ),
    RbacRuleLabel => ("rbac.rule_label", "rule", "quy tắc"),
    RbacClusterWide => ("rbac.cluster_wide", "cluster-wide", "toàn cụm"),
    RbacWildcardBadge => ("rbac.wildcard_badge", "wildcard *", "wildcard *"),
    RbacRiskWildcard => ("rbac.risk_wildcard", "RISK *", "RỦI RO *"),

    // Attack Paths view (`:attackpaths`)
    AttackPathsTagHostEscape => (
        "attack_paths.tag_host_escape",
        "Host Escape",
        "Thoát ra Host"
    ),
    AttackPathsTagPrivilegedSa => (
        "attack_paths.tag_privileged_sa",
        "Privileged SA",
        "SA Đặc quyền"
    ),
    AttackPathsTagClusterEscalation => (
        "attack_paths.tag_cluster_escalation",
        "Cluster Escalation",
        "Leo thang Cụm"
    ),
    AttackPathsTagSecretRead => (
        "attack_paths.tag_secret_read",
        "Secret Read Access",
        "Quyền đọc Secret"
    ),
    AttackPathsTagCloudIam => (
        "attack_paths.tag_cloud_iam",
        "Cloud IAM Role",
        "Vai trò Cloud IAM"
    ),
    AttackPathsTagNoEgressNetpol => (
        "attack_paths.tag_no_egress_netpol",
        "No Egress NetPol",
        "Thiếu Egress NetPol"
    ),
    AttackPathsTagCriticalCve => (
        "attack_paths.tag_critical_cve",
        "Critical CVE",
        "CVE Nghiêm trọng"
    ),
    AttackPathsLoading => (
        "attack_paths.loading",
        "Analyzing attack paths…",
        "Đang phân tích đường tấn công…"
    ),
    AttackPathsKpiChains => ("attack_paths.kpi_chains", "CHAINS", "CHUỖI"),
    AttackPathsCriticalHighCount => (
        "attack_paths.critical_high_count",
        "Critical/High: {count}",
        "Nghiêm trọng/Cao: {count}"
    ),
    AttackPathsRoleEntrypoint => (
        "attack_paths.role_entrypoint",
        "Entrypoint",
        "Điểm vào"
    ),
    AttackPathsRoleCrownJewel => (
        "attack_paths.role_crown_jewel",
        "Crown Jewel",
        "Tài sản đích"
    ),
    AttackPathsRoleWorkload => ("attack_paths.role_workload", "Workload", "Workload"),
    AttackPathsRolePivot => ("attack_paths.role_pivot", "Pivot", "Bàn đạp"),

    // Policy Reports view (`:policies`)
    PolicyReportsLoading => (
        "policy_reports.loading",
        "Loading policy reports…",
        "Đang tải báo cáo chính sách…"
    ),
    PolicyReportsEmptyDetail => (
        "policy_reports.empty_detail",
        "No wgpolicyk8s.io, Gatekeeper, or MutatingAdmissionPolicy reports loaded yet.",
        "Chưa tải báo cáo wgpolicyk8s.io, Gatekeeper hoặc MutatingAdmissionPolicy nào."
    ),
    PolicyReportsCriticalCount => (
        "policy_reports.critical_count",
        "Critical: {count}",
        "Nghiêm trọng: {count}"
    ),
    PolicyReportsHighCount => ("policy_reports.high_count", "High: {count}", "Cao: {count}"),
    PolicyReportsMediumCount => (
        "policy_reports.medium_count",
        "Medium: {count}",
        "Trung bình: {count}"
    ),
    PolicyReportsLowCount => ("policy_reports.low_count", "Low: {count}", "Thấp: {count}"),
    PolicyReportsEmptyFilterDetail => (
        "policy_reports.empty_filter_detail",
        "All policy findings are filtered out by the selected engine source.",
        "Tất cả phát hiện chính sách đã bị lọc bởi nguồn engine đang chọn."
    ),
    PolicyReportsShowAllSources => (
        "policy_reports.show_all_sources",
        "Show All Sources",
        "Hiện Tất Cả Nguồn"
    ),

    // Container Images & Helm Charts inventory view (`:images`)
    ImagesRefreshInventory => (
        "images.refresh_inventory",
        "Refresh Inventory",
        "Làm mới danh mục"
    ),
    ImagesLoading => (
        "images.loading",
        "Loading container image inventory…",
        "Đang tải danh mục container image…"
    ),
    ImagesEmptyDetail => (
        "images.empty_detail",
        "Click `Refresh Inventory` or run `:images` to scan container images and Helm charts offline.",
        "Nhấn `Làm mới danh mục` hoặc chạy `:images` để quét container image và Helm chart ngoại tuyến."
    ),
    ImagesKpiUnique => ("images.kpi_unique", "UNIQUE IMAGES", "IMAGE DUY NHẤT"),
    ImagesKpiPodRefs => ("images.kpi_pod_refs", "POD REFS", "THAM CHIẾU POD"),
    ImagesKpiMutable => (
        "images.kpi_mutable",
        "MUTABLE TAGS",
        "TAG THAY ĐỔI ĐƯỢC"
    ),
    ImagesKpiMissingDigests => (
        "images.kpi_missing_digests",
        "MISSING DIGESTS",
        "THIẾU DIGEST"
    ),
    ImagesKpiTagSkew => ("images.kpi_tag_skew", "TAG SKEW", "LỆCH TAG"),
    ImagesKpiOutdated => ("images.kpi_outdated", "OUTDATED", "LỖI THỜI"),
    ImagesSkewBannerText => (
        "images.skew_banner_text",
        "{count} repositories run multiple tags across the cluster",
        "{count} repository đang chạy nhiều tag khác nhau trên cụm"
    ),
    ImagesContainerHeading => (
        "images.container_heading",
        "CONTAINER IMAGES ({count})",
        "CONTAINER IMAGES ({count})"
    ),
    ImagesOnlineChecked => (
        "images.online_checked",
        "Online freshness checked",
        "Đã kiểm tra độ mới trực tuyến"
    ),
    ImagesOfflineMode => ("images.offline_mode", "Offline mode", "Chế độ ngoại tuyến"),
    ImagesNoImages => (
        "images.no_images",
        "No container images discovered in the active cluster snapshot.",
        "Không tìm thấy container image nào trong ảnh chụp cụm hiện tại."
    ),
    ImagesPodsCount => ("images.pods_count", "{count} pods", "{count} pods"),
    ImagesNoDigest => ("images.no_digest", "No Digest", "Thiếu Digest"),
    ImagesShowPods => ("images.show_pods", "Show Pods", "Hiện Pods"),
    ImagesScanTrivy => ("images.scan_trivy", "Scan Trivy", "Quét Trivy"),
    ImagesWorkloadsLabel => ("images.workloads_label", "Workloads:", "Workloads:"),
    ImagesChartsHeading => (
        "images.charts_heading",
        "HELM CHARTS ({count})",
        "HELM CHARTS ({count})"
    ),
    ImagesNoCharts => (
        "images.no_charts",
        "No installed Helm releases correlated with this cluster yet.",
        "Chưa có bản phát hành Helm nào được liên kết với cụm này."
    ),
    ImagesAppVersion => ("images.app_version", "app {version}", "app {version}"),
    ImagesOpenRelease => (
        "images.open_release",
        "Open Release",
        "Mở Bản Phát Hành"
    ),

    // Orphan Sweeper view (`:kor` / `:orphans`)
    OrphansLoading => (
        "orphans.loading",
        "Scanning orphaned resources…",
        "Đang quét tài nguyên mồ côi…"
    ),
    OrphansEmptyDetail => (
        "orphans.empty_detail",
        "Run Sweep Orphans or :kor to scan 25 Kubernetes resource kinds for unused objects.",
        "Chạy Quét Tài Nguyên Thừa hoặc :kor để quét 25 loại tài nguyên Kubernetes không còn sử dụng."
    ),
    OrphansDeleteSummary => (
        "orphans.delete_summary",
        "Deleted {deleted} • Failed {failed} • {path}",
        "Đã xóa {deleted} • Lỗi {failed} • {path}"
    ),
    OrphansSelectedForDelete => (
        "orphans.selected_for_delete",
        "{count} selected for delete",
        "Đã chọn {count} mục để xóa"
    ),
    OrphansProdPromptOr => (
        "orphans.prod_prompt_or",
        "`{name}` (or `{id}`)",
        "`{name}` (hoặc `{id}`)"
    ),
    OrphansEmptyFilterTitle => (
        "orphans.empty_filter_title",
        "No Matching Orphans",
        "Không Có Tài Nguyên Mồ Côi Khớp"
    ),
    OrphansEmptyFilterDetail => (
        "orphans.empty_filter_detail",
        "Try clearing the kind filter or running a fresh sweep.",
        "Hãy thử xóa bộ lọc loại tài nguyên hoặc chạy quét mới."
    ),
    OrphansShowAllKinds => (
        "orphans.show_all_kinds",
        "Show All Kinds",
        "Hiện Tất Cả Loại"
    ),
    OrphansAgeChip => ("orphans.age_chip", "Age: {age}", "Tuổi: {age}"),
    OrphansDeselectA11y => (
        "orphans.deselect_a11y",
        "Deselect {name}",
        "Bỏ chọn {name}"
    ),
    OrphansSelectA11y => ("orphans.select_a11y", "Select {name}", "Chọn {name}"),
    OrphansSelectBtn => ("orphans.select_btn", "Select", "Chọn"),

    // Tier 4 — Federation (`federation.rs`)
    FederationFleetHub => ("federation.fleet_hub", "Fleet Hub", "Trung Tâm Đội Cụm"),
    FederationEmptyDetail => (
        "federation.empty_detail",
        "No Karmada, OCM, or Rancher Fleet controllers scanned yet.",
        "Chưa quét controller Karmada, OCM hoặc Rancher Fleet nào."
    ),
    FederationKpiControllers => ("federation.kpi_controllers", "CONTROLLERS", "CONTROLLERS"),
    FederationNoMembers => (
        "federation.no_members",
        "No federated member clusters reported.",
        "Không có cụm thành viên liên kết nào được ghi nhận."
    ),
    FederationNoBindings => (
        "federation.no_bindings",
        "No propagation policies, placements, or Fleet GitRepo bindings found.",
        "Không tìm thấy chính sách phân phối, placement hoặc liên kết Fleet GitRepo nào."
    ),
    FederationNotReady => ("federation.not_ready", "NotReady", "Chưa Sẵn Sàng"),
    FederationSwitchCluster => ("federation.switch_cluster", "Switch Cluster", "Chuyển Cụm"),
    FederationReadyRatio => (
        "federation.ready_ratio",
        "{ready}/{desired} ready",
        "{ready}/{desired} sẵn sàng"
    ),

    // Tier 4 — Pipelines (`pipelines.rs`)
    PipelinesEmptyDetail => (
        "pipelines.empty_detail",
        "No Tekton or Argo Workflow runs scanned yet. Click Refresh or run :pipelines.",
        "Chưa quét lượt chạy Tekton hoặc Argo Workflow nào. Nhấn Làm mới hoặc chạy :pipelines."
    ),
    PipelinesKpiRuns => ("pipelines.kpi_runs", "PIPELINE RUNS", "LƯỢT CHẠY PIPELINE"),
    PipelinesKpiFailed => ("pipelines.kpi_failed", "FAILED", "THẤT BẠI"),
    PipelinesKpiEngines => ("pipelines.kpi_engines", "ENGINES", "ENGINE"),
    PipelinesRunsChip => ("pipelines.runs_chip", "Runs: {count}", "Lượt chạy: {count}"),
    PipelinesNoRunsTitle => (
        "pipelines.no_runs_title",
        "No Pipeline Runs",
        "Không Có Lượt Chạy Pipeline"
    ),
    PipelinesNoRunsDetail => (
        "pipelines.no_runs_detail",
        "No Tekton PipelineRun or Argo Workflow objects detected in the selected scope.",
        "Không phát hiện đối tượng Tekton PipelineRun hoặc Argo Workflow nào trong phạm vi đã chọn."
    ),
    PipelinesNoIdpLinks => (
        "pipelines.no_idp_links",
        "No verified https:// IDP deep links discovered on workloads.",
        "Không tìm thấy liên kết nhanh IDP https:// hợp lệ nào trên workloads."
    ),
    PipelinesOpenLink => ("pipelines.open_link", "Open Link", "Mở Liên Kết"),
    PipelinesRevChip => ("pipelines.rev_chip", "rev: {rev}", "rev: {rev}"),
    PipelinesContainerChip => (
        "pipelines.container_chip",
        "container: {name}",
        "container: {name}"
    ),
    PipelinesAfterChip => ("pipelines.after_chip", "after: {dep}", "sau: {dep}"),
    PipelinesExitCode => ("pipelines.exit_code", "exit {code}", "mã thoát {code}"),

    // Tier 4 — Upgrade Readiness (`upgrade.rs`)
    UpgradeSubtitle => (
        "upgrade.subtitle",
        "Offline API deprecation matrix, kubelet version skew & PDB/single-replica drain blockers",
        "Ma trận ngừng hỗ trợ API ngoại tuyến, lệch phiên bản kubelet & vật cản drain PDB/single-replica"
    ),
    UpgradeKpiReadiness => ("upgrade.kpi_readiness", "READINESS", "SẴN SÀNG"),
    UpgradeKpiVersionPath => ("upgrade.kpi_version_path", "VERSION PATH", "LỘ TRÌNH PHIÊN BẢN"),
    UpgradeKpiDrainBlockers => ("upgrade.kpi_drain_blockers", "DRAIN BLOCKERS", "VẬT CẢN DRAIN"),
    UpgradeDrainBlockersChip => (
        "upgrade.drain_blockers_chip",
        "Drain Blockers {count}",
        "Vật cản Drain {count}"
    ),
    UpgradeSevRemoved => ("upgrade.sev_removed", "REMOVED", "ĐÃ GỠ BỎ"),
    UpgradeSevDeprecated => ("upgrade.sev_deprecated", "DEPRECATED", "SẮP NGỪNG HỖ TRỢ"),
    UpgradeSevSkew => ("upgrade.sev_skew", "SKEW", "LỆCH PHIÊN BẢN"),
    UpgradeSevDrainBlocker => ("upgrade.sev_drain_blocker", "DRAIN BLOCKER", "VẬT CẢN DRAIN"),
    UpgradeUseReplacement => (
        "upgrade.use_replacement",
        "use {replacement}",
        "dùng {replacement}"
    ),
    UpgradeNoReplacement => (
        "upgrade.no_replacement",
        "no replacement",
        "không có bản thay thế"
    ),
    UpgradeEmptyTitle => (
        "upgrade.empty_title",
        "No Upgrade Scan Run Yet",
        "Chưa Chạy Quét Nâng Cấp"
    ),
    UpgradeEmptyDetail => (
        "upgrade.empty_detail",
        "Choose a target Kubernetes version above and click Scan Cluster.",
        "Chọn phiên bản Kubernetes đích ở trên và nhấn Quét Cụm."
    ),

    // Tier 4 — Team Sync (`team_sync.rs`)
    SyncBackendLocalDir => ("sync.backend_local_dir", "Local Directory", "Thư Mục Cục Bộ"),
    SyncBackendGitRepo => ("sync.backend_git_repo", "Git Repository", "Kho Git"),
    SyncBackendWebDav => ("sync.backend_webdav", "WebDAV", "WebDAV"),
    SyncBackendS3 => ("sync.backend_s3", "S3-Compatible", "Tương Thích S3"),
    SyncBtnLocal => ("sync.btn_local", "Local", "Cục Bộ"),
    SyncBtnGit => ("sync.btn_git", "Git", "Git"),
    SyncExtraPlaceholder => (
        "sync.extra_placeholder",
        "main / user / bucket",
        "main / user / bucket"
    ),
    SyncAllowPluginsLabel => (
        "sync.allow_plugins_label",
        "Allow import plugins",
        "Cho phép nhập plugin"
    ),
    SyncRevBadge => ("sync.rev_badge", "{space} rev {rev}", "{space} rev {rev}"),
    SyncEmptyDetail => (
        "sync.empty_detail",
        "No encrypted shared spaces discovered yet. Configure a backend and click Refresh.",
        "Chưa phát hiện không gian chia sẻ mã hóa nào. Hãy cấu hình backend và nhấn Làm mới."
    ),
    SyncRevCompare => (
        "sync.rev_compare",
        "local r{local} / remote r{remote}",
        "cục bộ r{local} / từ xa r{remote}"
    ),

    // Tier 4 — Local Clusters & CAPI (`local_clusters.rs`)
    LocalClustersErrorTitle => (
        "local_clusters.error_title",
        "{provider} — Error",
        "{provider} — Lỗi"
    ),
    LocalClustersEmptyProviders => (
        "local_clusters.empty_providers",
        "Click Refresh to probe k3d, kind, minikube, and vcluster binaries.",
        "Nhấn Làm mới để dò tìm các tệp thực thi k3d, kind, minikube và vcluster."
    ),
    LocalClustersCapiEmpty => (
        "local_clusters.capi_empty",
        "No Cluster API (CAPI) workload clusters detected on this management cluster.",
        "Không phát hiện cụm workload Cluster API (CAPI) nào trên cụm quản lý này."
    ),
    LocalClustersCapiNotScanned => (
        "local_clusters.capi_not_scanned",
        "Cluster API inventory not scanned yet. Click Refresh.",
        "Chưa quét danh mục Cluster API. Nhấn Làm mới."
    ),
    LocalClustersScanLineage => ("local_clusters.scan_lineage", "Scan Lineage", "Quét Liên Kết"),
    LocalClustersSyncedPods => (
        "local_clusters.synced_pods",
        "{count} synced pods",
        "{count} pod đồng bộ"
    ),
    LocalClustersVirtualCtx => (
        "local_clusters.virtual_ctx",
        "virtual ctx: {ctx}",
        "ctx ảo: {ctx}"
    ),
    LocalClustersHostChip => ("local_clusters.host_chip", "host: {name}", "cụm chủ: {name}"),
    LocalClustersVclusterEmpty => (
        "local_clusters.vcluster_empty",
        "No vCluster StatefulSets/Pods detected on the active host cluster.",
        "Không phát hiện StatefulSet/Pod vCluster nào trên cụm chủ đang chọn."
    ),
    LocalClustersVclusterNotScanned => (
        "local_clusters.vcluster_not_scanned",
        "Click Scan Lineage to correlate host vCluster workloads with virtual cluster contexts.",
        "Nhấn Quét Liên Kết để đối chiếu workload vCluster trên cụm chủ với context cụm ảo."
    ),
    LocalClustersInstalled => ("local_clusters.installed", "Installed", "Đã Cài"),
    LocalClustersMissing => ("local_clusters.missing", "Missing", "Thiếu"),
    LocalClustersHostLabel => ("local_clusters.host_label", "Host: {host}", "Cụm chủ: {host}"),
    LocalClustersClustersChip => (
        "local_clusters.clusters_chip",
        "clusters: {list}",
        "các cụm: {list}"
    ),
    LocalClustersCapiUnassigned => (
        "local_clusters.capi_unassigned",
        "unassigned",
        "chưa gán"
    ),

    // Tier 4 — Templates Preview (`templates_preview.rs`)
    TemplatesPreviewSrcRawYaml => ("templates_preview.src_raw_yaml", "Raw YAML", "YAML Thuần"),
    TemplatesPreviewSrcKustomize => ("templates_preview.src_kustomize", "Kustomize", "Kustomize"),
    TemplatesPreviewSrcHelmChart => (
        "templates_preview.src_helm_chart",
        "Helm Chart",
        "Helm Chart"
    ),
    TemplatesPreviewDiagError => ("templates_preview.diag_error", "Error", "Lỗi"),
    TemplatesPreviewDiagWarn => ("templates_preview.diag_warn", "Warn", "Cảnh Báo"),
    TemplatesPreviewDiagInfo => ("templates_preview.diag_info", "Info", "Thông Tin"),
    TemplatesPreviewPathPlaceholder => (
        "templates_preview.path_placeholder",
        "./charts/app or ./k8s/overlays/prod",
        "./charts/app hoặc ./k8s/overlays/prod"
    ),
    TemplatesPreviewValuesPlaceholder => (
        "templates_preview.values_placeholder",
        "./values-prod.yaml or C:\\charts\\values.yaml",
        "./values-prod.yaml hoặc C:\\charts\\values.yaml"
    ),
    TemplatesPreviewEmptyDetail => (
        "templates_preview.empty_detail",
        "Provide a local Helm chart or Kustomize directory and click Render Preview.",
        "Nhập đường dẫn Helm chart hoặc thư mục Kustomize cục bộ rồi nhấn Kết Xuất Xem Trước."
    ),
    TemplatesPreviewKpiDocs => ("templates_preview.kpi_docs", "DOCUMENTS", "TÀI LIỆU"),
    TemplatesPreviewKpiDrift => (
        "templates_preview.kpi_drift",
        "LIVE DRIFT",
        "SAI LỆCH TRỰC TIẾP"
    ),
    TemplatesPreviewDocsChip => (
        "templates_preview.docs_chip",
        "Docs: {count}",
        "Tài liệu: {count}"
    ),
    TemplatesPreviewDriftChip => (
        "templates_preview.drift_chip",
        "Drift: {count}",
        "Sai lệch: {count}"
    ),
    TemplatesPreviewZeroFindings => (
        "templates_preview.zero_findings",
        "Zero static diagnostic findings.",
        "Không có phát hiện chẩn đoán tĩnh nào."
    ),
    TemplatesPreviewLocalOnly => ("templates_preview.local_only", "Local Only", "Chỉ Cục Bộ"),
    TemplatesPreviewClusterOnly => (
        "templates_preview.cluster_only",
        "Cluster Only",
        "Chỉ Trên Cụm"
    ),
    TemplatesPreviewParseError => (
        "templates_preview.parse_error",
        "Parse Error",
        "Lỗi Phân Tích"
    ),
    TemplatesPreviewUnifiedDiffChip => (
        "templates_preview.unified_diff_chip",
        "live → local unified diff",
        "diff hợp nhất cụm → cục bộ"
    ),
    TemplatesPreviewMoreDiffLines => (
        "templates_preview.more_diff_lines",
        "… {count} more diff lines",
        "… còn {count} dòng diff nữa"
    ),
    TemplatesPreviewClusterScoped => (
        "templates_preview.cluster_scoped",
        "cluster-scoped",
        "phạm vi cụm"
    ),

    // Tier 4 — GitOps PR (`gitops_pr.rs`)
    GitOpsPrCatRightsizing => ("gitops_pr.cat_rightsizing", "Rightsizing", "Tối Ưu Tài Nguyên"),
    GitOpsPrCatReliabilityPdb => (
        "gitops_pr.cat_reliability_pdb",
        "Reliability / PDB",
        "Độ Tin Cậy / PDB"
    ),
    GitOpsPrCatOrphanCleanup => (
        "gitops_pr.cat_orphan_cleanup",
        "Orphan Cleanup",
        "Dọn Tài Nguyên Thừa"
    ),
    GitOpsPrCatSecurityHardening => (
        "gitops_pr.cat_security_hardening",
        "Security Hardening",
        "Tăng Cường Bảo Mật"
    ),
    GitOpsPrSelectedCount => (
        "gitops_pr.selected_count",
        "{count} selected",
        "Đã chọn {count}"
    ),
    GitOpsPrCreatedBadge => ("gitops_pr.created_badge", "PR Created", "Đã Tạo PR"),
    GitOpsPrUrlLabel => ("gitops_pr.url_label", "PR URL", "URL của PR"),
    GitOpsPrEmptyDetail => (
        "gitops_pr.empty_detail",
        "Generate an optimization plan to inspect rightsizing, PDB, and hardening diffs.",
        "Tạo kế hoạch tối ưu để xem diff tinh chỉnh tài nguyên, PDB và bảo mật."
    ),
    GitOpsPrKpiProposals => ("gitops_pr.kpi_proposals", "PROPOSALS", "ĐỀ XUẤT"),
    GitOpsPrKpiSelected => ("gitops_pr.kpi_selected", "INCLUDED IN PR", "ĐƯA VÀO PR"),
    GitOpsPrProposalsChip => (
        "gitops_pr.proposals_chip",
        "Proposals: {count}",
        "Đề xuất: {count}"
    ),
    GitOpsPrIncluded => ("gitops_pr.included", "Included", "Đã Chọn"),
    GitOpsPrExcluded => ("gitops_pr.excluded", "Excluded", "Bỏ Qua"),
    GitOpsPrRiskChip => ("gitops_pr.risk_chip", "risk: {risk}", "rủi ro: {risk}"),
    GitOpsPrSavingsMo => ("gitops_pr.savings_mo", "+${amount}/mo", "+${amount}/tháng"),

    // Tier 4 — Flux CD & Flux DAG (`fluxcd.rs`, `flux_dag.rs`)
    FluxDagLaneSources => ("flux.dag_lane_sources", "SOURCES", "NGUỒN"),
    FluxDagLaneReconcilers => ("flux.dag_lane_reconcilers", "RECONCILERS", "BỘ ĐỒNG BỘ"),
    FluxDagLaneWorkloads => ("flux.dag_lane_workloads", "WORKLOADS", "WORKLOADS"),
    FluxDagLanePods => ("flux.dag_lane_pods", "PODS", "PODS"),
    FluxArtifactsChip => ("flux.artifacts_chip", "Artifacts: {size}", "Artifacts: {size}"),
    FluxRootSyncChip => (
        "flux.root_sync_chip",
        "Root Sync: {path} ({status})",
        "Root Sync: {path} ({status})"
    ),
    FluxOpenCtrlLogsA11y => (
        "flux.open_ctrl_logs_a11y",
        "Open logs for {name}",
        "Mở nhật ký cho {name}"
    ),
    FluxOpenCtrlLogsHelp => (
        "flux.open_ctrl_logs_help",
        "{name} ({source}) — {status} · click to stream controller logs",
        "{name} ({source}) — {status} · nhấn để xem log controller"
    ),
    FluxDagEmpty => (
        "flux.dag_empty",
        "No Source → Reconciler → Workload lineage discovered yet.",
        "Chưa phát hiện luồng Source → Reconciler → Workload nào."
    ),
    FluxImpacted => ("flux.impacted", "Impacted", "Bị Ảnh Hưởng"),
    FluxInspectNamedA11y => ("flux.inspect_named_a11y", "Inspect {name}", "Kiểm tra {name}"),
    FluxInspectResourceHelp => (
        "flux.inspect_resource_help",
        "Inspect resource",
        "Kiểm tra tài nguyên"
    ),
    FluxDagCanvasLabel => (
        "flux.dag_canvas_label",
        "Flux Full-Stack GitOps DAG",
        "DAG GitOps Toàn Ngăn Xếp Flux"
    ),
    FluxNodesCount => ("flux.nodes_count", "{count} nodes", "{count} node"),
    FluxEdgesCount => ("flux.edges_count", "{count} edges", "{count} cạnh"),
    FluxLegendSourceManages => (
        "flux.legend_source_manages",
        "Source/Manages",
        "Nguồn/Quản lý"
    ),
    FluxLegendDependsOn => (
        "flux.legend_depends_on",
        "dependsOn (dashed)",
        "dependsOn (nét đứt)"
    ),
    FluxLegendFailedImpacted => (
        "flux.legend_failed_impacted",
        "Failed / Impacted",
        "Lỗi / Bị ảnh hưởng"
    ),
    FluxResetView => ("flux.reset_view", "Reset View", "Đặt Lại Góc Nhìn"),
    FluxOpenFullMap => ("flux.open_full_map", "Open Full Map", "Mở Bản Đồ Đầy Đủ"),
    FluxFavRemove => (
        "flux.fav_remove",
        "Remove from Favorites watchlist",
        "Xóa khỏi danh sách theo dõi Yêu thích"
    ),
    FluxFavAdd => (
        "flux.fav_add",
        "Add to Favorites watchlist",
        "Thêm vào danh sách theo dõi Yêu thích"
    ),
    FluxNotInstalledBody => (
        "flux.not_installed_body",
        "No *.toolkit.fluxcd.io CRDs were detected on this cluster. Clustivo stays 100% agentless and activates this module automatically when Flux CD is installed.",
        "Không phát hiện CRD *.toolkit.fluxcd.io nào trên cụm này. Clustivo luôn 100% không cần agent và sẽ tự kích hoạt mô-đun này khi Flux CD được cài đặt."
    ),
    FluxMissionControlSubtitle => (
        "flux.mission_control_subtitle",
        "GitOps Toolkit · Mission Control",
        "GitOps Toolkit · Trung Tâm Điều Khiển"
    ),
    FluxEmptySnapshot => (
        "flux.empty_snapshot",
        "No Flux CD snapshot loaded yet. Click Refresh to inspect controllers, sources, reconcilers, inventory, lineage, and notifications.",
        "Chưa tải ảnh chụp Flux CD nào. Nhấn Làm mới để kiểm tra controllers, sources, reconcilers, inventory, lineage và thông báo."
    ),
    FluxSearchPlaceholder => (
        "flux.search_placeholder",
        "Search name / ns / rev / error (use !term to exclude)...",
        "Tìm tên / ns / rev / lỗi (dùng !term để loại trừ)..."
    ),
    FluxSearchLabel => ("flux.search_label", "Filter Flux resources", "Lọc tài nguyên Flux"),
    FluxFilterFailing => ("flux.filter_failing", "Failing", "Đang Lỗi"),
    FluxFilterReconciling => ("flux.filter_reconciling", "Reconciling", "Đang Đồng Bộ"),
    FluxFilterFavorites => ("flux.filter_favorites", "Favorites", "Yêu Thích"),
    FluxFilterAllKinds => ("flux.filter_all_kinds", "All Kinds", "Tất Cả Loại"),
    FluxGraphHeading => (
        "flux.graph_heading",
        "Full-Stack GitOps Pipeline DAG (Source → Reconciler → Workloads → Pods)",
        "DAG Đường Ống GitOps Toàn Ngăn Xếp (Source → Reconciler → Workloads → Pods)"
    ),
    FluxWatchlistEmptyTitle => (
        "flux.watchlist_empty_title",
        "Flux Watchlist Empty",
        "Danh Sách Theo Dõi Flux Trống"
    ),
    FluxWatchlistEmptyBody => (
        "flux.watchlist_empty_body",
        "Click the star icon on any Kustomization, HelmRelease, Source, or ResourceSet to pin it to your persistent local Watchlist.",
        "Nhấn biểu tượng ngôi sao trên Kustomization, HelmRelease, Source hoặc ResourceSet để ghim vào danh sách theo dõi cục bộ."
    ),
    FluxFavoritesTitle => (
        "flux.favorites_title",
        "Flux Favorites Watchlist",
        "Danh Sách Theo Dõi Flux Yêu Thích"
    ),
    FluxSourcesSummary => (
        "flux.sources_summary",
        "{ready} ready · {failed} fail · {suspended} susp",
        "{ready} sẵn sàng · {failed} lỗi · {suspended} tạm dừng"
    ),
    FluxKustSummary => (
        "flux.kust_summary",
        "{ready} ready · {reconciling} rec · {failed} fail · {suspended} susp",
        "{ready} sẵn sàng · {reconciling} đang sync · {failed} lỗi · {suspended} tạm dừng"
    ),
    FluxResourceSetsSummary => (
        "flux.resource_sets_summary",
        "{ready} ready · {failed} fail · {providers} providers",
        "{ready} sẵn sàng · {failed} lỗi · {providers} providers"
    ),
    FluxNotificationsSummary => (
        "flux.notifications_summary",
        "Alerts, Providers & Receivers",
        "Cảnh báo, Nhà cung cấp & Bộ nhận"
    ),
    FluxTriageTitle => (
        "flux.triage_title",
        "Failed & Suspended Reconcilers",
        "Reconcilers Lỗi & Đang Tạm Dừng"
    ),
    FluxTriageAllHealthy => (
        "flux.triage_all_healthy",
        "All Flux Kustomizations and HelmReleases are healthy and active.",
        "Tất cả Kustomizations và HelmReleases của Flux đều ổn định và đang hoạt động."
    ),
    FluxModeTree => ("flux.mode_tree", "Tree", "Dạng Cây"),
    FluxLineageEmpty => (
        "flux.lineage_empty",
        "No Source → Reconciler lineage relationships discovered yet.",
        "Chưa phát hiện quan hệ luồng Source → Reconciler nào."
    ),
    FluxEventFilterPlaceholder => (
        "flux.event_filter_placeholder",
        "Filter events (e.g. !ReconciliationSucceeded -helm)...",
        "Lọc sự kiện (vd: !ReconciliationSucceeded -helm)..."
    ),
    FluxEventFilterLabel => (
        "flux.event_filter_label",
        "Filter Flux events",
        "Lọc sự kiện Flux"
    ),
    FluxWarningsOnlyOn => (
        "flux.warnings_only_on",
        "Warnings Only (On)",
        "Chỉ Cảnh Báo (Bật)"
    ),
    FluxWarningsOnly => ("flux.warnings_only", "Warnings Only", "Chỉ Cảnh Báo"),
    FluxRecentEventsTitle => (
        "flux.recent_events_title",
        "Recent Flux Events",
        "Sự Kiện Flux Gần Đây"
    ),
    FluxNoEvents => (
        "flux.no_events",
        "No recent Flux controller events captured.",
        "Chưa ghi nhận sự kiện controller Flux nào gần đây."
    ),
    FluxNoEventsMatch => (
        "flux.no_events_match",
        "No Flux events match the active filter.",
        "Không có sự kiện Flux nào khớp bộ lọc hiện tại."
    ),
    FluxNoObjectsScope => (
        "flux.no_objects_scope",
        "No objects detected in the selected scope.",
        "Không phát hiện đối tượng nào trong phạm vi đã chọn."
    ),
    FluxNoReconcilersMatch => (
        "flux.no_reconcilers_match",
        "No Flux reconcilers match the current search or status filter.",
        "Không có reconciler Flux nào khớp bộ lọc tìm kiếm hoặc trạng thái hiện tại."
    ),
    FluxSuspendedByAt => (
        "flux.suspended_by_at",
        "Suspended · by {by} ({at})",
        "Tạm dừng · bởi {by} ({at})"
    ),
    FluxSuspendedBy => ("flux.suspended_by", "Suspended · by {by}", "Tạm dừng · bởi {by}"),
    FluxSuspendedAt => ("flux.suspended_at", "Suspended · {at}", "Tạm dừng · {at}"),
    FluxDriftBadge => ("flux.drift_badge", "DRIFT", "SAI LỆCH"),
    FluxRevChip => ("flux.rev_chip", "rev: {rev}", "rev: {rev}"),
    FluxAppliedAttempted => (
        "flux.applied_attempted",
        "Applied: {applied}  →  Attempted: {attempted}",
        "Đã áp dụng: {applied}  →  Đã thử: {attempted}"
    ),
    FluxBlockedReadOnly => (
        "flux.blocked_read_only",
        "Blocked by Read-Only Lock (SafetyGuard)",
        "Bị chặn bởi Khóa Chỉ Đọc (SafetyGuard)"
    ),
    FluxPullExternalArtifactHelp => (
        "flux.pull_external_artifact_help",
        "Upstream source is an ExternalArtifact (cannot be pulled directly)",
        "Nguồn thượng nguồn là ExternalArtifact (không thể kéo trực tiếp)"
    ),
    FluxPullSuspendedHelp => (
        "flux.pull_suspended_help",
        "Suspended — resume before pulling upstream source",
        "Đang tạm dừng — tiếp tục trước khi kéo nguồn thượng nguồn"
    ),
    FluxPullSourceHelp => (
        "flux.pull_source_help",
        "Pull upstream SourceRef without force-reinstalling release",
        "Kéo SourceRef thượng nguồn mà không cài lại release cưỡng bức"
    ),
    FluxResumeHelp => (
        "flux.resume_help",
        "Resume and trigger immediate reconciliation (reconcile.fluxcd.io/requestedAt)",
        "Tiếp tục và kích hoạt đồng bộ lại ngay (reconcile.fluxcd.io/requestedAt)"
    ),
    FluxSuspendHelp => (
        "flux.suspend_help",
        "Suspend reconciliation with attribution annotation",
        "Tạm dừng đồng bộ kèm annotation ghi nhận người thao tác"
    ),
    FluxHideDetails => (
        "flux.hide_details",
        "Hide Details ({count})",
        "Ẩn Chi Tiết ({count})"
    ),
    FluxShowDetails => ("flux.show_details", "Details ({count})", "Chi Tiết ({count})"),
    FluxIntervalChip => ("flux.interval_chip", "Interval: {val}", "Chu kỳ: {val}"),
    FluxTimeoutChip => ("flux.timeout_chip", "Timeout: {val}", "Hết hạn: {val}"),
    FluxTargetNsChip => ("flux.target_ns_chip", "Target NS: {val}", "NS đích: {val}"),
    FluxSaChip => ("flux.sa_chip", "SA: {val}", "SA: {val}"),
    FluxConditionsTitle => ("flux.conditions_title", "Conditions", "Điều Kiện"),
    FluxHistoryTitle => (
        "flux.history_title",
        "Reconciliation History",
        "Lịch Sử Đồng Bộ"
    ),
    FluxAppVersionChip => ("flux.app_version_chip", "app: {ver}", "app: {ver}"),
    FluxDiffRevisions => (
        "flux.diff_revisions",
        "Diff v{from}→v{to}",
        "So sánh v{from}→v{to}"
    ),
    FluxValuesRedactedTitle => (
        "flux.values_redacted_title",
        "Values & valuesFrom (Secrets Redacted)",
        "Values & valuesFrom (Đã Che Secrets)"
    ),
    FluxResourceSetsHeading => (
        "flux.resource_sets_heading",
        "Flux Operator ResourceSets",
        "Flux Operator ResourceSets"
    ),
    FluxInputProvidersHeading => (
        "flux.input_providers_heading",
        "ResourceSetInputProviders",
        "ResourceSetInputProviders"
    ),
    FluxInputsCount => ("flux.inputs_count", "{count} inputs", "{count} đầu vào"),
    FluxFromProviders => (
        "flux.from_providers",
        "from: {providers}",
        "từ: {providers}"
    ),
    FluxScheduleChip => ("flux.schedule_chip", "Schedule: {schedule}", "Lịch: {schedule}"),
    FluxExportedCount => ("flux.exported_count", "{count} exported", "{count} đã xuất"),
    FluxImageAutoHeading => (
        "flux.image_auto_heading",
        "Flux Image Automation",
        "Tự Động Hóa Image Flux"
    ),
    FluxNoNotificationsTitle => (
        "flux.no_notifications_title",
        "No Notifications",
        "Không Có Thông Báo"
    ),
    FluxNoNotificationsBody => (
        "flux.no_notifications_body",
        "No Flux Alert, Provider, or Receiver objects detected.",
        "Không phát hiện đối tượng Flux Alert, Provider hoặc Receiver nào."
    ),
    FluxNoSourcesTitle => ("flux.no_sources_title", "No Sources", "Không Có Nguồn"),
    FluxNoSourcesBody => (
        "flux.no_sources_body",
        "No GitRepository, HelmRepository, HelmChart, OCIRepository, Bucket, or ExternalArtifact objects detected.",
        "Không phát hiện đối tượng GitRepository, HelmRepository, HelmChart, OCIRepository, Bucket hoặc ExternalArtifact nào."
    ),
    FluxNoSourcesMatch => (
        "flux.no_sources_match",
        "No Flux sources match the active search or kind filter.",
        "Không có nguồn Flux nào khớp bộ lọc tìm kiếm hoặc loại hiện tại."
    ),
    FluxRefChip => ("flux.ref_chip", "ref: {val}", "ref: {val}"),
    FluxExtArtifactHelp => (
        "flux.ext_artifact_help",
        "ExternalArtifact is managed by an ArtifactGenerator",
        "ExternalArtifact được quản lý bởi ArtifactGenerator"
    ),
    FluxReconcileSourceHelp => (
        "flux.reconcile_source_help",
        "Reconcile this Flux source now",
        "Đồng bộ lại nguồn Flux này ngay"
    ),
    FluxSourceUpdated => (
        "flux.source_updated",
        "{url}  ·  updated {ts}",
        "{url}  ·  cập nhật {ts}"
    ),

    // Tier 4 — Argo CD (`argocd.rs`)
    ArgoNotInstalledBody => (
        "argo.not_installed_body",
        "No argoproj.io Application, ApplicationSet, AppProject, or Rollout CRDs were detected on this cluster. Clustivo stays 100% agentless and activates this module automatically when Argo CD or Rollouts is installed.",
        "Không phát hiện CRD argoproj.io Application, ApplicationSet, AppProject hoặc Rollout nào trên cụm này. Clustivo luôn 100% không cần agent và sẽ tự kích hoạt mô-đun này khi Argo CD hoặc Rollouts được cài đặt."
    ),
    ArgoNamespaceSubtitle => (
        "argo.namespace_subtitle",
        "Namespace: {ns}",
        "Namespace: {ns}"
    ),
    ArgoRolloutsSubtitle => (
        "argo.rollouts_subtitle",
        "GitOps & Rollouts",
        "GitOps & Rollouts"
    ),
    ArgoEmptySnapshot => (
        "argo.empty_snapshot",
        "No Argo CD snapshot loaded yet. Click Refresh to inspect applications, rollouts, and read-only settings.",
        "Chưa tải ảnh chụp Argo CD nào. Nhấn Làm mới để kiểm tra ứng dụng, rollouts và cấu hình chỉ đọc."
    ),
    ArgoSyncStatusTitle => (
        "argo.sync_status_title",
        "Sync Status",
        "Trạng Thái Đồng Bộ"
    ),
    ArgoAppsCount => ("argo.apps_count", "{count} apps", "{count} ứng dụng"),
    ArgoHealthStatusTitle => (
        "argo.health_status_title",
        "Health Status",
        "Trạng Thái Sức Khỏe"
    ),
    ArgoTotalCount => ("argo.total_count", "{count} total", "{count} tổng"),
    ArgoStatusOutOfSync => ("argo.status_out_of_sync", "OutOfSync", "OutOfSync"),
    ArgoStatusProgressing => (
        "argo.status_progressing",
        "Progressing",
        "Đang Tiến Triển"
    ),
    ArgoStatusMissing => ("argo.status_missing", "Missing", "Thiếu"),
    ArgoStatusPaused => ("argo.status_paused", "Paused", "Tạm Dừng"),
    ArgoAnalysesCount => (
        "argo.analyses_count",
        "Analyses: {count}",
        "Analyses: {count}"
    ),
    ArgoExperimentsCount => (
        "argo.experiments_count",
        "Experiments: {count}",
        "Experiments: {count}"
    ),
    ArgoTriageTitle => (
        "argo.triage_title",
        "OutOfSync & Degraded Applications",
        "Ứng Dụng OutOfSync & Suy Giảm"
    ),
    ArgoTriageAllHealthy => (
        "argo.triage_all_healthy",
        "All detected Argo CD Applications are Synced and Healthy.",
        "Tất cả Argo CD Applications đều Synced và Healthy."
    ),
    ArgoWatchlistEmptyTitle => (
        "argo.watchlist_empty_title",
        "Argo CD Watchlist Empty",
        "Danh Sách Theo Dõi Argo CD Trống"
    ),
    ArgoWatchlistEmptyBody => (
        "argo.watchlist_empty_body",
        "Click the star icon on any Argo CD Application to pin it to your persistent local Watchlist.",
        "Nhấn biểu tượng ngôi sao trên Argo CD Application để ghim vào danh sách theo dõi cục bộ."
    ),
    ArgoFavoritesTitle => (
        "argo.favorites_title",
        "Favorite Argo CD Applications",
        "Argo CD Applications Yêu Thích"
    ),
    ArgoNoAppsTitle => (
        "argo.no_apps_title",
        "No Applications",
        "Không Có Applications"
    ),
    ArgoNoAppsBody => (
        "argo.no_apps_body",
        "No argoproj.io/v1alpha1 Application objects found in the selected scope.",
        "Không tìm thấy đối tượng argoproj.io/v1alpha1 Application nào trong phạm vi đã chọn."
    ),
    ArgoSearchPlaceholder => (
        "argo.search_placeholder",
        "Search Argo CD apps (use !term to exclude)...",
        "Tìm ứng dụng Argo CD (dùng !term để loại trừ)..."
    ),
    ArgoSearchLabel => (
        "argo.search_label",
        "Filter Argo CD applications",
        "Lọc ứng dụng Argo CD"
    ),
    ArgoFilterFailing => (
        "argo.filter_failing",
        "OutOfSync / Degraded",
        "OutOfSync / Suy Giảm"
    ),
    ArgoNoAppsMatch => (
        "argo.no_apps_match",
        "No Argo CD Applications match the current search or status filter.",
        "Không có Argo CD Application nào khớp bộ lọc tìm kiếm hoặc trạng thái hiện tại."
    ),
    ArgoNoAppSetsTitle => (
        "argo.no_app_sets_title",
        "No Application Sets",
        "Không Có Application Sets"
    ),
    ArgoNoAppSetsBody => (
        "argo.no_app_sets_body",
        "No argoproj.io/v1alpha1 ApplicationSet objects found.",
        "Không tìm thấy đối tượng argoproj.io/v1alpha1 ApplicationSet nào."
    ),
    ArgoNoProjectsTitle => (
        "argo.no_projects_title",
        "No Projects",
        "Không Có Projects"
    ),
    ArgoNoProjectsBody => (
        "argo.no_projects_body",
        "No argoproj.io/v1alpha1 AppProject objects found.",
        "Không tìm thấy đối tượng argoproj.io/v1alpha1 AppProject nào."
    ),
    ArgoDestinationsCount => (
        "argo.destinations_count",
        "{count} destinations",
        "{count} đích đến"
    ),
    ArgoNoRolloutsBody => (
        "argo.no_rollouts_body",
        "No argoproj.io/v1alpha1 Rollout objects found in the selected scope.",
        "Không tìm thấy đối tượng argoproj.io/v1alpha1 Rollout nào trong phạm vi đã chọn."
    ),
    ArgoAnalysesTitle => (
        "argo.analyses_title",
        "AnalysisRuns & AnalysisTemplates",
        "AnalysisRuns & AnalysisTemplates"
    ),
    ArgoNoAnalysesBody => (
        "argo.no_analyses_body",
        "No AnalysisRun or AnalysisTemplate objects detected.",
        "Không phát hiện đối tượng AnalysisRun hoặc AnalysisTemplate nào."
    ),
    ArgoExperimentsTitle => ("argo.experiments_title", "Experiments", "Experiments"),
    ArgoNoExperimentsBody => (
        "argo.no_experiments_body",
        "No Experiment objects detected.",
        "Không phát hiện đối tượng Experiment nào."
    ),
    ArgoStrategyCanary => ("argo.strategy_canary", "Canary", "Canary"),
    ArgoStrategyBlueGreen => ("argo.strategy_blue_green", "Blue-Green", "Blue-Green"),
    ArgoReplicasRatio => (
        "argo.replicas_ratio",
        "replicas {ready}/{updated}/{desired}",
        "replicas {ready}/{updated}/{desired}"
    ),
    ArgoWeightChip => (
        "argo.weight_chip",
        "weight: {weight}%",
        "trọng số: {weight}%"
    ),
    ArgoStepChip => (
        "argo.step_chip",
        "step {cur}/{total}",
        "bước {cur}/{total}"
    ),
    ArgoActiveService => ("argo.active_service", "Active Service", "Service Chính"),
    ArgoPreviewService => ("argo.preview_service", "Preview Service", "Service Xem Trước"),
    ArgoAutoPromotion => ("argo.auto_promotion", "Auto Promotion", "Tự Động Đẩy"),
    ArgoEnabled => ("argo.enabled", "Enabled", "Bật"),
    ArgoManual => ("argo.manual", "Manual", "Thủ Công"),
    ArgoStableImage => ("argo.stable_image", "Stable Image", "Image Ổn Định"),
    ArgoPreviewImage => ("argo.preview_image", "Preview Image", "Image Xem Trước"),
    ArgoStableChip => ("argo.stable_chip", "stable: {img}", "ổn định: {img}"),
    ArgoCanaryChip => ("argo.canary_chip", "canary: {img}", "canary: {img}"),
    ArgoAnalysisMetrics => (
        "argo.analysis_metrics",
        "metrics {total} · pass {pass} · fail {fail}",
        "chỉ số {total} · đạt {pass} · lỗi {fail}"
    ),
    ArgoTemplatesCount => (
        "argo.templates_count",
        "{count} templates",
        "{count} mẫu"
    ),
    ArgoReadOnlyRedacted => (
        "argo.read_only_redacted",
        "Read-only · Redacted",
        "Chỉ đọc · Đã che"
    ),
    ArgoReposTitle => (
        "argo.repos_title",
        "Repositories ({count})",
        "Repositories ({count})"
    ),
    ArgoNoReposBody => (
        "argo.no_repos_body",
        "No repository Secrets found.",
        "Không tìm thấy Secret repository nào."
    ),
    ArgoProjectChip => ("argo.project_chip", "project: {proj}", "dự án: {proj}"),
    ArgoInsecure => ("argo.insecure", "insecure", "không an toàn"),
    ArgoClustersTitle => (
        "argo.clusters_title",
        "Clusters ({count})",
        "Cụm ({count})"
    ),
    ArgoNoClustersBody => (
        "argo.no_clusters_body",
        "No external cluster Secrets found.",
        "Không tìm thấy Secret cụm bên ngoài nào."
    ),
    ArgoAllNamespaces => (
        "argo.all_namespaces",
        "all namespaces",
        "tất cả namespace"
    ),
    ArgoNoCmEntries => (
        "argo.no_cm_entries",
        "No entries found in argocd-cm.",
        "Không tìm thấy mục nào trong argocd-cm."
    ),
    ArgoNoRbacEntries => (
        "argo.no_rbac_entries",
        "No entries found in argocd-rbac-cm.",
        "Không tìm thấy mục nào trong argocd-rbac-cm."
    ),
    ArgoNoGpgKeys => (
        "argo.no_gpg_keys",
        "No GPG key IDs configured.",
        "Chưa cấu hình GPG key ID nào."
    ),

    // Tier 4 — Crossplane (`crossplane.rs`)
    CrossplaneLoadingDag => (
        "crossplane.loading_dag",
        "Loading Crossplane Composition DAG...",
        "Đang tải Crossplane Composition DAG..."
    ),
    CrossplaneScanning => (
        "crossplane.scanning",
        "Scanning Crossplane resources...",
        "Đang quét tài nguyên Crossplane..."
    ),
    CrossplaneKpiProviders => ("crossplane.kpi_providers", "PROVIDERS", "PROVIDERS"),
    CrossplaneKpiFunctions => ("crossplane.kpi_functions", "FUNCTIONS", "FUNCTIONS"),
    CrossplaneKpiXrds => ("crossplane.kpi_xrds", "XRDS", "XRDS"),
    CrossplaneKpiClaims => ("crossplane.kpi_claims", "CLAIMS", "CLAIMS"),
    CrossplaneKpiXrs => ("crossplane.kpi_xrs", "XRS", "XRS"),
    CrossplaneKpiManaged => ("crossplane.kpi_managed", "MANAGED", "MANAGED"),
    CrossplaneSearchPlaceholder => (
        "crossplane.search_placeholder",
        "Filter nodes, XRD, provider...",
        "Lọc node, XRD, provider..."
    ),
    CrossplaneSearchLabel => (
        "crossplane.search_label",
        "Crossplane DAG Filter",
        "Bộ Lọc DAG Crossplane"
    ),
    CrossplaneFilterOrphaned => ("crossplane.filter_orphaned", "Orphaned", "Mồ Côi"),
    CrossplaneAllScopes => ("crossplane.all_scopes", "All Scopes", "Tất Cả Phạm Vi"),
    CrossplaneZoomFit => ("crossplane.zoom_fit", "Fit", "Vừa Khung"),
    CrossplaneLaneClaims => ("crossplane.lane_claims", "CLAIMS / XRDS", "CLAIMS / XRDS"),
    CrossplaneLaneXr => ("crossplane.lane_xr", "COMPOSITE (XR)", "COMPOSITE (XR)"),
    CrossplaneLaneCompositions => (
        "crossplane.lane_compositions",
        "COMPOSITIONS",
        "COMPOSITIONS"
    ),
    CrossplaneLanePipeline => (
        "crossplane.lane_pipeline",
        "PIPELINE & FUNCTIONS",
        "ĐƯỜNG ỐNG & HÀM"
    ),
    CrossplaneLaneManaged => (
        "crossplane.lane_managed",
        "MANAGED RESOURCES",
        "TÀI NGUYÊN QUẢN LÝ"
    ),
    CrossplaneLaneProviders => (
        "crossplane.lane_providers",
        "PROVIDER CONFIG & PROVIDERS",
        "CẤU HÌNH PROVIDER & NHÀ CUNG CẤP"
    ),
    CrossplaneTagOrphan => ("crossplane.tag_orphan", "ORPHAN", "MỒ CÔI"),
    CrossplaneTagPaused => ("crossplane.tag_paused", "PAUSED", "TẠM DỪNG"),
    CrossplaneTagError => ("crossplane.tag_error", "ERROR", "LỖI"),
    CrossplaneTagReady => ("crossplane.tag_ready", "READY", "SẴN SÀNG"),
    CrossplaneTagSyncing => ("crossplane.tag_syncing", "SYNCING", "ĐANG ĐỒNG BỘ"),
    CrossplaneSelectNodeHint => (
        "crossplane.select_node_hint",
        "Click any node in the Crossplane DAG to inspect conditions, pipeline steps, and events.",
        "Nhấn vào bất kỳ node nào trên DAG Crossplane để xem điều kiện, bước pipeline và sự kiện."
    ),
    CrossplaneJumpInspect => ("crossplane.jump_inspect", "Jump to Inspect", "Mở Kiểm Tra"),
    CrossplaneActionPause => ("crossplane.action_pause", "Pause", "Tạm Dừng"),
    CrossplaneRootCause => (
        "crossplane.root_cause",
        "Root Cause / Propagated Error: {err}",
        "Nguyên Nhân Gốc / Lỗi Lan Truyền: {err}"
    ),
    CrossplaneNoConditions => (
        "crossplane.no_conditions",
        "No status.conditions reported on this node.",
        "Không có status.conditions nào trên node này."
    ),
    CrossplanePipelineTitle => (
        "crossplane.pipeline_title",
        "Composition Pipeline (`{name}`)",
        "Composition Pipeline (`{name}`)"
    ),
    CrossplaneNodeEvents => ("crossplane.node_events", "Node Events", "Sự Kiện Node"),
    CrossplaneRecentEvents => (
        "crossplane.recent_events",
        "Recent Crossplane Events",
        "Sự Kiện Crossplane Gần Đây"
    ),
    CrossplaneNoEvents => (
        "crossplane.no_events",
        "No warning or reconcile events recorded.",
        "Không có sự kiện cảnh báo hoặc đồng bộ nào."
    ),
    CrossplaneInstalledProviders => (
        "crossplane.installed_providers",
        "Installed Providers (pkg.crossplane.io)",
        "Providers Đã Cài (pkg.crossplane.io)"
    ),
    CrossplaneInstalledFunctions => (
        "crossplane.installed_functions",
        "Composition Functions (pkg.crossplane.io)",
        "Composition Functions (pkg.crossplane.io)"
    ),
    CrossplaneNoneInstalled => ("crossplane.none_installed", "None installed.", "Chưa cài đặt."),
    CrossplaneXrdsTitle => (
        "crossplane.xrds_title",
        "CompositeResourceDefinitions (XRDs)",
        "CompositeResourceDefinitions (XRDs)"
    ),
    CrossplaneCompsTitle => (
        "crossplane.comps_title",
        "Compositions & Pipeline Steps",
        "Compositions & Bước Pipeline"
    ),
    CrossplaneEstablished => ("crossplane.established", "Established", "Đã Thiết Lập"),
    CrossplaneXrdSummary => (
        "crossplane.xrd_summary",
        "XR: {xr} ({xr_count}) · Claim: {claim} ({claim_count})",
        "XR: {xr} ({xr_count}) · Claim: {claim} ({claim_count})"
    ),
    CrossplaneCompSummary => (
        "crossplane.comp_summary",
        "Type: {kind} · {count} XRs",
        "Loại: {kind} · {count} XR"
    ),
    CrossplaneStepChip => ("crossplane.step_chip", "Step {num}", "Bước {num}"),

    // Tier 4 — External Secrets Operator (`external_secrets.rs`)
    EsoNotInstalledBody => (
        "eso.not_installed_body",
        "No external-secrets.io or generators.external-secrets.io CRDs were detected on this cluster. Clustivo stays 100% agentless and activates this module automatically when ESO is installed.",
        "Không phát hiện CRD external-secrets.io hoặc generators.external-secrets.io nào trên cụm này. Clustivo luôn 100% không cần agent và sẽ tự kích hoạt mô-đun này khi ESO được cài đặt."
    ),
    EsoEmptySnapshot => (
        "eso.empty_snapshot",
        "No ESO snapshot loaded yet. Click Refresh to inspect ExternalSecrets, SecretStores, PushSecrets, and Generators.",
        "Chưa tải ảnh chụp ESO nào. Nhấn Làm mới để kiểm tra ExternalSecrets, SecretStores, PushSecrets và Generators."
    ),
    EsoRedacted => ("eso.redacted", "Redacted", "Đã Che"),
    EsoApiChip => ("eso.api_chip", "API: {ver}", "API: {ver}"),
    EsoKpiExternalSecrets => (
        "eso.kpi_external_secrets",
        "EXTERNAL SECRETS",
        "SECRET NGOÀI"
    ),
    EsoKpiSecretStores => ("eso.kpi_secret_stores", "SECRET STORES", "SECRET STORES"),
    EsoKpiClusterEs => ("eso.kpi_cluster_es", "CLUSTER ES", "CLUSTER ES"),
    EsoKpiPushSecrets => ("eso.kpi_push_secrets", "PUSH SECRETS", "PUSH SECRETS"),
    EsoKpiGenerators => ("eso.kpi_generators", "GENERATORS", "GENERATORS"),
    EsoTriageTitle => (
        "eso.triage_title",
        "Sync Errors & Unhealthy Stores",
        "Lỗi Đồng Bộ & Store Không Ổn Định"
    ),
    EsoTriageAllHealthy => (
        "eso.triage_all_healthy",
        "All ExternalSecrets and SecretStores are healthy.",
        "Tất cả ExternalSecrets và SecretStores đều ổn định."
    ),
    EsoNoEsTitle => (
        "eso.no_es_title",
        "No ExternalSecrets",
        "Không Có ExternalSecrets"
    ),
    EsoNoEsBody => (
        "eso.no_es_body",
        "No external-secrets.io ExternalSecret objects found in the selected scope.",
        "Không tìm thấy đối tượng external-secrets.io ExternalSecret nào trong phạm vi đã chọn."
    ),
    EsoIntervalChip => ("eso.interval_chip", "interval: {val}", "chu kỳ: {val}"),
    EsoSyncedChip => ("eso.synced_chip", "synced: {val}", "đồng bộ: {val}"),
    EsoNoStoresTitle => (
        "eso.no_stores_title",
        "No Secret Stores",
        "Không Có Secret Stores"
    ),
    EsoNoStoresBody => (
        "eso.no_stores_body",
        "No SecretStore or ClusterSecretStore objects found.",
        "Không tìm thấy đối tượng SecretStore hoặc ClusterSecretStore nào."
    ),
    EsoScopeCluster => ("eso.scope_cluster", "Cluster", "Cụm"),
    EsoAuthChip => ("eso.auth_chip", "auth: {val}", "xác thực: {val}"),
    EsoConsumersCount => ("eso.consumers_count", "{count} consumers", "{count} bên dùng"),
    EsoNoCesTitle => (
        "eso.no_ces_title",
        "No Cluster External Secrets",
        "Không Có Cluster External Secrets"
    ),
    EsoNoCesBody => (
        "eso.no_ces_body",
        "No ClusterExternalSecret objects found.",
        "Không tìm thấy đối tượng ClusterExternalSecret nào."
    ),
    EsoFailedNsCount => ("eso.failed_ns_count", "{count} failed ns", "{count} ns lỗi"),
    EsoTargetEsChip => ("eso.target_es_chip", "target ES: {name}", "ES đích: {name}"),
    EsoProvisionedNsCount => (
        "eso.provisioned_ns_count",
        "{count} provisioned ns",
        "{count} ns đã cấp"
    ),
    EsoNoPsTitle => (
        "eso.no_ps_title",
        "No Push Secrets",
        "Không Có Push Secrets"
    ),
    EsoNoPsBody => (
        "eso.no_ps_body",
        "No PushSecret objects found in the selected scope.",
        "Không tìm thấy đối tượng PushSecret nào trong phạm vi đã chọn."
    ),
    EsoSourceChip => ("eso.source_chip", "source: {name}", "nguồn: {name}"),
    EsoStoreChip => ("eso.store_chip", "store: {name}", "store: {name}"),
    EsoNoGenTitle => ("eso.no_gen_title", "No Generators", "Không Có Generators"),
    EsoNoGenBody => (
        "eso.no_gen_body",
        "No generators.external-secrets.io resources found in the selected scope.",
        "Không tìm thấy tài nguyên generators.external-secrets.io nào trong phạm vi đã chọn."
    ),

    // Tier 4 — CloudNativePG (`cnpg.rs`)
    CnpgSubtitle => (
        "cnpg.subtitle",
        "postgresql.cnpg.io/v1 — PostgreSQL HA clusters, backups, poolers & databases",
        "postgresql.cnpg.io/v1 — Cụm PostgreSQL HA, sao lưu, poolers & cơ sở dữ liệu"
    ),
    CnpgPrimaryChip => ("cnpg.primary_chip", "Primary: {val}", "Chính: {val}"),
    CnpgStorageChip => ("cnpg.storage_chip", "Storage: {val}", "Lưu trữ: {val}"),
    CnpgTopologyChip => ("cnpg.topology_chip", "Topology: {val}", "Cấu trúc: {val}"),
    CnpgLastBackupChip => (
        "cnpg.last_backup_chip",
        "Last Backup: {val}",
        "Sao lưu gần nhất: {val}"
    ),
    CnpgFailedBackupChip => (
        "cnpg.failed_backup_chip",
        "Failed Backup: {val}",
        "Sao lưu lỗi: {val}"
    ),
    CnpgClusterCopyLabel => ("cnpg.cluster_copy_label", "CNPG Cluster", "Cụm CNPG"),
    CnpgSummaryCopyLabel => ("cnpg.summary_copy_label", "CNPG Summary", "Tóm Tắt CNPG"),
    CnpgCopySummary => ("cnpg.copy_summary", "Copy Summary", "Sao Chép Tóm Tắt"),
    CnpgClusterChip => ("cnpg.cluster_chip", "cluster: {name}", "cụm: {name}"),
    CnpgTypeChip => ("cnpg.type_chip", "type: {val}", "loại: {val}"),
    CnpgModeChip => ("cnpg.mode_chip", "mode: {val}", "chế độ: {val}"),
    CnpgApplied => ("cnpg.applied", "Applied", "Đã Áp Dụng"),
    CnpgOwnerChip => ("cnpg.owner_chip", "owner: {val}", "chủ sở hữu: {val}"),
    CnpgReclaimChip => ("cnpg.reclaim_chip", "reclaim: {val}", "thu hồi: {val}"),
    CnpgImagesCount => ("cnpg.images_count", "{count} images", "{count} images"),
    CnpgKpiInstances => ("cnpg.kpi_instances", "INSTANCES", "INSTANCES"),
    CnpgDashClusters => (
        "cnpg.dash_clusters",
        "PostgreSQL Clusters",
        "Cụm PostgreSQL"
    ),
    CnpgDashFailedBackups => ("cnpg.dash_failed_backups", "Failed Backups", "Sao Lưu Thất Bại"),
    CnpgNoClustersTitle => (
        "cnpg.no_clusters_title",
        "No CNPG Clusters",
        "Không Có Cụm CNPG"
    ),
    CnpgNoClustersBody => (
        "cnpg.no_clusters_body",
        "No postgresql.cnpg.io/v1 Cluster resources found in this scope.",
        "Không tìm thấy tài nguyên postgresql.cnpg.io/v1 Cluster nào trong phạm vi này."
    ),
    CnpgNoBackupsTitle => (
        "cnpg.no_backups_title",
        "No CNPG Backups",
        "Không Có Bản Sao Lưu CNPG"
    ),
    CnpgNoBackupsBody => (
        "cnpg.no_backups_body",
        "No Backup or ScheduledBackup resources found in this scope.",
        "Không tìm thấy tài nguyên Backup hoặc ScheduledBackup nào trong phạm vi này."
    ),
    CnpgNoPoolersTitle => (
        "cnpg.no_poolers_title",
        "No CNPG Poolers",
        "Không Có CNPG Poolers"
    ),
    CnpgNoPoolersBody => (
        "cnpg.no_poolers_body",
        "No PgBouncer Pooler resources found in this scope.",
        "Không tìm thấy tài nguyên PgBouncer Pooler nào trong phạm vi này."
    ),
    CnpgNoDatabasesTitle => (
        "cnpg.no_databases_title",
        "No CNPG Databases or Catalogs",
        "Không Có Cơ Sở Dữ Liệu Hoặc Catalog CNPG"
    ),
    CnpgNoDatabasesBody => (
        "cnpg.no_databases_body",
        "No Database, ImageCatalog, or ClusterImageCatalog resources found.",
        "Không tìm thấy tài nguyên Database, ImageCatalog hoặc ClusterImageCatalog nào."
    ),
    CnpgNotInstalledBody => (
        "cnpg.not_installed_body",
        "Install CloudNativePG (postgresql.cnpg.io/v1) or click Refresh to scan the active cluster.",
        "Cài đặt CloudNativePG (postgresql.cnpg.io/v1) hoặc nhấn Làm mới để quét cụm đang chọn."
    ),

    // Tier 4 — OpenEverest (`openeverest.rs`)
    EverestSubtitleV2 => (
        "everest.subtitle_v2",
        "core.openeverest.io/v1alpha1 — Modular DBaaS instances, providers, backups & plugins",
        "core.openeverest.io/v1alpha1 — DBaaS dạng mô-đun: instances, providers, backups & plugins"
    ),
    EverestSubtitleV1 => (
        "everest.subtitle_v1",
        "everest.percona.com/v1alpha1 (v1 compatibility mode)",
        "everest.percona.com/v1alpha1 (chế độ tương thích v1)"
    ),
    EverestSubtitleFallback => (
        "everest.subtitle_fallback",
        "OpenEverest v2 (*.openeverest.io) with v1 (everest.percona.com) fallback",
        "OpenEverest v2 (*.openeverest.io) với chế độ dự phòng v1 (everest.percona.com)"
    ),
    EverestStalled => ("everest.stalled", "Stalled", "Bị Đình Trệ"),
    EverestMaintenance => ("everest.maintenance", "Maintenance", "Bảo Trì"),
    EverestInstanceCopyLabel => (
        "everest.instance_copy_label",
        "OpenEverest Instance",
        "OpenEverest Instance"
    ),
    EverestSummaryCopyLabel => (
        "everest.summary_copy_label",
        "OpenEverest Summary",
        "Tóm Tắt OpenEverest"
    ),
    EverestTopologyChip => ("everest.topology_chip", "topology: {val}", "cấu trúc: {val}"),
    EverestDiskChip => ("everest.disk_chip", "disk: {val}", "ổ đĩa: {val}"),
    EverestProviderV1 => (
        "everest.provider_v1",
        "DatabaseEngine (v1)",
        "DatabaseEngine (v1)"
    ),
    EverestProviderV2 => ("everest.provider_v2", "Provider (v2)", "Provider (v2)"),
    EverestDefaultVerChip => ("everest.default_ver_chip", "default: {val}", "mặc định: {val}"),
    EverestContractVerChip => (
        "everest.contract_ver_chip",
        "contract: {val}",
        "hợp đồng: {val}"
    ),
    EverestVersionsCount => (
        "everest.versions_count",
        "{count} versions",
        "{count} phiên bản"
    ),
    EverestInstanceChip => ("everest.instance_chip", "instance: {name}", "instance: {name}"),
    EverestStorageChip => ("everest.storage_chip", "storage: {name}", "lưu trữ: {name}"),
    EverestBucketChip => ("everest.bucket_chip", "bucket: {name}", "bucket: {name}"),
    EverestRegionChip => ("everest.region_chip", "region: {name}", "vùng: {name}"),
    EverestKpiBackups => (
        "everest.kpi_backups",
        "BACKUPS / RESTORES",
        "SAO LƯU / KHÔI PHỤC"
    ),
    EverestKpiStorages => (
        "everest.kpi_storages",
        "STORAGES & PLUGINS",
        "LƯU TRỮ & PLUGINS"
    ),
    EverestDashInstances => (
        "everest.dash_instances",
        "Database Instances",
        "Phiên Bản Cơ Sở Dữ Liệu"
    ),
    EverestBackupsTitle => ("everest.backups_title", "Backups", "Sao Lưu"),
    EverestNoInstancesTitle => (
        "everest.no_instances_title",
        "No OpenEverest Instances",
        "Không Có OpenEverest Instances"
    ),
    EverestNoInstancesBody => (
        "everest.no_instances_body",
        "No Instance (v2) or DatabaseCluster (v1) resources found in this scope.",
        "Không tìm thấy tài nguyên Instance (v2) hoặc DatabaseCluster (v1) nào trong phạm vi này."
    ),
    EverestNoProvidersTitle => (
        "everest.no_providers_title",
        "No OpenEverest Providers",
        "Không Có OpenEverest Providers"
    ),
    EverestNoProvidersBody => (
        "everest.no_providers_body",
        "No Provider (v2) or DatabaseEngine (v1) resources found.",
        "Không tìm thấy tài nguyên Provider (v2) hoặc DatabaseEngine (v1) nào."
    ),
    EverestNoBackupsTitle => (
        "everest.no_backups_title",
        "No OpenEverest Backups",
        "Không Có Bản Sao Lưu OpenEverest"
    ),
    EverestNoBackupsBody => (
        "everest.no_backups_body",
        "No Backup, Restore, or BackupStorage resources found in this scope.",
        "Không tìm thấy tài nguyên Backup, Restore hoặc BackupStorage nào trong phạm vi này."
    ),
    EverestNoExtensionsTitle => (
        "everest.no_extensions_title",
        "No Monitoring or Plugins",
        "Không Có Giám Sát Hoặc Plugins"
    ),
    EverestNoExtensionsBody => (
        "everest.no_extensions_body",
        "No MonitoringBinding, MonitoringDestination, Plugin, or InstalledExtension resources found.",
        "Không tìm thấy tài nguyên MonitoringBinding, MonitoringDestination, Plugin hoặc InstalledExtension nào."
    ),
    EverestNotInstalledBody => (
        "everest.not_installed_body",
        "Install OpenEverest v2 (*.openeverest.io) or v1 (everest.percona.com), or click Refresh to scan.",
        "Cài đặt OpenEverest v2 (*.openeverest.io) hoặc v1 (everest.percona.com), hoặc nhấn Làm mới để quét."
    ),

    // Tier 4 — Updates & About (`updates.rs`)
    UpdatesTrampolineTitle => (
        "updates.trampoline_title",
        "Trampoline Log (last 12 lines)",
        "Nhật Ký Trampoline (12 dòng cuối)"
    ),
    UpdatesCopyLog => ("updates.copy_log", "Copy Log", "Sao Chép Log"),
    UpdatesTrampolineLabel => ("updates.trampoline_label", "Trampoline Log", "Nhật Ký Trampoline"),
    UpdatesCheckingDetail => (
        "updates.checking_detail",
        "Querying GitHub Releases with conditional ETag caching…",
        "Đang truy vấn GitHub Releases bằng bộ nhớ đệm ETag có điều kiện…"
    ),
    UpdatesAvailableDetail => (
        "updates.available_detail",
        "A verified release (v{ver}) is ready to download and stage.",
        "Bản phát hành đã xác thực (v{ver}) sẵn sàng tải xuống và chuẩn bị."
    ),
    UpdatesUpToDateDetail => (
        "updates.up_to_date_detail",
        "You are running the latest release (v{ver}).",
        "Bạn đang chạy bản phát hành mới nhất (v{ver})."
    ),
    UpdatesStagedDetail => (
        "updates.staged_detail",
        "v{ver} passed checksum, signature, and smoke checks. Restart to switch over.",
        "v{ver} đã vượt qua kiểm tra checksum, chữ ký và smoke test. Khởi động lại để chuyển phiên bản."
    ),
    UpdatesExternalAvailableDetail => (
        "updates.external_available_detail",
        "v{ver} is available. This installation is managed externally by {manager}.",
        "Có bản v{ver}. Bản cài đặt này được quản lý bên ngoài bởi {manager}."
    ),
    UpdatesExternalManagedDetail => (
        "updates.external_managed_detail",
        "Updates for this installation are managed externally by {manager}.",
        "Cập nhật cho bản cài đặt này được quản lý bên ngoài bởi {manager}."
    ),
    UpdatesIdleDetail => (
        "updates.idle_detail",
        "Running Clustivo v{ver}. Check manually or let the periodic scheduler notify you.",
        "Đang chạy Clustivo v{ver}. Kiểm tra thủ công hoặc để lịch định kỳ tự thông báo."
    ),
    UpdatesCheckingReleases => (
        "updates.checking_releases",
        "Checking GitHub Releases…",
        "Đang kiểm tra GitHub Releases…"
    ),
    UpdatesStagedReadyLine => (
        "updates.staged_ready_line",
        "v{ver} staged and ready to launch.",
        "v{ver} đã chuẩn bị xong và sẵn sàng khởi chạy."
    ),
    UpdatesPipelineTitle => (
        "updates.pipeline_title",
        "Pipeline & Diagnostics",
        "Quy Trình & Chẩn Đoán"
    ),
    UpdatesTrampolineHint => (
        "updates.trampoline_hint",
        "Check update-trampoline.log inside your Clustivo state directory for swap diagnostics.",
        "Kiểm tra tệp update-trampoline.log trong thư mục trạng thái của Clustivo để xem chẩn đoán hoán đổi."
    ),
    UpdatesNotesTitle => (
        "updates.notes_title",
        "Release Notes — v{ver}",
        "Ghi Chú Phát Hành — v{ver}"
    ),
    UpdatesNoNotesDetail => (
        "updates.no_notes_detail",
        "No release notes excerpt was returned by GitHub Releases. Open the release page for full details.",
        "GitHub Releases không trả về trích đoạn ghi chú phát hành. Mở trang phát hành để xem đầy đủ."
    ),
    UpdatesPrefsTitle => ("updates.prefs_title", "Update Preferences", "Tùy Chọn Cập Nhật"),
    UpdatesCheckInterval => ("updates.check_interval", "Check interval:", "Chu kỳ kiểm tra:"),
    UpdatesSkippedChip => ("updates.skipped_chip", "Skipped: {ver}", "Đã bỏ qua: {ver}"),
    UpdatesOriginLine => (
        "updates.origin_line",
        "Install origin: {origin} ({mode})",
        "Nguồn cài đặt: {origin} ({mode})"
    ),
    UpdatesSelfUpdateEnabled => (
        "updates.self_update_enabled",
        "in-app self-update enabled",
        "bật tự cập nhật trong ứng dụng"
    ),
    UpdatesManagedExternally => (
        "updates.managed_externally",
        "managed externally",
        "quản lý bên ngoài"
    ),
    UpdatesMetaVersion => ("updates.meta_version", "Version", "Phiên Bản"),
    UpdatesMetaOsArch => ("updates.meta_os_arch", "OS / Arch", "Hệ Điều Hành / Kiến Trúc"),
    UpdatesMetaSqlite => ("updates.meta_sqlite", "SQLite Schema", "Lược Đồ SQLite"),
    UpdatesMetaDbWal => ("updates.meta_db_wal", "Local DB / WAL", "DB Cục Bộ / WAL"),
    UpdatesMetaDbWalFmt => (
        "updates.meta_db_wal_fmt",
        "{db} / {wal} ({errors} errors)",
        "{db} / {wal} ({errors} lỗi)"
    ),
    UpdatesMetaThemeLocale => (
        "updates.meta_theme_locale",
        "Theme / Locale",
        "Giao Diện / Ngôn Ngữ"
    ),
    UpdatesMetaLicense => ("updates.meta_license", "License", "Giấy Phép"),
    UpdatesZeroTelemetry => (
        "updates.zero_telemetry",
        "Zero-Telemetry · Local-First",
        "Không Telemetry · Ưu Tiên Cục Bộ"
    ),
    UpdatesAboutTagline => (
        "updates.about_tagline",
        "Native GPU Kubernetes desktop cockpit — zero login, zero analytics, zero silent kubeconfig mutations.",
        "Bảng điều khiển Kubernetes GPU thuần native — không đăng nhập, không phân tích theo dõi, không âm thầm sửa kubeconfig."
    ),
    UpdatesSysInfoLabel => ("updates.sys_info_label", "System Info", "Thông Tin Hệ Thống"),
    UpdatesReleasesBtn => ("updates.releases_btn", "Releases", "Bản Phát Hành"),
    UpdatesReportIssueBtn => ("updates.report_issue_btn", "Report Issue", "Báo Lỗi"),

    // =========================================================================
    // Upgrades (UPG-1..3), P1 (P1-1..P1-4), and Local Kubeconfig Perms (SEC-KC)
    // =========================================================================

    // UPG-1: Helm Live Drift Detection
    HelmDriftCheckBtn => (
        "helm.drift.check_live_drift",
        "Check Live Drift",
        "Kiểm Tra Sai Lệch Thực Tế"
    ),
    HelmDriftTitle => (
        "helm.drift.live_drift_title",
        "Live Cluster Drift",
        "Sai Lệch So Với Cụm Thực Tế"
    ),
    HelmDriftTab => ("helm.drift.tab", "Live Drift", "Sai Lệch"),
    HelmDriftInSyncBadge => ("helm.drift.in_sync_badge", "{count} In Sync", "{count} Đồng bộ"),
    HelmDriftDriftedBadge => ("helm.drift.drifted_badge", "{count} Drifted", "{count} Sai lệch"),
    HelmDriftMissingBadge => (
        "helm.drift.missing_badge",
        "{count} Missing in Cluster",
        "{count} Thiếu trên cụm"
    ),
    HelmDriftRedactedSecretsNote => (
        "helm.drift.redacted_secrets_note",
        "{count} Secret values redacted before diffing (key names preserved).",
        "Đã ẩn {count} giá trị Secret trước khi so sánh (giữ nguyên tên khóa)."
    ),
    HelmDriftNoDriftSummary => (
        "helm.drift.no_drift_summary",
        "All rendered Helm manifests match live cluster objects.",
        "Tất cả manifest Helm đều khớp với đối tượng đang chạy trên cụm."
    ),
    HelmDriftNotCheckedTitle => (
        "helm.drift.not_checked_title",
        "Live Drift Not Checked",
        "Chưa Kiểm Tra Sai Lệch"
    ),
    HelmDriftNotCheckedDetail => (
        "helm.drift.not_checked_detail",
        "Click Check Live Drift to compare this revision's rendered manifests against live cluster objects (Secret values redacted).",
        "Bấm Kiểm Tra Sai Lệch Thực Tế để so sánh manifest của bản sửa đổi này với đối tượng trên cụm (giá trị Secret được ẩn)."
    ),
    HelmDriftChecking => (
        "helm.drift.checking",
        "Comparing rendered manifests against live objects…",
        "Đang so sánh manifest đã kết xuất với đối tượng trên cụm…"
    ),

    // UPG-2: Logs <-> Traces Correlation + Log Error Density Minimap
    LogsTracesJumpBtn => (
        "logs.traces.jump_to_trace",
        "Trace {id}",
        "Trace {id}"
    ),
    LogsTracesJumpA11y => (
        "logs.traces.jump_a11y",
        "Jump to trace {id} in Traces view",
        "Đi tới trace {id} trong chế độ xem Traces"
    ),
    LogsTracesJsonKeysLabel => (
        "logs.traces.json_keys_label",
        "JSON Keys",
        "Khóa JSON"
    ),
    LogsMinimapTitle => (
        "logs.minimap.error_density_minimap",
        "Error Density",
        "Mật Độ Lỗi"
    ),
    LogsMinimapSummary => (
        "logs.minimap.minimap_errors_warns",
        "{errors} err · {warns} warn",
        "{errors} lỗi · {warns} cảnh báo"
    ),
    LogsMinimapBucketA11y => (
        "logs.minimap.bucket_a11y",
        "Jump to bucket {idx}: {total} lines ({errors} error, {warns} warn)",
        "Đi tới khoảng {idx}: {total} dòng ({errors} lỗi, {warns} cảnh báo)"
    ),

    // UPG-3: AI Read-Only Proxy Audit Strip
    AiRoProxyAuditStripTitle => (
        "ai.ro_proxy_audit.strip_title",
        "RO Proxy Audit",
        "Nhật Ký Proxy Chỉ Đọc"
    ),
    AiRoProxyAuditReadsCount => (
        "ai.ro_proxy_audit.reads_count",
        "{count} reads",
        "{count} đọc"
    ),
    AiRoProxyAuditBlocked403 => (
        "ai.ro_proxy_audit.blocked_403",
        "{count} 403",
        "{count} 403"
    ),
    AiRoProxyAuditBlocked406 => (
        "ai.ro_proxy_audit.blocked_406",
        "{count} 406",
        "{count} 406"
    ),
    AiRoProxyAuditRedactedCount => (
        "ai.ro_proxy_audit.redacted_count",
        "{count} redacted",
        "{count} đã ẩn"
    ),
    AiRoProxyAuditEmpty => (
        "ai.ro_proxy_audit.empty_audit",
        "No AI read-only proxy requests recorded yet.",
        "Chưa ghi nhận yêu cầu proxy chỉ đọc nào từ AI."
    ),
    AiRoProxyAuditRefresh => (
        "ai.ro_proxy_audit.refresh_audit",
        "Refresh Audit",
        "Làm Mới Nhật Ký"
    ),
    AiRoProxyAuditToggleExpand => (
        "ai.ro_proxy_audit.toggle_expand",
        "Show recent audit entries",
        "Hiện các mục nhật ký gần đây"
    ),
    AiRoProxyAuditHideEntries => (
        "ai.ro_proxy_audit.hide_entries",
        "Hide recent audit entries",
        "Ẩn nhật ký kiểm toán gần đây"
    ),
    AiRoProxyAuditReadsPill => (
        "ai.ro_proxy_audit.reads_pill",
        "Reads: {count}",
        "Đọc: {count}"
    ),
    AiRoProxyAuditBlocked403Pill => (
        "ai.ro_proxy_audit.blocked_403_pill",
        "403: {count}",
        "403: {count}"
    ),
    AiRoProxyAuditBlocked406Pill => (
        "ai.ro_proxy_audit.blocked_406_pill",
        "406: {count}",
        "406: {count}"
    ),

    // P1-1: Universal Copy as kubectl
    KubectlCopyAs => (
        "kubectl.copy_as_kubectl",
        "Copy as kubectl",
        "Sao chép lệnh kubectl"
    ),
    KubectlCopiedToast => (
        "kubectl.copied_toast",
        "Copied kubectl command",
        "Đã sao chép lệnh kubectl"
    ),
    KubectlCopyGet => ("kubectl.copy_get", "kubectl get", "kubectl get"),
    KubectlCopyGetYaml => (
        "kubectl.copy_get_yaml",
        "kubectl get -o yaml",
        "kubectl get -o yaml"
    ),
    KubectlCopyDescribe => (
        "kubectl.copy_describe",
        "kubectl describe",
        "kubectl describe"
    ),
    KubectlCopyLogs => ("kubectl.copy_logs", "kubectl logs", "kubectl logs"),
    KubectlCopyExec => ("kubectl.copy_exec", "kubectl exec", "kubectl exec"),
    KubectlCopyPortForward => (
        "kubectl.copy_port_forward",
        "kubectl port-forward",
        "kubectl port-forward"
    ),
    KubectlCopyScale => ("kubectl.copy_scale", "kubectl scale", "kubectl scale"),
    KubectlCopyRolloutRestart => (
        "kubectl.copy_rollout_restart",
        "kubectl rollout restart",
        "kubectl rollout restart"
    ),
    KubectlCopyDelete => ("kubectl.copy_delete", "kubectl delete", "kubectl delete"),
    KubectlCopyDiff => ("kubectl.copy_diff", "kubectl diff", "kubectl diff"),
    KubectlImpersonationActive => (
        "kubectl.impersonation_active",
        "Includes active impersonation flags",
        "Bao gồm cờ mạo danh đang bật"
    ),

    // P1-2: Client-Side CRD OpenAPI Form Builder
    FormBuilderCrdSchemaBadge => (
        "form_builder.crd_schema_badge",
        "OpenAPI v3 Schema",
        "Lược Đồ OpenAPI v3"
    ),
    FormBuilderTruncatedNote => (
        "form_builder.truncated_note",
        "Schema form capped for safety; edit remaining fields in the YAML tab.",
        "Biểu mẫu được giới hạn để an toàn; chỉnh sửa các trường còn lại trong thẻ YAML."
    ),
    FormBuilderAddItem => ("form_builder.add_item", "Add Item", "Thêm Mục"),
    FormBuilderRemoveItem => ("form_builder.remove_item", "Remove", "Xóa"),
    FormBuilderRequiredTag => ("form_builder.required_tag", "Required", "Bắt buộc"),
    FormBuilderDeprecatedTag => (
        "form_builder.deprecated_tag",
        "Deprecated",
        "Đã lỗi thời"
    ),
    FormBuilderValidationErrors => (
        "form_builder.validation_errors",
        "{count} validation issue(s)",
        "{count} lỗi kiểm tra hợp lệ"
    ),
    FormBuilderReadonlyDisabled => (
        "form_builder.readonly_disabled",
        "Form editing disabled in Read-Only mode.",
        "Chỉnh sửa biểu mẫu bị vô hiệu hóa ở chế độ Chỉ Đọc."
    ),
    FormBuilderSecretExcluded => (
        "form_builder.secret_excluded",
        "Generic schema form is disabled for Secrets — use the masked Secrets tab.",
        "Biểu mẫu lược đồ không dùng cho Secret — hãy dùng thẻ Secrets đã che giá trị."
    ),
    FormBuilderEmptySchema => (
        "form_builder.empty_schema",
        "No editable OpenAPI v3 schema fields discovered for this kind.",
        "Không tìm thấy trường lược đồ OpenAPI v3 nào có thể chỉnh sửa cho loại tài nguyên này."
    ),

    // P1-3: Loopback HTTP/TLS Diagnostic Bench
    BenchDiagnosticTab => (
        "bench.diagnostic_tab",
        "HTTP/TLS Diagnostics",
        "Chẩn Đoán HTTP/TLS"
    ),
    BenchRunBtn => ("bench.run_btn", "Run Diagnostic", "Chạy Chẩn Đoán"),
    BenchUseTls => ("bench.use_tls", "Use TLS (HTTPS)", "Dùng TLS (HTTPS)"),
    BenchSniOverride => ("bench.sni_override", "SNI Server Name", "Tên Máy Chủ SNI"),
    BenchInsecureSkipVerify => (
        "bench.insecure_skip_verify",
        "Skip TLS cert verify (dev loopback only)",
        "Bỏ qua xác minh chứng chỉ TLS (chỉ loopback dev)"
    ),
    BenchDnsLabel => ("bench.dns_label", "DNS", "DNS"),
    BenchTcpLabel => ("bench.tcp_label", "TCP", "TCP"),
    BenchTlsLabel => ("bench.tls_label", "TLS", "TLS"),
    BenchTtfbLabel => ("bench.ttfb_label", "TTFB", "TTFB"),
    BenchCertSummary => (
        "bench.cert_summary",
        "TLS Certificate Summary",
        "Tóm Tắt Chứng Chỉ TLS"
    ),
    BenchResponseHeaders => (
        "bench.response_headers",
        "Response Headers (Redacted)",
        "Header Phản Hồi (Đã Ẩn Bí Mật)"
    ),
    BenchAirGapLoopbackNote => (
        "bench.air_gap_loopback_note",
        "Loopback only (127.0.0.1 / localhost / [::1]) — permitted in Air-Gapped mode; redirects are never followed.",
        "Chỉ loopback (127.0.0.1 / localhost / [::1]) — được phép trong chế độ Cách Ly Mạng; không bao giờ theo chuyển hướng."
    ),
    BenchLoopbackOnlyError => (
        "bench.loopback_only_error",
        "Blocked: diagnostic bench targets loopback addresses only.",
        "Đã chặn: công cụ chẩn đoán chỉ cho phép địa chỉ loopback."
    ),
    BenchCertVerified => ("bench.cert_verified", "Verified", "Đã xác minh"),
    BenchCertUnverified => ("bench.cert_unverified", "Unverified", "Chưa xác minh"),

    // P1-4: vCluster Sleep / DevPod Bridge
    LocalClustersVclusterSleep => (
        "local_clusters.vcluster_sleep",
        "Sleep",
        "Ngủ"
    ),
    LocalClustersVclusterWakeup => (
        "local_clusters.vcluster_wakeup",
        "Wake Up",
        "Đánh Thức"
    ),
    LocalClustersVclusterSleeping => (
        "local_clusters.vcluster_sleeping",
        "Sleeping",
        "Đang Ngủ"
    ),
    LocalClustersDevpodSection => (
        "local_clusters.devpod_section",
        "DevPod Workspaces",
        "Không Gian Làm Việc DevPod"
    ),
    LocalClustersDevpodUp => ("local_clusters.devpod_up", "Up", "Khởi Chạy"),
    LocalClustersDevpodStop => ("local_clusters.devpod_stop", "Stop", "Dừng"),
    LocalClustersDevpodSsh => ("local_clusters.devpod_ssh", "SSH", "SSH"),
    LocalClustersDevpodNotFound => (
        "local_clusters.devpod_not_found",
        "devpod CLI not detected on PATH.",
        "Chưa phát hiện CLI devpod trong PATH."
    ),
    LocalClustersDevpodEmpty => (
        "local_clusters.devpod_empty",
        "No DevPod workspaces discovered.",
        "Không tìm thấy không gian làm việc DevPod nào."
    ),
    LocalClustersConfirmActionPrompt => (
        "local_clusters.confirm_action_prompt",
        "Type {name} to confirm this action.",
        "Nhập {name} để xác nhận thao tác này."
    ),
    LocalClustersDevpodSshCopied => (
        "local_clusters.devpod_ssh_copied",
        "Copied devpod ssh command for terminal execution.",
        "Đã sao chép lệnh devpod ssh để chạy trong terminal."
    ),
    DevpodInvalidWorkspaceName => (
        "local_clusters.devpod_invalid_name",
        "Invalid DevPod workspace name (expected RFC 1123 label).",
        "Tên workspace DevPod không hợp lệ (cần nhãn RFC 1123)."
    ),

    // SEC-KC: Local Kubeconfig Permission Check (0600 warning — exact #185 / #201 wording!)
    KubeconfigPermBanner => (
        "kubeconfig_perms.banner",
        "Local security: {path} has permissions {mode} ({reason}) — consider running chmod 600 {cmd_path}.",
        "Bảo mật máy local: {path} đang có quyền {mode} ({reason}) — nên chạy chmod 600 {cmd_path}."
    ),
    KubeconfigPermBannerMany => (
        "kubeconfig_perms.banner_many",
        "Local security: {count} kubeconfig files have permissions wider than 0600 ({details}) — consider running {cmd}.",
        "Bảo mật máy local: {count} tệp kubeconfig đang có quyền quá rộng ({details}) — nên chạy {cmd}."
    ),
    KubeconfigPermCopyChmod => (
        "kubeconfig_perms.copy_chmod",
        "Copy chmod 600",
        "Sao chép chmod 600"
    ),
    KubeconfigPermCopyChmodAll => (
        "kubeconfig_perms.copy_chmod_all",
        "Copy chmod 600 (All)",
        "Sao chép chmod 600 (Tất cả)"
    ),
    KubeconfigPermDismiss => (
        "kubeconfig_perms.dismiss",
        "Dismiss",
        "Ẩn"
    ),
    KubeconfigPermOk => (
        "kubeconfig_perms.ok",
        "0600 OK",
        "An toàn (0600)"
    ),
    KubeconfigPermNa => (
        "kubeconfig_perms.na",
        "N/A (Windows)",
        "N/A (Windows)"
    ),
    KubeconfigPermUnreadable => (
        "kubeconfig_perms.unreadable",
        "Unreadable",
        "Không đọc được"
    ),
    KubeconfigPermTitle => (
        "kubeconfig_perms.title",
        "Kubeconfig File Permissions",
        "Quyền Truy Cập Tệp Kubeconfig"
    ),
    KubeconfigPermMoreCount => (
        "kubeconfig_perms.more_count",
        "+{count} more file(s)",
        "+{count} tệp khác"
    ),
    KubeconfigPermReasonWorldReadable => (
        "kubeconfig_perms.reason.world_readable",
        "world-readable",
        "mọi người đều đọc được"
    ),
    KubeconfigPermReasonWorldWritable => (
        "kubeconfig_perms.reason.world_writable",
        "world-writable",
        "mọi người đều ghi được"
    ),
    KubeconfigPermReasonGroupReadable => (
        "kubeconfig_perms.reason.group_readable",
        "group-readable",
        "nhóm đọc được"
    ),
    KubeconfigPermReasonGroupWritable => (
        "kubeconfig_perms.reason.group_writable",
        "group-writable",
        "nhóm ghi được"
    ),
    KubeconfigPermReasonOtherExec => (
        "kubeconfig_perms.reason.other_exec",
        "world-executable",
        "mọi người đều thực thi được"
    ),
    KubeconfigPermReasonGroupExec => (
        "kubeconfig_perms.reason.group_exec",
        "group-executable",
        "nhóm thực thi được"
    ),

    // =========================================================================
    // Tier 2 Views — Observability, Diagnostics & Capacity (13 views)
    // =========================================================================

    // Shared Tier 2 labels
    Tier2ExpandAll => ("common.expand_all", "Expand All", "Mở Rộng Tất Cả"),
    Tier2CollapseAll => ("common.collapse_all", "Collapse All", "Thu Gọn Tất Cả"),
    Tier2BarsView => ("common.bars_view", "Bars", "Thanh"),
    Tier2TilesView => ("common.tiles_view", "Tiles", "Ô"),
    Tier2AnalyzeBtn => ("common.analyze", "Analyze", "Phân Tích"),
    Tier2MoreCount => ("common.more_count", "+{count} more", "+{count} khác"),
    Tier2RestartsCount => ("common.restarts_count", "{count} restarts", "{count} lần khởi động lại"),
    Tier2RemediationLine => ("common.remediation_line", "Remediation: {text}", "Khắc phục: {text}"),
    Tier2NodeChip => ("common.node_chip", "node: {node}", "node: {node}"),
    Tier2PodChip => ("common.pod_chip", "Pod: {pod}", "Pod: {pod}"),
    Tier2NodesCap => ("common.kpi_nodes", "NODES", "NODE"),
    Tier2PodsCap => ("common.kpi_pods", "PODS", "POD"),
    Tier2HealthyCap => ("common.kpi_healthy", "HEALTHY", "ỔN ĐỊNH"),
    Tier2ErrorCap => ("common.kpi_error", "ERROR", "LỖI"),
    Tier2FindingsCap => ("common.kpi_findings", "FINDINGS", "PHÁT HIỆN"),
    Tier2CriticalCap => ("common.kpi_critical", "CRITICAL", "NGHIÊM TRỌNG"),
    Tier2WarningCap => ("common.kpi_warning", "WARNING", "CẢNH BÁO"),
    Tier2CapacityCap => ("common.kpi_capacity", "CAPACITY", "DUNG LƯỢNG"),
    Tier2StatusCap => ("common.kpi_status", "STATUS", "TRẠNG THÁI"),
    Tier2AtLimit => ("common.at_limit", "At Limit", "Chạm Ngưỡng"),
    CommonNoActiveCluster => (
        "common.no_active_cluster",
        "No active cluster selected.",
        "Chưa chọn cụm đang hoạt động."
    ),

    // xray.rs
    XraySubtitle => (
        "xray.subtitle",
        "Expandable ownerReferences & selector tree with health rollups and restart counts",
        "Cây ownerReferences & selector có thể mở rộng kèm tổng hợp trạng thái và số lần khởi động lại"
    ),
    XrayBuilding => (
        "xray.building",
        "Building XRay hierarchy tree…",
        "Đang dựng cây phân cấp XRay…"
    ),
    XrayEmptyTitle => ("xray.empty_title", "XRay Tree Empty", "Cây XRay Trống"),
    XrayEmptyDetail => (
        "xray.empty_detail",
        "Click Refresh or press `:xray` to build the resource ownership tree.",
        "Bấm Làm mới hoặc nhấn `:xray` để dựng cây sở hữu tài nguyên."
    ),
    XrayKpiWarnPending => ("xray.kpi_warn_pending", "WARN / PENDING", "CẢNH BÁO / CHỜ"),
    XrayTruncatedNote => (
        "xray.truncated_note",
        "… Showing first {shown} visible nodes of {total} total (collapse branches to inspect others)",
        "… Đang hiện {shown} trên {total} nút đầu tiên (thu gọn nhánh để xem các nút khác)"
    ),
    XrayOkRatio => ("xray.ok_ratio", "{ok}/{total} ok", "{ok}/{total} ổn"),

    // reachability.rs
    ReachabilitySubtitle => (
        "reachability.subtitle",
        "Zero-agent static evaluation of NetworkPolicy & CiliumNetworkPolicy rules",
        "Đánh giá tĩnh không agent cho quy tắc NetworkPolicy & CiliumNetworkPolicy"
    ),
    ReachabilityEvaluating => (
        "reachability.evaluating",
        "Evaluating network reachability matrix…",
        "Đang đánh giá ma trận kết nối mạng…"
    ),
    ReachabilityEmptyTitle => (
        "reachability.empty_title",
        "Reachability Matrix Not Evaluated",
        "Chưa Đánh Giá Ma Trận Kết Nối"
    ),
    ReachabilityEmptyDetail => (
        "reachability.empty_detail",
        "Click Refresh or press `:net` to compute source → destination workload verdicts.",
        "Bấm Làm mới hoặc nhấn `:net` để tính toán kết quả kết nối nguồn → đích."
    ),
    ReachabilityKpiNamespace => ("reachability.kpi_namespace", "NAMESPACE", "NAMESPACE"),
    ReachabilityKpiAllowed => ("reachability.kpi_allowed", "ALLOWED", "CHO PHÉP"),
    ReachabilityKpiIsolated => (
        "reachability.kpi_isolated",
        "ISOLATED / PARTIAL",
        "CÔ LẬP / MỘT PHẦN"
    ),
    ReachabilityKpiDenied => ("reachability.kpi_denied", "DENIED", "TỪ CHỐI"),
    ReachabilityAxisHeader => (
        "reachability.axis_header",
        "SRC ↓  \\  DST →",
        "NGUỒN ↓  \\  ĐÍCH →"
    ),
    ReachabilitySelf => ("reachability.self", "self", "chính nó"),
    ReachabilityCellAllow => ("reachability.cell_allow", "ALLOW", "CHO PHÉP"),
    ReachabilityCellIsolated => ("reachability.cell_isolated", "ISOLATED", "CÔ LẬP"),
    ReachabilityCellDeny => ("reachability.cell_deny", "DENY", "TỪ CHỐI"),
    ReachabilityExplanationTitle => (
        "reachability.explanation_title",
        "Policy Explanation: {src}  →  {dst}",
        "Giải Thích Chính Sách: {src}  →  {dst}"
    ),
    ReachabilityL4Ports => ("reachability.l4_ports", "L4 Ports: {ports}", "Cổng L4: {ports}"),
    ReachabilityAnyNone => ("reachability.any_none", "any / none", "bất kỳ / không"),
    ReachabilityL7Http => ("reachability.l7_http", "L7 HTTP: {rules}", "L7 HTTP: {rules}"),
    ReachabilityDefaultAllow => (
        "reachability.default_allow",
        "Matched Policies: default allow (no NetworkPolicy selects this workload pair).",
        "Chính sách khớp: mặc định cho phép (không có NetworkPolicy nào chọn cặp workload này)."
    ),
    ReachabilityMatchedPolicies => (
        "reachability.matched_policies",
        "Matched Policies:",
        "Chính sách khớp:"
    ),
    ReachabilityYamlBtn => ("reachability.yaml_btn", "YAML: {name}", "YAML: {name}"),

    // pvc_disk.rs
    PvcDiskSrcPromProxy => (
        "pvc_disk.src_prom_proxy",
        "Prometheus (Proxy)",
        "Prometheus (Proxy)"
    ),
    PvcDiskSrcKubelet => ("pvc_disk.src_kubelet", "KubeletStats", "KubeletStats"),
    PvcDiskSrcMetricsServer => (
        "pvc_disk.src_metrics_server",
        "MetricsServer",
        "MetricsServer"
    ),
    PvcDiskSrcReqLimits => (
        "pvc_disk.src_req_limits",
        "RequestsLimits",
        "RequestsLimits"
    ),
    PvcDiskLoading => (
        "pvc_disk.loading",
        "Loading mounted PVC disk usage…",
        "Đang tải mức dùng ổ đĩa PVC đã gắn…"
    ),
    PvcDiskEmpty => (
        "pvc_disk.empty",
        "No mounted PVC disk usage metrics collected yet. Click Refresh or run :dfpv.",
        "Chưa thu thập số liệu dung lượng PVC đã gắn. Bấm Làm mới hoặc chạy :dfpv."
    ),
    PvcDiskKpiVolumes => ("pvc_disk.kpi_volumes", "VOLUMES", "Ổ ĐĨA"),
    PvcDiskKpiCritical90 => (
        "pvc_disk.kpi_critical_90",
        "CRITICAL >=90%",
        "NGHIÊM TRỌNG >=90%"
    ),
    PvcDiskKpiWarning75 => (
        "pvc_disk.kpi_warning_75",
        "WARNING >=75%",
        "CẢNH BÁO >=75%"
    ),
    PvcDiskMissingRbac => (
        "pvc_disk.missing_rbac",
        "missing: get nodes/proxy or Prometheus metrics access",
        "thiếu quyền: get nodes/proxy hoặc truy cập số liệu Prometheus"
    ),
    PvcDiskNoUsageData => (
        "pvc_disk.no_usage_data",
        "No usage data",
        "Chưa có dữ liệu"
    ),
    PvcDiskThresholdCritical => (
        "pvc_disk.threshold_critical",
        "Critical >=90%",
        "Nghiêm trọng >=90%"
    ),
    PvcDiskThresholdWarning => (
        "pvc_disk.threshold_warning",
        "Warning >=75%",
        "Cảnh báo >=75%"
    ),
    PvcDiskCapChip => ("pvc_disk.cap_chip", "Cap: {val}", "Dung lượng: {val}"),
    PvcDiskNodeChip => ("pvc_disk.node_chip", "Node: {node}", "Node: {node}"),

    // what_if.rs
    WhatIfKpiRiskScore => ("what_if.kpi_risk_score", "RISK SCORE", "ĐIỂM RỦI RO"),
    WhatIfKpiSanitizer => ("what_if.kpi_sanitizer", "SANITIZER", "KIỂM TOÁN"),
    WhatIfKpiDownstream => ("what_if.kpi_downstream", "DOWNSTREAM", "BỊ ẢNH HƯỞNG"),
    WhatIfRiskScoreLine => (
        "what_if.risk_score_line",
        "Risk Score: {score}",
        "Điểm rủi ro: {score}"
    ),
    WhatIfSanitizerChip => (
        "what_if.sanitizer_chip",
        "Sanitizer: {val}",
        "Kiểm toán: {val}"
    ),
    WhatIfDownstreamAffected => (
        "what_if.downstream_affected",
        "{count} downstream affected",
        "{count} tài nguyên bị ảnh hưởng"
    ),
    WhatIfReadOnlySimBadge => (
        "what_if.readonly_sim_badge",
        "Read-Only In-Memory Simulation",
        "Mô Phỏng Chỉ Đọc Trong Bộ Nhớ"
    ),
    WhatIfNoDownstream => (
        "what_if.no_downstream",
        "No downstream resources are negatively impacted by this simulated change.",
        "Không có tài nguyên phụ thuộc nào bị ảnh hưởng tiêu cực bởi thay đổi mô phỏng này."
    ),
    WhatIfBeforeChip => ("what_if.before_chip", "Before: {val}", "Trước: {val}"),
    WhatIfAfterChip => ("what_if.after_chip", "After: {val}", "Sau: {val}"),
    WhatIfQuickScenarios => (
        "what_if.quick_scenarios",
        "Quick Scenarios:",
        "Kịch bản nhanh:"
    ),
    WhatIfPresetRisky => (
        "what_if.preset_risky",
        "Risky Privileged + Ingress",
        "Privileged + Ingress Rủi Ro"
    ),
    WhatIfPresetSafe => (
        "what_if.preset_safe",
        "Safe Hardened Deploy",
        "Deployment Bảo Mật An Toàn"
    ),
    WhatIfPresetScaleZero => (
        "what_if.preset_scale_zero",
        "Scale {name} -> 0",
        "Thu gọn {name} -> 0"
    ),
    WhatIfPresetDeleteNetpol => (
        "what_if.preset_delete_netpol",
        "Delete NetPol {name}",
        "Xóa NetPol {name}"
    ),
    WhatIfYamlManifestLabel => (
        "what_if.yaml_manifest_label",
        "What-If YAML Manifest",
        "Manifest YAML Mô Phỏng"
    ),
    WhatIfTargetResourceLabel => (
        "what_if.target_resource_label",
        "Target Cluster Resource:",
        "Tài nguyên cụm mục tiêu:"
    ),
    WhatIfSimulatedReplicasLabel => (
        "what_if.simulated_replicas_label",
        "Simulated Replicas:",
        "Số replica mô phỏng:"
    ),
    WhatIfEmptyTitle => (
        "what_if.empty_title",
        "Ready to simulate pre-flight impact",
        "Sẵn sàng mô phỏng tác động trước khi áp dụng"
    ),
    WhatIfEmptyDetail => (
        "what_if.empty_detail",
        "Paste a Kubernetes YAML manifest or choose a cluster resource above, then click Run Simulation.",
        "Dán manifest YAML Kubernetes hoặc chọn một tài nguyên cụm ở trên, sau đó bấm Chạy Mô Phỏng."
    ),

    // heatmap.rs
    HeatmapSubtitle => (
        "heatmap.subtitle",
        "{shown} {unit} shown · {pods} pods · {nodes} nodes · {group_by_label}: {group_by}",
        "Hiện {shown} {unit} · {pods} pod · {nodes} node · {group_by_label}: {group_by}"
    ),
    HeatmapNodesLower => ("heatmap.nodes_lower", "nodes", "node"),
    HeatmapPodsLower => ("heatmap.pods_lower", "pods", "pod"),
    HeatmapKpiNodesShown => ("heatmap.kpi_nodes_shown", "NODES SHOWN", "NODE HIỂN THỊ"),
    HeatmapKpiPodsShown => ("heatmap.kpi_pods_shown", "PODS SHOWN", "POD HIỂN THỊ"),
    HeatmapKpiGroups => ("heatmap.kpi_groups", "GROUPS", "NHÓM"),
    HeatmapKpiNonHealthy => ("heatmap.kpi_non_healthy", "NON-HEALTHY", "BẤT THƯỜNG"),
    HeatmapLabelKeyPlaceholder => (
        "heatmap.label_key_placeholder",
        "label key (default: app)",
        "khóa nhãn (mặc định: app)"
    ),
    HeatmapLabelKeyA11y => (
        "heatmap.label_key_a11y",
        "Heatmap Label Key",
        "Khóa Nhãn Bản Đồ Nhiệt"
    ),
    HeatmapEmptyNodesTitle => (
        "heatmap.empty_nodes_title",
        "No Nodes Loaded",
        "Chưa Tải Node"
    ),
    HeatmapEmptyPodsTitle => (
        "heatmap.empty_pods_title",
        "No Matching Pods",
        "Không Có Pod Phù Hợp"
    ),
    HeatmapEmptyNodesDetail => (
        "heatmap.empty_nodes_detail",
        "Connect to a cluster to visualize Node tiles.",
        "Kết nối tới cụm để trực quan hóa các ô Node."
    ),
    HeatmapEmptyPodsDetail => (
        "heatmap.empty_pods_detail",
        "Connect to a cluster or broaden the active Namespace filter to visualize Pod tiles.",
        "Kết nối tới cụm hoặc mở rộng bộ lọc Namespace để trực quan hóa các ô Pod."
    ),
    HeatmapOpenWorkloads => (
        "heatmap.open_workloads",
        "Open Workloads",
        "Mở Workloads"
    ),
    HeatmapColGroup => ("heatmap.col_group", "GROUP", "NHÓM"),
    HeatmapColResource => ("heatmap.col_resource", "RESOURCE", "TÀI NGUYÊN"),
    HeatmapColMetricStatus => (
        "heatmap.col_metric_status",
        "METRIC / STATUS",
        "SỐ LIỆU / TRẠNG THÁI"
    ),
    HeatmapShow120 => ("heatmap.show_120", "Show 120", "Hiện 120"),
    HeatmapNonHealthyCount => (
        "heatmap.non_healthy_count",
        "{count} non-healthy",
        "{count} bất thường"
    ),
    HeatmapInspectNode => ("heatmap.inspect_node", "Inspect Node", "Xem Node"),

    // traces.rs
    TracesGrpcChip => ("traces.grpc_chip", "gRPC {addr}:{port}", "gRPC {addr}:{port}"),
    TracesHttpChip => (
        "traces.http_chip",
        "HTTP {addr}:{port}/v1/traces",
        "HTTP {addr}:{port}/v1/traces"
    ),
    TracesBufferChip => (
        "traces.buffer_chip",
        "Buffer {buffered}/{max} spans",
        "Bộ đệm {buffered}/{max} span"
    ),
    TracesStatsChip => (
        "traces.stats_chip",
        "gRPC req: {grpc} · HTTP req: {http} · Dropped: {dropped}",
        "gRPC req: {grpc} · HTTP req: {http} · Đã bỏ: {dropped}"
    ),
    TracesGrpcPortLabel => (
        "traces.grpc_port_label",
        "gRPC Port (127.0.0.1)",
        "Cổng gRPC (127.0.0.1)"
    ),
    TracesHttpPortLabel => (
        "traces.http_port_label",
        "HTTP Port (127.0.0.1)",
        "Cổng HTTP (127.0.0.1)"
    ),
    TracesRingCapLabel => (
        "traces.ring_cap_label",
        "Ring Cap (spans)",
        "Giới Hạn Vòng (span)"
    ),
    TracesPortsValidationErr => (
        "traces.ports_validation_err",
        "gRPC and HTTP ports must be distinct integers in 1024..=65535.",
        "Cổng gRPC và HTTP phải là hai số nguyên khác nhau trong khoảng 1024..=65535."
    ),
    TracesKpiTraces => ("traces.kpi_traces", "TRACES", "TRACE"),
    TracesKpiSpans => ("traces.kpi_spans", "SPANS", "SPAN"),
    TracesKpiErrorRate => ("traces.kpi_error_rate", "ERROR RATE", "TỶ LỆ LỖI"),
    TracesAllDur => ("traces.all_dur", "All dur", "Mọi thời lượng"),
    TracesListTitle => ("traces.list_title", "Traces ({count})", "Traces ({count})"),
    TracesListHint => (
        "traces.list_hint",
        "Click a trace to inspect span waterfall",
        "Chọn một trace để xem biểu đồ thác span"
    ),
    TracesRowMeta => (
        "traces.row_meta",
        "trace:{tid} · {count} {unit} · {services}",
        "trace:{tid} · {count} {unit} · {services}"
    ),
    TracesErrChip => ("traces.err_chip", "{count} err", "{count} lỗi"),
    TracesWaterfallTitle => (
        "traces.waterfall_title",
        "Span Waterfall — {op} ({dur})",
        "Biểu Đồ Thác Span — {op} ({dur})"
    ),
    TracesTraceIdChip => ("traces.trace_id_chip", "Trace ID: {id}", "Trace ID: {id}"),
    TracesStatusUnset => ("traces.status_unset", "UNSET", "CHƯA ĐẶT"),
    TracesDurationChip => (
        "traces.duration_chip",
        "Total {total} · Self {self_dur}",
        "Tổng {total} · Tự thân {self_dur}"
    ),
    TracesCriticalPath => ("traces.critical_path", "Critical Path", "Đường Găng"),
    TracesJumpPod => ("traces.jump_pod", "Jump to Pod: {pod}", "Đi tới Pod: {pod}"),
    TracesJumpService => (
        "traces.jump_service",
        "Jump to Service: {svc}",
        "Đi tới Service: {svc}"
    ),
    TracesSpanDetailTitle => (
        "traces.span_detail_title",
        "Span Detail: {op} ({svc})",
        "Chi Tiết Span: {op} ({svc})"
    ),
    TracesFieldSpanId => ("traces.field_span_id", "Span ID", "Span ID"),
    TracesFieldParentSpan => ("traces.field_parent_span", "Parent Span", "Span Cha"),
    TracesFieldStatusMsg => ("traces.field_status_msg", "Status Msg", "Thông Điệp"),
    TracesEventsTitle => ("traces.events_title", "Events ({count})", "Sự Kiện ({count})"),

    // dns_probe.rs
    DnsProbeLoading => (
        "dns_probe.loading",
        "Running static DNS & connectivity probe…",
        "Đang chạy kiểm tra tĩnh DNS & kết nối…"
    ),
    DnsProbeClusterDnsTitle => (
        "dns_probe.cluster_dns_title",
        "Cluster DNS ({provider})",
        "DNS Cụm ({provider})"
    ),
    DnsProbePodsReadyChip => (
        "dns_probe.pods_ready_chip",
        "Pods {ready}/{total} Ready",
        "Pod {ready}/{total} Sẵn sàng"
    ),
    DnsProbeRestartsChip => (
        "dns_probe.restarts_chip",
        "Restarts: {count}",
        "Khởi động lại: {count}"
    ),
    DnsProbeClusterIpChip => (
        "dns_probe.cluster_ip_chip",
        "ClusterIP: {ip}",
        "ClusterIP: {ip}"
    ),
    DnsProbeEndpointsChip => (
        "dns_probe.endpoints_chip",
        "Endpoints: {count}",
        "Endpoints: {count}"
    ),
    DnsProbeHaReady => (
        "dns_probe.ha_ready",
        "HA Ready (2+ pods)",
        "Sẵn sàng HA (2+ pod)"
    ),
    DnsProbeSingleReplica => (
        "dns_probe.single_replica",
        "Single replica (no HA)",
        "Chỉ 1 replica (không HA)"
    ),
    DnsProbeExternalNameAdv => (
        "dns_probe.external_name_adv",
        "ExternalName advisory",
        "Lưu ý ExternalName"
    ),
    DnsProbeHeadlessAdv => (
        "dns_probe.headless_adv",
        "Headless advisory",
        "Lưu ý Headless"
    ),
    DnsProbeHaPolicyAdv => (
        "dns_probe.ha_policy_adv",
        "HA policy advisory",
        "Lưu ý chính sách HA"
    ),
    DnsProbeKpiDegraded => ("dns_probe.kpi_degraded", "DEGRADED", "SUY GIẢM"),
    DnsProbeKpiBroken => ("dns_probe.kpi_broken", "BROKEN", "LỖI KẾT NỐI"),
    DnsProbeKpiNdots => ("dns_probe.kpi_ndots", "NDOTS CHECKED", "ĐÃ KIỂM TRA NDOTS"),
    DnsProbeMatrixTitle => (
        "dns_probe.matrix_title",
        "Service → Endpoints → NetworkPolicy → Pod Matrix ({count})",
        "Ma Trận Service → Endpoints → NetworkPolicy → Pod ({count})"
    ),
    DnsProbeNoServices => (
        "dns_probe.no_services",
        "No Services match the current filter.",
        "Không có Service nào khớp với bộ lọc hiện tại."
    ),
    DnsProbePodsRatio => (
        "dns_probe.pods_ratio",
        "Pods {ready}/{total}",
        "Pod {ready}/{total}"
    ),
    DnsProbeEpRatio => (
        "dns_probe.ep_ratio",
        "EP {ready} R / {not_ready} NR",
        "EP {ready} R / {not_ready} NR"
    ),
    DnsProbeSelectorMismatch => (
        "dns_probe.selector_mismatch",
        "Selector Mismatch",
        "Lệch Selector"
    ),
    DnsProbeDiagnosisTitle => (
        "dns_probe.diagnosis_title",
        "Diagnosis: {ns}/{name}",
        "Chẩn Đoán: {ns}/{name}"
    ),
    DnsProbeFieldPorts => ("dns_probe.field_ports", "Ports", "Cổng"),
    DnsProbeFieldDiagnosis => ("dns_probe.field_diagnosis", "Diagnosis", "Chẩn Đoán"),
    DnsProbeFieldRemediation => ("dns_probe.field_remediation", "Remediation", "Khắc Phục"),
    DnsProbeNdotsTitle => (
        "dns_probe.ndots_title",
        "Pod ndots & Search Domain Diagnostics ({count})",
        "Chẩn Đoán ndots & Miền Tìm Kiếm Của Pod ({count})"
    ),
    DnsProbeFindingsTitle => (
        "dns_probe.findings_title",
        "DNS & Connectivity Findings ({count})",
        "Phát Hiện DNS & Kết Nối ({count})"
    ),
    DnsProbeNoFindings => (
        "dns_probe.no_findings",
        "No DNS or connectivity issues detected.",
        "Không phát hiện sự cố DNS hoặc kết nối nào."
    ),
    DnsProbeBlockedReadOnly => (
        "dns_probe.blocked_read_only",
        "Blocked by Read-Only Lock",
        "Bị Chặn Bởi Khóa Chỉ Đọc"
    ),
    DnsProbeSafetyGated => (
        "dns_probe.safety_gated",
        "SafetyGuard Gated",
        "Kiểm Soát Bởi SafetyGuard"
    ),
    DnsProbeTargetHostLabel => (
        "dns_probe.target_host_label",
        "Target Host / FQDN",
        "Host Mục Tiêu / FQDN"
    ),
    DnsProbeTcpPortPlaceholder => (
        "dns_probe.tcp_port_placeholder",
        "8080 (optional)",
        "8080 (tùy chọn)"
    ),
    DnsProbeTcpPortLabel => ("dns_probe.tcp_port_label", "TCP Port", "Cổng TCP"),
    DnsProbeDebugImageLabel => (
        "dns_probe.debug_image_label",
        "Debug Image",
        "Image Gỡ Lỗi"
    ),
    DnsProbeProdConfirmPlaceholder => (
        "dns_probe.prod_confirm_placeholder",
        "Type exact Target Host to confirm Production ephemeral probe",
        "Nhập chính xác Host Mục Tiêu để xác nhận kiểm tra tạm trên Sản xuất"
    ),
    DnsProbeProdConfirmLabel => (
        "dns_probe.prod_confirm_label",
        "Production SafetyGuard Confirmation",
        "Xác Nhận SafetyGuard Cụm Sản Xuất"
    ),
    DnsProbeConfirmChecked => (
        "dns_probe.confirm_checked",
        "[x] Confirmed: Spawn & Auto-Delete Ephemeral Debug Pod",
        "[x] Đã xác nhận: Tạo & Tự Động Xóa Pod Gỡ Lỗi Tạm"
    ),
    DnsProbeConfirmUnchecked => (
        "dns_probe.confirm_unchecked",
        "[ ] Confirm: Spawn & Auto-Delete Ephemeral Debug Pod",
        "[ ] Xác nhận: Tạo & Tự Động Xóa Pod Gỡ Lỗi Tạm"
    ),
    DnsProbeDnsResolved => ("dns_probe.dns_resolved", "DNS Resolved", "Phân Giải DNS Thành Công"),
    DnsProbeDnsFailed => ("dns_probe.dns_failed", "DNS Failed", "Phân Giải DNS Thất Bại"),
    DnsProbeTcpReachable => ("dns_probe.tcp_reachable", "Reachable", "Kết nối được"),
    DnsProbeTcpNotTested => ("dns_probe.tcp_not_tested", "Not Tested", "Chưa kiểm tra"),
    DnsProbeCleanedUp => (
        "dns_probe.cleaned_up",
        "Ephemeral Pod Cleaned Up",
        "Đã Dọn Dẹp Pod Tạm"
    ),
    DnsProbeCleanupPending => (
        "dns_probe.cleanup_pending",
        "Cleanup Pending",
        "Đang Chờ Dọn Dẹp"
    ),
    DnsProbeFieldProbePod => ("dns_probe.field_probe_pod", "Probe Pod", "Pod Kiểm Tra"),

    // autoscaling.rs
    AutoscalingSubtitle => (
        "autoscaling.subtitle",
        "KEDA · HPA · Karpenter · VPA · Cluster Autoscaler",
        "KEDA · HPA · Karpenter · VPA · Cluster Autoscaler"
    ),
    AutoscalingConnectHint => (
        "autoscaling.connect_hint",
        "Select a cluster to inspect KEDA, HPA, Karpenter, VPA, and Cluster Autoscaler health.",
        "Chọn một cụm để kiểm tra tình trạng KEDA, HPA, Karpenter, VPA và Cluster Autoscaler."
    ),
    AutoscalingLoading => (
        "autoscaling.loading",
        "Loading autoscaling snapshot…",
        "Đang tải ảnh chụp tự động co giãn…"
    ),
    AutoscalingEmpty => (
        "autoscaling.empty",
        "No autoscaling snapshot collected yet. Click Refresh to scan scaling resources.",
        "Chưa thu thập ảnh chụp tự động co giãn. Bấm Làm mới để quét tài nguyên co giãn."
    ),
    AutoscalingNoTelemetry => (
        "autoscaling.no_telemetry",
        "No operator telemetry",
        "Chưa có số liệu operator"
    ),
    AutoscalingNoNodePools => (
        "autoscaling.no_node_pools",
        "No Karpenter NodePools or node pools discovered yet.",
        "Chưa phát hiện Karpenter NodePool hoặc nhóm node nào."
    ),
    AutoscalingNodesMax => (
        "autoscaling.nodes_max",
        "Nodes: {ready}/{total} (max {max})",
        "Node: {ready}/{total} (tối đa {max})"
    ),
    AutoscalingNodes => (
        "autoscaling.nodes",
        "Nodes: {ready}/{total}",
        "Node: {ready}/{total}"
    ),
    AutoscalingCpuLimit => (
        "autoscaling.cpu_limit",
        "CPU: {used}/{limit} cores",
        "CPU: {used}/{limit} nhân"
    ),
    AutoscalingCpu => (
        "autoscaling.cpu",
        "CPU: {used} cores",
        "CPU: {used} nhân"
    ),
    AutoscalingMemLimit => (
        "autoscaling.mem_limit",
        "Mem: {used} / {limit}",
        "RAM: {used} / {limit}"
    ),
    AutoscalingMem => ("autoscaling.mem", "Mem: {used}", "RAM: {used}"),
    AutoscalingCpuReq => ("autoscaling.cpu_req", "CPU Req", "CPU Yêu cầu"),
    AutoscalingExpiringSoon => (
        "autoscaling.expiring_soon",
        "{count} expiring soon",
        "{count} sắp hết hạn"
    ),
    AutoscalingDriftedCount => (
        "autoscaling.drifted_count",
        "{count} drifted",
        "{count} sai lệch"
    ),
    AutoscalingNotReadyCount => (
        "autoscaling.not_ready_count",
        "{count} not ready",
        "{count} chưa sẵn sàng"
    ),
    AutoscalingWarningsOnlyOn => (
        "autoscaling.warnings_only_on",
        "Warnings Only: ON",
        "Chỉ Cảnh Báo: BẬT"
    ),
    AutoscalingWarningsOnlyOff => (
        "autoscaling.warnings_only_off",
        "Warnings Only: OFF",
        "Chỉ Cảnh Báo: TẮT"
    ),
    AutoscalingNoEvents => (
        "autoscaling.no_events",
        "No scaling events match the current filter.",
        "Không có sự kiện co giãn nào khớp bộ lọc hiện tại."
    ),

    // promql.rs
    PromqlTabExplorer => ("promql.tab_explorer", "Explorer", "Khám Phá"),
    PromqlTabKubelet => (
        "promql.tab_kubelet",
        "Kubelet / PSI / CFS",
        "Kubelet / PSI / CFS"
    ),
    PromqlSubtitle => (
        "promql.subtitle",
        "Ad-hoc PromQL over API Proxy or external Prometheus/Mimir, Alerts, PSI/CFS & OOMKill stats",
        "Truy vấn PromQL trực tiếp qua API Proxy hoặc Prometheus/Mimir ngoài, Cảnh báo, PSI/CFS & OOMKill"
    ),
    PromqlCursorSyncLabel => (
        "promql.cursor_sync_label",
        "Time-Cursor Sync (Metrics ↔ Timeline ↔ Logs):",
        "Đồng Bộ Mốc Thời Gian (Số liệu ↔ Dòng thời gian ↔ Nhật ký):"
    ),
    PromqlCursorPinned => (
        "promql.cursor_pinned",
        "Pinned {ts}",
        "Đã ghim {ts}"
    ),
    PromqlCursorLive => ("promql.cursor_live", "Live (now)", "Trực tiếp (bây giờ)"),
    PromqlCursorNow => ("promql.cursor_now", "now", "hiện tại"),
    PromqlExprLabel => (
        "promql.expr_label",
        "PromQL Expression",
        "Biểu Thức PromQL"
    ),
    PromqlWindowLabel => ("promql.window_label", "Window:", "Khoảng:"),
    PromqlStepLabel => ("promql.step_label", "Step:", "Bước:"),
    PromqlSnippetNameLabel => (
        "promql.snippet_name_label",
        "PromQL Snippet Name",
        "Tên Mẫu PromQL"
    ),
    PromqlDeleteSnippetA11y => (
        "promql.delete_snippet_a11y",
        "Delete snippet {name}",
        "Xóa mẫu {name}"
    ),
    PromqlResultTitle => (
        "promql.result_title",
        "Result ({count} series)",
        "Kết Quả ({count} chuỗi)"
    ),
    PromqlZeroSamples => ("promql.zero_samples", "0 samples", "0 mẫu"),
    PromqlLiveSamples => ("promql.live_samples", "live", "trực tiếp"),
    PromqlChartLabel => (
        "promql.chart_label",
        "PromQL query time series",
        "Chuỗi thời gian truy vấn PromQL"
    ),
    PromqlChartNormLabel => (
        "promql.chart_norm_label",
        "PromQL query time series (normalized %)",
        "Chuỗi thời gian truy vấn PromQL (chuẩn hóa %)"
    ),
    PromqlPeakNorm => (
        "promql.peak_norm",
        "{label} (peak-norm)",
        "{label} (chuẩn đỉnh)"
    ),
    PromqlLoading => (
        "promql.loading",
        "Loading PromQL metrics…",
        "Đang tải số liệu PromQL…"
    ),
    PromqlEmptyTitle => (
        "promql.empty_title",
        "Run a PromQL Query",
        "Chạy Truy Vấn PromQL"
    ),
    PromqlEmptyDetail => (
        "promql.empty_detail",
        "Pick a saved snippet from promql.toml or enter an expression above.",
        "Chọn một mẫu đã lưu từ promql.toml hoặc nhập biểu thức ở trên."
    ),
    PromqlNoAlertsTitle => (
        "promql.no_alerts_title",
        "No Active Alerts",
        "Không Có Cảnh Báo Đang Hoạt Động"
    ),
    PromqlNoAlertsDetail => (
        "promql.no_alerts_detail",
        "Prometheus reported zero firing or pending alerts for this cluster.",
        "Prometheus ghi nhận không có cảnh báo đang kích hoạt hoặc chờ xử lý trên cụm này."
    ),
    PromqlFetchNode => ("promql.fetch_node", "Fetch {node}", "Lấy {node}"),
    PromqlNoKubeletTitle => (
        "promql.no_kubelet_title",
        "No Kubelet Stats Loaded",
        "Chưa Tải Thống Kê Kubelet"
    ),
    PromqlNoKubeletDetail => (
        "promql.no_kubelet_detail",
        "Select a node above to poll root filesystem, PVC bytes/inodes, CPU CFS throttling & PSI contention.",
        "Chọn một node ở trên để lấy số liệu hệ thống tệp gốc, byte/inode PVC, giới hạn CPU CFS & tranh chấp PSI."
    ),
    PromqlInodesChip => ("promql.inodes_chip", "Inodes {pct}%", "Inodes {pct}%"),
    PromqlPidsChip => (
        "promql.pids_chip",
        "PIDs {cur}/{max} ({pct}%)",
        "PID {cur}/{max} ({pct}%)"
    ),
    PromqlGpuUtilChip => ("promql.gpu_util_chip", "GPU Util {pct}%", "Tải GPU {pct}%"),
    PromqlRootFsLine => (
        "promql.root_fs_line",
        "Root FS: {used} / {cap} ({pct}%)",
        "Hệ thống tệp gốc: {used} / {cap} ({pct}%)"
    ),
    PromqlCpuPsiFull => (
        "promql.cpu_psi_full",
        "CPU PSI full {val}%",
        "CPU PSI full {val}%"
    ),
    PromqlMemPsiFull => (
        "promql.mem_psi_full",
        "MEM PSI full {val}%",
        "RAM PSI full {val}%"
    ),
    PromqlNetErrLine => (
        "promql.net_err_line",
        "Net Rx {rx} / Tx {tx} (err {rx_err}/{tx_err})",
        "Mạng Rx {rx} / Tx {tx} (lỗi {rx_err}/{tx_err})"
    ),
    PromqlNetLine => (
        "promql.net_line",
        "Net Rx {rx} / Tx {tx}",
        "Mạng Rx {rx} / Tx {tx}"
    ),
    PromqlGpuVramTotal => (
        "promql.gpu_vram_total",
        "GPU VRAM: {used} / {total} ({pct}%)",
        "VRAM GPU: {used} / {total} ({pct}%)"
    ),
    PromqlGpuVramUsed => (
        "promql.gpu_vram_used",
        "GPU VRAM used: {used}",
        "VRAM GPU đang dùng: {used}"
    ),
    PromqlCfsThrottle => (
        "promql.cfs_throttle",
        "CFS throttle {val}%",
        "Giới hạn CFS {val}%"
    ),
    PromqlCfsThrottleNa => (
        "promql.cfs_throttle_na",
        "CFS throttle N/A",
        "Giới hạn CFS N/A"
    ),
    PromqlPsiVal => ("promql.psi_val", "PSI {kind} {val}", "PSI {kind} {val}"),
    PromqlPsiNa => ("promql.psi_na", "PSI {kind} N/A", "PSI {kind} N/A"),

    // device_resources.rs (dra.*)
    DraSubtitle => (
        "dra.subtitle",
        "resource.k8s.io · NVIDIA / AMD / Intel / Gaudi / Neuron / TPU",
        "resource.k8s.io · NVIDIA / AMD / Intel / Gaudi / Neuron / TPU"
    ),
    DraConnectHint => (
        "dra.connect_hint",
        "Select a cluster to inspect extended GPUs and Kubernetes DRA resources.",
        "Chọn một cụm để kiểm tra GPU mở rộng và tài nguyên DRA Kubernetes."
    ),
    DraLoading => (
        "dra.loading",
        "Loading device resources…",
        "Đang tải tài nguyên thiết bị…"
    ),
    DraEmpty => (
        "dra.empty",
        "No Device Resources snapshot collected yet. Click Refresh to scan accelerators and DRA objects.",
        "Chưa thu thập ảnh chụp tài nguyên thiết bị. Bấm Làm mới để quét bộ tăng tốc và đối tượng DRA."
    ),
    DraApiVer => ("dra.api_ver", "DRA API: {ver}", "DRA API: {ver}"),
    DraApiNotDetected => (
        "dra.api_not_detected",
        "DRA API: not detected",
        "DRA API: chưa phát hiện"
    ),
    DraNodesChip => ("dra.nodes_chip", "Nodes: {count}", "Node: {count}"),
    DraSlicesChip => ("dra.slices_chip", "Slices: {count}", "Slice: {count}"),
    DraClassesChip => ("dra.classes_chip", "Classes: {count}", "Class: {count}"),
    DraMatrixTitle => (
        "dra.matrix_title",
        "Node Accelerator & DRA Matrix",
        "Ma Trận Bộ Tăng Tốc & DRA Theo Node"
    ),
    DraNoAccelNodes => (
        "dra.no_accel_nodes",
        "No nodes with extended accelerators or DRA slices detected.",
        "Không phát hiện node nào có bộ tăng tốc mở rộng hoặc DRA slice."
    ),
    DraAccelChip => (
        "dra.accel_chip",
        "{name}: {req}/{alloc} (cap {cap})",
        "{name}: {req}/{alloc} (tối đa {cap})"
    ),
    DraSliceCountChip => (
        "dra.slice_count_chip",
        "DRA {alloc}/{total} · {slices} slice(s)",
        "DRA {alloc}/{total} · {slices} slice"
    ),
    DraNoAccelerators => (
        "dra.no_accelerators",
        "No accelerators",
        "Không có bộ tăng tốc"
    ),
    DraStateAllocated => ("dra.state_allocated", "Allocated", "Đã Cấp Phát"),
    DraStateInUse => ("dra.state_in_use", "In Use", "Đang Sử Dụng"),
    DraStateOrphaned => ("dra.state_orphaned", "Orphaned", "Mồ Côi"),
    DraNoClaims => (
        "dra.no_claims",
        "No resource.k8s.io ResourceClaim objects found in the selected scope.",
        "Không tìm thấy đối tượng resource.k8s.io ResourceClaim trong phạm vi đã chọn."
    ),
    DraDevCount => ("dra.dev_count", "{count} dev", "{count} thiết bị"),
    DraDriverChip => ("dra.driver_chip", "driver: {val}", "driver: {val}"),
    DraPoolChip => ("dra.pool_chip", "pool: {val}", "pool: {val}"),
    DraClassChip => ("dra.class_chip", "class: {val}", "class: {val}"),
    DraNoTemplates => (
        "dra.no_templates",
        "No resource.k8s.io ResourceClaimTemplate objects found.",
        "Không tìm thấy đối tượng resource.k8s.io ResourceClaimTemplate."
    ),
    DraRequestsChip => (
        "dra.requests_chip",
        "requests: {count}",
        "yêu cầu: {count}"
    ),
    DraModeChip => ("dra.mode_chip", "mode: {val}", "chế độ: {val}"),
    DraNoClasses => (
        "dra.no_classes",
        "No resource.k8s.io DeviceClass objects found.",
        "Không tìm thấy đối tượng resource.k8s.io DeviceClass."
    ),
    DraSelectorsChip => (
        "dra.selectors_chip",
        "selectors: {count}",
        "selector: {count}"
    ),
    DraDriversEmpty => ("dra.drivers_empty", "drivers: —", "driver: —"),
    DraNoSlices => (
        "dra.no_slices",
        "No resource.k8s.io ResourceSlice objects found.",
        "Không tìm thấy đối tượng resource.k8s.io ResourceSlice."
    ),
    DraAllNodes => ("dra.all_nodes", "All Nodes", "Tất cả Node"),
    DraUnspecifiedNode => (
        "dra.unspecified_node",
        "Unspecified Node",
        "Node chưa xác định"
    ),
    DraDevFree => ("dra.dev_free", "{name} (free)", "{name} (trống)"),
    DraClaimFallback => ("dra.claim_fallback", "Claim", "Claim"),

    // capacity.rs
    CapacitySubtitle => (
        "capacity.subtitle",
        "Collapsible Capacity tree, VPA/FinOps rightsizing patches, PDB guardrails & OpenCost allocation",
        "Cây dung lượng thu gọn được, bản vá tối ưu VPA/FinOps, bảo vệ PDB & phân bổ chi phí OpenCost"
    ),
    CapacityComputing => (
        "capacity.computing",
        "Computing capacity matrix…",
        "Đang tính toán ma trận dung lượng…"
    ),
    CapacityEmptyTitle => (
        "capacity.empty_title",
        "Capacity Matrix Not Computed",
        "Chưa Tính Toán Ma Trận Dung Lượng"
    ),
    CapacityEmptyDetail => (
        "capacity.empty_detail",
        "Click Refresh to compute cluster resource headroom and rightsizing estimates.",
        "Bấm Làm mới để tính toán biên dự phòng tài nguyên cụm và ước tính tối ưu cỡ."
    ),
    CapacityKpiTracked => (
        "capacity.kpi_tracked",
        "TRACKED ENTITIES",
        "ĐỐI TƯỢNG THEO DÕI"
    ),
    CapacityKpiOverprov => (
        "capacity.kpi_overprov",
        "OVERPROVISIONED",
        "CẤP PHÁT DƯ"
    ),
    CapacityKpiOomRisk => ("capacity.kpi_oom_risk", "OOM RISK", "NGUY CƠ OOM"),
    CapacityKpiSavings => (
        "capacity.kpi_savings",
        "EST. MONTHLY SAVINGS",
        "TIẾT KIỆM THÁNG ƯỚC TÍNH"
    ),
    CapacityLegendActual => ("capacity.legend_actual", "Actual", "Thực tế"),
    CapacityLegendRequests => ("capacity.legend_requests", "Requests", "Yêu cầu"),
    CapacityLegendLimits => ("capacity.legend_limits", "Limits", "Giới hạn"),
    CapacityColEntity => ("capacity.col_entity", "ENTITY", "ĐỐI TƯỢNG"),
    CapacityColLevel => ("capacity.col_level", "LEVEL", "CẤP"),
    CapacityColCpuTriplet => (
        "capacity.col_cpu_triplet",
        "CPU (ACT / REQ / LIM)",
        "CPU (THỰC / YÊU / GIỚI)"
    ),
    CapacityColMemTriplet => (
        "capacity.col_mem_triplet",
        "MEM (ACT / REQ / LIM)",
        "RAM (THỰC / YÊU / GIỚI)"
    ),
    CapacityStatusOomRisk => ("capacity.status_oom_risk", "OOM Risk", "Nguy Cơ OOM"),
    CapacityStatusOverprov => (
        "capacity.status_overprov",
        "Overprovisioned",
        "Cấp Phát Dư"
    ),
    CapacityExpandNode => ("capacity.expand_node", "Expand {name}", "Mở rộng {name}"),
    CapacityCollapseNode => (
        "capacity.collapse_node",
        "Collapse {name}",
        "Thu gọn {name}"
    ),
    CapacityPodsRatio => (
        "capacity.pods_ratio",
        "{count}/{max} pods",
        "{count}/{max} pod"
    ),
    CapacityPodsCount => ("capacity.pods_count", "{count} pods", "{count} pod"),
    CapacityGpusCount => ("capacity.gpus_count", "{count} GPUs", "{count} GPU"),
    CapacityCpuPctAlloc => (
        "capacity.cpu_pct_alloc",
        "CPU {pct}% of Alloc",
        "CPU {pct}% khả dụng"
    ),
    CapacityCpuHeadroom => (
        "capacity.cpu_headroom",
        "CPU Headroom {val}",
        "Dự phòng CPU {val}"
    ),
    CapacityMemPctAlloc => (
        "capacity.mem_pct_alloc",
        "Mem {pct}% of Alloc",
        "RAM {pct}% khả dụng"
    ),
    CapacityMemHeadroom => (
        "capacity.mem_headroom",
        "Mem Headroom {val}",
        "Dự phòng RAM {val}"
    ),
    CapacityBarDetail => (
        "capacity.bar_detail",
        "act {act} · req {req} · lim {lim}",
        "thực {act} · yêu {req} · giới {lim}"
    ),
    CapacityComputeRightsizing => (
        "capacity.compute_rightsizing",
        "Compute Rightsizing",
        "Tính Toán Tối Ưu Cỡ"
    ),
    CapacityNoRightsizingTitle => (
        "capacity.no_rightsizing_title",
        "No Rightsizing Recommendations Yet",
        "Chưa Có Đề Xuất Tối Ưu Cỡ"
    ),
    CapacityNoRightsizingDetail => (
        "capacity.no_rightsizing_detail",
        "Click Compute Rightsizing to analyze requests, VPA targets, PDB protection & single-replica risk.",
        "Bấm Tính Toán Tối Ưu Cỡ để phân tích yêu cầu, mục tiêu VPA, bảo vệ PDB và rủi ro một replica."
    ),
    CapacitySingleReplicaRisk => (
        "capacity.single_replica_risk",
        "Single-Replica Risk",
        "Rủi Ro Một Replica"
    ),
    CapacityPdbProtected => (
        "capacity.pdb_protected",
        "PDB Protected",
        "Có Bảo Vệ PDB"
    ),
    CapacityNoPdb => ("capacity.no_pdb", "No PDB", "Không Có PDB"),
    CapacityPreviewPatch => (
        "capacity.preview_patch",
        "Preview Patch",
        "Xem Trước Bản Vá"
    ),
    CapacityRightsizingPatchLabel => (
        "capacity.rightsizing_patch_label",
        "Rightsizing Patch",
        "Bản Vá Tối Ưu Cỡ"
    ),
    CapacityImmutableWorkload => (
        "capacity.immutable_workload",
        "Immutable Workload",
        "Workload Bất Biến"
    ),
    CapacityImmutableDetail => (
        "capacity.immutable_detail",
        "No strategic-merge patch generated: Pod is standalone or owned by an immutable controller (e.g. Job). Update the source template instead.",
        "Không tạo bản vá strategic-merge: Pod đứng độc lập hoặc thuộc bộ điều khiển bất biến (ví dụ Job). Hãy cập nhật template nguồn."
    ),
    CapacityPatchYamlTitle => (
        "capacity.patch_yaml_title",
        "PR-Ready Strategic-Merge Patch YAML",
        "YAML Bản Vá Strategic-Merge Sẵn Sàng Mở PR"
    ),
    CapacityFetchOpenCost => (
        "capacity.fetch_opencost",
        "Fetch OpenCost",
        "Tải OpenCost"
    ),
    CapacityNoOpenCostTitle => (
        "capacity.no_opencost_title",
        "No OpenCost Allocation Data",
        "Chưa Có Dữ Liệu Phân Bổ OpenCost"
    ),
    CapacityNoOpenCostDetail => (
        "capacity.no_opencost_detail",
        "Click Fetch OpenCost to query the in-cluster OpenCost /allocation proxy or fallback estimates.",
        "Bấm Tải OpenCost để truy vấn proxy /allocation của OpenCost trong cụm hoặc ước tính dự phòng."
    ),
    CapacityEffPct => ("capacity.eff_pct", "Eff {pct}%", "Hiệu suất {pct}%"),
    CapacityStrandedEmpty => (
        "capacity.stranded_empty",
        "Click Analyze to detect eviction blockers, taint mismatches, and unschedulable Pending pods.",
        "Bấm Phân Tích để phát hiện rào cản thu hồi node, lệch taint và các Pod Pending không thể lập lịch."
    ),
    CapacityKpiBlockedNodes => (
        "capacity.kpi_blocked_nodes",
        "BLOCKED NODES",
        "NODE BỊ CHẶN"
    ),
    CapacityKpiPendingPods => (
        "capacity.kpi_pending_pods",
        "PENDING PODS",
        "POD ĐANG CHỜ"
    ),
    CapacityKpiStrandedCpu => (
        "capacity.kpi_stranded_cpu",
        "STRANDED CPU",
        "CPU BỊ KẸT"
    ),
    CapacityKpiStrandedMem => (
        "capacity.kpi_stranded_mem",
        "STRANDED MEM",
        "RAM BỊ KẸT"
    ),
    CapacityPendingFit => ("capacity.pending_fit", "Pending Fit", "Khả Năng Xếp Lịch"),
    CapacityPendingFitDetail => (
        "capacity.pending_fit_detail",
        "{nodes} nodes / {taints} taints ok / {fit} fit",
        "{nodes} node / {taints} hợp taint / {fit} đủ chỗ"
    ),
    CapacityNominatedNode => (
        "capacity.nominated_node",
        "nominated: {node}",
        "đề cử: {node}"
    ),
    CapacityInspectAiWorkloads => (
        "capacity.inspect_ai_workloads",
        "Inspect AI Workloads",
        "Kiểm Tra Workload AI"
    ),
    CapacityAiWorkloadsEmpty => (
        "capacity.ai_workloads_empty",
        "Click Inspect AI Workloads to discover InferencePool/LeaderWorkerSet/KubeRay CRDs and idle GPU waste.",
        "Bấm Kiểm Tra Workload AI để khám phá CRD InferencePool/LeaderWorkerSet/KubeRay và GPU nhàn rỗi."
    ),
    CapacityKpiTotalGpus => ("capacity.kpi_total_gpus", "TOTAL GPUS", "TỔNG GPU"),
    CapacityKpiIdleGpus => ("capacity.kpi_idle_gpus", "IDLE GPUS", "GPU NHÀN RỖI"),
    CapacityKpiMonthlyWaste => (
        "capacity.kpi_monthly_waste",
        "EST. MONTHLY WASTE",
        "LÃNG PHÍ THÁNG ƯỚC TÍNH"
    ),
    CapacityDcgmUnavailable => (
        "capacity.dcgm_unavailable",
        "DCGM metrics unavailable (heuristic mode)",
        "Không có số liệu DCGM (chế độ ước lượng)"
    ),
    CapacityDcgmHint => (
        "capacity.dcgm_hint",
        "Install dcgm-exporter or grant metrics proxy read access for live GPU telemetry",
        "Cài dcgm-exporter hoặc cấp quyền đọc proxy số liệu để có telemetry GPU trực tiếp"
    ),
    CapacityIdleGpu => ("capacity.idle_gpu", "Idle GPU", "GPU Nhàn Rỗi"),
    CapacityActiveGpu => ("capacity.active_gpu", "Active GPU", "GPU Đang Chạy"),
    CapacityUtilPct => ("capacity.util_pct", "util {pct}%", "sử dụng {pct}%"),

    // timeline.rs
    TimelineLoading => (
        "timeline.loading",
        "Loading timeline events…",
        "Đang tải sự kiện dòng thời gian…"
    ),
    TimelineObjsCount => ("timeline.objs_count", "{count} objs", "{count} đối tượng"),
    TimelineKpiHighRisk => ("timeline.kpi_high_risk", "HIGH RISK", "RỦI RO CAO"),
    TimelineCopyMarkdown => (
        "timeline.copy_markdown",
        "Copy Markdown",
        "Sao Chép Markdown"
    ),
    TimelineSnapshotDiffLabel => (
        "timeline.snapshot_diff_label",
        "Snapshot Diff",
        "So Sánh Ảnh Chụp"
    ),
    TimelineDiffViewTitle => (
        "timeline.diff_view_title",
        "DiffView: {ref_name}",
        "DiffView: {ref_name}"
    ),
    TimelineDiffViewBtn => ("timeline.diff_view_btn", "DiffView", "DiffView"),
    TimelineMoreDiffLines => (
        "timeline.more_diff_lines",
        "… {count} more diff lines (click DiffView to inspect full diff)",
        "… còn {count} dòng khác biệt (bấm DiffView để xem đầy đủ)"
    ),

    // error_logs.rs
    ErrorLogsFiltersActive => (
        "error_logs.filters_active",
        "{count} filter",
        "{count} bộ lọc"
    ),
    ErrorLogsNoMatchTitle => (
        "error_logs.no_match_title",
        "No Matching Log Entries",
        "Không Có Mục Nhật Ký Phù Hợp"
    ),
    ErrorLogsNoMatchDetail => (
        "error_logs.no_match_detail",
        "Adjust your severity, session, source, or search filters to inspect recorded entries.",
        "Điều chỉnh bộ lọc mức độ, phiên, nguồn hoặc tìm kiếm để xem các mục đã ghi."
    ),
    ErrorLogsClearFilters => (
        "error_logs.clear_filters",
        "Clear Filters",
        "Xóa Bộ Lọc"
    ),
    ErrorLogsPaginationSummary => (
        "error_logs.pagination_summary",
        "Showing {start}–{end} of {total}",
        "Hiện {start}–{end} trên {total}"
    ),
    ErrorLogsLast24h => ("error_logs.last_24h", "Last 24h", "24 giờ qua"),
    ErrorLogsTotalCount => ("error_logs.total_count", "{count} total", "{count} tổng"),
    ErrorLogsPanicCount => ("error_logs.panic_count", "{count} panic", "{count} panic"),
    ErrorLogsErrorCount => ("error_logs.error_count", "{count} error", "{count} lỗi"),
    ErrorLogsWarnCount => ("error_logs.warn_count", "{count} warn", "{count} cảnh báo"),
    ErrorLogsCopyEntryLabel => (
        "error_logs.copy_entry_label",
        "Error Entry",
        "Mục Lỗi"
    ),
    ErrorLogsCopyMessageBtn => (
        "error_logs.copy_message_btn",
        "Copy Message",
        "Sao Chép Thông Điệp"
    ),
    ErrorLogsCopyMessageLabel => (
        "error_logs.copy_message_label",
        "Error Message",
        "Thông Điệp Lỗi"
    ),
    ErrorLogsCopyCallsiteLabel => (
        "error_logs.copy_callsite_label",
        "Callsite",
        "Vị Trí Gọi"
    ),
    ErrorLogsSchemaVersion => (
        "error_logs.schema_version",
        "schema v{ver}",
        "lược đồ v{ver}"
    ),

    // P2-1: Signed WASM Catalog & Trusted Publishers (wasm_catalog.*)
    WasmCatalogTitle => (
        "wasm_catalog.title",
        "Signed WASM Catalog",
        "Danh Mục WASM Đã Ký"
    ),
    WasmCatalogSubtitle => (
        "wasm_catalog.subtitle",
        "Install sandboxed read-only WASM extensions verified by pinned Ed25519/Minisign publisher keys.",
        "Cài đặt tiện ích mở rộng WASM chỉ đọc trong sandbox được xác minh bằng khóa công khai nhà phát hành Ed25519/Minisign đã ghim."
    ),
    WasmCatalogSourcesTitle => (
        "wasm_catalog.sources_title",
        "Catalog Sources",
        "Nguồn Danh Mục"
    ),
    WasmCatalogAddLocalSource => (
        "wasm_catalog.add_local_source",
        "Add Local",
        "Thêm Cục Bộ"
    ),
    WasmCatalogAddHttpsSource => (
        "wasm_catalog.add_https_source",
        "Add HTTPS",
        "Thêm HTTPS"
    ),
    WasmCatalogSourcePathPlaceholder => (
        "wasm_catalog.source_path_placeholder",
        "/path/to/catalog.json or catalog directory",
        "/duong/dan/catalog.json hoặc thư mục danh mục"
    ),
    WasmCatalogSourceUrlPlaceholder => (
        "wasm_catalog.source_url_placeholder",
        "https://extensions.example.com/catalog.json",
        "https://extensions.example.com/catalog.json"
    ),
    WasmCatalogRefreshBtn => (
        "wasm_catalog.refresh_btn",
        "Refresh Catalogs",
        "Làm Mới Danh Mục"
    ),
    WasmCatalogAirGappedRemoteBlocked => (
        "wasm_catalog.air_gapped_remote_blocked",
        "Remote HTTPS catalogs are blocked in Air-Gapped mode; local signed catalogs remain available.",
        "Danh mục HTTPS từ xa bị chặn ở chế độ Cách Ly Mạng; danh mục cục bộ đã ký vẫn khả dụng."
    ),
    WasmCatalogPublishersTitle => (
        "wasm_catalog.publishers_title",
        "Trusted WASM Publishers",
        "Nhà Phát Hành WASM Tin Cậy"
    ),
    WasmCatalogAddPublisherBtn => (
        "wasm_catalog.add_publisher_btn",
        "Pin Publisher Key",
        "Ghim Khóa Nhà Phát Hành"
    ),
    WasmCatalogPublisherLabelPlaceholder => (
        "wasm_catalog.publisher_label_placeholder",
        "Publisher label (e.g. Platform Team)",
        "Nhãn nhà phát hành (vd: Đội Nền Tảng)"
    ),
    WasmCatalogPublisherPubkeyPlaceholder => (
        "wasm_catalog.publisher_pubkey_placeholder",
        "Minisign public key (RW…)",
        "Khóa công khai Minisign (RW…)"
    ),
    WasmCatalogRemovePublisherBtn => (
        "wasm_catalog.remove_publisher_btn",
        "Remove Key",
        "Gỡ Khóa"
    ),
    WasmCatalogNoPublishers => (
        "wasm_catalog.no_publishers",
        "No trusted publisher keys pinned yet. Pin a Minisign public key before loading a signed catalog.",
        "Chưa ghim khóa nhà phát hành tin cậy nào. Hãy ghim khóa công khai Minisign trước khi tải danh mục đã ký."
    ),
    WasmCatalogVerifiedBadge => (
        "wasm_catalog.verified_badge",
        "Signature Verified",
        "Đã Xác Minh Chữ Ký"
    ),
    WasmCatalogInstall1Click => (
        "wasm_catalog.install_1click",
        "Install",
        "Cài Đặt"
    ),
    WasmCatalogInstalledBadge => (
        "wasm_catalog.installed_badge",
        "Installed",
        "Đã Cài Đặt"
    ),
    WasmCatalogUpdateAvailable => (
        "wasm_catalog.update_available",
        "Update Available",
        "Có Bản Cập Nhật"
    ),
    WasmCatalogCapabilitiesLabel => (
        "wasm_catalog.capabilities_label",
        "Capabilities",
        "Quyền Hạn"
    ),
    WasmCatalogSha256Label => (
        "wasm_catalog.sha256_label",
        "SHA-256",
        "SHA-256"
    ),
    WasmCatalogEmptyCatalog => (
        "wasm_catalog.empty_catalog",
        "No verified catalog entries loaded. Add a local or HTTPS catalog source and click Refresh Catalogs.",
        "Chưa tải mục danh mục đã xác minh nào. Hãy thêm nguồn danh mục cục bộ hoặc HTTPS rồi bấm Làm Mới Danh Mục."
    ),
    WasmCatalogLocalBadge => (
        "wasm_catalog.local_badge",
        "LOCAL",
        "CỤC BỘ"
    ),
    WasmCatalogHttpsBadge => (
        "wasm_catalog.https_badge",
        "HTTPS",
        "HTTPS"
    ),
    WasmCatalogSignatureRequiredNote => (
        "wasm_catalog.signature_required_note",
        "Every catalog manifest and .wasm artifact must carry a valid .minisig signature from a pinned trusted key and matching SHA-256 digest.",
        "Mọi tệp catalog.json và .wasm phải có chữ ký .minisig hợp lệ từ khóa tin cậy đã ghim và mã băm SHA-256 khớp."
    ),
    WasmCatalogRemoveSourceBtn => (
        "wasm_catalog.remove_source_btn",
        "Remove Source",
        "Xóa Nguồn"
    ),
    WasmCatalogStatusVerifiedBy => (
        "wasm_catalog.status_verified_by",
        "Verified by {publisher}",
        "Đã xác minh bởi {publisher}"
    ),
    WasmCatalogStatusUnverified => (
        "wasm_catalog.status_unverified",
        "Unverified",
        "Chưa xác minh"
    ),
    WasmCatalogStatusPinned => (
        "wasm_catalog.status_pinned",
        "Pinned Key",
        "Khóa đã ghim"
    ),
    WasmCatalogCapTopologyAnnotation => (
        "wasm_catalog.cap_topology_annotation",
        "Topology Annotation",
        "Chú Thích Topo"
    ),
    WasmCatalogPublisherRequiredErr => (
        "wasm_catalog.publisher_required_err",
        "Publisher label and Minisign public key are required.",
        "Cần nhập nhãn nhà phát hành và khóa công khai Minisign."
    ),
    WasmCatalogSourceIdRequiredErr => (
        "wasm_catalog.source_id_required_err",
        "Catalog source ID is required.",
        "Cần nhập mã nguồn catalog."
    ),

    // P2-2: Local Cloud Billing CSV Importer (billing.*)
    BillingTabTitle => (
        "billing.tab_title",
        "Cloud Billing CSV",
        "CSV Chi Phí Đám Mây"
    ),
    BillingSubtitle => (
        "billing.subtitle",
        "Reconcile AWS CUR, GCP Billing, Azure Cost, or generic CSV exports against cluster estimates completely offline.",
        "Đối soát tệp CSV AWS CUR, GCP Billing, Azure Cost hoặc định dạng chung với ước tính cụm hoàn toàn ngoại tuyến."
    ),
    BillingImportCardTitle => (
        "billing.import_card_title",
        "Import Billing CSV",
        "Nhập CSV Chi Phí"
    ),
    BillingCsvPathPlaceholder => (
        "billing.csv_path_placeholder",
        "/path/to/billing-export.csv",
        "/duong/dan/xuat-chi-phi.csv"
    ),
    BillingLabelPlaceholder => (
        "billing.label_placeholder",
        "Optional label (e.g. Prod AWS 2026-12)",
        "Nhãn tùy chọn (vd: AWS Prod 2026-12)"
    ),
    BillingProviderAuto => (
        "billing.provider_auto",
        "Auto-Detect",
        "Tự Nhận Diện"
    ),
    BillingProviderAws => (
        "billing.provider_aws",
        "AWS CUR",
        "AWS CUR"
    ),
    BillingProviderGcp => (
        "billing.provider_gcp",
        "GCP Billing",
        "GCP Billing"
    ),
    BillingProviderAzure => (
        "billing.provider_azure",
        "Azure Cost",
        "Azure Cost"
    ),
    BillingProviderGeneric => (
        "billing.provider_generic",
        "Generic CSV",
        "CSV Chung"
    ),
    BillingImportBtn => (
        "billing.import_btn",
        "Import CSV",
        "Nhập CSV"
    ),
    BillingExportCsvBtn => (
        "billing.export_csv_btn",
        "Export Neutralized CSV",
        "Xuất CSV An Toàn"
    ),
    BillingDeleteImportBtn => (
        "billing.delete_import_btn",
        "Delete Import",
        "Xóa Bản Nhập"
    ),
    BillingApplyCalibratedBtn => (
        "billing.apply_calibrated_btn",
        "Apply Calibrated Rates",
        "Áp Dụng Đơn Giá Hiệu Chỉnh"
    ),
    BillingOfflineBadge => (
        "billing.offline_badge",
        "100% Offline",
        "100% Ngoại Tuyến"
    ),
    BillingReconciledBadge => (
        "billing.reconciled_badge",
        "Reconciled (Local CSV)",
        "Đã Đối Soát (CSV Cục Bộ)"
    ),
    BillingEstimatedBadge => (
        "billing.estimated_badge",
        "Estimated",
        "Ước Tính"
    ),
    BillingKpiTotalBilled => (
        "billing.kpi_total_billed",
        "TOTAL BILLED",
        "TỔNG HÓA ĐƠN"
    ),
    BillingKpiTaggedSpend => (
        "billing.kpi_tagged_spend",
        "TAGGED SPEND",
        "CHI PHÍ ĐÃ GẮN NHÃN"
    ),
    BillingKpiOrphanSpend => (
        "billing.kpi_orphan_spend",
        "UNTAGGED / ORPHAN",
        "CHƯA GẮN NHÃN / MỒ CÔI"
    ),
    BillingKpiVariance => (
        "billing.kpi_variance",
        "VARIANCE VS EST.",
        "CHÊNH LỆCH SO VỚI ƯỚC TÍNH"
    ),
    BillingSectionNamespaceReconciliation => (
        "billing.section_namespace_reconciliation",
        "Namespace Reconciliation",
        "Đối Soát Theo Namespace"
    ),
    BillingSectionEffectiveRates => (
        "billing.section_effective_rates",
        "Effective Unit Rates",
        "Đơn Giá Thực Tế"
    ),
    BillingSectionOrphanSpend => (
        "billing.section_orphan_spend",
        "Untagged & Orphaned Spend",
        "Chi Phí Chưa Gắn Nhãn & Mồ Côi"
    ),
    BillingColNamespace => (
        "billing.col_namespace",
        "Namespace",
        "Namespace"
    ),
    BillingColBilled => (
        "billing.col_billed",
        "Billed (USD)",
        "Thực Chi (USD)"
    ),
    BillingColEstimated => (
        "billing.col_estimated",
        "Estimated (USD)",
        "Ước Tính (USD)"
    ),
    BillingColVariance => (
        "billing.col_variance",
        "Variance",
        "Chênh Lệch"
    ),
    BillingColSource => (
        "billing.col_source",
        "Source",
        "Nguồn"
    ),
    BillingColInstanceType => (
        "billing.col_instance_type",
        "Instance Type",
        "Loại Máy Ảo"
    ),
    BillingColEffectiveRate => (
        "billing.col_effective_rate",
        "Effective Rate / hr",
        "Đơn Giá / Giờ"
    ),
    BillingEmptyState => (
        "billing.empty_state",
        "No billing CSV imported yet. Select a local AWS CUR, GCP, Azure, or generic CSV export to reconcile spend offline.",
        "Chưa nhập tệp CSV chi phí nào. Chọn tệp xuất CSV AWS CUR, GCP, Azure hoặc định dạng chung cục bộ để đối soát ngoại tuyến."
    ),
    BillingImportHistory => (
        "billing.import_history",
        "Import History",
        "Lịch sử nhập"
    ),
    BillingActionReconcile => (
        "billing.action_reconcile",
        "Reconcile",
        "Đối chiếu"
    ),
    BillingEmptyPathError => (
        "billing.empty_path_error",
        "Enter a billing CSV file path first.",
        "Hãy nhập đường dẫn file billing CSV trước."
    ),
    BillingNoReportLoadedErr => (
        "billing.no_report_loaded_err",
        "No billing reconciliation report loaded.",
        "Chưa có báo cáo đối soát chi phí nào được tải."
    ),

    // P2-3: Encrypted Offline Incident Case Replay (case_replay.*)
    CaseReplayBannerBadge => (
        "case_replay.banner_badge",
        "OFFLINE CASE REPLAY",
        "PHÁT LẠI HỒ SƠ NGOẠI TUYẾN"
    ),
    CaseReplayBannerTitle => (
        "case_replay.banner_title",
        "Offline Case Replay · Read-Only",
        "Phát Lại Hồ Sơ Ngoại Tuyến · Chỉ Đọc"
    ),
    CaseReplayBannerDetail => (
        "case_replay.banner_detail",
        "Viewing a redacted offline snapshot — live cluster connections, mutations, and exec are disabled.",
        "Đang xem ảnh chụp ngoại tuyến đã ẩn thông tin nhạy cảm — kết nối cụm trực tiếp, thao tác ghi và exec đều bị vô hiệu hóa."
    ),
    CaseReplayBannerRoEnforced => (
        "case_replay.banner_ro_enforced",
        "All mutations & exec blocked",
        "Mọi thao tác ghi & exec đều bị chặn"
    ),
    CaseReplayExitBtn => (
        "case_replay.exit_btn",
        "Exit Replay",
        "Thoát Phát Lại"
    ),
    CaseReplayInspectSummaryBtn => (
        "case_replay.inspect_summary_btn",
        "Inspect Summary",
        "Xem Tóm Tắt"
    ),
    CaseReplayExportBtn => (
        "case_replay.export_btn",
        "Export .clustivo-case",
        "Xuất .clustivo-case"
    ),
    CaseReplayOpenBtn => (
        "case_replay.open_btn",
        "Open .clustivo-case",
        "Mở .clustivo-case"
    ),
    CaseReplayExportModalTitle => (
        "case_replay.export_modal_title",
        "Export Encrypted Incident Case",
        "Xuất Hồ Sơ Sự Cố Đã Mã Hóa"
    ),
    CaseReplayOpenModalTitle => (
        "case_replay.open_modal_title",
        "Open Offline Case Replay",
        "Mở Phát Lại Hồ Sơ Ngoại Tuyến"
    ),
    CaseReplayTitleLabel => (
        "case_replay.title_label",
        "Case Title",
        "Tiêu Đề Hồ Sơ"
    ),
    CaseReplayTitlePlaceholder => (
        "case_replay.title_placeholder",
        "e.g. Payments OOMLoop Postmortem",
        "vd: Phân tích sự cố Payments OOMLoop"
    ),
    CaseReplayNotesLabel => (
        "case_replay.notes_label",
        "Investigation Notes",
        "Ghi Chú Điều Tra"
    ),
    CaseReplayOutputPathLabel => (
        "case_replay.output_path_label",
        "Output File (.clustivo-case)",
        "Tệp Đầu Ra (.clustivo-case)"
    ),
    CaseReplayFilePathLabel => (
        "case_replay.file_path_label",
        "Case Bundle File (.clustivo-case)",
        "Tệp Hồ Sơ (.clustivo-case)"
    ),
    CaseReplayPassphraseLabel => (
        "case_replay.passphrase_label",
        "Passphrase",
        "Cụm Mật Khẩu"
    ),
    CaseReplayPassphraseConfirmLabel => (
        "case_replay.passphrase_confirm_label",
        "Confirm Passphrase",
        "Xác Nhận Cụm Mật Khẩu"
    ),
    CaseReplayPassphraseHint => (
        "case_replay.passphrase_hint",
        "Minimum 8 characters. Never stored or logged — zeroized from memory after use.",
        "Tối thiểu 8 ký tự. Không bao giờ lưu trữ hay ghi nhật ký — tự xóa khỏi bộ nhớ sau khi dùng."
    ),
    CaseReplayPassphraseMismatch => (
        "case_replay.passphrase_mismatch",
        "Passphrases do not match.",
        "Cụm mật khẩu xác nhận không khớp."
    ),
    CaseReplayPassphraseTooShort => (
        "case_replay.passphrase_too_short",
        "Passphrase must be at least 8 characters.",
        "Cụm mật khẩu phải có ít nhất 8 ký tự."
    ),
    CaseReplaySecretsExcludedBadge => (
        "case_replay.secrets_excluded_badge",
        "Secrets Excluded (Always)",
        "Luôn Loại Trừ Secret"
    ),
    CaseReplayIncludeRca => (
        "case_replay.include_rca",
        "Include RCA dossier",
        "Bao gồm hồ sơ RCA"
    ),
    CaseReplayIncludeWebhooks => (
        "case_replay.include_webhooks",
        "Include webhook audit",
        "Bao gồm kiểm toán webhook"
    ),
    CaseReplayIncludeHelmDrift => (
        "case_replay.include_helm_drift",
        "Include Helm live drift",
        "Bao gồm sai lệch Helm trực tiếp"
    ),
    CaseReplayIncludeLogs => (
        "case_replay.include_logs",
        "Include redacted pod log excerpts",
        "Bao gồm trích đoạn nhật ký pod đã ẩn nhạy cảm"
    ),
    CaseReplayExportSubmit => (
        "case_replay.export_submit",
        "Encrypt & Export",
        "Mã Hóa & Xuất"
    ),
    CaseReplayOpenSubmit => (
        "case_replay.open_submit",
        "Decrypt & Replay",
        "Giải Mã & Phát Lại"
    ),
    CaseReplayCancelBtn => (
        "case_replay.cancel_btn",
        "Cancel",
        "Hủy"
    ),
    CaseReplaySummaryCardTitle => (
        "case_replay.summary_card_title",
        "Case Provenance & Redaction",
        "Nguồn Gốc & Ẩn Thông Tin Hồ Sơ"
    ),
    CaseReplayCapturedAt => (
        "case_replay.captured_at",
        "Captured",
        "Thời Điểm Chụp"
    ),
    CaseReplaySourceCluster => (
        "case_replay.source_cluster",
        "Source Cluster",
        "Cụm Nguồn"
    ),
    CaseReplayStrippedSecretsFmt => (
        "case_replay.stripped_secrets_fmt",
        "{count} Secrets stripped",
        "Đã loại bỏ {count} Secret"
    ),
    CaseReplayLogsCardTitle => (
        "case_replay.logs_card_title",
        "Redacted Log Excerpts",
        "Trích Đoạn Nhật Ký Đã Ẩn Nhạy Cảm"
    ),
    CaseReplayEncryptedAgeNote => (
        "case_replay.encrypted_age_note",
        "Encrypted locally using standard age (scrypt + ChaCha20-Poly1305 AEAD). Zero telemetry.",
        "Mã hóa cục bộ bằng chuẩn age (scrypt + ChaCha20-Poly1305 AEAD). Không telemetry."
    ),
    CaseReplaySummaryCounts => (
        "case_replay.summary_counts",
        "{resources} resources · {events} events · {logs} logs",
        "{resources} tài nguyên · {events} sự kiện · {logs} log"
    ),
    CaseReplayOutputPathRequiredErr => (
        "case_replay.output_path_required_err",
        "Output path is required.",
        "Cần nhập đường dẫn tệp đầu ra."
    ),
    CaseReplayFilePathRequiredErr => (
        "case_replay.file_path_required_err",
        "Case file path is required.",
        "Cần nhập đường dẫn tệp sự cố."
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

//! Compile-time static EN/VI localization tables with 100% parity enforced by tests.

use clustivo_types::Language;

/// Canonical `(key, en, vi)` table covering all core Clustivo IDE surfaces and actions.
pub const ENTRIES: &[(&str, &str, &str)] = &[
    // App & shell
    ("app.name", "Clustivo", "Clustivo"),
    (
        "app.tagline",
        "Native Kubernetes Desktop IDE",
        "IDE Kubernetes Desktop Thuần Native",
    ),
    ("shell.hotbar", "Clusters", "Cụm"),
    ("shell.all_namespaces", "All Namespaces", "Tất cả Namespace"),
    ("shell.read_only_badge", "READ-ONLY", "CHỈ ĐỌC"),
    ("shell.prod_badge", "PROD", "SẢN XUẤT"),
    (
        "shell.toggle_sidebar",
        "Toggle Sidebar",
        "Ẩn/Hiện Thanh Bên",
    ),
    (
        "shell.toggle_dock",
        "Toggle Bottom Dock",
        "Ẩn/Hiện Khay Dưới",
    ),
    ("shell.command_palette", "Command Palette", "Bảng Lệnh"),
    (
        "shell.command_palette_placeholder",
        "Jump to cluster, resource, or action…",
        "Đi tới cụm, tài nguyên hoặc thao tác…",
    ),
    (
        "shell.command_mode_placeholder",
        ":po, :dp, :ns, :ctx, :helm, :topo, :pf, :cap",
        ":po, :dp, :ns, :ctx, :helm, :topo, :pf, :cap",
    ),
    (
        "shell.filter_placeholder",
        "Filter: status = Running restarts > 0 age < 1h",
        "Lọc: status = Running restarts > 0 age < 1h",
    ),
    ("shell.error_zoom", "Error Zoom", "Chỉ Hiện Lỗi"),
    ("shell.refresh", "Refresh", "Làm mới"),
    ("shell.shortcuts_title", "Keyboard Shortcuts", "Phím Tắt"),
    // Navigation sections
    ("nav.catalog", "Cluster Catalog", "Danh Mục Cụm"),
    ("nav.pulse", "Cluster Pulse", "Tổng Quan Cụm"),
    ("nav.workloads", "Workloads", "Khối Lượng Công Việc"),
    ("nav.pods", "Pods", "Pods"),
    ("nav.deployments", "Deployments", "Deployments"),
    ("nav.statefulsets", "StatefulSets", "StatefulSets"),
    ("nav.daemonsets", "DaemonSets", "DaemonSets"),
    ("nav.jobs", "Jobs & CronJobs", "Jobs & CronJobs"),
    ("nav.networking", "Networking", "Mạng"),
    ("nav.services", "Services", "Services"),
    (
        "nav.ingresses",
        "Ingresses & Gateways",
        "Ingresses & Gateways",
    ),
    ("nav.reachability", "Reachability Matrix", "Ma Trận Kết Nối"),
    ("nav.storage", "Storage", "Lưu Trữ"),
    ("nav.config", "Config & Secrets", "Cấu Hình & Secrets"),
    ("nav.rbac", "Access Control (RBAC)", "Phân Quyền (RBAC)"),
    ("nav.cluster", "Cluster & Nodes", "Cụm & Nodes"),
    (
        "nav.crds",
        "Custom Resources (CRDs)",
        "Tài Nguyên Tùy Biến (CRDs)",
    ),
    ("nav.helm", "Helm Releases", "Bản Phát Hành Helm"),
    ("nav.gitops", "GitOps (Argo / Flux)", "GitOps (Argo / Flux)"),
    ("nav.topology", "Resource Map", "Bản Đồ Tài Nguyên"),
    ("nav.xray", "XRay Tree", "Cây XRay"),
    ("nav.sanitizer", "Cluster Sanitizer", "Kiểm Toán Cụm"),
    ("nav.capacity", "Capacity Matrix", "Ma Trận Tài Nguyên"),
    ("nav.port_forwards", "Port Forwards", "Chuyển Tiếp Cổng"),
    ("nav.logs", "Logs", "Nhật Ký"),
    ("nav.terminal", "Terminal", "Thiết Bị Đầu Cuối"),
    ("nav.settings", "Settings", "Cài Đặt"),
    // Connection states
    ("cluster.connected", "Connected", "Đã kết nối"),
    ("cluster.connecting", "Connecting…", "Đang kết nối…"),
    ("cluster.disconnected", "Disconnected", "Đã ngắt kết nối"),
    (
        "cluster.sign_in_needed",
        "Sign-in needed",
        "Cần đăng nhập lại",
    ),
    (
        "cluster.reauth",
        "Sign In / Re-authenticate",
        "Đăng Nhập Lại",
    ),
    ("cluster.connect", "Connect", "Kết nối"),
    ("cluster.disconnect", "Disconnect", "Ngắt kết nối"),
    (
        "cluster.control_plane",
        "Control Plane",
        "Mặt Phẳng Điều Khiển",
    ),
    (
        "cluster.not_visible",
        "Not visible (managed or restricted)",
        "Không khả dụng (quản trị hoặc hạn chế quyền)",
    ),
    // Table columns
    ("col.name", "Name", "Tên"),
    ("col.namespace", "Namespace", "Namespace"),
    ("col.cluster", "Cluster", "Cụm"),
    ("col.status", "Status", "Trạng thái"),
    ("col.ready", "Ready", "Sẵn sàng"),
    ("col.restarts", "Restarts", "Khởi động lại"),
    ("col.node", "Node", "Node"),
    ("col.ip", "IP", "IP"),
    ("col.cpu", "CPU", "CPU"),
    ("col.memory", "Memory", "Bộ nhớ"),
    ("col.age", "Age", "Tuổi"),
    // Inspector & actions
    ("inspector.overview", "Overview", "Tổng quan"),
    ("inspector.yaml", "YAML", "YAML"),
    ("inspector.diff", "Diff", "So sánh"),
    ("inspector.events", "Events", "Sự kiện"),
    ("inspector.used_by", "Used By", "Được dùng bởi"),
    (
        "inspector.minimize_to_dock",
        "Minimize to Dock",
        "Thu gọn xuống Khay",
    ),
    (
        "inspector.hide_managed_fields",
        "Hide managedFields",
        "Ẩn managedFields",
    ),
    ("action.scale", "Scale", "Điều chỉnh số bản sao"),
    ("action.restart", "Rollout Restart", "Khởi động lại Rollout"),
    ("action.delete", "Delete", "Xóa"),
    (
        "action.force_finalize",
        "Force Finalize",
        "Gỡ Finalizer Cưỡng Bức",
    ),
    ("action.edit_yaml", "Edit YAML", "Sửa YAML"),
    ("action.dry_run", "Dry-Run Diff", "Chạy Thử & So Sánh"),
    ("action.apply", "Apply", "Áp dụng"),
    ("action.logs", "Stream Logs", "Xem Nhật Ký"),
    ("action.exec", "Exec Shell", "Mở Shell"),
    ("action.port_forward", "Port Forward", "Chuyển Tiếp Cổng"),
    (
        "action.reveal_secret",
        "Reveal Secret",
        "Hiện Giá Trị Secret",
    ),
    ("action.hide_secret", "Mask Secret", "Che Giá Trị Secret"),
    ("action.cancel", "Cancel", "Hủy"),
    ("action.confirm", "Confirm", "Xác nhận"),
    ("action.copy", "Copy", "Sao chép"),
    ("action.close", "Close", "Đóng"),
    // Safety & dialogs
    (
        "safety.read_only_blocked",
        "Blocked: cluster or global Read-Only mode is active",
        "Đã chặn: chế độ Chỉ Đọc đang bật",
    ),
    (
        "safety.confirm_prod_delete",
        "Type `{name}` to confirm deleting this Production resource",
        "Nhập `{name}` để xác nhận xóa tài nguyên Sản Xuất này",
    ),
    // Logs, Terminal, Topology, Helm, Sanitizer
    ("logs.follow", "Follow", "Theo dõi"),
    ("logs.previous", "Previous", "Container trước"),
    ("logs.timestamps", "Timestamps", "Mốc thời gian"),
    ("logs.wrap", "Wrap", "Xuống dòng"),
    (
        "logs.streams_capped",
        "{active} of {total} pods streaming",
        "Đang xem {active} trên {total} pod",
    ),
    ("topology.layout.architecture", "Architecture", "Kiến trúc"),
    ("topology.layout.lanes", "Lanes", "Làn"),
    ("topology.layout.grouped", "Grouped", "Nhóm"),
    ("topology.layout.force", "Force", "Lực"),
    ("topology.ego_1hop", "1-Hop Ego", "Vùng 1 bước"),
    ("topology.ego_2hop", "2-Hop Ego", "Vùng 2 bước"),
    ("topology.blast_radius", "Blast Radius", "Phạm Vi Ảnh Hưởng"),
    ("helm.revision", "Revision", "Phiên bản"),
    ("helm.values", "Values", "Giá trị"),
    ("helm.manifest", "Manifest", "Bản kê"),
    ("helm.diff_revisions", "Diff Revisions", "So Sánh Phiên Bản"),
    ("sanitizer.score", "Health Score", "Điểm Sức Khỏe"),
    ("sanitizer.run", "Run Sanitizer", "Chạy Kiểm Toán"),
    // Themes & Settings
    ("theme.adaptive", "Adaptive Dark", "Tối Thích Ứng"),
    ("theme.studio_light", "Studio Light", "Sáng Studio"),
    (
        "theme.high_contrast",
        "High Contrast (AAA)",
        "Tương Phản Cao (AAA)",
    ),
    ("theme.k9s_dense", "k9s Dense", "Siêu Gọn k9s"),
    ("settings.language", "Language", "Ngôn ngữ"),
    ("settings.theme", "Theme", "Giao diện"),
    ("settings.font_scale", "Font Scale", "Cỡ chữ"),
    (
        "settings.global_read_only",
        "Global Read-Only Mode",
        "Chế Độ Chỉ Đọc Toàn Cục",
    ),
    (
        "settings.reduced_motion",
        "Reduce Motion",
        "Giảm Hiệu Ứng Chuyển Động",
    ),
    ("settings.save", "Save Settings", "Lưu Cài Đặt"),
];

/// Looks up a static localized string by key.
#[must_use]
pub fn lookup(lang: Language, key: &str) -> Option<&'static str> {
    ENTRIES
        .iter()
        .find(|(k, _, _)| *k == key)
        .map(|(_, en, vi)| match lang {
            Language::En => *en,
            Language::Vi => *vi,
        })
}

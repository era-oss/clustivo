#![cfg(feature = "rune-ui")]
//! Crisp `16x16` monochrome SVG [`rune::Icon`] statics for the Clustivo navigation sidebar,
//! Kubernetes resource categories, domain groups, and shell controls.

use rune::Icon;

/// All Clusters / global scope globe.
pub static ICON_GLOBE: Icon = Icon {
    name: "clustivo-sidebar-globe",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><ellipse cx="8" cy="8" rx="2.6" ry="5.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M2.2 8H13.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Cluster Overview / Pulse heartbeat.
pub static ICON_PULSE: Icon = Icon {
    name: "clustivo-sidebar-pulse",
    view: 16.0,
    body: r#"<path d="M1.8 8.5H4.4L6.2 3.8L9.6 12.2L11.4 8.5H14.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Pod isometric cube.
pub static ICON_POD: Icon = Icon {
    name: "clustivo-sidebar-pod",
    view: 16.0,
    body: r#"<path d="M8 2L13.5 5.1V10.9L8 14L2.5 10.9V5.1L8 2Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M2.5 5.1L8 8.2L13.5 5.1M8 8.2V14" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Deployment layered diamond stack.
pub static ICON_DEPLOY: Icon = Icon {
    name: "clustivo-sidebar-deploy",
    view: 16.0,
    body: r#"<path d="M8 2.2L13.5 5.2L8 8.2L2.5 5.2L8 2.2Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M2.5 8.1L8 11.1L13.5 8.1M2.5 10.9L8 13.9L13.5 10.9" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// StatefulSet stacked database cylinder.
pub static ICON_STATEFUL: Icon = Icon {
    name: "clustivo-sidebar-stateful",
    view: 16.0,
    body: r#"<ellipse cx="8" cy="4.2" rx="5.2" ry="2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M2.8 4.2V11.8C2.8 12.9 5.1 13.8 8 13.8C10.9 13.8 13.2 12.9 13.2 11.8V4.2M2.8 8C2.8 9.1 5.1 10 8 10C10.9 10 13.2 9.1 13.2 8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// DaemonSet replicated 2x2 grid.
pub static ICON_DAEMON: Icon = Icon {
    name: "clustivo-sidebar-daemon",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.2" width="4.4" height="4.4" rx="1.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="9.4" y="2.2" width="4.4" height="4.4" rx="1.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="2.2" y="9.4" width="4.4" height="4.4" rx="1.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="9.4" y="9.4" width="4.4" height="4.4" rx="1.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Jobs & CronJobs clock badge.
pub static ICON_JOB: Icon = Icon {
    name: "clustivo-sidebar-job",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M8 4.8V8.1L10.3 9.7" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Services endpoint mesh.
pub static ICON_SERVICE: Icon = Icon {
    name: "clustivo-sidebar-service",
    view: 16.0,
    body: r#"<circle cx="8" cy="3.6" r="1.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="3.6" cy="12" r="1.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="12.4" cy="12" r="1.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M7.1 5.2L4.5 10.4M8.9 5.2L11.5 10.4M5.4 12H10.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Ingresses entry arrow.
pub static ICON_INGRESS: Icon = Icon {
    name: "clustivo-sidebar-ingress",
    view: 16.0,
    body: r#"<path d="M9.2 2.5H12.3A1.2 1.2 0 0 1 13.5 3.7V12.3A1.2 1.2 0 0 1 12.3 13.5H9.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M2.2 8H9.8M7 5.2L9.8 8L7 10.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Gateway API portal splitting traffic across backend routes.
pub static ICON_GATEWAY_API: Icon = Icon {
    name: "clustivo-sidebar-gateway-api",
    view: 16.0,
    body: r#"<path d="M1.8 8H4.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="4.8" y="2.6" width="2.8" height="10.8" rx="1.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M7.6 5.4L10.6 3.4H12.6M7.6 8H12.6M7.6 10.6L10.6 12.6H12.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="13.6" cy="3.4" r="1" stroke="currentColor" stroke-width="1.35" fill="none"/><circle cx="13.6" cy="8" r="1" stroke="currentColor" stroke-width="1.35" fill="none"/><circle cx="13.6" cy="12.6" r="1" stroke="currentColor" stroke-width="1.35" fill="none"/>"#,
};

/// Argo CD astronaut/octopus helmet silhouette.
pub static ICON_ARGOCD: Icon = Icon {
    name: "clustivo-sidebar-argocd",
    view: 16.0,
    body: r#"<path d="M3.2 8A4.8 4.8 0 0 1 12.8 8V11.8C12.8 12.6 11.7 13.1 11 12.6L9.8 11.7L8.6 12.8C8.2 13.2 7.8 13.2 7.4 12.8L6.2 11.7L5 12.6C4.3 13.1 3.2 12.6 3.2 11.8Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M1.9 7.2V9.2M14.1 7.2V9.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="6.2" cy="7.7" r="0.95" fill="currentColor"/><circle cx="9.8" cy="7.7" r="0.95" fill="currentColor"/><path d="M6.8 9.8C7.4 10.4 8.6 10.4 9.2 9.8" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" fill="none"/>"#,
};

/// Flux CD continuous-sync GitOps loop around a central diamond.
pub static ICON_FLUXCD: Icon = Icon {
    name: "clustivo-sidebar-fluxcd",
    view: 16.0,
    body: r#"<path d="M3.1 6.9A5.1 5.1 0 0 1 12.1 4.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M12.6 2.2V4.7H10.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M12.9 9.1A5.1 5.1 0 0 1 3.9 11.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M3.4 13.8V11.3H5.9" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M8 5.6L10.4 8L8 10.4L5.6 8Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Compute Nodes stacked server blades.
pub static ICON_NODE: Icon = Icon {
    name: "clustivo-sidebar-node",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.6" width="11.6" height="4.4" rx="1.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="2.2" y="9" width="11.6" height="4.4" rx="1.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M4.8 4.8H4.9M4.8 11.2H4.9M8.2 4.8H11.2M8.2 11.2H11.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Namespace boundary brackets.
pub static ICON_NAMESPACE: Icon = Icon {
    name: "clustivo-sidebar-namespace",
    view: 16.0,
    body: r#"<path d="M2.5 5.4V3.5A1 1 0 0 1 3.5 2.5H5.4M10.6 2.5H12.5A1 1 0 0 1 13.5 3.5V5.4M13.5 10.6V12.5A1 1 0 0 1 12.5 13.5H10.6M5.4 13.5H3.5A1 1 0 0 1 2.5 12.5V10.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="5.6" y="5.6" width="4.8" height="4.8" rx="1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Live Events lightning bolt.
pub static ICON_EVENTS: Icon = Icon {
    name: "clustivo-sidebar-events",
    view: 16.0,
    body: r#"<path d="M9 1.9L3.4 9H7.9L7 14.1L12.6 7H8.1L9 1.9Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// ConfigMaps & configuration manifest document.
pub static ICON_CONFIG: Icon = Icon {
    name: "clustivo-sidebar-config",
    view: 16.0,
    body: r#"<rect x="2.8" y="2" width="10.4" height="12" rx="1.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M5.2 5.4H10.8M5.2 8H10.8M5.2 10.6H8.5" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Secrets padlock.
pub static ICON_SECRET: Icon = Icon {
    name: "clustivo-sidebar-secret",
    view: 16.0,
    body: r#"<rect x="3.2" y="7" width="9.6" height="6.6" rx="1.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M5.4 7V5A2.6 2.6 0 0 1 10.6 5V7M8 9.8V11.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Storage drive bay.
pub static ICON_STORAGE: Icon = Icon {
    name: "clustivo-sidebar-storage",
    view: 16.0,
    body: r#"<rect x="2.2" y="3.2" width="11.6" height="9.6" rx="1.5" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M2.2 9H13.8M5 10.9H5.1M7.4 10.9H7.5" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Access Control (RBAC) key.
pub static ICON_RBAC: Icon = Icon {
    name: "clustivo-sidebar-rbac",
    view: 16.0,
    body: r#"<circle cx="5.4" cy="8" r="2.9" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M8.3 8H13.8M11.6 8V10.4M13.5 8V10.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// DRA & Accelerators GPU chip.
pub static ICON_DRA: Icon = Icon {
    name: "clustivo-sidebar-dra",
    view: 16.0,
    body: r#"<rect x="4" y="4" width="8" height="8" rx="1.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="6.3" y="6.3" width="3.4" height="3.4" rx="0.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M6.2 1.8V4M9.8 1.8V4M6.2 12V14.2M9.8 12V14.2M1.8 6.2H4M1.8 9.8H4M12 6.2H14.2M12 9.8H14.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Custom Resources (CRDs) extension hexagon.
pub static ICON_CRD: Icon = Icon {
    name: "clustivo-sidebar-crd",
    view: 16.0,
    body: r#"<path d="M8 2.1L13.1 5V11L8 13.9L2.9 11V5L8 2.1Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M8 5.6V10.4M5.6 8H10.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Observe & Maps eye glyph.
pub static ICON_OBSERVE: Icon = Icon {
    name: "clustivo-sidebar-observe",
    view: 16.0,
    body: r#"<path d="M1.8 8C3.5 4.8 5.6 3.5 8 3.5C10.4 3.5 12.5 4.8 14.2 8C12.5 11.2 10.4 12.5 8 12.5C5.6 12.5 3.5 11.2 1.8 8Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="8" cy="8" r="2.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Helm & Delivery wheel.
pub static ICON_HELM: Icon = Icon {
    name: "clustivo-sidebar-helm",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="3.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="8" cy="8" r="1.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M8 1.9V4.2M8 11.8V14.1M2.7 5L4.7 6.1M11.3 9.9L13.3 11M2.7 11L4.7 9.9M11.3 6.1L13.3 5" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Security & Audit shield with check.
pub static ICON_SECURITY: Icon = Icon {
    name: "clustivo-sidebar-security",
    view: 16.0,
    body: r#"<path d="M8 1.9L13 3.9V7.8C13 10.9 10.9 13.1 8 14.2C5.1 13.1 3 10.9 3 7.8V3.9L8 1.9Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M5.7 8.1L7.3 9.7L10.5 6.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Capacity & FinOps bar chart.
pub static ICON_CAPACITY: Icon = Icon {
    name: "clustivo-sidebar-capacity",
    view: 16.0,
    body: r#"<path d="M2.2 13.5H13.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="3.5" y="8.2" width="2.2" height="5.3" rx="0.5" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="6.9" y="4.6" width="2.2" height="8.9" rx="0.5" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><rect x="10.3" y="6.5" width="2.2" height="7" rx="0.5" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Fleet & Platform multi-cluster stack.
pub static ICON_FLEET: Icon = Icon {
    name: "clustivo-sidebar-fleet",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.5" width="7.2" height="7.2" rx="1.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M6.6 13.5H12.4A1.4 1.4 0 0 0 13.8 12.1V6.3M4.6 6.1H7" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// AI Agent sparkles.
pub static ICON_AI: Icon = Icon {
    name: "clustivo-sidebar-ai",
    view: 16.0,
    body: r#"<path d="M7.6 2L9 6.3L13.3 7.7L9 9.1L7.6 13.4L6.2 9.1L1.9 7.7L6.2 6.3L7.6 2Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M12.7 2.1V4.5M11.5 3.3H13.9" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Error Logs / warning triangle.
pub static ICON_ERRORS: Icon = Icon {
    name: "clustivo-sidebar-errors",
    view: 16.0,
    body: r#"<path d="M8 2.2L13.9 13H2.1L8 2.2Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M8 6.2V9.3M8 11.1V11.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Settings cog wheel.
pub static ICON_SETTINGS: Icon = Icon {
    name: "clustivo-sidebar-settings",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="2.3" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M8 1.8V3.4M8 12.6V14.2M1.8 8H3.4M12.6 8H14.2M3.6 3.6L4.7 4.7M11.3 11.3L12.4 12.4M12.4 3.6L11.3 4.7M4.7 11.3L3.6 12.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Unpinned pushpin outline.
pub static ICON_PIN: Icon = Icon {
    name: "clustivo-sidebar-pin",
    view: 16.0,
    body: r#"<path d="M9.6 2.4L13.6 6.4L11.4 8.6L10.3 10.6L5.4 5.7L7.4 4.6L9.6 2.4Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M7.8 8.2L3.2 12.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Pinned pushpin filled.
pub static ICON_PIN_FILLED: Icon = Icon {
    name: "clustivo-sidebar-pin-filled",
    view: 16.0,
    body: r#"<path d="M9.6 2.4L13.6 6.4L11.4 8.6L10.3 10.6L5.4 5.7L7.4 4.6L9.6 2.4Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="currentColor"/><path d="M7.8 8.2L3.2 12.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Search magnifying glass.
pub static ICON_SEARCH: Icon = Icon {
    name: "clustivo-sidebar-search",
    view: 16.0,
    body: r#"<circle cx="7.2" cy="7.2" r="4.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M10.5 10.5L13.6 13.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Expand chevron (down).
pub static ICON_EXPAND: Icon = Icon {
    name: "clustivo-sidebar-expand",
    view: 16.0,
    body: r#"<path d="M4 6.2L8 10.2L12 6.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Collapse chevron (right).
pub static ICON_COLLAPSE: Icon = Icon {
    name: "clustivo-sidebar-collapse",
    view: 16.0,
    body: r#"<path d="M6.2 4L10.2 8L6.2 12" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

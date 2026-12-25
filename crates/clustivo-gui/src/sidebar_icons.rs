#![cfg(feature = "rune-ui")]
//! Crisp `16x16` monochrome SVG [`rune::Icon`] statics for the Clustivo navigation sidebar,
//! Kubernetes resource categories, domain groups, and shell controls, plus full-color official
//! CNCF / Kubernetes vector logos (`IconKind::Color`) bundled offline under `assets/logos/`.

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

/// Official Kubernetes Gateway API emblem (emblem mark extracted without wordmark).
/// Source: https://kubernetes.io/blog/2026/08/03/gateway-api-v1-6-release/gateway-api-logo.svg
/// Asset: `crates/clustivo-gui/assets/logos/gateway-api.svg` (Apache-2.0 / Kubernetes Trademark Policy).
pub static ICON_GATEWAY_API: Icon = Icon {
    name: "clustivo-sidebar-gateway-api",
    view: 230.83,
    body: r##"<g transform="translate(-22.78 -9.09)" fill-rule="evenodd" clip-rule="evenodd"><path fill="#fbfcfe" d="M 134.5,17.5 C 137.85,17.335 141.183,17.5017 144.5,18C 170.5,30.3333 196.5,42.6667 222.5,55C 226.894,58.0684 229.728,62.235 231,67.5C 236.872,93.8622 242.872,120.196 249,146.5C 249.61,150.236 249.277,153.903 248,157.5C 230.333,179.833 212.667,202.167 195,224.5C 192.441,227.531 189.274,229.698 185.5,231C 154.5,231.667 123.5,231.667 92.5,231C 88.7257,229.698 85.559,227.531 83,224.5C 66.9068,203.984 50.5734,183.651 34,163.5C 27.7798,155.497 26.7798,146.83 31,137.5C 36.6667,113.167 42.3333,88.8333 48,64.5C 49.7735,59.7271 52.9402,56.2271 57.5,54C 83.2576,41.7854 108.924,29.6188 134.5,17.5 Z"/><path fill="#346de5" d="M 134.5,24.5 C 139.08,24.1134 143.414,24.9468 147.5,27C 171.045,38.606 194.712,49.9393 218.5,61C 222.491,63.7785 224.658,67.6119 225,72.5C 229.528,94.2768 234.528,115.943 240,137.5C 241.168,142.482 241.835,147.482 242,152.5C 241.439,154.725 240.439,156.725 239,158.5C 222.427,178.651 206.093,198.984 190,219.5C 188.269,221.617 186.102,223.117 183.5,224C 153.5,224.667 123.5,224.667 93.5,224C 73.0249,201.215 53.8582,177.382 36,152.5C 41.3608,123.356 47.6941,94.3556 55,65.5C 56.5,64 58,62.5 59.5,61C 84.8363,49.3308 109.836,37.1641 134.5,24.5 Z"/><path fill="#fafbfe" d="M 133.5,45.5 C 137.167,45.5 140.833,45.5 144.5,45.5C 144.5,52.8333 144.5,60.1667 144.5,67.5C 158.146,68.9079 169.979,74.2412 180,83.5C 186.083,79.5376 191.917,75.2043 197.5,70.5C 199.493,72.6655 201.327,74.9989 203,77.5C 203.749,78.635 203.583,79.635 202.5,80.5C 197.179,84.489 192.179,88.8223 187.5,93.5C 194.894,105.411 198.061,118.411 197,132.5C 198.785,133.24 200.618,133.907 202.5,134.5C 203.471,131.879 204.804,129.546 206.5,127.5C 212.363,132.529 217.697,138.029 222.5,144C 222.355,144.772 222.022,145.439 221.5,146C 214.573,148.476 207.573,150.643 200.5,152.5C 200.5,149.833 200.5,147.167 200.5,144.5C 198.208,144.756 196.041,144.423 194,143.5C 188.976,155.86 180.976,165.86 170,173.5C 170.384,176.309 171.384,178.975 173,181.5C 174.897,179.984 177.064,179.317 179.5,179.5C 178.903,187.153 178.403,194.82 178,202.5C 177.439,203.022 176.772,203.355 176,203.5C 169.677,199.182 163.344,194.848 157,190.5C 156.312,189.668 156.479,189.002 157.5,188.5C 159.332,187.752 160.999,186.752 162.5,185.5C 161.42,183.004 160.086,180.67 158.5,178.5C 145.627,183.814 132.794,183.814 120,178.5C 118.833,180.833 117.667,183.167 116.5,185.5C 117.912,186.806 119.579,187.64 121.5,188C 122.451,188.718 122.617,189.551 122,190.5C 115.505,195.521 108.671,199.854 101.5,203.5C 100.745,195.178 100.078,186.845 99.5,178.5C 101.816,179.36 104.149,179.86 106.5,180C 107.627,178.247 108.627,176.413 109.5,174.5C 97.8509,166.691 89.3509,156.358 84,143.5C 81.9592,144.423 79.7925,144.756 77.5,144.5C 77.8333,147.167 78.1667,149.833 78.5,152.5C 71.0621,150.856 63.7288,148.689 56.5,146C 55.9781,145.439 55.6448,144.772 55.5,144C 60.3409,138.232 65.6742,132.899 71.5,128C 72.3317,127.312 72.9984,127.479 73.5,128.5C 74.3094,130.071 74.6427,131.738 74.5,133.5C 76.7925,133.756 78.9592,133.423 81,132.5C 80.115,118.45 83.2817,105.45 90.5,93.5C 85.5084,88.6769 80.3418,84.0102 75,79.5C 75.7298,75.4517 77.8965,72.6183 81.5,71C 87.0109,75.1809 92.5109,79.3475 98,83.5C 108.046,74.2274 119.879,68.8941 133.5,67.5C 133.5,60.1667 133.5,52.8333 133.5,45.5 Z"/><path fill="#356ee5" d="M 127.5,79.5 C 129.5,79.5 131.5,79.5 133.5,79.5C 133.666,89.1724 133.5,98.8391 133,108.5C 132.275,109.059 131.442,109.392 130.5,109.5C 122.292,104.225 114.625,98.2248 107.5,91.5C 113.265,85.9526 119.932,81.9526 127.5,79.5 Z"/><path fill="#356de5" d="M 144.5,79.5 C 154.716,80.2764 163.382,84.2764 170.5,91.5C 163.172,97.9916 155.672,104.325 148,110.5C 147,109.833 146,109.167 145,108.5C 144.5,98.8391 144.334,89.1724 144.5,79.5 Z"/><path fill="#386ee5" d="M 99.5,100.5 C 107.134,105.665 114.468,111.332 121.5,117.5C 122.833,119.167 122.833,120.833 121.5,122.5C 112.581,125.153 103.581,127.486 94.5,129.5C 92.1812,119.117 93.8478,109.45 99.5,100.5 Z"/><path fill="#386fe5" d="M 177.5,100.5 C 184.058,109.086 186.058,118.752 183.5,129.5C 174.476,127.494 165.476,125.328 156.5,123C 155.24,121.186 155.24,119.353 156.5,117.5C 163.753,112.054 170.753,106.387 177.5,100.5 Z"/><path fill="#4173e6" d="M 135.5,116.5 C 141.755,115.261 145.422,117.761 146.5,124C 144.602,131.278 140.269,133.111 133.5,129.5C 130.544,124.611 131.211,120.278 135.5,116.5 Z"/><path fill="#386fe5" d="M 120.5,134.5 C 122.5,134.5 124.5,134.5 126.5,134.5C 123.684,144.464 119.517,153.797 114,162.5C 105.956,157.595 100.123,150.762 96.5,142C 96.9054,141.055 97.572,140.388 98.5,140C 105.962,138.134 113.295,136.301 120.5,134.5 Z"/><path fill="#386ee5" d="M 152.5,133.5 C 161.379,136.092 170.379,138.259 179.5,140C 180.428,140.388 181.095,141.055 181.5,142C 178.209,150.792 172.542,157.626 164.5,162.5C 159.86,154.421 155.693,146.087 152,137.5C 151.421,136.072 151.588,134.738 152.5,133.5 Z"/><path fill="#376ee5" d="M 136.5,141.5 C 138.604,141.201 140.604,141.534 142.5,142.5C 146.737,150.968 150.403,159.635 153.5,168.5C 148.384,169.489 143.218,170.156 138,170.5C 133.215,170.678 128.715,169.678 124.5,167.5C 129.059,159.051 133.059,150.384 136.5,141.5 Z"/></g>"##,
};

/// Official CNCF Argo CD color icon.
/// Source: https://raw.githubusercontent.com/cncf/artwork/main/projects/argo/icon/color/argo-icon-color.svg
/// Asset: `crates/clustivo-gui/assets/logos/argocd.svg` (Linux Foundation Trademark Policy).
pub static ICON_ARGOCD: Icon = Icon {
    name: "clustivo-sidebar-argocd",
    view: 747.0,
    body: r##"<g transform="translate(83 0)"><path fill="#fff" d="M336.76 437.61c0 28.31-18.83 43.36-49.29 43.36-30.45 0-47.2-17.84-47.2-43.36 0 0 16.75 23.65 47.2 23.65 30.46 0 49.3-23.65 49.3-23.65Z"/><path fill="#E2F5FC" d="M290.5 547.98c148.47 0 268.84-120.45 268.84-269.04 0-148.58-120.37-269.03-268.84-269.03-148.47 0-268.84 120.45-268.84 269.03 0 148.59 120.37 269.04 268.84 269.04Z"/><path fill="#CDECF6" d="M290.5 504.04c121.36 0 219.74-98.45 219.74-219.9S411.86 64.24 290.5 64.24c-121.36 0-219.74 98.45-219.74 219.9s98.38 219.9 219.74 219.9Z"/><path fill="#fff" d="M208.31 91.51a12.98 12.98 0 1 0 0-25.96 12.98 12.98 0 0 0 0 25.96Zm-96.57 325.82a4.5 4.5 0 1 0 7.08-5.54c-87.8-112.21-37.15-257.65 62.5-314.74a4.5 4.5 0 0 0-4.47-7.8C73.23 148.6 20.03 300.12 111.74 417.33Z"/><path fill="#B5D2F3" d="M19.26 225.54a3.5 3.5 0 1 0-7 0h7Zm-7 105.38a3.5 3.5 0 1 0 7 0h-7Zm555.07-105.88a3.5 3.5 0 1 0-7 0h7Zm-7 105.38a3.5 3.5 0 1 0 7 0h-7ZM289.79 555.97c153.28 0 277.54-124.35 277.54-277.73h-7c0 149.52-121.13 270.73-270.54 270.73v7Zm277.54-277.73C567.33 124.84 443.07.5 289.79.5v7c149.41 0 270.54 121.21 270.54 270.74h7ZM289.79.5C136.51.5 12.26 124.85 12.26 278.24h7C19.26 128.7 140.38 7.5 289.79 7.5v-7ZM12.26 278.24c0 153.38 124.25 277.73 277.53 277.73v-7c-149.4 0-270.53-121.2-270.53-270.73h-7Zm0-52.7v105.38h7V225.54h-7Zm548.07-.5v105.38h7V225.04h-7Z"/><path fill="#B5D2F3" d="M21.66 225.73a10.84 10.84 0 1 0-21.66 0v106.43a10.84 10.84 0 1 0 21.66 0V225.73Zm559.34 0a10.84 10.84 0 1 0-21.66 0v106.43a10.84 10.84 0 1 0 21.66 0V225.73Z"/><path fill="#FE733E" d="M171.17 687.76c12.53-5.1 9.98-10.2 9.98-12.74l-6.1-92.55-5.37-46.3-8.12-289.07c0-68.6 50.73-132.72 127.3-132.72s130.76 61.71 130.88 132.77c-2.2 137.24-5.9 189.47-11.07 288.02-.63 13.47-2.38 33.86-2.96 46.32-2.88 61.66-6.14 91.87-6.14 93.53 0 2.55-2.54 7.64 9.98 12.74 12.52 5.1 41.46 11.71 41.46 13.33 0 1.6-48.89 0-48.89 0-28.02 0-28.02-20.98-28.02-26.07 0-5.1-7.64-92.6-7.64-92.6l-2.55 112.99c0 5.1 2.55 12.74 20.38 17.84 0 0 38.91 5.89 38.91 8.01 0 2.13-46.55 0-46.55 0-35.45 0-35.45-20.75-35.45-20.75l-7.64-92.6S331 700.5 331 713.24c0 9.99 1.73 17.63 29.54 22.73 13.43 3.73 40.54 8.35 40.54 10.2 0 1.85-61.86 0-61.86 0-33.11-2.55-36.24-25.5-36.24-25.5l-12.55-46.14-12.5 46.15s-5.09 22.94-38.2 25.49c0 0-56.17 1.85-56.17 0s22.5-5.99 36.81-10.2c19.36-5.69 29.55-12.74 29.55-22.73 0-12.74-2.55-105.35-2.55-105.35l-7.64 92.6s0 22.74-35.45 22.74c0 0-50.5.15-50.5-1.98 0-2.12 42.64-8 42.64-8 17.83-5.1 20.38-12.75 20.38-17.85l-2.55-113s-7.64 87.5-7.64 92.6c0 5.1 0 28.05-28.02 28.05 0 0-47.13-2.33-47.13-3.95 0-1.6 27.18-6.25 39.7-11.35Z"/><path fill="#FE6446" d="M169.68 536.16s-5.23 12.8-17.05 19.7c-11.81 6.9-25.51 9.14-38.4 10.84 0 0 17.72 8.87 39.39 6.9 13.58-1.1 19.28 2.36 21.42 8.87l-5.36-46.3Zm238.99-.99s7.63 12.8 19.45 19.7c11.82 6.9 25.51 9.15 38.4 10.85 0 0-17.72 8.87-39.38 6.9-13.58-1.1-19.29 2.35-21.43 8.87l2.96-46.32Z"/><path fill="#FE6446" d="m408.81 533 .99-16.02c-62.56 29.54-120.7 26.43-120.7 26.43s-58.49 2.45-119.92-26.57l.4 15.57s43.82 26.94 119.52 26.94c75.7 0 119.71-26.35 119.71-26.35Z" opacity=".3"/><path fill="#FEA777" d="M238.78 194.25a17.84 17.84 0 1 0-.01-35.67 17.84 17.84 0 0 0 .01 35.67Z" opacity=".5"/><path fill="#FE6B3C" d="M419.5 249.06s1.88-22.34-7.88-48.94c-26.77-73.01-92.56-87.71-128.02-85.64 0 0 50.28 23.76 52.61 99.8 1.06 33.72 1.06 34.78 1.06 34.78h82.23Z"/><path fill="#fff" d="M336.76 437.61c0 28.31-11.39 72.92-49.29 72.92s-47.2-47.4-47.2-72.92c0 0 0 43.36 47.2 43.36 51.62 0 49.3-43.36 49.3-43.36Z"/><path fill="#070909" d="M336.76 437.61c0 28.31-11.39 72.92-49.29 72.92s-47.2-47.4-47.2-72.92c0 0 0 43.36 47.2 43.36 51.62 0 49.3-43.36 49.3-43.36Z"/><path fill="#FE6446" d="M197.93 394.25a77.82 77.82 0 0 0 77.8-77.85c0-43-34.83-77.85-77.8-77.85a77.82 77.82 0 0 0-77.8 77.85c0 43 34.84 77.85 77.8 77.85Z"/><path fill="#fff" d="M197.73 378.32a60.94 60.94 0 0 0 60.92-60.96 60.94 60.94 0 0 0-60.92-60.97 60.94 60.94 0 0 0-60.92 60.97 60.94 60.94 0 0 0 60.92 60.96Z"/><path fill="#090B0B" d="M195.96 325.27a18.72 18.72 0 1 0-.01-37.44 18.72 18.72 0 0 0 .01 37.44Z"/><path fill="#FE6446" d="M381.1 394.25a77.82 77.82 0 0 0 77.79-77.85c0-43-34.83-77.85-77.8-77.85a77.82 77.82 0 0 0-77.79 77.85c0 43 34.83 77.85 77.8 77.85Z"/><path fill="#fff" d="M378 378.21a60.94 60.94 0 0 0 60.93-60.96A60.94 60.94 0 0 0 378 256.29a60.94 60.94 0 0 0-60.92 60.96A60.94 60.94 0 0 0 378 378.21Z"/><path fill="#090B0B" d="M379.13 325.27a18.72 18.72 0 1 0-.02-37.44 18.72 18.72 0 0 0 .01 37.44Z"/></g>"##,
};

/// Official CNCF Flux CD color icon.
/// Source: https://raw.githubusercontent.com/cncf/artwork/main/projects/flux/icon/color/flux-icon-color.svg
/// Asset: `crates/clustivo-gui/assets/logos/fluxcd.svg` (Linux Foundation Trademark Policy).
pub static ICON_FLUXCD: Icon = Icon {
    name: "clustivo-sidebar-fluxcd",
    view: 364.0,
    body: r##"<g transform="translate(2.75 2.25)"><path d="M59.72393 97.77847a10.18251 10.18251 0 0 1 0-17.07393l114.0703-74.16023a10.18258 10.18258 0 0 1 11.10024 0l114.07029 74.16023a10.1825 10.1825 0 0 1 0 17.07394l-114.07029 74.16021a10.18254 10.18254 0 0 1-11.10024 0z" fill="#326ce5"/><path fill="#c1d2f7" d="M197.35565 110.866h7.91277a6.00326 6.00326 0 0 0 5.19908-9.005l-25.92381-44.902a6.00355 6.00355 0 0 0-10.39838 0l-25.924 44.902a6.00326 6.00326 0 0 0 5.19905 9.005h7.913a6.0034 6.0034 0 0 1 6.00341 6.0034v51.2563l5.31037 3.45252a12.28743 12.28743 0 0 0 13.39445 0l5.31062-3.45252v-51.25628a6.0034 6.0034 0 0 1 6.0034-6.00341z"/><path d="M173.79348 353.27108a10.12828 10.12828 0 0 0 3.45643 1.402c-2.17549-1.2312-4.38727-2.37429-6.62269-3.46036zm-6.45667-161.19546l-11.3157 7.35661a110.993 110.993 0 0 0 11.31571 6.5997zm24.01537 23.71607c9.73858 3.11505 19.81317 5.64851 30.10973 8.18655 10.92032 2.69182 21.97355 5.42717 32.81792 9.00839l-35.41606-23.02482a215.88133 215.88133 0 0 1-27.51161-9.41007zm0 62.19159v.58577c0 2.56929-2.68787 4.65195-6.00338 4.65195h-12.00855c-3.31549 0-6.00338-2.08266-6.00338-4.65195v-6.60473c-24.90538-6.40209-49.87294-14.48506-70.85945-33.8211L81.94819 247.589c22.46761 22.0509 50.27893 28.93291 79.71441 36.1886 27.17852 6.69856 55.18051 13.65144 78.68557 33.44222l14.67907-9.54334c-18.53142-16.50431-40.40962-23.68778-63.67506-29.6932zm-98.03756 22.96639l38.90829 25.29525c20.06438 5.11336 40.20029 11.24773 58.311 23.36044l14.90023-9.687c-19.7518-13.6724-42.5505-19.3134-66.41889-25.197-15.28704-3.76779-30.83479-7.6166-45.70063-13.77169zm74.02219-82.25413a124.3199 124.3199 0 0 1-21.53392-12.62006l-14.80531 9.62521a124.54057 124.54057 0 0 0 36.33923 18.708zm51.41006 16.29412c-9.1062-2.24474-18.30362-4.52388-27.39469-7.29853v13.68209q5.051 1.2853 10.17672 2.53817c29.93438 7.37818 60.8879 15.00885 85.70767 39.82861.60979.60979 1.16261 1.23989 1.752 1.85715l9.97427-6.48445a10.10425 10.10425 0 0 0 3.47529-3.79928c-1.06644-1.17252-2.144-2.34132-3.28875-3.48612-22.58513-22.5853-50.66938-29.50856-80.40251-36.83764zm-19.93295 19.93298q-3.72217-.91747-7.46168-1.85484v13.20974c25.81676 6.56181 51.80263 14.68843 73.4551 35.04069l14.52114-9.44055c-.03854-.03875-.07256-.07916-.11131-.11792-22.58546-22.58524-50.66975-29.50848-80.40325-36.83712zm-31.47711-8.58681c-16.28-5.27813-32.11777-12.39682-46.344-24.13081l-14.68176 9.5451c17.87023 15.55727 38.7844 22.67266 61.02572 28.50068z" fill="none"/><path d="M73.24049 254.95972c-.348-.348-.6585-.70949-.99967-1.05976l-12.51495 8.13648a10.16548 10.16548 0 0 0-1.64428 1.3968c1.05336 1.15677 2.11561 2.31024 3.24544 3.44 22.5852 22.58519 50.66968 29.50838 80.40322 36.83688 25.3425 6.24691 51.40113 12.71661 73.86454 29.60253l14.80574-9.62562c-20.86424-16.41993-45.53021-22.50891-71.45287-28.898-29.93385-7.37888-60.88738-15.00944-85.70717-39.82931z" fill="none"/><path d="M218.86377 209.9618l-27.51159-17.886v8.4759a215.88 215.88 0 0 0 27.51159 9.4101zm-27.51159 5.82989v11.89938c9.09108 2.77471 18.28849 5.05388 27.39469 7.29853 29.73311 7.32909 57.81738 14.25232 80.40261 36.83773 1.14474 1.14474 2.22232 2.31354 3.28875 3.48611a10.19327 10.19327 0 0 0-3.4753-13.27711l-44.6831-29.04976c-10.84437-3.58121-21.89768-6.31656-32.81794-9.00838-10.29656-2.53799-20.37113-5.07145-30.10971-8.1865zm-24.01537-9.75969a110.99292 110.99292 0 0 1-11.31571-6.59969l-10.21821 6.6432a124.31932 124.31932 0 0 0 21.53392 12.62007zm34.19212 37.87941q-5.12528-1.26352-10.17673-2.53816v11.6946q3.73686.938 7.46168 1.85485c29.73352 7.32863 57.8178 14.25187 80.40318 36.83709.03876.03876.07277.07916.11132.11792l9.66023-6.28051c-.58945-.61726-1.14225-1.24733-1.752-1.85715-24.81978-24.81979-55.7733-32.45048-85.70768-39.82864zm-34.19212-9.50272a124.54057 124.54057 0 0 1-36.33923-18.708l-10.00473 6.50436c14.22612 11.734 30.06393 18.85268 46.344 24.1308zm0 25.84203c-22.24132-5.828-43.1555-12.94341-61.02572-28.5006l-9.8338 6.39315c20.98652 19.336 45.95407 27.41893 70.85947 33.8211zm24.01537 17.73256c23.26546 6.00539 45.14367 13.18886 63.67506 29.69312l9.78-6.35823c-21.65249-20.35225-47.63835-28.47893-73.45509-35.04068zM81.94813 247.589l-9.70729 6.311c.34117.35032.65166.71178.99967 1.05976 24.81977 24.81979 55.77329 32.45043 85.70706 39.82925 25.92266 6.38909 50.58863 12.47807 71.45288 28.898l9.94772-6.46724c-23.50506-19.79078-51.507-26.74365-78.68557-33.44222-29.43548-7.25569-57.2468-14.1377-79.71447-36.18855zM61.327 266.87321c-1.12983-1.12983-2.19209-2.28328-3.24545-3.44a10.1544 10.1544 0 0 0 1.64428 15.67957l33.5887 21.83694c14.86583 6.15509 30.41359 10.0039 45.70058 13.77166 23.8684 5.88357 46.66708 11.52464 66.4189 25.197l10.1606-6.6057c-22.46332-16.88587-48.522-23.35562-73.86447-29.60253-29.73343-7.32851-57.81791-14.25175-80.40314-36.83694zm109.30024 84.33948c2.2354 1.0861 4.44718 2.22919 6.62269 3.46036a10.16012 10.16012 0 0 0 7.64543-1.402l5.63858-3.66577c-18.11065-12.11266-38.24653-18.247-58.31095-23.36044z" fill="#326ce5"/></g>"##,
};

/// Official CNCF External Secrets Operator color icon.
/// Source: https://raw.githubusercontent.com/cncf/artwork/main/projects/external-secrets-operator/icon/color/eso-icon-color.svg
/// Asset: `crates/clustivo-gui/assets/logos/external-secrets.svg` (Linux Foundation Trademark Policy).
pub static ICON_EXTERNAL_SECRETS: Icon = Icon {
    name: "clustivo-sidebar-external-secrets",
    view: 165.47,
    body: r##"<g id="b"><g id="c"><g><circle fill="#032e49" cx="82.73" cy="82.73" r="82.73"/><g><path fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" d="M84.62,45.71c4.91,0,8.9,3.98,8.9,8.9"/><path fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round" d="M59.86,62.99c0-12.66,10.26-22.92,22.92-22.92s22.92,10.26,22.92,22.92"/><g><path fill="#ffffff" d="M76.25,98.95c-.21,.29-.43,.43-.65,.43s-.44-.1-.66-.29c-.22-.19-.33-.38-.33-.56s.09-.37,.26-.56l1.61-2.26-2.15-.69c-.42-.13-.63-.35-.63-.66,0-.17,.03-.32,.09-.46,.11-.4,.35-.6,.72-.6,.08,0,.21,.02,.4,.06l2.21,.72v-2.35c0-.57,.29-.86,.86-.86s.86,.29,.86,.86v2.35l2.15-.72c.19-.04,.35-.06,.49-.06s.29,.1,.46,.29c.17,.19,.26,.44,.26,.76s-.21,.54-.63,.67l-2.18,.69,1.63,2.26c.15,.17,.23,.35,.23,.54s-.11,.38-.33,.57c-.22,.19-.43,.29-.64,.29s-.42-.14-.63-.43l-1.69-2.38-1.69,2.38Z"/><path fill="#ffffff" d="M66.57,98.95c-.21,.29-.43,.43-.65,.43s-.44-.1-.66-.29c-.22-.19-.33-.38-.33-.56s.09-.37,.26-.56l1.61-2.26-2.15-.69c-.42-.13-.63-.35-.63-.66,0-.17,.03-.32,.09-.46,.11-.4,.35-.6,.72-.6,.08,0,.21,.02,.4,.06l2.21,.72v-2.35c0-.57,.29-.86,.86-.86s.86,.29,.86,.86v2.35l2.15-.72c.19-.04,.35-.06,.49-.06s.29,.1,.46,.29c.17,.19,.26,.44,.26,.76s-.21,.54-.63,.67l-2.18,.69,1.63,2.26c.15,.17,.23,.35,.23,.54s-.11,.38-.33,.57c-.22,.19-.43,.29-.64,.29s-.42-.14-.63-.43l-1.69-2.38-1.69,2.38Z"/><path fill="#ffffff" d="M85.92,98.95c-.21,.29-.43,.43-.65,.43s-.44-.1-.66-.29c-.22-.19-.33-.38-.33-.56s.09-.37,.26-.56l1.61-2.26-2.15-.69c-.42-.13-.63-.35-.63-.66,0-.17,.03-.32,.09-.46,.11-.4,.35-.6,.72-.6,.08,0,.21,.02,.4,.06l2.21,.72v-2.35c0-.57,.29-.86,.86-.86s.86,.29,.86,.86v2.35l2.15-.72c.19-.04,.35-.06,.49-.06s.29,.1,.46,.29c.17,.19,.26,.44,.26,.76s-.21,.54-.63,.67l-2.18,.69,1.63,2.26c.15,.17,.23,.35,.23,.54s-.11,.38-.33,.57c-.22,.19-.43,.29-.64,.29s-.42-.14-.63-.43l-1.69-2.38-1.69,2.38Z"/><path fill="#ffffff" d="M95.6,98.95c-.21,.29-.43,.43-.65,.43s-.44-.1-.66-.29c-.22-.19-.33-.38-.33-.56s.09-.37,.26-.56l1.61-2.26-2.15-.69c-.42-.13-.63-.35-.63-.66,0-.17,.03-.32,.09-.46,.11-.4,.35-.6,.72-.6,.08,0,.21,.02,.4,.06l2.21,.72v-2.35c0-.57,.29-.86,.86-.86s.86,.29,.86,.86v2.35l2.15-.72c.19-.04,.35-.06,.49-.06s.29,.1,.46,.29c.17,.19,.26,.44,.26,.76s-.21,.54-.63,.67l-2.18,.69,1.63,2.26c.15,.17,.23,.35,.23,.54s-.11,.38-.33,.57c-.22,.19-.43,.29-.64,.29s-.42-.14-.63-.43l-1.69-2.38-1.69,2.38Z"/></g><rect fill="none" stroke="#ffffff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" x="57.56" y="87.66" width="50.43" height="14.93" rx=".87" ry=".87"/><g><path fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" d="M31.15,101.61c0-4.91,3.98-8.9,8.9-8.9"/><path fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" d="M24.94,108.73c0-3.43,2.78-6.22,6.22-6.22s6.22,2.78,6.22,6.22"/><line fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round" x1="44.3" y1="84.1" x2="44.3" y2="102.85"/></g><g><path fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" d="M134.31,101.61c0-4.91-3.98-8.9-8.9-8.9"/><path fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" d="M140.53,108.73c0-3.43-2.78-6.22-6.22-6.22s-6.22,2.78-6.22,6.22"/><line fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round" x1="121.17" y1="84.1" x2="121.17" y2="102.85"/></g><g><circle fill="#ffffff" stroke="#ffffff" stroke-miterlimit="10" cx="82.78" cy="19.49" r="4.3"/><line fill="#ffffff" stroke="#ffffff" stroke-width="4" stroke-linecap="round" x1="82.78" y1="21.23" x2="82.78" y2="39.18"/></g><g><polyline fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round" points="79.23 121.53 50.29 121.83 50.29 68.42 115.18 68.42 115.18 121.83 90.87 121.58"/><polygon fill="#ffffff" points="92.07 117.61 85.13 121.53 91.99 125.58 92.07 117.61"/></g></g></g></g></g>"##,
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

/// Activity & Log (rounded log sheet with live pulse waveform and log lines).
pub static ICON_ERRORS: Icon = Icon {
    name: "clustivo-sidebar-activity-log",
    view: 16.0,
    body: r#"<rect x="2.1" y="2.3" width="11.8" height="11.4" rx="2.3" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M4.2 7.2H5.8L7 4.9L8.7 9.4L9.9 7.2H11.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M4.6 11.4H8.6M10.1 11.4H11.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Updates & About / circular refresh-download arrow.
pub static ICON_UPDATES: Icon = Icon {
    name: "clustivo-sidebar-updates",
    view: 16.0,
    body: r#"<path d="M8 2.2V9.8M5.2 7.2L8 10L10.8 7.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M2.6 10.6V12.2C2.6 12.9 3.1 13.4 3.8 13.4H12.2C12.9 13.4 13.4 12.9 13.4 12.2V10.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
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

/// Clustivo Concept B (Cluster Triad) full-color brand mark tuned for dark surfaces.
pub static ICON_CLUSTIVO_BRAND_DARK: Icon = Icon {
    name: "clustivo-brand-triad-dark",
    view: 640.0,
    body: r##"<g transform="translate(-192 -182)"><path d="M 489.48 459.00 Q 512.00 472.00 534.52 459.00 L 709.45 358.00 Q 731.97 345.00 709.45 332.00 L 534.52 231.00 Q 512.00 218.00 489.48 231.00 L 314.55 332.00 Q 292.03 345.00 314.55 358.00 Z" fill="#F8FAFC"/><path d="M 454.84 519.00 Q 477.36 532.00 477.36 558.00 L 477.36 760.00 Q 477.36 786.00 454.84 773.00 L 279.91 672.00 Q 257.39 659.00 257.39 633.00 L 257.39 431.00 Q 257.39 405.00 279.91 418.00 Z" fill="#38BDF8"/><path d="M 546.64 558.00 Q 546.64 532.00 569.16 519.00 L 744.09 418.00 Q 766.61 405.00 766.61 431.00 L 766.61 633.00 Q 766.61 659.00 744.09 672.00 L 569.16 773.00 Q 546.64 786.00 546.64 760.00 Z" fill="#0284C7"/></g>"##,
};

/// Clustivo Concept B (Cluster Triad) full-color brand mark tuned for light surfaces.
pub static ICON_CLUSTIVO_BRAND_LIGHT: Icon = Icon {
    name: "clustivo-brand-triad-light",
    view: 640.0,
    body: r##"<g transform="translate(-192 -182)"><path d="M 489.48 459.00 Q 512.00 472.00 534.52 459.00 L 709.45 358.00 Q 731.97 345.00 709.45 332.00 L 534.52 231.00 Q 512.00 218.00 489.48 231.00 L 314.55 332.00 Q 292.03 345.00 314.55 358.00 Z" fill="#38BDF8"/><path d="M 454.84 519.00 Q 477.36 532.00 477.36 558.00 L 477.36 760.00 Q 477.36 786.00 454.84 773.00 L 279.91 672.00 Q 257.39 659.00 257.39 633.00 L 257.39 431.00 Q 257.39 405.00 279.91 418.00 Z" fill="#0284C7"/><path d="M 546.64 558.00 Q 546.64 532.00 569.16 519.00 L 744.09 418.00 Q 766.61 405.00 766.61 431.00 L 766.61 633.00 Q 766.61 659.00 744.09 672.00 L 569.16 773.00 Q 546.64 786.00 546.64 760.00 Z" fill="#0F172A"/></g>"##,
};

//! Self-contained embedded Web Console assets for `clustivo --web-server` (`F-23.2`).
//!
//! Zero external CDNs, zero external scripts/fonts, strictly `< 45 KiB` total, and fully
//! compatible with `Content-Security-Policy: default-src 'self'; script-src 'self'`.

/// Hard size budget for combined embedded web console assets (`45 KiB`).
pub const MAX_WEB_ASSETS_TOTAL_BYTES: usize = 45 * 1024;

/// Embedded `index.html` for the Clustivo self-hosted multi-tenant Web Console.
pub const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Clustivo Web Console</title>
<link rel="stylesheet" href="/app.css">
</head>
<body>
<header class="topbar">
  <div class="brand">
    <span class="logo">CLUSTIVO</span>
    <span id="mode-badge" class="badge badge-ro">READ-ONLY</span>
    <span id="prod-badge" class="badge badge-prod hidden">PRODUCTION</span>
  </div>
  <div class="controls">
    <select id="cluster-select" aria-label="Cluster"></select>
    <input id="ns-filter" type="text" placeholder="Namespace (all)" aria-label="Namespace filter">
    <input id="search-input" type="search" placeholder="Filter resources..." aria-label="Search resources">
    <button id="auth-btn" type="button">Auth Token</button>
  </div>
</header>

<section id="auth-bar" class="auth-bar hidden">
  <label for="token-input">Bearer Token:</label>
  <input id="token-input" type="password" placeholder="Paste session or bearer token" autocomplete="off">
  <button id="token-save" type="button">Sign In</button>
  <button id="token-clear" type="button">Sign Out</button>
  <span id="auth-msg" class="muted"></span>
</section>

<nav class="tabs" role="tablist">
  <button class="tab active" data-tab="resources" type="button">Resources</button>
  <button class="tab" data-tab="pulse" type="button">Pulse &amp; Incidents</button>
  <button class="tab" data-tab="logs" type="button">Live Pod Logs (SSE)</button>
  <button class="tab" data-tab="errors" type="button">Error Logs</button>
</nav>

<main class="layout">
  <section id="panel-resources" class="panel">
    <div class="toolbar">
      <select id="kind-select" aria-label="Resource kind">
        <option value="Pod">Pods</option>
        <option value="Deployment">Deployments</option>
        <option value="Service">Services</option>
        <option value="Node">Nodes</option>
        <option value="ConfigMap">ConfigMaps</option>
        <option value="Secret">Secrets (Redacted)</option>
        <option value="Ingress">Ingresses</option>
        <option value="Event">Events</option>
      </select>
      <button id="refresh-btn" type="button">Refresh</button>
      <span id="res-count" class="muted">0 resources</span>
      <span class="spacer"></span>
      <button id="page-prev" type="button">Prev</button>
      <span id="page-info" class="muted">Page 1</span>
      <button id="page-next" type="button">Next</button>
    </div>
    <div class="split">
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Namespace</th><th>Name</th><th>Kind</th><th>Status</th><th>Health</th></tr>
          </thead>
          <tbody id="res-tbody"></tbody>
        </table>
      </div>
      <aside class="inspector">
        <div class="inspector-head">
          <strong id="yaml-title">YAML Inspector (Secret-Redacted)</strong>
          <button id="open-logs-btn" type="button" class="hidden">Stream Logs</button>
        </div>
        <pre id="yaml-view" class="code">Select a resource row to inspect redacted YAML.</pre>
      </aside>
    </div>
  </section>

  <section id="panel-pulse" class="panel hidden">
    <div class="toolbar">
      <button id="pulse-refresh" type="button">Refresh Pulse</button>
      <span id="pulse-status" class="muted"></span>
    </div>
    <div id="pulse-cards" class="cards"></div>
    <h3>Correlated Incidents &amp; Sanitizer Findings</h3>
    <pre id="pulse-detail" class="code">No pulse data loaded.</pre>
  </section>

  <section id="panel-logs" class="panel hidden">
    <div class="toolbar">
      <input id="log-ns" type="text" placeholder="namespace" value="default">
      <input id="log-pod" type="text" placeholder="pod-name">
      <button id="log-start" type="button">Start SSE</button>
      <button id="log-stop" type="button">Stop</button>
      <span id="log-state" class="muted">Idle</span>
    </div>
    <pre id="log-output" class="code log-box"></pre>
  </section>

  <section id="panel-errors" class="panel hidden">
    <div class="toolbar">
      <button id="err-refresh" type="button">Refresh Error Logs</button>
      <span id="err-count" class="muted">0 entries</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Time</th><th>Severity</th><th>Source</th><th>Target</th><th>Message</th></tr>
        </thead>
        <tbody id="err-tbody"></tbody>
      </table>
    </div>
  </section>
</main>

<script src="/app.js"></script>
</body>
</html>
"#;

/// Embedded `app.css` (dark-first system font stack, zero external CDN/font requests).
pub const APP_CSS: &str = r#":root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--accent:#2f81f7;--ok:#3fb950;--warn:#d29922;--err:#f85149}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.45 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.hidden{display:none!important}
.topbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;padding:10px 14px;background:var(--panel);border-bottom:1px solid var(--border)}
.brand,.controls,.toolbar,.inspector-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.logo{font-weight:700;letter-spacing:.08em;color:var(--accent)}
.badge{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}
.badge-ro{background:#1f3a2e;color:var(--ok);border:1px solid #2ea043}
.badge-rw{background:#3b2e16;color:var(--warn);border:1px solid var(--warn)}
.badge-prod{background:#491b1d;color:#ff7b72;border:1px solid var(--err)}
.auth-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:8px 14px;background:#11161d;border-bottom:1px solid var(--border)}
.tabs{display:flex;gap:4px;padding:6px 14px 0;background:var(--panel);border-bottom:1px solid var(--border)}
.tab{background:transparent;color:var(--muted);border:1px solid transparent;border-bottom:none;padding:7px 12px;cursor:pointer;border-radius:6px 6px 0 0}
.tab.active{background:var(--bg);color:var(--fg);border-color:var(--border)}
input,select,button{background:#0d1117;color:var(--fg);border:1px solid var(--border);border-radius:5px;padding:5px 8px;font:inherit}
button{cursor:pointer;background:#21262d}
button:hover{border-color:var(--accent)}
.layout{padding:12px 14px}
.toolbar{margin-bottom:10px}
.spacer{flex:1}
.muted{color:var(--muted);font-size:12px}
.split{display:grid;grid-template-columns:1.2fr 1fr;gap:12px}
@media(max-width:960px){.split{grid-template-columns:1fr}}
.table-wrap{border:1px solid var(--border);border-radius:6px;overflow:auto;max-height:70vh;background:var(--panel)}
table{width:100%;border-collapse:collapse}
th,td{padding:6px 10px;border-bottom:1px solid var(--border);text-align:left;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:260px}
tbody tr:hover{background:#1f2937;cursor:pointer}
.inspector{border:1px solid var(--border);border-radius:6px;background:var(--panel);padding:10px;display:flex;flex-direction:column;gap:8px;max-height:70vh}
.code{margin:0;padding:10px;background:#0a0d12;border:1px solid var(--border);border-radius:5px;overflow:auto;font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word;flex:1}
.log-box{min-height:58vh;max-height:70vh}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin-bottom:12px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:10px}
.card-k{color:var(--muted);font-size:11px;text-transform:uppercase}
.card-v{font-size:18px;font-weight:600;margin-top:4px}
"#;

/// Embedded `app.js` (zero external dependencies, strict CSP-safe, Bearer + CSRF + SSE).
pub const APP_JS: &str = r#"(() => {
  const PAGE_SIZE = 50;
  let clusters = [];
  let allResources = [];
  let page = 0;
  let logAbort = null;
  let selectedRec = null;

  const $ = (id) => document.getElementById(id);
  const getToken = () => sessionStorage.getItem("clustivo_web_token") || "";
  const authHeaders = (extra = {}) => {
    const h = Object.assign({ "X-Clustivo-CSRF": "1" }, extra);
    const t = getToken();
    if (t) h["Authorization"] = "Bearer " + t;
    return h;
  };

  async function apiGet(path) {
    const res = await fetch(path, { headers: authHeaders() });
    if (res.status === 401 || res.status === 403) {
      $("auth-bar").classList.remove("hidden");
      $("auth-msg").textContent = "Authentication required (" + res.status + ")";
      throw new Error("HTTP " + res.status);
    }
    if (!res.ok) throw new Error("HTTP " + res.status);
    return res.json();
  }

  function activeCluster() {
    return $("cluster-select").value || "";
  }

  function updateBadges() {
    const cid = activeCluster();
    const c = clusters.find((x) => x.cluster_id === cid);
    const ro = !c || c.effective_read_only;
    const badge = $("mode-badge");
    badge.textContent = ro ? "READ-ONLY" : "WRITABLE";
    badge.className = "badge " + (ro ? "badge-ro" : "badge-rw");
    $("prod-badge").classList.toggle("hidden", !(c && c.is_production));
  }

  async function loadClusters() {
    const data = await apiGet("/api/v1/clusters");
    clusters = data.clusters || [];
    const sel = $("cluster-select");
    const prev = sel.value;
    sel.innerHTML = "";
    for (const c of clusters) {
      const opt = document.createElement("option");
      opt.value = c.cluster_id;
      opt.textContent = (c.display_name || c.cluster_id) + (c.is_production ? " [PROD]" : "");
      sel.appendChild(opt);
    }
    if (prev && clusters.some((x) => x.cluster_id === prev)) sel.value = prev;
    updateBadges();
    await loadResources();
  }

  async function loadResources() {
    const cid = activeCluster();
    if (!cid) return;
    const kind = encodeURIComponent($("kind-select").value);
    const ns = $("ns-filter").value.trim();
    const qs = ns ? "?namespace=" + encodeURIComponent(ns) : "";
    const data = await apiGet("/api/v1/clusters/" + encodeURIComponent(cid) + "/resources/" + kind + qs);
    allResources = data.resources || [];
    page = 0;
    renderResources();
  }

  function renderResources() {
    const q = $("search-input").value.trim().toLowerCase();
    const filtered = q
      ? allResources.filter((r) =>
          (r.name || "").toLowerCase().includes(q) ||
          (r.namespace || "").toLowerCase().includes(q) ||
          (r.status || "").toLowerCase().includes(q))
      : allResources;
    const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    if (page >= pages) page = pages - 1;
    const slice = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
    $("res-count").textContent = filtered.length + " resources";
    $("page-info").textContent = "Page " + (page + 1) + " / " + pages;
    const tbody = $("res-tbody");
    tbody.innerHTML = "";
    for (const r of slice) {
      const tr = document.createElement("tr");
      for (const val of [r.namespace || "-", r.name, r.kind, r.status || "-", r.health || "-"]) {
        const td = document.createElement("td");
        td.textContent = String(val);
        tr.appendChild(td);
      }
      tr.addEventListener("click", () => inspectResource(r));
      tbody.appendChild(tr);
    }
  }

  async function inspectResource(rec) {
    selectedRec = rec;
    const cid = activeCluster();
    const ns = rec.namespace || "_cluster";
    $("yaml-title").textContent = rec.kind + " / " + (rec.namespace ? rec.namespace + "/" : "") + rec.name;
    $("open-logs-btn").classList.toggle("hidden", rec.kind !== "Pod");
    $("yaml-view").textContent = "Loading redacted YAML...";
    try {
      const data = await apiGet(
        "/api/v1/clusters/" + encodeURIComponent(cid) + "/yaml/" +
        encodeURIComponent(rec.kind) + "/" + encodeURIComponent(ns) + "/" + encodeURIComponent(rec.name)
      );
      $("yaml-view").textContent = data.yaml || "(empty)";
    } catch (e) {
      $("yaml-view").textContent = "Failed loading YAML: " + e.message;
    }
  }

  async function loadPulse() {
    const cid = activeCluster();
    if (!cid) return;
    $("pulse-status").textContent = "Refreshing...";
    const data = await apiGet("/api/v1/clusters/" + encodeURIComponent(cid) + "/pulse");
    $("pulse-status").textContent = "Updated";
    const cards = $("pulse-cards");
    cards.innerHTML = "";
    const metrics = [
      ["Sanitizer Score", data.sanitizer_score ?? "N/A"],
      ["Incidents", (data.incidents || []).length],
      ["Control Plane", data.control_plane_ready ? "Ready" : "Check"],
      ["Read-Only", data.effective_read_only ? "Locked" : "Writable"]
    ];
    for (const [k, v] of metrics) {
      const div = document.createElement("div");
      div.className = "card";
      const dk = document.createElement("div");
      dk.className = "card-k";
      dk.textContent = k;
      const dv = document.createElement("div");
      dv.className = "card-v";
      dv.textContent = String(v);
      div.append(dk, dv);
      cards.appendChild(div);
    }
    $("pulse-detail").textContent = JSON.stringify(data, null, 2);
  }

  async function startLogStream() {
    stopLogStream();
    const cid = activeCluster();
    const ns = $("log-ns").value.trim() || "default";
    const pod = $("log-pod").value.trim();
    if (!cid || !pod) return;
    logAbort = new AbortController();
    $("log-output").textContent = "";
    $("log-state").textContent = "Streaming...";
    try {
      const res = await fetch(
        "/api/v1/clusters/" + encodeURIComponent(cid) + "/logs/" +
        encodeURIComponent(ns) + "/" + encodeURIComponent(pod),
        { headers: authHeaders({ "Accept": "text/event-stream" }), signal: logAbort.signal }
      );
      if (!res.ok || !res.body) throw new Error("HTTP " + res.status);
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const parts = buf.split("\n\n");
        buf = parts.pop() || "";
        for (const frame of parts) {
          const trimmed = frame.trim();
          if (!trimmed || trimmed.startsWith(":")) continue;
          if (trimmed.startsWith("data:")) {
            const raw = trimmed.slice(5).trim();
            let line = raw;
            try {
              const obj = JSON.parse(raw);
              if (obj && typeof obj === "object" && typeof obj.text === "string") {
                const ts = obj.timestamp ? "[" + String(obj.timestamp) + "] " : "";
                const ctr = obj.container ? "[" + String(obj.container) + "] " : "";
                line = ts + ctr + obj.text;
              }
            } catch (_) {
              line = raw;
            }
            $("log-output").textContent += line + "\n";
          }
        }
      }
      $("log-state").textContent = "Stream ended";
    } catch (e) {
      $("log-state").textContent = e.name === "AbortError" ? "Stopped" : "Error: " + e.message;
    }
  }

  function stopLogStream() {
    if (logAbort) { logAbort.abort(); logAbort = null; }
  }

  async function loadErrorLogs() {
    const data = await apiGet("/api/v1/error-logs");
    const rows = data.entries || [];
    $("err-count").textContent = rows.length + " entries";
    const tbody = $("err-tbody");
    tbody.innerHTML = "";
    for (const e of rows) {
      const tr = document.createElement("tr");
      const ts = e.timestamp_epoch_ms ? new Date(e.timestamp_epoch_ms).toISOString() : "-";
      for (const val of [ts, e.severity || "-", e.source || "-", e.target || "-", e.message || ""]) {
        const td = document.createElement("td");
        td.textContent = String(val);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  function switchTab(name) {
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    ["resources", "pulse", "logs", "errors"].forEach((p) => {
      $("panel-" + p).classList.toggle("hidden", p !== name);
    });
    if (name === "pulse") loadPulse().catch(() => {});
    if (name === "errors") loadErrorLogs().catch(() => {});
  }

  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  $("auth-btn").addEventListener("click", () => $("auth-bar").classList.toggle("hidden"));
  $("token-save").addEventListener("click", () => {
    sessionStorage.setItem("clustivo_web_token", $("token-input").value.trim());
    $("token-input").value = "";
    $("auth-bar").classList.add("hidden");
    $("auth-msg").textContent = "";
    loadClusters().catch(() => {});
  });
  $("token-clear").addEventListener("click", () => {
    sessionStorage.removeItem("clustivo_web_token");
    $("auth-msg").textContent = "Signed out";
  });
  $("cluster-select").addEventListener("change", () => { updateBadges(); loadResources().catch(() => {}); });
  $("kind-select").addEventListener("change", () => loadResources().catch(() => {}));
  $("refresh-btn").addEventListener("click", () => loadResources().catch(() => {}));
  $("ns-filter").addEventListener("change", () => loadResources().catch(() => {}));
  $("search-input").addEventListener("input", renderResources);
  $("page-prev").addEventListener("click", () => { if (page > 0) { page--; renderResources(); } });
  $("page-next").addEventListener("click", () => { page++; renderResources(); });
  $("open-logs-btn").addEventListener("click", () => {
    if (!selectedRec) return;
    $("log-ns").value = selectedRec.namespace || "default";
    $("log-pod").value = selectedRec.name;
    switchTab("logs");
    startLogStream();
  });
  $("pulse-refresh").addEventListener("click", () => loadPulse().catch(() => {}));
  $("log-start").addEventListener("click", startLogStream);
  $("log-stop").addEventListener("click", stopLogStream);
  $("err-refresh").addEventListener("click", () => loadErrorLogs().catch(() => {}));

  loadClusters().catch(() => { $("auth-bar").classList.remove("hidden"); });
})();
"#;

/// Combined byte length of all embedded web console assets.
#[must_use]
pub const fn total_web_assets_bytes() -> usize {
    INDEX_HTML.len() + APP_CSS.len() + APP_JS.len()
}

#[cfg(test)]
mod tests {
    use super::{APP_CSS, APP_JS, INDEX_HTML, MAX_WEB_ASSETS_TOTAL_BYTES, total_web_assets_bytes};

    #[test]
    fn embedded_web_assets_stay_under_45kib_and_contain_zero_external_cdns() {
        assert!(
            total_web_assets_bytes() < MAX_WEB_ASSETS_TOTAL_BYTES,
            "embedded web assets ({} bytes) exceeded 45 KiB budget",
            total_web_assets_bytes()
        );
        for asset in [INDEX_HTML, APP_CSS, APP_JS] {
            let lower = asset.to_ascii_lowercase();
            assert!(
                !lower.contains("http://"),
                "unexpected external http:// reference"
            );
            assert!(
                !lower.contains("https://"),
                "unexpected external https:// CDN reference"
            );
            assert!(!lower.contains("cdn."), "unexpected CDN reference");
        }
        assert!(INDEX_HTML.contains("/app.css"));
        assert!(INDEX_HTML.contains("/app.js"));
        assert!(
            !INDEX_HTML.contains("<script>"),
            "inline script violates strict CSP"
        );
    }
}

/* Arbiter Console - a no-build, dependency-free admin SPA.
   Talks only to the documented /admin/v1 API (API-first: anything the UI
   does, your CI can do too). */
"use strict";

/* ---------------- tiny core ---------------- */

const $ = (sel, el) => (el || document).querySelector(sel);
const app = document.getElementById("app");

function esc(s) {
  return String(s == null ? "" : s)
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function toast(msg, kind) {
  const el = document.createElement("div");
  el.className = "toast " + (kind || "");
  el.textContent = msg;
  document.getElementById("toasts").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function api(method, path, body) {
  const res = await fetch("/admin/v1" + path, {
    method,
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401 && location.hash !== "#/login") {
    location.hash = "#/login";
    throw new Error("authentication required");
  }
  let data = null;
  try { data = await res.json(); } catch (e) { data = {}; }
  if (!res.ok) {
    const detail = (data && data.detail) || res.statusText;
    const err = new Error(detail);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}
const GET = (p) => api("GET", p);
const POST = (p, b) => api("POST", p, b === undefined ? {} : b);
const DEL = (p) => api("DELETE", p);

function fmtTime(epoch) {
  if (!epoch) return "-";
  return new Date(epoch * 1000).toLocaleString([], {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}
function ago(epoch) {
  if (!epoch) return "-";
  const s = Math.max(0, Date.now() / 1000 - epoch);
  if (s < 60) return Math.floor(s) + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  return Math.floor(s / 86400) + "d ago";
}
function short(id) { return id ? String(id).slice(0, 8) : "-"; }

function verdictBadge(v, would) {
  const map = { ALLOW: "allow", DENY: "deny", TRANSFORM: "transform", REQUIRE_APPROVAL: "approval" };
  let html = '<span class="badge ' + (map[v] || "neutral") + '">' + esc(v) + "</span>";
  if (would) html += ' <span class="badge neutral" title="monitor mode">would ' + esc(would) + "</span>";
  return html;
}

function paramsBlock(params, label) {
  return '<div class="provenance">' + esc(label || "agent-supplied params (rendered inert)") + "</div>" +
         '<pre class="params">' + esc(JSON.stringify(params, null, 2)) + "</pre>";
}

/* ---------------- modal / drawer ---------------- */

function modal(html, wide) {
  closeModal();
  const back = document.createElement("div");
  back.className = "modal-back";
  back.id = "modal";
  back.innerHTML = '<div class="modal ' + (wide ? "wide" : "") + '">' + html + "</div>";
  back.addEventListener("mousedown", (e) => { if (e.target === back) closeModal(); });
  document.body.appendChild(back);
  return back;
}
function closeModal() { const m = $("#modal"); if (m) m.remove(); }

function drawer(html) {
  closeDrawer();
  const back = document.createElement("div");
  back.className = "drawer-back"; back.id = "drawer";
  back.innerHTML = '<div class="drawer">' + html + "</div>";
  back.addEventListener("mousedown", (e) => { if (e.target === back) closeDrawer(); });
  document.body.appendChild(back);
}
function closeDrawer() { const d = $("#drawer"); if (d) d.remove(); }

/* ---------------- charts (canvas, hand-rolled) ---------------- */

const VCOLORS = { ALLOW: "#2fbf71", DENY: "#f25f5c", TRANSFORM: "#b07cff", REQUIRE_APPROVAL: "#ffb454" };

function drawStackedBars(canvas, buckets, keys) {
  const dpr = window.devicePixelRatio || 1;
  const W = canvas.clientWidth, H = canvas.clientHeight;
  canvas.width = W * dpr; canvas.height = H * dpr;
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  const max = Math.max(1, ...buckets.map((b) => keys.reduce((s, k) => s + (b[k] || 0), 0)));
  const n = buckets.length, gap = 3;
  const bw = Math.max(3, (W - gap * n) / n);
  buckets.forEach((b, i) => {
    let y = H - 16;
    keys.forEach((k) => {
      const v = b[k] || 0;
      if (!v) return;
      const h = (v / max) * (H - 30);
      ctx.fillStyle = VCOLORS[k] || "#5b8cff";
      ctx.beginPath();
      ctx.roundRect(i * (bw + gap), y - h, bw, h, 2);
      ctx.fill();
      y -= h;
    });
  });
  ctx.fillStyle = "#5c6478"; ctx.font = "10px sans-serif";
  if (buckets.length) {
    ctx.fillText(buckets[0].label || "", 0, H - 3);
    const last = buckets[buckets.length - 1].label || "";
    ctx.fillText(last, W - ctx.measureText(last).width, H - 3);
  }
}

function drawDonut(canvas, parts) {
  const dpr = window.devicePixelRatio || 1;
  const W = canvas.clientWidth, H = canvas.clientHeight;
  canvas.width = W * dpr; canvas.height = H * dpr;
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  const total = Math.max(1, parts.reduce((s, p) => s + p.value, 0));
  const cx = W / 2, cy = H / 2, r = Math.min(W, H) / 2 - 8;
  let a = -Math.PI / 2;
  parts.forEach((p) => {
    const sweep = (p.value / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.strokeStyle = p.color; ctx.lineWidth = 16;
    ctx.arc(cx, cy, r, a + 0.02, a + sweep - 0.02);
    ctx.stroke();
    a += sweep;
  });
  ctx.fillStyle = "#e6e9f0"; ctx.font = "700 20px sans-serif"; ctx.textAlign = "center";
  ctx.fillText(String(total), cx, cy + 2);
  ctx.fillStyle = "#5c6478"; ctx.font = "10px sans-serif";
  ctx.fillText("decisions", cx, cy + 16);
}

/* ---------------- shell ---------------- */

let ME = null;
let PENDING_COUNT = 0;

const NAV = [
  { hash: "#/", label: "Dashboard", ico: "&#9632;" },
  { hash: "#/tenants", label: "Tenants", ico: "&#9670;" },
  { hash: "#/approvals", label: "Approvals", ico: "&#10003;", counter: true },
  { hash: "#/deny-queue", label: "Deny Queue", ico: "&#10005;" },
  { hash: "#/audit", label: "Audit Log", ico: "&#9776;" },
];

function shell(title, bodyHtml, banners) {
  const current = location.hash.split("?")[0] || "#/";
  const nav = NAV.map((n) => {
    const active = n.hash === "#/" ? current === "#/" : current.startsWith(n.hash);
    const count = n.counter && PENDING_COUNT ? '<span class="count">' + PENDING_COUNT + "</span>" : "";
    return '<a href="' + n.hash + '" class="' + (active ? "active" : "") + '">' +
           '<span class="ico">' + n.ico + "</span>" + n.label + count + "</a>";
  }).join("");

  app.innerHTML =
    '<div class="sidebar">' +
      '<div class="logo"><div class="mark">A</div><div>ARBITER<span class="sub">ACTION GOVERNANCE</span></div></div>' +
      '<div class="nav"><div class="nav-section">Operate</div>' + nav + "</div>" +
      '<div class="sidebar-foot"><div class="email">' + esc(ME || "") + "</div>" +
      '<a href="#" id="logout">Sign out</a></div>' +
    "</div>" +
    '<div class="main">' +
      '<div class="banners">' + (banners || "") + "</div>" +
      '<div class="content">' + bodyHtml + "</div>" +
    "</div>";

  $("#logout").onclick = async (e) => {
    e.preventDefault();
    await POST("/auth/logout");
    location.hash = "#/login";
  };
}

async function loadBanners() {
  try {
    const ov = await GET("/overview");
    PENDING_COUNT = ov.pending_approvals;
    let html = "";
    const openProxies = (ov.proxies || []).filter((p) => p.fail_mode === "open" || p.fail_open_count > 0);
    if (openProxies.length) {
      const total = openProxies.reduce((s, p) => s + p.fail_open_count, 0);
      html += '<div class="banner danger">&#9888; Proxy fail-open is active: ' +
        esc(openProxies.map((p) => p.proxy_id).join(", ")) + " (" + total +
        " ungoverned calls let through). Governance is bypassed while the PDP is unreachable.</div>";
    }
    if ((ov.freezes || []).length) {
      html += '<div class="banner warn">&#10052; Active freezes: ' +
        ov.freezes.map((f) => esc(f.scope + ":" + f.value)).join(", ") +
        '<span class="spacer"></span><button class="sm" onclick="location.hash=\'#/tenants\'">Manage</button></div>';
    }
    return { ov, html };
  } catch (e) {
    return { ov: null, html: "" };
  }
}

/* ---------------- views ---------------- */

async function viewLogin() {
  app.innerHTML =
    '<div class="login-wrap"><div class="login-card">' +
      '<div class="logo"><div class="mark">A</div><div>ARBITER<span class="sub">ACTION GOVERNANCE</span></div></div>' +
      '<div class="tag">Every agent action, governed. Sign in to the console.</div>' +
      '<label>Email</label><input id="email" type="email" autocomplete="username" placeholder="admin@arbiter.local">' +
      '<label>Password</label><input id="pw" type="password" autocomplete="current-password">' +
      '<button class="primary" id="go">Sign in</button>' +
      '<div class="login-err" id="err"></div>' +
    "</div></div>";
  const go = async () => {
    try {
      const out = await POST("/auth/login", { email: $("#email").value.trim(), password: $("#pw").value });
      ME = out.email;
      location.hash = "#/";
    } catch (e) {
      $("#err").textContent = e.message;
    }
  };
  $("#go").onclick = go;
  $("#pw").addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  $("#email").focus();
}

/* ---- dashboard ---- */

async function viewDashboard() {
  const { ov, html: banners } = await loadBanners();
  if (!ov) return;
  const s = ov.stats_24h;
  const denied = (s.by_verdict.DENY || 0);
  const allowRate = s.total ? Math.round((((s.by_verdict.ALLOW || 0) + (s.by_verdict.TRANSFORM || 0)) / s.total) * 100) : 100;

  shell("Dashboard",
    '<div class="page-head"><h1>Dashboard</h1><span class="crumb">last 24 hours</span>' +
    '<span class="spacer"></span><button class="ghost sm" onclick="render()">Refresh</button></div>' +

    '<div class="grid cols-4 mb">' +
      '<div class="card"><h3>Decisions (24h)</h3><div class="big">' + s.total + "</div>" +
        '<div class="delta">avg ' + s.avg_latency_ms + " ms / max " + s.max_latency_ms + " ms</div></div>" +
      '<div class="card"><h3>Allow rate</h3><div class="big">' + allowRate + "%</div>" +
        '<div class="delta">' + denied + " denied</div></div>" +
      '<div class="card"><h3>Pending approvals</h3><div class="big">' + ov.pending_approvals + "</div>" +
        '<div class="delta"><a href="#/approvals">review queue</a></div></div>' +
      '<div class="card"><h3>Tenants</h3><div class="big">' + ov.tenants + "</div>" +
        '<div class="delta"><a href="#/tenants">manage</a></div></div>' +
    "</div>" +

    '<div class="grid cols-2 mb">' +
      '<div class="card"><h3>Verdicts over time</h3><canvas id="tl" class="chart"></canvas>' +
        '<div class="legend">' + Object.entries(VCOLORS).map(([k, c]) =>
          '<span class="key"><span class="sw" style="background:' + c + '"></span>' + k + "</span>").join("") +
        "</div></div>" +
      '<div class="card"><h3>Verdict split / top actions</h3>' +
        '<div style="display:flex;gap:18px;align-items:center">' +
          '<canvas id="donut" style="width:150px;height:150px;flex:0 0 150px"></canvas>' +
          '<div style="flex:1;min-width:0">' + topActionsHtml(s.top_actions) + "</div>" +
        "</div></div>" +
    "</div>" +

    '<div class="card"><h3>Recent denials (incl. monitor-mode would-denies) <a class="small" style="float:right" href="#/deny-queue">open deny queue</a></h3><div id="recent"></div></div>',
    banners);

  // timeline buckets by hour
  const byHour = {};
  (s.timeline || []).forEach((r) => {
    byHour[r.hour] = byHour[r.hour] || {};
    byHour[r.hour][r.verdict] = r.n;
  });
  const hours = Object.keys(byHour).map(Number).sort((a, b) => a - b).slice(-48);
  const buckets = hours.map((h) => ({ ...byHour[h], label: new Date(h * 1000).getHours() + ":00" }));
  if (buckets.length) drawStackedBars($("#tl"), buckets, Object.keys(VCOLORS));
  drawDonut($("#donut"), Object.entries(VCOLORS).map(([k, color]) => ({ value: s.by_verdict[k] || 0, color })));

  const denies = await GET("/audit?deny_queue=1&limit=8");
  $("#recent").innerHTML = denies.length ? auditTable(denies, false) : '<div class="empty">Nothing denied recently.</div>';
  bindAuditRows(denies);
}

function topActionsHtml(top) {
  const entries = Object.entries(top || {});
  if (!entries.length) return '<div class="empty">No traffic yet.</div>';
  const max = entries[0][1];
  return entries.slice(0, 6).map(([a, n]) =>
    '<div style="margin-bottom:7px"><div class="row" style="justify-content:space-between">' +
    '<span class="mono small">' + esc(a) + '</span><span class="faint small">' + n + "</span></div>" +
    '<div style="height:4px;background:var(--bg-hover);border-radius:2px">' +
    '<div style="height:4px;width:' + Math.round((n / max) * 100) + "%;background:var(--accent);border-radius:2px\"></div></div></div>").join("");
}

/* ---- tenants ---- */

async function viewTenants() {
  const { html: banners } = await loadBanners();
  const tenants = await GET("/tenants");
  shell("Tenants",
    '<div class="page-head"><h1>Tenants</h1><span class="spacer"></span>' +
    '<button class="primary" id="new">+ New tenant</button></div>' +
    '<div class="card">' +
    (tenants.length ?
      "<table><thead><tr><th>Name</th><th>Status</th><th>Created</th><th>ID</th></tr></thead><tbody>" +
      tenants.map((t) =>
        '<tr class="clickable" data-id="' + t.id + '"><td><strong>' + esc(t.name) + "</strong></td>" +
        "<td>" + (t.status === "active" ? '<span class="badge allow dot">active</span>' : '<span class="badge deny dot">' + esc(t.status) + "</span>") + "</td>" +
        "<td>" + fmtTime(t.created_at) + '</td><td class="mono faint">' + short(t.id) + "</td></tr>").join("") +
      "</tbody></table>"
      : '<div class="empty">No tenants yet. A tenant is one customer, team, or environment.</div>') +
    "</div>", banners);

  document.querySelectorAll("tr.clickable").forEach((tr) => {
    tr.onclick = () => { location.hash = "#/tenants/" + tr.dataset.id; };
  });
  $("#new").onclick = () => {
    modal("<h2>New tenant</h2><label>Name</label><input id=\"tname\" placeholder=\"Acme Corp\">" +
      '<div class="actions"><button onclick="closeModal()">Cancel</button>' +
      '<button class="primary" id="create">Create</button></div>');
    $("#create").onclick = async () => {
      try {
        const t = await POST("/tenants", { name: $("#tname").value.trim() });
        closeModal(); toast("Tenant created", "success");
        location.hash = "#/tenants/" + t.id;
      } catch (e) { toast(e.message, "error"); }
    };
    $("#tname").focus();
  };
}

/* ---- tenant detail (tabs) ---- */

async function viewTenant(tid, tab) {
  tab = tab || "overview";
  const { html: banners } = await loadBanners();
  let tenant;
  try { tenant = await GET("/tenants/" + tid); }
  catch (e) { location.hash = "#/tenants"; return; }

  const tabs = ["overview", "policies", "agents", "keys", "manifests"];
  const tabsHtml = '<div class="tabs">' + tabs.map((t) =>
    '<a href="#/tenants/' + tid + "/" + t + '" class="' + (t === tab ? "active" : "") + '">' +
    t[0].toUpperCase() + t.slice(1) + "</a>").join("") + "</div>";

  shell(tenant.name,
    '<div class="page-head"><span class="crumb"><a href="#/tenants">Tenants</a> /</span>' +
    "<h1>" + esc(tenant.name) + '</h1><span class="chip mono">' + short(tenant.id) + "</span>" +
    '<span class="spacer"></span>' +
    '<button class="danger sm" id="freezeT">Freeze tenant</button></div>' +
    tabsHtml + '<div id="tabbody"><div class="empty">Loading...</div></div>', banners);

  $("#freezeT").onclick = () => freezeModal("tenant", tid, render);

  const body = $("#tabbody");
  if (tab === "overview") await tabOverview(body, tenant);
  if (tab === "policies") await tabPolicies(body, tenant);
  if (tab === "agents") await tabAgents(body, tenant);
  if (tab === "keys") await tabKeys(body, tenant);
  if (tab === "manifests") await tabManifests(body, tenant);
}

async function tabOverview(el, tenant) {
  const [dep, stats, chain] = await Promise.all([
    GET("/tenants/" + tenant.id + "/deployment"),
    GET("/audit/stats?tenant_id=" + tenant.id),
    GET("/tenants/" + tenant.id + "/verify-chain"),
  ]);
  const hist = (dep.history || []).slice(0, 10).map((h) =>
    '<div class="ev"><strong>' + esc(h.event) + "</strong> to " + short(h.to_bundle) +
    ' <span class="faint">etag ' + h.etag_after + " / " + ago(h.changed_at) +
    (h.changed_by ? " by " + esc(h.changed_by) : "") + "</span>" +
    (h.note ? '<div class="small faint">' + esc(h.note) + "</div>" : "") + "</div>").join("");

  el.innerHTML =
    '<div class="grid cols-3 mb">' +
      '<div class="card"><h3>Live policy</h3>' +
        (dep.current_bundle_id ?
          '<div class="stat-row"><span class="big">etag ' + dep.etag + '</span></div>' +
          '<div class="delta mono">' + short(dep.current_bundle_id) + " / updated " + ago(dep.updated_at) + "</div>"
          : '<div class="empty">No policy deployed - everything is denied (fail-closed).</div>') +
      "</div>" +
      '<div class="card"><h3>Decisions (all time)</h3><div class="big">' + stats.total + "</div>" +
        '<div class="delta">' + Object.entries(stats.by_verdict).map(([k, v]) => k + ": " + v).join(" / ") + "</div></div>" +
      '<div class="card"><h3>Audit chain</h3>' +
        (chain.ok ? '<div class="stat-row"><span class="badge allow dot">VERIFIED</span></div><div class="delta">' + chain.checked + " rows, tamper-evident</div>"
                  : '<div class="stat-row"><span class="badge deny dot">BROKEN</span></div><div class="delta">at seq ' + chain.broken_at_seq + "</div>") +
      "</div>" +
    "</div>" +
    '<div class="card"><h3>Deployment history</h3>' +
    (hist ? '<div class="timeline">' + hist + "</div>" : '<div class="empty">No deployments yet.</div>') + "</div>";
}

/* ---- policies tab ---- */

const SAMPLE = [
  "version: v1",
  "mode: enforce",
  "rules:",
  "  - name: allow_reads",
  "    action_glob: \"crm.read_*\"",
  "    verdict: ALLOW",
  "",
  "  - name: cap_refunds",
  "    action: payments.refund",
  "    when:",
  "      - field: params.amount",
  "        op: gt",
  "        value: 500",
  "    verdict: TRANSFORM",
  "    transform:",
  "      amount: {op: clamp_max, value: 500}",
  "",
  "  - name: approve_payouts",
  "    action: payments.payout",
  "    verdict: REQUIRE_APPROVAL",
  "",
  "  - name: default",
  "    verdict: DENY",
  "",
  "detect:",
  "  enabled: true",
  "  on: DENY",
  "  categories: [credit_card, aws_secret_key, private_key]",
].join("\n");

async function tabPolicies(el, tenant) {
  const tid = tenant.id;
  const [bundles, dep] = await Promise.all([
    GET("/tenants/" + tid + "/policies"),
    GET("/tenants/" + tid + "/deployment"),
  ]);

  const rows = bundles.map((b) =>
    "<tr><td><strong>" + esc(b.version) + "</strong> " +
    (b.is_current ? '<span class="badge allow">LIVE</span> ' : "") +
    (b.is_shadow ? '<span class="badge accent">SHADOW</span> ' : "") +
    '<span class="chip">' + esc(b.mode) + "</span></td>" +
    "<td>" + fmtTime(b.created_at) + '<div class="sub">' + esc(b.created_by || "") + "</div></td>" +
    '<td style="text-align:right;white-space:nowrap">' +
      '<button class="sm" data-edit="' + b.id + '">Open</button> ' +
      (!b.is_current ? '<button class="sm primary" data-deploy="' + b.id + '">Deploy</button> ' : "") +
      (!b.is_shadow && !b.is_current ? '<button class="sm" data-shadow="' + b.id + '">Shadow</button> ' : "") +
      (b.is_shadow ? '<button class="sm" data-unshadow="1">Stop shadow</button> ' : "") +
    "</td></tr>").join("");

  el.innerHTML =
    '<div class="row mb">' +
      '<button class="primary" id="newPolicy">+ New policy</button>' +
      '<button id="draft">Draft from traffic</button>' +
      (dep.previous_bundle_id ? '<button class="danger" id="rollback">Rollback (1-click)</button>' : "") +
      (dep.shadow_bundle_id ? '<button class="success" id="promote">Promote shadow</button>' : "") +
      '<span class="spacer"></span>' +
      (dep.shadow_bundle_id ? '<button id="diff">Shadow diff report</button>' : "") +
    "</div>" +
    '<div class="card">' +
    (bundles.length ? "<table><thead><tr><th>Version</th><th>Uploaded</th><th></th></tr></thead><tbody>" + rows + "</tbody></table>"
                    : '<div class="empty">No policies. Start from the sample - it covers reads, caps, approvals and secret detection.</div>') +
    "</div><div id=\"editor\"></div>";

  $("#newPolicy").onclick = () => policyEditor(tenant, null, SAMPLE);
  el.querySelectorAll("[data-edit]").forEach((b) => {
    b.onclick = async () => {
      const full = await GET("/tenants/" + tid + "/policies/" + b.dataset.edit);
      policyEditor(tenant, full, full.source);
    };
  });
  el.querySelectorAll("[data-deploy]").forEach((b) => {
    b.onclick = async () => {
      try { await POST("/tenants/" + tid + "/deploy", { bundle_id: b.dataset.deploy }); toast("Deployed - pointer moved atomically", "success"); render(); }
      catch (e) { toast(e.message, "error"); }
    };
  });
  el.querySelectorAll("[data-shadow]").forEach((b) => {
    b.onclick = async () => {
      await POST("/tenants/" + tid + "/shadow", { bundle_id: b.dataset.shadow });
      toast("Shadow attached - it evaluates on live traffic but never blocks", "success"); render();
    };
  });
  el.querySelectorAll("[data-unshadow]").forEach((b) => {
    b.onclick = async () => { await POST("/tenants/" + tid + "/shadow", { bundle_id: null }); render(); };
  });
  if ($("#rollback")) $("#rollback").onclick = async () => {
    try { await POST("/tenants/" + tid + "/rollback"); toast("Rolled back", "success"); render(); }
    catch (e) { toast(e.message, "error"); }
  };
  if ($("#promote")) $("#promote").onclick = async () => {
    await POST("/tenants/" + tid + "/promote-shadow"); toast("Shadow promoted to live", "success"); render();
  };
  if ($("#diff")) $("#diff").onclick = async () => {
    const d = await GET("/tenants/" + tid + "/shadow-diff");
    const trans = Object.entries(d.by_transition).map(([k, v]) =>
      "<tr><td class=\"mono\">" + esc(k) + "</td><td>" + v + "</td></tr>").join("");
    modal("<h2>Shadow diff</h2>" +
      "<p class=\"muted small\">" + d.total + " live requests also evaluated by the shadow bundle; " +
      d.disagreements + " verdicts would change.</p>" +
      (trans ? "<table><thead><tr><th>Transition</th><th>Count</th></tr></thead><tbody>" + trans + "</tbody></table>"
             : '<div class="empty">No divergence yet - shadow agrees with live.</div>') +
      '<div class="actions"><button onclick="closeModal()">Close</button></div>', true);
  };
  $("#draft").onclick = async () => {
    const d = await GET("/tenants/" + tid + "/draft-from-traffic");
    policyEditor(tenant, null, d.source);
    toast("Draft generated from observed traffic - review, lint, then deploy");
  };
}

function policyEditor(tenant, bundle, source) {
  const tid = tenant.id;
  $("#editor").innerHTML =
    '<div class="card mt"><h3>' + (bundle ? "Policy " + esc(bundle.version) : "New policy") + "</h3>" +
    '<div class="grid cols-2">' +
      "<div><textarea id=\"src\" class=\"code\" spellcheck=\"false\"></textarea></div>" +
      "<div>" +
        '<div class="row"><input id="ver" placeholder="version label, e.g. v2" style="max-width:200px">' +
        '<button id="lint">Lint</button><button id="simulate">Simulate vs history</button>' +
        '<button class="primary" id="save">Upload</button>' +
        '<button class="success" id="savedeploy">Upload + deploy</button></div>' +
        '<div id="findings" class="mt"></div><div id="simout" class="mt"></div>' +
      "</div>" +
    "</div></div>";
  $("#src").value = source;
  $("#ver").value = bundle ? bundle.version + "-edit" : "v1";
  $("#editor").scrollIntoView({ behavior: "smooth" });

  const showFindings = (findings) => {
    $("#findings").innerHTML = findings.length ?
      findings.map((f) => '<div class="lint-item"><span class="lvl ' + f.level + '">' + f.level + "</span>" +
        "<div><strong>" + esc(f.code) + "</strong>" + (f.rule ? ' <span class="chip">' + esc(f.rule) + "</span>" : "") +
        '<div class="muted">' + esc(f.message) + "</div></div></div>").join("")
      : '<div class="lint-item"><span class="lvl" style="background:var(--green-soft);color:var(--green)">ok</span><div>No findings - policy is clean.</div></div>';
  };

  $("#lint").onclick = async () => {
    const out = await POST("/lint", { source: $("#src").value });
    showFindings(out.findings);
  };
  $("#simulate").onclick = async () => {
    try {
      const out = await POST("/tenants/" + tid + "/simulate", { source: $("#src").value });
      const trans = Object.entries(out.by_transition).map(([k, v]) =>
        "<tr><td class=\"mono\">" + esc(k) + "</td><td>" + v + "</td></tr>").join("");
      $("#simout").innerHTML = '<div class="card"><h3>Simulation: replayed ' + out.replayed +
        " historical decisions, " + out.changed + " would change</h3>" +
        (trans ? "<table><tbody>" + trans + "</tbody></table>" : "") +
        (out.samples.length ? '<div class="small faint mt">e.g. ' + out.samples.slice(0, 3).map((s) =>
          esc(s.action) + ": " + s.old + " -> " + s.new).join(" ; ") + "</div>" : "") + "</div>";
    } catch (e) { toast(e.message, "error"); }
  };
  const upload = async (deploy) => {
    try {
      const b = await POST("/tenants/" + tid + "/policies",
        { source: $("#src").value, version: $("#ver").value.trim() || "v1" });
      showFindings(b.findings || []);
      if (deploy) {
        await POST("/tenants/" + tid + "/deploy", { bundle_id: b.id });
        toast("Uploaded and deployed (etag bumped)", "success");
      } else toast("Uploaded " + b.version, "success");
      if (!deploy) render(); else setTimeout(render, 600);
    } catch (e) {
      if (e.data && e.data.findings) showFindings(e.data.findings);
      toast(e.message, "error");
    }
  };
  $("#save").onclick = () => upload(false);
  $("#savedeploy").onclick = () => upload(true);
}

/* ---- agents tab ---- */

async function tabAgents(el, tenant) {
  const tid = tenant.id;
  const agents = await GET("/tenants/" + tid + "/agents");
  el.innerHTML =
    '<div class="row mb"><button class="primary" id="newAgent">+ Register agent</button>' +
    '<span class="muted small">Bind API keys to agents so identity is verified server-side - a spoofed header can never impersonate a bound agent.</span></div>' +
    '<div class="card">' +
    (agents.length ?
      "<table><thead><tr><th>Agent</th><th>Status</th><th>Created</th><th></th></tr></thead><tbody>" +
      agents.map((a) =>
        "<tr><td><strong>" + esc(a.name) + "</strong>" +
        (a.display_name ? '<div class="sub">' + esc(a.display_name) + "</div>" : "") + "</td>" +
        "<td>" + (a.frozen ? '<span class="badge deny dot">FROZEN</span>'
                : a.status === "active" ? '<span class="badge allow dot">active</span>'
                : '<span class="badge neutral dot">' + esc(a.status) + "</span>") + "</td>" +
        "<td>" + fmtTime(a.created_at) + "</td>" +
        '<td style="text-align:right;white-space:nowrap">' +
        (a.frozen ? '<button class="sm success" data-unfreeze="' + esc(a.name) + '">Unfreeze</button>'
                  : '<button class="sm danger" data-freeze="' + esc(a.name) + '">Freeze</button>') +
        "</td></tr>").join("") + "</tbody></table>"
      : '<div class="empty">No agents registered. Agents are identities - register one, then bind a key to it.</div>') +
    "</div>";

  $("#newAgent").onclick = () => {
    modal("<h2>Register agent</h2><label>Name (the agent_id in decisions)</label>" +
      '<input id="aname" placeholder="support-bot"><label>Display name (optional)</label>' +
      '<input id="adn" placeholder="Support Bot v2">' +
      '<div class="actions"><button onclick="closeModal()">Cancel</button>' +
      '<button class="primary" id="create">Register</button></div>');
    $("#create").onclick = async () => {
      try {
        await POST("/tenants/" + tid + "/agents",
          { name: $("#aname").value.trim(), display_name: $("#adn").value.trim() || null });
        closeModal(); toast("Agent registered", "success"); render();
      } catch (e) { toast(e.message, "error"); }
    };
  };
  el.querySelectorAll("[data-freeze]").forEach((b) => {
    b.onclick = () => freezeModal("agent", b.dataset.freeze, render);
  });
  el.querySelectorAll("[data-unfreeze]").forEach((b) => {
    b.onclick = async () => {
      await POST("/unfreeze", { scope: "agent", value: b.dataset.unfreeze });
      toast("Unfrozen", "success"); render();
    };
  });
}

function freezeModal(scope, value, after) {
  modal("<h2>Freeze " + esc(scope) + "</h2>" +
    '<p class="muted small">A frozen ' + esc(scope) + " is denied everything, overriding every policy rule and pending approval. Use for incidents; unfreeze when resolved.</p>" +
    "<label>Reason (required, audited)</label><input id=\"freason\" placeholder=\"runaway loop - incident #42\">" +
    '<div class="actions"><button onclick="closeModal()">Cancel</button>' +
    '<button class="danger" id="dofreeze">Freeze now</button></div>');
  $("#dofreeze").onclick = async () => {
    try {
      await POST("/freeze", { scope, value, reason: $("#freason").value.trim() });
      closeModal(); toast(scope + " frozen", "success"); after && after();
    } catch (e) { toast(e.message, "error"); }
  };
  $("#freason").focus();
}

/* ---- keys tab ---- */

async function tabKeys(el, tenant) {
  const tid = tenant.id;
  const [keys, agents] = await Promise.all([
    GET("/tenants/" + tid + "/keys"), GET("/tenants/" + tid + "/agents")]);
  el.innerHTML =
    '<div class="row mb"><button class="primary" id="newKey">+ Create API key</button>' +
    '<span class="muted small">The raw key is shown exactly once. Bind it to an agent for verified identity.</span></div>' +
    '<div class="card">' +
    (keys.length ?
      "<table><thead><tr><th>Key</th><th>Bound agent</th><th>Status</th><th>Last used</th><th></th></tr></thead><tbody>" +
      keys.map((k) => {
        const agent = agents.find((a) => a.id === k.agent_id);
        return "<tr><td><span class=\"mono\">" + esc(k.key_prefix) + "...</span>" +
          (k.name ? '<div class="sub">' + esc(k.name) + "</div>" : "") + "</td>" +
          "<td>" + (agent ? '<span class="chip">' + esc(agent.name) + "</span>" : '<span class="faint">unbound</span>') + "</td>" +
          "<td>" + (k.revoked_at ? '<span class="badge deny dot">revoked</span>' :
                    k.status === "active" ? '<span class="badge allow dot">active</span>' :
                    '<span class="badge neutral">' + esc(k.status) + "</span>") + "</td>" +
          "<td>" + (k.last_used_at ? ago(k.last_used_at) : "never") + "</td>" +
          '<td style="text-align:right">' + (!k.revoked_at ?
            '<button class="sm danger" data-revoke="' + k.id + '">Revoke</button>' : "") + "</td></tr>";
      }).join("") + "</tbody></table>"
      : '<div class="empty">No API keys. Create one and drop it into your agent or proxy config.</div>') +
    "</div>";

  $("#newKey").onclick = () => {
    modal("<h2>Create API key</h2><label>Name</label><input id=\"kname\" placeholder=\"prod proxy key\">" +
      "<label>Bind to agent (recommended)</label><select id=\"kagent\"><option value=\"\">- unbound -</option>" +
      agents.map((a) => '<option value="' + a.id + '">' + esc(a.name) + "</option>").join("") + "</select>" +
      '<div class="actions"><button onclick="closeModal()">Cancel</button>' +
      '<button class="primary" id="create">Create</button></div>');
    $("#create").onclick = async () => {
      try {
        const out = await POST("/tenants/" + tid + "/keys",
          { name: $("#kname").value.trim() || null, agent_id: $("#kagent").value || null });
        modal("<h2>API key created</h2>" +
          '<p class="muted small">Copy it now - this is the only time it will ever be shown. Only an HMAC digest is stored.</p>' +
          '<div class="copy-key" id="rawkey">' + esc(out.raw_key) + "</div>" +
          '<div class="actions"><button class="primary" id="copy">Copy + close</button></div>');
        $("#copy").onclick = async () => {
          try { await navigator.clipboard.writeText(out.raw_key); } catch (e) {}
          closeModal(); toast("Key copied to clipboard", "success"); render();
        };
      } catch (e) { toast(e.message, "error"); }
    };
  };
  el.querySelectorAll("[data-revoke]").forEach((b) => {
    b.onclick = async () => {
      await DEL("/tenants/" + tid + "/keys/" + b.dataset.revoke);
      toast("Key revoked - takes effect immediately", "success"); render();
    };
  });
}

/* ---- manifests tab ---- */

async function tabManifests(el, tenant) {
  const manifests = await GET("/tenants/" + tenant.id + "/manifests");
  el.innerHTML =
    '<p class="muted small mb">Tool-manifest pinning: the proxy fingerprints every upstream\'s tools/list. A new or changed manifest (the tool-poisoning vector) must be approved here before agents can call those tools. Enable enforcement with ARBITER_MANIFEST_PINNING=1.</p>' +
    '<div class="card">' +
    (manifests.length ?
      "<table><thead><tr><th>Upstream</th><th>Tools</th><th>Hash</th><th>Status</th><th>Seen</th><th></th></tr></thead><tbody>" +
      manifests.map((m) =>
        "<tr><td><strong>" + esc(m.upstream) + "</strong></td>" +
        "<td>" + m.tools.map((t) => '<span class="chip">' + esc(t.name) + "</span>").join(" ") + "</td>" +
        '<td class="mono faint">' + short(m.manifest_hash) + "</td>" +
        "<td>" + (m.status === "approved" ? '<span class="badge allow dot">approved</span>' :
                  m.status === "pending" ? '<span class="badge approval dot">pending</span>' :
                  '<span class="badge deny dot">rejected</span>') + "</td>" +
        "<td>" + ago(m.first_seen) + "</td>" +
        '<td style="text-align:right;white-space:nowrap">' + (m.status === "pending" ?
          '<button class="sm success" data-ok="' + m.id + '">Approve</button> ' +
          '<button class="sm danger" data-no="' + m.id + '">Reject</button>' : "") + "</td></tr>").join("") +
      "</tbody></table>"
      : '<div class="empty">No manifests reported yet. They appear when a proxy first lists an upstream\'s tools.</div>') +
    "</div>";
  el.querySelectorAll("[data-ok]").forEach((b) => {
    b.onclick = async () => { await POST("/manifests/" + b.dataset.ok + "/decide", { approve: true }); toast("Manifest approved", "success"); render(); };
  });
  el.querySelectorAll("[data-no]").forEach((b) => {
    b.onclick = async () => { await POST("/manifests/" + b.dataset.no + "/decide", { approve: false }); toast("Manifest rejected"); render(); };
  });
}

/* ---- approvals ---- */

async function viewApprovals() {
  const { html: banners } = await loadBanners();
  const [pending, history] = await Promise.all([
    GET("/approvals?status=pending&limit=100"),
    GET("/approvals?limit=40"),
  ]);
  const resolved = history.filter((a) => a.status !== "pending");

  shell("Approvals",
    '<div class="page-head"><h1>Approvals</h1>' +
    '<span class="crumb">' + pending.length + " waiting</span>" +
    '<span class="spacer"></span><button class="ghost sm" onclick="render()">Refresh</button></div>' +
    '<div id="queue">' +
    (pending.length ? pending.map(approvalCard).join("")
      : '<div class="card"><div class="empty">Queue is clear. Approvals appear when a policy returns REQUIRE_APPROVAL.</div></div>') +
    "</div>" +
    '<h1 style="font-size:16px;margin:26px 0 12px">History</h1><div class="card">' +
    (resolved.length ?
      "<table><thead><tr><th>Action</th><th>Agent</th><th>Outcome</th><th>By</th><th>When</th></tr></thead><tbody>" +
      resolved.map((a) =>
        "<tr><td class=\"mono\">" + esc(a.action) + "</td><td>" + esc(a.agent_id) + "</td>" +
        "<td>" + (a.status === "approved" ? '<span class="badge allow">approved</span>' :
                  a.status === "denied" ? '<span class="badge deny">denied</span>' :
                  '<span class="badge neutral">' + esc(a.status) + "</span>") + "</td>" +
        "<td>" + esc(a.resolved_by || "-") + "</td><td>" + ago(a.resolved_at || a.expires_at) + "</td></tr>").join("") +
      "</tbody></table>" : '<div class="empty">Nothing resolved yet.</div>') +
    "</div>", banners);

  document.querySelectorAll("[data-approve]").forEach((b) => {
    b.onclick = () => resolveApproval(b.dataset.approve, true);
  });
  document.querySelectorAll("[data-deny]").forEach((b) => {
    b.onclick = () => resolveApproval(b.dataset.deny, false);
  });
}

function approvalCard(a) {
  const mins = Math.max(0, Math.round((a.expires_at - Date.now() / 1000) / 60));
  return '<div class="card mb">' +
    '<div class="row" style="justify-content:space-between">' +
      '<div><span class="badge approval dot">PENDING</span> ' +
      '<strong class="mono">' + esc(a.action) + "</strong>" +
      ' <span class="muted">by agent</span> <span class="chip">' + esc(a.agent_id) + "</span></div>" +
      '<div class="faint small">expires in ' + mins + " min</div>" +
    "</div>" +
    '<div class="muted small mt">' + esc(a.reason) + "</div>" +
    '<div class="mt">' + paramsBlock(a.params) + "</div>" +
    '<div class="row mt"><button class="success" data-approve="' + a.id + '">Approve once</button>' +
    '<button class="danger" data-deny="' + a.id + '">Deny</button>' +
    '<span class="faint small">Approving issues a single-use grant bound to exactly these parameters.</span></div>' +
  "</div>";
}

function resolveApproval(id, approve) {
  modal("<h2>" + (approve ? "Approve" : "Deny") + " request</h2>" +
    "<label>Note (optional, audited)</label><input id=\"note\">" +
    '<div class="actions"><button onclick="closeModal()">Cancel</button>' +
    '<button class="' + (approve ? "success" : "danger") + '" id="go">' + (approve ? "Approve" : "Deny") + "</button></div>");
  $("#go").onclick = async () => {
    try {
      await POST("/approvals/" + id + "/resolve", { approve, note: $("#note").value || null });
      closeModal(); toast(approve ? "Approved - one-time grant issued" : "Denied", "success"); render();
    } catch (e) { toast(e.message, "error"); }
  };
}

/* ---- deny queue ---- */

async function viewDenyQueue() {
  const { html: banners } = await loadBanners();
  const tenants = await GET("/tenants");
  const qs = new URLSearchParams(location.hash.split("?")[1] || "");
  const tid = qs.get("tenant") || "";
  const rows = await GET("/audit?deny_queue=1&limit=100" + (tid ? "&tenant_id=" + tid : ""));

  shell("Deny queue",
    '<div class="page-head"><h1>Deny queue</h1>' +
    '<span class="crumb">recent denies and monitor-mode would-denies</span></div>' +
    '<div class="filters"><select id="ften"><option value="">All tenants</option>' +
    tenants.map((t) => '<option value="' + t.id + '"' + (t.id === tid ? " selected" : "") + ">" + esc(t.name) + "</option>").join("") +
    "</select></div>" +
    '<div class="card">' +
    (rows.length ?
      "<table><thead><tr><th>When</th><th>Action</th><th>Agent</th><th>Verdict</th><th>Reason</th><th></th></tr></thead><tbody>" +
      rows.map((r, i) =>
        "<tr><td>" + ago(r.issued_at) + "</td><td class=\"mono\">" + esc(r.action) + "</td>" +
        "<td>" + esc(r.agent_id) + "</td><td>" + verdictBadge(r.verdict, r.would_verdict) + "</td>" +
        '<td class="muted small" style="max-width:320px">' + esc(r.reason || "") + "</td>" +
        '<td><button class="sm" data-rule="' + i + '">Draft allow rule</button></td></tr>').join("") +
      "</tbody></table>"
      : '<div class="empty">Nothing here. Either everything is allowed, or no traffic yet.</div>') +
    "</div>", banners);

  $("#ften").onchange = () => { location.hash = "#/deny-queue?tenant=" + $("#ften").value; };
  document.querySelectorAll("[data-rule]").forEach((b) => {
    b.onclick = () => {
      const r = rows[Number(b.dataset.rule)];
      const yaml = [
        "  - name: allow_" + r.action.replace(/[^a-zA-Z0-9_]/g, "_"),
        "    action: " + r.action,
        "    verdict: ALLOW",
        "    reason: promoted from deny queue (" + new Date().toISOString().slice(0, 10) + ")",
      ].join("\n");
      modal("<h2>Draft ALLOW rule</h2>" +
        '<p class="muted small">Paste this into the tenant\'s policy ABOVE the default deny, then lint + simulate + deploy. Never auto-activated.</p>' +
        '<pre class="params">' + esc(yaml) + "</pre>" +
        '<div class="actions"><button onclick="closeModal()">Close</button>' +
        '<button class="primary" id="copyRule">Copy</button></div>');
      $("#copyRule").onclick = async () => {
        try { await navigator.clipboard.writeText(yaml); } catch (e) {}
        closeModal(); toast("Rule copied", "success");
      };
    };
  });
}

/* ---- audit ---- */

async function viewAudit() {
  const { html: banners } = await loadBanners();
  const tenants = await GET("/tenants");
  const qs = new URLSearchParams(location.hash.split("?")[1] || "");
  const f = { tenant_id: qs.get("tenant") || "", verdict: qs.get("verdict") || "", action: qs.get("action") || "" };
  let q = "/audit?limit=100";
  if (f.tenant_id) q += "&tenant_id=" + f.tenant_id;
  if (f.verdict) q += "&verdict=" + f.verdict;
  if (f.action) q += "&action=" + encodeURIComponent(f.action);
  const rows = await GET(q);

  shell("Audit",
    '<div class="page-head"><h1>Audit log</h1>' +
    '<span class="crumb">hash-chained, tamper-evident</span>' +
    '<span class="spacer"></span>' +
    (f.tenant_id ? '<button id="verify">Verify chain</button>' : "") + "</div>" +
    '<div class="filters">' +
      '<select id="ften"><option value="">All tenants</option>' +
      tenants.map((t) => '<option value="' + t.id + '"' + (t.id === f.tenant_id ? " selected" : "") + ">" + esc(t.name) + "</option>").join("") + "</select>" +
      '<select id="fver"><option value="">All verdicts</option>' +
      ["ALLOW", "DENY", "TRANSFORM", "REQUIRE_APPROVAL"].map((v) =>
        '<option' + (v === f.verdict ? " selected" : "") + ">" + v + "</option>").join("") + "</select>" +
      '<input id="fact" placeholder="action contains..." value="' + esc(f.action) + '">' +
      '<button id="apply">Filter</button>' +
    "</div>" +
    '<div class="card">' + (rows.length ? auditTable(rows, true) : '<div class="empty">No decisions match.</div>') + "</div>",
    banners);

  $("#apply").onclick = () => {
    const p = new URLSearchParams();
    if ($("#ften").value) p.set("tenant", $("#ften").value);
    if ($("#fver").value) p.set("verdict", $("#fver").value);
    if ($("#fact").value) p.set("action", $("#fact").value);
    location.hash = "#/audit?" + p.toString();
  };
  if ($("#verify")) $("#verify").onclick = async () => {
    const out = await GET("/tenants/" + f.tenant_id + "/verify-chain");
    if (out.ok) toast("Chain VERIFIED: " + out.checked + " rows intact, head " + short(out.head_hash), "success");
    else toast("Chain BROKEN at seq " + out.broken_at_seq + " (" + out.error + ")", "error");
  };
  bindAuditRows(rows);
}

function auditTable(rows, withLayer) {
  return "<table><thead><tr><th>When</th><th>Action</th><th>Agent</th><th>Verdict</th>" +
    (withLayer ? "<th>Layer / rule</th>" : "<th>Reason</th>") +
    "<th>Latency</th></tr></thead><tbody>" +
    rows.map((r) =>
      '<tr class="clickable audit-row" data-id="' + r.id + '">' +
      "<td>" + ago(r.issued_at) + '<div class="sub">' + fmtTime(r.issued_at) + "</div></td>" +
      '<td class="mono">' + esc(r.action) + "</td>" +
      "<td>" + esc(r.agent_id) +
        (r.metadata && r.metadata.agent_verified ? ' <span class="chip" title="identity bound to API key">verified</span>' : "") + "</td>" +
      "<td>" + verdictBadge(r.verdict, r.would_verdict) + "</td>" +
      (withLayer ? '<td><span class="chip">' + esc(r.matched_layer || "-") + "</span> " +
        '<span class="mono small">' + esc(r.matched_rule || "") + "</span></td>"
        : '<td class="muted small" style="max-width:300px">' + esc(r.reason || "") + "</td>") +
      "<td>" + (r.latency_ms != null ? r.latency_ms.toFixed(2) + " ms" : "-") + "</td></tr>").join("") +
    "</tbody></table>";
}

function bindAuditRows(rows) {
  document.querySelectorAll(".audit-row").forEach((tr) => {
    tr.onclick = async () => {
      const ex = await GET("/audit/" + tr.dataset.id + "/explain");
      const trace = (ex.trace || []).map((t) =>
        '<div class="trace-rule"><div class="head">' +
        (t.matched ? '<span class="badge allow">MATCH</span>' : '<span class="badge neutral">skip</span>') +
        esc(t.rule) + "</div>" +
        (t.conditions && t.conditions.length ?
          '<div class="conds">' + t.conditions.map((c) =>
            '<div class="' + (c.passed ? "pass" : "fail") + '">' +
            esc(c.field) + " " + esc(c.op) + " " + esc(JSON.stringify(c.expected)) +
            "  (actual: " + esc(JSON.stringify(c.actual)) + ") " + (c.passed ? "PASS" : "FAIL") +
            "</div>").join("") + "</div>" : "") +
        "</div>").join("");
      drawer(
        "<h2>Decision " + short(ex.id) + "</h2>" +
        '<div class="kv">' +
        "<dt>Verdict</dt><dd>" + verdictBadge(ex.verdict, ex.would_verdict) + "</dd>" +
        "<dt>Reason</dt><dd>" + esc(ex.reason || "") + "</dd>" +
        "<dt>Action</dt><dd class=\"mono\">" + esc(ex.action) + "</dd>" +
        "<dt>Agent</dt><dd>" + esc(ex.agent_id) + "</dd>" +
        "<dt>Layer / rule</dt><dd>" + esc(ex.matched_layer || "-") + " / " + esc(ex.matched_rule || "-") + "</dd>" +
        "<dt>Policy</dt><dd>" + esc(ex.policy_version) + " (etag " + ex.policy_etag + ", " + esc(ex.mode) + ")</dd>" +
        "<dt>Latency</dt><dd>" + ex.latency_ms + " ms " +
          '<span class="faint small">' + esc(JSON.stringify(ex.layer_timings)) + " us</span></dd>" +
        "<dt>Issued</dt><dd>" + fmtTime(ex.issued_at) + "</dd>" +
        "<dt>Chain</dt><dd class=\"mono small\">seq " + ex.chain_seq + " hash " + short(ex.row_hash) + "</dd>" +
        (ex.findings && ex.findings.length ? "<dt>Findings</dt><dd>" + ex.findings.map((f) => '<span class="chip">' + esc(f) + "</span>").join(" ") + "</dd>" : "") +
        "</div>" +
        '<hr class="sep">' + paramsBlock(ex.params) +
        (trace ? '<hr class="sep"><h2>Why - rule trace (replayed)</h2>' + trace : "") +
        '<div class="mt"><button onclick="closeDrawer()">Close</button></div>');
    };
  });
}

/* ---------------- router ---------------- */

async function render() {
  closeModal(); closeDrawer();
  const hash = location.hash || "#/";
  const path = hash.split("?")[0];

  if (path === "#/login") return viewLogin();

  try { const me = await GET("/auth/me"); ME = me.email; }
  catch (e) { location.hash = "#/login"; return; }

  const tenantMatch = path.match(/^#\/tenants\/([0-9a-f]+)(?:\/(\w+))?$/);
  try {
    if (path === "#/") await viewDashboard();
    else if (path === "#/tenants") await viewTenants();
    else if (tenantMatch) await viewTenant(tenantMatch[1], tenantMatch[2]);
    else if (path === "#/approvals") await viewApprovals();
    else if (path === "#/deny-queue") await viewDenyQueue();
    else if (path === "#/audit") await viewAudit();
    else { location.hash = "#/"; }
  } catch (e) {
    toast(e.message, "error");
  }
}

window.addEventListener("hashchange", render);
window.render = render;
window.closeModal = closeModal;
window.closeDrawer = closeDrawer;

// light auto-refresh of the approvals counter
setInterval(async () => {
  if (location.hash === "#/login") return;
  try {
    const ov = await GET("/overview");
    if (ov.pending_approvals !== PENDING_COUNT && (location.hash || "#/") === "#/approvals") render();
    PENDING_COUNT = ov.pending_approvals;
  } catch (e) {}
}, 15000);

render();

/* end-of-file */

// PhishGuard web app. Plain JavaScript, no external libraries.
// All text from the server is inserted with textContent (never innerHTML),
// so a malicious URL, email or page title cannot inject script into this page.

"use strict";

const COLORS = { safe: "#2e7d32", trusted: "#43a047", suspicious: "#e08a00", phishing: "#c62828", legitimate: "#2e7d32" };
const SVGNS = "http://www.w3.org/2000/svg";
const $ = (id) => document.getElementById(id);
let homeTimer = null;

// ---------------------------------------------------------------- helpers
function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

function svg(tag, attrs = {}, text) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text != null) e.textContent = text;
  return e;
}

async function api(path, options = {}) {
  const res = await fetch(path, options);
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  if (!res.ok) throw new Error((data && data.error) || `Request failed (${res.status})`);
  return data;
}

const postJSON = (path, body) => api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
const pct = (x, d = 1) => (x == null ? "-" : (x * 100).toFixed(d) + "%");
const num = (x) => (x == null ? "-" : Number(x).toLocaleString());
const pill = (label) => el("span", { class: "pill " + label, text: label });
const defang = (u) => u.replace(/^http/i, "hxxp").replace(/\./g, "[.]");

function table(target, head, rows) {
  target.replaceChildren();
  const thead = el("tr");
  head.forEach((h) => thead.append(el("th", { text: h })));
  target.append(thead);
  if (!rows.length) {
    target.append(el("tr", {}, el("td", { colspan: head.length, class: "muted", text: "Nothing yet" })));
    return;
  }
  rows.forEach((r) => {
    const tr = el("tr", r.cls ? { class: r.cls } : {});
    (r.cells || r).forEach((c) => tr.append(el("td", {}, c instanceof Node ? c : document.createTextNode(c == null ? "" : String(c)))));
    target.append(tr);
  });
}

function statCards(target, items) {
  target.replaceChildren(...items.map(([k, v, cls]) => el("div", { class: "stat " + (cls || "") }, el("div", { class: "v", text: v }), el("div", { class: "k", text: k }))));
}

function errorCard(target, msg) {
  target.replaceChildren(el("div", { class: "card warnbox", text: msg }));
}

// ---------------------------------------------------------------- charts (SVG)
function hbar(target, items, { max, color = "#3b6ea5", fmt = (v) => String(v), width = 520 } = {}) {
  target.replaceChildren();
  if (!items.length) { target.append(el("p", { class: "muted", text: "No data yet" })); return; }
  const rowH = 30, labelW = 210, barW = width - labelW - 70;
  const top = max || Math.max(...items.map((i) => i.value), 1);
  const s = svg("svg", { viewBox: `0 0 ${width} ${items.length * rowH + 6}`, width, role: "img", style: "max-width:100%;height:auto" });
  items.forEach((it, i) => {
    const y = i * rowH + 4;
    const label = it.label.length > 30 ? it.label.slice(0, 29) + "…" : it.label;
    s.append(svg("text", { x: labelW - 8, y: y + 17, "text-anchor": "end", "font-size": 12.5, fill: "#33415f" }, label));
    s.append(svg("rect", { x: labelW, y: y + 4, width: barW, height: 18, rx: 4, fill: "#eef1f6" }));
    s.append(svg("rect", { x: labelW, y: y + 4, width: Math.max(2, (it.value / top) * barW), height: 18, rx: 4, fill: it.color || color }));
    s.append(svg("text", { x: labelW + barW + 8, y: y + 17, "font-size": 12.5, fill: "#33415f" }, fmt(it.value)));
  });
  target.append(s);
}

function donut(target, items) {
  target.replaceChildren();
  const total = items.reduce((a, b) => a + b.value, 0);
  if (!total) { target.append(el("p", { class: "muted", text: "No checks yet - browse with the extension or use the scanners." })); return; }
  const s = svg("svg", { viewBox: "0 0 220 220", width: 220, height: 220 });
  const r = 80, c = 2 * Math.PI * r;
  let offset = 0;
  items.filter((i) => i.value).forEach((it) => {
    const len = (it.value / total) * c;
    s.append(svg("circle", { cx: 110, cy: 110, r, fill: "none", stroke: it.color, "stroke-width": 34,
      "stroke-dasharray": `${len} ${c - len}`, "stroke-dashoffset": -offset, transform: "rotate(-90 110 110)" }));
    offset += len;
  });
  s.append(svg("text", { x: 110, y: 108, "text-anchor": "middle", "font-size": 30, "font-weight": 700, fill: "#1f2a44" }, num(total)));
  s.append(svg("text", { x: 110, y: 130, "text-anchor": "middle", "font-size": 12, fill: "#6b7385" }, "checks"));
  const legend = el("div", { class: "legend" }, ...items.map((it) => el("span", {}, el("i", { style: `background:${it.color}` }), `${it.label}: ${num(it.value)} (${pct(it.value / total, 0)})`)));
  target.append(el("div", { class: "row" }, s, legend));
}

function stackedDays(target, perDay) {
  target.replaceChildren();
  const days = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date(Date.now() - i * 86400000);   // local date, same as the server
    days.push(`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`);
  }
  const keys = ["safe", "suspicious", "phishing"];
  const totals = days.map((d) => keys.reduce((a, k) => a + ((perDay[d] || {})[k] || 0), 0));
  const top = Math.max(...totals, 1), W = 520, H = 220, base = 190, bw = 46, gap = (W - 40 - days.length * bw) / days.length;
  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, style: "max-width:100%;height:auto" });
  s.append(svg("line", { x1: 30, y1: base, x2: W - 10, y2: base, stroke: "#cfd5e1" }));
  days.forEach((d, i) => {
    const x = 36 + i * (bw + gap);
    let y = base;
    keys.forEach((k) => {
      const v = (perDay[d] || {})[k] || 0;
      if (!v) return;
      const h = (v / top) * 160;
      y -= h;
      s.append(svg("rect", { x, y, width: bw, height: h, fill: COLORS[k] }));
    });
    s.append(svg("text", { x: x + bw / 2, y: base + 16, "text-anchor": "middle", "font-size": 11, fill: "#6b7385" }, d.slice(5)));
    if (totals[i]) s.append(svg("text", { x: x + bw / 2, y: y - 5, "text-anchor": "middle", "font-size": 11, fill: "#33415f" }, totals[i]));
  });
  target.append(s, el("div", { class: "legend" }, ...keys.map((k) => el("span", {}, el("i", { style: `background:${COLORS[k]}` }), k))));
}

function gauge(prob) {
  const s = svg("svg", { viewBox: "0 0 160 96", width: 160, height: 96 });
  const arc = (from, to, color) => {
    const a0 = Math.PI * (1 - from), a1 = Math.PI * (1 - to), r = 64, cx = 80, cy = 82;
    const p0 = [cx + r * Math.cos(a0), cy - r * Math.sin(a0)], p1 = [cx + r * Math.cos(a1), cy - r * Math.sin(a1)];
    return svg("path", { d: `M ${p0[0]} ${p0[1]} A ${r} ${r} 0 0 1 ${p1[0]} ${p1[1]}`, fill: "none", stroke: color, "stroke-width": 14 });
  };
  s.append(arc(0, 0.5, "#c8e6c9"), arc(0.5, 0.85, "#ffe0b2"), arc(0.85, 1, "#ffcdd2"));
  if (prob != null) {
    const a = Math.PI * (1 - prob);
    s.append(svg("line", { x1: 80, y1: 82, x2: 80 + 54 * Math.cos(a), y2: 82 - 54 * Math.sin(a), stroke: "#1f2a44", "stroke-width": 3, "stroke-linecap": "round" }));
    s.append(svg("circle", { cx: 80, cy: 82, r: 5, fill: "#1f2a44" }));
  }
  s.append(svg("text", { x: 80, y: 62, "text-anchor": "middle", "font-size": 17, "font-weight": 700, fill: "#1f2a44" }, prob == null ? "-" : pct(prob, 0)));
  return el("div", { class: "muted", style: "text-align:center" }, s, el("div", { text: "ML phishing score" }));
}

function explanationChart(items) {
  const wrap = el("div");
  if (!items || !items.length) return wrap;
  const W = 680, rowH = 28, mid = 330, scale = 260 / Math.max(...items.map((i) => Math.abs(i.impact)), 0.05);
  const s = svg("svg", { viewBox: `0 0 ${W} ${items.length * rowH + 8}`, width: W, style: "max-width:100%;height:auto" });
  s.append(svg("line", { x1: mid, y1: 0, x2: mid, y2: items.length * rowH + 8, stroke: "#9aa5b9" }));
  items.forEach((it, i) => {
    const y = i * rowH + 4, w = Math.max(2, Math.abs(it.impact) * scale), up = it.impact > 0;
    s.append(svg("text", { x: 8, y: y + 17, "font-size": 12.5, fill: "#33415f" }, `${it.label} = ${it.value}`));
    s.append(svg("rect", { x: up ? mid : mid - w, y: y + 4, width: w, height: 18, rx: 3, fill: up ? COLORS.phishing : COLORS.safe }));
    s.append(svg("text", { x: up ? mid + w + 5 : mid - w - 5, y: y + 17, "font-size": 12, "text-anchor": up ? "start" : "end", fill: "#33415f" },
      `${up ? "+" : "−"}${Math.round(Math.abs(it.impact) * 100)}%`));
  });
  wrap.append(el("h3", { text: "Why did the model decide this? (explainable AI)" }), s,
    el("p", { class: "muted", text: "Red bars push the score towards phishing, green bars towards safe. Each value shows how much the score changes when that feature is replaced by its typical value on legitimate sites." }));
  return wrap;
}

// ---------------------------------------------------------------- result card (URL / QR)
function resultCard(r, { feedback = true } = {}) {
  const card = el("div", { class: "card result " + r.label });
  const head = el("div", { class: "row", style: "justify-content:space-between;align-items:flex-start" });
  const left = el("div", {},
    el("div", { class: "verdict " + r.label, text: r.label }),
    el("div", { class: "mono", text: r.url || "" }),
    el("div", { class: "meta", text: [
      `Domain: ${r.domain}`,
      r.domain_age_days != null ? `registered ${Math.floor(r.domain_age_days / 365)} year(s) ${r.domain_age_days % 365} day(s) ago` : "domain age unknown",
      r.popular_site ? "popular site" : null,
      r.threat_feed ? "on threat feed" : null,
      r.model ? `model: ${r.model}` : null,
      `${r.time_ms} ms`].filter(Boolean).join(" · ") }));
  head.append(left, gauge(r.phishing_probability));
  card.append(head);
  const ul = el("ul", { class: "reasons" });
  (r.reasons.length ? r.reasons : ["No warning signs found"]).forEach((x) => ul.append(el("li", { text: x })));
  card.append(el("h3", { text: "Reasons" }), ul, explanationChart(r.explanation));
  if (feedback) {
    const msg = el("span", { class: "muted" });
    const send = async (verdict) => {
      try { await postJSON("/api/feedback", { domain: r.domain, label: r.label, verdict }); msg.textContent = "Thank you - your report was saved."; }
      catch (e) { msg.textContent = e.message; }
    };
    card.append(el("div", { class: "row", style: "margin-top:12px" },
      el("span", { class: "muted", text: "Is this result wrong?" }),
      el("button", { class: "light", text: "It is a safe site (false alarm)", onclick: () => send("false_alarm") }),
      el("button", { class: "light", text: "It is phishing (missed)", onclick: () => send("missed_phishing") }), msg));
  }
  return card;
}

// ---------------------------------------------------------------- HOME
async function loadHome() {
  try {
    const [h, st, feed] = await Promise.all([api("/api/health"), api("/api/stats"), api("/api/feed")]);
    const L = st.by_label || {};
    statCards($("homeStats"), [["Pages & links checked", num(st.total)], ["Phishing detected", num(L.phishing || 0), "phish"],
      ["Suspicious", num(L.suspicious || 0), "sus"], ["Safe / trusted", num((L.safe || 0) + (L.trusted || 0)), "safe"]]);
    table($("statusTable"), ["Component", "Status"], [
      ["Server", el("span", { class: "ok", text: "Online" })],
      ["ML model (pages)", h.model || "-"], ["ML model (link checks)", h.url_model || "-"],
      ["Domain age (RDAP / WHOIS)", h.whois ? "On" : "Off"],
      ["Threat feed", feed.entries ? `${num(feed.entries)} known phishing URLs (updated ${feed.updated_at || "-"})` : (feed.last_error ? "Not available (offline?)" : "Loading...")],
    ]);
    const recent = await api("/api/history?limit=10");
    table($("recentTable"), ["Time", "Domain", "Result", "From"], recent.map((r) => [r.time.slice(11), r.domain, pill(r.label), r.source]));
  } catch (e) { errorCard($("homeStats"), "Could not reach the server: " + e.message); }
}

// ---------------------------------------------------------------- URL SCANNER
async function scan(url) {
  const out = $("scanResult");
  url = url.trim();
  if (!url) return;
  if (!/^https?:\/\//i.test(url)) url = "http://" + url;
  out.replaceChildren(el("div", { class: "card muted", text: "Checking (domain age lookup can take a few seconds the first time)..." }));
  try { out.replaceChildren(resultCard(await postJSON("/api/check", { url, source: "web" }))); }
  catch (e) { errorCard(out, e.message); }
}

// ---------------------------------------------------------------- EMAIL
const EMAIL_PHISH = `From: "PayPal Security" <service.paypal.alerts@gmail.com>
Subject: Your account has been suspended

Dear customer,

We noticed unusual activity on your PayPal account and your account has been suspended.
Please verify your account within 24 hours, otherwise it will be closed permanently.

<a href="http://paypa1-account-verify.com/login">https://www.paypal.com/signin</a>

Thank you,
PayPal Security Team`;
const EMAIL_SAFE = `From: Ali Khan <ali.khan@nu.edu.pk>
Subject: PDC class moved

Hi everyone,

Tomorrow's PDC class is moved to Room 4 at 10 am.
The slides are on the course page: https://www.nu.edu.pk
Sample code: https://github.com/scikit-learn/scikit-learn

Regards,
Ali`;

async function analyzeEmail() {
  const out = $("emailResult"), text = $("emailText").value;
  if (!text.trim()) { errorCard(out, "Paste an email first."); return; }
  out.replaceChildren(el("div", { class: "card muted", text: "Analyzing..." }));
  try {
    const r = await postJSON("/api/email", { text, sender: $("emailSender").value });
    const card = el("div", { class: "card result " + r.label }, el("div", { class: "verdict " + r.label, text: r.label }));
    const ul = el("ul", { class: "reasons" });
    (r.reasons.length ? r.reasons : ["No warning signs found"]).forEach((x) => ul.append(el("li", { text: x })));
    card.append(el("h3", { text: "Reasons" }), ul);
    if (r.sender) card.append(el("h3", { text: "Sender" }), el("div", { class: "mono", text: `${r.sender.display_name || "(no name)"} <${r.sender.address}>  ·  domain: ${r.sender.domain}` }));
    if (r.pressure_language.length) card.append(el("h3", { text: "Pressure language found" }), el("div", { class: "chips" }, ...r.pressure_language.map((p) => el("span", { text: p }))));
    if (r.mismatched_links.length) {
      const t = el("table");
      table(t, ["Link text shows", "Really goes to"], r.mismatched_links.map((m) => [el("span", { class: "mono", text: m.shown }), el("b", { class: "bad", text: m.goes_to })]));
      card.append(el("h3", { text: "Hidden link destinations" }), t);
    }
    const lt = el("table");
    table(lt, ["Link (not opened)", "Result", "Why"], r.links.map((l) => [el("span", { class: "mono", text: l.url }), pill(l.label), l.reasons.join("; ")]));
    card.append(el("h3", { text: `Links in the email (${r.links.length})` }), lt);
    out.replaceChildren(card);
  } catch (e) { errorCard(out, e.message); }
}

// ---------------------------------------------------------------- QR
async function scanQR(file) {
  const out = $("qrResult");
  if (!file) return;
  const img = $("qrPreview");
  img.src = URL.createObjectURL(file);
  img.hidden = false;
  out.replaceChildren(el("div", { class: "card muted", text: "Reading QR code..." }));
  const fd = new FormData();
  fd.append("image", file);
  try {
    const r = await api("/api/qr", { method: "POST", body: fd });
    if (!r.found) { errorCard(out, r.message); return; }
    out.replaceChildren(...r.codes.map((c) => c.is_link
      ? el("div", {}, el("div", { class: "card note", text: "The QR code contains this link:" }), resultCard(c.result))
      : el("div", { class: "card" }, el("h3", { text: "The QR code contains text, not a link:" }), el("div", { class: "mono", text: c.text }))));
  } catch (e) { errorCard(out, e.message); }
}

// ---------------------------------------------------------------- HISTORY
async function loadHistory() {
  try {
    const q = encodeURIComponent($("histQ").value.trim()), label = $("histLabel").value;
    const rows = await api(`/api/history?limit=300&q=${q}&label=${label}`);
    table($("histTable"), ["Time", "Domain", "Result", "Score", "From", "Main reason"],
      rows.map((r) => [r.time, r.domain, pill(r.label), r.probability == null ? "-" : pct(r.probability, 0), r.source, r.reasons[0] || ""]));
    const fb = await api("/api/feedback");
    const names = { false_alarm: "False alarm", missed_phishing: "Missed phishing", correct: "Correct" };
    table($("fbTable"), ["Time", "Domain", "PhishGuard said", "User says"], fb.map((f) => [f.time, f.domain, pill(f.label || "unknown"), names[f.verdict] || f.verdict]));
  } catch (e) { errorCard($("histTable").parentElement, e.message); }
}

// ---------------------------------------------------------------- ANALYTICS
async function loadAnalytics() {
  try {
    const st = await api("/api/stats");
    const L = st.by_label || {};
    const flagged = (L.phishing || 0) + (L.suspicious || 0);
    statCards($("anStats"), [["Total checks", num(st.total)], ["Phishing", num(L.phishing || 0), "phish"],
      ["Suspicious", num(L.suspicious || 0), "sus"], ["Warning rate", st.total ? pct(flagged / st.total) : "-"]]);
    donut($("chDonut"), ["safe", "trusted", "suspicious", "phishing"].map((k) => ({ label: k, value: L[k] || 0, color: COLORS[k] })));
    stackedDays($("chDays"), st.per_day || {});
    hbar($("chReasons"), st.top_reasons.map((r) => ({ label: r.reason, value: r.count, color: COLORS.suspicious })));
    hbar($("chDomains"), st.top_flagged_domains.map((d) => ({ label: d.domain, value: d.count, color: COLORS.phishing })));
    const names = { browser: "Extension (browsing)", link: "Extension link checker", page_links: "Extension link scanner", web: "Web URL scanner", email: "Email analyzer", qr: "QR scanner" };
    hbar($("chSources"), Object.entries(st.by_source || {}).map(([k, v]) => ({ label: names[k] || k, value: v })));
  } catch (e) { errorCard($("anStats"), e.message); }
}

// ---------------------------------------------------------------- THREATS
function renderFeed(f) {
  statCards($("feedStats"), [["Known phishing URLs", num(f.entries)], ["Phishing websites (hosts)", num(f.hosts)], ["Last update", f.updated_at || "not yet"]]);
  $("feedMsg").textContent = f.last_error ? `Last download failed (${f.last_error}). The previous list is still used.` : "";
  table($("feedTable"), ["#", "Reported phishing URL (defanged, do not visit)"], f.latest.map((u, i) => [i + 1, el("span", { class: "mono", text: defang(u) })]));
}

async function loadThreats() {
  try { renderFeed(await api("/api/feed")); } catch (e) { errorCard($("feedStats"), e.message); }
}

// ---------------------------------------------------------------- MODEL
async function loadModel() {
  try {
    const info = await api("/api/info");
    if (!info.selected_model) { errorCard($("modelStats"), "No trained model found - run python ml/train.py"); return; }
    const best = info.results[info.selected_model];
    statCards($("modelStats"), [["Selected model", info.selected_model], ["Accuracy", pct(best.accuracy, 2)],
      ["Phishing caught (recall)", pct(best.recall, 2), "safe"], ["False-positive rate", pct(best.fpr, 2), "sus"]]);
    table($("modelTable"), ["Model", "CV F1", "Accuracy", "Precision", "Recall", "F1", "False positives", "ms / page"],
      Object.entries(info.results).map(([n, m]) => ({ cls: n === info.selected_model ? "best" : "",
        cells: [n + (n === info.selected_model ? "  ✓" : ""), (info.cv_f1 || {})[n] ? info.cv_f1[n].toFixed(4) : "-", pct(m.accuracy, 2), pct(m.precision, 2), pct(m.recall, 2), m.f1.toFixed(4), pct(m.fpr, 2), m.single_page_ms.toFixed(1)] })));
    $("modelRule").textContent = `Trained on ${num(info.train_rows)} pages, tested on ${num(info.test_rows)} unseen pages. Selection: ${info.selection_rule}.`;
    const bias = info.path_bias_experiment || {};
    const biasNames = (k) => k.includes("path") ? "Domain + subdomain + path ✗" : k.includes("subdomain") ? "Domain + subdomain ✗" : "Registered domain only ✓ (used)";
    hbar($("chBias"), Object.entries(bias).map(([k, v]) => ({ label: biasNames(k), value: v.real_inner_pages_flagged, color: k.includes("used") ? COLORS.safe : COLORS.phishing })),
      { max: 1, fmt: (v) => pct(v, 0) });
    $("chBias").append(el("p", { class: "muted", text: "Bars: share of 107 real legitimate inner pages wrongly flagged as phishing (URL-only model). Test F1: " +
      Object.entries(bias).map(([k, v]) => `${biasNames(k).replace(" (used)", "")} ${v.test_f1.toFixed(3)}`).join(", ") }));
    table($("leakTable"), ["One feature alone", "Test accuracy"], Object.entries(info.leakage_check_top10 || {}).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, v]) => [k, pct(v)]));
    const rows = [];
    const t = info.tranco_results;
    if (t) {
      rows.push(["Full system, Tranco ranks 10k-20k", `${num(t.B_full_pipeline_next_sites.sites_tested)} sites`, pct(t.B_full_pipeline_next_sites.false_alarm_rate_phishing, 2) + " labelled phishing"]);
      rows.push(["ML model only, Tranco top 10k", `${num(t.A_model_only_top_sites.sites_tested)} sites`, pct(t.A_model_only_top_sites.false_alarm_rate_any_warning, 2) + " flagged"]);
    }
    const ip = info.inner_pages_results;
    if (ip) rows.push(["Full system, real inner pages", `${ip.full_pipeline.pages} pages`, `${ip.full_pipeline.warned} warnings`]);
    table($("realTable"), ["Test", "Size", "False alarms"], rows);
    table($("urlTable"), ["URL-only model", "CV F1", "False alarms on validation sites"],
      Object.entries(info.url_only_candidates || {}).map(([n, v]) => ({ cls: n === info.url_only_model ? "best" : "",
        cells: [n + (n === info.url_only_model ? "  ✓" : ""), v.cv_f1.toFixed(4), pct(v.tranco_validation_fpr, 2)] })));
  } catch (e) { errorCard($("modelStats"), e.message); }
}

async function runSamples() {
  const btn = $("runSamples"), score = $("sampleScore");
  btn.disabled = true;
  score.textContent = "";
  const tbody = $("sampleTable");
  try {
    const samples = await api("/api/demo_samples?n=20");
    if (!samples.length) { score.textContent = "No samples - run python ml/train.py"; return; }
    const rows = [];
    let right = 0;
    for (const s of samples) {
      const r = await postJSON("/api/check", { url: s.url, page_features: s.page_features, whois: false, record: false });
      const flagged = r.label === "phishing" || r.label === "suspicious";
      const correct = (s.actual === "phishing") === flagged;
      if (correct) right++;
      rows.push([rows.length + 1, el("span", { class: "mono", text: s.url.length > 80 ? s.url.slice(0, 80) + "…" : s.url }), pill(s.actual), pill(r.label),
        el("span", { class: correct ? "ok" : "bad", text: correct ? "✓" : "✗" })]);
      table(tbody, ["#", "URL (not opened)", "Actually", "PhishGuard", ""], rows);
      score.textContent = `${right} / ${rows.length} correct`;
    }
  } catch (e) { score.textContent = e.message; }
  finally { btn.disabled = false; }
}

// ---------------------------------------------------------------- router
const LOADERS = { home: loadHome, history: loadHistory, analytics: loadAnalytics, threats: loadThreats, model: loadModel };

function show() {
  const page = (location.hash || "#home").slice(1);
  const target = document.getElementById("page-" + page) ? page : "home";
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + target));
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === target));
  clearInterval(homeTimer);
  if (LOADERS[target]) LOADERS[target]();
  if (target === "home") homeTimer = setInterval(loadHome, 4000);
  window.scrollTo(0, 0);
}

async function navStatus() {
  const s = $("navStatus");
  try { await api("/api/health"); s.replaceChildren(el("span", { class: "dot on" }), "Server online"); }
  catch (e) { s.replaceChildren(el("span", { class: "dot off" }), "Server offline"); }
}

// ---------------------------------------------------------------- events
$("scanForm").addEventListener("submit", (e) => { e.preventDefault(); scan($("scanUrl").value); });
document.querySelectorAll(".ex").forEach((b) => b.addEventListener("click", () => { $("scanUrl").value = b.dataset.url; scan(b.dataset.url); }));
$("emailBtn").addEventListener("click", analyzeEmail);
$("emailEx1").addEventListener("click", () => { $("emailText").value = EMAIL_PHISH; $("emailSender").value = ""; });
$("emailEx2").addEventListener("click", () => { $("emailText").value = EMAIL_SAFE; $("emailSender").value = ""; });
const drop = $("qrDrop");
drop.addEventListener("click", () => $("qrFile").click());
$("qrFile").addEventListener("change", (e) => scanQR(e.target.files[0]));
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); scanQR(e.dataTransfer.files[0]); });
$("histRefresh").addEventListener("click", loadHistory);
$("histQ").addEventListener("input", () => { clearTimeout(window._hq); window._hq = setTimeout(loadHistory, 300); });
$("histLabel").addEventListener("change", loadHistory);
$("histClear").addEventListener("click", async () => {
  if (!confirm("Delete the whole check history? Reported mistakes are kept.")) return;
  await api("/api/history", { method: "DELETE" });
  loadHistory();
});
$("feedRefresh").addEventListener("click", async () => {
  $("feedMsg").textContent = "Downloading...";
  try { const f = await api("/api/feed/refresh", { method: "POST" }); renderFeed(f); if (f.ok) $("feedMsg").textContent = "Updated."; }
  catch (e) { $("feedMsg").textContent = e.message; }
});
$("runSamples").addEventListener("click", runSamples);
window.addEventListener("hashchange", show);
show();
navStatus();
setInterval(navStatus, 10000);

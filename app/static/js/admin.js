import { $, ApiError, api, badge, clear, currentUser, el, fmtDate, setStatus, show, t } from "./common.js";

const table = (heads, rows, empty) => (rows.length ? el("div", { class: "table-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col" }, h)))),
  el("tbody", {}, rows.map((r) => el("tr", {}, r.map((c) => el("td", {}, c))))))) : el("p", { class: "muted" }, empty));

function meter(label, value, max, kind) {
  return el("div", {}, el("div", { class: "row", style: "justify-content:space-between" }, el("span", {}, badge(label, kind)), el("strong", {}, String(value))),
    el("div", { class: "bar-meter" }, el("span", { style: `width:${max ? Math.round((value / max) * 100) : 0}%;background:var(--${kind === "Scam" ? "scam" : kind === "Suspicious" ? "warn" : kind === "Safe" ? "safe" : "brand"})` })));
}

async function render(s) {
  clear($("#cards")).append(
    el("div", { class: "card" }, el("div", { class: "stat" }, String(s.scans_total)), el("div", { class: "muted" }, t("scans_total"))),
    el("div", { class: "card" }, el("div", { class: "stat" }, String(s.users_total)), el("div", { class: "muted" }, t("users_total"))),
    el("div", { class: "card" }, el("div", { class: "stat" }, String(s.by_verdict.Scam || 0)), el("div", { class: "muted" }, "Scams found")));
  const max = Math.max(1, ...s.per_day.map((d) => d.count));
  const chart = clear($("#chart"));
  if (!s.per_day.length) chart.append(el("p", { class: "muted" }, "No scans in the last 14 days."));
  s.per_day.forEach((d) => chart.append(el("div", { class: "col", style: `height:${Math.max(6, (d.count / max) * 100)}%`, title: `${d.day}: ${d.count}` }, el("span", {}, String(d.count)))));
  const total = Math.max(1, s.scans_total);
  clear($("#verdicts")).append(...["Safe", "Suspicious", "Scam"].map((v) => meter(v, s.by_verdict[v] || 0, total, v)));
  clear($("#sources")).append(...Object.entries(s.by_source).map(([k, v]) => meter(k, v, total, "info")));
  clear($("#domains")).append(table(["Domain", "Seen"], s.top_lookalike_domains.map((d) => [el("code", {}, d.domain), String(d.seen)]), "No suspicious domains recorded yet."));
  clear($("#jobs")).append(table(["Status", "Jobs"], Object.entries(s.jobs).map(([k, v]) => [badge(k), String(v)]), "No jobs yet."));
  clear($("#recent")).append(table(["Subject", "From", "Score", "Source", "When", ""], s.recent_scams.map((r) => [r.subject || "(no subject)", r.sender || "–", String(r.score), r.source, fmtDate(r.created_at),
    el("a", { href: `/report/${encodeURIComponent(r.id)}` }, "open")]), "No scams recorded yet."));
}

// ---------------------------------------------------------------- FTP drop folder
let ftpTimer = null;

function renderFtp(f) {
  const account = clear($("#ftp-account"));
  if (!f.enabled) { account.append(el("div", { class: "alert warn" }, "The FTP service is switched off (FTP_ENABLED=0).")); }
  else if (!f.account) {
    account.append(el("div", { class: "alert info" }, "No FTP account yet. Click “Create / reset FTP password” to make one."));
  } else {
    account.append(el("dl", { class: "kv" }, el("dt", {}, "Server"), el("dd", {}, el("code", {}, `${f.server.host}:${f.server.port}`)), el("dt", {}, "User name"), el("dd", {}, el("code", {}, f.account.username)),
      el("dt", {}, "Status"), el("dd", {}, badge(f.account.enabled ? "enabled" : "disabled", f.account.enabled ? "pass" : "fail")),
      el("dt", {}, "Last login"), el("dd", {}, f.account.last_login_at ? fmtDate(f.account.last_login_at) : "never"), el("dt", {}, "Last upload"), el("dd", {}, f.account.last_upload_at ? fmtDate(f.account.last_upload_at) : "never")),
      el("details", {}, el("summary", {}, "How to connect with Cyberduck"), el("ol", {}, el("li", {}, "Open Cyberduck → Open Connection."), el("li", {}, "Choose “FTP (File Transfer Protocol)”."),
        el("li", {}, `Server ${f.server.host}, port ${f.server.port}, user name and password from here.`), el("li", {}, "Click Connect (accept the warning that plain FTP is unencrypted: this is local)."),
        el("li", {}, "Drag .eml files into the window. Only .eml files up to 10 MB are accepted; others are deleted."))));
  }
  const items = f.items;
  clear($("#ftp-results")).append(table(["File", "Result", "Score", "Subject", "Uploaded", ""], items.map((i) => [i.file || "–",
    i.status === "done" ? badge(i.verdict) : badge(i.status), i.score != null ? String(i.score) : "–", i.subject || "–", fmtDate(i.created_at),
    i.status === "done" ? el("a", { href: `/report/${encodeURIComponent(i.id)}` }, "report") : ""]), "No files uploaded yet."));
  clearTimeout(ftpTimer);
  if (items.some((i) => i.status === "queued" || i.status === "running")) ftpTimer = setTimeout(loadFtp, 3000);   // watch pending scans
}

async function loadFtp() {
  try { renderFtp(await api(`/api/admin/ftp${$("#ftp-all").checked ? "?all=true" : ""}`)); }
  catch (e) { setStatus($("#ftp-status"), e.message, "error"); }
}

$("#ftp-all").addEventListener("change", loadFtp);
$("#ftp-rotate").addEventListener("click", async () => {
  if (!confirm("Create or reset the FTP password? The previous password stops working immediately.")) return;
  const box = $("#ftp-secret");
  try {
    const r = await api("/api/admin/ftp/account", { method: "POST" });
    box.hidden = false; box.className = "alert warn";
    box.replaceChildren(el("strong", {}, "Copy this password now: it is shown only once."), el("div", { class: "row", style: "margin-top:.4rem" }, el("code", {}, `${r.username} / ${r.password}`),
      el("button", { class: "btn btn-small", type: "button", onclick: () => { navigator.clipboard?.writeText(r.password); } }, "Copy password"),
      el("button", { class: "btn btn-small", type: "button", onclick: () => { box.hidden = true; box.replaceChildren(); } }, "Hide")));
    await loadFtp();
  } catch (e) { setStatus($("#ftp-status"), e.message, "error"); }
});

(async () => {
  const msg = $("#admin-msg");
  const user = await currentUser();
  if (!user) { setStatus(msg, t("login_needed"), "warn"); msg.append(" ", el("a", { class: "btn btn-small btn-primary", href: "/login?next=/admin" }, t("login"))); return; }
  try { const stats = await api("/api/admin/stats"); show($("#dash"), true); await render(stats); loadFtp(); }
  catch (e) { setStatus(msg, e instanceof ApiError && e.status === 403 ? "Administrator access is required for this page." : e.message, "error"); }
})();

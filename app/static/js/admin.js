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

(async () => {
  const msg = $("#admin-msg");
  const user = await currentUser();
  if (!user) { setStatus(msg, t("login_needed"), "warn"); msg.append(" ", el("a", { class: "btn btn-small btn-primary", href: "/login?next=/admin" }, t("login"))); return; }
  try { const stats = await api("/api/admin/stats"); show($("#dash"), true); await render(stats); }
  catch (e) { setStatus(msg, e instanceof ApiError && e.status === 403 ? "Administrator access is required for this page." : e.message, "error"); }
})();

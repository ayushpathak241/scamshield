import { $, ApiError, api, badge, clear, currentUser, el, setStatus, show, t } from "./common.js";

let token = null, rows = [];
const selected = new Set(), pollers = new Map();
const connectForm = $("#connect-form"), mailbox = $("#mailbox"), listStatus = $("#list-status");

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

async function init() {
  const user = await currentUser();
  if (!user) { show($("#need-login"), true); return; }
  show(connectForm, true);
}

// ---------------------------------------------------------------- connect / disconnect
connectForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const host = $("#host").value.trim(), email = $("#mail").value.trim(), password = $("#pass").value, err = $("#connect-error");
  setStatus(err, "");
  if (!host || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || !password) { setStatus(err, "Enter the server, a valid e-mail address and the app password.", "error"); return; }
  $("#connect-btn").disabled = true;
  try {
    const r = await api("/api/inbox/connect", { method: "POST", body: { host, email, password, recent: $("#recent").checked } });
    $("#pass").value = "";      // the browser no longer needs the password; the server keeps it in memory only
    token = r.token;
    $("#conn-info").textContent = `${r.message_count} messages · ${r.tls?.version || "TLS"} · ${r.tls?.cipher || ""}`;
    show(connectForm, false); show(mailbox, true);
    await loadMessages();
  } catch (e) { setStatus(err, e.message, "error"); }
  $("#connect-btn").disabled = false;
});

async function disconnect() {
  pollers.forEach((id) => clearInterval(id)); pollers.clear();
  if (token) { try { await api(`/api/inbox/session?token=${encodeURIComponent(token)}`, { method: "DELETE" }); } catch { /* already expired */ } }
  token = null; rows = []; selected.clear();
  clear($("#rows")); show(mailbox, false); show($("#preview-card"), false); show(connectForm, true);
}
$("#disconnect-btn").addEventListener("click", disconnect);
$("#refresh-btn").addEventListener("click", () => loadMessages());

// ---------------------------------------------------------------- list
const verdictBadge = (r) => (r.status === "done" ? badge(`${r.verdict} ${r.score}`, r.verdict) : badge(r.status === "not_scanned" ? "not scanned" : r.status, r.status));

function renderRows() {
  const body = clear($("#rows"));
  rows.forEach((r) => {
    const box = el("input", { type: "checkbox", "aria-label": `Select: ${r.subject}`, checked: selected.has(r.uid), onchange: (e) => { e.target.checked ? selected.add(r.uid) : selected.delete(r.uid); } });
    body.append(el("tr", { dataset: { uid: r.uid } }, el("td", {}, box), el("td", {}, r.date), el("td", {}, r.from),
      el("td", {}, el("button", { class: "btn btn-small", type: "button", onclick: () => openMessage(r) }, r.subject)),
      el("td", { class: "status" }, verdictBadge(r), " ", r.scan_id && r.status === "done" ? el("a", { href: `/report/${encodeURIComponent(r.scan_id)}` }, "report") : null)));
  });
}

async function loadMessages() {
  setStatus(listStatus, "Loading…", "info");
  try {
    const r = await api(`/api/inbox/messages?token=${encodeURIComponent(token)}&limit=20`);
    rows = r.messages; setStatus(listStatus, "");
    renderRows(); rows.filter((x) => ["queued", "running"].includes(x.status)).forEach(watch);
  } catch (e) {
    setStatus(listStatus, e.message, "error");
    if (e.status === 401) disconnect();
  }
}
$("#select-all").addEventListener("change", (e) => { rows.forEach((r) => (e.target.checked ? selected.add(r.uid) : selected.delete(r.uid))); renderRows(); });

// ---------------------------------------------------------------- scanning
async function scan(uids) {
  if (!uids.length) { setStatus(listStatus, "Select at least one message.", "warn"); return; }
  setStatus(listStatus, "Downloading and queueing…", "info");
  try {
    const r = await api("/api/inbox/scan", { method: "POST", body: { token, uids: uids.slice(0, 15) } });
    r.queued.forEach(({ uid, id }) => { const row = rows.find((x) => x.uid === uid); if (row) { row.scan_id = id; if (row.status === "not_scanned" || row.status === "failed") row.status = "queued"; } });
    renderRows(); rows.filter((x) => x.status === "queued" || x.status === "running").forEach(watch);
    setStatus(listStatus, `${r.queued.length} message(s) queued. Results appear as the worker finishes.`, "ok");
  } catch (e) { setStatus(listStatus, e.message, "error"); }
}
$("#scan-btn").addEventListener("click", () => scan([...selected]));
$("#scan-all-btn").addEventListener("click", () => scan(rows.map((r) => r.uid)));

// poll the (cheap) scan status, not the mailbox, so we do not log in to POP3 again and again
function watch(row) {
  if (!row.scan_id || pollers.has(row.uid)) return;
  const id = setInterval(async () => {
    try {
      const s = await api(`/api/scans/${encodeURIComponent(row.scan_id)}?include_checks=false`);
      Object.assign(row, { status: s.status, verdict: s.verdict, score: s.score });
      const cell = $(`tr[data-uid="${CSS.escape(row.uid)}"] .status`);
      if (cell) clear(cell).append(verdictBadge(row), " ", s.status === "done" ? el("a", { href: `/report/${encodeURIComponent(row.scan_id)}` }, "report") : "");
      if (s.status === "done" || s.status === "failed") { clearInterval(id); pollers.delete(row.uid); }
    } catch (e) { if (!(e instanceof ApiError) || e.status === 404) { clearInterval(id); pollers.delete(row.uid); } }
  }, 2500);
  pollers.set(row.uid, id);
}

// ---------------------------------------------------------------- open an e-mail safely
async function openMessage(row) {
  const card = $("#preview-card");
  show(card, true); card.scrollIntoView({ behavior: "smooth", block: "start" });
  clear($("#preview-meta")).append(el("span", { class: "spinner" }));
  clear($("#preview-frame")); clear($("#preview-extra"));
  try {
    const m = await api(`/api/inbox/message?token=${encodeURIComponent(token)}&uid=${encodeURIComponent(row.uid)}`);
    $("#preview-title").textContent = m.subject;
    clear($("#preview-meta")).append(el("dl", { class: "kv" }, el("dt", {}, "From"), el("dd", {}, m.from), el("dt", {}, "To"), el("dd", {}, m.to), el("dt", {}, "Date"), el("dd", {}, m.date)));
    // sandbox="" = every restriction on: no scripts, no forms, no popups, no same-origin access. The CSP inside forbids everything but inline CSS.
    const body = m.html || `<pre style="white-space:pre-wrap">${escapeHtml(m.text)}</pre>`;
    const doc = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><style>body{font:14px/1.5 system-ui,sans-serif;color:#111;margin:10px}</style></head><body>${body}</body></html>`;
    clear($("#preview-frame")).append(el("iframe", { class: "preview", sandbox: "", srcdoc: doc, title: "E-mail preview (scripts disabled)", referrerpolicy: "no-referrer" }));
    const extra = $("#preview-extra");
    if (m.attachments.length) extra.append(el("h3", {}, "Attachments (not opened)"), el("ul", {}, m.attachments.map((a) => el("li", {}, `${a.filename} · ${a.size} B · ${a.real_type || a.declared_type} `, ...a.flags.map((f) => badge(f.code, f.severity)), " ", el("code", {}, a.sha256.slice(0, 16) + "…")))));
    if (m.links.length) extra.append(el("h3", {}, "Links (defanged)"), el("ul", {}, m.links.map((l) => el("li", {}, el("code", {}, l)))));
    extra.append(el("button", { class: "btn btn-primary", type: "button", onclick: () => scan([row.uid]) }, "Scan this e-mail"));
  } catch (e) { clear($("#preview-meta")).append(el("div", { class: "alert error" }, e.message)); }
}

document.addEventListener("langchange", () => { $("#connect-btn").textContent = t("connect"); });
init();

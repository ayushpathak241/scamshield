import { $, ApiError, api, badge, clear, currentUser, el, show } from "./common.js";

const EXPLAIN = {
  open: "SYN → SYN-ACK → ACK: the TCP three-way handshake completed, so a service is listening.",
  closed: "The host answered with RST: it is reachable, but nothing listens on this port.",
  filtered: "No answer at all: a firewall most likely dropped the SYN (or the host is down).",
  error: "The connection failed for another reason.",
};

const conversation = (log) => el("div", { class: "convo", role: "log", "aria-label": "Protocol conversation" }, log.map((line) => el("div", { class: line.dir.toLowerCase() }, `${line.dir}: ${line.text}`)));

// ---------------------------------------------------------------- 1. port check
$("#port-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const host = $("#port-host").value.trim(), err = $("#port-err"), out = $("#port-out"), button = $("#port-btn");
  err.textContent = "";
  if (!host) { err.textContent = "Enter a host name."; return; }
  button.disabled = true; clear(out).append(el("span", { class: "spinner" }), " connecting…");
  try {
    const r = await api("/api/lab/port", { method: "POST", body: { host, port: Number($("#port-num").value) } });
    clear(out).append(el("dl", { class: "kv" }, el("dt", {}, "Target"), el("dd", {}, `${r.host} (${r.ip}) port ${r.port} · ${r.service}`), el("dt", {}, "State"), el("dd", {}, badge(r.state)),
      r.connect_ms ? [el("dt", {}, "Connect time"), el("dd", {}, `${r.connect_ms} ms`)] : null, el("dt", {}, "What it means"), el("dd", {}, EXPLAIN[r.state] || "")));
  } catch (e) { clear(out).append(el("div", { class: "alert error" }, e instanceof ApiError ? e.message : "Unexpected error.")); }
  button.disabled = false;
});

// ---------------------------------------------------------------- 2. POP3 session
(async () => {
  const user = await currentUser();
  if (user) { show($("#pop-form"), true); show($("#smtp-form"), true); } else { show($("#pop-login"), true); show($("#smtp-login"), true); }
})();

$("#pop-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const host = $("#pop-host").value.trim(), email = $("#pop-mail").value.trim(), password = $("#pop-pass").value, err = $("#pop-err"), out = $("#pop-out"), button = $("#pop-btn");
  err.textContent = "";
  if (!host || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || !password) { err.textContent = "Enter the server, a valid e-mail address and the app password."; return; }
  button.disabled = true; clear(out).append(el("span", { class: "spinner" }), " talking to the server…");
  try {
    const r = await api("/api/lab/pop3", { method: "POST", body: { host, email, password, recent: $("#pop-recent").checked } });
    $("#pop-pass").value = "";
    clear(out).append(
      el("dl", { class: "kv" }, el("dt", {}, "Server"), el("dd", {}, `${r.host} (${r.ip}):${r.port}`), el("dt", {}, "Result"), el("dd", {}, badge(r.ok ? "login ok" : "failed", r.ok ? "pass" : "fail")),
        r.tls ? [el("dt", {}, "TLS"), el("dd", {}, `${r.tls.version} · ${r.tls.cipher}`), el("dt", {}, "Certificate"), el("dd", {}, `${r.tls.subject_cn || "?"} issued by ${r.tls.issuer || "?"}`)] : null,
        r.stat ? [el("dt", {}, "Mailbox"), el("dd", {}, `${r.stat[0]} messages, ${r.stat[1]} bytes`)] : null, r.error ? [el("dt", {}, "Error"), el("dd", {}, r.error)] : null),
      el("h3", {}, "Conversation (C = our client, S = server)"),
      conversation(r.log));
  } catch (e) { clear(out).append(el("div", { class: "alert error" }, e instanceof ApiError ? e.message : "Unexpected error.")); }
  button.disabled = false;
});

// ---------------------------------------------------------------- 3. SMTP session
$("#smtp-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const host = $("#smtp-host").value.trim(), email = $("#smtp-mail").value.trim(), password = $("#smtp-pass").value, err = $("#smtp-err"), out = $("#smtp-out"), button = $("#smtp-btn");
  err.textContent = "";
  if (!host || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || !password) { err.textContent = "Enter the server, your e-mail address and the app password."; return; }
  const send = $("#smtp-send").checked;
  button.disabled = true; clear(out).append(el("span", { class: "spinner" }), " talking to the server…");
  try {
    const r = await api("/api/lab/smtp", { method: "POST", body: { host, email, password, send } });
    $("#smtp-pass").value = "";
    clear(out).append(
      el("dl", { class: "kv" }, el("dt", {}, "Server"), el("dd", {}, `${r.host} (${r.ip}):${r.port}`), el("dt", {}, "Result"), el("dd", {}, badge(r.ok ? (r.sent ? "message sent" : "dry run ok") : "failed", r.ok ? "pass" : "fail")),
        r.tls ? [el("dt", {}, "TLS (after STARTTLS)"), el("dd", {}, `${r.tls.version} · ${r.tls.cipher}`), el("dt", {}, "Certificate"), el("dd", {}, `${r.tls.subject_cn || "?"} issued by ${r.tls.issuer || "?"}`)] : null,
        r.capabilities ? [el("dt", {}, "Server offers"), el("dd", {}, Object.keys(r.capabilities).join(", "))] : null, r.error ? [el("dt", {}, "Error"), el("dd", {}, r.error)] : null),
      el("h3", {}, "Conversation (C = our client, S = server)"), conversation(r.log),
      r.sent ? el("p", { class: "muted" }, "A test message was delivered to your own mailbox.") : null);
  } catch (e) { clear(out).append(el("div", { class: "alert error" }, e instanceof ApiError ? e.message : "Unexpected error.")); }
  button.disabled = false;
});

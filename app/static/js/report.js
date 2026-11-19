// Report page: polls the scan, then renders the verdict banner and ten tabs. Everything is built with el() (no innerHTML).
import { $, ApiError, api, badge, clear, copyText, currentUser, el, fmtDate, getLang, setStatus, show, t } from "./common.js";

const scanId = $("#scan").dataset.id;
const SVG = "http://www.w3.org/2000/svg";
let report = null;      // { scan, risk, checks }
const mounted = new Set();

// ---------------------------------------------------------------- small builders
const kv = (pairs) => el("dl", { class: "kv" }, pairs.filter(([, v]) => v !== null && v !== undefined && v !== "").flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
const table = (heads, rows) => el("div", { class: "table-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col" }, h)))),
  el("tbody", {}, rows.map((r) => el("tr", {}, r.map((c) => el("td", {}, c)))))));
const flagList = (flags) => (flags?.length ? el("ul", { class: "reasons" }, flags.map((f) => el("li", {}, badge(f.severity || "info"), el("span", {}, f.detail)))) : null);
const note = (text, kind = "info") => el("div", { class: `alert ${kind}` }, text);
const yes = (v) => (v === true ? "yes" : v === false ? "no" : "–");
const defang = (u) => String(u || "").replace(/^http/i, "hxxp").replaceAll(".", "[.]");

// ---------------------------------------------------------------- gauge (SVG, built node by node)
function gauge(score, verdict) {
  const colour = { Safe: "var(--safe)", Suspicious: "var(--warn)", Scam: "var(--scam)" }[verdict];
  const length = Math.PI * 50, path = "M10 60 A50 50 0 0 1 110 60";
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 120 74"); svg.setAttribute("class", "gauge"); svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", `${t("risk_score")}: ${score} / 100`);
  const part = (name, attrs, text) => { const n = document.createElementNS(SVG, name); Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, v)); if (text) n.textContent = text; svg.append(n); return n; };
  part("path", { d: path, class: "track", fill: "none", "stroke-width": 12, "stroke-linecap": "round" });
  const fill = part("path", { d: path, class: "fill", fill: "none", stroke: colour, "stroke-width": 12, "stroke-linecap": "round", "stroke-dasharray": `0 ${length}` });
  part("text", { x: 60, y: 56, "text-anchor": "middle", "font-size": 26 }, String(score));
  part("text", { x: 60, y: 70, "text-anchor": "middle", "font-size": 8, fill: "var(--muted)" }, "/ 100");
  requestAnimationFrame(() => fill.setAttribute("stroke-dasharray", `${(length * score) / 100} ${length}`));
  return svg;
}

// ---------------------------------------------------------------- tab renderers: (panel) => void
const L = () => getLang();

function renderOverview(panel) {
  const { risk } = report;
  const lang = L();
  panel.append(el("h2", {}, t("reasons")),
    risk.reasons.length ? el("ol", { class: "reasons" }, risk.reasons.map((r) => el("li", {}, el("span", { class: "points" }, `+${r.points}`), el("span", {}, r.text[lang]))))
      : note(risk.summary[lang].headline, "ok"));
  if (risk.good_signs.length) panel.append(el("h3", {}, t("good_signs")), el("ul", { class: "reasons" }, risk.good_signs.map((g) => el("li", {}, el("span", { class: "points good" }, String(g.points)), el("span", {}, g.text[lang])))));
  panel.append(el("h3", {}, t("what_to_do")), el("ul", {}, risk.summary[lang].advice.map((a) => el("li", {}, a))));
  if (risk.limitations.length) panel.append(el("h3", {}, t("limitations")), ...risk.limitations.map((l) => note(l.text[lang], "warn")));
  const cats = Object.entries(risk.breakdown).filter(([, v]) => v !== 0);
  if (cats.length) panel.append(el("h3", {}, "Score breakdown"), table(["Category", "Points"], cats.map(([c, v]) => [c, String(v)])),
    el("p", { class: "muted" }, `${t("confidence")}: ${risk.confidence}%` + (risk.overrides.length ? ` · overrides: ${risk.overrides.join(", ")}` : "")));
}

function initMap(container, hops) {
  if (!window.L) { container.replaceWith(note("The map library could not be loaded (are you offline?).", "warn")); return; }
  const map = window.L.map(container, { worldCopyJump: true }).setView([20, 0], 2);
  window.L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", { maxZoom: 12, attribution: "© OpenStreetMap contributors" }).addTo(map);
  const points = hops.filter((h) => h.geo && h.geo.lat != null);
  points.forEach((h) => window.L.circleMarker([h.geo.lat, h.geo.lon], { radius: 8, color: "#1d4ed8", fillOpacity: .8 }).addTo(map)
    .bindPopup(el("div", {}, el("strong", {}, `Hop ${h.index}: ${h.ip}`), el("br"), [h.geo.city, h.geo.country].filter(Boolean).join(", "))));
  if (points.length > 1) window.L.polyline(points.map((h) => [h.geo.lat, h.geo.lon]), { dashArray: "6 6", color: "#1d4ed8" }).addTo(map);
  if (points.length) map.fitBounds(points.map((h) => [h.geo.lat, h.geo.lon]), { maxZoom: 6, padding: [30, 30] });
  setTimeout(() => map.invalidateSize(), 50);
}

function renderHeaders(panel) {
  const h = report.checks.headers;
  if (!h) return panel.append(note("No header data.", "warn"));
  if (h.headers_limited) panel.append(note("Header checks were limited: the original headers are missing. Forward the e-mail as an attachment for the full check.", "warn"));
  panel.append(kv([["Hops", String(h.hops.length)], ["First public IP", h.origin_ip], ["Total delay", h.total_delay_seconds != null ? `${h.total_delay_seconds} s` : null]]));
  if (h.hops.length) {
    panel.append(el("h3", {}, "Delivery path (oldest hop first)"),
      table(["#", "From → By", "IP", "Scope", "Location", "Delay", "Time"], h.hops.map((x) => [String(x.index), `${x.from_host || "?"} → ${x.by_host || "?"}`, x.ip || "–",
        x.ip_info ? badge(x.ip_info.scope) : "–", x.geo ? [x.geo.city, x.geo.country].filter(Boolean).join(", ") : "–", x.delay_seconds != null ? `${x.delay_seconds} s` : "–", x.timestamp ? fmtDate(x.timestamp) : "–"])),
      el("div", { id: "hop-map", role: "region", "aria-label": "Map of server locations" }),
      el("p", { class: "muted" }, "Each Received: line is added by one mail server: e-mail is delivered by store-and-forward (message switching), unlike the packet-by-packet path of a traceroute."));
  }
  if (h.mismatches.length) panel.append(el("h3", {}, "Sender consistency"), flagList(h.mismatches));
  return () => { const map = $("#hop-map", panel); if (map) initMap(map, h.hops); };
}

function authCard(name, result, body) {
  return el("div", { class: "card" }, el("h3", {}, name, " ", badge(result || "none")), body);
}

function renderAuth(panel) {
  const a = report.checks.auth;
  if (!a?.spf) return panel.append(note("No sender-authentication data (headerless input or offline scan).", "warn"));
  panel.append(kv([["From domain", a.from_domain], ["Sending IP", a.sending_ip], ["HELO", a.helo], ["MAIL FROM", a.mail_from]]));
  const cards = el("div", { class: "grid two" });
  cards.append(
    authCard("SPF", a.spf.result, kv([["Detail", a.spf.detail], ["Checked domain", a.spf.domain]])),
    authCard("DKIM", a.dkim.result, a.dkim.signatures?.length ? table(["Domain", "Selector", "Result"], a.dkim.signatures.map((s) => [s.domain, s.selector, badge(s.result)])) : el("p", { class: "muted" }, a.dkim.detail || "No signature.")),
    authCard("DMARC", a.dmarc.result, kv([["Policy", a.dmarc.policy], ["Record", a.dmarc.record ? el("code", {}, a.dmarc.record) : null], ["Found at", a.dmarc.found_at],
      ["SPF aligned", yes(a.dmarc.spf_aligned)], ["DKIM aligned", yes(a.dmarc.dkim_aligned)]])),
    authCard("MX", a.mx?.has_mx ? "pass" : "fail", a.mx?.mx?.length ? table(["Preference", "Host"], a.mx.mx.map((m) => [String(m.preference), m.host])) : el("p", { class: "muted" }, a.mx?.implicit_mx_via_address ? "No MX, but the domain has an address record (implicit MX)." : "No mail server found.")),
    authCard("Reverse DNS (PTR)", a.ptr?.forward_confirmed ? "pass" : "fail", kv([["IP", a.ptr?.ip], ["PTR names", (a.ptr?.ptr || []).join(", ") || "none"], ["Forward-confirmed", yes(a.ptr?.forward_confirmed)]])));
  panel.append(cards);
  if (a.comparison?.length) panel.append(el("h3", {}, "ScamShield vs. the receiving server's own verdict"), table(["Check", "ScamShield", "Server", ""], a.comparison.map((c) => [c.check.toUpperCase(), badge(c.ours), badge(c.server), c.agree ? "✓ agree" : "differs"])));
  panel.append(el("p", { class: "muted" }, "SPF/DKIM/DMARC are DNS look-ups (UDP port 53, TCP fallback) made with our own resolver: see the DNS Inspector page."));
}

function renderLinks(panel) {
  const links = report.checks.links || [];
  if (!links.length) return panel.append(note("No links were found in this message.", "ok"));
  panel.append(el("p", { class: "muted" }, "Links are fetched only by the server: GET only, no scripts, no forms, no downloads, ≤10 hops, ≤1 MB, private addresses blocked (SSRF guard). Shown defanged."));
  links.forEach((lk) => {
    const flags = [...(lk.flags || []), ...(lk.trace?.flags || []), ...(lk.feeds?.flags || [])];
    const chain = lk.trace?.hops;
    panel.append(el("details", {}, el("summary", {}, defang(lk.url), " ", flags.length ? badge(`${flags.length} flag${flags.length > 1 ? "s" : ""}`, flags.some((f) => f.severity === "high") ? "high" : "medium") : badge("clean", "safe")),
      el("div", { class: "stack", style: "margin-top:.6rem" },
        flagList(flags),
        chain?.length ? table(["#", "Status", "HTTP", "Server IP", "TLS", "URL / Location"], chain.map((h) => [String(h.n), h.status ?? (h.blocked ? "blocked" : "–"), h.http_version || "–", h.ip || "–", h.tls_verified == null ? "–" : (h.tls_verified ? "verified" : "NOT verified"), defang(h.location || h.url)])) : el("p", { class: "muted" }, "Not traced (offline scan, or an official site)."),
        lk.trace?.title ? kv([["Page title", lk.trace.title], ["Password field", yes(lk.trace.has_password_field)], ["Final URL", defang(lk.trace.final_url)]]) : null,
        lk.rdap?.available ? kv([["Domain age", lk.rdap.age_days != null ? `${lk.rdap.age_days} days` : null], ["Registrar", lk.rdap.registrar], ["Registered", lk.rdap.created ? fmtDate(lk.rdap.created) : null]]) : null,
        lk.ml?.available ? kv([["URL model", `${Math.round(lk.ml.phishing_probability * 100)}% phishing-like`]]) : null)));
  });
}

function renderCert(panel) {
  const withTls = (report.checks.links || []).filter((lk) => lk.tls && !lk.tls.error);
  if (!withTls.length) return panel.append(note("No TLS certificate was inspected (no HTTPS links traced).", "info"));
  withTls.forEach((lk) => {
    const c = lk.tls;
    panel.append(el("div", { class: "card" }, el("h3", {}, c.host, " ", badge(c.trusted ? "trusted" : "not trusted", c.trusted ? "pass" : "fail")),
      kv([["Subject", c.subject_cn], ["Issuer", c.issuer_cn || c.issuer], ["Valid for (SAN)", (c.san || []).join(", ")], ["Host matches", yes(c.hostname_match)], ["Self-signed", yes(c.self_signed)],
        ["Issued", c.not_before ? `${fmtDate(c.not_before)} (${c.age_days} days ago)` : null], ["Expires", c.not_after ? `${fmtDate(c.not_after)} (in ${c.days_left} days)` : null],
        ["TLS version", c.tls_version], ["Cipher", `${c.cipher} (${c.cipher_bits} bit)`], ["ALPN", c.alpn ? `${c.alpn} (${c.alpn === "h2" ? "HTTP/2" : "HTTP/1.1"})` : null], ["Verify error", c.verify_error]]), flagList(c.flags)));
  });
}

function mimeNode(n) {
  const label = [n.content_type, n.charset && `charset=${n.charset}`, n.encoding && `encoding=${n.encoding}`, n.disposition, n.filename && `“${n.filename}”`, n.size != null && `${n.size} B`].filter(Boolean).join(" · ");
  return el("li", {}, el("code", {}, label), n.children?.length ? el("ul", {}, n.children.map(mimeNode)) : null);
}

function renderMime(panel) {
  const m = report.checks.mime;
  if (!m) return panel.append(note("No MIME data.", "warn"));
  panel.append(el("h3", {}, "Structure"), el("ul", { class: "tree" }, mimeNode(m.tree)));
  panel.append(el("h3", {}, "Attachments (never opened or run; hashed only)"));
  if (!m.attachments.length) return panel.append(note("No attachments.", "ok"));
  panel.append(table(["File", "Declared", "Real (magic bytes)", "Size", "SHA-256", "Flags"], m.attachments.map((a) => [a.filename, a.declared_type, a.real_type || "unknown", `${a.size} B`, el("code", {}, a.sha256), a.flags.length ? a.flags.map((f) => badge(f.code, f.severity)) : "–"])));
}

function renderNetwork(panel) {
  const nets = (report.checks.links || []).filter((lk) => lk.network && !lk.network.error);
  nets.forEach((lk) => {
    const n = lk.network;
    panel.append(el("div", { class: "card" }, el("h3", {}, `${n.host} (${n.ip})`),
      kv([["Ping", n.ping?.is_alive != null ? `${n.ping.is_alive ? "alive" : "no reply"} · avg ${n.ping.rtt_avg} ms · loss ${n.ping.packet_loss_pct}%` : n.ping?.error], ["Ports", (n.ports || []).map((p) => `${p.port}: ${p.state}${p.connect_ms ? ` (${p.connect_ms} ms)` : ""}`).join(" · ")]]), flagList(n.flags)));
  });
  if (!nets.length) panel.append(note("No network measurements were taken (offline scan, or only official links).", "info"));
  const hosts = [...new Set((report.checks.links || []).map((lk) => lk.trace?.hops?.at(-1)?.host).filter(Boolean))];
  if (hosts.length) {
    const out = el("div", { class: "stack" }), status = el("div", { class: "alert", hidden: true, role: "status" });
    const button = el("button", { class: "btn", type: "button", onclick: async () => {
      button.disabled = true; setStatus(status, "Running ping and traceroute (up to ~25 s)…", "info");
      try {
        const r = await api("/api/network/trace", { method: "POST", body: { host: hosts[0] } });
        setStatus(status, "");
        clear(out).append(kv([["Host", `${r.host} (${r.ip})`], ["Ping", r.ping?.is_alive ? `alive, avg ${r.ping.rtt_avg} ms, loss ${r.ping.packet_loss_pct}%` : "no reply"]]),
          r.traceroute?.note ? note(r.traceroute.note, "warn") : null,
          r.traceroute?.hops?.length ? table(["Hop", "Address", "RTT"], r.traceroute.hops.map((h) => [String(h.distance), h.address || "*", h.avg_rtt ? `${h.avg_rtt} ms` : "–"])) : null);
      } catch (e) { setStatus(status, e.status === 401 ? t("login_needed") : e.message, "error"); }
      button.disabled = false;
    } }, `Run ping + traceroute to ${hosts[0]}`);
    panel.append(el("h3", {}, "On demand"), el("p", { class: "muted" }, "Traceroute sends packets with increasing TTL; each router answers ICMP “time exceeded”. Some networks filter those replies."), button, status, out);
  }
}

function renderMl(panel) {
  const text = report.checks.ml?.text, links = (report.checks.links || []).filter((l) => l.ml?.available);
  const meter = (p) => el("div", { class: "bar-meter", role: "meter", "aria-valuenow": Math.round(p * 100), "aria-valuemin": 0, "aria-valuemax": 100 }, el("span", { style: `width:${Math.round(p * 100)}%` }));
  panel.append(note("ML scores are one weak signal: the public training data has no Indian bank/OTP mail, so the text model over-flags it. The verdict is decided by authentication, domains, links and threat lists.", "warn"));
  panel.append(el("h3", {}, "E-mail text model (TF-IDF + linear SVM)"),
    text?.available ? el("div", {}, meter(text.phishing_probability), el("p", {}, `${Math.round(text.phishing_probability * 100)}% scam-like (model v${text.version})`)) : el("p", { class: "muted" }, "Model not available."));
  panel.append(el("h3", {}, "URL model (53 lexical features + Random Forest)"));
  panel.append(links.length ? table(["Link", "Phishing-like"], links.map((l) => [defang(l.url), el("div", {}, meter(l.ml.phishing_probability), `${Math.round(l.ml.phishing_probability * 100)}%`)])) : el("p", { class: "muted" }, "No links scored."));
}

const LAYERS = [
  ["Header trace (Received chain)", "Application", "Application", "SMTP (store-and-forward)", (c) => c.headers?.hops?.length > 0],
  ["IP classification, geolocation", "Network", "Internet", "IPv4 / IPv6, CIDR", (c) => c.headers?.hops?.some((h) => h.ip)],
  ["SPF / DKIM / DMARC / MX / PTR", "Application", "Application", "DNS over UDP/TCP port 53", (c) => !!c.auth?.spf],
  ["Redirect trace", "Application", "Application", "HTTP/1.1 and HTTP/2 (ALPN)", (c) => c.links?.some((l) => l.trace?.hops?.length)],
  ["Certificate inspection", "Presentation / Session", "Application", "TLS 1.2 / 1.3", (c) => c.links?.some((l) => l.tls && !l.tls.error)],
  ["TCP port checks", "Transport", "Transport", "TCP three-way handshake", (c) => c.links?.some((l) => l.network?.ports)],
  ["Ping", "Network", "Internet", "ICMP echo", (c) => c.links?.some((l) => l.network?.ping)],
  ["Traceroute (on demand)", "Network", "Internet", "ICMP time-exceeded / TTL", () => false],
  ["Domain age", "Application", "Application", "RDAP over HTTPS", (c) => !!c.sender_rdap?.available || c.links?.some((l) => l.rdap?.available)],
  ["Threat lists", "Application", "Application", "HTTPS (Safe Browsing), cached feeds", (c) => !!c.safe_browsing?.available || c.links?.some((l) => l.feeds)],
  ["MIME analysis", "Presentation", "Application", "MIME (RFC 2045)", (c) => !!c.mime],
  ["Forward-to-check mail loop", "Application", "Application", "POP3S :995 in, SMTP+STARTTLS :587 out", () => report.scan.source === "forward"],
];

function renderLayers(panel) {
  const c = report.checks;
  panel.append(el("p", { class: "muted" }, "Which part of the network stack each check exercised, and whether it ran for this message."),
    table(["Check", "OSI layer", "TCP/IP layer", "Protocol", "Ran"], LAYERS.map(([name, osi, tcp, proto, ran]) => [name, osi, tcp, proto, ran(c) ? badge("ran", "pass") : badge("not run", "none")])),
    el("h3", {}, "Switching, as seen in this report"),
    el("ul", {}, el("li", {}, "Message switching: the e-mail hopped from server to server (Headers tab), each storing and forwarding the whole message."),
      el("li", {}, "Packet switching: a traceroute or a link fetch is broken into packets that each find their own way."),
      el("li", {}, "Circuit switching (theory only): a dedicated end-to-end path, as in the old telephone network.")));
}

async function renderComplaint(panel) {
  const lang = L();
  panel.append(el("p", { class: "muted" }, t("complaint_note")));
  try {
    const c = await api(`/api/scans/${encodeURIComponent(scanId)}/complaint?lang=${lang}`);
    const area = el("textarea", { readonly: true, rows: 22, "aria-label": t("complaint_title") });
    area.value = c.text;
    const copy = el("button", { class: "btn btn-primary", type: "button", onclick: () => copyText(c.text, copy) }, t("copy"));
    panel.append(el("h3", {}, t("what_to_do")), el("ol", {}, c.steps.map((s) => el("li", {}, s))),
      el("div", { class: "row" }, el("a", { class: "btn", href: c.portal, target: "_blank", rel: "noopener noreferrer" }, t("open_portal")), el("a", { class: "btn", href: `tel:${c.helpline}` }, `${t("call_1930")}`), copy), area);
  } catch (e) { panel.append(note(e.message, "error")); }
}

const TABS = [["overview", "tab_overview", renderOverview], ["headers", "tab_headers", renderHeaders], ["auth", "tab_auth", renderAuth], ["links", "tab_links", renderLinks],
  ["cert", "tab_cert", renderCert], ["mime", "tab_mime", renderMime], ["network", "tab_network", renderNetwork], ["ml", "tab_ml", renderMl], ["layers", "tab_layers", renderLayers],
  ["complaint", "tab_complaint", renderComplaint]];
const LANG_TABS = new Set(["overview", "complaint"]);   // these re-render when the language changes

async function mountTab(id) {
  const spec = TABS.find(([key]) => key === id), panel = $(`#panel-${id}`);
  clear(panel);
  const after = await spec[2](panel);
  if (typeof after === "function") after();
  mounted.add(id);
}

function selectTab(index, focus = false) {
  const buttons = $$tabs();
  buttons.forEach((button, i) => {
    const on = i === index, id = TABS[i][0];
    button.setAttribute("aria-selected", String(on)); button.tabIndex = on ? 0 : -1;
    $(`#panel-${id}`).hidden = !on;
    if (on && !mounted.has(id)) mountTab(id);
    if (on && id === "headers" && mounted.has(id)) window.dispatchEvent(new Event("resize"));
    if (on && focus) button.focus();
  });
  history.replaceState(null, "", `#${TABS[index][0]}`);
}
const $$tabs = () => [...document.querySelectorAll("#report-tabs [role=tab]")];

function buildTabs() {
  const list = $("#report-tabs"), panels = $("#panels");
  TABS.forEach(([id, key], i) => {
    list.append(el("button", { role: "tab", id: `tab-${id}`, "aria-controls": `panel-${id}`, "aria-selected": "false", tabindex: "-1", type: "button",
      onclick: () => selectTab(i), onkeydown: (e) => { const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (step) { e.preventDefault(); selectTab((i + step + TABS.length) % TABS.length, true); } } }, t(key)));
    panels.append(el("div", { role: "tabpanel", id: `panel-${id}`, "aria-labelledby": `tab-${id}`, hidden: true, class: "card" }));
  });
  const start = Math.max(0, TABS.findIndex(([id]) => id === location.hash.slice(1)));
  selectTab(start);
}

function renderBanner() {
  const { risk, scan } = report, lang = L(), s = risk.summary[lang];
  const banner = $("#banner");
  banner.className = `banner ${risk.verdict.toLowerCase()}`;
  clear($("#gauge-slot")).append(gauge(risk.score, risk.verdict));
  $("#verdict-label").textContent = t("risk_score");
  $("#verdict-text").textContent = s.verdict;
  $("#headline").textContent = s.headline;
  $("#meta-line").textContent = [scan.subject && `“${scan.subject}”`, scan.sender, fmtDate(scan.created_at)].filter(Boolean).join(" · ");
  document.title = `${risk.verdict} ${risk.score}/100 · ScamShield`;
}

document.addEventListener("langchange", () => {
  if (!report) return;
  renderBanner();
  $$tabs().forEach((b, i) => { b.textContent = t(TABS[i][1]); });
  LANG_TABS.forEach((id) => { if (mounted.has(id)) mountTab(id); });
});

// ---------------------------------------------------------------- polling
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function load() {
  const progress = $("#progress-text");
  for (let attempt = 0; attempt < 150; attempt += 1) {
    let data;
    try { data = await api(`/api/scans/${encodeURIComponent(scanId)}`); } catch (e) {
      show($("#progress"), false);
      setStatus($("#error"), e.status === 404 ? "This report does not exist, or it belongs to another account. Log in to see your own scans." : e.message, "error");
      return;
    }
    if (data.status === "failed") { show($("#progress"), false); setStatus($("#error"), t("failed"), "error"); return; }
    if (data.status === "done") {
      report = { scan: data, risk: data.risk, checks: data.checks };
      show($("#progress"), false); show($("#result"), true);
      renderBanner(); buildTabs();
      return;
    }
    progress.textContent = t(data.status === "running" ? "running" : "queued");
    await sleep(attempt < 10 ? 1200 : 3000);
  }
  show($("#progress"), false);
  setStatus($("#error"), "This is taking longer than expected. Is the worker running? Reload the page to keep waiting.", "warn");
}
currentUser().then(load);

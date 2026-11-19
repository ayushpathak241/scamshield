import { $, ApiError, api, badge, clear, el, setStatus, show, t } from "./common.js";

const table = (heads, rows) => el("div", { class: "table-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col" }, h)))),
  el("tbody", {}, rows.map((r) => el("tr", {}, r.map((c) => el("td", {}, c)))))));
const rrRows = (list) => list.map((r) => [r.name, r.type, r.class, String(r.ttl), r.text]);
const RR_HEADS = ["Name", "Type", "Class", "TTL", "Data"];

// Wire format of the name in the question section: each label is length-prefixed, ends with a 0 byte.
const qnameLength = (name) => name.split(".").filter(Boolean).reduce((n, label) => n + label.length + 1, 0) + 1;

/** Colour every byte by the field it belongs to (header fields, question, resource records). */
function hexdump(hex, questionName) {
  const bytes = hex.match(/../g) || [];
  const qEnd = 12 + qnameLength(questionName) + 4;
  const region = (i) => (i < 2 ? ["b-id", "ID"] : i < 4 ? ["b-flags", "Flags"] : i < 12 ? ["b-counts", "Counts"] : i < qEnd ? ["b-question", "Question"] : ["b-rr", "Resource records"]);
  const box = el("div", { class: "hexdump", role: "group", "aria-label": "Packet bytes" });
  for (let off = 0; off < bytes.length; off += 16) {
    const line = el("div", {}, `${off.toString(16).padStart(4, "0")}  `);
    bytes.slice(off, off + 16).forEach((b, k) => { const [cls, title] = region(off + k); line.append(el("span", { class: cls, title }, b), " "); });
    const ascii = bytes.slice(off, off + 16).map((b) => { const c = parseInt(b, 16); return c >= 32 && c < 127 ? String.fromCharCode(c) : "."; }).join("");
    line.append("  ", ascii);
    box.append(line);
  }
  return box;
}

const legend = () => el("p", { class: "legend" }, el("span", { class: "b-id" }, "ID"), el("span", { class: "b-flags" }, "Flags"), el("span", { class: "b-counts" }, "Counts (QD AN NS AR)"),
  el("span", { class: "b-question" }, "Question"), el("span", { class: "b-rr" }, "Records"));

function packetCard(title, packet, hex, name) {
  const h = packet.header;
  return el("section", { class: "card stack" }, el("h2", {}, title, " ", el("span", { class: "muted", style: "font-weight:400" }, `${hex.length / 2} bytes`)),
    hexdump(hex, name),
    table(["Field", "Value", "Meaning"], [
      ["ID", `0x${h.id.toString(16).padStart(4, "0")}`, "Random number that pairs a reply with its query"],
      ["QR", String(h.qr), h.qr ? "Response" : "Query"], ["Opcode", String(h.opcode), h.opcode === 0 ? "Standard query" : "Other"],
      ["AA", String(h.aa), "Authoritative answer"], ["TC", String(h.tc), h.tc ? "TRUNCATED: answer did not fit in UDP, retry over TCP" : "Not truncated"],
      ["RD", String(h.rd), "Recursion desired"], ["RA", String(h.ra), "Recursion available"], ["RCODE", `${h.rcode} (${h.rcode_name})`, "Result code"],
      ["QD / AN / NS / AR", `${h.qdcount} / ${h.ancount} / ${h.nscount} / ${h.arcount}`, "Number of records in each section"]]));
}

/** The answer in the classic `dig` layout, which is what most textbooks show. */
function digStyle(r, name, qtype) {
  const h = r.response.header, flags = ["qr", h.aa && "aa", h.tc && "tc", h.rd && "rd", h.ra && "ra"].filter(Boolean).join(" ");
  const rr = (x) => `${x.name}.\t${x.ttl}\t${x.class}\t${x.type}\t${x.text}`;
  return [`;; ->>HEADER<<- opcode: QUERY, status: ${h.rcode_name}, id: ${h.id}`, `;; flags: ${flags}; QUERY: ${h.qdcount}, ANSWER: ${h.ancount}, AUTHORITY: ${h.nscount}, ADDITIONAL: ${h.arcount}`,
    "", ";; QUESTION SECTION:", `;${name}.\tIN\t${qtype}`, "", ";; ANSWER SECTION:", ...r.response.answers.map(rr),
    ...(r.response.authority.length ? ["", ";; AUTHORITY SECTION:", ...r.response.authority.map(rr)] : []), "", `;; SERVER: ${r.server}#53 (${r.transport.toUpperCase()}), query time: ${r.rtt_ms} msec`].join("\n");
}

const crosscheckNote = (c) => {
  if (!c) return null;
  if (!c.available) return el("div", { class: "alert warn" }, `Cross-check with dnspython unavailable (${c.reason}).`);
  return c.match ? el("div", { class: "alert ok" }, `✓ Cross-check: the well-known dnspython library returned exactly the same ${c.dnspython} record(s) from this server.`)
    : el("div", { class: "alert warn" }, `Cross-check differs. Only ours: ${c.only_ours.join(" | ") || "–"}. Only dnspython: ${c.only_dnspython.join(" | ") || "–"} (some servers rotate record sets between queries).`);
};

$("#dns-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const name = $("#qname").value.trim().replace(/\.$/, ""), nameErr = $("#qname-err"), status = $("#dns-status"), out = $("#dns-result");
  nameErr.textContent = "";
  if (!/^[A-Za-z0-9_.-]{1,253}$/.test(name)) { nameErr.textContent = "Enter a domain name such as example.com."; $("#qname").setAttribute("aria-invalid", "true"); return; }
  $("#qname").removeAttribute("aria-invalid");
  $("#send-btn").disabled = true; setStatus(status, "Sending the query…", "info");
  try {
    const r = await api("/api/dns/query", { method: "POST", body: { name, qtype: $("#qtype").value, server: $("#qserver").value, tcp: $("#qtcp").checked } });
    setStatus(status, "");
    const resp = r.response;
    clear(out).append(
      crosscheckNote(r.crosscheck),
      r.tc_retry ? el("div", { class: "alert warn" }, "The UDP reply had the TC (truncated) flag set, so the query was repeated over TCP: the answer below came from TCP port 53 (2-byte length prefix).") : null,
      el("div", { class: "card" }, el("dl", { class: "kv" }, el("dt", {}, "Server"), el("dd", {}, `${r.server}:53`), el("dt", {}, "Transport"), el("dd", {}, badge(r.transport.toUpperCase(), r.transport === "tcp" ? "medium" : "info")),
        el("dt", {}, "Round trip"), el("dd", {}, `${r.rtt_ms} ms`), el("dt", {}, "Result"), el("dd", {}, `${resp.header.rcode_name}, ${resp.header.ancount} answer(s)`))),
      legend(),
      packetCard("Query packet (what we sent)", r.query, r.query_hex, name),
      packetCard("Response packet (what came back)", resp, r.response_hex, name),
      el("section", { class: "card stack" }, el("h2", {}, "Answer section"), resp.answers.length ? table(RR_HEADS, rrRows(resp.answers)) : el("p", { class: "muted" }, "No answers (NXDOMAIN or no data of this type)."),
        resp.authority.length ? el("div", {}, el("h3", {}, "Authority section"), table(RR_HEADS, rrRows(resp.authority))) : null,
        resp.additional.length ? el("div", {}, el("h3", {}, "Additional section"), table(RR_HEADS, rrRows(resp.additional))) : null,
        el("h3", {}, "Same answer in dig layout"), el("pre", {}, digStyle(r, name, $("#qtype").value)),
        el("p", { class: "muted" }, "Names in the answer are often compressed: a 2-byte pointer (top bits 11) refers back to an earlier name in the packet.")));
    show(out, true);
  } catch (e) { show(out, false); setStatus(status, e instanceof ApiError ? e.message : "Unexpected error.", "error"); }
  $("#send-btn").disabled = false;
});
document.addEventListener("langchange", () => { $("#send-btn").textContent = t("dns_send"); });

// Shared helpers for every page: API calls, safe DOM building, language switch, navigation, small utilities.
// RULE: data from the server is only ever inserted with textContent / createTextNode (via el()), never innerHTML.
import { LANGS, applyI18n, getLang, setLang, t } from "./i18n.js";
export { getLang, t };

export class ApiError extends Error {
  constructor(status, message, retryAfter = null) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

const describe = (detail) => {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map((d) => `${(d.loc || []).slice(1).join(".")}: ${d.msg}`).join("; ");
  return "Something went wrong.";
};

export async function api(path, { method = "GET", body, form } = {}) {
  const options = { method, credentials: "same-origin", headers: { "X-Requested-With": "ScamShield" } };  // header = CSRF defence
  if (body !== undefined) { options.headers["Content-Type"] = "application/json"; options.body = JSON.stringify(body); }
  if (form) options.body = form;
  let response;
  try { response = await fetch(path, options); } catch { throw new ApiError(0, "Cannot reach the server. Check your connection."); }
  let data = null;
  try { data = await response.json(); } catch { /* empty or non-JSON body */ }
  if (!response.ok) {
    const wait = response.headers.get("Retry-After");
    const message = response.status === 429 ? `Too many requests. Please wait ${wait || "a few"} seconds.` : describe(data?.detail);
    throw new ApiError(response.status, message, wait);
  }
  return data;
}

export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

/** el("a", {href: "/x", class: "btn"}, "text", childNode) -> element. Strings become text nodes (XSS-safe). */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === false || value == null) continue;
    if (key === "class") node.className = value;
    else if (key === "dataset") Object.assign(node.dataset, value);
    else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

export const clear = (node) => { node.replaceChildren(); return node; };
export const badge = (label, kind = label) => el("span", { class: `badge ${String(kind).toLowerCase().replace(/\s+/g, "_")}` }, label);
export const fmtDate = (iso) => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? (iso || "") : d.toLocaleString(); };
export const show = (node, visible = true) => { node.hidden = !visible; return node; };

export function setStatus(node, message, kind = "info") {
  node.className = `alert ${kind}`;
  node.hidden = !message;
  node.textContent = message || "";
}

export async function copyText(text, button) {
  try { await navigator.clipboard.writeText(text); } catch {
    const area = el("textarea", { "aria-hidden": "true" }); area.value = text; document.body.append(area); area.select();
    document.execCommand("copy"); area.remove();
  }
  if (button) { const old = button.textContent; button.textContent = t("copied"); setTimeout(() => { button.textContent = old; }, 1500); }
}

// ---- current user + navigation ---------------------------------------------------------------------
let userPromise = null;
export const currentUser = () => (userPromise ??= api("/api/auth/session").then((r) => r.user).catch(() => null));

async function initChrome() {
  const select = $("#lang");
  if (select) {
    for (const [code, name] of Object.entries(LANGS)) select.append(el("option", { value: code }, name));
    select.value = getLang();
    select.addEventListener("change", () => setLang(select.value));
  }
  document.documentElement.lang = getLang();
  const active = document.body.dataset.page;
  $$("nav a[data-page]").forEach((a) => { if (a.dataset.page === active) a.setAttribute("aria-current", "page"); });
  const user = await currentUser();
  const slot = $("#user-slot");
  if (slot) {
    clear(slot);
    if (user) {
      slot.append(el("span", { class: "muted" }, user.email), " ",
        el("button", { class: "btn btn-small", type: "button", onclick: async () => { await api("/api/auth/logout", { method: "POST" }); location.href = "/"; } }, t("logout")));
    } else {
      slot.append(el("a", { class: "btn btn-small btn-primary", href: `/login?next=${encodeURIComponent(location.pathname)}` }, t("login")));
    }
    // re-translate the buttons we just built when the language changes
    document.addEventListener("langchange", () => { const b = slot.querySelector("button, a"); if (b) b.textContent = user ? t("logout") : t("login"); });
  }
  if (user?.role === "admin") $$("[data-admin-only]").forEach((n) => { n.hidden = false; });
  applyI18n();
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initChrome);
else initChrome();

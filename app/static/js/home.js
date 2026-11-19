import { $, ApiError, api, setStatus, t } from "./common.js";

const MAX_TEXT = 1_000_000, MAX_FILE = 10 * 1024 * 1024;
const SAMPLE = `From: "SBI Alerts" <alerts@sbi-kyc-update.example>
Reply-To: claims@gmail-helpdesk.example
Return-Path: <bounce@mailer-xyz.example>
Subject: URGENT: KYC expiring - verify within 24 hours
Date: Wed, 18 Nov 2026 09:59:50 +0530
Content-Type: text/plain; charset=utf-8

Dear customer, your KYC expires today. Your account will be blocked.
Verify now at http://sbi-kyc-update.example/login and enter your OTP.
`;

// ---- accessible tabs (arrow keys, aria-selected) ----------------------------------------------------
class Tabs {
  constructor(list) {
    this.tabs = [...list.querySelectorAll("[role=tab]")];
    this.tabs.forEach((tab, i) => {
      tab.addEventListener("click", () => this.select(i));
      tab.addEventListener("keydown", (e) => {
        const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
        if (step) { e.preventDefault(); this.select((i + step + this.tabs.length) % this.tabs.length, true); }
      });
    });
  }
  select(index, focus = false) {
    this.tabs.forEach((tab, i) => {
      const on = i === index;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      document.getElementById(tab.getAttribute("aria-controls")).hidden = !on;
      if (on && focus) tab.focus();
    });
  }
}
new Tabs($("#input-tabs"));

const status = $("#status");
const setBusy = (button, busy, idleKey = "check_btn") => { button.disabled = busy; button.textContent = t(busy ? "checking_btn" : idleKey); };

async function submit(request, button) {
  setStatus(status, "");
  setBusy(button, true);
  try {
    const result = await request();
    location.href = `/report/${encodeURIComponent(result.id)}`;
  } catch (error) {
    setBusy(button, false);
    setStatus(status, error instanceof ApiError ? error.message : "Unexpected error.", "error");
  }
}

// ---- paste form -----------------------------------------------------------------------------------------
const content = $("#content"), contentError = $("#content-error");
content.addEventListener("input", () => { content.removeAttribute("aria-invalid"); contentError.textContent = ""; });

$("#paste-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const value = content.value.trim(), type = $("#input-type").value;
  let problem = "";
  if (!value) problem = "Please paste something to check.";
  else if (value.length > MAX_TEXT) problem = "That is too long (limit: 1,000,000 characters).";
  else if (type === "link" && !/^(https?:\/\/|www\.)\S+$/i.test(value.split(/\s+/)[0])) problem = "That does not look like a web link (it should start with http:// or https://).";
  if (problem) { content.setAttribute("aria-invalid", "true"); contentError.textContent = problem; content.focus(); return; }
  submit(() => api("/api/scans", { method: "POST", body: { content: value, input_type: type } }), $("#check-btn"));
});
$("#example-btn").addEventListener("click", () => { content.value = SAMPLE; $("#input-type").value = "auto"; content.focus(); });

// ---- upload form (click or drag and drop) ----------------------------------------------------------------
const fileInput = $("#file"), fileError = $("#file-error"), dropzone = $("#dropzone");
const chosen = () => fileInput.files[0];
const checkFile = (file) => {
  if (!file) return "Choose an .eml file first.";
  if (!/\.(eml|txt)$/i.test(file.name)) return "Only .eml files can be uploaded.";
  if (file.size === 0) return "That file is empty.";
  if (file.size > MAX_FILE) return "That file is larger than 10 MB.";
  return "";
};
fileInput.addEventListener("change", () => { $("#file-name").textContent = chosen()?.name ?? ""; fileError.textContent = ""; });
["dragenter", "dragover"].forEach((name) => dropzone.addEventListener(name, (e) => { e.preventDefault(); dropzone.classList.add("over"); }));
["dragleave", "drop"].forEach((name) => dropzone.addEventListener(name, (e) => { e.preventDefault(); dropzone.classList.remove("over"); }));
dropzone.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) { fileInput.files = e.dataTransfer.files; fileInput.dispatchEvent(new Event("change")); } });

$("#upload-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const problem = checkFile(chosen());
  fileError.textContent = problem;
  if (problem) return;
  const form = new FormData();
  form.append("file", chosen());
  submit(() => api("/api/scans/upload", { method: "POST", form }), $("#upload-btn"));
});

// ---- the forward-to-check address -----------------------------------------------------------------------
api("/api/public-config").then((cfg) => { $("#forward-address").textContent = cfg.forward_address || "(not configured)"; })
  .catch(() => { $("#forward-address").textContent = "(unavailable)"; });
document.addEventListener("langchange", () => { $("#check-btn").textContent = t("check_btn"); $("#upload-btn").textContent = t("check_btn"); });

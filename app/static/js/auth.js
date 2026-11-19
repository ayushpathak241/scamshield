import { $, ApiError, api, setStatus } from "./common.js";

const EMAIL = /^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$/;

// only same-site paths: "/inbox" is fine, "https://evil.example" or "//evil.example" must never be followed
const safeNext = () => {
  const next = new URLSearchParams(location.search).get("next") || "/";
  return /^\/(?!\/)[\w\-./]*$/.test(next) ? next : "/";
};

function fieldError(inputId, message) {
  const input = $(`#${inputId}`);
  $(`#${inputId}-err`).textContent = message;
  if (message) input.setAttribute("aria-invalid", "true"); else input.removeAttribute("aria-invalid");
  return !message;
}

async function run(statusNode, work) {
  setStatus(statusNode, "");
  try { await work(); } catch (error) { setStatus(statusNode, error instanceof ApiError ? error.message : "Unexpected error.", "error"); }
}

$("#login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const email = $("#login-email").value.trim(), password = $("#login-password").value;
  const ok = [fieldError("login-email", EMAIL.test(email) ? "" : "Enter a valid e-mail address."),
              fieldError("login-password", password ? "" : "Enter your password.")].every(Boolean);
  if (!ok) return;
  run($("#login-status"), async () => { await api("/api/auth/login", { method: "POST", body: { email, password } }); location.href = safeNext(); });
});

$("#register-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const email = $("#reg-email").value.trim(), password = $("#reg-password").value, confirm = $("#reg-confirm").value;
  const ok = [fieldError("reg-email", EMAIL.test(email) ? "" : "Enter a valid e-mail address."),
              fieldError("reg-password", password.length >= 8 ? "" : "Use at least 8 characters."),
              fieldError("reg-confirm", confirm === password ? "" : "The passwords do not match.")].every(Boolean);
  if (!ok) return;
  run($("#reg-status"), async () => {
    await api("/api/auth/register", { method: "POST", body: { email, password } });
    await api("/api/auth/login", { method: "POST", body: { email, password } });
    location.href = safeNext();
  });
});

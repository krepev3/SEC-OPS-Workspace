"use strict";
(() => {
  const form = document.querySelector("[data-admin-login]"), input = document.querySelector("[data-admin-password]"), button = document.querySelector("[data-admin-login-submit]"), message = document.querySelector("[data-admin-login-message]");
  const status = async () => {
    try { const response = await fetch("/api/admin/session", { cache: "no-store", signal: AbortSignal.timeout(10000) }); if (!response.ok) throw new Error(); const data = await response.json(); if (data.authenticated) { location.replace("/maintenance.html"); return; } button.disabled = !data.configured; message.textContent = data.configured ? "Enter the administrator password to continue." : "Administrator access is not configured. Set the password locally on the portal host."; }
    catch { message.textContent = "Administrator status is unavailable. Reload to try again."; }
  };
  form.addEventListener("submit", async (event) => {
    event.preventDefault(); button.disabled = true; message.textContent = "Signing in…";
    try { const response = await fetch("/api/admin/login", { method: "POST", cache: "no-store", credentials: "same-origin", signal: AbortSignal.timeout(15000), headers: { "Content-Type": "application/json", "X-SECOPS-Action": "admin-login" }, body: JSON.stringify({ password: input.value }) }); const data = await response.json(); input.value = ""; if (!response.ok) throw new Error(data.message || "Sign-in failed."); location.replace("/maintenance.html"); }
    catch (error) { input.value = ""; message.textContent = error.message || "Sign-in failed. Try again."; message.dataset.state = "error"; button.disabled = false; input.focus(); }
  });
  window.addEventListener("pageshow", () => { input.value = ""; void status(); });
})();

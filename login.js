"use strict";
(() => {
  const form = document.querySelector('[data-login-form]'), input = document.querySelector('[data-login-password]');
  const submit = document.querySelector('[data-login-submit]'), status = document.querySelector('[data-login-status]');
  const retry = document.querySelector('[data-login-retry]'), reveal = document.querySelector('[data-login-reveal]');
  const pages = new Set(['/', '/index.html', '/tools.html', '/workspaces.html', '/vulnerability-intelligence.html', '/monthly-intelligence.html', '/threat-intelligence.html', '/osint.html', '/bec-analysis.html', '/honeypot.html', '/maintenance.html']);
  let destination = '/', checking = false;
  const values = new URLSearchParams(location.search).getAll('next');
  if (values.length === 1) {
    const value = values[0];
    try { const url = new URL(value, location.origin); if (value.length <= 2048 && value.startsWith('/') && !value.startsWith('//') && !/[\\\x00-\x1f\x7f]/.test(value) && url.origin === location.origin && pages.has(url.pathname)) destination = url.pathname+url.search+url.hash; } catch { /* Return to the overview. */ }
  }
  if (!destination.includes('#') && location.hash) destination += location.hash;
  const message = (text, error = false) => { status.textContent = text; status.dataset.state = error ? 'error' : 'ready'; };
  function hidePassword() { input.type = 'password'; reveal.textContent = 'Show'; reveal.setAttribute('aria-label','Show password'); reveal.setAttribute('aria-pressed','false'); }
  async function check() {
    if (checking) return; checking = true; submit.disabled = true; retry.hidden = true;
    try {
      const response = await fetch('/api/admin/session', {credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(10000)});
      if (!response.ok) throw new Error(); const data = await response.json();
      if (data.authenticated) { location.replace(destination); return; }
      submit.disabled = !data.configured;
      message(data.configured ? 'Enter your administrator password to continue.' : 'Sign-in is not configured. Ask the host administrator to set the SEC//OPS password.', !data.configured);
    } catch { message('Sign-in is unavailable. Check your connection and try again.',true); retry.hidden = false; }
    finally { checking = false; }
  }
  reveal.addEventListener('click', () => { const visible = input.type === 'password'; input.type = visible ? 'text' : 'password'; reveal.textContent = visible ? 'Hide' : 'Show'; reveal.setAttribute('aria-label',visible ? 'Hide password' : 'Show password'); reveal.setAttribute('aria-pressed',String(visible)); });
  retry.addEventListener('click',check);
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (submit.disabled) return; submit.disabled = true; message('Signing in…');
    try {
      const response = await fetch('/api/admin/login',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-SECOPS-Action':'admin-login'},body:JSON.stringify({password:input.value}),signal:AbortSignal.timeout(15000)});
      const data = await response.json(); input.value = ''; hidePassword();
      if (!response.ok) throw new Error(data.message || 'Sign-in failed. Try again.');
      location.replace(destination);
    } catch (error) { input.value = ''; hidePassword(); message(error.message || 'Sign-in failed. Try again.',true); submit.disabled = false; input.focus(); }
  });
  window.addEventListener('pagehide',()=>{input.value='';hidePassword();});
  window.addEventListener('pageshow',()=>{input.value='';hidePassword();void check();});
})();

'use strict';
// Settings > Model: signs the Codex CLI in with its device code (lib/codex-login.cjs). The page shows
// the server's allowlisted auth.openai.com address and the one-time code, and polls until it ends.
(async () => {
  const { checkedHttpsUrl } = window.ThreatlintKernel;
  const $ = id => document.getElementById(id);
  if (!$('codex-login')) return;
  try {
    await window.ThreatlintProfile?.ready;
  } catch {
    return;
  }
  const ACTIVE = ['starting', 'awaiting_sign_in', 'verifying'];
  let initialized = false,
    timer,
    requestBusy = false,
    shown = 'idle';
  async function api(url, method = 'GET', body) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    const data = await response.json();
    if (!response.ok)
      throw Object.assign(new Error(data.error || 'Codex sign-in failed.'), {
        status: response.status,
        code: data.code,
      });
    return data;
  }
  function render(view) {
    const active = ACTIVE.includes(view.state);
    $('codex-login-status').textContent = view.message || '';
    $('codex-sign-in').disabled = active || requestBusy;
    $('codex-sign-in-cancel').hidden = !['starting', 'awaiting_sign_in'].includes(view.state);
    // The server allows only the auth.openai.com device page; the page links only what the
    // kernel's check accepts too, and shows the code as text.
    const url = view.state === 'awaiting_sign_in' ? checkedHttpsUrl(view.verificationUrl) : '';
    $('codex-device').hidden = !(url && view.userCode);
    if (url) $('codex-verification-url').href = url;
    else $('codex-verification-url').removeAttribute('href');
    $('codex-user-code').textContent = url ? view.userCode || '' : '';
    $('codex-login-error').textContent = view.state === 'failed' ? view.message || '' : '';
    clearTimeout(timer);
    if (active) timer = setTimeout(poll, 1500);
    // The shell re-reads its config once when a sign-in ends, whichever way it ended.
    if (ACTIVE.includes(shown) && ['ready', 'failed', 'cancelled'].includes(view.state))
      document.dispatchEvent(
        new CustomEvent('threatlint:codex-login', { detail: { state: view.state } }),
      );
    shown = view.state;
  }
  // A request that fails while a sign-in runs (a gateway 502, a dropped fetch) keeps polling, so
  // the page still picks up how the sign-in ended.
  function failedRequest(error) {
    $('codex-login-error').textContent = error.message;
    clearTimeout(timer);
    if (ACTIVE.includes(shown)) timer = setTimeout(poll, 1500);
  }
  async function poll() {
    try {
      render(await api('/api/codex/login'));
    } catch (error) {
      failedRequest(error);
    }
  }
  async function initialize() {
    if (initialized) return;
    initialized = true;
    try {
      render(await api('/api/codex/login'));
    } catch (error) {
      initialized = false;
      $('codex-login-error').textContent = error.message;
    }
  }
  $('codex-sign-in').addEventListener('click', async () => {
    if (requestBusy) return;
    requestBusy = true;
    $('codex-sign-in').disabled = true;
    $('codex-login-error').textContent = '';
    try {
      let data;
      try {
        data = await api('/api/codex/login', 'POST', {});
      } catch (error) {
        if (error.status !== 409 || error.code !== 'codex_signed_in') throw error;
        // Signing in again signs out the current login first, so it is sent only once confirmed.
        data = window.confirm(error.message)
          ? await api('/api/codex/login', 'POST', { replace: true })
          : null;
      }
      requestBusy = false;
      if (data) render(data);
      else $('codex-sign-in').disabled = false;
    } catch (error) {
      requestBusy = false;
      $('codex-sign-in').disabled = false;
      $('codex-login-error').textContent = error.message;
    }
  });
  $('codex-sign-in-cancel').addEventListener('click', async () => {
    clearTimeout(timer);
    try {
      render(await api('/api/codex/login', 'DELETE'));
    } catch (error) {
      failedRequest(error);
    }
  });
  // A reload while a sign-in waits picks its state up again and resumes polling.
  void initialize();
  document.addEventListener('threatlint:view', event => {
    if (event.detail.view === 'settings') void initialize();
  });
  if (location.hash === '#settings') void initialize();
})();

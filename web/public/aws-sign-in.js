'use strict';

// The desktop's company AWS sign-in (the first-run banner and Settings › Integrations › Company AWS
// sign-in). A secret whose source is AWS Parameter Store is read by the local server when a connect
// form names it (secret-source.cjs). When an administrator's company setup names the sign-in portal,
// that read uses a company session held in the server's memory: the banner offers the sign-in, and
// the server opens the approval page in a private browser window (aws-login.cjs). Without a company
// setup, the section takes the administrator's setup code. The page never sees a token or a value.
(async () => {
  const $ = id => document.getElementById(id);
  const section = $('aws-company');
  if (!section) return;
  try {
    await window.ThreatlintProfile?.ready;
  } catch {
    return;
  }
  // The web portal has no AWS session: Parameter Store is a desktop source only.
  if (window.ThreatlintProfile?.web) return;
  // A viewer runs nothing that reads a key.
  if (window.ThreatlintProfile?.permissions?.review === false) return;
  const ACTIVE = new Set(['starting', 'awaiting_sign_in']);
  const POLL_MS = 1500;
  let view = null,
    busy = false,
    bannerClosed = false,
    timer;

  /** A GET, or a POST of `body`, to the local server. Rejects with the server's error text. */
  async function api(url, body) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(url, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || 'AWS sign-in failed.');
    return data;
  }

  /** Shows the section, the banner and the controls for `next`, the server's sign-in view. */
  function render(next) {
    view = next && typeof next === 'object' ? next : { available: false };
    const available = view.available === true,
      managed = available && view.managed === true,
      active = ACTIVE.has(view.state);
    section.hidden = !available;
    // Above it are the settings of the open organization: this sign-in is not one of them.
    $('aws-company-title').hidden = !available || !window.ThreatlintProfile?.organization;
    $('aws-easy').hidden = !managed;
    $('aws-setup').hidden = !available || managed;
    $('aws-status').textContent = typeof view.message === 'string' ? view.message : '';
    for (const id of ['aws-easy-sign-in', 'aws-banner-sign-in', 'aws-setup-save'])
      $(id).disabled = busy || active;
    $('aws-banner').hidden = bannerClosed || !managed || view.signedIn === true;
    $('aws-banner-text').textContent =
      (active || view.state === 'failed') && typeof view.message === 'string'
        ? view.message
        : 'Sign in with your company to read your keys from AWS Parameter Store.';
    clearTimeout(timer);
    if (active) timer = setTimeout(() => void refresh(), POLL_MS);
  }

  async function refresh() {
    try {
      render(await api('/api/aws/login'));
    } catch (error) {
      $('aws-error').textContent = error.message;
    }
  }

  async function signIn() {
    if (busy) return;
    $('aws-error').textContent = '';
    busy = true;
    render({ ...view, state: 'starting', message: 'Opening your company sign-in…' });
    try {
      const next = await api('/api/aws/login', {});
      busy = false;
      render(next);
    } catch (error) {
      busy = false;
      render({ ...view, state: 'failed', message: error.message });
      $('aws-error').textContent = error.message;
    }
  }

  $('aws-easy-sign-in').addEventListener('click', () => void signIn());
  $('aws-banner-sign-in').addEventListener('click', () => void signIn());
  $('aws-banner-dismiss').addEventListener('click', () => {
    bannerClosed = true;
    $('aws-banner').hidden = true;
  });
  $('aws-setup-save').addEventListener('click', async () => {
    if (busy) return;
    $('aws-error').textContent = '';
    busy = true;
    try {
      const next = await api('/api/aws/setup', { code: $('aws-setup-code').value.trim() });
      $('aws-setup-code').value = '';
      busy = false;
      render(next);
    } catch (error) {
      busy = false;
      render(view);
      $('aws-error').textContent = error.message;
    }
  });
  document.addEventListener('threatlint:view', event => {
    if (event.detail?.view === 'settings') void refresh();
  });
  // First run: when the company setup is present but nobody is signed in, the banner offers it.
  void refresh();
})();

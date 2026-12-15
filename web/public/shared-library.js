'use strict';

// The desktop's team library (Settings › Team library, the first-run banner and the header
// identity of a member). Signed in with a one-time code from email, this Workbench shares its
// findings and reports with every member of a team's library in Supabase; not signed in, it stays
// the local Workbench it always was. The local server holds the sign-in and talks to the library
// (/api/shared-library, answered from memory): the page sends only the email and the code and
// never sees a token. Signing in, signing out and answering the consent question reload the page,
// so every view starts again in the new mode, with no live mode switch.
(async () => {
  const $ = id => document.getElementById(id);
  const form = $('shared-library-form');
  if (!form) return;
  try {
    await window.ThreatlintProfile?.ready;
  } catch {
    return;
  }
  // The web portal signs in its own way and shares its library through the gateway: the section
  // leaves the General settings for good, so choosing that category never shows it.
  if (window.ThreatlintProfile?.web) {
    form.removeAttribute('data-settings-panel');
    form.hidden = true;
    return;
  }
  const STATES = new Set(['off', 'signed_out', 'code_sent', 'signed_in', 'not_member']);
  const CODE = /^\d{6,10}$/;
  const EMAIL = /^[^\s@]+@[^\s@]+$/;
  // The unpublished notice of GET /api/library/reports lists at most this many reports.
  const UNPUBLISHED_MAX = 20;
  const SYNC_RECHECK_MS = 5000;
  const text = value => (typeof value === 'string' ? value.trim() : '');
  const whole = value => (Number.isInteger(value) && value >= 0 ? value : 0);
  const count = (value, noun) => `${value} ${noun}${value === 1 ? '' : 's'}`;
  let status = null;
  let busy = false;
  let bannerClosed = false;
  let recheck;

  /** A GET, or a POST of `body`, to the local server; rejects with the server's error text. */
  async function api(url, body) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(
      url,
      body === undefined
        ? { cache: 'no-store' }
        : {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
          },
    );
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    if (!response.ok)
      throw new Error(text(data?.error) || 'The team library did not answer. Try again.');
    return data;
  }

  /** The status answer (it names its state, or whether a library is configured), or null. */
  const statusOf = data =>
    data &&
    typeof data === 'object' &&
    !Array.isArray(data) &&
    (typeof data.state === 'string' || typeof data.configured === 'boolean')
      ? data
      : null;

  /** The state the section shows: off unless configured, then the server's state. */
  function stateOf(value) {
    if (value?.configured !== true) return 'off';
    return STATES.has(value.state) && value.state !== 'off' ? value.state : 'signed_out';
  }
  const consentNeeded = value =>
    stateOf(value) === 'signed_in' && value.consent?.needed === true && value.active !== true;
  const member = value => {
    const user = value?.user;
    if (!user || typeof user !== 'object') return null;
    const email = text(user.email);
    const name = text(user.name) || email;
    return name ? { name, email } : null;
  };

  function say(message) {
    $('shared-library-status').textContent = message;
  }
  function fail(message) {
    $('shared-library-error').textContent = message;
  }

  /** "on 14 Dec 2026, 10:05": when a sync pass ended, in the reader's own format. */
  function when(at) {
    if (!Number.isFinite(at) || at <= 0) return '';
    return new Date(at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }
  function lastSyncLine(value) {
    const last = value?.lastSync;
    const at = when(last?.at);
    if (!last || typeof last !== 'object' || !at) return 'Not synced yet.';
    const parts = [
      `${whole(last.published)} published`,
      `${whole(last.unchanged)} unchanged`,
      `${whole(last.refused)} refused`,
      `${whole(last.failed)} failed`,
    ];
    return `Last synced ${at}: ${parts.join(', ')}.`;
  }

  /** Shows the section, the banner and the controls for `next`, the server's status answer. */
  function render(next) {
    status = next;
    const state = stateOf(status);
    const project = text(status?.project);
    const consent = consentNeeded(status);
    const user = member(status);
    const signIn = state === 'signed_out' || state === 'code_sent';
    const signedIn = state === 'signed_in' && !consent;
    $('shared-library-setup').hidden = state !== 'off';
    $('shared-library-config-error').textContent = text(status?.configError);
    $('shared-library-sign-in').hidden = !signIn;
    if (signIn && !$('shared-library-email').value && text(status.email))
      $('shared-library-email').value = text(status.email);
    $('shared-library-consent').hidden = !consent;
    if (consent) {
      const existing = whole(status.consent.existing);
      $('shared-library-consent-question').textContent =
        `Also share your ${count(existing, 'existing report')} with the team?`;
      $('shared-library-share-existing-label').textContent =
        existing === 1 ? 'Also share the existing report' : `Also share all ${existing}`;
    }
    $('shared-library-member').hidden = !signedIn;
    if (signedIn) {
      $('shared-library-identity').textContent = user
        ? `Signed in as ${user.name}${user.email && user.email !== user.name ? ` (${user.email})` : ''}`
        : 'Signed in';
      $('shared-library-last-sync').textContent = lastSyncLine(status);
    }
    const remedy = state === 'not_member';
    $('shared-library-remedy').hidden = !remedy;
    if (remedy)
      $('shared-library-remedy').textContent =
        `Signed in as ${text(status.email) || user?.email || 'this account'}, but you are not a member of this library yet. Ask the library owner to add you, then sign out and sign in again.`;
    $('shared-library-privacy').hidden = state === 'off' || !project;
    if (project)
      $('shared-library-privacy').textContent =
        `Shared reports are stored in the Supabase project ${project}. Deleting one removes it from the library for every member, but copies may remain in that project’s backups.`;
    $('shared-library-account').hidden = !(state === 'signed_in' || remedy);
    $('shared-library-sync').hidden = status?.active !== true;
    if (text(status?.notice)) say(text(status.notice));
    renderBanner();
    setBusy(busy);
  }

  function renderBanner() {
    const project = text(status?.project);
    $('shared-library-banner').hidden = !(
      stateOf(status) === 'signed_out' &&
      status.bannerDismissed !== true &&
      !bannerClosed
    );
    $('shared-library-banner-text').textContent = project
      ? `Sign in to share findings and reports with your team. Shared reports are stored in the Supabase project ${project}.`
      : 'Sign in to share findings and reports with your team.';
  }

  function setBusy(value) {
    busy = value;
    for (const id of [
      'shared-library-send-code',
      'shared-library-verify',
      'shared-library-skip',
      'shared-library-consent-save',
      'shared-library-sync',
      'shared-library-sign-out',
    ])
      $(id).disabled = busy;
  }

  /** Renders the status an action answered with, or reads it again when the answer is not one. */
  async function apply(data) {
    const next = statusOf(data) || statusOf(await api('/api/shared-library'));
    if (next) render(next);
    return next;
  }

  /** Reads the status again (and, for an active member, how many of their reports are left out). */
  async function refresh() {
    try {
      const next = statusOf(await api('/api/shared-library'));
      if (!next) throw new Error('The team library answered without a status.');
      render(next);
      await countUnpublished();
    } catch (error) {
      fail(error.message);
    }
  }

  /** How many of the member's own reports the team library has not taken, from the Report library. */
  async function countUnpublished() {
    const note = $('shared-library-unpublished');
    if (status?.active !== true) {
      note.hidden = true;
      return;
    }
    let page;
    try {
      page = await api('/api/library/reports?mine=1&limit=1');
    } catch {
      note.hidden = true;
      return;
    }
    const left = Array.isArray(page?.unpublished) ? page.unpublished.length : 0;
    note.hidden = !left;
    if (!left) return;
    const subject =
      left >= UNPUBLISHED_MAX
        ? `At least ${left} of your reports are`
        : left === 1
          ? '1 of your reports is'
          : `${left} of your reports are`;
    note.textContent = `${subject} not in the team library. Findings › Report library says why.`;
  }

  /** Runs one action: one at a time, its error shown (and its field focused) when it fails. */
  async function act(work, field) {
    if (busy) return;
    fail('');
    setBusy(true);
    try {
      await work();
    } catch (error) {
      fail(error.message);
      if (field) $(field).focus();
    } finally {
      setBusy(false);
    }
  }

  async function sendCode() {
    const email = $('shared-library-email').value.trim();
    if (!EMAIL.test(email)) {
      fail('Enter the work email address the library owner added.');
      $('shared-library-email').focus();
      return;
    }
    await act(async () => {
      say('Sending a sign-in code…');
      await apply(await api('/api/shared-library/code', { email }));
      say(`A sign-in code is on its way to ${email}. Enter it below.`);
      $('shared-library-code').focus();
    }, 'shared-library-email');
  }

  async function verify() {
    const email = $('shared-library-email').value.trim();
    const code = $('shared-library-code').value.replace(/\s+/g, '');
    if (!EMAIL.test(email)) {
      fail('Enter the work email address the code was sent to.');
      $('shared-library-email').focus();
      return;
    }
    if (!CODE.test(code)) {
      fail('Enter the 6 to 10 digit code from the email.');
      $('shared-library-code').focus();
      return;
    }
    await act(async () => {
      say('Signing in…');
      const next = await apply(await api('/api/shared-library/verify', { email, code }));
      $('shared-library-code').value = '';
      if (consentNeeded(next)) {
        say('Signed in. Choose which of your reports to share.');
        $('shared-library-share-new').focus();
        return;
      }
      if (stateOf(next) === 'not_member') {
        say('');
        $('shared-library-remedy').focus();
        return;
      }
      say('Signed in. Reloading…');
      location.reload();
    }, 'shared-library-code');
  }

  async function saveConsent() {
    const shareExisting = $('shared-library-share-existing').checked === true;
    await act(async () => {
      await api('/api/shared-library/consent', { shareExisting });
      say('Saved. Reloading…');
      location.reload();
    }, 'shared-library-share-new');
  }

  async function signOut() {
    await act(async () => {
      await api('/api/shared-library/sign-out', {});
      say('Signed out. Reloading…');
      location.reload();
    }, 'shared-library-sign-out');
  }

  async function syncNow() {
    await act(async () => {
      await apply(await api('/api/shared-library/sync', {}));
      say('Sync started. New and changed reports are shared in the background.');
      clearTimeout(recheck);
      recheck = setTimeout(() => void refresh(), SYNC_RECHECK_MS);
    });
  }

  /** Continue without signing in: the banner goes for good, and the Workbench stays local. */
  async function dismiss() {
    bannerClosed = true;
    $('shared-library-banner').hidden = true;
    try {
      await apply(await api('/api/shared-library/dismiss', {}));
    } catch {
      // The banner stays closed for this page; the next launch offers it again.
    }
  }

  /** Opens Settings at the team library, with the field to fill next focused. */
  function openSection() {
    document.dispatchEvent(
      new CustomEvent('threatlint:settings-open', { detail: { section: 'shared-library' } }),
    );
    $('settings-shared-library').scrollIntoView?.({ block: 'start' });
    $(
      stateOf(status) === 'code_sent' && $('shared-library-email').value
        ? 'shared-library-code'
        : 'shared-library-email',
    ).focus();
  }

  /**
   * The header of a signed-in member: their name and initials where the web portal shows its
   * profile, and Sign out, which signs out of the team library. The web portal's Workspaces link
   * and web-workbench styling stay off: this is still the desktop Workbench.
   */
  function showMember() {
    const user = member(status);
    if (stateOf(status) !== 'signed_in' || !user) return;
    const account = $('web-profile');
    const name = $('web-profile-name');
    const signout = $('web-signout');
    if (!account || !name || !signout) return;
    account.hidden = false;
    name.textContent = user.name;
    name.title = [user.email, text(status.project) && `team library at ${text(status.project)}`]
      .filter(Boolean)
      .join(' · ');
    const workspaces = $('web-workspaces');
    if (workspaces) workspaces.hidden = true;
    const avatar = $('profile-avatar');
    if (avatar) {
      avatar.textContent = user.name.slice(0, 2).toUpperCase();
      avatar.setAttribute('aria-label', user.email || user.name);
    }
    signout.addEventListener('click', async () => {
      signout.disabled = true;
      try {
        await api('/api/shared-library/sign-out', {});
        location.reload();
      } catch (error) {
        signout.disabled = false;
        const message = $('web-profile-error');
        if (message) message.textContent = error.message;
      }
    });
  }

  form.addEventListener('submit', event => {
    event.preventDefault();
    if (!$('shared-library-consent').hidden) void saveConsent();
    else if (!$('shared-library-sign-in').hidden) {
      if ($('shared-library-code').value.trim()) void verify();
      else void sendCode();
    }
  });
  $('shared-library-send-code').addEventListener('click', () => void sendCode());
  $('shared-library-verify').addEventListener('click', event => {
    event.preventDefault();
    void verify();
  });
  $('shared-library-skip').addEventListener('click', async () => {
    await dismiss();
    say('Threatlint keeps your reports on this computer. Sign in here whenever you want to share.');
  });
  $('shared-library-consent-save').addEventListener('click', () => void saveConsent());
  $('shared-library-sync').addEventListener('click', () => void syncNow());
  $('shared-library-sign-out').addEventListener('click', () => void signOut());
  $('shared-library-banner-sign-in').addEventListener('click', () => {
    bannerClosed = true;
    $('shared-library-banner').hidden = true;
    openSection();
  });
  $('shared-library-banner-dismiss').addEventListener('click', () => {
    $('main')?.focus();
    void dismiss();
  });
  document.addEventListener('threatlint:view', event => {
    if (event.detail?.view === 'settings') void refresh();
  });

  // What web-profile.js read at start, or a fresh read when it has nothing.
  const first = statusOf(window.ThreatlintProfile?.sharedLibrary);
  if (first) {
    render(first);
    void countUnpublished();
  } else await refresh();
  showMember();
})();

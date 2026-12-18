'use strict';

// The desktop's team library (Settings › Team library, the first-run banner and the header
// identity of a member). Signed in with a one-time code from email, this Workbench shares its
// findings and reports with every member of a team's library in Supabase; not signed in, it stays
// the local Workbench it always was. The local server holds the sign-in and talks to the library
// (/api/shared-library, answered from memory): the page sends only the email and the code and
// never sees a token. Signing in, signing out and answering the consent question reload the page,
// so every view starts again in the new mode, with no live mode switch. A sign-in the library has
// not confirmed the membership of yet is checked again for a minute before it goes on. Enter in the
// email field sends a code until one is typed, and Enter on a consent choice saves it.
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
  // A sign-in whose membership the library could not read yet: the status is read again this often,
  // this many times (a minute), until it asks the consent question, says not a member, or is active.
  const MEMBERSHIP_RECHECK_MS = 5000;
  const MEMBERSHIP_RECHECKS = 12;
  const CHECKING = 'Checking your membership of the library…';
  const NOT_CONFIRMED =
    'The library has not confirmed your membership yet. Threatlint keeps checking; open Settings again in a few minutes to finish signing in.';
  const FINISH = 'Finish signing in to the team library: choose which reports to share.';
  const SIGNED_OUT = 'Signed out of the team library: sign in again.';
  const text = value => (typeof value === 'string' ? value.trim() : '');
  const whole = value => (Number.isInteger(value) && value >= 0 ? value : 0);
  const count = (value, noun) => `${value} ${noun}${value === 1 ? '' : 's'}`;
  let status = null;
  let busy = false;
  let bannerClosed = false;
  let recheck;
  let membershipCheck;

  /**
   * A GET, or a POST of `body`, to the local server. Rejects with the server's error text, carrying
   * its code (not_member, otp_expired, …) and the HTTP status.
   */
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
      throw Object.assign(
        new Error(text(data?.error) || 'The team library did not answer. Try again.'),
        { code: text(data?.code), status: response.status },
      );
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
  /** Signed in, but the library could not confirm the membership yet (its read failed). */
  const unconfirmed = value => stateOf(value) === 'signed_in' && !member(value);
  /** The consent control to focus: a choice, or Continue when there is nothing to choose. */
  const consentField = (value = status) =>
    whole(value?.consent?.existing) ? 'shared-library-share-new' : 'shared-library-consent-save';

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
    const checking = unconfirmed(status);
    const signIn = state === 'signed_out' || state === 'code_sent';
    const signedIn = state === 'signed_in' && !consent;
    // Signing in is not possible here until a project is configured: only the setup help shows.
    $('shared-library-lead').hidden = state === 'off';
    $('shared-library-setup').hidden = state !== 'off';
    $('shared-library-config-error').textContent = text(status?.configError);
    $('shared-library-sign-in').hidden = !signIn;
    if (signIn && !$('shared-library-email').value && text(status.email))
      $('shared-library-email').value = text(status.email);
    $('shared-library-consent').hidden = !consent;
    if (consent) {
      // With no report on this computer there is nothing to choose: Continue starts sharing.
      const existing = whole(status.consent.existing);
      $('shared-library-consent-choices').hidden = !existing;
      $('shared-library-consent-question').textContent = existing
        ? `Also share your ${count(existing, 'existing report')} with the team?`
        : 'Every report you save from now on is shared with the team.';
      if (existing)
        $('shared-library-share-existing-label').textContent =
          existing === 1 ? 'Also share the existing report' : `Also share all ${existing}`;
    }
    $('shared-library-member').hidden = !signedIn;
    if (signedIn) {
      $('shared-library-identity').textContent = user
        ? `Signed in as ${user.name}${user.email && user.email !== user.name ? ` (${user.email})` : ''}`
        : `Signed in. ${CHECKING}`;
      // Nothing syncs before the membership is confirmed, so no sync line yet.
      $('shared-library-last-sync').textContent = checking ? '' : lastSyncLine(status);
    }
    // Reports saved before signing in with "Share only new reports": not shared, so not listed.
    const unshared = status?.active === true ? whole(status.unshared) : 0;
    $('shared-library-unshared').hidden = !unshared;
    if (unshared)
      $('shared-library-unshared-text').textContent =
        unshared === 1
          ? '1 report saved before you signed in is not shared.'
          : `${unshared} reports saved before you signed in are not shared.`;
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
    const notice = text(status?.notice);
    // The identity line already says the membership is being checked.
    if (notice && !(checking && notice === CHECKING)) say(notice);
    renderBanner();
    setBusy(busy);
  }

  /**
   * The banner: the sign-in offer to a configured, signed-out desktop that has not dismissed it
   * (naming the project and the backups caveat, and saying so when the library signed this computer
   * out), or, to a member who has not answered the consent question, the way to finish signing in.
   */
  function renderBanner() {
    const project = text(status?.project);
    const state = stateOf(status);
    const finish = consentNeeded(status);
    const offer = state === 'signed_out' && status.bannerDismissed !== true;
    $('shared-library-banner').hidden = bannerClosed || !(finish || offer);
    const lead = finish
      ? FINISH
      : state === 'signed_out' && text(status?.notice)
        ? SIGNED_OUT
        : 'Sign in to share findings and reports with your team.';
    $('shared-library-banner-text').textContent = project
      ? `${lead} Shared reports are stored in the Supabase project ${project}. Deleted reports may remain in that project’s backups.`
      : lead;
    $('shared-library-banner-sign-in').textContent = finish ? 'Choose reports' : 'Sign in';
    $('shared-library-banner-dismiss').textContent = finish
      ? 'Not now'
      : 'Continue without signing in';
  }

  function setBusy(value) {
    busy = value;
    for (const id of [
      'shared-library-send-code',
      'shared-library-verify',
      'shared-library-skip',
      'shared-library-consent-save',
      'shared-library-share-unshared',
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
    const entries = Array.isArray(page?.unpublished) ? page.unpublished : [];
    note.hidden = !entries.length;
    if (!entries.length) return;
    // "Not updated…": the library holds an earlier version, so the report is there, only not current.
    const stale = entries.filter(entry => /^Not updated\b/.test(text(entry?.reason))).length;
    const missing = entries.length - stale;
    const subject = n => (n === 1 ? '1 of your reports is' : `${n} of your reports are`);
    let line;
    if (entries.length >= UNPUBLISHED_MAX)
      line = `At least ${entries.length} of your reports are not in the team library or not up to date there.`;
    else if (missing && stale)
      line = `${subject(missing)} not in the team library and ${stale} ${stale === 1 ? 'is' : 'are'} not up to date there.`;
    else if (stale) line = `${subject(stale)} not up to date in the team library.`;
    else line = `${subject(missing)} not in the team library.`;
    note.textContent = `${line} Findings › Report library says why.`;
  }

  /**
   * Runs one action: one at a time, with every button disabled meanwhile. When it fails, its
   * progress line goes, its error shows and `field` (else `origin`, the button that started it) takes
   * the focus. When it works, the control whose id `work` answers takes the focus; with none, and
   * the focus lost (the pressed button lost it on being disabled), `origin` takes it back. The focus
   * moves only once the buttons work again: a disabled button takes no focus.
   */
  async function act(work, field, origin) {
    if (busy) return;
    fail('');
    setBusy(true);
    let failed = false;
    let next = null;
    try {
      next = await work();
    } catch (error) {
      failed = true;
      say('');
      fail(error.message);
    } finally {
      setBusy(false);
      const active = document.activeElement;
      const lost = !active || active === document.body;
      const target = failed
        ? field || origin
        : typeof next === 'string' && next
          ? next
          : lost
            ? origin
            : null;
      if (target && !$(target).hidden) $(target).focus();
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
      return 'shared-library-code';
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
      let next;
      try {
        next = await apply(await api('/api/shared-library/verify', { email, code }));
      } catch (error) {
        // Not a member: the server keeps the sign-in (Sign out ends it) and answers 403, so the
        // status is read again to show the remedy.
        if (error.code !== 'not_member') throw error;
        next = await apply(null).catch(() => {
          throw error;
        });
      }
      $('shared-library-code').value = '';
      return afterSignIn(next, email);
    }, 'shared-library-code');
  }

  /**
   * Where a sign-in goes from the status it ended in: the consent question, the remedy of an account
   * that is not a member, a minute of membership checks when the library could not confirm it yet,
   * or a reload into the new mode. Answers the id of the control to focus, if any.
   */
  function afterSignIn(next, email) {
    if (consentNeeded(next)) {
      // The question is right here: the banner's way to it is not needed on this page.
      bannerClosed = true;
      $('shared-library-banner').hidden = true;
      say(
        whole(next.consent.existing)
          ? 'Signed in. Choose which of your reports to share.'
          : 'Signed in. Choose Continue to share the reports you save from now on.',
      );
      return consentField(next);
    }
    if (stateOf(next) === 'not_member') {
      say('');
      fail('');
      return 'shared-library-remedy';
    }
    if (unconfirmed(next)) {
      say(`Signed in as ${email}. ${CHECKING}`);
      checkMembership(email, MEMBERSHIP_RECHECKS);
      return null;
    }
    say('Signed in. Reloading…');
    location.reload();
    return null;
  }

  /**
   * Reads the status again after `MEMBERSHIP_RECHECK_MS`, up to `left` times, while the library has
   * not confirmed the membership; then goes on as the sign-in would have. A status that moved on
   * otherwise (signed out elsewhere) is shown as it is.
   */
  function checkMembership(email, left) {
    clearTimeout(membershipCheck);
    membershipCheck = setTimeout(async () => {
      let next = null;
      try {
        next = statusOf(await api('/api/shared-library'));
      } catch {
        next = null;
      }
      if (next) render(next);
      if (!next || unconfirmed(next)) {
        if (left > 1) checkMembership(email, left - 1);
        else say(NOT_CONFIRMED);
        return;
      }
      if (consentNeeded(next) || stateOf(next) === 'not_member' || next.active === true) {
        const target = afterSignIn(next, email);
        if (target) $(target).focus();
        return;
      }
      // Signed out meanwhile (the library ended the sign-in): the check is over, and its line goes.
      say(text(next.notice));
    }, MEMBERSHIP_RECHECK_MS);
  }

  async function saveConsent() {
    // With no report on this computer there is nothing earlier to share.
    const shareExisting =
      whole(status?.consent?.existing) > 0 && $('shared-library-share-existing').checked === true;
    await act(async () => {
      await api('/api/shared-library/consent', { shareExisting });
      say('Saved. Reloading…');
      location.reload();
    }, consentField());
  }

  /** Shares the reports saved before signing in too (the consent widens), then reloads. */
  async function shareUnshared() {
    await act(
      async () => {
        await api('/api/shared-library/consent', { shareExisting: true });
        say('Saved. Your earlier reports are shared at the next sync. Reloading…');
        location.reload();
      },
      null,
      'shared-library-share-unshared',
    );
  }

  async function signOut() {
    clearTimeout(membershipCheck);
    await act(
      async () => {
        await api('/api/shared-library/sign-out', {});
        say('Signed out. Reloading…');
        location.reload();
      },
      null,
      'shared-library-sign-out',
    );
  }

  async function syncNow() {
    await act(
      async () => {
        await apply(await api('/api/shared-library/sync', {}));
        say('Sync started. New and changed reports are shared in the background.');
        clearTimeout(recheck);
        recheck = setTimeout(() => void refresh(), SYNC_RECHECK_MS);
      },
      null,
      'shared-library-sync',
    );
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
      consentNeeded(status)
        ? consentField()
        : stateOf(status) === 'code_sent' && $('shared-library-email').value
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
    // Only a member whose reports are shared: not one with the consent question still open. A
    // desktop signed in to an organization shows that account there instead (organization-sign-in.js).
    if (status?.active !== true || stateOf(status) !== 'signed_in' || !user) return;
    if (window.ThreatlintProfile?.organization === true) return;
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
        // Disabling it dropped the focus: Sign out takes it back once it works again.
        signout.disabled = false;
        signout.focus();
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
  // Enter submits the form through its default button, Sign in, whose click verifies. Before a code
  // is typed, Enter in the email field sends one instead; Enter on a consent choice saves it.
  $('shared-library-email').addEventListener('keydown', event => {
    if (event.key !== 'Enter' || event.isComposing || $('shared-library-code').value.trim()) return;
    event.preventDefault();
    void sendCode();
  });
  for (const id of ['shared-library-share-new', 'shared-library-share-existing'])
    $(id).addEventListener('keydown', event => {
      if (event.key !== 'Enter' || event.isComposing) return;
      event.preventDefault();
      void saveConsent();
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
  $('shared-library-share-unshared').addEventListener('click', () => void shareUnshared());
  $('shared-library-sync').addEventListener('click', () => void syncNow());
  $('shared-library-sign-out').addEventListener('click', () => void signOut());
  $('shared-library-banner-sign-in').addEventListener('click', () => {
    bannerClosed = true;
    $('shared-library-banner').hidden = true;
    openSection();
  });
  $('shared-library-banner-dismiss').addEventListener('click', () => {
    $('main')?.focus();
    // Not now, to finishing a sign-in: closed for this page only, and the sign-in stays.
    if (consentNeeded(status)) {
      bannerClosed = true;
      $('shared-library-banner').hidden = true;
      return;
    }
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

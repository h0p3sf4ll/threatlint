'use strict';

// The desktop's team library (Settings › Team library, the first-run banner and the header
// identity of a member). Signed in, this Workbench shares its findings and reports with every
// member of a team's library in Supabase; not signed in, npm start stays the local Workbench it
// always was. The local server holds the sign-in and talks to the library (/api/shared-library,
// answered from memory): the page never sees a token. Signing in, signing out (npm start) and
// answering the consent question reload the page, so every view starts again in the new mode, with
// no live mode switch. A
// sign-in the library has not confirmed the membership of yet is checked again for a minute before
// it goes on. Enter in the email field sends a code until one is typed, and Enter on a consent
// choice saves it.
//
// The project's sign-in method decides the rest. With an email code (the default, and every status
// without a method) the page is the same as before GitHub sign-in existed. With GitHub (status
// method 'github'): a welcome dialog once per project (npm start), Sign in in the header, a dialog that waits
// while the person signs in in their browser (with the one-time start link to open or copy where
// no browser was opened), and "Continue as @login?", which the person answers before anything is
// stored; its Continue takes no click or key for the first second. The page follows a sign-in in
// progress by reading the status every 1.5 seconds until it moves on or expires. On a store someone else has used (status.restricted) the consent question
// offers only new reports, in both methods.
//
// The desktop requires a sign-in. Its login page (#desktop-login, over the whole window) shows while
// nobody is signed in here, and there is no way past it; the local server starts no work meanwhile
// either (lib/desktop-access.cjs). It holds the whole sign-in: Continue with GitHub, or the fields of
// an email code, moved there from Settings. It also says why an account that is not a member cannot
// go on, and what to do when this copy has no project to sign in to. When a sign-in ends while the
// app is open, by Sign out or by the library (looked for every minute and when the window takes the
// focus), the login page comes back over the page as it is: running work and typed text stay, and the
// same person goes on where they were. For anybody else the page loads again. Until its first status
// the page is covered (desktop-start.js). The welcome dialog, and every offer to go on without
// signing in, is npm start's only.
//
// On a project with organizations (schema '0004') the section says what status.organization means for
// this computer's reports; choosing, creating, joining and leaving them is shared-organizations.js,
// which works through window.ThreatlintSharedLibrary (publish below), there only with GitHub.
(async () => {
  const $ = id => document.getElementById(id);
  const form = $('shared-library-form');
  if (!form) return;
  /** What desktop-start.js covered shows from here on. */
  const uncover = () => document.documentElement?.removeAttribute('data-starting');
  // The desktop app (Electron), not npm start in a browser.
  const desktop = Boolean(window.threatlintDesktop);
  // Why the desktop cannot tell whether anybody is signed in, for its login page.
  let unready = '';
  try {
    await window.ThreatlintProfile?.ready;
  } catch (error) {
    if (!desktop) return;
    unready = error?.message || 'The local server did not answer.';
  }
  // The web portal signs in its own way and shares its library through the gateway: the section
  // leaves the General settings for good, so choosing that category never shows it.
  if (window.ThreatlintProfile?.web) {
    form.removeAttribute('data-settings-panel');
    form.hidden = true;
    return;
  }
  const STATES = new Set([
    'off',
    'signed_out',
    'code_sent',
    'signing_in',
    'confirming',
    'signed_in',
    'not_member',
  ]);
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
  // GitHub mode (lib/shared-library/session.cjs and github-sign-in.cjs say the rest).
  const GITHUB_LEAD = `Sign in with GitHub to work with your team: everyone in it sees the same findings and reports.${desktop ? '' : ' Without signing in, everything stays on this computer.'}`;
  const RESTRICTED =
    'Reports already on this computer were saved before you signed in here and stay on this computer.';
  const CHECKING_ACCOUNT = 'Checking your account…';
  const GITHUB_UNASKED =
    'GitHub could not be asked just now whether you are in an organization. To try again, choose Check for invitations in the menu at the top right.';
  /** Why GitHub's confirmation let the person in nowhere new (the status's githubRefused). */
  const GITHUB_REFUSED = Object.freeze({
    invited:
      'Someone invited your GitHub username to an organization that is also open to you through GitHub. Sign in with GitHub again to answer the invitation.',
    full: 'An organization is open to you through GitHub, but it has no free place. Ask one of its administrators.',
    limit:
      'An organization is open to you through GitHub, but the team library takes in no more new people today. Try again tomorrow.',
  });
  const WAITING = 'Finish signing in with GitHub in your browser…';
  const FINISHING = 'Finishing your sign-in…';
  const COPIED = 'Sign-in link copied.';
  const NOT_OPENED = 'Your browser has not opened the sign-in yet.';
  const REOPENED = 'Sent to your browser again.';
  // Said when the page stops following a sign-in the local server has not ended (it says its own).
  const EXPIRED = 'The sign-in expired. Try again.';
  const NOT_CONFIRMED_IN_TIME = 'The sign-in was not confirmed in time. Try again.';
  const NOT_ME = 'Sign-in cancelled. Nothing was saved.';
  // While a GitHub sign-in is in progress the status is read this often, until it moves on or
  // expires (its expiresAt, plus a little for the local server's own timer to end it first).
  const FOLLOW_MS = 1500;
  const FOLLOW_GRACE_MS = 5000;
  const ATTEMPT_MS = 5 * 60 * 1000;
  // The desktop offers to open the start link again once the browser has left it unused this long
  // (a browser launched by the link can come up without it). A browser that takes the link uses it
  // within a few seconds, so Open it again never shows then: the waiting dialog keeps its size, and
  // the click aimed at Cancel as "Continue as @login?" replaces it lands on Not me.
  const REOPEN_AFTER_MS = 10_000;
  // A sign-in the local server says it is finishing keeps no deadline here: each read that says so
  // lets the page follow it this much longer, so only reads that keep failing (the local server
  // gone) end it, never a project that is slow to answer.
  const FINISHING_MS = 30 * 1000;
  // "Continue as @login?" replaces the waiting dialog on a read of the status, at a moment the
  // person does not choose, and the desktop brings the window forward when the browser part ends.
  // For this long after it opens, Continue takes no click and no key, so a click or a key meant for
  // something else (Cancel, the page, the browser) never stores a sign-in the person did not check.
  const CONTINUE_HOLD_MS = 1000;
  // The one-time start link the local server hands out (lib/shared-library/github-sign-in.cjs).
  const START_LINK = /^http:\/\/127\.0\.0\.1:\d{1,5}\/auth\/github\/start\/[A-Za-z0-9_-]{22}$/;
  const GITHUB_ID = /^[1-9][0-9]{0,18}$/;
  // As LOGIN of lib/shared-library/github-sign-in.cjs.
  const LOGIN = /^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$/;
  // The desktop's login page.
  const LOGIN_LEAD = 'Sign in to work with your team.';
  const LOGIN_OFF =
    'This copy of Threatlint cannot sign in, because it has no team library project.';
  const LOGIN_WRONG =
    'This copy of Threatlint cannot sign in, because its team library settings are not valid.';
  const LOGIN_UNKNOWN = 'Threatlint could not check whether you are signed in.';
  const RELOADING = 'Signed in. Reloading…';
  // How often the desktop looks whether the sign-in has ended, or a membership has begun.
  const SIGN_IN_CHECK_MS = 60 * 1000;
  const text = value => (typeof value === 'string' ? value.trim() : '');
  const whole = value => (Number.isInteger(value) && value >= 0 ? value : 0);
  const count = (value, noun) => `${value} ${noun}${value === 1 ? '' : 's'}`;
  let status = null;
  let busy = false;
  let bannerClosed = false;
  let recheck;
  let membershipCheck;
  // GitHub mode: the welcome dialog was answered or closed on this page; the page follows a
  // sign-in in progress (its dialogs show); a dialog step is being sent; the sign-in dialog's panel.
  let welcomeClosed = false;
  // Whether the desktop's login page is due: null before the first status of this page. loginWhy is
  // the reason it shows for that status. loaded is the sign-in this page goes on with: the account,
  // and what the library was to it when the page loaded.
  let loginDue = null;
  let loginWhy = '';
  const loaded = { account: '', mode: '' };
  let reloading = false;
  let following = false;
  let followTurn = 0;
  let followUntil = 0;
  let answering = false;
  let panel = '';
  // The start link this page last saw unused, and since when (by this page's clock).
  let linkSeen = { link: '', at: 0 };
  // Whether Open it again shows, and whether its request is on its way. It is no dialog step: Cancel
  // and Escape stay theirs meanwhile, and its answer never overrides a step the person took since
  // (flowTurn counts them: a start, a cancel, an answer, Continue without signing in).
  let againShown = false;
  let reopening = false;
  let flowTurn = 0;
  let focusAfter = null;
  let signoutBound = false;
  // Continue is held for CONTINUE_HOLD_MS after the confirmation opens; holdTurn ends an older hold.
  let continueHeld = false;
  let holdTurn = 0;
  // Who is told each status that is shown (the seam's onStatus), and whether the seam is there.
  const listeners = new Set();
  let published = false;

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
  /** A GitHub-mode status (a status without a method is the email code's). */
  const viaGitHub = value => value?.configured === true && value?.method === 'github';
  /** The GitHub person of a status (its stored sign-in), or of its confirmation: or null. */
  function personOf(value) {
    if (!value || typeof value !== 'object') return null;
    const githubId =
      typeof value.githubId === 'number' ? String(value.githubId) : text(value.githubId);
    if (!GITHUB_ID.test(githubId)) return null;
    const login = LOGIN.test(text(value.login)) ? text(value.login) : '';
    return { githubId, login, name: text(value.name) };
  }
  /** "@octocat", else "GitHub account 583231". */
  const handleOf = person =>
    person.login ? `@${person.login}` : `GitHub account ${person.githubId}`;
  /** "@octocat (GitHub account 583231)", else "GitHub account 583231". */
  const handleWithId = person =>
    person.login ? `@${person.login} (GitHub account ${person.githubId})` : handleOf(person);
  /**
   * Signed in, but the library could not confirm the membership yet (its read failed), or, for a
   * GitHub sign-in, which library the project runs is not known yet. A GitHub sign-in on a 0004
   * project has organizations instead of a library membership, which shared-organizations.js checks.
   */
  const unconfirmed = value =>
    stateOf(value) === 'signed_in' &&
    !member(value) &&
    !(viaGitHub(value) && value.schema === '0004');
  /** Only the library of 0001 is shared into; before a GitHub sign-in the project may not have said which it is. */
  const storedReports = value =>
    !viaGitHub(value) || value.schema === '0001' ? 'Shared reports are' : 'Your team’s reports are';
  /** The line said while a sign-in is checked again: the account, or the membership. */
  const checkingLine = value =>
    viaGitHub(value) && value.schema !== '0001' ? CHECKING_ACCOUNT : CHECKING;
  /** The consent control to focus: a choice, or Continue when there is nothing to choose. */
  const consentField = (value = status) =>
    whole(value?.consent?.existing) ? 'shared-library-share-new' : 'shared-library-consent-save';

  /** The desktop's sign-in is on its login page, so what is said about it is said there too. */
  function say(message) {
    $('shared-library-status').textContent = message;
    if (desktop) $('desktop-login-status').textContent = message;
  }
  function fail(message) {
    $('shared-library-error').textContent = message;
    if (desktop) $('desktop-login-error').textContent = message;
  }
  /** Loads the page again, once, after saying so. */
  function reloadPage(message) {
    if (reloading) return;
    reloading = true;
    say(message);
    location.reload();
  }

  /** Why the account of a not_member status cannot go on, and what ends that. */
  function remedyLine(value) {
    const person = viaGitHub(value) ? personOf(value.person) : null;
    const who = viaGitHub(value)
      ? person
        ? handleOf(person)
        : 'this GitHub account'
      : text(value.email) || member(value)?.email || 'this account';
    const line = `Signed in as ${who}, but you are not a member of this ${viaGitHub(value) ? 'team ' : ''}library yet. Ask the library owner to add you`;
    if (desktop) return `${line}: Threatlint goes on by itself once they have.`;
    return viaGitHub(value) ? `${line}.` : `${line}, then sign out and sign in again.`;
  }

  /** "on 14 Dec 2026, 10:05": when a sync pass ended, in the reader's own format. */
  function when(at) {
    if (!Number.isFinite(at) || at <= 0) return '';
    return new Date(at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }
  function lastSyncLine(value) {
    const open = value?.schema === '0004' ? value.organization?.active : null;
    if (open) {
      // What waits, and why, is a line of its own (shared-organizations.js).
      const waiting = (value.organization.waiting || []).some(entry => entry?.id === open.id);
      return waiting ? '' : `Everything made here for ${text(open.name)} is delivered.`;
    }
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
    const github = viaGitHub(status);
    const person = github ? personOf(status.person) : null;
    const signIn = !github && (state === 'signed_out' || state === 'code_sent');
    const signedIn = state === 'signed_in' && !consent;
    // Signing in is not possible here until a project is configured: only the setup help shows.
    // Signed in on a project with organizations, the identity line says what is shared.
    $('shared-library-lead').hidden =
      state === 'off' || (github && signedIn && status.schema === '0004');
    if (github) $('shared-library-lead').textContent = GITHUB_LEAD;
    $('shared-library-setup').hidden = state !== 'off';
    $('shared-library-config-error').textContent = text(status?.configError);
    $('shared-library-sign-in').hidden = !signIn;
    // GitHub: Sign in with GitHub while nobody is signed in here (it also starts again an attempt).
    $('shared-library-github').hidden = !(github && !person);
    if (signIn && !$('shared-library-email').value && text(status.email))
      $('shared-library-email').value = text(status.email);
    $('shared-library-consent').hidden = !consent;
    if (consent) {
      // With no report on this computer there is nothing to choose: Continue starts sharing. On a
      // store someone else has used, the reports already here are never offered (the server
      // refuses them too): only new reports can be shared.
      const restricted = status.restricted === true;
      const existing = restricted ? 0 : whole(status.consent.existing);
      $('shared-library-consent-choices').hidden = !existing && !restricted;
      $('shared-library-share-existing-choice').hidden = restricted;
      if (restricted) $('shared-library-share-new').checked = true;
      const question = restricted
        ? RESTRICTED
        : existing
          ? `Also share your ${count(existing, 'existing report')} with the team?`
          : 'Every report you save from now on is shared with the team.';
      // GitHub: the account the reports will be shared as, said before anything is shared.
      $('shared-library-consent-question').textContent = person
        ? `Signed in as ${handleOf(person)}. ${question}`
        : question;
      if (existing)
        $('shared-library-share-existing-label').textContent =
          existing === 1 ? 'Also share the existing report' : `Also share all ${existing}`;
    }
    $('shared-library-member').hidden = !signedIn;
    if (signedIn) {
      if (github) $('shared-library-identity').textContent = githubIdentity(person, user);
      else
        $('shared-library-identity').textContent = user
          ? `Signed in as ${user.name}${user.email && user.email !== user.name ? ` (${user.email})` : ''}`
          : `Signed in. ${CHECKING}`;
      // Nothing syncs before the membership is confirmed, nor to an organization that takes nothing.
      $('shared-library-last-sync').textContent =
        checking || (github && !user) || !publishing(status) ? '' : lastSyncLine(status);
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
    if (remedy) $('shared-library-remedy').textContent = remedyLine(status);
    $('shared-library-privacy').hidden = state === 'off' || !project;
    if (project)
      $('shared-library-privacy').textContent =
        `${storedReports(status)} stored in the Supabase project ${project}. Deleting one removes it from the library for every member, but copies may remain in that project’s backups.`;
    // A GitHub sign-in stored here can be ended even while another one is in progress.
    $('shared-library-account').hidden = !(state === 'signed_in' || remedy || person);
    $('shared-library-sync').hidden = !publishing(status);
    const notice = text(status?.notice);
    // The identity line already says the membership (or the GitHub account) is being checked.
    if (notice && !(checking && notice === CHECKING) && !(signedIn && saidAbove(notice, person)))
      say(notice);
    renderBanner();
    setBusy(busy);
    renderLogin();
    if (github) {
      // A sign-in in progress is followed wherever it started: this page, or before a reload.
      if (state === 'signing_in' || state === 'confirming') {
        following = true;
        // The welcome never shows over a sign-in, nor again on this page once one has started.
        welcomeClosed = true;
      }
      renderFlow();
      renderWelcome();
      showPerson();
      publish();
      for (const listener of [...listeners]) listener(status);
    }
  }

  /** The identity line of a GitHub sign-in: the account, and what the library makes of it. */
  function githubIdentity(person, user) {
    const line = person ? `Signed in as ${handleWithId(person)}` : 'Signed in';
    if (status.schema === '0004')
      return `Signed in as ${person ? handleOf(person) : 'this GitHub account'}. ${organizationLine(status.organization)}`;
    if (status.schema !== '0001') return `${line}. ${CHECKING_ACCOUNT}`;
    return user ? line : `${line}. ${CHECKING}`;
  }

  /**
   * What the open organization, or none, means for the reports of this computer (0004, the status's
   * organization: lib/shared-library/organizations.cjs block()).
   */
  function organizationLine(organization) {
    const active = organization?.active;
    const name = text(active?.name);
    if (!name) {
      if (organization?.state === 'checking') return 'Checking your organizations…';
      const list = Array.isArray(organization?.list) ? organization.list : [];
      const none = organization?.state === 'ready' && !list.length;
      const isUnasked = none && organization.githubAccess === 'unavailable';
      // The reasons of an earlier look stay while GitHub cannot be asked.
      const github = [isUnasked ? GITHUB_UNASKED : '', none ? githubRefusals(organization) : '']
        .filter(Boolean)
        .join(' ');
      if (github) return `${github} Your reports stay on this computer.`;
      return none && organization.canCreate !== true && !organization.paused?.length
        ? 'You are not in an organization yet. Ask an administrator to add you. Your reports stay on this computer.'
        : 'You are not using an organization, so your reports stay on this computer.';
    }
    // The line at the top of the page says it already for who starts nothing (role-controls.js).
    const line = window.ThreatlintProfile?.explanation
      ? `${name} is open.`
      : resultsLine(organization);
    return organization.state === 'offline' ? `${line} ${name} cannot be reached right now.` : line;
  }

  /**
   * Why the person got into no new organization although GitHub confirmed them, a sentence for each
   * reason, or ''. None names the organization: they are not in it.
   */
  function githubRefusals(organization) {
    const reasons = Array.isArray(organization?.githubRefused) ? organization.githubRefused : [];
    return reasons
      .filter(reason => Object.hasOwn(GITHUB_REFUSED, reason))
      .map(reason => GITHUB_REFUSED[reason])
      .join(' ');
  }

  /** Where the results of work started now go, or '' with no organization open: it decides that at the start. */
  function resultsLine(organization) {
    const active = organization?.active;
    const name = text(active?.name) || 'this organization';
    if (!text(active?.id)) return '';
    return (
      text(organization.startRefused) || `Results go to ${name}. Everyone in ${name} sees them.`
    );
  }

  const isSuspended = ({ active, list }) =>
    Array.isArray(list) &&
    list.some(entry => entry?.id === active?.id && entry?.suspended === true);

  /** Whether this computer publishes to the library shown: a member's, or the open organization's. */
  const publishing = value =>
    value?.active === true &&
    (value.schema !== '0004' ||
      (Boolean(value.organization?.active) &&
        value.organization.active.role !== 'viewer' &&
        value.organization.active.paused !== true &&
        !isSuspended(value.organization)));

  /** Whether a GitHub status notice only repeats what the identity line says. */
  const saidAbove = (notice, person) =>
    Boolean(person) && (notice === CHECKING || notice === CHECKING_ACCOUNT);

  /**
   * The seam for shared-organizations.js, only in the GitHub method: api(url, body) as here, but an
   * answer that is a status is shown first (and told to onStatus's listeners); status() is the one
   * shown now, resultsLine() what it says about the results of work, githubRefusals() why GitHub's
   * confirmation let the person in nowhere new, signIn starts a GitHub
   * sign-in, and signOut signs out as the header does. A script that loads later finds the object; one
   * that is already there hears the event.
   */
  function publish() {
    if (published) return;
    published = true;
    window.ThreatlintSharedLibrary = Object.freeze({
      api: async (url, body) => {
        const data = await api(url, body);
        const next = statusOf(data);
        if (next) render(next);
        return data;
      },
      status: () => status,
      resultsLine: () => resultsLine(status?.organization),
      githubRefusals: () => githubRefusals(status?.organization),
      onStatus: listener => {
        listeners.add(listener);
        return () => listeners.delete(listener);
      },
      openDialog,
      closeDialog,
      reload: () => location.reload(),
      signIn: startSignIn,
      signOut: async () => {
        await afterSignOut(await api('/api/shared-library/sign-out', {}));
      },
    });
    document.dispatchEvent(new CustomEvent('threatlint:shared-library-ready'));
  }

  /**
   * The banner: with npm start, the sign-in offer to a configured, signed-out Workbench that has not
   * dismissed it (naming the project and the backups caveat, and saying so when the library signed
   * this computer out), or, to a member who has not answered the consent question, the way to finish
   * signing in.
   */
  function renderBanner() {
    const project = text(status?.project);
    const state = stateOf(status);
    const finish = consentNeeded(status);
    const offer =
      !desktop && !viaGitHub(status) && state === 'signed_out' && status.bannerDismissed !== true;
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
    if (!publishing(status)) {
      note.hidden = true;
      return;
    }
    const organization = status.schema === '0004' ? text(status.organization?.active?.name) : '';
    const place = organization ? `${organization}’s library` : 'the team library';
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
      line = `At least ${entries.length} of your reports are not in ${place} or not up to date there.`;
    else if (missing && stale)
      line = `${subject(missing)} not in ${place} and ${stale} ${stale === 1 ? 'is' : 'are'} not up to date there.`;
    else if (stale) line = `${subject(stale)} not up to date in ${place}.`;
    else line = `${subject(missing)} not in ${place}.`;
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
      const target = afterSignIn(next, email);
      // The desktop signs in on its login page; the question and the progress line are in Settings.
      if (desktop && !loginDue && (target || unconfirmed(next))) openSettings();
      return target;
    }, 'shared-library-code');
  }

  /**
   * Where a sign-in goes from the status it ended in: the consent question, the remedy of an account
   * that is not a member, a minute of membership checks when the library could not confirm it yet,
   * or a reload into the new mode. Answers the id of the control to focus, if any.
   */
  function afterSignIn(next, who) {
    if (reloading) return null;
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
      // The desktop's login page says why.
      if (desktop) return loginField();
      fail('');
      return 'shared-library-remedy';
    }
    if (unconfirmed(next)) {
      say(`Signed in as ${who}. ${checkingLine(next)}`);
      checkMembership(who, MEMBERSHIP_RECHECKS);
      return null;
    }
    if (desktop && goesOn(next)) {
      say('');
      return null;
    }
    reloadPage(RELOADING);
    return null;
  }

  /**
   * Reads the status again after `MEMBERSHIP_RECHECK_MS`, up to `left` times, while the library has
   * not confirmed the membership; then goes on as the sign-in would have. A status that moved on
   * otherwise (signed out elsewhere) is shown as it is.
   */
  function checkMembership(who, left) {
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
        if (left > 1) checkMembership(who, left - 1);
        else say(NOT_CONFIRMED);
        return;
      }
      // A GitHub sign-in whose project turned out to run 0004 goes on as its Continue would have.
      if (
        consentNeeded(next) ||
        stateOf(next) === 'not_member' ||
        next.active === true ||
        (viaGitHub(next) && stateOf(next) === 'signed_in')
      ) {
        const target = afterSignIn(next, who);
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
      status?.restricted !== true &&
      whole(status?.consent?.existing) > 0 &&
      $('shared-library-share-existing').checked === true;
    await act(async () => {
      await consentTo(shareExisting);
      say('Saved. Reloading…');
      location.reload();
    }, consentField());
  }

  /**
   * POST consent. The server refuses to widen it on a store someone else has used (409
   * earlier_reports_not_yours): the status is read again, so the question shows what is left.
   */
  async function consentTo(shareExisting) {
    try {
      await api('/api/shared-library/consent', { shareExisting });
    } catch (error) {
      if (error.code === 'earlier_reports_not_yours') await apply(null).catch(() => null);
      throw error;
    }
  }

  /** Shares the reports saved before signing in too (the consent widens), then reloads. */
  async function shareUnshared() {
    await act(
      async () => {
        await consentTo(true);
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
      async () => afterSignOut(await api('/api/shared-library/sign-out', {})),
      null,
      'shared-library-sign-out',
    );
  }

  /**
   * After a sign-out: npm start loads the page again, in local mode. The desktop keeps the page, with
   * what runs and what is typed in it, under its login page, whose field to focus this answers.
   */
  async function afterSignOut(data) {
    if (!desktop) {
      reloadPage('Signed out. Reloading…');
      return null;
    }
    await apply(data);
    say(text(status.notice) || 'You are signed out.');
    return loginField();
  }

  async function syncNow() {
    await act(
      async () => {
        await apply(await api('/api/shared-library/sync', {}));
        say(
          status?.schema === '0004'
            ? 'Sync started. Reports that wait are delivered in the background.'
            : 'Sync started. New and changed reports are shared in the background.',
        );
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

  /** Opens Settings at the team library. */
  function openSettings() {
    document.dispatchEvent(
      new CustomEvent('threatlint:settings-open', { detail: { section: 'shared-library' } }),
    );
    $('settings-shared-library').scrollIntoView?.({ block: 'start' });
  }

  /** The field an email-code sign-in fills next. */
  const emailField = () =>
    stateOf(status) === 'code_sent' && $('shared-library-email').value
      ? 'shared-library-code'
      : 'shared-library-email';

  /** Opens Settings at the team library, with the field to fill next focused. */
  function openSection() {
    openSettings();
    $(
      consentNeeded(status)
        ? consentField()
        : viaGitHub(status)
          ? 'shared-library-github-start'
          : emailField(),
    ).focus();
  }

  /**
   * The header of a signed-in member: their name and initials where the web portal shows its
   * profile, and Sign out, which signs out of the team library. The web portal's Workspaces link
   * and web-workbench styling stay off: this is still the desktop Workbench.
   */
  function showMember() {
    const user = member(status);
    // Only a member whose reports are shared: not one with the consent question still open.
    if (status?.active !== true || stateOf(status) !== 'signed_in' || !user) return;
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
    bindSignOut(signout);
  }

  /**
   * The header's Sign out signs out of the team library. The only listener on #web-signout, added
   * once however often the header is shown (a second one would sign out twice).
   */
  function bindSignOut(signout) {
    if (signoutBound) return;
    signoutBound = true;
    signout.addEventListener('click', async () => {
      signout.disabled = true;
      try {
        await afterSignOut(await api('/api/shared-library/sign-out', {}));
        if (desktop) signout.disabled = false;
      } catch (error) {
        // Disabling it dropped the focus: Sign out takes it back once it works again.
        signout.disabled = false;
        signout.focus();
        const message = $('web-profile-error');
        if (message) message.textContent = error.message;
      }
    });
  }

  /**
   * The header in GitHub mode: Sign in while nobody is signed in here, else the person (@login,
   * with their name, GitHub account number and the project as its tooltip) and Sign out. A stored
   * sign-in shows whatever the library makes of it (a member, 0004, not a member).
   */
  function showPerson() {
    const person = personOf(status?.person);
    const account = $('web-profile');
    const name = $('web-profile-name');
    const signout = $('web-signout');
    const signin = $('web-signin');
    if (!account || !name || !signout) return;
    if (signin) signin.hidden = Boolean(person);
    account.hidden = !person;
    if (!person) return;
    name.textContent = handleOf(person);
    name.title = [
      person.name,
      `GitHub account ${person.githubId}`,
      text(status.project) && `Supabase project ${text(status.project)}`,
    ]
      .filter(Boolean)
      .join(' · ');
    const workspaces = $('web-workspaces');
    if (workspaces) workspaces.hidden = true;
    const avatar = $('profile-avatar');
    if (avatar) {
      avatar.textContent = (person.login || person.name || 'GH').slice(0, 2).toUpperCase();
      avatar.setAttribute('aria-label', handleOf(person));
    }
    bindSignOut(signout);
  }

  // ── GitHub sign-in dialogs ─────────────────────────────────────────────────────────────────────

  /** Opens a dialog the page shows; a later close event of it is then the person's own. */
  function openDialog(dialog) {
    dialog.closedByPage = false;
    if (!dialog.open) dialog.showModal();
  }
  /** Closes a dialog for the page, so its close event is not taken for the person's Escape. */
  function closeDialog(dialog) {
    if (!dialog.open) return;
    dialog.closedByPage = true;
    dialog.close();
  }
  /**
   * Focuses id (and selects its text, for the link field) now, or once the dialog step being sent
   * is done: a disabled button takes no focus.
   */
  function focusSoon(id, select = false) {
    if (answering) focusAfter = { id, select };
    else focusNow({ id, select });
  }
  function focusNow({ id, select }) {
    const target = $(id);
    if (!target || target.hidden) return;
    target.focus();
    if (select) target.select?.();
  }

  // ── The desktop's login page ───────────────────────────────────────────────────────────────────

  /** The account of a status's sign-in, to tell one person from another, or ''. */
  const accountOf = value =>
    viaGitHub(value)
      ? personOf(value.person)?.githubId || ''
      : text(value?.email).toLowerCase() || text(value?.user?.id);
  /** What the library is to a sign-in. Which organization is open is shared-organizations.js's. */
  const modeOf = value =>
    value.schema === '0004' ? '0004' : `${text(value.schema)} ${value.active === true}`;

  /**
   * Whether this page goes on with a sign-in as it is: the same person's as before, unchanged, or a
   * first one that has a question or a membership check to finish. Any other needs the page loaded
   * again, and nothing of somebody else's page is ever shown to the person who signs in next.
   */
  function goesOn(value) {
    const account = accountOf(value);
    if (loaded.account && loaded.account !== account) return false;
    if (consentNeeded(value) || unconfirmed(value)) return true;
    return Boolean(loaded.account) && loaded.mode === modeOf(value);
  }

  /**
   * The desktop's login page: due while nobody who may use the library is signed in, under the
   * dialogs of a sign-in in progress. A sign-in that this page cannot go on with keeps it up until
   * the page has loaded again.
   */
  function renderLogin() {
    if (!desktop) return;
    const first = loginDue === null;
    const state = stateOf(status);
    const signedIn = state === 'signed_in';
    const trying = state === 'signing_in' || state === 'confirming';
    if (first && signedIn)
      Object.assign(loaded, { account: accountOf(status), mode: modeOf(status) });
    if (loginDue && signedIn && !goesOn(status)) {
      reloadPage(RELOADING);
      return;
    }
    const back = loginDue === true && signedIn;
    loginDue = trying ? loginDue !== false : !signedIn;
    uncover();
    const dialog = $('desktop-login');
    if (!loginDue) {
      loaded.account ||= accountOf(status);
      closeDialog(dialog);
      if (back) {
        // The lists were read again, or refused, while nobody was signed in.
        document.dispatchEvent(new CustomEvent('threatlint:signed-in'));
        focusPage();
      }
      return;
    }
    const github = viaGitHub(status);
    const off = state === 'off';
    const refused = state === 'not_member';
    const wrong = text(status.configError);
    const project = text(status.project);
    $('desktop-login-description').textContent = off
      ? wrong
        ? LOGIN_WRONG
        : LOGIN_OFF
      : LOGIN_LEAD;
    $('desktop-login-setup').hidden = !off;
    $('desktop-login-latest').hidden = Boolean(wrong);
    $('desktop-login-sign-in').hidden = !(github || refused);
    $('desktop-login-sign-in').textContent = refused
      ? 'Use another account'
      : 'Continue with GitHub';
    $('desktop-login-email').hidden = github || off || refused;
    // desktop-start.js opened it when the first status took long, and said so: that is over now.
    const shows = dialog.open && !first;
    if (!shows) {
      // What Settings said before the sign-in ended is not about the next one.
      $('desktop-login-status').textContent = '';
      $('desktop-login-error').textContent = '';
    }
    const why = off ? wrong : refused ? remedyLine(status) : '';
    if (why || loginWhy) $('desktop-login-error').textContent = why;
    loginWhy = why;
    $('desktop-login-footnote').textContent = [
      github && 'Signing in opens GitHub in your browser.',
      project && `${storedReports(status)} stored in the Supabase project ${project}.`,
    ]
      .filter(Boolean)
      .join(' ');
    if (shows) return;
    openDialog(dialog);
    // Said once it shows: a live region that appears with its text is often not read out.
    $('desktop-login-status').textContent = text(status.notice);
    focusLogin();
  }

  /**
   * The login page has closed over this page. The control that opened it is mostly gone or was turned
   * off, so the focus goes to the question that is left, else to the page.
   */
  function focusPage() {
    const active = document.activeElement;
    // A control of a dialog that has just closed can still have it, until the browser draws again.
    const dialog = active?.closest?.('dialog');
    if (active && active !== document.body && !(dialog && !dialog.open)) return;
    $($('shared-library-banner').hidden ? 'main' : 'shared-library-banner-sign-in').focus();
  }

  /** The control of the login page to use next, or '' when it has none. */
  function loginField() {
    if (!$('desktop-login-sign-in').hidden) return 'desktop-login-sign-in';
    if (stateOf(status) === 'off')
      return $('desktop-login-latest').hidden ? '' : 'desktop-login-download';
    return emailField();
  }
  const focusLogin = () => focusSoon(loginField());

  /** The login page of a desktop that cannot tell whether anybody is signed in. */
  function renderUnknown(message) {
    loginDue = true;
    uncover();
    $('desktop-login-description').textContent = LOGIN_UNKNOWN;
    $('desktop-login-sign-in').textContent = 'Try again';
    $('desktop-login-sign-in').hidden = false;
    fail(message);
    openDialog($('desktop-login'));
    focusLogin();
  }

  /** The login page's button: sign in with GitHub, use another account, or try to read again. */
  function loginChoice() {
    if (!status) {
      location.reload();
      return undefined;
    }
    // An email sign-in that is stored has to end before its fields can take another address.
    return viaGitHub(status) ? startSignIn() : signOut();
  }

  /**
   * Looks whether the sign-in has ended, or a membership has begun, since the last status. An
   * unchanged status is left alone: what the page says about a step stays.
   */
  async function checkSignIn() {
    const idle = () => !document.hidden && !busy && !answering && !following && !reloading;
    if (!status || !idle()) return;
    const next = await api('/api/shared-library').then(statusOf, () => null);
    if (next && idle() && JSON.stringify(next) !== JSON.stringify(status)) render(next);
  }

  /** The welcome dialog, once per project: shown until it is answered or closed on this page. */
  function renderWelcome() {
    const dialog = $('welcome-dialog');
    const show =
      !desktop &&
      viaGitHub(status) &&
      status.welcome === true &&
      stateOf(status) === 'signed_out' &&
      !welcomeClosed &&
      !following;
    if (!show) {
      closeDialog(dialog);
      return;
    }
    const project = text(status.project);
    $('welcome-footnote').textContent = project
      ? `Signing in opens GitHub in your browser. ${storedReports(status)} stored in the Supabase project ${project}.`
      : 'Signing in opens GitHub in your browser.';
    if (dialog.open) return;
    openDialog(dialog);
    $('welcome-sign-in').focus();
  }

  /**
   * The dialogs of the sign-in the page follows, from the status: waiting while it is in progress,
   * "Continue as @login?" while it waits for the person, and once it is over, why it did not
   * finish, or where the sign-in goes next.
   */
  function renderFlow() {
    if (!following) return;
    const state = stateOf(status);
    if (state === 'signing_in') {
      closeDialog($('github-confirm-dialog'));
      renderWaiting();
      // A sign-in being finished (a code exchanged, or a Continue carried out) can run past the
      // deadline it began under: it is followed while the local server says it is still finishing.
      const signIn = status.signIn || {};
      const deadline = Number.isFinite(signIn.expiresAt) ? signIn.expiresAt : 0;
      followOn(
        signIn.finishing === true
          ? Math.max(deadline, Date.now() + FINISHING_MS)
          : signIn.expiresAt,
      );
      return;
    }
    if (state === 'confirming') {
      closeDialog($('github-sign-in-dialog'));
      panel = '';
      renderConfirm();
      followOn(status.confirm?.expiresAt);
      return;
    }
    following = false;
    followTurn++;
    const error = text(status.error?.message);
    if (error) renderFailed(error);
    else if (state === 'signed_in' || state === 'not_member') finishSignIn(status);
    else {
      // Cancelled elsewhere (another tab, or a sign-out): nothing more to show.
      closeDialog($('github-sign-in-dialog'));
      closeDialog($('github-confirm-dialog'));
    }
  }

  /** The waiting panel: the browser has the sign-in; Cancel ends it. */
  function renderWaiting() {
    const signIn = status.signIn && typeof status.signIn === 'object' ? status.signIn : {};
    const finishing = signIn.finishing === true;
    const link = typeof signIn.link === 'string' && START_LINK.test(signIn.link) ? signIn.link : '';
    if (link && link !== linkSeen.link) linkSeen = { link, at: Date.now() };
    // Electron opens the browser itself; where it could not, the link is there to copy by hand
    // (its clipboard API is off). In a browser tab (npm start) the link is the way to sign in.
    const unopened = !finishing && desktop && signIn.opened !== true && Boolean(link);
    const local = !finishing && !desktop && Boolean(link);
    // Opened, but the browser has not taken the link: Open it again, in the body, never the footer.
    const again =
      !finishing &&
      desktop &&
      signIn.opened === true &&
      Boolean(link) &&
      Date.now() - linkSeen.at >= REOPEN_AFTER_MS;
    const next = finishing ? 'finishing' : unopened ? 'unopened' : local ? 'local' : 'waiting';
    $('github-sign-in-failed').hidden = true;
    $('github-sign-in-waiting').hidden = false;
    $('github-sign-in-lead').textContent = finishing ? FINISHING : WAITING;
    // Focusable only while it is all the dialog holds (finishing), so the dialog's own first focus
    // stays a button or the link at every other time.
    if (finishing) $('github-sign-in-lead').setAttribute('tabindex', '-1');
    else $('github-sign-in-lead').removeAttribute('tabindex');
    $('github-sign-in-note').hidden = finishing;
    // A code being exchanged, or a confirmed sign-in being stored, cannot be cancelled.
    $('github-sign-in-cancel').hidden = finishing;
    $('github-sign-in-unopened').hidden = !unopened;
    $('github-sign-in-local').hidden = !local;
    $('github-sign-in-link').value = unopened ? link : '';
    if (local) $('github-sign-in-open').setAttribute('href', link);
    else $('github-sign-in-open').removeAttribute('href');
    if (!local) $('github-sign-in-copied').textContent = '';
    // Its note is also said in the dialog's announcer, a live region always in the dialog (one that
    // appears with its text is often not read out); Cancel keeps the focus.
    if (again && !againShown) sayAgain(NOT_OPENED);
    if (!again) {
      if (againShown && document.activeElement === $('github-sign-in-reopen'))
        focusSoon('github-sign-in-cancel');
      sayAgain('');
    }
    againShown = again;
    $('github-sign-in-again').hidden = !again;
    openDialog($('github-sign-in-dialog'));
    if (next === panel) return;
    panel = next;
    if (next === 'unopened') focusSoon('github-sign-in-link', true);
    else if (next === 'local') focusSoon('github-sign-in-open');
    else if (next === 'waiting') focusSoon('github-sign-in-cancel');
    // Cancel and Open it again are gone: the focus stays in the dialog, on what it says.
    else if (next === 'finishing') focusSoon('github-sign-in-lead');
  }

  /** Open it again's note, shown beside it and read out by screen readers. */
  function sayAgain(message) {
    $('github-sign-in-again-note').textContent = message;
    $('github-sign-in-announce').textContent = message;
  }

  /** Why the sign-in did not finish, with Try again and a way back (Close on the desktop). */
  function renderFailed(message) {
    following = false;
    followTurn++;
    closeDialog($('github-confirm-dialog'));
    $('github-sign-in-waiting').hidden = true;
    $('github-sign-in-failed').hidden = false;
    $('github-sign-in-error').textContent = message;
    openDialog($('github-sign-in-dialog'));
    panel = 'failed';
    focusSoon('github-sign-in-retry');
  }

  /**
   * "Continue as @octocat?", naming the account GitHub signed in as. Not me has the focus, and it
   * sits on the right of the footer (index.html), where the waiting dialog's Cancel was: a click
   * aimed at Cancel as this dialog replaces that one ends the sign-in, never stores it.
   */
  function renderConfirm() {
    const person = personOf(status.confirm);
    const dialog = $('github-confirm-dialog');
    if (!person) return;
    const named = person.login
      ? `${person.name ? `${person.name} (@${person.login}, ` : `@${person.login} (`}GitHub account ${person.githubId})`
      : person.name
        ? `${person.name} (GitHub account ${person.githubId})`
        : `GitHub account ${person.githubId}`;
    $('github-confirm-title').textContent = `Continue as ${handleOf(person)}?`;
    $('github-confirm-body').textContent =
      `GitHub signed you in as ${named}. Continue only if this is your GitHub account.`;
    if (dialog.open) return;
    $('github-confirm-error').textContent = '';
    holdContinue();
    openDialog(dialog);
    // Continue stores the sign-in: it is a choice the person makes, never the key they press first.
    focusSoon('github-confirm-not-me');
  }

  /**
   * Disables Continue for CONTINUE_HOLD_MS from now. The confirmation can appear under a pointer
   * already on its way to Cancel, or to the page, and a disabled button takes neither a click nor
   * the focus, so nothing but a deliberate choice afterwards stores the sign-in.
   */
  function holdContinue() {
    const turn = ++holdTurn;
    continueHeld = true;
    $('github-confirm-continue').disabled = true;
    setTimeout(() => {
      if (turn !== holdTurn) return;
      continueHeld = false;
      if (!answering) $('github-confirm-continue').disabled = false;
    }, CONTINUE_HOLD_MS);
  }

  /** Reads the status again after FOLLOW_MS, until the sign-in moves on or expiresAt passes. */
  function followOn(expiresAt) {
    followUntil = Number.isFinite(expiresAt)
      ? expiresAt + FOLLOW_GRACE_MS
      : followUntil || Date.now() + ATTEMPT_MS + FOLLOW_GRACE_MS;
    const turn = ++followTurn;
    setTimeout(async () => {
      if (turn !== followTurn || !following) return;
      if (Date.now() > followUntil) {
        renderFailed(stateOf(status) === 'confirming' ? NOT_CONFIRMED_IN_TIME : EXPIRED);
        return;
      }
      let next = null;
      try {
        next = statusOf(await api('/api/shared-library'));
      } catch {
        next = null;
      }
      if (turn !== followTurn || !following) return;
      if (next) render(next);
      else followOn(followUntil - FOLLOW_GRACE_MS);
    }, FOLLOW_MS);
  }

  /** Runs one dialog step, with the dialog buttons disabled meanwhile; then the focus it chose. */
  async function dialogStep(work) {
    if (answering) return;
    answering = true;
    focusAfter = null;
    setDialogsBusy(true);
    try {
      await work();
    } finally {
      answering = false;
      setDialogsBusy(false);
      const target = focusAfter;
      focusAfter = null;
      if (target) focusNow(target);
    }
  }
  function setDialogsBusy(value) {
    for (const id of [
      'shared-library-github-start',
      'web-signin',
      'desktop-login-sign-in',
      'welcome-sign-in',
      'welcome-continue',
      'github-sign-in-reopen',
      'github-sign-in-cancel',
      'github-sign-in-retry',
      'github-sign-in-continue',
      'github-confirm-continue',
      'github-confirm-not-me',
    ])
      // A dialog step that ends within the hold leaves Continue held (holdContinue frees it).
      if ($(id)) $(id).disabled = value || (id === 'github-confirm-continue' && continueHeld);
  }

  /** Sign in with GitHub (welcome, header, Settings, Try again): starts a new sign-in. */
  function startSignIn() {
    flowTurn++;
    welcomeClosed = true;
    closeDialog($('welcome-dialog'));
    return dialogStep(async () => {
      fail('');
      panel = '';
      followUntil = 0;
      let next;
      try {
        next = statusOf(await api('/api/shared-library/sign-in', {}));
      } catch (error) {
        // github_off, the library unreachable, …: said in the dialog, with Try again.
        renderFailed(error.message);
        return;
      }
      following = true;
      if (next) render(next);
      else renderFailed(EXPIRED);
    });
  }

  /**
   * Open it again (the desktop): the browser was opened but has not taken the start link, so the
   * local server opens it again. Where it cannot, the status says opened false, and the link shows
   * to copy instead. The page goes on following the same sign-in.
   */
  async function reopenSignIn() {
    if (reopening || answering) return;
    reopening = true;
    const turn = flowTurn;
    // Emptied, so the same answer twice is read out twice.
    $('github-sign-in-announce').textContent = '';
    let next = null;
    let refused = '';
    try {
      next = statusOf(await api('/api/shared-library/sign-in/open', {}));
    } catch (error) {
      refused = error.message;
    } finally {
      reopening = false;
    }
    // Cancelled, answered or started again meanwhile: that step stands.
    if (turn !== flowTurn || !following || answering) return;
    if (next) render(next);
    if (!againShown || !$('github-sign-in-dialog').open) return;
    sayAgain(refused || REOPENED);
  }

  /** Cancel while waiting: the sign-in ends here, and the page stays as it was. */
  function cancelSignIn() {
    flowTurn++;
    following = false;
    followTurn++;
    closeDialog($('github-sign-in-dialog'));
    return dialogStep(async () => {
      if (loginDue) focusLogin();
      try {
        await apply(await api('/api/shared-library/sign-in/cancel', {}));
      } catch (error) {
        fail(error.message);
      }
    });
  }

  /** Continue without signing in, after a sign-in that did not finish; the desktop's Close. */
  function continueWithout() {
    flowTurn++;
    following = false;
    followTurn++;
    welcomeClosed = true;
    closeDialog($('github-sign-in-dialog'));
    closeDialog($('github-confirm-dialog'));
    if (desktop) {
      if (loginDue) focusLogin();
      return Promise.resolve();
    }
    // After the library ended a sign-in with an organization open, this is the choice of own work.
    if (status?.welcome !== true && status?.organizationEnded !== true) return Promise.resolve();
    return dialogStep(async () => {
      try {
        await apply(await api('/api/shared-library/welcome', {}));
      } catch {
        // Closed for this page; the welcome comes back at the next launch.
      }
    });
  }

  /**
   * Continue (accept) or Not me: the answer to "Continue as @login?". The first answer decides,
   * whichever tab gives it: the page follows what the local server says happened (Not me says
   * nothing was saved; a Continue, here or in another tab, finishes the sign-in), never what this
   * button meant.
   */
  function answerConfirm(accept) {
    flowTurn++;
    following = false;
    followTurn++;
    const asked = personOf(status?.confirm);
    return dialogStep(async () => {
      let next;
      try {
        next = statusOf(await api('/api/shared-library/sign-in/confirm', { accept }));
      } catch (error) {
        // Nothing waits any more (it expired, or another tab answered): the status says which.
        const fresh = await api('/api/shared-library').then(statusOf, () => null);
        if (fresh && !text(fresh.error?.message) && carriedOn(fresh, asked)) {
          following = true;
          render(fresh);
          return;
        }
        if (fresh) render(fresh);
        renderFailed(text(fresh?.error?.message) || error.message);
        return;
      }
      if (!next) {
        renderFailed(accept ? EXPIRED : NOT_ME);
        return;
      }
      // Not me answers with its error; an answer given after another tab's Continue answers that
      // sign-in finishing, which is followed like this page's own.
      following = true;
      render(next);
    });
  }

  /**
   * Whether a status shows the sign-in the person was asked about carried on after all: being
   * finished, or stored as that account (another tab chose Continue first).
   */
  function carriedOn(value, asked) {
    const state = stateOf(value);
    if (state === 'signing_in') return value.signIn?.finishing === true;
    if (state !== 'signed_in' && state !== 'not_member') return false;
    const person = personOf(value.person);
    return Boolean(asked && person && person.githubId === asked.githubId);
  }

  /**
   * A confirmed sign-in, stored: the consent question or the remedy in Settings, a minute of
   * membership checks, or a reload into the new mode.
   */
  function finishSignIn(next) {
    closeDialog($('github-sign-in-dialog'));
    closeDialog($('github-confirm-dialog'));
    const person = personOf(next.person);
    const checking = unconfirmed(next);
    const target = afterSignIn(next, person ? handleOf(person) : 'GitHub');
    // The question, the remedy, or the membership check's progress line: all in Settings (on the
    // desktop, the remedy is on its login page).
    if ((target || checking) && !loginDue) openSettings();
    if (target) focusSoon(target);
    else if (desktop && !loginDue) focusPage();
  }

  /** Copy sign-in link (npm start): to the clipboard, else shown to copy by hand. */
  async function copySignInLink() {
    const link = $('github-sign-in-open').getAttribute('href') || '';
    const note = $('github-sign-in-copied');
    note.textContent = '';
    if (!START_LINK.test(link)) return;
    try {
      await window.navigator.clipboard.writeText(link);
      note.textContent = COPIED;
    } catch {
      note.textContent = link;
    }
  }

  /**
   * A dialog the person closed (Escape, or a click outside it): the welcome stays closed for this
   * page; waiting, it is Cancel; a sign-in that did not finish, Continue without signing in (on the
   * desktop, back to the login page); the confirmation, Not me. The login page opens again: only a
   * sign-in closes it.
   */
  function closedByPerson(dialog, act) {
    dialog.addEventListener('close', () => {
      if (dialog.open || dialog.closedByPage) return;
      void act();
    });
  }
  closedByPerson($('welcome-dialog'), () => {
    welcomeClosed = true;
  });
  closedByPerson($('desktop-login'), () => {
    if (!loginDue) return;
    openDialog($('desktop-login'));
    focusLogin();
  });
  closedByPerson($('github-sign-in-dialog'), () => {
    if (!$('github-sign-in-failed').hidden) return continueWithout();
    if (following && stateOf(status) === 'signing_in') return cancelSignIn();
    return undefined;
  });
  closedByPerson($('github-confirm-dialog'), () =>
    following && stateOf(status) === 'confirming' ? answerConfirm(false) : undefined,
  );
  // Escape does not close a sign-in that is being finished: it can no longer be cancelled.
  $('github-sign-in-dialog').addEventListener('cancel', event => {
    if (panel === 'finishing') event.preventDefault();
  });
  $('desktop-login-sign-in').addEventListener('click', () => void loginChoice());
  $('welcome-sign-in').addEventListener('click', () => void startSignIn());
  $('welcome-continue').addEventListener('click', () => {
    welcomeClosed = true;
    closeDialog($('welcome-dialog'));
    void dialogStep(async () => {
      try {
        await apply(await api('/api/shared-library/welcome', {}));
      } catch {
        // Closed for this page; the welcome comes back at the next launch.
      }
    });
  });
  $('shared-library-github-start').addEventListener('click', () => void startSignIn());
  $('web-signin')?.addEventListener('click', () => void startSignIn());
  $('github-sign-in-cancel').addEventListener('click', () => void cancelSignIn());
  $('github-sign-in-retry').addEventListener('click', () => void startSignIn());
  $('github-sign-in-continue').addEventListener('click', () => void continueWithout());
  $('github-sign-in-copy').addEventListener('click', () => void copySignInLink());
  $('github-sign-in-reopen').addEventListener('click', () => void reopenSignIn());
  $('github-confirm-continue').addEventListener('click', () => void answerConfirm(true));
  $('github-confirm-not-me').addEventListener('click', () => void answerConfirm(false));

  const submitted = event => {
    event.preventDefault();
    if (!$('shared-library-consent').hidden) void saveConsent();
    else if (!$('shared-library-sign-in').hidden) {
      if ($('shared-library-code').value.trim()) void verify();
      else void sendCode();
    }
  };
  form.addEventListener('submit', submitted);
  if (desktop) {
    // Settings is behind the login page, so the fields of an email code move there, as they are.
    $('desktop-login-email').append($('shared-library-sign-in'));
    $('desktop-login-email').addEventListener('submit', submitted);
    $('shared-library-skip').hidden = true;
    $('shared-library-lead-local').hidden = true;
    $('github-sign-in-continue').textContent = 'Close';
    window.addEventListener('focus', () => void checkSignIn());
    setInterval(() => void checkSignIn(), SIGN_IN_CHECK_MS);
  }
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
  if (unready) renderUnknown(unready);
  else if (first) {
    render(first);
    void countUnpublished();
  } else {
    await refresh();
    if (desktop && !status) renderUnknown($('shared-library-error').textContent);
  }
  if (!viaGitHub(status)) showMember();
})();

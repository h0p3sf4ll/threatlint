'use strict';

// The desktop's organization sign-in (Settings › Organization, and the header identity of a person
// signed in). Signed in with the same account as the web app, this Workbench opens that person's
// organization: its members, roles and report library come from the gateway. Not signed in, it
// stays the local Workbench it always was. The local server holds the sign-in and every token
// (/api/organization-sign-in, answered from memory) and opens the sign-in in the default browser:
// the page sends only the provider or the organization chosen and never sees a token. While the
// browser is open the status is read again every few seconds; a sign-in that ends in an
// organization, and signing out, reload the page, so every view starts again in the new mode.
// Signed in with a personal account that belongs to exactly one organization, that organization
// opens on its own, as on the web (login.js), but never after an organization refused the account.
(async () => {
  const $ = id => document.getElementById(id);
  const form = $('organization-sign-in-form');
  if (!form) return;
  try {
    await window.ThreatlintProfile?.ready;
  } catch {
    return;
  }
  const statusOf = data =>
    data &&
    typeof data === 'object' &&
    !Array.isArray(data) &&
    (typeof data.state === 'string' || typeof data.configured === 'boolean')
      ? data
      : null;
  // Only the desktop signs in here (web-profile.js read its status at start): the web portal signs
  // in its own way, and a Workbench in a browser has no such route. The section goes for good.
  if (window.ThreatlintProfile?.web || !statusOf(window.ThreatlintProfile?.organizationSignIn)) {
    form.removeAttribute('data-settings-panel');
    form.hidden = true;
    return;
  }
  const STATES = new Set(['off', 'signed_out', 'pending', 'signed_in', 'expired', 'unreadable']);
  const PROVIDERS = ['github', 'apple', 'sso'];
  // While the browser is open: how often the status is read again.
  const PENDING_RECHECK_MS = 2000;
  // The messages a status may ask for with its notice, as login.js shows them.
  const NOTICES = {
    'organization-denied':
      'That account isn’t a member of this organization. Use your own workspace, or ask an administrator to invite you.',
  };
  // What a state the person did not choose says when no notice explains it.
  const STATE_NOTICES = {
    expired: 'Your organization sign-in has ended. Sign in again to continue.',
    unreadable: 'The saved organization sign-in could not be read on this computer. Sign in again.',
  };
  const text = value => (typeof value === 'string' ? value.trim() : '');
  let status = null;
  let busy = false;
  let pendingCheck;
  // An organization refused the account on this page: its organization never opens on its own.
  let denied = false;

  /**
   * A GET, or a POST of `body`, to the local server. Rejects with the server's error text, carrying
   * its code and the HTTP status.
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
        new Error(text(data?.error) || 'Organization sign-in did not answer. Try again.'),
        { code: text(data?.code), status: response.status },
      );
    return data;
  }

  /** The state the section shows: off unless configured, then the server's state. */
  function stateOf(value) {
    if (value?.configured !== true) return 'off';
    return STATES.has(value.state) && value.state !== 'off' ? value.state : 'signed_out';
  }
  /** The providers to offer: those the status names, else every one this page knows. */
  function providersOf(value) {
    if (!Array.isArray(value?.providers)) return PROVIDERS;
    return PROVIDERS.filter(provider => value.providers.includes(provider));
  }
  const person = value => {
    const user = value?.user;
    if (!user || typeof user !== 'object') return null;
    const email = text(user.email);
    const name = text(user.displayName) || email;
    return name ? { name, email } : null;
  };
  const companyOf = value => {
    const company = value?.company;
    const name = text(company?.name);
    return name ? { name, slug: text(company.slug) } : null;
  };

  function say(message) {
    $('organization-sign-in-status').textContent = message;
  }
  function fail(message) {
    $('organization-sign-in-error').textContent = message;
  }

  /** Shows the section and its controls for `next`, the server's status answer. */
  function render(next) {
    status = next;
    const state = stateOf(status);
    const signIn = ['signed_out', 'expired', 'unreadable'].includes(state);
    const signedIn = state === 'signed_in';
    $('organization-sign-in-lead').hidden = state === 'off';
    $('organization-sign-in-setup').hidden = state !== 'off';
    $('organization-sign-in-providers').hidden = !signIn;
    const offered = providersOf(status);
    for (const provider of PROVIDERS)
      $(`organization-sign-in-${provider}`).hidden = !offered.includes(provider);
    $('organization-sign-in-pending').hidden = state !== 'pending';
    $('organization-sign-in-member').hidden = !signedIn;
    if (signedIn) {
      const user = person(status);
      const company = companyOf(status);
      const role = text(status.role);
      $('organization-sign-in-identity').textContent = [
        user
          ? `Signed in as ${user.name}${user.email && user.email !== user.name ? ` (${user.email})` : ''}`
          : 'Signed in',
        company ? `${company.name}${role ? `, ${role}` : ''}` : 'Personal workspace',
      ].join(' · ');
    }
    $('organization-sign-in-protection').hidden = !(signedIn && status.protection === 'file');
    $('organization-sign-in-account').hidden = !signedIn;
    if (!signedIn) $('organization-sign-in-chooser').hidden = true;
    const code = text(status?.notice);
    if (code === 'organization-denied') denied = true;
    const notice = NOTICES[code] || STATE_NOTICES[state];
    if (notice) say(notice);
    setBusy(busy);
    clearTimeout(pendingCheck);
    if (state === 'pending')
      pendingCheck = setTimeout(() => void checkPending(), PENDING_RECHECK_MS);
  }

  function setBusy(value) {
    busy = value;
    for (const id of [
      ...PROVIDERS.map(provider => `organization-sign-in-${provider}`),
      'organization-sign-in-cancel',
      'organization-sign-in-choose',
      'organization-sign-in-sign-out',
    ])
      $(id).disabled = busy;
    for (const button of $('organization-sign-in-list').querySelectorAll('button'))
      button.disabled = busy;
  }

  /** Renders the status an action answered with, or reads it again when the answer is not one. */
  async function apply(data) {
    const next = statusOf(data) || statusOf(await api('/api/organization-sign-in'));
    if (next) render(next);
    return next;
  }

  /**
   * Runs one action: one at a time, with every button disabled meanwhile. When it fails, its
   * progress line goes, its error shows and `origin`, the control that started it, takes the focus
   * back. When it works, the control whose id `work` answers takes the focus; with none, and the
   * focus lost (the pressed button lost it on being disabled), `origin` takes it back.
   */
  async function act(work, origin) {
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
        ? origin
        : typeof next === 'string' && next
          ? next
          : lost
            ? origin
            : null;
      if (target && !$(target).hidden) $(target).focus();
    }
  }

  async function start(provider) {
    await act(async () => {
      say('Opening sign-in in your browser…');
      await apply(await api('/api/organization-sign-in/start', { provider }));
      return 'organization-sign-in-cancel';
    }, `organization-sign-in-${provider}`);
  }

  async function cancel() {
    await act(async () => {
      const next = await apply(await api('/api/organization-sign-in/cancel', {}));
      say('Sign-in cancelled.');
      return firstProvider(next);
    }, 'organization-sign-in-cancel');
  }
  const firstProvider = value => {
    const provider = providersOf(value)[0];
    return provider ? `organization-sign-in-${provider}` : null;
  };

  async function signOut() {
    clearTimeout(pendingCheck);
    await act(async () => {
      await api('/api/organization-sign-in/sign-out', {});
      say('Signed out. Reloading…');
      location.reload();
    }, 'organization-sign-in-sign-out');
  }

  /** Opens `company` (one of the signed-in account's organizations): its sign-in, in the browser. */
  async function openOrganization(company) {
    say(`Opening ${company.name} in your browser…`);
    await apply(
      await api('/api/organization-sign-in/organization', {
        organizationId: company.organizationId,
      }),
    );
    return 'organization-sign-in-cancel';
  }

  /**
   * Lists the signed-in account's organizations to choose from. `automatic` opens the only one,
   * unless an organization refused the account on this page. Answers the control to focus.
   */
  async function loadOrganizations({ automatic = false } = {}) {
    say('Finding your organizations…');
    const data = await api('/api/organization-sign-in/organizations');
    if (data?.managementAvailable === false)
      throw new Error(
        'Organization discovery is unavailable. Try again or continue with your personal workspace.',
      );
    if (!Array.isArray(data?.organizations))
      throw new Error('Your organization list could not be verified. Try again.');
    const organizations = data.organizations.filter(
      company => text(company?.name) && text(company?.organizationId),
    );
    if (automatic && !denied && organizations.length === 1)
      return openOrganization(organizations[0]);
    const list = $('organization-sign-in-list');
    list.replaceChildren();
    for (const company of organizations) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'button secondary';
      button.textContent = company.name;
      button.disabled = busy;
      button.addEventListener('click', () =>
        act(() => openOrganization(company), 'organization-sign-in-choose'),
      );
      list.append(button);
    }
    $('organization-sign-in-chooser-note').textContent = organizations.length
      ? 'Choose an organization to open.'
      : 'This account doesn’t belong to an organization yet. Accept an invitation on the web, then choose again.';
    $('organization-sign-in-chooser').hidden = false;
    say('');
    return 'organization-sign-in-chooser';
  }

  /**
   * Reads the status again while the browser is open. A sign-in that ended in an organization, or
   * in a personal workspace with none to open on its own, reloads into the new mode; one refused
   * or ended otherwise shows why.
   */
  async function checkPending() {
    let next = null;
    try {
      next = statusOf(await api('/api/organization-sign-in'));
    } catch {
      next = null;
    }
    if (!next) {
      pendingCheck = setTimeout(() => void checkPending(), PENDING_RECHECK_MS);
      return;
    }
    render(next);
    if (stateOf(next) !== 'signed_in') return;
    if (companyOf(next)) {
      say('Signed in. Reloading…');
      location.reload();
      return;
    }
    await act(async () => {
      const target = await loadOrganizations({ automatic: true });
      if (stateOf(status) === 'pending') return target;
      say('Signed in. Reloading…');
      location.reload();
      return null;
    }, 'organization-sign-in-choose');
  }

  /** Opens Settings at Organization with the signed-in account's organizations to choose from. */
  function openSection() {
    document.dispatchEvent(
      new CustomEvent('threatlint:settings-open', { detail: { section: 'organization-sign-in' } }),
    );
    $('settings-organization-sign-in').scrollIntoView?.({ block: 'start' });
    void act(() => loadOrganizations(), 'organization-sign-in-choose');
  }

  /**
   * The header of a person signed in: their organization and name where the web portal shows its
   * profile, Workspaces, which opens the organization chooser here rather than the web sign-in
   * page, and Sign out, which ends this desktop's sign-in. The web-workbench styling stays off.
   */
  function showAccount() {
    const user = window.ThreatlintProfile?.organization === true && window.ThreatlintProfile.user;
    if (!user) return;
    const account = $('web-profile');
    const name = $('web-profile-name');
    const signout = $('web-signout');
    if (!account || !name || !signout) return;
    const label = text(user.displayName) || text(user.email);
    account.hidden = false;
    name.textContent = `${user.company ? `${user.company.name} · ` : ''}${label}`;
    name.title = `${user.email}${user.company ? ` · ${user.company.name} (${user.company.slug})` : ''}`;
    const workspaces = $('web-workspaces');
    if (workspaces) {
      workspaces.hidden = false;
      workspaces.addEventListener('click', event => {
        event.preventDefault();
        openSection();
      });
    }
    const avatar = $('profile-avatar');
    if (avatar) {
      avatar.textContent = label.slice(0, 2).toUpperCase();
      avatar.setAttribute('aria-label', user.email || label);
    }
    signout.addEventListener('click', async () => {
      signout.disabled = true;
      try {
        await api('/api/organization-sign-in/sign-out', {});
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

  form.addEventListener('submit', event => event.preventDefault());
  for (const provider of PROVIDERS)
    $(`organization-sign-in-${provider}`).addEventListener('click', () => void start(provider));
  $('organization-sign-in-cancel').addEventListener('click', () => void cancel());
  $('organization-sign-in-sign-out').addEventListener('click', () => void signOut());
  $('organization-sign-in-choose').addEventListener(
    'click',
    () => void act(() => loadOrganizations(), 'organization-sign-in-choose'),
  );
  // Settings of a personal sign-in lists its organizations, without opening one on its own.
  document.addEventListener('threatlint:view', event => {
    if (
      event.detail?.view === 'settings' &&
      stateOf(status) === 'signed_in' &&
      !companyOf(status) &&
      $('organization-sign-in-chooser').hidden
    )
      void act(() => loadOrganizations(), null);
  });

  // What web-profile.js read at start. The chooser shows only once asked for.
  $('organization-sign-in-chooser').hidden = true;
  render(statusOf(window.ThreatlintProfile.organizationSignIn));
  showAccount();
})();

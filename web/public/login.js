'use strict';

(() => {
  const $ = id => document.getElementById(id);
  const buttons = [...document.querySelectorAll('[data-identity]')];
  // An invitation link (/invite#t=…) keeps its token in this tab only, out of the address bar,
  // until the invitee has signed in; POST /auth/invitations/accept then checks it.
  const PENDING_INVITATION = 'threatlint.auth.pending-invitation.v1';
  const INVITATION_TOKEN = /^[A-Za-z0-9_-]{43}$/;
  const invited = location.pathname === '/invite';
  const enabledProviders = new Set();
  // Messages a page that sends the visitor back here may ask for with ?notice=.
  const NOTICES = {
    'provider-logout':
      'You are signed out of Threatlint. Your identity provider session may still be active.',
    // Signing in again reuses the refused account, so only its own workspace or an invitation helps.
    'organization-denied': invited
      ? 'That account isn’t a member of this organization.'
      : 'That account isn’t a member of this organization. Use your own workspace, or ask an administrator to invite you.',
  };
  let pending = true,
    currentUser = null,
    anonymousUser = null;
  function setPending(value, status = '') {
    pending = value;
    for (const button of document.querySelectorAll('#workspace-options button'))
      button.disabled = value;
    for (const button of buttons)
      button.disabled = value || !enabledProviders.has(button.dataset.identity);
    $('identity-options').setAttribute('aria-busy', String(value));
    $('login-status').textContent = status;
  }
  function showError(error) {
    $('login-error').textContent =
      error?.error === 'access_denied'
        ? 'Sign-in was not completed. Choose an account to try again.'
        : error?.message || 'Secure sign-in could not complete. Please try again.';
  }
  async function request(url, options = {}) {
    const headers = {
      ...options.headers,
      ...(currentUser?.id ? { 'X-Threatlint-Profile': currentUser.id } : {}),
    };
    const response = await fetch(url, {
      credentials: 'same-origin',
      cache: 'no-store',
      ...options,
      headers,
    });
    const result = await response.json().catch(() => ({}));
    if (response.status === 409 && result.code === 'profile_changed') {
      location.reload();
      throw new Error('Your active account changed. Reloading your workspaces…');
    }
    if (!response.ok)
      throw new Error(result.error || 'Your workspaces could not be loaded. Try again.');
    return result;
  }
  function pendingInvitation() {
    try {
      const token = window.sessionStorage.getItem(PENDING_INVITATION);
      return INVITATION_TOKEN.test(token || '') ? token : null;
    } catch {
      return null;
    }
  }
  function clearInvitation() {
    try {
      window.sessionStorage.removeItem(PENDING_INVITATION);
    } catch {
      /* the token ends with this tab */
    }
  }
  /** Moves the token of an invitation link into this tab's storage and out of the address bar. */
  function captureInvitation() {
    if (!invited) return;
    const token = new URLSearchParams((location.hash || '').slice(1)).get('t');
    if (token === null) return;
    history.replaceState({}, document.title, '/invite');
    if (!INVITATION_TOKEN.test(token)) return;
    try {
      window.sessionStorage.setItem(PENDING_INVITATION, token);
    } catch {
      /* without storage the invitation cannot survive sign-in; the page says so */
    }
  }
  function showInvitation() {
    $('login-title').textContent = 'Accept your invitation';
    if (!pendingInvitation())
      throw new Error('This invitation link is incomplete. Open the link from your email again.');
    $('login-description').textContent =
      'You’ve been invited to join an organization on Threatlint. Sign in to accept.';
  }
  function showProviders(config) {
    for (const provider of Array.isArray(config.enabledProviders) ? config.enabledProviders : [])
      enabledProviders.add(provider);
    // An anonymous workspace is personal: a company entry point or an invitation never offers one.
    if (config.company || invited) enabledProviders.delete('anonymous');
    for (const button of buttons) button.hidden = !enabledProviders.has(button.dataset.identity);
    $('anonymous-note').hidden = !enabledProviders.has('anonymous');
    $('identity-sso-divider').hidden =
      !enabledProviders.has('sso') ||
      !['github', 'apple'].some(provider => enabledProviders.has(provider));
    if (!buttons.some(button => !button.hidden))
      throw new Error('Sign-in is not configured. Contact your administrator.');
  }
  function showCompany(company) {
    if (!company) return;
    $('company-context').hidden = false;
    $('company-name').textContent = company.name;
    $('personal-login-link').hidden = false;
    $('login-title').textContent = 'Organization workspace';
    $('login-description').textContent =
      `Sign in to ${company.name} with your organization account.`;
  }
  function goHome(user) {
    const slug = user?.company?.slug;
    location.replace(slug ? `/c/${window.ThreatlintAuth.normalizeCompanySlug(slug)}/` : '/');
  }
  /**
   * Whether Auth0 refused an organization sign-in. The pending company that chose the sign-in's
   * configuration says it was one; Auth0's description is a fallback when that hint was lost.
   */
  function organizationRefused(error, config) {
    return (
      error?.error === 'access_denied' &&
      (Boolean(config.company) ||
        /\bis not part of the \S+ organization\b/i.test(error.error_description || ''))
    );
  }
  /**
   * The account that just signed in is not a member of the organization it was sent to. The
   * session still open on this gateway may belong to another account, whose workspace list would
   * open that organization again: it ends, and the sign-in options show. ?choose=1 keeps a session
   * that could not end from opening the organization again. A pending invitation stays in this tab.
   */
  async function leaveRefusedOrganization() {
    setPending(true, 'Signing out…');
    try {
      await request('/auth/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
    } catch {
      /* ?choose=1 stops the organization opening again */
    }
    location.replace(
      `${pendingInvitation() ? '/invite' : '/login'}?choose=1&notice=organization-denied`,
    );
  }
  function showNotice(params) {
    const notice = NOTICES[params.get('notice')];
    if (notice && !$('login-error').textContent) $('login-error').textContent = notice;
  }
  async function openOrganization(company) {
    setPending(true, `Opening ${company.name}…`);
    $('login-error').textContent = '';
    try {
      await window.ThreatlintAuth.loginOrganization(company);
    } catch (error) {
      showError(error);
      setPending(false);
    }
  }
  function personal() {
    if (!currentUser?.company) {
      location.replace('/');
      return;
    }
    location.assign('/login?workspace=personal');
  }
  function renderOrganizations(organizations) {
    $('organization-list').replaceChildren();
    for (const company of organizations) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'identity-button workspace-organization';
      const name = document.createElement('span');
      name.textContent = company.name;
      const arrow = document.createElement('span');
      arrow.textContent = '→';
      arrow.setAttribute('aria-hidden', 'true');
      button.append(name, arrow);
      button.addEventListener('click', () => {
        if (!pending) void openOrganization(company);
      });
      $('organization-list').append(button);
    }
  }
  async function loadWorkspaces({ automatic = false } = {}) {
    setPending(true, 'Finding your workspaces…');
    $('identity-options').hidden = true;
    $('company-context').hidden = true;
    $('personal-login-link').hidden = true;
    $('workspace-options').hidden = false;
    $('organization-create').hidden = true;
    $('organizations-retry').hidden = true;
    $('invitation-retry').hidden = true;
    $('invitation-workspaces').hidden = true;
    $('invitation-hint').hidden = true;
    $('organization-list').replaceChildren();
    $('login-error').textContent = '';
    try {
      const data = await request('/auth/organizations');
      if (!data.managementAvailable)
        throw new Error(
          'Organization discovery is unavailable. Try again or continue with your personal workspace.',
        );
      if (!Array.isArray(data.organizations))
        throw new Error('Your workspace list could not be verified. Try again.');
      const organizations = data.organizations;
      $('login-title').textContent = organizations.length
        ? 'Choose a workspace'
        : 'Set up your workspace';
      $('login-description').textContent = currentUser?.email
        ? `Signed in as ${currentUser.email}`
        : 'You’re signed in securely.';
      $('workspace-description').textContent = organizations.length
        ? 'You already belong to these organizations. Choose where to continue.'
        : 'Create an organization to work with your team, or continue with your personal workspace.';
      renderOrganizations(organizations);
      $('invitation-hint').hidden = organizations.length > 0;
      $('organization-create').hidden = !(data.canCreate === true && organizations.length === 0);
      if (!$('organization-create').hidden) {
        try {
          const draft = JSON.parse(
            window.sessionStorage.getItem('threatlint.organization-create.v1'),
          );
          if (
            draft?.userId === currentUser?.id &&
            typeof draft.name === 'string' &&
            draft.name.length <= 120
          ) {
            $('organization-name').value = draft.name;
            $('workspace-description').textContent =
              'Finish your earlier organization setup, or continue with your personal workspace.';
          }
        } catch {
          /* Storage can be unavailable; the form remains usable. */
        }
      }
      setPending(false);
      if (automatic && organizations.length === 1) await openOrganization(organizations[0]);
    } catch (error) {
      $('login-title').textContent = 'Your workspaces';
      $('workspace-description').textContent =
        'Your personal workspace is still available. Retry to load organization membership.';
      $('organizations-retry').hidden = false;
      showError(error);
      setPending(false);
    }
  }
  /** The workspace choices left after an invitation that did not open its organization. */
  function invitationOptions(description) {
    $('identity-options').hidden = true;
    $('company-context').hidden = true;
    $('personal-login-link').hidden = true;
    $('workspace-options').hidden = false;
    $('organization-create').hidden = true;
    $('organizations-retry').hidden = true;
    $('invitation-hint').hidden = true;
    $('invitation-workspaces').hidden = true;
    $('workspace-description').textContent = description;
  }
  /** Accepts the pending invitation with the access token of the account that just signed in. */
  async function acceptInvitation() {
    setPending(true, 'Accepting your invitation…');
    invitationOptions('');
    $('invitation-retry').hidden = true;
    $('organization-list').replaceChildren();
    $('login-title').textContent = 'Your invitation';
    $('login-description').textContent = currentUser?.email
      ? `Signed in as ${currentUser.email}`
      : 'You’re signed in securely.';
    $('login-error').textContent = '';
    let response, result;
    try {
      const accessToken = await window.ThreatlintAuth.accessToken();
      response = await fetch('/auth/invitations/accept', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
          ...(currentUser?.id ? { 'X-Threatlint-Profile': currentUser.id } : {}),
        },
        body: JSON.stringify({ token: pendingInvitation() }),
      });
      result = await response.json().catch(() => ({}));
    } catch (error) {
      $('invitation-retry').hidden = false;
      showError(error);
      setPending(false);
      return;
    }
    // An account that already belongs to the organization opens it; the invitation stays for its invitee.
    if (response.ok && ['accepted', 'member'].includes(result.status) && result.company) {
      clearInvitation();
      const joined = result.status === 'accepted';
      $('login-title').textContent = joined ? 'Invitation accepted' : 'Already a member';
      invitationOptions(
        joined
          ? `You’ve joined ${result.company.name}. Opening it now.`
          : `You’re already a member of ${result.company.name}. Opening it now.`,
      );
      renderOrganizations([result.company]);
      await openOrganization(result.company);
      return;
    }
    if (response.ok && result.status === 'awaiting_approval') {
      // The token is no longer needed: once approved, the organization is among this account's
      // workspaces. Keeping it would bring every later sign-in in this tab back to this screen.
      clearInvitation();
      $('login-title').textContent = 'Waiting for approval';
      invitationOptions(
        'An administrator of this organization needs to confirm this account. Once they do, it’s among your workspaces. To accept with another account, use another account and open the link from your email again.',
      );
      $('invitation-workspaces').hidden = false;
      setPending(false);
      return;
    }
    // A used, expired or revoked link, or a refused account, cannot succeed later. "Sign in again"
    // keeps the invitation, so the next sign-in in this tab accepts it.
    const final =
      [400, 403, 410].includes(response.status) && result.code !== 'invitation_sign_in_again';
    if (final) clearInvitation();
    $('invitation-retry').hidden = final;
    showError(
      new Error(
        result.error ||
          (response.ok
            ? 'Your invitation could not be verified. Try again.'
            : 'Your invitation could not be accepted. Try again.'),
      ),
    );
    setPending(false);
  }
  $('invitation-retry')?.addEventListener('click', () => {
    if (!pending) void acceptInvitation();
  });
  $('invitation-workspaces')?.addEventListener('click', () => {
    if (!pending) void loadWorkspaces();
  });
  $('personal-workspace')?.addEventListener('click', () => {
    if (!pending) personal();
  });
  $('use-another-account')?.addEventListener('click', async () => {
    if (pending) return;
    setPending(true, 'Signing out…');
    try {
      await request('/auth/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      await window.ThreatlintAuth.logout();
    } catch (error) {
      showError(error);
      setPending(false);
    }
  });
  $('organizations-retry')?.addEventListener('click', () => {
    if (!pending) void loadWorkspaces();
  });
  $('organization-create')?.addEventListener('submit', async event => {
    event.preventDefault();
    if (pending) return;
    const name = $('organization-name').value.trim();
    if (!name) {
      $('organization-name').focus();
      return;
    }
    setPending(true, 'Creating your organization…');
    $('login-error').textContent = '';
    try {
      const storage = window.sessionStorage;
      const key = 'threatlint.organization-create.v1';
      let previous;
      try {
        previous = JSON.parse(storage.getItem(key));
      } catch {
        /* a new request is safe before any network call */
      }
      if (
        !previous ||
        previous.userId !== currentUser?.id ||
        previous.name !== name ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
          previous.idempotencyKey || '',
        )
      ) {
        previous = { userId: currentUser?.id, name, idempotencyKey: crypto.randomUUID() };
        storage.setItem(key, JSON.stringify(previous));
      }
      const result = await request('/auth/organizations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, idempotencyKey: previous.idempotencyKey }),
      });
      storage.removeItem(key);
      $('organization-create').hidden = true;
      $('login-title').textContent = 'Your organization is ready';
      $('workspace-description').textContent =
        'Continue to your new organization. If sign-in is interrupted, choose it again below.';
      renderOrganizations([result.organization]);
      await openOrganization(result.organization);
    } catch (error) {
      showError(error);
      setPending(false);
    }
  });
  for (const button of buttons)
    button.addEventListener('click', async () => {
      if (pending || !enabledProviders.has(button.dataset.identity)) return;
      const anonymous = button.dataset.identity === 'anonymous';
      setPending(true, anonymous ? 'Opening an anonymous workspace…' : 'Opening secure sign-in…');
      $('login-error').textContent = '';
      try {
        if (anonymous && anonymousUser) {
          // This browser already has an anonymous workspace: go back to it rather than replace it.
          goHome(anonymousUser);
          return;
        }
        if (anonymous) {
          const result = await window.ThreatlintAuth.loginAnonymous();
          try {
            const channel = new BroadcastChannel('threatlint-auth');
            channel.postMessage({ type: 'session-changed' });
            channel.close();
          } catch {
            /* other tabs recheck on focus */
          }
          goHome(result.user);
          return;
        }
        await window.ThreatlintAuth.login(button.dataset.identity);
      } catch (error) {
        showError(error);
        setPending(false);
      }
    });
  (async () => {
    try {
      captureInvitation();
      const { config } = await window.ThreatlintAuth.initialize();
      showProviders(config);
      showCompany(config.company);
      if (window.ThreatlintAuth.callbackPresent()) {
        setPending(true, 'Completing sign-in…');
        let result;
        try {
          result = await window.ThreatlintAuth.completeRedirect();
        } catch (error) {
          if (!organizationRefused(error, config)) throw error;
          await leaveRefusedOrganization();
          return;
        }
        currentUser = result.user;
        try {
          const channel = new BroadcastChannel('threatlint-auth');
          channel.postMessage({ type: 'session-changed' });
          channel.close();
        } catch {
          /* other tabs recheck on focus */
        }
        if (currentUser?.company || result.personalRequested) {
          goHome(currentUser);
          return;
        }
        // An invitation is accepted before discovery, and its invitee is not asked to create one.
        if (pendingInvitation()) {
          await acceptInvitation();
          return;
        }
        await loadWorkspaces({ automatic: true });
        return;
      }
      // An invitation needs a fresh sign-in: only its access token proves the account's email.
      if (invited) showInvitation();
      const params = new URLSearchParams(location.search);
      if (
        !invited &&
        !config.company &&
        typeof fetch === 'function' &&
        params.get('workspace') !== 'personal'
      ) {
        const response = await fetch('/auth/session', {
          credentials: 'same-origin',
          cache: 'no-store',
        });
        if (response.ok) {
          const result = await response.json();
          currentUser = result.user;
          // An anonymous workspace has no organizations: offer the sign-in options instead.
          if (currentUser?.anonymous) {
            anonymousUser = currentUser;
            currentUser = null;
          }
          if (currentUser) {
            await loadWorkspaces({ automatic: params.get('choose') !== '1' });
            showNotice(params);
            return;
          }
        } else if (response.status !== 401)
          throw new Error('Your sign-in could not be checked. Reload to try again.');
      }
      showNotice(params);
      setPending(false);
    } catch (error) {
      showError(error);
      setPending(false);
    }
  })();
})();

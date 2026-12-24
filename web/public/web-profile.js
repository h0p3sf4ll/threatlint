'use strict';

// Resolve identity before the workbench reads browser preferences. Desktop keeps its existing storage keys.
// In local mode under `npm start`, url and fetch add the per-launch secret (launch-secret.js).
(() => {
  const profile = {
    web: false,
    user: null,
    role: 'administrator',
    permissions: {
      read: true,
      review: true,
      manageFindings: true,
      manageSettings: true,
      manageMembers: true,
    },
    // Why the person may only view, in the server's words, or ''.
    explanation: '',
    ready: null,
  };
  let identityResolved = false;
  function storageKey(key) {
    if (!identityResolved) throw new Error('Profile is still loading.');
    return profile.web ? `threatlint.profile.${profile.user.id}.${key}` : key;
  }
  const scoped = storageName => ({
    getItem(key) {
      return window[storageName].getItem(storageKey(key));
    },
    setItem(key, value) {
      window[storageName].setItem(storageKey(key), value);
    },
    removeItem(key) {
      window[storageName].removeItem(storageKey(key));
    },
  });
  profile.storage = scoped('localStorage');
  profile.sessionStorage = scoped('sessionStorage');
  // The per-launch secret's helpers (launch-secret.js), read at each call; absent in tests and pages
  // that do not load it.
  const launch = () => window.ThreatlintLaunch;
  profile.url = url => {
    // Local mode: a navigation or download of an /api/ path carries the per-launch secret as launch=.
    if (!profile.web) return launch()?.withLaunch?.(url) ?? url;
    if (!identityResolved) return url;
    let target;
    try {
      target = new URL(String(url), location.href);
    } catch {
      return url;
    }
    if (target.origin !== location.origin || !target.pathname.startsWith('/api/')) return url;
    target.searchParams.set('_profile', profile.user.id);
    return `${target.pathname}${target.search}${target.hash}`;
  };
  profile.fetch = async (url, options = {}) => {
    // Local mode: a same-origin request carries the per-launch secret as X-Threatlint-Launch.
    if (!profile.web) return fetch(url, launch()?.withHeader?.(url, options) ?? options);
    if (!identityResolved) return fetch(url, options);
    let target;
    try {
      target = new URL(typeof url === 'string' ? url : url?.url || String(url), location.href);
    } catch {
      return fetch(url, options);
    }
    const protectedRequest =
      target.origin === location.origin &&
      (target.pathname.startsWith('/api/') || target.pathname === '/auth/logout');
    if (!protectedRequest) return fetch(url, options);
    const headers = new Headers(options.headers || url?.headers);
    headers.set('X-Threatlint-Profile', profile.user.id);
    const response = await fetch(url, { ...options, headers });
    if (response.status === 409) profile.check().catch(() => {});
    return response;
  };
  // The company pattern web/lib/companies.cjs enforces, checked here on both sources too: a profile
  // slug outside it is ignored, so the page path decides as when the profile has no company.
  function loginPath() {
    const slug = profile.user?.company?.slug;
    const company =
      (typeof slug === 'string' && /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(slug) ? slug : '') ||
      /^\/c\/([a-z0-9][a-z0-9-]{1,61}[a-z0-9])(?:\/|$)/.exec(location.pathname || '/')?.[1];
    return company ? `/c/${company}/login` : '/login';
  }
  profile.loginPath = loginPath;
  const redirect = () => {
    location.replace(loginPath());
  };
  let channel;
  try {
    channel = new BroadcastChannel('threatlint-auth');
  } catch {
    /* older browsers still recheck on focus */
  }
  channel?.addEventListener('message', () => {
    if (profile.web) location.reload();
  });
  profile.check = async () => {
    if (!profile.web) return true;
    const response = await fetch('/auth/session', {
      cache: 'no-store',
      credentials: 'same-origin',
    });
    if (response.status === 401) {
      redirect();
      return false;
    }
    if (!response.ok) return false;
    const current = await response.json();
    if (current.user?.id !== profile.user.id) {
      location.reload();
      return false;
    }
    if (current.user.company?.slug !== profile.user.company?.slug) {
      profile.user = current.user;
      const slug = current.user.company?.slug;
      const canonical =
        typeof slug === 'string' && /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(slug)
          ? `/c/${slug}/`
          : '/';
      location.replace(`${canonical}${location.hash || ''}`);
      return false;
    }
    if (current.role && current.role !== profile.role) {
      location.reload();
      return false;
    }
    if (current.user.company?.name !== profile.user.company?.name) {
      profile.user = current.user;
      location.reload();
      return false;
    }
    return true;
  };
  /** Runs write once the page's own text is there to be replaced. */
  function whenParsed(write) {
    if (document.readyState === 'loading')
      document.addEventListener('DOMContentLoaded', write, { once: true });
    else write();
  }
  function showIdentity() {
    if (!profile.web || !profile.user) return;
    document.body.classList.add('web-workbench');
    const setCopy = (id, text) => {
      const node = document.getElementById(id);
      if (node) node.textContent = text;
    };
    setCopy(
      'settings-description',
      'Choose your models, connect the tools your organization uses, and manage access. Organization integrations are shared with your company; model and scanner preferences stay in your profile. Saved secrets are never shown again.',
    );
    setCopy(
      'settings-provider-note',
      'Choose a provider and model ID. Use a session key or a credential configured in your personal profile runtime.',
    );
    setCopy(
      'settings-model-privacy',
      'Model API keys entered here remain in memory for this session. Non-secret model preferences and report history are saved to your profile on the server. Integration credentials saved in the connection sections are also kept in your profile. A remote model provider receives prompts and the source inspected by its agents.',
    );
    setCopy(
      'model-server-note',
      'This URL is reached from your profile runtime on the server. Loopback refers to that runtime, so it cannot reach a model running only on your laptop. Use an accessible HTTPS model server.',
    );
    setCopy(
      'github-private-key-note',
      'Use a private key file provisioned inside your profile runtime. Only its path is saved; the key stays in that file. This server cannot read a path on your laptop. Leave fields blank to keep saved values.',
    );
    setCopy(
      'repository-description',
      'Open source already available in your personal profile runtime, or check out a repository from Connect source. This browser cannot browse folders on your laptop.',
    );
    setCopy('repo-path-label', 'Profile folder');
    setCopy('repository-history-note', 'Report history is saved to your profile on the server.');
    setCopy(
      'runtime-auth-storage-note',
      'Auth material is sent to your profile runtime on the server for this scan and is not persisted by this interface. Imported browser state replays cookies only. Sanitized evidence can be shared with specialists.',
    );
    const repoDescription = document.getElementById('onboarding-repo-description');
    if (repoDescription?.firstChild)
      repoDescription.firstChild.textContent = 'A profile folder, or ';
    const browserButton = document.getElementById('browse-repository');
    if (browserButton) browserButton.textContent = 'Browse profile…';
    const repoPath = document.getElementById('repo-path');
    if (repoPath) repoPath.placeholder = '/home/threatlint/path/to/repository';
    const metricsExport = document.getElementById('metrics-export');
    if (metricsExport) metricsExport.href = profile.url(metricsExport.href);
    const account = document.getElementById('web-profile');
    const name = document.getElementById('web-profile-name');
    const signout = document.getElementById('web-signout');
    if (!account || !name || !signout) return;
    account.hidden = false;
    name.textContent = `${profile.user.company ? `${profile.user.company.name} · ` : ''}${profile.user.displayName || profile.user.email}`;
    name.title = `${profile.user.email}${profile.user.company ? ` · ${profile.user.company.name} (${profile.user.company.slug})` : ''}`;
    const avatar = document.getElementById('profile-avatar');
    if (avatar) {
      avatar.textContent = (profile.user.displayName || profile.user.email)
        .slice(0, 2)
        .toUpperCase();
      avatar.setAttribute('aria-label', profile.user.email || profile.user.displayName);
    }
    signout.addEventListener('click', async () => {
      signout.disabled = true;
      let sessionRevoked = false;
      try {
        const response = await profile.fetch('/auth/logout', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: '{}',
          credentials: 'same-origin',
        });
        if (!response.ok && response.status !== 401)
          throw new Error('Sign out could not complete. Please try again.');
        sessionRevoked = true;
        channel?.postMessage({ type: 'session-changed' });
        // An anonymous workspace never went through the identity provider: there is nothing to end there.
        if (profile.user.anonymous) {
          location.replace(loginPath());
          return;
        }
        await window.ThreatlintAuth.logout();
      } catch (error) {
        if (sessionRevoked) {
          location.replace(`${loginPath()}?notice=provider-logout`);
          return;
        }
        signout.disabled = false;
        document.getElementById('web-profile-error').textContent = error.message;
      }
    });
  }
  /**
   * Local mode (the desktop, or `npm start` in a browser): whether this Workbench is signed in to a
   * team's shared library (GET /api/shared-library, answered by the local server from memory).
   * Shared only when the answer says active: signed in as a member who answered the consent
   * question. Anything else, an older server or a failed read, keeps today's local mode. With a
   * GitHub sign-in the person (GitHub account number, login, name) is kept for the header whatever
   * the library makes of them. On a 0004 project user.id is the GitHub account number and the email
   * is empty (never show it), and organization is the one that is open on this computer: the one this
   * page was loaded with, whatever a later status says.
   */
  async function readSharedLibrary() {
    profile.sharedLibrary = null;
    profile.shared = false;
    profile.person = null;
    profile.organization = null;
    let status;
    try {
      const response = await profile.fetch('/api/shared-library', {
        cache: 'no-store',
        credentials: 'same-origin',
      });
      if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
        return;
      status = await response.json();
    } catch {
      return;
    }
    if (!status || typeof status !== 'object' || Array.isArray(status)) return;
    profile.sharedLibrary = status;
    profile.person = githubPerson(status);
    profile.organization = status.organization?.active ?? null;
    const user = status.user;
    const member =
      user &&
      typeof user === 'object' &&
      typeof user.id === 'string' &&
      user.id &&
      typeof user.email === 'string';
    if (status.active !== true || !member) return;
    profile.shared = true;
    profile.user = {
      id: user.id,
      name: typeof user.name === 'string' ? user.name : '',
      email: user.email,
    };
  }
  /** Says where reports are saved while an organization is open: not only on this computer. */
  function sayWhereReportsGo() {
    const name = profile.organization?.name;
    if (!name) return;
    const saved = `Reports are saved for ${name}, and everyone in ${name} sees them.`;
    for (const [id, text] of [
      ['repository-history-note', saved],
      ['settings-report-history', `Non-secret preferences are stored locally. ${saved}`],
    ]) {
      const node = document.getElementById(id);
      if (node) node.textContent = text;
    }
  }
  /**
   * Why there is no issue inbox while an organization is open, in the words of the server's refusal
   * (lib/routes/organization-integrations.cjs connectionsNotUsed), or ''.
   */
  profile.noTickets = () =>
    profile.organization
      ? `Threatlint cannot use the connections of ${profile.organization.name} for this yet, and does not use your own while it is open.`
      : '';
  /** The person's role in the open organization, and what it may do: the local server decides both. */
  async function readRole() {
    if (!profile.organization) return;
    whenParsed(sayWhereReportsGo);
    profile.role = profile.organization.role;
    try {
      const response = await profile.fetch('/api/access', { cache: 'no-store' });
      const access = response.ok ? await response.json() : null;
      if (!access?.permissions) return;
      profile.permissions = access.permissions;
      profile.explanation = access.explanation || '';
    } catch {
      // The controls stay as they are: the server still refuses what the role may not do.
    }
  }
  /** The person of a GitHub-mode status's stored sign-in: { githubId, login, name }, or null. */
  function githubPerson(status) {
    const person = status.method === 'github' ? status.person : null;
    if (!person || typeof person !== 'object' || !/^[1-9][0-9]{0,18}$/.test(person.githubId))
      return null;
    return {
      githubId: person.githubId,
      login: typeof person.login === 'string' ? person.login : '',
      name: typeof person.name === 'string' ? person.name : '',
    };
  }
  profile.sharedLibrary = null;
  profile.shared = false;
  profile.person = null;
  profile.organization = null;
  /**
   * What every request that starts work says: the organization whose name its start controls show, or
   * 'none', so that the local server refuses it when another window has opened another one since. {}
   * without organizations.
   */
  profile.startsFor = () => {
    const status = window.ThreatlintSharedLibrary?.status() ?? profile.sharedLibrary;
    return status?.schema === '0004'
      ? { organization: status.organization?.active?.id ?? 'none' }
      : {};
  };
  /** `npm start` without the per-launch secret: nothing here can work, so the boot stops. */
  function launchBlocked() {
    const blocked = launch()?.blocked;
    if (blocked) throw new Error(blocked.message);
  }
  profile.ready = (async () => {
    // A launch link's one-time token is exchanged for the secret before any other request.
    await launch()?.ready;
    // Native desktop is an individual local application, even when no network is available.
    if (window.threatlintDesktop) {
      identityResolved = true;
      await readSharedLibrary();
      await readRole();
      return;
    }
    // The Electron/local server has no auth endpoint and serves its app HTML instead.
    const response = await fetch('/auth/session', {
      cache: 'no-store',
      credentials: 'same-origin',
    });
    if (response.status === 401) {
      redirect();
      throw new Error('Sign in to continue.');
    }
    if (
      response.status === 404 ||
      !response.headers.get('content-type')?.includes('application/json')
    ) {
      identityResolved = true;
      await readSharedLibrary();
      launchBlocked();
      await readRole();
      return;
    }
    if (!response.ok) throw new Error('Your profile could not be loaded. Reload to try again.');
    const data = await response.json();
    if (!data.web || !data.user?.id)
      throw new Error('Your profile could not be loaded. Reload to try again.');
    profile.web = true;
    // The web portal signs in its own way: the per-launch secret never applies here.
    launch()?.disable?.();
    profile.user = data.user;
    profile.role = data.role || 'viewer';
    profile.permissions = data.permissions || {
      read: true,
      review: false,
      manageFindings: false,
      manageSettings: false,
      manageMembers: false,
    };
    profile.explanation = data.explanation || '';
    identityResolved = true;
    whenParsed(showIdentity);
    window.addEventListener('focus', () => profile.check().catch(() => {}));
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) profile.check().catch(() => {});
    });
    setInterval(() => profile.check().catch(() => {}), 60_000);
  })();
  // app.js handles a failed identity lookup without using unscoped browser data.
  profile.ready.catch(() => {});
  window.ThreatlintProfile = profile;
})();

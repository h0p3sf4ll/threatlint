'use strict';

// The Sources page: connected source accounts (live, and saved in Settings), the connect form,
// repository and branch browsing, and checkout into a shared workspace, moved verbatim from
// operations.js. listOnce and pageHidden are the parts of operations.js's view and pagehide
// handlers that touch only this page.
// - Reads at load: window.ThreatlintKernel (el, button, checkedPlainHttpsUrl),
//   window.ThreatlintPollerPager (its two pagers) and window.ThreatlintOperationsShared (status,
//   InputError, localError, SOURCE_ERRORS, api and the untrusted-text helpers). Without the
//   shared helpers it defines nothing, and operations.js names the script that did not load.
//   $ is this file's own getElementById alias.
// - Exposes window.ThreatlintSources, frozen { activateSaved, savedNotUsed }, assigned at load for
//   the pages that activate saved sources themselves (review-source.js, two-shell.js), and
//   window.ThreatlintSourcesPage, frozen { wire, providerChanged, syncSourceControls, listOnce,
//   pageHidden }, which only operations.js calls. It reads no runtime state or namespace.
(() => {
  const { el, button, checkedPlainHttpsUrl } = window.ThreatlintKernel;
  const shared = window.ThreatlintOperationsShared;
  if (!shared) return;
  const { SOURCE_ERRORS, InputError, status, localError, api, idOf, text, redactText } = shared;
  const $ = id => document.getElementById(id);
  const scm = {
    connections: [],
    connectionId: '',
    repositories: [],
    repository: null,
    branches: [],
    search: '',
    initialized: false,
    addingConnection: false,
    connecting: false,
    refreshing: false,
    checkout: false,
    connectionBusy: false,
  };
  // The latest repository or branch load wins; each list's page moves only when a page is kept.
  const repositoryPager = window.ThreatlintPollerPager.createPager();
  const branchPager = window.ThreatlintPollerPager.createPager();
  // Source connections and repository browsing.
  function connection(value) {
    if (!value || !idOf(value.id)) return null;
    return {
      id: idOf(value.id),
      provider: text(value.provider),
      label: redactText(value.label),
      account: redactText(value.account),
      host: redactText(value.host),
      // A saved source (Azure DevOps PAT or GitHub App) that is configured but not currently live is surfaced
      // as connected:false so the user sees it rather than it silently disappearing.
      connected: value.connected !== false,
      source: redactText(value.source),
      reason: redactText(value.reason),
      savedConnectionId: idOf(value.savedConnectionId),
      isDefault: value.isDefault === true,
    };
  }
  // Only live connections can be browsed; a saved-but-unconnected row has a synthetic id the runner rejects.
  function firstLiveId() {
    return scm.connections.find(item => item.connected !== false)?.id || '';
  }
  function sourceLocked() {
    return scm.checkout || scm.connecting || scm.connectionBusy;
  }
  function syncSourceControls() {
    const locked = sourceLocked();
    const firstConnection = scm.initialized && !scm.connections.length;
    const showForm = firstConnection || scm.addingConnection;
    $('scm-connection-form').hidden = !showForm;
    $('scm-connection-fields').disabled = locked || scm.refreshing || !showForm;
    const add = $('scm-add-connection');
    add.hidden = firstConnection;
    add.disabled = locked || scm.refreshing;
    add.setAttribute('aria-expanded', String(showForm));
    add.textContent = showForm ? 'Cancel' : 'Add new source';
    $('scm-refresh-connections').disabled = locked || scm.refreshing;
    $('scm-repository-search').disabled = locked || !scm.connectionId;
    $('scm-search').disabled = locked || !scm.connectionId;
    $('scm-repositories-more').hidden = !repositoryPager.hasMore;
    $('scm-repositories-more').disabled = locked || repositoryPager.busy;
    $('scm-branches-more').hidden = !branchPager.hasMore;
    $('scm-branches-more').disabled = locked || branchPager.busy;
    $('scm-branch').disabled = locked || branchPager.busy || !scm.branches.length;
    $('scm-checkout').disabled =
      locked || branchPager.busy || !scm.repository || !$('scm-branch').value;
    $('scm-checkout').textContent = scm.checkout
      ? 'Preparing checkout…'
      : 'Check out & open workspace →';
    $('scm-connect').textContent = scm.connecting ? 'Connecting…' : 'Connect source';
    const countPill = $('scm-repository-count');
    countPill.classList.toggle('is-running', repositoryPager.busy);
    countPill.textContent = repositoryPager.busy
      ? 'LOADING…'
      : scm.connectionId
        ? `${scm.repositories.length} LOADED`
        : 'NO CONNECTION';
    $('scm-repositories').setAttribute('aria-busy', String(repositoryPager.busy));
    $('scm-connections').setAttribute('aria-busy', String(scm.refreshing || scm.connectionBusy));
    for (const node of $('scm-connections').querySelectorAll('button')) node.disabled = locked;
    for (const node of $('scm-repositories').querySelectorAll('button')) node.disabled = locked;
  }
  const PROVIDER_NAMES = {
    github: 'GitHub',
    'azure-devops': 'Azure DevOps',
    bitbucket: 'Bitbucket Cloud',
    'bitbucket-server': 'Bitbucket Data Center',
    gitlab: 'GitLab',
  };
  const PROVIDER_MARKS = {
    github: ['GH', ''],
    'azure-devops': ['AZ', ' azure'],
    bitbucket: ['BB', ' bitbucket'],
    'bitbucket-server': ['BD', ' bitbucket'],
    gitlab: ['GL', ' gitlab'],
  };
  const TOKEN_NOTES = {
    gitlab:
      'Use a GitLab personal, group or project access token with the read_api and read_repository scopes, for this session only.',
  };
  const GITLAB_GROUP = /^[a-z0-9_][a-z0-9_.-]*(?:\/[a-z0-9_][a-z0-9_.-]*){0,19}$/i;
  function providerMark(provider) {
    // A GitHub Enterprise session, started from a saved Integrations connection, wears the GitHub mark.
    const [label, variant] =
      PROVIDER_MARKS[/^github-enterprise-/.test(provider) ? 'github' : provider] ||
      PROVIDER_MARKS['azure-devops'];
    return el('span', `scm-provider-mark${variant}`, label);
  }
  const HTTPS_SERVER_URL = /^https:\/\/[^\s/?#@]+(?:\/[^\s?#]*)?$/i;
  // The connect form's per-provider fields, in the order they are checked and sent, with the
  // request field each is sent as (requestField). Only the organization and base-URL fields are
  // reworded per provider; a hidden one keeps the wording of the provider named by hiddenWording.
  // The email field's label (which holds a hint span), note, placeholder and required attribute
  // stay as index.html writes them.
  const SOURCE_FORM_FIELDS = [
    {
      id: 'scm-organization',
      requestField: 'organization',
      container: 'scm-organization-field',
      label: 'scm-organization-label',
      note: 'scm-organization-note',
      hiddenWording: 'azure-devops',
    },
    { id: 'scm-email', requestField: 'email', container: 'scm-email-field' },
    {
      id: 'scm-base-url',
      requestField: 'baseUrl',
      container: 'scm-base-url-field',
      label: 'scm-base-url-label',
      note: 'scm-base-url-note',
      hiddenWording: 'bitbucket-server',
    },
  ];
  // The fields each SCM provider's connect form shows, checks and sends, by element id. A field a
  // provider does not list is hidden, disabled, never checked and never sent; mode 'required' sets
  // the required attribute, and an empty 'optional' field is neither checked nor sent. Which fields
  // are shown and required follows the server's SOURCE_MANAGER_CAPABILITIES, and
  // ui-sources-connect-form-invariants.test.cjs compares the two by value.
  const SOURCE_PROVIDER_FORMS = {
    github: {},
    'azure-devops': {
      'scm-organization': {
        mode: 'required',
        label: 'Azure DevOps organization',
        placeholder: 'your-organization',
        note: 'Organization name only, not a URL. For example: your-team.',
        valid: value => /^[a-z0-9][a-z0-9-]{0,99}$/i.test(value),
        message: 'Enter an Azure DevOps organization name, not a URL.',
      },
    },
    bitbucket: {
      'scm-organization': {
        mode: 'required',
        label: 'Bitbucket workspace',
        placeholder: 'your-workspace',
        note: 'Workspace ID only, not a URL: the part after bitbucket.org/. For example: your-team.',
        valid: value => /^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/i.test(value),
        message: 'Enter the Bitbucket workspace ID (the part after bitbucket.org/), not a URL.',
      },
      'scm-email': {
        mode: 'optional',
        valid: value => /^[^\s@:]+@[^\s@]+\.[a-z]{2,}$/i.test(value),
        message: 'Enter a valid Atlassian account email, or leave it empty for an access token.',
      },
    },
    'bitbucket-server': {
      'scm-base-url': {
        mode: 'required',
        label: 'Bitbucket Data Center URL',
        placeholder: 'https://bitbucket.example.com',
        note: 'The https:// address you open Bitbucket at, including any context path such as /bitbucket.',
        valid: value => HTTPS_SERVER_URL.test(value),
        message: 'Enter the https:// address of your Bitbucket Data Center server.',
      },
    },
    gitlab: {
      'scm-organization': {
        mode: 'optional',
        label: 'GitLab group (optional)',
        placeholder: 'group/subgroup',
        note: 'A group full path such as acme/platform lists only that group and its subgroups. Leave empty for every project you are a member of.',
        valid: value => value.length <= 255 && !value.includes('..') && GITLAB_GROUP.test(value),
        message:
          'Enter a GitLab group full path such as acme/platform, not a URL, or leave it empty.',
      },
      'scm-base-url': {
        mode: 'optional',
        label: 'GitLab URL (optional)',
        placeholder: 'https://gitlab.com',
        note: 'Leave empty for gitlab.com. For GitLab Self-Managed or Dedicated, the https:// address you open GitLab at, including any port or relative URL root such as /gitlab.',
        valid: value => HTTPS_SERVER_URL.test(value),
        message:
          'Enter the https:// address of your GitLab server, or leave it empty for gitlab.com.',
      },
    },
  };
  function providerChanged() {
    const provider = $('scm-provider').value;
    const form = SOURCE_PROVIDER_FORMS[provider] || {};
    for (const slot of SOURCE_FORM_FIELDS) {
      const field = form[slot.id];
      $(slot.container).hidden = !field;
      $(slot.id).disabled = !field;
      if (!slot.label) continue;
      $(slot.id).required = field?.mode === 'required';
      const wording = field || SOURCE_PROVIDER_FORMS[slot.hiddenWording][slot.id];
      $(slot.label).textContent = wording.label;
      $(slot.id).placeholder = wording.placeholder;
      $(slot.note).textContent = wording.note;
    }
    $('scm-token-note').textContent =
      TOKEN_NOTES[provider] || 'Use a token with repository read access for this session.';
    $('scm-token').value = '';
  }
  async function connectSource(event) {
    event.preventDefault();
    if ($('scm-connection-fields').disabled) return;
    const provider = $('scm-provider').value;
    const token = $('scm-token').value.trim();
    const form = SOURCE_PROVIDER_FORMS[provider] || {};
    // Only the fields this provider lists are read; a stale value in a hidden field is ignored.
    const fields = SOURCE_FORM_FIELDS.filter(slot => form[slot.id]).map(slot => ({
      slot,
      field: form[slot.id],
      value: $(slot.id).value.trim(),
    }));
    if (!token) {
      localError(new InputError('Enter a repository-read token.', 'scm-token'), 'scm-status');
      return;
    }
    for (const { slot, field, value } of fields) {
      if (!value && field.mode === 'optional') continue;
      if (!value || !field.valid(value)) {
        localError(new InputError(field.message, slot.id), 'scm-status');
        return;
      }
    }
    // The request carries provider and token, then each used, non-empty field in form order.
    const entered = fields
      .filter(({ value }) => value)
      .map(({ slot, value }) => [slot.requestField, value]);
    scm.connecting = true;
    $('scm-token').value = '';
    syncSourceControls();
    status('scm-status', 'Connecting to the selected source provider…', 'busy');
    try {
      const payload = await api('/api/scm/connections', {
        method: 'POST',
        body: { provider, token, ...Object.fromEntries(entered) },
      });
      const item = connection(payload);
      if (!item) throw new Error('Invalid connection.');
      // A reconnected saved source replaces its "not connected" row instead of appearing beside it.
      scm.connections = [
        ...scm.connections.filter(
          existing =>
            existing.id !== item.id &&
            !(
              existing.connected === false &&
              existing.provider === item.provider &&
              existing.account.toLowerCase() === item.account.toLowerCase()
            ),
        ),
        item,
      ];
      scm.initialized = true;
      scm.connecting = false;
      selectConnection(item.id, true);
    } catch (error) {
      // Only a catalogued, fixed client sentence is appended (for example a private Data Center or
      // GitLab address); server text, the generic transport sentence and local errors are not.
      const detail = Object.hasOwn(SOURCE_ERRORS, error?.code)
        ? ` ${SOURCE_ERRORS[error.code]}`
        : '';
      status(
        'scm-status',
        `The source connection was not accepted. Check the provider, organization, workspace or group, token permissions, and runner availability before retrying.${detail}`,
        'error',
      );
    } finally {
      $('scm-token').value = '';
      scm.connecting = false;
      syncSourceControls();
    }
  }
  function closeConnectionEntry() {
    scm.addingConnection = false;
    $('scm-organization').value = '';
    $('scm-email').value = '';
    $('scm-base-url').value = '';
    $('scm-token').value = '';
  }
  function openConnectionEntry(provider, organization = '') {
    scm.addingConnection = true;
    $('scm-provider').value = provider || 'github';
    providerChanged();
    if (provider === 'bitbucket-server')
      $('scm-base-url').value = organization ? `https://${organization}` : '';
    else if (provider === 'gitlab')
      $('scm-base-url').value =
        organization && organization !== 'gitlab.com' ? `https://${organization}` : '';
    else $('scm-organization').value = organization;
    syncSourceControls();
  }
  function liveConnectionRow(item) {
    const row = el('li', `scm-connection${item.id === scm.connectionId ? ' selected' : ''}`);
    const select = button('', 'scm-connection-select', () => selectConnection(item.id, true));
    select.setAttribute('aria-pressed', String(item.id === scm.connectionId));
    const copy = el('span', 'scm-connection-copy');
    copy.append(
      el('strong', '', item.label || PROVIDER_NAMES[item.provider] || 'Source'),
      el(
        'small',
        '',
        [...new Set([item.account, item.host].filter(Boolean))].join(' · ') || 'Session connection',
      ),
    );
    select.append(providerMark(item.provider), copy);
    row.append(
      select,
      button(
        '×',
        'icon-button',
        () => disconnect(item.id),
        `Disconnect ${item.label || item.account || 'source connection'}`,
      ),
    );
    return row;
  }
  // A configured-but-not-live source (saved PAT / GitHub App that could not be used) stays visible, marked and
  // non-selectable, with a Reconnect affordance — it never silently vanishes from the list.
  function savedConnectionRow(item) {
    const row = el('li', 'scm-connection saved');
    const info = el('span', 'scm-connection-select');
    const copy = el('span', 'scm-connection-copy');
    copy.append(
      el('strong', '', item.label || PROVIDER_NAMES[item.provider] || 'Source'),
      el(
        'small',
        '',
        `${item.source || 'Saved'} · not connected${item.reason ? ` — ${item.reason}` : ''}`,
      ),
    );
    info.append(providerMark(item.provider), copy);
    row.append(info);
    row.append(
      button(
        'Reconnect',
        'text-button scm-reconnect',
        () => reconnectSaved(item),
        `Reconnect ${item.label || item.account || 'saved source'}`,
      ),
    );
    return row;
  }
  async function reconnectSaved(item) {
    if (sourceLocked()) return;
    if (item.savedConnectionId) {
      void refreshConnections();
      return;
    }
    if (item.source === 'GitHub App') {
      scm.connectionBusy = true;
      syncSourceControls();
      try {
        await api('/api/scm/reconnect', { method: 'POST', body: { provider: 'github' } });
        scm.connectionBusy = false;
        await refreshConnections();
        if (
          scm.connections.some(value => value.source === 'GitHub App' && value.connected === false)
        ) {
          status(
            'scm-status',
            'The saved GitHub App could not connect. Open GitHub App settings below to check its installation and private key.',
            'error',
          );
        }
      } catch {
        status(
          'scm-status',
          'The saved GitHub App could not reconnect. Open GitHub App settings below to check its configuration.',
          'error',
        );
      } finally {
        scm.connectionBusy = false;
        syncSourceControls();
      }
      return;
    }
    openConnectionEntry(item.provider, item.provider === 'github' ? '' : item.account);
    $('scm-token').focus();
    status('scm-status', `Enter a new token to reconnect ${item.label || item.account}.`);
  }
  function renderConnections() {
    const list = $('scm-connections');
    list.replaceChildren();
    for (const item of scm.connections)
      list.append(item.connected === false ? savedConnectionRow(item) : liveConnectionRow(item));
    if (!scm.connections.length)
      list.append(el('li', 'operations-empty-note', 'No connected accounts yet.'));
    const liveCount = scm.connections.filter(item => item.connected !== false).length;
    const state = $('scm-connect-state');
    state.hidden = !liveCount;
    if (liveCount) state.textContent = `${liveCount} CONNECTED`;
    syncSourceControls();
  }
  /** What there is to connect while an organization is open in this page and none of its sources is, else ''. */
  function savedNotUsed() {
    const open = window.ThreatlintProfile?.organization;
    return open
      ? `No source of ${open.name} is connected. An administrator can add one or check its token in Settings → Integrations. To connect for this session, enter a token.`
      : '';
  }
  async function namedSourceConnections() {
    const saved = await api('/api/management/connections');
    if (!Array.isArray(saved.connections)) throw new Error('Invalid saved connections.');
    // While an organization is open these are its connections; one without a token cannot connect.
    const sources = saved.connections.filter(
      item =>
        item.kind === 'scm' &&
        item.enabled !== false &&
        (!saved.organization || item.secrets.length > 0),
    );
    sources.sort((a, b) => Number(b.isDefault === true) - Number(a.isDefault === true));
    const results = [];
    for (const item of sources) {
      const metadata = {
        savedConnectionId: item.id,
        isDefault: item.isDefault === true,
        source: 'Saved in Settings',
      };
      const notConnected = {
        ...metadata,
        id: `settings:${item.id}`,
        provider: item.provider,
        account: item.organization || '',
        label: item.name,
        connected: false,
        reason:
          'Could not connect. Check this connection’s token and permissions in Settings, then retry.',
      };
      try {
        // The server resolves the encrypted token; browser code only supplies the saved record ID.
        const activated = await api(
          `/api/management/connections/${encodeURIComponent(item.id)}/activate`,
          { method: 'POST', body: {} },
        );
        const live = connection(activated.connection);
        if (!live) throw new Error('Invalid saved source.');
        results.push({ ...live, ...metadata, label: item.name || live.label });
      } catch {
        results.push(notConnected);
      }
    }
    return results;
  }
  // Other pages (the *-Shell fleet scan) activate Settings' saved sources the same way before listing
  // live connections; session connections are memory-only and empty after a profile restart.
  // savedNotUsed() says why there are none of them while an organization is open.
  window.ThreatlintSources = Object.freeze({ activateSaved: namedSourceConnections, savedNotUsed });
  async function refreshConnections(preferredId) {
    if (typeof preferredId === 'string') scm.preferredConnectionId = preferredId;
    if (scm.refreshing || sourceLocked()) return;
    // Listing them asks each source with its credential.
    if (window.ThreatlintProfile?.permissions?.review === false) return;
    scm.refreshing = true;
    syncSourceControls();
    status('scm-status', 'Loading session connections…', 'busy');
    try {
      const named = await namedSourceConnections();
      const payload = await api('/api/scm/connections');
      if (!Array.isArray(payload)) throw new Error('Invalid connections.');
      const runtime = payload.map(connection).filter(Boolean);
      // Prefer Settings' named records over legacy degraded placeholders for the same organization.
      scm.connections = [
        ...named,
        ...runtime.filter(
          item =>
            !named.some(
              saved =>
                saved.id === item.id ||
                (item.connected === false &&
                  saved.provider === item.provider &&
                  saved.account.toLowerCase() === item.account.toLowerCase()),
            ),
        ),
      ];
      scm.initialized = true;
      const selected = scm.connections.some(
        item => item.id === scm.connectionId && item.connected !== false,
      );
      renderConnections();
      const preferred = scm.connections.find(
        item => item.id === scm.preferredConnectionId && item.connected !== false,
      );
      const liveId =
        preferred?.id ||
        scm.connections.find(item => item.isDefault && item.connected !== false)?.id ||
        firstLiveId();
      scm.preferredConnectionId = '';
      const unconnected = scm.connections.filter(item => item.connected === false).length;
      if (!selected || preferred) selectConnection(liveId);
      else status('scm-status', 'Session connections refreshed. Select a repository to continue.');
      if (!scm.connections.length)
        status('scm-status', savedNotUsed() || 'Connect a source to browse repositories.');
      // Without a live connection nothing else replaces the busy "Loading…" status, so always settle it here.
      else if (!liveId)
        status(
          'scm-status',
          savedNotUsed() ||
            `${unconnected} saved source${unconnected === 1 ? '' : 's'} could not connect. Check the saved token and permissions in Settings, then use Reconnect under Connected accounts.`,
          savedNotUsed() ? '' : 'error',
        );
    } catch {
      status(
        'scm-status',
        'Source connections could not be loaded. The local runner may not support source connections yet; use Refresh to retry.',
        'error',
      );
    } finally {
      scm.refreshing = false;
      syncSourceControls();
    }
  }
  async function disconnect(id) {
    if (sourceLocked()) return;
    scm.connectionBusy = true;
    syncSourceControls();
    try {
      await api(`/api/scm/connections/${encodeURIComponent(id)}`, { method: 'DELETE' });
      scm.connections = scm.connections.filter(item => item.id !== id);
      scm.connectionBusy = false;
      if (scm.connectionId === id) selectConnection(firstLiveId());
      renderConnections();
      status('scm-status', 'Source disconnected. Its existing checkout, if any, was not removed.');
    } catch {
      status(
        'scm-status',
        'The source could not be disconnected. Refresh the connections and try again.',
        'error',
      );
    } finally {
      scm.connectionBusy = false;
      syncSourceControls();
    }
  }
  function clearBranches() {
    branchPager.reset();
    scm.branches = [];
    const option = el('option', '', 'Choose a repository first');
    option.value = '';
    $('scm-branch').replaceChildren(option);
    $('scm-selection').textContent = 'Select a repository to load its branches.';
  }
  function selectConnection(id, focus = false) {
    if (sourceLocked()) return;
    if (id) closeConnectionEntry();
    repositoryPager.reset();
    scm.connectionId = id;
    scm.repositories = [];
    scm.repository = null;
    scm.search = '';
    $('scm-repository-search').value = '';
    clearBranches();
    renderConnections();
    renderRepositories();
    if (focus) $('scm-connections').querySelector('.selected .scm-connection-select')?.focus();
    if (id) void loadRepositories(false);
    else syncSourceControls();
  }
  function repositoryLink(repository) {
    const href = checkedPlainHttpsUrl(repository.webUrl);
    if (!href) return null;
    const link = el('a', 'scm-repository-link', '↗');
    link.href = href;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.referrerPolicy = 'no-referrer';
    link.setAttribute(
      'aria-label',
      `Open ${repository.fullName || repository.name} on its source provider`,
    );
    return link;
  }
  function repositoryRow(repository) {
    const selected = repository.id === scm.repository?.id;
    const row = el('li', `scm-repository${selected ? ' selected' : ''}`);
    const choose = button('', 'scm-repository-select', () => selectRepository(repository));
    choose.setAttribute('aria-pressed', String(selected));
    const copy = el('span', 'scm-repository-copy');
    copy.append(el('strong', '', repository.name), el('small', '', repository.fullName));
    choose.append(
      el('span', 'scm-repository-symbol', '⑂'),
      copy,
      el('span', 'scm-repository-check', selected ? '✓' : '→'),
    );
    row.append(choose);
    const link = repositoryLink(repository);
    if (link) row.append(link);
    return row;
  }
  function repositoriesEmptyState() {
    let heading = 'Source, without the copy-paste.';
    if (repositoryPager.busy) heading = 'Loading connected source…';
    else if (scm.connectionId) heading = 'No repositories in this view.';
    const empty = el('li', 'operations-empty-state');
    empty.append(
      el('span', 'operations-empty-symbol', '⑂'),
      el('h3', '', heading),
      el(
        'p',
        '',
        scm.connectionId
          ? 'Search by repository name. Access is limited to the selected connection’s permissions.'
          : 'Select a connected account to browse its repositories and branches.',
      ),
    );
    return empty;
  }
  function renderRepositories() {
    const list = $('scm-repositories');
    list.replaceChildren(...scm.repositories.map(repositoryRow));
    if (!scm.repositories.length) list.append(repositoriesEmptyState());
    syncSourceControls(); // owns the repository-count pill (LOADING / N LOADED / NO CONNECTION)
  }
  function repositoryItem(item) {
    return {
      id: idOf(item.id),
      name: redactText(item.name),
      fullName: redactText(item.fullName),
      defaultBranch: text(item.defaultBranch),
      webUrl: text(item.webUrl),
    };
  }
  function pageOf(payload, requested) {
    return Number.isInteger(payload.page) && payload.page >= 1 ? payload.page : requested;
  }
  function preferredBranch(previous, defaultBranch) {
    if (scm.branches.includes(previous)) return previous;
    if (scm.branches.includes(defaultBranch)) return defaultBranch;
    return scm.branches[0] || '';
  }
  function branchOptions() {
    const options = scm.branches.map(name => {
      const option = el('option', '', name);
      option.value = name;
      return option;
    });
    if (!options.length) {
      const option = el('option', '', 'No branches returned');
      option.value = '';
      options.push(option);
    }
    return options;
  }
  function resetRepositories() {
    scm.repositories = [];
    scm.repository = null;
    clearBranches();
  }
  function applyRepositoryPage(payload, append, page) {
    if (!Array.isArray(payload?.repositories)) throw new Error('Invalid repositories.');
    const items = payload.repositories.filter(item => item && idOf(item.id)).map(repositoryItem);
    const existing = append ? scm.repositories : [];
    scm.repositories = [...new Map([...existing, ...items].map(item => [item.id, item])).values()];
    repositoryPager.commit(pageOf(payload, page), payload.hasMore === true);
  }
  function applyBranchPage(payload, append, page) {
    if (!Array.isArray(payload?.branches)) throw new Error('Invalid branches.');
    const existing = append ? scm.branches : [];
    scm.branches = [
      ...new Set([...existing, ...payload.branches.map(item => text(item?.name)).filter(Boolean)]),
    ];
    branchPager.commit(pageOf(payload, page), payload.hasMore === true);
  }
  // A superseded load resolves { stale: true } and changes nothing. pagehide's abort() leaves a load
  // current, so its AbortError skips the error text and the finally still clears the busy state.
  async function loadRepositories(append) {
    if (!scm.connectionId || sourceLocked()) return;
    const connectionId = scm.connectionId;
    if (!append) repositoryPager.reset(); // hides More until a page of the new list is kept
    let loaded;
    try {
      loaded = await repositoryPager.load(append, (page, signal) => {
        if (!append) resetRepositories();
        renderRepositories();
        status('scm-status', 'Loading repositories from the selected connection…', 'busy');
        const query = new URLSearchParams({ search: scm.search, page: String(page) });
        return api(
          `/api/scm/connections/${encodeURIComponent(connectionId)}/repositories?${query}`,
          { signal },
        );
      });
      if (loaded.stale) return;
      applyRepositoryPage(loaded.payload, append, loaded.page);
      renderRepositories();
      status(
        'scm-status',
        scm.repositories.length
          ? 'Repositories loaded. Select one to inspect its branches.'
          : 'No repositories matched. Try a different search or connection.',
      );
    } catch (error) {
      if (error.name !== 'AbortError')
        status(
          'scm-status',
          'Repositories could not be loaded. Check the connection or search again.',
          'error',
        );
    } finally {
      if (!loaded?.stale) renderRepositories();
    }
  }
  function selectRepository(repository) {
    if (sourceLocked()) return;
    scm.repository = repository;
    clearBranches();
    renderRepositories();
    $('scm-selection').textContent = repository.fullName || repository.name;
    void loadBranches(false);
  }
  async function loadBranches(append) {
    if (!scm.connectionId || !scm.repository || sourceLocked()) return;
    const connectionId = scm.connectionId,
      repository = scm.repository;
    const previous = append ? $('scm-branch').value : '';
    let loaded;
    try {
      loaded = await branchPager.load(append, (page, signal) => {
        syncSourceControls();
        status('scm-status', 'Loading repository branches…', 'busy');
        const query = new URLSearchParams({ repositoryId: repository.id, page: String(page) });
        return api(`/api/scm/connections/${encodeURIComponent(connectionId)}/branches?${query}`, {
          signal,
        });
      });
      if (loaded.stale) return;
      applyBranchPage(loaded.payload, append, loaded.page);
      $('scm-branch').replaceChildren(...branchOptions());
      $('scm-branch').value = preferredBranch(previous, repository.defaultBranch);
      status(
        'scm-status',
        scm.branches.length
          ? 'Branch selection ready. Checkout happens only when you choose to open the workspace.'
          : 'No branches returned for this repository.',
      );
    } catch (error) {
      if (error.name !== 'AbortError')
        status(
          'scm-status',
          'Branches could not be loaded. Select the repository again to retry.',
          'error',
        );
    } finally {
      if (!loaded?.stale) syncSourceControls();
    }
  }
  async function checkout() {
    if (sourceLocked() || !scm.repository || !$('scm-branch').value) return;
    const body = {
      connectionId: scm.connectionId,
      repositoryId: scm.repository.id,
      branch: $('scm-branch').value,
    };
    scm.checkout = true;
    syncSourceControls();
    status('scm-status', 'Preparing a local checkout. This can take a moment…', 'busy');
    try {
      const payload = await api('/api/scm/checkout', { method: 'POST', body });
      if (!idOf(payload?.sessionId) || typeof payload.repoPath !== 'string' || !payload.repoPath)
        throw new Error('Invalid checkout.');
      $('scm-checkout-detail').textContent =
        `Checkout ready · ${redactText(payload.repoPath)} · branch ${body.branch}${payload.provenance?.commit ? ` · commit ${payload.provenance.commit}` : ''}`;
      // Bubbles to both document and window listeners; the parent opens the shared session.
      document.dispatchEvent(
        new CustomEvent('threatlint:workspace', {
          bubbles: true,
          detail: { sessionId: payload.sessionId, repoPath: payload.repoPath },
        }),
      );
      status(
        'scm-status',
        'Checkout ready. A shared-workspace handoff was requested; specialist reviews still require an explicit run.',
      );
    } catch (error) {
      status(
        'scm-status',
        SOURCE_ERRORS[error.code] ||
          'The checkout was not acknowledged. Check repository access and the local runner before retrying.',
        'error',
      );
    } finally {
      scm.checkout = false;
      syncSourceControls();
    }
  }
  function wireSources() {
    document.addEventListener('threatlint:source-activated', event => {
      void refreshConnections(event.detail?.connectionId);
    });
    // The desktop asked no source while nobody was signed in (shared-library.js), and an organization's
    // sources were disconnected at the sign-out: what was listed before is listed again once it shows.
    document.addEventListener('threatlint:signed-in', () => {
      scm.initialized = false;
      if (!$('view-sources').hidden) listOnce();
    });
    $('scm-add-connection').addEventListener('click', () => {
      if (scm.addingConnection) {
        closeConnectionEntry();
        syncSourceControls();
      } else {
        openConnectionEntry(scm.connections.find(item => item.id === scm.connectionId)?.provider);
        $('scm-provider').focus();
      }
    });
    $('scm-github-app-settings').addEventListener('click', () => {
      document.dispatchEvent(
        new CustomEvent('threatlint:settings-open', { detail: { section: 'github-app' } }),
      );
    });
    $('scm-provider').addEventListener('change', providerChanged);
    $('scm-connection-form').addEventListener('submit', connectSource);
    $('scm-refresh-connections').addEventListener('click', refreshConnections);
    $('scm-repository-search-form').addEventListener('submit', event => {
      event.preventDefault();
      scm.search = $('scm-repository-search').value.trim();
      void loadRepositories(false);
    });
    $('scm-repositories-more').addEventListener('click', () => {
      if (!repositoryPager.busy) void loadRepositories(true);
    });
    $('scm-branches-more').addEventListener('click', () => {
      if (!branchPager.busy) void loadBranches(true);
    });
    $('scm-branch').addEventListener('change', syncSourceControls);
    $('scm-checkout').addEventListener('click', checkout);
  }
  // operations.js lists the connections the first time Sources is shown, and the first after a sign-in.
  function listOnce() {
    if (!scm.initialized && !scm.refreshing) void refreshConnections();
  }
  // operations.js calls this on pagehide, after stopping the runtime poll.
  function pageHidden() {
    repositoryPager.abort();
    branchPager.abort();
    $('scm-token').value = '';
  }
  window.ThreatlintSourcesPage = Object.freeze({
    wire: wireSources,
    providerChanged,
    syncSourceControls,
    listOnce,
    pageHidden,
  });
})();

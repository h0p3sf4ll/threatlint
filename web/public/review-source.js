'use strict';

/**
 * Repository and branch selection where a review runs (Review code and Security scan), so nobody leaves the page
 * to choose source. Pick a connected account, a repository and one or more branches, or reuse recent workspaces.
 * Each branch is checked out pinned to its commit and becomes one review target. app.js owns the selection: it is
 * shared by every review type and remembered across visits. Accounts are added in Settings → Integrations.
 *
 * Events: dispatches threatlint:review-targets { sessionIds, replace } and threatlint:choose-repository (local
 * folder); listens to threatlint:context { targets, workspaces, running }.
 */
(() => {
  const { el, button } = window.ThreatlintKernel;
  const MAX_TARGETS = 10;
  const PROVIDERS = {
    github: 'GitHub',
    gitlab: 'GitLab',
    'azure-devops': 'Azure DevOps',
    bitbucket: 'Bitbucket Cloud',
    'bitbucket-server': 'Bitbucket Data Center',
  };
  const LAST_CONNECTION = 'threatlint.review-source.connection.v1';
  const storage = () => window.ThreatlintProfile?.storage || window.localStorage;

  // ── Pure helpers (exported for tests) ──
  /** Settings' named connections first; runtime connections that duplicate one (or its degraded placeholder) are dropped. */
  function mergeConnections(named, runtime) {
    return [
      ...named,
      ...runtime.filter(
        item =>
          !named.some(
            saved =>
              saved.id === item.id ||
              (item.connected === false &&
                saved.provider === item.provider &&
                String(saved.account || '').toLowerCase() ===
                  String(item.account || '').toLowerCase()),
          ),
      ),
    ];
  }
  function connectionLabel(item) {
    return (
      item.label || [PROVIDERS[item.provider] || 'Source', item.account].filter(Boolean).join(' · ')
    );
  }
  function folderName(repoPath) {
    return (
      String(repoPath || '')
        .split(/[\\/]/)
        .filter(Boolean)
        .pop() || 'Local folder'
    );
  }
  /** What a review target is called on screen: repository and branch for a checkout, folder for a local working tree. */
  function describeTarget(session) {
    const source = session?.provenance;
    if (source?.repository) {
      return {
        title: source.repository,
        detail: [
          PROVIDERS[source.provider] || source.provider,
          `branch ${source.branch}`,
          source.commit ? `commit ${String(source.commit).slice(0, 12)}` : '',
        ]
          .filter(Boolean)
          .join(' · '),
      };
    }
    return {
      title: folderName(session?.repoPath),
      detail: 'Local working tree · includes uncommitted changes',
    };
  }
  /** The same repository and branch on the same provider (an older checkout of a target being re-added). */
  function sameSource(a, b) {
    const x = a?.provenance,
      y = b?.provenance;
    return (
      !!(x?.repository && y?.repository) &&
      x.provider === y.provider &&
      x.repository === y.repository &&
      x.branch === y.branch
    );
  }
  /** Targets after adding sessions: a re-added repository/branch replaces its older checkout; at most MAX_TARGETS. */
  function addTargets(current, added) {
    const kept = current.filter(
      target => !added.some(item => item.id === target.id || sameSource(item, target)),
    );
    return [...kept, ...added].slice(0, MAX_TARGETS);
  }

  // ── DOM ──
  async function api(path, { method = 'GET', body, signal } = {}) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(path, {
      method,
      signal,
      cache: 'no-store',
      credentials: 'same-origin',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      headers: {
        Accept: 'application/json',
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const payload = response.status === 204 ? null : await response.json().catch(() => null);
    if (!response.ok)
      throw new Error(
        typeof payload?.error === 'string'
          ? payload.error
          : 'The local runner could not complete this request.',
      );
    return payload;
  }
  const emit = (name, detail) => document.dispatchEvent(new CustomEvent(name, { detail }));
  /**
   * Whether this page loaded on the desktop with nobody signed in, who has not signed in since
   * (threatlint:signed-in, shared-library.js). The local server asks no source with a saved
   * credential before that (lib/permissions.cjs), so the accounts are listed then. A status that
   * could not be read says nothing about it, so the picker asks and the server decides.
   */
  let signedIn = false;
  const signInDue = () => {
    const status = window.ThreatlintProfile?.sharedLibrary;
    return Boolean(window.threatlintDesktop && status && !signedIn && status.state !== 'signed_in');
  };

  let context = { targets: [], workspaces: [], running: false };
  const shared = { connections: null, loading: null };
  /** Live and saved connections, loaded once per page and on demand; Settings' saved records are activated here. */
  function loadConnections(force = false) {
    if (window.ThreatlintProfile?.permissions?.review === false || signInDue())
      return Promise.resolve([]);
    if (shared.loading && !force) return shared.loading;
    shared.loading = (async () => {
      let named = [];
      try {
        named = (await window.ThreatlintSources?.activateSaved?.()) || [];
      } catch {
        named = [];
      }
      const runtime = await api('/api/scm/connections');
      shared.connections = mergeConnections(named, Array.isArray(runtime) ? runtime : []);
      return shared.connections;
    })();
    shared.loading.catch(() => {
      shared.loading = null;
    });
    return shared.loading;
  }

  function mount(root, { multiple }) {
    const ui = {
      heading: el('div', 'review-source-heading'),
      title: el('h3', '', 'Repository & branch'),
      count: el('span', 'review-source-count'),
      targets: el('ul', 'review-source-targets'),
      empty: el('p', 'small subtle review-source-empty'),
      actions: el('div', 'review-source-actions'),
      picker: el('div', 'review-source-picker'),
      status: el('p', 'small subtle review-source-status'),
    };
    ui.title.id = `${root.id}-title`;
    root.setAttribute('aria-labelledby', ui.title.id);
    ui.heading.append(ui.title, ui.count);
    ui.status.setAttribute('aria-live', 'polite');
    const toggle = button(
      multiple ? '＋ Add repository or branch' : 'Change repository or branch',
      'button secondary small-button review-source-toggle',
      () => setOpen(!state.open),
    );
    toggle.setAttribute('aria-expanded', 'false');
    const clear = button('Clear', 'text-button review-source-clear', () =>
      emit('threatlint:review-targets', { sessionIds: [], replace: true }),
    );
    ui.actions.append(toggle, ...(multiple ? [clear] : []));
    const note = el(
      'p',
      'micro subtle',
      'Each branch is checked out at its latest commit and pinned for the review. Local folders use the current working tree.',
    );
    root.replaceChildren(ui.heading, ui.targets, ui.empty, ui.actions, ui.picker, note);

    const state = {
      open: false,
      opened: false,
      connectionId: '',
      repositories: [],
      repoPage: 0,
      repoMore: false,
      search: '',
      repository: null,
      branches: [],
      branchPage: 0,
      branchMore: false,
      checked: new Set(),
      recent: new Set(),
      busy: false,
      version: 0,
    };

    // Picker controls, built once.
    const sourceLabel = el('label', 'review-source-field', 'Source');
    const sourceSelect = el('select');
    sourceSelect.className = 'review-source-connection';
    sourceLabel.append(sourceSelect);
    const refresh = button(
      '↻',
      'icon-button review-source-refresh',
      () => void refreshConnections(true),
      'Refresh connected accounts',
    );
    const sourceRow = el('div', 'review-source-row');
    sourceRow.append(sourceLabel, refresh);
    const setup = el('div', 'review-source-setup');
    const repoSection = el('div', 'review-source-section');
    const search = el('input');
    search.type = 'search';
    search.placeholder = 'Search repositories';
    search.autocomplete = 'off';
    search.setAttribute('aria-label', 'Search repositories');
    const repoList = el('ul', 'review-source-list');
    repoList.setAttribute('aria-label', 'Repositories');
    const repoMore = button(
      'Load more repositories',
      'text-button',
      () => void loadRepositories(true),
    );
    repoSection.append(search, repoList, repoMore);
    const branchSection = el('fieldset', 'review-source-section review-source-branches');
    const branchLegend = el('legend', '', multiple ? 'Branches · choose one or more' : 'Branch');
    const branchFilter = el('input');
    branchFilter.type = 'search';
    branchFilter.placeholder = 'Filter branches';
    branchFilter.autocomplete = 'off';
    branchFilter.setAttribute('aria-label', 'Filter branches');
    const branchList = el('ul', 'review-source-list');
    const branchMore = button('Load more branches', 'text-button', () => void loadBranches(true));
    branchSection.append(branchLegend, branchFilter, branchList, branchMore);
    const recentSection = el('fieldset', 'review-source-section');
    const recentList = el('ul', 'review-source-list');
    recentSection.append(
      el('legend', '', multiple ? 'Recent workspaces · choose one or more' : 'Recent workspaces'),
      recentList,
    );
    const use = button('', 'button primary small-button', () => void apply());
    const cancel = button('Cancel', 'button secondary small-button', () => setOpen(false));
    const footer = el('div', 'review-source-footer');
    footer.append(use, cancel);
    ui.picker.append(
      sourceRow,
      setup,
      repoSection,
      branchSection,
      recentSection,
      footer,
      ui.status,
    );
    ui.picker.hidden = true;

    let searchTimer;
    search.addEventListener('input', () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.search = search.value.trim();
        void loadRepositories(false);
      }, 300);
    });
    branchFilter.addEventListener('input', renderBranches);
    sourceSelect.addEventListener('change', () => chooseSource(sourceSelect.value));

    const locked = () =>
      context.running || state.busy || window.ThreatlintProfile?.permissions?.review === false;
    const status = (text, error = false) => {
      ui.status.textContent = text;
      ui.status.classList.toggle('form-error', error);
    };
    function remember(connection) {
      try {
        storage().setItem(
          LAST_CONNECTION,
          JSON.stringify({
            id: connection.id,
            savedConnectionId: connection.savedConnectionId || '',
            provider: connection.provider,
            account: connection.account || '',
          }),
        );
      } catch {
        /* optional */
      }
    }
    function preferredConnection(live) {
      let last = null;
      try {
        last = JSON.parse(storage().getItem(LAST_CONNECTION) || 'null');
      } catch {
        last = null;
      }
      return (
        live.find(
          item =>
            last &&
            (item.id === last.id ||
              (last.savedConnectionId && item.savedConnectionId === last.savedConnectionId)),
        ) ||
        live.find(
          item =>
            last && item.provider === last.provider && String(item.account || '') === last.account,
        ) ||
        live.find(item => item.isDefault) ||
        live[0] ||
        null
      );
    }

    function setOpen(open) {
      if (open && locked()) return;
      state.open = open;
      ui.picker.hidden = !open;
      toggle.setAttribute('aria-expanded', String(open));
      if (open && !state.opened) {
        state.opened = true;
        void refreshConnections(false);
      }
      render();
      if (open) (sourceSelect.disabled ? search : sourceSelect).focus({ preventScroll: true });
    }

    async function refreshConnections(force) {
      status('Loading connected accounts…');
      try {
        await loadConnections(force);
      } catch {
        status(
          'Connected accounts could not be loaded. Check the local runner, then refresh.',
          true,
        );
      }
      renderSources();
      const live = (shared.connections || []).filter(item => item.connected !== false);
      if (live.some(item => item.id === state.connectionId)) {
        status('');
        return;
      }
      const preferred = preferredConnection(live);
      chooseSource(
        preferred ? `connection:${preferred.id}` : context.workspaces.length ? 'recent' : '',
      );
    }
    function renderSources() {
      const connections = shared.connections || [];
      const options = [];
      const live = connections.filter(item => item.connected !== false),
        offline = connections.filter(item => item.connected === false);
      if (live.length) {
        const group = el('optgroup');
        group.label = 'Connected accounts';
        for (const item of live) {
          const option = el('option', '', connectionLabel(item));
          option.value = `connection:${item.id}`;
          group.append(option);
        }
        options.push(group);
      }
      if (offline.length) {
        const group = el('optgroup');
        group.label = 'Not connected';
        for (const item of offline) {
          const option = el(
            'option',
            '',
            `${connectionLabel(item)} — ${item.reason || 'not connected'}`,
          );
          option.disabled = true;
          option.value = '';
          group.append(option);
        }
        options.push(group);
      }
      const other = el('optgroup');
      other.label = 'Other';
      if (context.workspaces.length) {
        const option = el('option', '', `Recent workspaces (${context.workspaces.length})`);
        option.value = 'recent';
        other.append(option);
      }
      const local = el('option', '', 'Local folder…');
      local.value = 'local';
      other.append(local);
      options.push(other);
      if (!live.length && !context.workspaces.length) {
        const none = el('option', '', 'No connected account');
        none.value = '';
        options.unshift(none);
      }
      sourceSelect.replaceChildren(...options);
      sourceSelect.value = state.connectionId
        ? `connection:${state.connectionId}`
        : state.source || '';
      setup.replaceChildren();
      if (!live.length) {
        const notUsed = window.ThreatlintSources?.savedNotUsed?.();
        const message = el(
          'p',
          'small',
          notUsed
            ? `${notUsed} You can still review a local folder.`
            : offline.length
              ? 'Your saved source accounts could not connect. Check their tokens in Settings → Integrations, then refresh.'
              : `No source control account is connected yet. Add GitHub, GitLab, Azure DevOps or Bitbucket in Settings → Integrations, then refresh. You can still review a local folder${context.workspaces.length ? ' or a recent workspace' : ''}.`,
        );
        setup.append(
          message,
          notUsed
            ? button('Open Connect source', 'button secondary small-button', () =>
                emit('threatlint:navigate', { view: 'sources' }),
              )
            : button('Open Settings → Integrations', 'button secondary small-button', () =>
                emit('threatlint:settings-open', { section: 'integrations' }),
              ),
        );
      }
    }

    function chooseSource(value) {
      if (value === 'local') {
        sourceSelect.value = state.connectionId
          ? `connection:${state.connectionId}`
          : state.source || '';
        emit('threatlint:choose-repository', { add: multiple });
        return;
      }
      state.version += 1;
      state.source = value.startsWith('connection:') ? 'connection' : value;
      state.connectionId = value.startsWith('connection:') ? value.slice('connection:'.length) : '';
      state.repositories = [];
      state.repository = null;
      state.repoPage = 0;
      state.repoMore = false;
      state.search = '';
      search.value = '';
      state.branches = [];
      state.checked.clear();
      state.recent.clear();
      sourceSelect.value = value;
      const connection = (shared.connections || []).find(item => item.id === state.connectionId);
      if (connection) {
        remember(connection);
        void loadRepositories(false);
      } else
        status(
          state.source === 'recent'
            ? 'Choose recent workspaces to review again. Their checkout commits stay pinned.'
            : '',
        );
      render();
    }

    async function loadRepositories(append) {
      if (!state.connectionId) return;
      const version = ++state.version,
        page = append ? state.repoPage + 1 : 1,
        connectionId = state.connectionId;
      if (!append) {
        state.repositories = [];
        state.repository = null;
        state.branches = [];
        state.checked.clear();
      }
      status('Loading repositories…');
      render();
      try {
        const query = new URLSearchParams({
          page: String(page),
          ...(state.search ? { search: state.search } : {}),
        });
        const payload = await api(
          `/api/scm/connections/${encodeURIComponent(connectionId)}/repositories?${query}`,
        );
        if (version !== state.version) return;
        const items = Array.isArray(payload?.repositories)
          ? payload.repositories.filter(item => item && typeof item.id === 'string')
          : [];
        state.repositories = append
          ? [
              ...state.repositories,
              ...items.filter(item => !state.repositories.some(known => known.id === item.id)),
            ]
          : items;
        state.repoPage = page;
        state.repoMore = payload?.hasMore === true;
        status(
          state.repositories.length
            ? 'Choose a repository.'
            : 'No repositories matched. Try another search or account.',
        );
      } catch (error) {
        if (version === state.version) status(error.message, true);
      }
      render();
    }
    function chooseRepository(repository) {
      if (locked()) return;
      state.repository = repository;
      state.branches = [];
      state.branchPage = 0;
      state.branchMore = false;
      state.checked.clear();
      branchFilter.value = '';
      void loadBranches(false);
    }
    async function loadBranches(append) {
      const repository = state.repository;
      if (!repository || !state.connectionId) return;
      const version = ++state.version,
        page = append ? state.branchPage + 1 : 1;
      status('Loading branches…');
      render();
      try {
        const query = new URLSearchParams({ repositoryId: repository.id, page: String(page) });
        const payload = await api(
          `/api/scm/connections/${encodeURIComponent(state.connectionId)}/branches?${query}`,
        );
        if (version !== state.version) return;
        const names = (Array.isArray(payload?.branches) ? payload.branches : [])
          .map(item => item?.name)
          .filter(name => typeof name === 'string' && name);
        state.branches = [...new Set([...(append ? state.branches : []), ...names])];
        state.branchPage = page;
        state.branchMore = payload?.hasMore === true;
        if (!append && !state.checked.size) {
          const preferred = state.branches.includes(repository.defaultBranch)
            ? repository.defaultBranch
            : state.branches[0];
          if (preferred) state.checked.add(preferred);
        }
        status(
          state.branches.length
            ? multiple
              ? 'Choose one or more branches. Each one is reviewed separately.'
              : 'Choose a branch.'
            : 'This repository returned no branches.',
        );
      } catch (error) {
        if (version === state.version) status(error.message, true);
      }
      render();
    }

    async function apply() {
      if (locked()) return;
      if (state.source === 'recent') {
        const ids = [...state.recent];
        if (!ids.length) return;
        emit('threatlint:review-targets', {
          sessionIds: multiple
            ? addTargets(
                context.targets,
                context.workspaces.filter(item => ids.includes(item.id)),
              ).map(item => item.id)
            : ids.slice(0, 1),
          replace: true,
        });
        setOpen(false);
        return;
      }
      const repository = state.repository,
        branches = [...state.checked];
      if (!repository || !branches.length) return;
      // A branch already in the review is replaced by its fresh checkout, so it does not count against the limit.
      const provider = (shared.connections || []).find(
        item => item.id === state.connectionId,
      )?.provider;
      const replaced = target =>
        target.provenance?.provider === provider &&
        target.provenance?.repository === repository.fullName &&
        branches.includes(target.provenance?.branch);
      const room = multiple
        ? MAX_TARGETS - context.targets.filter(target => !replaced(target)).length
        : 1;
      if (branches.length > room) {
        status(
          `A review covers at most ${MAX_TARGETS} repositories and branches. Remove some first.`,
          true,
        );
        return;
      }
      state.busy = true;
      render();
      const added = [],
        failed = [];
      for (const [index, branch] of branches.entries()) {
        status(
          `Checking out ${repository.fullName || repository.name} · ${branch}${branches.length > 1 ? ` (${index + 1} of ${branches.length})` : ''}…`,
        );
        try {
          const payload = await api('/api/scm/checkout', {
            method: 'POST',
            body: { connectionId: state.connectionId, repositoryId: repository.id, branch },
          });
          if (typeof payload?.sessionId !== 'string' || !payload.sessionId)
            throw new Error('The checkout was not acknowledged.');
          added.push({
            id: payload.sessionId,
            repoPath: payload.repoPath,
            provenance: payload.provenance,
          });
        } catch (error) {
          failed.push(`${branch}: ${error.message}`);
        }
      }
      state.busy = false;
      if (added.length) {
        emit('threatlint:review-targets', {
          sessionIds: (multiple ? addTargets(context.targets, added) : added.slice(0, 1)).map(
            item => item.id,
          ),
          replace: true,
        });
      }
      if (failed.length) {
        status(`Not checked out — ${failed.join(' · ')}`, true);
        render();
        return;
      }
      status('');
      setOpen(false);
    }

    function listItem(label, detail, { checked, type, name, onChange, disabled }) {
      const item = el('li');
      const input = el('input');
      input.type = type;
      input.name = name;
      input.checked = checked;
      input.disabled = disabled;
      input.addEventListener('change', () => onChange(input.checked));
      const text = el('span', 'review-source-option');
      text.append(el('strong', '', label), ...(detail ? [el('small', '', detail)] : []));
      const wrapper = el('label', 'review-source-choice');
      wrapper.append(input, text);
      item.append(wrapper);
      return item;
    }
    function renderRepositories() {
      repoList.replaceChildren(
        ...state.repositories.map(repository =>
          listItem(
            repository.name,
            repository.fullName && repository.fullName !== repository.name
              ? repository.fullName
              : '',
            {
              type: 'radio',
              name: `${root.id}-repository`,
              checked: state.repository?.id === repository.id,
              disabled: locked(),
              onChange: on => {
                if (on) chooseRepository(repository);
              },
            },
          ),
        ),
      );
      repoMore.hidden = !state.repoMore;
    }
    function renderBranches() {
      const filter = branchFilter.value.trim().toLowerCase();
      const visible = state.branches.filter(name => !filter || name.toLowerCase().includes(filter));
      branchList.replaceChildren(
        ...visible.map(name =>
          listItem(name, name === state.repository?.defaultBranch ? 'default branch' : '', {
            type: multiple ? 'checkbox' : 'radio',
            name: `${root.id}-branch`,
            checked: state.checked.has(name),
            disabled: locked(),
            onChange: on => {
              if (!multiple) state.checked.clear();
              if (on) state.checked.add(name);
              else state.checked.delete(name);
              renderFooter();
            },
          }),
        ),
      );
      branchFilter.hidden = state.branches.length < 8;
      branchMore.hidden = !state.branchMore;
    }
    function renderRecent() {
      recentList.replaceChildren(
        ...context.workspaces.slice(0, 20).map(session => {
          const label = describeTarget(session);
          return listItem(label.title, label.detail, {
            type: multiple ? 'checkbox' : 'radio',
            name: `${root.id}-recent`,
            checked: state.recent.has(session.id),
            disabled: locked(),
            onChange: on => {
              if (!multiple) state.recent.clear();
              if (on) state.recent.add(session.id);
              else state.recent.delete(session.id);
              renderFooter();
            },
          });
        }),
      );
    }
    function renderFooter() {
      const count = state.source === 'recent' ? state.recent.size : state.checked.size;
      use.textContent =
        state.source === 'recent'
          ? multiple
            ? count
              ? `Add ${count} workspace${count === 1 ? '' : 's'}`
              : 'Add workspaces'
            : 'Use this workspace'
          : multiple
            ? count > 1
              ? `Check out and add ${count} branches`
              : 'Check out and add'
            : 'Check out and use';
      use.disabled = locked() || !count || (state.source !== 'recent' && !state.repository);
      cancel.disabled = state.busy;
    }
    function renderTargets() {
      const targets = context.targets;
      ui.count.textContent =
        targets.length > 1 ? `${targets.length} selected · reviewed one after another` : '';
      ui.targets.replaceChildren(
        ...targets.map((target, index) => {
          const label = describeTarget(target);
          const item = el('li', 'review-source-target');
          const copy = el('span', 'review-source-option');
          copy.append(el('strong', '', label.title), el('small', '', label.detail));
          item.append(copy);
          if (multiple && targets.length > 1)
            item.append(
              button(
                '×',
                'icon-button',
                () =>
                  emit('threatlint:review-targets', {
                    sessionIds: targets.filter((_, i) => i !== index).map(t => t.id),
                    replace: true,
                  }),
                `Remove ${label.title} from this review`,
              ),
            );
          return item;
        }),
      );
      ui.empty.hidden = targets.length > 0;
      ui.empty.textContent =
        'No repository selected yet. Choose one below — you stay on this page.';
      if (!multiple && targets.length > 1) {
        ui.empty.hidden = false;
        ui.empty.textContent = `Scanners use the first of your ${targets.length} selected repositories. Choose one to scan a different repository or branch.`;
      }
    }
    function render() {
      renderTargets();
      const isLocked = locked();
      toggle.disabled = context.running || window.ThreatlintProfile?.permissions?.review === false;
      toggle.hidden = !context.targets.length && state.open;
      toggle.textContent = multiple
        ? '＋ Add repository or branch'
        : context.targets.length
          ? 'Change repository or branch'
          : 'Choose repository or branch';
      clear.hidden = context.targets.length < 2;
      clear.disabled = context.running;
      const connection = state.source === 'connection';
      repoSection.hidden = !connection;
      branchSection.hidden = !connection || !state.repository;
      recentSection.hidden = state.source !== 'recent';
      // With no account or workspace to choose from, only the setup guidance shows.
      use.hidden = !connection && state.source !== 'recent';
      cancel.hidden = use.hidden && !context.targets.length;
      sourceSelect.disabled = isLocked;
      refresh.disabled = isLocked;
      search.disabled = isLocked;
      repoMore.disabled = isLocked;
      branchMore.disabled = isLocked;
      if (connection) {
        renderRepositories();
        if (state.repository) renderBranches();
      }
      if (state.source === 'recent') renderRecent();
      renderFooter();
    }

    let signature = '';
    document.addEventListener('threatlint:context', () => {
      // Once the remembered selection is restored, open the picker if there is still nothing to review.
      if (
        context.initialized &&
        !context.targets.length &&
        !state.open &&
        !state.autoOpened &&
        window.ThreatlintProfile?.permissions?.review !== false &&
        !signInDue()
      ) {
        state.autoOpened = true;
        setOpen(true);
        return;
      }
      // Context is republished often; redraw only when the selection, workspaces or run state changed.
      const next = [
        context.running,
        context.targets.map(target => target.id).join(','),
        context.workspaces.map(item => item.id).join(','),
      ].join('|');
      if (next === signature) return;
      signature = next;
      if (shared.connections) renderSources();
      render();
    });
    /** Lists the accounts again: now when the picker is open, else when it opens next. */
    function listAgain() {
      state.opened = state.open;
      if (state.open) void refreshConnections(false);
    }
    render();
    return { listAgain };
  }

  document.addEventListener('threatlint:context', event => {
    const detail = event.detail || {};
    context = {
      targets: Array.isArray(detail.targets) ? detail.targets : [],
      workspaces: Array.isArray(detail.workspaces) ? detail.workspaces : [],
      running: !!detail.running,
      initialized: !!detail.initialized,
    };
  });
  const mounted = [];
  // Nobody was signed in until now: no account could be listed meanwhile, and those of an organization
  // were disconnected at the sign-out. The picker that opens by itself waited for this too: the context
  // is told once more.
  document.addEventListener('threatlint:signed-in', () => {
    signedIn = true;
    Object.assign(shared, { connections: null, loading: null });
    for (const picker of mounted) picker.listAgain();
    emit('threatlint:request-context');
  });
  function wire() {
    for (const root of document.querySelectorAll('[data-review-source]'))
      mounted.push(mount(root, { multiple: root.dataset.reviewSource === 'multiple' }));
    document.dispatchEvent(new CustomEvent('threatlint:request-context'));
  }
  window.ThreatlintReviewSource = Object.freeze({
    helpers: Object.freeze({
      mergeConnections,
      describeTarget,
      sameSource,
      addTargets,
      MAX_TARGETS,
    }),
  });
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();

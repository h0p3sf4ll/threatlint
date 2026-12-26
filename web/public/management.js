'use strict';

// Organization integrations and ticket lifecycle. Secrets stay out of browser storage.
// createManagement builds the page from env, the page's globals, and parts, the factories the
// management-*.js scripts register on window.ThreatlintManagement. The page entry at the end of
// this file calls it once; the tests call it with their own env.
(window.ThreatlintManagement ||= {}).createManagement = function createManagement(env, parts) {
  // The page's globals, and the kernel's el (as node), checkedHttpsUrl and modelName, which
  // the page entry binds and passes by name.
  const {
    document,
    window,
    location,
    confirm,
    FormData,
    CustomEvent,
    setTimeout,
    clearTimeout,
    node,
    checkedHttpsUrl,
    modelName,
  } = env;
  const $ = id => document.getElementById(id);
  const profile = window.ThreatlintProfile;
  const state = {
    connections: [],
    // The open organization as the server answered it with the connections, or null. Before the first
    // answer it is the profile's, marked unread (management-organization.js).
    organization: null,
    // Which connection has the organization's model: { id, integration, setBy, setAt }, or null.
    organizationModel: null,
    providers: [],
    findings: [],
    access: null,
    category: 'general',
    reports: [],
    sessions: [],
    contextSession: null,
    ticket: null,
    initialized: false,
    busy: false,
  };
  // Why there are no issue sources and tickets while an organization is open, or ''.
  const noTickets = profile?.noTickets?.() || '';
  const fallbackProviders = [
    {
      id: 'jira',
      label: 'Jira Cloud',
      kind: 'tracker',
      fields: [
        {
          name: 'baseUrl',
          label: 'Jira site URL',
          type: 'url',
          required: true,
          placeholder: 'https://your-company.atlassian.net',
        },
        { name: 'username', label: 'Account email', type: 'email', required: true },
        { name: 'project', label: 'Project key', required: true, placeholder: 'SEC' },
        { name: 'issueType', label: 'Issue type', required: true, placeholder: 'Task' },
        {
          name: 'closeTransitionId',
          label: 'False-positive close transition ID',
          placeholder: 'e.g. 31',
        },
        {
          name: 'triageQuery',
          label: 'Security findings JQL',
          placeholder: 'project = SEC AND labels = security',
          maxLength: 1000,
        },
      ],
      secrets: [{ name: 'token', label: 'API token', format: 'token' }],
    },
    {
      id: 'azure-boards',
      label: 'Azure Boards',
      kind: 'tracker',
      fields: [
        { name: 'organization', label: 'Organization', required: true },
        { name: 'project', label: 'Project', required: true },
        { name: 'issueType', label: 'Work item type', required: true, placeholder: 'Bug' },
        { name: 'closeState', label: 'False-positive closed state', placeholder: 'Closed' },
      ],
      secrets: [{ name: 'token', label: 'Personal access token', format: 'token' }],
    },
    {
      id: 'github-issues',
      label: 'GitHub Issues',
      kind: 'tracker',
      fields: [
        {
          name: 'repository',
          label: 'Repository',
          required: true,
          placeholder: 'owner/repository',
        },
      ],
    },
    {
      id: 'github',
      label: 'GitHub',
      kind: 'scm',
      fields: [
        { name: 'organization', label: 'Organization filter (optional)', pattern: 'githubOwner' },
      ],
      secrets: [{ name: 'token', label: 'Personal access token', format: 'token' }],
    },
    {
      id: 'github-enterprise-cloud',
      label: 'GitHub Enterprise Cloud',
      kind: 'scm',
      fields: [
        {
          name: 'baseUrl',
          label: 'Data residency URL (optional)',
          type: 'url',
          placeholder: 'https://your-subdomain.ghe.com',
          note: 'Leave it empty for GitHub Enterprise Cloud on github.com.',
        },
        { name: 'organization', label: 'Organization filter (optional)', pattern: 'githubOwner' },
      ],
      secrets: [{ name: 'token', label: 'Personal access token', format: 'token' }],
    },
    {
      id: 'github-enterprise-server',
      label: 'GitHub Enterprise Server',
      kind: 'scm',
      fields: [
        {
          name: 'baseUrl',
          label: 'Server URL',
          type: 'url',
          required: true,
          placeholder: 'https://github.example.com',
          note: 'The https:// address of your server; its API is at /api/v3.',
        },
        { name: 'organization', label: 'Organization filter (optional)', pattern: 'githubOwner' },
      ],
      secrets: [{ name: 'token', label: 'Personal access token', format: 'token' }],
    },
    {
      id: 'github-app',
      label: 'GitHub App',
      kind: 'scm',
      fields: [
        { name: 'appId', label: 'App ID', required: true, pattern: 'appId', maxLength: 64 },
        {
          name: 'installationId',
          label: 'Installation ID',
          required: true,
          pattern: 'digits',
          maxLength: 20,
        },
        {
          name: 'baseUrl',
          label: 'GitHub API URL (optional)',
          type: 'url',
          placeholder: 'https://api.github.com',
          note: 'Leave it empty for github.com. For GitHub Enterprise use https://api.your-subdomain.ghe.com or https://github.example.com/api/v3.',
        },
      ],
      secrets: [{ name: 'privateKey', label: 'Private key (.pem)', format: 'pem' }],
      authNote:
        'Install the App with Metadata and Contents read; add Pull requests and Issues write only for PR comments and issues.',
    },
    {
      id: 'azure-devops',
      label: 'Azure DevOps',
      kind: 'scm',
      fields: [
        {
          name: 'organization',
          label: 'Organization',
          required: true,
          pattern: 'slug',
          placeholder: 'your-organization',
        },
        {
          name: 'signIn',
          label: 'Sign-in type',
          type: 'select',
          required: true,
          default: 'pat',
          options: [
            { value: 'pat', label: 'Personal access token' },
            { value: 'entra-password', label: 'Username and password (Microsoft Entra ID)' },
          ],
        },
        {
          name: 'username',
          label: 'Username',
          type: 'email',
          required: true,
          pattern: 'email',
          placeholder: 'name@example.com',
          showWhen: { field: 'signIn', equals: 'entra-password' },
        },
        {
          name: 'tenantId',
          label: 'Directory (tenant) ID',
          required: true,
          pattern: 'tenant',
          placeholder: '00000000-0000-0000-0000-000000000000',
          showWhen: { field: 'signIn', equals: 'entra-password' },
        },
        {
          name: 'clientId',
          label: 'Application (client) ID',
          required: true,
          pattern: 'guid',
          placeholder: '00000000-0000-0000-0000-000000000000',
          showWhen: { field: 'signIn', equals: 'entra-password' },
          note: 'A public client app registration in your tenant with Azure DevOps delegated access and public client flows allowed.',
        },
      ],
      secrets: [
        {
          name: 'token',
          label: 'Personal access token',
          format: 'token',
          showWhen: { field: 'signIn', equals: 'pat' },
        },
        {
          name: 'password',
          label: 'Password',
          format: 'password',
          showWhen: { field: 'signIn', equals: 'entra-password' },
          warning:
            'Password sign-in does not work for accounts that require multi-factor authentication or a federated sign-in, and Conditional Access can block it. Use a personal access token for those accounts.',
        },
      ],
      authNote:
        'Add one connection per organization. Use an identity with Code read; pull requests need Code read & write.',
    },
    {
      id: 'gitlab',
      label: 'GitLab',
      kind: 'scm',
      fields: [
        {
          name: 'baseUrl',
          label: 'GitLab URL (optional)',
          type: 'url',
          placeholder: 'https://gitlab.com',
          note: 'Leave it empty for gitlab.com. For GitLab Self-Managed or Dedicated, the https:// address you open GitLab at.',
        },
        {
          name: 'organization',
          label: 'Group (optional)',
          pattern: 'gitlabGroup',
          placeholder: 'group/subgroup',
          maxLength: 255,
        },
      ],
      secrets: [
        {
          name: 'token',
          label: 'Personal, group or project access token',
          format: 'token',
          note: 'It needs read_api and read_repository.',
        },
      ],
    },
    {
      id: 'bitbucket',
      label: 'Bitbucket Cloud',
      kind: 'scm',
      fields: [
        {
          name: 'organization',
          label: 'Workspace',
          required: true,
          pattern: 'bitbucketWorkspace',
          placeholder: 'your-workspace',
          maxLength: 63,
        },
        {
          name: 'email',
          label: 'Atlassian account email (optional)',
          type: 'email',
          pattern: 'email',
          note: 'Enter it for an API token; leave it empty for a workspace, project or repository access token.',
        },
      ],
      secrets: [{ name: 'token', label: 'API token or access token', format: 'token' }],
    },
    {
      id: 'bitbucket-server',
      label: 'Bitbucket Data Center',
      kind: 'scm',
      fields: [
        {
          name: 'baseUrl',
          label: 'Server URL',
          type: 'url',
          required: true,
          placeholder: 'https://bitbucket.example.com',
        },
      ],
      secrets: [{ name: 'token', label: 'HTTP access token', format: 'token' }],
    },
    {
      id: 'defectdojo',
      label: 'DefectDojo',
      kind: 'tracker',
      fields: [
        {
          name: 'baseUrl',
          label: 'DefectDojo URL',
          type: 'url',
          required: true,
          placeholder: 'https://defectdojo.example.test',
        },
        {
          name: 'test',
          label: 'Test ID',
          required: true,
          placeholder: 'Test new findings go into',
        },
      ],
    },
  ];
  function button(label, action, cls = 'button secondary small-button') {
    const b = node('button', cls, label);
    b.type = 'button';
    b.addEventListener('click', () => action(b));
    return b;
  }
  /** Whether the focus is lost: to a control that was disabled or replaced while a request ran. */
  const focusLost = () => document.activeElement === document.body;
  function option(value, label) {
    const n = node('option', '', label);
    n.value = value;
    return n;
  }
  // Not the kernel toast: this one sends error false with a success, which the kernel (sending
  // error as passed) would turn into undefined, and the threatlint:toast detail is frozen.
  function toast(message, error = false) {
    document.dispatchEvent(new CustomEvent('threatlint:toast', { detail: { message, error } }));
  }
  function navigate(view) {
    document.dispatchEvent(new CustomEvent('threatlint:navigate', { detail: { view } }));
  }
  async function api(path, { body, ...options } = {}) {
    const response = await (profile?.fetch || fetch)(path, {
      ...options,
      headers: { 'Content-Type': 'application/json', ...options.headers },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    // The profile's own login page, as app.js uses: /c/<slug>/login for a company, else /login.
    if (response.status === 401 && profile?.web)
      location.replace(profile.loginPath?.() || '/login');
    const result = await response.json();
    if (!response.ok)
      throw Object.assign(new Error(result.error || `Request failed (${response.status})`), {
        status: response.status,
        code: result.code,
      });
    return result;
  }
  const { can, applyAccess, loadAccess, reason } = parts.createAccessPanel({
    $,
    document,
    profile,
    state,
    api,
    node,
    noTickets,
    refreshPullControls,
    showMembers: began => {
      members.show(began);
      void githubAccess.show();
    },
  });
  const members = parts.createMembersPanel({
    $,
    document,
    window,
    confirm,
    location,
    profile,
    state,
    api,
    node,
    button,
    option,
    toast,
    can,
    focusLost,
    loadAccess,
    reason,
    CustomEvent,
  });
  const issuePull = {
    sources: [],
    selected: new Set(),
    types: new Map(),
    results: new Map(),
    controls: [],
    busy: false,
    loading: false,
    version: 0,
  };
  const avits = { items: [], filters: {}, nextOffset: null, busy: false, dirty: true };
  function initializeAvits() {
    // Share the Metrics filter form so field names, choice values, and available filters stay aligned.
    const form = $('avit-aggregate-form').cloneNode(true);
    form.reset();
    for (const element of [form, ...form.querySelectorAll('[id]')])
      if (element.id) element.id = `management-${element.id}`;
    form.id = 'management-avit-form';
    for (const input of form.querySelectorAll('[list]'))
      input.setAttribute('list', `management-${input.getAttribute('list')}`);
    form.querySelectorAll('datalist').forEach(list => list.replaceChildren());
    const submit = form.querySelector('[type="submit"]');
    submit.disabled = false;
    submit.textContent = 'Load AVITs';
    const note = form.querySelector('#management-avit-aggregate-dirty');
    note.textContent = 'Filters apply to AVIT records in ServiceNow.';
    const project = form.elements.namedItem('project');
    const syncScm = () => {
      const ado = form.elements.namedItem('scm').value === 'ado';
      project.closest('label').hidden = !ado;
      if (!ado) project.value = '';
    };
    syncScm();
    form.elements.namedItem('scm').addEventListener('change', syncScm);
    form.addEventListener('input', () => {
      avits.dirty = true;
      $('management-avits-more').disabled = true;
      note.textContent = 'Filters changed. Load AVITs to update the records.';
      invalidateIssuePull();
    });
    form.addEventListener('submit', event => {
      event.preventDefault();
      void loadAvits(false);
    });
    form
      .querySelector('#management-avit-aggregate-configure')
      .addEventListener('click', () =>
        document.dispatchEvent(
          new CustomEvent('threatlint:settings-open', { detail: { section: 'servicenow' } }),
        ),
      );
    $('management-avit-filters').append(form);
    $('management-avits-more').addEventListener('click', () => {
      void loadAvits(true);
    });
    for (const field of ['organization', 'project', 'repository', 'branch']) {
      const input = form.elements.namedItem(field);
      let timer,
        controller,
        version = 0;
      const suggest = async () => {
        if (!can('review')) return;
        const current = ++version;
        controller?.abort();
        controller = new AbortController();
        const params = new URLSearchParams({ field, q: input.value.trim() });
        for (const name of ['scm', 'organization', 'project', 'repository', 'branch']) {
          const value = form.elements.namedItem(name).value.trim();
          if (name !== field && value) params.set(name, value);
        }
        try {
          const result = await api(`/api/trackers/servicenow-avit/context-values?${params}`, {
            signal: controller.signal,
          });
          if (current === version)
            $(input.getAttribute('list')).replaceChildren(
              ...(result.values || []).map(value => option(value, value)),
            );
        } catch {
          if (current === version) $(input.getAttribute('list')).replaceChildren();
        }
      };
      input.addEventListener('focus', () => {
        void suggest();
      });
      input.addEventListener('input', () => {
        clearTimeout(timer);
        timer = setTimeout(suggest, 250);
      });
    }
  }
  async function loadAvits(append) {
    if (
      avits.busy ||
      (issuePull.busy && issuePull.selected.has('servicenow-avit')) ||
      (append && (avits.dirty || avits.nextOffset === null))
    )
      return;
    const filters = append
      ? avits.filters
      : Object.fromEntries(
          [...new FormData($('management-avit-form'))]
            .filter(([, value]) => value.trim())
            .map(([key, value]) => [key, value.trim()]),
        );
    if (filters.scm !== 'ado') delete filters.project;
    avits.busy = true;
    $('management-avit-error').textContent = '';
    $('management-avit-form').querySelector('[type="submit"]').disabled = true;
    $('management-avits-more').disabled = true;
    $('management-avit-status').textContent = 'Loading AVITs from ServiceNow…';
    // Keep the filter set fixed while a page is in flight.
    for (const input of $('management-avit-form').querySelectorAll('input, select'))
      input.disabled = true;
    try {
      const result = await api('/api/trackers/servicenow-avit/items', {
        method: 'POST',
        body: { filters, offset: append ? avits.nextOffset : 0 },
      });
      if (!Array.isArray(result.items)) throw new Error('Invalid AVIT response');
      avits.items = [
        ...new Map(
          (append ? [...avits.items, ...result.items] : result.items).map(item => [item.id, item]),
        ).values(),
      ];
      avits.filters = result.filters;
      avits.nextOffset = result.nextOffset;
      avits.dirty = false;
      const list = $('management-avits');
      list.replaceChildren();
      for (const item of avits.items) {
        const row = node('article', 'management-finding');
        const info = node('div', 'management-finding-info');
        const title = node('h3');
        title.append(safeLink(item.url, `${item.number} · ${item.title}`));
        info.append(
          title,
          node(
            'p',
            'small subtle',
            [item.organization, item.project, item.repository, item.branch]
              .filter(Boolean)
              .join(' / '),
          ),
          node(
            'p',
            'small subtle',
            [item.riskRating, item.state, item.substate, item.source].filter(Boolean).join(' · '),
          ),
        );
        row.append(info);
        list.append(row);
      }
      $('management-avit-status').textContent = avits.items.length
        ? `${avits.items.length} AVITs loaded${avits.nextOffset !== null ? ' · more records available' : ''}.`
        : avits.nextOffset !== null
          ? 'No readable AVITs on this page. More pages are available.'
          : 'No matching readable AVITs.';
      $('management-avit-aggregate-dirty').textContent =
        'Showing AVITs for the last loaded filters.';
      $('management-avits-more').hidden = avits.nextOffset === null;
    } catch (error) {
      $('management-avit-error').textContent =
        `${error.message}. Previously loaded AVITs remain visible.`;
      $('management-avit-status').textContent = 'AVIT refresh failed.';
    } finally {
      avits.busy = false;
      for (const input of $('management-avit-form').querySelectorAll('input, select'))
        input.disabled = false;
      $('management-avit-form').querySelector('[type="submit"]').disabled = false;
      $('management-avits-more').disabled = avits.dirty;
    }
  }
  function automaticServiceNow(value) {
    return (
      value?.provider === 'servicenow-avit' || value?.credentialSource === 'servicenow-settings'
    );
  }
  function pullOnly(value) {
    return (
      value?.pullOnly === true ||
      automaticServiceNow(value) ||
      providerFor(value?.provider)?.pullOnly === true
    );
  }
  function issueSource(id) {
    return issuePull.sources.find(source => source.id === id);
  }
  function refreshPullControls() {
    const locked = issuePull.busy || issuePull.loading;
    const allowed = can('manageFindings');
    for (const control of issuePull.controls) {
      control.checkbox.disabled = locked || !allowed || !control.source.available;
      if (control.type)
        control.type.disabled = locked || !allowed || !issuePull.selected.has(control.source.id);
    }
    $('management-pull-state').disabled = locked || !allowed;
    $('management-pull-all').disabled =
      locked || !allowed || !issuePull.sources.some(source => source.available);
    $('management-pull-clear').disabled = locked || !allowed || issuePull.selected.size === 0;
    $('management-pull-refresh').disabled = locked;
    $('management-pull-start').disabled = locked || !allowed || issuePull.selected.size === 0;
    $('management-pull-selection').textContent = issuePull.selected.size
      ? `${issuePull.selected.size} source${issuePull.selected.size === 1 ? '' : 's'} selected`
      : 'Choose sources to pull.';
    const snowSelected = issuePull.selected.has('servicenow-avit');
    $('management-pull-snow-note').hidden = !snowSelected;
    $('management-pull-snow-filters').disabled = issuePull.busy;
    if (snowSelected) {
      const form = $('management-avit-form');
      if (form)
        for (const input of form.querySelectorAll('input, select, button'))
          input.disabled = avits.busy || issuePull.busy;
    }
    for (const control of $('management-pull-results').querySelectorAll('button'))
      control.disabled = locked || !allowed;
  }
  function invalidateIssuePull() {
    if (issuePull.busy) return;
    issuePull.results.clear();
    $('management-pull-results').replaceChildren();
    $('management-pull-status').textContent = issuePull.selected.size
      ? 'Sources or filters changed. Pull selected sources to refresh the inbox.'
      : '';
    refreshPullControls();
  }
  function selectIssueSources(all) {
    if (issuePull.busy || issuePull.loading || !can('manageFindings')) return;
    issuePull.selected = new Set(
      all ? issuePull.sources.filter(source => source.available).map(source => source.id) : [],
    );
    renderPullSources();
    invalidateIssuePull();
  }
  function renderPullSources() {
    const list = $('management-pull-sources');
    list.replaceChildren();
    issuePull.controls = [];
    if (!issuePull.sources.length) {
      list.append(
        node(
          'p',
          'subtle',
          noTickets ||
            'No issue sources are available. Connect Jira, Azure Boards, GitHub Issues or ServiceNow AVR in Settings → Integrations.',
        ),
      );
      return;
    }
    issuePull.sources.forEach((source, index) => {
      const row = node('div', `management-pull-source${source.available ? '' : ' unavailable'}`);
      const label = node('label', 'management-pull-source-choice');
      const checkbox = node('input');
      checkbox.type = 'checkbox';
      checkbox.checked = issuePull.selected.has(source.id);
      checkbox.value = source.id;
      const info = node('span');
      info.append(
        node('strong', '', source.name),
        node(
          'span',
          'small subtle',
          automaticServiceNow(source)
            ? 'ServiceNow AVR · AVITs · uses ServiceNow Settings'
            : providerFor(source.provider)?.label || source.provider,
        ),
      );
      label.append(checkbox, info);
      row.append(label);
      const control = { source, checkbox };
      checkbox.addEventListener('change', () => {
        if (checkbox.disabled) return;
        if (checkbox.checked) issuePull.selected.add(source.id);
        else issuePull.selected.delete(source.id);
        invalidateIssuePull();
      });
      if (['jira', 'azure-boards'].includes(source.provider)) {
        const typeLabel = node(
          'label',
          'management-pull-type',
          source.provider === 'jira' ? 'Issue type' : 'Work item type',
        );
        const input = node('input');
        input.type = 'text';
        input.maxLength = 200;
        input.autocomplete = 'off';
        input.id = `management-pull-type-${index}`;
        input.value = issuePull.types.get(source.id) ?? source.issueType ?? '';
        input.placeholder = 'Use connection default';
        typeLabel.htmlFor = input.id;
        typeLabel.append(input);
        row.append(typeLabel);
        control.type = input;
        input.addEventListener('input', () => {
          issuePull.types.set(source.id, input.value);
          invalidateIssuePull();
        });
      }
      if (!source.available)
        row.append(
          node(
            'p',
            'small subtle management-pull-source-note',
            source.error || 'Configure this source in Settings before pulling issues.',
          ),
        );
      issuePull.controls.push(control);
      list.append(row);
    });
    refreshPullControls();
  }
  async function loadIssueSources() {
    if (issuePull.busy) return;
    const version = ++issuePull.version;
    issuePull.loading = true;
    refreshPullControls();
    $('management-pull-sources').setAttribute('aria-busy', 'true');
    $('management-pull-error').textContent = '';
    try {
      const result = await api('/api/management/issue-sources');
      if (!Array.isArray(result.sources))
        throw new Error('Connected issue sources could not be loaded. Try refreshing sources.');
      const sources = result.sources.filter(
        source =>
          source &&
          typeof source.id === 'string' &&
          typeof source.name === 'string' &&
          source.kind === 'tracker' &&
          ['jira', 'azure-boards', 'github-issues', 'defectdojo', 'servicenow-avit'].includes(
            source.provider,
          ),
      );
      if (new Set(sources.map(source => source.id)).size !== sources.length)
        throw new Error('Connected issue sources could not be verified. Try refreshing sources.');
      if (version !== issuePull.version) return;
      issuePull.sources = sources;
      issuePull.selected = new Set(
        [...issuePull.selected].filter(id =>
          sources.some(source => source.id === id && source.available),
        ),
      );
      if (Array.isArray(result.providers) && result.providers.length)
        state.providers = result.providers;
      renderPullSources();
      invalidateIssuePull();
      fillTrackerFilters();
      renderFindings();
    } catch (error) {
      if (version === issuePull.version)
        $('management-pull-error').textContent =
          `${error.message} Previously saved issues remain in the inbox.`;
    } finally {
      if (version === issuePull.version) {
        issuePull.loading = false;
        $('management-pull-sources').setAttribute('aria-busy', 'false');
        refreshPullControls();
      }
    }
  }
  function sourcePullFilters(source) {
    if (automaticServiceNow(source)) {
      const filters = Object.fromEntries(
        [...new FormData($('management-avit-form'))]
          .filter(([, value]) => value.trim())
          .map(([key, value]) => [key, value.trim()]),
      );
      if (filters.scm !== 'ado') delete filters.project;
      return filters;
    }
    const filters = { state: $('management-pull-state').value || 'all' };
    const type = (issuePull.types.get(source.id) ?? source.issueType ?? '').trim();
    if (['jira', 'azure-boards'].includes(source.provider) && type) filters.issueType = type;
    return filters;
  }
  function renderPullResults() {
    const list = $('management-pull-results');
    list.replaceChildren();
    for (const [id, result] of issuePull.results) {
      const row = node('li', `management-pull-result${result.error ? ' has-error' : ''}`);
      const info = node('div');
      info.append(node('strong', '', result.name));
      info.append(
        node(
          'p',
          result.error ? 'form-error' : 'small subtle',
          result.pending
            ? 'Pulling issues…'
            : result.error ||
                `${result.imported} issue${result.imported === 1 ? '' : 's'} added or updated on this page.`,
        ),
      );
      row.append(info);
      if (!result.pending && result.error)
        row.append(button('Retry source', () => pullIssues({ retry: id })));
      else if (!result.pending && result.nextCursor)
        row.append(button('Load more', () => pullIssues({ more: id })));
      list.append(row);
    }
    refreshPullControls();
  }
  async function pullIssues({ more, retry } = {}) {
    if (issuePull.busy || issuePull.loading || !can('manageFindings')) return;
    let requests;
    if (more || retry) {
      const previous = issuePull.results.get(more || retry);
      if (
        !previous ||
        (more && (!previous.nextCursor || previous.error)) ||
        (retry && !previous.error)
      )
        return;
      requests = [{ ...previous.request, ...(more ? { cursor: previous.nextCursor } : {}) }];
    } else {
      requests = issuePull.sources
        .filter(source => source.available && issuePull.selected.has(source.id))
        .map(source => ({ connectionId: source.id, filters: sourcePullFilters(source) }));
    }
    if (!requests.length) return;
    if (
      avits.busy &&
      requests.some(request => automaticServiceNow(issueSource(request.connectionId)))
    ) {
      $('management-pull-error').textContent =
        'Wait for the ServiceNow AVR load to finish before pulling these sources.';
      return;
    }
    issuePull.busy = true;
    $('management-pull-error').textContent = '';
    if (!more && !retry) issuePull.results.clear();
    for (const request of requests)
      issuePull.results.set(request.connectionId, {
        name: issueSource(request.connectionId)?.name || 'Issue source',
        request,
        pending: true,
        imported: 0,
        nextCursor: null,
      });
    renderPullResults();
    let accountChanged = false;
    try {
      for (let start = 0; start < requests.length; start += 10) {
        const batch = requests.slice(start, start + 10);
        $('management-pull-status').textContent =
          `Pulling ${requests.length} source${requests.length === 1 ? '' : 's'}…`;
        try {
          const result = await api('/api/management/findings/pull', {
            method: 'POST',
            body: { sources: batch },
          });
          if (!Array.isArray(result.sources))
            throw new Error('The pull response could not be verified. Retry the affected sources.');
          for (const request of batch) {
            const row = issuePull.results.get(request.connectionId);
            const matches = result.sources.filter(
              source => source.connectionId === request.connectionId,
            );
            const response = matches.length === 1 ? matches[0] : null;
            Object.assign(row, {
              pending: false,
              imported:
                Number.isSafeInteger(response?.imported) && response.imported >= 0
                  ? response.imported
                  : 0,
              nextCursor:
                typeof response?.nextCursor === 'string' && response.nextCursor
                  ? response.nextCursor
                  : null,
              error: response
                ? typeof response.error === 'string'
                  ? response.error
                  : ''
                : 'This source did not return a result. Retry this source.',
            });
          }
        } catch (error) {
          for (const request of batch)
            Object.assign(issuePull.results.get(request.connectionId), {
              pending: false,
              error: error.message,
            });
          if ([401, 409].includes(error.status)) {
            accountChanged = true;
            break;
          }
        }
        renderPullResults();
      }
    } finally {
      for (const result of issuePull.results.values())
        if (result.pending)
          Object.assign(result, {
            pending: false,
            error: 'This source was not pulled. Refresh your account and try again.',
          });
      const refreshed = !accountChanged && (await loadFindings());
      issuePull.busy = false;
      renderPullResults();
      const errors = [...issuePull.results.values()].filter(result => result.error).length;
      $('management-pull-status').textContent = accountChanged
        ? 'Your account changed. Reload before pulling more issues.'
        : !refreshed
          ? 'Pull finished. The inbox refresh failed; previously shown issues remain visible.'
          : errors
            ? `Pull finished. ${errors} source${errors === 1 ? ' needs' : 's need'} attention; successful issues are saved in the inbox.`
            : 'Pull finished. Issues are saved in the inbox.';
    }
  }
  function providerFor(id) {
    return state.providers.find(p => p.id === id) || fallbackProviders.find(p => p.id === id);
  }
  const { trackerConnections, openTicket } = parts.createTicketDialogs({
    $,
    state,
    api,
    node,
    option,
    toast,
    can,
    providerFor,
    noTickets,
    pullOnly,
    automaticServiceNow,
    loadFindings,
  });
  const pullRequests = parts.createPullRequests({
    $,
    document,
    confirm,
    CustomEvent,
    state,
    node,
    button,
    can,
    isClosed,
    automaticServiceNow,
  });
  const SETTINGS_CATEGORIES = Object.freeze(['general', 'integrations', 'access']);
  // The settings sections that open a category other than general. Every integration section,
  // and the aws and scanners pages the Integrations page replaced, opens integrations; a section
  // that names one integration also opens its connect sub-card (see management-integrations.js).
  // A Map compares without coercion, so a section that is not a string never matches a key.
  const SECTION_CATEGORIES = new Map(
    [
      'integrations',
      'models',
      'aws',
      'scanners',
      'servicenow',
      'semgrep',
      'ado',
      'github',
      'github-app',
      'github-enterprise-cloud',
      'github-enterprise-server',
      'gitlab',
      'bitbucket',
      'defectdojo',
      'sonarqube',
      'jira',
      'azure-boards',
      'github-issues',
      'azure-devops',
    ]
      .map(section => [section, 'integrations'])
      .concat([['access', 'access']]),
  );
  function settingsCategoryFor(section) {
    if (SECTION_CATEGORIES.has(section)) return SECTION_CATEGORIES.get(section);
    return section?.startsWith('tracker-') ? 'integrations' : 'general';
  }
  // The latest load of the saved connections, which a section that names a provider waits for.
  let connectionsLoading = Promise.resolve();
  function chooseCategory(category) {
    if (!SETTINGS_CATEGORIES.includes(category)) category = 'general';
    state.category = category;
    for (const panel of document.querySelectorAll('[data-settings-panel]'))
      panel.hidden = panel.dataset.settingsPanel !== category;
    for (const item of document.querySelectorAll('.settings-nav [data-settings-category]')) {
      item.classList.toggle('active', item.dataset.settingsCategory === category);
      item.setAttribute('aria-pressed', String(item.dataset.settingsCategory === category));
    }
    if (category === 'integrations') {
      connectionsLoading = loadConnections();
      void connectionsLoading.then(loadImports);
    }
    if (category === 'access') void loadAccess();
  }
  const organization = parts.createOrganizationPanel({
    $,
    document,
    profile,
    state,
    api,
    node,
    button,
    CustomEvent,
    can,
    providerFor,
    renderConnections: () => renderConnections(),
  });
  const models = parts.createModelPanel({
    $,
    document,
    confirm,
    state,
    api,
    node,
    button,
    option,
    toast,
    modelName,
    focusLost,
    providerFor,
    renderConnections: () => renderConnections(),
    providerControl: provider => providerControl(provider),
    organization,
  });
  const githubAccess = parts.createGithubAccessPanel({
    $,
    window,
    confirm,
    profile,
    api,
    node,
    button,
    checkedHttpsUrl,
    toast,
    focusLost,
    signed: organization.signed,
    dayOf: organization.dayOf,
    roleSelect: members.roleSelect,
    throughGithub: members.throughGithub,
    showMembers: () => members.show(),
  });
  const {
    renderConnections,
    providerControl,
    openSection,
    integrationStatus,
    integrationConnected,
    wireSecretSource,
    loadImports,
  } = parts.createIntegrations({
    $,
    document,
    profile,
    state,
    api,
    node,
    toast,
    can,
    mayChange: organization.mayChange,
    automaticServiceNow,
    openConnection: (...args) => openConnection(...args),
    connectionCard: connection => connectionCard(connection),
    connectionsLoaded: () => connectionsLoading,
    reloadConnections: () => loadConnections(),
    models,
  });
  const { loadConnections, connectionCard, openConnection } = parts.createConnections({
    $,
    document,
    confirm,
    CustomEvent,
    state,
    api,
    node,
    button,
    option,
    toast,
    navigate,
    can,
    focusLost,
    providerFor,
    automaticServiceNow,
    fallbackProviders,
    fillTrackerFilters,
    renderConnections,
    providerControl,
    wireSecretSource,
    organization,
    models,
  });
  function fillTrackerFilters() {
    const select = $('management-tracker-filter');
    const previous = select.value;
    // The current-profile ServiceNow alias is only a pull target. Saved inbox rows
    // belong to their persisted instance descriptor, which may outlive Settings changes.
    const sources = state.connections.filter(
      source => source.kind === 'tracker' && source.id !== 'servicenow-avit',
    );
    select.replaceChildren(
      option('', 'All sources'),
      ...sources.map(source => option(source.id, source.name)),
    );
    select.value = sources.some(source => source.id === previous) ? previous : '';
  }
  function isFalsePositive(item) {
    return /false[ -]?positive/i.test(item.disposition || '');
  }
  function isClosed(item) {
    return (
      isFalsePositive(item) ||
      /^(?:RESOLVED|REMEDIATED|CLOSED)$/i.test(item.disposition || '') ||
      /closed|done|resolved|removed|completed/i.test(item.state || '')
    );
  }
  function safeLink(url, label) {
    const href = checkedHttpsUrl(url);
    if (!href) return node('span', '', label);
    const a = node('a', '', label);
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    return a;
  }
  async function loadFindings() {
    $('management-findings').setAttribute('aria-busy', 'true');
    try {
      const payload = await api('/api/management/findings');
      state.findings = Array.isArray(payload.findings) ? payload.findings : [];
      if (Array.isArray(payload.connections)) state.connections = payload.connections;
      fillTrackerFilters();
      renderFindings();
      $('management-findings-error').textContent = '';
      return true;
    } catch (error) {
      $('management-findings-error').textContent = error.message;
      return false;
    } finally {
      $('management-findings').setAttribute('aria-busy', 'false');
    }
  }
  // The severities an issue's badge names as a class (lower-cased, as the badge always wrote them);
  // any other value, a tracker's own word or untrusted text, names severity-unspecified. The
  // report reader and scan-import keep the same list in their own scripts, unshared.
  const SEVERITY_CLASSES = new Set(['critical', 'high', 'medium', 'low', 'info']);
  function renderFindings() {
    $('management-count-total').textContent = state.findings.length;
    $('management-count-open').textContent = state.findings.filter(item => !isClosed(item)).length;
    $('management-count-fp').textContent = state.findings.filter(isFalsePositive).length;
    const search = $('management-search').value.trim().toLowerCase();
    const selected = $('management-tracker-filter').value;
    const filter = $('management-state-filter').value;
    const rows = state.findings.filter(
      item =>
        (!selected || item.connectionId === selected) &&
        (!search ||
          [
            item.title,
            item.externalId,
            item.findingId,
            item.provider,
            item.issueType,
            state.connections.find(c => c.id === item.connectionId)?.name,
            issueSource(item.connectionId)?.name,
          ]
            .filter(Boolean)
            .join(' ')
            .toLowerCase()
            .includes(search)) &&
        (!filter ||
          (filter === 'false-positive'
            ? isFalsePositive(item)
            : filter === 'closed'
              ? isClosed(item)
              : !isClosed(item))),
    );
    const list = $('management-findings');
    list.replaceChildren();
    pullRequests.beginRender();
    if (!rows.length) {
      pullRequests.refreshSelection();
      const empty = node('div', 'management-empty');
      if (noTickets) {
        empty.append(node('h3', '', 'No issues yet.'), node('p', 'subtle', noTickets));
        list.append(empty);
        return;
      }
      empty.append(
        node(
          'h3',
          '',
          state.findings.length ? 'No issues match these filters.' : 'Your issue inbox is ready.',
        ),
        node(
          'p',
          'subtle',
          state.findings.length
            ? 'Try another source, status, or search term.'
            : 'Choose sources above and pull issues, import ticket IDs, or create a ticket from a saved finding.',
        ),
      );
      if (!state.findings.length)
        empty.append(
          button('Manage integrations', () => {
            navigate('settings');
            chooseCategory('integrations');
          }),
        );
      list.append(empty);
      return;
    }
    for (const finding of rows) {
      const row = node('article', 'management-finding');
      const pr = pullRequests.rowControls(finding);
      if (pr) row.append(pr.checkbox);
      const info = node('div', 'management-finding-info');
      const title = node('h3');
      title.append(
        safeLink(finding.url, `${finding.externalId} · ${finding.title || 'Security finding'}`),
      );
      const connection =
        state.connections.find(c => c.id === finding.connectionId) ||
        issueSource(finding.connectionId);
      info.append(
        title,
        node(
          'p',
          'small subtle',
          `${connection?.name || 'Removed connection'} · ${providerFor(finding.provider)?.label || finding.provider}${finding.findingId ? ` · ${finding.findingId}` : ''}${finding.generated ? ' · Created by Threatlint' : ' · Read from source'}`,
        ),
      );
      const details = node('div', 'management-finding-meta');
      details.append(
        node(
          'span',
          'management-badge',
          isFalsePositive(finding) ? 'False positive' : finding.state || 'Open',
        ),
      );
      if (finding.issueType)
        details.append(node('span', 'management-badge muted', finding.issueType));
      if (finding.severity && finding.severity !== 'UNSPECIFIED') {
        const severity = String(finding.severity).toLowerCase();
        details.append(
          node(
            'span',
            `management-severity severity-${SEVERITY_CLASSES.has(severity) ? severity : 'unspecified'}`,
            finding.severity,
          ),
        );
      }
      if (finding.updatedAt) {
        const date = new Date(finding.updatedAt);
        if (!Number.isNaN(date.getTime()))
          details.append(node('span', 'small subtle', `Updated ${date.toLocaleDateString()}`));
      }
      info.append(details);
      row.append(info);
      if (!isClosed(finding) && !pullOnly(connection) && !automaticServiceNow(finding)) {
        const close = button('Close as false positive', () => openTicket('close', finding));
        close.disabled = !can('manageFindings') || !connection || connection.enabled === false;
        row.append(close);
      }
      if (pr) row.append(pr.open);
      list.append(row);
    }
    pullRequests.refreshSelection();
  }
  async function syncFindings(buttonNode) {
    buttonNode.disabled = true;
    $('management-findings-error').textContent = '';
    $('management-sync-status').textContent = 'Reading the latest ticket status…';
    try {
      const errors = [];
      let cursor = null;
      let pages = 0;
      let synced = 0;
      let skippedReadOnly = 0;
      const connectionId = $('management-tracker-filter').value;
      if (
        automaticServiceNow(
          issueSource(connectionId) ||
            state.connections.find(connection => connection.id === connectionId),
        )
      ) {
        $('management-sync-status').textContent =
          'Use Pull issues to refresh ServiceNow AVIT records.';
        return;
      }
      do {
        const payload = await api('/api/management/findings/sync', {
          method: 'POST',
          body: { ...(connectionId ? { connectionId } : {}), ...(cursor ? { cursor } : {}) },
        });
        errors.push(...(Array.isArray(payload.errors) ? payload.errors : []));
        synced += payload.findings?.length || 0;
        if (Number.isSafeInteger(payload.skippedReadOnly) && payload.skippedReadOnly > 0)
          skippedReadOnly = Math.max(skippedReadOnly, payload.skippedReadOnly);
        cursor = payload.nextCursor || null;
        pages++;
        $('management-sync-status').textContent =
          `Synced ${synced} ticket${synced === 1 ? '' : 's'}${payload.total ? ` of ${payload.total}` : ''}…`;
      } while (cursor && pages < 100);
      if (cursor)
        errors.push({ id: 'Sync', error: 'More tickets remain. Run sync again to continue.' });
      await loadFindings();
      $('management-sync-status').textContent = errors.length
        ? `Sync finished with ${errors.length} ticket${errors.length === 1 ? '' : 's'} requiring attention. Successful updates are shown.`
        : 'Ticket status is up to date.';
      if (skippedReadOnly)
        $('management-sync-status').textContent +=
          ` ${skippedReadOnly} ServiceNow AVIT record${skippedReadOnly === 1 ? ' is' : 's are'} refreshed with Pull issues.`;
      if (errors.length)
        $('management-findings-error').textContent = errors
          .map(e => `${e.id || 'Ticket'}: ${e.error || 'Could not sync'}`)
          .join(' · ');
    } catch (error) {
      $('management-sync-status').textContent = '';
      $('management-findings-error').textContent = error.message;
    } finally {
      buttonNode.disabled = !can('manageFindings');
    }
  }
  for (const item of document.querySelectorAll('[data-settings-category]'))
    item.addEventListener('click', () => chooseCategory(item.dataset.settingsCategory));
  $('management-configure').addEventListener('click', () => {
    navigate('settings');
    chooseCategory('integrations');
  });
  $('management-refresh').addEventListener('click', loadFindings);
  $('management-search').addEventListener('input', renderFindings);
  $('management-tracker-filter').addEventListener('change', renderFindings);
  $('management-state-filter').addEventListener('change', renderFindings);
  $('management-sync').addEventListener('click', event => syncFindings(event.currentTarget));
  $('management-pull-refresh').addEventListener('click', loadIssueSources);
  $('management-pull-all').addEventListener('click', () => selectIssueSources(true));
  $('management-pull-clear').addEventListener('click', () => selectIssueSources(false));
  $('management-pull-state').addEventListener('change', invalidateIssuePull);
  $('management-pull-start').addEventListener('click', () => {
    void pullIssues();
  });
  $('management-pull-snow-filters').addEventListener('click', () =>
    $('management-avits-title').scrollIntoView({ behavior: 'smooth', block: 'start' }),
  );
  document.addEventListener('threatlint:member-changed', organization.showReceivedBy);
  document.addEventListener('threatlint:view', event => {
    if (event.detail.view === 'settings') {
      chooseCategory(state.category);
      void loadAccess();
    }
    if (event.detail.view === 'management') {
      void Promise.all([loadConnections(), loadFindings(), loadIssueSources(), loadAccess()]).then(
        () => {
          renderConnections();
          renderFindings();
        },
      );
    }
  });
  // The desktop goes on with this page after its person has signed in again (shared-library.js). A
  // step that was refused as the sign-in ended left a reason in place of the members.
  document.addEventListener('threatlint:signed-in', () => {
    if (!$('view-settings').hidden && state.category === 'access') void loadAccess();
  });
  document.addEventListener('threatlint:settings-section', event => {
    chooseCategory(settingsCategoryFor(event.detail.section));
    void openSection(event.detail.section);
  });
  document.addEventListener('threatlint:context', event => {
    state.contextSession = event.detail.session?.id || null;
  });
  document.addEventListener('threatlint:ticket-create', async event => {
    await loadConnections();
    await openTicket('create', event.detail);
  });
  document.addEventListener('threatlint:ticket-push', async event => {
    await loadConnections();
    await openTicket('push', event.detail);
  });
  document.addEventListener('threatlint:integration-status', event =>
    integrationStatus(event.detail),
  );
  document.addEventListener('threatlint:integration-connected', event =>
    integrationConnected(event.detail),
  );
  async function boot() {
    initializeAvits();
    await loadAccess();
    if (!state.providers.length) state.providers = fallbackProviders;
    applyAccess();
    // Opened while this page started, Roles & access has loaded already.
    if (state.category !== 'access') chooseCategory(state.category);
    if (!$('view-management').hidden) {
      await Promise.all([loadConnections(), loadFindings(), loadIssueSources()]);
    } else if (profile?.organization) {
      // Every member is told of a connection that goes to a new place, on whatever page.
      await loadConnections();
    }
  }
  // boot runs the page; the rest is what web/tests/management-pull-ui.test.cjs drives directly.
  return {
    boot,
    state,
    issuePull,
    loadIssueSources,
    loadFindings,
    loadAccess,
    pullIssues,
    invalidateIssuePull,
    renderFindings,
    renderConnections,
    trackerConnections,
    openConnection,
    openTicket,
    pullRequests,
    safeLink,
    syncFindings,
  };
};

// The page entry. The parts are read and frozen before the first await, so no later script can
// change them; Management is created once, after the profile is ready. Without every part, or
// when a factory throws while the page is built, it boots nothing and sends nothing: it says why
// in the console, and the Management view shows one fixed sentence in place of its content, so
// no control a part had already wired stays in reach.
(async () => {
  const { el: node, checkedHttpsUrl, modelName } = window.ThreatlintKernel;
  const parts = Object.freeze(window.ThreatlintManagement);
  const unavailable = () => {
    const view = document.getElementById('view-management');
    if (!view) return;
    for (const child of view.children) child.hidden = true;
    const notice = node(
      'p',
      'form-error',
      'Management did not start: reload the page to try again.',
    );
    notice.setAttribute('role', 'alert');
    view.append(notice);
  };
  const missing = [
    'createAccessPanel',
    'createMembersPanel',
    'createOrganizationPanel',
    'createGithubAccessPanel',
    'createModelPanel',
    'createConnections',
    'createIntegrations',
    'createTicketDialogs',
    'createPullRequests',
  ].filter(name => typeof parts[name] !== 'function');
  if (missing.length) {
    console.error(`Management did not start: ${missing.join(', ')} did not load.`);
    unavailable();
    return;
  }
  if (!document.getElementById('view-management')) return;
  try {
    await window.ThreatlintProfile?.ready;
  } catch {
    return;
  }
  const env = {
    document,
    window,
    location,
    confirm,
    FormData,
    CustomEvent,
    setTimeout,
    clearTimeout,
    node,
    checkedHttpsUrl,
    modelName,
  };
  let management;
  try {
    management = parts.createManagement(env, parts);
  } catch (error) {
    console.error('Management did not start:', error);
    unavailable();
    return;
  }
  await management.boot();
})();

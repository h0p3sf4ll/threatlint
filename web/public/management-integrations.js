'use strict';

// The Integrations part of the Settings page: one list per group of integrations, each row with
// its status and a Connect or Manage button, and the connect sub-card. Issue trackers and the
// token source-control providers are saved connections, opened in #management-connection-dialog
// with their provider locked; every other integration has one saved configuration whose form
// (owned by workbench-integration-settings.js or scanners.js) is shown alone in
// #integration-connect-dialog. Those scripts announce what they load and save with
// threatlint:integration-status and threatlint:integration-connected, which management.js hears
// and hands to integrationStatus and integrationConnected. management.js calls
// createIntegrations once and passes, by name, every page global and helper these functions use;
// no browser global but window is defined here (see eslint.config.cjs). No secret is read here.
(window.ThreatlintManagement ||= {}).createIntegrations = function createIntegrations({
  $,
  document,
  profile,
  state,
  api,
  node,
  toast,
  can,
  mayChange,
  automaticServiceNow,
  openConnection,
  connectionCard,
  connectionsLoaded,
  reloadConnections,
  models,
}) {
  // The client catalog. providers: the saved-connection providers of a row (any number of named
  // connections each; the first is the one a new connection starts with); form: the id of the one
  // form that connects it. organization: what the row has instead while an organization is open,
  // whose connections are all saved ones; null leaves the row out.
  const GROUPS = Object.freeze([
    {
      id: 'trackers',
      title: 'Issue trackers',
      items: [
        {
          id: 'azure-boards',
          name: 'Azure Boards',
          providers: ['azure-boards'],
          description: 'Track findings as Azure DevOps work items in a project.',
        },
        {
          id: 'jira',
          name: 'Jira',
          providers: ['jira'],
          description: 'Create and close tickets in Jira Cloud projects, and pull their issues.',
        },
        {
          id: 'github-issues',
          name: 'GitHub Issues',
          providers: ['github-issues'],
          description: 'Open and close issues in a GitHub repository.',
        },
        {
          id: 'defectdojo',
          name: 'DefectDojo',
          form: 'dojo-form',
          // An organization has one DefectDojo connection, the next row's.
          organization: null,
          description: 'Fetch findings for review and post verdicts back.',
        },
        {
          id: 'defectdojo-tracker',
          name: 'DefectDojo findings',
          providers: ['defectdojo'],
          description: 'Push findings into a DefectDojo test, and pull and close them.',
        },
        {
          id: 'servicenow',
          name: 'ServiceNow AVR',
          form: 'servicenow-form',
          organization: ['servicenow'],
          description:
            'Import application vulnerable items (AVITs) for triage, Metrics and closure.',
        },
      ],
    },
    {
      id: 'source-control',
      title: 'Source control',
      items: [
        {
          id: 'github',
          name: 'GitHub',
          providers: ['github'],
          description: 'Repositories on github.com with a personal or fine-grained access token.',
        },
        {
          id: 'github-enterprise-cloud',
          name: 'GitHub Enterprise Cloud',
          providers: ['github-enterprise-cloud'],
          description:
            'Enterprise organizations on github.com or a GHE.com data residency subdomain.',
        },
        {
          id: 'github-enterprise-server',
          name: 'GitHub Enterprise Server',
          providers: ['github-enterprise-server'],
          description: 'A self-hosted GitHub Enterprise Server.',
        },
        {
          id: 'github-app',
          name: 'GitHub App',
          providers: ['github-app'],
          description: 'Short-lived installation tokens for clones, PR comments and issues.',
        },
        {
          id: 'azure-devops',
          name: 'Azure DevOps',
          providers: ['azure-devops'],
          description:
            'Repositories in one organization per connection, with a PAT or a Microsoft Entra sign-in.',
        },
        {
          id: 'gitlab',
          name: 'GitLab',
          providers: ['gitlab'],
          description: 'Projects on gitlab.com or a GitLab Self-Managed or Dedicated server.',
        },
        {
          id: 'bitbucket',
          name: 'Bitbucket',
          providers: ['bitbucket', 'bitbucket-server'],
          description: 'Repositories in a Bitbucket Cloud workspace or on Bitbucket Data Center.',
        },
      ],
    },
    {
      id: 'scanning',
      title: 'Scanning and code analysis',
      items: [
        {
          id: 'sonarqube',
          name: 'SonarQube / SonarCloud',
          form: 'sonar-form',
          organization: ['sonarqube'],
          description: 'Review issues and security hotspots and post verdicts back.',
        },
        {
          id: 'semgrep',
          name: 'Semgrep AppSec Platform',
          form: 'semgrep-form',
          organization: ['semgrep'],
          description: 'Ignore proven false positives and replace rules with tuned versions.',
        },
      ],
    },
  ]);
  const MODELS = Object.freeze({
    id: 'models',
    title: 'Model services',
    items: [
      ['claude', 'Anthropic (Claude)'],
      ['bedrock', 'Amazon Bedrock'],
      ['foundry', 'Microsoft Foundry'],
      ['openai', 'OpenAI'],
      ['gemini', 'Google Gemini'],
      ['grok', 'xAI Grok'],
    ].map(([id, name]) => ({
      id,
      name,
      providers: [id],
      description: 'Reviews with an API key of the organization.',
    })),
  });
  const ORGANIZATION_GROUPS = Object.freeze([
    ...GROUPS.map(group => ({
      ...group,
      items: group.items
        .filter(item => item.organization !== null)
        .map(item =>
          item.organization ? { ...item, form: undefined, providers: item.organization } : item,
        ),
    })),
    MODELS,
  ]);
  /** Groups with their rows by id, and the row of each saved-connection provider: one row may hold
   * several (Bitbucket Cloud and Bitbucket Data Center), and integration-connected names a provider. */
  function catalogue(groups) {
    const items = groups.flatMap(group => group.items);
    return {
      groups,
      items: new Map(items.map(item => [item.id, item])),
      providerRows: new Map(
        items.flatMap(item => (item.providers || []).map(provider => [provider, item.id])),
      ),
    };
  }
  const OWN = catalogue(GROUPS);
  const SHARED = catalogue(ORGANIZATION_GROUPS);
  const shown = () => (state.organization ? SHARED : OWN);
  // The Settings sections that name one integration. github is the GitHub App, as every earlier
  // link meant it; ado is Azure DevOps, whose service-account row its sign-in types replaced;
  // tracker-<id> are the triage tracker cards these rows replace. A Map compares without
  // coercion, so a section that is not a string never matches a key.
  const SECTIONS = new Map([
    ...[...OWN.items.keys()].map(id => [id, id]),
    ['github', 'github-app'],
    ['ado', 'azure-devops'],
    ['tracker-github', 'github-issues'],
    ['tracker-jira', 'jira'],
    ['tracker-azure-devops', 'azure-boards'],
  ]);
  // Whether each single-configuration integration is connected, as its script last announced.
  const configured = new Map();
  // The saved-connection rows whose connections are shown.
  const expanded = new Set();
  // The integration whose form the sub-card shows.
  let current = null;
  // The sub-card's fields the user changed since it opened, with what they typed, so a status
  // load that finishes while the sub-card is open does not overwrite them.
  const edited = new Map();
  // Settings the standalone CLI saved that a local Workbench can import as saved connections, by
  // the row that offers them: the Azure DevOps organizations of `threatlint ado login` and the
  // App of `threatlint github login`. Only their names reach the page, never a secret.
  const IMPORTS = new Map([
    ['azure-devops', 'ado'],
    ['github-app', 'github-app'],
  ]);
  const importable = new Map();

  function groupOf(item) {
    return shown().groups.find(group => group.items.includes(item));
  }
  function connectionsOf(item) {
    return state.connections.filter(
      connection =>
        item.providers.includes(connection.provider) && !automaticServiceNow(connection),
    );
  }
  /** The saved connections Threatlint uses: a disabled one is listed but does not connect. */
  function enabledOf(item) {
    return connectionsOf(item).filter(connection => connection.enabled !== false);
  }
  function connected(item) {
    return item.providers ? enabledOf(item).length > 0 : configured.get(item.id) === true;
  }
  /** What a row with these enabled connections is. Those of an organization are only kept, never tried. */
  function statusOf(enabled) {
    if (!state.organization) return 'Connected';
    return enabled.every(connection => connection.secrets?.length) ? 'Saved' : 'No token';
  }
  function rowOf(id) {
    return [...$('management-connections').querySelectorAll('.integration-row')].find(
      entry => entry.dataset.integration === id,
    );
  }
  /** A row's Connect or Manage button, or its Add connection button when asked. */
  function controlOf(id, control = 'action') {
    const entry = rowOf(id);
    if (!entry) return null;
    const another = entry.querySelector('.integration-connect-another');
    return control === 'another' && another && !another.parentNode.hidden
      ? another
      : entry.querySelector('.integration-row-actions button');
  }
  /**
   * Rebuilds every row. The focus stays on the row it was in (its new Connect or Manage button,
   * or Add connection), since the button the keyboard was on is replaced.
   */
  function renderConnections() {
    // The connections of the open organization are not known: this computer's rows are not theirs.
    if (state.organization?.unread) return;
    const list = $('management-connections');
    const active = document.activeElement;
    const focused = active && list.contains(active) ? active.closest('.integration-row') : null;
    const control = active?.classList?.contains('integration-connect-another')
      ? 'another'
      : 'action';
    list.replaceChildren();
    for (const group of shown().groups) {
      const section = node('section', 'integration-group');
      section.dataset.integrationGroup = group.id;
      const heading = node('h3', '', group.title);
      heading.id = `integration-group-${group.id}`;
      section.setAttribute('aria-labelledby', heading.id);
      const rows = node('ul', 'integration-list');
      for (const item of group.items) rows.append(row(item));
      section.append(heading, ...(group === MODELS ? [models.summary()] : []), rows);
      list.append(section);
    }
    if (focused) controlOf(focused.dataset.integration, control)?.focus();
  }
  function row(item) {
    const entry = node('li', 'integration-row');
    entry.dataset.integration = item.id;
    const summary = node('div', 'integration-row-summary');
    const info = node('div', 'integration-row-info');
    info.append(node('strong', '', item.name), node('p', 'subtle small', item.description));
    const saved = item.providers ? connectionsOf(item) : [];
    const enabled = item.providers ? enabledOf(item) : [];
    const isConnected = connected(item);
    const badge = node(
      'span',
      `management-badge integration-status${isConnected ? '' : ' muted'}`,
      isConnected
        ? `${statusOf(enabled)}${enabled.length > 1 ? ` · ${enabled.length}` : ''}`
        : 'Not connected',
    );
    const action = node(
      'button',
      `button ${isConnected ? 'secondary' : 'primary'} small-button`,
      isConnected ? 'Manage' : 'Connect',
    );
    action.type = 'button';
    action.setAttribute('aria-label', `${isConnected ? 'Manage' : 'Connect'} ${item.name}`);
    const readOnly = Boolean(state.organization) && !mayChange();
    if (readOnly) {
      action.textContent = 'Show';
      action.setAttribute('aria-label', `Show ${item.name}`);
      action.hidden = !isConnected;
    } else {
      action.dataset.managementAdmin = '';
      action.disabled = !mayChange();
    }
    const controls = node('div', 'integration-row-actions');
    controls.append(...(saved.some(models.isChosen) ? [models.tag()] : []), badge, action);
    const names = importable.get(IMPORTS.get(item.id)) || [];
    if (names.length) controls.append(importButton(item, names));
    summary.append(info, controls);
    entry.append(summary);
    if (item.providers && saved.length) {
      // Every saved connection is listed, a disabled one with its Disabled badge. While none is
      // enabled the row offers Connect and its disabled connections stay in view.
      const details = node('div', 'integration-connections');
      details.id = `integration-connections-${item.id}`;
      details.hidden = isConnected && !expanded.has(item.id);
      for (const connection of saved) details.append(connectionCard(connection));
      if (isConnected) {
        const another = node('button', 'text-button integration-connect-another', 'Add connection');
        another.type = 'button';
        another.setAttribute('aria-label', `Add a ${item.name} connection`);
        another.dataset.managementAdmin = '';
        another.disabled = !mayChange();
        another.hidden = readOnly;
        another.addEventListener('click', () => openIntegration(item.id));
        details.append(another);
        action.setAttribute('aria-controls', details.id);
        action.setAttribute('aria-expanded', String(!details.hidden));
        // Manage shows and hides this provider's saved connections.
        action.addEventListener('click', () => {
          if (expanded.has(item.id)) expanded.delete(item.id);
          else expanded.add(item.id);
          details.hidden = !expanded.has(item.id);
          action.setAttribute('aria-expanded', String(!details.hidden));
        });
      } else action.addEventListener('click', () => openIntegration(item.id));
      entry.append(details);
    } else action.addEventListener('click', () => openIntegration(item.id));
    return entry;
  }
  /** Import from the CLI: tests and saves what the CLI saved for this row, then reloads the list. */
  function importButton(item, names) {
    const source = IMPORTS.get(item.id);
    const control = node('button', 'button secondary small-button integration-import', 'Import');
    control.type = 'button';
    control.setAttribute(
      'aria-label',
      `Import ${item.name} settings saved by the Threatlint CLI: ${names.join(', ')}`,
    );
    control.title = `Saved by the Threatlint CLI: ${names.join(', ')}`;
    control.dataset.managementAdmin = '';
    control.disabled = !can('manageSettings');
    control.addEventListener('click', async () => {
      control.disabled = true;
      try {
        const result = await api(`/api/management/connections/import/${source}`, {
          method: 'POST',
          body: {},
        });
        importable.delete(source);
        await reloadConnections();
        const imported = Array.isArray(result?.imported) ? result.imported : [];
        const failed = Array.isArray(result?.failed) ? result.failed : [];
        toast(
          imported.length
            ? `Imported ${imported.map(entry => entry?.name ?? entry).join(', ')}.`
            : `${item.name} settings imported.`,
        );
        for (const entry of failed)
          toast(`${entry?.organization ?? entry?.name ?? item.name}: ${entry?.reason}`, true);
        renderConnections();
      } catch (error) {
        toast(error.message, true);
        control.disabled = !can('manageSettings');
      }
    });
    return control;
  }
  /**
   * Asks which CLI settings can be imported, on a local Workbench only (a hosted workspace has no
   * CLI settings to read), and shows Import on the rows that have some. A failed or empty answer
   * offers nothing.
   */
  async function loadImports() {
    importable.clear();
    if (profile?.web || state.organization || !can('manageSettings')) return;
    await Promise.all(
      [...IMPORTS.values()].map(async source => {
        try {
          const listed = await api(`/api/management/connections/import/${source}`);
          const names = (Array.isArray(listed?.items) ? listed.items : [])
            .map(entry => (typeof entry === 'string' ? entry : entry?.name))
            .filter(name => typeof name === 'string' && name);
          if (names.length) importable.set(source, names);
        } catch {
          // Nothing to import.
        }
      }),
    );
    if (importable.size) renderConnections();
  }
  /** The sub-card's heading and submit wording for a single-configuration integration. */
  function nameSubCard(item) {
    const isConnected = connected(item);
    const form = $(item.form);
    const submit = form?.querySelector('button[type="submit"]');
    if (submit) submit.textContent = isConnected ? 'Save and reconnect' : 'Connect';
    $('integration-connect-title').textContent =
      `${isConnected ? 'Manage' : 'Connect'} ${item.name}`;
  }
  /** Opens the connect sub-card of one integration from the catalog; anything else is ignored. */
  function openIntegration(id) {
    const item = shown().items.get(id);
    if (!item || !mayChange()) return;
    if (item.providers) {
      openConnection(null, item.providers);
      return;
    }
    current = item.id;
    edited.clear();
    for (const form of $('integration-connect-body').querySelectorAll('form')) {
      form.hidden = form.id !== item.form;
      if (form.hidden) continue;
      const alert = form.querySelector('[role="alert"]');
      if (alert) alert.textContent = '';
    }
    $('integration-connect-eyebrow').textContent = groupOf(item).title.toUpperCase();
    nameSubCard(item);
    $('integration-connect-dialog').showModal();
  }
  /**
   * Brings a saved-connection provider's row into view with its saved connections shown, and the
   * focus on its Manage (or Connect) button.
   */
  function revealIntegration(item) {
    expanded.add(item.id);
    renderConnections();
    const entry = rowOf(item.id);
    if (!entry) return;
    entry.scrollIntoView({ behavior: 'smooth', block: 'center' });
    controlOf(item.id)?.focus();
  }
  /**
   * Opens what a Settings section names (servicenow, tracker-jira, ...), if anything; models is the
   * group of the organization's model services. A
   * saved-connection provider waits for the saved connections: one that has some shows them under
   * its row, since a blank connect dialog would add a duplicate; one that has none opens the
   * dialog to connect the first.
   */
  async function openSection(section) {
    if (section === 'models') {
      await connectionsLoaded();
      const heading = document.getElementById(`integration-group-${MODELS.id}`);
      if (!heading) return;
      heading.tabIndex = -1;
      heading.scrollIntoView({ behavior: 'smooth', block: 'start' });
      heading.focus({ preventScroll: true });
      return;
    }
    if (!SECTIONS.has(section)) return;
    const own = OWN.items.get(SECTIONS.get(section));
    if (!own.providers && !profile?.organization) {
      openIntegration(own.id);
      return;
    }
    await connectionsLoaded();
    const { items, providerRows } = shown();
    const item = items.get(own.id) || items.get(providerRows.get(own.id));
    if (!item) return;
    if (connectionsOf(item).length) revealIntegration(item);
    else openIntegration(item.id);
  }
  // The Secret source control beside each secret input: <id>-source chooses between typing the
  // secret (<id>-value) and naming an AWS Parameter Store parameter (<id>-reference). The script
  // that owns the form reads them when it connects; only the reference is sent, never a value.
  function showSecretSource(select) {
    const id = select.id.replace(/-source$/, '');
    const reference = select.value === 'parameter';
    $(`${id}-value`).hidden = reference;
    $(`${id}-reference`).hidden = !reference;
    $(`${id}-parameter`).required = reference;
    const input = $(id);
    input.required = !reference && input.dataset.secretRequired === 'true';
    if (reference) input.value = '';
  }
  function resetSecretSources(root) {
    for (const select of root.querySelectorAll('.secret-source-select')) {
      select.value = 'value';
      for (const suffix of ['parameter', 'profile', 'region'])
        $(`${select.id.replace(/-source$/, '')}-${suffix}`).value = '';
      showSecretSource(select);
    }
  }
  /**
   * Wires one Secret source control: hidden in a hosted workspace, which has no AWS session on its
   * server (the server refuses Parameter Store), and shown for its current choice. The connection
   * dialog calls it for each secret it builds after this part was created.
   */
  function wireSecretSource(select) {
    if (profile?.web) select.hidden = true;
    select.addEventListener('change', () => showSecretSource(select));
    showSecretSource(select);
  }
  for (const select of document.querySelectorAll('.secret-source-select')) wireSecretSource(select);
  const subCard = $('integration-connect-dialog');
  // What the user types into the open sub-card's text fields. The scripts that own its forms fill
  // them when their saved settings load, which can finish after a deep link has opened the
  // sub-card. A secret input is never read or kept here.
  subCard.addEventListener('input', event => {
    const field = event.target;
    if (
      current &&
      field?.localName === 'input' &&
      !['checkbox', 'radio', 'password'].includes(field.type)
    )
      edited.set(field, field.value);
  });
  // A submit sends what was typed; the load that follows a successful connect fills the saved state.
  subCard.addEventListener('submit', () => edited.clear());
  /** Puts back what the user typed that a status load overwrote while the sub-card was open. */
  function restoreEdits() {
    for (const [field, value] of edited) if (field.value !== value) field.value = value;
  }
  subCard.addEventListener('close', () => {
    current = null;
    edited.clear();
    // A typed secret never outlives the sub-card.
    for (const input of $('integration-connect-body').querySelectorAll('input[type="password"]'))
      input.value = '';
    resetSecretSources($('integration-connect-body'));
  });
  $('management-connection-dialog').addEventListener('close', () =>
    resetSecretSources($('management-connection-dialog')),
  );
  /**
   * threatlint:integration-status: a single-configuration integration's saved state. Its script
   * announces it after filling its form, so an open sub-card of it gets back what the user typed
   * and is renamed for the state (Connect or Manage).
   */
  function integrationStatus(detail) {
    const item = shown().items.get(detail?.integration);
    if (!item || item.providers) return;
    configured.set(item.id, detail.connected === true);
    renderConnections();
    if (current === item.id) {
      restoreEdits();
      nameSubCard(item);
    }
  }
  /**
   * threatlint:integration-connected: the server tested and saved an integration. The focus goes
   * to the row's new Manage button, since the one the sub-card was opened from is replaced.
   */
  function integrationConnected(detail) {
    const integration = detail?.integration;
    // A saved connection names its provider; a settings form names its own row (DefectDojo is both).
    const { items, providerRows } = shown();
    const item = items.get(
      detail?.connection
        ? providerRows.get(integration)
        : items.has(integration)
          ? integration
          : providerRows.get(integration),
    );
    if (!item) return;
    if (item.providers) expanded.add(item.id);
    else {
      configured.set(item.id, true);
      if (current === item.id) $('integration-connect-dialog').close();
    }
    renderConnections();
    controlOf(item.id)?.focus();
    toast(`${item.name} ${state.organization ? 'saved' : 'connected'}.`);
  }
  return {
    renderConnections,
    providerControl: provider => controlOf(shown().providerRows.get(provider)),
    openIntegration,
    openSection,
    integrationStatus,
    integrationConnected,
    wireSecretSource,
    loadImports,
  };
};

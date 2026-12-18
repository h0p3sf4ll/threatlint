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
  node,
  toast,
  can,
  automaticServiceNow,
  openConnection,
  connectionCard,
}) {
  // The client catalog. provider: a saved-connection provider (any number of named connections);
  // form: the id of the one form that connects it.
  const GROUPS = Object.freeze([
    {
      id: 'trackers',
      title: 'Issue trackers',
      items: [
        {
          id: 'jira',
          name: 'Jira',
          provider: 'jira',
          description: 'Create and close tickets in Jira Cloud projects, and pull their issues.',
        },
        {
          id: 'azure-boards',
          name: 'Azure Boards',
          provider: 'azure-boards',
          description: 'Track findings as Azure DevOps work items in a project.',
        },
        {
          id: 'github-issues',
          name: 'GitHub Issues',
          provider: 'github-issues',
          description: 'Open and close issues in a GitHub repository.',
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
          provider: 'github',
          description: 'Repository access with a personal or fine-grained access token.',
        },
        {
          id: 'github-app',
          name: 'GitHub App',
          form: 'github-form',
          description: 'Short-lived installation tokens for clones, PR comments and issues.',
        },
        {
          id: 'azure-devops',
          name: 'Azure DevOps',
          provider: 'azure-devops',
          description: 'Repository access with a personal access token.',
        },
        {
          id: 'ado',
          name: 'Azure DevOps service account',
          form: 'ado-form',
          description: 'Repository access and proposed-fix pull requests for AVIT review.',
        },
      ],
    },
    {
      id: 'vulnerability-sources',
      title: 'Vulnerability and ticket sources',
      items: [
        {
          id: 'servicenow',
          name: 'ServiceNow AVIT',
          form: 'servicenow-form',
          description: 'Import application vulnerable items for triage, Metrics and closure.',
        },
      ],
    },
    {
      id: 'findings-management',
      title: 'Findings management',
      items: [
        {
          id: 'defectdojo',
          name: 'DefectDojo',
          form: 'dojo-form',
          description: 'Fetch findings for review and post verdicts back.',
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
          description: 'Review issues and security hotspots and post verdicts back.',
        },
        {
          id: 'semgrep',
          name: 'Semgrep AppSec Platform',
          form: 'semgrep-form',
          description: 'Ignore proven false positives and replace rules with tuned versions.',
        },
      ],
    },
  ]);
  const ITEMS = new Map(GROUPS.flatMap(group => group.items.map(item => [item.id, item])));
  // The Settings sections that name one integration. github is the GitHub App, as every earlier
  // link meant it; tracker-<id> are the triage tracker cards these rows replace. A Map compares
  // without coercion, so a section that is not a string never matches a key.
  const SECTIONS = new Map([
    ...[...ITEMS.keys()].map(id => [id, id]),
    ['github', 'github-app'],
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

  function groupOf(item) {
    return GROUPS.find(group => group.items.includes(item));
  }
  function connectionsOf(item) {
    return state.connections.filter(
      connection => connection.provider === item.provider && !automaticServiceNow(connection),
    );
  }
  function connected(item) {
    return item.provider ? connectionsOf(item).length > 0 : configured.get(item.id) === true;
  }
  function renderConnections() {
    const list = $('management-connections');
    list.replaceChildren();
    for (const group of GROUPS) {
      const section = node('section', 'integration-group');
      section.dataset.integrationGroup = group.id;
      const heading = node('h3', '', group.title);
      heading.id = `integration-group-${group.id}`;
      section.setAttribute('aria-labelledby', heading.id);
      const rows = node('ul', 'integration-list');
      for (const item of group.items) rows.append(row(item));
      section.append(heading, rows);
      list.append(section);
    }
  }
  function row(item) {
    const entry = node('li', 'integration-row');
    entry.dataset.integration = item.id;
    const summary = node('div', 'integration-row-summary');
    const info = node('div', 'integration-row-info');
    info.append(node('strong', '', item.name), node('p', 'subtle small', item.description));
    const saved = item.provider ? connectionsOf(item) : [];
    const isConnected = connected(item);
    const badge = node(
      'span',
      `management-badge integration-status${isConnected ? '' : ' muted'}`,
      isConnected
        ? saved.length > 1
          ? `Connected · ${saved.length}`
          : 'Connected'
        : 'Not connected',
    );
    const action = node(
      'button',
      `button ${isConnected ? 'secondary' : 'primary'} small-button`,
      isConnected ? 'Manage' : 'Connect',
    );
    action.type = 'button';
    action.setAttribute('aria-label', `${isConnected ? 'Manage' : 'Connect'} ${item.name}`);
    action.dataset.managementAdmin = '';
    action.disabled = !can('manageSettings');
    const controls = node('div', 'integration-row-actions');
    controls.append(badge, action);
    summary.append(info, controls);
    entry.append(summary);
    if (item.provider && saved.length) {
      const details = node('div', 'integration-connections');
      details.id = `integration-connections-${item.id}`;
      details.hidden = !expanded.has(item.id);
      for (const connection of saved) details.append(connectionCard(connection));
      const another = node('button', 'text-button integration-connect-another', 'Connect another');
      another.type = 'button';
      another.setAttribute('aria-label', `Connect another ${item.name} account`);
      another.dataset.managementAdmin = '';
      another.disabled = !can('manageSettings');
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
      entry.append(details);
    } else action.addEventListener('click', () => openIntegration(item.id));
    return entry;
  }
  /** Opens the connect sub-card of one integration from the catalog; anything else is ignored. */
  function openIntegration(id) {
    const item = ITEMS.get(id);
    if (!item || !can('manageSettings')) return;
    if (item.provider) {
      openConnection(null, item.provider);
      return;
    }
    const isConnected = connected(item);
    current = item.id;
    for (const form of $('integration-connect-body').querySelectorAll('form')) {
      form.hidden = form.id !== item.form;
      if (form.hidden) continue;
      const alert = form.querySelector('[role="alert"]');
      if (alert) alert.textContent = '';
      const submit = form.querySelector('button[type="submit"]');
      if (submit) submit.textContent = isConnected ? 'Save and reconnect' : 'Connect';
    }
    $('integration-connect-eyebrow').textContent = groupOf(item).title.toUpperCase();
    $('integration-connect-title').textContent =
      `${isConnected ? 'Manage' : 'Connect'} ${item.name}`;
    $('integration-connect-dialog').showModal();
  }
  /** Opens the sub-card a Settings section names (servicenow, tracker-jira, ...), if any. */
  function openSection(section) {
    if (SECTIONS.has(section)) openIntegration(SECTIONS.get(section));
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
  for (const select of document.querySelectorAll('.secret-source-select')) {
    // A hosted workspace has no AWS session on its server, which refuses Parameter Store.
    if (profile?.web) select.hidden = true;
    select.addEventListener('change', () => showSecretSource(select));
  }
  $('integration-connect-dialog').addEventListener('close', () => {
    current = null;
    // A typed secret never outlives the sub-card.
    for (const input of $('integration-connect-body').querySelectorAll('input[type="password"]'))
      input.value = '';
    resetSecretSources($('integration-connect-body'));
  });
  $('management-connection-dialog').addEventListener('close', () =>
    resetSecretSources($('management-connection-dialog')),
  );
  /** threatlint:integration-status: a single-configuration integration's saved state. */
  function integrationStatus(detail) {
    const item = ITEMS.get(detail?.integration);
    if (!item || item.provider) return;
    configured.set(item.id, detail.connected === true);
    renderConnections();
  }
  /** threatlint:integration-connected: the server tested and saved an integration. */
  function integrationConnected(detail) {
    const item = ITEMS.get(detail?.integration);
    if (!item) return;
    if (item.provider) expanded.add(item.id);
    else {
      configured.set(item.id, true);
      if (current === item.id) $('integration-connect-dialog').close();
    }
    renderConnections();
    toast(`${item.name} connected.`);
  }
  return {
    renderConnections,
    openIntegration,
    openSection,
    integrationStatus,
    integrationConnected,
  };
};

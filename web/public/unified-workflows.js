'use strict';

(() => {
  const $ = id => document.getElementById(id);
  const trackers = { github: 'GitHub Issues', jira: 'Jira', 'azure-devops': 'Azure DevOps Boards' };
  let context;
  const node = (tag, text) => {
    const value = document.createElement(tag);
    if (text) value.textContent = text;
    return value;
  };
  const navigate = view =>
    document.dispatchEvent(new CustomEvent('threatlint:navigate', { detail: { view } }));
  async function api(url, body, method) {
    const result = await (window.ThreatlintProfile?.fetch || fetch)(url, {
      method: method || (body ? 'POST' : 'GET'),
      headers: { 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    const data = await result.json();
    if (!result.ok) throw new Error(data.error || 'Request failed');
    return data;
  }
  function field(parent, id, title, type = 'text', placeholder = '') {
    const label = node('label', title);
    label.htmlFor = id;
    const input = node('input');
    input.id = id;
    input.type = type;
    input.placeholder = placeholder;
    input.autocomplete = 'off';
    parent.append(label, input);
    return input;
  }
  async function wire() {
    try {
      await window.ThreatlintProfile?.ready;
    } catch {
      return;
    }
    if ($('view-security')) {
      for (const view of ['workbench', 'security', 'sources']) {
        const nav = node('div');
        nav.className = 'operations-button-row';
        nav.setAttribute('aria-label', 'Review code workflow');
        for (const [destination, label] of [
          ['workbench', 'Specialist review'],
          ['security', 'Run scanners'],
          ['sources', 'Connect source'],
        ]) {
          const button = node('button', label);
          button.type = 'button';
          button.className = `button ${destination === view ? 'primary' : 'secondary'}`;
          button.addEventListener('click', () => navigate(destination));
          nav.append(button);
        }
        $(`view-${view}`).prepend(nav);
      }
    }
    const root = $('unified-triage');
    if (!root) return;
    const selector = node('select');
    selector.id = 'triage-source';
    selector.setAttribute('aria-label', 'Finding source');
    for (const [id, label] of Object.entries({
      servicenow: 'ServiceNow',
      ...trackers,
      dojo: 'DefectDojo',
      sonar: 'SonarQube',
      report: 'Scan report upload',
    })) {
      const option = node('option', label);
      option.value = id;
      selector.append(option);
    }
    const controls = node('div');
    controls.className = 'triage-controls';
    const sourceField = node('div');
    sourceField.className = 'triage-source-field';
    const label = node('label', 'Finding source');
    label.htmlFor = selector.id;
    sourceField.append(label, selector);
    controls.append(sourceField);
    root.append(controls);
    const panels = { servicenow: $('fpreview-form') };
    for (const tool of ['dojo', 'sonar']) {
      panels[tool] = document.querySelector(`.scanner-review[data-scanner-tool="${tool}"]`);
      root.append(panels[tool]);
    }
    const form = node('form');
    form.className = 'settings-card';
    form.noValidate = true;
    const refs = field(form, 'triage-ticket-refs', 'Ticket IDs', 'text', 'SEC-123, SEC-124');
    const source = field(
      form,
      'triage-ticket-source',
      'Source code link (optional)',
      'url',
      'https://github.com/team/repository',
    );
    const branch = field(form, 'triage-ticket-branch', 'Source branch (optional)');
    const useWorkspace = node('input');
    useWorkspace.type = 'checkbox';
    useWorkspace.id = 'triage-ticket-workspace';
    const useLabel = node('label', 'Use the current workspace for source context');
    useLabel.prepend(useWorkspace);
    form.append(useLabel);
    form.append(
      node(
        'p',
        'Tickets are untrusted evidence. Add the matching source revision for stronger verdicts. Scanner tuning requires a proven false positive and an exact scanner target.',
      ),
    );
    // Tracker connections live in Settings → Integrations; this opens the chosen tracker's row.
    const connect = node('button');
    connect.type = 'button';
    connect.className = 'text-button';
    connect.addEventListener('click', () =>
      document.dispatchEvent(
        new CustomEvent('threatlint:settings-open', {
          detail: { section: `tracker-${selector.value}` },
        }),
      ),
    );
    // While an organization is open, no tracker can be used, and Settings cannot change that.
    const noTickets = window.ThreatlintProfile?.noTickets?.() || '';
    connect.hidden = Boolean(noTickets);
    form.append(connect);
    if (noTickets) form.append(node('p', noTickets));
    const start = node('button', 'Triage tickets');
    start.className = 'button primary';
    start.type = 'submit';
    start.disabled = Boolean(noTickets);
    start.title = noTickets;
    const error = node('p');
    error.setAttribute('role', 'alert');
    // Where the results go: shared-organizations.js writes it while an organization is open.
    const results = node('p');
    results.className = 'results-line';
    results.dataset.organizationResults = '';
    results.hidden = true;
    form.append(results, start, error);
    root.append(form);
    const upload = node('button', 'Upload a scan report →');
    upload.type = 'button';
    upload.className = 'button primary';
    upload.addEventListener('click', () => navigate('scanimport'));
    controls.append(upload);
    function choose(value = selector.value) {
      selector.value = value;
      // #fpreview-results is the review-sets pane: the selected set decides it, not the source.
      for (const [id, panel] of Object.entries(panels)) panel.hidden = id !== value;
      form.hidden = !Object.hasOwn(trackers, value);
      upload.hidden = value !== 'report';
      if (Object.hasOwn(trackers, value))
        connect.textContent = `Connect ${trackers[value]} in Settings → Integrations`;
      refs.placeholder =
        value === 'github'
          ? '#123, #124 (configured repository)'
          : value === 'azure-devops'
            ? '123, ADO-124'
            : 'SEC-123, SEC-124';
    }
    selector.addEventListener('change', () => choose());
    document.addEventListener('threatlint:triage-source', event => choose(event.detail.source));
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (noTickets) return;
      error.textContent = '';
      if (!context?.ready) {
        error.textContent =
          'Choose a model in Settings and authorize sharing before triaging tickets.';
        return;
      }
      if (source.value.trim() && useWorkspace.checked) {
        error.textContent = 'Choose either the current workspace or a source link.';
        return;
      }
      start.disabled = true;
      try {
        const result = await api(`/api/issue-trackers/${selector.value}/triage`, {
          ...context.settings,
          references: refs.value.trim(),
          ...(useWorkspace.checked ? { workspaceId: context.session?.id } : {}),
          ...(source.value.trim()
            ? { sourceUrl: source.value.trim(), sourceBranch: branch.value.trim() }
            : {}),
          ...window.ThreatlintProfile?.startsFor?.(),
        });
        navigate('scanimport');
        document.dispatchEvent(new CustomEvent('threatlint:triage-accepted', { detail: result }));
      } catch (failure) {
        error.textContent = failure.message;
      } finally {
        start.disabled = false;
      }
    });
    choose();
    document.addEventListener('threatlint:context', event => {
      context = event.detail;
    });
    document.dispatchEvent(new CustomEvent('threatlint:request-context'));
    api('/api/semgrep/engine')
      .then(status => {
        $('scanner-engine-description').textContent = status.descriptor;
        if ($('security-semgrep')) {
          const label = $('security-semgrep').parentNode.querySelector('span');
          if (label)
            label.textContent = `${status.engine === 'pro' ? 'Semgrep Pro' : 'Semgrep Community Edition'} · source code`;
          $('security-semgrep').parentNode.title = status.descriptor;
        }
      })
      .catch(() => {
        $('scanner-engine-description').textContent = 'Semgrep engine status unavailable';
      });
  }
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();

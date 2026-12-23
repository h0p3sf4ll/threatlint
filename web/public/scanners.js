'use strict';

/**
 * DefectDojo and SonarQube in the Workbench: their Settings sections, the DefectDojo / SonarQube review forms, and
 * the confirmed Post to DefectDojo / SonarQube for reviewed findings and imported scan reports. Independent of app.js
 * state: workspace, model settings and the runner socket come from threatlint:context.
 * A review started here is a review set on the Workbench: the review-sets list in Finding triage shows it, follows its
 * events in the set's own view (scanner-run.js) and answers this form through threatlint:scanner-set-reply. Each
 * reviewed finding's Post in that view opens the confirmed dialog here (window.ThreatlintScanners.post).
 * Every write is a separate confirmed request. CSP-safe: DOM nodes and textContent only; values from the tools render as text.
 */
(() => {
  const { el, toast } = window.ThreatlintKernel;
  const $ = id => document.getElementById(id);
  // How long a start waits for the Workbench to answer before the form is usable again.
  const START_TIMEOUT_MS = 15_000;
  const TOOLS = {
    dojo: {
      label: 'DefectDojo',
      example: '123, DOJO-124',
      settings: 'defectdojo',
      attachments: true,
      outcomes: [
        [
          'False positive',
          'PDF report attached, note “Closed by Threatlint as a false positive, see attached report.”, then false_p and inactive.',
        ],
        [
          'True positive',
          'PDF report attached, note “True positive, see attached report.”, then verified (stays active).',
        ],
        [
          'Ambiguous',
          'PDF report attached and note “Ambiguous, see attached report. …”; nothing else changes.',
        ],
      ],
    },
    sonar: {
      label: 'SonarQube',
      example: 'AYxExampleKey01, SONAR-HOTSPOT-AYxExampleKey02',
      settings: 'sonarqube',
      attachments: false,
      outcomes: [
        [
          'False positive',
          'Comment with a summary and where the report lives, then False Positive (hotspots: Reviewed / Safe).',
        ],
        [
          'True positive',
          'Comment, then Confirm when the server offers it (hotspots: comment only).',
        ],
        ['Ambiguous', 'Comment only; nothing else changes. SonarQube stores no attachments.'],
      ],
    },
  };
  const state = {
    context: null,
    // tool -> { requestId, timer } while this form's start waits for the Workbench's answer
    starting: {},
    requests: 0,
    job: null,
    post: null,
    saved: {},
  };

  function button(label, className, action, type = 'button') {
    const node = el('button', className, label);
    node.type = type;
    if (action) node.addEventListener('click', action);
    return node;
  }
  async function api(url, options = {}) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(url, {
      cache: 'no-store',
      ...options,
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok || payload?.error)
      throw new Error(payload?.error || `Request failed (${response.status})`);
    return payload;
  }
  const text = value => (value == null ? '' : String(value));
  const ids = {
    form: tool => `${tool}review-form`,
    refs: tool => `${tool}review-references`,
    label: tool => `${tool}review-label`,
    error: tool => `${tool}review-error`,
    start: tool => `${tool}review-start`,
    status: tool => `${tool}review-connection`,
  };
  // Settings → Integrations, with this tool's connect sub-card open.
  function goSettings(tool) {
    document.dispatchEvent(
      new CustomEvent('threatlint:settings-open', { detail: { section: TOOLS[tool].settings } }),
    );
  }

  // ── Settings ─────────────────────────────────────────────────────────────
  // The forms are shown in the connect sub-card of Settings → Integrations
  // (management-integrations.js), which threatlint:integration-status and
  // threatlint:integration-connected keep in step. A saved token shows as this placeholder, never as
  // a value; a blank token keeps it.
  const MASK = '••••••••••••';
  async function loadSettings(tool) {
    try {
      const saved = await api(`/api/scanners/${tool}/settings`);
      state.saved[tool] = saved;
      $(`${tool}-url`).value = saved.url || '';
      $(`${tool}-token`).value = '';
      $(`${tool}-token`).placeholder = saved.hasToken ? MASK : '';
      $(`${tool}-status`).textContent = saved.hasToken
        ? `Configured (${saved.tokenSource === 'environment' ? 'token from the environment' : `saved in ${saved.path}`}). The token is never shown again.`
        : 'Not configured.';
      document.dispatchEvent(
        new CustomEvent('threatlint:integration-status', {
          detail: { integration: TOOLS[tool].settings, connected: !!(saved.url && saved.hasToken) },
        }),
      );
    } catch (error) {
      $(`${tool}-status`).textContent = `Settings are unavailable: ${error.message}`;
    }
    renderConnection(tool);
  }
  /**
   * The token, or the AWS Parameter Store reference chosen in its Secret source control
   * (index.html: <tool>-token-source, -parameter, -profile and -region); empty when a blank token
   * keeps the saved one. The page never reads the value a reference names: the server resolves it.
   */
  function tokenFor(tool) {
    const id = `${tool}-token`;
    if ($(`${id}-source`).value !== 'parameter') {
      const token = $(id).value.trim();
      return token ? { token } : {};
    }
    const reference = { parameter: $(`${id}-parameter`).value.trim() };
    if (!reference.parameter)
      throw new Error('Enter the AWS Parameter Store parameter name or ARN of the token.');
    for (const name of ['profile', 'region']) {
      const value = $(`${id}-${name}`).value.trim();
      if (value) reference[name] = value;
    }
    return { tokenParameter: reference };
  }
  async function saveSettings(event, tool) {
    event.preventDefault();
    $(`${tool}-error`).textContent = '';
    let token;
    try {
      token = tokenFor(tool);
    } catch (error) {
      $(`${tool}-error`).textContent = error.message;
      return;
    }
    const body = { url: $(`${tool}-url`).value.trim(), ...token };
    const submit = event.target.querySelector('button[type=submit]');
    submit.disabled = true;
    $(`${tool}-status`).textContent =
      body.url || body.token || body.tokenParameter
        ? `Checking the token with ${TOOLS[tool].label}…`
        : 'Removing the saved connection…';
    try {
      await api(`/api/scanners/${tool}/settings`, { method: 'POST', body: JSON.stringify(body) });
      await loadSettings(tool);
      if (body.url) {
        document.dispatchEvent(
          new CustomEvent('threatlint:integration-connected', {
            detail: { integration: TOOLS[tool].settings },
          }),
        );
      } else toast(`${TOOLS[tool].label} settings removed.`);
    } catch (error) {
      $(`${tool}-error`).textContent = error.message;
      $(`${tool}-status`).textContent = '';
    } finally {
      submit.disabled = false;
    }
  }

  // ── Review pages ─────────────────────────────────────────────────────────
  function field(label, input, note) {
    const wrap = el('div', 'scanner-field');
    const caption = el('label', '', label);
    caption.htmlFor = input.id;
    wrap.append(caption, input);
    if (note) wrap.append(el('p', 'field-note small subtle', note));
    return wrap;
  }
  function input(id, placeholder, attributes = {}) {
    const node = el('input');
    node.id = id;
    node.placeholder = placeholder;
    node.autocomplete = 'off';
    node.spellcheck = false;
    Object.assign(node, attributes);
    return node;
  }
  function select(id, options) {
    const node = el('select');
    node.id = id;
    for (const [value, label] of options) {
      const option = el('option', '', label);
      option.value = value;
      node.append(option);
    }
    return node;
  }
  function filterFields(tool) {
    const grid = el('div', 'scanner-filter-grid');
    if (tool === 'dojo') {
      grid.append(
        field('Product id', input('dojo-filter-product', 'e.g. 3', { inputMode: 'numeric' })),
        field(
          'Engagement id',
          input('dojo-filter-engagement', 'optional', { inputMode: 'numeric' }),
        ),
        field('Test id', input('dojo-filter-test', 'optional', { inputMode: 'numeric' })),
        field('Tags', input('dojo-filter-tags', 'comma-separated')),
        field('Severity', input('dojo-filter-severity', 'Critical, High')),
        field(
          'Active',
          select('dojo-filter-active', [
            ['true', 'Active only'],
            ['', 'Any'],
            ['false', 'Inactive only'],
          ]),
        ),
        field(
          'Verified',
          select('dojo-filter-verified', [
            ['', 'Any'],
            ['false', 'Unverified only'],
            ['true', 'Verified only'],
          ]),
        ),
        field('Limit', input('dojo-filter-limit', 'All matching', { inputMode: 'numeric' })),
      );
    } else {
      grid.append(
        field('Project key', input('sonar-filter-project', 'e.g. web')),
        field('Branch', input('sonar-filter-branch', 'main branch when blank')),
        field('Pull request', input('sonar-filter-pullRequest', 'optional')),
        field('Organization', input('sonar-filter-organization', 'SonarCloud only')),
        field('Types', input('sonar-filter-types', 'VULNERABILITY, SECURITY_HOTSPOT')),
        field('Severities', input('sonar-filter-severities', 'BLOCKER, CRITICAL')),
        field('Statuses', input('sonar-filter-statuses', 'OPEN, CONFIRMED, REOPENED / TO_REVIEW')),
        field('Limit', input('sonar-filter-limit', 'All matching', { inputMode: 'numeric' })),
      );
    }
    return grid;
  }
  function readFilter(tool) {
    const value = name => $(`${tool}-filter-${name}`)?.value.trim() || '';
    const words = name =>
      value(name)
        .split(/[\s,]+/)
        .filter(Boolean);
    if (tool === 'dojo') {
      const filter = {
        product: value('product'),
        engagement: value('engagement'),
        test: value('test'),
        tags: words('tags'),
        severity: words('severity').map(
          item => item[0].toUpperCase() + item.slice(1).toLowerCase(),
        ),
        active: value('active'),
        verified: value('verified'),
        limit: value('limit'),
      };
      return filter.product || filter.engagement || filter.test || filter.tags.length
        ? filter
        : null;
    }
    const filter = {
      project: value('project'),
      branch: value('branch'),
      pullRequest: value('pullRequest'),
      organization: value('organization'),
      types: words('types').map(item => item.toUpperCase()),
      severities: words('severities').map(item => item.toUpperCase()),
      statuses: words('statuses').map(item => item.toUpperCase()),
      limit: value('limit'),
    };
    return filter.project ? filter : null;
  }
  function buildReview(container) {
    const tool = container.dataset.scannerTool,
      spec = TOOLS[tool];
    const form = el('form', 'settings-card fpreview-form scanner-review-form');
    form.id = ids.form(tool);
    form.noValidate = true;
    const refs = el('textarea');
    refs.id = ids.refs(tool);
    refs.rows = 3;
    refs.spellcheck = false;
    refs.placeholder = spec.example;
    const label = el('label', '', tool === 'dojo' ? 'Finding ids' : 'Issue or hotspot keys');
    label.htmlFor = refs.id;
    const filters = el('details', 'scanner-filters');
    filters.append(el('summary', 'small', 'Or select by filter'), filterFields(tool));
    // The same rules as the ServiceNow form's #fpreview-label: the Workbench trims it to 80 characters.
    const setName = input(ids.label(tool), 'e.g. Payments sprint findings', {
      type: 'text',
      maxLength: 80,
    });
    setName.setAttribute('aria-describedby', `${ids.label(tool)}-note`);
    const nameNote = el(
      'p',
      'field-note small subtle',
      'Names the set in Review sets. Without a name, sets are numbered: Set 1, Set 2, and so on.',
    );
    nameNote.id = `${ids.label(tool)}-note`;
    const nameLabel = el('label', '', 'Set name (optional)');
    nameLabel.htmlFor = setName.id;
    const outcomes = el('div', 'fpreview-outcomes small subtle');
    for (const [name, detail] of spec.outcomes) {
      const row = el('div');
      row.append(el('strong', '', name), document.createTextNode(` · ${detail}`));
      outcomes.append(row);
    }
    const connection = el('p', 'field-note small');
    connection.id = ids.status(tool);
    connection.setAttribute('aria-live', 'polite');
    const error = el('p', 'form-error');
    error.id = ids.error(tool);
    error.setAttribute('role', 'alert');
    // Where the results go: shared-organizations.js writes it while an organization is open.
    const results = el('p', 'results-line');
    results.dataset.organizationResults = '';
    results.hidden = true;
    const actions = el('div', 'settings-actions');
    // Running sets never lock the form; a set is stopped from its row or its view in Review sets.
    const start = button('Start review set', 'button primary', null, 'submit');
    start.id = ids.start(tool);
    const row = el('div', 'input-row');
    row.append(start);
    actions.append(
      el(
        'span',
        'small subtle',
        'Uses the model chosen in Settings. Nothing is posted until you confirm each finding.',
      ),
      row,
    );
    form.append(
      label,
      refs,
      el(
        'p',
        'field-note small subtle',
        `${tool === 'dojo' ? 'Numbers or DOJO-<id>' : 'Issue keys, or SONAR-HOTSPOT-<key> for hotspots'}, separated by commas, spaces, or new lines. Each finding uses one model run; the set's budget is checked before review. Each review becomes its own review set, and you can start another while sets run.`,
      ),
      filters,
      nameLabel,
      setName,
      nameNote,
      window.ThreatlintPlatformControls.batchControls(`${tool}review`),
      outcomes,
      connection,
      results,
      error,
      actions,
    );
    form.addEventListener('submit', event => {
      event.preventDefault();
      start_(tool);
    });
    container.replaceChildren(form);
  }
  function renderConnection(tool) {
    const node = $(ids.status(tool));
    if (!node) return;
    const saved = state.saved[tool];
    node.replaceChildren();
    if (saved?.hasToken && saved.url) {
      node.className = 'field-note small subtle';
      node.textContent = `Connected to ${saved.url}.`;
      return;
    }
    node.className = 'field-note small fp-status-warn';
    const link = el('a', '', `Set up ${TOOLS[tool].label} in Settings`);
    link.href = '#';
    link.addEventListener('click', event => {
      event.preventDefault();
      goSettings(tool);
    });
    node.append(
      document.createTextNode(`${TOOLS[tool].label} is not configured. `),
      link,
      document.createTextNode(` or run \`threatlint ${tool} login\`.`),
    );
  }
  /** Marks the tool's form as waiting for the Workbench's answer to requestId, or (null) as free again. */
  function busy(tool, requestId) {
    clearTimeout(state.starting[tool]?.timer);
    state.starting[tool] = requestId
      ? {
          requestId,
          timer: setTimeout(() => {
            busy(tool, null);
            $(ids.error(tool)).textContent =
              'The Workbench has not confirmed the new set. If it is not in Review sets, start it again.';
          }, START_TIMEOUT_MS),
        }
      : null;
    $(ids.start(tool)).disabled = !!requestId;
    $(ids.start(tool)).textContent = requestId ? 'Starting…' : 'Start review set';
  }
  function start_(tool) {
    const spec = TOOLS[tool];
    if (state.starting[tool]) return;
    $(ids.error(tool)).textContent = '';
    const references = $(ids.refs(tool)).value.trim();
    const filter = readFilter(tool);
    if (!references && !filter) {
      $(ids.error(tool)).textContent =
        tool === 'dojo'
          ? 'Enter finding ids, or a product, engagement, test, or tag.'
          : 'Enter issue keys, or a project key.';
      return;
    }
    const context = state.context;
    if (!(context?.models?.review || context?.settings?.model)) {
      $(ids.error(tool)).textContent = 'Choose a model in Settings first.';
      return;
    }
    if (!context.ready) {
      $(ids.error(tool)).textContent =
        'Finish the model settings (and authorize the remote provider) in Settings first.';
      return;
    }
    if (!(state.saved[tool]?.hasToken && state.saved[tool]?.url)) {
      $(ids.error(tool)).textContent = `Configure ${spec.label} in Settings first.`;
      return;
    }
    if (!context.connected || context.socket?.readyState !== 1) {
      $(ids.error(tool)).textContent = 'The Workbench is not connected.';
      return;
    }
    let execution;
    try {
      execution = window.ThreatlintPlatformControls.batchOptions(`${tool}review`);
    } catch (error) {
      $(ids.error(tool)).textContent = error.message;
      return;
    }
    // The Workbench answers with scanner_run_created (the new set, which the review-sets list
    // selects) or scanner_batch_error, each naming this request; the list relays either here.
    state.requests += 1;
    const requestId = `${tool}-${Date.now().toString(36)}-${state.requests}`;
    busy(tool, requestId);
    context.socket.send(
      JSON.stringify({
        action: 'run_scanner_batch',
        requestId,
        label: $(ids.label(tool)).value.trim() || undefined,
        tool,
        references,
        ...(filter ? { filter } : {}),
        ...context.settings,
        // The model the set's row and view name, as the ServiceNow form sends it.
        modelLabel: context.models?.review || undefined,
        execution,
        ...window.ThreatlintProfile?.startsFor?.(),
      }),
    );
  }
  /** The Workbench's answer to this form's start, relayed by the review-sets list. */
  function answered(detail) {
    const { requestId, runId, message } = detail || {};
    if (typeof requestId !== 'string') return;
    const tool = Object.keys(TOOLS).find(name => state.starting[name]?.requestId === requestId);
    if (!tool) return;
    busy(tool, null);
    if (runId) {
      $(ids.refs(tool)).value = '';
      $(ids.label(tool)).value = '';
    } else $(ids.error(tool)).textContent = text(message) || 'The review set could not start.';
  }

  // ── Confirmed posting (review results and imported scans) ────────────────
  const DESCRIBE = {
    dojo: {
      'FALSE POSITIVE': [
        'Attach the PDF report to the finding.',
        'Add the note “Closed by Threatlint as a false positive, see attached report.”',
        'Set false_p = true and active = false.',
      ],
      'TRUE POSITIVE': [
        'Attach the PDF report to the finding.',
        'Add the note “True positive, see attached report.”',
        'Keep it active. Mark verified only when the review establishes the finding; conservative true positives receive a note only.',
      ],
    },
    sonar: {
      'FALSE POSITIVE': [
        'Add a comment with a short summary and where the full report lives (SonarQube stores no attachments).',
        'Mark the issue False Positive (a hotspot: Reviewed / Safe).',
      ],
      'TRUE POSITIVE': [
        'Add a comment with a short summary and where the full report lives.',
        'Confirm only an evidence-backed finding when the server offers Confirm. Conservative true positives receive a comment only.',
      ],
    },
  };
  function openPost(post) {
    const spec = TOOLS[post.tool];
    state.post = post;
    $('scanner-post-eyebrow').textContent = `${spec.label.toUpperCase()} · CONFIRM`;
    $('scanner-post-title').textContent = `Post to ${spec.label}`;
    const steps = $('scanner-post-steps');
    steps.replaceChildren();
    if (post.kind === 'review') {
      $('scanner-post-summary').textContent = `${post.reference} · ${post.disposition}`;
      for (const line of DESCRIBE[post.tool][post.disposition]) steps.append(el('li', '', line));
      $('scanner-post-reference-row').hidden = true;
    } else {
      const job = post.job,
        counts = job.counts || {};
      const native = { defectdojo: 'dojo', sonarqube: 'sonar' }[job.source] === post.tool;
      $('scanner-post-summary').textContent =
        `${text(job.title) || 'Scan import'} · ${Number(counts.total) || 0} findings (${Number(counts.tp) || 0} TP / ${Number(counts.fp) || 0} FP; ${Number(counts.unverified) || 0} unverified TP)`;
      steps.append(
        el(
          'li',
          '',
          native
            ? `Each finding is posted to its own ${spec.label} ${post.tool === 'dojo' ? 'finding' : 'issue or hotspot'}.`
            : `The verdicts are posted to the ${spec.label} reference you enter (several findings on one reference combine conservatively: any true positive wins).`,
        ),
      );
      for (const line of DESCRIBE[post.tool]['FALSE POSITIVE'])
        steps.append(
          el('li', '', `False positives: ${line.charAt(0).toLowerCase()}${line.slice(1)}`),
        );
      steps.append(
        el(
          'li',
          '',
          `True positives receive the matching ${post.tool === 'dojo' ? 'note' : 'comment'}. Conservative true positives remain unverified.`,
        ),
      );
      $('scanner-post-reference-row').hidden = false;
      $('scanner-post-reference-label').textContent = native
        ? `${spec.label} reference (optional)`
        : `${spec.label} reference`;
      $('scanner-post-reference').placeholder =
        post.tool === 'dojo'
          ? 'DOJO-123 or FR-001=DOJO-123'
          : 'AYxExampleKey01 or FR-001=AYxExampleKey01';
      $('scanner-post-reference-note').textContent = native
        ? 'Leave blank to post each imported finding to itself.'
        : 'One reference for the whole upload, or finding-id=reference pairs.';
      $('scanner-post-reference').value = '';
    }
    $('scanner-post-url-row').hidden = post.tool !== 'sonar';
    $('scanner-post-url').value = '';
    $('scanner-post-semgrep-row').hidden = !(
      post.kind === 'review' &&
      post.tool === 'dojo' &&
      post.disposition === 'FALSE POSITIVE' &&
      post.semgrep === true
    );
    $('scanner-post-semgrep').checked = post.semgrep === true;
    $('scanner-post-error').textContent = '';
    $('scanner-post-result').replaceChildren();
    $('scanner-post-confirm').disabled = false;
    $('scanner-post-confirm').hidden = false;
    $('scanner-post-cancel').textContent = 'Cancel';
    $('scanner-post-footer').textContent = `Nothing changes in ${spec.label} until you confirm.`;
    $('scanner-post-dialog').showModal();
  }
  async function confirmPost(event) {
    event.preventDefault();
    const post = state.post;
    if (!post || $('scanner-post-confirm').disabled) return;
    const spec = TOOLS[post.tool];
    const reportUrl = $('scanner-post-url').value.trim();
    if (reportUrl && !/^https:\/\//i.test(reportUrl)) {
      $('scanner-post-error').textContent = 'The report location must be an https:// URL.';
      return;
    }
    $('scanner-post-error').textContent = '';
    $('scanner-post-confirm').disabled = true;
    const result = $('scanner-post-result');
    result.replaceChildren(el('p', 'field-note small', `Posting to ${spec.label}…`));
    try {
      let lines;
      if (post.kind === 'review') {
        const response = await api(`/api/scanners/${post.tool}/resolve`, {
          method: 'POST',
          body: JSON.stringify({
            reportId: post.reportId,
            reference: post.reference,
            // The set it was posted from records the post for every page that shows the set.
            ...(typeof post.runId === 'string' ? { runId: post.runId } : {}),
            confirm: true,
            ...(reportUrl ? { reportUrl } : {}),
            ...(post.semgrep === true && $('scanner-post-semgrep').checked
              ? { semgrep: true }
              : {}),
          }),
        });
        lines = (response.lines || []).map(line => line.replace(/^[✓!]\s*/, ''));
        // The set's view shows it at once: the finding shows what was done and offers Post no more. The
        // Workbench's own record of it reaches every page; this one stays for a set the Workbench no longer has.
        post.posted?.(lines);
      } else {
        const references = $('scanner-post-reference').value.trim();
        const response = await api(`/api/scan-import/${encodeURIComponent(post.job.id)}/scanner`, {
          method: 'POST',
          body: JSON.stringify({
            tool: post.tool,
            confirm: true,
            ...(references ? { references } : {}),
            ...(reportUrl ? { reportUrl } : {}),
          }),
        });
        lines = (response.actions || []).map(action =>
          [action.number || action.reference, action.detail].filter(Boolean).map(text).join(' · '),
        );
      }
      const list = el('ul', 'scanimport-snow-actions');
      for (const line of lines) list.append(el('li', '', line));
      result.replaceChildren(
        el('p', 'field-note small fp-status-ok', `Posted to ${spec.label}.`),
        list,
      );
      $('scanner-post-confirm').hidden = true;
      $('scanner-post-cancel').textContent = 'Close';
      toast(`Posted to ${spec.label}.`);
    } catch (error) {
      result.replaceChildren();
      $('scanner-post-error').textContent = error.message;
      $('scanner-post-confirm').disabled = false;
    }
  }

  // ── Wiring ───────────────────────────────────────────────────────────────
  function wire() {
    for (const container of document.querySelectorAll('.scanner-review[data-scanner-tool]'))
      buildReview(container);
    for (const form of document.querySelectorAll('form.scanner-settings[data-scanner-tool]')) {
      const tool = form.dataset.scannerTool;
      form.addEventListener('submit', event => {
        void saveSettings(event, tool);
      });
    }
    for (const node of document.querySelectorAll('[data-scanner-post]')) {
      node.disabled = true;
      node.addEventListener('click', () => {
        if (state.job?.status === 'done' && state.job.reportId)
          openPost({ kind: 'import', tool: node.dataset.scannerPost, job: state.job });
      });
    }
    $('scanner-post-form').addEventListener('submit', event => {
      void confirmPost(event);
    });
    $('scanner-post-cancel').addEventListener('click', () => $('scanner-post-dialog').close());
    document.addEventListener('threatlint:scanimport-job', event => {
      state.job = event.detail;
      for (const node of document.querySelectorAll('[data-scanner-post]'))
        node.disabled = !(state.job?.status === 'done' && state.job.reportId);
    });
    document.addEventListener('threatlint:context', event => {
      state.context = event.detail;
    });
    document.addEventListener('threatlint:scanner-set-reply', event => answered(event.detail));
    document.addEventListener('threatlint:view', event => {
      if (event.detail.view === 'settings')
        for (const tool of Object.keys(TOOLS)) void loadSettings(tool);
      if (event.detail.view === 'fpreview' || event.detail.view === 'dojoreview')
        void loadSettings('dojo');
      if (event.detail.view === 'fpreview' || event.detail.view === 'sonarreview')
        void loadSettings('sonar');
    });
    document.dispatchEvent(new CustomEvent('threatlint:request-context'));
    // The first load waits for the profile, as app.js and management.js do: a hosted page sends no
    // credentials before it, and the Integrations rows hear these statuses only once Management
    // exists, which is after the profile. A profile that fails stops it, as it stops the shell.
    Promise.resolve(window.ThreatlintProfile?.ready).then(
      () => {
        for (const tool of Object.keys(TOOLS)) void loadSettings(tool);
      },
      () => {},
    );
  }
  /**
   * Opens the confirmed post of one reviewed finding, from its card in a DefectDojo or SonarQube
   * review set (scanner-run.js): post is { tool, reference, disposition, unverified, reportId,
   * semgrep, runId (the set's), posted(lines) }, and posted runs once the tool has accepted the write.
   */
  function postReview(post) {
    if (!Object.hasOwn(TOOLS, post?.tool) || !Object.hasOwn(DESCRIBE[post.tool], post.disposition))
      return;
    openPost({ ...post, kind: 'review' });
  }

  if (!$('scanner-post-dialog')) return;
  window.ThreatlintScanners = Object.freeze({ post: postReview });
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();

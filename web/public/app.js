'use strict';

// The Workbench shell. boot(env) waits for the profile, then creates and starts the Workbench;
// createWorkbench(env) takes the page's capabilities from env, which is the global object in the
// page. Where `module` is defined (the Node tests only) the two are exported and nothing starts.
(createWorkbench => {
  // The shell's modules, which index.html loads just before app.js: [namespace, file].
  const MODULES = [
    ['ThreatlintWorkbenchIntegrationSettings', 'workbench-integration-settings.js'],
    ['ThreatlintWorkbenchFalsePositives', 'workbench-false-positives.js'],
    ['ThreatlintWorkbenchReports', 'workbench-reports.js'],
  ];
  async function boot(env) {
    const $ = id => env.document.getElementById(id);
    try {
      await env.window.ThreatlintProfile?.ready;
    } catch (error) {
      $('connection-status').textContent = 'Profile unavailable';
      $('run-summary').textContent = error.message;
      return;
    }
    // A module that did not load (missing, blocked) stops the boot visibly, before anything runs.
    const missing = MODULES.filter(([namespace]) => !env.window[namespace]).map(([, file]) => file);
    if (missing.length) {
      $('connection-status').textContent = 'Unavailable';
      $('run-summary').textContent =
        `Workbench could not initialize: ${missing.join(', ')} did not load. Reload the page.`;
      return;
    }
    createWorkbench(env).start();
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = { createWorkbench, boot };
  else void boot(globalThis);
})(function createWorkbench(env) {
  const { el, renderReportMarkdown: safeMarkdown, checkedHttpsUrl } = env.window.ThreatlintKernel;
  // fetch stays global: a request names it at the call, after the profile's own transport. So do
  // CustomEvent, Option, URL, Blob, TextEncoder and console. localStorage is read from env only
  // where it is used, so a page whose storage is blocked still boots on a profile.
  const { document, window, WebSocket, location, history, setTimeout, clearTimeout, confirm } = env;
  const $ = id => document.getElementById(id);
  const profile = window.ThreatlintProfile;
  const preferencesStorage = profile?.storage || env.localStorage;
  const desktop = window.threatlintDesktop;
  const PRESETS = [
    {
      id: 'threat',
      title: 'Model a system',
      icon: '⑂',
      description:
        'Select a repository and branch, add supporting docs, and map threats against the actual code.',
      agents: ['appsec-threat-modeler'],
      label: 'SOURCE + DESIGN CONTEXT',
    },
    {
      id: 'full',
      title: 'Security baseline',
      icon: '◎',
      description: 'Understand your exposure, credentials, and dependency trust.',
      agents: ['appsec-threat-modeler', 'appsec-secrets-scanner', 'appsec-dependency-auditor'],
      label: 'DISCOVER & PRIORITIZE',
    },
    {
      id: 'pr',
      title: 'Pull request review',
      icon: '⌘',
      description: 'Review the change. Trace its impact. Make a scoped merge decision.',
      agents: ['appsec-code-reviewer', 'appsec-api-security-reviewer', 'appsec-auth-reviewer'],
      label: 'REVIEW & VALIDATE',
    },
    {
      id: 'triage',
      title: 'Find signal in the noise',
      icon: '⌁',
      description: 'Turn scanner findings into defensible verdicts and proposed fixes.',
      agents: ['appsec-fp-reviewer'],
      label: 'TRIAGE & REMEDIATE',
    },
    {
      id: 'verify',
      title: 'Close the loop',
      icon: '✓',
      description: 'Verify remediation, check bypasses, and understand what changed.',
      agents: ['appsec-verify-fix', 'appsec-threat-delta'],
      label: 'VERIFY & COMPARE',
    },
    {
      id: 'codegen',
      title: 'Check AI-generated code',
      icon: '✦',
      description: 'Catch insecure defaults in code your assistant just wrote, before you commit.',
      agents: ['appsec-secure-codegen-reviewer', 'appsec-code-reviewer'],
      label: 'GENERATE SAFELY',
    },
    {
      id: 'runtime',
      title: 'Explain a runtime scan',
      icon: '⌁',
      description: 'Correlate runtime observations with the source that produced them.',
      agents: ['appsec-runtime-reviewer', 'appsec-security-test-planner'],
      label: 'RUNTIME → SOURCE',
    },
  ];
  const DAYBREAK_MODELS = {
    daybreak: 'gpt-6-sol',
    'daybreak-bedrock': 'openai.gpt-daybreak-blue-5.6-sol',
  };
  // Reasoning effort each provider accepts; keep in sync with lib/effort.cjs. Empty means the provider or model default.
  const CLAUDE_EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max'],
    OPENAI_EFFORTS = ['low', 'medium', 'high', 'xhigh'],
    BASIC_EFFORTS = ['low', 'medium', 'high'];
  const EFFORT_LEVELS = {
    claude: CLAUDE_EFFORTS,
    bedrock: CLAUDE_EFFORTS,
    'claude-code': CLAUDE_EFFORTS,
    openai: OPENAI_EFFORTS,
    codex: OPENAI_EFFORTS,
    daybreak: OPENAI_EFFORTS,
    'daybreak-bedrock': OPENAI_EFFORTS,
    gemini: BASIC_EFFORTS,
    copilot: BASIC_EFFORTS,
    lmstudio: BASIC_EFFORTS,
  };
  const EFFORT_LABELS = {
    low: 'Low',
    medium: 'Medium',
    high: 'High',
    xhigh: 'Extra high',
    max: 'Max',
  };
  const DEFAULTS = {
    provider: 'lmstudio',
    model: '',
    models: {
      lmstudio: '',
      claude: '',
      'claude-code': '',
      bedrock: '',
      daybreak: DAYBREAK_MODELS.daybreak,
      'daybreak-bedrock': DAYBREAK_MODELS['daybreak-bedrock'],
      openai: '',
      gemini: '',
      codex: '',
      copilot: '',
    },
    efforts: {},
    codexDaybreak: false,
    bedrockRegion: '',
    lmstudioUrl: 'http://localhost:1234/v1',
    snowInstance: '',
  };
  const FP_REVIEWER = 'appsec-fp-reviewer';
  function modelPreferences(value) {
    const source = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    const models = { ...DEFAULTS.models };
    for (const provider of Object.keys(models))
      if (typeof source.models?.[provider] === 'string') models[provider] = source.models[provider];
    const efforts = {};
    for (const provider of Object.keys(models))
      if (EFFORT_LEVELS[provider]?.includes(source.efforts?.[provider]))
        efforts[provider] = source.efforts[provider];
    return {
      provider: Object.hasOwn(models, source.provider) ? source.provider : DEFAULTS.provider,
      models,
      efforts,
      codexDaybreak: source.codexDaybreak === true,
      bedrockRegion: typeof source.bedrockRegion === 'string' ? source.bedrockRegion : '',
      lmstudioUrl:
        typeof source.lmstudioUrl === 'string' ? source.lmstudioUrl : DEFAULTS.lmstudioUrl,
    };
  }
  let saved = {};
  try {
    saved = JSON.parse(preferencesStorage.getItem('threatlint.preferences.v2') || '{}');
  } catch {
    /* preferences are optional */
  }
  const legacyModelPreferences =
    saved &&
    typeof saved === 'object' &&
    Object.keys(saved).some(key => Object.hasOwn(modelPreferences({}), key));
  const state = {
    agents: [],
    skills: [],
    sessions: [],
    reports: [],
    pipeline: ['appsec-threat-modeler', 'appsec-secrets-scanner', 'appsec-dependency-auditor'],
    statuses: {},
    session: null,
    targets: [],
    initialized: false,
    repositoryAdd: false,
    attachment: null,
    running: false,
    connected: false,
    ws: null,
    preferences: {
      ...DEFAULTS,
      ...modelPreferences(saved),
      snowInstance: typeof saved?.snowInstance === 'string' ? saved.snowInstance : '',
    },
    credentials: {
      claude: '',
      bedrock: '',
      daybreak: '',
      'daybreak-bedrock': '',
      openai: '',
      gemini: '',
      copilot: '',
      snowClientId: '',
      snowClientSecret: '',
    },
    config: { providers: {} },
    preset: 'full',
    view: 'workbench',
    report: null,
    asked: (() => {
      try {
        return preferencesStorage.getItem('threatlint.asked') === '1';
      } catch {
        return false;
      }
    })(),
    activityCount: 0,
    toastTimer: null,
    reconnectTimer: null,
    intentionalClose: false,
  };

  function button(text, className, action, title) {
    const node = el('button', className, text);
    node.type = 'button';
    if (title) {
      node.title = title;
      node.setAttribute('aria-label', title);
    }
    node.addEventListener('click', action);
    return node;
  }
  function toast(message, error = false) {
    clearTimeout(state.toastTimer);
    $('toast').textContent = message;
    $('toast').classList.toggle('error', error);
    $('toast').classList.remove('hidden');
    state.toastTimer = setTimeout(() => $('toast').classList.add('hidden'), error ? 8500 : 4000);
  }
  async function request(url, options = {}) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(url, {
      ...options,
      headers: { 'Content-Type': 'application/json', ...options.headers },
    });
    if (
      response.status === 401 &&
      profile?.web &&
      response.headers.get('x-threatlint-auth') === 'required'
    ) {
      location.replace(profile?.loginPath?.() || '/login');
      throw new Error('Your session expired. Sign in to continue.');
    }
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `Request failed (${response.status})`);
    return payload;
  }
  function agentById(id) {
    return state.agents.find(agent => agent.id === id);
  }
  function repoName(repoPath) {
    return repoPath.split(/[\\/]/).findLast(Boolean) || repoPath;
  }
  function formatTime(value) {
    return new Date(value).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  }
  function selectedModel() {
    return state.preferences.models[state.preferences.provider] || '';
  }
  // Model policy (from /api/config): with Claude and no model picked, the runner uses Opus for scanning and chat.
  const POLICY_FALLBACK = { scan: 'claude-opus-5-5', general: 'claude-opus-5-5' };
  // Providers that follow the Claude model policy when no model is picked.
  const CLAUDE_PROVIDERS = new Set(['claude', 'claude-code']);
  function modelPolicy() {
    return { ...POLICY_FALLBACK, ...(state.config.modelPolicy || {}) };
  }
  function policyLabel() {
    const policy = modelPolicy();
    return `Scanning: ${policy.scan} · Chat: ${policy.general}`;
  }
  function displayModel(purpose = 'review', provider = state.preferences.provider) {
    const chosen = state.preferences.models[provider] || '';
    if (provider === 'codex')
      return chosen || (state.preferences.codexDaybreak ? 'gpt-6-sol' : 'Codex default');
    if (chosen || !CLAUDE_PROVIDERS.has(provider)) return chosen;
    return purpose === 'chat' ? modelPolicy().general : modelPolicy().scan;
  }
  function modelReady() {
    return state.preferences.provider === 'codex' || !!displayModel();
  }
  function cloudProvider() {
    if (state.preferences.provider !== 'lmstudio') return true;
    try {
      return !['localhost', '127.0.0.1', '[::1]'].includes(
        new URL(state.preferences.lmstudioUrl).hostname,
      );
    } catch {
      return true;
    }
  }
  function showView(name) {
    if (name === 'sonarreview' || name === 'dojoreview') {
      const tool = name === 'sonarreview' ? 'sonar' : 'dojo';
      name = 'fpreview';
      document.dispatchEvent(
        new CustomEvent('threatlint:triage-source', { detail: { source: tool } }),
      );
    }
    const titles = {
      designreviews: 'Design & threats',
      specialistreviews: 'Specialist reviews',
      security: 'Security scanner',
      twoshell: '*-Shell exposure',
      intelligence: 'Repository risk',
      management: 'Issue management',
      fpreview: 'Finding triage',
      scanimport: 'Triage a scan report',
      dojoreview: 'DefectDojo review',
      sonarreview: 'SonarQube review',
      settings: 'Settings',
      workbench: 'Review code',
      sources: 'Connect source',
      runtime: 'Scan running app',
      reports: 'Findings',
      chat: 'Ask Threatlint',
      metrics: 'Metrics',
      agents: 'Agents',
      skills: 'Skills',
      learn: 'Learn & videos',
      sidekick: 'Sidekick',
      'sk-vreports': 'Generate vReports',
      'sk-loadouts': 'Loadouts',
      'sk-find': 'Find projects',
      'sk-reports': 'View vReports',
      'sk-branch': 'Branch report',
      'sk-trends': 'Trends',
      'sk-ownership': 'Ownership hub',
      'sk-avit': 'AVIT closure',
      'sk-triage': 'Bulk triage',
      'sk-actions': 'Actions history',
    };
    if (!Object.hasOwn(titles, name)) return;
    state.view = name;
    if (name === 'settings') loadSettingsForm();
    for (const view of document.querySelectorAll('.view')) {
      const active = view.id === `view-${name}`;
      view.hidden = !active;
      view.classList.toggle('active', active);
    }
    for (const item of document.querySelectorAll('[data-view]')) {
      item.classList.toggle('active', item.dataset.view === name);
      item.setAttribute('aria-current', item.dataset.view === name ? 'page' : 'false');
    }
    // Sidekick capabilities live on their own landing page now; keep the Sidekick nav item lit while inside one.
    if (['sources', 'security'].includes(name))
      document.querySelector('[data-view="workbench"]')?.classList.add('active');
    if (name === 'intelligence')
      document.querySelector('[data-view="reports"]')?.classList.add('active');
    if (name === 'scanimport')
      document.querySelector('[data-view="fpreview"]')?.classList.add('active');
    if (name.startsWith('sk-'))
      document.querySelector('[data-view="sidekick"]')?.classList.add('active');
    $('breadcrumb-title').textContent = titles[name];
    document.dispatchEvent(new CustomEvent('threatlint:view', { detail: { view: name } }));
    history.replaceState(null, '', `#${name}`);
    window.scrollTo({ top: 0, behavior: 'instant' });
  }

  function renderPresets() {
    $('playbook-count').textContent = `${PRESETS.length} PLAYBOOKS`;
    $('workflow-presets').replaceChildren(
      ...PRESETS.map(preset => {
        const node = button(
          '',
          `workflow-card${state.preset === preset.id ? ' selected' : ''}`,
          () => {
            if (state.running) return;
            choosePipeline([...preset.agents], preset.id);
            if (preset.id === 'triage' && !state.attachment)
              toast(
                'Attach scanner findings, enter ServiceNow AVITs, or specify a findings path in the review scope.',
              );
          },
        );
        node.disabled = state.running;
        const top = el('div', 'workflow-top');
        top.append(el('span', 'workflow-icon', preset.icon), el('span', 'workflow-arrow', '↗'));
        const meta = el('div', 'workflow-meta');
        meta.append(
          el('span', '', `${preset.agents.length} AGENT${preset.agents.length > 1 ? 'S' : ''}`),
          el('b', '', preset.label),
        );
        node.append(top, el('h3', '', preset.title), el('p', '', preset.description), meta);
        return node;
      }),
    );
  }
  function renderPipeline() {
    $('pipeline-count').textContent = state.pipeline.length;
    $('pipeline-list').replaceChildren();
    if (!state.pipeline.length)
      $('pipeline-list').append(
        el('li', 'pipeline-empty', 'A focused review starts with the right specialist.'),
      );
    state.pipeline.forEach((id, index) => {
      const agent = agentById(id);
      const status = state.statuses[id] || 'ready';
      const item = el('li', `pipeline-item ${status}`);
      item.dataset.agentId = id;
      const info = el('div', 'pipeline-item-info');
      info.append(
        el('strong', '', agent?.label || id),
        el('small', '', `${agent?.skills?.length || 3} skills · ${agent?.category || 'Analysis'}`),
      );
      item.append(
        el('span', 'pipeline-number', String(index + 1).padStart(2, '0')),
        el('span', 'agent-monogram', agent?.initials || 'TL'),
        info,
      );
      if (state.running || status !== 'ready')
        item.append(
          el(
            'span',
            'pipeline-status',
            {
              ready: 'Queued',
              running: 'Reviewing…',
              complete: 'Complete',
              error: 'Failed',
              skipped: 'Skipped',
              cancelled: 'Stopped',
              interrupted: 'Interrupted',
            }[status] || status,
          ),
        );
      const actions = el('div', 'pipeline-actions');
      const move = direction => {
        if (state.running) return;
        const other = index + direction;
        [state.pipeline[index], state.pipeline[other]] = [
          state.pipeline[other],
          state.pipeline[index],
        ];
        state.preset = '';
        renderPipeline();
        renderPresets();
      };
      const up = button('↑', 'icon-button', () => move(-1), `Move ${agent?.label} up`);
      up.disabled = state.running || index === 0;
      const down = button('↓', 'icon-button', () => move(1), `Move ${agent?.label} down`);
      down.disabled = state.running || index === state.pipeline.length - 1;
      const remove = button(
        '×',
        'icon-button',
        () => {
          if (state.running) return;
          state.pipeline.splice(index, 1);
          state.preset = '';
          renderPipelineViews();
        },
        `Remove ${agent?.label}`,
      );
      remove.disabled = state.running;
      if (window.ThreatlintPlatformControls)
        actions.append(
          window.ThreatlintPlatformControls.workerControl(agent || { id }, state.running),
        );
      actions.append(up, down, remove);
      item.append(actions);
      $('pipeline-list').append(item);
    });
    updateRunControls();
  }
  /** Re-renders the pipeline, the presets and the agent cards, in that order. */
  function renderPipelineViews() {
    renderPipeline();
    renderPresets();
    renderAgents();
  }
  /** Makes `agents` the pipeline under `preset` ('' for none), clears the run statuses and renders. */
  function choosePipeline(agents, preset) {
    state.pipeline = agents;
    state.statuses = {};
    state.preset = preset;
    renderPipelineViews();
  }
  function publicWorkspace(session) {
    return { id: session.id, repoPath: session.repoPath, provenance: session.provenance || null };
  }
  // Other view modules receive a copy of the workspace and model settings; credentials go only to the runner socket.
  function publishContext() {
    const provider = state.preferences.provider;
    document.dispatchEvent(
      new CustomEvent('threatlint:context', {
        detail: Object.freeze({
          session: state.session
            ? {
                id: state.session.id,
                repoPath: state.session.repoPath,
                provenance: state.session.provenance,
              }
            : null,
          targets: state.targets.map(publicWorkspace),
          workspaces: state.sessions.map(publicWorkspace),
          initialized: state.initialized,
          connected: state.connected,
          running: state.running,
          ready: modelReady(),
          reports: state.reports.length,
          ran: state.reports.length > 0,
          socket: state.ws,
          settings: {
            provider,
            model: selectedModel(),
            lmstudioUrl: state.preferences.lmstudioUrl,
            lmstudioModel: state.preferences.models.lmstudio,
            ...providerKeys(provider),
          },
          // Display only: the model each kind of run uses (an explicit choice, else the Claude policy default).
          models: { review: displayModel('review'), chat: displayModel('chat') },
        }),
      }),
    );
    for (const [step, done] of [
      ['repo', !!state.session],
      ['model', modelReady()],
      ['run', state.reports.length > 0],
      ['fix', state.reports.length > 0 && state.asked],
    ]) {
      document.querySelector(`#onboarding [data-step="${step}"]`)?.classList.toggle('done', done);
    }
    $('onboarding').hidden =
      !!state.session && modelReady() && state.reports.length > 0 && state.asked;
  }
  function updateRunControls() {
    publishContext();
    const uploading = window.ThreatlintDesignInputs?.busy() || false;
    $('start-run').disabled =
      profile?.permissions?.review === false ||
      state.running ||
      uploading ||
      !state.connected ||
      !state.session ||
      !state.pipeline.length;
    $('cancel-run').classList.toggle('hidden', !state.running);
    $('clear-pipeline').disabled = state.running;
    $('browse-agents').disabled = state.running;
    $('target').disabled = state.running;
    $('attach-findings').disabled = state.running;
    window.ThreatlintDesignInputs?.setLocked(state.running);
    window.ThreatlintPlatformControls?.setLocked(state.running);
    $('pipeline-execution-mode').disabled = state.running;
    $('pipeline-concurrency').disabled =
      state.running || $('pipeline-execution-mode').value === 'sequential';
    $('avit-list').disabled = state.running;
    $('avit-section').hidden = !state.pipeline.includes(FP_REVIEWER);
    $('remove-attachment').disabled = state.running;
    $('choose-repo').disabled = state.running;
    $('settings-button').disabled = state.running;
    $('configure-provider').disabled = state.running;
    let summary = `${state.pipeline.length} specialist${state.pipeline.length > 1 ? 's' : ''} ready · ${displayModel() || 'configure a model'}`;
    if (!state.pipeline.length) summary = 'Add at least one specialist';
    if (state.targets.length > 1)
      summary = `${state.pipeline.length} specialist${state.pipeline.length > 1 ? 's' : ''} · ${state.targets.length} repositories and branches, one after another · ${displayModel() || 'configure a model'}`;
    if (!state.pipeline.length) summary = 'Add at least one specialist';
    if (!state.session) summary = 'Choose a repository and branch above to get started';
    if (!state.connected) summary = 'Connecting to the local runner…';
    if (uploading) summary = 'Reading supporting documents before review…';
    if (state.running) summary = 'Review in progress · source remains unchanged';
    if (profile?.permissions?.review === false)
      summary =
        'Viewer access · browse saved findings and reports. Ask an administrator to enable reviews.';
    $('run-summary').textContent = summary;
    $('run-status-dot').classList.toggle('waiting', !state.session);
  }
  function toggleAgent(id) {
    if (state.running) {
      toast('Wait until the current pipeline has finished.', true);
      return;
    }
    const index = state.pipeline.indexOf(id);
    if (index >= 0) state.pipeline.splice(index, 1);
    else state.pipeline.push(id);
    choosePipeline(state.pipeline, '');
    toast(index < 0 ? `${agentById(id)?.label} added to your pipeline.` : 'Specialist removed.');
  }
  function renderAgents() {
    const search = $('agent-search').value.toLowerCase().trim();
    const category = $('agent-category').value;
    const agents = state.agents.filter(
      agent =>
        (!category || agent.category === category) &&
        `${agent.label} ${agent.description} ${agent.skills.map(skill => skill.name).join(' ')}`
          .toLowerCase()
          .includes(search),
    );
    $('agent-results-count').textContent = `${agents.length} specialists`;
    $('agent-grid').replaceChildren(
      ...agents.map(agent => {
        const added = state.pipeline.includes(agent.id);
        const card = el('article', `agent-card${added ? ' added' : ''}`);
        const top = el('div', 'agent-card-top');
        top.append(
          el('span', 'agent-monogram', agent.initials),
          el('span', 'agent-category', agent.category.toUpperCase()),
        );
        const chips = el('div', 'skill-chips');
        for (const skill of agent.skills) chips.append(el('span', 'skill-chip', skill.name));
        const footer = el('div', 'agent-card-footer');
        const add = button(
          added ? '✓ In pipeline' : '＋ Add to pipeline',
          `button ${added ? 'secondary' : 'primary'} small-button`,
          () => toggleAgent(agent.id),
        );
        add.disabled = state.running;
        footer.append(
          button('View expertise ↗', 'text-button', () => openAgent(agent)),
          add,
        );
        card.append(top, el('h3', '', agent.label), el('p', '', agent.description), chips, footer);
        return card;
      }),
    );
    if (!agents.length)
      $('agent-grid').append(
        el('div', 'agent-card-empty', 'No matching specialists. Try another discipline or search.'),
      );
  }
  function openAgent(agent) {
    $('detail-eyebrow').textContent =
      `${agent.category.toUpperCase()} / ${agent.skills.length} REQUIRED SKILLS`;
    $('detail-title').textContent = agent.label;
    const content = $('detail-content');
    content.replaceChildren(el('p', 'detail-description', agent.description));
    const output = el('div', 'detail-section');
    output.append(el('h3', '', 'Your deliverable'), el('p', '', agent.deliverable));
    const input = el('div', 'detail-section');
    input.append(el('h3', '', 'Recommended input'), el('p', '', agent.inputHint));
    const skills = el('div', 'detail-section');
    skills.append(el('h3', '', 'Skills loaded into every analysis'));
    for (const skill of agent.skills) {
      const row = el('div', 'detail-skill');
      row.append(
        el('strong', '', skill.name),
        el('p', '', skill.description),
        button('Read workflow →', 'text-button', () =>
          openSkill(state.skills.find(item => item.id === skill.id)),
        ),
      );
      skills.append(row);
    }
    content.append(output, input, skills);
    const add = button(
      state.pipeline.includes(agent.id) ? 'Remove from pipeline' : 'Add to pipeline →',
      'button primary',
      () => {
        toggleAgent(agent.id);
        $('detail-dialog').close();
      },
    );
    add.disabled = state.running;
    $('detail-footer').replaceChildren(
      el('span', 'small subtle', 'Analysis only. Every fix is a proposal.'),
      add,
    );
    if (!$('detail-dialog').open) $('detail-dialog').showModal();
  }
  function renderSkills() {
    const query = $('skill-search').value.toLowerCase().trim();
    const skills = state.skills.filter(skill =>
      `${skill.name} ${skill.description}`.toLowerCase().includes(query),
    );
    $('skills-grid').replaceChildren(
      ...skills.map(skill => {
        const card = button('', 'skill-card', () => openSkill(skill));
        const title = el('h3');
        title.append(el('span', '', '◇'), document.createTextNode(skill.name));
        const footer = el('footer');
        footer.append(
          el(
            'span',
            '',
            `${skill.agents.length} specialist${skill.agents.length > 1 ? 's' : ''} equipped`,
          ),
          el('span', '', 'Read workflow ↗'),
        );
        card.append(title, el('p', '', skill.description), footer);
        return card;
      }),
    );
    if (!skills.length) $('skills-grid').append(el('p', 'subtle', 'No matching workflows.'));
  }
  function openSkill(skill) {
    if (!skill) return;
    $('detail-eyebrow').textContent = 'REQUIRED SKILL / READ-ONLY WORKFLOW';
    $('detail-title').textContent = skill.name.replace(/^./, character => character.toUpperCase());
    const article = el('article', 'markdown');
    safeMarkdown(article, skill.body);
    $('detail-content').replaceChildren(article);
    $('detail-footer').replaceChildren(
      el(
        'span',
        'small subtle',
        `Loaded for ${skill.agents.length} specialist${skill.agents.length > 1 ? 's' : ''}.`,
      ),
      button('View specialists →', 'button secondary', () => {
        $('detail-dialog').close();
        $('agent-search').value = skill.name;
        renderAgents();
        showView('agents');
      }),
    );
    if (!$('detail-dialog').open) $('detail-dialog').showModal();
  }

  async function refreshSessions() {
    state.sessions = await request('/api/sessions');
    renderSessions();
  }
  function renderSessions() {
    $('session-list').replaceChildren(
      ...state.sessions.slice(0, 8).map(session => {
        const node = button(
          '',
          `session-button${session.id === state.session?.id ? ' selected' : ''}`,
          () => {
            if (state.running) {
              toast('Stop the current review before changing workspace.', true);
              return;
            }
            openSession(session).catch(error => toast(error.message, true));
          },
        );
        node.title = session.repoPath;
        node.append(
          el('span', '', '▱'),
          el('span', 'session-name', repoName(session.repoPath)),
          el('small', '', session.reportCount),
        );
        return node;
      }),
    );
    if (!state.sessions.length)
      $('session-list').append(el('p', 'subtle small', 'No workspaces yet.'));
  }
  const TARGETS_KEY = 'threatlint.review-targets.v1',
    MAX_TARGETS = 10;
  function saveTargets() {
    try {
      preferencesStorage.setItem(
        TARGETS_KEY,
        JSON.stringify(state.targets.map(target => target.id)),
      );
    } catch {
      /* the selection is still used this visit */
    }
  }
  function savedTargets() {
    try {
      const ids = JSON.parse(preferencesStorage.getItem(TARGETS_KEY) || '[]');
      return Array.isArray(ids)
        ? ids.filter(id => typeof id === 'string').slice(0, MAX_TARGETS)
        : [];
    } catch {
      return [];
    }
  }
  /** The repositories and branches every review type uses; the first is the open workspace. Unknown ids are dropped. */
  async function setTargets(ids) {
    await refreshSessions();
    const targets = [...new Set(ids)]
      .map(id => state.sessions.find(session => session.id === id))
      .filter(Boolean)
      .slice(0, MAX_TARGETS);
    state.targets = targets;
    saveTargets();
    if (!targets.length) {
      state.session = null;
      $('workspace-label').textContent = 'Open repository';
      $('workspace-label').title = '';
      $('reports-workspace').textContent = '';
      await refreshReports();
      renderSessions();
      updateRunControls();
      return;
    }
    if (state.session?.id !== targets[0].id) await openSession(targets[0]);
    else updateRunControls();
  }
  async function openSession(session, { add = false } = {}) {
    const data = await request(`/api/session/${session.id}`);
    state.session = data;
    const listed = state.sessions.find(item => item.id === data.id) || data;
    if (add && !state.targets.some(target => target.id === data.id))
      state.targets = [...state.targets, listed].slice(-MAX_TARGETS);
    else if (!state.targets.some(target => target.id === data.id)) state.targets = [listed];
    // The open workspace leads the selection, so single-workspace flows (reports, scanners) use it.
    state.targets = [
      state.targets.find(target => target.id === data.id),
      ...state.targets.filter(target => target.id !== data.id),
    ];
    saveTargets();
    $('workspace-label').textContent = repoName(data.repoPath);
    $('workspace-label').title = data.repoPath;
    $('reports-workspace').textContent = data.repoPath;
    preferencesStorage.setItem('threatlint.last-session.v2', data.id);
    await refreshReports();
    renderSessions();
    updateRunControls();
  }
  async function refreshReports() {
    if (!state.session) {
      state.reports = [];
      renderReports();
      return;
    }
    state.reports = await request(`/api/session/${state.session.id}/reports`);
    $('stat-reports').textContent = state.reports.length;
    $('report-nav-count').textContent = state.reports.reduce(
      (sum, report) => sum + (report.findings?.length || 0),
      0,
    );
    $('stat-reports-note').textContent = state.reports.length
      ? profile?.web
        ? 'Saved to your profile · ready for handoff'
        : 'Saved locally · ready for handoff'
      : 'Ready when you are';
    renderReports();
    publishContext();
  }
  function renderReports() {
    const list = $('report-list');
    list.replaceChildren();
    if (!state.reports.length) {
      const empty = el('div', 'empty-state');
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'Your next decision starts here.'),
        el(
          'p',
          '',
          state.session
            ? 'Run a specialist to create your first source-grounded findings report. Reports stay available when you return.'
            : 'Open a repository to access its saved reports, or explore the clearly labelled example.',
        ),
        button('See a sample findings report ↗', 'button secondary', openExample),
      );
      list.append(empty);
      return;
    }
    for (const report of state.reports) {
      const agent = agentById(report.agentId);
      const card = el('article', 'report-card');
      const info = el('div', 'report-card-info');
      info.append(
        el('h3', '', report.title || report.label),
        el(
          'p',
          '',
          `${formatTime(report.timestamp)} · ${report.findings?.length || 0} parsed findings · ${report.hasPdf ? 'Markdown + PDF' : report.hasDocx ? 'Markdown + Word' : 'Markdown'}`,
        ),
      );
      if (report.quality?.issues?.length)
        info.append(
          el(
            'div',
            'report-card-status',
            `${report.quality.issues.length} format item${report.quality.issues.length > 1 ? 's' : ''} need review`,
          ),
        );
      const actions = el('div', 'report-card-actions');
      actions.append(
        button('Read report ↗', 'button primary small-button', () =>
          openReportUrl(report.previewUrl).catch(error => toast(error.message, true)),
        ),
      );
      const download = el('a', 'button secondary small-button', '↓ Markdown');
      download.href = profile?.url?.(report.mdUrl) || report.mdUrl;
      download.download = '';
      actions.append(download);
      const documentUrl = report.pdfUrl || report.docxUrl;
      if (documentUrl) {
        const file = el('a', 'button secondary small-button', report.pdfUrl ? '↓ PDF' : '↓ Word');
        file.href = profile?.url?.(documentUrl) || documentUrl;
        file.download = '';
        actions.append(file);
      }
      actions.append(
        button(
          'Delete…',
          'button danger small-button',
          event => deleteReport(report, event.currentTarget),
          `Delete ${report.title || report.label}`,
        ),
      );
      card.append(el('span', 'agent-monogram', agent?.initials || 'TL'), info, actions);
      list.append(card);
    }
  }
  async function deleteReport(report, control) {
    if (
      !window.confirm(
        `Delete "${report.title || report.label}" from this workspace? Downloaded copies and tracker attachments will remain.`,
      )
    )
      return;
    control.disabled = true;
    try {
      await request(
        `/api/session/${encodeURIComponent(report.sessionId)}/reports/${encodeURIComponent(report.id)}`,
        { method: 'DELETE' },
      );
      if (state.report?.id === report.id) {
        $('report-dialog').close();
        state.report = null;
      }
      document.dispatchEvent(
        new CustomEvent('threatlint:report-deleted', { detail: { reportId: report.id } }),
      );
      if (state.session?.id === report.sessionId) await refreshReports();
      await refreshSessions();
      toast('Saved report deleted.');
    } catch (error) {
      toast(error.message, true);
    } finally {
      control.disabled = false;
    }
  }
  async function openReportUrl(url) {
    const report = await request(url);
    openReport(report);
  }
  async function openExample() {
    try {
      openReport(await request('/api/examples/fp-review'));
    } catch (error) {
      toast(error.message, true);
    }
  }
  function onePagerUrl(report, findingId) {
    if (report?.example || !report?.findings?.length || !report.previewUrl?.endsWith('/json'))
      return '';
    const download = report.previewUrl.replace(/\/json$/, '/onepager');
    return findingId ? `${download}?finding=${encodeURIComponent(findingId)}` : download;
  }
  function openReport(report) {
    state.report = report;
    state.reportSelections = [];
    $('report-reader-title').textContent = report.example
      ? 'Findings & remediation · Example'
      : report.title || report.label || 'Security findings report';
    $('report-reader-eyebrow').textContent = report.example
      ? 'SYNTHETIC EXAMPLE · NOT A SCAN'
      : 'SOURCE-GROUNDED / HUMAN REVIEW REQUIRED';
    const quality = $('report-quality');
    quality.replaceChildren();
    quality.className = 'report-quality';
    quality.classList.toggle('example', !!report.example);
    quality.classList.toggle('warning', !report.example && !!report.quality?.issues?.length);
    quality.append(
      document.createTextNode(
        report.example
          ? 'Illustrative report only. These are fictional paths and findings, not results from your repository.'
          : 'Automated format checks are not a security approval. Proposed fixes and tests require engineering review.',
      ),
    );
    if (report.quality?.issues?.length) {
      const details = el('details');
      details.append(el('summary', '', `${report.quality.issues.length} report-format warnings`));
      const list = el('ul');
      for (const issue of report.quality.issues) list.append(el('li', '', issue));
      details.append(list);
      quality.append(details);
    }
    $('report-ask').hidden = !!report.example || !report.id;
    $('report-attach-review').hidden =
      !!report.example || !report.id || report.agentId !== FP_REVIEWER;
    $('download-pdf').textContent = !report.pdfUrl && report.docxUrl ? '↓ Word' : '↓ PDF';
    for (const [id, url] of [
      ['download-md', report.mdUrl],
      ['download-pdf', report.pdfUrl || report.docxUrl],
      ['download-onepager', onePagerUrl(report)],
    ]) {
      $(id).classList.toggle('hidden', !url || report.example);
      if (url) $(id).href = profile?.url?.(url) || url;
      else $(id).removeAttribute('href');
    }
    $('reader-finding-count').textContent = report.findings?.length || 0;
    $('severity-filter').value = '';
    $('disposition-filter').value = '';
    safeMarkdown($('report-markdown'), report.markdown);
    selectReportTab('full');
    renderFindings();
    if (!$('report-dialog').open) $('report-dialog').showModal();
    const sessionId = report.sessionId || state.session?.id;
    if (!report.example && report.id && sessionId)
      void request(`/api/intelligence/overview?sessionId=${encodeURIComponent(sessionId)}`)
        .then(overview => {
          if (state.report !== report) return;
          for (const finding of report.findings || []) {
            const reviewed = overview.revisionFindings?.find(
              item =>
                item.provenance.sourceId === report.id &&
                item.sourceFindingId === finding.id &&
                item.reviewHistory?.length,
            );
            if (reviewed) finding.reviewedDisposition = reviewed.reviewHistory.at(-1).disposition;
          }
          renderFindings();
        })
        .catch(() => {});
  }
  // Hands a report or finding to the Ask Threatlint view; chat.js owns the conversation.
  function askAbout(context, question) {
    if ($('report-dialog').open) $('report-dialog').close();
    showView('chat');
    document.dispatchEvent(new CustomEvent('threatlint:ask', { detail: { context, question } }));
  }
  function selectReportTab(tab) {
    const full = tab === 'full';
    $('report-tab-full').classList.toggle('active', full);
    $('report-tab-findings').classList.toggle('active', !full);
    $('report-markdown').classList.toggle('hidden', !full);
    $('report-findings').classList.toggle('hidden', full);
    $('finding-filters').classList.toggle('hidden', full);
    document.querySelector('.report-reader-body').scrollTop = 0;
  }
  function renderFindings() {
    const severity = $('severity-filter').value,
      disposition = $('disposition-filter').value;
    const findings = (state.report?.findings || []).filter(
      finding =>
        (!severity || finding.severity === severity) &&
        (!disposition || (finding.reviewedDisposition || finding.disposition) === disposition),
    );
    const list = $('report-findings');
    list.replaceChildren();
    const canReview =
      !state.report?.example &&
      state.report?.id &&
      (state.report.sessionId || state.session?.id) &&
      profile?.permissions?.review !== false;
    $('report-resolve-selected').hidden = !canReview;
    $('report-resolve-selected').disabled = !state.reportSelections?.length;
    $('report-resolve-selected').textContent =
      `Resolve selected (${state.reportSelections?.length || 0})`;
    for (const finding of findings) {
      const card = el('article', 'finding-card');
      const header = el('div', 'finding-card-header');
      if (canReview) {
        const label = el('label', 'check-row', ' Select for resolution'),
          select = el('input');
        select.type = 'checkbox';
        select.setAttribute('aria-label', `Select ${finding.id} for resolution`);
        select.checked = state.reportSelections.includes(finding.id);
        select.disabled = finding.reviewedDisposition === 'REMEDIATED';
        select.addEventListener('change', () => {
          state.reportSelections = select.checked
            ? [...new Set([...state.reportSelections, finding.id])]
            : state.reportSelections.filter(id => id !== finding.id);
          $('report-resolve-selected').disabled =
            !state.reportSelections.length || state.reportSelections.length > 100;
          $('report-resolve-selected').textContent =
            `Resolve selected (${state.reportSelections.length})`;
        });
        label.prepend(select);
        card.append(label);
      }
      header.append(
        el('span', 'finding-id', finding.id),
        el('h3', '', finding.title),
        el('span', `severity-badge severity-${finding.severity}`, finding.severity),
      );
      if (finding.disposition) header.append(el('span', 'disposition-badge', finding.disposition));
      if (finding.reviewedDisposition)
        header.append(el('span', 'disposition-badge', `Reviewed: ${finding.reviewedDisposition}`));
      const body = el('div', 'markdown');
      safeMarkdown(body, finding.body);
      const actions = el('div', 'finding-card-actions');
      if (canReview)
        actions.append(
          button('Triage finding', 'button primary small-button', () => {
            if (state.running) {
              toast('Wait for the current review to finish before preparing triage.', true);
              return;
            }
            const report = state.report;
            const prepare = async () => {
              if (report.sessionId && report.sessionId !== state.session?.id)
                await openSession({ id: report.sessionId });
              setAttachment({
                name: `${finding.id}-finding.md`,
                content: `# Finding to review\n\nSource report: ${report.id}\n\n## [${finding.id}] ${finding.title}\n${finding.body}`,
              });
              choosePipeline([FP_REVIEWER], '');
              $('report-dialog').close();
              showView('workbench');
              toast('Finding attached for triage. Review the context and start when ready.');
            };
            void prepare().catch(error => toast(error.message, true));
          }),
        );
      if (
        !state.report.example &&
        state.report.id &&
        state.report.agentId === FP_REVIEWER &&
        finding.disposition === 'FALSE POSITIVE'
      ) {
        const origin =
          /\*\*Scanner origin\*\*:\s*(.+)/i.exec(finding.body)?.[1]?.toLowerCase() ||
          (state.report.source?.tool === 'sonar'
            ? 'sonarqube'
            : state.report.source?.scanner || '');
        if (
          /sonarqube|^trivy$|^codesonar$|^datadog-saist$|^owasp-abap$|^mobsf(?:scan)?$/.test(origin)
        )
          actions.append(
            button('Tune source scanner…', 'button primary small-button', () =>
              tuneSourceScanner(finding, origin),
            ),
          );
        else if (!origin || /semgrep/.test(origin))
          actions.append(
            button('Close FP & tune Semgrep…', 'button primary small-button', () =>
              openFalsePositiveActions(finding),
            ),
          );
        else
          actions.append(
            el('span', 'small subtle', 'Establish the original scanner and rule before tuning.'),
          );
      }
      if (
        !state.report.example &&
        state.report.id &&
        profile?.permissions?.manageFindings !== false
      )
        actions.append(
          button('Create tracker ticket…', 'button secondary small-button', () => {
            $('report-dialog').close();
            document.dispatchEvent(
              new CustomEvent('threatlint:ticket-create', {
                detail: {
                  reportId: state.report.id,
                  sessionId: state.report.sessionId || state.session?.id,
                  findingId: finding.id,
                },
              }),
            );
          }),
        );
      if (!state.report.example && state.report.id)
        actions.append(
          button('✦ Ask how to fix this', 'button secondary small-button', () =>
            askAbout(
              {
                type: 'finding',
                reportId: state.report.id,
                findingId: finding.id,
                label: `${finding.id} · ${finding.title}`,
              },
              `How do I fix ${finding.id} in this codebase? Show the change and a regression test.`,
            ),
          ),
        );
      const summaryUrl = onePagerUrl(state.report, finding.id);
      if (summaryUrl) {
        const summary = el('a', 'button secondary small-button', '↓ One pager (PDF)');
        summary.href = profile?.url?.(summaryUrl) || summaryUrl;
        summary.download = '';
        summary.setAttribute('aria-label', `Download the one-page PDF summary for ${finding.id}`);
        actions.append(summary);
      }
      card.append(header, body, actions);
      list.append(card);
    }
    if (!findings.length) {
      const empty = el('div', 'empty-state');
      empty.append(
        el('h3', '', 'No findings match this view.'),
        el(
          'p',
          '',
          state.report?.findings?.length
            ? 'Adjust the severity or disposition filter.'
            : 'No structured finding blocks were detected. Read the full report for conclusions, scope, and limitations.',
        ),
      );
      list.append(empty);
    }
  }

  async function tuneSourceScanner(finding, origin) {
    let target;
    try {
      target = JSON.parse(/^\*\*Scanner target\*\*:\s*(.+)$/m.exec(finding.body)?.[1] || 'null');
    } catch {
      /* Metadata is shown in the finding. */
    }
    target ||= state.report.source?.tuning;
    const label = {
      codesonar: 'CodeSonar',
      'datadog-saist': 'Datadog SAIST',
      'owasp-abap': 'OWASP ABAP Code Scanner',
      mobsf: 'MobSF',
      mobsfscan: 'MobSF',
    }[origin];
    const scope =
      label === 'MobSF'
        ? `Save a 90-day MobSF exception for ${target?.rule || 'this rule'} in ${target?.path || 'this file'}? Future Workbench scans skip it while that file stays exactly as reviewed.`
        : label
          ? `Prepare a 90-day ${label} false-positive exception for ${target?.rule || 'this rule'} in ${target?.path || 'this file'}? Nothing changes in ${label} until you apply it there.`
          : origin === 'trivy' && target
            ? `Save a 90-day exception for ${target.rule} in ${target.path}${target.purl ? ` (${target.purl})` : ''}? This affects every match of that ID within this scope. With matching source, future Workbench Trivy scans use it only for the exact reviewed file bytes. Merge the download into external Trivy configuration. No validation scan has run.`
            : `Mark the exact SonarQube issue referenced by ${finding.id} as a false positive?`;
    if (!window.confirm(scope)) return;
    try {
      const result = await request('/api/triage/scanner-tuning', {
        method: 'POST',
        body: JSON.stringify({ reportId: state.report.id, findingId: finding.id, confirm: true }),
      });
      if (result.content) {
        const url = URL.createObjectURL(
          new Blob([result.content], { type: result.type || 'application/yaml' }),
        );
        const link = document.createElement('a');
        link.href = url;
        link.download = result.filename;
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
      toast(result.detail || `${result.scanner}: ${result.action}`);
    } catch (error) {
      toast(error.message, true);
    }
  }

  // Pre-fills from the finding's Original finding line: "AVIT000000095938462; rule.id; path/file.js:42".
  function falsePositiveTarget(finding) {
    const original = /Original finding\W*:\s*(.+)/i.exec(finding.body)?.[1] || '';
    const avits = [
      ...new Set(
        (
          original.match(/AVIT\d{7,15}/gi) ||
          finding.title.match(/AVIT\d{7,15}/gi) ||
          finding.body.match(/AVIT\d{7,15}/gi) ||
          []
        ).map(item => item.toUpperCase()),
      ),
    ];
    const location = finding.evidence?.[0] || '';
    const [path, line] = location.split(':');
    const rule =
      original
        .split(/[;,]/)
        .map(part => part.replaceAll(/[`*]/g, '').trim())
        .find(
          part =>
            /^[\w-]+(?:\.[\w-]+){2,}$/.test(part) &&
            !/\.(?:js|ts|py|java|go|rb|cs|php|tsx|jsx)$/.test(part),
        ) || '';
    return {
      avit: avits.length === 1 ? avits[0] : '',
      rule,
      path: path || '',
      line: /^\d+$/.test(line || '') ? line : '',
    };
  }
  function fpStatus(id, text, tone = '') {
    const node = $(id);
    node.textContent = text;
    node.className = `field-note small ${tone ? `fp-status-${tone}` : ''}`;
  }
  function fpTarget() {
    return {
      rule: $('fp-semgrep-rule').value.trim(),
      repo: $('fp-semgrep-repo').value.trim(),
      path: $('fp-semgrep-path').value.trim(),
      line: $('fp-semgrep-line').value.trim() || null,
      deployment: $('fp-semgrep-deployment').value.trim() || undefined,
    };
  }
  function openFalsePositiveActions(finding) {
    const target = falsePositiveTarget(finding);
    state.fpAction = { finding, avit: target.avit, matches: [], deployment: null };
    $('fp-action-title').textContent = `${finding.id} · ${finding.title}`;
    $('fp-action-summary').textContent = target.avit
      ? `ServiceNow ${target.avit} · FALSE POSITIVE · confidence ${finding.confidence}`
      : `FALSE POSITIVE · confidence ${finding.confidence} · no AVIT number found in this finding`;
    $('fp-snow-section').hidden = !target.avit;
    $('fp-close-avit').hidden = !target.avit;
    $('fp-close-avit').disabled = false;
    $('fp-attachment-name').textContent = target.avit
      ? `${target.avit}-threatlint-fp-review.md`
      : '';
    fpStatus(
      'fp-snow-status',
      servicenowReady()
        ? ''
        : 'ServiceNow is not configured. Add the instance, client ID, and secret in Settings first.',
      servicenowReady() ? '' : 'warn',
    );
    $('fp-semgrep-rule').value = target.rule;
    $('fp-semgrep-path').value = target.path;
    $('fp-semgrep-line').value = target.line;
    if (!$('fp-semgrep-repo').value && state.session?.repoPath)
      $('fp-semgrep-repo').value =
        state.session.provenance?.repository || repoName(state.session.repoPath);
    $('fp-semgrep-matches').replaceChildren();
    fpStatus('fp-semgrep-status', '');
    $('fp-action-error').textContent = '';
    $('fp-ignore-semgrep').disabled = true;
    $('fp-action-dialog').showModal();
  }
  async function closeAvitFalsePositive() {
    const action = state.fpAction;
    if (!action?.avit) return;
    if (!servicenowReady()) {
      fpStatus('fp-snow-status', 'Configure ServiceNow in Settings first.', 'warn');
      return;
    }
    if (
      !window.confirm(
        `Close ${action.avit} in ServiceNow as Closed / False Positive and attach this report?`,
      )
    )
      return;
    $('fp-close-avit').disabled = true;
    fpStatus('fp-snow-status', `Attaching the report and closing ${action.avit}…`);
    try {
      const result = await request('/api/servicenow/close-false-positive', {
        method: 'POST',
        body: JSON.stringify({
          reportId: state.report.id,
          findingId: action.finding.id,
          servicenow: {
            instance: state.preferences.snowInstance,
            clientId: state.credentials.snowClientId,
            clientSecret: state.credentials.snowClientSecret,
          },
        }),
      });
      const files = result.attachments.map(item => item.name).join(', ');
      if (result.detail)
        fpStatus(
          'fp-snow-status',
          result.detail,
          result.error || result.scannerWarning ? 'warn' : 'ok',
        );
      else if (result.closed)
        fpStatus(
          'fp-snow-status',
          `${result.avit} closed as false positive. Attached ${files}.`,
          'ok',
        );
      else {
        fpStatus(
          'fp-snow-status',
          `${result.avit}: report attached (${files}) and work note added, but ServiceNow kept state ${result.state} / ${result.substate} (likely pending approval).`,
          'warn',
        );
        $('fp-close-avit').disabled = false;
      }
    } catch (error) {
      fpStatus('fp-snow-status', error.message, 'warn');
      $('fp-close-avit').disabled = false;
    }
  }
  async function findSemgrepMatches() {
    const action = state.fpAction;
    if (!action) return;
    $('fp-action-error').textContent = '';
    $('fp-semgrep-find').disabled = true;
    $('fp-ignore-semgrep').disabled = true;
    fpStatus('fp-semgrep-status', 'Reading the Semgrep token and searching open findings…');
    $('fp-semgrep-matches').replaceChildren();
    try {
      const result = await request('/api/semgrep/false-positive/matches', {
        method: 'POST',
        body: JSON.stringify({
          reportId: state.report.id,
          findingId: action.finding.id,
          target: fpTarget(),
          profile: $('snow-aws-profile').value.trim() || undefined,
        }),
      });
      action.matches = result.matches;
      action.deployment = result.deployment.slug;
      for (const match of result.matches) {
        const label = el('label');
        const box = el('input');
        box.type = 'checkbox';
        box.checked = true;
        box.value = String(match.id);
        label.append(
          box,
          document.createTextNode(
            `#${match.id} · ${match.rule} · ${match.path}:${match.line ?? '?'}${match.ref ? ` · ${match.ref}` : ''}`,
          ),
        );
        $('fp-semgrep-matches').append(label);
      }
      fpStatus(
        'fp-semgrep-status',
        result.matches.length
          ? `${result.matches.length} open finding${result.matches.length > 1 ? 's' : ''} in ${result.deployment.name || result.deployment.slug} match this rule and file.`
          : 'No open Semgrep findings match this rule, project, and file. Check the rule ID and paths.',
        result.matches.length ? '' : 'warn',
      );
      $('fp-ignore-semgrep').disabled = !result.matches.length;
    } catch (error) {
      fpStatus('fp-semgrep-status', error.message, 'warn');
    } finally {
      $('fp-semgrep-find').disabled = false;
    }
  }
  async function ignoreSemgrepFalsePositive() {
    const action = state.fpAction;
    if (!action?.matches.length) return;
    const issueIds = [...$('fp-semgrep-matches').querySelectorAll('input:checked')].map(box =>
      Number(box.value),
    );
    if (!issueIds.length) {
      fpStatus('fp-semgrep-status', 'Select at least one finding to ignore.', 'warn');
      return;
    }
    if (
      !window.confirm(
        `Ignore ${issueIds.length} Semgrep finding${issueIds.length > 1 ? 's' : ''} as false positive?`,
      )
    )
      return;
    $('fp-ignore-semgrep').disabled = true;
    fpStatus('fp-semgrep-status', 'Updating Semgrep triage…');
    try {
      const result = await request('/api/semgrep/false-positive/ignore', {
        method: 'POST',
        body: JSON.stringify({
          reportId: state.report.id,
          findingId: action.finding.id,
          target: { ...fpTarget(), deployment: action.deployment },
          issueIds,
          profile: $('snow-aws-profile').value.trim() || undefined,
        }),
      });
      fpStatus(
        'fp-semgrep-status',
        `Semgrep ignored ${result.triaged} finding${result.triaged === 1 ? '' : 's'} as false positive (including the same fingerprint on other branches).`,
        'ok',
      );
    } catch (error) {
      fpStatus('fp-semgrep-status', error.message, 'warn');
      $('fp-ignore-semgrep').disabled = false;
    }
  }

  async function chooseRepository({ add = false } = {}) {
    if (state.running) return;
    state.repositoryAdd = add === true;
    if (desktop) {
      try {
        const repoPath = await desktop.selectRepository();
        if (repoPath) await connectRepository(repoPath);
      } catch (error) {
        toast(error.message, true);
      } finally {
        state.repositoryAdd = false;
      }
    } else {
      $('repository-error').textContent = '';
      $('repo-path').value = state.session?.repoPath || '';
      $('directory-browser').classList.add('hidden');
      $('repository-dialog').showModal();
    }
  }
  async function connectRepository(repoPath) {
    const data = await request('/api/session/local', {
      method: 'POST',
      body: JSON.stringify({ repoPath }),
    });
    await refreshSessions();
    await openSession({ id: data.sessionId }, { add: state.repositoryAdd });
    if ($('repository-dialog').open) $('repository-dialog').close();
    toast(`${repoName(data.repoPath)} is ready for review.`);
  }
  async function browseDirectory(repoPath = '') {
    const query = repoPath ? `?path=${encodeURIComponent(repoPath)}` : '';
    const data = await request(`/api/fs/browse${query}`);
    $('repo-path').value = data.path;
    const container = $('directory-browser');
    container.classList.remove('hidden');
    container.replaceChildren();
    container.append(el('p', 'small subtle', data.path));
    if (data.parent)
      container.append(
        button('↑ Parent directory', 'directory-row', () =>
          browseDirectory(data.parent).catch(error => {
            $('repository-error').textContent = error.message;
          }),
        ),
      );
    for (const entry of data.entries)
      container.append(
        button(
          `${entry.isRepo ? '◇' : '▱'} ${entry.name}${entry.isRepo ? ' · Git repository' : ''}`,
          'directory-row',
          () =>
            browseDirectory(`${data.path}/${entry.name}`).catch(error => {
              $('repository-error').textContent = error.message;
            }),
        ),
      );
  }
  /** Attaches findings for this session; false when there is nothing to attach or it is refused. */
  function setAttachment(attachment) {
    if (!attachment) return false;
    if (
      !/\.(sarif|json|md|txt)$/i.test(attachment.name) ||
      new TextEncoder().encode(attachment.content).length > 5 * 1024 * 1024 ||
      !attachment.content.trim()
    ) {
      toast('Choose a nonempty SARIF, JSON, Markdown, or text file up to 5 MB.', true);
      return false;
    }
    state.attachment = attachment;
    $('attachment-name').textContent = attachment.name;
    $('attachment-name').title = attachment.name;
    $('remove-attachment').classList.remove('hidden');
    toast('Findings attached for this session. Source evidence will still be verified.');
    return true;
  }
  async function chooseFindings() {
    if (state.running) return;
    if (desktop) {
      try {
        setAttachment(await desktop.selectFindings());
      } catch (error) {
        toast(error.message, true);
      }
    } else $('findings-file').click();
  }

  function providerKeys(provider) {
    return {
      apiKey: provider === 'claude' ? state.credentials.claude || undefined : undefined,
      openaiApiKey: ['openai', 'daybreak'].includes(provider)
        ? state.credentials[provider] || undefined
        : undefined,
      geminiApiKey: provider === 'gemini' ? state.credentials.gemini || undefined : undefined,
      copilotToken: provider === 'copilot' ? state.credentials.copilot || undefined : undefined,
      bedrockApiKey: ['bedrock', 'daybreak-bedrock'].includes(provider)
        ? state.credentials[provider] || undefined
        : undefined,
      bedrockRegion:
        provider === 'bedrock'
          ? state.preferences.bedrockRegion || undefined
          : provider === 'daybreak-bedrock'
            ? 'us-east-2'
            : undefined,
      codexDaybreak: provider === 'codex' ? state.preferences.codexDaybreak === true : undefined,
      effort: state.preferences.efforts?.[provider] || undefined,
    };
  }
  function updateProviderDisplay() {
    $('stat-provider').textContent =
      {
        lmstudio: cloudProvider() ? 'Remote' : 'Local',
        claude: 'Claude',
        'claude-code': 'Claude Code',
        bedrock: 'Claude Bedrock',
        daybreak: 'Daybreak Blue',
        'daybreak-bedrock': 'Daybreak Blue Bedrock',
        openai: 'OpenAI',
        gemini: 'Gemini',
        codex: 'Codex',
        copilot: 'Copilot',
      }[state.preferences.provider] || 'Local';
    updateRunControls();
  }
  function showSettings() {
    showView('settings');
  }
  // Organization-specific help (SSO portal, Parameter Store names) comes from /api/config; nothing is built in.
  function renderAccessNotes() {
    const access = state.config.servicenow || {},
      note = $('snow-access-note');
    note.replaceChildren(
      'To triage ServiceNow application vulnerable items (AVITs), enter your instance URL and OAuth client ID and secret.',
    );
    if (access.clientIdParameter && access.clientSecretParameter) {
      const code = value => Object.assign(document.createElement('code'), { textContent: value });
      // A help link leaves the page only as https without credentials; otherwise its label is text.
      const link = (href, label) => {
        const checked = checkedHttpsUrl(href);
        if (!checked) return document.createTextNode(label);
        return Object.assign(document.createElement('a'), {
          href: checked,
          textContent: label,
          target: '_blank',
          rel: 'noopener noreferrer',
        });
      };
      note.append(` They are stored in AWS Parameter Store (${access.region}): `);
      if (access.ssoUrl)
        note.append(
          'sign in through ',
          link(access.ssoUrl, 'single sign-on'),
          ' and request access if you do not have it, then ',
        );
      note.append(
        'copy ',
        code(access.clientIdParameter),
        ' and ',
        code(access.clientSecretParameter),
        ' from ',
        link(access.parameterStoreUrl, 'Parameter Store'),
        ', or read them with your signed-in AWS CLI.',
      );
    }
    $('snow-read-parameters').disabled = !(
      access.clientIdParameter && access.clientSecretParameter
    );
    $('semgrep-parameter-note').textContent = access.semgrepTokenParameter
      ? `, which can read it from Parameter Store ${access.semgrepTokenParameter}`
      : '';
  }
  function loadSettingsForm() {
    const provider = state.preferences.provider;
    document.querySelector(`input[name=provider][value="${provider}"]`).checked = true;
    $('model-url').value = state.preferences.lmstudioUrl;
    $('bedrock-region').value = state.preferences.bedrockRegion;
    $('model-id').value = selectedModel();
    state.modelListProvider = null;
    $('api-key').value = state.credentials[provider] || '';
    $('codex-daybreak').checked = state.preferences.codexDaybreak === true;
    $('settings-error').textContent = '';
    $('model-effort').dataset.provider = '';
    renderAccessNotes();
    fillServiceNowForm();
    void loadSemgrepSettings();
    void loadAdoSettings();
    void loadGithubSettings();
    updateSettingsFields(provider);
  }
  // Callers that need a specific section (e.g. ServiceNow before an AVIT run) scroll to it.
  function showSettingsSection(section) {
    showSettings();
    const target = $(
      `settings-${['aws', 'servicenow', 'semgrep', 'ado', 'github', 'defectdojo', 'sonarqube', 'integrations', 'access', 'tracker-github', 'tracker-jira', 'tracker-azure-devops'].includes(section) ? section : 'model'}`,
    );
    document.dispatchEvent(new CustomEvent('threatlint:settings-section', { detail: { section } }));
    target?.scrollIntoView({ behavior: 'instant', block: 'start' });
  }
  // The saved connection lives in the Threatlint config (shared with the CLI); the secret never reaches the page.
  const MASK = '••••••••••••';
  function fillServiceNowForm() {
    const saved = state.snowSaved || {};
    $('snow-instance').value =
      state.preferences.snowInstance || saved.instance || state.config.servicenow?.instance || '';
    $('snow-client-id').value = state.credentials.snowClientId || saved.clientId || '';
    $('snow-client-secret').value = state.credentials.snowClientSecret
      ? state.credentials.snowClientSecret
      : saved.hasSecret
        ? MASK
        : '';
    updateSnowStatus();
  }
  async function loadSemgrepSettings() {
    try {
      state.semgrepSaved = await request('/api/semgrep/settings');
    } catch {
      state.semgrepSaved = null;
    }
    const saved = state.semgrepSaved || {};
    $('semgrep-token').value = saved.hasToken ? MASK : '';
    $('semgrep-status').textContent = saved.fromEnvironment
      ? 'Available from AWS Parameter Store or the app environment for this session. The token is never shown.'
      : saved.inKeyring
        ? 'Saved by `threatlint semgrep login` in the OS credential store (CLI only). Enter it here to use it in the Workbench too.'
        : saved.hasToken
          ? `Saved in ${saved.path}${saved.deployment ? ` · deployment ${saved.deployment}` : ''}. The token is never shown.`
          : 'Not configured.';
  }
  async function saveSemgrep(event) {
    event.preventDefault();
    $('semgrep-error').textContent = '';
    const typed = $('semgrep-token').value.trim();
    if (!typed || typed === MASK) {
      toast('The saved Semgrep token is unchanged.');
      return;
    }
    try {
      state.semgrepSaved = await request('/api/semgrep/settings', {
        method: 'POST',
        body: JSON.stringify({ token: typed }),
      });
    } catch (error) {
      $('semgrep-error').textContent = error.message;
      return;
    }
    await loadSemgrepSettings();
    toast('Semgrep token validated and saved. It is never shown again.');
  }
  function updateAdoFields() {
    const shared = $('ado-auth-mode').value === 'service-account';
    $('ado-service-account-fields').hidden = !shared;
    $('ado-personal-fields').hidden = shared;
    $('ado-save').textContent = shared ? 'Save service-account settings' : 'Save Azure DevOps PAT';
    $('ado-save-note').textContent = shared
      ? 'The service account is validated for every allowed organization before saving the reference.'
      : 'The PAT is checked against Azure DevOps before it is saved.';
    if (shared) $('ado-pat').value = '';
  }
  // The page receives credential-source metadata; the shared PAT stays in the local runner's memory.
  async function loadAdoSettings() {
    try {
      state.adoSaved = await request('/api/ado/settings');
    } catch {
      state.adoSaved = null;
    }
    const orgs = state.adoSaved?.organizations || [];
    const serviceAccount = state.adoSaved?.serviceAccount || {};
    const shared = !!serviceAccount.parameter;
    $('ado-auth-mode').value = shared || !state.adoSaved?.hasPat ? 'service-account' : 'personal';
    $('ado-auth-mode').querySelector('option[value=personal]').disabled = shared;
    $('ado-pat-parameter').value = serviceAccount.parameter || '';
    $('ado-service-organizations').value = (
      serviceAccount.organizations?.length
        ? serviceAccount.organizations
        : orgs.map(org => org.name)
    ).join(', ');
    $('ado-aws-profile').value = serviceAccount.profile || '';
    $('ado-aws-region').value = serviceAccount.region || '';
    updateAdoFields();
    const list = $('ado-organizations');
    list.replaceChildren();
    for (const org of orgs) {
      const row = el('div', 'ado-org-row');
      row.append(
        el('strong', '', org.name),
        el('span', 'small subtle', ` · ${org.source}${shared ? '' : ' · PAT ••••••••'}`),
      );
      if (!shared)
        row.append(
          button('Remove', 'button secondary small-button', async () => {
            if (!confirm(`Remove the saved PAT for ${org.name}?`)) return;
            try {
              state.adoSaved = await request(`/api/ado/settings/${encodeURIComponent(org.name)}`, {
                method: 'DELETE',
              });
            } catch (error) {
              $('ado-error').textContent = error.message;
              return;
            }
            await loadAdoSettings();
            toast(`Removed the PAT for ${org.name}.`);
          }),
        );
      list.append(row);
    }
    $('ado-pat').value = '';
    $('ado-status').textContent = shared
      ? `AWS Parameter Store service account: ${serviceAccount.parameter}. Used for ${serviceAccount.organizations?.join(', ') || 'the configured organizations'}; personal PATs are not used. The PAT is never shown or saved locally.`
      : orgs.length
        ? `${orgs.length} organization${orgs.length > 1 ? 's' : ''} configured with legacy PATs. Select AWS Parameter Store to use the service account.`
        : state.adoSaved?.hasPat
          ? `Saved in ${state.adoSaved.source}. The PAT is never shown.`
          : 'Not configured. Required to review AVITs.';
  }
  async function saveAdo(event) {
    event.preventDefault();
    $('ado-error').textContent = '';
    if ($('ado-auth-mode').value === 'service-account') {
      const body = {
        parameter: $('ado-pat-parameter').value.trim(),
        organizations: $('ado-service-organizations')
          .value.split(/[\s,;]+/)
          .filter(Boolean),
        profile: $('ado-aws-profile').value.trim(),
        region: $('ado-aws-region').value.trim(),
      };
      if (!body.parameter || !body.organizations.length) {
        $('ado-error').textContent =
          'Enter the service-account parameter and its allowed Azure DevOps organizations.';
        return;
      }
      try {
        await request('/api/ado/service-account', { method: 'POST', body: JSON.stringify(body) });
      } catch (error) {
        $('ado-error').textContent = error.message;
        return;
      }
      await loadAdoSettings();
      toast('Service account validated. Threatlint will read its PAT from AWS Parameter Store.');
      return;
    }
    const pat = $('ado-pat').value.trim(),
      organization = $('ado-organization').value.trim();
    if (!organization) {
      $('ado-error').textContent = 'Enter the organization this PAT is for.';
      return;
    }
    if (!pat) {
      $('ado-error').textContent = 'Enter the PAT for this organization.';
      return;
    }
    try {
      await request('/api/ado/settings', {
        method: 'POST',
        body: JSON.stringify({ organization, pat }),
      });
    } catch (error) {
      $('ado-error').textContent = error.message;
      return;
    }
    $('ado-organization').value = '';
    await loadAdoSettings();
    toast(`PAT for ${organization} validated and saved. It is never shown again.`);
  }
  // GitHub App (shared with `threatlint github login`): the page learns only which values are set.
  async function loadGithubSettings() {
    try {
      state.githubSaved = await request('/api/github/settings');
    } catch {
      state.githubSaved = null;
    }
    const saved = state.githubSaved || {};
    for (const id of ['github-app-id', 'github-installation-id', 'github-private-key-file'])
      $(id).value = '';
    $('github-app-id').placeholder = saved.appIdSet
      ? 'Set (leave blank to keep)'
      : 'App ID or client ID';
    $('github-installation-id').placeholder = saved.installationIdSet
      ? 'Set (leave blank to keep)'
      : 'Installation ID';
    $('github-private-key-file').placeholder = saved.privateKeyFileSet
      ? 'Set (leave blank to keep)'
      : '/path/to/your-app.private-key.pem';
    $('github-api-url').value = saved.apiUrl || '';
    $('github-use-app').checked = !!saved.configured;
    $('github-app-fields').hidden = !saved.configured;
    $('github-remove').hidden = !saved.configured;
    $('github-status').textContent = saved.configured
      ? `GitHub App in use${saved.fromEnvironment ? ' (environment overrides apply)' : ''}: App ID, installation ID, and private key file are set in ${saved.path}. Sources → GitHub lists the installation's repositories.`
      : 'Not configured. GitHub uses GH_TOKEN / GITHUB_TOKEN or the GitHub CLI sign-in.';
  }
  async function saveGithub(event) {
    event.preventDefault();
    $('github-error').textContent = '';
    if (!$('github-use-app').checked) {
      toast('GitHub App is not enabled.');
      return;
    }
    const body = {
      appId: $('github-app-id').value.trim(),
      installationId: $('github-installation-id').value.trim(),
      privateKeyFile: $('github-private-key-file').value.trim(),
      apiUrl: $('github-api-url').value.trim(),
    };
    let result;
    try {
      result = await request('/api/github/settings', {
        method: 'POST',
        body: JSON.stringify(body),
      });
    } catch (error) {
      $('github-error').textContent = error.message;
      return;
    }
    await loadGithubSettings();
    toast(
      `GitHub App validated: ${result.repositories} repositor${result.repositories === 1 ? 'y' : 'ies'} visible. Saved; the key is never copied.`,
    );
  }
  async function removeGithub() {
    if (!confirm('Remove the saved GitHub App settings? The private key file is left in place.'))
      return;
    try {
      state.githubSaved = await request('/api/github/settings', { method: 'DELETE' });
    } catch (error) {
      $('github-error').textContent = error.message;
      return;
    }
    await loadGithubSettings();
    toast('GitHub App settings removed.');
  }
  async function loadSavedServiceNow() {
    try {
      state.snowSaved = await request('/api/servicenow/settings');
    } catch {
      state.snowSaved = null;
    }
    if (state.snowSaved?.instance && !state.preferences.snowInstance)
      state.preferences.snowInstance = state.snowSaved.instance;
  }
  function servicenowReady() {
    const saved = state.snowSaved || {};
    return !!(
      (state.preferences.snowInstance || saved.instance) &&
      (state.credentials.snowClientId || saved.clientId) &&
      (state.credentials.snowClientSecret || saved.hasSecret)
    );
  }
  function updateSnowStatus(message) {
    $('snow-status').textContent =
      message ||
      (state.snowSaved?.fromEnvironment
        ? 'Available from AWS Parameter Store or the app environment for this session. The secret is never shown.'
        : state.snowSaved?.hasSecret
          ? `Saved in ${state.snowSaved.path}. The secret is never shown and is sent only to your ServiceNow instance.`
          : servicenowReady()
            ? 'Configured for this session only. Save to keep it in the Threatlint config.'
            : 'Not configured. Enter the instance URL, client ID, and secret once; they are saved in the Threatlint config.');
  }
  /** The instance must be HTTPS without credentials or a path; the server also restricts it to ServiceNow hosts. */
  function snowInstanceUrl(value) {
    if (!value) return '';
    const url = new URL(value);
    if (
      url.protocol !== 'https:' ||
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      !['', '/'].includes(url.pathname)
    )
      throw new Error('Invalid instance');
    return url.origin;
  }
  async function readSnowParameters() {
    $('snow-read-parameters').disabled = true;
    updateSnowStatus('Reading Parameter Store with your AWS CLI session…');
    try {
      const values = await request('/api/servicenow/parameter-store', {
        method: 'POST',
        body: JSON.stringify({ profile: $('snow-aws-profile').value.trim() || undefined }),
      });
      $('snow-client-id').value = values.clientId;
      $('snow-client-secret').value = values.clientSecret;
      updateSnowStatus('Loaded from Parameter Store. Click Save ServiceNow settings to keep them.');
    } catch (error) {
      updateSnowStatus(error.message);
    } finally {
      $('snow-read-parameters').disabled = false;
    }
  }
  function updateSettingsFields(provider) {
    const local = provider === 'lmstudio',
      codex = provider === 'codex',
      login = provider === 'claude-code' || codex,
      bedrock = provider === 'bedrock',
      daybreakBedrock = provider === 'daybreak-bedrock',
      fixedModel = DAYBREAK_MODELS[provider];
    $('local-settings').classList.toggle('hidden', !local);
    $('cloud-settings').classList.toggle('hidden', local);
    $('bedrock-settings').classList.toggle('hidden', !(bedrock || daybreakBedrock));
    $('bedrock-region').readOnly = daybreakBedrock;
    $('bedrock-region').value = daybreakBedrock ? 'us-east-2' : state.preferences.bedrockRegion;
    $('bedrock-region-note').textContent = daybreakBedrock
      ? 'AWS currently offers Daybreak Blue on Bedrock in us-east-2. Your AWS account also needs approved model access.'
      : 'Use the region where your Bedrock key was created. Leave empty to use your configured AWS region, or us-east-1 when none is configured.';
    $('model-picker').classList.toggle('hidden', bedrock || !!fixedModel || codex);
    document.querySelector('.model-manual').classList.toggle('hidden', !!fixedModel);
    document.querySelector('.model-manual summary').textContent = codex
      ? 'Codex model ID (optional)'
      : bedrock
        ? 'Bedrock model or inference profile ID'
        : 'Enter a model ID manually';
    if (bedrock || codex) document.querySelector('.model-manual').open = true;
    $('model-id').placeholder = codex
      ? 'Leave empty for your Codex default'
      : bedrock
        ? 'Exact Bedrock model or inference profile ID'
        : 'Exact provider model ID';
    $('codex-daybreak-label').classList.toggle('hidden', !codex);
    fillEffortSelect(provider);
    // Claude Code signs itself in; there is no key to enter.
    $('api-key').classList.toggle('hidden', login);
    $('api-key-label').classList.toggle('hidden', login);
    $('api-key-label').firstChild.textContent =
      provider === 'copilot'
        ? 'GitHub token '
        : bedrock || daybreakBedrock
          ? 'Bedrock API key '
          : provider === 'daybreak'
            ? 'OpenAI project API key '
            : provider === 'gemini'
              ? 'Gemini API key '
              : 'API key ';
    const source = state.config.providers[provider],
      where = {
        claude: 'ANTHROPIC_API_KEY or ~/.claude/settings.json',
        bedrock: 'AWS_BEARER_TOKEN_BEDROCK, BEDROCK_API_KEY, or ~/.claude/settings.json',
        daybreak: 'OPENAI_API_KEY from an approved Daybreak Blue project',
        'daybreak-bedrock':
          'AWS_BEARER_TOKEN_BEDROCK or BEDROCK_API_KEY with Daybreak Blue model access',
        openai: 'OPENAI_API_KEY',
        gemini: 'GEMINI_API_KEY or GOOGLE_API_KEY',
        copilot: 'GH_TOKEN/GITHUB_TOKEN or `gh auth login`',
      }[provider];
    $('model-policy-note').textContent = CLAUDE_PROVIDERS.has(provider)
      ? `Default when no model is picked · ${policyLabel()}. A model chosen here is used for every run.`
      : '';
    $('environment-key-note').textContent = local
      ? ''
      : codex
        ? source
          ? `Using your ${source}. Agents run through Codex CLI in a read-only sandbox; no API key is copied into Threatlint.`
          : 'Codex CLI is not installed or not signed in. Run `codex login` in a terminal, then reload Settings.'
        : login
          ? source
            ? `Using your ${source}. Agents run through Claude Code in restricted, read-only mode.`
            : 'Claude Code is not installed or not signed in. Install it and run `claude` once in a terminal to sign in.'
          : source
            ? `Using ${source}. Leave this empty, or enter a key for this session only.`
            : `No key found in ${where}. Enter one for this session.`;
    if (state.modelListProvider !== provider) {
      state.modelListProvider = provider;
      fillModelSelect([], $('model-id').value.trim() || state.preferences.models[provider] || '');
      $('model-source').textContent = '';
      $('settings-error').textContent = '';
    }
    if (fixedModel) $('model-id').value = fixedModel;
    if (bedrock)
      $('model-source').textContent =
        'Enter the exact Claude model or inference profile ID from your AWS Bedrock console. Model availability depends on your AWS account and region.';
    if (provider === 'daybreak') {
      $('api-key-label').firstChild.textContent = 'OpenAI project API key (optional) ';
      $('api-key').placeholder = 'Leave empty to use your configured key or Codex login';
      $('environment-key-note').textContent = $('api-key').value.trim()
        ? 'Using the OpenAI project API key entered for this session.'
        : source && source !== state.config.providers.codex
          ? `Using ${source} for the OpenAI API. Leave this empty, or enter a key for this session only.`
          : state.config.providers.codex
            ? `Using your ${state.config.providers.codex} with Daybreak Blue enabled. No API key is needed. Agents run through Codex in a read-only sandbox.`
            : 'Sign in with `codex login` and reload Settings, or enter an API key from a project with Daybreak Blue enabled.';
      $('model-source').textContent =
        'GPT-6 Sol with Daybreak Blue. Requires approved access on your Codex account or OpenAI API project; a detected login does not verify Daybreak approval.';
    } else $('api-key').placeholder = 'Leave empty to use the configured key';
    if (daybreakBedrock)
      $('model-source').textContent =
        'GPT-5.6 Sol Daybreak Blue on Bedrock requires approved AWS model access in us-east-2. Selecting this option does not grant access.';
    if (codex)
      $('model-source').textContent =
        'Uses the Codex built-in default model. Enter an exact model ID only to override it.';
    if (profile?.web && !local) {
      if (login)
        $('environment-key-note').textContent = source
          ? `Using ${source} configured inside your profile runtime on the server. Your laptop's CLI login is separate.`
          : `${codex ? 'Codex' : 'Claude Code'} must be installed and signed in inside your profile runtime. Ask your administrator to provision it, or choose an API-key provider.`;
      else if (provider === 'daybreak')
        $('environment-key-note').textContent = $('api-key').value.trim()
          ? 'Using the OpenAI project API key entered for this session.'
          : 'Use an API key from an approved Daybreak Blue project, or a Codex login provisioned inside your profile runtime.';
      else
        $('environment-key-note').textContent = source
          ? `Using ${source} configured in your profile runtime. Leave this empty, or enter a key for this session only.`
          : 'Enter a key for this browser session, or use a credential provisioned inside your profile runtime on the server.';
    }
    // Load even without a known key so the server can explain where to sign in (e.g. a ChatGPT-only Codex login).
    if (!local && !bedrock && !fixedModel && !codex && !$('model-select').dataset.loaded)
      void discoverModels();
  }
  function fillEffortSelect(provider) {
    const select = $('model-effort'),
      levels = EFFORT_LEVELS[provider] || [];
    // Keep an unsaved choice while the same provider is shown; otherwise show the saved effort.
    const current =
      select.dataset.provider === provider
        ? select.value
        : state.preferences.efforts?.[provider] || '';
    select.replaceChildren(
      new Option('Provider default', ''),
      ...levels.map(level => new Option(EFFORT_LABELS[level] || level, level)),
    );
    select.value = levels.includes(current) ? current : '';
    select.dataset.provider = provider;
    $('effort-picker').classList.toggle('hidden', !levels.length);
    $('model-effort-note').textContent =
      `How much the model reasons before answering. Higher effort is more thorough but slower and uses more tokens. ${
        provider === 'claude-code'
          ? 'Passed to Claude Code as --effort.'
          : provider === 'codex'
            ? 'Passed to Codex as model_reasoning_effort.'
            : CLAUDE_PROVIDERS.has(provider) || provider === 'bedrock'
              ? 'Extra high and Max are available on models that support them.'
              : 'Sent only to models that support reasoning effort; others may reject it.'
      } Provider default sends nothing.`;
  }
  async function saveSettings(event) {
    event.preventDefault();
    const provider = document.querySelector('input[name=provider]:checked').value;
    const model = DAYBREAK_MODELS[provider] || $('model-id').value.trim();
    // Empty means "Threatlint default" for Claude (Opus for scanning and chat); other providers need a model.
    if (!model && !CLAUDE_PROVIDERS.has(provider) && provider !== 'codex') {
      $('settings-error').textContent =
        provider === 'bedrock'
          ? 'Enter a Bedrock model or inference profile ID.'
          : 'Load models and choose one, or enter a model ID.';
      return;
    }
    const bedrockRegion = $('bedrock-region').value.trim();
    if (
      provider === 'bedrock' &&
      bedrockRegion &&
      !/^[a-z]{2,5}(?:-[a-z0-9]+)+-\d{1,2}$/.test(bedrockRegion)
    ) {
      $('settings-error').textContent =
        'Enter an AWS region such as us-east-1, or leave it empty to use the configured region.';
      return;
    }
    if (provider === 'daybreak-bedrock' && bedrockRegion !== 'us-east-2') {
      $('settings-error').textContent =
        'Daybreak Blue on Bedrock is currently available in us-east-2.';
      return;
    }
    let url;
    try {
      url = new URL($('model-url').value || DEFAULTS.lmstudioUrl);
      if (
        !['http:', 'https:'].includes(url.protocol) ||
        url.username ||
        url.password ||
        url.search ||
        url.hash
      )
        throw new Error('Invalid model-server URL');
      if (url.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
        throw new Error('Remote servers require HTTPS');
    } catch {
      $('settings-error').textContent =
        'Use an HTTP(S) model-server URL without credentials. Remote servers require HTTPS.';
      return;
    }
    $('settings-error').textContent = '';
    const preferences = modelPreferences(state.preferences);
    preferences.provider = provider;
    preferences.models[provider] = model;
    if (provider === 'codex') preferences.codexDaybreak = $('codex-daybreak').checked;
    const effort = $('model-effort').value;
    preferences.efforts = { ...preferences.efforts };
    if (EFFORT_LEVELS[provider]?.includes(effort)) preferences.efforts[provider] = effort;
    else delete preferences.efforts[provider];
    preferences.lmstudioUrl = url.toString().replace(/\/$/, '');
    if (provider === 'bedrock') preferences.bedrockRegion = bedrockRegion;
    const key = $('api-key').value.trim();
    const submit = $('settings-form').querySelector('button[type=submit]');
    if (submit.disabled) return;
    submit.disabled = true;
    try {
      const result = await request('/api/model-preferences', {
        method: 'PUT',
        body: JSON.stringify(preferences),
      });
      state.preferences = { ...state.preferences, ...modelPreferences(result.preferences), model };
      if (provider !== 'lmstudio' && provider !== 'codex' && provider !== 'claude-code')
        state.credentials[provider] = key;
      cachePreferences();
      updateProviderDisplay();
      toast('Model settings saved for the next launch. Credentials remain in memory only.');
    } catch (error) {
      $('settings-error').textContent = `Model settings could not be saved: ${error.message}`;
    } finally {
      submit.disabled = false;
    }
  }
  function cachePreferences() {
    const { provider, models, efforts, codexDaybreak, bedrockRegion, lmstudioUrl, snowInstance } =
      state.preferences;
    try {
      preferencesStorage.setItem(
        'threatlint.preferences.v2',
        JSON.stringify({
          provider,
          models,
          efforts,
          codexDaybreak,
          bedrockRegion,
          lmstudioUrl,
          snowInstance,
        }),
      );
    } catch {
      /* in-memory operation remains available */
    }
  }
  async function restoreModelPreferences() {
    try {
      let { preferences } = await request('/api/model-preferences');
      // Migrate this origin's old non-secret selections only when no durable settings exist.
      if (preferences === null && legacyModelPreferences) {
        ({ preferences } = await request('/api/model-preferences', {
          method: 'PUT',
          body: JSON.stringify(modelPreferences(state.preferences)),
        }));
      }
      if (preferences !== null) {
        state.preferences = { ...state.preferences, ...modelPreferences(preferences) };
        cachePreferences();
      }
    } catch (error) {
      toast(`Saved model preferences could not be restored: ${error.message}`, true);
    }
  }
  async function saveServiceNow(event) {
    event.preventDefault();
    $('servicenow-error').textContent = '';
    let snowInstance;
    try {
      snowInstance = snowInstanceUrl($('snow-instance').value.trim());
    } catch {
      $('servicenow-error').textContent =
        'Use the HTTPS ServiceNow instance URL, e.g. https://<instance>.service-now.com';
      return;
    }
    const snowClientId = $('snow-client-id').value.trim(),
      typed = $('snow-client-secret').value.trim();
    // The masked placeholder means "keep the saved secret".
    const snowClientSecret = typed === MASK ? '' : typed;
    const hasSecret = !!snowClientSecret || (typed === MASK && state.snowSaved?.hasSecret);
    if ((snowClientId || hasSecret) && !(snowInstance && snowClientId && hasSecret)) {
      $('servicenow-error').textContent =
        'ServiceNow needs the instance URL, client ID, and client secret together.';
      return;
    }
    try {
      state.snowSaved = await request('/api/servicenow/settings', {
        method: 'POST',
        body: JSON.stringify({
          instance: snowInstance,
          clientId: snowClientId,
          clientSecret: snowClientSecret || undefined,
        }),
      });
    } catch (error) {
      $('servicenow-error').textContent = error.message;
      return;
    }
    state.preferences.snowInstance = snowInstance;
    // The server now holds the credentials; requests send blanks and it fills them in.
    state.credentials.snowClientId = '';
    state.credentials.snowClientSecret = '';
    cachePreferences();
    fillServiceNowForm();
    toast('ServiceNow settings saved to the Threatlint config. The secret is never shown again.');
  }
  // The dropdown is the normal path; the manual field remains for IDs a list omits. Selecting one fills the other.
  function fillModelSelect(models, selected) {
    const select = $('model-select');
    const options = models.map(model => {
      const option = el(
        'option',
        '',
        model.name && model.name !== model.id ? `${model.name} · ${model.id}` : model.id,
      );
      option.value = model.id;
      return option;
    });
    if (selected && !models.some(model => model.id === selected)) {
      const option = el('option', '', `${selected} (current)`);
      option.value = selected;
      options.unshift(option);
    }
    const claude = CLAUDE_PROVIDERS.has(
      document.querySelector('input[name=provider]:checked')?.value,
    );
    if (claude) {
      const option = el('option', '', `Threatlint default (${policyLabel()})`);
      option.value = '';
      options.unshift(option);
    }
    if (!options.length) {
      const option = el('option', '', 'Load models to choose');
      option.value = '';
      options.push(option);
    }
    select.replaceChildren(...options);
    select.value = selected || (claude ? '' : options[0].value);
    select.dataset.loaded = models.length ? '1' : '';
    $('model-id').value = select.value;
  }
  async function discoverModels() {
    const provider = document.querySelector('input[name=provider]:checked').value;
    if (provider === 'bedrock' || provider === 'codex' || DAYBREAK_MODELS[provider]) return;
    $('discover-models').disabled = true;
    $('settings-error').textContent = '';
    $('model-source').textContent = 'Loading models…';
    try {
      let models, source;
      if (provider === 'lmstudio') {
        models = (
          await request(
            `/api/lmstudio/models?baseUrl=${encodeURIComponent($('model-url').value || DEFAULTS.lmstudioUrl)}`,
          )
        ).models.map(id => ({ id, name: id }));
        source = 'your model server';
        if (!models.length)
          throw new Error(
            'The server is reachable but no model is loaded. Load a model in LM Studio.',
          );
      } else {
        ({ models, source } = await request('/api/models', {
          method: 'POST',
          body: JSON.stringify({
            provider,
            key: $('api-key').value.trim() || state.credentials[provider] || undefined,
          }),
        }));
        if (!models.length)
          throw new Error('No models are available for this key. Check the account or plan.');
      }
      if (document.querySelector('input[name=provider]:checked').value !== provider) return;
      const current = $('model-id').value.trim() || state.preferences.models[provider];
      fillModelSelect(
        models,
        models.some(model => model.id === current)
          ? current
          : CLAUDE_PROVIDERS.has(provider)
            ? ''
            : models[0].id,
      );
      $('model-source').textContent =
        `${models.length} model${models.length > 1 ? 's' : ''} available · listed with ${source === 'session' ? 'the key entered here' : source}`;
    } catch (error) {
      if (document.querySelector('input[name=provider]:checked').value === provider) {
        $('model-source').textContent = '';
        $('settings-error').textContent = error.message;
      }
    } finally {
      $('discover-models').disabled = false;
    }
  }

  let activityLog;
  const activity = () =>
    (activityLog ||= window.ThreatlintActivityLog.createActivityLog($('activity-log'), {
      document,
      labelFor: id => agentById(id)?.label || id,
    }));
  function log(message, kind = '') {
    $('activity-empty').classList.add('hidden');
    $('activity-log').classList.remove('hidden');
    activity().event(message, kind);
  }
  function logText(text, agentId = '') {
    activity().text(text, agentId);
  }
  function targetName(target) {
    const source = target?.provenance;
    return source?.repository
      ? `${source.repository} · ${source.branch}`
      : target
        ? repoName(target.repoPath)
        : 'Repository';
  }
  function finishRun(result) {
    state.running = false;
    for (const id of state.pipeline)
      if (state.statuses[id] === 'running' || state.statuses[id] === 'ready')
        state.statuses[id] = result === 'complete' ? state.statuses[id] : result;
    $('activity-badge').classList.remove('running');
    const label =
      {
        complete: 'Review complete',
        cancelled: 'Review stopped',
        error: 'Review needs attention',
        interrupted: 'Connection interrupted',
      }[result] || result;
    $('activity-badge').replaceChildren(el('span', 'status-dot'), document.createTextNode(label));
    $('activity-detail').textContent =
      result === 'complete'
        ? 'Completed reports are available in your report library.'
        : 'Completed reports remain available. Incomplete reviews are not saved as final reports.';
    const logKind = { complete: 'success', error: 'error' }[result] || '';
    log(label, logKind);
    renderPipelineViews();
    refreshReports().catch(error => toast(error.message, true));
    refreshSessions().catch(() => {});
  }
  // ── False positive review (AVIT batch) ──
  // Cards, history, and progress live in fpreview-run.js; created on first use so the page loads without it.
  function fpRun() {
    if (!state.fpRun && window.ThreatlintFpRun)
      state.fpRun = window.ThreatlintFpRun.create($('fpreview-results'), {
        getServiceNowInstance: () => state.preferences.snowInstance,
      });
    return state.fpRun;
  }
  function fpreviewRunning(running) {
    state.fpreviewRunning = running;
    $('fpreview-start').disabled = running;
    $('fpreview-avits').disabled = running;
    $('fpreview-fix-pr').disabled = running;
    $('fpreview-concurrency').disabled = running;
    $('fpreview-cancel').classList.toggle('hidden', !running);
    $('fpreview-cancel').disabled = false;
    $('fpreview-cancel').textContent = 'Stop batch';
  }
  function syncFpreviewExecution(event) {
    const value = event?.execution?.maxConcurrency;
    if (Number.isInteger(value) && value >= 1 && value <= 8)
      $('fpreview-concurrency').value = String(value);
  }
  // Required setup, as `threatlint setup --check` sees it; ServiceNow values typed this session also count.
  const SETUP_SECTIONS = {
    'ServiceNow OAuth client': 'servicenow',
    'Azure DevOps PAT': 'ado',
    'Semgrep API token': 'semgrep',
  };
  async function updateFpreviewSetup() {
    let items = [];
    try {
      items = (await request('/api/setup/status')).items || [];
    } catch {
      /* shown as unknown below */
    }
    const configured = item =>
      item.configured || (SETUP_SECTIONS[item.name] === 'servicenow' && servicenowReady());
    state.setupMissing = items
      .filter(item => !configured(item) && SETUP_SECTIONS[item.name] !== 'semgrep')
      .map(item => item.name);
    const box = $('fpreview-setup');
    box.replaceChildren();
    const heading = document.createElement('strong');
    heading.textContent = state.setupMissing.length
      ? 'Required setup is incomplete'
      : 'Required setup complete';
    const list = document.createElement('ul');
    list.className = 'setup-checklist';
    for (const item of items) {
      const done = configured(item),
        row = document.createElement('li');
      row.textContent = `${done ? '✓' : '✗'} ${item.name}${!done && SETUP_SECTIONS[item.name] === 'semgrep' ? ' (for scanner updates)' : ''}${done ? (item.source ? ` · ${item.source}` : '') : ' · '}`;
      if (!done) {
        const link = document.createElement('a');
        link.href = '#';
        link.textContent = 'Set up in Settings';
        link.addEventListener('click', event => {
          event.preventDefault();
          showSettingsSection(SETUP_SECTIONS[item.name]);
        });
        row.append(link, document.createTextNode(` or run \`${item.fix.split('  ')[0]}\``));
      }
      list.append(row);
    }
    box.append(heading, list);
    box.className = `field-note small ${state.setupMissing.length ? 'fp-status-warn' : 'subtle'}`;
    $('fpreview-model').textContent = displayModel()
      ? `Model: ${displayModel()} (${state.preferences.provider}).`
      : 'Choose a model in Settings first.';
  }
  async function startAvitBatch(event) {
    event.preventDefault();
    $('fpreview-error').textContent = '';
    // Any mix of AVIT and SCTASK numbers; the runner expands each SCTASK into its AVITs and deduplicates them.
    let parsed, maxConcurrency;
    if (!$('fpreview-concurrency').reportValidity()) return;
    try {
      parsed = window.ThreatlintFpRun.parseInput($('fpreview-avits').value);
      maxConcurrency = window.ThreatlintPlatformControls.integer(
        $('fpreview-concurrency').value,
        3,
        8,
      );
    } catch (error) {
      $('fpreview-error').textContent = error.message;
      return;
    }
    const { avits, sctasks, order } = parsed;
    // The Workbench owns the bounded review queue, so page navigation never schedules duplicate reviews.
    if (!avits.length && !sctasks.length && !parsed.issts.length) {
      $('fpreview-error').textContent = 'Enter at least one AVIT, SCTASK, or ISST number.';
      return;
    }
    if (!modelReady()) {
      showSettings();
      toast('Choose a model before starting a review.', true);
      return;
    }
    if (!servicenowReady()) {
      showSettingsSection('servicenow');
      toast('Configure ServiceNow before reviewing AVITs.', true);
      return;
    }
    if (!state.connected || state.running || state.fpreviewRunning) {
      toast('Another review is running, or the Workbench is not connected.', true);
      return;
    }
    await updateFpreviewSetup();
    if (state.setupMissing.length) {
      $('fpreview-error').textContent =
        `Finish the required setup first: ${state.setupMissing.join(', ')}.`;
      return;
    }
    // The Workbench announces the run (fp_run_start) to every open page, so this one does not draw it first.
    fpRun();
    fpreviewRunning(true);
    const provider = state.preferences.provider;
    state.ws.send(
      JSON.stringify({
        action: 'run_avit_batch',
        avits: order.join(' '),
        modelLabel: displayModel(),
        provider,
        model: selectedModel(),
        lmstudioUrl: state.preferences.lmstudioUrl,
        lmstudioModel: state.preferences.models.lmstudio,
        createFixPr: $('fpreview-fix-pr').checked,
        execution: { maxConcurrency },
        ...providerKeys(provider),
        awsProfile: $('snow-aws-profile').value.trim() || undefined,
        servicenow: {
          instance: state.preferences.snowInstance,
          clientId: state.credentials.snowClientId || undefined,
          clientSecret: state.credentials.snowClientSecret || undefined,
        },
      }),
    );
  }

  function handleEvent(event) {
    switch (event.type) {
      case 'fp_run_start':
        syncFpreviewExecution(event);
        fpRun()?.handle(event);
        fpreviewRunning(true);
        break;
      case 'avit_batch_start':
        syncFpreviewExecution(event);
        fpRun()?.handle(event);
        break;
      case 'sctask_item':
      case 'avit_item':
        fpRun()?.handle(event);
        break;
      case 'avit_batch_replay':
        resumeAvitBatch(event);
        break;
      case 'avit_batch_cancel_ack':
        $('fpreview-cancel').disabled = !!event.accepted;
        if (event.accepted) {
          $('fpreview-cancel').textContent = 'Stopping…';
          toast('Stopping active reviews. Service updates already underway may finish.');
        }
        break;
      case 'avit_batch_complete':
        fpRun()?.handle(event);
        fpreviewRunning(false);
        toast(event.cancelled ? 'AVIT review stopped.' : 'AVIT review complete.');
        break;
      case 'avit_batch_error':
        // A second start while a run is active leaves that run (already shown here) untouched.
        if (event.code !== 'run_active') {
          fpRun()?.handle(event);
          fpreviewRunning(false);
        }
        $('fpreview-error').textContent = event.message;
        break;
      case 'avit_fetch':
        log(`Fetching ${event.count} AVIT${event.count > 1 ? 's' : ''} from ${event.instance}…`);
        break;
      case 'avit_loaded':
        log(
          `ServiceNow returned ${event.retrieved} CodeSecurity AVIT${event.retrieved === 1 ? '' : 's'}${event.missing.length ? ` · not found: ${event.missing.join(', ')}` : ''}${event.excluded?.length ? ` · skipped (not CodeSecurity): ${event.excluded.join(', ')}` : ''}`,
          event.missing.length || event.excluded?.length ? 'error' : 'success',
        );
        break;
      case 'pipeline_start':
        log(
          `Review started · ${event.agentIds.length} specialist${event.agentIds.length > 1 ? 's' : ''} · ${displayModel()}${event.execution ? ` · ${event.execution.mode} · concurrency ${event.execution.maxConcurrency}` : ''}`,
        );
        break;
      case 'agent_skipped':
        state.statuses[event.agentId] = 'skipped';
        renderPipeline();
        log(
          `${agentById(event.agentId)?.label || event.agentId} skipped · ${event.message || event.reason || 'required evidence unavailable'}`,
        );
        break;
      case 'review_stage':
        log(
          `${agentById(event.agentId)?.label || event.agentId} · ${event.stage} · ${event.provider || ''} ${event.model || ''} ${event.workerId || ''}`,
          'tool',
        );
        break;
      case 'agent_start':
        state.statuses[event.agentId] = 'running';
        renderPipeline();
        log(
          `${agentById(event.agentId)?.initials || '→'}  ${event.label} · ${event.skills?.length || agentById(event.agentId)?.skills.length || ''} skills loaded`,
          'agent-start',
        );
        break;
      case 'iteration':
        $('activity-detail').textContent =
          `${agentById(event.agentId)?.label || 'Agent'} · inspection step ${event.n}`;
        break;
      case 'text_chunk':
        logText(event.text, event.agentId);
        break;
      case 'tool_executing': {
        const input = event.input || {};
        const detail = input.file_path || input.pattern || input.command || '';
        log(`↳ ${event.tool} ${String(detail).slice(0, 180)}`);
        break;
      }
      case 'tool_result':
        break;
      case 'agent_complete':
        state.statuses[event.agentId] = 'complete';
        renderPipeline();
        log(
          `${event.label} report saved ${profile?.web ? 'to your profile' : 'locally'}${event.hasPdf ? ' · PDF ready' : ''}`,
          'success',
        );
        refreshReports().catch(error => toast(error.message, true));
        break;
      case 'agent_error':
        state.statuses[event.agentId] = 'error';
        renderPipeline();
        log(event.message, 'error');
        toast(event.message, true);
        break;
      case 'pipeline_target': {
        const target = state.runTargets?.find(item => item.id === event.sessionId);
        state.statuses = Object.fromEntries(state.pipeline.map(id => [id, 'ready']));
        renderPipeline();
        log(
          `Repository ${event.index + 1} of ${event.total} · ${targetName(target)}`,
          'agent-start',
        );
        $('activity-detail').textContent =
          `Reviewing ${targetName(target)} (${event.index + 1} of ${event.total})`;
        break;
      }
      case 'pipeline_target_error': {
        const name = targetName(state.runTargets?.find(item => item.id === event.sessionId));
        log(`${name} could not be reviewed: ${event.message}`, 'error');
        toast(`${name}: ${event.message}`, true);
        break;
      }
      case 'pipeline_complete':
        finishRun(event.status || 'complete');
        if (Array.isArray(event.targets) && state.runTargets) {
          const done = event.targets.filter(item => item.status === 'complete').length;
          toast(
            `${done} of ${state.runTargets.length} repositories and branches reviewed. Each has its own report; switch workspace to open it.`,
            done < state.runTargets.length,
          );
        }
        state.runTargets = null;
        break;
      case 'cancelled':
        log('Cancellation acknowledged. No incomplete report will be marked complete.');
        break;
      case 'chat_start':
      case 'chat_chunk':
      case 'chat_tool':
      case 'chat_complete':
      case 'chat_error':
        document.dispatchEvent(new CustomEvent('threatlint:chat-event', { detail: event }));
        break;
      case 'error':
        log(event.message, 'error');
        toast(event.message, true);
        if (state.running) finishRun('error');
        break;
      default:
        break;
    }
  }
  function connectSocket() {
    clearTimeout(state.reconnectTimer);
    if (profile?.permissions?.review === false) {
      state.connected = false;
      $('connection-status').textContent = 'Viewer access';
      $('connection-status').className = 'connection';
      updateRunControls();
      return;
    }
    const socket = new WebSocket(
      `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/${profile?.web ? `?profile=${encodeURIComponent(profile.user.id)}` : ''}`,
    );
    state.ws = socket;
    socket.addEventListener('open', () => {
      state.connected = true;
      $('connection-status').textContent = 'Connected';
      $('connection-status').className = 'connection online';
      updateRunControls();
      socket.send(JSON.stringify({ action: 'avit_batch_attach' })); // pick up a finding-triage run started earlier
    });
    socket.addEventListener('message', message => {
      try {
        handleEvent(JSON.parse(message.data));
      } catch (error) {
        console.error('Invalid runner event', error.message);
      }
    });
    socket.addEventListener('close', () => {
      state.connected = false;
      $('connection-status').textContent = 'Disconnected';
      $('connection-status').className = 'connection offline';
      if (state.running) finishRun('interrupted');
      // A finding-triage run lives on the Workbench and continues; reconnecting replays it (resumeAvitBatch).
      updateRunControls();
      if (profile?.web) profile.check().catch(() => {});
      if (!state.intentionalClose) state.reconnectTimer = setTimeout(connectSocket, 3000);
    });
    socket.addEventListener('error', () => {
      $('connection-status').textContent = 'Reconnecting';
    });
  }
  /** The Workbench's log of its current or last finding-triage run, sent on every (re)connect. */
  function resumeAvitBatch(event) {
    const run = fpRun();
    if (!run) return;
    if (event.runId && event.events?.length) {
      run.replay(event.events);
      for (const entry of event.events)
        if (entry.type === 'fp_run_start' || entry.type === 'avit_batch_start')
          syncFpreviewExecution(entry);
      fpreviewRunning(!!event.active);
      return;
    }
    // The Workbench has no run: one this browser was following ended when the Workbench restarted.
    if (run.running) {
      run.interrupt(
        'The Workbench restarted during the run; reviews already finished are recorded in ServiceNow',
      );
    }
    fpreviewRunning(false);
  }
  function parseAvits(text) {
    const tokens = text
      .toUpperCase()
      .split(/[\s,;]+/)
      .filter(Boolean);
    const invalid = tokens.filter(token => !/^AVIT\d{7,15}$/.test(token));
    if (invalid.length)
      throw new Error(
        `Not an AVIT number: ${invalid.slice(0, 5).join(', ')} (expected AVIT followed by 7 to 15 digits, e.g. AVIT000000095938462 or AVIT0042599)`,
      );
    return [...new Set(tokens)];
  }
  /** Semgrep is checked live, so installing it and retrying works without restarting the Workbench. */
  async function requireSemgrep() {
    if (!state.pipeline.some(id => (state.config.semgrepAgents || []).includes(id))) return true;
    try {
      state.config = await request('/api/config');
    } catch {
      return true; /* the runner enforces it */
    }
    if (state.config.semgrep) return true;
    toast(
      'Semgrep CLI is required for Finding Review. Install it with `python3 -m pip install semgrep` (or `brew install semgrep`), confirm `semgrep --version`, then run again.',
      true,
    );
    return false;
  }
  async function startRun() {
    if (state.running || !state.session || !state.pipeline.length || !state.connected) return;
    if (window.ThreatlintDesignInputs?.busy()) {
      toast('Wait until the supporting documents are ready.', true);
      return;
    }
    if (!$('pipeline-concurrency').reportValidity()) return;
    let avits = [];
    if (state.pipeline.includes(FP_REVIEWER)) {
      try {
        avits = parseAvits($('avit-list').value);
      } catch (error) {
        toast(error.message, true);
        $('avit-list').focus();
        return;
      }
      if (avits.length && state.attachment) {
        toast(
          'Use either an attached findings file or ServiceNow AVITs for one review, not both.',
          true,
        );
        return;
      }
      if (avits.length && !servicenowReady()) {
        showSettingsSection('servicenow');
        toast(
          'Authenticate through SSO and set the ServiceNow instance, client ID, and secret first.',
          true,
        );
        return;
      }
    }
    if (avits.length && state.targets.length > 1) {
      toast(
        'ServiceNow AVITs name their own repositories. Review one repository and branch at a time with AVITs.',
        true,
      );
      return;
    }
    if (!modelReady()) {
      showSettings();
      toast('Choose a model before starting a review.', true);
      return;
    }
    const provider = state.preferences.provider;
    if (
      provider !== 'lmstudio' &&
      !state.credentials[provider] &&
      !state.config.providers[provider]
    ) {
      showSettings();
      toast(
        provider === 'copilot'
          ? 'Sign in with the GitHub CLI (gh auth login) or enter a GitHub token for Copilot.'
          : provider === 'claude-code'
            ? 'Install Claude Code and run `claude` once in a terminal to sign in.'
            : provider === 'codex'
              ? 'Install Codex CLI and run `codex login` in a terminal, then reload Settings.'
              : 'A provider API key is required for this review.',
        true,
      );
      return;
    }
    if (
      state.pipeline.includes(FP_REVIEWER) &&
      !state.attachment &&
      !avits.length &&
      !$('target').value.trim() &&
      state.pipeline[0] === FP_REVIEWER
    ) {
      toast(
        'Attach findings, enter ServiceNow AVITs, or specify the findings location in your review scope.',
        true,
      );
      $('attach-findings').focus();
      return;
    }
    if (
      !(await requireSemgrep()) ||
      state.running ||
      !state.connected ||
      window.ThreatlintDesignInputs?.busy()
    )
      return;
    const primarySettings = {
      provider,
      model: selectedModel(),
      lmstudioUrl: state.preferences.lmstudioUrl,
      lmstudioModel: state.preferences.models.lmstudio,
      ...providerKeys(provider),
    };
    const orchestration =
      window.ThreatlintPlatformControls?.reviewOptions({
        primarySettings,
        agentIds: state.pipeline,
      }) || {};
    state.running = true;
    state.statuses = Object.fromEntries(state.pipeline.map(id => [id, 'ready']));
    $('activity-empty').classList.add('hidden');
    $('activity-log').classList.remove('hidden');
    activity().clear();
    $('activity-badge').classList.add('running');
    $('activity-badge').replaceChildren(
      el('span', 'status-dot'),
      document.createTextNode('Reviewing'),
    );
    const targets =
      state.targets.length > 1 && state.targets[0].id === state.session.id
        ? state.targets.map(target => target.id)
        : null;
    state.runTargets = targets ? state.targets.map(publicWorkspace) : null;
    const payload = {
      action: 'run_pipeline',
      sessionId: state.session.id,
      ...(targets ? { sessionIds: targets } : {}),
      agentIds: [...state.pipeline],
      target: $('target').value.trim(),
      provider,
      model: selectedModel(),
      lmstudioUrl: state.preferences.lmstudioUrl,
      lmstudioModel: state.preferences.models.lmstudio,
      ...providerKeys(provider),
      attachment: state.attachment || undefined,
      designInputsId: window.ThreatlintDesignInputs?.id() || undefined,
      continueOnError: false,
      execution: {
        mode: $('pipeline-execution-mode').value,
        maxConcurrency: Number($('pipeline-concurrency').value),
      },
      ...orchestration,
      ...(avits.length
        ? {
            avits,
            servicenow: {
              instance: state.preferences.snowInstance,
              clientId: state.credentials.snowClientId,
              clientSecret: state.credentials.snowClientSecret,
            },
          }
        : {}),
    };
    try {
      state.ws.send(JSON.stringify(payload));
    } catch (error) {
      finishRun('error');
      toast(error.message, true);
    }
    renderPipelineViews();
  }

  function wireEvents() {
    wireShell();
    wireWorkspace();
    wirePipeline();
    wireModelSettings();
    wireIntegrationSettings();
    wireTriageBatch();
    wireFalsePositiveActions();
    wireReportReader();
    wireInboundEvents();
  }
  /** Navigation, toasts from other views, and closing dialogs. */
  function wireShell() {
    for (const item of document.querySelectorAll('[data-view]'))
      item.addEventListener('click', () => showView(item.dataset.view));
    document.addEventListener('threatlint:toast', event =>
      toast(event.detail.message, !!event.detail.error),
    );
    for (const item of document.querySelectorAll('[data-go-view]'))
      item.addEventListener('click', () => showView(item.dataset.goView));
    for (const close of document.querySelectorAll('.close-dialog'))
      close.addEventListener('click', () => close.closest('dialog').close());
    for (const dialog of document.querySelectorAll('dialog'))
      dialog.addEventListener('click', event => {
        if (event.target === dialog) {
          const rect = dialog.getBoundingClientRect();
          if (
            event.clientX < rect.left ||
            event.clientX > rect.right ||
            event.clientY < rect.top ||
            event.clientY > rect.bottom
          )
            dialog.close();
        }
      });
  }
  /** Choosing, browsing and refreshing repositories and workspaces. */
  function wireWorkspace() {
    document.addEventListener('threatlint:scanimport-job', event => {
      if (event.detail?.status === 'done') {
        void refreshSessions();
        if (event.detail.sessionId === state.session?.id) void refreshReports();
      }
    });
    $('choose-repo').addEventListener('click', () => chooseRepository());
    $('repository-dialog').addEventListener('close', () => {
      state.repositoryAdd = false;
    });
    $('repository-form').addEventListener('submit', async event => {
      event.preventDefault();
      $('open-repository').disabled = true;
      $('repository-error').textContent = '';
      try {
        await connectRepository($('repo-path').value.trim());
      } catch (error) {
        $('repository-error').textContent = error.message;
      } finally {
        $('open-repository').disabled = false;
      }
    });
    $('browse-repository').addEventListener('click', () =>
      browseDirectory($('repo-path').value.trim()).catch(error => {
        $('repository-error').textContent = error.message;
      }),
    );
    $('refresh-sessions').addEventListener('click', () =>
      refreshSessions().catch(error => toast(error.message, true)),
    );
    $('onboarding-repo').addEventListener('click', chooseRepository);
    desktop?.onChooseRepository?.(chooseRepository);
  }
  /** The pipeline, its attachment, the agent and skill lists, and running a review. */
  function wirePipeline() {
    document.addEventListener('threatlint:design-inputs', updateRunControls);
    $('pipeline-execution-mode').addEventListener('change', updateRunControls);
    $('attach-findings').addEventListener('click', chooseFindings);
    $('findings-file').addEventListener('change', async event => {
      const file = event.target.files[0];
      if (!file) return;
      try {
        if (file.size > 5 * 1024 * 1024) throw new Error('The attachment exceeds 5 MB.');
        setAttachment({ name: file.name, content: await file.text() });
      } catch (error) {
        toast(error.message, true);
      }
      event.target.value = '';
    });
    $('remove-attachment').addEventListener('click', () => {
      state.attachment = null;
      $('attachment-name').textContent = 'SARIF, JSON, Markdown, or text · up to 5 MB';
      $('attachment-name').title = '';
      $('remove-attachment').classList.add('hidden');
    });
    $('browse-agents').addEventListener('click', () => showView('agents'));
    $('clear-pipeline').addEventListener('click', () => {
      if (state.running) return;
      choosePipeline([], '');
    });
    $('agent-search').addEventListener('input', renderAgents);
    $('agent-category').addEventListener('change', renderAgents);
    $('skill-search').addEventListener('input', renderSkills);
    let starting = false;
    $('start-run').addEventListener('click', () => {
      if (starting) return;
      starting = true;
      startRun()
        .catch(error => toast(error.message, true))
        .finally(() => {
          starting = false;
        });
    });
    $('cancel-run').addEventListener('click', () => {
      if (state.running && state.connected) {
        state.ws.send(JSON.stringify({ action: 'cancel' }));
        $('activity-detail').textContent = 'Stopping the current model request…';
      }
    });
    $('clear-activity').addEventListener('click', () => {
      activity().clear();
      if (!state.running) {
        $('activity-log').classList.add('hidden');
        $('activity-empty').classList.remove('hidden');
      }
    });
  }
  /** The Settings page: its sections and the model form. */
  function wireModelSettings() {
    $('configure-provider').addEventListener('click', showSettings);
    for (const link of document.querySelectorAll('.settings-nav a'))
      link.addEventListener('click', event => {
        event.preventDefault();
        showSettingsSection(link.getAttribute('href').replace('#settings-', ''));
      });
    $('settings-form').addEventListener('submit', saveSettings);
    $('api-key').addEventListener('input', () => {
      if (document.querySelector('input[name=provider]:checked').value === 'daybreak')
        updateSettingsFields('daybreak');
    });
    $('model-select').addEventListener('change', () => {
      $('model-id').value = $('model-select').value;
    });
    $('model-id').addEventListener('change', () =>
      fillModelSelect(
        [...$('model-select').options]
          .filter(option => option.value && !option.textContent.endsWith('(current)'))
          .map(option => ({ id: option.value, name: option.textContent.split(' · ')[0] })),
        $('model-id').value.trim(),
      ),
    );
    $('discover-models').addEventListener('click', discoverModels);
    let settingsProvider = state.preferences.provider;
    for (const radio of document.querySelectorAll('input[name=provider]'))
      radio.addEventListener('change', () => {
        if (settingsProvider !== 'lmstudio')
          state.credentials[settingsProvider] = $('api-key').value.trim();
        settingsProvider = radio.value;
        $('model-id').value =
          DAYBREAK_MODELS[settingsProvider] || state.preferences.models[settingsProvider] || '';
        $('api-key').value = state.credentials[settingsProvider] || '';
        updateSettingsFields(settingsProvider);
      });
    $('model-url').addEventListener('input', () => {
      updateSettingsFields('lmstudio');
    });
    $('onboarding-model').addEventListener('click', showSettings);
  }
  /** The ServiceNow, Semgrep, Azure DevOps and GitHub App forms. */
  function wireIntegrationSettings() {
    $('servicenow-form').addEventListener('submit', saveServiceNow);
    $('semgrep-form').addEventListener('submit', saveSemgrep);
    $('ado-form').addEventListener('submit', saveAdo);
    $('ado-auth-mode').addEventListener('change', updateAdoFields);
    $('github-form').addEventListener('submit', saveGithub);
    $('github-remove').addEventListener('click', removeGithub);
    $('github-use-app').addEventListener('change', () => {
      $('github-app-fields').hidden = !$('github-use-app').checked;
    });
    $('snow-read-parameters').addEventListener('click', readSnowParameters);
  }
  /** Finding triage (the AVIT batch): its form, stopping it, and its setup check on view. */
  function wireTriageBatch() {
    $('fpreview-form').addEventListener('submit', startAvitBatch);
    $('fpreview-cancel').addEventListener('click', () => {
      if (state.ws?.readyState === 1) {
        $('fpreview-cancel').disabled = true;
        state.ws.send(JSON.stringify({ action: 'avit_batch_cancel' }));
      }
    });
    document.addEventListener('threatlint:view', event => {
      if (event.detail.view === 'fpreview') {
        void loadSemgrepSettings().then(updateFpreviewSetup);
      }
    });
  }
  /** The false-positive action dialog. */
  function wireFalsePositiveActions() {
    $('fp-close-avit').addEventListener('click', closeAvitFalsePositive);
    $('fp-semgrep-find').addEventListener('click', findSemgrepMatches);
    $('fp-ignore-semgrep').addEventListener('click', ignoreSemgrepFalsePositive);
    $('fp-action-form').addEventListener('submit', event => event.preventDefault());
    for (const id of [
      'fp-semgrep-rule',
      'fp-semgrep-repo',
      'fp-semgrep-path',
      'fp-semgrep-line',
      'fp-semgrep-deployment',
    ])
      $(id).addEventListener('input', () => {
        $('fp-ignore-semgrep').disabled = true;
      });
  }
  /** The report library and reader. */
  function wireReportReader() {
    $('refresh-reports').addEventListener('click', () =>
      refreshReports().catch(error => toast(error.message, true)),
    );
    $('preview-example').addEventListener('click', openExample);
    $('reports-example').addEventListener('click', openExample);
    $('report-tab-full').addEventListener('click', () => selectReportTab('full'));
    $('report-tab-findings').addEventListener('click', () => selectReportTab('findings'));
    $('report-ask').addEventListener('click', () =>
      askAbout(
        { type: 'report', reportId: state.report.id, label: `${state.report.label} report` },
        'What should I fix first in this report, and why?',
      ),
    );
    $('report-attach-review').addEventListener('click', () =>
      document.dispatchEvent(
        new CustomEvent('threatlint:attach-review-servicenow', { detail: state.report }),
      ),
    );
    $('severity-filter').addEventListener('change', renderFindings);
    $('disposition-filter').addEventListener('change', renderFindings);
    $('report-resolve-selected').addEventListener('click', async () => {
      if (state.running || !state.reportSelections?.length) return;
      const report = state.report,
        findingIds = [...state.reportSelections],
        sessionId = report.sessionId || state.session?.id;
      const control = $('report-resolve-selected');
      control.disabled = true;
      try {
        if (sessionId !== state.session?.id) await openSession({ id: sessionId });
        const result = await request('/api/intelligence/sync', {
          method: 'POST',
          body: JSON.stringify({ sessionId }),
        });
        const selected = result.overview.revisionFindings.filter(
          item =>
            item.provenance.sourceId === report.id && findingIds.includes(item.sourceFindingId),
        );
        if (selected.length !== findingIds.length)
          throw new Error(
            'Some selected findings could not be imported into the evidence ledger. Refresh the report and retry.',
          );
        $('report-dialog').close();
        showView('intelligence');
        document.dispatchEvent(
          new CustomEvent('threatlint:resolve-selection', {
            detail: { session: state.session, overview: result.overview, findings: selected },
          }),
        );
      } catch (error) {
        toast(error.message, true);
      } finally {
        control.disabled = false;
      }
    });
  }
  /** Handoffs and requests from other views, page exit and the open-repository shortcut. */
  function wireInboundEvents() {
    // Handoffs from the Sources and Runtime views share the same workspace and pipeline.
    document.addEventListener('threatlint:workspace', event => {
      if (state.running) {
        toast('Stop the current review before changing workspace.', true);
        return;
      }
      refreshSessions()
        .then(() => openSession({ id: event.detail.sessionId }))
        .then(() => {
          showView('workbench');
          toast(`${repoName(event.detail.repoPath)} checked out and ready for review.`);
        })
        .catch(error => toast(error.message, true));
    });
    document.addEventListener('threatlint:runtime-evidence', event => {
      // A refused attachment changes nothing else: no pipeline, preset or view switch.
      if (state.running || !setAttachment(event.detail)) return;
      choosePipeline(['appsec-runtime-reviewer'], 'runtime');
      showView('workbench');
      if (!state.session)
        toast(
          'Runtime evidence attached. Open the repository that serves this app so the agent can correlate it with source.',
        );
    });
    document.addEventListener('threatlint:configure-review', event => {
      if (state.running) {
        toast('Stop the current review before changing specialists.', true);
        return;
      }
      if (profile?.permissions?.review === false) {
        toast('Your role cannot run reviews.', true);
        return;
      }
      const agents = event.detail?.agents;
      if (!Array.isArray(agents) || !agents.length || agents.some(id => !agentById(id))) {
        toast('Choose an available specialist.', true);
        return;
      }
      choosePipeline([...new Set(agents)], '');
      showView('workbench');
      $('pipeline-title').scrollIntoView({ block: 'start' });
      $('target').focus({ preventScroll: true });
      toast(
        `${state.pipeline.length} specialist${state.pipeline.length > 1 ? 's' : ''} selected. Add context and run when ready.`,
      );
    });
    document.addEventListener('threatlint:navigate', event => showView(event.detail.view));
    // The in-page repository/branch picker (review-source.js) changes the selection without leaving the page.
    document.addEventListener('threatlint:review-targets', event => {
      if (state.running) {
        toast('Stop the current review before changing repositories.', true);
        return;
      }
      const ids = Array.isArray(event.detail?.sessionIds)
        ? event.detail.sessionIds.filter(id => typeof id === 'string')
        : [];
      setTargets(ids).catch(error => toast(error.message, true));
    });
    document.addEventListener('threatlint:choose-repository', event => {
      void chooseRepository({ add: event.detail?.add === true });
    });
    document.addEventListener('threatlint:settings-open', event =>
      showSettingsSection(event.detail?.section),
    );
    document.addEventListener('threatlint:credentials-loaded', async event => {
      const credentials = {
        OPENAI_API_KEY: ['openai', 'daybreak'],
        ANTHROPIC_API_KEY: ['claude'],
        GEMINI_API_KEY: ['gemini'],
        AWS_BEARER_TOKEN_BEDROCK: ['bedrock', 'daybreak-bedrock'],
        COPILOT_GITHUB_TOKEN: ['copilot'],
        THREATLINT_SNOW_CLIENT_ID: ['snowClientId'],
        THREATLINT_SNOW_CLIENT_SECRET: ['snowClientSecret'],
      };
      for (const key of event.detail?.keys || [])
        for (const name of credentials[key] || []) delete state.credentials[name];
      if (event.detail?.keys?.includes('THREATLINT_SNOW_INSTANCE'))
        state.preferences.snowInstance = '';
      try {
        state.config = await request('/api/config');
        state.snowSaved = await request('/api/servicenow/settings');
        loadSettingsForm();
      } catch {
        toast('Credentials loaded; reopen Settings to refresh connection status.', true);
      }
    });
    // Other views (e.g. Triage a scan report) open a saved report in Findings, switching to its workspace when idle.
    document.addEventListener('threatlint:open-report', event => {
      const { sessionId, previewUrl } = event.detail || {};
      if (typeof previewUrl !== 'string' || !previewUrl.startsWith('/api/report/')) return;
      // fetch resolves dot segments (also %2e) and backslashes first: judge the path it requests.
      const requested = new URL(previewUrl, 'http://workbench.invalid').pathname;
      if (!requested.startsWith('/api/report/')) return;
      const switching = sessionId && sessionId !== state.session?.id && !state.running;
      (switching ? openSession({ id: sessionId }) : Promise.resolve())
        .then(() => {
          showView('reports');
          return openReportUrl(previewUrl);
        })
        .catch(error => toast(error.message, true));
    });
    document.addEventListener('threatlint:asked', () => {
      state.asked = true;
      try {
        preferencesStorage.setItem('threatlint.asked', '1');
      } catch {
        /* optional */
      }
      publishContext();
    });
    document.addEventListener('threatlint:request-context', publishContext);
    window.addEventListener('beforeunload', () => {
      state.intentionalClose = true;
      if (state.running && state.ws?.readyState === 1)
        state.ws.send(JSON.stringify({ action: 'cancel' }));
    });
    document.addEventListener('keydown', event => {
      if (
        (event.metaKey || event.ctrlKey) &&
        event.key.toLowerCase() === 'o' &&
        !document.querySelector('dialog[open]')
      ) {
        event.preventDefault();
        void chooseRepository();
      }
    });
  }

  async function initialize() {
    // Retire secret-bearing preferences used by the old UI; do not migrate stored credentials.
    // The old UI wrote them unscoped, so a web profile also clears them from plain localStorage.
    const legacyKeys = [
      'tl_apikey',
      'tl_openai_apikey',
      'tl-settings',
      'threatlint-settings',
      'apiKey',
      'openaiApiKey',
      'anthropicApiKey',
      'tl_api_key',
      'tl_openai_key',
      'tlApiKey',
    ];
    try {
      for (const key of legacyKeys) preferencesStorage.removeItem(key);
    } catch {
      /* durable model settings also work when browser storage is unavailable */
    }
    try {
      if (preferencesStorage !== env.localStorage)
        for (const key of legacyKeys) env.localStorage.removeItem(key);
    } catch {
      /* durable model settings also work when browser storage is unavailable */
    }
    await restoreModelPreferences();
    wireEvents();
    renderPresets();
    renderPipeline();
    renderReports();
    updateProviderDisplay();
    // The last false positive review of this browser session, as far as it got (see fpreview-run.js).
    try {
      fpRun()?.restore();
    } catch (error) {
      console.error('Could not restore the false positive review history', error.message);
    }
    if (desktop) {
      $('runtime-badge').textContent = 'DESKTOP WORKBENCH';
      $('app-version').textContent = desktop.version;
    } else if (profile?.web)
      $('runtime-badge').textContent = profile.user.company
        ? 'COMPANY WEB WORKBENCH'
        : 'PERSONAL WEB WORKBENCH';
    try {
      [state.agents, state.skills, state.config] = await Promise.all([
        request('/api/agents'),
        request('/api/skills'),
        request('/api/config'),
      ]);
      await loadSavedServiceNow();
      const build = state.config.build;
      if (build) {
        const label = build.fingerprint === 'source' ? 'live' : build.commit;
        const builtAt = build.builtAt ? ` · ${build.builtAt}` : '';
        $('app-version').textContent = `${build.version} · ${label}`;
        $('app-version').title = `Build ${build.fingerprint}${builtAt}`;
      }
      $('stat-agents').textContent = state.agents.length;
      $('agent-nav-count').textContent = state.agents.length;
      $('stat-skills').textContent = state.skills.length;
      $('skill-nav-count').textContent = state.skills.length;
      for (const category of [...new Set(state.agents.map(agent => agent.category))].sort((a, b) =>
        a.localeCompare(b),
      )) {
        const option = el('option', '', category);
        option.value = category;
        $('agent-category').append(option);
      }
      renderPipeline();
      renderAgents();
      renderSkills();
      await refreshSessions();
      let last;
      try {
        last = preferencesStorage.getItem('threatlint.last-session.v2');
      } catch {
        /* browser session history is optional */
      }
      const remembered = savedTargets().filter(id =>
        state.sessions.some(session => session.id === id),
      );
      if (remembered.length) await setTargets(remembered);
      else if (last && state.sessions.some(session => session.id === last))
        await openSession({ id: last });
      state.initialized = true;
      updateRunControls();
      connectSocket();
    } catch (error) {
      toast(`Workbench could not initialize: ${error.message}`, true);
      $('connection-status').textContent = 'Unavailable';
    }
    showView(location.hash.slice(1) || 'workbench');
  }
  function start() {
    initialize().catch(error => toast(`Workbench initialization failed: ${error.message}`, true));
  }

  // The slices in their own scripts (workbench-*.js), created after every constant above; each
  // factory receives env and, listed in the call, the shell names it needs.
  window.ThreatlintWorkbenchIntegrationSettings.createIntegrationSettings(env, {});
  window.ThreatlintWorkbenchFalsePositives.createFalsePositives(env, {});
  window.ThreatlintWorkbenchReports.createReports(env, {});

  return {
    start,
    state,
    publishContext,
    saveSettings,
    startRun,
    startAvitBatch,
    handleEvent,
    fpreviewRunning,
    showView,
  };
});

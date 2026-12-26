'use strict';

// The Workbench shell. boot(env) waits for the profile, then creates and starts the Workbench;
// createWorkbench(env) takes the page's capabilities from env, which is the global object in the
// page. Where `module` is defined (the Node tests only) the two are exported and nothing starts.
// Five slices live in their own scripts, created at the end of createWorkbench: integration
// settings, false-positive actions, the report library and reader, Finding triage's review sets,
// and the saved custom workflows (workbench-*.js). See docs/development.md, "The Workbench shell
// and its modules", for what each owns and receives.
(createWorkbench => {
  // What boot() looks up before it creates anything, as [namespace, function it holds, file]: the
  // kernel, which createWorkbench binds as its first statement, and the shell's modules, which
  // index.html loads just before app.js.
  const KERNEL = ['ThreatlintKernel', 'el', 'ui-kernel.js'];
  const MODULES = [
    [
      'ThreatlintWorkbenchIntegrationSettings',
      'createIntegrationSettings',
      'workbench-integration-settings.js',
    ],
    ['ThreatlintWorkbenchFalsePositives', 'createFalsePositives', 'workbench-false-positives.js'],
    ['ThreatlintWorkbenchReports', 'createReports', 'workbench-reports.js'],
    ['ThreatlintWorkbenchReviewSets', 'createReviewSets', 'workbench-review-sets.js'],
    [
      'ThreatlintWorkbenchCustomWorkflows',
      'createCustomWorkflows',
      'workbench-custom-workflows.js',
    ],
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
    // A script that did not load (missing, blocked), or a module of another shape (its namespace
    // without its factory), stops the boot visibly, once, before anything runs. Without the kernel
    // this is only the shell's error: the scripts that read it as they load throw their own.
    const missing = [KERNEL, ...MODULES]
      .filter(([namespace, name]) => typeof env.window[namespace]?.[name] !== 'function')
      .map(([, , file]) => file);
    if (missing.length) {
      const reason = `Workbench could not initialize: ${missing.join(', ')} did not load. Reload the page.`;
      $('connection-status').textContent = 'Unavailable';
      $('run-summary').textContent = reason;
      console.error(reason);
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
  const { document, window, WebSocket, location, history, setTimeout, clearTimeout } = env;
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
      agents: ['appsec-findings-reviewer'],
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
      title: 'Runtime scan',
      icon: '⌁',
      description:
        'Scan the running app, then judge what it saw against the source code and supporting documentation.',
      agents: ['appsec-runtime-reviewer', 'appsec-security-test-planner'],
      label: 'RUNTIME → SOURCE',
    },
    {
      id: 'vulnscan',
      title: 'Scan for vulnerabilities',
      icon: '⌖',
      description:
        'Find code flaws, secrets and vulnerable dependencies, chain them into attack paths, and rate each after compensating controls.',
      agents: ['appsec-dependency-auditor', 'appsec-vulnerability-scanner'],
      label: 'FINDINGS · SECRETS · CHAINS',
      // The scanner reads the dependency audit as PREVIOUS AGENT EVIDENCE (lib/workflow-plan.cjs).
      dependencies: { 'appsec-vulnerability-scanner': ['appsec-dependency-auditor'] },
    },
  ];
  /** The preset's own dependencies while the pipeline is still exactly its agents, else none. */
  function presetDependencies() {
    const preset = PRESETS.find(item => item.id === state.preset);
    if (
      !preset?.dependencies ||
      state.pipeline.length !== preset.agents.length ||
      state.pipeline.some((id, index) => id !== preset.agents[index])
    )
      return null;
    return Object.fromEntries(
      Object.entries(preset.dependencies).map(([id, prerequisites]) => [id, [...prerequisites]]),
    );
  }
  // The configured issue trackers the Workbench triages tickets from, in the order the select lists them, each
  // listed only once Settings holds its connection: ServiceNow (servicenowReady), DefectDojo (its scanner settings)
  // and the lib/ticket-ingestion.cjs trackers (a saved token).
  const TICKET_TRACKERS = {
    servicenow: 'ServiceNow (AVITs)',
    defectdojo: 'DefectDojo',
    jira: 'Jira',
    'azure-devops': 'Azure DevOps Boards',
    github: 'GitHub Issues',
  };
  const TICKET_SOURCES = {
    servicenow: {
      label: 'ServiceNow AVITs',
      placeholder: 'AVIT000000095938462, AVIT000000095938463 — commas, spaces, or one per line',
      note: 'Only AVITs in the AVR CodeSecurity view are triaged (SAST, SCA, or Secrets); other views are skipped. Each AVIT is fetched from ServiceNow and triaged in one report. Configure ServiceNow access in Settings.',
    },
    defectdojo: {
      label: 'DefectDojo findings',
      placeholder: '123, DOJO-124 — commas, spaces, or one per line',
      note: 'Each finding is fetched from DefectDojo with the connection saved in Settings, with its test and engagement, and triaged in one report.',
    },
    jira: {
      label: 'Jira tickets',
      placeholder: 'SEC-123, SEC-124 — commas, spaces, or one per line',
      note: 'Each ticket is fetched from Jira with the connection saved in Settings and triaged in one report.',
    },
    'azure-devops': {
      label: 'Azure DevOps work items',
      placeholder: '123, 124 — commas, spaces, or one per line',
      note: 'Each work item is fetched from Azure DevOps Boards with the connection saved in Settings and triaged in one report.',
    },
    github: {
      label: 'GitHub Issues',
      placeholder: '#42, #43 — commas, spaces, or one per line',
      note: 'Each issue is fetched from GitHub Issues with the connection saved in Settings and triaged in one report.',
    },
  };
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
    'foundry-claude': CLAUDE_EFFORTS,
    'claude-code': CLAUDE_EFFORTS,
    grok: OPENAI_EFFORTS,
    'bedrock-models': BASIC_EFFORTS,
    foundry: BASIC_EFFORTS,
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
      'foundry-claude': '',
      daybreak: DAYBREAK_MODELS.daybreak,
      'daybreak-bedrock': DAYBREAK_MODELS['daybreak-bedrock'],
      openai: '',
      gemini: '',
      grok: '',
      'bedrock-models': '',
      foundry: '',
      codex: '',
      copilot: '',
    },
    efforts: {},
    codexDaybreak: false,
    bedrockRegion: '',
    foundryResource: '',
    lmstudioUrl: 'http://localhost:1234/v1',
    snowInstance: '',
  };
  const FINDINGS_REVIEWER = 'appsec-findings-reviewer';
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
      foundryResource: typeof source.foundryResource === 'string' ? source.foundryResource : '',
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
    // A ServiceNow review set start between its submit and its run_avit_batch (startAvitBatch).
    avitStarting: false,
    // The issue trackers (TICKET_TRACKERS ids) whose Settings hold their connection, read by loadTicketTrackers.
    ticketTrackers: [],
    preferences: {
      ...DEFAULTS,
      ...modelPreferences(saved),
      snowInstance: typeof saved?.snowInstance === 'string' ? saved.snowInstance : '',
    },
    credentials: {
      claude: '',
      'claude-code': '',
      bedrock: '',
      'foundry-claude': '',
      daybreak: '',
      'daybreak-bedrock': '',
      openai: '',
      gemini: '',
      grok: '',
      'bedrock-models': '',
      foundry: '',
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
  /** error: true for an error, 'warning' for a warning; either stays up longer than news. */
  function toast(message, error = false) {
    clearTimeout(state.toastTimer);
    const warning = error === 'warning';
    $('toast').textContent = message;
    $('toast').classList.toggle('error', !!error && !warning);
    $('toast').classList.toggle('warning', warning);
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
    // The error carries the HTTP status, so a caller can tell a missing report (404) apart.
    if (!response.ok)
      throw Object.assign(new Error(payload.error || `Request failed (${response.status})`), {
        status: response.status,
      });
    return payload;
  }
  function agentById(id) {
    return state.agents.find(agent => agent.id === id);
  }
  /** The current id for a retired agent id (the server's AGENT_ALIASES, from /api/config); else the id. */
  function canonicalAgentId(id) {
    const aliases = state.config.agentAliases;
    return aliases && typeof id === 'string' && Object.hasOwn(aliases, id) ? aliases[id] : id;
  }
  function repoName(repoPath) {
    return repoPath.split(/[\\/]/).findLast(Boolean) || repoPath;
  }
  function selectedModel() {
    return state.preferences.models[state.preferences.provider] || '';
  }
  // Model policy (from /api/config): with Claude and no model picked, the runner uses Opus for scanning and chat.
  const POLICY_FALLBACK = { scan: 'claude-opus-5-5', general: 'claude-opus-5-5' };
  // Providers that follow the Claude model policy when no model is picked.
  const CLAUDE_PROVIDERS = new Set(['claude', 'claude-code']);
  // Microsoft Foundry routes: a resource name and an API key; the model is a deployment name typed in Settings.
  const FOUNDRY_PROVIDERS = new Set(['foundry', 'foundry-claude']);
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
                'Attach scanner findings, enter ticket IDs from a configured issue tracker, or specify a findings path in the review scope.',
              );
            if (preset.id === 'runtime' && !state.attachment)
              toast(
                'No runtime evidence yet. Scan the app in Scan running app, then choose Review evidence with specialists to bring it here. Supporting docs or code added under Supporting documentation sharpen the review.',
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
      // The custom-workflow builder and the saved custom workflows (workbench-custom-workflows.js).
      ...customWorkflowCards(),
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
    $('ticket-source').disabled = state.running;
    $('avit-section').hidden = !state.pipeline.includes(FINDINGS_REVIEWER);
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
    state.fpPending?.refresh(); // kept reviews act only while connected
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
        add.dataset.needs = 'review';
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
    add.dataset.needs = 'review';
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
    preferencesStorage.setItem('threatlint.last-session.v2', data.id);
    await refreshReports();
    renderSessions();
    updateRunControls();
  }

  async function chooseRepository({ add = false } = {}) {
    // The desktop's File menu reaches this over its login page, which is answered first.
    if (state.running || $('desktop-login').open) return;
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
      // A token from `claude setup-token`; without one, Claude Code uses its own login on the server.
      claudeCodeToken:
        provider === 'claude-code' ? state.credentials['claude-code'] || undefined : undefined,
      openaiApiKey: ['openai', 'daybreak'].includes(provider)
        ? state.credentials[provider] || undefined
        : undefined,
      geminiApiKey: provider === 'gemini' ? state.credentials.gemini || undefined : undefined,
      xaiApiKey: provider === 'grok' ? state.credentials.grok || undefined : undefined,
      copilotToken: provider === 'copilot' ? state.credentials.copilot || undefined : undefined,
      bedrockApiKey: ['bedrock', 'bedrock-models', 'daybreak-bedrock'].includes(provider)
        ? state.credentials[provider] || undefined
        : undefined,
      foundryApiKey: FOUNDRY_PROVIDERS.has(provider)
        ? state.credentials[provider] || undefined
        : undefined,
      foundryResource: FOUNDRY_PROVIDERS.has(provider)
        ? state.preferences.foundryResource || undefined
        : undefined,
      bedrockRegion:
        provider === 'bedrock' || provider === 'bedrock-models'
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
        'foundry-claude': 'Claude Foundry',
        daybreak: 'Daybreak Blue',
        'daybreak-bedrock': 'Daybreak Blue Bedrock',
        openai: 'OpenAI',
        gemini: 'Gemini',
        grok: 'Grok',
        'bedrock-models': 'Bedrock',
        foundry: 'Foundry',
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
        ', or choose AWS Parameter Store as the secret source.',
      );
    }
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
    updateSettingsFields(provider);
  }
  // The sections that open Settings → Integrations: the integrations, the aws and scanners pages
  // it replaced, and the triage tracker cards its rows replaced. management.js opens the panel
  // and the connect sub-card of a section that names one integration.
  const INTEGRATION_SECTIONS = Object.freeze([
    'integrations',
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
    'tracker-github',
    'tracker-jira',
    'tracker-azure-devops',
  ]);
  // Callers that need a specific section (e.g. ServiceNow before an AVIT run) scroll to it.
  function showSettingsSection(section) {
    showSettings();
    const target = $(
      `settings-${section === 'access' ? 'access' : INTEGRATION_SECTIONS.includes(section) ? 'integrations' : 'model'}`,
    );
    document.dispatchEvent(new CustomEvent('threatlint:settings-section', { detail: { section } }));
    target?.scrollIntoView({ behavior: 'instant', block: 'start' });
  }
  function updateSettingsFields(provider) {
    const local = provider === 'lmstudio',
      codex = provider === 'codex',
      claudeCode = provider === 'claude-code',
      login = claudeCode || codex,
      bedrock = provider === 'bedrock',
      bedrockModels = provider === 'bedrock-models',
      daybreakBedrock = provider === 'daybreak-bedrock',
      foundry = FOUNDRY_PROVIDERS.has(provider),
      fixedModel = DAYBREAK_MODELS[provider];
    $('local-settings').classList.toggle('hidden', !local);
    $('cloud-settings').classList.toggle('hidden', local);
    $('bedrock-settings').classList.toggle(
      'hidden',
      !(bedrock || bedrockModels || daybreakBedrock),
    );
    $('foundry-settings').classList.toggle('hidden', !foundry);
    $('foundry-resource').value = state.preferences.foundryResource;
    $('bedrock-region').readOnly = daybreakBedrock;
    $('bedrock-region').value = daybreakBedrock ? 'us-east-2' : state.preferences.bedrockRegion;
    $('bedrock-region-note').textContent = daybreakBedrock
      ? 'AWS currently offers Daybreak Blue on Bedrock in us-east-2. Your AWS account also needs approved model access.'
      : 'Use the region where your Bedrock key was created. Leave empty to use your configured AWS region, or us-east-1 when none is configured.';
    $('model-picker').classList.toggle('hidden', bedrock || foundry || !!fixedModel || codex);
    document.querySelector('.model-manual').classList.toggle('hidden', !!fixedModel);
    document.querySelector('.model-manual summary').textContent = codex
      ? 'Codex model ID (optional)'
      : bedrock
        ? 'Bedrock model or inference profile ID'
        : foundry
          ? 'Foundry deployment name'
          : 'Enter a model ID manually';
    if (bedrock || foundry || codex) document.querySelector('.model-manual').open = true;
    $('model-id').placeholder = codex
      ? 'Leave empty for your Codex default'
      : bedrock
        ? 'Exact Bedrock model or inference profile ID'
        : foundry
          ? 'The deployment name in your Foundry resource'
          : 'Exact provider model ID';
    $('codex-daybreak-label').classList.toggle('hidden', !codex);
    fillEffortSelect(provider);
    // Codex signs itself in; there is no key to enter. Claude Code takes an optional token from
    // `claude setup-token`, the web version's only way to sign it in.
    $('api-key').classList.toggle('hidden', codex);
    $('api-key-label').classList.toggle('hidden', codex);
    $('api-key-label').firstChild.textContent = claudeCode
      ? profile?.web
        ? 'Claude Code token '
        : 'Claude Code token (optional) '
      : provider === 'copilot'
        ? 'GitHub token '
        : bedrock || bedrockModels || daybreakBedrock
          ? 'Bedrock API key '
          : foundry
            ? 'Foundry API key '
            : provider === 'daybreak'
              ? 'OpenAI project API key '
              : provider === 'gemini'
                ? 'Gemini API key '
                : provider === 'grok'
                  ? 'xAI API key '
                  : 'API key ';
    const source = state.config.providers[provider],
      where = {
        claude: 'ANTHROPIC_API_KEY or ~/.claude/settings.json',
        bedrock: 'AWS_BEARER_TOKEN_BEDROCK, BEDROCK_API_KEY, or ~/.claude/settings.json',
        'bedrock-models': 'AWS_BEARER_TOKEN_BEDROCK, BEDROCK_API_KEY, or ~/.claude/settings.json',
        grok: 'XAI_API_KEY',
        foundry: 'AZURE_FOUNDRY_API_KEY',
        'foundry-claude':
          'AZURE_FOUNDRY_API_KEY, ANTHROPIC_FOUNDRY_API_KEY, or ~/.claude/settings.json',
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
          : 'Codex CLI is not installed or not signed in. Press Sign in to Codex below, or run `codex login` in a terminal, then reload Settings.'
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
        'Enter the exact Claude model or inference profile ID from your AWS Bedrock console. Model availability depends on your AWS account and region. For other Bedrock models, choose Amazon Bedrock under Other providers.';
    if (foundry)
      $('model-source').textContent =
        provider === 'foundry-claude'
          ? 'Enter the name of a Claude deployment in your Microsoft Foundry resource (by default the model ID, such as claude-opus-5-5).'
          : 'Enter the name of a deployment in your Microsoft Foundry resource. Any model Foundry serves through its OpenAI-compatible API works: GPT, Grok, DeepSeek, Llama, Mistral and more. For Claude, choose Microsoft Foundry under Claude.';
    if (provider === 'daybreak') {
      $('api-key-label').firstChild.textContent = 'OpenAI project API key (optional) ';
      $('api-key').placeholder = 'Leave empty to use your configured key or Codex login';
      $('environment-key-note').textContent = $('api-key').value.trim()
        ? 'Using the OpenAI project API key entered for this session.'
        : source && source !== state.config.providers.codex
          ? `Using ${source} for the OpenAI API. Leave this empty, or enter a key for this session only.`
          : state.config.providers.codex
            ? `Using your ${state.config.providers.codex} with Daybreak Blue enabled. No API key is needed. Agents run through Codex in a read-only sandbox.`
            : 'Press Sign in to Codex below, or enter an API key from a project with Daybreak Blue enabled.';
      $('model-source').textContent =
        'GPT-6 Sol with Daybreak Blue. Requires approved access on your Codex account or OpenAI API project; a detected login does not verify Daybreak approval.';
    } else $('api-key').placeholder = 'Leave empty to use the configured key';
    // Codex signs in from here (codex-login.js); Daybreak Blue does too when no API key is in use.
    $('codex-login').hidden = !(
      codex ||
      (provider === 'daybreak' &&
        !$('api-key').value.trim() &&
        !(source && source !== state.config.providers.codex))
    );
    $('codex-sign-in').textContent = state.config.providers.codex
      ? 'Sign in to Codex again'
      : 'Sign in to Codex';
    if (daybreakBedrock)
      $('model-source').textContent =
        'GPT-5.6 Sol Daybreak Blue on Bedrock requires approved AWS model access in us-east-2. Selecting this option does not grant access.';
    if (codex)
      $('model-source').textContent =
        'Uses the Codex built-in default model. Enter an exact model ID only to override it.';
    if (claudeCode) {
      $('api-key').placeholder = 'Paste the token `claude setup-token` prints';
      $('environment-key-note').textContent = $('api-key').value.trim()
        ? 'Using the Claude Code token entered for this session. Agents run through Claude Code in restricted, read-only mode.'
        : source
          ? `Using your ${source}. Agents run through Claude Code in restricted, read-only mode. To use another account, paste the token \`claude setup-token\` prints.`
          : 'Claude Code is not signed in. Run `claude` once in a terminal to sign in, or run `claude setup-token` and paste the token it prints here.';
    }
    if (profile?.web && !local) {
      if (claudeCode)
        $('environment-key-note').textContent = $('api-key').value.trim()
          ? 'Using the Claude Code token entered for this browser session. It stays in memory and is not saved.'
          : source
            ? `Using ${source} configured inside your profile runtime on the server.`
            : 'Run `claude setup-token` on your own computer (it signs in with your Claude subscription in your browser), then paste the token it prints here. It stays in memory for this browser session.';
      else if (login)
        $('environment-key-note').textContent = source
          ? `Using ${source} configured inside your profile runtime on the server. Your laptop's CLI login is separate.`
          : codex
            ? 'Codex is not signed in inside your profile runtime. Press Sign in to Codex below and approve the code with your ChatGPT account.'
            : 'Claude Code must be installed and signed in inside your profile runtime. Ask your administrator to provision it, or choose an API-key provider.';
      else if (provider === 'daybreak')
        $('environment-key-note').textContent = $('api-key').value.trim()
          ? 'Using the OpenAI project API key entered for this session.'
          : 'Use an API key from an approved Daybreak Blue project, or press Sign in to Codex below.';
      else
        $('environment-key-note').textContent = source
          ? `Using ${source} configured in your profile runtime. Leave this empty, or enter a key for this session only.`
          : 'Enter a key for this browser session, or use a credential provisioned inside your profile runtime on the server.';
    }
    // Load even without a known key so the server can explain where to sign in (e.g. a ChatGPT-only Codex login).
    if (
      !local &&
      !bedrock &&
      !foundry &&
      !fixedModel &&
      !codex &&
      !$('model-select').dataset.loaded
    )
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
            : CLAUDE_PROVIDERS.has(provider) ||
                provider === 'bedrock' ||
                provider === 'foundry-claude'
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
          : FOUNDRY_PROVIDERS.has(provider)
            ? 'Enter the name of a deployment in your Foundry resource.'
            : 'Load models and choose one, or enter a model ID.';
      return;
    }
    const foundryResource = $('foundry-resource').value.trim().toLowerCase();
    if (
      FOUNDRY_PROVIDERS.has(provider) &&
      foundryResource &&
      !/^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/.test(foundryResource)
    ) {
      $('settings-error').textContent =
        'Enter your Microsoft Foundry resource name, such as my-foundry (not a URL), or leave it empty to use AZURE_FOUNDRY_RESOURCE.';
      return;
    }
    const bedrockRegion = $('bedrock-region').value.trim();
    if (
      (provider === 'bedrock' || provider === 'bedrock-models') &&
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
    if (provider === 'bedrock' || provider === 'bedrock-models')
      preferences.bedrockRegion = bedrockRegion;
    if (FOUNDRY_PROVIDERS.has(provider)) preferences.foundryResource = foundryResource;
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
      if (provider !== 'lmstudio' && provider !== 'codex') state.credentials[provider] = key;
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
    const {
      provider,
      models,
      efforts,
      codexDaybreak,
      bedrockRegion,
      foundryResource,
      lmstudioUrl,
      snowInstance,
    } = state.preferences;
    try {
      preferencesStorage.setItem(
        'threatlint.preferences.v2',
        JSON.stringify({
          provider,
          models,
          efforts,
          codexDaybreak,
          bedrockRegion,
          foundryResource,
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
    if (
      provider === 'bedrock' ||
      provider === 'codex' ||
      FOUNDRY_PROVIDERS.has(provider) ||
      DAYBREAK_MODELS[provider]
    )
      return;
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
            // Bedrock's other models are listed in the region the key was made in.
            bedrockRegion:
              provider === 'bedrock-models'
                ? $('bedrock-region').value.trim() || undefined
                : undefined,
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
  // This run's reports, one entry per reviewer and repository, listed under Live activity as they are
  // saved: workbench-reports.js renders each with its detailed PDF, one-page summary and Markdown.
  function runEntry(entry) {
    if (!state.run) return;
    const row = { sessionId: state.run.current, ...entry };
    // A reviewer listed as unfinished (the run was reported ended while the server carried on) is
    // replaced by what it did next, so each reviewer has one row per repository.
    const index = state.run.entries.findIndex(
      item =>
        item.sessionId === row.sessionId &&
        item.agentId &&
        item.agentId === row.agentId &&
        !item.report,
    );
    if (index >= 0) state.run.entries[index] = row;
    else state.run.entries.push(row);
    renderRunResults(state.run);
  }
  // The outcomes a run ends with. pipeline_complete's status becomes a pipeline item's class and the
  // activity label, so a value off this list is shown as an error.
  const RUN_OUTCOMES = ['complete', 'error', 'cancelled', 'interrupted'];
  // What the run list says for a reviewer still running or waiting when the run ends early. A report
  // being saved as the run stopped can still land, so each points to Findings.
  const UNFINISHED = {
    cancelled: 'Review stopped before it finished · check Findings for a saved report',
    interrupted: 'Connection lost before it finished · check Findings for a saved report',
    error: 'The run ended before it finished · check Findings for a saved report',
  };
  // A run that ends before its reviewers start gets one row for the repository instead.
  const UNSTARTED = {
    cancelled: 'Stopped before the review started',
    interrupted: 'Connection lost before the review started',
    error: 'The review did not start',
  };
  function finishRun(status, message, { refused = false } = {}) {
    const result = RUN_OUTCOMES.includes(status) ? status : 'error';
    state.running = false;
    if (state.run && result !== 'complete') {
      const listed = new Set(
        state.run.entries
          .filter(entry => entry.sessionId === state.run.current)
          .map(entry => entry.agentId),
      );
      // A repository that could not start already has its own row and runs no reviewer.
      if (!listed.has('') && !state.run.started)
        state.run.entries.push({
          sessionId: state.run.current,
          agentId: '',
          label: 'Review could not start',
          message: message || UNSTARTED[result],
        });
      else if (!listed.has(''))
        for (const id of state.pipeline)
          if (['running', 'ready'].includes(state.statuses[id]) && !listed.has(id))
            state.run.entries.push({
              sessionId: state.run.current,
              agentId: id,
              message: UNFINISHED[result],
            });
      renderRunResults(state.run);
    }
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
    const listed = state.run?.entries.some(entry => entry.report);
    $('activity-detail').textContent =
      result === 'complete'
        ? listed
          ? 'Download each report below; all stay in your report library.'
          : 'Completed reports are available in your report library.'
        : listed
          ? 'Saved reports are listed below. Incomplete reviews are not saved as final reports.'
          : 'Completed reports remain available. Incomplete reviews are not saved as final reports.';
    const logKind = { complete: 'success', error: 'error' }[result] || '';
    log(label, logKind);
    renderPipelineViews();
    refreshReports().catch(error => toast(error.message, true));
    // A refused start saved nothing, and the library of another organization would load the page
    // again before the person has read why.
    if (!refused) void refreshLibrary();
    refreshSessions().catch(() => {});
  }
  // ── Finding triage (ServiceNow review sets) ──
  // The sets list, each set's run view (fpreview-run.js, or scanner-run.js for the DefectDojo and
  // SonarQube sets that scanners.js starts) and their history live in workbench-review-sets.js;
  // this form starts a set and never waits for running ones.
  // Required setup, as `threatlint setup --check` sees it; ServiceNow values typed this session also
  // count. ado opens the Azure DevOps row.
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
    event?.preventDefault();
    // One start at a time until it is sent: a second submit (a double-click, or Enter and then a
    // click) while the setup check below is awaited would start the same list again, as the start
    // button waits only once the start is sent, and the Workbench runs identical sets side by side.
    if (state.avitStarting) return;
    state.avitStarting = true;
    try {
      await sendAvitBatch();
    } finally {
      state.avitStarting = false;
    }
  }
  async function sendAvitBatch() {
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
    if (parsed.ritms.length) {
      $('fpreview-error').textContent =
        'RITM numbers are recognized but cannot be expanded into AVITs yet; remove them or enter their AVIT, SCTASK, or ISST numbers instead.';
      return;
    }
    // The Workbench owns the bounded review queue, so page navigation never schedules duplicate reviews.
    if (!avits.length && !sctasks.length && !parsed.issts.length) {
      $('fpreview-error').textContent = 'Enter at least one AVIT, SCTASK, ISST, or RITM number.';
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
    if (!state.connected) {
      toast('The Workbench is not connected. Start the set once it reconnects.', true);
      return;
    }
    await updateFpreviewSetup();
    if (state.setupMissing.length) {
      $('fpreview-error').textContent =
        `Finish the required setup first: ${state.setupMissing.join(', ')}.`;
      return;
    }
    // The Workbench announces the set (avit_run_update, fp_run_start) to every open page and
    // answers this one with avit_run_created for the request id, which selects the new set.
    const requestId = beginReviewSet(order);
    const provider = state.preferences.provider;
    state.ws.send(
      JSON.stringify({
        action: 'run_avit_batch',
        requestId,
        ...profile?.startsFor?.(),
        label: $('fpreview-label').value.trim() || undefined,
        avits: order.join(' '),
        modelLabel: displayModel(),
        provider,
        model: selectedModel(),
        lmstudioUrl: state.preferences.lmstudioUrl,
        lmstudioModel: state.preferences.models.lmstudio,
        createFixPr: $('fpreview-fix-pr').checked,
        execution: { maxConcurrency },
        ...providerKeys(provider),
        ...servicenowFields(),
      }),
    );
  }
  /** The ServiceNow values a set and a write-back retry send; never stored here. */
  function servicenowFields() {
    return {
      servicenow: {
        instance: state.preferences.snowInstance,
        clientId: state.credentials.snowClientId || undefined,
        clientSecret: state.credentials.snowClientSecret || undefined,
      },
    };
  }

  // ── Kept reviews: finished reviews whose ServiceNow update did not complete ──
  // The panel lives in fpreview-pending.js and is created on first use. A retry runs beside any
  // review sets; every page that watches them hears when it starts and ends
  // (avit_writeback_started, then avit_writeback_done or avit_writeback_error), so no page polls.
  // Its steps also show on the card of the set that kept the review (fpreview-run.js). The page
  // that asked for the retry reports how it ended; the others only redraw.
  function fpPending() {
    const root = $('fpreview-pending');
    if (!state.fpPending && window.ThreatlintFpPending && root)
      state.fpPending = window.ThreatlintFpPending.create(root, {
        retry: retryKeptReview,
        discard: discardKeptReview,
        canAct: () => state.connected && state.ws?.readyState === 1,
        getServiceNowInstance: () => state.preferences.snowInstance,
        // The panel sits above the review sets: their New review set button takes focus next.
        focusFallback: () => $('review-sets-new').focus(),
      });
    return state.fpPending;
  }
  /** Asks the Workbench for its kept reviews; its answer (avit_writeback_pending) redraws them. */
  function listKeptReviews() {
    if (fpPending() && state.ws?.readyState === 1)
      state.ws.send(JSON.stringify({ action: 'avit_writeback_list' }));
  }
  /**
   * Sends a kept review's ServiceNow update again, with what a set sends; true when sent.
   * `confirmed` says the user confirmed retrying an update ServiceNow may already have applied
   * (outcomeUnknown): the Workbench refuses that retry without it.
   */
  function retryKeptReview(item, { confirmed = false } = {}) {
    if (!state.connected || state.ws?.readyState !== 1) return false;
    // Without ServiceNow settings the Workbench refuses the retry before it runs; ask for them first.
    if (!servicenowReady()) {
      showSettingsSection('servicenow');
      toast('Configure ServiceNow before retrying its update.', true);
      return false;
    }
    state.ws.send(
      JSON.stringify({
        action: 'retry_avit_writeback',
        id: item.id,
        ...profile?.startsFor?.(),
        ...(confirmed === true ? { confirmed: true } : {}),
        ...servicenowFields(),
      }),
    );
    state.keptRetrySocket = state.ws; // the connection that follows it
    return true;
  }
  function discardKeptReview(item) {
    if (!state.connected || state.ws?.readyState !== 1) return false;
    state.ws.send(JSON.stringify({ action: 'discard_avit_writeback', id: item.id }));
    // A refusal names the review and comes back on this connection: reported here, as asked.
    state.keptDiscard = { id: item.id, socket: state.ws };
    return true;
  }
  /** The Workbench's kept reviews, and the retry it runs now, if any. */
  function showKeptReviews(event) {
    const pending = fpPending();
    if (!pending) return;
    // A retry this page started on a connection that closed: this connection, which watches the
    // sets, hears how it ends while the Workbench still runs it; otherwise it already ended.
    if (pending.started && state.keptRetrySocket !== state.ws) {
      if (event.retrying === pending.started) state.keptRetrySocket = state.ws;
      else pending.setRetrying(null);
    }
    pending.render(event.items, event.retrying);
  }
  /** avit_writeback_done: only the page that asked says how it ended; every page asks again. */
  function keptReviewDone(event) {
    const mine = !!state.fpPending?.end(event.id);
    listKeptReviews();
    if (!mine) return;
    const avit = event.avit || 'The AVIT';
    // The final step's detail, without the server's note that the review was kept (said here).
    const detail = String(event.detail || '')
      .replace(/\s*The finished review (?:was|is still) kept[\s\S]*$/, '')
      .trim();
    if (event.updated === true && event.kept)
      // Updated, but the kept copy could not be removed: it is listed with Discard only.
      toast(
        `${avit}: ServiceNow updated, but the kept review could not be removed. Discard it; do not retry it.`,
        'warning',
      );
    else if (event.updated === true)
      // Updated, with what followed it when that was not plain done (a fix not validated warns).
      toast(
        `${avit}: ServiceNow updated${event.stage !== 'done' && detail ? `. ${detail}` : ''}`,
        event.result === 'error' ? 'warning' : false,
      );
    else if (event.kept)
      // When the update may have reached ServiceNow (this attempt or an earlier one), the toast does
      // not say it did not.
      toast(
        `${avit}: ${
          event.outcomeUnknown === true || /may or may not have applied this [A-Z]+\b/.test(detail)
            ? 'ServiceNow did not confirm the update'
            : 'ServiceNow was still not updated'
        }; the review is still kept. ${detail}`.trim(),
        true,
      );
    else toast(`${avit}: the kept review is no longer available.`, true);
  }
  /**
   * avit_writeback_error: a retry refused or ended without a result, a refused discard (both name
   * the review), or a list that failed (asking again would repeat it). Reported on the page that
   * asked; a retry another page asked for only ends here.
   */
  function keptReviewError(event) {
    const discarding =
      !!event.id && event.id === state.keptDiscard?.id && state.keptDiscard.socket === state.ws;
    if (discarding) state.keptDiscard = null;
    const mine = !event.id || discarding || !!state.fpPending?.end(event.id);
    if (mine) toast(event.message || 'The kept reviews could not be read.', true);
    if (event.id) listKeptReviews();
  }
  /** avit_writeback_discarded reaches every watching page; only the page that asked says so. */
  function keptReviewDiscarded(event) {
    if (event.id === state.keptDiscard?.id) {
      state.keptDiscard = null;
      const avit = state.fpPending?.avitOf(event.id);
      toast(avit ? `The kept review of ${avit} was discarded.` : 'The kept review was discarded.');
    }
    listKeptReviews();
  }

  /** Where a finished report is: an organization's is kept here until it arrives there. */
  function savedWhere() {
    if (profile?.web) return 'to your profile';
    return profile?.organization ? `for ${profile.organization.name}` : 'locally';
  }
  function handleEvent(event) {
    switch (event.type) {
      // Finding triage: every set's events carry its runId, and the review-sets module routes
      // them to that set's view; avit_batch_error or scanner_batch_error without a runId refuses
      // a start from this page (the ServiceNow form, or a DefectDojo or SonarQube one).
      case 'avit_item':
        // A retry's steps (writebackRetry) show on its kept review, and on the card of the set
        // that kept it when they carry that set's runId (fpreview-run.js).
        if (event.writebackRetry) fpPending()?.step(event);
        handleReviewSetEvent(event);
        // A review kept for a ServiceNow update retry, or a newer review of a kept AVIT, which
        // replaces the kept one; a retry's own end is listed on avit_writeback_done.
        if (
          !event.writebackRetry &&
          (event.writeback || (event.done && state.fpPending?.keeps(event.avit)))
        )
          listKeptReviews();
        break;
      case 'avit_runs':
        handleReviewSetEvent(event);
        // The answer to the watch sent on every (re)connect: the kept reviews come next.
        listKeptReviews();
        break;
      case 'avit_batch_complete':
        handleReviewSetEvent(event);
        listKeptReviews();
        break;
      case 'avit_writeback_pending':
        showKeptReviews(event);
        break;
      case 'avit_writeback_started':
        fpPending()?.begin(event.id);
        break;
      case 'avit_writeback_done':
        keptReviewDone(event);
        break;
      case 'avit_writeback_error':
        keptReviewError(event);
        break;
      case 'avit_writeback_discarded':
        keptReviewDiscarded(event);
        break;
      case 'fp_run_start':
      case 'avit_batch_start':
      case 'sctask_item':
      case 'avit_batch_error':
      case 'avit_batch_replay':
      case 'avit_batch_cancel_ack':
      case 'avit_run_update':
      case 'avit_run_removed':
      case 'avit_run_created':
      case 'avit_run_dismiss_ack':
      case 'scanner_run_start':
      case 'scanner_batch_start':
      case 'scanner_item':
      case 'scanner_posted':
      case 'scanner_batch_complete':
      case 'scanner_batch_error':
      case 'scanner_batch_replay':
      case 'scanner_batch_cancel_ack':
      case 'scanner_runs':
      case 'scanner_run_update':
      case 'scanner_run_removed':
      case 'scanner_run_created':
      case 'scanner_run_dismiss_ack':
        handleReviewSetEvent(event);
        break;
      case 'scan_import_update':
        // Report sets in the list, and the import scan-import.js follows.
        handleReviewSetEvent(event);
        document.dispatchEvent(new CustomEvent('threatlint:scan-import-update', { detail: event }));
        // Several imports run at once and the page follows one (threatlint:scanimport-job): any
        // finished import adds its findings to the library the Findings nav count covers.
        if (event.status === 'done') void refreshLibrary();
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
      case 'ticket_fetch':
        log(`Fetching ${event.count} ticket${event.count === 1 ? '' : 's'} from ${event.label}…`);
        break;
      case 'ticket_loaded':
        log(
          `${event.label} returned ${event.retrieved} ticket${event.retrieved === 1 ? '' : 's'}`,
          'success',
        );
        break;
      case 'pipeline_start':
        if (state.run) state.run.started = true;
        log(
          `Review started · ${event.agentIds.length} specialist${event.agentIds.length > 1 ? 's' : ''} · ${displayModel()}${event.execution ? ` · ${event.execution.mode} · concurrency ${event.execution.maxConcurrency}` : ''}`,
        );
        break;
      case 'agent_skipped':
        state.statuses[event.agentId] = 'skipped';
        renderPipeline();
        runEntry({
          agentId: event.agentId,
          message: `Skipped · ${event.message || event.reason || 'required evidence unavailable'}`,
        });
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
        runEntry({
          ...(event.sessionId ? { sessionId: event.sessionId } : {}),
          agentId: event.agentId,
          report: event.report || event,
        });
        log(
          `${event.label} report saved ${savedWhere()}${event.hasPdf ? ' · PDF ready' : ''}`,
          'success',
        );
        refreshReports().catch(error => toast(error.message, true));
        void refreshLibrary();
        break;
      case 'agent_error':
        state.statuses[event.agentId] = 'error';
        renderPipeline();
        runEntry({ agentId: event.agentId, message: `No report saved · ${event.message}` });
        log(event.message, 'error');
        toast(event.message, true);
        break;
      case 'pipeline_target': {
        if (state.run) {
          state.run.current = event.sessionId;
          state.run.started = false;
        }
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
        if (state.run) state.run.current = event.sessionId;
        const name = targetName(state.runTargets?.find(item => item.id === event.sessionId));
        log(`${name} could not be reviewed: ${event.message}`, 'error');
        runEntry({
          sessionId: event.sessionId,
          agentId: '',
          label: 'Review could not start',
          message: event.message,
        });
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
      case 'error': {
        // This page does not name the organization that is open now (shared-organizations.js).
        const refused = event.code === 'organization_changed';
        log(event.message, 'error');
        toast(event.message, true);
        if (state.running) finishRun('error', event.message, { refused });
        if (refused) document.dispatchEvent(new CustomEvent('threatlint:start-refused'));
        break;
      }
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
    const address = `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/${profile?.web ? `?profile=${encodeURIComponent(profile.user.id)}` : ''}`;
    // Under `npm start` the upgrade carries the per-launch secret as launch= (launch-secret.js); a
    // browser cannot give a WebSocket a header.
    const socket = new WebSocket(window.ThreatlintLaunch?.withLaunch?.(address) ?? address);
    state.ws = socket;
    let opened = false;
    socket.addEventListener('open', () => {
      opened = true;
      state.connected = true;
      $('connection-status').textContent = 'Connected';
      $('connection-status').className = 'connection online';
      updateRunControls();
      // Follow every finding-triage review set: each list (ServiceNow, then DefectDojo and
      // SonarQube), then the log of each running set.
      socket.send(JSON.stringify({ action: 'avit_runs_attach' }));
      socket.send(JSON.stringify({ action: 'scanner_runs_attach' }));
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
      // Finding-triage review sets live on the Workbench and continue; reconnecting replays them.
      updateRunControls();
      if (profile?.web) profile.check().catch(() => {});
      if (state.intentionalClose) return;
      const reconnect = () => {
        if (!state.intentionalClose) state.reconnectTimer = setTimeout(connectSocket, 3000);
      };
      // A browser does not say why an upgrade failed. Under `npm start` one that never opened may be
      // refused for an old launch secret (npm start was started again): ask once, and once the page
      // says it needs its launch link, stop trying (launch-secret.js check).
      const launch = window.ThreatlintLaunch;
      if (opened || !launch?.check) reconnect();
      else
        void launch.check().then(reachable => {
          if (reachable) reconnect();
        });
    });
    socket.addEventListener('error', () => {
      $('connection-status').textContent = 'Reconnecting';
    });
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
  /** The chosen issue tracker: a configured TICKET_TRACKERS id, or null when none is configured. */
  function ticketSource() {
    const value = $('ticket-source').value;
    return state.ticketTrackers.includes(value) ? value : (state.ticketTrackers[0] ?? null);
  }
  /** Labels the ticket list for the chosen tracker; with none configured, a link to Settings instead. */
  function showTicketSource() {
    const tracker = ticketSource();
    $('ticket-source-empty').hidden = !!tracker;
    const { organization } = profile ?? {};
    if (organization)
      $('ticket-source-empty').textContent =
        `${organization.name} has no tracker with a token. An administrator can add one in Settings → Integrations.`;
    for (const id of [
      'ticket-source-label',
      'ticket-source',
      'avit-list-label',
      'avit-list',
      'avit-note',
    ])
      $(id).hidden = !tracker;
    if (!tracker) return;
    const source = TICKET_SOURCES[tracker];
    $('avit-label').textContent = source.label;
    $('avit-list').placeholder = source.placeholder;
    $('avit-note').textContent = source.note;
  }
  /** Each configured tracker in TICKET_TRACKERS order; the choice stays while it is listed. */
  function renderTicketSources() {
    const chosen = ticketSource();
    $('ticket-source').replaceChildren(
      ...state.ticketTrackers.map(id => {
        const option = el('option', '', TICKET_TRACKERS[id]);
        option.value = id;
        return option;
      }),
    );
    $('ticket-source').value = chosen ?? '';
    showTicketSource();
  }
  /** Whether a tracker's connection is saved; a settings read that fails leaves it out. */
  function trackerConfigured(id) {
    if (id === 'servicenow') return servicenowReady();
    if (id === 'defectdojo')
      return request('/api/scanners/dojo/settings').then(
        config => !!config?.url && config?.hasToken === true,
        () => false,
      );
    return request(`/api/issue-trackers/${id}/settings`).then(
      config => config?.hasToken === true,
      () => false,
    );
  }
  /** Lists only the trackers whose Settings hold their connection. */
  async function loadTicketTrackers() {
    const ids = Object.keys(TICKET_TRACKERS);
    const configured = await Promise.all(ids.map(trackerConfigured));
    state.ticketTrackers = ids.filter((id, index) => configured[index]);
    renderTicketSources();
  }
  /** The empty-list note's link: the tracker connections start at ServiceNow in Settings. */
  function openTrackerSettings() {
    showSettingsSection('servicenow');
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
    let tickets = null;
    const tracker = ticketSource();
    if (state.pipeline.includes(FINDINGS_REVIEWER) && tracker) {
      // ServiceNow AVITs are checked here; other trackers' IDs by the runner (pipeline.cjs).
      const { label } = TICKET_SOURCES[tracker];
      let references = $('avit-list').value.trim();
      if (tracker === 'servicenow') {
        try {
          avits = parseAvits(references);
        } catch (error) {
          toast(error.message, true);
          $('avit-list').focus();
          return;
        }
        references = avits.join(' ');
      }
      if (references && state.attachment) {
        toast(`Use either an attached findings file or ${label} for one review, not both.`, true);
        return;
      }
      if (references && state.targets.length > 1) {
        toast(
          `${label} name their own repositories. Review one repository and branch at a time with tickets.`,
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
      if (references && tracker !== 'servicenow') tickets = { tracker, references };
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
            ? profile?.web
              ? 'Run `claude setup-token` on your own computer and paste the token it prints into Settings.'
              : 'Install Claude Code and run `claude` once in a terminal to sign in, or paste the token `claude setup-token` prints into Settings.'
            : provider === 'codex'
              ? profile?.web
                ? 'Sign in to Codex in Settings, then start the review again.'
                : 'Install Codex CLI and sign in (Settings > Sign in to Codex, or `codex login` in a terminal), then reload Settings.'
              : 'A provider API key is required for this review.',
        true,
      );
      return;
    }
    if (
      state.pipeline.includes(FINDINGS_REVIEWER) &&
      !state.attachment &&
      !avits.length &&
      !tickets &&
      !$('target').value.trim() &&
      state.pipeline[0] === FINDINGS_REVIEWER
    ) {
      toast(
        'Attach findings, enter ticket IDs from a configured issue tracker, or specify the findings location in your review scope.',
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
    const runTargets = state.runTargets || [publicWorkspace(state.session)];
    state.run = {
      entries: [],
      current: state.session.id,
      started: false,
      groupName: sessionId => targetName(runTargets.find(target => target.id === sessionId)),
    };
    renderRunResults(state.run);
    const dependencies = presetDependencies();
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
        ...(dependencies ? { dependencies } : {}),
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
      ...(tickets ? { tickets } : {}),
      ...profile?.startsFor?.(),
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
    wireTicketSources();
    wireCustomWorkflows();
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
        void refreshLibrary();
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
  /** Finding triage: the new-set form, its setup check on view, and the review-sets list. */
  function wireTriageBatch() {
    $('fpreview-form').addEventListener('submit', startAvitBatch);
    document.addEventListener('threatlint:view', event => {
      if (event.detail.view === 'fpreview') {
        void loadSemgrepSettings().then(updateFpreviewSetup);
      }
    });
    wireReviewSets();
  }
  /** The Workbench ticket source: ServiceNow or a configured tracker, re-read after Settings. */
  function wireTicketSources() {
    $('ticket-source').addEventListener('change', showTicketSource);
    $('ticket-source-settings').addEventListener('click', openTrackerSettings);
    let previous = state.view;
    document.addEventListener('threatlint:view', event => {
      // Tracker connections are saved in Settings (unified-workflows.js): read them on the way out.
      if (previous === 'settings' && event.detail.view !== 'settings') void loadTicketTrackers();
      previous = event.detail.view;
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
    // Open pull request in the Issue inbox (management-pull-requests.js): its AVITs start one
    // Finding triage review set with fix PRs on, so each PR is opened, and its reviewers asked,
    // exactly as any review set does. The set's own checks (model, ServiceNow, setup) still apply.
    document.addEventListener('threatlint:open-fix-prs', event => {
      const avits = Array.isArray(event.detail?.avits)
        ? event.detail.avits.filter(avit => typeof avit === 'string' && /^AVIT\d{7,15}$/.test(avit))
        : [];
      if (!avits.length) return;
      if (profile?.permissions?.review === false) {
        toast('Your role cannot run reviews.', true);
        return;
      }
      showView('fpreview');
      $('fpreview-avits').value = [...new Set(avits)].join('\n');
      $('fpreview-fix-pr').checked = true;
      $('fpreview-error').textContent = '';
      void startAvitBatch();
    });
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
    // A Codex sign-in in Settings ended (codex-login.js): read the login sources again. The form is
    // only refreshed, so an unsaved provider choice stays (loadSettingsForm would reset it). Before
    // Settings has been opened no provider is checked yet, and opening it reads the new config.
    document.addEventListener('threatlint:codex-login', async () => {
      try {
        state.config = await request('/api/config');
      } catch {
        toast('Codex sign-in finished; reopen Settings to refresh its status.', true);
        return;
      }
      const checked = document.querySelector('input[name=provider]:checked');
      if (checked) updateSettingsFields(checked.value);
    });
    // Other views open a saved report in the Findings reader: by { reportId } through the report
    // library, or by its { previewUrl }, switching to its workspace when idle (workbench-reports.js
    // checks both).
    document.addEventListener('threatlint:open-report', event => {
      void openRequestedReport(event.detail);
    });
    // Other views (such as Triage a scan report) show the Findings page, narrowed to a report's
    // findings or at the Report library.
    document.addEventListener('threatlint:show-findings', event => showFindings(event.detail));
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
    // The explorer replaces this page, and with it the connection of a review or an answer under way. It
    // opens in this tab because only this tab has the launch secret.
    $('open-api-explorer').addEventListener('click', event => {
      if (!state.running && $('chat-stop').hidden) return;
      event.preventDefault();
      toast(
        'Wait for the review or answer to finish, or stop it, then open the API explorer.',
        true,
      );
    });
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
    updateProviderDisplay();
    // This browser session's review sets, as far as they got, before the Workbench is reached.
    try {
      restoreReviewSets();
    } catch (error) {
      console.error('Could not restore the review sets of this session', error.message);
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
      void loadTicketTrackers();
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
      // The Findings nav count covers the whole report library, not only the open workspace.
      void refreshLibrary();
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
  const {
    fillServiceNowForm,
    loadSemgrepSettings,
    loadSavedServiceNow,
    servicenowReady,
    wireIntegrationSettings,
  } = window.ThreatlintWorkbenchIntegrationSettings.createIntegrationSettings(env, {
    $,
    state,
    request,
    toast,
    cachePreferences,
  });
  const { tuneSourceScanner, openFalsePositiveActions, wireFalsePositiveActions } =
    window.ThreatlintWorkbenchFalsePositives.createFalsePositives(env, {
      $,
      state,
      request,
      toast,
      repoName,
      servicenowReady,
    });
  const {
    refreshReports,
    refreshLibrary,
    openRequestedReport,
    showFindings,
    wireReportReader,
    renderRunResults,
  } = window.ThreatlintWorkbenchReports.createReports(env, {
    $,
    state,
    profile,
    button,
    toast,
    request,
    agentById,
    showView,
    openSession,
    refreshSessions,
    setAttachment,
    choosePipeline,
    publishContext,
    FINDINGS_REVIEWER,
    tuneSourceScanner,
    openFalsePositiveActions,
  });
  const { customWorkflowCards, wireCustomWorkflows } =
    window.ThreatlintWorkbenchCustomWorkflows.createCustomWorkflows(env, {
      $,
      state,
      button,
      toast,
      preferencesStorage,
      choosePipeline,
      setTargets,
      renderPresets,
      canonicalAgentId,
      MAX_TARGETS,
    });
  const { beginReviewSet, handleReviewSetEvent, restoreReviewSets, wireReviewSets } =
    window.ThreatlintWorkbenchReviewSets.createReviewSets(env, {
      $,
      state,
      profile,
      request,
      toast,
      showView,
    });

  return {
    start,
    state,
    publishContext,
    saveSettings,
    startRun,
    startAvitBatch,
    handleEvent,
    showView,
  };
});

'use strict';

// Settings > General: which model runs the person's reviews. Two cards: the model the open
// organization chose (GET /api/organization-model, which holds no secret) and the person's own,
// with its setup. This module owns the person's model preferences and session keys (state.preferences,
// state.credentials), says what every request names (runSettings) and how the pages call the model.
// Nothing applies before its button is pressed, a typed key stays in page memory, and neither card
// ever stands in for the other. app.js creates it before the workbench-*.js slices.
(createModelSettings => {
  window.ThreatlintModelSettings = Object.freeze({ createModelSettings });
})(function createModelSettings(env, shell) {
  const { el, modelName } = env.window.ThreatlintKernel;
  const { document } = env;
  const { $, state, profile, desktop, request, toast, preferencesStorage } = shell;
  const { updateRunControls, showSettingsSection } = shell;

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
    lmstudioUrl: 'http://localhost:1234/v1',
  };
  // Model policy (from /api/config): with Claude and no model picked, the runner uses Opus for scanning and chat.
  const POLICY_FALLBACK = { scan: 'claude-opus-5-5', general: 'claude-opus-5-5' };
  // Providers that follow the Claude model policy when no model is picked.
  const CLAUDE_PROVIDERS = new Set(['claude', 'claude-code']);
  const FOUNDRY_PROVIDERS = new Set(['foundry', 'foundry-claude']);
  // What the setup offers, once each, with the providers behind it. The first is the one its models
  // are listed with. key is the noun of its secret; sentTo is who receives the code.
  const CONNECTIONS = {
    'claude-code': {
      way: 'signin',
      name: 'Claude Code',
      sentTo: 'Anthropic',
      key: 'Claude Code token',
      providers: ['claude-code'],
    },
    codex: { way: 'signin', name: 'Codex', sentTo: 'OpenAI', providers: ['codex'] },
    copilot: {
      way: 'signin',
      name: 'GitHub Copilot',
      sentTo: 'GitHub Copilot',
      key: 'GitHub token',
      providers: ['copilot'],
    },
    anthropic: { way: 'key', name: 'Anthropic', providers: ['claude'] },
    openai: { way: 'key', name: 'OpenAI', providers: ['openai', 'daybreak'] },
    gemini: { way: 'key', name: 'Google Gemini', sentTo: 'Google', providers: ['gemini'] },
    grok: { way: 'key', name: 'xAI Grok', sentTo: 'xAI', providers: ['grok'] },
    bedrock: {
      way: 'key',
      name: 'Amazon Bedrock',
      providers: ['bedrock-models', 'bedrock', 'daybreak-bedrock'],
    },
    foundry: {
      way: 'key',
      name: 'Microsoft Foundry',
      providers: ['foundry', 'foundry-claude'],
    },
    lmstudio: { way: 'local', name: 'LM Studio', providers: ['lmstudio'] },
  };
  const LOOPBACK = ['localhost', '127.0.0.1', '[::1]'];
  const MAX_CHOICES = 200;
  // The option of the model select that stands for a typed model ID.
  const TYPED = 'typed';
  const VIEWER =
    'Viewers read reports and cannot start reviews, so there is nothing to change here.';

  function organizationChoices(value) {
    return Object.fromEntries(
      Object.entries(value && typeof value === 'object' ? value : {})
        .filter(([, choice]) => ['organization', 'own'].includes(choice))
        .slice(-MAX_CHOICES),
    );
  }
  /** The model preferences of `value`, each one checked; organizationChoices only when there is one. */
  function modelPreferences(value) {
    const source = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    const text = (name, fallback = '') =>
      typeof source[name] === 'string' ? source[name] : fallback;
    const models = { ...DEFAULTS.models };
    for (const provider of Object.keys(models))
      if (typeof source.models?.[provider] === 'string') models[provider] = source.models[provider];
    const efforts = {};
    for (const provider of Object.keys(models))
      if (EFFORT_LEVELS[provider].includes(source.efforts?.[provider]))
        efforts[provider] = source.efforts[provider];
    const choices = organizationChoices(source.organizationChoices);
    return {
      provider: Object.hasOwn(models, source.provider) ? source.provider : DEFAULTS.provider,
      models,
      efforts,
      codexDaybreak: source.codexDaybreak === true,
      bedrockRegion: text('bedrockRegion'),
      foundryResource: text('foundryResource'),
      lmstudioUrl: text('lmstudioUrl', DEFAULTS.lmstudioUrl),
      ...(Object.keys(choices).length ? { organizationChoices: choices } : {}),
    };
  }

  // ── What is saved, and what this session holds ───────────────────────────────────────────────

  let cached = {};
  try {
    cached = JSON.parse(preferencesStorage.getItem('threatlint.preferences.v2') || '{}');
  } catch {
    /* preferences are optional */
  }
  const legacyModelPreferences =
    cached &&
    typeof cached === 'object' &&
    Object.keys(cached).some(key => Object.hasOwn(modelPreferences({}), key));
  state.preferences = {
    ...modelPreferences(cached),
    snowInstance: typeof cached?.snowInstance === 'string' ? cached.snowInstance : '',
  };
  // Session keys by provider, never saved. The providers of one connection hold the same key.
  Object.assign(
    state.credentials,
    Object.fromEntries(Object.keys(DEFAULTS.models).map(provider => [provider, ''])),
  );
  // Whether this person ever saved a model of their own.
  let ownSaved = legacyModelPreferences === true;
  let restoreFailed = false;
  // The answer of GET /api/organization-model, { error }, or null until the first one.
  let organizationStatus = null;
  let statusRead = 0;
  // While the setup of the own card is open: { family: whether the Claude question was answered }.
  let setup = null;
  let saving = false;
  let loads = 0;

  const organization = () => profile?.organization || null;
  const viewer = () => profile?.permissions?.review === false;
  const connectionOf = provider =>
    Object.keys(CONNECTIONS).find(id => CONNECTIONS[id].providers.includes(provider));
  function setCredential(id, key) {
    for (const provider of CONNECTIONS[id].providers) state.credentials[provider] = key;
  }
  /** Where this computer or profile already has a credential of `provider`, or ''. */
  const sourceOf = provider => state.config.providers?.[provider] || '';

  function cachePreferences() {
    const { snowInstance } = state.preferences;
    try {
      preferencesStorage.setItem(
        'threatlint.preferences.v2',
        // Never the defaults: at the next start they would pass for a model this person chose.
        JSON.stringify({ ...(ownSaved ? modelPreferences(state.preferences) : {}), snowInstance }),
      );
    } catch {
      /* in-memory operation remains available */
    }
  }
  function takePreferences(preferences) {
    const { snowInstance } = state.preferences;
    state.preferences = { ...modelPreferences(preferences), snowInstance };
    ownSaved = true;
    cachePreferences();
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
      if (preferences !== null) takePreferences(preferences);
    } catch (error) {
      restoreFailed = true;
      toast(`Saved model preferences could not be restored: ${error.message}`, true);
    }
  }

  /**
   * Reads the saved preferences again before a change when they could not be read at the start: a
   * save replaces all of them, so it must not start from the defaults.
   */
  async function readUnrestored() {
    if (!restoreFailed) return;
    const { preferences } = await request('/api/model-preferences');
    if (preferences !== null) takePreferences(preferences);
    restoreFailed = false;
    // Which model runs may have changed, whatever becomes of the change that follows.
    updateProviderDisplay();
  }

  // ── Which model runs, and what a request says ────────────────────────────────────────────────

  /**
   * Whether the organization's model runs this person's reviews. Without a saved choice it does only
   * for somebody without a saved model of their own, so that nobody's payer changes silently.
   */
  function usesOrganization() {
    const open = organization();
    if (!open) return false;
    const choice = state.preferences.organizationChoices?.[open.id];
    return choice ? choice === 'organization' : !(ownSaved && ownModel()) && !restoreFailed;
  }
  function modelPolicy() {
    return { ...POLICY_FALLBACK, ...(state.config.modelPolicy || {}) };
  }
  function ownModel(purpose = 'review') {
    const { provider, models, codexDaybreak } = state.preferences;
    const chosen = models[provider] || '';
    if (provider === 'codex') return chosen || (codexDaybreak ? 'gpt-6-sol' : 'Codex default');
    if (chosen || !CLAUDE_PROVIDERS.has(provider)) return chosen;
    return purpose === 'chat' ? modelPolicy().general : modelPolicy().scan;
  }
  /** The model ID of a run, as the pages show it, or '' when none is chosen. */
  function displayModel(purpose = 'review') {
    return usesOrganization() ? organizationStatus?.model?.model || '' : ownModel(purpose);
  }
  const modelReady = () => !!displayModel();
  /** Who the model is from, beside its ID: a provider, or the organization. */
  function modelSource() {
    return usesOrganization() ? `${organization().name}’s model` : state.preferences.provider;
  }
  /** What the own model still needs before it can run: 'model', 'key', 'sign-in' or ''. */
  function ownNeeds() {
    const { provider } = state.preferences;
    if (!ownModel()) return 'model';
    if (provider === 'lmstudio' || state.credentials[provider] || sourceOf(provider)) return '';
    return CONNECTIONS[connectionOf(provider)].way === 'signin' ? 'sign-in' : 'key';
  }
  /** Why no model is chosen for a run, or ''. */
  function noModel() {
    if (modelReady()) return '';
    if (!usesOrganization()) return 'Choose a model before starting a review.';
    const { name } = organization();
    if (organizationStatus?.error || !organizationStatus)
      return `The model of ${name} could not be read. Try again in Settings.`;
    return `${name} has not chosen a model. Set up your own in Settings.`;
  }
  /** What a credential that is missing asks for, in the words of its own way to connect. */
  function credentialHelp(provider) {
    if (provider === 'copilot')
      return 'Sign in with the GitHub CLI (gh auth login) or enter a GitHub token for Copilot.';
    if (provider === 'claude-code')
      return profile?.web
        ? 'Run `claude setup-token` on your own computer and paste the token it prints into Settings.'
        : 'Install Claude Code and run `claude` once in a terminal to sign in, or paste the token `claude setup-token` prints into Settings.';
    if (provider === 'codex')
      return profile?.web
        ? 'Sign in to Codex in Settings, then start the review again.'
        : 'Install Codex CLI and sign in (Settings > Sign in to Codex, or `codex login` in a terminal), then reload Settings.';
    return 'A provider API key is required for this review.';
  }
  /** Why a review cannot start with the model in use, or ''. */
  function cannotStart() {
    const reason = noModel();
    if (reason || usesOrganization() || !ownNeeds()) return reason;
    return credentialHelp(state.preferences.provider);
  }
  function providerKeys(provider) {
    const { bedrockRegion, foundryResource, codexDaybreak, efforts } = state.preferences;
    const key = (...providers) =>
      providers.includes(provider) ? state.credentials[provider] || undefined : undefined;
    return {
      apiKey: key('claude'),
      // A token from `claude setup-token`; without one, Claude Code uses its own login on the server.
      claudeCodeToken: key('claude-code'),
      openaiApiKey: key('openai', 'daybreak'),
      geminiApiKey: key('gemini'),
      xaiApiKey: key('grok'),
      copilotToken: key('copilot'),
      bedrockApiKey: key('bedrock', 'bedrock-models', 'daybreak-bedrock'),
      foundryApiKey: key('foundry', 'foundry-claude'),
      foundryResource: FOUNDRY_PROVIDERS.has(provider) ? foundryResource || undefined : undefined,
      bedrockRegion:
        provider === 'bedrock' || provider === 'bedrock-models'
          ? bedrockRegion || undefined
          : provider === 'daybreak-bedrock'
            ? 'us-east-2'
            : undefined,
      codexDaybreak: provider === 'codex' ? codexDaybreak === true : undefined,
      effort: efforts[provider] || undefined,
    };
  }
  /**
   * The model fields of every request that starts work. For the organization's model only its name
   * goes: the server resolves the model and the key.
   */
  function runSettings() {
    if (usesOrganization()) return { provider: 'organization' };
    const { provider, models, lmstudioUrl } = state.preferences;
    return {
      provider,
      model: models[provider] || '',
      lmstudioUrl,
      lmstudioModel: models.lmstudio,
      ...providerKeys(provider),
    };
  }
  function localServer(url = state.preferences.lmstudioUrl) {
    try {
      return LOOPBACK.includes(new URL(url).hostname);
    } catch {
      return false;
    }
  }
  function updateProviderDisplay() {
    const { provider } = state.preferences;
    $('stat-provider').textContent = usesOrganization()
      ? modelName(displayModel()) || 'Not chosen'
      : {
          lmstudio: localServer() ? 'Local' : 'Remote',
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
        }[provider];
    updateRunControls();
  }

  // ── The two cards ────────────────────────────────────────────────────────────────────────────

  function say(id, text) {
    $(id).textContent = text;
    $(id).hidden = !text;
  }
  /** A model as a person calls it. Without one the Claude and Codex providers have a default. */
  function nameOf(provider, model) {
    if (DAYBREAK_MODELS[provider]) return 'Daybreak Blue';
    if (!model && CLAUDE_PROVIDERS.has(provider)) return modelName(modelPolicy().scan);
    return modelName(model);
  }
  const ownName = () => nameOf(state.preferences.provider, ownModel());
  /** Whose key or sign-in pays for `provider`, and who receives the code: two sentences. */
  function termsOf(provider, { typed = false, url } = {}) {
    const connection = CONNECTIONS[connectionOf(provider)];
    const source = sourceOf(provider);
    if (provider === 'lmstudio') {
      let host = 'your model server';
      try {
        ({ host } = new URL(url));
      } catch {
        /* the address is still being typed */
      }
      return [
        'Runs on your model server',
        desktop && localServer(url) ? 'Code stays on this computer' : `Code is sent to ${host}`,
      ];
    }
    const sent = `Code is sent to ${connection.sentTo || connection.name}`;
    const session = typed || !!state.credentials[provider];
    if (connection.way === 'signin')
      return [`Runs with your ${session ? connection.key : `${connection.name} sign-in`}`, sent];
    // Daybreak Blue without a key runs with the Codex sign-in.
    if (provider === 'daybreak' && !session && source && source === sourceOf('codex'))
      return ['Runs with your Codex sign-in', sent];
    const found = !session && source ? ` (${source})` : '';
    return [`Runs with your ${connection.name} key${found}`, sent];
  }

  const PROBLEMS = {
    key: {
      title: (service, name) => `${service} did not accept ${name}’s key`,
      fix: 'Fix the key',
    },
    model: {
      title: (service, name, model) => `${service} does not offer ${model} to ${name}`,
      fix: 'Choose another model',
    },
    unreadable: {
      title: (_service, name) => `${name}’s key could not be read`,
      fix: 'Fix the key',
    },
  };
  /** What the organization card says: { title, lines, fix }. */
  function organizationText() {
    const { name } = organization();
    if (!organizationStatus) return { title: 'Loading…', lines: [] };
    const { error, model, problem, supported } = organizationStatus;
    if (error) return { title: 'The organization model could not be read', lines: [error] };
    if (supported === false)
      return {
        title: `${name} cannot choose a model yet`,
        lines: ['The team library is too old for this. The library owner has to update it.'],
      };
    if (!model)
      return {
        title: `${name} has not chosen a model`,
        lines: viewer() ? [VIEWER] : [],
        fix: 'Choose one in Integrations',
      };
    const shown = modelName(model.model);
    const runs = `Runs with ${name}’s ${model.service} key`;
    if (viewer()) return { title: shown, lines: [runs, VIEWER] };
    const known = PROBLEMS[problem?.code];
    if (!known)
      return {
        title: shown,
        lines: [runs, `Code is sent to ${model.destination}`],
        fix: 'Change in Integrations',
      };
    // Without a time no service refused it: the key is missing or its connection is turned off.
    const title =
      problem.code === 'key' && !problem.at
        ? `${name} has no usable ${model.service} key`
        : known.title(model.service, name, shown);
    if (!usesOrganization()) return { title: shown, lines: [`${title}.`], fix: known.fix };
    return {
      title,
      lines: [
        organizationStatus.organization?.canChange
          ? `${shown} is the organization model. Threatlint did not switch to another one.`
          : `Ask an administrator of ${name} to replace it, or use your own model.`,
      ],
      fix: known.fix,
      broken: true,
    };
  }
  function renderOrganization() {
    const card = $('organization-model-card');
    card.hidden = !organization();
    if (card.hidden) return;
    const { title, lines, fix, broken = false } = organizationText();
    const canChange = organizationStatus?.organization?.canChange === true;
    const used = usesOrganization() && !viewer();
    const model = organizationStatus?.model;
    $('organization-model-name').textContent = title;
    say('organization-model-runs', lines[0] || '');
    say('organization-model-sent', lines[1] || '');
    $('organization-model-problem').hidden = !broken;
    const running = used && !!model && !broken;
    $('organization-model-tag').hidden = !running;
    card.classList.toggle('in-use', running);
    $('organization-model-use').hidden = viewer() || used || !model;
    $('organization-model-use').disabled = saving;
    const change = $('organization-model-change');
    change.hidden = !canChange || !fix;
    change.textContent = fix || '';
    change.className = broken ? 'button primary' : 'text-button';
    $('organization-model-own').hidden = !broken || canChange;
    $('organization-model-retry').hidden = !organizationStatus?.error;
  }
  function renderOwn() {
    const card = $('settings-form');
    card.hidden = viewer() && !!organization();
    if (card.hidden) return;
    const configured = ownSaved && !!ownModel();
    const used = !usesOrganization();
    const needs = configured && used ? ownNeeds() : '';
    const { provider, lmstudioUrl } = state.preferences;
    const connection = CONNECTIONS[connectionOf(provider)];
    const running = configured && used && !needs && !viewer();
    $('own-model-tag').hidden = !running;
    card.classList.toggle('in-use', running);
    $('own-model-rest').hidden = !!setup;
    $('own-model-setup').hidden = !setup;
    if (setup) {
      renderSetup();
      return;
    }
    say('own-model-name', configured ? ownName() : '');
    let lines = termsOf(provider, { url: lmstudioUrl });
    if (!configured)
      lines = [
        profile?.web
          ? 'Use your own sign-in, API key, or model server.'
          : 'Use your own sign-in, API key, or a model on this computer.',
      ];
    else if (needs === 'key') lines = [`Your ${connection.name} key is kept for one session only.`];
    else if (needs) lines = [`${connection.name} is not signed in.`];
    if (viewer()) lines = [lines[0], VIEWER];
    say('own-model-runs', lines[0]);
    say('own-model-sent', lines[1] || '');
    $('own-model-problem').hidden = !needs || viewer();
    $('own-model-problem-text').textContent =
      needs === 'key' ? 'Needs your key' : 'Needs your sign-in';
    $('own-model-key').hidden = needs !== 'key' || viewer();
    $('own-model-key-label').textContent = `${connection.name} API key`;
    $('own-model-key-use').textContent = `Use ${ownName()}`;
    $('own-model-use').hidden = viewer() || !configured || used;
    $('own-model-use').disabled = saving;
    $('own-model-change').hidden = viewer();
    $('own-model-change').textContent = configured
      ? needs === 'sign-in'
        ? 'Fix the sign-in'
        : 'Change'
      : 'Set up my own';
    $('own-model-organization').hidden = !needs || viewer() || !organizationStatus?.model;
    $('own-model-organization').disabled = saving;
  }
  function render() {
    renderOrganization();
    renderOwn();
  }
  /** Reads the organization's model again. What an earlier answer said stays when the read fails. */
  async function loadOrganization() {
    if (!organization()) return;
    const read = ++statusRead;
    let answer;
    try {
      answer = await request('/api/organization-model');
    } catch (error) {
      answer = organizationStatus?.model ? organizationStatus : { error: error.message };
    }
    if (read !== statusRead) return;
    organizationStatus = answer;
    updateProviderDisplay();
    render();
  }

  // ── The setup of the own model ───────────────────────────────────────────────────────────────

  const radios = name => [...document.querySelectorAll(`input[name=${name}]`)];
  const checked = name => radios(name).find(radio => radio.checked)?.value || '';
  function check(name, value) {
    for (const radio of radios(name)) radio.checked = radio.value === value;
  }
  function chosenConnection() {
    const way = checked('model-way');
    if (way === 'local') return 'lmstudio';
    const id = checked('model-connection');
    return way && CONNECTIONS[id]?.way === way ? id : '';
  }
  const namesClaude = model => /claude|anthropic/i.test(model);
  /** Whether a Bedrock model ID starts with its vendor, after the region prefix (lib/model-providers.cjs). */
  const namesVendor = model =>
    /^[a-z0-9-]+\./.test(model.replace(/^(?:us|eu|apac|global|jp|au|ca|us-gov)\./, ''));
  /** Whether a name alone cannot say if it is a Claude model, which another API serves. */
  function asksFamily(id, model) {
    if (id !== 'bedrock') return id === 'foundry';
    return !!model && !namesVendor(model) && !namesClaude(model);
  }
  /** What the setup says now: { id, provider, model }, or null before a service is chosen. */
  function chosen() {
    const id = chosenConnection();
    if (!id) return null;
    const typed = $('model-id').value.trim();
    const picked = $('model-select').value === TYPED ? '' : $('model-select').value;
    if (!typed && DAYBREAK_MODELS[picked])
      return { id, provider: picked, model: DAYBREAK_MODELS[picked] };
    const model = typed || picked;
    let [provider] = CONNECTIONS[id].providers;
    const claude = asksFamily(id, model) ? checked('model-family') === 'yes' : namesClaude(model);
    if (id === 'foundry' && claude) provider = 'foundry-claude';
    if (id === 'bedrock' && claude) provider = 'bedrock';
    if (id === 'bedrock' && model === DAYBREAK_MODELS['daybreak-bedrock'])
      provider = 'daybreak-bedrock';
    return { id, provider, model };
  }
  /** While a model ID is typed it is what runs, so the list shows it instead of another choice. */
  function showTyped() {
    const select = $('model-select');
    const typed = $('model-id').value.trim();
    [...select.children].find(option => option.value === TYPED)?.remove();
    if (typed) {
      select.prepend(modelOption(TYPED, `${modelName(typed)} (typed)`));
      select.value = TYPED;
    } else if (select.value === TYPED) select.value = select.children[0].value;
  }
  /** Puts a field under More options, or in its own place among the fields that are needed. */
  function place(field, slot) {
    if (field.parentNode !== slot) slot.append(field);
  }
  function modelOption(value, text) {
    const option = el('option', '', text);
    option.value = value;
    return option;
  }
  /** Fills the model select for connection `id`: the listed models, the saved one, and what is always there. */
  function fillModelSelect(id, models, selected) {
    const options = models.map(({ id: model, name }) =>
      modelOption(model, name && name !== model ? name : modelName(model)),
    );
    if (selected && !DAYBREAK_MODELS[selected] && !models.some(model => model.id === selected))
      options.unshift(modelOption(selected, `${modelName(selected)} (current)`));
    const [first] = CONNECTIONS[id].providers;
    if (CLAUDE_PROVIDERS.has(first)) {
      const { scan, general } = modelPolicy();
      const names =
        scan === general
          ? modelName(scan)
          : `${modelName(scan)} for reviews, ${modelName(general)} for chat`;
      options.unshift(modelOption('', `Threatlint default (${names})`));
    } else
      options.unshift(modelOption('', models.length ? 'Choose a model' : 'Load models to choose'));
    const daybreak = CONNECTIONS[id].providers.find(provider => DAYBREAK_MODELS[provider]);
    if (daybreak) options.push(modelOption(daybreak, 'Daybreak Blue · Needs approved access'));
    $('model-select').replaceChildren(...options);
    $('model-select').value = selected || '';
    showTyped();
  }
  /** The provider of connection `id` this person used last, or its first. */
  function savedProvider(id) {
    const { providers } = CONNECTIONS[id];
    const { provider, models } = state.preferences;
    if (providers.includes(provider)) return provider;
    return providers.find(item => !DAYBREAK_MODELS[item] && models[item]) || providers[0];
  }
  /** Another service: nothing typed for the one before stays, and its own saved model shows. */
  function changeConnection() {
    loads++;
    $('discover-models').disabled = false;
    $('api-key').value = '';
    $('model-source').textContent = '';
    $('settings-error').textContent = '';
    $('model-id').value = '';
    $('model-effort').dataset.provider = '';
    setup.family = false;
    check('model-family', '');
    const id = chosenConnection();
    if (id) {
      const provider = savedProvider(id);
      const model = state.preferences.models[provider];
      if (['bedrock', 'codex', 'foundry', 'foundry-claude'].includes(provider)) {
        $('model-id').value = model;
        fillModelSelect(id, [], '');
      } else fillModelSelect(id, [], DAYBREAK_MODELS[provider] ? provider : model);
      if (model && asksFamily(id, model)) {
        setup.family = true;
        check('model-family', ['bedrock', 'foundry-claude'].includes(provider) ? 'yes' : 'no');
      }
    }
    renderSetup();
  }
  /** How the secret of `provider` is kept, or where Threatlint found one. */
  function keyNote(id, provider) {
    const source = sourceOf(provider);
    const session = 'Kept for this session only. Never saved.';
    if (id === 'claude-code' && !source)
      return profile?.web
        ? `Run \`claude setup-token\` on your own computer and paste the token it prints. ${session}`
        : `Run \`claude\` once in a terminal to sign in, or paste the token \`claude setup-token\` prints. ${session}`;
    if (id === 'copilot' && !source)
      return `Run \`gh auth login\` with an account that has Copilot, or paste a GitHub token. ${session}`;
    if (state.credentials[provider])
      return `The one you entered is used. Leave this empty to keep it. ${session}`;
    if (source) return `Leave this empty to use ${source}. ${session}`;
    return session;
  }
  function renderEffort(provider) {
    const select = $('model-effort');
    const levels = EFFORT_LEVELS[provider];
    // Keep an unsaved choice while the same provider is shown; otherwise show the saved effort.
    if (select.dataset.provider !== provider) {
      const current = state.preferences.efforts[provider] || '';
      select.replaceChildren(
        modelOption('', 'Default'),
        ...levels.map(level => modelOption(level, EFFORT_LABELS[level])),
      );
      select.value = current;
      select.dataset.provider = provider;
    }
    $('model-effort-note').textContent = `Higher is more thorough, slower and uses more tokens.${
      levels === CLAUDE_EFFORTS || provider === 'codex' ? '' : ' Some models do not accept it.'
    }`;
  }
  function renderSetup() {
    const way = checked('model-way');
    $('model-signins').hidden = way !== 'signin';
    $('model-services').hidden = way !== 'key';
    for (const id of ['claude-code', 'codex', 'copilot'])
      $(`sign-in-${id}`).textContent = sourceOf(id)
        ? 'Signed in'
        : state.credentials[id]
          ? 'Token entered'
          : 'Not signed in';
    const now = chosen();
    $('model-fields').hidden = !now;
    $('use-own-model').hidden = !now;
    const current = displayModel() && !cannotStart() ? inUseName() : '';
    say('until-then', current ? `Until then, reviews keep using ${current}.` : '');
    if (!now) return;
    const { id, provider, model } = now;
    const { name, key: noun = 'API key' } = CONNECTIONS[id];
    const typedKey = !!$('api-key').value.trim();
    $('local-settings').hidden = id !== 'lmstudio';
    $('bedrock-settings').hidden = id !== 'bedrock' || provider === 'daybreak-bedrock';
    $('foundry-settings').hidden = id !== 'foundry';
    // A key only where one is used; who is signed in finds the token of another account below.
    $('cloud-settings').hidden = ['lmstudio', 'codex'].includes(id);
    const signedIn = way === 'signin' && sourceOf(provider) && !state.credentials[provider];
    place($('cloud-settings'), signedIn ? $('model-more-fields') : $('model-key-place'));
    $('api-key-label').textContent = way === 'key' ? `${name} API key` : noun;
    $('environment-key-note').textContent = keyNote(id, provider);
    $('forget-key').hidden = !state.credentials[provider];
    // Codex signs in from here (codex-login.js); Daybreak Blue does too when no API key is in use.
    const codex = sourceOf('codex');
    $('codex-login').hidden = !(
      id === 'codex' ||
      (provider === 'daybreak' &&
        !typedKey &&
        !state.credentials.daybreak &&
        [codex, ''].includes(sourceOf('daybreak')))
    );
    $('codex-sign-in').textContent = codex ? 'Sign in to Codex again' : 'Sign in to Codex';
    $('model-picker').hidden = ['codex', 'foundry'].includes(id);
    // Foundry and Claude on Bedrock have no list: the name is typed.
    const typed = ['foundry', 'bedrock'].includes(id);
    place($('model-manual'), typed ? $('model-manual-place') : $('model-more-fields'));
    $('model-id-label').textContent =
      id === 'foundry'
        ? 'Deployment name'
        : id === 'bedrock'
          ? 'Or a model or inference profile ID, as for Claude'
          : 'Model ID';
    $('model-family').hidden = !asksFamily(id, model);
    $('codex-daybreak-label').hidden = id !== 'codex';
    renderEffort(provider);
    const codexName =
      id === 'codex' && !model ? ($('codex-daybreak').checked ? 'gpt-6-sol' : 'Codex default') : '';
    const shown = nameOf(provider, model || codexName);
    $('use-own-model').textContent = `Use ${shown || 'this model'}`;
    $('use-own-model').disabled = saving;
    $('model-terms').textContent = `${termsOf(provider, {
      typed: typedKey,
      url: $('model-url').value || DEFAULTS.lmstudioUrl,
    }).join('. ')}.`;
  }
  const inUseName = () => (usesOrganization() ? modelName(displayModel()) : ownName());
  /** Opens the setup on what is saved; preferences that could not be read are read first, or it stays closed. */
  async function openSetup() {
    if (restoreFailed)
      try {
        await readUnrestored();
      } catch (error) {
        $('settings-error').textContent = error.message;
        return;
      }
    $('settings-error').textContent = '';
    const id = ownSaved && ownModel() ? connectionOf(state.preferences.provider) : '';
    setup = { family: false };
    check('model-way', CONNECTIONS[id]?.way || '');
    check('model-connection', id);
    $('model-url').value = state.preferences.lmstudioUrl;
    $('bedrock-region').value = state.preferences.bedrockRegion;
    $('foundry-resource').value = state.preferences.foundryResource;
    $('codex-daybreak').checked = state.preferences.codexDaybreak;
    $('model-more').open = false;
    $('model-status').textContent = '';
    changeConnection();
    render();
    (radios('model-way').find(radio => radio.checked) || radios('model-way')[0])?.focus();
    // Somebody may have signed in from a terminal since the page read what is signed in.
    void refreshConfig();
  }
  function closeSetup() {
    loads++;
    setup = null;
    $('api-key').value = '';
    $('settings-error').textContent = '';
    render();
  }
  /** Reads the credential sources again; false when they could not be read. */
  async function refreshConfig() {
    try {
      state.config = await request('/api/config');
    } catch {
      return false;
    }
    render();
    return true;
  }
  /** The address of the model server as typed, checked, or an error that says what it takes. */
  function modelServerUrl() {
    try {
      const url = new URL($('model-url').value || DEFAULTS.lmstudioUrl);
      if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Not HTTP');
      if (url.username || url.password || url.search || url.hash)
        throw new Error('More than a URL');
      if (url.protocol === 'http:' && !LOOPBACK.includes(url.hostname))
        throw new Error('Remote servers require HTTPS');
      return url.toString().replace(/\/$/, '');
    } catch {
      throw new Error(
        'Use an HTTP(S) model-server URL without credentials. Remote servers require HTTPS.',
      );
    }
  }
  function bedrockRegion() {
    const region = $('bedrock-region').value.trim();
    if (region && !/^[a-z]{2,5}(?:-[a-z0-9]+)+-\d{1,2}$/.test(region))
      throw new Error(
        'Enter an AWS region such as us-east-1, or leave it empty to use the configured region.',
      );
    return region;
  }
  function foundryResource() {
    const resource = $('foundry-resource').value.trim().toLowerCase();
    if (resource && !/^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/.test(resource))
      throw new Error(
        'Enter your Microsoft Foundry resource name, such as my-foundry (not a URL), or leave it empty to use AZURE_FOUNDRY_RESOURCE.',
      );
    return resource;
  }
  /** Lists the models of the service that shows, with its key: the only request a typed key is in before it is used. */
  async function discoverModels() {
    const now = chosen();
    if (!now || !setup || ['codex', 'foundry'].includes(now.id)) return;
    const load = ++loads;
    const [provider] = CONNECTIONS[now.id].providers;
    $('discover-models').disabled = true;
    $('settings-error').textContent = '';
    $('model-source').textContent = 'Loading models…';
    try {
      let models;
      if (provider === 'lmstudio') {
        const listed = await request(
          `/api/lmstudio/models?baseUrl=${encodeURIComponent(modelServerUrl())}`,
        );
        models = listed.models.map(id => ({ id, name: id }));
        if (!models.length)
          throw new Error(
            'The server is reachable but no model is loaded. Load a model in LM Studio.',
          );
      } else {
        ({ models } = await request('/api/models', {
          method: 'POST',
          body: JSON.stringify({
            provider,
            key: $('api-key').value.trim() || state.credentials[provider] || undefined,
            // Bedrock lists the models of the region the key was made in.
            bedrockRegion: now.id === 'bedrock' ? bedrockRegion() || undefined : undefined,
          }),
        }));
        if (!models.length)
          throw new Error('No models are available for this key. Check the account or plan.');
      }
      if (load !== loads) return;
      const current = $('model-select').value;
      const kept = DAYBREAK_MODELS[current] || models.some(model => model.id === current);
      const first = CLAUDE_PROVIDERS.has(provider) ? '' : models[0].id;
      fillModelSelect(now.id, models, kept ? current : first);
      $('model-source').textContent =
        `${models.length} model${models.length > 1 ? 's' : ''} available`;
      renderSetup();
    } catch (error) {
      if (load !== loads) return;
      $('model-source').textContent = '';
      $('settings-error').textContent = error.message;
    } finally {
      if (load === loads) $('discover-models').disabled = false;
    }
  }
  /** The setup as preferences, or an error that says what is missing. Nothing is saved here. */
  async function setupPreferences() {
    const now = chosen();
    if (!now) throw new Error('Choose how you want to connect.');
    const { id, provider, model } = now;
    // Empty means "Threatlint default" for Claude, and Codex has its own; others need a model.
    if (!model && !CLAUDE_PROVIDERS.has(provider) && provider !== 'codex')
      throw new Error(
        id === 'foundry'
          ? 'Enter the name of a deployment in your Foundry resource.'
          : 'Load models and choose one, or enter a model ID.',
      );
    if (asksFamily(id, model) && !checked('model-family'))
      throw new Error('Say whether it is a Claude model.');
    const preferences = modelPreferences(state.preferences);
    preferences.provider = provider;
    preferences.models[provider] = model;
    const effort = $('model-effort').value;
    if (effort) preferences.efforts[provider] = effort;
    else delete preferences.efforts[provider];
    if (id === 'codex') preferences.codexDaybreak = $('codex-daybreak').checked;
    if (id === 'bedrock' && provider !== 'daybreak-bedrock')
      preferences.bedrockRegion = bedrockRegion();
    if (id === 'foundry') preferences.foundryResource = foundryResource();
    if (id === 'lmstudio') preferences.lmstudioUrl = modelServerUrl();
    const key = id === 'codex' || id === 'lmstudio' ? '' : $('api-key').value.trim();
    const has = () => key || state.credentials[provider] || sourceOf(provider);
    if (id !== 'lmstudio' && !has()) {
      await refreshConfig();
      if (!has())
        throw new Error(
          id === 'codex'
            ? 'Sign in to Codex first.'
            : CONNECTIONS[id].way === 'signin'
              ? `Sign in to ${CONNECTIONS[id].name}, or enter a token.`
              : `Enter your ${CONNECTIONS[id].name} API key.`,
        );
    }
    return { id, key, preferences };
  }
  /** Saves `preferences` with `choice` for the open organization; what is shown changes only then. */
  async function save(preferences, choice) {
    const open = organization();
    if (open) {
      // Last, so that the oldest one goes when there are too many.
      const { [open.id]: _before, ...others } = preferences.organizationChoices || {};
      preferences.organizationChoices = organizationChoices({ ...others, [open.id]: choice });
    }
    const result = await request('/api/model-preferences', {
      method: 'PUT',
      body: JSON.stringify(preferences),
    });
    takePreferences(result.preferences);
  }
  /** One change at a time; its outcome is said once, and the keyboard stays in the card. */
  async function apply(change, focus) {
    if (saving) return;
    saving = true;
    $('settings-error').textContent = '';
    $('model-status').textContent = '';
    render();
    let failure = '';
    try {
      await change();
    } catch (error) {
      failure = error.message;
    }
    saving = false;
    if (failure) {
      render();
      $('settings-error').textContent = failure;
      return;
    }
    closeSetup();
    updateProviderDisplay();
    $('model-status').textContent = `Reviews now use ${inUseName()}.`;
    $(focus).focus();
  }
  const useSetup = () =>
    apply(async () => {
      const { id, key, preferences } = await setupPreferences();
      await save(preferences, 'own');
      if (key) setCredential(id, key);
    }, 'own-model-change');
  async function saveChoice(choice) {
    await readUnrestored();
    await save(modelPreferences(state.preferences), choice);
  }
  const useOrganization = () => apply(() => saveChoice('organization'), 'organization-model-card');
  function useOwn() {
    if (!ownSaved || ownNeeds()) openSetup();
    else void apply(() => saveChoice('own'), 'own-model-change');
  }
  /** The key of a new session for the model that is already chosen: nothing is saved. */
  const useSavedModel = () =>
    apply(async () => {
      const connection = connectionOf(state.preferences.provider);
      const key = $('own-model-key-input').value.trim();
      if (!key) throw new Error(`Enter your ${CONNECTIONS[connection].name} API key.`);
      setCredential(connection, key);
      $('own-model-key-input').value = '';
    }, 'own-model-change');
  function submit(event) {
    event.preventDefault();
    if (setup) void useSetup();
    else if (!$('own-model-key').hidden) void useSavedModel();
  }
  function forgetKey() {
    setCredential(chosenConnection(), '');
    updateProviderDisplay();
    render();
    // With a sign-in on this computer the field is optional and moves under the closed More options.
    if ($('cloud-settings').parentNode === $('model-more-fields')) $('model-more').open = true;
    $('api-key').focus();
  }
  /** Settings opens: what is saved shows, and the organization's model is read again. */
  function showModelSettings() {
    $('model-status').textContent = '';
    $('own-model-key-input').value = '';
    closeSetup();
    void loadOrganization();
  }
  /** A run ended: whether the service refused the organization's key or model is known only now. */
  function runEnded() {
    if (usesOrganization()) void loadOrganization();
  }

  function wireModelSettings() {
    for (const id of ['configure-provider', 'onboarding-model'])
      $(id).addEventListener('click', () => showSettingsSection('model'));
    if (profile?.web) $('model-way-local').textContent = 'My model server';
    $('settings-form').addEventListener('submit', submit);
    $('organization-model-use').addEventListener('click', useOrganization);
    $('own-model-organization').addEventListener('click', useOrganization);
    $('organization-model-change').addEventListener('click', () => showSettingsSection('models'));
    $('organization-model-own').addEventListener('click', useOwn);
    $('organization-model-retry').addEventListener('click', loadOrganization);
    $('own-model-use').addEventListener('click', useOwn);
    $('own-model-change').addEventListener('click', openSetup);
    $('cancel-own-model').addEventListener('click', () => {
      closeSetup();
      $('own-model-change').focus();
    });
    for (const radio of [...radios('model-way'), ...radios('model-connection')])
      radio.addEventListener('change', changeConnection);
    for (const radio of radios('model-family'))
      radio.addEventListener('change', () => {
        setup.family = true;
        renderSetup();
      });
    $('model-select').addEventListener('change', () => {
      if ($('model-select').value !== TYPED) {
        $('model-id').value = '';
        showTyped();
      }
      renderSetup();
    });
    $('model-id').addEventListener('input', () => {
      showTyped();
      // A name with claude in it answers the question until the person does.
      if (!setup.family) check('model-family', namesClaude($('model-id').value) ? 'yes' : '');
      renderSetup();
    });
    for (const id of ['api-key', 'model-url']) $(id).addEventListener('input', renderSetup);
    $('codex-daybreak').addEventListener('change', renderSetup);
    $('discover-models').addEventListener('click', discoverModels);
    $('forget-key').addEventListener('click', forgetKey);
    document.addEventListener('threatlint:organization-model', loadOrganization);
  }

  return {
    cachePreferences,
    restoreModelPreferences,
    loadOrganization,
    refreshConfig,
    displayModel,
    modelReady,
    modelSource,
    noModel,
    cannotStart,
    runSettings,
    updateProviderDisplay,
    showModelSettings,
    runEnded,
    wireModelSettings,
  };
});

'use strict';

// The Workbench shell's integration settings: the ServiceNow and Semgrep forms, which Settings →
// Integrations shows in its connect sub-card (Azure DevOps and GitHub App are saved connections of
// management-connections.js). Each load announces whether
// its integration is connected (threatlint:integration-status) and each successful connect says
// so (threatlint:integration-connected); management-integrations.js keeps the rows and the
// sub-card in step. app.js creates it with env and the shell names it needs (see
// docs/development.md).
(createIntegrationSettings => {
  window.ThreatlintWorkbenchIntegrationSettings = Object.freeze({ createIntegrationSettings });
})(function createIntegrationSettings(env, shell) {
  const { document } = env;
  const { $, state, request, toast, cachePreferences } = shell;
  // The saved connection lives in the Threatlint config (shared with the CLI); the secret never
  // reaches the page. A saved secret shows as this placeholder, never as a value; a blank secret
  // input keeps it.
  const MASK = '••••••••••••';
  function announce(integration, connected) {
    document.dispatchEvent(
      new CustomEvent('threatlint:integration-status', { detail: { integration, connected } }),
    );
  }
  function connectedIntegration(integration) {
    document.dispatchEvent(
      new CustomEvent('threatlint:integration-connected', { detail: { integration } }),
    );
  }
  /**
   * A secret input's value, or the AWS Parameter Store reference chosen in its Secret source
   * control (index.html: <id>-source, -parameter, -profile and -region), as the body field name
   * or name + "Parameter". Empty when a blank input keeps the saved secret. The page never reads
   * the value a reference names: the server resolves it.
   */
  function secretFor(id, field) {
    if ($(`${id}-source`).value !== 'parameter') {
      const value = $(id).value.trim();
      return value ? { [field]: value } : {};
    }
    const reference = { parameter: $(`${id}-parameter`).value.trim() };
    if (!reference.parameter)
      throw new Error('Enter the AWS Parameter Store parameter name or ARN of the secret.');
    for (const name of ['profile', 'region']) {
      const value = $(`${id}-${name}`).value.trim();
      if (value) reference[name] = value;
    }
    return { [`${field}Parameter`]: reference };
  }
  function fillServiceNowForm() {
    const saved = state.snowSaved || {};
    $('snow-instance').value =
      state.preferences.snowInstance || saved.instance || state.config.servicenow?.instance || '';
    $('snow-client-id').value = state.credentials.snowClientId || saved.clientId || '';
    $('snow-client-secret').value = '';
    $('snow-client-secret').placeholder = saved.hasSecret ? MASK : '';
    updateSnowStatus();
    announce('servicenow', servicenowReady());
  }
  async function loadSemgrepSettings() {
    try {
      state.semgrepSaved = await request('/api/semgrep/settings');
    } catch {
      state.semgrepSaved = null;
    }
    const saved = state.semgrepSaved || {};
    $('semgrep-token').value = '';
    $('semgrep-token').placeholder = saved.hasToken ? MASK : '';
    $('semgrep-status').textContent = saved.fromEnvironment
      ? 'Available from the app environment for this session. The token is never shown.'
      : saved.inKeyring
        ? 'Saved by `threatlint semgrep login` in the OS credential store (CLI only). Enter it here to use it in the Workbench too.'
        : saved.hasToken
          ? `Saved in ${saved.path}${saved.deployment ? ` · deployment ${saved.deployment}` : ''}. The token is never shown.`
          : 'Not configured.';
    announce('semgrep', !!(saved.hasToken || saved.fromEnvironment));
  }
  async function saveSemgrep(event) {
    event.preventDefault();
    $('semgrep-error').textContent = '';
    let secret;
    try {
      secret = secretFor('semgrep-token', 'token');
    } catch (error) {
      $('semgrep-error').textContent = error.message;
      return;
    }
    if (!Object.keys(secret).length) {
      toast('The saved Semgrep token is unchanged.');
      return;
    }
    try {
      state.semgrepSaved = await request('/api/semgrep/settings', {
        method: 'POST',
        body: JSON.stringify(secret),
      });
    } catch (error) {
      $('semgrep-error').textContent = error.message;
      return;
    }
    await loadSemgrepSettings();
    connectedIntegration('semgrep');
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
        ? 'Available from the app environment for this session. The secret is never shown.'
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
    const snowClientId = $('snow-client-id').value.trim();
    let secret;
    try {
      secret = secretFor('snow-client-secret', 'clientSecret');
    } catch (error) {
      $('servicenow-error').textContent = error.message;
      return;
    }
    // A blank secret keeps the saved one.
    const typed = Object.keys(secret).length > 0;
    const hasSecret = typed || state.snowSaved?.hasSecret === true;
    if ((snowClientId || typed) && !(snowInstance && snowClientId && hasSecret)) {
      $('servicenow-error').textContent =
        'ServiceNow needs the instance URL, client ID, and client secret together.';
      return;
    }
    try {
      state.snowSaved = await request('/api/servicenow/settings', {
        method: 'POST',
        body: JSON.stringify({ instance: snowInstance, clientId: snowClientId, ...secret }),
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
    if (snowInstance) connectedIntegration('servicenow');
    else toast('ServiceNow settings removed from the Threatlint config.');
  }
  /** The ServiceNow and Semgrep forms. */
  function wireIntegrationSettings() {
    $('servicenow-form').addEventListener('submit', saveServiceNow);
    $('semgrep-form').addEventListener('submit', saveSemgrep);
  }

  return {
    fillServiceNowForm,
    loadSemgrepSettings,
    loadSavedServiceNow,
    servicenowReady,
    wireIntegrationSettings,
  };
});

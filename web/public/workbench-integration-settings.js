'use strict';

// The Workbench shell's integration settings: the ServiceNow, Semgrep, Azure DevOps and GitHub App
// forms, which Settings → Integrations shows in its connect sub-card. Each load announces whether
// its integration is connected (threatlint:integration-status) and each successful connect says
// so (threatlint:integration-connected); management-integrations.js keeps the rows and the
// sub-card in step. app.js creates it with env and the shell names it needs (see
// docs/development.md).
(createIntegrationSettings => {
  window.ThreatlintWorkbenchIntegrationSettings = Object.freeze({ createIntegrationSettings });
})(function createIntegrationSettings(env, shell) {
  const { el } = env.window.ThreatlintKernel;
  const { confirm, document } = env;
  const { $, state, request, toast, button, cachePreferences } = shell;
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
  function updateAdoFields() {
    const shared = $('ado-auth-mode').value === 'service-account';
    $('ado-service-account-fields').hidden = !shared;
    $('ado-personal-fields').hidden = shared;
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
    $('ado-service-parameter').value = serviceAccount.parameter || '';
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
        ? `${orgs.length} organization${orgs.length > 1 ? 's' : ''} configured with legacy PATs. Select the service account to read its PAT from AWS Parameter Store.`
        : state.adoSaved?.hasPat
          ? `Saved in ${state.adoSaved.source}. The PAT is never shown.`
          : 'Not configured. Required to review AVITs.';
    announce('ado', shared || orgs.length > 0 || state.adoSaved?.hasPat === true);
  }
  async function saveAdo(event) {
    event.preventDefault();
    $('ado-error').textContent = '';
    if ($('ado-auth-mode').value === 'service-account') {
      const body = {
        parameter: $('ado-service-parameter').value.trim(),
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
      connectedIntegration('ado');
      return;
    }
    const organization = $('ado-organization').value.trim();
    if (!organization) {
      $('ado-error').textContent = 'Enter the organization this PAT is for.';
      return;
    }
    let secret;
    try {
      secret = secretFor('ado-pat', 'pat');
    } catch (error) {
      $('ado-error').textContent = error.message;
      return;
    }
    if (!Object.keys(secret).length) {
      $('ado-error').textContent = 'Enter the PAT for this organization.';
      return;
    }
    try {
      await request('/api/ado/settings', {
        method: 'POST',
        body: JSON.stringify({ organization, ...secret }),
      });
    } catch (error) {
      $('ado-error').textContent = error.message;
      return;
    }
    $('ado-organization').value = '';
    await loadAdoSettings();
    connectedIntegration('ado');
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
    announce('github-app', !!saved.configured);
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
    $('github-status').textContent +=
      ` Validated: ${result.repositories} repositor${result.repositories === 1 ? 'y' : 'ies'} visible; the key is never copied.`;
    connectedIntegration('github-app');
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
  }

  return {
    fillServiceNowForm,
    loadSemgrepSettings,
    loadAdoSettings,
    loadGithubSettings,
    loadSavedServiceNow,
    servicenowReady,
    wireIntegrationSettings,
  };
});

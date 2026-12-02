'use strict';

// The Workbench shell's integration settings: the ServiceNow, Semgrep, Azure DevOps and GitHub App
// forms. app.js creates it with env and the shell names it needs (see docs/development.md).
(createIntegrationSettings => {
  window.ThreatlintWorkbenchIntegrationSettings = Object.freeze({ createIntegrationSettings });
})(function createIntegrationSettings(env, shell) {
  const { el } = env.window.ThreatlintKernel;
  const { confirm } = env;
  const { $, state, request, toast, button, cachePreferences } = shell;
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

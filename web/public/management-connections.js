'use strict';

// The saved connections of the Integrations page: issue trackers and source control, any number
// of named connections per provider. It loads them, builds the card of each (which the
// Integrations rows list under their provider, with Test, Set default, Edit and Remove) and runs
// the connection dialog, the connect sub-card of those providers. The dialog renders what the
// provider's descriptor lists: text, URL and select fields, fields shown only for one choice of an
// earlier select (the Azure DevOps sign-in type), and each secret with its Secret source control.
// A row that holds several providers (Bitbucket Cloud and Data Center) offers them in the provider
// select, labelled Hosting; otherwise, and always on Edit, the provider is locked. Connect sends
// the connection to /api/management/connections/connect, which tests it before it saves anything.
// management.js calls createConnections once and passes, by name, every page global and helper
// these functions use; no browser global but window is defined here (see eslint.config.cjs). A
// saved secret is never read back into the page, and a hidden field or secret is never sent.
// With an organization open the same cards and dialog are for its connections
// (management-organization.js): nothing is tested before it is saved, and who may not change them
// sees them. The model of a model service is management-models.js.
(window.ThreatlintManagement ||= {}).createConnections = function createConnections({
  $,
  document,
  confirm,
  CustomEvent,
  state,
  api,
  node,
  button,
  option,
  toast,
  navigate,
  can,
  focusLost,
  providerFor,
  automaticServiceNow,
  fallbackProviders,
  fillTrackerFilters,
  renderConnections,
  providerControl,
  wireSecretSource,
  organization,
  models,
}) {
  // What a descriptor without a secrets list means: one token (the server fills the same).
  const DEFAULT_SECRETS = Object.freeze([{ name: 'token', label: 'API token', format: 'token' }]);
  // The noun each secret is named by in its notes and messages.
  const SECRET_NOUNS = Object.freeze({
    token: 'token',
    password: 'password',
    privateKey: 'private key',
    clientSecret: 'client secret',
    apiKey: 'API key',
  });
  const KINDS = Object.freeze({
    scm: 'Source control',
    tracker: 'Issue tracker',
    scanner: 'Scanner',
    records: 'Records',
    model: 'Model service',
  });
  const { mayChange, placed } = organization;
  /** Whether the open organization can keep a secret; a computer always can. */
  const savesSecrets = () => state.organization?.savesSecrets !== false;
  const NAME = /^[A-Za-z][A-Za-z0-9]{0,50}$/;
  // The secrets of the provider the dialog shows, as renderSecrets built them.
  let currentSecrets = [];
  async function loadConnections() {
    try {
      const payload = await api('/api/management/connections');
      organization.take(payload);
      state.providers =
        Array.isArray(payload.providers) && payload.providers.length
          ? payload.providers
          : fallbackProviders;
      renderConnections();
      fillTrackerFilters();
      $('management-connections-error').textContent = '';
    } catch (error) {
      organization.readFailed();
      $('management-connections-error').textContent = error.message;
    }
  }
  /** One saved connection, with its actions, as the Integrations rows list it. */
  function connectionCard(connection) {
    const card = node('article', 'management-connection');
    const heading = node('div', 'management-connection-heading');
    const info = node('div');
    info.append(
      node('strong', '', connection.name),
      node(
        'p',
        'subtle small',
        `${providerFor(connection.provider)?.label || connection.provider} · ${KINDS[connection.kind] || KINDS.tracker}`,
      ),
    );
    const status = node(
      'span',
      `management-badge${connection.enabled === false ? ' muted' : ''}`,
      connection.enabled === false ? 'Disabled' : connection.isDefault ? 'Default' : 'Enabled',
    );
    heading.append(info, ...(models.isChosen(connection) ? [models.tag()] : []), status);
    card.append(heading);
    const scope = [
      connection.baseUrl,
      connection.organization,
      connection.project,
      connection.repository,
      connection.appId && `App ${connection.appId}`,
      connection.installationId && `installation ${connection.installationId}`,
      connection.signIn === 'entra-password' && connection.username,
    ]
      .filter(Boolean)
      .join(' / ');
    if (state.organization) card.append(organization.factsOf(connection));
    else if (scope) card.append(node('p', 'management-connection-scope subtle small', scope));
    const actions = node('div', 'management-actions');
    // One of an organization is used and tested with the secret it has.
    const ready = !state.organization || connection.secrets.length > 0;
    if (connection.kind === 'scm' && ready) {
      const activate = button('Use in Connect source', async b => {
        b.disabled = true;
        try {
          const activated = await api(
            `/api/management/connections/${encodeURIComponent(connection.id)}/activate`,
            { method: 'POST', body: {} },
          );
          navigate('sources');
          document.dispatchEvent(
            new CustomEvent('threatlint:source-activated', {
              detail: { connectionId: activated.connection.id },
            }),
          );
          toast(`${connection.name} is ready in Connect source.`);
        } catch (error) {
          toast(error.message, true);
        } finally {
          b.disabled = !can('review') || connection.enabled === false;
        }
      });
      activate.disabled = !can('review') || connection.enabled === false;
      actions.append(activate);
    }
    const test = button('Test', async b => {
      b.disabled = true;
      try {
        await api(`/api/management/connections/${encodeURIComponent(connection.id)}/test`, {
          method: 'POST',
          body: {},
        });
        toast(`${connection.name} connected successfully.`);
      } catch (error) {
        toast(error.message, true);
      } finally {
        b.disabled = !can('manageSettings');
      }
    });
    // The default is per provider: the server clears it on this provider's other connections.
    const setDefault = button('Set default', async b => {
      b.disabled = true;
      try {
        const result = await api(
          placed(`/api/management/connections/${encodeURIComponent(connection.id)}/default`),
          { method: 'POST', body: {} },
        );
        if (Array.isArray(result.connections)) {
          organization.take(result);
          renderConnections();
        } else await loadConnections();
        if (focusLost()) providerControl(connection.provider)?.focus();
        toast(
          `${connection.name} is now the default ${providerFor(connection.provider)?.label || connection.provider} connection.`,
        );
      } catch (error) {
        toast(error.message, true);
        b.disabled = !can('manageSettings');
        if (focusLost()) b.focus();
      }
    });
    const edit = button('Edit', () => openConnection(connection));
    const remove = button(
      'Remove',
      async b => {
        const question = state.organization
          ? `Remove ${connection.name} from ${state.organization.name}? Its saved secrets are deleted, for every member.`
          : `Remove ${connection.name}? Connections with tracked findings must be disabled instead to preserve history.`;
        if (!confirm([question, models.losing(connection)].filter(Boolean).join(' '))) return;
        b.disabled = true;
        try {
          await api(placed(`/api/management/connections/${encodeURIComponent(connection.id)}`), {
            method: 'DELETE',
          });
          await loadConnections();
          if (focusLost()) providerControl(connection.provider)?.focus();
          toast('Connection removed.');
        } catch (error) {
          toast(error.message, true);
          b.disabled = false;
          if (focusLost()) b.focus();
        }
      },
      'button secondary small-button management-danger',
    );
    if (state.organization) {
      actions.append(organization.historyButton(connection));
      if (!mayChange()) {
        card.append(actions);
        return card;
      }
    }
    const testable = ready && (!state.organization || ['scm', 'tracker'].includes(connection.kind));
    const admin = testable ? [test] : [];
    const use = models.useButton(connection);
    if (use) admin.push(use);
    if (connection.enabled !== false && connection.isDefault !== true) admin.push(setDefault);
    admin.push(edit, remove);
    for (const control of admin) {
      control.dataset.managementAdmin = '';
      control.disabled = !can('manageSettings');
    }
    actions.append(...admin);
    card.append(actions);
    return card;
  }
  /**
   * Opens the connection dialog: to edit a saved connection, whose provider is locked, or to
   * connect a new one of the first of providerIds, the providers of the row it was opened from.
   * When the row has several, the provider select offers them as its Hosting choice.
   */
  function openConnection(connection = null, providerIds = ['jira']) {
    if (!mayChange() || automaticServiceNow(connection)) return;
    const providers = (connection ? [connection.provider] : [].concat(providerIds))
      .map(providerFor)
      .filter(provider => provider && !provider.pullOnly && !automaticServiceNow(provider));
    if (!providers.length) return;
    $('management-connection-form').reset();
    $('management-connection-id').value = connection?.id || '';
    $('management-connection-revision').value = connection?.revision ?? '';
    $('management-connection-name').value = connection?.name || '';
    const select = $('management-connection-provider');
    select.replaceChildren();
    const group = node('optgroup');
    group.label = state.organization
      ? KINDS[providers[0].kind]
      : providers[0].kind === 'scm'
        ? 'Source control'
        : 'Issue trackers';
    for (const provider of providers)
      group.append(
        option(provider.id, provider.id === 'github' ? 'GitHub · access token' : provider.label),
      );
    select.append(group);
    select.value = providers[0].id;
    select.disabled = providers.length === 1;
    $('management-connection-provider-label').textContent =
      providers.length > 1 ? 'Hosting' : 'Provider';
    $('management-connection-enabled').checked = connection?.enabled !== false;
    $('management-connection-default').checked = connection?.isDefault === true;
    $('management-save-connection').textContent = state.organization
      ? 'Save'
      : connection
        ? 'Save and reconnect'
        : 'Connect';
    $('management-connection-error').textContent = '';
    showProvider(providers[0], connection);
    $('management-connection-dialog').showModal();
  }
  /**
   * Fills the dialog for one provider: its title, name, default label, fields, secrets and auth
   * note. A new connection's name follows the provider while it is still a provider's label.
   */
  function showProvider(provider, connection) {
    const name = $('management-connection-name');
    if (!connection) {
      const labels = state.providers.concat(fallbackProviders).map(item => item.label);
      if (!name.value || labels.includes(name.value))
        name.value = state.connections.some(item => item.provider === provider.id)
          ? ''
          : provider.label;
    }
    $('management-connection-title').textContent = connection
      ? `Edit ${connection.name}`
      : `Connect ${provider.label}`;
    $('management-connection-default-label').textContent =
      `Use as the default ${provider.label} connection`;
    $('management-connection-auth-note').textContent =
      provider.authNote ||
      (models.isModel(provider) ? '' : 'Use a token scoped to this project or repository.');
    renderConnectionFields(provider, connection);
    renderSecrets(provider, connection);
    applyConditions();
    models.show(provider, connection);
  }
  /** Copies an earlier select's condition onto the wrapper a showWhen field or secret is in. */
  function condition(wrap, showWhen) {
    if (showWhen) {
      wrap.dataset.whenField = showWhen.field;
      wrap.dataset.whenEquals = showWhen.equals;
    } else {
      delete wrap.dataset.whenField;
      delete wrap.dataset.whenEquals;
    }
  }
  /** Whether a showWhen condition holds for the select it names; no condition always holds. */
  function shown(showWhen) {
    return !showWhen || $(`management-field-${showWhen.field}`)?.value === showWhen.equals;
  }
  function renderConnectionFields(provider, connection) {
    connection = connection || {};
    const container = $('management-connection-fields');
    container.replaceChildren();
    const secretNames = new Set(secretsOf(provider).map(secret => secret.name));
    for (const field of provider.fields || []) {
      if (!NAME.test(field.name) || field.name === 'token' || secretNames.has(field.name)) continue;
      if (models.isModel(provider) && models.FIELDS.includes(field.name)) continue;
      const id = `management-field-${field.name}`;
      const wrap = node('div', 'management-field');
      wrap.dataset.field = field.name;
      condition(wrap, field.showWhen);
      const label = node('label', '', field.label || field.name);
      label.htmlFor = id;
      let control;
      if (field.type === 'select') {
        const choices = Array.isArray(field.options) ? field.options : [];
        control = node('select');
        for (const choice of choices) control.append(option(choice.value, choice.label));
        const values = choices.map(choice => choice.value);
        const saved = connection[field.name];
        control.value = values.includes(saved) ? saved : (field.default ?? values[0] ?? '');
        control.addEventListener('change', applyConditions);
      } else {
        control = node('input');
        control.type = ['url', 'email', 'number'].includes(field.type) ? field.type : 'text';
        control.maxLength = field.maxLength || 1000;
        control.placeholder = field.placeholder || '';
        control.value = connection[field.name] || '';
      }
      control.id = id;
      control.name = field.name;
      control.required = !!field.required;
      control.autocomplete = 'off';
      wrap.append(label, control);
      const note =
        field.note ||
        (field.name === 'closeTransitionId'
          ? 'Choose the Jira workflow transition that closes a false positive. Closure also posts the reviewed evidence as a comment.'
          : '');
      if (note) wrap.append(node('p', 'field-note small subtle', note));
      container.append(wrap);
    }
  }
  function secretsOf(provider) {
    return (Array.isArray(provider.secrets) ? provider.secrets : DEFAULT_SECRETS).filter(secret =>
      NAME.test(secret?.name),
    );
  }
  function nounOf(secret) {
    return SECRET_NOUNS[secret.name] || String(secret.label || secret.name).toLowerCase();
  }
  /** The note under a secret input: whether one is saved, else how it is kept. */
  function secretNote(secret, connection) {
    const noun = nounOf(secret);
    const one = `${/^[aeiou]/i.test(noun) ? 'An' : 'A'} ${noun}`;
    if (!savesSecrets())
      return `${one} cannot be saved for an organization yet. You can save the rest.`;
    if (hasSaved(secret, connection))
      return `${one} is saved. Leave this field empty to keep it, or enter a replacement.`;
    return [
      secret.note,
      state.organization
        ? `The ${noun} is encrypted before it is saved for ${state.organization.name}, and is never shown again.`
        : `The ${noun} is encrypted in the workspace runtime and is never returned to this page.`,
    ]
      .filter(Boolean)
      .join(' ');
  }
  /**
   * The provider's secrets: the token keeps the static token row of index.html; a password or a
   * private key is built into #management-connection-secrets with the same Secret source control.
   * Each starts empty, since a saved secret is never sent to this page.
   */
  function renderSecrets(provider, connection) {
    currentSecrets = secretsOf(provider);
    const token = currentSecrets.find(secret => secret.name === 'token');
    const row = $('management-connection-token-row');
    row.hidden = !token;
    condition(row, token?.showWhen);
    const input = $('management-connection-token');
    input.value = '';
    if (token) {
      const label = token.label || 'Access token';
      // An organization's secret is saved with it: Parameter Store would be read with one person's AWS.
      if (state.organization) $('management-connection-token-source').hidden = true;
      $('management-connection-token-label').textContent = label;
      $('management-connection-token-source').setAttribute(
        'aria-label',
        `Where the ${label.toLowerCase()} comes from`,
      );
      $('management-token-note').textContent = secretNote(token, connection);
    }
    const container = $('management-connection-secrets');
    container.replaceChildren();
    for (const secret of currentSecrets) {
      if (secret.name !== 'token') container.append(secretField(secret, connection));
    }
    for (const select of container.querySelectorAll('.secret-source-select'))
      wireSecretSource(select);
  }
  /** A secret input with its Secret source control, shaped as the static token row. */
  function secretField(secret, connection) {
    const base = `management-connection-${secret.name}`;
    const label = secret.label || secret.name;
    const wrap = node('div', 'secret-field');
    wrap.dataset.secret = secret.name;
    condition(wrap, secret.showWhen);
    const heading = node('div', 'secret-field-heading');
    const title = node('label', '', label);
    title.htmlFor = base;
    const source = node('select', 'secret-source-select');
    source.id = `${base}-source`;
    source.setAttribute('aria-label', `Where the ${label.toLowerCase()} comes from`);
    source.append(option('value', 'Enter the secret'), option('parameter', 'AWS Parameter Store'));
    source.value = 'value';
    source.hidden = Boolean(state.organization);
    heading.append(title, source);
    const value = node('div');
    value.id = `${base}-value`;
    let control;
    if (secret.format === 'pem') {
      control = node('textarea', 'secret-textarea');
      control.rows = 6;
      control.maxLength = 16384;
    } else {
      control = node('input');
      control.type = 'password';
      control.maxLength = secret.format === 'password' ? 1024 : 4000;
    }
    control.id = base;
    control.autocomplete = secret.format === 'pem' ? 'off' : 'new-password';
    control.spellcheck = false;
    const note = node('p', 'field-note small subtle', secretNote(secret, connection));
    note.id = `${base}-note`;
    value.append(control, note);
    if (secret.warning) {
      const warning = node('p', 'field-note small field-warning', secret.warning);
      warning.setAttribute('role', 'note');
      value.append(warning);
    }
    const reference = node('div', 'secret-reference');
    reference.id = `${base}-reference`;
    reference.hidden = true;
    const parameterLabel = node('label', '', 'Parameter name or SSM ARN');
    parameterLabel.htmlFor = `${base}-parameter`;
    const parameter = referenceInput(`${base}-parameter`, 2048, '');
    const grid = node('div', 'secret-reference-grid');
    for (const [suffix, text, size, placeholder] of [
      ['profile', 'AWS CLI profile (optional)', 128, 'Default credential chain'],
      ['region', 'Region (optional)', 32, 'Organization default'],
    ]) {
      const cell = node('div');
      const cellLabel = node('label', '', text);
      cellLabel.htmlFor = `${base}-${suffix}`;
      cell.append(cellLabel, referenceInput(`${base}-${suffix}`, size, placeholder));
      grid.append(cell);
    }
    reference.append(
      parameterLabel,
      parameter,
      grid,
      node(
        'p',
        'field-note small subtle',
        'The server reads this parameter with your AWS session when you connect. The secret is never sent to this page.',
      ),
    );
    wrap.append(heading, value, reference);
    return wrap;
  }
  function referenceInput(id, size, placeholder) {
    const input = node('input');
    input.id = id;
    input.maxLength = size;
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.placeholder = placeholder;
    return input;
  }
  /** Whether a saved connection holds this secret, as its public row says. */
  function hasSaved(secret, connection) {
    return Boolean(connection?.[`has${secret.name[0].toUpperCase()}${secret.name.slice(1)}`]);
  }
  /**
   * Shows the fields and secrets whose condition holds and hides the rest. A hidden one is
   * disabled, so it is neither validated nor sent; a shown secret is required unless one is saved.
   */
  function applyConditions() {
    for (const wrap of $('management-connection-fields').querySelectorAll('[data-when-field]')) {
      wrap.hidden = !shown({ field: wrap.dataset.whenField, equals: wrap.dataset.whenEquals });
      for (const control of wrap.querySelectorAll('input, select, textarea'))
        control.disabled = wrap.hidden;
    }
    const connection = state.connections.find(
      item => item.id === $('management-connection-id').value,
    );
    for (const secret of currentSecrets) {
      const visible = shown(secret.showWhen);
      const base = `management-connection-${secret.name}`;
      const wrap =
        secret.name === 'token' ? $('management-connection-token-row') : secretWrap(secret);
      wrap.hidden = !visible;
      const control = $(base);
      const source = $(`${base}-source`);
      control.disabled = !visible || !savesSecrets();
      source.disabled = !visible;
      $(`${base}-parameter`).disabled = !visible;
      control.dataset.secretRequired = String(
        visible && savesSecrets() && !hasSaved(secret, connection),
      );
      control.required = control.dataset.secretRequired === 'true' && source.value !== 'parameter';
    }
    // A provider without a token (the GitHub App) hides the static token row; its input is
    // disabled so a browser never asks for it.
    if (!currentSecrets.some(secret => secret.name === 'token')) {
      $('management-connection-token-row').hidden = true;
      const token = $('management-connection-token');
      token.disabled = true;
      token.required = false;
      token.dataset.secretRequired = 'false';
      $('management-connection-token-source').disabled = true;
      $('management-connection-token-parameter').disabled = true;
    }
  }
  /** The rendered field of one secret. querySelectorAll gives a NodeList, which has no find. */
  function secretWrap(secret) {
    return [...$('management-connection-secrets').querySelectorAll('.secret-field')].find(
      wrap => wrap.dataset.secret === secret.name,
    );
  }
  /**
   * One secret, or the AWS Parameter Store reference chosen in its Secret source control, as the
   * connect body carries it; empty when the saved secret is kept. A password is sent as typed;
   * a token or key is trimmed. The page never reads the value a reference names: the server
   * resolves it.
   */
  function secretBody(secret) {
    const base = `management-connection-${secret.name}`;
    if ($(`${base}-source`).value !== 'parameter') {
      const typed = $(base).value;
      const value = secret.format === 'password' ? typed : typed.trim();
      return value ? { [secret.name]: value } : {};
    }
    const reference = { parameter: $(`${base}-parameter`).value.trim() };
    if (!reference.parameter)
      throw new Error(
        `Enter the AWS Parameter Store parameter name or ARN of the ${nounOf(secret)}.`,
      );
    for (const name of ['profile', 'region']) {
      const value = $(`${base}-${name}`).value.trim();
      if (value) reference[name] = value;
    }
    return { [`${secret.name}Parameter`]: reference };
  }
  /** Empties every secret the dialog holds, so a typed secret never outlives it. */
  function clearSecrets() {
    $('management-connection-token').value = '';
    for (const control of $('management-connection-secrets').querySelectorAll('input, textarea'))
      control.value = '';
  }
  async function saveConnection(event) {
    event.preventDefault();
    if (!mayChange()) return;
    const submit = $('management-save-connection');
    submit.disabled = true;
    $('management-connection-error').textContent = '';
    try {
      const provider = providerFor($('management-connection-provider').value);
      const payload = {
        name: $('management-connection-name').value.trim(),
        provider: provider.id,
        kind: provider.kind,
        enabled: $('management-connection-enabled').checked,
        isDefault: $('management-connection-default').checked,
      };
      const id = $('management-connection-id').value;
      if (id) payload.id = id;
      if (id && state.organization)
        payload.revision = Number($('management-connection-revision').value);
      // A field hidden by its condition is disabled, and neither checked nor sent.
      for (const control of $('management-connection-fields').querySelectorAll('input, select'))
        if (!control.disabled) payload[control.name] = control.value.trim();
      for (const secret of currentSecrets)
        if (shown(secret.showWhen)) Object.assign(payload, secretBody(secret));
      Object.assign(payload, models.values());
      if (!models.agreed(payload)) return;
      // On a computer the server tests the connection first and saves it only when the test passes.
      const result = await api(placed('/api/management/connections/connect'), {
        method: 'POST',
        body: payload,
      });
      clearSecrets();
      $('management-connection-dialog').close();
      if (Array.isArray(result.connections)) organization.take(result);
      renderConnections();
      fillTrackerFilters();
      document.dispatchEvent(
        new CustomEvent('threatlint:integration-connected', {
          detail: { integration: provider.id, connection: true },
        }),
      );
    } catch (error) {
      if (error.code === 'saved_not_chosen') {
        // The connection is there, so sending this form again would be another change of it.
        $('management-connection-dialog').close();
        toast(error.message, true);
        await loadConnections();
      } else $('management-connection-error').textContent = error.message;
    } finally {
      submit.disabled = false;
      if (focusLost() && $('management-connection-dialog').open) submit.focus();
    }
  }
  $('management-connection-dialog').addEventListener('close', clearSecrets);
  $('management-connection-form').addEventListener('submit', saveConnection);
  // The Hosting choice of a row with several providers: a new connection follows it.
  const providerSelect = $('management-connection-provider');
  providerSelect.addEventListener('change', () => {
    const provider = providerFor(providerSelect.value);
    if (!providerSelect.disabled && provider) showProvider(provider, null);
  });
  return { loadConnections, connectionCard, openConnection };
};

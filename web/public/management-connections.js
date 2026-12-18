'use strict';

// The saved connections of the Integrations page: issue trackers and token source control, any
// number of named connections per provider. It loads them, builds the card of each (which the
// Integrations rows list under their provider) and runs the connection dialog, the connect
// sub-card of those providers, whose provider is always locked to the row it was opened from.
// Connect sends the connection to /api/management/connections/connect, which tests it before it
// saves anything. management.js calls createConnections once and passes, by name, every page
// global and helper these functions use; no browser global but window is defined here (see
// eslint.config.cjs). A saved token is never read back into the page.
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
  providerFor,
  automaticServiceNow,
  fallbackProviders,
  fillTrackerFilters,
  renderConnections,
}) {
  async function loadConnections() {
    try {
      const payload = await api('/api/management/connections');
      state.connections = Array.isArray(payload.connections) ? payload.connections : [];
      state.providers =
        Array.isArray(payload.providers) && payload.providers.length
          ? payload.providers
          : fallbackProviders;
      renderConnections();
      fillTrackerFilters();
      $('management-connections-error').textContent = '';
    } catch (error) {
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
        `${providerFor(connection.provider)?.label || connection.provider} · ${connection.kind === 'scm' ? 'Source control' : 'Issue tracker'}`,
      ),
    );
    const status = node(
      'span',
      `management-badge${connection.enabled === false ? ' muted' : ''}`,
      connection.enabled === false ? 'Disabled' : connection.isDefault ? 'Default' : 'Enabled',
    );
    heading.append(info, status);
    card.append(heading);
    const scope = [
      connection.baseUrl,
      connection.organization,
      connection.project,
      connection.repository,
    ]
      .filter(Boolean)
      .join(' / ');
    if (scope) card.append(node('p', 'management-connection-scope subtle small', scope));
    const actions = node('div', 'management-actions');
    if (connection.kind === 'scm') {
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
    const edit = button('Edit', () => openConnection(connection));
    const remove = button(
      'Remove',
      async b => {
        if (
          !confirm(
            `Remove ${connection.name}? Connections with tracked findings must be disabled instead to preserve history.`,
          )
        )
          return;
        b.disabled = true;
        try {
          await api(`/api/management/connections/${encodeURIComponent(connection.id)}`, {
            method: 'DELETE',
          });
          await loadConnections();
          toast('Connection removed.');
        } catch (error) {
          toast(error.message, true);
          b.disabled = false;
        }
      },
      'button secondary small-button management-danger',
    );
    for (const control of [test, edit, remove]) {
      control.dataset.managementAdmin = '';
      control.disabled = !can('manageSettings');
    }
    actions.append(test, edit, remove);
    card.append(actions);
    return card;
  }
  /**
   * Opens the connection dialog: to edit a saved connection, or to connect a new one of
   * providerId. Either way its provider is locked.
   */
  function openConnection(connection = null, providerId = 'jira') {
    if (!can('manageSettings') || automaticServiceNow(connection)) return;
    const provider = providerFor(connection?.provider || providerId);
    if (!provider || provider.pullOnly || automaticServiceNow(provider)) return;
    $('management-connection-form').reset();
    $('management-connection-id').value = connection?.id || '';
    // A first connection of a provider is named after it; the name stays editable.
    $('management-connection-name').value =
      connection?.name ||
      (state.connections.some(item => item.provider === provider.id) ? '' : provider.label);
    const select = $('management-connection-provider');
    select.replaceChildren();
    const group = node('optgroup');
    group.label = provider.kind === 'scm' ? 'Source control' : 'Issue trackers';
    group.append(
      option(provider.id, provider.id === 'github' ? 'GitHub · access token' : provider.label),
    );
    select.append(group);
    select.value = provider.id;
    select.disabled = true;
    $('management-connection-enabled').checked = connection?.enabled !== false;
    $('management-connection-default').checked = connection?.isDefault === true;
    const token = $('management-connection-token');
    token.value = '';
    token.dataset.secretRequired = String(!connection?.hasToken);
    token.required = !connection?.hasToken;
    $('management-token-note').textContent = connection?.hasToken
      ? 'A token is saved. Leave this field empty to keep it, or enter a replacement.'
      : 'The token is saved in the workspace runtime and is never returned to this page.';
    $('management-connection-title').textContent = connection
      ? `Edit ${connection.name}`
      : `Connect ${provider.label}`;
    $('management-save-connection').textContent = connection ? 'Save and reconnect' : 'Connect';
    $('management-connection-error').textContent = '';
    renderConnectionFields(provider, connection);
    $('management-connection-dialog').showModal();
  }
  function renderConnectionFields(provider, connection) {
    connection = connection || {};
    const container = $('management-connection-fields');
    container.replaceChildren();
    for (const field of provider.fields || []) {
      if (!/^[A-Za-z][A-Za-z0-9]{0,50}$/.test(field.name) || field.name === 'token') continue;
      const id = `management-field-${field.name}`;
      const label = node('label', '', field.label || field.name);
      label.htmlFor = id;
      const input = node('input');
      input.id = id;
      input.name = field.name;
      input.type = ['url', 'email', 'number', 'password'].includes(field.type)
        ? field.type
        : 'text';
      input.required = !!field.required;
      input.maxLength = 1000;
      input.autocomplete = 'off';
      input.placeholder = field.placeholder || '';
      input.value = connection[field.name] || '';
      container.append(label, input);
      if (field.name === 'closeTransitionId')
        container.append(
          node(
            'p',
            'field-note small subtle',
            'Choose the Jira workflow transition that closes a false positive. Closure also posts the reviewed evidence as a comment.',
          ),
        );
    }
  }
  /**
   * The token, or the AWS Parameter Store reference chosen in its Secret source control, as the
   * connect body carries it; empty when the saved token is kept. The page never reads the value a
   * reference names: the server resolves it.
   */
  function tokenBody() {
    if ($('management-connection-token-source').value !== 'parameter') {
      const token = $('management-connection-token').value.trim();
      return token ? { token } : {};
    }
    const reference = { parameter: $('management-connection-token-parameter').value.trim() };
    if (!reference.parameter)
      throw new Error('Enter the AWS Parameter Store parameter name or ARN of the token.');
    for (const name of ['profile', 'region']) {
      const value = $(`management-connection-token-${name}`).value.trim();
      if (value) reference[name] = value;
    }
    return { tokenParameter: reference };
  }
  async function saveConnection(event) {
    event.preventDefault();
    if (!can('manageSettings')) return;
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
      for (const input of $('management-connection-fields').querySelectorAll('input'))
        payload[input.name] = input.value.trim();
      Object.assign(payload, tokenBody());
      // The server tests the connection first and saves it only when the test passes.
      const result = await api('/api/management/connections/connect', {
        method: 'POST',
        body: payload,
      });
      $('management-connection-token').value = '';
      $('management-connection-dialog').close();
      if (Array.isArray(result.connections)) state.connections = result.connections;
      renderConnections();
      fillTrackerFilters();
      document.dispatchEvent(
        new CustomEvent('threatlint:integration-connected', {
          detail: { integration: provider.id },
        }),
      );
    } catch (error) {
      $('management-connection-error').textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  }
  $('management-connection-dialog').addEventListener('close', () => {
    $('management-connection-token').value = '';
  });
  $('management-connection-form').addEventListener('submit', saveConnection);
  return { loadConnections, connectionCard, openConnection };
};

'use strict';

// The connections part of the Management page: the integrations list and the connection
// dialog. management.js calls createConnections once and passes, by name, every page global
// and helper these functions use; no browser global but window is defined here (see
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
  function renderConnections() {
    const list = $('management-connections');
    list.replaceChildren();
    const kind = $('management-connection-kind').value;
    const entries = state.connections.filter(
      c => !automaticServiceNow(c) && (!kind || c.kind === kind),
    );
    if (!entries.length) {
      const empty = node('div', 'management-empty');
      empty.append(
        node('h3', '', 'Connect the tools your teams use.'),
        node(
          'p',
          'subtle',
          'Add Jira, Azure Boards, or GitHub Issues for ticket management, and source control accounts for repository access.',
        ),
      );
      list.append(empty);
      return;
    }
    for (const connection of entries) {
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
      list.append(card);
    }
  }
  function openConnection(connection = null) {
    if (!can('manageSettings') || automaticServiceNow(connection)) return;
    $('management-connection-form').reset();
    $('management-connection-id').value = connection?.id || '';
    $('management-connection-name').value = connection?.name || '';
    const select = $('management-connection-provider');
    select.replaceChildren();
    for (const kind of ['tracker', 'scm']) {
      const group = node('optgroup');
      group.label = kind === 'tracker' ? 'Issue trackers' : 'Source control';
      if (kind === 'scm' && !connection)
        group.append(option('github-app', 'GitHub App · use saved installation'));
      for (const p of state.providers.filter(
        item =>
          item.kind === kind &&
          !item.pullOnly &&
          !automaticServiceNow(item) &&
          item.id !== 'servicenow-avit',
      ))
        group.append(option(p.id, p.id === 'github' ? 'GitHub · access token' : p.label));
      select.append(group);
    }
    select.value =
      connection?.provider ||
      state.providers.find(item => !item.pullOnly && item.id !== 'servicenow-avit')?.id ||
      'jira';
    select.disabled = !!connection;
    $('management-connection-enabled').checked = connection?.enabled !== false;
    $('management-connection-default').checked = connection?.isDefault === true;
    $('management-connection-token').value = '';
    $('management-connection-token').required = !connection?.hasToken;
    $('management-token-note').textContent = connection?.hasToken
      ? 'A token is saved. Leave this field empty to keep it, or enter a replacement.'
      : 'The token is saved in the workspace runtime and is never returned to this page.';
    $('management-connection-title').textContent = connection
      ? 'Edit connection'
      : 'Add a connection';
    $('management-connection-error').textContent = '';
    renderConnectionFields(connection);
    $('management-connection-dialog').showModal();
  }
  function renderConnectionFields(connection = {}) {
    connection = connection || {};
    const appMode = $('management-connection-provider').value === 'github-app';
    $('management-connection-name-row').hidden = appMode;
    $('management-connection-name').required = !appMode;
    $('management-connection-token-row').hidden = appMode;
    $('management-connection-token').required =
      !appMode && !connection.hasToken && !$('management-connection-id').value;
    $('management-connection-token').value = '';
    $('management-connection-enabled').closest('.management-connection-options').hidden = appMode;
    $('management-save-connection').textContent = appMode
      ? 'Use or configure GitHub App'
      : 'Save connection';
    $('management-connection-auth-note').textContent = appMode
      ? 'Uses the saved App installation. No personal token is needed.'
      : 'Use a token scoped to this project or repository.';
    const provider = providerFor($('management-connection-provider').value);
    const container = $('management-connection-fields');
    container.replaceChildren();
    if (appMode) {
      container.append(
        node(
          'p',
          'field-note small subtle',
          'Use the GitHub App already saved for this workspace. Installation tokens are created by the runner; no personal access token is required. If setup needs attention, the App settings will open.',
        ),
      );
      return;
    }
    for (const field of provider?.fields || []) {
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
  async function saveConnection(event) {
    event.preventDefault();
    if (!can('manageSettings')) return;
    const submit = $('management-save-connection');
    submit.disabled = true;
    $('management-connection-error').textContent = '';
    try {
      if ($('management-connection-provider').value === 'github-app') {
        const saved = await api('/api/github/settings');
        if (saved.configured) {
          const connections = await api('/api/scm/reconnect', {
            method: 'POST',
            body: { provider: 'github' },
          });
          const app = connections.find(
            item => item.source === 'GitHub App' && item.connected !== false,
          );
          if (app) {
            $('management-connection-dialog').close();
            navigate('sources');
            document.dispatchEvent(
              new CustomEvent('threatlint:source-activated', { detail: { connectionId: app.id } }),
            );
            toast('Connected using the saved GitHub App.');
            return;
          }
        }
        $('management-connection-dialog').close();
        document.dispatchEvent(
          new CustomEvent('threatlint:settings-open', { detail: { section: 'github' } }),
        );
        return;
      }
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
      const token = $('management-connection-token').value.trim();
      if (token) payload.token = token;
      await api('/api/management/connections', { method: 'POST', body: payload });
      $('management-connection-token').value = '';
      $('management-connection-dialog').close();
      await loadConnections();
      toast('Connection saved.');
    } catch (error) {
      $('management-connection-error').textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  }
  $('management-add-connection').addEventListener('click', () => openConnection());
  $('management-refresh-connections').addEventListener('click', loadConnections);
  $('management-connection-kind').addEventListener('change', renderConnections);
  $('management-connection-dialog').addEventListener('close', () => {
    $('management-connection-token').value = '';
  });
  $('management-connection-provider').addEventListener('change', () => renderConnectionFields());
  $('management-connection-form').addEventListener('submit', saveConnection);
  return { loadConnections, renderConnections, openConnection };
};

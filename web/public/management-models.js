'use strict';

// The model of the open organization on the Integrations page: which connection to a model service
// has it, what is said of it there, and the part of the connection dialog that lists the models of a
// key and chooses one. The server decides who may change it and never answers a key
// (web/lib/routes/organization-integrations.cjs). A library without it keeps its connections: then
// this part shows one sentence and sends nothing. management.js calls createModelPanel once and
// passes, by name, every page global and helper these functions use; no browser global but window
// is defined here (see eslint.config.cjs).
(window.ThreatlintManagement ||= {}).createModelPanel = function createModelPanel({
  $,
  document,
  confirm,
  state,
  api,
  node,
  button,
  option,
  toast,
  modelName,
  focusLost,
  providerFor,
  renderConnections,
  providerControl,
  organization,
}) {
  // The fields of a model service that this part shows instead of the dialog's own ones.
  const FIELDS = Object.freeze(['model', 'effort', 'family']);
  const isModel = provider => Boolean(state.organization) && provider?.kind === 'model';
  const supported = () => Boolean(state.organization) && state.organization.choosesModel !== false;
  /** The connection whose model is the organization's, or null. */
  const chosen = () =>
    state.connections.find(({ id }) => id === state.organizationModel?.integration) || null;
  const isChosen = connection => Boolean(connection) && connection === chosen();
  /** The company or cloud alone: the row of Anthropic also names Claude. */
  const serviceOf = provider => (providerFor(provider)?.label || provider).replace(/ \(.*\)$/, '');
  const nameOf = ({ provider, model }) => `${modelName(model)} from ${serviceOf(provider)}`;
  /** What choosing another model does to the one before, or '' when there is none. */
  const replaces = () =>
    chosen() ? `This replaces ${nameOf(chosen())}. People who chose their own model keep it.` : '';
  /** What the organization loses when `connection` is removed or turned off, or ''. */
  const losing = connection =>
    isChosen(connection)
      ? `${nameOf(connection)} is the organization model. ${state.organization.name} then has none, and nobody can review with it until you choose another.`
      : '';

  /** The line above the model services. */
  function summary() {
    const line = node('p', 'organization-model-line');
    if (!supported())
      line.textContent =
        'This library cannot choose an organization model yet. The library owner has to update it.';
    else if (chosen()) line.append('Organization model: ', node('strong', '', nameOf(chosen())));
    else line.textContent = 'No organization model is chosen.';
    return line;
  }
  const tag = () => node('span', 'model-tag', 'Organization model');

  /** The button that makes a connection's model the organization's, or null where it cannot be. */
  function useButton(connection) {
    if (!supported() || !connection.model || !connection.hasApiKey) return null;
    if (connection.enabled === false || isChosen(connection)) return null;
    return button('Use for the organization', async control => {
      const question = `Use ${nameOf(connection)} for the reviews of ${state.organization.name}?`;
      if (!confirm([question, replaces()].filter(Boolean).join(' '))) return;
      control.disabled = true;
      try {
        organization.take(
          await api(organization.placed('/api/management/connections/organization-model'), {
            method: 'POST',
            body: { integration: connection.id, from: state.organizationModel?.id ?? null },
          }),
        );
        renderConnections();
        if (focusLost()) providerControl(connection.provider)?.focus();
        toast(`${nameOf(connection)} is now the organization model.`);
      } catch (error) {
        toast(error.message, true);
        control.disabled = false;
        if (focusLost()) control.focus();
      }
    });
  }

  // ── The connection dialog ────────────────────────────────────────────────────────────────────

  // What the dialog shows: { provider, connection }, or null for a service without models.
  let open = null;
  // The latest load; an answer to an earlier one, or for another service, is dropped.
  let loads = 0;
  const families = () => [...document.querySelectorAll('input[name=management-model-family]')];
  const model = () => $('management-model-id').value.trim() || $('management-model').value;

  /** Lists `models` in the select, with the saved one, which this key may not list. */
  function fillModels(models, selected) {
    const listed = models.map(({ id, name }) => option(id, name === id ? modelName(id) : name));
    if (selected && !models.some(({ id }) => id === selected))
      listed.unshift(option(selected, modelName(selected)));
    const none = models.length ? 'Choose a model' : 'Load models to choose';
    $('management-model').replaceChildren(option('', none), ...listed);
    $('management-model').value = selected;
  }
  /** The choice for the organization follows the form: only an enabled connection with a model has it. */
  function renderChoice() {
    const use = $('management-model-use');
    const possible = Boolean(model()) && $('management-connection-enabled').checked;
    use.disabled = !possible;
    const known = isChosen(open.connection);
    $('management-model-use-label').hidden = known;
    let about = replaces();
    if (known)
      about = `This is the organization model of ${state.organization.name}. A change here applies to everyone who uses it.`;
    else if (!possible) about = 'Choose a model and keep the connection enabled to use it.';
    $('management-model-use-note').textContent = about;
  }
  /** Shows the models of one service in the dialog, or nothing for any other kind of connection. */
  function show(provider, connection) {
    loads++;
    const shown = isModel(provider) && supported();
    $('management-connection-model').hidden = !shown;
    open = shown ? { provider, connection } : null;
    if (!open) return;
    const saved = connection?.model || '';
    // Microsoft Foundry lists nothing, and Amazon Bedrock no Claude: there the ID is typed.
    const foundry = provider.id === 'foundry';
    const typed = foundry || provider.id === 'bedrock';
    $('management-model-picker').hidden = foundry;
    const manual = $('management-model-manual');
    if (typed) $('management-model-manual-place').append(manual);
    else $('management-model-more-fields').append(manual);
    $('management-model-id-label').textContent = foundry
      ? 'Deployment name'
      : typed
        ? 'Or a model or inference profile ID, as for Claude'
        : 'Model ID';
    fillModels([], foundry ? '' : saved);
    $('management-model-id').value = foundry ? saved : '';
    $('management-model-family').hidden = !foundry;
    for (const radio of families()) radio.checked = radio.value === connection?.family;
    const effort = provider.fields.find(({ name }) => name === 'effort');
    $('management-model-effort').replaceChildren(
      ...(effort?.options || []).map(({ value, label }) => option(value, label)),
    );
    $('management-model-effort').value = connection?.effort || '';
    $('management-model-more').open = false;
    $('management-model-source').textContent = '';
    $('management-model-load').disabled = false;
    $('management-model-use').checked = !chosen();
    renderChoice();
  }
  /** Asks the service for its models, with the typed key or the saved one: only on the button. */
  async function loadModels() {
    const load = ++loads;
    const { provider, connection } = open;
    const body = { provider: provider.id };
    if (connection) body.id = connection.id;
    for (const control of $('management-connection-fields').querySelectorAll('input, select'))
      if (!control.disabled) body[control.name] = control.value.trim();
    const key = $('management-connection-apiKey').value.trim();
    if (key) body.apiKey = key;
    $('management-model-load').disabled = true;
    $('management-connection-error').textContent = '';
    $('management-model-source').textContent = 'Loading models…';
    try {
      const { models } = await api(organization.placed('/api/management/connections/models'), {
        method: 'POST',
        body,
      });
      if (load !== loads) return;
      fillModels(models, $('management-model').value);
      $('management-model-source').textContent = models.length
        ? `${models.length} model${models.length > 1 ? 's' : ''} available with this key`
        : 'This key lists no models. Enter a model ID instead.';
      renderChoice();
    } catch (error) {
      if (load !== loads) return;
      $('management-model-source').textContent = '';
      $('management-connection-error').textContent = error.message;
    } finally {
      if (load === loads) $('management-model-load').disabled = false;
    }
  }
  /** What the dialog adds to the form of a model service, or an error that says what is missing. */
  function values() {
    if (!open) return {};
    const chosenModel = model();
    const form = {
      model: chosenModel,
      effort: chosenModel ? $('management-model-effort').value : '',
    };
    if (open.provider.id === 'foundry') {
      form.family = families().find(radio => radio.checked)?.value || '';
      if (chosenModel && !form.family) throw new Error('Say whether it is a Claude model.');
    }
    const use = $('management-model-use');
    if (use.checked && !use.disabled && !isChosen(open.connection)) {
      form.useForOrganization = true;
      form.organizationModelFrom = state.organizationModel?.id ?? null;
    }
    return form;
  }
  /** Whether the person agrees to what saving this form takes from the organization. */
  function agreed({ enabled, model: kept }) {
    const lost = open && (!enabled || !kept) ? losing(open.connection) : '';
    return (
      !lost ||
      confirm(`Save ${open.connection.name} ${enabled ? 'without a model' : 'turned off'}? ${lost}`)
    );
  }

  $('management-model-load').addEventListener('click', loadModels);
  $('management-model').addEventListener('change', () => {
    $('management-model-id').value = '';
    renderChoice();
  });
  $('management-model-id').addEventListener('input', () => {
    $('management-model').value = '';
    renderChoice();
  });
  $('management-connection-enabled').addEventListener('change', () => {
    if (open) renderChoice();
  });
  // An answer that arrives after the dialog closed says nothing to the next one.
  $('management-connection-dialog').addEventListener('close', () => loads++);

  return { FIELDS, isModel, isChosen, losing, summary, tag, useButton, show, values, agreed };
};

'use strict';

// The Integrations page while an organization is open: whose connections these are and who may
// change them, the organization's settings, the history of a connection, and the notice about a
// connection that goes to a new place. The server answers all of it with the connections
// (web/lib/routes/organization-integrations.cjs); management-connections.js hands every answer to
// take(). While an organization is open but not read, or cannot be read, the page shows nothing of this
// computer in its place. Without an organization the page is the person's own, as before.
// management.js calls createOrganizationPanel once and passes, by name, every page global and
// helper these functions use; no browser global but window is defined here (see
// eslint.config.cjs). No answer holds a secret, so none is shown.
(window.ThreatlintManagement ||= {}).createOrganizationPanel = function createOrganizationPanel({
  $,
  document,
  profile,
  state,
  api,
  node,
  button,
  option,
  toast,
  can,
  focusLost,
  providerFor,
  renderConnections,
}) {
  const CONNECTIONS = '/api/management/connections';
  // Until the first answer the page knows the open organization from the profile, and may change nothing.
  if (profile?.organization)
    state.organization = { ...profile.organization, canChange: false, unread: true };
  const current = () => state.organization;
  /** Whether the person may change connections here: their own, or the organization's. */
  const mayChange = () => can('manageSettings') && current()?.canChange !== false;
  /** path for a change; it names the organization this page shows, so it never lands in another. */
  const placed = path =>
    current() ? `${path}?organization=${encodeURIComponent(current().id)}` : path;

  // ── Who and when ─────────────────────────────────────────────────────────────────────────────

  const personOf = login => (login ? `@${login}` : 'someone');
  function dayOf(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime())
      ? ''
      : ` on ${date.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })}`;
  }
  const signed = (login, at) => `by ${personOf(login)}${dayOf(at)}`;

  /** What a member sees of a connection besides its name: its fields, its secrets, who and when. */
  function factsOf(connection) {
    const list = node('dl', 'organization-facts');
    const fact = (label, value) => list.append(node('dt', '', label), node('dd', '', value));
    for (const field of providerFor(connection.provider)?.fields || []) {
      const value = connection[field.name];
      const chosen = field.options?.find(choice => choice.value === value)?.label;
      if (value) fact(field.label || field.name, chosen || value);
    }
    for (const secret of connection.secrets || [])
      fact(secret.label, `Saved ${signed(secret.setBy, secret.setAt)}`);
    fact('Last changed', signed(connection.changedBy, connection.changedAt));
    return list;
  }

  // ── The history of a connection ──────────────────────────────────────────────────────────────

  function historyEntry({ at, by, text, changes = [] }) {
    const entry = node('li');
    entry.append(node('p', '', `${text} ${signed(by, at)}`));
    const list = node('ul', 'small subtle');
    for (const { label, from, to } of changes)
      list.append(node('li', '', `${label}: ${from ? `${from} → ` : ''}${to || 'empty'}`));
    if (changes.length) entry.append(list);
    return entry;
  }
  async function openHistory(connection) {
    const list = $('management-history-list');
    list.replaceChildren(node('li', 'subtle', 'Loading…'));
    $('management-history-title').textContent = `History of ${connection.name}`;
    $('management-history-dialog').showModal();
    try {
      const { entries } = await api(`${CONNECTIONS}/${encodeURIComponent(connection.id)}/history`);
      list.replaceChildren(...entries.map(historyEntry));
    } catch (error) {
      list.replaceChildren(node('li', 'form-error', error.message));
    }
  }

  // ── The settings ─────────────────────────────────────────────────────────────────────────────

  // The rows shown, by name: { shown, row }. One whose setting is as shown is kept, so that what is
  // being typed into it outlives a change of another.
  const rows = new Map();

  function settingControl(setting) {
    const { name, type, options = [], placeholder = '' } = setting;
    const saved = [setting.value ?? []].flat();
    const control = node(type === 'list' ? 'textarea' : type === 'select' ? 'select' : 'input');
    if (type === 'select') {
      control.append(option('', 'Not set'));
      for (const choice of options) control.append(option(choice.value, choice.label));
    } else {
      control.placeholder = placeholder;
      control.autocomplete = 'off';
      control.spellcheck = false;
    }
    if (type === 'list') control.rows = 4;
    control.value = saved.join('\n');
    control.id = `organization-setting-${name}`;
    return control;
  }
  function shownValue({ type, options = [], value }) {
    if (value === null) return 'Not set';
    if (type === 'list') return value.join(', ');
    return options.find(choice => choice.value === value)?.label || value;
  }
  function settingRow(setting) {
    const { name, label, note, type, id } = setting;
    const row = node('form', 'organization-setting');
    row.dataset.setting = name;
    const who = setting.setAt ? `Changed ${signed(setting.setBy, setting.setAt)}` : '';
    const about = [note, who].filter(Boolean).join(' ');
    if (!mayChange()) {
      row.append(node('strong', '', label), node('p', '', shownValue(setting)));
      if (who) row.append(node('p', 'small subtle', who));
      return row;
    }
    const control = settingControl(setting);
    const title = node('label', '', label);
    title.htmlFor = control.id;
    const save = node('button', 'button secondary small-button', 'Save');
    save.type = 'submit';
    save.id = `${control.id}-save`;
    save.setAttribute('aria-label', `Save ${label}`);
    const failure = node('p', 'form-error');
    failure.setAttribute('role', 'alert');
    row.append(title, control, save);
    if (about) row.append(node('p', 'small subtle', about));
    row.append(failure);
    row.addEventListener('submit', async event => {
      event.preventDefault();
      const focused = document.activeElement?.id;
      save.disabled = true;
      failure.textContent = '';
      const value = type === 'list' ? control.value.split('\n') : control.value;
      try {
        take(
          await api(placed(`${CONNECTIONS}/settings`), {
            method: 'POST',
            body: { name, value, from: id },
          }),
        );
        renderConnections();
        toast(`${label} saved.`);
      } catch (error) {
        failure.textContent = error.message;
      } finally {
        save.disabled = false;
        if (focusLost() && [control.id, save.id].includes(focused)) $(focused).focus();
      }
    });
    return row;
  }
  function renderSettings(settings) {
    $('organization-settings').hidden = !current();
    const list = settings.map(setting => {
      const shown = JSON.stringify([setting, mayChange()]);
      if (rows.get(setting.name)?.shown !== shown)
        rows.set(setting.name, { shown, row: settingRow(setting) });
      return rows.get(setting.name).row;
    });
    $('organization-settings-list').replaceChildren(...list);
  }

  // ── Whose connections these are ──────────────────────────────────────────────────────────────

  function noteText({ name, canChange, localConnections: count }) {
    const own =
      count === 1
        ? '1 connection saved on this computer is your own: it is not listed here.'
        : `${count} connections saved on this computer are your own: they are not listed here.`;
    return [
      `These are the connections and settings of ${name}. Every member sees the same. Threatlint uses the ones for source control, Jira, Azure Boards and GitHub Issues for everyone who can start work here. It does not use the others, or the settings, yet.`,
      canChange
        ? 'Administrators change them. A connection is not tested when it is saved.'
        : `Only an administrator of ${name} can change them.`,
      ...(count ? [own] : []),
    ].join(' ');
  }

  // ── A connection that goes to a new place ────────────────────────────────────────────────────

  // Which changes the person has seen, on this computer: { <connection>: <time of the change> }.
  const seenKey = () => `threatlint.moved.${profile?.person?.githubId || ''}.${current().id}`;
  function seen() {
    try {
      return JSON.parse(profile.storage.getItem(seenKey())) || {};
    } catch {
      return {};
    }
  }
  function renderMoved() {
    const known = current() ? seen() : {};
    const moved = (current()?.moved || []).filter(({ id, at }) => known[id] !== at);
    $('organization-moved').hidden = !moved.length;
    $('organization-moved-text').textContent = moved.map(({ text }) => text).join(' ');
  }
  $('organization-moved-close').addEventListener('click', () => {
    const all = Object.fromEntries((current()?.moved || []).map(({ id, at }) => [id, at]));
    try {
      profile.storage.setItem(seenKey(), JSON.stringify(all));
    } catch {
      // Not kept: the notice shows again with the next page.
    }
    $('organization-moved').hidden = true;
  });

  // ── What the computers of people who may no longer use a connection received ─────────────────

  function secretsReceived(secrets) {
    const list = node('ul');
    for (const { name, label, receivedAt } of secrets)
      list.append(node('li', '', `${name}: ${label}, received${dayOf(receivedAt)}`));
    return list;
  }
  const CANNOT_LIST =
    'This library cannot list the tokens that the computers of people who left or were made a viewer received. The library owner has to update it.';
  /** The library's migration 0005 is older than this list: the server answers null then. */
  const cannotList = () => current()?.received === null;
  /** For administrators: each saved secret that somebody who left, or is a viewer now, received. */
  function renderReceived() {
    const people = current()?.received || [];
    $('organization-received').hidden = !people.length && !cannotList();
    $('organization-received-about').hidden = cannotList();
    $('organization-received-unknown').hidden = !cannotList();
    $('organization-received-unknown').textContent = cannotList() ? CANNOT_LIST : '';
    $('organization-received-list').replaceChildren(
      ...people.map(({ login, role, endedAt, secrets }) => {
        const entry = node('li');
        const isViewer = role === 'viewer';
        const who = login ? `@${login}` : isViewer ? 'A member' : 'A former member';
        const what = isViewer ? 'is a viewer now' : `left${dayOf(endedAt)}`;
        entry.append(node('strong', '', `${who} ${what}`), secretsReceived(secrets));
        return entry;
      }),
    );
  }
  /**
   * The same for the person just removed or made a viewer under Roles & access (management-members.js),
   * where that was done. Any other role uses the connections: then what was said of that person goes,
   * and what was said of somebody else stays.
   */
  let changes = 0;
  let toldOf = '';
  async function showReceivedBy({ detail }) {
    const { organization, member } = detail;
    const place = $('organization-access-received');
    const usesConnections = member.role !== null && member.role !== 'viewer';
    const person = `${organization} ${member.githubId || member.login}`;
    if (usesConnections && person !== toldOf) return;
    toldOf = person;
    const change = ++changes;
    const show = (...parts) => {
      if (change !== changes) return;
      place.hidden = !parts.length;
      place.replaceChildren(...parts);
    };
    show();
    if (organization !== current()?.id || !member.login || usesConnections) return;
    const who = `@${member.login}`;
    let answer;
    try {
      answer = await api(CONNECTIONS);
    } catch {
      show(
        node(
          'p',
          '',
          `Which tokens the computer of ${who} received could not be read. Look under Tokens to replace in Settings → Integrations.`,
        ),
      );
      return;
    }
    if (answer.organization?.id !== organization) return;
    take(answer);
    renderConnections();
    if (cannotList()) {
      show(node('p', '', CANNOT_LIST));
      return;
    }
    const receiver = current().received?.find(({ login }) => login === member.login);
    if (receiver)
      show(
        node(
          'p',
          '',
          `The computer of ${who} received these tokens. Replace them at their services; Settings → Integrations lists them until you do.`,
        ),
        secretsReceived(receiver.secrets),
      );
  }

  /** Shows text about the open organization in place of what is said of this computer's connections. */
  function renderNote(text) {
    for (const own of ['integration-settings-about', 'management-scope'])
      $(own).hidden = Boolean(current());
    $('organization-note').hidden = !text;
    $('organization-note').textContent = text;
  }
  renderNote('');
  /** Takes an answer of the server: the connections and what is said about them. */
  function take(answer) {
    state.connections = Array.isArray(answer.connections) ? answer.connections : [];
    state.organization = answer.organization || null;
    renderNote(current() ? noteText(current()) : '');
    renderSettings(current() ? answer.settings : []);
    renderMoved();
    renderReceived();
  }

  /** After a read that failed: what an earlier one answered stays, and nothing else takes its place. */
  function readFailed() {
    if (!current()?.unread) return;
    $('management-connections').replaceChildren();
    renderNote(
      `${current().name} is open, but its connections could not be read. Your own are not shown or used meanwhile.`,
    );
  }

  const historyButton = connection => button('History', () => openHistory(connection));

  return {
    ...{ take, readFailed, mayChange, placed, factsOf, historyButton, showReceivedBy },
    ...{ signed, dayOf },
  };
};

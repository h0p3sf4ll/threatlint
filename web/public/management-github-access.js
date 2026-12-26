'use strict';

// The GitHub organization that the open organization is connected to, on Settings > Roles & access: its
// members get into the organization without an invitation. The server answers it, and what the person
// may do about it (web/lib/routes/shared-github-access.cjs); it decides again on every step. The block
// shows only while an organization of the team library is open whose project has this access.
// Who is in through it is in the list above, which management-members.js draws.
// management.js calls createGithubAccessPanel once and passes, by name, every page global and
// helper these functions use; no browser global but window is defined here (see
// eslint.config.cjs). The names of people, organizations and the app are written as text.
(window.ThreatlintManagement ||= {}).createGithubAccessPanel = function createGithubAccessPanel({
  $,
  window,
  confirm,
  profile,
  api,
  node,
  button,
  checkedHttpsUrl,
  toast,
  focusLost,
  signed,
  dayOf,
  roleSelect,
  throughGithub,
  showMembers,
}) {
  const GITHUB = '/api/shared-library/github-access';
  const STATUS = '/api/shared-library';
  /** What a role may do, as the warning beside the choice ends its sentence. */
  const MAY = {
    administrator: name =>
      `an administrator of ${name}. Administrators do everything there: they add and remove members, change roles, connections and settings, run reviews, decide findings and delete reports. Those who join this way cannot delete ${name}, change this connection to GitHub or make someone else a permanent administrator.`,
    analyst: name =>
      `an analyst of ${name}. Analysts start work, decide findings, and see and delete every report.`,
    viewer: name => `a viewer of ${name}. Viewers see and download everything and change nothing.`,
  };
  const { id: organization, name } = profile?.organization || {};
  const place = $('management-github-access');
  const small = message => node('p', 'small subtle', message);

  // These stay the same elements, so that a screen reader hears what is written into them.
  const failure = node('p', 'form-error');
  failure.setAttribute('role', 'alert');
  const progress = node('p', 'small subtle');
  progress.setAttribute('role', 'status');

  // Each request counts up, so an answer that a later one overtook is not drawn. shown is the
  // answer on the page: the same one again leaves what is typed and chosen there.
  let version = 0;
  let shown = '';

  /** Puts a focus that a step dropped on the same control again, else on the title. */
  function keepFocus(id) {
    if (!focusLost()) return;
    const same = place.querySelector(`#${id}`);
    (same && !same.disabled ? same : place.querySelector('h3'))?.focus();
  }

  /**
   * One step, from a button: run() ends once its answer is drawn, with a sentence when it changed
   * nothing. A refusal is shown, and what is on the page is read again: another window or administrator
   * may have changed it. A 400 is only about what was typed.
   */
  function stepButton(id, label, style, { ask, doing = '', run }) {
    const press = async b => {
      const question = ask?.();
      if (question && !confirm(question)) return;
      b.disabled = true;
      failure.textContent = '';
      progress.textContent = doing;
      try {
        failure.textContent = (await run()) || '';
      } catch (error) {
        if (error.status !== 400) await read();
        if ([403, 409].includes(error.status)) {
          // When the status names another organization or role, the page loads again.
          await window.ThreatlintSharedLibrary?.api(STATUS).catch(() => null);
          showMembers();
        }
        failure.textContent = error.message;
      } finally {
        progress.textContent = '';
        b.disabled = false;
        keepFocus(id);
      }
    };
    return Object.assign(button(label, press, `button ${style} small-button`), { id });
  }

  async function send(step, body) {
    const current = ++version;
    const answer = await api(`${GITHUB}/${step}`, {
      method: 'POST',
      body: { organization, ...body },
    });
    if (current === version) draw(answer);
    return answer;
  }

  /** The choice of the role and, under it, what everybody who joins becomes. who begins that sentence. */
  function roleChoice(text, value, who) {
    const select = roleSelect(text, value);
    const about = node('p', 'management-role-notice');
    about.id = 'management-github-role-about';
    about.setAttribute('role', 'status');
    select.setAttribute('aria-describedby', about.id);
    const tell = () => {
      about.textContent = `${who} becomes ${(MAY[select.value] || MAY.viewer)(name)}`;
    };
    select.addEventListener('change', tell);
    tell();
    return { select, controls: [labelled(text, select), about] };
  }
  function labelled(text, control) {
    const label = node('label', '', text);
    label.append(control);
    return label;
  }
  function actions(...controls) {
    const row = node('div', 'management-actions');
    row.append(...controls);
    return row;
  }

  // ── Not connected ────────────────────────────────────────────────────────────────────────────

  const about = () =>
    small(
      `Connect ${name} to a GitHub organization, and its members get into ${name} without an invitation when they sign in to Threatlint with GitHub. Outside collaborators do not get in. Who leaves the GitHub organization loses this access.`,
    );

  /** The app could not be asked, so neither can the GitHub organization. */
  const unasked = () => [
    about(),
    small('GitHub could not be asked just now, so nothing can be connected yet.'),
    actions(
      stepButton('management-github-again', 'Try again', 'secondary', {
        doing: 'Asking GitHub…',
        run: async () => {
          const reason = await read();
          const same = place.querySelector('#management-github-again');
          return reason || (same && 'GitHub still does not answer. Try again in a few minutes.');
        },
      }),
    ),
  ];

  function installLink(app) {
    const link = node('a', 'button secondary small-button', `Install ${app.name} on GitHub`);
    link.id = 'management-github-install';
    link.href = checkedHttpsUrl(app.installUrl);
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    return link;
  }

  function connectForm(app) {
    const form = node('form', 'management-github-connect');
    form.setAttribute('aria-labelledby', 'management-github-title');
    const field = Object.assign(node('input'), {
      ...{ id: 'management-github-name', type: 'text', required: true, maxLength: 39 },
      ...{ autocomplete: 'off', spellcheck: false, placeholder: 'acme-corp' },
    });
    const { select, controls } = roleChoice(
      'Role for its members',
      'administrator',
      'Every member of the GitHub organization',
    );
    const connect = stepButton('management-github-connect', 'Connect', 'primary', {
      doing: 'Asking GitHub…',
      run: async () => {
        if (!field.reportValidity()) return '';
        const { link } = await send('connect', {
          githubOrganization: field.value.trim(),
          role: select.value,
        });
        const to = link?.githubOrganization.login;
        if (to)
          toast(`${name} is connected to ${to}. Its members get in when they use Threatlint next.`);
        return '';
      },
    });
    connect.setAttribute('aria-describedby', select.getAttribute('aria-describedby'));
    form.addEventListener('submit', event => {
      event.preventDefault();
      if (!connect.disabled) connect.click();
    });
    form.append(
      small(
        'First, an owner of the GitHub organization installs the Threatlint app there. It can only read who the members are.',
      ),
      actions(installLink(app)),
      labelled('Name of the GitHub organization, of which you are an owner', field),
      ...controls,
      actions(connect),
    );
    return form;
  }

  // ── Connected ────────────────────────────────────────────────────────────────────────────────

  /** Who is in only through GitHub, as the question before Disconnect names them, or ''. */
  function whoLoses() {
    const people = throughGithub();
    const more = people.length - 3;
    const names = [...people.slice(0, 3), ...(more > 0 ? [`${more} more`] : [])];
    const last = names.pop();
    return last ? `: ${names.length ? `${names.join(', ')} and ` : ''}${last}` : '';
  }

  function connected({ link, mayChange }) {
    const { githubOrganization, defaultRole, linkedBy, linkedAt, suspended, refusedSince } = link;
    const { login } = githubOrganization;
    const line = node('p', '', `${name} is connected to `);
    line.append(node('strong', '', login), ` on GitHub. Its members get in without an invitation.`);
    const parts = [line, small(`Connected ${signed(linkedBy?.login, linkedAt)}.`)];
    if (suspended)
      parts.push(
        node(
          'p',
          'management-role-notice',
          `The Threatlint app is suspended on GitHub, so nobody is in ${name} through it. Once an owner of ${login} ends that on GitHub, its members get in again.`,
        ),
      );
    if (refusedSince)
      parts.push(
        node(
          'p',
          'management-role-notice',
          `GitHub does not let Threatlint read the members of ${login}. It began${dayOf(refusedSince)}. An IP allow list of the GitHub organization may be the reason. Nobody new gets in, and who is in through GitHub loses access after 24 hours, until GitHub answers again. You can invite people instead.`,
        ),
      );
    if (!mayChange)
      return [
        ...parts,
        small(
          `Who joins this way gets the role ${defaultRole}. Only an administrator who was added to ${name} directly can change the connection.`,
        ),
      ];
    const { select, controls } = roleChoice(
      'Role for members who join from now on',
      defaultRole,
      'Who joins through GitHub from now on',
    );
    const save = stepButton('management-github-role-save', 'Save role', 'secondary', {
      run: async () => {
        await send('role', { role: select.value });
        toast('Role for new members saved.');
      },
    });
    const disconnect = stepButton('management-github-disconnect', 'Disconnect', 'secondary', {
      ask: () =>
        `Disconnect ${name} from ${login}? Everyone who is in ${name} only through GitHub loses access at once${whoLoses()}. Members who were added or invited stay.`,
      run: async () => {
        await send('disconnect');
        toast(`${name} is no longer connected to ${login}.`);
        showMembers();
      },
    });
    return [...parts, ...controls, actions(save, disconnect)];
  }

  // ── The block ────────────────────────────────────────────────────────────────────────────────

  function draw(answer) {
    const next = JSON.stringify(answer);
    if (next === shown) return;
    shown = next;
    const { available, link, mayChange, app } = answer;
    place.hidden = !available;
    const title = node('h3', '', 'GitHub organization');
    title.id = 'management-github-title';
    title.tabIndex = -1;
    const none = () =>
      mayChange
        ? app
          ? [about(), connectForm(app)]
          : unasked()
        : [small(`${name} is not connected to a GitHub organization.`)];
    place.replaceChildren(
      ...(available ? [title, ...(link ? connected(answer) : none()), progress, failure] : []),
    );
  }

  /** Reads the link and answers why it could not be, or ''. What is shown then stays, if it may. */
  async function read() {
    const current = ++version;
    try {
      const answer = await api(`${GITHUB}?organization=${encodeURIComponent(organization)}`);
      if (current === version) draw(answer);
      return '';
    } catch (error) {
      // No access, or another organization is open: nothing of this one stays.
      if (current === version && [403, 409].includes(error.status)) {
        shown = '';
        place.hidden = true;
        place.replaceChildren();
      }
      return error.message;
    }
  }

  let reading = null;
  /**
   * Reads and draws the block, only while it is to be seen, and once at a time. Its first read says
   * nothing when it fails: the list above gives the reason, and whether there is such a block is not
   * known.
   */
  async function show() {
    if (!organization || $('settings-access').hidden || $('view-settings').hidden) return;
    const before = version;
    reading ||= read().finally(() => {
      reading = null;
    });
    const reason = await reading;
    // A step that began meanwhile says its own.
    if (version === before + 1) failure.textContent = reason;
  }
  return { show };
};

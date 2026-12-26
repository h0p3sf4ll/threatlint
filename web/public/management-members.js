'use strict';

// The people of an organization on Settings > Roles & access: who is in it, the open invitations and,
// for an administrator, the steps that change them. One screen draws both apps, and each app has a small
// adapter that says where its people come from and what may be done with them:
//   gateway()   the web app: Auth0 members and invitations by email (lib/gateway/member-routes.cjs)
//   library()   the open organization of the team library: GitHub accounts and usernames
//               (lib/routes/shared-members.cjs)
// The adapter's show() draws what the server answered, and offers a step only when that answer allows
// it; the server decides again on every step. management-access.js calls createMembersPanel once and
// passes, by name, every page global and helper these functions use; no browser global but window
// is defined here (see eslint.config.cjs). Every name comes from other people and is written as text.
//
// Who was removed from an open organization, or got another role there, is announced as
// threatlint:member-changed on document, with { organization, member: { githubId, login, role } } (role
// null for someone removed), for what goes into #organization-access-received.
//
// Who is in the open organization only through its GitHub organization (via 'github_organization') is
// marked, and so is one whom GitHub does not confirm now. Such an administrator may make nobody else an
// administrator who would stay without GitHub: that choice is off for them.
(window.ThreatlintManagement ||= {}).createMembersPanel = function createMembersPanel({
  $,
  document,
  window,
  confirm,
  location,
  profile,
  state,
  api,
  node,
  button,
  option,
  toast,
  can,
  focusLost,
  loadAccess,
  reason,
  CustomEvent,
}) {
  const ROLES = ['administrator', 'analyst', 'viewer'];
  const say = reason.step;
  const note = message => {
    $('management-members-note').textContent = message;
  };
  const small = message => node('span', 'small subtle', message);

  // ── The screen ───────────────────────────────────────────────────────────────────────────────

  function roleSelect(label, value) {
    const select = node('select');
    select.setAttribute('aria-label', label);
    select.append(...(state.access?.roles || ROLES).map(role => option(role, role)));
    select.value = value;
    return select;
  }
  /** Turns the choice of administrator in select off, or on again. */
  function limitRole(select, isLimited) {
    const choice = [...select.querySelectorAll('option')].find(
      item => item.value === 'administrator',
    );
    if (choice) choice.disabled = isLimited;
    if (isLimited && select.value === 'administrator') select.value = 'viewer';
  }

  /** Gives a control the name by which the same one is found after the list was drawn again. */
  function named(control, key) {
    control.dataset.memberControl = key;
    return control;
  }
  /** Puts a focus that a step dropped on the same control again, else on the title of the list. */
  function keepFocus(key) {
    if (!focusLost()) return;
    const controls = [...$('management-members').querySelectorAll('[data-member-control]')];
    const same = controls.find(item => item.dataset.memberControl === key && !item.disabled);
    (same || controls.find(item => item.dataset.memberControl === 'title'))?.focus();
  }

  /**
   * A button for one step: { label, ask, run, primary }. ask is the question that has to be answered
   * with yes first, or a function that gives it, or nothing. run() ends once the list is drawn again;
   * a refusal is shown and leaves the button as it was.
   */
  function stepButton(key, { label, ask, run, primary }) {
    const name = `${key} ${label}`;
    const press = async b => {
      const question = typeof ask === 'function' ? ask() : ask;
      if (question && !confirm(question)) return;
      b.disabled = true;
      try {
        await run();
      } catch (error) {
        say(error.message);
        b.disabled = false;
      }
      keepFocus(name);
    };
    const style = primary ? 'button primary small-button' : undefined;
    return named(button(label, press, style), name);
  }

  /**
   * One person or invitation: { key, name, lines, steps }, and role or change for a member. who tells
   * people apart in the label of the role when name does not.
   */
  function row(className, { key, name, who = name, lines, role, change, steps = [] }) {
    const item = node('div', className);
    const info = node('div');
    info.append(node('strong', '', name), ...lines.map(small));
    item.append(info);
    if (change) {
      const select = named(roleSelect(`Role for ${who}`, role), `${key} role`);
      const { label, ask, run, isLimited = false } = change;
      if (isLimited) limitRole(select, true);
      item.append(
        select,
        stepButton(key, {
          label,
          ask: () => ask?.(select.value),
          run: () => run(select.value),
        }),
      );
    } else if (role) item.append(node('span', 'management-member-role', role));
    item.append(...steps.map(step => stepButton(key, step)));
    return item;
  }

  // The form that adds people stays the same one, so that what is typed outlives a list drawn again.
  let form = null;
  /**
   * add is { heading, help, label, input, roleLabel, send, submit }. submit(value, role) ends the step,
   * or answers what the administrator has to choose first: { text, label, run(role) }, where a label is
   * a button.
   */
  function addForm({ heading, help, label, input, roleLabel, send, submit }) {
    const element = node('form', 'management-invite-member');
    element.setAttribute('aria-label', heading);
    const field = Object.assign(node('input'), { required: true, autocomplete: 'off', ...input });
    const title = node('label', '', label);
    title.append(named(field, 'add field'));
    const role = named(roleSelect(roleLabel, 'viewer'), 'add role');
    const offer = node('div', 'management-member-offer');
    offer.setAttribute('role', 'status');
    // Each look-up and each key typed counts up: an answer about another name is not shown.
    let asked = 0;
    const clear = () => {
      asked += 1;
      offer.replaceChildren();
    };
    const press = async b => {
      if (!field.reportValidity()) return;
      clear();
      const current = asked;
      b.disabled = true;
      say('');
      try {
        const choice = await submit(field.value.trim(), role.value);
        if (current !== asked) return;
        if (choice) offer.replaceChildren(...offered(choice));
        else field.value = '';
      } catch (error) {
        say(error.message);
      } finally {
        b.disabled = false;
        keepFocus('add send');
      }
    };
    const offered = ({ text, label: chosen, run }) => [
      node('p', 'small', text),
      ...(chosen
        ? [
            stepButton('offer', {
              label: chosen,
              primary: true,
              run: async () => {
                const current = asked;
                say('');
                await run(role.value);
                // What was typed or looked up meanwhile is about somebody else, and stays.
                if (current !== asked) return;
                field.value = '';
                clear();
                if (focusLost()) field.focus();
              },
            }),
          ]
        : []),
    ];
    const submitButton = named(button(send, press, 'button primary small-button'), 'add send');
    field.addEventListener('input', clear);
    element.addEventListener('submit', event => {
      event.preventDefault();
      if (!submitButton.disabled) submitButton.click();
    });
    const controls = node('div', 'management-actions');
    controls.append(role, submitButton);
    element.append(
      node('h3', '', heading),
      node('p', 'small subtle', help),
      title,
      controls,
      offer,
    );
    return element;
  }

  // The invitations of the list drawn last: { rows, note }, or null when it shows none.
  let invitations = null;
  function invitationList() {
    const section = node('section', 'management-invitations');
    section.setAttribute('aria-label', 'Pending invitations');
    const status = node('p', 'small subtle', 'Loading invitations…');
    status.setAttribute('role', 'status');
    invitations = { rows: node('div'), note: status };
    section.append(node('h3', '', 'Pending invitations'), status, invitations.rows);
    return section;
  }
  function drawInvitations(items) {
    invitations.rows.replaceChildren(...items.map(item => row('management-invitation', item)));
    invitations.note.textContent = items.length ? '' : 'No pending invitations.';
  }

  /**
   * members are rows; add is the form's, for who may change them; notice is said above the list.
   * isLimited: the person may add nobody as an administrator.
   */
  function draw({ members, notice = '', add = null, isLimited = false }) {
    const had = document.activeElement?.dataset?.memberControl;
    const title = named(node('h3', '', `Organization members (${members.length})`), 'title');
    title.tabIndex = -1;
    const parts = [title];
    if (notice) parts.push(node('p', 'management-role-notice', notice));
    parts.push(...members.map(member => row('management-member', member)));
    if (add) {
      form ||= addForm(add);
      limitRole(form.querySelector('select'), isLimited);
      parts.push(form, invitationList());
    } else invitations = null;
    $('management-members').replaceChildren(...parts);
    if (had) keepFocus(had);
  }
  /** Nobody is listed: a sentence in the list's place, and what to do about it. */
  function drawNothing(message = '', ...controls) {
    invitations = null;
    const text = node('p', 'small subtle', message);
    text.setAttribute('role', 'status');
    $('management-members').replaceChildren(...(message ? [text] : []), ...controls);
  }

  // ── The web app ──────────────────────────────────────────────────────────────────────────────

  function gateway(company) {
    const INVITATIONS = '/api/access/invitations';
    // Names for the sign-in providers an invitation can be claimed with; anything else is SSO.
    const PROVIDERS = { github: 'GitHub', apple: 'Apple' };

    function memberRow(member) {
      const { subject, userId, displayName, email, role, blocked } = member;
      const name = displayName || email || 'Organization member';
      const who = displayName || email || subject || userId;
      const lines = [email || subject || userId];
      if (blocked)
        lines.push('Access removed. Restore access explicitly to let this member return.');
      const change = {
        label: blocked ? 'Restore access' : 'Save role',
        run: async chosen => {
          const target = subject ? { subject } : { userId };
          await api('/api/access/members', { method: 'POST', body: { ...target, role: chosen } });
          await loadAccess();
          toast('Member role updated.');
        },
      };
      const remove = {
        label: 'Remove access',
        ask: `Remove ${displayName || email || 'this member'} from ${company.name}? They will lose access to this organization.`,
        run: async () => {
          const path = `/api/access/members/${encodeURIComponent(subject)}`;
          const result = await api(path, { method: 'DELETE' });
          if (result.signedOut) {
            location.replace('/login');
            return;
          }
          await loadAccess();
          toast('Organization access removed.');
        },
      };
      const key = subject || userId;
      return { key, name, who, lines, role, change, steps: subject ? [remove] : [] };
    }

    /** The account that opened an invitation link, as the administrator is asked to approve it. */
    function claimant(claimedBy) {
      const provider = PROVIDERS[claimedBy?.provider] || 'SSO';
      const name = claimedBy?.displayName ? ` (${claimedBy.displayName})` : '';
      const lines = [`Accepted by ${provider} account ${claimedBy?.email || 'no email'}${name}`];
      if (claimedBy?.email && claimedBy.emailVerified !== true)
        lines.push('This email address is not verified.');
      if (claimedBy?.previouslyRemoved === true)
        lines.push('This account was removed before. Approving it restores its access.');
      return lines;
    }
    function invitationRow({ id, email, role, status, expiresAt, claimedBy }) {
      const path = `${INVITATIONS}/${encodeURIComponent(id)}`;
      const step = (label, action, message, options = {}) => ({
        label,
        run: async () => {
          await api(`${path}${action}`, { method: 'POST', ...options.request });
          toast(message);
          await (options.reload || readInvitations)();
        },
        ...options.step,
      });
      const expires = `${role} · Expires ${new Date(expiresAt).toLocaleDateString()}`;
      if (status !== 'awaiting_approval')
        return {
          key: id,
          name: email,
          lines: [expires, 'Waiting for them to accept.'],
          steps: [
            step('Resend', '/resend', `Invitation sent again to ${email}.`),
            step('Revoke', '', 'Invitation revoked.', {
              request: { method: 'DELETE' },
              step: {
                ask: `Revoke the invitation to ${email}? The link in their email will stop working.`,
              },
            }),
          ],
        };
      const request = { body: { subject: claimedBy?.subject } };
      return {
        key: id,
        name: email,
        lines: [expires, ...claimant(claimedBy)],
        steps: [
          step('Approve', '/approve', 'Account approved. It has joined this organization.', {
            request,
            reload: loadAccess,
            step: { primary: true },
          }),
          step('Decline', '/decline', 'Invitation declined.', {
            request,
            step: {
              ask: `Decline this account for ${email}? The invitation will stop working and they won't get access.`,
            },
          }),
        ],
      };
    }

    // Each load of the invitations counts up, so an answer that a later one replaced is ignored.
    let version = 0;
    async function readInvitations(began = reason.began()) {
      const current = ++version;
      try {
        const result = await api(INVITATIONS);
        if (current !== version || !invitations) return;
        drawInvitations((result.invitations || []).map(invitationRow));
      } catch (error) {
        if (current !== version || !invitations) return;
        invitations.note.textContent = '';
        reason.load(error.message, began);
      }
    }

    const add = {
      heading: 'Invite a member',
      help: "We'll email an invitation from support@threatlint.dev. They can join with GitHub, Apple or your single sign-on. If the account they use has a different email address, you'll be asked to approve it.",
      label: 'Email address',
      input: { type: 'email', maxLength: 254 },
      roleLabel: 'Role for the invited member',
      send: 'Send invitation',
      submit: async (email, role) => {
        await api(INVITATIONS, { method: 'POST', body: { email, role } });
        toast(`Invitation sent to ${email}.`);
        void readInvitations();
      },
    };

    return function show(began) {
      if (!can('manageMembers')) {
        drawNothing();
        note('Ask an administrator to change organization access.');
        return;
      }
      note(
        'All organization members are listed, including people who have not opened this workspace yet. Changes apply to their next request.',
      );
      const members = Array.isArray(state.access.members) ? state.access.members : [];
      draw({ members: members.map(memberRow), add });
      void readInvitations(began);
    };
  }

  // ── The open organization of the team library ────────────────────────────────────────────────

  function library({ id: organization, name: orgName, role: ownRole }) {
    const MEMBERS = '/api/shared-library/members';
    const STATUS = '/api/shared-library';
    const RESULTS = {
      not_a_person: login => `@${login} is not a person on GitHub, so it cannot be added.`,
      unknown: login =>
        `GitHub shows no account @${login}. Check the spelling. An account that a company manages may exist all the same: then invite the username.`,
      limited: login =>
        `GitHub does not answer for now, so @${login} could not be looked up. Try again later, or invite the username.`,
      unreachable: login =>
        `GitHub cannot be reached, so @${login} could not be looked up. Try again later, or invite the username.`,
    };
    /**
     * Reads the status through the page's own reader: when it names another organization or role than
     * this page shows, the page loads again (shared-organizations.js). body: the project is asked too.
     */
    const readStatus = (path = STATUS, body = undefined) =>
      window.ThreatlintSharedLibrary?.api(path, body).catch(() => null);
    const isSuspended = () =>
      window.ThreatlintSharedLibrary?.status()?.organization?.list?.find(
        entry => entry.id === organization,
      )?.suspended === true;

    const isThroughGithub = member => member.via === 'github_organization';
    const at = login => (login ? `@${login}` : 'someone');
    function dayOf(value) {
      const date = new Date(value);
      return !value || Number.isNaN(date.getTime())
        ? ''
        : ` on ${date.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })}`;
    }

    const handleOf = ({ login, githubId }) =>
      login ? `@${login}` : githubId ? `GitHub account ${githubId}` : 'Unknown person';
    function originOf(member) {
      if (member.via === 'creator') return 'Created the organization';
      if (isThroughGithub(member)) return 'Joined through GitHub';
      return `Added by ${at(member.addedBy?.login)}`;
    }

    /** isLimited: the person is an administrator only through GitHub. */
    function memberRow(member, canChange, isLimited) {
      const { githubId, login, name, role, accepted, you, invitation } = member;
      const handle = handleOf(member);
      const shown = name || handle;
      const lines = [
        ...(name ? [handle] : []),
        `${originOf(member)}${dayOf(member.addedAt)}`,
        ...(accepted ? [] : ['Has not accepted yet.']),
        ...(member.paused
          ? ['Paused: GitHub has not confirmed the membership lately. No access until it does.']
          : []),
      ];
      const about = {
        key: githubId || `@${login}`,
        name: you ? `${shown} (you)` : shown,
        lines,
        role,
      };
      if (you && canChange)
        lines.push('To leave, choose Leave in the menu of the organization, at the top right.');
      if (!canChange || (!githubId && !login)) return about;
      // Someone who came by an invitation and has not accepted has no other step than taking it back.
      if (invitation) return { ...about, steps: [revoke(invitation, handle)] };
      const target = githubId ? { githubId } : { login };
      const change = {
        label: 'Save role',
        isLimited: isLimited && !isThroughGithub(member) && role !== 'administrator',
        ask: chosen =>
          you && role === 'administrator' && chosen !== role
            ? `Change your own role to ${chosen}? Only another administrator can change it back.`
            : '',
        run: async chosen => {
          const isChanged = !you && accepted && chosen !== role;
          const changed = () => isChanged && announce({ githubId, login, role: chosen });
          await send('role', { member: target, role: chosen }, 'Member role updated.', changed);
          // The page loads again with what the new role allows.
          if (you) await readStatus();
        },
      };
      const remove = {
        label: 'Remove access',
        ask: `Remove ${shown} from ${orgName}? They will lose access to this organization.${isThroughGithub(member) ? ' They stay out, also as a member of the GitHub organization, until someone invites them.' : ''}`,
        run: async () => {
          // Without a list the server only says that the change was made: that is sure for a number.
          const removed = list => {
            if (list ? !list.some(item => isEntry(item, member)) : githubId)
              announce({ githubId, login, role: null });
          };
          await send('remove', { member: target }, 'Organization access removed.', removed);
        },
      };
      return { ...about, change, steps: you ? [] : [remove] };
    }
    /**
     * Whether item of a later list is still the entry member: the same account, or, for one who had not
     * accepted, the same username that waits or the same grant that was accepted meanwhile.
     */
    function isEntry(item, member) {
      if (member.githubId) return item.githubId === member.githubId;
      if (!item.accepted && item.login === member.login) return true;
      return (
        Boolean(member.addedAt) &&
        item.addedAt === member.addedAt &&
        item.addedBy?.githubId === member.addedBy?.githubId
      );
    }
    function announce(member) {
      document.dispatchEvent(
        new CustomEvent('threatlint:member-changed', { detail: { organization, member } }),
      );
    }
    const revoke = (invitation, handle) => ({
      label: 'Revoke',
      ask: `Revoke the invitation to ${handle}? They can no longer join with it.`,
      run: () => send('revoke', { invitation }, 'Invitation revoked.'),
    });
    const invitationRow = ({ id, login, role, invitedBy, createdAt, expiresAt }) => ({
      key: id,
      name: `@${login}`,
      lines: [
        `${role} · Expires ${new Date(expiresAt).toLocaleDateString()}`,
        `Invited by ${at(invitedBy?.login)}${dayOf(createdAt)}. Waiting for them to sign in to Threatlint with GitHub.`,
      ],
      steps: [revoke(id, `@${login}`)],
    });

    const add = {
      heading: 'Add a member',
      help: 'Enter a GitHub username. Threatlint looks it up on GitHub, and adds nobody before you have seen the account. No email is sent: tell the person to sign in to Threatlint with GitHub.',
      label: 'GitHub username',
      input: { type: 'text', maxLength: 41, spellcheck: false },
      roleLabel: 'Role for the added member',
      send: 'Find',
      submit: async typed => {
        const { result, account } = await step('find', { login: typed });
        const login = account?.login || typed.replace(/^@/, '').toLowerCase();
        if (result === 'found') {
          const { githubId, name } = account;
          return {
            text: `Found @${login}${name ? ` (${name})` : ''}, GitHub account ${githubId}. Add this account to ${orgName}?`,
            label: `Add @${login}`,
            run: role =>
              send(
                'add',
                { login, githubId, role },
                // Someone who was in through GitHub has accepted already.
                members =>
                  members.some(item => item.githubId === githubId && item.accepted)
                    ? `Added @${login}. They stay in ${orgName} now, also without GitHub.`
                    : `Added @${login}. They join when they accept in Threatlint.`,
              ),
          };
        }
        const text = (RESULTS[result] || RESULTS.unreachable)(login);
        if (result === 'not_a_person') return { text };
        return {
          text,
          label: `Invite @${login}`,
          run: role =>
            send(
              'invite',
              { login, role },
              `Invited @${login}. They can join for 7 days, by signing in with GitHub.`,
            ),
        };
      },
    };

    // Each request counts up, so the list of an answer that a later one overtook is not drawn.
    let version = 0;
    let drawn = 0;
    let reading = null;
    let throughGithub = [];
    function drawAnswer(answer, current) {
      if (current < drawn) return;
      drawn = current;
      const { members } = answer;
      throughGithub = members.filter(isThroughGithub).map(handleOf);
      // The project lists the invitations for an administrator only.
      const canChange = Array.isArray(answer.invitations);
      const isLimited = canChange && members.some(member => member.you && isThroughGithub(member));
      draw({
        members: members.map(member => memberRow(member, canChange, isLimited)),
        notice: answer.notice,
        add: canChange ? add : null,
        isLimited,
      });
      if (canChange) drawInvitations(answer.invitations.map(invitationRow));
      note(
        [
          isSuspended() &&
            `${orgName} is suspended by the library owner. Nothing new can be started there.`,
          canChange
            ? "A changed role reaches the person's Threatlint within about 10 minutes."
            : `The administrators of ${orgName} decide who is a member and what each may do.`,
          isLimited &&
            `You are an administrator through GitHub. Only an administrator who was added to ${orgName} directly can make someone else a permanent administrator, change the connection to GitHub or delete ${orgName}.`,
        ]
          .filter(Boolean)
          .join(' '),
      );
    }

    /** Reads the list. One that cannot be read leaves what is shown, unless the access itself ended. */
    async function read() {
      const current = ++version;
      if (!drawn) drawNothing('Loading members…');
      try {
        const answer = await api(`${MEMBERS}?organization=${encodeURIComponent(organization)}`);
        drawAnswer(answer, current);
        // Newer than what this page was loaded with: the project is asked, and the page follows.
        if (ownRole && answer.role !== ownRole)
          await readStatus(`${STATUS}/organizations/refresh`, { now: true });
        return '';
      } catch (error) {
        if ([403, 409].includes(error.status)) {
          drawn = 0;
          await readStatus();
        }
        // Paused: only GitHub can end that, and it is asked before a sync.
        const again = async () => {
          if (error.code === 'paused')
            await readStatus(`${STATUS}/organizations/refresh`, { now: true });
          await show();
        };
        if (!drawn) drawNothing('', named(button('Try again', again), 'title'));
        return error.message;
      }
    }

    const step = async (name, body) => {
      try {
        return await api(`${MEMBERS}/${name}`, { method: 'POST', body: { organization, ...body } });
      } catch (error) {
        // What is shown may be old: another window opened another organization, or someone else
        // changed a member or this person's own role. A 400 is only about what was typed.
        if (error.status !== 400) {
          await readStatus();
          await read();
        }
        throw error;
      }
    };
    /**
     * A change. message is what is said after it, or a function of the list that gives it. done(members)
     * gets the list after it, or nothing when the change was made and only the list could not be read
     * again.
     */
    async function send(name, body, message, done = () => {}) {
      const current = ++version;
      let answer;
      try {
        answer = await step(name, body);
      } catch (error) {
        if (error.code === 'list_not_read') done();
        throw error;
      }
      say('');
      drawAnswer(answer, current);
      // A notice says that something else happened than was asked, or more.
      if (!answer.notice) toast(typeof message === 'function' ? message(answer.members) : message);
      done(answer.members);
    }

    async function show(began = reason.began()) {
      // The list is asked of the project, so only while it is to be seen, and once at a time.
      if ($('settings-access').hidden || $('view-settings').hidden) return;
      reading ||= read().finally(() => {
        reading = null;
      });
      reason.load(await reading, began);
    }
    return { show, throughGithub: () => throughGithub };
  }

  const own = () => {
    drawNothing();
    note(
      window.ThreatlintSharedLibrary?.status()?.organization
        ? 'No organization is open. Choose one in the menu at the top right to see its members.'
        : 'Your personal workspace belongs to you. Use Workspaces to open an organization.',
    );
  };
  const company = profile?.user?.company;
  const panel = company
    ? { show: gateway(company) }
    : profile?.organization
      ? library(profile.organization)
      : { show: own };
  /** throughGithub() names who is in the open organization only through GitHub, by the list drawn last. */
  return { throughGithub: () => [], ...panel, roleSelect };
};

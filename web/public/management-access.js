'use strict';

// The access part of the Management page: roles, members, email invitations and the page gating.
// A new member joins only by an invitation (lib/invitation-service.cjs); management.js
// calls createAccessPanel once and passes, by name, every page global and helper these
// functions use; no browser global but window is defined here (see eslint.config.cjs). can()
// stays false until /api/access answers.
(window.ThreatlintManagement ||= {}).createAccessPanel = function createAccessPanel({
  $,
  document,
  confirm,
  location,
  profile,
  state,
  api,
  node,
  button,
  option,
  toast,
  noTickets,
  refreshPullControls,
}) {
  const ROLE_NAMES = {
    administrator: 'an administrator',
    analyst: 'an analyst',
    viewer: 'a viewer',
  };
  function can(permission) {
    return state.access?.permissions?.[permission] === true;
  }
  function applyAccess() {
    for (const item of document.querySelectorAll('[data-management-admin]'))
      item.disabled = !can('manageSettings');
    for (const item of document.querySelectorAll('[data-management-write]')) {
      item.disabled = !can('manageFindings') || Boolean(noTickets);
      if (noTickets) item.title = noTickets;
    }
    for (const form of document.querySelectorAll(
      '.settings-sections > form, #integration-connect-body > form',
    )) {
      // The model choice and the sign-in to the team library are each person's own.
      const own = ['settings-form', 'shared-library-form'].includes(form.id);
      const allowed = can(own ? 'read' : 'manageSettings');
      form.inert = !allowed;
      form.classList.toggle('management-readonly', !allowed);
    }
    $('management-current-role').textContent = state.access?.role || 'Unavailable';
    document.body.classList.toggle('management-viewer', !can('review'));
    for (const id of ['runtime-scan-form', 'chat-form', 'fpreview-form', 'scanimport-form']) {
      const form = $(id);
      if (form) form.inert = !can('review');
    }
    if ($('scm-connection-entry')) $('scm-connection-entry').inert = !can('review');
    let sourceNotice = $('management-source-role-notice');
    if (!sourceNotice) {
      sourceNotice = node('p', 'management-role-notice');
      sourceNotice.id = 'management-source-role-notice';
      $('scm-connection-entry')?.before(sourceNotice);
    }
    sourceNotice.hidden = can('review');
    sourceNotice.textContent =
      'Viewer access allows reading saved findings and reports. Ask an administrator to enable reviews or source access.';
    let notice = $('management-role-notice');
    if (!notice) {
      notice = node('p', 'management-role-notice');
      notice.id = 'management-role-notice';
      document.querySelector('.settings-layout')?.before(notice);
    }
    notice.hidden = can('manageSettings');
    notice.textContent = can('review')
      ? 'You can choose your review model. Ask an administrator to change shared integrations or saved service credentials.'
      : 'You can choose your own preferences. Ask an administrator to change the rest of these settings.';
    const company = profile?.user?.company;
    const organization = profile?.organization;
    $('management-scope').textContent = company
      ? `Shared with ${company.name}. Administrators manage connections; analysts can work with findings.`
      : 'Connections are saved in your workspace. Add separate named connections for each team or account.';
    $('management-access-scope').textContent = company
      ? `Roles apply within ${company.name}. Access is enforced by the server.`
      : organization
        ? `You are ${ROLE_NAMES[state.access?.role] || 'a member'} in ${organization.name}. Your role is the same in the app and on the web.`
        : 'This is your personal workspace. You have administrator access.';
    refreshPullControls();
  }
  async function loadAccess() {
    try {
      state.access = await api('/api/access');
      applyAccess();
      renderMembers();
      $('management-access-error').textContent = '';
    } catch (error) {
      $('management-access-error').textContent = error.message;
    }
  }
  function renderMembers() {
    const list = $('management-members');
    list.replaceChildren();
    if (!profile?.user?.company) {
      $('management-members-note').textContent = profile?.organization
        ? `The administrators of ${profile.organization.name} decide who is a member and what each may do.`
        : 'Your personal workspace belongs to you. Use Workspaces to open an organization.';
      return;
    }
    if (!can('manageMembers')) {
      $('management-members-note').textContent =
        'Ask an administrator to change organization access.';
      return;
    }
    const members = Array.isArray(state.access.members) ? state.access.members : [];
    $('management-members-note').textContent =
      'All organization members are listed, including people who have not opened this workspace yet. Changes apply to their next request.';
    list.append(node('h3', '', `Organization members (${members.length})`));
    for (const member of members) {
      const row = node('div', 'management-member');
      const info = node('div');
      info.append(
        node('strong', '', member.displayName || member.email || 'Organization member'),
        node('span', 'small subtle', member.email || member.subject || member.userId),
      );
      if (member.blocked)
        info.append(
          node(
            'span',
            'small subtle',
            'Access removed. Restore access explicitly to let this member return.',
          ),
        );
      const select = node('select');
      select.setAttribute(
        'aria-label',
        `Role for ${member.displayName || member.email || member.subject || member.userId}`,
      );
      select.append(
        ...(state.access.roles || ['administrator', 'analyst', 'viewer']).map(role =>
          option(role, role),
        ),
      );
      select.value = member.role;
      const save = button(member.blocked ? 'Restore access' : 'Save role', async b => {
        b.disabled = true;
        try {
          const target = member.subject ? { subject: member.subject } : { userId: member.userId };
          await api('/api/access/members', {
            method: 'POST',
            body: { ...target, role: select.value },
          });
          await loadAccess();
          toast('Member role updated.');
        } catch (error) {
          $('management-access-error').textContent = error.message;
          b.disabled = false;
        }
      });
      row.append(info, select, save);
      if (member.subject)
        row.append(
          button('Remove access', async b => {
            if (
              !confirm(
                `Remove ${member.displayName || member.email || 'this member'} from ${profile.user.company.name}? They will lose access to this organization.`,
              )
            )
              return;
            b.disabled = true;
            try {
              const result = await api(
                `/api/access/members/${encodeURIComponent(member.subject)}`,
                { method: 'DELETE' },
              );
              if (result.signedOut) {
                location.replace('/login');
                return;
              }
              await loadAccess();
              toast('Organization access removed.');
            } catch (error) {
              $('management-access-error').textContent = error.message;
              b.disabled = false;
            }
          }),
        );
      list.append(row);
    }
    renderInvitations(list);
  }
  // Names for the sign-in providers an invitation can be claimed with; anything else is SSO.
  const PROVIDERS = { github: 'GitHub', apple: 'Apple' };
  // Each invitation list load counts up, so an answer that a later render replaced is ignored.
  let invitationsVersion = 0;
  function renderInviteMember(list, refresh) {
    const form = node('form', 'management-invite-member');
    form.setAttribute('aria-label', 'Invite a member');
    const heading = node('h3', '', 'Invite a member');
    const help = node(
      'p',
      'small subtle',
      "We'll email an invitation from support@threatlint.dev. They can join with GitHub, Apple or your single sign-on. If the account they use has a different email address, you'll be asked to approve it.",
    );
    const label = node('label', '', 'Email address');
    const email = node('input');
    email.type = 'email';
    email.required = true;
    email.maxLength = 254;
    email.autocomplete = 'off';
    label.append(email);
    const role = node('select');
    role.setAttribute('aria-label', 'Role for the invited member');
    role.append(...(state.access.roles || []).map(value => option(value, value)));
    role.value = 'viewer';
    const send = button(
      'Send invitation',
      async b => {
        if (!email.reportValidity()) return;
        const value = email.value.trim();
        b.disabled = true;
        $('management-access-error').textContent = '';
        try {
          await api('/api/access/invitations', {
            method: 'POST',
            body: { email: value, role: role.value },
          });
          email.value = '';
          toast(`Invitation sent to ${value}.`);
          refresh();
        } catch (error) {
          $('management-access-error').textContent = error.message;
        } finally {
          b.disabled = false;
        }
      },
      'button primary small-button',
    );
    form.addEventListener('submit', event => {
      event.preventDefault();
      send.click();
    });
    const controls = node('div', 'management-actions');
    controls.append(role, send);
    form.append(heading, help, label, controls);
    list.append(form);
  }
  /** The account that opened an invitation link, as the administrator is asked to approve it. */
  function claimant(claimedBy) {
    const provider = PROVIDERS[claimedBy?.provider] || 'SSO';
    const name = claimedBy?.displayName ? ` (${claimedBy.displayName})` : '';
    return `Accepted by ${provider} account ${claimedBy?.email || 'no email'}${name}`;
  }
  function renderInvitation(item, refresh) {
    const row = node('div', 'management-invitation');
    const info = node('div');
    info.append(
      node('strong', '', item.email),
      node(
        'span',
        'small subtle',
        `${item.role} · Expires ${new Date(item.expiresAt).toLocaleDateString()}`,
      ),
    );
    const failed = (b, error) => {
      $('management-access-error').textContent = error.message;
      b.disabled = false;
    };
    const path = `/api/access/invitations/${encodeURIComponent(item.id)}`;
    if (item.status === 'awaiting_approval') {
      info.append(node('span', 'small subtle', claimant(item.claimedBy)));
      if (item.claimedBy?.email && item.claimedBy.emailVerified !== true)
        info.append(node('span', 'small subtle', 'This email address is not verified.'));
      if (item.claimedBy?.previouslyRemoved === true)
        info.append(
          node(
            'span',
            'small subtle',
            'This account was removed before. Approving it restores its access.',
          ),
        );
      const subject = { subject: item.claimedBy?.subject };
      row.append(
        info,
        button(
          'Approve',
          async b => {
            b.disabled = true;
            try {
              await api(`${path}/approve`, { method: 'POST', body: subject });
              toast('Account approved. It has joined this organization.');
              await loadAccess();
            } catch (error) {
              failed(b, error);
            }
          },
          'button primary small-button',
        ),
        button('Decline', async b => {
          if (
            !confirm(
              `Decline this account for ${item.email}? The invitation will stop working and they won't get access.`,
            )
          )
            return;
          b.disabled = true;
          try {
            await api(`${path}/decline`, { method: 'POST', body: subject });
            toast('Invitation declined.');
            refresh();
          } catch (error) {
            failed(b, error);
          }
        }),
      );
      return row;
    }
    info.append(node('span', 'small subtle', 'Waiting for them to accept.'));
    row.append(
      info,
      button('Resend', async b => {
        b.disabled = true;
        try {
          await api(`${path}/resend`, { method: 'POST' });
          toast(`Invitation sent again to ${item.email}.`);
          refresh();
        } catch (error) {
          failed(b, error);
        }
      }),
      button('Revoke', async b => {
        if (
          !confirm(
            `Revoke the invitation to ${item.email}? The link in their email will stop working.`,
          )
        )
          return;
        b.disabled = true;
        try {
          await api(path, { method: 'DELETE' });
          toast('Invitation revoked.');
          refresh();
        } catch (error) {
          failed(b, error);
        }
      }),
    );
    return row;
  }
  function renderInvitations(list) {
    const section = node('section', 'management-invitations');
    section.setAttribute('aria-label', 'Pending invitations');
    const rows = node('div');
    const note = node('p', 'small subtle', 'Loading invitations…');
    note.setAttribute('role', 'status');
    section.append(node('h3', '', 'Pending invitations'), note, rows);
    async function refresh() {
      const current = ++invitationsVersion;
      try {
        const result = await api('/api/access/invitations');
        if (current !== invitationsVersion) return;
        const items = Array.isArray(result.invitations) ? result.invitations : [];
        rows.replaceChildren(...items.map(item => renderInvitation(item, refresh)));
        note.textContent = items.length ? '' : 'No pending invitations.';
      } catch (error) {
        if (current !== invitationsVersion) return;
        note.textContent = '';
        $('management-access-error').textContent = error.message;
      }
    }
    renderInviteMember(list, refresh);
    list.append(section);
    void refresh();
  }
  return { can, applyAccess, loadAccess };
};

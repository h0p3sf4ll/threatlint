'use strict';

// The access part of the Management page: roles, members and the page gating. management.js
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
  refreshPullControls,
}) {
  function can(permission) {
    return state.access?.permissions?.[permission] === true;
  }
  function applyAccess() {
    for (const item of document.querySelectorAll('[data-management-admin]'))
      item.disabled = !can('manageSettings');
    for (const item of document.querySelectorAll('[data-management-write]'))
      item.disabled = !can('manageFindings');
    for (const form of document.querySelectorAll(
      '.settings-sections > form, #integration-connect-body > form',
    )) {
      const allowed = form.id === 'settings-form' ? can('review') : can('manageSettings');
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
      : 'Viewer access can read these settings. Ask an administrator to change organization configuration.';
    const company = profile?.user?.company;
    $('management-scope').textContent = company
      ? `Shared with ${company.name}. Administrators manage connections; analysts can work with findings.`
      : 'Connections are saved in your workspace. Add separate named connections for each team or account.';
    $('management-access-scope').textContent = company
      ? `Roles apply within ${company.name}. Access is enforced by the server.`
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
      $('management-members-note').textContent =
        'Your personal workspace belongs to you. Use Workspaces to open an organization.';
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
    renderAddMember(list);
  }
  function renderAddMember(list) {
    const form = node('form', 'management-add-member');
    form.setAttribute('aria-label', 'Add an organization member');
    const heading = node('h3', '', 'Add a member');
    const help = node(
      'p',
      'small subtle',
      'Enter the email they use to sign in to Threatlint. They must sign in once before you can add them. Choose the correct sign-in account if more than one is listed.',
    );
    const label = node('label', '', 'Member email');
    const email = node('input');
    email.type = 'email';
    email.required = true;
    email.maxLength = 254;
    email.autocomplete = 'off';
    label.append(email);
    const choices = node('select');
    choices.setAttribute('aria-label', 'Sign-in account to add');
    choices.hidden = true;
    const role = node('select');
    role.setAttribute('aria-label', 'New member role');
    role.append(...(state.access.roles || []).map(value => option(value, value)));
    role.value = 'analyst';
    const resultNote = node('p', 'small subtle');
    resultNote.setAttribute('role', 'status');
    let candidates = new Set(),
      version = 0;
    const add = button(
      'Add member',
      async b => {
        if (!candidates.has(choices.value)) return;
        b.disabled = true;
        try {
          await api('/api/access/members', {
            method: 'POST',
            body: { subject: choices.value, role: role.value },
          });
          await loadAccess();
          toast('Member added to this organization.');
        } catch (error) {
          $('management-access-error').textContent = error.message;
          b.disabled = false;
        }
      },
      'button primary small-button',
    );
    add.disabled = true;
    const find = button('Find account', async b => {
      if (!email.reportValidity()) return;
      const current = ++version,
        value = email.value.trim();
      b.disabled = true;
      add.disabled = true;
      choices.hidden = true;
      candidates = new Set();
      resultNote.textContent = 'Checking sign-in accounts…';
      $('management-access-error').textContent = '';
      try {
        const result = await api(`/api/access/candidates?email=${encodeURIComponent(value)}`);
        if (current !== version) return;
        const users = Array.isArray(result.users) ? result.users : [];
        choices.replaceChildren(
          ...(users.length > 1 ? [option('', 'Choose a sign-in account')] : []),
          ...users.map(user =>
            option(user.subject, `${user.displayName || user.email} · ${user.provider || 'SSO'}`),
          ),
        );
        candidates = new Set(users.map(user => user.subject));
        choices.hidden = users.length === 0;
        add.disabled = !candidates.has(choices.value);
        resultNote.textContent = users.length
          ? 'Select the account and access level, then add the member.'
          : 'No sign-in account found. Ask them to sign in to Threatlint first, then try again.';
      } catch (error) {
        if (current === version) {
          resultNote.textContent = '';
          $('management-access-error').textContent = error.message;
        }
      } finally {
        b.disabled = false;
      }
    });
    email.addEventListener('input', () => {
      version++;
      candidates.clear();
      choices.hidden = true;
      add.disabled = true;
      resultNote.textContent = '';
    });
    choices.addEventListener('change', () => {
      add.disabled = !candidates.has(choices.value);
    });
    form.addEventListener('submit', event => {
      event.preventDefault();
      find.click();
    });
    const controls = node('div', 'management-actions');
    controls.append(find, choices, role, add);
    form.append(heading, help, label, controls, resultNote);
    list.append(form);
  }
  return { can, applyAccess, loadAccess };
};

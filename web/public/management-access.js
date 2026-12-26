'use strict';

// The access part of the Management page: the person's own role and the page gating. The members and
// invitations are management-members.js, and the connection to a GitHub organization is
// management-github-access.js: showMembers() draws both after every answer. management.js
// calls createAccessPanel once and passes, by name, every page global and helper these
// functions use; no browser global but window is defined here (see eslint.config.cjs). can()
// stays false until /api/access answers.
(window.ThreatlintManagement ||= {}).createAccessPanel = function createAccessPanel({
  $,
  document,
  profile,
  state,
  api,
  node,
  noTickets,
  refreshPullControls,
  showMembers,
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
      '.settings-sections > form, #settings-form, #integration-connect-body > form',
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
  // The one reason line of the section. What a step says stays until the next step, or until a load
  // that began after it: the answer to an earlier load neither clears it nor writes over it.
  let steps = 0;
  let standing = 0;
  const write = message => {
    $('management-access-error').textContent = message;
  };
  const reason = {
    step(message) {
      standing = message ? ++steps : 0;
      write(message);
    },
    /** What a load passes to load() with its answer. */
    began: () => steps,
    load(message, began) {
      if (standing > began) return;
      standing = 0;
      write(message);
    },
  };
  async function loadAccess() {
    const began = reason.began();
    try {
      state.access = await api('/api/access');
      applyAccess();
      reason.load('', began);
      showMembers(began);
    } catch (error) {
      reason.load(error.message, began);
    }
  }
  return { can, applyAccess, loadAccess, reason };
};

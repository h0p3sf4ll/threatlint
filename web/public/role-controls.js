'use strict';

// What the person's role may not do is not offered: a control that starts or changes something carries
// data-needs with the permission it takes (lib/permissions.cjs), and the style sheet hides it while the
// page's body says that this permission is missing. One line at the top gives the server's reason. The
// server refuses the same things whatever the page shows. Controls that a script makes set data-needs
// themselves; the ones in index.html are named here, and whole parts for starting work carry it there.
(() => {
  const CONTROLS = {
    review: [
      'choose-repo',
      'onboarding-repo',
      'browse-agents',
      'attach-findings',
      'add-design-inputs',
      'start-run',
      'security-scan-start',
      'twoshell-start',
      'chain-submit',
      'scm-add-connection',
      'scm-refresh-connections',
      'scm-connect',
      'scm-checkout',
      'runtime-start',
      'runtime-ask',
      'runtime-review-evidence',
      'chat-new',
      'chat-send',
      'dashboard-new',
      'dashboard-duplicate',
      'dashboard-edit',
      'avit-aggregate-submit',
      'review-sets-new',
      'fpreview-start',
      'scanimport-start',
      'scanimport-upload-retry',
      'scanimport-post',
      'scanimport-post-dojo',
      'scanimport-post-sonar',
      'discover-models',
      'codex-sign-in',
      'report-ask',
      'report-attach-review',
    ],
    manageFindings: ['intelligence-resolve-selected', 'report-resolve-selected'],
    manageSettings: ['scm-github-app-settings', 'aws-setup-save'],
  };

  function explain(text) {
    const line = document.createElement('p');
    line.id = 'role-line';
    line.className = 'role-line';
    line.setAttribute('role', 'status');
    line.textContent = text;
    document.getElementById('main')?.prepend(line);
  }

  function apply(profile) {
    for (const [permission, ids] of Object.entries(CONTROLS))
      for (const id of ids) {
        const control = document.getElementById(id);
        if (control) control.dataset.needs = permission;
      }
    for (const permission of Object.keys(CONTROLS))
      document.body.classList.toggle(
        `without-${permission}`,
        profile.permissions?.[permission] !== true,
      );
    if (profile.explanation) explain(profile.explanation);
  }

  window.ThreatlintProfile?.ready.then(
    () => apply(window.ThreatlintProfile),
    () => {}, // app.js says that the profile could not be loaded.
  );
})();

'use strict';

// The desktop's first script, and the only one that is not deferred: it runs before the page is
// drawn. The desktop opens on its login page (shared-library.js) while nobody is signed in, which is
// known only once the local server has answered, so until then nothing of the Workbench shows
// (login.css, html[data-starting]) and the launch splash stays up. shared-library.js takes the
// attribute off; the timer does if it never gets there, so a failure never leaves an empty window.
// A window whose person chose to continue without signing in starts as it always did.
(() => {
  const UNCOVER_MS = 10_000;
  if (!window.threatlintDesktop) return;
  try {
    if (window.sessionStorage.getItem('threatlint.login-continued') === '1') return;
  } catch {
    /* the login page is offered again */
  }
  const root = document.documentElement;
  root.setAttribute('data-starting', '');
  setTimeout(() => root.removeAttribute('data-starting'), UNCOVER_MS);
})();

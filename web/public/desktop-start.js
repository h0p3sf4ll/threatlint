'use strict';

// The desktop's first script, and the only one that is not deferred: it runs before the page is
// drawn. The desktop opens on its login page (shared-library.js) while nobody is signed in, which is
// known only once the local server has answered, so until then nothing of the Workbench shows
// (login.css, html[data-starting]) and the launch splash stays up. shared-library.js takes the
// attribute off; the timer does if it never gets there. It then opens the login page with what
// happened, so a failure leaves neither an empty window nor the Workbench of somebody not signed in.
(() => {
  const UNCOVER_MS = 10_000;
  const UNKNOWN =
    'Threatlint could not check whether you are signed in. Quit Threatlint and open it again.';
  if (!window.threatlintDesktop) return;
  const root = document.documentElement;
  root.setAttribute('data-starting', '');
  setTimeout(() => {
    if (!root.hasAttribute('data-starting')) return;
    root.removeAttribute('data-starting');
    const login = document.getElementById('desktop-login');
    if (!login || login.open) return;
    document.getElementById('desktop-login-error').textContent = UNKNOWN;
    login.showModal();
  }, UNCOVER_MS);
})();

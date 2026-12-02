'use strict';

// The Workbench shell's false-positive actions: scanner tuning and the dialog that closes an AVIT
// and ignores Semgrep matches. app.js creates it with env and the shell names it needs.
(createFalsePositives => {
  window.ThreatlintWorkbenchFalsePositives = Object.freeze({ createFalsePositives });
})(function createFalsePositives(env, shell) {
  return {};
});

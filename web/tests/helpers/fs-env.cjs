'use strict';

/**
 * Per-test temporary directories and environment variables, undone when the test ends. Shared by the
 * server-core, scan-intake and runtime-insights invariants.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

/** A new directory under the system temporary directory, removed when the test ends. */
function temporaryDirectory(t, prefix) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  return root;
}

/** Sets each environment variable in values (undefined deletes it), restored when the test ends. */
function withEnvironment(t, values) {
  const previous = Object.fromEntries(Object.keys(values).map(name => [name, process.env[name]]));
  const apply = entries => {
    for (const [name, value] of Object.entries(entries)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  };
  apply(values);
  t.after(() => apply(previous));
}

/** The variables that make folder the user's profile (os.homedir(), and lib/private-folder.cjs). */
const profileEnvironment = folder => ({
  HOME: folder,
  USERPROFILE: folder,
  APPDATA: undefined,
  LOCALAPPDATA: undefined,
});

module.exports = { profileEnvironment, temporaryDirectory, withEnvironment };

'use strict';

/**
 * The saved-source routes of web/lib/routes/sources.cjs without a server: registerSourceRoutes on a fake app, with
 * a fake threatlint CLI and a recording source manager. The GitHub App settings are read from a private, empty
 * THREATLINT_HOME with the GitHub App variables unset, so the developer's real home is never read.
 *
 *   const routes = savedTokenRoutes(t, { status: { bitbucket: [...targets], gitlab: [...] }, tokens: {...} });
 *   const rows = await routes.facade.list();
 *   routes.commands  // every CLI argv, joined with spaces, in call order
 *   routes.connects  // every scm.connect input, tokens included, in call order
 *
 * options.managedSources yields Integrations rows; options.connect(input) answers scm.connect (default: refused),
 * and a session it returns is listed until disconnected. options.githubApp mints the installation tokens of a GitHub
 * App (default: there is none), and options.ownSources() says whether what is saved here may be used.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const GITHUB_APP_ENV = [
  'THREATLINT_GITHUB_APP_ID',
  'THREATLINT_GITHUB_APP_INSTALLATION_ID',
  'THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE',
  'THREATLINT_GITHUB_APP_PRIVATE_KEY',
  'THREATLINT_GITHUB_API_URL',
];

function privateHome(t) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-saved-tokens-'));
  const names = ['THREATLINT_HOME', ...GITHUB_APP_ENV];
  const saved = Object.fromEntries(names.map(name => [name, process.env[name]]));
  for (const name of GITHUB_APP_ENV) delete process.env[name];
  process.env.THREATLINT_HOME = home;
  t.after(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fs.rmSync(home, { recursive: true, force: true });
  });
  return home;
}

/**
 * status: { <command>: targets[] } answered by `<command> status --json` (a command without an entry fails).
 * tokens: { '<argv joined>': token } answered by `<command> token ...` (anything else: no saved token).
 */
function savedTokenRoutes(t, options = {}) {
  privateHome(t);
  const registerSourceRoutes =
    options.registerSourceRoutes || require('../../lib/routes/sources.cjs').registerSourceRoutes;
  const commands = [];
  const connects = [];
  const status = options.status || {};
  const tokens = options.tokens || {};
  const cli = async args => {
    const command = args.join(' ');
    commands.push(command);
    if (args[1] === 'status' && Object.hasOwn(status, args[0]))
      return { code: 0, stdout: JSON.stringify({ targets: status[args[0]] }), stderr: '' };
    if (Object.hasOwn(tokens, command)) return { code: 0, stdout: tokens[command], stderr: '' };
    return { code: 1, stdout: '', stderr: 'ERROR: none' };
  };
  const sessions = [];
  const scm = {
    list: () => [...sessions],
    connect: async input => {
      connects.push(input);
      if (!options.connect)
        throw Object.assign(new Error('synthetic refusal'), { code: 'SCM_PROVIDER_FAILED' });
      const session = await options.connect(input);
      sessions.push(session);
      return session;
    },
    disconnect: id => {
      const index = sessions.findIndex(item => item.id === id);
      if (index >= 0) sessions.splice(index, 1);
      return true;
    },
  };
  const routes = [];
  const app = {};
  for (const method of ['get', 'post', 'delete'])
    app[method] = (route, handler) => routes.push({ method, route, handler });
  const githubApp = options.githubApp || {
    installationToken: async () => {
      throw new Error('no GitHub App in this test');
    },
    clearTokens() {},
  };
  const facade = registerSourceRoutes(app, {
    store: {},
    scm,
    integrations: { threatlintCli: cli, githubApp, managedSources: options.managedSources },
    ownSources: options.ownSources,
  });
  return { facade, commands, connects, routes };
}

module.exports = { savedTokenRoutes };

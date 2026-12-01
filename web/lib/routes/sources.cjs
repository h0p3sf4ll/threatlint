'use strict';

/** Source code managers: session-only tokens, read-only discovery, and checkout into a workspace. */

const { SOURCE_MANAGER_CAPABILITIES } = require('../scm.cjs');
const { handle, HttpError } = require('../http.cjs');
const githubAppModule = require('../github-app.cjs');
const { publicAdoStatus } = require('../ado-settings.cjs');

// A failed saved-PAT connection is retried at most this often, so a bad PAT does not hit Azure DevOps on every refresh.
const SAVED_RETRY_MS = 60_000;
const SHARED_REFRESH_MS = 5 * 60_000;
const SAVED_TOKEN_NAMES = {
  bitbucket: 'Bitbucket',
  'bitbucket-server': 'Bitbucket Data Center',
  gitlab: 'GitLab',
};
/** A status row's https base URL as a target, or none. */
function httpsTarget(provider, baseUrl) {
  if (typeof baseUrl !== 'string' || baseUrl.length > 512) return [];
  try {
    const url = new URL(baseUrl);
    if (url.protocol === 'https:')
      return [{ provider, account: url.host.toLowerCase(), host: url.host, baseUrl }];
  } catch {
    /* ignore a malformed record */
  }
  return [];
}
/** A Bitbucket Cloud status row as a target, or none. */
function workspaceTarget(item) {
  if (
    typeof item.workspace !== 'string' ||
    !/^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/.test(item.workspace)
  )
    return [];
  const email = typeof item.email === 'string' && item.email.length <= 254 ? item.email : undefined;
  return [
    {
      provider: 'bitbucket',
      account: item.workspace.toLowerCase(),
      host: 'bitbucket.org',
      workspace: item.workspace,
      email,
    },
  ];
}
// Each saved-token CLI command, in the order its status runs, and the providers it may report: how a status row
// becomes a target, and how that target's token is read (`<command> token ...`) and connected. A command missing
// here is never asked, and a row whose provider its own command does not list is skipped, so no row ever reads
// another command's token or reaches the source manager. Every provider here also has a SAVED_TOKEN_NAMES label.
const SAVED_TOKEN_COMMANDS = Object.freeze({
  __proto__: null,
  bitbucket: Object.freeze({
    __proto__: null,
    bitbucket: Object.freeze({
      target: workspaceTarget,
      tokenArgs: target => ['--workspace', target.workspace],
      connectInput: (target, token) => ({
        provider: 'bitbucket',
        token,
        organization: target.workspace,
        ...(target.email ? { email: target.email } : {}),
      }),
    }),
    'bitbucket-server': Object.freeze({
      target: item => httpsTarget('bitbucket-server', item.baseUrl),
      tokenArgs: target => ['--base-url', target.baseUrl],
      connectInput: (target, token) => ({
        provider: 'bitbucket-server',
        token,
        baseUrl: target.baseUrl,
      }),
    }),
  }),
  gitlab: Object.freeze({
    __proto__: null,
    gitlab: Object.freeze({
      target: item => httpsTarget('gitlab', item.baseUrl),
      tokenArgs: target => ['--base-url', target.baseUrl],
      connectInput: (target, token) => ({ provider: 'gitlab', token, baseUrl: target.baseUrl }),
    }),
  }),
});

function registerSourceRoutes(app, { store, scm, integrations = {} }) {
  const cli = (...args) =>
    (integrations.threatlintCli || require('../avit-batch.cjs').runCli)(...args);
  const failedAt = new Map();
  let connecting = null;
  // GitHub App (Settings → GitHub, or `threatlint github login`): installation tokens are minted here, held only by
  // the source manager, replaced before they expire, and never returned to the browser.
  const githubApp =
    integrations.githubApp ||
    githubAppModule.createGitHubApp(
      integrations.fetchImpl ? { fetch: integrations.fetchImpl } : {},
    );
  let appConnection = null,
    appFailedAt = 0;
  let appConnecting = null;
  function dropAppConnection() {
    if (appConnection) scm.disconnect(appConnection.id);
    appConnection = null;
    appFailedAt = 0;
  }
  async function connectApp() {
    const config = githubAppModule.readConfig();
    if (!config) {
      dropAppConnection();
      return;
    }
    // The source manager is github.com-only; a GitHub Enterprise App still serves the CLI.
    try {
      if (githubAppModule.validateApiUrl(config.apiUrl) !== githubAppModule.DEFAULT_API_URL) return;
    } catch {
      return;
    }
    const live = appConnection && scm.list().some(item => item.id === appConnection.id);
    if (live && appConnection.expiresAt - 5 * 60_000 > Date.now()) return;
    if (Date.now() - appFailedAt < SAVED_RETRY_MS) return;
    try {
      const { token, expiresAt } = await githubApp.installationToken(config);
      const preserving = live && typeof scm.refreshCredential === 'function';
      const connected = preserving
        ? await scm.refreshCredential(appConnection.id, { token })
        : await scm.connect({ provider: 'github', token });
      if (appConnection && !preserving) scm.disconnect(appConnection.id);
      appConnection = { id: connected.id, expiresAt };
      appFailedAt = 0;
      appFailure = '';
    } catch (error) {
      appFailedAt = Date.now();
      appFailure = failureReason(error, 'installation token could not be minted');
    }
  }
  // Azure DevOps organizations with a PAT saved in Settings, surfaced by the last connectSaved() pass, and why
  // each saved source last failed. Reasons are fixed phrases chosen here, never provider or token text.
  let savedAzureOrgs = [];
  let adoFingerprint = null,
    sharedAdo = false;
  const azureConnections = new Map();
  const failureReasons = new Map();
  let appFailure = '';
  function failureReason(error, fallback) {
    return (
      {
        SCM_AUTHORIZATION_FAILED: 'credential rejected or expired',
        SCM_TIMEOUT: 'provider timed out',
        SCM_LIMIT: 'connection limit reached',
      }[error?.code] || fallback
    );
  }
  function connectionsView() {
    const list = scm.list();
    const live = list.map(item =>
      appConnection && item.id === appConnection.id
        ? { ...item, label: `GitHub App · ${item.account}`, source: 'GitHub App', connected: true }
        : {
            ...item,
            ...(item.provider === 'azure-devops' && sharedAdo
              ? { source: 'AWS Parameter Store (service account)' }
              : {}),
            connected: true,
          },
    );
    // A saved source that is configured but could not be connected (expired/invalid PAT, mint failure) stays
    // visible as connected:false, so nothing a user set up silently disappears from the list.
    const liveAzure = new Set(
      live.filter(item => item.provider === 'azure-devops').map(item => item.account),
    );
    const degraded = [];
    for (const organization of savedAzureOrgs) {
      const account = organization.toLowerCase();
      if (liveAzure.has(account)) continue;
      degraded.push({
        id: `saved:azure-devops:${account}`,
        provider: 'azure-devops',
        account,
        label: `Azure DevOps · ${account}`,
        host: 'dev.azure.com',
        source: sharedAdo ? 'AWS Parameter Store (service account)' : 'Saved PAT',
        connected: false,
        reason: failureReasons.get(account) || 'not connected yet',
      });
    }
    for (const target of savedTokens) {
      if (
        live.some(
          item =>
            item.provider === target.provider && item.account.toLowerCase() === target.account,
        )
      )
        continue;
      degraded.push({
        id: `saved:${target.provider}:${target.account}`,
        provider: target.provider,
        account: target.account,
        label: `${SAVED_TOKEN_NAMES[target.provider]} · ${target.account}`,
        host: target.host,
        source: 'Saved token',
        connected: false,
        reason: failureReasons.get(`${target.provider}:${target.account}`) || 'not connected yet',
      });
    }
    const appLive = appConnection && list.some(item => item.id === appConnection.id);
    if (!appLive) {
      const config = githubAppModule.readConfig();
      let cloudApp = false;
      if (config) {
        try {
          cloudApp =
            githubAppModule.validateApiUrl(config.apiUrl) === githubAppModule.DEFAULT_API_URL;
        } catch {
          cloudApp = false;
        }
      }
      if (cloudApp)
        degraded.push({
          id: 'saved:github-app',
          provider: 'github',
          account: 'GitHub App',
          label: 'GitHub App',
          host: 'github.com',
          source: 'GitHub App',
          connected: false,
          reason: appFailure || 'not connected yet',
        });
    }
    return [...live, ...degraded];
  }
  // Azure DevOps organizations with a PAT saved in Settings (or `threatlint ado login`) connect without retyping it.
  // The PAT is read from the CLI over a pipe, held only by the source manager, and never returned.
  async function connectSaved() {
    await connectApp();
    const status = await cli(['ado', 'status', '--json']);
    if (status.code !== 0)
      throw new HttpError('Azure DevOps credential settings could not be read.', 503);
    const metadata = publicAdoStatus(status.stdout);
    const saved = metadata.organizations.map(item => item.name);
    const fingerprint = JSON.stringify([metadata.serviceAccount, metadata.organizations]);
    sharedAdo = !!metadata.serviceAccount.parameter;
    if (adoFingerprint !== null && adoFingerprint !== fingerprint) {
      for (const connection of scm.list().filter(item => item.provider === 'azure-devops'))
        scm.disconnect(connection.id);
      azureConnections.clear();
      failedAt.clear();
      failureReasons.clear();
    }
    adoFingerprint = fingerprint;
    savedAzureOrgs = saved;
    // Once the shared source is configured, discard personal or stale cached sessions before resolving it.
    if (sharedAdo)
      for (const connection of scm.list().filter(item => item.provider === 'azure-devops')) {
        const current = azureConnections.get(connection.account.toLowerCase());
        if (
          !current ||
          current.id !== connection.id ||
          Date.now() - current.connectedAt >= SHARED_REFRESH_MS
        ) {
          scm.disconnect(connection.id);
          azureConnections.delete(connection.account.toLowerCase());
        }
      }
    const live = new Set(
      scm
        .list()
        .filter(item => item.provider === 'azure-devops')
        .map(item => item.account.toLowerCase()),
    );
    for (const organization of saved) {
      if (
        live.has(organization.toLowerCase()) ||
        Date.now() - (failedAt.get(organization) || 0) < SAVED_RETRY_MS
      )
        continue;
      const token = await cli(['ado', 'token', '--organization', organization]);
      const account = organization.toLowerCase();
      try {
        if (token.code !== 0)
          throw Object.assign(new Error('no saved PAT'), { code: 'SAVED_PAT_UNREADABLE' });
        const connection = await scm.connect({
          provider: 'azure-devops',
          token: token.stdout.trim(),
          organization,
        });
        azureConnections.set(account, {
          id:
            connection.id ||
            scm
              .list()
              .find(
                item => item.provider === 'azure-devops' && item.account.toLowerCase() === account,
              )?.id,
          connectedAt: Date.now(),
        });
        failedAt.delete(organization);
        failureReasons.delete(account);
      } catch (error) {
        failedAt.set(organization, Date.now());
        failureReasons.set(
          account,
          error.code === 'SAVED_PAT_UNREADABLE'
            ? sharedAdo
              ? 'service-account PAT could not be read'
              : 'saved PAT could not be read'
            : failureReason(error, 'provider unreachable'),
        );
      }
    }
    await connectSavedTokens();
  }
  // Bitbucket workspaces and servers saved with `threatlint bitbucket login`, and GitLab instances saved with
  // `threatlint gitlab login`, connect the same way: the token is read over a pipe, held only by the source manager,
  // and never returned. An older CLI without the command is skipped.
  let savedTokens = [];
  function savedTargets(stdout, owned) {
    let parsed;
    try {
      parsed = JSON.parse(stdout);
    } catch {
      return [];
    }
    const targets = Array.isArray(parsed?.targets) ? parsed.targets.slice(0, 16) : [];
    return targets.flatMap(item =>
      typeof item?.provider === 'string' && Object.hasOwn(owned, item.provider)
        ? owned[item.provider].target(item)
        : [],
    );
  }
  async function savedStatus(command) {
    let status;
    try {
      status = await cli([command, 'status', '--json']);
    } catch {
      status = null;
    }
    return status?.code === 0 ? savedTargets(status.stdout, SAVED_TOKEN_COMMANDS[command]) : [];
  }
  async function connectSavedTokens() {
    const found = [];
    for (const command of Object.keys(SAVED_TOKEN_COMMANDS))
      for (const target of await savedStatus(command)) found.push({ command, target });
    savedTokens = found.map(item => item.target);
    for (const { command, target } of found) {
      const source = SAVED_TOKEN_COMMANDS[command][target.provider];
      const key = `${target.provider}:${target.account}`;
      const live = scm
        .list()
        .some(
          item =>
            item.provider === target.provider && item.account.toLowerCase() === target.account,
        );
      if (live || Date.now() - (failedAt.get(key) || 0) < SAVED_RETRY_MS) continue;
      try {
        const token = await cli([command, 'token', ...source.tokenArgs(target)]);
        if (token.code !== 0)
          throw Object.assign(new Error('no saved token'), { code: 'SAVED_TOKEN_UNREADABLE' });
        await scm.connect(source.connectInput(target, token.stdout.trim()));
        failedAt.delete(key);
        failureReasons.delete(key);
      } catch (error) {
        failedAt.set(key, Date.now());
        failureReasons.set(
          key,
          error.code === 'SAVED_TOKEN_UNREADABLE'
            ? 'saved token could not be read'
            : error.code === 'SCM_PRIVATE_HOST'
              ? 'server is on a private network this deployment does not allow'
              : failureReason(error, 'provider unreachable'),
        );
      }
    }
  }
  app.get('/api/scm/providers', (_req, res) => res.json(SOURCE_MANAGER_CAPABILITIES));
  async function currentConnection(id) {
    const previous = scm.list().find(item => item.id === id);
    if (previous?.provider === 'github' && appConnection?.id === id) {
      appConnecting ||= connectApp().finally(() => {
        appConnecting = null;
      });
      await appConnecting;
      if (!appConnection || appConnection.expiresAt <= Date.now())
        throw Object.assign(
          new HttpError(
            'The saved GitHub App credential could not be refreshed. Retry or check its settings.',
            503,
          ),
          { code: 'SCM_SAVED_CREDENTIAL_UNAVAILABLE' },
        );
      if (appConnection.id !== id)
        throw Object.assign(
          new HttpError(
            'GitHub App credentials were refreshed. Refresh Connected accounts and select the repository again.',
            409,
          ),
          { code: 'SCM_CREDENTIALS_REFRESHED' },
        );
      return id;
    }
    if (previous?.provider !== 'azure-devops') return id;
    connecting ||= connectSaved().finally(() => {
      connecting = null;
    });
    await connecting;
    const current = scm
      .list()
      .find(
        item =>
          item.provider === 'azure-devops' &&
          item.account.toLowerCase() === previous.account.toLowerCase(),
      );
    if (!current)
      throw new HttpError(
        'The Azure DevOps credential source is unavailable. Refresh Connected accounts after correcting its settings.',
        503,
      );
    if (current.id !== id)
      throw new HttpError(
        'Azure DevOps credentials were refreshed. Refresh Connected accounts and select the repository again.',
        409,
      );
    return current.id;
  }
  async function list() {
    connecting ||= connectSaved().finally(() => {
      connecting = null;
    });
    await connecting;
    return connectionsView();
  }
  async function reconnect({ provider } = {}) {
    if (provider !== 'github') throw new HttpError('Choose the saved GitHub App to reconnect.');
    if (connecting) await connecting;
    appFailedAt = 0;
    if (appConnection) appConnection.expiresAt = 0;
    githubApp.clearTokens?.();
    connecting = connectSaved().finally(() => {
      connecting = null;
    });
    await connecting;
    return connectionsView();
  }
  app.get('/api/scm/connections', handle(list, { fallback: 'Connections unavailable' }));
  app.post(
    '/api/scm/reconnect',
    handle(req => reconnect(req.body), { fallback: 'The saved GitHub App could not reconnect' }),
  );
  // Settings → GitHub. GET and POST return only which values are set, never the key or a token.
  app.get(
    '/api/github/settings',
    handle(() => githubApp.publicStatus()),
  );
  app.post(
    '/api/github/settings',
    handle(async req => {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const result = await githubApp.save({
        appId: body.appId,
        installationId: body.installationId,
        privateKeyFile: body.privateKeyFile,
        apiUrl: body.apiUrl,
      });
      dropAppConnection();
      return result;
    }),
  );
  app.delete(
    '/api/github/settings',
    handle(() => {
      githubApp.clear();
      dropAppConnection();
      return githubApp.publicStatus();
    }),
  );
  async function connect(input = {}) {
    if (input.provider === 'azure-devops') {
      const status = await cli(['ado', 'status', '--json']);
      if (status.code !== 0)
        throw new HttpError('Azure DevOps credential settings could not be read.', 503);
      if (publicAdoStatus(status.stdout).serviceAccount.parameter)
        throw new HttpError(
          'Azure DevOps uses the configured AWS Parameter Store service account. Refresh Connected accounts to connect it.',
        );
    }
    return scm.connect(input);
  }
  const disconnect = id => scm.disconnect(id);
  const repositories = async (id, input = {}) =>
    scm.repositories(await currentConnection(id), input);
  const branches = async (id, repositoryId, input = {}) =>
    scm.branches(await currentConnection(id), repositoryId, input);
  app.post(
    '/api/scm/connections',
    handle(req => connect(req.body), { status: 201, fallback: 'Connection failed' }),
  );
  app.delete('/api/scm/connections/:id', (req, res) =>
    res.status(disconnect(req.params.id) ? 204 : 404).end(),
  );
  app.get(
    '/api/scm/connections/:id/repositories',
    handle(
      async req => {
        const input = {};
        if (typeof req.query.search === 'string' && req.query.search)
          input.search = req.query.search;
        if (req.query.page !== undefined) input.page = Number(req.query.page);
        return repositories(req.params.id, input);
      },
      { fallback: 'Repositories unavailable' },
    ),
  );
  app.get(
    '/api/scm/connections/:id/branches',
    handle(
      async req =>
        branches(
          req.params.id,
          String(req.query.repositoryId || ''),
          req.query.page !== undefined ? { page: Number(req.query.page) } : {},
        ),
      { fallback: 'Branches unavailable' },
    ),
  );
  async function checkout({ connectionId, repositoryId, branch } = {}) {
    const input = { repositoryId, ...(branch ? { branch } : {}) };
    let result;
    try {
      result = await scm.checkout(await currentConnection(connectionId), input);
    } catch (error) {
      // An installation token can be revoked before its advertised expiry. Rotate once and
      // retry the same pinned checkout; access checks still run with the newly issued token.
      if (
        error.code !== 'SCM_AUTHORIZATION_FAILED' ||
        appConnection?.id !== connectionId ||
        typeof scm.refreshCredential !== 'function'
      )
        throw error;
      appFailedAt = 0;
      appConnection.expiresAt = 0;
      githubApp.clearTokens?.();
      result = await scm.checkout(await currentConnection(connectionId), input);
    }
    const sessionId = store.create(result.repoPath, true, result.tempDir);
    store.sessions.get(sessionId).provenance = result.provenance;
    store.save();
    return { sessionId, repoPath: result.repoPath, provenance: result.provenance };
  }
  app.post(
    '/api/scm/checkout',
    handle(req => checkout(req.body), { status: 201, fallback: 'Checkout failed' }),
  );

  // Both transports share saved-source activation, credential rotation, discovery scoping,
  // and checkout provenance. Never hand MCP the raw manager and bypass these checks.
  const facade = {
    providers: () => SOURCE_MANAGER_CAPABILITIES,
    list,
    connect,
    reconnect,
    disconnect,
    repositories,
    branches,
    checkout,
  };
  // Host-internal and non-enumerable, so spreading or serializing the facade never carries it. It refreshes
  // saved credentials exactly like discovery, then returns the token for a local child-process environment only.
  Object.defineProperty(facade, 'credentialFor', {
    enumerable: false,
    value: async id => {
      if (typeof scm.credential !== 'function')
        throw new HttpError('This source manager cannot share credentials with local scans.', 503);
      return scm.credential(await currentConnection(id));
    },
  });
  return facade;
}

module.exports = { registerSourceRoutes, SAVED_TOKEN_COMMANDS, SAVED_TOKEN_NAMES };

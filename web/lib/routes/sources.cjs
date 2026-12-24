'use strict';

/** Source code managers: session-only tokens, read-only discovery, and checkout into a workspace. */

const { SOURCE_MANAGER_CAPABILITIES } = require('../scm.cjs');
const { handle, HttpError } = require('../http.cjs');
const githubAppModule = require('../github-app.cjs');
const { githubEndpoints } = require('../github-endpoints.cjs');
const { createSavedSourceActivator } = require('../saved-sources.cjs');
const { activationInput, activationAuth } = require('../connection-activation.cjs');

// A failed saved connection is retried at most this often, so a bad credential does not hit the provider on every refresh.
const SAVED_RETRY_MS = 60_000;
// How long a session of an organization's connection is used before the organization is asked about it again.
const SHARED_CHECK_MS = 30_000;
const APP_PROVIDERS = Object.freeze({
  github: 'github',
  ghe: 'github-enterprise-cloud',
  ghes: 'github-enterprise-server',
});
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

/**
 * options.integrations.managedSources() (local Workbench) yields the decrypted rows of the local Integrations
 * registry; enabled Azure DevOps rows connect themselves through options.activateSavedSource (the server's one
 * activator, so a session it renews is the session a member activated), and a GitHub App already in
 * Integrations is not connected a second time from the CLI's settings.
 *
 * ownSources() says whether what the person saved on this computer may be used: not while an organization is open.
 * Until it may again, nothing saved connects, and dropUnused() disconnects what had: server.js calls it when an
 * organization is opened. A token entered for the session stays connected.
 *
 * openOrganization() is the id of the open organization, or null, and organizationSources() its source
 * connections ({ id, enabled, revision }). activateShared(organization, input, { renew, revision }) connects one
 * of them; its session lasts while that organization is open and the connection is as it was then.
 */
function registerSourceRoutes(
  app,
  {
    store,
    scm,
    integrations = {},
    activateSavedSource = createSavedSourceActivator(scm),
    ownSources = () => true,
    openOrganization = () => null,
    organizationSources = async () => [],
  },
) {
  const cli = (...args) =>
    (integrations.threatlintCli || require('../python-cli.cjs').runCli)(...args);
  const failedAt = new Map();
  let connecting = null;
  const managedSources = () => {
    try {
      return (integrations.managedSources?.() || []).filter(
        row => row && row.kind === 'scm' && row.deletedAt === undefined,
      );
    } catch {
      return [];
    }
  };
  // GitHub App (`threatlint github login`): installation tokens are minted here, held only by the source manager,
  // replaced before they expire, and never returned to the browser. github.com, GHE.com and GitHub Enterprise
  // Server Apps connect as their own provider.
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
  /**
   * The CLI's GitHub App and its provider, or null when none is saved, it is unusable, it is in Integrations, or
   * nothing saved may be used.
   */
  function cliApp() {
    if (!ownSources()) return null;
    const config = githubAppModule.readConfig();
    if (!config) return null;
    let endpoints;
    try {
      endpoints = githubEndpoints(config.apiUrl);
    } catch {
      return null;
    }
    const baseUrl = endpoints.kind === 'github' ? '' : endpoints.apiUrl;
    const imported = managedSources().some(
      row =>
        row.provider === 'github-app' &&
        row.appId === config.appId &&
        row.installationId === config.installationId &&
        (row.baseUrl || '') === baseUrl,
    );
    return imported ? null : { config, ...endpoints };
  }
  async function connectApp() {
    const saved = cliApp();
    if (!saved) {
      dropAppConnection();
      return;
    }
    const { config, kind, apiUrl } = saved;
    const live = appConnection && scm.list().some(item => item.id === appConnection.id);
    if (live && appConnection.expiresAt - 5 * 60_000 > Date.now()) return;
    if (Date.now() - appFailedAt < SAVED_RETRY_MS) return;
    try {
      const { token, expiresAt } = await githubApp.installationToken(config);
      const preserving = live && typeof scm.refreshCredential === 'function';
      const connected = preserving
        ? await scm.refreshCredential(appConnection.id, { token })
        : await scm.connect({
            provider: APP_PROVIDERS[kind],
            token,
            tokenType: 'installation',
            ...(kind === 'github' ? {} : { baseUrl: apiUrl }),
          });
      if (appConnection && !preserving) scm.disconnect(appConnection.id);
      appConnection = { id: connected.id, expiresAt };
      appFailedAt = 0;
      appFailure = '';
    } catch (error) {
      appFailedAt = Date.now();
      appFailure = failureReason(error, 'installation token could not be minted');
    }
  }
  // Why each saved source last failed. Reasons are fixed phrases chosen here, never provider or token text.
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
  // The Azure DevOps rows of the last connectSaved() pass that could not connect, by row id.
  let managedFailed = [];
  async function connectionsView() {
    // Lazy renewal: minted tokens (Entra, GitHub App) that end within five minutes are replaced in place.
    await activateSavedSource.renewDue?.();
    const list = scm.list();
    const live = list.map(item =>
      appConnection && item.id === appConnection.id
        ? { ...item, label: `GitHub App · ${item.account}`, source: 'GitHub App', connected: true }
        : { ...item, connected: true },
    );
    // A saved source that is configured but could not be connected (expired credential, mint failure) stays
    // visible as connected:false, so nothing a user set up silently disappears from the list.
    const degraded = [];
    for (const row of managedFailed) {
      const account = String(row.organization).toLowerCase();
      if (live.some(item => item.provider === 'azure-devops' && item.account === account)) continue;
      degraded.push({
        id: `saved:azure-devops:${account}`,
        provider: 'azure-devops',
        account,
        label: `Azure DevOps · ${account}`,
        host: 'dev.azure.com',
        source: 'Integrations',
        connected: false,
        reason: failureReasons.get(row.id) || 'not connected yet',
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
    const saved = appLive ? null : cliApp();
    if (saved)
      degraded.push({
        id: 'saved:github-app',
        provider: APP_PROVIDERS[saved.kind],
        account: 'GitHub App',
        label: 'GitHub App',
        host: saved.hostname,
        source: 'GitHub App',
        connected: false,
        reason: appFailure || 'not connected yet',
      });
    return [...live, ...degraded];
  }
  /*
   * A session activated from an Integrations row (here or through /connections/:id/activate) lasts only while its
   * row is live and enabled: a deleted or disabled row's session is disconnected. Only when the registry answers
   * with its rows (integrations.managedSources() gives an array; a profile worker's rows stay with the gateway).
   */
  function retainManaged() {
    let rows;
    try {
      rows = integrations.managedSources?.();
    } catch {
      return;
    }
    if (!Array.isArray(rows) || typeof activateSavedSource.retain !== 'function') return;
    activateSavedSource.retain(
      new Set(
        rows
          .filter(
            row =>
              row && row.kind === 'scm' && row.deletedAt === undefined && row.enabled !== false,
          )
          .map(row => row.id),
      ),
    );
  }
  // The connections of an organization that are connected here, by id: { organization, revision }.
  const shared = new Map();
  let sharedCheckedAt = 0;
  function forgetShared(gone) {
    const ids = [...shared].filter(([id, held]) => gone(id, held)).map(([id]) => id);
    for (const id of ids) shared.delete(id);
    activateSavedSource.forget?.(new Set(ids));
  }
  async function activateShared(organization, input, { renew, revision }) {
    const changed = () =>
      Object.assign(new HttpError('Another organization is open now. Load the page again.', 409), {
        code: 'organization_changed',
      });
    if (openOrganization() !== organization) throw changed();
    // Listed before it connects, so that dropUnused() knows whose it is.
    const held = { organization, revision };
    shared.set(input.connectionId, held);
    try {
      return await activateSavedSource(input, { renew });
    } catch (error) {
      if (shared.get(input.connectionId) === held) shared.delete(input.connectionId);
      throw openOrganization() === organization ? error : changed();
    }
  }
  /** Drops what an administrator removed, turned off or changed. When that is not known now, it stays. */
  async function retainShared() {
    if (Date.now() - sharedCheckedAt < SHARED_CHECK_MS) return;
    let rows;
    try {
      rows = new Map((await organizationSources()).map(row => [row.id, row]));
    } catch {
      return;
    }
    sharedCheckedAt = Date.now();
    forgetShared((id, { revision }) => {
      const row = rows.get(id);
      return !row?.enabled || row.revision !== revision;
    });
  }
  // Enabled Azure DevOps connections in Integrations connect themselves, keyed by their row, as `ado token` once did.
  // A PAT, or an Entra token minted here, is held only by the source manager and never returned.
  async function connectManaged() {
    retainManaged();
    const rows = managedSources().filter(
      row => row.provider === 'azure-devops' && row.enabled !== false,
    );
    const failed = [];
    const auth = activationAuth({ fetchImpl: integrations.fetchImpl, lookup: integrations.lookup });
    for (const row of rows) {
      if (Date.now() - (failedAt.get(row.id) || 0) < SAVED_RETRY_MS) {
        failed.push(row);
        continue;
      }
      try {
        await activateSavedSource(await activationInput(row, auth), {
          renew: () => activationInput(row, auth),
        });
        failedAt.delete(row.id);
        failureReasons.delete(row.id);
      } catch (error) {
        // An organization was opened meanwhile: that says nothing about the row.
        if (!ownSources()) break;
        failedAt.set(row.id, Date.now());
        failureReasons.set(
          row.id,
          error instanceof HttpError
            ? 'sign-in failed'
            : failureReason(error, 'provider unreachable'),
        );
        failed.push(row);
      }
    }
    managedFailed = failed;
  }
  async function connectSaved() {
    if (ownSources()) {
      await connectApp();
      await connectManaged();
      await connectSavedTokens();
    }
    // Also when an organization was opened meanwhile.
    dropUnused();
  }
  function dropUnused() {
    forgetShared((_id, { organization }) => organization !== openOrganization());
    if (ownSources()) return;
    dropAppConnection();
    activateSavedSource.retain?.(new Set(shared.keys()));
    for (const id of savedTokenSessions) scm.disconnect(id);
    savedTokenSessions.clear();
    savedTokens = [];
    managedFailed = [];
  }
  // Bitbucket workspaces and servers saved with `threatlint bitbucket login`, and GitLab instances saved with
  // `threatlint gitlab login`, connect the same way: the token is read over a pipe, held only by the source manager,
  // and never returned. An older CLI without the command is skipped.
  let savedTokens = [];
  const savedTokenSessions = new Set();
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
        const session = await scm.connect(source.connectInput(target, token.stdout.trim()));
        savedTokenSessions.add(session.id);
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
    if (activateSavedSource.owns?.(id)) {
      if (ownSources()) retainManaged();
      else await retainShared();
      if (!scm.list().some(item => item.id === id))
        throw new HttpError(
          'This connection was removed or disabled in Integrations. Refresh Connected accounts and select the repository again.',
          409,
        );
    }
    const previous = scm.list().find(item => item.id === id);
    if (previous && appConnection?.id === id) {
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
    // An Azure DevOps session of an Integrations row is brought up to date first: an edited PAT replaces
    // the session, so a selection made before it is refused instead of reaching a repository with it.
    connecting ||= connectSaved().finally(() => {
      connecting = null;
    });
    await connecting;
    if (!scm.list().some(item => item.id === id))
      throw new HttpError(
        'Azure DevOps credentials were refreshed. Refresh Connected accounts and select the repository again.',
        409,
      );
    return id;
  }
  async function list() {
    connecting ||= connectSaved().finally(() => {
      connecting = null;
    });
    await connecting;
    return await connectionsView();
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
    return await connectionsView();
  }
  app.get('/api/scm/connections', handle(list, { fallback: 'Connections unavailable' }));
  app.post(
    '/api/scm/reconnect',
    handle(req => reconnect(req.body), { fallback: 'The saved GitHub App could not reconnect' }),
  );
  const connect = (input = {}) => scm.connect(input);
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
    const organization = store.scope();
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
    const sessionId = store.create(
      result.repoPath,
      true,
      result.tempDir,
      organization,
      result.provenance,
    );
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
    dropUnused,
  };
  // For the server's own route alone: MCP and the page name a saved connection, never its input.
  Object.defineProperty(facade, 'activateShared', { enumerable: false, value: activateShared });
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

'use strict';

const fs = require('node:fs');
const { HttpError } = require('../http.cjs');
const trackers = require('../issue-trackers.cjs');
const {
  createManagementStore,
  publicConnection,
  publicFinding,
  MAX_FINDINGS,
  DESTINATION_FIELDS,
  SECRET_BINDING,
  SECRET_COLUMNS,
} = require('../integration-management.cjs');
const { hasFpEvidence, structure } = require('../finding-disposition.cjs');
const { secretFromBody } = require('../secret-source.cjs');
const { privateHostsAllowed } = require('../pinned-https.cjs');
const { activationInput, activationAuth } = require('../connection-activation.cjs');
const { clearEntraTokens } = require('../entra-signin.cjs');
const githubApp = require('../github-app.cjs');

/**
 * Per secret, the fields whose change sends a connection somewhere new or signs in as someone else, so
 * Connect will not reuse the saved secret: the ticket destination and the secret's own binding.
 */
const REBIND = Object.freeze(
  Object.fromEntries(
    Object.keys(SECRET_COLUMNS).map(name => [
      name,
      Object.freeze([...new Set([...DESTINATION_FIELDS, ...SECRET_BINDING[name]])]),
    ]),
  ),
);
const NEW_DESTINATION = Object.freeze({
  token:
    'Enter the token again, or choose its Parameter Store reference, to connect to a new destination.',
  password:
    'Enter the password again, or choose its Parameter Store reference, to sign in to a new destination or as another user.',
  privateKey:
    'Upload the private key again, or choose its Parameter Store reference, to connect to a new destination.',
});
const PEM_FILE_LIMIT = 16 * 1024;
const ORGANIZATION = /^[A-Za-z0-9][A-Za-z0-9-]{0,49}$/;

/** The organization names `threatlint ado status --json` lists; nothing else of its answer is kept. */
function cliOrganizations(stdout) {
  let value;
  try {
    value = JSON.parse(String(stdout || '').trim());
  } catch {
    return [];
  }
  const listed = Array.isArray(value?.organizations) ? value.organizations : [];
  return [
    ...new Set(
      listed
        .map(item => item?.name)
        .filter(name => typeof name === 'string' && ORGANIZATION.test(name)),
    ),
  ];
}

function originalReference(body) {
  const references = [];
  for (const line of structure(body).split('\n')) {
    if (/^(?: {4}| {0,3}\t)/.test(line)) continue;
    const match =
      /^ {0,3}(?:[-*+]\s+)?(?:\*\*)?(?:Original finding|Original ID|Original finding ID|Ticket|Issue)(?:\*\*)?\s*:\s*(?:\*\*)?(.*)$/i.exec(
        line,
      );
    if (match) references.push(match[1].trim().replace(/^`([^`]+)`$/, '$1'));
  }
  if (references.length !== 1) return '';
  return references[0];
}

function registerManagementRoutes(app, options = {}) {
  const stores = new Map(),
    integrations = options.integrations || {};
  // Every provider request: the test seams, and the private-network policy of a server a user typed
  // (allowed on desktop and local installs; on the hosted gateway only when the operator allows it).
  const network = {
    fetchImpl: integrations.fetchImpl,
    lookup: integrations.lookup,
    allowPrivate: privateHostsAllowed({ hosted: options.hosted === true }),
  };
  // The gateway (options.hosted) has no AWS session, so a Parameter Store reference is refused there.
  const secrets = { hosted: options.hosted === true, readParameters: integrations.readParameters };
  const actor = req => (options.actor ? options.actor(req) : 'local');
  async function storeFor(req) {
    const directory = options.scopeDirectory
      ? await options.scopeDirectory(req)
      : options.directory || null;
    const key = directory || 'memory';
    if (!stores.has(key))
      stores.set(key, createManagementStore(directory, { documents: options.documents }));
    return stores.get(key);
  }
  function route(work) {
    return async (req, res) => {
      try {
        const store = await storeFor(req);
        res.json(await work(req, store));
      } catch (error) {
        res.status(error instanceof HttpError ? error.status : 500).json({
          error:
            error instanceof HttpError
              ? error.message
              : 'Integration management could not complete. Check server configuration.',
        });
      }
    };
  }
  async function reviewedFinding(req, reportId, findingId, fp = false) {
    if (
      typeof reportId !== 'string' ||
      !reportId ||
      reportId.length > 100 ||
      typeof findingId !== 'string' ||
      !/^[A-Z][A-Z0-9]*-\d+$/.test(findingId)
    )
      throw new HttpError('Choose a saved report and finding');
    let located;
    if (options.resolveReport) located = await options.resolveReport(req, reportId);
    else {
      const result = options.reports?.find(reportId);
      if (result) located = { report: result.report, parsed: options.reports.read(result.report) };
    }
    if (
      !located?.report ||
      located.report.id !== reportId ||
      !Array.isArray(located.parsed?.findings)
    )
      throw new HttpError('Report not found in your current profile', 404);
    const matches = located.parsed.findings.filter(item => item.id === findingId);
    if (matches.length !== 1)
      throw new HttpError('Choose one unique finding from the saved report', 409);
    const finding = matches[0];
    if (
      fp &&
      (located.report.agentId !== 'appsec-fp-reviewer' ||
        finding.disposition !== 'FALSE POSITIVE' ||
        finding.unverified ||
        !hasFpEvidence(finding.body))
    )
      throw new HttpError(
        'Closure requires a verified FALSE POSITIVE finding with Evidence and Verified Safe Behavior in a Finding Review report',
        409,
      );
    return { report: located.report, finding };
  }
  function issueIds(connection, raw) {
    const values = typeof raw === 'string' ? raw.split(/[\s,]+/).filter(Boolean) : raw;
    if (!Array.isArray(values) || !values.length || values.length > 100)
      throw new HttpError('Import between 1 and 100 issue IDs');
    return [...new Set(values.map(value => trackers.externalId(connection, value)))];
  }
  function findRow(store, id) {
    const row = store.state.findings.find(item => item.id === id);
    if (!row) throw new HttpError('Tracked finding not found', 404);
    return row;
  }
  function requireTicketActions(connection) {
    if (trackers.isPullOnly(connection.provider))
      throw new HttpError('Use the dedicated AVIT workflow for ServiceNow ticket actions', 409);
  }
  async function serviceNowSource(req) {
    if (options.serviceNowSource) return options.serviceNowSource(req);
    try {
      const credentials = require('../servicenow.cjs').validateCredentials({});
      return { instance: credentials.instance, available: true };
    } catch {
      return { available: false };
    }
  }
  async function serviceNowPage(req, connection, input) {
    if (options.serviceNowPage) {
      try {
        return await options.serviceNowPage(req, connection, input);
      } catch {
        throw new HttpError(
          'ServiceNow issues could not be read. Check this profile’s Settings and filters.',
          502,
        );
      }
    }
    const serviceNow = require('../servicenow.cjs'),
      credentials = serviceNow.validateCredentials({});
    if (credentials.instance !== connection.instance)
      throw new HttpError(
        'The current profile’s ServiceNow instance changed. Reload issue sources.',
        409,
      );
    try {
      return await serviceNow.fetchAvitPage(credentials, {
        ...input,
        fetchImpl: integrations.fetchImpl || fetch,
        signal: AbortSignal.timeout(25_000),
      });
    } catch {
      throw new HttpError(
        'ServiceNow issues could not be read. Check this profile’s Settings and filters.',
        502,
      );
    }
  }

  app.get(
    '/api/management/issue-sources',
    route(async (req, store) => {
      const sources = store
        .listConnections()
        .filter(
          item => item.kind === 'tracker' && item.provider !== 'servicenow-avit' && item.enabled,
        )
        .map(item => ({ ...item, available: true }));
      let snow;
      try {
        snow = await serviceNowSource(req);
      } catch {
        snow = { available: false };
      }
      sources.push({
        id: 'servicenow-avit',
        provider: 'servicenow-avit',
        name: 'ServiceNow AVR (current profile)',
        kind: 'tracker',
        credentialSource: 'servicenow-settings',
        pullOnly: true,
        available: snow.available === true,
        ...(snow.instance ? { instance: snow.instance } : {}),
        ...(snow.available
          ? {}
          : { error: 'Configure ServiceNow in this profile’s Settings to pull AVITs.' }),
      });
      return { sources, providers: trackers.PROVIDERS };
    }),
  );
  app.post(
    '/api/management/findings/pull',
    route((req, store) =>
      store.mutate(async () => {
        const sources = req.body?.sources;
        if (
          !req.body ||
          Object.keys(req.body).some(key => key !== 'sources') ||
          !Array.isArray(sources) ||
          !sources.length ||
          sources.length > 10 ||
          sources.some(
            source =>
              !source ||
              typeof source !== 'object' ||
              Array.isArray(source) ||
              typeof source.connectionId !== 'string' ||
              Object.keys(source).some(key => !['connectionId', 'cursor', 'filters'].includes(key)),
          ) ||
          new Set(sources.map(source => source.connectionId)).size !== sources.length
        )
          throw new HttpError('Choose between 1 and 10 unique issue sources');
        const pulled = [],
          results = [],
          signal = AbortSignal.timeout(60_000);
        for (const source of sources) {
          let connection;
          try {
            if (signal.aborted)
              throw new HttpError('Issue pull timed out; retry the remaining sources', 504);
            if (source.connectionId === 'servicenow-avit') {
              const saved = await serviceNowSource(req);
              if (!saved?.available || !saved.instance)
                throw new HttpError(
                  'Configure ServiceNow in this profile’s Settings before pulling AVITs',
                  409,
                );
              connection = store.serviceNowConnection(saved.instance, { create: false });
            } else connection = store.connection(source.connectionId, { kind: 'tracker' });
            const filters =
              connection.provider === 'servicenow-avit'
                ? require('../servicenow.cjs').validateAggregateFilters(source.filters || {})
                : trackers.pullFilters(connection, source.filters);
            const position = store.readPullCursor(connection, filters, source.cursor);
            const page = await trackers.pullIssues(connection, {
              filters,
              position,
              ...network,
              signal,
              serviceNowPage: async (selected, input) => serviceNowPage(req, selected, input),
            });
            if (new Set(page.issues.map(issue => issue.externalId)).size !== page.issues.length)
              throw new HttpError('Provider returned duplicate issues in this page', 502);
            const imported = store.transaction(() => {
              if (connection.provider === 'servicenow-avit')
                connection = store.serviceNowConnection(connection.instance);
              const findings = page.issues.map(issue =>
                publicFinding(store.putFinding(connection, issue)),
              );
              store.audit(actor(req), 'findings.pulled', `${connection.id}:${findings.length}`);
              return findings;
            });
            pulled.push(...imported);
            results.push({
              connectionId: source.connectionId,
              provider: connection.provider,
              imported: imported.length,
              nextCursor: store.pullCursor(connection, filters, page.nextPosition),
            });
          } catch (error) {
            results.push({
              connectionId: source.connectionId,
              ...(connection ? { provider: connection.provider } : {}),
              imported: 0,
              nextCursor: null,
              error:
                error instanceof HttpError
                  ? error.message
                  : 'Issue source could not be pulled. Previous issues were preserved.',
            });
          }
        }
        return { findings: pulled, sources: results };
      }),
    ),
  );

  app.get(
    '/api/management/connections',
    route(async (_req, store) => ({
      connections: store.listConnections(),
      providers: trackers.PROVIDERS,
    })),
  );
  app.post(
    '/api/management/connections',
    route((req, store) =>
      store.mutate(async () => {
        const value = store.transaction(() => {
          const saved = store.upsert(req.body);
          store.audit(actor(req), 'connection.saved', saved.id);
          return saved;
        });
        return { connection: publicConnection(value), connections: store.listConnections() };
      }),
    ),
  );
  /** Tests the candidate with its provider, then saves and audits it; returns the saved row. */
  async function connectRow(req, store, input, candidate, action) {
    await trackers.testConnection(candidate, network);
    return store.transaction(() => {
      const saved = store.upsert(input);
      store.audit(actor(req), action, saved.id);
      return saved;
    });
  }
  // Connect: the candidate is tested with its provider before anything is saved. A failed test
  // answers the provider's fixed error and leaves the registry as it was.
  app.post(
    '/api/management/connections/connect',
    route((req, store) =>
      store.mutate(async () => {
        const body = req.body;
        if (!body || typeof body !== 'object' || Array.isArray(body))
          throw new HttpError('Enter connection settings');
        const raw = { ...body };
        const referenced = new Set();
        for (const name of Object.keys(SECRET_COLUMNS)) {
          const reference = raw[`${name}Parameter`];
          delete raw[`${name}Parameter`];
          const typed = typeof raw[name] === 'string' && raw[name].trim() !== '';
          if (!typed && reference !== undefined && reference !== null) referenced.add(name);
        }
        // The store's refusals (connection limit, provider change, duplicate organization, ticket-history
        // destination lock) run before AWS or the provider is asked. A reference is not read yet, so its
        // secret's place is held unchecked; the read value is validated again below.
        const { previous, candidate: checked } = store.checkUpsert(raw, {
          pending: [...referenced],
        });
        const shown = trackers
          .descriptorFor(checked.provider)
          .secrets.filter(
            secret => !secret.showWhen || checked[secret.showWhen.field] === secret.showWhen.equals,
          )
          .map(secret => secret.name);
        if ([...referenced].some(name => !shown.includes(name)))
          throw new HttpError(trackers.HIDDEN_SECRET);
        // A saved secret stays with the destination and sign-in it was saved for: changing one needs it again.
        for (const name of shown) {
          const kept =
            previous &&
            !referenced.has(name) &&
            !(typeof raw[name] === 'string' && raw[name].trim());
          if (
            kept &&
            REBIND[name].some(field => (checked[field] || '') !== (previous[field] || ''))
          )
            throw new HttpError(NEW_DESTINATION[name]);
        }
        // A blank secret with no reference keeps the saved one when editing (validateConnection).
        const input = { ...raw };
        for (const name of shown) {
          const secret = await secretFromBody(body, name, secrets);
          input[name] = secret === null ? undefined : secret;
        }
        const { candidate } = store.checkUpsert(input);
        const value = await connectRow(req, store, input, candidate, 'connection.connected');
        return { connection: publicConnection(value), connections: store.listConnections() };
      }),
    ),
  );
  /*
   * Import, on a local Workbench only (hosted and profile workers have no user-owned CLI settings): GET lists
   * what the CLI saved that has no connection yet, by name only; POST tests and saves each item. Secrets are
   * read over a pipe or from the user's key file, held only to test and seal them, and never returned. The
   * CLI keeps its own copy: nothing is logged out or deleted.
   */
  const cli = (...args) =>
    (integrations.threatlintCli || require('../python-cli.cjs').runCli)(...args);
  const IMPORTS = Object.freeze({
    __proto__: null,
    ado: {
      async items(store) {
        const status = await cli(['ado', 'status', '--json']);
        if (status.code !== 0)
          throw new HttpError('Azure DevOps settings saved by the CLI could not be read.', 503);
        const connected = new Set(
          store
            .liveConnections()
            .filter(item => item.provider === 'azure-devops')
            .map(item => String(item.organization || '').toLowerCase()),
        );
        return cliOrganizations(status.stdout).filter(name => !connected.has(name.toLowerCase()));
      },
      async run(req, store) {
        const organizations = await this.items(store);
        if (!organizations.length)
          throw new HttpError('These Azure DevOps organizations are already in Integrations', 409);
        const imported = [],
          failed = [];
        for (const organization of organizations) {
          try {
            const token = await cli(['ado', 'token', '--organization', organization]);
            if (token.code !== 0 || !token.stdout.trim())
              throw new HttpError('The PAT the CLI saved could not be read');
            const input = {
              provider: 'azure-devops',
              kind: 'scm',
              name: `Azure DevOps · ${organization}`,
              organization,
              signIn: 'pat',
              token: token.stdout.trim(),
            };
            const { candidate } = store.checkUpsert(input);
            await connectRow(req, store, input, candidate, 'connection.imported');
            imported.push(organization);
          } catch (error) {
            failed.push({
              organization,
              reason:
                error instanceof HttpError ? error.message : 'The connection could not be imported',
            });
          }
        }
        return { imported, failed };
      },
    },
    'github-app': {
      config() {
        const config = githubApp.readConfig();
        // A key from THREATLINT_GITHUB_APP_PRIVATE_KEY is never saved: environment secrets stay where they are.
        return config && config.privateKeyFile && !config.privateKeyEnvironment ? config : null;
      },
      input(config) {
        return {
          provider: 'github-app',
          kind: 'scm',
          name: `GitHub App ${config.appId}`,
          appId: config.appId,
          installationId: config.installationId,
          baseUrl: config.apiUrl,
        };
      },
      duplicate(store, candidate) {
        return store
          .liveConnections()
          .some(
            item =>
              item.provider === 'github-app' &&
              item.appId === candidate.appId &&
              item.installationId === candidate.installationId &&
              (item.baseUrl || '') === (candidate.baseUrl || ''),
          );
      },
      async items(store) {
        const config = this.config();
        if (!config) return [];
        let candidate;
        try {
          candidate = store.checkUpsert(this.input(config), { pending: ['privateKey'] }).candidate;
        } catch {
          return [];
        }
        return this.duplicate(store, candidate) ? [] : [`GitHub App ${config.appId}`];
      },
      async run(req, store) {
        const saved = githubApp.readConfig();
        if (saved?.privateKeyEnvironment)
          throw new HttpError(
            'This GitHub App key comes from THREATLINT_GITHUB_APP_PRIVATE_KEY, which is never saved. Add the App with its .pem file instead.',
          );
        const config = this.config();
        if (!config) throw new HttpError('No GitHub App is saved for the CLI', 404);
        let privateKey;
        try {
          if (fs.statSync(config.privateKeyFile).size > PEM_FILE_LIMIT)
            throw new Error('Too large');
          privateKey = fs.readFileSync(config.privateKeyFile, 'utf8');
        } catch {
          throw new HttpError("The GitHub App's private key file could not be read");
        }
        const input = { ...this.input(config), privateKey };
        const { candidate } = store.checkUpsert(input);
        if (this.duplicate(store, candidate))
          throw new HttpError('This App is already in Integrations', 409);
        await connectRow(req, store, input, candidate, 'connection.imported');
        return { imported: [input.name], failed: [] };
      },
    },
  });
  function importSource(req) {
    const source = IMPORTS[req.params.source];
    if (!source || options.hosted === true || process.env.THREATLINT_PROFILE_WORKER === '1')
      throw new HttpError('Not found', 404);
    return source;
  }
  app.get(
    '/api/management/connections/import/:source',
    route(async (req, store) => ({ items: await importSource(req).items(store) })),
  );
  app.post(
    '/api/management/connections/import/:source',
    route((req, store) =>
      store.mutate(async () => {
        const result = await importSource(req).run(req, store);
        return { ...result, connections: store.listConnections() };
      }),
    ),
  );
  app.post(
    '/api/management/connections/:id/default',
    route((req, store) =>
      store.mutate(async () => {
        const value = store.transaction(() => {
          const saved = store.setDefault(req.params.id);
          store.audit(actor(req), 'connection.default', saved.id);
          return saved;
        });
        return { connection: publicConnection(value), connections: store.listConnections() };
      }),
    ),
  );
  // Soft delete: the row stays for its history, without its secrets; tokens minted from it are forgotten.
  app.delete(
    '/api/management/connections/:id',
    route((req, store) =>
      store.mutate(async () => {
        const removed = store.transaction(() => {
          const value = store.remove(req.params.id);
          store.audit(actor(req), 'connection.removed', req.params.id);
          return value;
        });
        clearEntraTokens(removed.id);
        if (removed.provider === 'github-app') githubApp.clearInstallationTokens(removed);
        return { ok: true, connections: store.listConnections() };
      }),
    ),
  );
  app.post(
    '/api/management/connections/:id/test',
    route((req, store) =>
      store.mutate(async () => {
        const connection = store.connection(req.params.id, { enabled: false });
        const result = await trackers.testConnection(connection, network);
        store.audit(actor(req), 'connection.tested', connection.id);
        store.save();
        return result;
      }),
    ),
  );
  // A member activates a source into their own session. Only a derived short-lived token (Entra, GitHub
  // App) or the row's own token leaves this process; a password or private key never does.
  app.post(
    '/api/management/connections/:id/activate',
    route((req, store) =>
      store.mutate(async () => {
        const id = req.params.id;
        const connection = store.connection(id, { kind: 'scm' });
        if (typeof options.activateSource !== 'function')
          throw new HttpError('Source activation is unavailable in this runtime', 503);
        const auth = activationAuth(network);
        const activated = await options.activateSource(
          req,
          await activationInput(connection, auth),
          { renew: () => activationInput(store.connection(id, { kind: 'scm' }), auth) },
        );
        store.audit(actor(req), 'source.activated', connection.id);
        store.save();
        return { ok: true, connection: activated.connection || activated };
      }),
    ),
  );
  app.get(
    '/api/management/findings',
    route(async (_req, store) => ({
      findings: store.listFindings(),
      connections: store.listConnections(),
    })),
  );
  app.get(
    '/api/management/audit',
    route(async (_req, store) => ({ audit: store.state.audit.slice().reverse() })),
  );
  app.post(
    '/api/management/findings/import',
    route((req, store) =>
      store.mutate(async () => {
        const connection = store.connection(req.body?.connectionId, { kind: 'tracker' });
        requireTicketActions(connection);
        const ids = issueIds(connection, req.body?.ids);
        const errors = [],
          imported = [];
        for (const id of ids) {
          try {
            const issue = await trackers.getIssue(connection, id, network);
            // Recover an uncertain create only when its provider body contains the exact saved operation reference.
            const operation = store.state.operations.find(
              item =>
                item.connectionId === connection.id &&
                item.status !== 'completed' &&
                issue.body.includes(`ThreatLint reference: ${item.reportId}/${item.findingId}`),
            );
            const extra = operation
              ? { generated: true, reportId: operation.reportId, findingId: operation.findingId }
              : {};
            const row = store.putFinding(connection, issue, extra);
            imported.push(publicFinding(row));
            if (operation) {
              operation.status = 'completed';
              operation.entryId = row.id;
            }
            store.save();
          } catch (error) {
            errors.push({
              id,
              error: error instanceof HttpError ? error.message : 'Ticket import failed',
            });
          }
        }
        store.audit(
          actor(req),
          'findings.imported',
          `${connection.id}:${imported.length}`,
          errors.length ? 'partial' : 'success',
        );
        store.save();
        return { findings: imported, errors };
      }),
    ),
  );
  app.post(
    '/api/management/findings/create',
    route((req, store) =>
      store.mutate(async () => {
        const connection = store.connection(req.body?.connectionId, { kind: 'tracker' });
        requireTicketActions(connection);
        const { report, finding } = await reviewedFinding(
          req,
          req.body?.reportId,
          req.body?.findingId,
        );
        const previous = store.state.operations.find(
          item =>
            item.connectionId === connection.id &&
            item.reportId === report.id &&
            item.findingId === finding.id,
        );
        if (previous?.status === 'completed')
          return { finding: publicFinding(findRow(store, previous.entryId)), existing: true };
        if (previous)
          throw new HttpError(
            'A previous ticket creation could not be confirmed. Check the provider for its ThreatLint reference and import that ticket to reconcile it before creating another.',
            409,
          );
        if (store.state.findings.length >= MAX_FINDINGS)
          throw new HttpError('The finding registry supports at most 10,000 tickets', 409);
        if (store.state.operations.length >= MAX_FINDINGS)
          throw new HttpError(
            'The ticket operation registry supports at most 10,000 creation requests',
            409,
          );
        const operation = {
          connectionId: connection.id,
          reportId: report.id,
          findingId: finding.id,
          status: 'pending',
          timestamp: Date.now(),
        };
        store.transaction(() => {
          store.state.operations.push(operation);
        });
        const body = [
          `ThreatLint reference: ${report.id}/${finding.id}`,
          `Report: ${report.title || report.label || report.agentId}`,
          `Finding: ${finding.id}`,
          `Severity: ${finding.severity || 'UNSPECIFIED'}`,
          '',
          finding.body,
        ]
          .join('\n')
          .slice(0, 100_000);
        try {
          const issue = await trackers.createIssue(
            connection,
            { title: finding.title, body },
            {
              ...network,
              onCreated: externalId => {
                operation.externalId = externalId;
                store.save();
              },
            },
          );
          const row = store.putFinding(connection, issue, {
            generated: true,
            reportId: report.id,
            findingId: finding.id,
          });
          operation.status = 'completed';
          operation.entryId = row.id;
          store.audit(actor(req), 'finding.created', row.id);
          store.save();
          return { finding: publicFinding(row) };
        } catch (error) {
          if (error.safeToRetry === true) {
            store.state.operations = store.state.operations.filter(item => item !== operation);
            store.audit(
              actor(req),
              'finding.create',
              `${connection.id}:${report.id}/${finding.id}`,
              'rejected',
            );
            store.save();
            throw error;
          }
          operation.status = 'unknown';
          store.audit(
            actor(req),
            'finding.create',
            `${connection.id}:${report.id}/${finding.id}`,
            'unconfirmed',
          );
          store.save();
          throw new HttpError(
            `Ticket creation could not be confirmed.${operation.externalId ? ` The provider returned ticket ${operation.externalId}.` : ''} Check the provider before retrying; import the ticket containing this report’s ThreatLint reference to reconcile it.`,
            502,
          );
        }
      }),
    ),
  );
  app.post(
    '/api/management/findings/sync',
    route((req, store) =>
      store.mutate(async () => {
        const connectionId = req.body?.connectionId;
        if (connectionId !== undefined) {
          const selected = store.connection(connectionId, { kind: 'tracker' });
          if (trackers.isPullOnly(selected.provider))
            throw new HttpError('ServiceNow AVIT records are refreshed with Pull issues.', 409);
        }
        const candidates = store.state.findings.filter(
          row => !connectionId || row.connectionId === connectionId,
        );
        const scoped = candidates.filter(row => !trackers.isPullOnly(row.provider));
        const skippedReadOnly = candidates.length - scoped.length;
        const cursor = req.body?.cursor;
        if (
          cursor !== undefined &&
          (typeof cursor !== 'string' || !scoped.some(row => row.id === cursor))
        )
          throw new HttpError('The sync cursor is invalid; start the sync again');
        const start = cursor ? scoped.findIndex(row => row.id === cursor) + 1 : 0;
        const rows = scoped.slice(start, start + 100);
        const errors = [],
          synced = [];
        for (const row of rows) {
          try {
            const connection = store.connection(row.connectionId, { kind: 'tracker' });
            synced.push(
              publicFinding(
                store.putFinding(
                  connection,
                  await trackers.getIssue(connection, row.externalId, network),
                ),
              ),
            );
            store.save();
          } catch (error) {
            errors.push({
              id: row.id,
              error: error instanceof HttpError ? error.message : 'Ticket sync failed',
            });
          }
        }
        store.audit(
          actor(req),
          'findings.synced',
          connectionId || 'all',
          errors.length ? 'partial' : 'success',
        );
        store.save();
        return {
          findings: synced,
          errors,
          nextCursor: start + rows.length < scoped.length ? rows.at(-1).id : null,
          total: scoped.length,
          skippedReadOnly,
          ...(skippedReadOnly
            ? { message: 'ServiceNow AVIT records are refreshed with Pull issues.' }
            : {}),
        };
      }),
    ),
  );
  app.post(
    '/api/management/findings/:id/close',
    route((req, store) =>
      store.mutate(async () => {
        if (req.body?.confirm !== true)
          throw new HttpError('Confirm false-positive ticket closure before posting');
        const row = findRow(store, req.params.id),
          connection = store.connection(row.connectionId, { kind: 'tracker' });
        requireTicketActions(connection);
        const { report, finding } = await reviewedFinding(
          req,
          req.body?.reportId,
          req.body?.findingId,
          true,
        );
        const original = originalReference(finding.body);
        // Native references include provider scope. Short repeated finding IDs and unscoped issue numbers never authorize closure.
        const exactOrigin =
          original === row.reviewReference ||
          original === row.url ||
          original === `[${row.reviewReference}](${row.url})`;
        const sameFinding =
          row.generated && row.reportId === report.id && row.findingId === finding.id;
        if (!sameFinding && !exactOrigin)
          throw new HttpError(
            `The review’s Original finding must identify exactly ${row.reviewReference} or its full ticket URL`,
            409,
          );
        const acknowledged =
          row.closureAcknowledgement?.reportId === report.id &&
          row.closureAcknowledgement?.findingId === finding.id;
        const note = [
          `Closed as FALSE POSITIVE by ThreatLint.`,
          `Finding Review: ${report.id}; finding ${finding.id}.`,
          '',
          finding.body,
        ]
          .join('\n')
          .slice(0, 60_000);
        try {
          const issue = await trackers.closeIssue(connection, row.externalId, note, {
            ...network,
            onClosed: () => {
              row.closureAcknowledgement = {
                reportId: report.id,
                findingId: finding.id,
                actor: trackers.text(actor(req), 200),
                timestamp: Date.now(),
              };
              store.save();
            },
          });
          if (issue.alreadyClosed && row.disposition !== 'FALSE POSITIVE' && !acknowledged)
            throw new HttpError(
              'This ticket is already closed upstream; sync its status. ThreatLint has not reclassified it as a false positive.',
              409,
            );
          const closed = store.putFinding(connection, issue, {
            disposition: 'FALSE POSITIVE',
            reviewReportId: report.id,
            reviewFindingId: finding.id,
            closedAt: Date.now(),
          });
          store.audit(actor(req), 'finding.closed-false-positive', row.id);
          store.save();
          return { finding: publicFinding(closed), verified: true };
        } catch (error) {
          store.audit(actor(req), 'finding.close-false-positive', row.id, 'unconfirmed');
          store.save();
          throw error;
        }
      }),
    ),
  );
  return { stores, storeFor };
}

module.exports = { registerManagementRoutes };

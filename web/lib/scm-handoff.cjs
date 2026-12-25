'use strict';

/**
 * The Workbench's source-control connections handed to one CLI child: THREATLINT_SCM_CREDENTIALS in its
 * environment, never argv (src/threatlint/scm/handoff.py reads and pops it).
 *
 *   { "version": 1, "allowPrivate": boolean, "connections": [
 *     { id, provider: 'azure-devops', organization, token, tokenType?: 'bearer', expiresAt? },
 *     { id, provider: 'github', apiBase, organization?, kind: 'pat' | 'installation', token, expiresAt? },
 *     { id, provider: 'bitbucket', organization, email?, token },
 *     { id, provider: 'bitbucket-server', apiBase, token },
 *     { id, provider: 'gitlab', apiBase, organization?, token } ] }
 *
 * - scmHandoff(rows, { resolve, forget, now, only }) -> { env, tokens, providers, redact, skipped }. rows are saved Integrations
 *   rows; only enabled, undeleted source-control rows are used, the default of each provider first.
 *   resolve(row) is the row's activation input (connection-activation.cjs: a PAT row's own token, or a
 *   minted Entra or GitHub App token; a password or private key never leaves this process). A minted token
 *   with under ten minutes left is forgotten (forget(row)) and minted again, so a long run does not start
 *   on a token about to expire.
 * - One row per key: an Azure DevOps organization, a GitHub (API base, organization), a Bitbucket
 *   workspace, a Data Center or GitLab base URL (and group); a later row for a taken key is skipped.
 * - env is {} when no row resolved: the CLI then behaves as it does standalone. With only (an organization is
 *   open) the empty list is handed over: the CLI then uses none of this computer's own sign-ins, and says
 *   which connection is missing. The hand-off keeps only, for what else depends on it. Over MAX_HANDOFF_CHARS
 *   is refused with a fixed message. redact is the redactor (redaction.cjs) of the handed tokens, for the
 *   child's output; handoffFor(connections) builds the same from rows already resolved (the worker's).
 * - azureOrganizations(rows) names the Azure DevOps organizations that a hand-off of those rows would serve,
 *   and opens nothing: null when it would hand over nothing.
 * - skipped lists { id, reason } with fixed reasons only, never a minter's or a token's text.
 * - acceptHandoff(body) is the worker's check of rows the gateway resolved (/internal/management/scm):
 *   only the hand-off's own fields of each well-formed row are kept. heldRows(held, now) is what a run
 *   started now may use of them: nothing once the hand-off is older than HELD_MS (the gateway re-hands an
 *   open socket every five minutes), and never a row whose minted token has expired.
 */

const { HttpError } = require('./http.cjs');
const { activationInput, activationAuth } = require('./connection-activation.cjs');
const { clearEntraTokens } = require('./entra-signin.cjs');
const { clearInstallationTokens } = require('./github-app.cjs');
const { githubEndpoints } = require('./github-endpoints.cjs');
const { serverBase } = require('./scm-providers/shared.cjs');
const { redactor } = require('./redaction.cjs');
const { privateHostsAllowed } = require('./pinned-https.cjs');

const SCM_CREDENTIALS_ENV = 'THREATLINT_SCM_CREDENTIALS';
const MAX_HANDOFF_CHARS = 30_000;
const REMINT_MS = 10 * 60_000;
const HELD_MS = 15 * 60_000;
const GITLAB_URL = 'https://gitlab.com';
const GITHUB_API = 'https://api.github.com';
const TOO_LARGE =
  'Too many source-control connections to hand to this run; disable the ones it does not need in Integrations';

/** The hand-off provider of a source-manager provider: the GitHub family is github on its API base. */
const HANDOFF_PROVIDER = Object.freeze({
  __proto__: null,
  github: 'github',
  'github-enterprise-cloud': 'github',
  'github-enterprise-server': 'github',
  'azure-devops': 'azure-devops',
  bitbucket: 'bitbucket',
  'bitbucket-server': 'bitbucket-server',
  gitlab: 'gitlab',
});
/** Each row's fields, in order; acceptHandoff keeps only these. */
const FIELDS = Object.freeze({
  'azure-devops': ['id', 'provider', 'organization', 'token', 'tokenType', 'expiresAt'],
  github: ['id', 'provider', 'apiBase', 'organization', 'kind', 'token', 'expiresAt'],
  bitbucket: ['id', 'provider', 'organization', 'email', 'token'],
  'bitbucket-server': ['id', 'provider', 'apiBase', 'token'],
  gitlab: ['id', 'provider', 'apiBase', 'organization', 'token'],
});

const text = value => (typeof value === 'string' ? value : '');
const lower = value => text(value).toLowerCase();

function pick(provider, row) {
  return Object.fromEntries(
    FIELDS[provider]
      .filter(field => row[field] !== undefined && row[field] !== '')
      .map(field => [field, row[field]]),
  );
}

/** An activation input as its hand-off row; throws for an input no reader could use. */
function handoffRow(input) {
  const provider = HANDOFF_PROVIDER[input?.provider];
  if (!provider || !text(input.token)) throw new Error('unusable');
  const base = { id: input.connectionId, provider, token: input.token };
  if (provider === 'github')
    return pick(provider, {
      ...base,
      apiBase: githubEndpoints(input.baseUrl || GITHUB_API).apiUrl,
      organization: input.organization,
      kind: input.tokenType === 'installation' ? 'installation' : 'pat',
      expiresAt: input.expiresAt,
    });
  if (provider === 'azure-devops')
    return pick(provider, {
      ...base,
      organization: input.organization,
      tokenType: input.tokenType === 'bearer' ? 'bearer' : undefined,
      expiresAt: input.expiresAt,
    });
  if (provider === 'bitbucket')
    return pick(provider, { ...base, organization: input.organization, email: input.email });
  if (provider === 'bitbucket-server')
    return pick(provider, { ...base, apiBase: serverBase(input.baseUrl) });
  return pick(provider, {
    ...base,
    apiBase: input.baseUrl ? serverBase(input.baseUrl) : GITLAB_URL,
    organization: input.organization,
  });
}

/** The key one connection serves; a second row for the same key is skipped. */
function keyOf(row) {
  if (row.provider === 'azure-devops' || row.provider === 'bitbucket')
    return `${row.provider}\n${lower(row.organization)}`;
  if (row.provider === 'github') return `github\n${lower(row.apiBase)}\n${lower(row.organization)}`;
  return `${row.provider}\n${lower(row.apiBase)}\n${lower(row.organization)}`;
}

const usable = row =>
  row &&
  typeof row === 'object' &&
  row.kind === 'scm' &&
  row.deletedAt === undefined &&
  row.enabled !== false;

function defaultForget(row) {
  if (row.provider === 'azure-devops') clearEntraTokens(row.id);
  else if (row.provider === 'github-app') clearInstallationTokens(row);
}

/** The rows a hand-off considers, the default of each provider first. */
const candidatesOf = rows =>
  (Array.isArray(rows) ? rows : [])
    .filter(usable)
    .sort((a, b) => Number(b.isDefault === true) - Number(a.isDefault === true));

/** The Azure DevOps organizations of saved rows, or null when none is a usable source-control row. */
function azureOrganizations(rows) {
  const candidates = candidatesOf(rows);
  if (!candidates.length) return null;
  const names = candidates
    .filter(row => row.provider === 'azure-devops' && text(row.organization))
    .map(row => row.organization);
  return names.filter((name, at) => names.findIndex(each => lower(each) === lower(name)) === at);
}

/** { connections, skipped }: the resolved rows, default first, one per key. */
async function resolveHandoff(
  rows,
  {
    resolve = row => activationInput(row, activationAuth()),
    forget = defaultForget,
    now = Date.now,
  } = {},
) {
  const connections = [];
  const skipped = [];
  const taken = new Set();
  for (const row of candidatesOf(rows)) {
    let handed;
    try {
      let input = await resolve(row);
      if (Number.isFinite(input?.expiresAt) && input.expiresAt - now() < REMINT_MS) {
        forget(row);
        input = await resolve(row);
      }
      handed = handoffRow(input);
    } catch {
      skipped.push({ id: row.id, reason: 'The connection could not be used for this run' });
      continue;
    }
    const key = keyOf(handed);
    if (taken.has(key)) {
      skipped.push({ id: row.id, reason: 'Another connection already covers it' });
      continue;
    }
    taken.add(key);
    connections.push(handed);
  }
  return { connections, skipped };
}

/**
 * The child's environment for the resolved rows: {} for none without only; refused over MAX_HANDOFF_CHARS. allowPrivate is
 * this process's private-network policy (privateHostsAllowed: false on a profile worker unless its operator
 * allows them), so the CLI applies the same address check to a custom host before it sends a token there.
 */
function handoffEnv(connections, { allowPrivate = privateHostsAllowed(), only = false } = {}) {
  if (!connections?.length && !only) return {};
  const value = JSON.stringify({ version: 1, allowPrivate, connections });
  if (value.length > MAX_HANDOFF_CHARS) throw new HttpError(TOO_LARGE, 413);
  return { [SCM_CREDENTIALS_ENV]: value };
}

/** The hand-off a run gets: { env, only, tokens, providers, redact }; NO_HANDOFF when there is nothing to hand over. */
const NO_HANDOFF = Object.freeze({
  env: Object.freeze({}),
  only: false,
  tokens: Object.freeze([]),
  providers: Object.freeze([]),
  redact: text => String(text ?? ''),
});
/** A run's hand-off from resolved rows (the worker's, already resolved by the gateway). */
function handoffFor(connections, { only = false } = {}) {
  if (!connections?.length && !only) return NO_HANDOFF;
  const tokens = connections.map(row => row.token);
  return Object.freeze({
    env: handoffEnv(connections, { only }),
    only,
    tokens,
    providers: [...new Set(connections.map(row => row.provider))],
    redact: redactor(tokens),
  });
}

/** { env, tokens, providers, redact, skipped } for saved rows. */
async function scmHandoff(rows, { only = false, ...options } = {}) {
  const { connections, skipped } = await resolveHandoff(rows, options);
  return { ...handoffFor(connections, { only }), skipped };
}

/** The rows of a resolved hand-off the gateway posted, each kept only with its own fields; [] otherwise. */
function acceptHandoff(body) {
  const rows = Array.isArray(body?.connections) ? body.connections : [];
  return Object.freeze(
    rows
      .filter(
        row =>
          row &&
          typeof row === 'object' &&
          FIELDS[row.provider] &&
          text(row.id) &&
          text(row.token) &&
          (row.expiresAt === undefined || Number.isFinite(row.expiresAt)),
      )
      .map(row => Object.freeze(pick(row.provider, row))),
  );
}

/** The rows of a hand-off held since `held.at` that a run started at `now` may use. */
function heldRows(held, now = Date.now()) {
  if (!held?.rows?.length || !(now - held.at < HELD_MS)) return [];
  return held.rows.filter(row => row.expiresAt === undefined || row.expiresAt > now);
}

module.exports = {
  scmHandoff,
  heldRows,
  HELD_MS,
  azureOrganizations,
  handoffFor,
  NO_HANDOFF,
  resolveHandoff,
  handoffEnv,
  acceptHandoff,
  HANDOFF_PROVIDER,
  SCM_CREDENTIALS_ENV,
  MAX_HANDOFF_CHARS,
  REMINT_MS,
};

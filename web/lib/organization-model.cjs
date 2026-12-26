'use strict';

/**
 * The model of the open organization, for the reviews and conversations of its members: the connection
 * an administrator chose in Settings → Integrations, with its key, address, model and effort.
 *
 *   createOrganizationModel(library) -> { status(), chosen({ work }), settings({ purpose, work }),
 *                                        organizationChanged() }
 *     library()   the team library (shared-library/index.cjs), or null: this Workbench has no
 *                 organizations then, as in a worker of the web gateway
 *
 *   status()      for every member, without a secret: { organization: { id, name, canChange } or null
 *                 while none is open, model, problem, supported }
 *     model       { integration, name, provider, service, model, effort, destination }, or null when none
 *                 is chosen. name is the connection's, service the company or cloud, and destination
 *                 where the code goes
 *     problem     why it cannot run now: { code: 'key' | 'model' | 'unreadable', text, at }, or null. at is
 *                 when the service or the library said it in a run on this computer, or null
 *     supported   false when the library is without migration 0008, and while no organization is open
 *   chosen()      what a run started now would use: { provider, model }, the provider as
 *                 model-providers.cjs has it. It opens no key
 *   settings()    what providerRequest() (pipeline.cjs) answers, and onOutcome(error or null), which the
 *                 run calls with how each request to the model ended. purpose is 'review' or 'chat', and
 *                 work whose results these are (work-scope.cjs); without it, whoever's is open now
 *
 * A client asks for it with provider 'organization' and nothing else (usesOrganizationModel). A check
 * that cannot wait uses plannedSettings() (pipeline.cjs) and requireOrganization(). It never
 * falls back: with no organization open, another one or another person than the work is for, no model
 * chosen, or a key that is missing or does not open, settings() refuses. No key of this computer, its
 * environment or its user is ever used instead, and the organization's key never for a person's own
 * choice. The key is asked of the library for each run, kept in that run's memory alone, and is in no
 * answer, message or log line.
 *
 * What a service refused is remembered per connection and revision until a run succeeds, the connection
 * changes, or another person or organization is there.
 */
const { HttpError } = require('./http.cjs');
const { viewerText } = require('./permissions.cjs');
const { scopeKey } = require('./work-scope.cjs');
const { modelSettings, routeOf, serviceName } = require('./organization-data/model-services.cjs');

const PROVIDER = 'organization';
const usesOrganizationModel = message => message?.provider === PROVIDER;

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });
const noOrganization = () =>
  refusal(
    'No organization is open, so there is no organization model. Open your organization, or choose your own model in Settings.',
    409,
    'no_organization',
  );
const outdated = () =>
  refusal(
    'This library cannot choose an organization model yet. The library owner has to update it. Choose your own model in Settings.',
    409,
    'library_outdated',
  );
const noModel = name =>
  refusal(
    `${name} has no model yet. An administrator of ${name} can choose one in Settings → Integrations, or use your own model.`,
    412,
    'no_organization_model',
  );
const keyMissing = (name, service) =>
  `${name} has no usable ${service} key. An administrator of ${name} has to enter it in Settings → Integrations.`;

/** Where the code goes, by the connection's address. */
function destinationOf({ provider, baseUrl, region, resource }) {
  if (baseUrl) return new URL(baseUrl).host;
  const place = region || resource;
  return place ? `${serviceName(provider)} (${place})` : serviceName(provider);
}

/** What a failed request says about the connection, or null when it says nothing. */
function problemOf(error, { service, organization, model }) {
  switch (error?.upstreamStatus) {
    case 401:
    case 403:
      return { code: 'key', text: `${service} did not accept the key of ${organization}.` };
    case 404:
      return {
        code: 'model',
        text: `${service} did not find the model ${model} for the key of ${organization}.`,
      };
    default:
      return null;
  }
}

function createOrganizationModel(library = () => null, { now = () => Date.now() } = {}) {
  /** The last refusal of each connection's revision. */
  const problems = new Map();
  let shownFor = '';
  // A run that began for another person or organization says nothing about the one that is there now.
  let epoch = 0;
  const revisionKey = (org, id, revision) => `${org}|${id}|${revision}`;

  function organizationChanged() {
    const scope = scopeKey(library()?.scope() ?? null);
    if (scope === shownFor) return;
    shownFor = scope;
    epoch++;
    problems.clear();
  }

  function note(since, key, problem) {
    if (since !== epoch) return;
    if (problem) problems.set(key, { ...problem, at: new Date(now()).toISOString() });
    else problems.delete(key);
  }

  /** The connection whose model is chosen, still closed, or a refusal. */
  async function chosenRow({ purpose, work }) {
    const shared = library();
    if (!shared) throw noOrganization();
    const asked = work === undefined ? shared.scope() : work;
    const rows = await shared.connections.rows({ kind: 'model', purpose, work: asked });
    const organization = shared.openOrganization();
    if (!rows || !asked || !organization) throw noOrganization();
    const { name } = organization;
    if (organization.role === 'viewer') throw refusal(viewerText(name), 403, 'viewer');
    const { choosesModel, organizationModel } = await shared.configuration.organizationModel(
      asked.org,
    );
    if (!choosesModel) throw outdated();
    if (!organizationModel) throw noModel(name);
    // rows() has only connections that are on and have a key.
    const row = rows.find(({ id }) => id === organizationModel.integration);
    if (!row) throw refusal(keyMissing(name, 'model'), 412, 'no_organization_key');
    if (!row.model) throw noModel(name);
    return { row, name, org: asked.org };
  }

  async function chosen({ work } = {}) {
    const { row } = await chosenRow({ purpose: 'review', work });
    return { provider: routeOf(row), model: row.model };
  }

  async function settings({ purpose = 'review', work } = {}) {
    organizationChanged();
    const since = epoch;
    const { row, name, org } = await chosenRow({ purpose, work });
    let connection;
    try {
      connection = await row.open();
    } catch (error) {
      if (error?.code === 'unreadable')
        note(since, revisionKey(org, row.id, row.revision), {
          code: 'unreadable',
          text: `The saved key of ${name} could not be opened.`,
        });
      throw error;
    }
    const service = serviceName(connection.provider);
    if (!connection.apiKey) throw refusal(keyMissing(name, service), 412, 'no_organization_key');
    const resolved = modelSettings(connection, purpose);
    const key = revisionKey(org, row.id, connection.revision);
    const about = { service, organization: name, model: resolved.model };
    return {
      ...resolved,
      onOutcome(error) {
        const problem = error && problemOf(error, about);
        if (!error || problem) note(since, key, problem);
      },
    };
  }

  async function status() {
    const shared = library();
    const open = shared ? await shared.configuration.open() : null;
    if (!open) return { organization: null, model: null, problem: null, supported: false };
    organizationChanged();
    const { id, name, role } = open;
    const { choosesModel, organizationModel } = await shared.configuration.organizationModel(id);
    const row =
      organizationModel &&
      (await shared.configuration.list(id)).find(each => each.id === organizationModel.integration);
    const about = {
      organization: { id, name, canChange: role === 'administrator' },
      supported: choosesModel,
    };
    if (!row?.model) return { ...about, model: null, problem: null };
    const service = serviceName(row.provider);
    return {
      ...about,
      model: {
        integration: row.id,
        name: row.name,
        provider: row.provider,
        service,
        model: row.model,
        effort: row.effort,
        destination: destinationOf(row),
      },
      problem:
        row.enabled && row.hasApiKey
          ? (problems.get(revisionKey(id, row.id, row.revision)) ?? null)
          : { code: 'key', text: keyMissing(name, service), at: null },
    };
  }

  return { status, chosen, settings, organizationChanged };
}

/** A Workbench without organizations: asking for an organization's model is refused. */
const NO_ORGANIZATION_MODEL = Object.freeze(createOrganizationModel());

/** Refuses a request for the organization's model by work that is for no organization. */
function requireOrganization(message, organization) {
  if (usesOrganizationModel(message) && !organization) throw noOrganization();
}

module.exports = {
  createOrganizationModel,
  usesOrganizationModel,
  requireOrganization,
  NO_ORGANIZATION_MODEL,
};

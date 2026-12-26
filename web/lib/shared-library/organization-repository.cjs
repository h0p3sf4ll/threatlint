'use strict';

/**
 * The report library of one organization (migration 0004), read and written with the signed-in
 * person's own session. It sits beside the 0001 library (repository.cjs) and shares its row shaping
 * (repository-rows.cjs), so /api/library/* answers the same JSON.
 *
 * The caller says who and where in every call. A context is frozen for the whole of one read or one
 * publishing pass:
 *
 *   { pin, org, githubId, userId, origin, mayPublish, name }
 *
 *   pin         session.pin(): the sign-in the call is for; a later sign-in never answers it
 *   org         the organization's id: p_org of every call and the first part of every object name
 *   githubId    the person's GitHub number, as text: who "yours" is
 *   userId      their Supabase user id (Storage knows an uploader by it; it is in no name here)
 *   origin      this installation: a row's local reference is kept only for the one that made it
 *   mayPublish  () => boolean: whether this very target may still publish. Only upsert asks it
 *   name        the organization's name, for the texts (optional)
 *
 * The repository never asks which organization is open, so a switch cannot redirect a call.
 *
 * Files are Storage objects <org>/<report id>/<version>/report.<md|pdf|docx>. A publish uploads them,
 * then threatlint_publish_report records the version with each file's sha256 and size, both taken
 * from the bytes that were uploaded. mayPublish is asked before each upload and again before the
 * publish call, once the token is ready. When it says no, what was uploaded is removed and the error
 * is worker_aborted: library-sync.cjs ends the pass and holds nothing against the report.
 *
 * What upsert throws:
 *
 *   rejected (LibraryRejection)   this version is refused: another person's id, an invalid report, a
 *                 file Storage does not take, and the quotas (library_quota_exceeded with .quota,
 *                 tried again later; quota 'storage' is a refused upload with no other reason)
 *   perReport     this report's own failure, tried again later: a file missing at the publish, a
 *                 timeout or 5xx of its own calls, 57014
 *   worker_aborted   publishing stopped, see above
 *   anything else ends the pass, with the project's code: not_member, not_accepted, forbidden (a
 *                 viewer now), suspended, 55P03 (busy), network, …
 *
 * A refused upload gives no reason (Storage answers AccessDenied for every one), and a suspended
 * organization is refused there before a publish could say so. probe() asks: it calls
 * threatlint_publish_report with something that function never records. Its checks come in this order:
 * membership, role, suspension, the report's shape, the id's owner, "deleted", "unchanged", then the
 * files. The probe declares a Markdown file of 0 bytes, which no uploaded one is (upsert refuses an
 * empty Markdown file), so it ends at the files. Should such an object exist all the same, the probe's
 * one finding has no id, which the function refuses when it reads the findings, before it answers;
 * a refusal undoes the whole call. So no row and no event is ever left.
 *
 * onNotMember(context) is called for each call of a context that the project refuses with not_member
 * or not_accepted, and never waited for; the error is thrown all the same. sweep takes a pin and an
 * organization the person may have left, and never calls it: its answer proves no membership.
 *
 * No text of the project reaches the page: every sentence here is the Workbench's own.
 */
const crypto = require('node:crypto');
const { HttpError } = require('../http.cjs');
const model = require('../data/library-model.cjs');
const { agentIdsMatching } = require('../agents.cjs');
const { SupabaseError } = require('./client.cjs');
const { GITHUB_ID } = require('./github-sign-in.cjs');
const { ORG_ID } = require('./organization-state.cjs');
const {
  VERSION,
  UUID,
  UPLOAD_TYPES,
  objectOf,
  perReport,
  definite,
  reportArgument,
  recordFrom,
  findingRecord,
  findingFrom,
  foundCountOf,
  pageOf,
  facetsFrom,
} = require('./repository-rows.cjs');

const DEFAULT_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024;
const PUBLISH = 'threatlint_publish_report';
const QUOTA_CODE = 'library_quota_exceeded';
const SHA256 = /^[0-9a-f]{64}$/;
const OBJECT =
  /^(org_[A-Za-z0-9]{1,128})\/[A-Za-z0-9][A-Za-z0-9_-]{0,127}\/[0-9a-f]{24}\/report\.(?:md|pdf|docx)$/;
const STALE_BATCH = 1000;
/** The refusals that say the person has no access to the organization (any more, or not yet). */
const NOT_A_MEMBER = new Set(['not_member', 'not_accepted']);
/** The refusals a probe answers with; it throws every other failure. */
const PROBE_REFUSALS = new Set([
  'not_member',
  'not_accepted',
  'forbidden',
  'suspended',
  'library_owner_conflict',
  'library_artifact_missing',
  'library_invalid_report',
]);

/** The object name of one file of a report version. */
function organizationObjectName(org, id, version, format) {
  return `${org}/${id}/${version}/report.${format}`;
}

/** The names of all files a report version may have (Storage ignores names that do not exist). */
const versionNames = (org, id, version) =>
  model.FORMATS.map(format => organizationObjectName(org, id, version, format));

/** The owner of a row: their GitHub number as text, or 'unknown'. */
function ownerIdOf(row) {
  const id = row.owner_github_id;
  if (typeof id !== 'string' && !Number.isSafeInteger(id)) return 'unknown';
  return GITHUB_ID.test(String(id)) ? String(id) : 'unknown';
}

/** The organization in a sentence: "Acme", or "this organization" when its name is not known. */
const nameOf = context => model.line(context.name, 80) || 'this organization';

/** Only the library's owner can free the reports that went with an organization its creator deleted. */
const OWN_REMEDY =
  'Delete reports you no longer need. Those of organizations you created and deleted keep counting.';
const QUOTA_TEXTS = Object.freeze({
  ownerReports: () =>
    `you already keep the most reports one person may have in all organizations together. ${OWN_REMEDY}`,
  ownerBytes: () =>
    `it would take your reports past the space one person may use in all organizations together. ${OWN_REMEDY}`,
  ownerFindings: () =>
    `it would take your reports past the most findings one person may keep in all organizations together. ${OWN_REMEDY}`,
  scopeReports: name =>
    `the library of ${name} already holds the most reports it may keep. Delete reports that are no longer needed.`,
  scopeBytes: name =>
    `it would take the library of ${name} past the space it may use. Delete reports that are no longer needed.`,
  scopeFindings: name =>
    `it would take the library of ${name} past the most findings it may keep. Delete reports that are no longer needed.`,
  ownerRows: () =>
    'the library already keeps too many versions of reports for you. Ask the library owner. Threatlint tries again later.',
  scopeRows: name =>
    `the library already keeps too many versions of reports for ${name}. Ask the library owner. Threatlint tries again later.`,
  storage: name =>
    `${name}'s storage refused its files. Its space, or yours, is probably used up. Delete reports that are no longer needed; Threatlint tries again later.`,
});

function quotaRejection(context, quota) {
  const text = Object.hasOwn(QUOTA_TEXTS, quota)
    ? QUOTA_TEXTS[quota](nameOf(context))
    : `it would take the library of ${nameOf(context)}, or your reports, past a limit. Threatlint tries again later.`;
  return Object.assign(new model.LibraryRejection(`Not published: ${text}`, QUOTA_CODE), { quota });
}

const conflictRejection = context =>
  new model.LibraryRejection(
    `Not published: someone else in ${nameOf(context)} already published a report with this id.`,
    'library_owner_conflict',
  );

/**
 * The error of a failed upload or publish call as upsert throws it (see the header). A refusal that
 * is about the person or the organization stays what it is, and so ends the pass.
 */
function publishFailure(context, error) {
  if (!(error instanceof SupabaseError) || error.kind !== 'refused') return error;
  const name = nameOf(context);
  const [code, quota = ''] = String(error.code || '').split(':');
  if (code === 'suspended') return error;
  if (code === 'library_artifact_missing')
    return Object.assign(
      new SupabaseError(
        'refused',
        code,
        `A file of the report was not in the storage of ${name} when it was published`,
        { status: error.status, detail: error.detail },
      ),
      { perReport: true },
    );
  if (code === QUOTA_CODE) return quotaRejection(context, quota);
  if (code === 'library_owner_conflict') return conflictRejection(context);
  if (code === 'library_invalid_report')
    return new model.LibraryRejection(
      `Not published: the library of ${name} does not accept this version of the report. A report that was changed back to an earlier version must have the same files as then. It is published again with its next change.`,
      code,
    );
  if (code === 'EntityTooLarge')
    return new model.LibraryRejection(
      `Not published: a file of the report is larger than the library of ${name} accepts. The report stays on this computer.`,
      'library_artifact_too_large',
    );
  if (code === 'InvalidMimeType' || code === 'InvalidKey')
    return new model.LibraryRejection(
      `Not published: the storage of ${name} refused a file of the report (${code}).`,
      'library_artifact_refused',
    );
  if (/^2[23][0-9A-Z]{3}$/.test(code)) return model.dataRejection({ code });
  return new model.LibraryRejection(
    `Not published: the library of ${name} refused the report (${model.line(code, 60) || 'refused'}).`,
    'library_report_invalid',
  );
}

const badAnswer = () =>
  Object.assign(
    new SupabaseError(
      'unavailable',
      'bad_answer',
      'The shared library answered a publish with something unexpected',
    ),
    { perReport: true },
  );

/** The target of a pass may not publish any more: the pass ends (library-sync.cjs). */
const stopped = () =>
  Object.assign(new Error('Publishing to this organization was stopped'), {
    status: 503,
    code: 'worker_aborted',
  });

const isRefusedUpload = error => error instanceof SupabaseError && error.kind === 'forbidden';

const coded = (message, status, code) => Object.assign(new HttpError(message, status), { code });

/**
 * client is createSupabaseClient's and session createSharedSession's (only withTokenFor is used).
 * maxArtifactBytes bounds each file, sent or opened. onNotMember and the contexts are in the header.
 */
function createOrganizationRepository({
  client,
  session,
  maxArtifactBytes = DEFAULT_MAX_ARTIFACT_BYTES,
  onNotMember = () => {},
  log = message => console.error(message),
} = {}) {
  if (typeof client?.rpc !== 'function' || typeof client.upload !== 'function')
    throw new TypeError('The organization library needs a Supabase client');
  if (typeof session?.withTokenFor !== 'function')
    throw new TypeError('The organization library needs the person’s session');
  if (typeof onNotMember !== 'function') throw new TypeError('onNotMember is a function');

  function checkPlace(pin, org) {
    if (!pin) throw new TypeError('An organization library call needs the sign-in it is for');
    if (typeof org !== 'string' || !ORG_ID.test(org))
      throw new TypeError('An organization library call needs its organization');
  }

  function checkContext(context) {
    checkPlace(context?.pin, context?.org);
    const { pin, githubId, userId } = context;
    if (typeof githubId !== 'string' || !GITHUB_ID.test(githubId) || pin.githubId !== githubId)
      throw new TypeError('An organization library call needs the person who is signed in');
    if (userId !== undefined && pin.userId !== userId)
      throw new TypeError('An organization library call needs the person who is signed in');
  }

  /** Who asks, as recordFrom reads it. */
  const viewerOf = context => ({
    id: context.githubId,
    origin: typeof context.origin === 'string' ? context.origin.toLowerCase() : '',
  });

  /** work(token) for the context's own sign-in; a refusal of the membership is told. */
  async function asked(context, work) {
    try {
      return await session.withTokenFor(context.pin, work);
    } catch (error) {
      if (error instanceof SupabaseError && NOT_A_MEMBER.has(error.code))
        try {
          onNotMember(context);
        } catch (failure) {
          log(`Shared library: a lost access could not be told (${failure?.code || 'error'}).`);
        }
      throw error;
    }
  }

  const rpc = (context, name, args = {}) =>
    asked(context, token => client.rpc(name, { p_org: context.org, ...args }, { token }));

  /** Removes object names, best effort (logged); tries once more after a failure. */
  async function removeQuietly(pin, names, why) {
    if (!names.length) return;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await session.withTokenFor(pin, token => client.removeObjects(names, { token }));
        return;
      } catch (error) {
        if (attempt === 1)
          log(
            `Shared library: ${names.length} file(s) of ${why} could not be removed yet (${error?.code || error?.kind || 'error'}); a later sweep removes them.`,
          );
      }
    }
  }

  // ── Publishing ─────────────────────────────────────────────────────────────

  function requirePublishing(context) {
    let allowed = false;
    try {
      allowed = context.mayPublish() === true;
    } catch {
      // A target that cannot say so may not publish.
    }
    if (!allowed) throw stopped();
  }

  /** Marks what is this report's own failure, inside withTokenFor: a failed refresh is not. */
  const own = error => {
    throw perReport(error);
  };

  /**
   * One probe: { said, error }. said is 'unchanged', 'deleted' or one of PROBE_REFUSALS (error is
   * then the refusal); any other failure is thrown. guard runs once the token is ready.
   */
  async function askProbe(context, { id, version, createdAt }, guard = () => {}) {
    let answer;
    try {
      answer = objectOf(
        await asked(context, token => {
          guard();
          return client
            .rpc(
              PUBLISH,
              {
                p_org: context.org,
                p_report: {
                  id,
                  version,
                  origin: context.origin,
                  formats: { md: true },
                  agent_id: 'threatlint-probe',
                  title: 'Threatlint probe',
                  created_at: createdAt,
                  artifacts: { md: { sha256: '0'.repeat(64), size: 0 } },
                },
                // One finding without an id: see the header. It is what makes a record impossible.
                p_findings: [{}],
              },
              { token },
            )
            .catch(own);
        }),
      );
    } catch (error) {
      const refused =
        error instanceof SupabaseError && ['forbidden', 'refused'].includes(error.kind);
      if (refused && PROBE_REFUSALS.has(error.code)) return { said: error.code, error };
      throw error;
    }
    if (answer.status === 'unchanged' || answer.status === 'deleted')
      return { said: answer.status, error: null };
    throw badAnswer();
  }

  /**
   * Asks the project why it refuses this report: 'not_member', 'not_accepted', 'forbidden', 'suspended',
   * 'library_owner_conflict', 'unchanged', 'deleted', 'library_artifact_missing' (none of these), or
   * 'library_invalid_report' (none of the first four; the id or time given is not a report's).
   * Records nothing. Throws what is no answer: 55P03, a network error, …
   */
  async function probe(context, { id, version, createdAt } = {}) {
    checkContext(context);
    checkOrigin(context);
    if (typeof id !== 'string' || !model.REPORT_ID.test(id) || !VERSION.test(String(version)))
      throw new TypeError('A probe needs a report id and version');
    if (!Number.isSafeInteger(createdAt) || createdAt < 0)
      throw new TypeError('A probe needs the time of a report');
    return (await askProbe(context, { id, version, createdAt })).said;
  }

  function checkOrigin(context) {
    if (typeof context.origin !== 'string' || !UUID.test(context.origin))
      throw new TypeError('Publishing needs this installation’s id');
  }

  /**
   * Uploads one file. Refused without a reason, it asks the probe and answers 'unchanged' or
   * 'deleted' when the library says so, tries once more when the probe found nothing (it has waited
   * for a publish of this person that was in the way), and throws the reason otherwise. Answers null
   * once the file is stored.
   */
  async function store(context, published, name, bytes, contentType) {
    const guard = () => requirePublishing(context);
    const send = () =>
      asked(context, token => {
        guard();
        return client.upload(name, bytes, { token, contentType }).catch(own);
      });
    try {
      await send();
      return null;
    } catch (error) {
      if (!isRefusedUpload(error)) throw error;
    }
    const { said, error: reason } = await askProbe(context, published, guard);
    if (said === 'unchanged' || said === 'deleted') return said;
    if (said !== 'library_artifact_missing' && said !== 'library_invalid_report') throw reason;
    try {
      await send();
      return null;
    } catch (error) {
      if (!isRefusedUpload(error)) throw error;
      throw quotaRejection(context, 'storage');
    }
  }

  /**
   * Publishes one report version: { status: 'published' | 'unchanged' | 'deleted', id }. Resolves
   * and throws as the header says.
   */
  async function upsert(context, report, artifacts) {
    checkContext(context);
    checkOrigin(context);
    if (typeof context.mayPublish !== 'function')
      throw new TypeError('Publishing needs to know whether it may go on');
    const { pin, org } = context;
    const published = model.normalizePublishedReport(report);
    const files = model.normalizeArtifacts(artifacts, maxArtifactBytes);
    if (!VERSION.test(published.version))
      throw new model.LibraryRejection(
        'Not published: the report version is not one the shared library accepts',
        'library_report_invalid',
      );
    if (!files.md.length)
      throw new model.LibraryRejection('Not published: the Markdown file of the report is empty');
    const { id, version } = published;
    const formats = model.FORMATS.filter(format => files[format]);
    const uploaded = [];
    let answer = null,
      called = false;
    try {
      for (const format of formats) {
        const name = organizationObjectName(org, id, version, format);
        const status = await store(context, published, name, files[format], UPLOAD_TYPES[format]);
        if (status) {
          answer = { status };
          break;
        }
        uploaded.push(name);
      }
      if (!answer) {
        const args = {
          p_org: org,
          p_report: {
            ...reportArgument(published, files, context.origin),
            agents: agentIdsMatching(published.agentId),
            artifacts: Object.fromEntries(
              formats.map(format => [
                format,
                {
                  sha256: crypto.createHash('sha256').update(files[format]).digest('hex'),
                  size: files[format].length,
                },
              ]),
            ),
          },
          p_findings: published.findings,
        };
        answer = objectOf(
          await asked(context, token => {
            called = false;
            requirePublishing(context);
            called = true;
            return client.rpc(PUBLISH, args, { token }).catch(own);
          }),
        );
      }
    } catch (error) {
      if (error?.code === 'library_invalid_report')
        log(
          `Shared library: report ${id} was refused as invalid: ${model.line(error.message, 200)}`,
        );
      // Signed out, or someone else signed in: this target is gone, like any other that stopped.
      const gone = error instanceof SupabaseError && error.code === 'signed_out';
      // Before the call, or after a definite refusal, nothing was recorded: the uploads go. After an
      // unclear failure they may be the published version's files, so a later sweep decides.
      if (!called || definite(error)) await removeQuietly(pin, uploaded, `report ${id}`);
      throw gone ? stopped() : publishFailure(context, error);
    }
    const { status } = answer;
    if (!['published', 'unchanged', 'deleted'].includes(status)) throw badAnswer();
    if (status === 'deleted') await removeQuietly(pin, uploaded, `deleted report ${id}`);
    const previous = typeof answer.previous_version === 'string' ? answer.previous_version : '';
    if (status === 'published' && VERSION.test(previous) && previous !== version)
      await removeQuietly(
        pin,
        versionNames(org, id, previous),
        `the replaced version of report ${id}`,
      );
    return { status, id };
  }

  const heldIn = answer => {
    const held = new Map();
    for (const [id, version] of Object.entries(objectOf(answer)))
      if (model.REPORT_ID.test(id) && typeof version === 'string') held.set(id, version);
    return held;
  };

  /** Map<report id, version | 'deleted'> of the person's own reports there. */
  async function versions(context) {
    checkContext(context);
    return heldIn(await rpc(context, 'threatlint_my_versions'));
  }

  // ── Reading ────────────────────────────────────────────────────────────────

  /** The live report id as the library holds it now, { row, findings }, or null. */
  async function current(context, id) {
    if (!model.REPORT_ID.test(String(id))) return null;
    const answer = objectOf(await rpc(context, 'threatlint_get_report', { p_id: id }));
    const row = objectOf(answer.report);
    if (row.id !== id) return null;
    return { row, findings: Array.isArray(answer.findings) ? answer.findings : [] };
  }

  /** Whether the library holds live report id. It reads the whole report: prefer get(). */
  async function exists(context, id) {
    checkContext(context);
    return (await current(context, id)) !== null;
  }

  /** { reports: LibraryReport[], total, offset, limit }: the PG library's list answer. */
  async function list(context, filters) {
    checkContext(context);
    const who = viewerOf(context);
    const { items, total } = pageOf(
      await rpc(context, 'threatlint_list_reports', {
        p: {
          q: filters.q,
          source: filters.source,
          agent: filters.agent,
          // Every stored id of the agent, so rows published under a retired id are listed too.
          ...(filters.agent && { agents: agentIdsMatching(filters.agent) }),
          mine: filters.mine,
          limit: filters.limit,
          offset: filters.offset,
        },
      }),
    );
    return {
      reports: items
        .map(row => recordFrom(row, who, ownerIdOf))
        .filter(Boolean)
        .map(record => model.reportDto(record, who.id)),
      total,
      offset: filters.offset,
      limit: filters.limit,
    };
  }

  /** { findings: LibraryFinding[], total, offset, limit }: the PG library's answer, with positions. */
  async function findings(context, filters) {
    checkContext(context);
    const who = viewerOf(context);
    const { items, total } = pageOf(
      await rpc(context, 'threatlint_list_findings', {
        p: {
          q: filters.q,
          severity: filters.severity,
          disposition: filters.disposition,
          source: filters.source,
          report: filters.report,
          mine: filters.mine,
          limit: filters.limit,
          offset: filters.offset,
        },
      }),
    );
    const answers = [];
    for (const row of items) {
      const record = findingRecord(row, who, ownerIdOf);
      const finding = record && findingFrom(row);
      // Its position is what a decision about it names (organization-decisions.cjs).
      if (finding)
        answers.push({
          ...model.findingDto(finding, record, who.id, foundCountOf(row)),
          position: finding.position,
        });
    }
    return { findings: answers, total, offset: filters.offset, limit: filters.limit };
  }

  /** The facets answer, folded from threatlint_facets' grouped counts. */
  async function facets(context) {
    checkContext(context);
    return facetsFrom(await rpc(context, 'threatlint_facets'));
  }

  /**
   * The bytes of one file of a report row, checked against the size and sha256 it was published
   * with; null when Storage does not have it (any more). A file that differs is never answered.
   */
  async function file(context, row, format) {
    const differs = () =>
      coded(
        `The file in ${nameOf(context)}'s library does not match what was published. It was not opened.`,
        502,
        'library_file_changed',
      );
    const { sha256, size } = objectOf(objectOf(row.artifacts)[format]);
    if (!VERSION.test(String(row.version)) || !SHA256.test(String(sha256))) throw differs();
    if (!Number.isSafeInteger(size) || size < 0) throw differs();
    if (size > maxArtifactBytes)
      throw coded(
        `The file in the library of ${nameOf(context)} is larger than Threatlint opens (${model.sizeText(maxArtifactBytes)}).`,
        502,
        'library_file_too_large',
      );
    const name = organizationObjectName(context.org, row.id, row.version, format);
    let bytes;
    try {
      bytes = await asked(context, token => client.download(name, { token }));
    } catch (error) {
      if (error instanceof SupabaseError && error.kind === 'not_found') return null;
      throw error;
    }
    if (
      bytes.length !== size ||
      crypto.createHash('sha256').update(bytes).digest('hex') !== sha256
    ) {
      log(`Shared library: the ${format} file of report ${row.id} is not the one published.`);
      throw differs();
    }
    return bytes;
  }

  /**
   * Live report id with one of its files: { row, findings, bytes }, or null without the report (or
   * without a file of that format). A report replaced while its file was downloaded has other
   * object names, so it is read once more; bytes is null when the file is missing again.
   */
  async function withFile(context, id, format) {
    for (let attempt = 0; ; attempt++) {
      const found = await current(context, id);
      if (!found) return null;
      if (format !== 'md' && found.row[`has_${format}`] !== true) return null;
      const bytes = await file(context, found.row, format);
      if (bytes || attempt === 1) return { ...found, bytes };
    }
  }

  /**
   * { version, report } of report id: the reader payload (its Markdown downloaded from Storage, '' when it
   * is missing) and the version it is of; or null.
   */
  async function edition(context, id) {
    checkContext(context);
    const who = viewerOf(context);
    const found = await withFile(context, id, 'md');
    const record = found && recordFrom(found.row, who, ownerIdOf);
    if (!record) return null;
    const shaped = found.findings
      .slice(0, model.LIMITS.findings)
      .map(findingFrom)
      .filter(Boolean)
      .sort((a, b) => a.position - b.position);
    if (!found.bytes) log(`Shared library: the Markdown file of report ${id} is missing.`);
    const markdown = found.bytes ? found.bytes.toString('utf8') : '';
    return {
      version: found.row.version,
      report: model.readerDto(record, shaped, markdown, who.id),
    };
  }
  const get = async (context, id) => (await edition(context, id))?.report ?? null;

  /** The version of live report id, or null. */
  async function versionOf(context, id) {
    checkContext(context);
    return (await current(context, id))?.row.version ?? null;
  }

  /** { content, contentType, filename } of a download, or null when the report has no such file. */
  async function artifact(context, id, format) {
    checkContext(context);
    if (!model.FORMATS.includes(format)) return null;
    const found = await withFile(context, id, format);
    if (!found) return null;
    if (!found.bytes)
      throw coded(
        `The report file is no longer available in the library of ${nameOf(context)}`,
        404,
        'library_file_missing',
      );
    return {
      content: found.bytes,
      contentType: model.CONTENT_TYPES[format],
      filename: model.downloadName(model.line(found.row.title, model.LIMITS.text), id, format),
    };
  }

  // ── Deleting and cleaning up ───────────────────────────────────────────────

  /**
   * Tombstones report id. null when the library holds no such live report; 403
   * library_delete_forbidden when the person's role does not allow it. Answers { id, ownerId }:
   * ownerId is the person's own number for their report, and null for someone else's or when the
   * project could not say. Only an uploader may remove files, so only their own report's are; the
   * uploader's sweep removes the others.
   */
  async function remove(context, id) {
    checkContext(context);
    if (!model.REPORT_ID.test(String(id))) return null;
    let removed;
    try {
      removed = objectOf(await rpc(context, 'threatlint_delete_report', { p_id: id }));
    } catch (error) {
      if (error instanceof SupabaseError && error.code === 'forbidden')
        throw coded(
          `Only an administrator or an analyst of ${nameOf(context)} can delete a report.`,
          403,
          'library_delete_forbidden',
        );
      throw error;
    }
    if (removed.id !== id) return null;
    let mine = false;
    try {
      const names = { p_org: context.org };
      const answer = await session.withTokenFor(context.pin, token =>
        client.rpc('threatlint_my_versions', names, { token }),
      );
      mine = heldIn(answer).has(id);
    } catch (error) {
      log(
        `Shared library: the files of deleted report ${id} are left to a later sweep (${error?.code || 'error'}).`,
      );
    }
    if (mine && VERSION.test(String(removed.version || '')))
      await removeQuietly(
        context.pin,
        versionNames(context.org, id, removed.version),
        `deleted report ${id}`,
      );
    return { id, ownerId: mine ? context.githubId : null };
  }

  /**
   * Removes the files the person left under org that no published report uses (the project lists them
   * an hour after they were written). Answers { listed, removed }: how many the project listed, at
   * most 1000 a call, and how many of those names were asked to go. listed is 0 for an organization
   * where they have none, whoever they are.
   */
  async function sweep(pin, org) {
    checkPlace(pin, org);
    const args = { p_org: org, p_limit: STALE_BATCH };
    const answer = await session.withTokenFor(pin, token =>
      client.rpc('threatlint_stale_objects', args, { token }),
    );
    if (!Array.isArray(answer))
      throw new SupabaseError(
        'unavailable',
        'bad_answer',
        'The shared library answered a clean-up with something unexpected',
      );
    const names = answer.filter(name => typeof name === 'string' && OBJECT.exec(name)?.[1] === org);
    if (names.length)
      await session.withTokenFor(pin, token => client.removeObjects(names, { token }));
    return { listed: answer.length, removed: names.length };
  }

  return {
    kind: 'organization',
    upsert,
    probe,
    versions,
    exists,
    list,
    findings,
    facets,
    get,
    edition,
    versionOf,
    artifact,
    remove,
    sweep,
  };
}

module.exports = { createOrganizationRepository, organizationObjectName };

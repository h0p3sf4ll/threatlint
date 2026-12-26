'use strict';

/**
 * The library of a 0004 project in memory: the report functions and the Storage bucket, on top of
 * the people, organizations and memberships of helpers/supabase-orgs-fake.cjs. No test reaches a
 * real project.
 *
 * It copies deploy/supabase/migrations/0004_threatlint_organizations.sql: each function below names
 * the SQL function it follows and keeps the order of its checks, its codes, SQLSTATEs and answer
 * keys. list_findings and metric_facts are those of 0007, whose count triggers it works out when it is
 * asked. Change them together. It is as strict and as silent as the project:
 *
 *   publish      every check of op_publish_report in its order: membership, the person's publish
 *                lock, the organization's row, acceptance, role, suspension, the report's shape, its
 *                files' declarations, the id's owner, "deleted", "unchanged", the files in Storage
 *                (this uploader's, of the declared size), a version published before (exactly its
 *                texts, files and findings), the column limits, then the quotas. A refusal changes
 *                nothing and writes no event
 *   versions     append-only: the rows of a version never change, and earlier ones stay
 *   Storage      an upload is refused for a viewer, a stranger, a suspended or deleted organization,
 *                another person's id (a deleted report's too) and each cap, always with the same
 *                plain AccessDenied. A published file is never replaced or removed. While a publish of
 *                the same person runs, none of their files is replaced or removed; a new name is
 *                taken, as the insert policy asks no lock. A download the policies hide is NoSuchKey;
 *                a removal they refuse is left out of the answer, without an error
 *   stale files  listed an hour after they were last written, to their uploader only, who needs no
 *                membership
 *
 * Function calls go through the stub's HTTP server. Storage calls carry bytes, which the stub reads as
 * text, so stub.fetchImpl answers them here, in the same way: they are in stub.calls (with object, or
 * objects for a removal), and stub.failures and stub.hold know them by these names:
 *
 *   storage:upload, storage:download, storage:remove
 *
 * Not copied: the size PostgreSQL stores a text at (its UTF-8 length is counted for ownerRows and
 * scopeRows), an upsert that waits for a publish that has already checked its file (it is refused at
 * once), the count of the organization_deleted event (0), and reads of the tables themselves.
 */
const crypto = require('node:crypto');
const model = require('../../lib/data/library-model.cjs');
const { agentIdsMatching } = require('../../lib/agents.cjs');
const { startOrganizationsProject, callName } = require('./supabase-orgs-fake.cjs');
const { githubIdentity, KEY, PROJECT_URL } = require('./supabase-auth-stub.cjs');
const { publishedReport } = require('./library-conformance.cjs');

const RPC_PATH = '/rest/v1/rpc/';
const OBJECT_PATH = /^\/storage\/v1\/object\/(authenticated\/)?threatlint-reports\/(.+)$/;
const REMOVE_PATH = '/storage/v1/object/threatlint-reports';
const HOUR = 3_600_000_000;
const DAY = 24 * HOUR;
const MIB = 1024 ** 2;
const MAX_FILE_BYTES = 32 * MIB;
const OWNER_FINDINGS = 100_000;
const SCOPE_FINDINGS = 500_000;
const ORIGIN = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';

/** The settings the library reads, with their defaults (project.settings holds them all). */
const LIBRARY_SETTINGS = Object.freeze({
  org_report_quota: 200,
  org_byte_quota: 500 * MIB,
  person_report_quota: 2000,
  person_byte_quota: 2048 * MIB,
  person_history_rows: 1_000_000,
  daily_upload_bytes: 20 * 1024 * MIB,
});
const TYPES = Object.freeze({
  md: 'text/markdown',
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
});
const FILE_NAMES = Object.freeze({ md: 'Markdown', pdf: 'PDF', docx: 'Word' });
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED'];
const CONFIDENCES = ['CONFIRMED', 'PLAUSIBLE', 'THEORETICAL', 'UNSPECIFIED'];
const SOURCES = [
  ...['agent-review', 'scan-import', 'scanner-review', 'mcp-client-review'],
  ...['runtime-scan', 'security-scan', 'other'],
];
/** The most reports in a page of metric_reports or a call of metric_facts, and findings in one. */
const METRIC_PAGE = 5000;

class SqlError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
const deny = (code, text) => {
  throw new SqlError(403, '42501', `${code}: ${text}`);
};
const refuse = (code, text) => {
  throw new SqlError(400, 'P0001', `${code}: ${text}`);
};
const invalid = text => refuse('library_invalid_report', text);
const notMember = () => deny('not_member', 'you are not a member of this organization');
const lockTimeout = () => {
  throw new SqlError(500, '55P03', 'canceling statement due to lock timeout');
};

/** A Storage error: HTTP 400, the real status in the body. */
const storageError = (statusCode, code, error, message) => ({
  status: 400,
  body: { statusCode, code, error, message },
});
const accessDenied = () =>
  storageError('403', 'AccessDenied', 'Unauthorized', 'new row violates row-level security policy');

const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const missing = value => value === undefined || value === null;
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const utf8 = value => (typeof value === 'string' ? Buffer.byteLength(value) : 0);

/** A JSON value as PostgreSQL prints jsonb, with sorted keys: equal values give equal texts. */
function jsonb(value) {
  if (Array.isArray(value)) return `[${value.map(jsonb).join(', ')}]`;
  if (isObject(value))
    return `{${Object.keys(value)
      .sort(compare)
      .map(key => `${JSON.stringify(key)}: ${jsonb(value[key])}`)
      .join(', ')}}`;
  return JSON.stringify(value ?? null);
}

/** object_parts: [organization, report id, version, format], or null. */
function objectParts(name) {
  const parts =
    /^(org_[A-Za-z0-9]+)\/([A-Za-z0-9][A-Za-z0-9_-]*)\/([0-9a-f]+)\/report\.(md|pdf|docx)$/.exec(
      name,
    );
  if (!parts || parts[1].length > 132 || parts[2].length > 128 || parts[3].length !== 24)
    return null;
  return parts.slice(1);
}

/** text_field */
function textField(value, max, what, required = false) {
  if (!missing(value) && typeof value !== 'string') invalid(`${what} is not text`);
  const text = value ?? '';
  if ([...text].length > max) invalid(`${what} is longer than ${max} characters`);
  if (required && text === '') invalid(`${what} is missing`);
  return text;
}

/** submitted_findings: the rows of p_findings, in position order. */
const submittedFindings = findings =>
  findings.map((finding, position) => {
    const field = (key, max, required) =>
      textField(finding[key], max, `finding ${position} ${key}`, required);
    return {
      position,
      finding_id: field('id', 64, true),
      title: field('title', 500),
      severity: finding.severity || 'UNSPECIFIED',
      confidence: finding.confidence || 'UNSPECIFIED',
      disposition: field('disposition', 40),
      unverified: finding.unverified ?? false,
      rule: field('rule', 300),
      cwe: field('cwe', 300),
      scanner: field('scanner', 300),
      location: field('location', 500) || null,
      fingerprint: field('fingerprint', 64),
      body: field('body', 200_000),
      evidence: finding.evidence ?? [],
      located: finding.located ?? false,
    };
  });

/** same_agent */
const sameAgent = (stored, sent, agents) =>
  stored === sent ||
  (typeof stored === 'string' &&
    typeof sent === 'string' &&
    agents.includes(stored) &&
    agents.includes(sent));

const FINDING_TEXTS = [
  ...['finding_id', 'title', 'disposition', 'rule', 'cwe', 'scanner', 'location', 'fingerprint'],
  'body',
];
/** The bytes of a version's findings, as report_totals counts them. */
const findingBytes = findings =>
  findings.reduce(
    (total, finding) =>
      total +
      FINDING_TEXTS.reduce((sum, key) => sum + utf8(finding[key]), 0) +
      utf8(jsonb(finding.evidence)),
    0,
  );
const VERSION_TEXTS = [
  ...['title', 'label', 'source_label', 'workspace', 'summary', 'conversion_note'],
];
/** report_totals of one version: its files, texts and findings. */
const versionBytes = version =>
  VERSION_TEXTS.reduce((sum, key) => sum + utf8(version[key]), 0) +
  utf8(jsonb(version.quality)) +
  (version.upload ? utf8(jsonb(version.upload)) : 0) +
  findingBytes(version.findings) +
  version.files.reduce((sum, file) => sum + file.size, 0);
/** What a version keeps for good, for ownerRows and scopeRows: every column of its rows. */
const storedBytes = version =>
  Object.entries(version).reduce(
    (sum, [key, value]) =>
      ['findings', 'files', 'published_at', 'created_at', 'uploader_id'].includes(key)
        ? sum
        : sum + (typeof value === 'string' ? utf8(value) : value ? utf8(jsonb(value)) : 0),
    0,
  ) + version.findings.reduce((sum, finding) => sum + utf8(jsonb(finding)), 0);

/**
 * Starts the organizations project (options are startOrganizationsProject's; settings may name some
 * of LIBRARY_SETTINGS) with a library in it, and answers that project with, besides:
 *
 *   project.reports     the reports: Map of "<org>|<id>" to { org_id, id, owner_github_id, version,
 *                       updated_at, deleted_at, deleted_by, versions: Map of version to its row, with
 *                       files and findings }
 *   project.objects     Storage: Map of name to { bytes, owner (Supabase user id), contentType,
 *                       created_at, updated_at (microseconds) }
 *   project.publish(person, org, report, files)   the person publishes from another computer, with
 *                       every check and event; report is a PublishedReport or part of one, files its
 *                       Buffers. Answers { id, version, status }; throws when it is refused
 *   project.publishing(person, { outlasts })   another publish of the person runs until end() is
 *                       called: a publish (a probe too) waits for it, or with outlasts is refused
 *                       55P03 at once; their files are neither replaced nor removed
 *   project.quotas(org, { reports, bytes })   the owner sets an organization's quotas (null: the
 *                       defaults)
 *   project.age(ms, name)   the object (without a name: every object) was written ms earlier
 *   project.report(org, id)   its row, or null
 *
 * project.call, project.loseAnswer and project.busy know the library's functions too.
 */
async function startOrganizationsLibrary(t, options) {
  const project = await startOrganizationsProject(t, options);
  const { stub, organizations, memberships, people, events } = project;
  for (const [name, value] of Object.entries(LIBRARY_SETTINGS)) project.settings[name] ??= value;
  const reports = new Map();
  const objects = new Map();
  const publishing = new Map();
  const busy = new Set();
  const lost = new Map();
  Object.assign(project, { reports, objects });
  project.heldReports = orgId => [...reports.values()].some(row => row.org_id === orgId);

  const nowMs = () => Math.floor(stub.now());
  const micros = () => nowMs() * 1000;
  const keyOf = (orgId, id) => `${orgId}|${id}`;
  const idOf = org => (typeof org === 'string' ? org : org.id);

  // ── Helpers of the SQL ──

  /** caller_github_id: the only identity of the account is a GitHub one with a numeric id. */
  function githubIdOf(account) {
    const identities = account.identities || [githubIdentity(account)];
    const [identity] = identities;
    const valid =
      identities.length === 1 &&
      identity.provider === 'github' &&
      /^[1-9][0-9]{0,18}$/.test(String(identity.id));
    return valid ? String(identity.id) : null;
  }
  /** The membership that counts: a paused one (0008, is_confirmed) reads, writes and deletes nothing. */
  function membershipOf(orgId, actor) {
    const organization = organizations.get(orgId);
    if (!organization || organization.deleted_at !== null) return null;
    const row = [...memberships.values()].find(
      each => each.org_id === orgId && each.github_id === actor && each.ended_at === null,
    );
    return row && project.github.isConfirmed(row) ? row : null;
  }
  const acceptedIn = (orgId, actor) => Boolean(membershipOf(orgId, actor)?.accepted_at);
  /** Whether the actor may upload, publish and delete there. */
  const mayWrite = (orgId, actor) =>
    acceptedIn(orgId, actor) &&
    ['administrator', 'analyst'].includes(membershipOf(orgId, actor).role);
  /** cannot_delete_in */
  const cannotDeleteIn = (actor, orgId) =>
    organizations.get(orgId).created_by !== actor && !mayWrite(orgId, actor);
  /** member_role */
  function memberRole(actor, orgId, { lock = false } = {}) {
    const row = membershipOf(orgId, actor);
    if (!row) notMember();
    if (lock && busy.has(orgId)) lockTimeout();
    if (row.accepted_at === null)
      deny('not_accepted', 'accept the invitation to this organization first');
    return row.role;
  }
  /** A tombstone; op_delete_organization makes one of every report there. */
  const isDeleted = row =>
    row.deleted_at !== null || organizations.get(row.org_id).deleted_at !== null;
  const liveIn = orgId =>
    [...reports.values()].filter(row => row.org_id === orgId && !isDeleted(row));
  const ownedBy = actor => [...reports.values()].filter(row => row.owner_github_id === actor);
  const currentOf = row => row.versions.get(row.version);
  const ownerName = githubId => {
    const person = people.get(githubId);
    return person?.display_name ?? (person?.login ? `@${person.login}` : '');
  };
  function logEvent(actor, orgId, kind, columns) {
    events.push({
      id: events.length + 1,
      at: new Date(nowMs()).toISOString().replace('Z', '+00:00'),
      actor: Number(actor),
      org_id: orgId,
      kind,
      subject_github_id: null,
      membership_id: null,
      integration_id: null,
      invitation_id: null,
      report_id: null,
      role: null,
      reason: null,
      count: null,
      ...columns,
    });
  }

  // ── The policies of the bucket ──

  /** is_published_object */
  function isPublished(parts) {
    const row = reports.get(keyOf(parts[0], parts[1]));
    return Boolean(
      row &&
      !isDeleted(row) &&
      row.version === parts[2] &&
      currentOf(row).files.some(file => file.format === parts[3]),
    );
  }
  const sizeOf = list => list.reduce((total, object) => total + object.bytes.length, 0);

  /** may_upload_object */
  function mayUpload(account, name) {
    const actor = githubIdOf(account);
    const parts = objectParts(name);
    if (!actor || !parts) return false;
    const [orgId, reportId] = parts;
    const { settings } = project;
    const organization = organizations.get(orgId);
    if (!organization || organization.deleted_at !== null || organization.suspended_at !== null)
      return false;
    if (!mayWrite(orgId, actor)) return false;
    const holder = reports.get(keyOf(orgId, reportId));
    if (holder && holder.owner_github_id !== actor) return false;

    const named = [...objects].filter(([key]) => objectParts(key));
    const mine = named.filter(([, object]) => object.owner === account.userId);
    // Without what they published where they may not delete it.
    const own = mine
      .filter(([key]) => {
        const at = objectParts(key);
        return !(isPublished(at) && cannotDeleteIn(actor, at[0]));
      })
      .map(([, object]) => object);
    if (
      own.length >= 3 * settings.person_report_quota + 100 ||
      sizeOf(own) >= settings.person_byte_quota + Math.floor(settings.person_byte_quota / 16)
    )
      return false;

    const reportQuota = organization.report_quota ?? settings.org_report_quota;
    const byteQuota = organization.byte_quota ?? settings.org_byte_quota;
    const others = liveIn(orgId)
      .filter(row => row.owner_github_id !== actor)
      .flatMap(row => currentOf(row).files);
    const here = mine.filter(([key]) => key.startsWith(`${orgId}/`)).map(([, object]) => object);
    if (
      others.length + here.length >= 3 * reportQuota + 100 ||
      others.reduce((sum, file) => sum + file.size, 0) + sizeOf(here) >=
        byteQuota + Math.floor(byteQuota / 16)
    )
      return false;

    const raised =
      (byteQuota > settings.org_byte_quota || reportQuota > settings.org_report_quota) &&
      byteQuota >= settings.org_byte_quota &&
      reportQuota >= settings.org_report_quota;
    const daily = settings.daily_upload_bytes;
    const today = named
      .map(([, object]) => object)
      .filter(object => {
        const from = micros() - DAY;
        return Math.max(object.created_at, object.updated_at) >= from - (from % HOUR);
      });
    return sizeOf(today) < (raised ? daily : daily - Math.floor(daily / 4));
  }

  /** may_change_object, with owner_id = auth.uid() */
  function mayChange(account, name) {
    const parts = objectParts(name);
    if (!parts || publishing.has(githubIdOf(account))) return false;
    return objects.get(name)?.owner === account.userId && !isPublished(parts);
  }

  /** may_read_object, or the caller's own pending file */
  function mayRead(account, name) {
    const parts = objectParts(name);
    const object = objects.get(name);
    if (!parts || !object) return false;
    const own = object.owner === account.userId;
    if (own && !isPublished(parts)) return true;
    return acceptedIn(parts[0], githubIdOf(account)) && (own || isPublished(parts));
  }

  // ── The functions (op_*) ──

  /** What op_publish_report reads of p_report and p_findings, checked in its order. */
  function submitted(report, findings) {
    if (!isObject(report)) invalid('the report is not an object');
    if (!Array.isArray(findings)) invalid('the findings are not a list');
    if (findings.length > 5000)
      invalid(`the report has ${findings.length} findings; the library accepts at most 5000`);
    const id = textField(report.id, 128, 'id', true);
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(id)) invalid('the report id is malformed');
    const version = textField(report.version, 24, 'version', true);
    if (!/^[0-9a-f]{24}$/.test(version)) invalid('the version is not 24 hexadecimal digits');
    const origin = textField(report.origin, 36, 'origin', true);
    if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(origin))
      invalid('the origin is not a UUID');
    const formats = report.formats ?? { md: true };
    if (
      !isObject(formats) ||
      Object.entries(formats).some(
        ([key, value]) => !Object.hasOwn(TYPES, key) || typeof value !== 'boolean',
      )
    )
      invalid('formats is not an object of md, pdf and docx flags');
    if (formats.md === false) invalid('the Markdown file is required');
    const row = { origin };
    row.agent_id = textField(report.agent_id ?? report.agentId, 80, 'agent_id', true);
    if (!/^[a-z0-9][a-z0-9-]{0,79}$/.test(row.agent_id)) invalid('agent_id is malformed');
    row.label = textField(report.label, 200, 'label');
    row.title = textField(report.title, 500, 'title', true);
    row.source_kind =
      textField(report.source_kind ?? report.sourceKind, 40, 'source_kind') || 'other';
    if (!SOURCES.includes(row.source_kind)) invalid('source_kind is unknown');
    row.source_label = textField(report.source_label ?? report.sourceLabel, 200, 'source_label');
    row.workspace = textField(report.workspace, 200, 'workspace');
    row.summary = textField(report.summary, 8000, 'summary');
    row.conversion_note = textField(
      report.conversion_note ?? report.conversionNote,
      2000,
      'conversion_note',
    );
    row.created_at = report.created_at ?? report.createdAt;
    if (
      typeof row.created_at !== 'number' ||
      !Number.isInteger(row.created_at) ||
      row.created_at < 0 ||
      row.created_at > nowMs() + 86_400_000
    )
      invalid('created_at is not a time in epoch milliseconds');
    row.quality = report.quality ?? { status: 'unknown', issues: [] };
    row.upload = report.upload ?? null;
    row.local = report.local ?? null;
    if (![row.quality, row.upload ?? {}, row.local ?? {}].every(isObject))
      invalid('quality, upload or local is not an object');
    const flag = value => missing(value) || typeof value === 'boolean';
    findings.forEach((finding, index) => {
      const wrong = !isObject(finding)
        ? 'is not an object'
        : !['', ...SEVERITIES].includes(finding.severity ?? '')
          ? 'has an unknown severity'
          : !['', ...CONFIDENCES].includes(finding.confidence ?? '')
            ? 'has an unknown confidence'
            : !flag(finding.unverified) || !flag(finding.located)
              ? 'has a flag that is not true or false'
              : !missing(finding.evidence) && !Array.isArray(finding.evidence)
                ? 'has evidence that is not a list'
                : null;
      if (wrong) invalid(`finding ${index} ${wrong}`);
    });
    const declared = ['md', formats.pdf && 'pdf', formats.docx && 'docx'].filter(Boolean);
    const { artifacts } = report;
    if (!isObject(artifacts)) invalid("artifacts is not an object of each file's sha256 and size");
    if (Object.keys(artifacts).sort().join() !== [...declared].sort().join())
      invalid('artifacts does not name exactly the files formats declares');
    for (const format of declared) {
      const entry = artifacts[format];
      if (
        !isObject(entry) ||
        Object.keys(entry).some(key => !['sha256', 'size'].includes(key)) ||
        typeof entry.sha256 !== 'string' ||
        !/^[0-9a-f]{64}$/.test(entry.sha256) ||
        !Number.isInteger(entry.size) ||
        entry.size < 0 ||
        entry.size > MAX_FILE_BYTES
      )
        invalid(
          `the artifacts entry of ${format} is not {sha256: 64 hexadecimal digits, size: bytes}`,
        );
    }
    const agents = Array.isArray(report.agents)
      ? report.agents.filter(item => typeof item === 'string')
      : [];
    return { id, version, row, declared, artifacts, agents };
  }

  /** Whether a version published before says exactly what this publish says. */
  function isSameVersion(stored, sent, agents) {
    const texts = row => {
      const { origin, uploader_id, published_at, files, findings, agent_id, local, ...rest } = row;
      const { agentId, ...place } = local ?? {};
      return jsonb([rest, local === null ? null : place]);
    };
    const inOrder = files => [...files].sort((a, b) => compare(a.format, b.format));
    return (
      texts(stored) === texts(sent) &&
      sameAgent(stored.agent_id, sent.agent_id, agents) &&
      sameAgent(stored.local?.agentId, sent.local?.agentId, agents) &&
      jsonb(inOrder(stored.files)) === jsonb(inOrder(sent.files)) &&
      jsonb(stored.findings) === jsonb(sent.findings)
    );
  }

  /** The column checks of the version's and the findings' rows. */
  function checkColumns(row) {
    if (row.findings.some(finding => utf8(jsonb(finding.evidence)) > 131_072))
      invalid(
        'the evidence of one of its findings is larger than the shared library accepts (128 KiB)',
      );
    if (utf8(jsonb(row.quality)) > 1_048_576)
      invalid('its quality notes are larger than the shared library accepts (1 MiB)');
    if (row.upload && utf8(jsonb(row.upload)) > 65_536)
      invalid('its upload record is larger than the shared library accepts (64 KiB)');
    if (row.local && utf8(jsonb(row.local)) > 1024)
      invalid('it breaks the library rule threatlint_report_versions_local_check');
  }

  /** The quotas of op_publish_report, in its order. held is the version it replaces, or null. */
  function checkQuotas({ actor, orgId, id, next, held, republished }) {
    const { settings } = project;
    const organization = organizations.get(orgId);
    const over = quota =>
      refuse(`library_quota_exceeded:${quota}`, `Not published: the ${quota} quota is used up.`);
    const totals = rows => ({
      reports: rows.length,
      bytes: rows.reduce((sum, row) => sum + versionBytes(currentOf(row)), 0),
      findings: rows.reduce((sum, row) => sum + currentOf(row).findings.length, 0),
    });
    const isThis = row => row.org_id === orgId && row.id === id;
    const mine = ownedBy(actor);
    // Their live reports but those they may not delete in others' organizations, and what went with
    // their own.
    const owner = totals(
      mine.filter(
        row =>
          !isThis(row) &&
          row.deleted_at === null &&
          (organizations.get(row.org_id).deleted_at === null
            ? !cannotDeleteIn(actor, row.org_id)
            : organizations.get(row.org_id).created_by === actor),
      ),
    );
    const scope = totals(liveIn(orgId).filter(row => !isThis(row)));
    const ownerBytes = settings.person_byte_quota;
    const scopeBytes = organization.byte_quota ?? settings.org_byte_quota;
    const bytes = versionBytes(next);
    const count = next.findings.length;
    const before = held ? versionBytes(held) : 0;
    const minor = held && count <= held.findings.length && bytes - before <= 65_536;
    const slack = quota => (minor ? Math.floor(quota / 16) : 0);
    const grows = !held || bytes > before;
    const adds = !held || count > held.findings.length;
    if (!held && owner.reports + 1 > settings.person_report_quota) over('ownerReports');
    if (!held && mine.length + 1 > 10 * settings.person_report_quota) over('ownerRows');
    if (!held && scope.reports + 1 > (organization.report_quota ?? settings.org_report_quota))
      over('scopeReports');
    if (grows && owner.bytes + bytes > ownerBytes + slack(ownerBytes)) over('ownerBytes');
    if (grows && scope.bytes + bytes > scopeBytes + slack(scopeBytes)) over('scopeBytes');
    if (adds && owner.findings + count > OWNER_FINDINGS) over('ownerFindings');
    if (adds && scope.findings + count > SCOPE_FINDINGS) over('scopeFindings');
    if (republished) return;
    const kept = rows => rows.flatMap(row => [...row.versions.values()]);
    const stored = rows => kept(rows).reduce((sum, row) => sum + storedBytes(row), 0);
    const rows = kept(mine).reduce((sum, row) => sum + row.findings.length + row.files.length, 0);
    const added = storedBytes(next);
    if (rows + count + next.files.length > settings.person_history_rows) over('ownerRows');
    if (stored(mine) + added > 10 * ownerBytes) over('ownerRows');
    if (stored(mine.filter(row => row.org_id === orgId)) + added > 2 * scopeBytes)
      over('scopeRows');
    const everyone = [...reports.values()].filter(row => row.org_id === orgId);
    if (stored(everyone) + added > 10 * scopeBytes) over('scopeRows');
  }

  /** op_publish_report. Everything is checked before anything changes: a refusal rolls back. */
  function publishReport({ actor, account }, { p_org: orgId, p_report, p_findings }) {
    if (!membershipOf(orgId, actor)) notMember();
    if (publishing.has(actor)) lockTimeout();
    const role = memberRole(actor, orgId, { lock: true });
    if (!['administrator', 'analyst'].includes(role))
      deny('forbidden', 'a viewer cannot publish to this organization');
    if (organizations.get(orgId).suspended_at !== null)
      refuse('suspended', 'this organization is suspended: nothing can be published to it');
    const { id, version, row, declared, artifacts, agents } = submitted(p_report, p_findings);
    const existing = reports.get(keyOf(orgId, id));
    if (existing) {
      if (existing.owner_github_id !== actor)
        refuse(
          'library_owner_conflict',
          `Report ${id} belongs to another member of this organization; it was not replaced`,
        );
      if (isDeleted(existing)) return { status: 'deleted', id };
      if (existing.version === version) return { status: 'unchanged', id, version };
    }
    const files = declared.map(format => {
      const what = `the ${FILE_NAMES[format]} file of report ${id} version ${version}`;
      const object = objects.get(`${orgId}/${id}/${version}/report.${format}`);
      if (!object || object.owner !== account.userId)
        refuse('library_artifact_missing', `${what} is not in storage`);
      const { size } = artifacts[format];
      if (object.bytes.length !== size)
        refuse(
          'library_artifact_missing',
          `${what} in storage is not the ${size} bytes the report declares; upload it again`,
        );
      return { format, sha256: artifacts[format].sha256, size };
    });
    const now = nowMs();
    const next = {
      ...row,
      files,
      findings: submittedFindings(p_findings),
      uploader_id: account.userId,
      published_at: now,
    };
    const before = existing?.versions.get(version) ?? null;
    if (before) {
      if (!isSameVersion(before, next, agents))
        invalid(
          `version ${version} of report ${id} was published before with other texts, files or findings; publish it as a new version`,
        );
    } else checkColumns(next);
    const held = existing ? currentOf(existing) : null;
    checkQuotas({ actor, orgId, id, next: before ?? next, held, republished: Boolean(before) });

    const previous = existing?.version ?? null;
    const report = existing ?? {
      org_id: orgId,
      id,
      owner_github_id: actor,
      deleted_at: null,
      deleted_by: null,
      versions: new Map(),
    };
    if (!before) report.versions.set(version, Object.freeze(structuredClone(next)));
    Object.assign(report, { version, updated_at: now });
    reports.set(keyOf(orgId, id), report);
    logEvent(actor, orgId, 'report_published', { report_id: id, count: p_findings.length });
    project.recordChange(orgId, 'library');
    return { status: 'published', id, version, previous_version: previous };
  }

  const formatsOf = version =>
    Object.fromEntries(
      Object.keys(TYPES).map(format => [
        format,
        version.files.some(file => file.format === format),
      ]),
    );

  /** op_delete_report */
  function deleteReport({ actor }, { p_org: orgId, p_id: id }) {
    if (!['administrator', 'analyst'].includes(memberRole(actor, orgId, { lock: true })))
      deny(
        'forbidden',
        'only an administrator or an analyst of this organization can delete a report',
      );
    const row = reports.get(keyOf(orgId, id));
    if (!row || row.deleted_at !== null) return null;
    Object.assign(row, { deleted_at: nowMs(), deleted_by: actor });
    logEvent(actor, orgId, 'report_deleted', {
      subject_github_id: Number(row.owner_github_id),
      report_id: id,
    });
    project.recordChange(orgId, 'library');
    return { id, version: row.version, formats: formatsOf(currentOf(row)) };
  }

  /** op_my_versions */
  function myVersions({ actor }, { p_org: orgId }) {
    memberRole(actor, orgId);
    const mine = ownedBy(actor).filter(row => row.org_id === orgId);
    return Object.fromEntries(mine.map(row => [row.id, isDeleted(row) ? 'deleted' : row.version]));
  }

  /** op_id_taken */
  function idTaken({ actor }, { p_org: orgId, p_id: id }) {
    memberRole(actor, orgId);
    const row = reports.get(keyOf(orgId, id));
    return Boolean(row && row.owner_github_id !== actor);
  }

  /** The columns every answer about a report carries. */
  function reportColumns(row) {
    const version = currentOf(row);
    return {
      owner_id: Number(row.owner_github_id),
      owner_github_id: Number(row.owner_github_id),
      owner_login: people.get(row.owner_github_id)?.login ?? null,
      owner_name: ownerName(row.owner_github_id),
      origin: version.origin,
      source_kind: version.source_kind,
      source_label: version.source_label,
      created_at: version.created_at,
      local: version.local,
    };
  }
  /** A report of list_reports; get_report adds to it. */
  function listedReport(row) {
    const version = currentOf(row);
    const formats = formatsOf(version);
    return {
      id: row.id,
      ...reportColumns(row),
      agent_id: version.agent_id,
      label: version.label,
      title: version.title,
      workspace: version.workspace,
      finding_count: version.findings.length,
      severity_counts: Object.fromEntries(
        SEVERITIES.map(severity => [
          severity,
          version.findings.filter(finding => finding.severity === severity).length,
        ]),
      ),
      upload: version.upload,
      quality_status: version.quality.status ?? null,
      quality_issue_count: Array.isArray(version.quality.issues)
        ? version.quality.issues.length
        : 0,
      has_pdf: formats.pdf,
      has_docx: formats.docx,
      version: row.version,
      artifacts: Object.fromEntries(
        version.files.map(file => [file.format, { sha256: file.sha256, size: file.size }]),
      ),
    };
  }

  const holds = (value, q) =>
    String(value ?? '')
      .toLowerCase()
      .includes(q);
  function pageOf(p, rows, shape) {
    const whole = (value, fallback, least, most) =>
      Math.min(Math.max(missing(value) ? fallback : Math.trunc(Number(value)), least), most);
    const limit = whole(p?.limit, 50, 1, 200);
    const offset = whole(p?.offset, 0, 0, 1_000_000);
    return { total: rows.length, items: rows.slice(offset, offset + limit).map(shape) };
  }

  /** op_list_reports */
  function listReports({ actor }, { p_org: orgId, p }) {
    memberRole(actor, orgId);
    const q = String(p?.q ?? '').toLowerCase();
    const agents = Array.isArray(p?.agents) ? p.agents : [p?.agent].filter(Boolean);
    const rows = liveIn(orgId)
      .filter(row => {
        const version = currentOf(row);
        return (
          (!p?.mine || row.owner_github_id === actor) &&
          (!p?.source || version.source_kind === p.source) &&
          (!agents.length || agents.includes(version.agent_id)) &&
          (!q ||
            ['title', 'label', 'workspace', 'source_label'].some(key => holds(version[key], q)))
        );
      })
      .sort((a, b) => currentOf(b).created_at - currentOf(a).created_at || compare(a.id, b.id));
    return pageOf(p, rows, listedReport);
  }

  /** finding_keys of 0007, for the findings of a report's current version. */
  const findingKeys = row => model.knownFindingKeys(currentOf(row));

  /** op_list_findings (0007) */
  function listFindings({ actor }, { p_org: orgId, p }) {
    memberRole(actor, orgId);
    const q = String(p?.q ?? '').toLowerCase();
    const disposed = finding =>
      !p?.disposition ||
      (p.disposition === 'UNVERIFIED'
        ? finding.unverified && finding.disposition === 'TRUE POSITIVE'
        : finding.disposition === (p.disposition === 'NONE' ? '' : p.disposition));
    const found = new Map();
    for (const key of liveIn(orgId).flatMap(findingKeys)) found.set(key, (found.get(key) ?? 0) + 1);
    const rank = finding => SEVERITIES.indexOf(finding.severity);
    const idKey = finding => model.findingIdKey(finding.finding_id);
    const rows = liveIn(orgId)
      .filter(
        row =>
          (!p?.mine || row.owner_github_id === actor) &&
          (!p?.source || currentOf(row).source_kind === p.source) &&
          (!p?.report || row.id === p.report),
      )
      .flatMap(row => currentOf(row).findings.map(finding => ({ row, finding })))
      .filter(
        ({ row, finding }) =>
          (!p?.severity || finding.severity === p.severity) &&
          disposed(finding) &&
          (!q ||
            ['finding_id', 'title', 'rule', 'location'].some(key => holds(finding[key], q)) ||
            holds(currentOf(row).title, q)),
      )
      .sort(
        (a, b) =>
          rank(a.finding) - rank(b.finding) ||
          currentOf(b.row).created_at - currentOf(a.row).created_at ||
          compare(idKey(a.finding), idKey(b.finding)) ||
          compare(a.finding.finding_id, b.finding.finding_id) ||
          compare(a.row.id, b.row.id) ||
          a.finding.position - b.finding.position,
      );
    return pageOf(p, rows, ({ row, finding }) => {
      const { body: _body, evidence: _evidence, located: _located, ...columns } = finding;
      return {
        report_id: row.id,
        ...columns,
        found_count: found.get(findingKeys(row)[finding.position]),
        id: row.id,
        report_title: currentOf(row).title,
        ...reportColumns(row),
      };
    });
  }

  /** op_facets */
  function facets({ actor }, { p_org: orgId }) {
    memberRole(actor, orgId);
    const grouped = groups => {
      const counts = new Map();
      for (const group of groups) {
        // The SQL's order: by each column in turn, false before true.
        const key = JSON.stringify(Object.values(group));
        counts.set(key, { ...group, count: (counts.get(key)?.count ?? 0) + 1 });
      }
      return [...counts].sort(([a], [b]) => compare(a, b)).map(([, group]) => group);
    };
    const rows = liveIn(orgId).map(row => ({
      version: currentOf(row),
      mine: row.owner_github_id === actor,
    }));
    return {
      reports: grouped(
        rows.map(({ version, mine }) => ({ source_kind: version.source_kind, mine })),
      ),
      findings: grouped(
        rows.flatMap(({ version, mine }) =>
          version.findings.map(({ severity, disposition, unverified }) => ({
            severity,
            disposition,
            unverified,
            mine,
          })),
        ),
      ),
    };
  }

  /** op_get_report */
  function getReport({ actor }, { p_org: orgId, p_id: id }) {
    memberRole(actor, orgId);
    const row = reports.get(keyOf(orgId, id));
    if (!row || isDeleted(row)) return null;
    const version = currentOf(row);
    return {
      report: {
        ...listedReport(row),
        quality: version.quality,
        summary: version.summary,
        conversion_note: version.conversion_note,
        formats: formatsOf(version),
        published_at: Math.min(...[...row.versions.values()].map(each => each.published_at)),
        updated_at: row.updated_at,
      },
      findings: version.findings,
    };
  }

  /** op_metric_reports */
  function metricReports({ actor }, { p_org: orgId, p_after: after }) {
    memberRole(actor, orgId);
    const rows = liveIn(orgId)
      .filter(row => missing(after) || row.id > after)
      .sort((a, b) => compare(a.id, b.id));
    const page = rows.slice(0, METRIC_PAGE);
    return {
      change: project.changes.get(orgId)?.library ?? 0,
      reports: page.map(row => {
        const { agent_id, label, source_kind, workspace, created_at } = currentOf(row);
        const { id, version } = row;
        return { id, version, agent_id, label, source_kind, workspace, created_at };
      }),
      next: rows.length > METRIC_PAGE ? page.at(-1).id : null,
    };
  }

  /** op_metric_facts (0007) */
  function metricFacts({ actor }, { p_org: orgId, p_reports: asked }) {
    memberRole(actor, orgId);
    if (
      !Array.isArray(asked) ||
      !asked.length ||
      asked.length > METRIC_PAGE ||
      !asked.every(one => typeof one?.id === 'string' && typeof one.version === 'string')
    )
      refuse('invalid', 'name the reports as a list of 1 to 5000 {id, version}');
    const rows = new Set(
      asked
        .map(({ id, version }) => [reports.get(keyOf(orgId, id)), version])
        .filter(([row, version]) => row && !isDeleted(row) && row.version === version)
        .map(([row]) => row),
    );
    const answer = { reports: [], left: [] };
    let total = 0;
    for (const row of rows) {
      const { findings } = currentOf(row);
      const keys = findingKeys(row);
      if (answer.left.length || total + findings.length > METRIC_PAGE) {
        answer.left.push(row.id);
        continue;
      }
      total += findings.length;
      answer.reports.push({
        id: row.id,
        version: row.version,
        findings: findings.map((finding, index) => ({
          finding_id: finding.finding_id,
          title: finding.title,
          severity: finding.severity,
          confidence: finding.confidence,
          disposition: finding.disposition,
          rule: finding.rule,
          cwe: finding.cwe,
          fingerprint: finding.fingerprint,
          has_evidence: finding.evidence.length > 0,
          finding_key: keys[index],
        })),
      });
    }
    return answer;
  }

  /** op_stale_objects: no membership is needed. */
  function staleObjects({ account }, { p_org: orgId, p_limit: limit }) {
    return [...objects]
      .filter(
        ([name, object]) =>
          name.startsWith(`${orgId}/`) &&
          object.owner === account.userId &&
          Math.max(object.created_at, object.updated_at) < micros() - HOUR &&
          objectParts(name) &&
          !isPublished(objectParts(name)),
      )
      .map(([name]) => name)
      .sort(compare)
      .slice(0, Math.min(Math.max(limit ?? 1000, 1), 1000));
  }

  const OPERATIONS = {
    threatlint_publish_report: publishReport,
    threatlint_delete_report: deleteReport,
    threatlint_my_versions: myVersions,
    threatlint_id_taken: idTaken,
    threatlint_list_reports: listReports,
    threatlint_list_findings: listFindings,
    threatlint_facets: facets,
    threatlint_get_report: getReport,
    threatlint_stale_objects: staleObjects,
    threatlint_metric_reports: metricReports,
    threatlint_metric_facts: metricFacts,
  };

  /** One function call as PostgREST answers it. The answer is a copy: no test changes a row by it. */
  function perform(account, name, args) {
    try {
      const actor = githubIdOf(account);
      if (!actor) deny('not_signed_in', 'sign in to Threatlint with GitHub');
      return {
        status: 200,
        body: structuredClone(OPERATIONS[name]({ actor, account }, args)),
      };
    } catch (error) {
      if (!(error instanceof SqlError)) throw error;
      const { status, code, message } = error;
      return { status, body: { code, message, details: null, hint: null } };
    }
  }

  // The organizations fake has checked the token and the argument names; it leaves these calls here.
  stub.extend(async (call, account) => {
    const name = call.path.startsWith(RPC_PATH) ? call.path.slice(RPC_PATH.length) : '';
    if (!account || !Object.hasOwn(OPERATIONS, name) || stub.syncMe === 'missing') return null;
    const running = publishing.get(githubIdOf(account));
    if (name === 'threatlint_publish_report' && running && !running.outlasts) await running.ended;
    const reply = perform(account, name, call.body ?? {});
    const losing = lost.get(name);
    if (!losing?.times) return reply;
    losing.times--;
    return { status: losing.status, body: { message: 'upstream request timeout' } };
  });

  // ── Storage ──

  function upload(account, name, call) {
    if (!Object.values(TYPES).includes(call.headers['content-type']))
      return storageError(
        '415',
        'InvalidMimeType',
        'invalid_mime_type',
        `mime type ${call.headers['content-type']} is not supported`,
      );
    if (call.body.length > MAX_FILE_BYTES)
      return storageError(
        '413',
        'EntityTooLarge',
        'Payload too large',
        'The object exceeded the maximum allowed size',
      );
    if (!mayUpload(account, name) || call.headers['x-metadata']) return accessDenied();
    const existing = objects.get(name);
    if (existing && call.headers['x-upsert'] !== 'true')
      return storageError('409', 'Duplicate', 'Duplicate', 'The resource already exists');
    if (existing && !mayChange(account, name)) return accessDenied();
    objects.set(name, {
      bytes: Buffer.from(call.body),
      owner: account.userId,
      contentType: call.headers['content-type'],
      created_at: existing?.created_at ?? micros(),
      updated_at: micros(),
    });
    return { status: 200, body: { Key: `threatlint-reports/${name}` } };
  }

  function removeObjects(account, names) {
    if (!Array.isArray(names) || !names.length || names.length > 1000)
      return storageError('400', 'InvalidRequest', 'Error', 'prefixes must hold 1 to 1000 names');
    const gone = names.filter(name => objects.has(name) && mayChange(account, name));
    for (const name of gone) objects.delete(name);
    return { status: 200, body: gone.map(name => ({ name })) };
  }

  /** Storage's answer to call: { status, body }, body a Buffer for a download. */
  function answerStorage(call, account) {
    if (call.headers.apikey !== KEY)
      return { status: 401, body: { message: 'No API key found in request' } };
    if (!account) return storageError('400', 'InvalidJWT', 'InvalidJWT', 'jwt malformed');
    if (call.name === 'storage:upload') return upload(account, call.object, call);
    if (call.name === 'storage:remove') return removeObjects(account, call.objects);
    return mayRead(account, call.object)
      ? { status: 200, body: Buffer.from(objects.get(call.object).bytes) }
      : storageError('404', 'NoSuchKey', 'not_found', 'Object not found');
  }

  /** work, or the rejection fetch gives when signal aborts first. */
  function unlessAborted(work, signal) {
    if (!signal) return work;
    return new Promise((resolve, reject) => {
      const stop = () => reject(signal.reason);
      if (signal.aborted) return stop();
      signal.addEventListener('abort', stop, { once: true });
      return work.then(resolve, reject).finally(() => signal.removeEventListener('abort', stop));
    });
  }

  async function storage(url, init) {
    const method = init.method || 'GET';
    const object = OBJECT_PATH.exec(url.pathname);
    const headers = Object.fromEntries(new Headers(init.headers));
    const call = { method, path: url.pathname, query: {}, headers, body: init.body ?? null };
    if (object) call.object = object[2].split('/').map(decodeURIComponent).join('/');
    if (object && !object[1] && method === 'POST') call.name = 'storage:upload';
    else if (object?.[1] && method === 'GET') call.name = 'storage:download';
    else if (url.pathname === REMOVE_PATH && method === 'DELETE') {
      call.name = 'storage:remove';
      call.objects = JSON.parse(init.body).prefixes;
    } else call.name = `${method} ${url.pathname}`;
    if (call.name === 'storage:upload') call.body = Buffer.from(init.body);
    stub.calls.push(call);
    if (stub.holds[call.name]) await unlessAborted(stub.holds[call.name].gate, init.signal);
    const token = String(headers.authorization || '').replace(/^Bearer /, '');
    const known = ['storage:upload', 'storage:download', 'storage:remove'].includes(call.name);
    const reply =
      stub.failures[call.name]?.(call) ||
      (known
        ? answerStorage(call, stub.tokens.get(token) || null)
        : { status: 404, body: { message: 'unknown' } });
    const binary = Buffer.isBuffer(reply.body);
    return new Response(binary ? reply.body : JSON.stringify(reply.body), {
      status: reply.status,
      headers: { 'content-type': binary ? 'application/octet-stream' : 'application/json' },
    });
  }

  const { fetchImpl } = stub;
  stub.fetchImpl = async (input, init = {}) => {
    const url = new URL(String(input));
    if (url.origin === PROJECT_URL && url.pathname.startsWith('/storage/v1/'))
      return storage(url, init);
    const response = await fetchImpl(input, init);
    // The organizations fake checks the membership and answers false: it keeps no reports.
    if (url.pathname !== `${RPC_PATH}threatlint_id_taken` || response.status !== 200)
      return response;
    const token = String(new Headers(init.headers).get('authorization')).replace(/^Bearer /, '');
    const { p_org: orgId, p_id: id } = JSON.parse(init.body);
    const row = reports.get(keyOf(orgId, id));
    await response.arrayBuffer();
    const taken = Boolean(row && row.owner_github_id !== githubIdOf(stub.tokens.get(token)));
    return new Response(JSON.stringify(taken), { status: 200 });
  };

  // ── For tests ──

  const { call: callOrganizations, loseAnswer, busy: holdOrganization } = project;
  project.call = (person, name, args = {}) =>
    Object.hasOwn(OPERATIONS, name)
      ? perform(person, name, args)
      : callOrganizations(person, name, args);
  project.loseAnswer = (name, { times = 1, status = 504 } = {}) => {
    if (Object.hasOwn(OPERATIONS, name) && name !== 'threatlint_id_taken')
      lost.set(name, { times, status });
    else loseAnswer(name, { times, status });
  };
  project.busy = (org, on = true) => {
    holdOrganization(org, on);
    if (on) busy.add(idOf(org));
    else busy.delete(idOf(org));
  };

  project.report = (org, id) => reports.get(keyOf(idOf(org), id)) ?? null;

  project.publish = (person, org, report = {}, files = { md: Buffer.from('# Report\n') }) => {
    const orgId = idOf(org);
    const version = report.version ?? crypto.randomBytes(12).toString('hex');
    const value = model.normalizePublishedReport(
      publishedReport({ createdAt: nowMs() - 60_000, ...report, version }),
    );
    const formats = Object.keys(TYPES).filter(format => files[format]);
    const headers = { 'x-upsert': 'true' };
    for (const format of formats) {
      const name = `${orgId}/${value.id}/${version}/report.${format}`;
      const stored = upload(person, name, {
        headers: { ...headers, 'content-type': TYPES[format] },
        body: files[format],
      });
      if (stored.status !== 200)
        throw new Error(`the upload of ${name} was refused: ${stored.body.code}`);
    }
    const answer = perform(person, 'threatlint_publish_report', {
      p_org: orgId,
      p_report: {
        ...value,
        origin: report.origin ?? ORIGIN,
        formats: Object.fromEntries(formats.map(format => [format, true])),
        artifacts: Object.fromEntries(
          formats.map(format => [
            format,
            { sha256: sha256(files[format]), size: files[format].length },
          ]),
        ),
        agents: agentIdsMatching(value.agentId),
      },
      p_findings: value.findings,
    });
    if (answer.status !== 200) throw new Error(answer.body.message);
    return { id: value.id, version, status: answer.body.status };
  };

  project.publishing = (person, { outlasts = false } = {}) => {
    const actor = String(person.githubId);
    let end;
    const ended = new Promise(resolve => {
      end = resolve;
    });
    publishing.set(actor, { ended, outlasts });
    return {
      end() {
        publishing.delete(actor);
        end();
      },
    };
  };
  t?.after?.(() => {
    publishing.clear();
  });

  project.quotas = (org, { reports: count = null, bytes = null } = {}) => {
    Object.assign(organizations.get(idOf(org)), { report_quota: count, byte_quota: bytes });
  };

  project.age = (ms, name) => {
    const list = name === undefined ? [...objects.values()] : [objects.get(name)];
    if (list.includes(undefined)) throw new TypeError(`no object ${name}`);
    for (const object of list) {
      object.created_at -= ms * 1000;
      object.updated_at -= ms * 1000;
    }
  };

  return project;
}

module.exports = { startOrganizationsLibrary, LIBRARY_SETTINGS, callName };

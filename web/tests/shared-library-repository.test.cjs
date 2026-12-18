'use strict';

/**
 * Feature: the shared report library on Supabase keeps the report library repository contract
 * (web/lib/shared-library/repository.cjs): files go to Storage before the version is recorded, a
 * refusal cleans up after itself and arrives as the LibraryRejection library-sync.cjs expects, and
 * every row another member wrote is shaped before it is answered.
 *
 * Supabase is a fake behind fetchImpl (Storage objects, the publish and delete functions, and canned
 * answers for the reads); the session is a fake with the real refresh-once rule. No scenario reaches
 * the network. The fake is a project with only migration 0001 (the 0002 functions answer PGRST202,
 * so files are removed as 0001 removes them) unless setup({ migration: '0002' }): then the archive
 * plan, Storage's move and the 0002 reads answer, and a DELETE removes nothing.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const model = require('../lib/data/library-model.cjs');
const { createSupabaseClient, SupabaseError } = require('../lib/shared-library/client.cjs');
const { createSupabaseRepository, SCOPE } = require('../lib/shared-library/repository.cjs');
const { publishedReport } = require('./helpers/library-conformance.cjs');

const URL_VALUE = 'https://abcdefghijklmnopqrst.supabase.co';
const ALICE = Object.freeze({
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Alice',
  email: 'alice@example.com',
});
const BOB = Object.freeze({
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Bob',
  email: 'bob@example.com',
});
const ORIGIN = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const OTHER_ORIGIN = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
const V1 = '0123456789abcdef01234567';
const V2 = 'fedcba9876543210fedcba98';
const OWNER = Object.freeze({ id: ALICE.id, name: ALICE.name });
const PAGE = Object.freeze({ offset: 0, limit: 50 });
const REPORT_FILTERS = Object.freeze({ q: '', source: '', agent: '', mine: false, ...PAGE });
const FINDING_FILTERS = Object.freeze({
  q: '',
  severity: '',
  disposition: '',
  source: '',
  report: '',
  mine: false,
  ...PAGE,
});
const VIEWER = Object.freeze({ id: ALICE.id, origin: ORIGIN });

const reply = (status, body) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
const raised = (code, sqlState = 'P0001', status = 400) =>
  reply(status, { code: sqlState, message: code, details: null, hint: null });
/** Storage's row level security refusal of an upload, as Storage sends it. */
const accessDenied = () =>
  reply(400, {
    statusCode: '403',
    code: 'AccessDenied',
    error: 'Unauthorized',
    message: 'new row violates row-level security policy',
  });
/** The migration's own text of the ownerReports refusal (it starts with 'Not published:'). */
const OWNER_REPORTS_TEXT =
  'Not published: you already keep 2000 reports in the library, the most one member may keep. Delete reports you no longer need from the Report library.';

/**
 * A fake project: objects (name -> { bytes, contentType }), reports (id -> row), the order of calls
 * (upload:<name>, rpc:<name>, remove, move:<from>, download:<name>, rest:<table>), and
 * override[name] to answer a function or Storage step ('upload:<format>', 'remove', 'download',
 * 'move') with a Response instead. An upload of a name that exists is Duplicate (x-upsert false).
 * With migration '0002', threatlint_archive_plan plans the member's files of deleted reports and
 * replaced versions as archive/<n>/<name>, and a move of a planned name archives it (moved lists
 * the names moved); 0001's functions are there too.
 */
function fakeProject({ migration = '0001' } = {}) {
  const project = {
    objects: new Map(),
    reports: new Map(),
    calls: [],
    removed: [],
    moved: [],
    published: [],
    override: {},
    answers: {},
    plans: new Map(),
  };
  const own = name => name.split('/')[0];
  const publish = (uid, { p_report: report, p_findings: findings }) => {
    const existing = project.reports.get(report.id);
    if (existing && existing.owner_id !== uid)
      return raised('library_owner_conflict: Report belongs to another member');
    if (existing?.deleted_at) return reply(200, { status: 'deleted', id: report.id });
    if (existing?.version === report.version)
      return reply(200, { status: 'unchanged', id: report.id, version: report.version });
    for (const format of ['md', 'pdf', 'docx']) {
      if (format !== 'md' && !report.formats[format]) continue;
      if (!project.objects.has(`${uid}/${report.id}/${report.version}/report.${format}`))
        return raised('library_artifact_missing: The report has no Markdown file in storage');
    }
    project.published.push({ report, findings });
    project.reports.set(report.id, {
      ...report,
      owner_id: uid,
      has_pdf: report.formats.pdf,
      has_docx: report.formats.docx,
      deleted_at: null,
      versions: [...(existing?.versions || []), report.version],
    });
    return reply(200, {
      status: 'published',
      id: report.id,
      version: report.version,
      previous_version: existing?.version ?? null,
    });
  };
  project.fetchImpl = async (url, init) => {
    const target = new URL(url);
    const uid = (init.headers.Authorization || '').includes('bob') ? BOB.id : ALICE.id;
    const object = /^\/storage\/v1\/object\/(authenticated\/)?threatlint-reports\/(.+)$/.exec(
      target.pathname,
    );
    if (object && init.method === 'POST') {
      const name = decodeURIComponent(object[2]);
      project.calls.push(`upload:${name}`);
      const injected = project.override[`upload:${name.split('.').at(-1)}`]?.();
      if (injected) return injected;
      // may_upload: only the member's own folder, and never an id another member's report holds.
      const holder = project.reports.get(name.split('/')[1]);
      if (own(name) !== uid || (holder && holder.owner_id !== uid)) return accessDenied();
      if (project.objects.has(name) && init.headers['x-upsert'] !== 'true')
        return reply(400, {
          statusCode: '409',
          error: 'Duplicate',
          message: 'The resource already exists',
        });
      project.objects.set(name, {
        bytes: Buffer.from(init.body),
        contentType: init.headers['Content-Type'],
      });
      return reply(200, { Key: `threatlint-reports/${name}` });
    }
    if (object && init.method === 'GET') {
      const name = decodeURIComponent(object[2]);
      project.calls.push(`download:${name}`);
      const injected = project.override.download?.();
      if (injected) return injected;
      const stored = project.objects.get(name);
      return stored
        ? new Response(stored.bytes, { status: 200 })
        : reply(400, { statusCode: '404', error: 'NoSuchKey', message: 'Object not found' });
    }
    if (target.pathname === '/storage/v1/object/threatlint-reports' && init.method === 'DELETE') {
      const { prefixes } = JSON.parse(init.body);
      project.calls.push('remove');
      const injected = project.override.remove?.();
      if (injected) return injected;
      // From 0002 on no member delete policy exists: Storage removes nothing.
      if (migration === '0002') return reply(200, []);
      project.removed.push(...prefixes);
      for (const name of prefixes) if (own(name) === uid) project.objects.delete(name);
      return reply(200, []);
    }
    if (target.pathname === '/storage/v1/object/move' && init.method === 'POST') {
      const body = JSON.parse(init.body);
      project.calls.push(`move:${body.sourceKey}`);
      const injected = project.override.move?.(body);
      if (injected) return injected;
      const stored = project.objects.get(body.sourceKey);
      if (!stored || own(body.sourceKey) !== uid)
        return reply(400, { statusCode: '404', error: 'NoSuchKey', message: 'Object not found' });
      if (project.plans.get(body.destinationKey) !== body.sourceKey) return accessDenied();
      project.objects.delete(body.sourceKey);
      project.objects.set(body.destinationKey, stored);
      project.moved.push(body.sourceKey);
      return reply(200, { message: 'Successfully moved' });
    }
    const rpc = /^\/rest\/v1\/rpc\/([a-z_]+)$/.exec(target.pathname);
    if (rpc) {
      const name = rpc[1];
      const body = JSON.parse(init.body);
      project.calls.push(`rpc:${name}`);
      const injected = project.override[name]?.(body);
      if (injected) return injected;
      if (Object.hasOwn(project.answers, name)) return reply(200, project.answers[name]);
      if (migration === '0002') {
        const live = project.reports.get(body.p_id);
        const shown = live && !live.deleted_at ? live : null;
        if (name === 'threatlint_report_exists') return reply(200, Boolean(shown));
        if (name === 'threatlint_report_file') {
          if (!shown) return reply(200, null);
          const { id, owner_id, version, title, has_pdf, has_docx } = shown;
          return reply(200, { id, owner_id, version, title, has_pdf, has_docx });
        }
        if (name === 'threatlint_archive_plan') {
          const plan = [];
          for (const objectName of project.objects.keys()) {
            const [owner, id, version] = objectName.split('/');
            const row = project.reports.get(id);
            if (owner !== uid || !row || row.owner_id !== uid) continue;
            const replaced = row.version !== version && row.versions?.includes(version);
            if (!row.deleted_at && !replaced) continue;
            const to = `archive/${project.plans.size + 1}/${objectName}`;
            project.plans.set(to, objectName);
            plan.push({ from: objectName, to });
          }
          return reply(200, plan);
        }
      }
      if (name === 'threatlint_publish_report') return publish(uid, body);
      if (name === 'threatlint_my_versions')
        return reply(
          200,
          Object.fromEntries(
            [...project.reports.values()]
              .filter(row => row.owner_id === uid)
              .map(row => [row.id, row.deleted_at ? 'deleted' : row.version]),
          ),
        );
      if (name === 'threatlint_delete_report') {
        const row = project.reports.get(body.p_id);
        if (!row || row.deleted_at) return reply(200, null);
        if (row.owner_id !== uid)
          return raised('library_delete_forbidden: Only Bob can delete this report');
        row.deleted_at = 1;
        return reply(200, { id: row.id, version: row.version, formats: row.formats });
      }
      // Every row counts, deleted ones too: what the SQL reads as the security definer.
      if (name === 'threatlint_id_taken')
        return reply(
          200,
          [...project.reports.values()].some(row => row.id === body.p_id && row.owner_id !== uid),
        );
      return reply(404, { code: 'PGRST202', message: 'Could not find the function' });
    }
    if (target.pathname === '/rest/v1/threatlint_reports') {
      project.calls.push('rest:threatlint_reports');
      const id = target.searchParams.get('id').replace(/^eq\./, '');
      const row = project.reports.get(id);
      return reply(200, row && !row.deleted_at ? [row] : []);
    }
    return reply(404, { message: 'unknown' });
  };
  return project;
}

/** A session fake: withToken retries once with a new token after unauthorized, like the real one. */
function fakeSession({ member = ALICE, token = 'alice-1' } = {}) {
  const session = {
    current: token,
    refreshes: 0,
    signedIn: member,
    stillMember: true,
    membershipChecks: 0,
    /** A SupabaseError the token refresh fails with (thrown before the work runs), or null. */
    refreshFailure: null,
    async withToken(work) {
      if (session.refreshFailure) throw session.refreshFailure;
      const used = session.current;
      try {
        return await work(used);
      } catch (error) {
        if (!(error instanceof SupabaseError) || error.kind !== 'unauthorized') throw error;
        session.refreshes++;
        session.current = `${used}-refreshed`;
        return work(session.current);
      }
    },
    member: () => session.signedIn,
    origin: () => ORIGIN,
    async checkMembership() {
      session.membershipChecks++;
      return session.stillMember ? session.signedIn : null;
    },
  };
  return session;
}

function setup({ member = ALICE, token, migration } = {}) {
  const project = fakeProject({ migration });
  const session = fakeSession({ member, token });
  const logs = [];
  const client = createSupabaseClient({
    url: URL_VALUE,
    key: 'sb_publishable_example',
    fetchImpl: project.fetchImpl,
  });
  const library = createSupabaseRepository({ client, session, log: message => logs.push(message) });
  return { project, session, library, logs };
}

const report = (overrides = {}) => publishedReport({ version: V1, ...overrides });
const files = (formats = ['md', 'pdf']) =>
  Object.fromEntries(formats.map(format => [format, Buffer.from(`${format} file`)]));
const names = (id, version, formats = ['md', 'pdf', 'docx']) =>
  formats.map(format => `${ALICE.id}/${id}/${version}/report.${format}`);

async function rejection(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail('expected a refusal');
}

describe('Feature: publishing uploads the files, then records the version', () => {
  it('Scenario: Given a new report with Markdown and PDF when published then both files are uploaded under owner/id/version before the function is called with the shaped report', async () => {
    const { project, library } = setup();
    const value = report();
    const result = await library.upsert(SCOPE, OWNER, value, files());
    assert.deepEqual(result, { status: 'published', id: value.id });
    const [md, pdf] = names(value.id, V1);
    assert.deepEqual(project.calls, [
      `upload:${md}`,
      `upload:${pdf}`,
      'rpc:threatlint_publish_report',
    ]);
    assert.equal(project.objects.get(md).contentType, 'text/markdown');
    assert.equal(project.objects.get(pdf).contentType, 'application/pdf');
    const [{ report: sent, findings }] = project.published;
    const shaped = model.normalizePublishedReport(value);
    assert.deepEqual(sent, {
      id: value.id,
      version: V1,
      origin: ORIGIN,
      formats: { md: true, pdf: true, docx: false },
      agent_id: shaped.agentId,
      label: shaped.label,
      title: shaped.title,
      source_kind: shaped.sourceKind,
      source_label: shaped.sourceLabel,
      workspace: shaped.workspace,
      created_at: shaped.createdAt,
      summary: shaped.summary,
      quality: shaped.quality,
      conversion_note: shaped.conversionNote,
      finding_count: 2,
      severity_counts: model.severityCounts(shaped.findings),
      upload: shaped.upload,
      local: shaped.local,
    });
    assert.deepEqual(findings, JSON.parse(JSON.stringify(shaped.findings)));
  });

  it('Scenario: Given a published report when a new version is published then the replaced version’s three file names are removed', async () => {
    const { project, library } = setup();
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files());
    await library.upsert(SCOPE, OWNER, { ...value, version: V2 }, files(['md']));
    assert.deepEqual(project.removed, names(value.id, V1));
    assert.deepEqual([...project.objects.keys()], names(value.id, V2, ['md']));
  });

  it('Scenario: Given the version the library holds when published again then it is unchanged and its files stay', async () => {
    const { project, library } = setup();
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files());
    const result = await library.upsert(SCOPE, OWNER, value, files());
    assert.deepEqual(result, { status: 'unchanged', id: value.id });
    assert.deepEqual(project.removed, []);
    assert.equal(project.objects.size, 2);
  });

  it('Scenario: Given a report its owner deleted from the library when it is published again then it stays deleted and the new uploads are removed', async () => {
    const { project, library } = setup();
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files(['md']));
    await library.remove(VIEWER, value.id);
    project.removed.length = 0;
    const result = await library.upsert(SCOPE, OWNER, { ...value, version: V2 }, files(['md']));
    assert.deepEqual(result, { status: 'deleted', id: value.id });
    assert.deepEqual(project.removed, names(value.id, V2, ['md']));
  });

  it('Scenario: Given an AVIT report, a version the library cannot store, or no Markdown when published then it is refused before anything is uploaded', async () => {
    const { project, library } = setup();
    for (const [value, artifacts, code] of [
      [report({ sourceKind: 'avit' }), files(), 'library_report_avit'],
      [report({ version: 'v1' }), files(), 'library_report_invalid'],
      [report({ version: `${V1}/../x` }), files(), 'library_report_invalid'],
      [report(), files(['pdf']), 'library_report_invalid'],
    ]) {
      const error = await rejection(library.upsert(SCOPE, OWNER, value, artifacts));
      assert.equal(error.rejected, true);
      assert.equal(error.code, code);
    }
    assert.deepEqual(project.calls, []);
  });

  it('Scenario: Given another scope or another owner when published then it is a programming error', async () => {
    const { library } = setup();
    await assert.rejects(library.upsert('org:org_other', OWNER, report(), files()), TypeError);
    await assert.rejects(library.upsert(SCOPE, { id: BOB.id }, report(), files()), TypeError);
  });

  it('Scenario: Given a member signed out meanwhile when published then the pass ends as unavailable', async () => {
    const { library, session } = setup();
    session.signedIn = null;
    const error = await rejection(library.upsert(SCOPE, OWNER, report(), files()));
    assert.equal(error.kind, 'unavailable');
    assert.equal(error.code, 'signed_out');
  });
});

describe('Feature: refusals arrive as library-sync expects and clean up their uploads', () => {
  it('Scenario: Given a quota refusal when published then it is a LibraryRejection library_quota_exceeded with its quota, and the uploads are removed', async () => {
    const { project, library } = setup();
    project.override.threatlint_publish_report = () =>
      raised(`library_quota_exceeded:ownerReports: ${OWNER_REPORTS_TEXT}`);
    const value = report();
    const error = await rejection(library.upsert(SCOPE, OWNER, value, files()));
    assert.ok(error instanceof model.LibraryRejection);
    assert.equal(error.rejected, true);
    assert.equal(error.code, 'library_quota_exceeded');
    assert.equal(error.quota, 'ownerReports');
    assert.deepEqual(project.removed, names(value.id, V1, ['md', 'pdf']));
    assert.equal(project.objects.size, 0);
  });

  it('Scenario: Given the migration’s own quota text, which starts with "Not published:", when a publish is refused then the member reads "Not published:" once', async () => {
    const { project, library } = setup();
    project.override.threatlint_publish_report = () =>
      raised(`library_quota_exceeded:ownerReports: ${OWNER_REPORTS_TEXT}`);
    const error = await rejection(library.upsert(SCOPE, OWNER, report(), files()));
    assert.equal(error.message, OWNER_REPORTS_TEXT);
    assert.match(error.message, /^Not published: you already keep 2000 reports/);
    assert.doesNotMatch(error.message, /Not published:.*Not published:/i);
  });

  it('Scenario: Given any other library_ refusal with or without the prefix when published then its message starts with "Not published:" exactly once', async () => {
    for (const text of [
      'Not published: the library already holds 20000 reports, the most it keeps.',
      'the evidence of one of its findings is larger than the shared library accepts (128 KiB)',
    ]) {
      const { project, library } = setup();
      project.override.threatlint_publish_report = () => raised(`library_invalid_report: ${text}`);
      const error = await rejection(library.upsert(SCOPE, OWNER, report(), files()));
      assert.equal(error.code, 'library_invalid_report');
      assert.equal(error.message, `Not published: ${text.replace(/^Not published: /, '')}`);
      assert.equal(error.message.match(/Not published:/g).length, 1);
    }
  });

  it('Scenario: Given every other refusal of the data when published then each is a LibraryRejection with its own code', async () => {
    for (const [answer, code] of [
      [
        raised('library_owner_conflict: Report belongs to another member'),
        'library_owner_conflict',
      ],
      [
        raised('library_artifact_missing: The report has no Markdown file'),
        'library_artifact_missing',
      ],
      [
        raised('library_invalid_report: the version is not 24 hexadecimal digits'),
        'library_invalid_report',
      ],
      [reply(400, { code: '22P02', message: 'invalid input syntax' }), 'library_report_invalid'],
      [
        reply(409, { code: '23514', message: 'violates check constraint' }),
        'library_report_invalid',
      ],
    ]) {
      const { project, library } = setup();
      project.override.threatlint_publish_report = () => answer;
      const error = await rejection(library.upsert(SCOPE, OWNER, report(), files()));
      assert.equal(error.rejected, true, code);
      assert.equal(error.code, code);
      assert.equal(model.isDataError(error), false);
      assert.equal(project.objects.size, 0, `${code}: uploads removed`);
    }
  });

  it('Scenario: Given Storage refuses the PDF as too large or of the wrong type when published then it is a LibraryRejection and the Markdown already uploaded is removed', async () => {
    for (const [answer, code] of [
      [
        reply(400, { statusCode: '413', error: 'EntityTooLarge', message: 'too large' }),
        'library_artifact_too_large',
      ],
      [
        reply(400, { statusCode: '415', error: 'InvalidMimeType', message: 'mime' }),
        'library_artifact_refused',
      ],
    ]) {
      const { project, library } = setup();
      project.override['upload:pdf'] = () => answer;
      const value = report();
      const error = await rejection(library.upsert(SCOPE, OWNER, value, files()));
      assert.equal(error.code, code);
      assert.equal(error.rejected, true);
      assert.deepEqual(project.removed, names(value.id, V1, ['md']));
      assert.equal(project.calls.includes('rpc:threatlint_publish_report'), false);
    }
  });

  it('Scenario: Given Storage refuses an upload of a member whose folder is at the storage cap, when published, then it is a storage quota refusal (retried after the quota wait), never another member’s id, and the uploads are removed', async () => {
    const { project, library, session } = setup();
    project.override['upload:pdf'] = accessDenied;
    const value = report();
    const error = await rejection(library.upsert(SCOPE, OWNER, value, files()));
    assert.ok(error instanceof model.LibraryRejection);
    assert.equal(error.code, 'library_quota_exceeded');
    assert.equal(error.quota, 'storage');
    assert.match(error.message, /^Not published: the shared library’s storage refused its files/);
    assert.match(error.message, /6,100 files/);
    assert.doesNotMatch(error.message, /another member/);
    assert.equal(session.membershipChecks, 1);
    assert.ok(project.calls.includes('rpc:threatlint_id_taken'));
    assert.equal(project.calls.includes('rpc:threatlint_publish_report'), false);
    assert.deepEqual(project.removed, names(value.id, V1, ['md']));
  });

  it('Scenario: Given Storage refuses the upload because another member’s report holds the id, when published, then it is library_owner_conflict', async () => {
    const { project, library } = setup();
    const value = report();
    project.reports.set(value.id, {
      id: value.id,
      owner_id: BOB.id,
      version: V2,
      deleted_at: null,
    });
    const error = await rejection(library.upsert(SCOPE, OWNER, value, files()));
    assert.equal(error.rejected, true);
    assert.equal(error.code, 'library_owner_conflict');
    assert.match(error.message, /another member already published a report with this id/);
    assert.equal(project.objects.size, 0);
  });

  it('Scenario: Given Storage refuses the upload because another member’s deleted report holds the id, which reads cannot see, when published, then it is library_owner_conflict, never a storage quota', async () => {
    const { project, library } = setup();
    const value = report();
    project.reports.set(value.id, {
      id: value.id,
      owner_id: BOB.id,
      version: V2,
      deleted_at: 1765700000000,
    });
    const error = await rejection(library.upsert(SCOPE, OWNER, value, files()));
    assert.equal(error.rejected, true);
    assert.equal(error.code, 'library_owner_conflict');
    assert.equal(error.quota, undefined);
    assert.ok(project.calls.includes('rpc:threatlint_id_taken'));
    assert.equal(project.objects.size, 0);
  });

  it('Scenario: Given a 403 while the member still belongs to the library when published then it is library_owner_conflict and is not retried', async () => {
    const { project, library, session } = setup();
    project.override.threatlint_publish_report = () =>
      reply(403, { code: '42501', message: 'permission denied for function' });
    const error = await rejection(library.upsert(SCOPE, OWNER, report(), files()));
    assert.equal(error.rejected, true);
    assert.equal(error.code, 'library_owner_conflict');
    assert.equal(session.membershipChecks, 1);
    assert.equal(project.objects.size, 0);
  });

  it('Scenario: Given a 403 because the member was removed from the library when published then the pass ends as unavailable', async () => {
    const { project, library, session } = setup();
    session.stillMember = false;
    project.override.threatlint_publish_report = () =>
      reply(403, { code: '42501', message: 'not_member: you are not a member of this library' });
    const error = await rejection(library.upsert(SCOPE, OWNER, report(), files()));
    assert.ok(error instanceof SupabaseError);
    assert.equal(error.kind, 'unavailable');
    assert.equal(error.code, 'not_member');
    assert.equal(error.rejected, undefined);
  });

  it('Scenario: Given the project is unavailable or rate limited when the version is recorded then the error is thrown as is, and the uploads are left to the sweep', async () => {
    for (const [answer, kind] of [
      [reply(503, { message: 'upstream' }), 'unavailable'],
      [reply(429, { message: 'slow down' }), 'rate_limited'],
    ]) {
      const { project, library } = setup();
      project.override.threatlint_publish_report = () => answer;
      const error = await rejection(library.upsert(SCOPE, OWNER, report(), files()));
      assert.ok(error instanceof SupabaseError);
      assert.equal(error.kind, kind);
      assert.equal(error.rejected, undefined);
      if (kind === 'unavailable') assert.equal(project.objects.size, 2);
    }
  });

  it('Scenario: Given the database cancels the publish for its statement timeout (57014) when published then it is this report’s failure, tried again later and never refused for good, with a reason that does not call the report too large', async () => {
    const { project, library } = setup();
    project.override.threatlint_publish_report = () =>
      reply(500, { code: '57014', message: 'canceling statement due to statement timeout' });
    const value = report();
    const error = await rejection(library.upsert(SCOPE, OWNER, value, files()));
    assert.ok(error instanceof SupabaseError);
    assert.equal(error.rejected, undefined);
    assert.equal(error.kind, 'unavailable');
    assert.equal(error.code, '57014');
    assert.equal(error.perReport, true);
    assert.equal(
      error.message,
      'The shared library did not finish storing the report within its time limit',
    );
    assert.doesNotMatch(error.message, /too large/);
    // The cancelled call rolled back: nothing was recorded, so its uploads go.
    assert.deepEqual(project.removed, names(value.id, V1, ['md', 'pdf']));
  });

  it('Scenario: Given the member’s publish lock is held past lock_timeout (55P03) when published then the pass ends as unavailable (not this report’s failure) and the uploads go', async () => {
    const { project, library } = setup();
    project.override.threatlint_publish_report = () =>
      reply(500, { code: '55P03', message: 'canceling statement due to lock timeout' });
    const value = report();
    const error = await rejection(library.upsert(SCOPE, OWNER, value, files()));
    assert.equal(error.kind, 'unavailable');
    assert.equal(error.code, '55P03');
    assert.equal(error.perReport, undefined);
    assert.equal(error.rejected, undefined);
    assert.deepEqual(project.removed, names(value.id, V1, ['md', 'pdf']));
  });

  it('Scenario: Given this report’s own upload or publish times out, answers 5xx or answers nonsense when published then the error is marked perReport, so the pass goes on with the next report', async () => {
    const timedOut = () => {
      throw Object.assign(new Error('aborted'), { name: 'AbortError' });
    };
    for (const [step, answer, code] of [
      ['threatlint_publish_report', () => reply(503, { message: 'upstream' }), 'http_503'],
      ['upload:md', () => reply(502, { statusCode: '502', error: 'bad gateway' }), 'bad gateway'],
      ['upload:pdf', () => reply(400, { statusCode: '503', message: 'busy' }), 'http_503'],
      ['threatlint_publish_report', () => reply(200, { status: 'maybe' }), 'bad_answer'],
    ]) {
      const { project, library } = setup();
      project.override[step] = answer;
      const error = await rejection(library.upsert(SCOPE, OWNER, report(), files()));
      assert.equal(error.kind, 'unavailable', step);
      assert.equal(error.code, code);
      assert.equal(error.perReport, true, `${step}: ${code}`);
    }
    // A timeout: the client gives up on a call that never answers.
    const project = fakeProject();
    const session = fakeSession();
    const library = createSupabaseRepository({
      client: createSupabaseClient({
        url: URL_VALUE,
        key: 'sb_publishable_example',
        timeoutMs: 20,
        fetchImpl: async (url, init) =>
          new URL(url).pathname.endsWith('/threatlint_publish_report')
            ? new Promise((_resolve, reject) =>
                init.signal.addEventListener('abort', () => reject(timedOut)),
              )
            : project.fetchImpl(url, init),
      }),
      session,
      log: () => {},
    });
    const error = await rejection(library.upsert(SCOPE, OWNER, report(), files(['md'])));
    assert.equal(error.code, 'timeout');
    assert.equal(error.perReport, true);
  });

  it('Scenario: Given the network is down, the token refresh fails or the member was removed when published then the error is not marked perReport, so the pass ends', async () => {
    const down = setup();
    down.project.override['upload:md'] = () => {
      throw new TypeError('fetch failed');
    };
    const network = await rejection(down.library.upsert(SCOPE, OWNER, report(), files()));
    assert.equal(network.code, 'network');
    assert.equal(network.perReport, undefined);

    const refresh = setup();
    refresh.session.refreshFailure = new SupabaseError(
      'unavailable',
      'timeout',
      'The shared library sign-in service did not answer in time',
    );
    const refreshed = await rejection(refresh.library.upsert(SCOPE, OWNER, report(), files()));
    assert.equal(refreshed.code, 'timeout');
    assert.equal(refreshed.perReport, undefined);

    const removed = setup();
    removed.session.stillMember = false;
    removed.project.override['upload:md'] = accessDenied;
    const gone = await rejection(removed.library.upsert(SCOPE, OWNER, report(), files()));
    assert.equal(gone.code, 'not_member');
    assert.equal(gone.perReport, undefined);
  });

  it('Scenario: Given an upload that fails as unavailable when published then nothing is recorded and what was uploaded goes', async () => {
    const { project, library } = setup();
    project.override['upload:pdf'] = () => reply(503, { statusCode: '503', error: 'down' });
    const value = report();
    const error = await rejection(library.upsert(SCOPE, OWNER, value, files()));
    assert.equal(error.kind, 'unavailable');
    assert.deepEqual(project.removed, names(value.id, V1, ['md']));
  });

  it('Scenario: Given an expired token when a file is uploaded then the token is refreshed once and the upload retried', async () => {
    const { project, library, session } = setup();
    let first = true;
    project.override['upload:md'] = () => {
      if (!first) return null;
      first = false;
      return reply(400, { statusCode: '400', error: 'InvalidJWT', message: 'jwt expired' });
    };
    const result = await library.upsert(SCOPE, OWNER, report(), files(['md']));
    assert.equal(result.status, 'published');
    assert.equal(session.refreshes, 1);
  });
});

describe('Feature: on a project with migration 0002, no file is deleted: unused files move into the archive', () => {
  const moves = project => project.calls.filter(call => call.startsWith('move:'));

  it('Scenario: Given the member’s own report when it is deleted then the delete function runs, then the archive plan, then one move per planned file, and never a DELETE', async () => {
    const { project, library } = setup({ migration: '0002' });
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files());
    project.calls.length = 0;
    assert.deepEqual(await library.remove(VIEWER, value.id), { id: value.id, ownerId: ALICE.id });
    const [md, pdf] = names(value.id, V1);
    assert.deepEqual(project.calls, [
      'rpc:threatlint_delete_report',
      'rpc:threatlint_archive_plan',
      `move:${md}`,
      `move:${pdf}`,
    ]);
    assert.deepEqual(project.moved, [md, pdf]);
    assert.deepEqual([...project.objects.keys()], [`archive/1/${md}`, `archive/2/${pdf}`]);
    assert.deepEqual(project.removed, []);
    assert.equal(library.legacy(), false);
  });

  it('Scenario: Given a published report when a new version replaces it then the plan is asked and the replaced version’s files are moved, the new ones kept', async () => {
    const { project, library } = setup({ migration: '0002' });
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files());
    project.calls.length = 0;
    await library.upsert(SCOPE, OWNER, { ...value, version: V2 }, files(['md']));
    const [newMd] = names(value.id, V2, ['md']);
    const [md, pdf] = names(value.id, V1);
    assert.deepEqual(project.calls, [
      `upload:${newMd}`,
      'rpc:threatlint_publish_report',
      'rpc:threatlint_archive_plan',
      `move:${md}`,
      `move:${pdf}`,
    ]);
    assert.ok(project.objects.has(newMd));
    assert.equal(project.calls.includes('remove'), false);
  });

  it('Scenario: Given a refused publish when it fails then its uploads stay, nothing is moved or deleted, and the plan archives them only later', async () => {
    const { project, library } = setup({ migration: '0002' });
    project.override.threatlint_publish_report = () =>
      raised(`library_quota_exceeded:ownerReports: ${OWNER_REPORTS_TEXT}`);
    const value = report();
    const error = await rejection(library.upsert(SCOPE, OWNER, value, files()));
    assert.equal(error.code, 'library_quota_exceeded');
    assert.deepEqual(moves(project), []);
    assert.equal(project.calls.includes('remove'), false);
    assert.deepEqual([...project.objects.keys()], names(value.id, V1, ['md', 'pdf']));
    // Once the project is known to have 0002, a refusal does not even ask the plan.
    project.calls.length = 0;
    project.override.threatlint_publish_report = () =>
      raised(`library_quota_exceeded:ownerReports: ${OWNER_REPORTS_TEXT}`);
    await rejection(library.upsert(SCOPE, OWNER, report(), files(['md'])));
    assert.equal(project.calls.includes('rpc:threatlint_archive_plan'), false);
    assert.equal(project.calls.includes('remove'), false);
  });

  it('Scenario: Given a file Storage already holds when it is uploaded again then its Duplicate counts as uploaded and the version is published', async () => {
    const { project, library } = setup({ migration: '0002' });
    const value = report();
    const [md] = names(value.id, V1, ['md']);
    project.objects.set(md, { bytes: Buffer.from('md file'), contentType: 'text/markdown' });
    const result = await library.upsert(SCOPE, OWNER, value, files(['md']));
    assert.deepEqual(result, { status: 'published', id: value.id });
    assert.deepEqual(project.calls, [`upload:${md}`, 'rpc:threatlint_publish_report']);
  });

  it('Scenario: Given a plan when the sweep runs then it moves the member’s own planned files, skips NoSuchKey and Duplicate, ignores other names, and resolves how many it moved', async () => {
    const { project, library } = setup({ migration: '0002' });
    const [gone, taken, moved] = ['report-1', 'report-2', 'report-3'].map(
      id => `${ALICE.id}/${id}/${V1}/report.md`,
    );
    for (const name of [taken, moved])
      project.objects.set(name, { bytes: Buffer.from('x'), contentType: 'text/markdown' });
    project.plans.set(`archive/7/${taken}`, taken);
    project.plans.set(`archive/8/${moved}`, moved);
    project.objects.set(`archive/7/${taken}`, { bytes: Buffer.from('x') });
    project.override.move = body =>
      body.sourceKey === taken
        ? reply(400, { statusCode: '409', error: 'Duplicate', message: 'exists' })
        : null;
    project.answers.threatlint_archive_plan = [
      { from: gone, to: `archive/6/${gone}` },
      { from: taken, to: `archive/7/${taken}` },
      { from: moved, to: `archive/8/${moved}` },
      {
        from: `${BOB.id}/report-4/${V1}/report.md`,
        to: `archive/9/${BOB.id}/report-4/${V1}/report.md`,
      },
      { from: moved, to: `archive/10/${ALICE.id}/report-5/${V1}/report.md` },
      { from: moved, to: `elsewhere/11/${moved}` },
      {
        from: `${ALICE.id}/../x/${V1}/report.md`,
        to: `archive/12/${ALICE.id}/../x/${V1}/report.md`,
      },
      42,
    ];
    assert.equal(await library.sweep(), 1);
    assert.deepEqual(moves(project), [`move:${gone}`, `move:${taken}`, `move:${moved}`]);
    assert.deepEqual(project.moved, [moved]);
    assert.equal(project.calls.includes('rpc:threatlint_stale_objects'), false);
    assert.equal(project.calls.includes('remove'), false);
  });

  it('Scenario: Given a move the project refuses (AccessDenied) when the sweep runs then that move is skipped and the sweep goes on with the next one', async () => {
    const { project, library } = setup({ migration: '0002' });
    const [first, second] = ['report-1', 'report-2'].map(id => `${ALICE.id}/${id}/${V1}/report.md`);
    for (const name of [first, second])
      project.objects.set(name, { bytes: Buffer.from('x'), contentType: 'text/markdown' });
    project.plans.set(`archive/2/${second}`, second);
    project.answers.threatlint_archive_plan = [
      { from: first, to: `archive/1/${first}` },
      { from: second, to: `archive/2/${second}` },
    ];
    project.override.move = body =>
      body.sourceKey === first
        ? reply(400, { statusCode: '403', error: 'AccessDenied', message: 'refused' })
        : null;
    assert.equal(await library.sweep(), 1);
    assert.deepEqual(moves(project), [`move:${first}`, `move:${second}`]);
    assert.deepEqual(project.moved, [second]);
    assert.ok(project.objects.has(first));
  });

  it('Scenario: Given a move that fails otherwise (HTTP 503) when the sweep runs then it stops there with that error', async () => {
    const { project, library } = setup({ migration: '0002' });
    const [first, second] = ['report-1', 'report-2'].map(id => `${ALICE.id}/${id}/${V1}/report.md`);
    project.answers.threatlint_archive_plan = [
      { from: first, to: `archive/1/${first}` },
      { from: second, to: `archive/2/${second}` },
    ];
    project.override.move = () => reply(503, { message: 'down' });
    const error = await rejection(library.sweep());
    assert.equal(error.code, 'http_503');
    assert.deepEqual(moves(project), [`move:${first}`]);
  });

  it('Scenario: Given the plan fails when a report is deleted then the deletion stands and the log says the files are not archived yet', async () => {
    const { project, library, logs } = setup({ migration: '0002' });
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files(['md']));
    project.override.threatlint_archive_plan = () => reply(503, { message: 'down' });
    assert.deepEqual(await library.remove(VIEWER, value.id), { id: value.id, ownerId: ALICE.id });
    assert.equal(
      logs.at(-1),
      `Shared library: the files of deleted report ${value.id} are not archived yet (http_503); a later sweep archives them.`,
    );
    assert.equal(project.calls.includes('remove'), false);
  });

  it('Scenario: Given live and deleted reports when existence and a download are asked then threatlint_report_exists and threatlint_report_file answer, and no table is read', async () => {
    const { project, library } = setup({ migration: '0002' });
    const kept = report();
    const gone = report();
    await library.upsert(SCOPE, OWNER, kept, files());
    await library.upsert(SCOPE, OWNER, gone, files(['md']));
    await library.remove(VIEWER, gone.id);
    project.calls.length = 0;
    assert.equal(await library.exists(SCOPE, kept.id), true);
    assert.equal(await library.exists(SCOPE, gone.id), false);
    const pdf = await library.artifact(VIEWER, kept.id, 'pdf');
    assert.deepEqual(pdf.content, Buffer.from('pdf file'));
    assert.equal(await library.artifact(VIEWER, gone.id, 'md'), null);
    assert.deepEqual(
      project.calls.filter(call => !call.startsWith('download:')),
      [
        'rpc:threatlint_report_exists',
        'rpc:threatlint_report_exists',
        'rpc:threatlint_report_file',
        'rpc:threatlint_report_file',
      ],
    );
  });
});

describe('Feature: on a project with only migration 0001 (PGRST202), files are removed as before', () => {
  it('Scenario: Given the 0002 functions are missing when existence and a download are asked then the table is read instead', async () => {
    const { project, library } = setup();
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files());
    project.calls.length = 0;
    assert.equal(await library.exists(SCOPE, value.id), true);
    assert.ok(await library.artifact(VIEWER, value.id, 'md'));
    assert.deepEqual(
      project.calls.filter(call => !call.startsWith('download:')),
      [
        'rpc:threatlint_report_exists',
        'rest:threatlint_reports',
        'rpc:threatlint_report_file',
        'rest:threatlint_reports',
      ],
    );
  });

  it('Scenario: Given a report deleted, a refused publish and a sweep when they run then files are removed exactly as 0001 removes them, never moved, and the log says once that 0002 is not applied', async () => {
    const { project, library, logs } = setup();
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files());
    await library.remove(VIEWER, value.id);
    assert.deepEqual(project.removed, names(value.id, V1));
    project.override.threatlint_publish_report = () =>
      raised(`library_quota_exceeded:ownerReports: ${OWNER_REPORTS_TEXT}`);
    const refused = report();
    await rejection(library.upsert(SCOPE, OWNER, refused, files(['md'])));
    assert.deepEqual(project.removed.slice(-1), names(refused.id, V1, ['md']));
    const stale = `${ALICE.id}/report-9/${V1}/report.md`;
    project.answers.threatlint_stale_objects = [stale];
    assert.equal(await library.sweep(), 1);
    assert.deepEqual(project.removed.slice(-1), [stale]);
    assert.equal(
      project.calls.some(call => call.startsWith('move:')),
      false,
    );
    assert.equal(library.legacy(), true);
    assert.deepEqual(
      logs.filter(line => line.includes('migration 0002')),
      [
        'Shared library: this library has not applied migration 0002, so its files are removed as before.',
      ],
    );
  });
});

describe('Feature: versions and existence', () => {
  it('Scenario: Given published and deleted reports when versions are read then each id maps to its version or deleted', async () => {
    const { library } = setup();
    const kept = report();
    const gone = report();
    await library.upsert(SCOPE, OWNER, kept, files(['md']));
    await library.upsert(SCOPE, OWNER, gone, files(['md']));
    await library.remove(VIEWER, gone.id);
    assert.deepEqual(
      await library.versions(SCOPE, ALICE.id),
      new Map([
        [kept.id, V1],
        [gone.id, 'deleted'],
      ]),
    );
    assert.equal(await library.exists(SCOPE, kept.id), true);
    assert.equal(await library.exists(SCOPE, gone.id), false);
    assert.equal(await library.exists(SCOPE, '../etc'), false);
    await assert.rejects(library.versions(SCOPE, BOB.id), TypeError);
  });
});

/** A threatlint_list_reports row as the project answers it. */
function listRow(overrides = {}) {
  return {
    id: 'report-1',
    owner_id: BOB.id,
    owner_name: 'Bob',
    origin: OTHER_ORIGIN,
    agent_id: 'appsec-code-reviewer',
    label: 'Code review',
    title: 'Checkout service review',
    source_kind: 'agent-review',
    source_label: 'Code review',
    workspace: 'checkout-service',
    created_at: 1_700_000_000_000,
    finding_count: 2,
    severity_counts: { HIGH: 1, LOW: 1 },
    upload: null,
    local: null,
    quality_status: 'passed',
    quality_issue_count: 0,
    has_pdf: true,
    has_docx: false,
    version: V1,
    ...overrides,
  };
}

const LOCAL = Object.freeze({
  sessionId: 'bbbbbbbb-0000-4000-8000-000000000001',
  agentId: 'appsec-code-reviewer',
  timestamp: 1_700_000_000_000,
});

describe('Feature: reads answer the gateway JSON, shaped against hostile rows', () => {
  it('Scenario: Given rows of two members when the list is read then each is the model reportDto with owner, mine and formats, and the filters are passed through', async () => {
    const { project, library } = setup();
    project.answers.threatlint_list_reports = {
      total: 7,
      items: [
        listRow(),
        listRow({
          id: 'report-2',
          owner_id: ALICE.id,
          owner_name: 'Alice',
          origin: ORIGIN,
          local: LOCAL,
        }),
      ],
    };
    let sent;
    project.override.threatlint_list_reports = body => {
      sent = body;
      return null;
    };
    const filters = { ...REPORT_FILTERS, q: 'checkout', mine: true, offset: 5, limit: 2 };
    const answer = await library.list(VIEWER, filters);
    assert.deepEqual(sent, {
      p: { q: 'checkout', source: '', agent: '', mine: true, limit: 2, offset: 5 },
    });
    assert.equal(answer.total, 7);
    assert.equal(answer.offset, 5);
    assert.equal(answer.limit, 2);
    const [bob, alice] = answer.reports;
    assert.deepEqual(bob.owner, { id: BOB.id, name: 'Bob' });
    assert.equal(bob.mine, false);
    assert.equal(bob.previewUrl, '/api/library/reports/report-1');
    assert.equal(bob.pdfUrl, '/api/library/reports/report-1/pdf');
    assert.equal(bob.docxUrl, null);
    assert.equal(alice.mine, true);
    assert.equal(alice.sessionId, LOCAL.sessionId);
    assert.match(alice.previewUrl, /^\/api\/report\//);
    assert.deepEqual(
      Object.keys(bob).sort(),
      Object.keys(
        model.reportDto(model.libraryRecord(model.shapePublishedReport(report())), null),
      ).sort(),
    );
  });

  it('Scenario: Given the member’s own report published from another installation when listed then its local reference is not kept', async () => {
    const { project, library } = setup();
    project.answers.threatlint_list_reports = {
      total: 2,
      items: [
        listRow({ owner_id: ALICE.id, origin: OTHER_ORIGIN, local: LOCAL }),
        listRow({ id: 'report-3', owner_id: BOB.id, origin: ORIGIN, local: LOCAL }),
      ],
    };
    const { reports } = await library.list(VIEWER, REPORT_FILTERS);
    for (const dto of reports) {
      assert.equal(dto.sessionId, null);
      assert.match(dto.previewUrl, /^\/api\/library\/reports\//);
    }
  });

  it('Scenario: Given a hostile row (a javascript: upload link, an overlong title, a bad id, a huge issue count) when listed then it is shaped and the bad id is dropped', async () => {
    const { project, library } = setup();
    project.answers.threatlint_list_reports = {
      total: 2,
      items: [
        listRow({
          title: `x\u0000${'y'.repeat(5000)}`,
          owner_name: `Bob\n${'b'.repeat(200)}`,
          workspace: '/Users/alice/secret/project',
          source_kind: 'evil',
          quality_issue_count: 100_000,
          finding_count: -5,
          severity_counts: { HIGH: 'lots', CRITICAL: 1e12 },
          upload: {
            target: 'servicenow',
            state: 'succeeded',
            records: [{ number: 'INC001', state: 'succeeded', url: 'javascript:alert(1)' }],
          },
        }),
        listRow({ id: '../../etc/passwd' }),
      ],
    };
    const { reports } = await library.list(VIEWER, REPORT_FILTERS);
    assert.equal(reports.length, 1);
    const [dto] = reports;
    assert.ok(dto.title.length <= model.LIMITS.text);
    assert.equal(/[\u0000-\u001f]/.test(dto.title), false);
    assert.ok(dto.owner.name.length <= 80);
    assert.equal(dto.workspace, 'project');
    assert.equal(dto.sourceKind, 'other');
    assert.equal(dto.quality.issueCount, model.LIMITS.issues);
    assert.equal(dto.findingCount, 0);
    assert.equal(dto.severityCounts.HIGH, 0);
    assert.ok(dto.severityCounts.CRITICAL <= model.LIMITS.findings);
    assert.deepEqual(dto.upload.records, [{ number: 'INC001', state: 'succeeded' }]);
  });

  it('Scenario: Given finding rows when findings are read then each is the model findingDto of its report, shaped', async () => {
    const { project, library } = setup();
    project.answers.threatlint_list_findings = {
      total: 1,
      items: [
        {
          report_id: 'report-1',
          position: 0,
          finding_id: 'AR-001',
          title: 'SQL injection',
          severity: 'nonsense',
          confidence: 'PLAUSIBLE',
          disposition: 'true positive',
          unverified: 'yes',
          rule: 'rule.sqli',
          cwe: 'CWE-89',
          scanner: 'semgrep',
          location: 'src/db.js:10',
          fingerprint: 'abc',
          id: 'report-1',
          report_title: 'Checkout service review',
          source_kind: 'agent-review',
          source_label: 'Code review',
          created_at: 1_700_000_000_000,
          owner_id: BOB.id,
          owner_name: 'Bob',
          local: LOCAL,
          origin: ORIGIN,
        },
      ],
    };
    const answer = await library.findings(VIEWER, { ...FINDING_FILTERS, severity: 'HIGH' });
    assert.equal(answer.total, 1);
    const [dto] = answer.findings;
    assert.equal(dto.reportId, 'report-1');
    assert.equal(dto.id, 'AR-001');
    assert.equal(dto.severity, 'UNSPECIFIED');
    assert.equal(dto.disposition, 'TRUE POSITIVE');
    assert.equal(dto.unverified, false);
    assert.equal(dto.report.title, 'Checkout service review');
    assert.deepEqual(dto.report.owner, { id: BOB.id, name: 'Bob' });
    assert.equal(dto.report.mine, false);
    assert.equal(dto.report.previewUrl, '/api/library/reports/report-1');
  });

  it('Scenario: Given grouped counts when facets are read then they fold like the PG library’s', async () => {
    const { project, library } = setup();
    project.answers.threatlint_facets = {
      reports: [
        { source_kind: 'agent-review', mine: true, count: 2 },
        { source_kind: 'scan-import', mine: false, count: 1 },
        { source_kind: 'evil', mine: false, count: 1 },
      ],
      findings: [
        { severity: 'HIGH', disposition: 'TRUE POSITIVE', unverified: true, mine: true, count: 3 },
        { severity: 'LOW', disposition: '', unverified: false, mine: false, count: 2 },
        { severity: 'LOW', disposition: '__proto__', unverified: false, mine: false, count: 1 },
      ],
    };
    const facets = await library.facets(VIEWER);
    const expected = model.emptyFacets();
    model.addReportFacet(expected, { sourceKind: 'agent-review', mine: true }, 2);
    model.addReportFacet(expected, { sourceKind: 'scan-import', mine: false }, 1);
    model.addReportFacet(expected, { sourceKind: 'other', mine: false }, 1);
    model.addFindingFacet(
      expected,
      { severity: 'HIGH', disposition: 'TRUE POSITIVE', unverified: true, mine: true },
      3,
    );
    model.addFindingFacet(expected, { severity: 'LOW', disposition: '', mine: false }, 2);
    model.addFindingFacet(expected, { severity: 'LOW', disposition: '__PROTO__', mine: false }, 1);
    assert.deepEqual(facets, expected);
    assert.equal(Object.getPrototypeOf(facets.disposition), Object.prototype);
  });

  it('Scenario: Given a report with a hostile quality and evidence when it is read then the reader payload is shaped and its Markdown comes from Storage', async () => {
    const { project, library } = setup();
    const name = `${BOB.id}/report-1/${V1}/report.md`;
    project.objects.set(name, {
      bytes: Buffer.from('# Bob’s report'),
      contentType: 'text/markdown',
    });
    project.answers.threatlint_get_report = {
      report: {
        ...listRow(),
        quality: { status: 'needs-review', issues: Array(100_000).fill('An issue') },
        summary: 'Two findings.',
        conversion_note: '',
      },
      findings: [
        {
          position: 0,
          finding_id: 'AR-001',
          title: 'SQL injection',
          severity: 'HIGH',
          confidence: 'CONFIRMED',
          disposition: '',
          unverified: false,
          rule: '',
          cwe: '',
          scanner: '',
          location: null,
          fingerprint: '',
          body: 'Body',
          evidence: { not: 'an array' },
          located: false,
        },
      ],
    };
    const reader = await library.get(VIEWER, 'report-1');
    assert.equal(reader.markdown, '# Bob’s report');
    assert.equal(reader.quality.issues.length, model.LIMITS.issues);
    assert.equal(reader.quality.issueCount, model.LIMITS.issues);
    assert.deepEqual(reader.findings[0].evidence, []);
    assert.equal(reader.findings[0].body, 'Body');
    assert.deepEqual(reader.owner, { id: BOB.id, name: 'Bob' });
    assert.equal(reader.mine, false);
    assert.ok(project.calls.includes(`download:${name}`));
  });

  it('Scenario: Given a missing or deleted report when it is read then the answer is null', async () => {
    const { project, library } = setup();
    project.answers.threatlint_get_report = null;
    assert.equal(await library.get(VIEWER, 'report-1'), null);
    assert.equal(await library.get(VIEWER, '../x'), null);
  });

  it('Scenario: Given a report with a PDF when downloads are asked then the PDF comes from Storage, a missing format is null, and a lost file is a 404', async () => {
    const { project, library } = setup();
    const value = report({ title: 'Checkout / review' });
    await library.upsert(SCOPE, OWNER, value, files());
    const pdf = await library.artifact(VIEWER, value.id, 'pdf');
    assert.deepEqual(pdf, {
      content: Buffer.from('pdf file'),
      contentType: model.CONTENT_TYPES.pdf,
      filename: model.downloadName('Checkout / review', value.id, 'pdf'),
    });
    assert.equal(await library.artifact(VIEWER, value.id, 'docx'), null);
    assert.equal(await library.artifact(VIEWER, 'no-such-report', 'md'), null);
    assert.equal(await library.artifact(VIEWER, value.id, 'exe'), null);
    project.objects.clear();
    const error = await rejection(library.artifact(VIEWER, value.id, 'md'));
    assert.equal(error.status, 404);
    assert.equal(error.code, 'library_file_missing');
  });
});

describe('Feature: deleting and sweeping', () => {
  it('Scenario: Given the member’s own report when it is deleted then it is tombstoned and its files are removed', async () => {
    const { project, library } = setup();
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files());
    assert.deepEqual(await library.remove(VIEWER, value.id), { id: value.id, ownerId: ALICE.id });
    assert.deepEqual(project.removed, names(value.id, V1));
    assert.equal(project.objects.size, 0);
    assert.equal(await library.remove(VIEWER, value.id), null);
  });

  it('Scenario: Given another member’s report when it is deleted then the answer is 403 library_delete_forbidden naming the owner', async () => {
    const { project, library } = setup();
    project.reports.set('report-1', { ...listRow(), deleted_at: null });
    const error = await rejection(library.remove(VIEWER, 'report-1'));
    assert.equal(error.status, 403);
    assert.equal(error.code, 'library_delete_forbidden');
    assert.equal(error.message, 'Only Bob can delete this report');
  });

  it('Scenario: Given the file removal fails twice when a report is deleted then the deletion still stands and the failure is logged', async () => {
    const { project, library, logs } = setup();
    const value = report();
    await library.upsert(SCOPE, OWNER, value, files(['md']));
    project.override.remove = () => reply(503, { statusCode: '503', error: 'down' });
    assert.deepEqual(await library.remove(VIEWER, value.id), { id: value.id, ownerId: ALICE.id });
    assert.equal(project.calls.filter(call => call === 'remove').length, 2);
    assert.match(logs.at(-1), /could not be removed yet/);
  });

  it('Scenario: Given stale names when the sweep runs then the member’s own well-formed names are removed and others are ignored', async () => {
    const { project, library } = setup();
    const mine = `${ALICE.id}/report-1/${V1}/report.pdf`;
    project.answers.threatlint_stale_objects = [
      mine,
      `${BOB.id}/report-2/${V1}/report.md`,
      `${ALICE.id}/../x/${V1}/report.md`,
      42,
    ];
    assert.equal(await library.sweep(), 1);
    assert.deepEqual(project.removed, [mine]);
    project.answers.threatlint_stale_objects = [];
    assert.equal(await library.sweep(), 0);
  });
});

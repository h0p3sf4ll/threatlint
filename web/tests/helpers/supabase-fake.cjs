'use strict';

/**
 * A fake team library project (Supabase) behind fetchImpl, for the Workbench's shared library tests
 * (shared-library-{publisher,switch,routes}.test.cjs): no network, no real project.
 *
 * It follows deploy/supabase/migrations as far as the Workbench sees it, with the wire shapes of the
 * real services (GoTrue's 2024-01-01 API, PostgREST, Storage's error bodies):
 * - Auth: POST /auth/v1/otp (an unknown email is 422 otp_disabled), /auth/v1/verify (CODE is the
 *   right code, else 403 otp_expired), /auth/v1/token?grant_type=refresh_token (single-use refresh
 *   tokens, else 400 refresh_token_not_found) and /auth/v1/logout. Errors are { code, message } with
 *   the code also in the x-sb-error-code header.
 * - The functions: publish (owner conflict, tombstones, unchanged, the md object required), my_versions,
 *   list_reports, list_findings, facets, get_report, delete_report (another member's is refused),
 *   threatlint_me ({ user_id, display_name, email } with the sign-in's email, or null),
 *   report_exists, report_file ({ id, owner_id, version, title, has_pdf, has_docx } or null),
 *   archive_plan ([{ from, to }], as 0002's file_state: a file a publication counted that is no
 *   longer current at once ('hidden'), a newer file of a live report's known version never ('waiting'),
 *   any other file no publication counted an hour after its upload ('unpublished'); to is
 *   'archive/<n>/<from>') and stale_objects (always
 *   []). To a non-member, publish, delete_report, archive_plan and stale_objects raise 42501
 *   not_member; the reads answer what their SQL gives: empty pages ({ total: 0, items: [] }), empty
 *   facets, {}, null and false.
 * - No table is read directly: GET /rest/v1/threatlint_members and /threatlint_reports answer 403
 *   42501, as tables without grants do.
 * - Storage objects under <uid>/... (upload, download, move, remove). An upload is refused as
 *   may_upload refuses it (another folder, a malformed name, an id another member's report holds, a
 *   folder of 6100 objects or 2 GiB + 128 MiB: 403 AccessDenied), above 32 MiB (413 EntityTooLarge),
 *   with a type the bucket does not allow (415 InvalidMimeType), over an existing object without
 *   x-upsert (409 Duplicate) and over one with x-upsert (403 AccessDenied: the update policy allows
 *   only the archive move). POST /storage/v1/object/move { bucketId, sourceKey, destinationKey } moves
 *   the member's own object to a name archive_plan gave it ('move:<from>' in calls; another name is
 *   403 AccessDenied, a missing source 404 NoSuchKey, a taken name 409 Duplicate). Archived objects
 *   stay in project.objects under their archive name and no member reads them. DELETE of the bucket
 *   answers 200 [] and removes nothing. Storage answers its errors as HTTP 400 { statusCode, code,
 *   error, message }; no token is 400 InvalidJWT, a missing object 404 NoSuchKey.
 *
 * fakeSupabase({ migration: '0001' }) is a project with only migration 0001: threatlint_me,
 * report_exists, report_file and archive_plan answer 404 PGRST202; threatlint_members (a member reads
 * their own row) and threatlint_reports (members read live rows, an owner also their own tombstones)
 * are read directly; stale_objects lists the member's objects no live version uses, an hour after
 * their upload; DELETE removes the member's own objects; an x-upsert upload replaces an object.
 * project.objects holds { bytes, owner, at } (at: the upload time in epoch ms; set it back to age it).
 *
 * project.offline = true makes every request fail as a network error; project.calls lists what was
 * asked ('POST /auth/v1/otp', 'rpc:threatlint_list_reports', 'upload:<name>', ...).
 * project.refuse injects one answer, used once: refuse.rpc[name] and refuse.upload are a Response or
 * a function returning one (refusal(...) builds a raised refusal, e.g. a quota with the migration's
 * own 'Not published: ...' text).
 */

const CODE = '12345678';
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
const PROJECT_URL = 'https://abcdefghijklmnopqrst.supabase.co';
const PROJECT_ENV = Object.freeze({
  THREATLINT_SUPABASE_URL: PROJECT_URL,
  THREATLINT_SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_example',
});

const reply = (status, body, headers = {}) =>
  new Response(body === undefined || body === null ? 'null' : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
/** A PostgREST error of a raised exception: '<code>: <text>' with its SQLSTATE. */
const refusal = (message, code = 'P0001', status = 400) =>
  reply(status, { code, message, details: null, hint: null });
/** A GoTrue error of the 2024-01-01 API: { code, message } and the x-sb-error-code header. */
const authError = (status, code, message) =>
  reply(status, { code, message }, { 'x-sb-error-code': code });
/** A Storage error: HTTP 400, the real status in the body. */
const storageError = (statusCode, code, error, message) =>
  reply(400, { statusCode, code, error, message });
const ACCESS_DENIED = () =>
  storageError('403', 'AccessDenied', 'Unauthorized', 'new row violates row-level security policy');
/** The bucket's rules (deploy/supabase/migrations): types, file size and the owner's folder caps. */
const BUCKET_TYPES = new Set([
  'text/markdown',
  'application/pdf',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);
const MAX_FILE_BYTES = 33_554_432;
const MAX_FOLDER_OBJECTS = 6100;
const MAX_FOLDER_BYTES = 2_147_483_648 + 134_217_728;
const OBJECT_NAME =
  /^[0-9a-f-]{36}\/[A-Za-z0-9][A-Za-z0-9_-]{0,127}\/[0-9a-f]{24}\/report\.(md|pdf|docx)$/;
/** A refused answer of project.refuse, used once. */
const injected = answer => (typeof answer === 'function' ? answer() : answer);

/** A report row as threatlint_list_reports and threatlint_get_report answer it. */
function reportRow(project, row) {
  const { findings: _findings, versions: _versions, publications: _publications, ...columns } = row;
  return {
    ...columns,
    owner_name: project.members.get(row.owner_id)?.name || 'Member',
    quality_status: row.quality?.status || 'unknown',
    quality_issue_count: Array.isArray(row.quality?.issues) ? row.quality.issues.length : 0,
  };
}

/** The finding rows of a report, as threatlint_list_findings and threatlint_get_report answer them. */
function findingRows(project, row) {
  const report = reportRow(project, row);
  const { id, title, ...columns } = report;
  return (row.findings || []).map((finding, position) => ({
    ...columns,
    report_id: id,
    report_title: title,
    position,
    finding_id: finding.id,
    title: finding.title,
    severity: finding.severity,
    confidence: finding.confidence,
    disposition: finding.disposition,
    unverified: finding.unverified === true,
    rule: finding.rule,
    cwe: finding.cwe,
    scanner: finding.scanner,
    location: finding.location,
    fingerprint: finding.fingerprint,
    body: finding.body,
    evidence: finding.evidence,
    located: finding.located === true,
  }));
}

const newestFirst = (a, b) => b.created_at - a.created_at || (a.id < b.id ? -1 : 1);

/**
 * members: who may sign in and is a member ([{ id, name, email }]); users: who may sign in at all
 * (members included).
 */
function fakeSupabase({ members = [ALICE, BOB], users = [], migration = '0002' } = {}) {
  const legacy = migration === '0001';
  const project = {
    migration,
    url: PROJECT_URL,
    env: PROJECT_ENV,
    offline: false,
    calls: [],
    users: new Map([...members, ...users].map(user => [user.email, user])),
    members: new Map(members.map(member => [member.id, member])),
    reports: new Map(),
    objects: new Map(),
    tokens: new Map(),
    refreshTokens: new Map(),
    published: [],
    /** The last archive plan id given (archive_plan), and the moves it allows: archive name -> from. */
    planned: 0,
    plans: new Map(),
    issued: 0,
    /** One-shot answers: rpc[name] and upload, each a Response or a function returning one. */
    refuse: { rpc: {}, upload: null },
  };

  function issue(user) {
    project.issued++;
    const access = `access-${user.id.slice(0, 8)}-${project.issued}`;
    const refresh = `refresh-${user.id.slice(0, 8)}-${project.issued}`;
    project.tokens.set(access, user.id);
    project.refreshTokens.set(refresh, user.id);
    return {
      access_token: access,
      refresh_token: refresh,
      token_type: 'bearer',
      expires_in: 3600,
      expires_at: Math.floor(Date.now() / 1000) + 3600,
      user: { id: user.id, email: user.email },
    };
  }

  function auth(pathname, target, body) {
    if (pathname === '/auth/v1/otp') {
      if (!project.users.has(body.email))
        return authError(422, 'otp_disabled', 'Signups not allowed for otp');
      return reply(200, {});
    }
    if (pathname === '/auth/v1/verify') {
      const user = project.users.get(body.email);
      if (!user || body.token !== CODE)
        return authError(403, 'otp_expired', 'Token has expired or is invalid');
      return reply(200, issue(user));
    }
    if (
      pathname === '/auth/v1/token' &&
      target.searchParams.get('grant_type') === 'refresh_token'
    ) {
      const uid = project.refreshTokens.get(body.refresh_token);
      if (!uid)
        return authError(
          400,
          'refresh_token_not_found',
          'Invalid Refresh Token: Refresh Token Not Found',
        );
      project.refreshTokens.delete(body.refresh_token);
      const user = [...project.users.values()].find(candidate => candidate.id === uid);
      return reply(200, issue(user));
    }
    if (pathname === '/auth/v1/logout') return new Response(null, { status: 204 });
    return authError(404, 'not_found', 'Not found');
  }

  function publish(uid, { p_report: report, p_findings: findings }) {
    const existing = project.reports.get(report.id);
    if (existing && existing.owner_id !== uid)
      return refusal(
        `library_owner_conflict: Report ${report.id} belongs to another member of this library; it was not replaced`,
      );
    if (existing?.deleted_at) return reply(200, { status: 'deleted', id: report.id });
    if (existing?.version === report.version)
      return reply(200, { status: 'unchanged', id: report.id, version: report.version });
    for (const format of ['md', 'pdf', 'docx']) {
      if (format !== 'md' && !report.formats[format]) continue;
      if (!project.objects.has(`${uid}/${report.id}/${report.version}/report.${format}`))
        return refusal(
          `library_artifact_missing: the ${{ md: 'Markdown', pdf: 'PDF', docx: 'Word' }[format]} file of report ${report.id} version ${report.version} is not in storage`,
        );
    }
    project.published.push({ report, findings });
    project.reports.set(report.id, {
      ...report,
      owner_id: uid,
      has_pdf: report.formats.pdf,
      has_docx: report.formats.docx,
      deleted_at: null,
      findings,
      // Every version the report had, and every publication: a file a publication of its version
      // counted (published when the file was there) is hidden once it is not current.
      versions: new Set([...(existing?.versions || []), report.version]),
      publications: [...(existing?.publications || []), publication(report)],
    });
    return reply(200, {
      status: 'published',
      id: report.id,
      version: report.version,
      previous_version: existing?.version ?? null,
    });
  }

  /** A publication of report's version now, with the formats it counted. */
  const publication = report => ({
    version: report.version,
    at: Date.now(),
    pdf: Boolean(report.formats?.pdf),
    docx: Boolean(report.formats?.docx),
  });

  const live = () => [...project.reports.values()].filter(row => !row.deleted_at);
  const HOUR_MS = 3_600_000;
  /** The 0002 functions a project with only 0001 lacks. */
  const SINCE_0002 = new Set([
    'threatlint_me',
    'threatlint_report_exists',
    'threatlint_report_file',
    'threatlint_archive_plan',
  ]);
  const missing = () => reply(404, { code: 'PGRST202', message: 'Could not find the function' });

  /** Whether a member's object is a file of the current version of their live report. */
  function current(uid, name) {
    const [, id, version] = name.split('/');
    const row = project.reports.get(id);
    return Boolean(row && row.owner_id === uid && !row.deleted_at && row.version === version);
  }

  /**
   * 0002's threatlint_private.file_state of the member's object written at (epoch ms): 'current',
   * 'hidden' (a publication of its version, with its format, came after its upload and it is not
   * current), 'waiting' (a live report's known version, not current, uploaded after the current
   * publication) or 'unpublished'. The SQL counts a publication strictly after the upload; here one
   * in the same millisecond counts too, since the fake publishes right after its uploads.
   */
  function fileState(uid, name, at) {
    const [, id, version, file] = name.split('/');
    const row = project.reports.get(id);
    if (!row || row.owner_id !== uid) return 'unpublished';
    if (!row.deleted_at && row.version === version) return 'current';
    const format = { 'report.pdf': 'pdf', 'report.docx': 'docx' }[file];
    const publications = row.publications || [];
    if (
      publications.some(
        made => made.version === version && made.at >= at && (!format || made[format]),
      )
    )
      return 'hidden';
    const currentAt = publications.at(-1)?.at ?? 0;
    if (!row.deleted_at && at >= currentAt && row.versions?.has(version)) return 'waiting';
    return 'unpublished';
  }

  /**
   * threatlint_archive_plan: the member's objects no live version uses, due now. A hidden file is due
   * at once, an unpublished one an hour after its upload (the cap on the member's archive of
   * unpublished files is not modelled); a current or waiting file never.
   */
  function archivePlan(uid) {
    const moves = [];
    for (const [name, stored] of project.objects) {
      if (!OBJECT_NAME.test(name) || name.split('/')[0] !== uid) continue;
      const at = stored.at ?? Date.now();
      const state = fileState(uid, name, at);
      if (!(state === 'hidden' || (state === 'unpublished' && Date.now() - at > HOUR_MS))) continue;
      project.planned++;
      const to = `archive/${project.planned}/${name}`;
      project.plans.set(to, name);
      moves.push({ from: name, to });
    }
    return moves;
  }

  /** 0001's threatlint_stale_objects: the member's objects no live version uses, an hour old. */
  function staleObjects(uid) {
    return [...project.objects]
      .filter(
        ([name, stored]) =>
          name.startsWith(`${uid}/`) &&
          !current(uid, name) &&
          Date.now() - (stored.at ?? Date.now()) > HOUR_MS,
      )
      .map(([name]) => name)
      .sort();
  }

  /** What each function answers a signed-in user who is not a member (its SQL under RLS). */
  function nonMember(name) {
    if (
      [
        'threatlint_publish_report',
        'threatlint_delete_report',
        'threatlint_stale_objects',
        'threatlint_archive_plan',
        'threatlint_id_taken',
      ].includes(name)
    )
      return refusal('not_member: you are not a member of this library', '42501', 403);
    if (name === 'threatlint_list_reports' || name === 'threatlint_list_findings')
      return reply(200, { total: 0, items: [] });
    if (name === 'threatlint_facets') return reply(200, { reports: [], findings: [] });
    if (name === 'threatlint_my_versions') return reply(200, {});
    if (['threatlint_get_report', 'threatlint_me', 'threatlint_report_file'].includes(name))
      return reply(200, null);
    if (name === 'threatlint_report_exists') return reply(200, false);
    return missing();
  }

  function rpc(name, uid, body) {
    const refused = project.refuse.rpc?.[name];
    if (refused) {
      delete project.refuse.rpc[name];
      return injected(refused);
    }
    if (legacy && SINCE_0002.has(name)) return missing();
    if (!project.members.has(uid)) return nonMember(name);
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
    if (name === 'threatlint_list_reports') {
      const p = body.p || {};
      const rows = live()
        .filter(row => !p.mine || row.owner_id === uid)
        .sort(newestFirst);
      return reply(200, {
        total: rows.length,
        items: rows.slice(p.offset, p.offset + p.limit).map(row => reportRow(project, row)),
      });
    }
    if (name === 'threatlint_list_findings') {
      const p = body.p || {};
      const rows = live()
        .filter(row => (!p.mine || row.owner_id === uid) && (!p.report || row.id === p.report))
        .sort(newestFirst)
        .flatMap(row => findingRows(project, row))
        .filter(row => !p.severity || row.severity === p.severity);
      return reply(200, {
        total: rows.length,
        items: rows.slice(p.offset, p.offset + p.limit),
      });
    }
    if (name === 'threatlint_facets') {
      const reports = new Map();
      const findings = new Map();
      for (const row of live()) {
        const mine = row.owner_id === uid;
        const key = `${row.source_kind}|${mine}`;
        reports.set(key, {
          source_kind: row.source_kind,
          mine,
          count: (reports.get(key)?.count || 0) + 1,
        });
        for (const finding of row.findings || []) {
          const group = `${finding.severity}|${finding.disposition}|${finding.unverified}|${mine}`;
          findings.set(group, {
            severity: finding.severity,
            disposition: finding.disposition,
            unverified: finding.unverified === true,
            mine,
            count: (findings.get(group)?.count || 0) + 1,
          });
        }
      }
      return reply(200, { reports: [...reports.values()], findings: [...findings.values()] });
    }
    if (name === 'threatlint_get_report') {
      const row = project.reports.get(body.p_id);
      if (!row || row.deleted_at) return reply(200, null);
      return reply(200, { report: reportRow(project, row), findings: findingRows(project, row) });
    }
    if (name === 'threatlint_delete_report') {
      const row = project.reports.get(body.p_id);
      if (!row || row.deleted_at) return reply(200, null);
      if (row.owner_id !== uid)
        return refusal(
          `library_delete_forbidden: Only ${project.members.get(row.owner_id)?.name || 'its owner'} can delete this report`,
        );
      row.deleted_at = Date.now();
      row.findings = [];
      return reply(200, { id: row.id, version: row.version, formats: row.formats });
    }
    if (name === 'threatlint_stale_objects') return reply(200, legacy ? staleObjects(uid) : []);
    if (name === 'threatlint_archive_plan') return reply(200, archivePlan(uid));
    if (name === 'threatlint_me') {
      const member = project.members.get(uid);
      return reply(200, { user_id: uid, display_name: member.name, email: member.email });
    }
    if (name === 'threatlint_report_exists')
      return reply(
        200,
        live().some(row => row.id === body.p_id),
      );
    if (name === 'threatlint_report_file') {
      const row = project.reports.get(body.p_id);
      if (!row || row.deleted_at) return reply(200, null);
      const { id, owner_id, version, title, has_pdf, has_docx } = row;
      return reply(200, { id, owner_id, version, title, has_pdf, has_docx });
    }
    if (name === 'threatlint_id_taken')
      return reply(
        200,
        [...project.reports.values()].some(row => row.id === body.p_id && row.owner_id !== uid),
      );
    return missing();
  }

  function rest(pathname, target, uid) {
    if (
      !legacy &&
      (pathname === '/rest/v1/threatlint_members' || pathname === '/rest/v1/threatlint_reports')
    )
      return refusal(`permission denied for table ${pathname.split('/').at(-1)}`, '42501', 403);
    if (pathname === '/rest/v1/threatlint_members') {
      const id = (target.searchParams.get('user_id') || '').replace(/^eq\./, '');
      const member = project.members.get(uid);
      return reply(
        200,
        member && id === uid
          ? [{ user_id: uid, display_name: member.name, email: member.email }]
          : [],
      );
    }
    if (pathname === '/rest/v1/threatlint_reports') {
      if (!project.members.has(uid)) return reply(200, []);
      const id = (target.searchParams.get('id') || '').replace(/^eq\./, '');
      const row = project.reports.get(id);
      // Members read live rows; an owner also their own tombstones (select policy).
      const visible = row && (!row.deleted_at || row.owner_id === uid);
      if (!visible) return reply(200, []);
      if (target.searchParams.get('deleted_at') === 'is.null' && row.deleted_at)
        return reply(200, []);
      return reply(200, [reportRow(project, row)]);
    }
    return reply(404, { code: 'PGRST205', message: 'Could not find the table' });
  }

  /** threatlint_private.may_upload: the member's own folder, a free id, within the folder caps. */
  function mayUpload(uid, name) {
    if (!project.members.has(uid) || !OBJECT_NAME.test(name) || name.split('/')[0] !== uid)
      return false;
    const holder = project.reports.get(name.split('/')[1]);
    if (holder && holder.owner_id !== uid) return false;
    let objects = 0,
      bytes = 0;
    for (const [key, stored] of project.objects)
      if (key.startsWith(`${uid}/`)) {
        objects++;
        bytes += stored.bytes.length;
      }
    return objects < MAX_FOLDER_OBJECTS && bytes < MAX_FOLDER_BYTES;
  }

  function storage(target, init, uid) {
    const object = /^\/storage\/v1\/object\/(authenticated\/)?threatlint-reports\/(.+)$/.exec(
      target.pathname,
    );
    if (object && init.method === 'POST') {
      const name = decodeURIComponent(object[2]);
      project.calls.push(`upload:${name}`);
      if (project.refuse.upload) {
        const refused = project.refuse.upload;
        project.refuse.upload = null;
        return injected(refused);
      }
      const bytes = Buffer.from(init.body);
      const type = String(init.headers?.['Content-Type'] || '');
      if (!BUCKET_TYPES.has(type))
        return storageError(
          '415',
          'InvalidMimeType',
          'invalid_mime_type',
          `mime type ${type} is not supported`,
        );
      if (bytes.length > MAX_FILE_BYTES)
        return storageError(
          '413',
          'EntityTooLarge',
          'Payload too large',
          'The object exceeded the maximum allowed size',
        );
      if (!mayUpload(uid, name)) return ACCESS_DENIED();
      if (project.objects.has(name) && init.headers?.['x-upsert'] !== 'true')
        return storageError('409', 'Duplicate', 'Duplicate', 'The resource already exists');
      // From 0002 on the update policy allows only the archive move: no file is overwritten.
      if (project.objects.has(name) && !legacy) return ACCESS_DENIED();
      project.objects.set(name, { bytes, owner: uid, at: Date.now() });
      return reply(200, { Key: `threatlint-reports/${name}` });
    }
    if (object && init.method === 'GET') {
      const name = decodeURIComponent(object[2]);
      project.calls.push(`download:${name}`);
      const stored = project.objects.get(name);
      // An archived object matches no read policy, its owner's included.
      return stored && project.members.has(uid) && !name.startsWith('archive/')
        ? new Response(stored.bytes, { status: 200 })
        : storageError('404', 'NoSuchKey', 'not_found', 'Object not found');
    }
    if (target.pathname === '/storage/v1/object/move' && init.method === 'POST') {
      const { bucketId, sourceKey, destinationKey } = JSON.parse(init.body);
      project.calls.push(`move:${sourceKey}`);
      const stored = project.objects.get(sourceKey);
      if (bucketId !== 'threatlint-reports' || stored?.owner !== uid)
        return storageError('404', 'NoSuchKey', 'not_found', 'Object not found');
      if (legacy || project.plans.get(destinationKey) !== sourceKey || current(uid, sourceKey))
        return ACCESS_DENIED();
      if (project.objects.has(destinationKey))
        return storageError('409', 'Duplicate', 'Duplicate', 'The resource already exists');
      project.objects.delete(sourceKey);
      project.objects.set(destinationKey, stored);
      return reply(200, { message: 'Successfully moved' });
    }
    if (target.pathname === '/storage/v1/object/threatlint-reports' && init.method === 'DELETE') {
      project.calls.push('remove');
      // From 0002 on no member delete policy exists: Storage removes nothing and answers [].
      if (legacy)
        for (const name of JSON.parse(init.body).prefixes)
          if (project.objects.get(name)?.owner === uid) project.objects.delete(name);
      return reply(200, []);
    }
    return null;
  }

  project.fetchImpl = async (url, init = {}) => {
    if (project.offline) throw new TypeError('fetch failed');
    const target = new URL(url);
    if (target.origin !== PROJECT_URL) throw new TypeError(`unexpected host ${target.origin}`);
    const token = String(init.headers?.Authorization || '').replace(/^Bearer /, '');
    const uid = project.tokens.get(token) || '';
    const method = init.method || 'GET';
    const rpcName = /^\/rest\/v1\/rpc\/([a-z_]+)$/.exec(target.pathname)?.[1];
    project.calls.push(rpcName ? `rpc:${rpcName}` : `${method} ${target.pathname}`);
    const body = typeof init.body === 'string' && init.body ? JSON.parse(init.body) : {};
    if (target.pathname.startsWith('/auth/v1/')) return auth(target.pathname, target, body);
    if (target.pathname.startsWith('/storage/v1/')) {
      if (!uid) return storageError('400', 'InvalidJWT', 'InvalidJWT', 'jwt malformed');
      return storage(target, init, uid) || reply(404, { message: 'unknown' });
    }
    if (!uid) return reply(401, { code: 'PGRST301', message: 'JWT expired' });
    if (rpcName) return rpc(rpcName, uid, body);
    return rest(target.pathname, target, uid);
  };

  /** Bob's report, published as Bob would (his row and his Markdown object). */
  project.addReport = (owner, fields) => {
    const row = {
      id: fields.id,
      version: fields.version || 'abcdefabcdefabcdefabcdef',
      origin: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
      formats: { md: true, pdf: false, docx: false },
      agent_id: 'appsec-threat-modeler',
      label: 'Threat model',
      title: fields.title || 'Shared threat model',
      source_kind: 'agent-review',
      source_label: 'Threat model',
      workspace: 'billing-api',
      created_at: fields.createdAt || Date.now() - 60_000,
      summary: 'One finding.',
      quality: { status: 'pass', issues: [] },
      conversion_note: null,
      finding_count: (fields.findings || []).length,
      severity_counts: {},
      upload: null,
      local: null,
      owner_id: owner.id,
      has_pdf: false,
      has_docx: false,
      deleted_at: null,
      findings: fields.findings || [],
    };
    row.versions = new Set([row.version]);
    row.publications = [publication(row)];
    project.reports.set(row.id, row);
    project.objects.set(`${owner.id}/${row.id}/${row.version}/report.md`, {
      bytes: Buffer.from(fields.markdown || `# ${row.title}\n`),
      owner: owner.id,
      at: row.publications[0].at,
    });
    return row;
  };

  return project;
}

module.exports = { fakeSupabase, refusal, ALICE, BOB, CODE, PROJECT_URL, PROJECT_ENV };

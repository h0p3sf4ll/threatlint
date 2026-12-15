'use strict';

/**
 * A fake team library project (Supabase) behind fetchImpl, for the Workbench's shared library tests
 * (shared-library-{publisher,switch,routes}.test.cjs): no network, no real project.
 *
 * It follows deploy/supabase/migrations as far as the Workbench sees it:
 * - Auth: POST /auth/v1/otp (an unknown email is otp_disabled), /auth/v1/verify (CODE is the right
 *   code), /auth/v1/token?grant_type=refresh_token (single-use refresh tokens) and /auth/v1/logout.
 * - threatlint_members (a member reads their own row) and threatlint_reports (exists and artifact).
 * - The functions: publish (owner conflict, tombstones, unchanged, the md object required), my_versions,
 *   list_reports, list_findings, facets, get_report, delete_report (another member's is refused) and
 *   stale_objects (none).
 * - Storage objects under <uid>/... (upload, download, remove).
 *
 * project.offline = true makes every request fail as a network error; project.calls lists what was
 * asked ('POST /auth/v1/otp', 'rpc:threatlint_list_reports', 'upload:<name>', ...).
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

const reply = (status, body) =>
  new Response(body === undefined || body === null ? 'null' : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
const raised = (message, code = 'P0001', status = 400) =>
  reply(status, { code, message, details: null, hint: null });

/** A report row as threatlint_list_reports and threatlint_get_report answer it. */
function reportRow(project, row) {
  const { findings: _findings, ...columns } = row;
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
function fakeSupabase({ members = [ALICE, BOB], users = [] } = {}) {
  const project = {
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
    issued: 0,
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
        return reply(422, { code: 'otp_disabled', msg: 'Signups not allowed for otp' });
      return reply(200, {});
    }
    if (pathname === '/auth/v1/verify') {
      const user = project.users.get(body.email);
      if (!user || body.token !== CODE)
        return reply(403, { code: 'otp_expired', msg: 'Token has expired or is invalid' });
      return reply(200, issue(user));
    }
    if (
      pathname === '/auth/v1/token' &&
      target.searchParams.get('grant_type') === 'refresh_token'
    ) {
      const uid = project.refreshTokens.get(body.refresh_token);
      if (!uid)
        return reply(400, { code: 'refresh_token_not_found', msg: 'Invalid Refresh Token' });
      project.refreshTokens.delete(body.refresh_token);
      const user = [...project.users.values()].find(candidate => candidate.id === uid);
      return reply(200, issue(user));
    }
    if (pathname === '/auth/v1/logout') return new Response(null, { status: 204 });
    return reply(404, { code: 'not_found', msg: 'unknown' });
  }

  function publish(uid, { p_report: report, p_findings: findings }) {
    const existing = project.reports.get(report.id);
    if (existing && existing.owner_id !== uid)
      return raised('library_owner_conflict: Another member already published this id');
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
      findings,
    });
    return reply(200, {
      status: 'published',
      id: report.id,
      version: report.version,
      previous_version: existing?.version ?? null,
    });
  }

  const live = () => [...project.reports.values()].filter(row => !row.deleted_at);

  function rpc(name, uid, body) {
    if (!project.members.has(uid)) {
      if (name === 'threatlint_publish_report')
        return raised('not_member: Not a member of this library', '42501', 403);
      return reply(200, null);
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
        return raised(
          `library_delete_forbidden: Only ${project.members.get(row.owner_id)?.name || 'its owner'} can delete this report`,
        );
      row.deleted_at = Date.now();
      row.findings = [];
      return reply(200, { id: row.id, version: row.version, formats: row.formats });
    }
    if (name === 'threatlint_stale_objects') return reply(200, []);
    return reply(404, { code: 'PGRST202', message: 'Could not find the function' });
  }

  function rest(pathname, target, uid) {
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
      return reply(200, row && !row.deleted_at ? [reportRow(project, row)] : []);
    }
    return reply(404, { code: 'PGRST205', message: 'Could not find the table' });
  }

  function storage(target, init, uid) {
    const object = /^\/storage\/v1\/object\/(authenticated\/)?threatlint-reports\/(.+)$/.exec(
      target.pathname,
    );
    if (object && init.method === 'POST') {
      const name = decodeURIComponent(object[2]);
      project.calls.push(`upload:${name}`);
      if (name.split('/')[0] !== uid || !project.members.has(uid))
        return reply(400, { statusCode: '403', error: 'Unauthorized', message: 'denied' });
      project.objects.set(name, { bytes: Buffer.from(init.body), owner: uid });
      return reply(200, { Key: `threatlint-reports/${name}` });
    }
    if (object && init.method === 'GET') {
      const name = decodeURIComponent(object[2]);
      project.calls.push(`download:${name}`);
      const stored = project.objects.get(name);
      return stored && project.members.has(uid)
        ? new Response(stored.bytes, { status: 200 })
        : reply(400, { statusCode: '404', error: 'not_found', message: 'Object not found' });
    }
    if (target.pathname === '/storage/v1/object/threatlint-reports' && init.method === 'DELETE') {
      project.calls.push('remove');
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
      if (!uid) return reply(400, { statusCode: '403', error: 'InvalidJWT', message: 'jwt' });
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
    project.reports.set(row.id, row);
    project.objects.set(`${owner.id}/${row.id}/${row.version}/report.md`, {
      bytes: Buffer.from(fields.markdown || `# ${row.title}\n`),
      owner: owner.id,
    });
    return row;
  };

  return project;
}

module.exports = { fakeSupabase, ALICE, BOB, CODE, PROJECT_URL, PROJECT_ENV };

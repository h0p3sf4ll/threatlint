'use strict';

/**
 * Feature: the report library of one organization (web/lib/shared-library/organization-repository.cjs
 * over client.cjs and session.cjs), against the 0004 project in memory of
 * helpers/supabase-orgs-library-fake.cjs. Every call names its organization and its person, a refused
 * upload is explained by a probe that records nothing, publishing stops when it may not go on, and a
 * file that is not the published one is never opened.
 *
 * A Workbench signed in as the Octocat runs on a clock the scenarios move; other people act from
 * "another computer" through the project's helpers.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const model = require('../lib/data/library-model.cjs');
const { agentIdsMatching } = require('../lib/agents.cjs');
const { createSupabaseClient, SupabaseError } = require('../lib/shared-library/client.cjs');
const { createSharedSession } = require('../lib/shared-library/session.cjs');
const { callbackQuery } = require('../lib/shared-library/github-sign-in.cjs');
const {
  createOrganizationRepository,
  organizationObjectName,
} = require('../lib/shared-library/organization-repository.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./helpers/supabase-auth-stub.cjs');
const { startOrganizationsLibrary, callName } = require('./helpers/supabase-orgs-library-fake.cjs');
const { BOB_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');
const {
  publishedReport,
  finding,
  reportId,
  NO_REPORT_FILTERS,
  NO_FINDING_FILTERS,
} = require('./helpers/library-conformance.cjs');

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const PORT = 41234;
const HERE = '99999999-9999-4999-8999-999999999999';
const ELSEWHERE = '88888888-8888-4888-8888-888888888888';
const PUBLISH = callName('threatlint_publish_report');
const VERSIONS = callName('threatlint_my_versions');
const GET = callName('threatlint_get_report');
const UPLOAD = 'storage:upload';
const DOWNLOAD = 'storage:download';
const REMOVE = 'storage:remove';
const MD = Buffer.from('# Report\n\nÄ finding.\n');
const PDF = Buffer.from([0x25, 0x50, 0x44, 0x46, 0, 0xff, 0xfe, 0x80]);
const DOCX = Buffer.from([0x50, 0x4b, 3, 4, 0, 0xc3, 0x28]);
const ALL = Object.freeze({ md: MD, pdf: PDF, docx: DOCX });
const LOCAL = Object.freeze({
  sessionId: 'session-1',
  agentId: 'appsec-code-reviewer',
  timestamp: 1700000000000,
});

const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const newVersion = () => crypto.randomBytes(12).toString('hex');

/** A Workbench signed in as the Octocat, an analyst of Acme and of Beta (both Alice's). */
async function setup(t, options) {
  const project = await startOrganizationsLibrary(t, options);
  const { stub } = project;
  let time = Date.now();
  stub.now = () => time;
  const acme = project.organization({ name: 'Acme' });
  const beta = project.organization({ name: 'Beta' });
  for (const org of [acme, beta]) project.member(org, OCTOCAT, 'analyst');
  const storageDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-org-repository-'));
  t.after(() => fs.rmSync(storageDir, { recursive: true, force: true }));
  const logs = [];
  const log = message => logs.push(message);
  const context = { project, stub, acme, beta, logs, offline: false, beforeAnswer: {} };
  const fetchImpl = async (url, init) => {
    if (context.offline) throw new TypeError('fetch failed');
    return stub.fetchImpl(url, init);
  };
  const client = createSupabaseClient({ url: stub.url, key: stub.key, fetchImpl });
  const session = createSharedSession({
    config: stub.config,
    storageDir,
    client,
    now: () => time,
    log,
    timers: { setTimeout: () => ({ unref() {} }), clearTimeout() {} },
    membershipRetryMs: 5,
  });
  t.after(async () => {
    await session.settle();
    session.close();
  });
  const lost = [];
  const repository = createOrganizationRepository({
    client,
    session,
    onNotMember: place => lost.push(place),
    log,
    ...options?.repository,
  });
  Object.assign(context, { client, session, repository, lost });
  context.advance = ms => {
    time += ms;
  };
  context.signIn = async (user = OCTOCAT) => {
    const status = await session.startGitHubSignIn({ port: PORT });
    const url = session.takeStart(new URL(status.signIn.link).pathname.split('/').pop());
    const { location } = await stub.authorize(url, { user });
    const back = new URL(location);
    const handed = session.takeAttempt(back.pathname.split('/').pop());
    assert.equal((await session.completeGitHubSignIn(handed, callbackQuery(back.search))).ok, true);
    assert.equal((await session.confirmGitHubSignIn(true)).state, 'signed_in');
    stub.calls.length = 0;
  };
  /** The context of a pass or a read in org, as the current sign-in. */
  context.at = (org = acme, more = {}) => {
    const pin = session.pin();
    return Object.freeze({
      pin,
      org: org.id,
      githubId: pin.githubId,
      userId: pin.userId,
      origin: HERE,
      mayPublish: () => true,
      name: org.name,
      ...more,
    });
  };
  await context.signIn();
  return context;
}

const report = (fields = {}) =>
  publishedReport({
    id: reportId(),
    version: newVersion(),
    createdAt: Date.now() - HOUR,
    ...fields,
  });
const callsOf = ({ stub }, name) => stub.calls.filter(call => call.name === name);
const names = ({ stub }) => stub.calls.map(call => call.name);

async function failure(work) {
  try {
    await work;
  } catch (error) {
    return error;
  }
  return assert.fail('expected a refusal');
}

/** What the library-sync worker decides by: how an error of upsert ends. */
const verdict = error => ({
  code: error.code,
  rejected: error.rejected === true,
  perReport: error.perReport === true,
});

/** Everything the project keeps, for "nothing was recorded". */
const kept = ({ project }) =>
  JSON.stringify([
    [...project.reports].map(([key, row]) => [key, { ...row, versions: [...row.versions] }]),
    project.events,
  ]);

/** Answers the next times calls of name with this, or changes nothing (then: it runs first). */
function failNext({ stub }, name, answer, { times = 1, then = () => {} } = {}) {
  stub.failures[name] = call => {
    if (!--times) delete stub.failures[name];
    then(call);
    return answer;
  };
}
const sqlError = (status, code, message) => ({
  status,
  body: { code, message, details: null, hint: null },
});

describe('Feature: publishing to one organization', () => {
  it('Scenario: Given a report with three files when it is published then every request names the organization, the object names hold no person, and the artifacts are those of the bytes sent', async t => {
    const context = await setup(t);
    const { stub, project, repository, acme, beta } = context;
    const published = report({ findings: [finding('F-1')], local: LOCAL });

    const answer = await repository.upsert(context.at(), published, ALL);

    assert.deepEqual(answer, { status: 'published', id: published.id });
    const uploads = callsOf(context, UPLOAD);
    assert.deepEqual(
      uploads.map(call => call.object),
      ['md', 'pdf', 'docx'].map(
        format => `${acme.id}/${published.id}/${published.version}/report.${format}`,
      ),
    );
    assert.ok(uploads.every(call => !call.object.includes(OCTOCAT.userId)));
    assert.deepEqual(
      uploads.map(call => sha256(call.body)),
      [MD, PDF, DOCX].map(sha256),
    );
    const [{ body }] = callsOf(context, PUBLISH);
    assert.equal(body.p_org, acme.id);
    assert.deepEqual(body.p_report.artifacts, {
      md: { sha256: sha256(MD), size: MD.length },
      pdf: { sha256: sha256(PDF), size: PDF.length },
      docx: { sha256: sha256(DOCX), size: DOCX.length },
    });
    assert.deepEqual(body.p_report.formats, { md: true, pdf: true, docx: true });
    assert.deepEqual(body.p_report.agents, agentIdsMatching(published.agentId));
    assert.equal(body.p_report.origin, HERE);
    assert.equal(project.report(acme, published.id).owner_github_id, OCTOCAT.githubId);
    assert.equal(project.report(beta, published.id), null);
    assert.ok(names(context).every(name => [UPLOAD, PUBLISH].includes(name)));
    assert.deepEqual(stub.failures, {});
  });

  it('Scenario: Given only a Markdown file when it is published then exactly that artifact is declared', async t => {
    const context = await setup(t);

    await context.repository.upsert(context.at(), report(), { md: MD });

    const [{ body }] = callsOf(context, PUBLISH);
    assert.deepEqual(Object.keys(body.p_report.artifacts), ['md']);
    assert.deepEqual(body.p_report.formats, { md: true, pdf: false, docx: false });
  });

  it('Scenario: Given an empty Markdown file or a malformed version when it is published then it is refused for good before any request', async t => {
    const context = await setup(t);
    const { repository } = context;

    const empty = await failure(repository.upsert(context.at(), report(), { md: Buffer.alloc(0) }));
    const malformed = await failure(
      repository.upsert(context.at(), report({ version: 'v1' }), { md: MD }),
    );

    assert.equal(empty.rejected, true);
    assert.equal(malformed.rejected, true);
    assert.deepEqual(context.stub.calls, []);
  });

  it('Scenario: Given a new version when it is published then only the replaced version loses its files', async t => {
    const context = await setup(t);
    const { repository, project, acme } = context;
    const first = report();
    await repository.upsert(context.at(), first, ALL);

    const next = { ...first, version: newVersion(), title: 'Changed' };
    assert.equal((await repository.upsert(context.at(), next, ALL)).status, 'published');

    assert.deepEqual([...project.objects.keys()].sort(), [
      ...['docx', 'md', 'pdf'].map(format =>
        organizationObjectName(acme.id, first.id, next.version, format),
      ),
    ]);
    assert.equal(project.report(acme, first.id).versions.size, 2);
  });

  it('Scenario: Given the version is published already, or its report was deleted, when it is published again then that status is the answer and nothing is recorded', async t => {
    const context = await setup(t);
    const { repository, project, acme } = context;
    const published = report();
    await repository.upsert(context.at(), published, { md: MD });
    const before = kept(context);

    // The published file is never replaced, so its upload is refused and the probe answers.
    const again = await repository.upsert(context.at(), published, { md: MD });
    assert.deepEqual(again, { status: 'unchanged', id: published.id });
    assert.equal(kept(context), before);

    project.call(OCTOCAT, 'threatlint_delete_report', { p_org: acme.id, p_id: published.id });
    const deleted = await repository.upsert(
      context.at(),
      { ...published, version: newVersion() },
      { md: MD },
    );
    assert.deepEqual(deleted, { status: 'deleted', id: published.id });
    assert.equal(
      [...project.objects.keys()].filter(name => !name.includes(published.version)).length,
      0,
    );
  });

  it('Scenario: Given a report changed back to an earlier version when its files are the same then it is published, and when the PDF was made again then it is refused until its next change', async t => {
    const context = await setup(t);
    const { repository, project, acme, logs } = context;
    const a = report({ title: 'A' });
    const b = { ...a, title: 'B', version: newVersion() };
    const files = { md: MD, pdf: PDF };
    await repository.upsert(context.at(), a, files);
    await repository.upsert(context.at(), b, files);
    assert.equal((await repository.upsert(context.at(), a, files)).status, 'published');
    assert.equal(project.report(acme, a.id).versions.size, 2);

    await repository.upsert(context.at(), b, files);
    const error = await failure(
      repository.upsert(context.at(), a, { md: MD, pdf: Buffer.from('%PDF made again') }),
    );

    assert.deepEqual(verdict(error), {
      code: 'library_invalid_report',
      rejected: true,
      perReport: false,
    });
    assert.match(error.message, /Acme/);
    assert.match(error.message, /published again with its next change/);
    assert.ok(logs.some(line => line.includes('published before with other texts')));
    assert.equal(project.report(acme, a.id).version, b.version);
    assert.ok([...project.objects.keys()].every(name => name.includes(b.version)));
  });
});

describe('Feature: publishing stops when it may not go on', () => {
  it('Scenario: Given publishing is no longer allowed after the first file when the report is published then that file is removed, nothing else is sent and the pass is told to stop', async t => {
    const context = await setup(t);
    let asks = 0;
    const place = context.at(context.acme, { mayPublish: () => ++asks < 2 });

    const error = await failure(context.repository.upsert(place, report(), ALL));

    assert.deepEqual(verdict(error), { code: 'worker_aborted', rejected: false, perReport: false });
    assert.deepEqual(names(context), [UPLOAD, REMOVE]);
    assert.equal(context.project.objects.size, 0);
    assert.equal(context.project.reports.size, 0);
  });

  it('Scenario: Given publishing is no longer allowed once every file is up when the report would be recorded then it is not', async t => {
    const context = await setup(t);
    let asks = 0;
    const place = context.at(context.acme, { mayPublish: () => ++asks < 4 });

    const error = await failure(context.repository.upsert(place, report(), ALL));

    assert.equal(error.code, 'worker_aborted');
    assert.equal(asks, 4);
    assert.deepEqual(names(context), [UPLOAD, UPLOAD, UPLOAD, REMOVE]);
    assert.equal(context.project.objects.size, 0);
  });

  it('Scenario: Given a target that cannot say whether it may publish, or answers something other than true, when a report is published then nothing is sent', async t => {
    const context = await setup(t);
    const throws = () => {
      throw new Error('gone');
    };
    for (const mayPublish of [throws, () => undefined, () => 'yes']) {
      const place = context.at(context.acme, { mayPublish });
      const error = await failure(context.repository.upsert(place, report(), { md: MD }));
      assert.equal(error.code, 'worker_aborted');
    }
    assert.deepEqual(context.stub.calls, []);
    await assert.rejects(
      context.repository.upsert(context.at(context.acme, { mayPublish: null }), report(), ALL),
      TypeError,
    );
  });

  it('Scenario: Given publishing is no longer allowed when an upload was refused then the project is not asked why', async t => {
    const context = await setup(t);
    let allowed = true;
    context.project.suspend(context.acme);
    const held = context.stub.hold(UPLOAD);
    const work = failure(
      context.repository.upsert(context.at(context.acme, { mayPublish: () => allowed }), report(), {
        md: MD,
      }),
    );
    await until(() => callsOf(context, UPLOAD).length === 1);
    allowed = false;
    held.release();

    assert.equal((await work).code, 'worker_aborted');
    assert.deepEqual(names(context), [UPLOAD]);
  });

  it('Scenario: Given someone else signs in while a report is uploaded when the first person’s publish goes on then nothing is published, by neither of them', async t => {
    const context = await setup(t);
    const { stub, session, repository, project } = context;
    project.member(context.acme, BOB_GITHUB, 'analyst');
    const held = stub.hold(UPLOAD);
    const work = failure(repository.upsert(context.at(), report(), { md: MD }));
    await until(() => callsOf(context, UPLOAD).length === 1);
    await session.signOut();
    await context.signIn(BOB_GITHUB);
    held.release();

    assert.equal((await work).code, 'worker_aborted');
    assert.deepEqual(callsOf(context, PUBLISH), []);
    assert.equal(project.reports.size, 0);
  });
});

describe('Feature: why an upload was refused', () => {
  const PROBED = [UPLOAD, PUBLISH];

  const reasons = [
    {
      name: 'the membership ended',
      cause: ({ project, acme }) => project.end(acme, OCTOCAT),
      code: 'not_member',
      told: 1,
    },
    {
      name: 'the person is invited again but has not accepted',
      cause: ({ project, acme }) => {
        project.end(acme, OCTOCAT);
        project.member(acme, OCTOCAT, 'analyst', { accepted: false });
      },
      code: 'not_accepted',
      told: 1,
    },
    {
      name: 'the role is now viewer',
      cause: ({ project, acme }) => project.member(acme, OCTOCAT, 'viewer'),
      code: 'forbidden',
      told: 0,
    },
    {
      name: 'the organization is suspended',
      cause: ({ project, acme }) => project.suspend(acme),
      code: 'suspended',
      told: 0,
    },
  ];
  for (const { name, cause, code, told } of reasons)
    it(`Scenario: Given ${name} when a report is published then the pass ends with ${code}, nothing is held against the report and nothing is recorded`, async t => {
      const context = await setup(t);
      cause(context);
      const before = kept(context);
      const place = context.at();

      const error = await failure(context.repository.upsert(place, report(), ALL));

      assert.deepEqual(verdict(error), { code, rejected: false, perReport: false });
      assert.deepEqual(names(context), PROBED);
      assert.deepEqual(context.lost, told ? [place] : []);
      assert.equal(kept(context), before);
    });

  it('Scenario: Given another person’s report, live or deleted, holds the id when a report is published then it is refused for good', async t => {
    const context = await setup(t);
    const { project, acme, repository } = context;
    const live = project.publish(ALICE_GITHUB, acme, { id: reportId() });
    const deleted = project.publish(ALICE_GITHUB, acme, { id: reportId() });
    project.call(ALICE_GITHUB, 'threatlint_delete_report', { p_org: acme.id, p_id: deleted.id });
    const before = kept(context);

    for (const { id } of [live, deleted]) {
      const error = await failure(repository.upsert(context.at(), report({ id }), { md: MD }));
      assert.deepEqual(verdict(error), {
        code: 'library_owner_conflict',
        rejected: true,
        perReport: false,
      });
      assert.doesNotMatch(error.message, /belongs to another member/);
    }
    assert.equal(kept(context), before);
  });

  it('Scenario: Given a storage limit when a report is published then the upload is tried once more and the report waits as over a quota', async t => {
    const context = await setup(t);
    const { project, acme, repository } = context;
    project.quotas(acme, { bytes: 8 });
    project.objects.set(organizationObjectName(acme.id, reportId(), newVersion(), 'md'), {
      bytes: Buffer.alloc(20),
      owner: OCTOCAT.userId,
      contentType: 'text/markdown',
      created_at: 0,
      updated_at: 0,
    });
    const before = kept(context);

    const error = await failure(repository.upsert(context.at(), report(), { md: MD }));

    assert.deepEqual(verdict(error), {
      code: 'library_quota_exceeded',
      rejected: true,
      perReport: false,
    });
    assert.equal(error.quota, 'storage');
    assert.equal(
      error.message,
      "Not published: Acme's storage refused its files. Its space, or yours, is probably used up. Delete reports that are no longer needed; Threatlint tries again later.",
    );
    assert.deepEqual(names(context), [UPLOAD, PUBLISH, UPLOAD]);
    assert.equal(kept(context), before);
  });

  it('Scenario: Given an own publish from another computer holds the files when a report is published then the probe waits for it and the second upload is taken', async t => {
    const context = await setup(t);
    const { project, acme, repository, stub } = context;
    const published = report();
    const name = organizationObjectName(acme.id, published.id, published.version, 'md');
    // A file left by an earlier try: only replacing it is refused while a publish runs.
    project.objects.set(name, {
      bytes: Buffer.from('old'),
      owner: OCTOCAT.userId,
      contentType: 'text/markdown',
      created_at: 0,
      updated_at: 0,
    });
    const running = project.publishing(OCTOCAT);
    const work = repository.upsert(context.at(), published, { md: MD });
    await until(() => callsOf(context, PUBLISH).length === 1);
    running.end();

    assert.equal((await work).status, 'published');
    assert.deepEqual(names(context), [UPLOAD, PUBLISH, UPLOAD, PUBLISH]);
    assert.deepEqual(project.objects.get(name).bytes, MD);
    assert.equal(stub.calls[1].body.p_report.title, 'Threatlint probe');
  });

  it('Scenario: Given an own publish that outlasts the probe when a report is published then the pass ends as busy', async t => {
    const context = await setup(t);
    const { project, acme, repository } = context;
    const published = report();
    project.objects.set(organizationObjectName(acme.id, published.id, published.version, 'md'), {
      bytes: Buffer.from('old'),
      owner: OCTOCAT.userId,
      contentType: 'text/markdown',
      created_at: 0,
      updated_at: 0,
    });
    project.publishing(OCTOCAT, { outlasts: true });

    const error = await failure(repository.upsert(context.at(), published, { md: MD }));

    assert.deepEqual(verdict(error), { code: '55P03', rejected: false, perReport: false });
  });

  it('Scenario: Given the second file is refused because the report was deleted meanwhile when the probe says so then the first file is removed', async t => {
    const context = await setup(t);
    const { project, acme, repository, stub } = context;
    const { id } = project.publish(OCTOCAT, acme, { id: reportId() });
    let uploads = 0;
    stub.failures[UPLOAD] = () => {
      if (++uploads === 1) return null;
      project.call(OCTOCAT, 'threatlint_delete_report', { p_org: acme.id, p_id: id });
      return {
        status: 400,
        body: { statusCode: '403', code: 'AccessDenied', message: 'refused' },
      };
    };
    const published = report({ id });

    assert.deepEqual(await repository.upsert(context.at(), published, ALL), {
      status: 'deleted',
      id,
    });

    assert.equal(
      [...project.objects.keys()].some(name => name.includes(published.version)),
      false,
    );
  });
});

describe('Feature: the probe records nothing', () => {
  const probed = () => ({ id: reportId(), version: newVersion(), createdAt: Date.now() - HOUR });

  it('Scenario: Given a member in good standing when the project is asked then the call declares an empty file and a finding without an id, answers that a file is missing, and leaves no row and no event', async t => {
    const context = await setup(t);
    const asked = probed();
    const before = kept(context);

    assert.equal(await context.repository.probe(context.at(), asked), 'library_artifact_missing');

    const [{ body }] = callsOf(context, PUBLISH);
    assert.deepEqual(body, {
      p_org: context.acme.id,
      p_report: {
        id: asked.id,
        version: asked.version,
        origin: HERE,
        formats: { md: true },
        agent_id: 'threatlint-probe',
        title: 'Threatlint probe',
        created_at: asked.createdAt,
        artifacts: { md: { sha256: '0'.repeat(64), size: 0 } },
      },
      p_findings: [{}],
    });
    assert.equal(kept(context), before);
    assert.equal(context.project.objects.size, 0);
  });

  it('Scenario: Given an empty file of that name in storage when the project is asked then it still refuses, and leaves no row and no event', async t => {
    const context = await setup(t);
    const asked = probed();
    context.project.objects.set(
      organizationObjectName(context.acme.id, asked.id, asked.version, 'md'),
      {
        bytes: Buffer.alloc(0),
        owner: OCTOCAT.userId,
        contentType: 'text/markdown',
        created_at: 0,
        updated_at: 0,
      },
    );
    const before = kept(context);

    assert.equal(await context.repository.probe(context.at(), asked), 'library_invalid_report');
    assert.equal(kept(context), before);

    // The same call without that finding would have been recorded: the finding is what prevents it.
    const [{ body }] = callsOf(context, PUBLISH);
    const open = context.project.call(OCTOCAT, 'threatlint_publish_report', {
      ...body,
      p_findings: [],
    });
    assert.equal(open.body.status, 'published');
  });

  it('Scenario: Given each standing of the person and the report when the project is asked then it says which, and records nothing', async t => {
    const context = await setup(t);
    const { project, acme, repository } = context;
    const own = project.publish(OCTOCAT, acme, { id: reportId() });
    const gone = project.publish(OCTOCAT, acme, { id: reportId() });
    project.call(OCTOCAT, 'threatlint_delete_report', { p_org: acme.id, p_id: gone.id });
    const theirs = project.publish(ALICE_GITHUB, acme, { id: reportId() });
    const ask = async (fields = {}) => {
      const before = kept(context);
      const said = await repository.probe(context.at(), { ...probed(), ...fields });
      assert.equal(kept(context), before);
      return said;
    };

    assert.equal(await ask({ id: own.id, version: own.version }), 'unchanged');
    assert.equal(await ask({ id: gone.id }), 'deleted');
    assert.equal(await ask({ id: theirs.id }), 'library_owner_conflict');
    project.suspend(acme);
    assert.equal(await ask(), 'suspended');
    project.member(acme, OCTOCAT, 'viewer');
    assert.equal(await ask(), 'forbidden');
    project.end(acme, OCTOCAT);
    project.member(acme, OCTOCAT, 'analyst', { accepted: false });
    assert.equal(await ask(), 'not_accepted');
    project.end(acme, OCTOCAT, 'revoked');
    assert.equal(await ask(), 'not_member');
    assert.equal(context.lost.length, 2);
  });

  it('Scenario: Given a busy organization, no network, or an answer that cannot be when the project is asked then the probe says nothing and throws', async t => {
    const context = await setup(t);
    const { project, acme, repository } = context;
    project.busy(acme);
    assert.equal((await failure(repository.probe(context.at(), probed()))).code, '55P03');
    project.busy(acme, false);
    failNext(context, PUBLISH, { status: 200, body: { status: 'published' } });
    assert.equal((await failure(repository.probe(context.at(), probed()))).code, 'bad_answer');
    context.offline = true;
    assert.equal((await failure(repository.probe(context.at(), probed()))).code, 'network');
    await assert.rejects(repository.probe(context.at(), { id: '../x' }), TypeError);
  });
});

describe('Feature: what a refused publish means', () => {
  const quota = name => sqlError(400, 'P0001', `library_quota_exceeded:${name}: The SQL says so.`);
  const answers = [
    [
      'library_artifact_missing',
      sqlError(400, 'P0001', 'library_artifact_missing: x'),
      'perReport',
    ],
    ['library_owner_conflict', sqlError(400, 'P0001', 'library_owner_conflict: x'), 'rejected'],
    ['library_invalid_report', sqlError(400, 'P0001', 'library_invalid_report: x'), 'rejected'],
    ['library_report_invalid', sqlError(400, '22P05', 'unsupported character'), 'rejected'],
    ['suspended', sqlError(400, 'P0001', 'suspended: x'), 'pass'],
    ['forbidden', sqlError(403, '42501', 'forbidden: x'), 'pass'],
    ['55P03', sqlError(500, '55P03', 'lock timeout'), 'pass'],
    ['57014', sqlError(500, '57014', 'statement timeout'), 'perReport'],
  ];
  for (const [code, answer, kind] of answers)
    it(`Scenario: Given the publish call is refused ${answer.body.message.split(':')[0]} when the report is published then its files are removed and the failure is ${kind}`, async t => {
      const context = await setup(t);
      failNext(context, PUBLISH, answer);

      const error = await failure(context.repository.upsert(context.at(), report(), ALL));

      assert.deepEqual(verdict(error), {
        code,
        rejected: kind === 'rejected',
        perReport: kind === 'perReport',
      });
      assert.deepEqual(names(context), [UPLOAD, UPLOAD, UPLOAD, PUBLISH, REMOVE]);
      assert.equal(context.project.objects.size, 0);
    });

  it('Scenario: Given each quota of the project when a report is refused for it then the reason is the Workbench’s own, names the quota and never the project’s words', async t => {
    const context = await setup(t);
    const quotas = [
      ...['ownerReports', 'ownerRows', 'ownerBytes', 'ownerFindings'],
      ...['scopeReports', 'scopeRows', 'scopeBytes', 'scopeFindings', 'somethingNew'],
    ];
    for (const name of quotas) {
      failNext(context, PUBLISH, quota(name));
      const error = await failure(context.repository.upsert(context.at(), report(), { md: MD }));
      assert.deepEqual(verdict(error), {
        code: 'library_quota_exceeded',
        rejected: true,
        perReport: false,
      });
      assert.equal(error.quota, name);
      assert.doesNotMatch(error.message, /The SQL says so/);
      assert.match(error.message, /^Not published: /);
      if (name.startsWith('scope')) assert.match(error.message, /Acme/);
      if (name.endsWith('Rows')) assert.match(error.message, /Ask the library owner/);
    }
  });

  it('Scenario: Given the project’s real quotas when they are used up then the report is refused with theirs', async t => {
    const context = await setup(t);
    const { project, acme, repository } = context;
    project.quotas(acme, { reports: 1 });
    project.publish(ALICE_GITHUB, acme, { id: reportId() });
    const scope = await failure(repository.upsert(context.at(), report(), { md: MD }));
    project.quotas(acme);
    project.settings.person_history_rows = 0;
    const owner = await failure(repository.upsert(context.at(), report(), { md: MD }));

    assert.deepEqual([scope.quota, owner.quota], ['scopeReports', 'ownerRows']);
    assert.equal(project.objects.size, 1);
  });

  it('Scenario: Given the answer of a publish is lost when it was recorded then its files stay, the failure is the report’s own, and the next try says unchanged', async t => {
    const context = await setup(t);
    const { project, repository, acme } = context;
    const published = report();
    project.loseAnswer('threatlint_publish_report');

    const error = await failure(repository.upsert(context.at(), published, { md: MD }));

    assert.equal(error.perReport, true);
    assert.deepEqual(callsOf(context, REMOVE), []);
    assert.equal(project.objects.size, 1);
    assert.equal(project.report(acme, published.id).version, published.version);
    assert.equal(
      (await repository.upsert(context.at(), published, { md: MD })).status,
      'unchanged',
    );
  });

  it('Scenario: Given Storage refuses a file for what it is when a report is published then it is refused for good, and a server error is tried again', async t => {
    const context = await setup(t);
    const storage = (statusCode, code) => ({
      status: 400,
      body: { statusCode, code, message: code },
    });
    const cases = [
      [storage('413', 'EntityTooLarge'), 'library_artifact_too_large', 'rejected'],
      [storage('415', 'InvalidMimeType'), 'library_artifact_refused', 'rejected'],
      [{ status: 503, body: { message: 'x' } }, 'http_503', 'perReport'],
    ];
    for (const [answer, code, kind] of cases) {
      failNext(context, UPLOAD, answer);
      const error = await failure(context.repository.upsert(context.at(), report(), { md: MD }));
      assert.deepEqual(verdict(error), {
        code,
        rejected: kind === 'rejected',
        perReport: kind === 'perReport',
      });
    }
    assert.deepEqual(callsOf(context, PUBLISH), []);
  });

  it('Scenario: Given the access is lost between the upload and the publish when the project refuses then it is told once, and a listener that fails changes nothing', async t => {
    const seen = [];
    const context = await setup(t, {
      repository: {
        onNotMember(place) {
          seen.push(place);
          throw new Error('listener');
        },
      },
    });
    failNext(context, PUBLISH, sqlError(403, '42501', 'not_member: x'));
    const place = context.at();

    const error = await failure(context.repository.upsert(place, report(), { md: MD }));

    assert.ok(error instanceof SupabaseError);
    assert.deepEqual(verdict(error), { code: 'not_member', rejected: false, perReport: false });
    assert.deepEqual(seen, [place]);
  });
});

describe('Feature: reading one organization’s library', () => {
  it('Scenario: Given reports of two people in two organizations when one is read then only its reports are answered, and "yours" goes by the GitHub number', async t => {
    const context = await setup(t);
    const { repository, project, acme, beta } = context;
    const mine = report({ title: 'Mine', findings: [finding('F-1')], local: LOCAL });
    await repository.upsert(context.at(), mine, ALL);
    const moved = project.publish(OCTOCAT, acme, {
      id: reportId(),
      title: 'Other computer',
      findings: [],
      local: LOCAL,
      origin: ELSEWHERE,
    });
    const theirs = project.publish(ALICE_GITHUB, acme, {
      id: reportId(),
      title: 'Hers',
      local: LOCAL,
      origin: HERE,
      findings: [finding('F-2')],
    });
    project.publish(OCTOCAT, beta, { id: reportId(), title: 'In Beta' });
    context.stub.calls.length = 0;

    const { reports, total } = await repository.list(context.at(), NO_REPORT_FILTERS);

    assert.equal(total, 3);
    const byId = new Map(reports.map(row => [row.id, row]));
    assert.deepEqual([...byId.keys()].sort(), [mine.id, moved.id, theirs.id].sort());
    assert.equal(byId.get(mine.id).mine, true);
    assert.equal(byId.get(moved.id).mine, true);
    assert.equal(byId.get(theirs.id).mine, false);
    assert.deepEqual(byId.get(theirs.id).owner, { id: ALICE_GITHUB.githubId, name: 'Alice' });
    // A link into this computer's own reports: only the person's own, from this installation.
    assert.equal(byId.get(mine.id).sessionId, LOCAL.sessionId);
    assert.equal(byId.get(moved.id).sessionId, null);
    assert.equal(byId.get(theirs.id).sessionId, null);

    const found = await repository.findings(context.at(), NO_FINDING_FILTERS);
    assert.deepEqual(found.findings.map(row => row.id).sort(), ['F-1', 'F-2']);
    const facets = await repository.facets(context.at());
    assert.equal(facets.reports, 3);
    assert.equal(facets.mine.reports, 2);
    assert.ok(context.stub.calls.every(call => call.body.p_org === acme.id));
  });

  it('Scenario: Given an agent filter when reports are listed then every stored id of that agent is asked for', async t => {
    const context = await setup(t);
    const filters = { ...NO_REPORT_FILTERS, agent: 'appsec-code-reviewer' };

    await context.repository.list(context.at(), filters);

    const [{ body }] = callsOf(context, callName('threatlint_list_reports'));
    assert.deepEqual(body.p.agents, agentIdsMatching('appsec-code-reviewer'));
  });

  it('Scenario: Given a row whose owner is no GitHub number when it is listed then nobody owns it here', async t => {
    const context = await setup(t);
    const { project, acme, repository, stub } = context;
    project.publish(OCTOCAT, acme, { id: reportId(), local: LOCAL, origin: HERE });
    const answer = project.call(OCTOCAT, 'threatlint_list_reports', {
      p_org: acme.id,
      p: {},
    }).body;
    for (const owner of [null, 0, -583231, 1.5, '0583231', 2 ** 60, '583231x']) {
      stub.failures[callName('threatlint_list_reports')] = () => ({
        status: 200,
        body: { ...answer, items: [{ ...answer.items[0], owner_github_id: owner }] },
      });
      const { reports } = await repository.list(context.at(), NO_REPORT_FILTERS);
      assert.equal(reports[0].owner.id, 'unknown', String(owner));
      assert.equal(reports[0].mine, false);
      assert.equal(reports[0].sessionId, null);
    }
  });

  it('Scenario: Given a report when it is opened and its files downloaded then they are the published bytes', async t => {
    const context = await setup(t);
    const { repository } = context;
    const published = report({
      title: 'Payments',
      findings: [finding('F-1'), finding('F-2')],
    });
    await repository.upsert(context.at(), published, ALL);

    const reader = await repository.get(context.at(), published.id);
    assert.equal(reader.markdown, MD.toString('utf8'));
    assert.deepEqual(
      reader.findings.map(row => row.id),
      ['F-1', 'F-2'],
    );
    for (const [format, bytes] of Object.entries(ALL)) {
      const file = await repository.artifact(context.at(), published.id, format);
      assert.deepEqual(file.content, bytes);
      assert.equal(file.contentType, model.CONTENT_TYPES[format]);
    }
    assert.equal(await repository.exists(context.at(), published.id), true);
    assert.equal(await repository.exists(context.at(context.beta), published.id), false);
    assert.equal(await repository.get(context.at(context.beta), published.id), null);
    assert.equal(await repository.artifact(context.at(), published.id, 'exe'), null);
    assert.equal(await repository.get(context.at(), '../x'), null);
  });

  it('Scenario: Given a report without a PDF when the PDF is asked for then there is none, and nothing is downloaded', async t => {
    const context = await setup(t);
    const published = report();
    await context.repository.upsert(context.at(), published, { md: MD });
    context.stub.calls.length = 0;

    assert.equal(await context.repository.artifact(context.at(), published.id, 'pdf'), null);
    assert.deepEqual(names(context), [GET]);
  });

  for (const format of ['md', 'pdf', 'docx'])
    it(`Scenario: Given the ${format} file in storage is not the published one when it is opened then it is refused, for another size and for the same size`, async t => {
      const context = await setup(t);
      const { repository, project, acme } = context;
      const published = report();
      await repository.upsert(context.at(), published, ALL);
      const object = project.objects.get(
        organizationObjectName(acme.id, published.id, published.version, format),
      );
      const changed = Buffer.from(ALL[format]);
      changed[0] ^= 1;

      for (const bytes of [Buffer.concat([ALL[format], Buffer.from('x')]), changed]) {
        object.bytes = bytes;
        const works = [repository.artifact(context.at(), published.id, format)];
        if (format === 'md') works.push(repository.get(context.at(), published.id));
        for (const work of works) {
          const error = await failure(work);
          assert.equal(error.status, 502);
          assert.equal(error.code, 'library_file_changed');
          assert.equal(
            error.message,
            "The file in Acme's library does not match what was published. It was not opened.",
          );
        }
      }
    });

  it('Scenario: Given a file declared larger than the Workbench opens when it is opened then nothing is downloaded', async t => {
    const context = await setup(t, { repository: { maxArtifactBytes: 64 } });
    const { repository, project, acme } = context;
    const { id } = project.publish(
      ALICE_GITHUB,
      acme,
      { id: reportId() },
      { md: Buffer.alloc(65, 'a') },
    );

    const error = await failure(repository.get(context.at(), id));

    assert.deepEqual([error.status, error.code], [502, 'library_file_too_large']);
    assert.deepEqual(callsOf(context, DOWNLOAD), []);
  });

  it('Scenario: Given a report is replaced while its file is downloaded when the old file is gone then the new one is opened', async t => {
    const context = await setup(t);
    const { repository, project, stub, acme } = context;
    const { id } = project.publish(ALICE_GITHUB, acme, { id: reportId(), title: 'Old' });
    const next = Buffer.from('# New\n');
    failNext(context, DOWNLOAD, null, {
      then: () => {
        project.publish(ALICE_GITHUB, acme, { id, title: 'New' }, { md: next });
      },
    });

    const reader = await repository.get(context.at(), id);

    assert.equal(reader.markdown, next.toString());
    assert.equal(reader.title, 'New');
    assert.deepEqual(names({ stub }), [GET, DOWNLOAD, GET, DOWNLOAD]);
  });

  it('Scenario: Given the file is missing for good when it is asked for then a download is 404 and the reader has no text', async t => {
    const context = await setup(t);
    const { repository, project, acme, logs } = context;
    const { id } = project.publish(ALICE_GITHUB, acme, { id: reportId() });
    project.objects.clear();

    const error = await failure(repository.artifact(context.at(), id, 'md'));
    assert.deepEqual([error.status, error.code], [404, 'library_file_missing']);
    assert.equal(callsOf(context, DOWNLOAD).length, 2);
    assert.equal((await repository.get(context.at(), id)).markdown, '');
    assert.ok(logs.some(line => line.includes(id)));
  });

  it('Scenario: Given the person lost their access when they read then each read is refused and told', async t => {
    const context = await setup(t);
    const { repository, project, acme } = context;
    project.end(acme, OCTOCAT);
    const place = context.at();
    const reads = [
      repository.list(place, NO_REPORT_FILTERS),
      repository.findings(place, NO_FINDING_FILTERS),
      repository.facets(place),
      repository.get(place, reportId()),
      repository.exists(place, reportId()),
      repository.versions(place),
      repository.remove(place, reportId()),
    ];

    for (const read of reads) assert.equal((await failure(read)).code, 'not_member');
    assert.equal(context.lost.length, reads.length);
    assert.ok(context.lost.every(told => told === place));
  });

  it('Scenario: Given someone else signed in when a call of the first person goes on then nothing is sent and no access is lost', async t => {
    const context = await setup(t);
    const place = context.at();
    await context.session.signOut();
    await context.signIn(BOB_GITHUB);

    assert.equal(
      (await failure(context.repository.list(place, NO_REPORT_FILTERS))).code,
      'signed_out',
    );
    assert.deepEqual(context.stub.calls, []);
    assert.deepEqual(context.lost, []);
  });

  it('Scenario: Given a call that does not say who or where when it is made then it is a programming error', async t => {
    const context = await setup(t);
    const { repository } = context;
    const wrong = [
      { ...context.at(), pin: null },
      { ...context.at(), org: 'acme' },
      { ...context.at(), org: undefined },
      { ...context.at(), githubId: '1' },
      { ...context.at(), userId: ALICE_GITHUB.userId },
      undefined,
    ];
    for (const place of wrong)
      await assert.rejects(repository.list(place, NO_REPORT_FILTERS), TypeError);
    assert.deepEqual(context.stub.calls, []);
  });
});

describe('Feature: deleting and cleaning up', () => {
  it('Scenario: Given an own report when it is deleted then its files go too, and a second time there is nothing to delete', async t => {
    const context = await setup(t);
    const { repository, project, acme } = context;
    const published = report();
    await repository.upsert(context.at(), published, ALL);

    assert.deepEqual(await repository.remove(context.at(), published.id), {
      id: published.id,
      ownerId: OCTOCAT.githubId,
    });
    assert.equal(project.objects.size, 0);
    assert.equal(await repository.remove(context.at(), published.id), null);
    assert.deepEqual(await repository.versions(context.at()), new Map([[published.id, 'deleted']]));
    assert.equal(project.report(acme, published.id).versions.size, 1);
  });

  it('Scenario: Given another person’s report when an analyst deletes it then no file is asked to go, and a viewer is refused', async t => {
    const context = await setup(t);
    const { repository, project, acme } = context;
    const first = project.publish(ALICE_GITHUB, acme, { id: reportId() });
    const second = project.publish(ALICE_GITHUB, acme, { id: reportId() });

    assert.deepEqual(await repository.remove(context.at(), first.id), {
      id: first.id,
      ownerId: null,
    });
    assert.deepEqual(callsOf(context, REMOVE), []);
    project.member(acme, OCTOCAT, 'viewer');
    const error = await failure(repository.remove(context.at(), second.id));

    assert.deepEqual([error.status, error.code], [403, 'library_delete_forbidden']);
    assert.match(error.message, /Acme/);
    assert.doesNotMatch(error.message, /Alice/);
    assert.equal(project.report(acme, second.id).deleted_at, null);
  });

  it('Scenario: Given whose report it was cannot be read when it is deleted then it is deleted all the same and its files wait for a sweep', async t => {
    const context = await setup(t);
    const published = report();
    await context.repository.upsert(context.at(), published, { md: MD });
    failNext(context, VERSIONS, { status: 503, body: { message: 'x' } });

    assert.deepEqual(await context.repository.remove(context.at(), published.id), {
      id: published.id,
      ownerId: null,
    });
    assert.equal(context.project.objects.size, 1);
  });

  it('Scenario: Given files left behind when an organization is swept then only the person’s own, unpublished, hour-old files of that organization go', async t => {
    const context = await setup(t);
    const { repository, project, acme, beta, session } = context;
    const live = report();
    await repository.upsert(context.at(), live, { md: MD });
    const leave = (org, person, age) => {
      const name = organizationObjectName(org.id, reportId(), newVersion(), 'md');
      const at = context.stub.now() * 1000;
      project.objects.set(name, {
        bytes: MD,
        owner: person.userId,
        contentType: 'text/markdown',
        created_at: at,
        updated_at: at,
      });
      project.age(age, name);
      return name;
    };
    const old = leave(acme, OCTOCAT, 61 * MINUTE);
    const fresh = leave(acme, OCTOCAT, 59 * MINUTE);
    const hers = leave(acme, ALICE_GITHUB, 2 * HOUR);
    const elsewhere = leave(beta, OCTOCAT, 2 * HOUR);

    assert.deepEqual(await repository.sweep(session.pin(), acme.id), { listed: 1, removed: 1 });

    assert.equal(project.objects.has(old), false);
    for (const name of [fresh, hers, elsewhere]) assert.equal(project.objects.has(name), true);
    assert.equal(project.objects.size, 4);
  });

  it('Scenario: Given the project lists names of another organization or of no report when it is swept then none of them is asked to go', async t => {
    const context = await setup(t);
    const { repository, acme, beta, session } = context;
    const tail = `${reportId()}/${newVersion()}/report.md`;
    const listed = [`${beta.id}/${tail}`, `${acme.id}/x/../${tail}`, `${acme.id}/${tail}.exe`, 7];
    failNext(context, callName('threatlint_stale_objects'), { status: 200, body: listed });

    assert.deepEqual(await repository.sweep(session.pin(), acme.id), { listed: 4, removed: 0 });
    assert.deepEqual(callsOf(context, REMOVE), []);
    failNext(context, callName('threatlint_stale_objects'), { status: 200, body: {} });
    assert.equal((await failure(repository.sweep(session.pin(), acme.id))).code, 'bad_answer');
  });

  it('Scenario: Given the person left an organization when it is swept then the project answers, and no lost access is told', async t => {
    const context = await setup(t);
    const { repository, project, acme, beta, session } = context;
    const published = report();
    await repository.upsert(context.at(), published, { md: MD });
    project.objects.set(organizationObjectName(acme.id, reportId(), newVersion(), 'md'), {
      bytes: MD,
      owner: OCTOCAT.userId,
      contentType: 'text/markdown',
      created_at: 0,
      updated_at: 0,
    });
    project.end(acme, OCTOCAT);
    project.end(beta, OCTOCAT);

    assert.deepEqual(await repository.sweep(session.pin(), acme.id), { listed: 1, removed: 1 });
    assert.deepEqual(context.lost, []);
  });
});

/** Waits until check() is true. */
async function until(check) {
  const deadline = Date.now() + 5000;
  while (!check()) {
    if (Date.now() > deadline) assert.fail('timed out');
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

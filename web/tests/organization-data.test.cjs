'use strict';

/**
 * Feature: the facts of an organization (lib/organization-data), over a hand-made project that
 * answers threatlint_organization_state, _metric_reports and _metric_facts, and the functions of the
 * triage decisions, and over the desktop's own way to them
 * (lib/shared-library/organization-reads.cjs) with the project in memory.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createOrganizationData } = require('../lib/organization-data/index.cjs');
const { createMetricFacts } = require('../lib/organization-data/metric-facts.cjs');
const { createOrganizationReads } = require('../lib/shared-library/organization-reads.cjs');
const { AGENTS } = require('../lib/agents.cjs');
const { collectFacts } = require('../lib/metrics.cjs');
const { HttpError } = require('../lib/http.cjs');
const { callName } = require('./helpers/supabase-orgs-fake.cjs');
const {
  startOrganizationLibrary,
  workingInAcme,
  until,
  OCTOCAT,
  ALICE_GITHUB,
} = require('./helpers/organization-library.cjs');

const refusal = code => Object.assign(new Error(code), { kind: 'forbidden', code });
const offline = () => Object.assign(new Error('fetch failed'), { kind: 'unavailable', code: '' });

/** A project of one organization: reports by id, { version, findings: count }. */
function project({ pageSize = 2, factsLimit = 5 } = {}) {
  const reports = new Map();
  const calls = [];
  /** The decisions in order: { id, report, position, disposition, reason, by }. */
  const decided = [];
  const here = { reports, decided, calls, change: 0, fail: null, during: async () => {} };
  here.decide = (report, position, disposition, more = {}) =>
    decided.push({
      ...{ id: decided.length + 1, report, position, disposition, reason: 'Read the source.' },
      ...{ by: { githubId: '2', login: 'alice' }, at: '2026-12-01T12:00:00.000Z', ...more },
    });
  /** The newest decision of each decided finding of report id, by position. */
  const newestOf = id =>
    new Map(decided.filter(({ report }) => report === id).map(each => [each.position, each]));
  here.publish = (id, version, findings = 1) => {
    reports.set(id, { version, findings });
    here.change++;
  };
  here.remove = id => {
    reports.delete(id);
    here.change++;
  };
  const answers = {
    organization_state: () => ({
      role: 'viewer',
      changes: { library: here.change, members: 7, decisions: decided.length },
    }),
    decisions: ({ p_after: after }) => {
      const ids = [...reports.keys()].sort().filter(id => newestOf(id).size);
      const left = ids.filter(id => after === null || id > after);
      const page = left.slice(0, pageSize);
      return {
        change: decided.length,
        reports: page.map(id => ({
          id,
          version: reports.get(id).version,
          findings: [...newestOf(id).values()].map(
            ({ position, disposition, by, at, ...each }) => ({
              ...{ position, decision: each.id, disposition, by, at },
            }),
          ),
        })),
        next: left.length > pageSize ? page.at(-1) : null,
      };
    },
    report_decisions: ({ p_report: id }) => {
      if (!reports.has(id)) return null;
      const own = decided.filter(({ report }) => report === id);
      return {
        ...{ change: decided.length, report: id, version: reports.get(id).version },
        findings: [...newestOf(id).keys()].map(position => ({
          positions: [position],
          decisions: own.filter(each => each.position === position).map(each => each.id),
        })),
        decisions: own,
      };
    },
    record_decision: ({
      p_findings: [{ report, position }],
      p_decision: { disposition, reason },
    }) => {
      const by = { githubId: '1', login: 'octocat' };
      here.decide(report, position, disposition, { reason, by });
      return decided.at(-1);
    },
    metric_reports: ({ p_after: after }) => {
      const ids = [...reports.keys()].sort().filter(id => after === null || id > after);
      const page = ids.slice(0, pageSize);
      return {
        change: here.change,
        reports: page.map(id => ({
          id,
          version: reports.get(id).version,
          agent_id: 'appsec-code-reviewer',
          label: 'Code review',
          source_kind: 'agent-review',
          workspace: 'shop',
          created_at: 1_700_000_000_000,
        })),
        next: ids.length > pageSize ? page.at(-1) : null,
      };
    },
    metric_facts: ({ p_reports: asked }) => {
      const answer = { reports: [], left: [] };
      let total = 0;
      for (const { id, version } of asked) {
        const report = reports.get(id);
        if (report?.version !== version) continue;
        if (answer.left.length || total + report.findings > factsLimit) {
          answer.left.push(id);
          continue;
        }
        total += report.findings;
        answer.reports.push({
          id,
          version,
          findings: Array.from({ length: report.findings }, (_, n) => ({
            finding_id: `${id}-${n}`,
            title: `${id} ${version}`,
            severity: 'HIGH',
            confidence: 'CONFIRMED',
            disposition: '',
            rule: '',
            cwe: '',
            fingerprint: '',
            has_evidence: true,
          })),
        });
      }
      return answer;
    },
  };
  here.call = async (name, args) => {
    calls.push({ name, args });
    if (here.fail) throw here.fail;
    const answer = structuredClone(answers[name](args));
    await here.during(name, args, answer);
    return answer;
  };
  here.count = name => calls.filter(call => call.name === name).length;
  /** The versions that metric_facts was asked for since the last clear, in order. */
  here.asked = () =>
    calls
      .filter(call => call.name === 'metric_facts')
      .flatMap(call => call.args.p_reports.map(({ id, version }) => `${id} ${version}`));
  return here;
}

const placeOf = (acme, reader = '1', org = 'acme') => ({ org, reader, call: acme.call });
const titles = ({ facts }) => facts.map(fact => fact.title);
const quietly = () => {};
const dataOf = (acme, { isOpen = () => true, call = acme.call } = {}) =>
  createOrganizationData({ log: quietly }).of({ ...placeOf(acme), name: 'Acme', isOpen, call });

describe('Feature: the facts of an organization are complete, or none', () => {
  it('Scenario: Given more reports than one page and more findings than one answer, when they are read, then every fact is there once', async () => {
    const acme = project();
    for (const [n, id] of ['a', 'b', 'c', 'd', 'e'].entries()) acme.publish(id, 'v1', n);
    const facts = createMetricFacts({ log: quietly, now: () => 42 });
    const read = await facts.read(placeOf(acme));
    assert.equal(acme.count('metric_reports'), 3);
    assert.equal(acme.count('metric_facts'), 3, 'what an answer left out is asked for again');
    // Report a has no finding, and still counts as a report.
    assert.deepEqual(
      ['a', 'b', 'c', 'd', 'e'].map(
        id => read.facts.filter(fact => fact.reportId === id && !fact.empty).length,
      ),
      [0, 1, 2, 3, 4],
    );
    assert.equal(read.facts.find(fact => fact.reportId === 'a').empty, true);
    assert.deepEqual([read.change, read.at, read.current], [5, 42, true]);
  });

  it('Scenario: Given an organization without reports, when it is read, then the numbers are zero and complete, and no facts are asked for', async () => {
    const acme = project();
    const read = await createMetricFacts().read(placeOf(acme));
    assert.deepEqual([read.facts, read.current], [[], true]);
    assert.equal(acme.count('metric_facts'), 0);
  });

  it('Scenario: Given a colleague publishes between two pages, when the change number differs, then the reading starts again and shows one state', async () => {
    const acme = project();
    for (const id of ['b', 'c', 'd']) acme.publish(id, 'v1');
    let published = false;
    acme.during = async name => {
      if (name !== 'metric_reports' || published) return;
      published = true;
      acme.publish('a', 'v1');
      acme.remove('d');
    };
    const read = await createMetricFacts().read(placeOf(acme));
    assert.deepEqual(titles(read), ['a v1', 'b v1', 'c v1']);
    assert.equal(read.change, 5);
  });

  it('Scenario: Given a version stops being the current one before its facts are read, then the list is read again and the new version counted', async () => {
    const acme = project();
    for (const id of ['a', 'b']) acme.publish(id, 'v1');
    let published = false;
    acme.during = async name => {
      if (name !== 'metric_reports' || published) return;
      published = true;
      acme.publish('b', 'v2');
    };
    const read = await createMetricFacts().read(placeOf(acme));
    assert.deepEqual(titles(read), ['a v1', 'b v2']);
    assert.deepEqual(acme.asked(), ['a v1', 'b v1', 'b v2'], 'a v1 was not read twice');
  });

  it('Scenario: Given the library changes under every try, when it is read, then it gives up without a partial number', async () => {
    const acme = project();
    for (const id of ['a', 'b', 'c']) acme.publish(id, 'v1');
    acme.during = async name => {
      if (name === 'metric_reports') acme.change++;
    };
    await assert.rejects(createMetricFacts().read(placeOf(acme)), { code: 'changing' });
    assert.ok(acme.calls.length < 30);
  });

  it('Scenario: Given answers that never end or make no sense, when they are read, then the reading ends with an error', async () => {
    const list = { change: 1, reports: [{ id: 'a', version: 'v1' }], next: null };
    for (const [what, answers] of Object.entries({
      'a page that points to itself': { metric_reports: { ...list, next: 'a' } },
      'no list': { metric_reports: {} },
      'nothing at all': { metric_reports: null },
      'a change number that is none': { metric_reports: { ...list, change: 'x' } },
      'facts that leave everything out': {
        metric_reports: list,
        metric_facts: { reports: [], left: ['a'] },
      },
      'no facts': { metric_reports: list, metric_facts: null },
      'findings that are none': {
        metric_reports: list,
        metric_facts: { reports: [{ id: 'a', version: 'v1', findings: null }], left: [] },
      },
    })) {
      let calls = 0;
      const call = async name => {
        assert.ok(++calls < 30, `${what}: it goes on`);
        return answers[name];
      };
      await assert.rejects(
        createMetricFacts().read({ org: 'acme', reader: '1', call }),
        undefined,
        what,
      );
    }
  });

  it('Scenario: Given facts of a report nobody asked for, when they arrive, then they are not counted', async () => {
    const acme = project();
    acme.publish('a', 'v1');
    acme.during = async (name, _args, answer) => {
      if (name === 'metric_facts')
        answer.reports.push({ ...answer.reports[0], id: 'z', version: 'v9' });
    };
    assert.deepEqual(titles(await createMetricFacts().read(placeOf(acme))), ['a v1']);
  });
});

describe('Feature: what was read is kept in memory, for whoever may read it', () => {
  it('Scenario: Given nothing changed, when it is read again, then only the change numbers are asked for; given one new version, then only that one', async () => {
    const acme = project();
    for (const id of ['a', 'b', 'c']) acme.publish(id, 'v1');
    const facts = createMetricFacts();
    const first = await facts.read(placeOf(acme));
    acme.calls.length = 0;
    const second = await facts.read(placeOf(acme));
    assert.deepEqual(
      acme.calls.map(call => call.name),
      ['organization_state'],
    );
    assert.deepEqual(second.facts, first.facts);
    acme.publish('b', 'v2');
    acme.remove('c');
    acme.calls.length = 0;
    assert.deepEqual(titles(await facts.read(placeOf(acme))), ['a v1', 'b v2']);
    assert.deepEqual(acme.asked(), ['b v2']);
  });

  it('Scenario: Given two requests at once, when they read, then they share one reading', async () => {
    const acme = project();
    acme.publish('a', 'v1');
    const facts = createMetricFacts();
    const [one, two] = await Promise.all([facts.read(placeOf(acme)), facts.read(placeOf(acme))]);
    assert.equal(one, two);
    assert.equal(acme.count('metric_reports'), 1);
    assert.equal(acme.count('metric_facts'), 1);
  });

  it('Scenario: Given what one member read, when another one asks, then the project is asked for them, and the facts are not read again', async () => {
    const acme = project();
    acme.publish('a', 'v1');
    const facts = createMetricFacts();
    const first = await facts.read(placeOf(acme, '1'));
    acme.calls.length = 0;
    assert.deepEqual((await facts.read(placeOf(acme, '2'))).facts, first.facts);
    assert.deepEqual(
      acme.calls.map(call => call.name),
      ['organization_state'],
    );
  });

  it('Scenario: Given what a member read, when a stranger asks, or the project cannot be asked for them, then they get nothing of it', async () => {
    const acme = project();
    acme.publish('a', 'v1');
    const facts = createMetricFacts({ log: quietly });
    await facts.read(placeOf(acme, '1'));
    for (const error of [refusal('not_member'), offline()]) {
      acme.fail = error;
      await assert.rejects(facts.read(placeOf(acme, 'stranger')), error);
    }
    // The member still has their last complete ones.
    assert.deepEqual(titles(await facts.read(placeOf(acme, '1'))), ['a v1']);
  });

  it('Scenario: Given the project cannot be reached, when it is read again, then the last complete numbers come with their time, also when the outage comes in the middle', async () => {
    const acme = project();
    acme.publish('a', 'v1');
    let time = 100;
    const facts = createMetricFacts({ log: quietly, now: () => time });
    await facts.read(placeOf(acme));
    time = 200;
    acme.publish('b', 'v1');
    acme.during = async name => {
      if (name === 'metric_facts') throw offline();
    };
    const old = await facts.read(placeOf(acme));
    assert.deepEqual([titles(old), old.at, old.change, old.current], [['a v1'], 100, 1, false]);
    acme.during = async () => {};
    const fresh = await facts.read(placeOf(acme));
    assert.deepEqual([titles(fresh), fresh.at, fresh.current], [['a v1', 'b v1'], 200, true]);
  });

  it('Scenario: Given a member the project refuses, whichever way, when they ask again, then the old numbers are not shown, and nothing of them stays', async () => {
    for (const code of ['not_member', 'not_accepted', 'not_signed_in', 'signed_out']) {
      const acme = project();
      acme.publish('a', 'v1');
      const facts = createMetricFacts({ log: quietly });
      await facts.read(placeOf(acme));
      acme.fail = refusal(code);
      await assert.rejects(facts.read(placeOf(acme)), { code });
      acme.fail = offline();
      await assert.rejects(facts.read(placeOf(acme)), { message: 'fetch failed' }, code);
      acme.fail = null;
      acme.calls.length = 0;
      await facts.read(placeOf(acme));
      assert.deepEqual(acme.asked(), ['a v1'], `${code}: it was dropped`);
    }
  });

  it('Scenario: Given a slow reading of an older state, when it ends after a newer one, then the newer one stays', async () => {
    const acme = project();
    acme.publish('a', 'v1');
    const facts = createMetricFacts();
    let release;
    const gate = new Promise(resolve => {
      release = resolve;
    });
    const slow = facts.read({
      ...placeOf(acme, 'slow'),
      call: async (name, args) => {
        const answer = await acme.call(name, args);
        if (name === 'metric_facts') await gate;
        return answer;
      },
    });
    await until(() => acme.count('metric_facts'), 'the slow reading');
    acme.publish('b', 'v1');
    await facts.read(placeOf(acme, 'quick'));
    release();
    assert.deepEqual(titles(await slow), ['a v1', 'b v1']);
    acme.calls.length = 0;
    await facts.read(placeOf(acme, 'quick'));
    assert.equal(acme.count('metric_reports'), 0);
  });

  it('Scenario: Given a change number lower than before (a restored project), when it is read, then the numbers are the project’s', async () => {
    const acme = project();
    for (const id of ['a', 'b']) acme.publish(id, 'v1');
    const facts = createMetricFacts();
    await facts.read(placeOf(acme));
    acme.reports.delete('b');
    acme.change = 1;
    assert.deepEqual(titles(await facts.read(placeOf(acme))), ['a v1']);
  });

  it('Scenario: Given more findings than are kept, when another organization is read, then the one read longest ago goes, and the one being read is whole', async () => {
    const [acme, beta, gamma] = [project(), project(), project()];
    for (const org of [acme, beta]) org.publish('a', 'v1', 3);
    gamma.publish('a', 'v1', 5);
    gamma.publish('b', 'v1', 5);
    const facts = createMetricFacts({ maxFindings: 6 });
    const read = (org, name) => {
      org.calls.length = 0;
      return facts.read(placeOf(org, '1', name));
    };
    await read(acme, 'acme');
    await read(beta, 'beta');
    await read(acme, 'acme');
    assert.equal(acme.count('metric_facts'), 0, 'both fit');
    assert.equal((await read(gamma, 'gamma')).facts.length, 10, 'more than is kept, and complete');
    await read(gamma, 'gamma');
    assert.equal(gamma.count('metric_facts'), 0);
    await read(beta, 'beta');
    assert.equal(beta.count('metric_facts'), 1, 'it had to go');
  });

  it('Scenario: Given forget() while a reading runs, when it ends, then nothing of it is kept', async () => {
    const acme = project();
    acme.publish('a', 'v1');
    const facts = createMetricFacts();
    const reading = facts.read(placeOf(acme));
    facts.forget();
    await reading;
    acme.calls.length = 0;
    await facts.read(placeOf(acme));
    assert.deepEqual(acme.asked(), ['a v1']);
  });
});

describe('Feature: what an organization’s data answers to a page', () => {
  it('Scenario: Given the change numbers, when a page asks, then it gets them all', async () => {
    const acme = project();
    assert.deepEqual(await dataOf(acme).changes(), { library: 0, members: 7, decisions: 0 });
  });

  it('Scenario: Given nothing complete and no connection, when the numbers are asked for, then the answer says that they need one', async () => {
    const acme = project();
    acme.fail = offline();
    for (const work of ['metricFacts', 'changes'])
      await assert.rejects(dataOf(acme)[work](), {
        status: 503,
        code: 'needs_connection',
        message:
          'Needs a connection: Acme cannot be reached, so its numbers cannot be shown. Try again when you are back online.',
      });
  });

  it('Scenario: Given a project that answered, but not with the numbers, when they are asked for, then nobody is sent to check their connection', async () => {
    const acme = project();
    for (const error of [
      Object.assign(new Error('slow down'), {
        kind: 'rate_limited',
        code: 'http_429',
        status: 429,
      }),
      Object.assign(new Error('down'), { kind: 'unavailable', code: 'http_503', status: 503 }),
      Object.assign(new Error('changing'), { code: 'changing' }),
    ]) {
      acme.fail = error;
      for (const work of ['metricFacts', 'changes'])
        await assert.rejects(dataOf(acme)[work](), {
          status: 503,
          code: 'needs_connection',
          message: 'The numbers of Acme cannot be read right now. Try again in a minute.',
        });
    }
  });

  it('Scenario: Given an answer that arrives after a switch, when it or its failure is there, then it is dropped', async () => {
    const acme = project();
    acme.publish('a', 'v1');
    for (const fail of [null, offline()]) {
      let isOpen = true;
      acme.fail = null;
      acme.during = async () => {
        isOpen = false;
        if (fail) throw fail;
      };
      for (const work of ['metricFacts', 'changes']) {
        isOpen = true;
        await assert.rejects(dataOf(acme, { isOpen: () => isOpen })[work](), {
          status: 409,
          code: 'organization_changed',
        });
      }
    }
  });

  it('Scenario: Given a refusal that the app has put into words, when it is thrown, then the page gets it as it is', async () => {
    const acme = project();
    const gone = Object.assign(new HttpError('You no longer have access to Acme.', 403), {
      code: 'not_member',
    });
    acme.fail = gone;
    await assert.rejects(dataOf(acme).metricFacts(), gone);
  });
});

describe('Feature: the decisions of an organization are its newest, or its last known', () => {
  const decisionsOf = (acme, more) => dataOf(acme, more).decisions;
  /** Acme with three reports, one decision in each and a second one in a. */
  function decidedAcme() {
    const acme = project();
    for (const id of ['a', 'b', 'c']) acme.publish(id, 'v1', 2);
    for (const id of ['a', 'b', 'c']) acme.decide(id, 1, 'TRUE POSITIVE');
    acme.decide('a', 1, 'REMEDIATED');
    return acme;
  }
  const newest = ({ reports }) =>
    [...reports].map(([id, { findings }]) => [id, findings.get(1)?.disposition]);
  const CHOSEN = {
    findings: [{ report: 'a', version: 'v1', position: 1, from: 4 }],
    decision: { disposition: 'TRUE POSITIVE', reason: 'Still there.' },
  };

  it('Scenario: Given more decided reports than one page, when they are read again and again, then the newest of each finding is there, and nothing is read while nothing changed', async () => {
    const acme = decidedAcme();
    const decisions = decisionsOf(acme);
    const read = await decisions.latest();
    assert.deepEqual(newest(read), [
      ['a', 'REMEDIATED'],
      ['b', 'TRUE POSITIVE'],
      ['c', 'TRUE POSITIVE'],
    ]);
    assert.deepEqual([read.available, read.change, read.current], [true, 4, true]);
    assert.equal(acme.count('decisions'), 2);
    await decisions.load(['a', 'nowhere']);
    await decisions.latest();
    await decisions.load(['a']);
    assert.deepEqual(
      decisions.history('a').decisions.map(({ id }) => id),
      [1, 4],
    );
    assert.deepEqual([acme.count('decisions'), acme.count('report_decisions')], [2, 1]);
    // Another report's decision keeps the history of a; one of a does not.
    for (const [report, isKept] of [
      ['b', true],
      ['a', false],
    ]) {
      acme.decide(report, 0, 'TRUE POSITIVE');
      await decisions.latest();
      assert.equal(decisions.history('a') !== null, isKept, report);
    }
  });

  it('Scenario: Given a colleague decides between two pages, when the number differs, then the reading starts again', async () => {
    const acme = decidedAcme();
    let isDecided = false;
    acme.during = async name => {
      if (name !== 'decisions' || isDecided) return;
      isDecided = true;
      acme.decide('a', 1, 'TRUE POSITIVE');
    };
    const read = await decisionsOf(acme).latest();
    assert.deepEqual([read.change, newest(read)[0]], [5, ['a', 'TRUE POSITIVE']]);
  });

  it('Scenario: Given a reading that runs, when this person records a decision meanwhile, then what is read after it has that decision, and other requests share one reading', async () => {
    const acme = decidedAcme();
    const decisions = decisionsOf(acme);
    let release;
    const gate = new Promise(resolve => {
      release = resolve;
    });
    acme.during = async name => {
      // The last page: an earlier one would see the new number on the next.
      if (name === 'decisions' && acme.count('decisions') === 2) await gate;
    };
    const older = decisions.latest();
    await until(() => acme.count('decisions') === 2, 'the older reading');
    await decisions.record(CHOSEN);
    const [one, other] = [decisions.latest(), decisions.latest()];
    assert.equal(acme.count('decisions'), 2, 'it waits for the older one');
    release();
    assert.equal((await older).change, 4);
    assert.equal(await one, await other);
    assert.deepEqual([(await one).change, newest(await one)[0]], [5, ['a', 'TRUE POSITIVE']]);
    await decisions.load(['a']);
    assert.equal(decisions.history('a').decisions.at(-1).id, 5);
  });

  it('Scenario: Given a project with the first form of 0006, when a history is read, then the page is told that it cannot be read, and none is kept', async () => {
    const acme = decidedAcme();
    const decisions = decisionsOf(acme);
    await decisions.latest();
    acme.during = async (name, _args, answer) => {
      if (name !== 'report_decisions') return;
      for (const row of answer.findings) {
        [row.position] = row.positions;
        delete row.positions;
      }
    };
    await assert.rejects(decisions.load(['a']), { code: 'needs_connection' });
    assert.equal(decisions.history('a'), null);
  });

  it('Scenario: Given a history that is being read, when a newer decision becomes known meanwhile, then the older history is not kept', async () => {
    const acme = decidedAcme();
    const decisions = decisionsOf(acme);
    await decisions.latest();
    acme.during = async (name, _args, answer) => {
      if (name !== 'report_decisions' || answer.decisions.length > 2) return;
      acme.decide('a', 1, 'FALSE POSITIVE');
      await decisions.latest();
    };
    await decisions.load(['a']);
    assert.deepEqual(
      decisions.history('a').decisions.map(({ id }) => id),
      [1, 4, 5],
    );
  });

  it('Scenario: Given no connection, when they are asked for, then the last known ones say that they are, another reader has none, and a person who lost the access neither', async () => {
    const acme = decidedAcme();
    const data = createOrganizationData({ log: quietly });
    const as = reader =>
      data.of({ ...placeOf(acme, reader), name: 'Acme', isOpen: () => true }).decisions;
    await as('1').latest();
    acme.fail = offline();
    const kept = await as('1').latest();
    assert.deepEqual([kept.current, newest(kept)[0]], [false, ['a', 'REMEDIATED']]);
    await assert.rejects(as('2').latest(), {
      status: 503,
      code: 'needs_connection',
      message:
        'Needs a connection: Acme cannot be reached, so its decisions cannot be shown. Try again when you are back online.',
    });
    acme.fail = refusal('not_member');
    await assert.rejects(as('1').latest());
    assert.equal(as('1').known(), null);
  });

  it('Scenario: Given a project without decisions, when they are read and one is recorded, then there are none, and recording says who has to update it', async () => {
    const acme = decidedAcme();
    for (const code of ['PGRST202', '42883']) {
      acme.during = async name => {
        if (/decision/.test(name)) throw Object.assign(new Error('no function'), { code });
      };
      const decisions = decisionsOf(acme);
      const read = await decisions.latest();
      assert.deepEqual([read.available, read.reports.size, read.change], [false, 0, null]);
      await assert.rejects(decisions.record(CHOSEN), {
        status: 409,
        code: 'library_outdated',
        message:
          'The library of Acme cannot keep shared decisions yet. The library owner has to update it.',
      });
    }
  });

  it('Scenario: Given a refusal of the project, when a decision is recorded, then the page is told in plain words that nothing was', async () => {
    const acme = decidedAcme();
    for (const [code, text, status, told, message] of [
      [
        ...['conflict', '@alice decided this after you opened it', 409, 'changed_meanwhile'],
        /^@alice decided this after you opened it\. Nothing was recorded\./,
      ],
      [
        ...['conflict', 'another member decided this after you opened it', 409],
        ...['changed_meanwhile', /^Another member decided this/],
      ],
      [
        ...['conflict', 'this report was published again after you opened it', 409],
        ...['changed_meanwhile', /^This report was published again after you opened it\./],
      ],
      ['not_found', 'this report is no longer there', 404, 'not_found', /no longer in the library/],
      ['forbidden', 'a viewer', 403, 'role_forbidden', /^Only administrators and analysts of Acme/],
      ['suspended', 'suspended', 409, 'suspended', /^Acme is suspended by the library owner/],
      ...[
        [
          'this organization recorded 5000 decisions in the last day; try again tomorrow',
          /^Acme has recorded the most decisions that its library takes in a day\. Nothing was recorded\. Try again tomorrow, or ask /,
        ],
        [
          'you recorded 1667 decisions in the last day, the most that one person may; try again tomorrow',
          /^You have recorded the most decisions that one person may in a day\. .* Try again tomorrow, or ask /,
        ],
        [
          'the decisions about this report reached 48 MiB, the most they may take',
          /^Acme has .* its library takes about this report\. Nothing was recorded\. Ask the library owner /,
        ],
        [
          'your decisions reached 100 MiB, the most that those of one person may take',
          /^You have recorded the most decisions that one person may\. Nothing was recorded\. Ask the library owner /,
        ],
      ].map(([text, message]) => ['limit', text, 409, 'limit', message]),
      ['invalid', 'a claim', 400, 'invalid', /did not accept this decision/],
    ]) {
      acme.fail = Object.assign(new Error(text), { kind: 'refused', code });
      await assert.rejects(decisionsOf(acme).record(CHOSEN), { status, code: told, message });
    }
  });

  it('Scenario: Given an answer that is lost, when a decision was recorded or was not, then the page is told which, or that nobody knows', async () => {
    for (const [arrives, readable] of [
      [true, true],
      [false, true],
      [true, false],
    ]) {
      const acme = decidedAcme();
      acme.during = async name => {
        if (name === 'record_decision') {
          if (!arrives) acme.decided.pop();
          throw offline();
        }
        if (name === 'report_decisions' && !readable) throw offline();
      };
      const recording = decisionsOf(acme).record(CHOSEN);
      if (arrives && readable) assert.equal((await recording).id, 5);
      else await assert.rejects(recording, { status: 503, code: 'not_confirmed' });
    }
  });

  it('Scenario: Given decisions, when Metrics counts, then a finding has its newest one, a finding of another version its own, and the answer says which number that was', async () => {
    const acme = decidedAcme();
    const data = dataOf(acme);
    const states = ({ facts }) => facts.map(({ disposition }) => disposition);
    const read = await data.metricFacts();
    assert.deepEqual(
      [read.decisions, states(read)],
      [4, ['OPEN', 'REMEDIATED', 'OPEN', 'TRUE POSITIVE', 'OPEN', 'TRUE POSITIVE']],
    );
    acme.decide('b', 0, 'FALSE POSITIVE');
    const later = await data.metricFacts();
    assert.deepEqual([later.change, later.decisions, states(later)[2]], [3, 5, 'FALSE POSITIVE']);
    assert.equal(acme.count('metric_facts'), 2, 'a decision changes no report');
    // The library cannot be read any more, and the decisions are of a newer version.
    acme.publish('b', 'v2', 2);
    acme.during = async name => {
      if (name === 'metric_reports') throw offline();
    };
    const old = await data.metricFacts();
    assert.deepEqual([old.current, states(old)[2]], [false, 'OPEN']);
  });

  it('Scenario: Given decisions that cannot be read, when Metrics counts, then it counts without them and says so, but not for a person who lost the access', async () => {
    const acme = decidedAcme();
    const failing = error => async name => {
      if (name === 'decisions') throw error;
    };
    acme.during = failing(offline());
    const read = await dataOf(acme).metricFacts();
    assert.deepEqual(
      [read.decisions, read.decisionsUnread, read.current, read.facts.length],
      [null, true, true, 6],
    );
    assert.ok(read.facts.every(({ disposition }) => disposition === 'OPEN'));
    acme.during = failing(refusal('not_member'));
    await assert.rejects(dataOf(acme).metricFacts(), { status: 503 });
  });
});

describe('Feature: what the desktop has read goes when the organization or the sign-in does', () => {
  /** The desktop's reads over a hand-made project and sign-in; changed() is the listener's call. */
  function desktop() {
    const acme = project();
    acme.publish('a', 'v1');
    const here = { acme, listener: null };
    const target = (org, epoch = 1) => ({
      org,
      name: 'Acme',
      reader: { id: '1' },
      context: { pin: { epoch } },
      isOpen: () => true,
    });
    here.open = (...which) => {
      here.now = which.length ? target(...which) : null;
    };
    here.open('acme');
    here.reads = createOrganizationReads({
      client: { rpc: (name, args) => acme.call(name.replace('threatlint_', ''), args) },
      session: { withTokenFor: (_pin, work) => work('token') },
      organizations: {
        lostAccess: async () => here.access,
        pausedRefusal: () => null,
        onChange: listener => {
          here.listener = listener;
          return () => {
            here.listener = null;
          };
        },
      },
      organization: () => here.now,
      log: quietly,
    });
    /** Whether the facts had to be read anew. */
    here.readsAnew = async () => {
      const before = acme.count('metric_facts');
      await here.reads.open().metricFacts();
      return acme.count('metric_facts') > before;
    };
    return here;
  }

  for (const [access, status, code, message] of [
    [
      'kept',
      503,
      'library_unavailable',
      /^Your access was confirmed again just now\. Try again\.$/,
    ],
    ['unknown', 503, 'needs_connection', /cannot be read right now/],
    ['lost', 403, 'not_member', /no longer have access to Acme/],
  ])
    it(`Scenario: Given a read that is refused as no member, when the sync after it answers ${access}, then the refusal says that`, async () => {
      const here = desktop();
      here.access = access;
      here.acme.fail = Object.assign(new Error('no'), { kind: 'forbidden', code: 'not_member' });
      await assert.rejects(here.reads.open().metricFacts(), { status, code, message });
    });

  it('Scenario: Given another organization, or none, for a moment in which nobody asks for numbers, when Acme is open again, then it is read anew', async () => {
    const here = desktop();
    assert.equal(await here.readsAnew(), true);
    here.listener();
    assert.equal(await here.readsAnew(), false, 'a change that is none keeps it');
    for (const other of [['beta'], []]) {
      here.open(...other);
      here.listener();
      here.open('acme');
      assert.equal(await here.readsAnew(), true, other[0] ?? 'signed out');
    }
  });

  it('Scenario: Given another sign-in with the same organization open, when it asks, then it is read anew', async () => {
    const here = desktop();
    await here.readsAnew();
    here.open('acme', 2);
    assert.equal(await here.readsAnew(), true);
  });

  it('Scenario: Given the Workbench closes, when that is done, then nothing is kept and nothing is listened to', async () => {
    const here = desktop();
    await here.readsAnew();
    here.reads.close();
    assert.equal(here.listener, null);
    assert.equal(await here.readsAnew(), true);
  });
});

describe('Feature: the desktop reads the open organization with the person’s own session', () => {
  const read = here => here.shared.organizationData().metricFacts();

  it('Scenario: Given nobody signed in, or no organization open, when Metrics asks, then there is no organization to count', async t => {
    const here = await startOrganizationLibrary(t);
    assert.equal(here.shared.organizationData(), null);
    await here.signIn();
    await here.shared.organizations.notNow();
    assert.equal(here.shared.organizationData(), null);
    assert.equal(here.callsOf('threatlint_metric_reports').length, 0);
  });

  it('Scenario: Given one report, when it is counted from this computer and from the organization, then the facts are the same, but for the session here', async t => {
    const here = await workingInAcme(t);
    const report = await here.save('Orders');
    await here.published(here.acme, report);
    const { organization: _stamp, ...own } = here.saved(report);
    const session = [...here.store.sessions.values()][0];
    const local = collectFacts({
      sessions: new Map([[session.id, { ...session, reports: [own] }]]),
      agents: AGENTS,
    });
    assert.equal(local.length, 1);
    assert.deepEqual(
      (await read(here)).facts,
      local.map(fact => ({ ...fact, sessionId: null })),
    );
  });

  it('Scenario: Given reports of two members in Acme and one in Beta, when the octocat reads Acme, switches and comes back, then each organization has its own, and nothing was kept over the switch or written to the disk', async t => {
    const here = await workingInAcme(t);
    here.project.publish(ALICE_GITHUB, here.acme, { workspace: 'marker-workspace' });
    here.project.publish(OCTOCAT, here.acme);
    const { version } = here.project.publish(OCTOCAT, here.beta);
    assert.equal((await read(here)).facts.length, 4);
    await read(here);
    assert.equal(here.callsOf('threatlint_metric_facts').length, 1);
    await here.open(here.beta);
    assert.equal((await read(here)).facts.length, 2);
    const asked = here.callsOf('threatlint_metric_facts').at(-1).body;
    assert.deepEqual([asked.p_org, asked.p_reports[0].version], [here.beta.id, version]);
    await here.open(here.acme);
    await read(here);
    assert.equal(here.callsOf('threatlint_metric_facts').length, 3, 'Acme was read anew');
    const files = fs.readdirSync(here.directory, { recursive: true, withFileTypes: true });
    for (const file of files.filter(entry => entry.isFile()))
      assert.ok(
        !fs.readFileSync(path.join(file.parentPath, file.name)).includes('marker-workspace'),
        file.name,
      );
  });

  it('Scenario: Given a reading that runs, when another organization is opened, then its answer is dropped', async t => {
    const here = await workingInAcme(t);
    here.project.publish(ALICE_GITHUB, here.acme);
    const held = here.stub.hold(callName('threatlint_metric_facts'));
    const reading = assert.rejects(read(here), { status: 409, code: 'organization_changed' });
    await until(() => here.callsOf('threatlint_metric_facts').length, 'the reading');
    await here.open(here.beta);
    held.release();
    await reading;
    assert.deepEqual((await read(here)).facts, []);
  });

  it('Scenario: Given a person who signs out, when another one signs in, then nothing read for the first is there', async t => {
    const here = await workingInAcme(t);
    here.project.publish(ALICE_GITHUB, here.acme);
    await read(here);
    await here.shared.signOut();
    assert.equal(here.shared.organizationData(), null);
    await here.signIn();
    await here.open(here.acme);
    await read(here);
    assert.equal(here.callsOf('threatlint_metric_facts').length, 2);
  });

  it('Scenario: Given a member who was removed, when Metrics asks, then one sync confirms it, the page is told, and no number is left', async t => {
    const here = await workingInAcme(t);
    here.project.publish(ALICE_GITHUB, here.acme);
    const open = here.shared.organizationData();
    await open.metricFacts();
    here.project.end(here.acme, OCTOCAT);
    const syncs = here.callsOf('threatlint_sync_me').length;
    await assert.rejects(open.metricFacts(), {
      status: 403,
      code: 'not_member',
      message: 'You no longer have access to Acme. What you made for it stays there.',
    });
    assert.equal(here.callsOf('threatlint_sync_me').length, syncs + 1);
    assert.equal(here.shared.organizationData(), null);
  });

  it('Scenario: Given a 403 of a web filter, when Metrics asks, then it is an outage: the last complete numbers stay', async t => {
    const here = await workingInAcme(t);
    here.project.publish(ALICE_GITHUB, here.acme);
    const { at } = await read(here);
    here.advance(1000);
    here.stub.failures[callName('threatlint_organization_state')] = () => ({
      status: 403,
      body: { message: 'blocked by the web filter' },
    });
    const kept = await read(here);
    assert.deepEqual([kept.facts.length, kept.at, kept.current], [2, at, false]);
  });

  it('Scenario: Given a person who looks at Metrics again and again, when the audit trail is read, then looking wrote nothing', async t => {
    const here = await workingInAcme(t);
    here.project.publish(ALICE_GITHUB, here.acme);
    const before = here.project.events.length;
    for (let n = 0; n < 3; n++) {
      await read(here);
      await here.shared.organizationData().changes();
    }
    assert.equal(here.project.events.length, before);
  });
});

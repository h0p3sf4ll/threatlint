'use strict';

/*
 * Feature: a finding-intelligence record is visible only through the workspace of its own repository.
 *
 * The scope helpers take the workspace's repository as a thunk that runs only once the record exists, and
 * use only the store's existing reads (getFinding, getComposite, snapshot), shown here with a fake store.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { HttpError } = require('../lib/http.cjs');
const {
  inWorkspace,
  findingInWorkspace,
  compositeInWorkspace,
  contributorsInWorkspace,
  workspaceFindings,
} = require('../lib/finding-intelligence-scope.cjs');

const record = (id, repo) => ({ id, provenance: { repo: { id: repo } } });
function fakeIntelligence() {
  const state = {
    findings: [record('fi_a1', 'A'), record('fi_b1', 'B'), record('fi_a2', 'A')],
    composites: [
      {
        ...record('cc_a', 'A'),
        contributors: [{ findingId: 'fi_a1' }, { findingId: 'fi_a2' }],
      },
      {
        ...record('cc_mixed', 'A'),
        contributors: [{ findingId: 'fi_a1' }, { findingId: 'fi_b1' }],
      },
    ],
  };
  return {
    state,
    getFinding: id => structuredClone(state.findings.find(item => item.id === id)),
    getComposite: id => structuredClone(state.composites.find(item => item.id === id)),
    snapshot: () => structuredClone(state),
  };
}
const refused = message => error =>
  error instanceof HttpError && error.status === 404 && error.message === message;
const never = () => assert.fail('the workspace must not be resolved for a missing record');

describe('Feature: inWorkspace is the one workspace rule', () => {
  it('Scenario: Given a record and a repository when compared then only its own repository matches, and a missing record never resolves the workspace', () => {
    assert.equal(
      inWorkspace(record('fi', 'A'), () => 'A'),
      true,
    );
    assert.equal(
      inWorkspace(record('fi', 'A'), () => 'B'),
      false,
    );
    assert.equal(inWorkspace(undefined, never), false);
  });
});

describe('Feature: findingInWorkspace reads one finding through its workspace', () => {
  it('Scenario: Given a finding in A when read through A then a detached copy is returned', () => {
    const intelligence = fakeIntelligence();
    const finding = findingInWorkspace(intelligence, 'fi_a1', () => 'A');
    assert.deepEqual(finding, record('fi_a1', 'A'));
    finding.provenance.repo.id = 'changed';
    assert.equal(intelligence.state.findings[0].provenance.repo.id, 'A');
  });

  it('Scenario: Given a finding in A when read through B then 404 names the finding, or the message given', () => {
    const intelligence = fakeIntelligence();
    assert.throws(
      () => findingInWorkspace(intelligence, 'fi_a1', () => 'B'),
      refused('Finding not found in this workspace'),
    );
    assert.throws(
      () =>
        findingInWorkspace(
          intelligence,
          'fi_a1',
          () => 'B',
          'Contributing finding not found in this workspace',
        ),
      refused('Contributing finding not found in this workspace'),
    );
  });

  it('Scenario: Given an unknown id when read then it is refused without resolving the workspace', () => {
    assert.throws(
      () => findingInWorkspace(fakeIntelligence(), 'fi_unknown', never),
      refused('Finding not found in this workspace'),
    );
  });
});

describe('Feature: compositeInWorkspace reads one chain through its workspace', () => {
  it('Scenario: Given a composite in A when read through B then 404 names the composite', () => {
    assert.throws(
      () => compositeInWorkspace(fakeIntelligence(), 'cc_a', () => 'B'),
      refused('Composite not found in this workspace'),
    );
  });

  it('Scenario: Given a composite with a foreign contributor when read through A then it is returned without checking contributors', () => {
    assert.equal(compositeInWorkspace(fakeIntelligence(), 'cc_mixed', () => 'A').id, 'cc_mixed');
  });

  it('Scenario: Given an unknown id when read then it is refused without resolving the workspace', () => {
    assert.throws(
      () => compositeInWorkspace(fakeIntelligence(), 'cc_unknown', never),
      refused('Composite not found in this workspace'),
    );
  });
});

describe('Feature: contributorsInWorkspace refuses a chain that reaches another workspace', () => {
  it('Scenario: Given every contributor in A when checked through A then the composite is returned', () => {
    const intelligence = fakeIntelligence();
    const composite = intelligence.getComposite('cc_a');
    assert.equal(
      contributorsInWorkspace(intelligence, composite, () => 'A'),
      composite,
    );
  });

  it('Scenario: Given a contributor in B when checked through A then 404 names the finding', () => {
    const intelligence = fakeIntelligence();
    assert.throws(
      () => contributorsInWorkspace(intelligence, intelligence.getComposite('cc_mixed'), () => 'A'),
      refused('Finding not found in this workspace'),
    );
  });

  it('Scenario: Given a composite recorded in B whose contributors are all in A when checked through A then 404 names the composite', () => {
    const intelligence = fakeIntelligence();
    const composite = { ...intelligence.getComposite('cc_a'), ...record('cc_a', 'B') };
    assert.throws(
      () => contributorsInWorkspace(intelligence, composite, () => 'A'),
      refused('Composite not found in this workspace'),
    );
  });

  it('Scenario: Given a composite recorded in B with a contributor in B when checked through A then the composite is refused first, before any contributor is read', () => {
    const intelligence = fakeIntelligence();
    const reads = [];
    const getFinding = intelligence.getFinding;
    intelligence.getFinding = id => {
      reads.push(id);
      return getFinding(id);
    };
    const composite = { ...intelligence.getComposite('cc_mixed'), ...record('cc_mixed', 'B') };
    assert.throws(
      () => contributorsInWorkspace(intelligence, composite, () => 'A'),
      refused('Composite not found in this workspace'),
    );
    assert.deepEqual(reads, []);
  });
});

describe('Feature: workspaceFindings lists one workspace’s findings', () => {
  it('Scenario: Given findings in A and B when A is listed then only A’s are returned in ledger order and they are detached', () => {
    const intelligence = fakeIntelligence();
    const findings = workspaceFindings(intelligence, 'A');
    assert.deepEqual(
      findings.map(item => item.id),
      ['fi_a1', 'fi_a2'],
    );
    findings[0].id = 'changed';
    assert.equal(intelligence.state.findings[0].id, 'fi_a1');
  });
});

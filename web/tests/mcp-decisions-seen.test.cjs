'use strict';

/**
 * What lib/mcp-decisions-seen.cjs remembers and forgets. That a review is refused or kept because of it
 * is in organization-decisions.test.cjs, over HTTP.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { clientOf, createDecisionsSeen, seenIn } = require('../lib/mcp-decisions-seen.cjs');

const scopeOf = (org, githubId = '583231') => ({ project: 'https://acme.test', githubId, org });

describe('Feature: the decisions an MCP client was told about', () => {
  it('Scenario: Given what a client was told, when another client, person or organization asks, then nothing of it is known, also after the first one is back', () => {
    let scope = scopeOf('org_acme');
    const seen = createDecisionsSeen({ scope: () => scope });
    const [one, other, nameless] = ['one', 'other', null].map(seen.of);
    for (const [next, isKept] of [
      [scopeOf('org_acme'), true],
      [scopeOf('org_beta'), false],
      [scopeOf('org_acme', '1'), false],
      [null, false],
    ]) {
      scope = scopeOf('org_acme');
      for (const client of [one, nameless]) client.note([['fi_1', 'd4']]);
      assert.deepEqual(one.from(['fi_1', 'fi_2']), { from: { fi_1: 'd4' } });
      for (const client of [other, nameless]) assert.deepEqual(client.from(['fi_1']), { from: {} });
      scope = next;
      assert.deepEqual(one.from(['fi_1']), { from: isKept ? { fi_1: 'd4' } : {} });
      scope = scopeOf('org_acme');
      assert.deepEqual(one.from(['fi_1']), { from: isKept ? { fi_1: 'd4' } : {} });
    }
  });

  it('Scenario: Given more clients or findings than are remembered, when the next one comes, then the one used longest ago is forgotten', () => {
    const seen = createDecisionsSeen({ scope: () => scopeOf('org_acme') });
    const told = Array.from({ length: 2000 }, (_, n) => [`fi_${n}`, null]);
    const client = seen.of('one');
    client.note(told);
    client.note([['fi_0', 'd1']]);
    client.note([['fi_new', 'd2']]);
    assert.deepEqual(client.from(['fi_0', 'fi_1', 'fi_2', 'fi_new']), {
      from: { fi_0: 'd1', fi_2: null, fi_new: 'd2' },
    });
    for (let n = 0; n < 49; n++) seen.of(`c${n}`).note([['fi_0', 'd1']]);
    assert.deepEqual(client.from(['fi_0']), { from: { fi_0: 'd1' } });
    for (let n = 49; n < 99; n++) seen.of(`c${n}`).note([['fi_0', 'd1']]);
    assert.deepEqual(client.from(['fi_0']), { from: {} });
  });

  it('Scenario: Given findings in an answer, when it is noted, then only those whose own decision it states count', () => {
    const reviewHistory = [{ id: 'd1' }, { id: 'd2' }];
    assert.deepEqual(
      seenIn([
        { id: 'a', reviewHistory },
        { id: 'b', reviewHistory: [] },
        { id: 'c', reviewHistory: [], decisionUnread: { lastKnown: [] } },
        { id: 'd', reviewHistory: [], lookAlikes: [] },
        { id: 'e' },
      ]),
      [
        ['a', 'd2'],
        ['b', null],
      ],
    );
  });

  it('Scenario: Given a request, when its client is asked for, then initialize gives a name, and only a plain one that came back counts', () => {
    const start = { method: 'initialize' };
    const name = () => 'new';
    for (const [headers, body, client] of [
      [{}, start, 'new'],
      [{ 'mcp-session-id': 'old' }, [start], 'new'],
      [{ 'mcp-session-id': 'old' }, { method: 'tools/call' }, 'old'],
      [{ 'mcp-session-id': 'x'.repeat(129) }, {}, null],
      [{ 'mcp-session-id': 'a b' }, {}, null],
      [{}, undefined, null],
    ])
      assert.deepEqual(clientOf(headers, body, name), {
        client,
        given: client === 'new' ? 'new' : null,
      });
  });
});

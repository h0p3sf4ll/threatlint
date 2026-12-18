'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { githubEndpoints, GitHubEndpointError } = require('../lib/github-endpoints.cjs');

// tests/fixtures/github-endpoints.json is shared with the Python parity test of github_repository._endpoints.
const FIXTURE = path.join(__dirname, '..', '..', 'tests', 'fixtures', 'github-endpoints.json');
const { cases } = JSON.parse(fs.readFileSync(FIXTURE, 'utf8'));

describe('Feature: GitHub API URLs follow the Python host rule', () => {
  it('Scenario: Given the shared fixture, when read, then it holds accepted, refused and web-form cases', () => {
    const kinds = new Set(cases.filter(item => item.expected).map(item => item.expected.kind));
    assert.deepEqual([...kinds].sort(), ['ghe', 'ghes', 'github']);
    assert.ok(cases.some(item => item.expected === null));
    assert.ok(cases.some(item => item.webForm));
  });

  for (const { input, expected, webForm } of cases)
    it(`Scenario: Given ${JSON.stringify(input)}, when parsed, then ${expected ? `${expected.kind} ${expected.apiUrl}${webForm ? ' (web address)' : ''}` : 'it is refused with the fixed sentence'}`, () => {
      if (expected) assert.deepEqual(githubEndpoints(input), expected);
      else
        assert.throws(
          () => githubEndpoints(input),
          error =>
            error instanceof GitHubEndpointError &&
            error.status === 400 &&
            /^Configure a valid GitHub HTTPS API URL/.test(error.message) &&
            (!input.trim() || !error.message.includes(input.trim())),
        );
    });

  it('Scenario: Given a value that is not a string, when parsed, then it is refused', () => {
    for (const value of [undefined, null, 42, ['https://api.github.com']])
      assert.throws(() => githubEndpoints(value), GitHubEndpointError);
  });
});

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { it } = require('node:test');

// The in-page repository/branch picker's selection rules, run from the real browser module without a DOM.
function helpers() {
  const document = new EventTarget();
  document.readyState = 'complete';
  document.querySelectorAll = () => [];
  const window = {};
  class DetailEvent extends Event { constructor(name, init = {}) { super(name); this.detail = init.detail; } }
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../public/review-source.js'), 'utf8'), { document, window, CustomEvent: DetailEvent, URLSearchParams });
  return window.ThreatlintReviewSource.helpers;
}
// Values built in the module's own realm are compared as plain data.
const plain = value => JSON.parse(JSON.stringify(value));
const checkout = (id, repository, branch, provider = 'github') => ({ id, repoPath: `/tmp/${id}`, provenance: { provider, repository, branch, commit: 'a'.repeat(40) } });

it('describes checkouts by repository, branch and commit, and local folders as working trees', () => {
  const { describeTarget } = helpers();
  assert.deepEqual(plain(describeTarget(checkout('s1', 'acme/api', 'main', 'gitlab'))), { title: 'acme/api', detail: `GitLab · branch main · commit ${'a'.repeat(12)}` });
  assert.deepEqual(plain(describeTarget({ id: 's2', repoPath: 'C:\\work\\payments', provenance: null })), { title: 'payments', detail: 'Local working tree · includes uncommitted changes' });
});

it('adds branches, replaces an older checkout of the same branch, and caps a review at ten', () => {
  const { addTargets, sameSource, MAX_TARGETS } = helpers();
  const main = checkout('s1', 'acme/api', 'main'), dev = checkout('s2', 'acme/api', 'dev');
  assert.equal(sameSource(main, checkout('s9', 'acme/api', 'main')), true);
  assert.equal(sameSource(main, checkout('s9', 'acme/api', 'main', 'gitlab')), false, 'the same name on another provider is a different repository');
  assert.equal(sameSource({ id: 'l1', repoPath: '/a' }, { id: 'l2', repoPath: '/a' }), false, 'local folders are compared by workspace, not name');
  const ids = targets => plain(targets.map(item => item.id));
  assert.deepEqual(ids(addTargets([main], [dev])), ['s1', 's2']);
  assert.deepEqual(ids(addTargets([main, dev], [checkout('s3', 'acme/api', 'main')])), ['s2', 's3'], 'a fresh checkout replaces the older one');
  assert.deepEqual(ids(addTargets([main], [main])), ['s1'], 'a workspace is listed once');
  const many = Array.from({ length: 12 }, (_, index) => checkout(`m${index}`, `acme/r${index}`, 'main'));
  assert.equal(addTargets([], many).length, MAX_TARGETS);
});

it('lists Settings connections first and drops their duplicate or degraded runtime copies', () => {
  const { mergeConnections } = helpers();
  const named = [{ id: 'live-1', provider: 'gitlab', account: 'gitlab.com', savedConnectionId: 'saved-1' }];
  const runtime = [{ id: 'live-1', provider: 'gitlab', account: 'gitlab.com' }, { id: 'saved:gitlab:GITLAB.COM', provider: 'gitlab', account: 'GITLAB.COM', connected: false },
    { id: 'live-2', provider: 'github', account: 'acme' }];
  assert.deepEqual(plain(mergeConnections(named, runtime).map(item => item.id)), ['live-1', 'live-2']);
});

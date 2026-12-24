'use strict';

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  createDocument,
  createStorage,
  loadWithKernel,
  plain,
  response,
  settle,
} = require('./helpers/dom.cjs');

// The in-page repository/branch picker's selection rules, run from the real browser module
// against a page that has no picker mounted.
function helpers() {
  const document = createDocument();
  const window = {};
  const globals = { document, window, CustomEvent: DetailEvent, URLSearchParams };
  loadWithKernel('review-source.js', globals);
  return window.ThreatlintReviewSource.helpers;
}
const checkout = (id, repository, branch, provider = 'github') => ({
  id,
  repoPath: `/tmp/${id}`,
  provenance: { provider, repository, branch, commit: 'a'.repeat(40) },
});

it('describes checkouts by repository, branch and commit, and local folders as working trees', () => {
  const { describeTarget } = helpers();
  assert.deepEqual(plain(describeTarget(checkout('s1', 'acme/api', 'main', 'gitlab'))), {
    title: 'acme/api',
    detail: `GitLab · branch main · commit ${'a'.repeat(12)}`,
  });
  assert.deepEqual(
    plain(describeTarget({ id: 's2', repoPath: 'C:\\work\\payments', provenance: null })),
    { title: 'payments', detail: 'Local working tree · includes uncommitted changes' },
  );
});

it('adds branches, replaces an older checkout of the same branch, and caps a review at ten', () => {
  const { addTargets, sameSource, MAX_TARGETS } = helpers();
  const main = checkout('s1', 'acme/api', 'main'),
    dev = checkout('s2', 'acme/api', 'dev');
  assert.equal(sameSource(main, checkout('s9', 'acme/api', 'main')), true);
  assert.equal(
    sameSource(main, checkout('s9', 'acme/api', 'main', 'gitlab')),
    false,
    'the same name on another provider is a different repository',
  );
  assert.equal(
    sameSource({ id: 'l1', repoPath: '/a' }, { id: 'l2', repoPath: '/a' }),
    false,
    'local folders are compared by workspace, not name',
  );
  const ids = targets => plain(targets.map(item => item.id));
  assert.deepEqual(ids(addTargets([main], [dev])), ['s1', 's2']);
  assert.deepEqual(
    ids(addTargets([main, dev], [checkout('s3', 'acme/api', 'main')])),
    ['s2', 's3'],
    'a fresh checkout replaces the older one',
  );
  assert.deepEqual(ids(addTargets([main], [main])), ['s1'], 'a workspace is listed once');
  const many = Array.from({ length: 12 }, (_, index) =>
    checkout(`m${index}`, `acme/r${index}`, 'main'),
  );
  assert.equal(addTargets([], many).length, MAX_TARGETS);
});

it('lists Settings connections first and drops their duplicate or degraded runtime copies', () => {
  const { mergeConnections } = helpers();
  const named = [
    { id: 'live-1', provider: 'gitlab', account: 'gitlab.com', savedConnectionId: 'saved-1' },
  ];
  const runtime = [
    { id: 'live-1', provider: 'gitlab', account: 'gitlab.com' },
    { id: 'saved:gitlab:GITLAB.COM', provider: 'gitlab', account: 'GITLAB.COM', connected: false },
    { id: 'live-2', provider: 'github', account: 'acme' },
  ];
  assert.deepEqual(plain(mergeConnections(named, runtime).map(item => item.id)), [
    'live-1',
    'live-2',
  ]);
});

describe('Feature: the repository picker draws the selection and applies a choice', () => {
  const account = { id: 'c1', provider: 'github', account: 'acme' };
  const repositories = [
    { id: 'r1', name: 'api', fullName: 'acme/api', defaultBranch: 'main' },
    { id: 'r2', name: 'web', fullName: 'acme/web', defaultBranch: 'main' },
  ];
  const branches = [{ name: 'dev' }, { name: 'main' }];
  const EVENTS = ['review-targets', 'choose-repository', 'settings-open', 'navigate'];

  // Mounts the real picker on a page with one [data-review-source] element and a fake runner.
  function picker({
    mode = 'multiple',
    connections = [account],
    refuse = [],
    sources,
    desktopStatus,
  } = {}) {
    const document = createDocument();
    const root = document.createElement('section');
    root.id = 'review-source';
    root.dataset.reviewSource = mode;
    document.body.append(root);
    const requests = [];
    const emitted = [];
    const entries = new Map();
    const fetch = async (url, options) => {
      const body = options.body ? JSON.parse(options.body) : null;
      requests.push({ method: options.method, url, ...(body ? { body } : {}) });
      if (url === '/api/scm/connections')
        return response(typeof connections === 'function' ? connections() : connections);
      if (url.includes('/repositories?')) return response({ repositories, hasMore: false });
      if (url.includes('/branches?')) return response({ branches, hasMore: false });
      if (refuse.includes(body.branch)) {
        return response({ error: 'Branch is protected' }, { status: 403 });
      }
      const provenance = { provider: 'github', repository: 'acme/api', branch: body.branch };
      return response({ sessionId: `s-${body.branch}`, repoPath: '/tmp/checkout', provenance });
    };
    for (const name of EVENTS) {
      const record = event => emitted.push([name, plain(event.detail)]);
      document.addEventListener(`threatlint:${name}`, record);
    }
    loadWithKernel('review-source.js', {
      document,
      window: {
        localStorage: createStorage(entries),
        ThreatlintSources: sources,
        ...(desktopStatus === undefined
          ? {}
          : {
              threatlintDesktop: {},
              ThreatlintProfile: { fetch, sharedLibrary: desktopStatus },
            }),
      },
      fetch,
      CustomEvent: DetailEvent,
      URLSearchParams,
      setTimeout,
      clearTimeout,
    });
    const publish = context => {
      const detail = { initialized: true, targets: [], workspaces: [], ...context };
      document.dispatchEvent(new DetailEvent('threatlint:context', { detail }));
    };
    const find = name => root.querySelector(`.review-source-${name}`);
    const [repositoryList, branchList] = [...root.querySelectorAll('.review-source-list')];
    const use = find('footer').children[0];
    return {
      document,
      root,
      publish,
      find,
      requests,
      emitted,
      entries,
      repositoryList,
      branchList,
      use,
    };
  }
  const labels = list => [...list.querySelectorAll('strong')].map(label => label.textContent);
  const sent = (p, method) => p.requests.filter(request => request.method === method);
  const gets = p => sent(p, 'GET').map(request => request.url);
  const posts = p => sent(p, 'POST').map(request => request.body);
  function choose(list, label) {
    const row = list.children.find(item => item.querySelector('strong').textContent === label);
    const input = row.querySelector('input');
    input.checked = true;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }
  // Opens the picker beside one existing target and ticks both branches of acme/api.
  async function chooseBothBranches(p) {
    p.publish({ targets: [checkout('s1', 'acme/web', 'main')] });
    p.find('toggle').click();
    await settle(2);
    choose(p.repositoryList, 'api');
    await settle(2);
    choose(p.branchList, 'dev');
  }

  it(
    'Scenario: Given two selected targets, when the picker is drawn, ' +
      'then each is listed and can be removed',
    () => {
      const p = picker();
      const elsewhere = checkout('s2', 'acme/web', 'dev', 'gitlab');
      const targets = [checkout('s1', 'acme/api', 'main'), elsewhere];
      p.publish({ targets });
      const rows = p.find('targets').children;
      const commit = `commit ${'a'.repeat(12)}`;
      assert.deepEqual(
        rows.map(row => row.children[0].children.map(part => part.textContent)),
        [
          ['acme/api', `GitHub · branch main · ${commit}`],
          ['acme/web', `GitLab · branch dev · ${commit}`],
        ],
      );
      assert.equal(p.find('count').textContent, '2 selected · reviewed one after another');
      assert.equal(p.find('empty').hidden, true);
      assert.equal(p.find('picker').hidden, true);
      assert.equal(p.find('toggle').textContent, '＋ Add repository or branch');
      const remove = rows[0].querySelector('button');
      assert.equal(remove.getAttribute('aria-label'), 'Remove acme/api from this review');
      remove.click();
      p.find('clear').click();
      assert.deepEqual(p.emitted, [
        ['review-targets', { sessionIds: ['s2'], replace: true }],
        ['review-targets', { sessionIds: [], replace: true }],
      ]);
      p.publish({ targets: targets.slice(0, 1) });
      assert.equal(p.find('targets').children.length, 1);
      assert.equal(p.find('targets').querySelectorAll('button').length, 0, 'the last one stays');
      assert.equal(p.find('clear').hidden, true);
      assert.equal(p.find('count').textContent, '');
    },
  );

  it(
    'Scenario: Given a scanner page that takes one repository, when a review is running, ' +
      'then the picker explains which target is used and cannot be opened',
    async () => {
      const p = picker({ mode: 'single' });
      const targets = [checkout('s1', 'acme/api', 'main'), checkout('s2', 'acme/web', 'dev')];
      p.publish({ targets });
      assert.equal(p.find('targets').querySelectorAll('button').length, 0);
      assert.equal(p.find('clear'), null);
      assert.equal(p.find('empty').hidden, false);
      assert.match(p.find('empty').textContent, /^Scanners use the first of your 2 selected/);
      assert.equal(p.find('toggle').textContent, 'Change repository or branch');
      assert.equal(p.find('toggle').disabled, false);
      p.publish({ targets, running: true });
      assert.equal(p.find('toggle').disabled, true);
      p.find('toggle').click();
      // Past the disabled attribute, the script's own lock still refuses.
      p.find('toggle').dispatchEvent(new Event('click'));
      await settle();
      assert.equal(p.find('picker').hidden, true);
      assert.equal(p.find('toggle').getAttribute('aria-expanded'), 'false');
      assert.deepEqual(p.requests, [], 'a locked picker asks the runner nothing');
    },
  );

  it(
    'Scenario: Given a connected account, when a repository and two branches are chosen, ' +
      'then each branch is checked out and added to the review',
    async () => {
      const p = picker();
      p.publish({ targets: [checkout('s1', 'acme/web', 'main')] });
      p.find('toggle').click();
      await settle(2);
      assert.equal(p.find('picker').hidden, false);
      assert.equal(p.find('toggle').getAttribute('aria-expanded'), 'true');
      const source = p.find('connection');
      const options = [...source.querySelectorAll('option')].map(item => [
        item.value,
        item.textContent,
      ]);
      assert.deepEqual(options, [
        ['connection:c1', 'GitHub · acme'],
        ['local', 'Local folder…'],
      ]);
      assert.equal(source.value, 'connection:c1');
      assert.deepEqual(labels(p.repositoryList), ['api', 'web']);
      assert.equal(p.find('status').textContent, 'Choose a repository.');
      assert.equal(p.find('branches').hidden, true, 'no branches before a repository is chosen');
      assert.equal(p.use.disabled, true);
      choose(p.repositoryList, 'api');
      await settle(2);
      assert.equal(p.find('branches').hidden, false);
      assert.deepEqual(labels(p.branchList), ['dev', 'main']);
      const ticked = () => [...p.branchList.querySelectorAll('input')].map(input => input.checked);
      assert.deepEqual(ticked(), [false, true], 'the default branch is preselected');
      assert.equal(p.branchList.querySelector('small').textContent, 'default branch');
      assert.equal(p.use.textContent, 'Check out and add');
      assert.equal(p.use.disabled, false);
      choose(p.branchList, 'dev');
      assert.equal(p.use.textContent, 'Check out and add 2 branches');
      p.use.click();
      await settle(2);
      assert.deepEqual(gets(p), [
        '/api/scm/connections',
        '/api/scm/connections/c1/repositories?page=1',
        '/api/scm/connections/c1/branches?repositoryId=r1&page=1',
      ]);
      assert.deepEqual(posts(p), [
        { connectionId: 'c1', repositoryId: 'r1', branch: 'main' },
        { connectionId: 'c1', repositoryId: 'r1', branch: 'dev' },
      ]);
      const added = { sessionIds: ['s1', 's-main', 's-dev'], replace: true };
      assert.deepEqual(p.emitted, [['review-targets', added]]);
      assert.equal(
        p.find('picker').hidden,
        true,
        'the picker closes once everything is checked out',
      );
      assert.equal(p.find('status').textContent, '');
      const remembered = JSON.parse(p.entries.get('threatlint.review-source.connection.v1'));
      assert.equal(remembered.id, 'c1');
    },
  );

  it(
    'Scenario: Given one branch the runner refuses, when two branches are checked out, ' +
      'then the other is still added and the picker says which one failed',
    async () => {
      const p = picker({ refuse: ['dev'] });
      await chooseBothBranches(p);
      p.use.click();
      await settle(2);
      assert.equal(posts(p).length, 2);
      const added = { sessionIds: ['s1', 's-main'], replace: true };
      assert.deepEqual(p.emitted, [['review-targets', added]]);
      const status = p.find('status');
      assert.equal(status.textContent, 'Not checked out — dev: Branch is protected');
      assert.equal(status.classList.contains('form-error'), true);
      assert.equal(p.find('picker').hidden, false, 'the picker stays open for another try');
      assert.equal(p.use.disabled, false);
    },
  );

  it('Scenario: Given the desktop with nobody signed in, when the page is ready, then no account is asked, and the picker opens with them once somebody has signed in', async () => {
    const p = picker({ desktopStatus: { state: 'signed_out' } });
    p.document.addEventListener('threatlint:request-context', () => p.publish({}));
    p.publish({});
    await settle(2);
    assert.equal(p.find('picker').hidden, true);
    assert.deepEqual(p.requests, []);
    p.document.dispatchEvent(new DetailEvent('threatlint:signed-in'));
    await settle(2);
    assert.equal(p.find('picker').hidden, false);
    assert.equal(gets(p).filter(url => url === '/api/scm/connections').length, 1);
  });

  for (const isOpen of [true, false])
    it(`Scenario: Given ${isOpen ? 'an open' : 'a closed'} picker with a source of Acme, when its person signs out and in again, then the accounts are listed anew ${isOpen ? 'at once' : 'when it opens next'}, once, and the old source is not used`, async () => {
      let id = 'c1';
      const connections = () => [{ id, provider: 'github', account: 'acme', connected: true }];
      const p = picker({ connections, desktopStatus: { state: 'signed_in' } });
      const targets = [checkout('s1', 'acme/web', 'main')];
      p.document.addEventListener('threatlint:request-context', () => p.publish({ targets }));
      p.publish({ targets });
      p.find('toggle').click();
      await settle(2);
      assert.equal(p.find('connection').value, 'connection:c1');
      if (!isOpen) p.find('toggle').click();
      // The sign-out disconnected c1; the same saved source gets another session.
      id = 'c2';
      const since = p.requests.length;
      p.document.dispatchEvent(new DetailEvent('threatlint:signed-in'));
      await settle(2);
      if (!isOpen) {
        assert.equal(p.requests.length, since);
        p.find('toggle').click();
        await settle(2);
      }
      assert.deepEqual(gets(p).slice(since), [
        '/api/scm/connections',
        '/api/scm/connections/c2/repositories?page=1',
      ]);
      assert.equal(p.find('connection').value, 'connection:c2');
    });

  it('Scenario: Given the desktop, whose sign-in status could not be read, when the page is ready, then the picker opens and asks for the accounts', async () => {
    const p = picker({ desktopStatus: null });
    p.publish({});
    await settle(2);
    assert.equal(p.find('picker').hidden, false);
    assert.equal(gets(p).filter(url => url === '/api/scm/connections').length, 1);
  });

  it('Scenario: Given Acme open, none of whose sources is connected, when the picker opens, then it says so and leads to Connect source, not to Settings', async () => {
    const reason = 'No source of Acme is connected.';
    const saved = { id: 'settings:s1', provider: 'github', connected: false, reason };
    for (const list of [[saved], []]) {
      const p = picker({
        connections: [],
        sources: { activateSaved: async () => list, savedNotUsed: () => reason },
      });
      p.publish({});
      await settle(2);
      const guidance = p.find('setup');
      assert.ok(guidance.textContent.startsWith(reason));
      assert.doesNotMatch(guidance.textContent, /Settings/);
      guidance.querySelector('button').click();
      assert.deepEqual(p.emitted, [['navigate', { view: 'sources' }]]);
    }
  });

  it(
    'Scenario: Given no connected account and nothing selected, when the page is ready, ' +
      'then the picker opens with setup guidance and a local folder choice',
    async () => {
      const p = picker({ connections: [] });
      p.publish({});
      await settle(2);
      assert.equal(p.find('picker').hidden, false, 'it opens by itself when nothing is selected');
      assert.equal(p.find('toggle').hidden, true);
      assert.match(p.find('empty').textContent, /^No repository selected yet/);
      assert.equal(p.find('empty').hidden, false);
      const source = p.find('connection');
      const options = [...source.querySelectorAll('option')].map(item => [
        item.value,
        item.textContent,
      ]);
      assert.deepEqual(options, [
        ['', 'No connected account'],
        ['local', 'Local folder…'],
      ]);
      const guidance = p.find('setup');
      assert.match(guidance.textContent, /^No source control account is connected yet/);
      assert.equal(p.use.hidden, true, 'there is nothing to check out');
      guidance.querySelector('button').click();
      source.value = 'local';
      source.dispatchEvent(new Event('change'));
      assert.deepEqual(p.emitted, [
        ['settings-open', { section: 'integrations' }],
        ['choose-repository', { add: true }],
      ]);
      assert.equal(source.value, '', 'the local folder entry is an action, not a lasting choice');
      assert.deepEqual(gets(p), ['/api/scm/connections']);
    },
  );
});

'use strict';

/**
 * Feature: the page offers only what the person's role may do. web-profile.js takes the role from the
 * local server when an organization is open, and role-controls.js marks the controls that start or change
 * something, which the style sheet then hides, and says why in one line.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { connectionsNotUsed } = require('../lib/routes/organization-integrations.cjs');
const { PERMISSIONS, viewerText } = require('../lib/permissions.cjs');

const read = name => fs.readFileSync(path.join(__dirname, '..', 'public', name), 'utf8');
const INDEX = read('index.html');
const IDS = new Set([...INDEX.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]));
const settle = () => new Promise(resolve => setImmediate(resolve));

/** role-controls.js over the ids of index.html, with this profile. */
async function page(profile) {
  const nodes = new Map([...IDS].map(id => [id, { id, dataset: {}, before: [] }]));
  nodes.get('main').prepend = node => nodes.get('main').before.push(node);
  const classes = new Set();
  const window = { ThreatlintProfile: { ready: Promise.resolve(), ...profile } };
  vm.runInNewContext(read('role-controls.js'), {
    window,
    document: {
      getElementById: id => nodes.get(id) ?? null,
      createElement: () => ({ dataset: {}, setAttribute() {} }),
      body: {
        classList: { toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)) },
      },
    },
  });
  await settle();
  return { nodes, classes: [...classes].sort(), lines: nodes.get('main').before };
}

/** web-profile.js on the desktop, whose local server answers `answers[path]`. */
async function profileOf(answers, nodes = {}) {
  const asked = [];
  const window = { threatlintDesktop: { version: '1.0' }, addEventListener() {} };
  vm.runInNewContext(read('web-profile.js'), {
    window,
    document: {
      readyState: 'complete',
      getElementById: id => nodes[id] ?? null,
      addEventListener() {},
    },
    location: { href: 'http://127.0.0.1/', origin: 'http://127.0.0.1', pathname: '/', hash: '' },
    fetch: async url => {
      asked.push(url);
      const body = answers[url];
      if (!body) throw new Error('offline');
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        json: async () => body,
      };
    },
    setInterval() {},
    URL,
    Headers,
  });
  await window.ThreatlintProfile.ready;
  return { profile: window.ThreatlintProfile, asked };
}

describe('Feature: controls the role may not use are not offered', () => {
  it('Scenario: Given a viewer of Acme, when the page opens, then every control that starts or changes something is hidden, and one line says why', async () => {
    const { nodes, classes, lines } = await page({
      permissions: PERMISSIONS.viewer,
      explanation: viewerText('Acme'),
    });
    assert.deepEqual(classes, [
      'without-manageFindings',
      'without-manageSettings',
      'without-review',
    ]);
    for (const id of ['security-scan-start', 'fpreview-start', 'scm-checkout', 'chat-send'])
      assert.equal(nodes.get(id).dataset.needs, 'review', id);
    assert.equal(nodes.get('report-resolve-selected').dataset.needs, 'manageFindings');
    assert.equal(lines.length, 1);
    assert.equal(lines[0].textContent, viewerText('Acme'));
  });

  it('Scenario: Given a viewer, when the page opens, then signing out, switching, leaving and their preferences stay', async () => {
    const { nodes } = await page({ permissions: PERMISSIONS.viewer });
    for (const id of [
      'organization-menu-button',
      'shared-library-sign-out',
      'organization-not-now',
      'settings-form',
      'web-signout',
    ]) {
      assert.ok(nodes.has(id), id);
      assert.equal(nodes.get(id).dataset.needs, undefined, id);
    }
  });

  it('Scenario: Given an analyst or an administrator, when the page opens, then an analyst misses only the settings, an administrator nothing, and no line is shown', async () => {
    const analyst = await page({ permissions: PERMISSIONS.analyst });
    assert.deepEqual([analyst.classes, analyst.lines], [['without-manageSettings'], []]);
    const administrator = await page({ permissions: PERMISSIONS.administrator });
    assert.deepEqual([administrator.classes, administrator.lines], [[], []]);
  });

  it('Scenario: Given the controls the script names, when index.html is read, then each is there, and the style sheet hides each permission', () => {
    const named = /const CONTROLS = \{([\s\S]*?)\n {2}\};/.exec(read('role-controls.js'))[1];
    const ids = [...named.matchAll(/'([\w-]+)'/g)].map(match => match[1]);
    assert.ok(ids.length > 20);
    assert.deepEqual(
      ids.filter(id => !IDS.has(id)),
      [],
    );
    for (const permission of ['review', 'manageFindings', 'manageSettings'])
      assert.ok(read('styles.css').includes(`.without-${permission} [data-needs="${permission}"]`));
  });
});

describe('Feature: the desktop page takes the role from the local server', () => {
  const status = active => ({
    schema: '0004',
    method: 'github',
    active: active !== null,
    organization: { active },
  });

  it('Scenario: Given Acme is open as a viewer, when the page loads, then its role and permissions are the viewer’s', async () => {
    const { profile } = await profileOf({
      '/api/shared-library': status({ id: 'org_acme', name: 'Acme', role: 'viewer' }),
      '/api/access': {
        role: 'viewer',
        permissions: PERMISSIONS.viewer,
        explanation: viewerText('Acme'),
      },
    });
    assert.equal(profile.role, 'viewer');
    assert.equal(profile.explanation, viewerText('Acme'));
    assert.equal(profile.permissions.review, false);
  });

  it('Scenario: Given Acme open or no organization, when the page loads, then the repository dialog and Settings say that reports are saved for Acme, or as before on this computer', async () => {
    const texts = async active => {
      const nodes = Object.fromEntries(
        ['repository-history-note', 'settings-report-history'].map(id => {
          assert.ok(IDS.has(id), id);
          return [id, { textContent: 'as before' }];
        }),
      );
      await profileOf({ '/api/shared-library': status(active) }, nodes);
      return Object.values(nodes).map(node => node.textContent);
    };
    const saved = 'Reports are saved for Acme, and everyone in Acme sees them.';
    assert.deepEqual(await texts({ id: 'org_acme', name: 'Acme', role: 'analyst' }), [
      saved,
      `Non-secret preferences are stored locally. ${saved}`,
    ]);
    assert.deepEqual(await texts(null), ['as before', 'as before']);
  });

  it('Scenario: Given Acme open or no organization, when a page asks why no tracker can be used, then it gets the words of the server’s refusal, or none', async () => {
    const acme = { id: 'org_acme', name: 'Acme', role: 'analyst' };
    const inAcme = await profileOf({ '/api/shared-library': status(acme) });
    assert.equal(inAcme.profile.noTickets(), connectionsNotUsed(acme).message);
    const alone = await profileOf({ '/api/shared-library': status(null) });
    assert.equal(alone.profile.noTickets(), '');
  });

  it('Scenario: Given no organization is open, or no library, when the page loads, then the person is the administrator of their own work and nothing more is asked', async () => {
    for (const answers of [{ '/api/shared-library': status(null) }, {}]) {
      const { profile, asked } = await profileOf(answers);
      assert.equal(profile.role, 'administrator');
      assert.equal(profile.permissions.manageSettings, true);
      assert.deepEqual(asked, ['/api/shared-library']);
    }
  });
});

describe('Feature: what the page asks of the server fits the role and the open organization', () => {
  const NAMES_IT = /startsFor\?\.\(\)/;
  const VIEWER_STOPS = /permissions\?\.review === false\) return/;

  it('Scenario: Given each start of work, when the page sends it, then it names the organization the page shows, so a page left open cannot start work in another', () => {
    for (const [file, start, length] of [
      ['app.js', "action: 'run_avit_batch'", 200],
      ['app.js', "action: 'retry_avit_writeback'", 200],
      ['chat.js', "action: 'chat',", 200],
      ['runtime-scan.js', "api('/api/runtime/scans', {", 200],
      ['security-platform.js', "request('/api/security-scanner/scans', {", 200],
      ['sidekick.js', "post('/api/sidekick/jobs', {", 200],
    ]) {
      const source = read(file);
      const at = source.indexOf(start);
      assert.ok(at > 0, `${file}: ${start}`);
      assert.match(source.slice(at, at + length), NAMES_IT, `${file}: ${start}`);
    }
  });

  it('Scenario: Given reads that use a credential, when a viewer’s page would load them by itself, then it does not ask, instead of being refused', () => {
    for (const [file, name] of [
      ['sources-page.js', 'async function refreshConnections('],
      ['two-shell.js', 'async function loadSources('],
      ['insights.js', 'async function fetchSuggestions('],
    ]) {
      const source = read(file);
      const at = source.indexOf(name);
      assert.ok(at > 0, `${file}: ${name}`);
      const guard = source.slice(at).search(VIEWER_STOPS);
      const asks = source.slice(at).search(/await |status\(/);
      assert.ok(guard > 0 && guard < asks, `${file}: ${name}`);
    }
    const source = read('aws-sign-in.js');
    assert.ok(source.search(VIEWER_STOPS) < source.indexOf('async function api('));
  });
});

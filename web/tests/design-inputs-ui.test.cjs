'use strict';

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  createDocument,
  loadPublicScript,
  plain,
  response,
  settle,
} = require('./helpers/dom.cjs');

// The static elements design-inputs.js looks up on the Review code page.
const IDS = [
  'add-design-inputs',
  'design-input-files',
  'design-input-list',
  'design-inputs-note',
  'design-inputs-expiry',
];

// Runs the real browser module's state machine against the shared fake DOM.
function fixture(fetch) {
  const document = createDocument({ ids: IDS });
  const nodes = document.nodes;
  const window = {};
  class FileReader {
    readAsDataURL(file) {
      const content = Buffer.from(file.content || 'fixture').toString('base64');
      this.result = `data:text/plain;base64,${content}`;
      this.onload();
    }
  }
  const globals = { document, window, FileReader, fetch, CustomEvent: DetailEvent };
  loadPublicScript('design-inputs.js', globals);
  const toasts = [];
  document.addEventListener('threatlint:toast', event => toasts.push(plain(event.detail)));
  document.dispatchEvent(new Event('DOMContentLoaded'));
  const pick = files => {
    const input = nodes.get('design-input-files');
    input.files = files;
    input.dispatchEvent(new Event('change'));
  };
  return { document, nodes, pick, toasts, api: window.ThreatlintDesignInputs };
}
const summary = name => ({
  name,
  kind: 'Markdown document',
  chars: 7,
  truncated: 0,
  sha256: 'a'.repeat(64),
});

it('disables add/remove while extracting and during a review, and publishes busy transitions', async () => {
  let finish;
  const f = fixture(
    () =>
      new Promise(resolve => {
        finish = resolve;
      }),
  );
  const changes = [];
  f.document.addEventListener('threatlint:design-inputs', () => changes.push(f.api.busy()));
  f.pick([{ name: 'architecture.md', size: 7 }]);
  await settle();
  assert.equal(f.api.busy(), true);
  assert.equal(f.nodes.get('add-design-inputs').disabled, true);
  assert.equal(f.nodes.get('design-input-files').disabled, true);
  finish({
    ok: true,
    json: async () => ({
      id: 'bundle-1',
      files: [summary('architecture.md')],
      expiresAt: Date.now() + 1000,
    }),
  });
  await settle();
  assert.deepEqual(changes, [true, false]);
  assert.equal(f.api.id(), 'bundle-1');
  const remove = () => f.nodes.get('design-input-list').children[0].children.at(-1);
  f.api.setLocked(true);
  assert.equal(remove().disabled, true);
  await f.api.clear();
  assert.equal(
    f.api.id(),
    'bundle-1',
    'even a programmatic clear cannot alter active review context',
  );
  f.api.setLocked(false);
  assert.equal(remove().disabled, false);
});

it('preserves the previous bundle when extraction fails and deletes it only after a successful replacement', async () => {
  let uploads = 0;
  const deletes = [];
  const f = fixture(async (url, options) => {
    if (options.method === 'DELETE') {
      deletes.push(url);
      return { ok: true };
    }
    uploads++;
    return uploads === 2
      ? { ok: false, json: async () => ({ error: 'Duplicate design input name' }) }
      : {
          ok: true,
          json: async () => ({ id: `bundle-${uploads}`, files: [summary('architecture.md')] }),
        };
  });
  f.pick([{ name: 'architecture.md', size: 7 }]);
  await settle();
  f.pick([{ name: 'architecture.md', size: 7 }]);
  await settle();
  assert.equal(f.api.id(), 'bundle-1');
  assert.deepEqual(deletes, []);
  await f.api.clear();
  assert.equal(f.api.id(), null);
  assert.deepEqual(deletes, ['/api/design-inputs/bundle-1']);
});

it('rejects empty and oversized files before encoding or uploading', async () => {
  let requests = 0;
  const f = fixture(async () => {
    requests++;
    throw new Error('must not upload');
  });
  for (const file of [
    { name: 'empty.md', size: 0 },
    { name: 'large.md', size: 10 * 1024 * 1024 + 1 },
    { name: 'photo.png', size: 5 * 1024 * 1024 + 1 },
  ]) {
    f.pick([file]);
    await settle();
    assert.equal(f.api.busy(), false);
    assert.equal(f.api.id(), null);
  }
  assert.equal(requests, 0);
});

describe('Feature: design inputs replace their bundle and say why a file was refused', () => {
  const MB = 1024 * 1024;
  const IDLE = /^Up to 20 files/;
  const READING = 'Reading design inputs…';
  const ONE = '1 design input · used as evidence, verified against source';
  const file = (name, size = 7) => ({ name, size });

  // A runner that accepts every upload as the next bundle and records what it was asked.
  function runner(refusals = {}) {
    const uploads = [];
    const deletes = [];
    const fetch = async (url, options) => {
      if (options.method === 'DELETE') {
        deletes.push(url);
        return response({});
      }
      const names = JSON.parse(options.body).files.map(item => item.name);
      uploads.push(names);
      const refusal = refusals[uploads.length];
      if (refusal) return refusal;
      return response({ id: `bundle-${uploads.length}`, files: names.map(summary) });
    };
    return { fetch, uploads, deletes };
  }
  async function pickAndWait(f, files) {
    f.pick(files);
    await settle();
  }
  const rows = f => f.nodes.get('design-input-list').children;
  const listed = f => rows(f).map(item => item.children[0].textContent);
  const note = f => f.nodes.get('design-inputs-note').textContent;

  it(
    'Scenario: Given an uploaded bundle, when another file is added, ' +
      'then the new bundle replaces it and the old one is deleted',
    async () => {
      const server = runner();
      const f = fixture(server.fetch);
      assert.match(note(f), IDLE);
      assert.equal(f.nodes.get('design-input-list').hidden, true);
      await pickAndWait(f, [file('architecture.md')]);
      assert.deepEqual(server.deletes, [], 'a first upload has nothing to replace');
      assert.equal(note(f), ONE);
      await pickAndWait(f, [file('threats.md')]);
      assert.deepEqual(server.uploads, [['architecture.md'], ['architecture.md', 'threats.md']]);
      assert.equal(f.api.id(), 'bundle-2');
      assert.deepEqual(server.deletes, ['/api/design-inputs/bundle-1']);
      assert.deepEqual(listed(f), ['architecture.md', 'threats.md']);
      assert.equal(f.nodes.get('design-input-list').hidden, false);
      assert.equal(note(f), '2 design inputs · used as evidence, verified against source');
      assert.deepEqual(
        f.toasts.map(toast => toast.error),
        [undefined, undefined],
      );
      assert.match(f.toasts[1].message, /^2 design inputs ready\./);
    },
  );

  it(
    'Scenario: Given two uploaded files, when each is removed with its button, ' +
      'then the bundle it leaves behind is deleted',
    async () => {
      const server = runner();
      const f = fixture(server.fetch);
      await pickAndWait(f, [file('architecture.md'), file('threats.md')]);
      const remove = name => {
        const button = rows(f)
          .find(item => item.textContent.includes(name))
          .children.at(-1);
        assert.equal(button.getAttribute('aria-label'), `Remove ${name}`);
        button.click();
        return settle();
      };
      await remove('architecture.md');
      assert.deepEqual(server.uploads.at(-1), ['threats.md'], 'what is left is uploaded again');
      assert.equal(f.api.id(), 'bundle-2');
      assert.deepEqual(server.deletes, ['/api/design-inputs/bundle-1']);
      await remove('threats.md');
      assert.equal(server.uploads.length, 2, 'removing the last file uploads nothing');
      assert.equal(f.api.id(), null);
      assert.deepEqual(server.deletes.at(-1), '/api/design-inputs/bundle-2');
      assert.deepEqual(listed(f), []);
      assert.equal(f.nodes.get('design-input-list').hidden, true);
      assert.match(note(f), IDLE);
    },
  );

  it(
    'Scenario: Given files the page must refuse, when each is picked, ' +
      'then its reason is announced and nothing is uploaded or listed',
    async () => {
      const server = runner();
      const f = fixture(server.fetch);
      const three = ['a', 'b', 'c'].map(name => file(`${name}.pdf`, 9 * MB));
      const many = Array.from({ length: 21 }, (_, index) => file(`${index}.md`));
      const refused = [
        [[file('empty.md', 0)], 'empty.md is empty.'],
        [[file('large.md', 10 * MB + 1)], 'large.md exceeds 10 MB.'],
        [[file('photo.PNG', 5 * MB + 1)], 'photo.PNG: images can be at most 5 MB.'],
        [three, 'Design inputs can total at most 25 MB.'],
        [many, 'Add at most 20 design inputs.'],
      ];
      for (const [files, message] of refused) {
        await pickAndWait(f, files);
        assert.deepEqual(f.toasts.at(-1), { message, error: true });
        assert.match(note(f), IDLE, 'the note returns to the limits and is not left on "Reading"');
        assert.deepEqual(listed(f), []);
      }
      assert.equal(f.toasts.length, refused.length);
      assert.deepEqual(server.uploads, []);
      // The limits are inclusive: a file of exactly 10 MB and an image of exactly 5 MB are sent.
      await pickAndWait(f, [file('limit.md', 10 * MB), file('limit.png', 5 * MB)]);
      assert.deepEqual(server.uploads, [['limit.md', 'limit.png']]);
    },
  );

  it(
    'Scenario: Given an upload that succeeds and one the runner refuses, when each toast is ' +
      'sent, then its detail has exactly the keys message and error, with error left ' +
      'undefined for the success and true for the refusal',
    async () => {
      const duplicate = response({ error: 'Duplicate design input name' }, { status: 409 });
      const server = runner({ 2: duplicate });
      const f = fixture(server.fetch);
      const details = [];
      f.document.addEventListener('threatlint:toast', event => details.push(event.detail));
      await pickAndWait(f, [file('architecture.md')]);
      await pickAndWait(f, [file('architecture.md')]);
      assert.deepEqual(
        details.map(detail => Object.keys(detail)),
        [
          ['message', 'error'],
          ['message', 'error'],
        ],
      );
      assert.match(details[0].message, /^1 design input ready\./);
      assert.equal(details[0].error, undefined);
      assert.equal(details[1].message, 'Duplicate design input name');
      assert.equal(details[1].error, true);
    },
  );

  it(
    'Scenario: Given an upload the runner refuses, when it fails, ' +
      'then the reason is announced and the earlier bundle stays listed',
    async () => {
      const unreadable = {
        ok: false,
        status: 502,
        json: async () => {
          throw new Error('not JSON');
        },
      };
      const duplicate = response({ error: 'Duplicate design input name' }, { status: 409 });
      const server = runner({ 2: duplicate, 3: unreadable });
      const f = fixture(server.fetch);
      await pickAndWait(f, [file('architecture.md')]);
      const notes = [];
      f.document.addEventListener('threatlint:design-inputs', () => notes.push(note(f)));
      await pickAndWait(f, [file('architecture.md')]);
      assert.deepEqual(f.toasts.at(-1), { message: 'Duplicate design input name', error: true });
      await pickAndWait(f, [file('threats.md')]);
      assert.deepEqual(f.toasts.at(-1), { message: 'Upload failed (502)', error: true });
      assert.deepEqual(notes, [READING, ONE, READING, ONE]);
      assert.deepEqual(listed(f), ['architecture.md']);
      assert.equal(f.api.id(), 'bundle-1');
      assert.deepEqual(server.deletes, [], 'a failed replacement never deletes the bundle in use');
      // The refused files are forgotten too, so the next upload does not send them again.
      await pickAndWait(f, [file('data-flow.md')]);
      assert.deepEqual(server.uploads.at(-1), ['architecture.md', 'data-flow.md']);
    },
  );
});

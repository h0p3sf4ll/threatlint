'use strict';
// Feature: every JavaScript prompt surface is pinned by a readable golden, byte for byte.
//
// web/scripts/prompt-surfaces.cjs renders what each Workbench surface hands a model and compresses it
// into a skeleton golden under tests/fixtures/prompts/js.*/. For every case the golden must equal the
// compressed render, and the expanded golden must equal the render, so a bug in the compression
// cannot hide a change. A golden never changes to make a test pass. When a prompt changes on purpose
// (with the owner's sign-off), regenerate both runtimes and review the diff:
//
//   THREATLINT_UPDATE_PROMPT_GOLDENS=1 node web/scripts/prompt-surfaces.cjs --write-goldens
//   THREATLINT_UPDATE_PROMPT_GOLDENS=1 PYTHONPATH=src py -3 scripts/prompt_surfaces.py --write-goldens

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const kernel = require('../scripts/prompt-surfaces.cjs');

const DATA = kernel.DATA;
const AGENT = 'appsec-auth-reviewer';
const SKILL = 'threatlint-auth-security';
// The same skeleton is expanded by tests/test_prompt_goldens.py: both kernels share one grammar.
const SAMPLE =
  '<<tl:agent-body:appsec-auth-reviewer>>\n\n## Required Skill Workflows\n\n' +
  '### Required skill: threatlint-auth-security\n\n<<tl:skill-body:threatlint-auth-security>>\n\n' +
  '## Report Writing\n\n<<tl:report-style>>\n\nInputs: <<tl:contract-inputs:appsec-auth-reviewer>>\n' +
  '<<tl:repeat:digits.5>>';

/** The Markdown body as the spec defines it, computed here without the kernel. */
function body(file) {
  const raw = fs.readFileSync(file, 'utf8');
  return (raw.startsWith('---\n') ? raw.split('\n---\n').slice(1).join('\n---\n') : raw).trim();
}

function sampleExpansion() {
  const contracts = JSON.parse(fs.readFileSync(path.join(DATA, 'agent-contracts.json'), 'utf8'));
  return (
    body(path.join(DATA, 'agents', `${AGENT}.md`)) +
    '\n\n## Required Skill Workflows\n\n### Required skill: threatlint-auth-security\n\n' +
    body(path.join(DATA, 'skills', SKILL, 'SKILL.md')) +
    '\n\n## Report Writing\n\n' +
    contracts.reportStyle.trim() +
    '\n\nInputs: ' +
    contracts.agents[AGENT].inputs +
    '\n' +
    '0123456789'.repeat(5)
  );
}

function withSurface(found, work) {
  kernel.SURFACES.set(found.name, found);
  return Promise.resolve()
    .then(work)
    .finally(() => kernel.SURFACES.delete(found.name));
}

const sampleSurface = (overrides = {}) => ({
  name: 'js.sample',
  allowed: new Set(kernel.KINDS),
  cases: () => ['one'],
  render: async () => ({ text: sampleExpansion(), inputs: {} }),
  agentOf: () => AGENT,
  defines: null,
  ...overrides,
});

describe('Feature: the JavaScript prompt marker kernel', () => {
  it('Scenario: Given an agent-body marker when expanded then it becomes the Markdown body and nothing else changes', () => {
    const expanded = kernel.expand(
      `before\n<<tl:agent-body:${AGENT}>>\nafter`,
      kernel.canonicalValues(AGENT),
    );
    assert.equal(expanded, `before\n${body(path.join(DATA, 'agents', `${AGENT}.md`))}\nafter`);
  });

  it('Scenario: Given the shared sample skeleton when expanded then it equals the text built from the sources', () => {
    assert.equal(kernel.expand(SAMPLE, kernel.canonicalValues(AGENT)), sampleExpansion());
  });

  it('Scenario: Given a composed text when compressed then each canonical text is a marker and expanding returns the bytes', () => {
    const values = kernel.canonicalValues(AGENT, kernel.SHARED_KINDS);
    const golden = kernel.compress(sampleExpansion(), values, { repeat: true });
    assert.equal(golden, SAMPLE);
    assert.equal(kernel.expand(golden, values), sampleExpansion());
  });

  for (const marker of [
    '<<tl:no-such-kind:appsec-auth-reviewer>>',
    '<<tl:agent-body:appsec-no-such-agent>>',
    '<<tl:skill-body:threatlint-no-such-skill>>',
    '<<tl:skill-body:threatlint-cryptography>>',
    '<<tl:repeat:letters.4>>',
    '<<tl:agent-body',
  ])
    it(`Scenario: Given the unknown or malformed marker ${marker} when expanded then it fails naming the marker`, () => {
      assert.throws(
        () => kernel.expand(`text ${marker} text`, kernel.canonicalValues(AGENT)),
        error => error.message.includes(marker.slice(0, 20)),
      );
    });

  it('Scenario: Given a kind outside the surface list when expanded then it fails closed', () => {
    assert.throws(
      () =>
        kernel.expand(`<<tl:system-prompt:${AGENT}>>`, kernel.canonicalValues(AGENT), [
          'agent-body',
        ]),
      /not allowed/,
    );
  });

  it('Scenario: Given an unknown surface or case when rendered then it rejects before anything renders', async () => {
    const calls = [];
    await withSurface(sampleSurface({ render: async kase => calls.push(kase) }), async () => {
      await assert.rejects(kernel.render('js.nope', 'x'), /unknown surface/);
      await assert.rejects(kernel.render('js.sample', 'x'), /unknown case/);
    });
    assert.deepEqual(calls, []);
  });

  it('Scenario: Given text that already holds a marker when compressed then it refuses', () => {
    assert.throws(
      () => kernel.compress('an agent wrote <<tl:agent-body:x>> here', {}),
      /already contains/,
    );
  });

  it("Scenario: Given an agent when its values are built then only that agent's own skills have markers", () => {
    const skills = Object.keys(kernel.canonicalValues(AGENT)).filter(marker =>
      marker.startsWith('<<tl:skill-body:'),
    );
    assert.deepEqual(skills.sort(), [
      '<<tl:skill-body:threatlint-actionable-reporting>>',
      '<<tl:skill-body:threatlint-auth-security>>',
      '<<tl:skill-body:threatlint-evidence-analysis>>',
    ]);
  });

  it('Scenario: Given a long filler run when compressed then it becomes one repeat marker and a partial unit stays', () => {
    const text = `[${'0123456789'.repeat(480)}0123]`;
    const golden = kernel.compress(text, {}, { repeat: true });
    assert.equal(golden, '[<<tl:repeat:digits.480>>0123]');
    assert.equal(kernel.expand(golden, {}), text);
  });

  for (const [text, found] of [
    ['C:\\Users\\someone\\repo', true],
    ['at d:/work/repo', true],
    ['/home/someone/repo', true],
    ['/Users/someone/repo', true],
    ['/private/var/folders/x', true],
    ['C:\\\\Users\\\\x (JSON-escaped)', true],
    ['"question:\\n" and "label:\\t"', false],
    ['https://example.test/path', false],
  ])
    it(`Scenario: Given ${JSON.stringify(text)} when scanned for machine paths then it is ${found ? '' : 'not '}flagged`, () => {
      assert.equal(kernel.machinePaths(text).length > 0, found);
    });

  it('Scenario: Given no update variable when goldens are written then it refuses and writes nothing', async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-prompt-goldens-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    await assert.rejects(kernel.writeGoldens({}, root), /THREATLINT_UPDATE_PROMPT_GOLDENS/);
    await assert.rejects(
      kernel.writeGoldens({ THREATLINT_UPDATE_GOLDEN: '1' }, root),
      /THREATLINT_UPDATE_PROMPT_GOLDENS/,
    );
    assert.deepEqual(fs.readdirSync(root), []);
  });

  it('Scenario: Given a data folder other than the repository data when checked then the kernel refuses it', () => {
    assert.throws(() => kernel.checkDataDir(os.tmpdir()), /THREATLINT_DATA_DIR/);
    assert.doesNotThrow(() => kernel.checkDataDir(DATA));
  });

  it('Scenario: Given the command line when it lists or prints then it exits zero and unknown names exit two', async () => {
    await withSurface(sampleSurface(), async () => {
      const out = [],
        err = [];
      const io = { out: text => out.push(text), err: text => err.push(text) };
      assert.equal(await kernel.main(['--list'], io), 0);
      assert.ok(out.join('').includes('js.sample: one'));
      out.length = 0;
      assert.equal(await kernel.main(['js.sample', 'one'], io), 0);
      assert.equal(out.join(''), sampleExpansion());
      out.length = 0;
      assert.equal(await kernel.main(['--skeleton', 'js.sample', 'one'], io), 0);
      assert.ok(out.join('').startsWith(`<<tl:agent-body:${AGENT}>>`));
      assert.equal(await kernel.main(['js.nope', 'one'], io), 2);
      assert.ok(err.join('\n').includes('Known surfaces:'));
    });
  });
});

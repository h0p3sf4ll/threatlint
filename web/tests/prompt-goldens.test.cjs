'use strict';
// Feature: every JavaScript prompt surface in the renderer's surface table is pinned by a readable
// golden, byte for byte.
//
// web/scripts/prompt-surfaces.cjs renders what each Workbench surface in its table hands a model and
// compresses it into a skeleton golden under tests/fixtures/prompts/js.*/ (CONTRIBUTING.md, "Change
// what a model is told", lists the surfaces known to be unpinned). For every case the golden must equal the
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

  it('Scenario: Given the update variable and a temporary folder when goldens are written then the render guard lets the writes through and each file equals the checked-in golden', async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-prompt-goldens-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const written = await kernel.writeGoldens({ THREATLINT_UPDATE_PROMPT_GOLDENS: '1' }, root);
    assert.ok(written.length > 0);
    for (const file of written) {
      const relative = path.relative(root, file);
      const [surfaceName, name] = relative.split(path.sep);
      assert.equal(
        fs.readFileSync(file, 'utf8'),
        fs.readFileSync(kernel.goldenPath(surfaceName, name.slice(0, -4)), 'utf8'),
        `${relative}. ${REGENERATE}`,
      );
    }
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

const REGENERATE =
  'If this prompt change is signed off, regenerate and review the diff:\n' +
  '  THREATLINT_UPDATE_PROMPT_GOLDENS=1 node web/scripts/prompt-surfaces.cjs --write-goldens';
// The marker hashes are written by the Python renderer only.
const REGENERATE_MARKERS =
  'If this canonical text change is signed off, regenerate both halves, Python first, because ' +
  'it writes tests/fixtures/prompts/markers.sha256.json:\n' +
  '  THREATLINT_UPDATE_PROMPT_GOLDENS=1 PYTHONPATH=src py -3 scripts/prompt_surfaces.py ' +
  '--write-goldens\n' +
  '  THREATLINT_UPDATE_PROMPT_GOLDENS=1 node web/scripts/prompt-surfaces.cjs --write-goldens';
const CONTRACT_SENTENCE =
  'Analysis remains read-only. Any operational action belongs to a separate authorized host workflow.';
const CLOSING =
  'These evidence and reporting workflows govern this analysis. Proposals are advisory; no changes may be applied.';

describe('Feature: the JavaScript prompt goldens', () => {
  for (const [name, found] of kernel.SURFACES)
    for (const kase of found.cases())
      it(`Scenario: Given ${name}/${kase} when rendered then its golden is the compressed render and expands back byte for byte`, async () => {
        const rendered = await kernel.render(name, kase);
        const file = kernel.goldenPath(name, kase);
        assert.ok(
          fs.existsSync(file),
          `missing golden ${path.relative(kernel.ROOT, file)}. ${REGENERATE}`,
        );
        const golden = fs.readFileSync(file).toString('utf8');
        assert.equal(await kernel.skeleton(name, kase, rendered), golden, REGENERATE);
        assert.ok(
          Buffer.from(kernel.expandGolden(name, kase, golden, rendered), 'utf8').equals(
            Buffer.from(rendered.text, 'utf8'),
          ),
        );
      });

  it('Scenario: Given the golden directories when listed then the JavaScript runtime owns exactly its surfaces and cases', () => {
    const directories = fs
      .readdirSync(kernel.GOLDENS, { withFileTypes: true })
      .filter(entry => entry.isDirectory())
      .map(entry => entry.name);
    assert.ok(
      directories.every(name => /^(py|js)\./.test(name)),
      directories.join(),
    );
    assert.deepEqual(
      directories.filter(name => name.startsWith('js.')).sort(),
      [...kernel.SURFACES.keys()].sort(),
      `${REGENERATE}\n(--write-goldens never removes the folder of a surface that left the ` +
        'table: delete that folder by hand)',
    );
    for (const [name, found] of kernel.SURFACES)
      assert.deepEqual(
        fs.readdirSync(path.join(kernel.GOLDENS, name)).sort(),
        found
          .cases()
          .map(kase => `${kase}.txt`)
          .sort(),
        `${name}. ${REGENERATE}`,
      );
  });

  it('Scenario: Given the shared marker hashes when compared then the JavaScript values mean the same bytes as the Python ones', () => {
    const recorded = JSON.parse(fs.readFileSync(kernel.MARKER_HASHES, 'utf8'));
    assert.deepEqual(kernel.sharedMarkerHashes(), recorded, REGENERATE_MARKERS);
  });

  it('Scenario: Given each surface when its markers are listed then it never uses the marker its function defines', () => {
    for (const [name, found] of kernel.SURFACES) {
      assert.ok(
        [...found.allowed].every(kind => kernel.KINDS.includes(kind)),
        name,
      );
      assert.ok(!found.defines || !found.allowed.has(found.defines), name);
    }
  });

  it('Scenario: Given the system-prompt goldens when read then the composition stays literal and no system-prompt marker appears', () => {
    const { SKILL_MAP } = require('../lib/agents.cjs');
    for (const agent of kernel.SURFACES.get('js.system-prompt').cases()) {
      const golden = fs.readFileSync(kernel.goldenPath('js.system-prompt', agent), 'utf8');
      assert.ok(!golden.includes('<<tl:system-prompt:'), agent);
      assert.ok(
        golden.startsWith(
          `=== prompt ===\n<<tl:agent-body:${agent}>>\n\n## Required Skill Workflows`,
        ),
        agent,
      );
      const positions = SKILL_MAP[agent].map(skill =>
        golden.indexOf(`### Required skill: ${skill}\n\n<<tl:skill-body:${skill}>>`),
      );
      assert.ok(
        positions.every(position => position > 0),
        agent,
      );
      assert.deepEqual(
        positions,
        [...positions].sort((a, b) => a - b),
        agent,
      );
      assert.ok(golden.includes('## Report Writing\n\n<<tl:report-style>>'), agent);
      assert.ok(golden.includes(`${CONTRACT_SENTENCE}\n\n${CLOSING}\n=== end prompt ===`), agent);
    }
  });

  it('Scenario: Given every agent when the Codex wrapper is rendered then the system prompt passes through unchanged', async () => {
    for (const agent of kernel.SURFACES.get('js.codex-stdin').cases()) {
      const golden = fs.readFileSync(kernel.goldenPath('js.codex-stdin', agent), 'utf8');
      assert.ok(
        golden.includes(
          `# Threatlint specialist instructions\n\n<<tl:system-prompt:${agent}>>\n\n`,
        ),
        agent,
      );
    }
  });
});

describe('Feature: the Teams bot and scan-import goldens', () => {
  it('Scenario: Given the known drifts when listed then each names a surface and is marked as a defect', () => {
    for (const [name, note] of Object.entries(kernel.KNOWN_DRIFTS)) {
      assert.ok(kernel.SURFACES.has(name), name);
      assert.ok(note.startsWith('Defect, pinned as it is today:'), name);
    }
  });

  it("Scenario: Given the Teams bot's own help reply when its commands are rendered then every agent runs exactly once", async () => {
    const { SKILL_MAP } = require('../lib/agents.cjs');
    const cases = kernel.SURFACES.get('js.teams').cases();
    const agents = [];
    for (const kase of cases.filter(item => !item.includes('.'))) {
      const rendered = await kernel.render('js.teams', kase);
      agents.push(kernel.SURFACES.get('js.teams').agentOf(kase, rendered));
    }
    assert.deepEqual([...agents].sort(), Object.keys(SKILL_MAP).sort());
  });

  it('Scenario: Given a Teams case when its agent is asked then it comes from the render result of that case and never from an earlier render', () => {
    const teams = kernel.SURFACES.get('js.teams');
    assert.equal(
      teams.agentOf('threat-model', { agent: 'appsec-auth-reviewer' }),
      'appsec-auth-reviewer',
    );
    assert.throws(() => teams.agentOf('threat-model'), /own render result/);
  });

  it('Scenario: Given a Teams command with and without a target when rendered then both user messages are pinned literally', () => {
    const [plain, target] = ['threat-model', 'threat-model.target'].map(kase =>
      fs.readFileSync(kernel.goldenPath('js.teams', kase), 'utf8'),
    );
    assert.ok(
      plain.includes(
        '"content": "No target or evidence was supplied with this command. Identify the evidence this analysis needs, or recommend the desktop/CLI runner."',
      ),
    );
    assert.ok(
      target.includes(
        '"content": "Analyze the following target: Synthetic target: the login flow"',
      ),
    );
  });
});

describe('Feature: a renderer starts no process and opens no connection', () => {
  const tempMarker = t => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-guard-test-'));
    t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
    return path.join(folder, 'started.txt');
  };
  const writeMarker = marker => `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'x')`;
  const starts = {
    spawn: marker =>
      new Promise((resolve, reject) => {
        const child = require('node:child_process').spawn(process.execPath, [
          '-e',
          writeMarker(marker),
        ]);
        child.on('error', reject);
        child.on('close', resolve);
      }),
    spawnSync: marker =>
      require('node:child_process').spawnSync(process.execPath, ['-e', writeMarker(marker)]),
    execFileSync: marker =>
      require('node:child_process').execFileSync(process.execPath, ['-e', writeMarker(marker)]),
  };

  for (const [name, start] of Object.entries(starts))
    it(`Scenario: Given a renderer that starts node through ${name} when rendered then the child never starts and the render fails even though the renderer caught the refusal`, async t => {
      const marker = tempMarker(t);
      const found = sampleSurface({
        render: async () => {
          await Promise.resolve(start(marker)).catch(() => null);
          return { text: sampleExpansion(), inputs: {} };
        },
      });
      await withSurface(found, async () => {
        await assert.rejects(kernel.render('js.sample', 'one'), /guard violated: /);
        await assert.rejects(kernel.skeleton('js.sample', 'one'), /guard violated: /);
      });
      assert.equal(fs.existsSync(marker), false);
    });

  it('Scenario: Given two overlapping renders when the second starts node after the first has finished then the child never starts and only the second render fails', async t => {
    const marker = tempMarker(t);
    const [first, second] = await Promise.allSettled([
      kernel.withGuard(async () => 'first'),
      kernel.withGuard(async () => {
        await new Promise(resolve => setTimeout(resolve, 20));
        try {
          starts.spawnSync(marker);
        } catch {
          // code under test that swallows the refusal still fails its own render
        }
        return 'second';
      }),
    ]);
    assert.deepEqual(first, { status: 'fulfilled', value: 'first' });
    assert.equal(second.status, 'rejected');
    assert.match(second.reason.message, /guard violated: child_process\.spawnSync/);
    assert.equal(fs.existsSync(marker), false);
  });

  it('Scenario: Given a render that leaves a timer behind when the timer starts node after the render returned then the child never starts', async t => {
    const marker = tempMarker(t);
    let settle;
    const deferred = new Promise(resolve => {
      settle = resolve;
    });
    const value = await kernel.withGuard(() => {
      setTimeout(() => {
        try {
          starts.spawnSync(marker);
          settle(null);
        } catch (error) {
          settle(error);
        }
      }, 20);
      return 'value';
    });
    assert.equal(value, 'value');
    const refusal = await deferred;
    assert.match(String(refusal && refusal.message), /guard refused child_process\.spawnSync/);
    assert.equal(fs.existsSync(marker), false);
  });

  const reaches = {
    fetch: () => fetch('http://127.0.0.1:9/'),
    'net.connect': () =>
      new Promise((resolve, reject) => {
        const socket = require('node:net').connect({ host: '127.0.0.1', port: 9 });
        socket.on('error', reject);
        socket.on('connect', () => resolve(socket.destroy()));
      }),
    'https.request': () => require('node:https').request('https://127.0.0.1:9/').end(),
    'dns.lookup': () => require('node:dns').promises.lookup('localhost'),
  };

  for (const [name, reach] of Object.entries(reaches))
    it(`Scenario: Given a renderer that reaches loopback through ${name} when rendered then the render fails even though the renderer caught the refusal`, async () => {
      const found = sampleSurface({
        render: async () => {
          try {
            await reach();
          } catch {
            // code under test that turns the refusal into a friendly error still fails the render
          }
          return { text: sampleExpansion(), inputs: {} };
        },
      });
      await withSurface(found, () =>
        assert.rejects(kernel.render('js.sample', 'one'), /guard violated: /),
      );
    });

  // Each way a renderer could change a file outside its temporary folder. `outside` is a folder the
  // test made (outside any render) holding one file, kept.txt; each write must leave it as it was.
  const writes = {
    writeFileSync: outside => fs.writeFileSync(path.join(outside, 'new.txt'), 'x'),
    'fs.promises.writeFile': outside => fs.promises.writeFile(path.join(outside, 'new.txt'), 'x'),
    appendFileSync: outside => fs.appendFileSync(path.join(outside, 'kept.txt'), 'x'),
    mkdirSync: outside => fs.mkdirSync(path.join(outside, 'new'), { recursive: true }),
    'fs.promises.mkdir': outside => fs.promises.mkdir(path.join(outside, 'new')),
    renameSync: outside =>
      kernel.withScratch(scratch => {
        fs.writeFileSync(path.join(scratch, 'moved.txt'), 'x');
        fs.renameSync(path.join(scratch, 'moved.txt'), path.join(outside, 'new.txt'));
      }),
    copyFileSync: outside =>
      fs.copyFileSync(path.join(outside, 'kept.txt'), path.join(outside, 'new.txt')),
    rmSync: outside => fs.rmSync(path.join(outside, 'kept.txt')),
    unlinkSync: outside => fs.unlinkSync(path.join(outside, 'kept.txt')),
    openSync: outside => fs.closeSync(fs.openSync(path.join(outside, 'new.txt'), 'w')),
    createWriteStream: outside =>
      new Promise((resolve, reject) => {
        const stream = fs.createWriteStream(path.join(outside, 'new.txt'));
        stream.on('error', reject);
        stream.end('x', resolve);
      }),
    mkdtempSync: outside => fs.mkdtempSync(path.join(outside, 'new-')),
    'a link inside the temporary folder that points outside': outside =>
      kernel.withScratch(scratch => {
        const link = path.join(scratch, 'link');
        fs.symlinkSync(outside, link, 'junction');
        fs.writeFileSync(path.join(link, 'new.txt'), 'x');
      }),
  };
  const outsideFolder = t => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-guard-test-'));
    fs.writeFileSync(path.join(folder, 'kept.txt'), 'kept');
    t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
    return folder;
  };
  const listing = folder =>
    fs
      .readdirSync(folder)
      .sort()
      .map(name => [name, fs.readFileSync(path.join(folder, name), 'utf8')]);

  for (const [name, write] of Object.entries(writes))
    it(`Scenario: Given a renderer that writes outside its temporary folder through ${name} when rendered then the render fails even though the renderer caught the refusal and the folder is unchanged`, async t => {
      const outside = outsideFolder(t);
      const found = sampleSurface({
        render: async () => {
          try {
            await write(outside);
          } catch {
            // code under test that swallows the refusal still fails the render
          }
          return { text: sampleExpansion(), inputs: {} };
        },
      });
      await withSurface(found, () =>
        assert.rejects(kernel.render('js.sample', 'one'), /guard violated: .*outside/),
      );
      assert.deepEqual(listing(outside), [['kept.txt', 'kept']]);
    });

  // Each way a renderer could remove an empty folder it did not make (one the test made, outside any
  // render); the folder must still exist afterwards.
  const removals = {
    rmdirSync: folder => fs.rmdirSync(folder),
    rmSync: folder => fs.rmSync(folder, { recursive: true, force: true }),
    'fs.promises.rmdir': folder => fs.promises.rmdir(folder),
    'fs.promises.rm': folder => fs.promises.rm(folder, { recursive: true, force: true }),
  };
  for (const [name, removal] of Object.entries(removals))
    it(`Scenario: Given a renderer that removes a folder it did not make through ${name} when rendered then the render fails even though the renderer caught the refusal and the folder is still there`, async t => {
      const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-guard-test-'));
      t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
      const found = sampleSurface({
        render: async () => {
          try {
            await removal(folder);
          } catch {
            // code under test that swallows the refusal still fails the render
          }
          return { text: sampleExpansion(), inputs: {} };
        },
      });
      await withSurface(found, () =>
        assert.rejects(kernel.render('js.sample', 'one'), /guard violated: .*outside/),
      );
      assert.equal(fs.statSync(folder).isDirectory(), true);
    });

  it('Scenario: Given a renderer that writes, renames and removes files in its temporary folder when rendered then the render succeeds and the folder is gone afterwards', async () => {
    let kept = null;
    const found = sampleSurface({
      render: () =>
        kernel.withScratch(async scratch => {
          kept = scratch;
          fs.mkdirSync(path.join(scratch, 'a', 'b'), { recursive: true });
          fs.writeFileSync(path.join(scratch, 'a', 'b', 'one.txt'), 'x');
          await fs.promises.appendFile(path.join(scratch, 'a', 'b', 'one.txt'), 'y');
          fs.renameSync(path.join(scratch, 'a', 'b', 'one.txt'), path.join(scratch, 'two.txt'));
          fs.copyFileSync(path.join(scratch, 'two.txt'), path.join(scratch, 'three.txt'));
          fs.rmSync(path.join(scratch, 'a'), { recursive: true });
          return { text: sampleExpansion(), inputs: {} };
        }),
    });
    await withSurface(found, async () => {
      assert.equal((await kernel.render('js.sample', 'one')).text, sampleExpansion());
    });
    assert.equal(fs.existsSync(kept), false);
  });

  // What fs.rmSync does on Node 22, where it is written in JavaScript (lib/internal/fs/rimraf.js,
  // loaded on first use, after the guard wrapped fs): the folder goes through the public, guarded
  // fs.rmdirSync, its files through fs.unlinkSync. Node 24's fs.rmSync is native and calls neither.
  const removeThroughPublicFunctions = folder => {
    for (const entry of fs.readdirSync(folder, { withFileTypes: true })) {
      const child = path.join(folder, entry.name);
      if (entry.isDirectory()) removeThroughPublicFunctions(child);
      else fs.unlinkSync(child);
    }
    fs.rmdirSync(folder);
  };

  it("Scenario: Given a render whose temporary folder is removed through the public fs functions, as Node 22's fs.rmSync does, when the render ends then it succeeds and the folder is gone", async () => {
    let kept = null;
    const found = sampleSurface({
      render: () =>
        kernel.withScratch(
          async scratch => {
            kept = scratch;
            fs.mkdirSync(path.join(scratch, 'a'));
            fs.writeFileSync(path.join(scratch, 'a', 'one.txt'), 'x');
            fs.writeFileSync(path.join(scratch, 'two.txt'), 'y');
            return { text: sampleExpansion(), inputs: {} };
          },
          { remove: removeThroughPublicFunctions },
        ),
    });
    await withSurface(found, async () => {
      assert.equal((await kernel.render('js.sample', 'one')).text, sampleExpansion());
    });
    assert.equal(fs.existsSync(kept), false);
  });

  it('Scenario: Given a temporary folder whose removal also removes a folder the render did not make when the render ends then the render fails and that folder is still there', async t => {
    const other = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-guard-test-'));
    t.after(() => fs.rmSync(other, { recursive: true, force: true }));
    let kept = null;
    const found = sampleSurface({
      render: () =>
        kernel.withScratch(
          async scratch => {
            kept = scratch;
            return { text: sampleExpansion(), inputs: {} };
          },
          {
            remove: folder => {
              removeThroughPublicFunctions(folder);
              fs.rmdirSync(other);
            },
          },
        ),
    });
    await withSurface(found, () =>
      assert.rejects(kernel.render('js.sample', 'one'), /guard violated: fs\.rmdirSync outside/),
    );
    assert.equal(fs.existsSync(kept), false);
    assert.equal(fs.statSync(other).isDirectory(), true);
  });

  it('Scenario: Given no render is running when a module writes anywhere then the guard lets it through', t => {
    const outside = outsideFolder(t);
    fs.writeFileSync(path.join(outside, 'new.txt'), 'x');
    assert.deepEqual(listing(outside), [
      ['kept.txt', 'kept'],
      ['new.txt', 'x'],
    ]);
  });

  it('Scenario: Given a refused render when the next render is clean then the refusal does not carry over and the error of a failing renderer is kept', async () => {
    await assert.rejects(
      kernel.withGuard(() => require('node:dns').promises.lookup('localhost')),
      /guard violated: dns\.promises\.lookup/,
    );
    assert.equal(await kernel.withGuard(() => 'value'), 'value');
    assert.equal(
      kernel.withGuardSync(() => 'value'),
      'value',
    );
    await assert.rejects(
      kernel.withGuard(async () => {
        throw new Error('renderer bug');
      }),
      /renderer bug/,
    );
  });
});

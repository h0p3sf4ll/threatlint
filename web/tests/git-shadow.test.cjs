'use strict';

/**
 * The git directory the review tools build for a reviewed folder (web/lib/git-shadow.cjs). The rows
 * are driven by tests/fixtures/git-shadow-corpus.json, which the command line suite reads too
 * (tests/test_git_shadow.py, where the rows with real git live), and by repositories written by
 * hand in a temporary folder. No program starts but icacls, in the Windows rows of the base's access
 * list: the builders here list and mark the index through stand-ins (NO_ENTRIES);
 * agent-tools-git-isolation-wiring.test.cjs runs them with real git.
 */
const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const shadow = require('../lib/git-shadow.cjs');

const CORPUS = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, '..', '..', 'tests', 'fixtures', 'git-shadow-corpus.json'),
    'utf8',
  ),
);
const WINDOWS = process.platform === 'win32';
const SHA1 = 'a'.repeat(40);
const OLD = new Date(1_000_000_000_000);
// The listing of an index without entries: the hand-made repositories hold a made-up index git
// cannot read, and these rows start no program.
const NO_ENTRIES = async () => Buffer.alloc(0);
const normcaseOf = file => (WINDOWS ? path.resolve(file).toLowerCase() : path.resolve(file));

let folder;
beforeEach(() => {
  folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-shadow-test-')));
});
afterEach(() => fs.rmSync(folder, { recursive: true, force: true }));

/** icacls by its bare name with args, in folder (never a working folder of this checkout). */
function icacls(folder, args) {
  childProcess.execFileSync('icacls', args, { cwd: folder, stdio: 'ignore', windowsHide: true });
}

/** A folder's own access list as SDDL, saved by icacls into folder/access-list, which is removed. */
function accessList(folder) {
  const saved = path.join(folder, 'access-list');
  try {
    icacls(folder, [folder, '/save', saved]);
    const text = fs.readFileSync(saved).toString('utf16le');
    return text.split(String.fromCharCode(0xfeff)).join('').split(/\r?\n/)[1] ?? '';
  } finally {
    fs.rmSync(saved, { force: true });
  }
}

/** Whether an SDDL access list holds an entry not marked inherited for a SID other than the three. */
function explicitForeignEntry(sddl) {
  return (sddl.match(/\([^()]*\)/g) ?? []).some(entry => {
    const parts = entry.slice(1, -1).split(';');
    return !parts[1].includes('ID') && !['SY', 'BA', 'OW'].includes(parts[5]);
  });
}

/** A link to a folder (a junction on Windows) or to a file; false where the system cannot make one. */
function makeLink(link, target, kind) {
  try {
    fs.symlinkSync(target, link, kind === 'dir' ? 'junction' : 'file');
    return true;
  } catch (error) {
    if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code)) return false;
    throw error;
  }
}

/**
 * The corpus tree under base; the reviewed folder is base/repo, or base/<the shape's root>. False
 * when a link cannot be made.
 */
function buildShape(base, shape) {
  const root = path.join(base, ...(shape.root ?? 'repo').split('/'));
  fs.mkdirSync(root, { recursive: true });
  const place = text =>
    text
      .replaceAll('{root}', root.split(path.sep).join('/'))
      .replaceAll('{base}', base.split(path.sep).join('/'));
  for (const [name, text] of Object.entries(shape.files)) {
    const file = path.normalize(path.join(root, name));
    if (name.endsWith('/')) fs.mkdirSync(file, { recursive: true });
    else {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, place(text));
    }
  }
  for (const [where, target, kind] of shape.links) {
    const link = path.normalize(path.join(root, where));
    fs.mkdirSync(path.dirname(link), { recursive: true });
    const destination = path.normalize(place(target));
    if (kind === 'dir') fs.mkdirSync(destination, { recursive: true });
    if (!makeLink(link, destination, kind)) return false;
  }
  if (shape.deep) {
    const { under, part, levels, files } = shape.deep;
    const deepest = path.join(root, ...under.split('/'), ...Array(levels).fill(part));
    try {
      fs.mkdirSync(deepest, { recursive: true });
      for (const [name, text] of Object.entries(files))
        fs.writeFileSync(path.join(deepest, name), text);
    } catch (error) {
      if (['ENAMETOOLONG', 'ENOENT'].includes(error.code)) return null;
      throw error;
    }
  }
  return root;
}

describe('Feature: the strict reader, the configuration text and the refs, held to the shared corpus', () => {
  for (const testCase of CORPUS.reader) {
    it(`Scenario: Given the configuration "${testCase.id}" when the strict reader reads it then the settings and the text are the corpus`, () => {
      const settings = shadow.readSettings(testCase.config, testCase.worktree);
      assert.deepEqual(settings, testCase.settings);
      assert.equal(shadow.configText(settings, CORPUS.generation, testCase.user), testCase.text);
    });
  }

  it('Scenario: Given every ref name of the corpus when it is checked then git rules decide', () => {
    for (const { name, ok, windows } of CORPUS.refnames)
      assert.equal(
        shadow.refnameOk(name),
        WINDOWS && windows !== undefined ? windows : ok,
        JSON.stringify(name),
      );
  });

  for (const testCase of CORPUS.refs) {
    it(`Scenario: Given the refs "${testCase.id}" when the builder packs them then the file is the corpus`, () => {
      const loose = Object.fromEntries([
        ...Object.entries(testCase.loose).map(([name, text]) => [name, Buffer.from(text)]),
        ...Object.entries(testCase.looseHex ?? {}).map(([name, hex]) => [
          name,
          Buffer.from(hex, 'hex'),
        ]),
      ]);
      let packed = testCase.packed === null ? null : Buffer.from(testCase.packed);
      if (testCase.packedHex !== undefined) packed = Buffer.from(testCase.packedHex, 'hex');
      const { text, symbolic } = shadow.packedRefs(packed, loose, testCase.objectFormat);
      assert.equal(text.toString(), testCase.packedRefs);
      assert.deepEqual(
        Object.fromEntries(Object.entries(symbolic).map(([name, data]) => [name, String(data)])),
        testCase.symbolic,
      );
    });
  }

  it('Scenario: Given every index name of the corpus when the index is copied then the corpus decides whether it is refused', () => {
    for (const { name, refused, windows } of CORPUS.indexNames)
      assert.equal(
        shadow.indexNameRefused(name),
        WINDOWS && windows !== undefined ? windows : refused,
        JSON.stringify(name),
      );
  });

  it('Scenario: Given the copy listed again after marking when it is read then the corpus decides whether every submodule is skipped', () => {
    for (const { id, listing, count, skipped } of CORPUS.markedListings)
      assert.equal(shadow.submodulesSkipped(Buffer.from(listing), count), skipped, id);
  });

  it('Scenario: Given every listing of the corpus when it is parsed then the entries are the corpus on every system', () => {
    for (const { id, hex, entries } of CORPUS.listings)
      assert.deepEqual(shadow.parseListing(Buffer.from(hex, 'hex')), entries, id);
  });

  it('Scenario: Given git ls-files output when it is parsed then each entry gives its mode and name', () => {
    const nul = String.fromCharCode(0);
    const data = Buffer.from(
      [
        `100644 ${'a'.repeat(40)} 0\ta.txt`,
        `160000 ${'b'.repeat(40)} 0\tsub`,
        `100755 ${'c'.repeat(40)} 0\tdir/with\ttab`,
        '',
      ].join(nul),
    );
    assert.deepEqual(shadow.parseListing(data), [
      ['100644', 'a.txt'],
      ['160000', 'sub'],
      ['100755', 'dir/with\ttab'],
    ]);
    assert.equal(shadow.parseListing(Buffer.from(`not a record${nul}`)), null);
    assert.deepEqual(shadow.parseListing(Buffer.alloc(0)), []);
  });

  it('Scenario: Given every HEAD text of the corpus when it is checked then only a ref or an object id is served', () => {
    for (const { text, hex, objectFormat, reftable, ok } of CORPUS.heads)
      assert.equal(
        shadow.headOk(
          hex === undefined ? Buffer.from(text) : Buffer.from(hex, 'hex'),
          objectFormat,
          reftable,
        ),
        ok,
        JSON.stringify(text ?? hex),
      );
  });

  it('Scenario: Given a remote named __proto__ when the strict reader reads it then it is an ordinary name', () => {
    const settings = shadow.readSettings(
      '[remote "__proto__"]\n\tfetch = +refs/heads/*:refs/remotes/p/*\n',
    );
    assert.deepEqual(Object.keys(settings.remote), ['__proto__']);
    assert.equal(Object.getPrototypeOf(settings.remote), Object.prototype);
    assert.equal({}.fetch, undefined);
  });
});

/**
 * The builder's allow-list, read from the source of git-shadow.cjs: the declarations of
 * CORE_BOOLEANS, CORE_WORDS, CORE_ORDER and KNOWN_EXTENSIONS, evaluated on their own.
 */
function allowListOf(source) {
  const vm = require('node:vm');
  const names = ['CORE_BOOLEANS', 'CORE_WORDS', 'CORE_ORDER', 'KNOWN_EXTENSIONS'];
  const declarations = names.map(name => {
    const found = new RegExp(`^const ${name} = [\\s\\S]*?;$`, 'm').exec(source);
    assert.ok(found, `git-shadow.cjs declares ${name}`);
    return found[0];
  });
  return vm.runInNewContext(
    `${declarations.join('\n')}\n({ core: CORE_ORDER, extensions: KNOWN_EXTENSIONS })`,
  );
}

/** What is wrong between an allow-list and the corpus (tests/test_git_shadow.py says the same). */
function allowListProblems({ core, extensions }) {
  const listed = CORPUS.allowList;
  const rows = CORPUS.reader;
  const problems = [];
  if (JSON.stringify(core) !== JSON.stringify(listed.core))
    problems.push(`core keys ${core} are not the corpus's ${listed.core}`);
  if (JSON.stringify(extensions) !== JSON.stringify(listed.extensions))
    problems.push(`extensions ${extensions} are not the corpus's ${listed.extensions}`);
  const taken = new Set(rows.flatMap(row => Object.keys(row.settings.core)));
  for (const key of core) if (!taken.has(key)) problems.push(`no reader row takes core.${key}`);
  const known = new Set(rows.flatMap(row => Object.keys(row.settings.format.extensions)));
  for (const key of extensions)
    if (!known.has(key)) problems.push(`no reader row takes extensions.${key}`);
  const tracking = new Set([
    ...(rows.some(row => Object.keys(row.settings.remote).length) ? ['remote.<name>.fetch'] : []),
    ...rows.flatMap(row =>
      Object.values(row.settings.branch).flatMap(branch =>
        Object.keys(branch).map(key => `branch.<name>.${key}`),
      ),
    ),
  ]);
  for (const key of listed.tracking)
    if (!tracking.has(key)) problems.push(`no reader row takes ${key}`);
  return problems;
}

const PRIVATE_PARENT = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, '..', '..', 'tests', 'fixtures', 'private-parent-acl.json'),
    'utf8',
  ),
);

describe('Feature: whether an access list lets anyone else write a folder, held to the shared corpus', () => {
  for (const testCase of PRIVATE_PARENT.cases)
    it(`Scenario: Given the access list "${testCase.id}" when it is judged then it is private only when nobody else may write the folder`, () => {
      const user = testCase.user ?? PRIVATE_PARENT.user;
      assert.equal(shadow.privateDacl(testCase.sddl, user), testCase.private);
    });
});

describe('Feature: the allow-list of the strict reader, held to the shared corpus', () => {
  const source = fs.readFileSync(require.resolve('../lib/git-shadow.cjs'), 'utf8');

  it('Scenario: Given the allow-list when compared with the corpus then every key is listed and taken by a row', () => {
    assert.deepEqual(allowListProblems(allowListOf(source)), []);
  });

  it('Scenario: Given a key added to the allow-list without a corpus row when compared then it is reported', () => {
    const mutated = source.replace("  'filemode',\n", "  'filemode',\n  'fsmonitor',\n");
    assert.notEqual(mutated, source);
    const problems = allowListProblems(allowListOf(mutated));
    assert.ok(
      problems.some(problem => problem.includes('fsmonitor')),
      problems.join('\n'),
    );
  });
});

describe('Feature: the classification of a reviewed folder by lstat alone, held to the shared corpus', () => {
  for (const shape of CORPUS.shapes) {
    it(`Scenario: Given the folder shape "${shape.id}" when it is classified then kind and reason are the corpus`, async t => {
      const root = buildShape(folder, shape);
      if (root === null) return t.skip('this system cannot make so long a path');
      if (!root) return t.skip('symbolic links are unavailable on this system');
      const found = shadow.classify(fs.realpathSync(root));
      assert.deepEqual([found.kind, found.reason], [shape.kind, shape.reason]);
      if (shape.built) {
        fs.mkdirSync(path.join(folder, 'base'));
        const builder = shadow.createShadowBuilder({
          base: path.join(folder, 'base'),
          listIndex: NO_ENTRIES,
        });
        try {
          assert.notEqual(await builder.shadowFor(fs.realpathSync(root)), null);
        } finally {
          builder.close();
        }
      }
    });
  }

  it('Scenario: Given an admin folder inside the root whose commondir leads outside when classified then it is not served', () => {
    // The one layout git's own rule leaves open: a reviewed folder named worktrees inside another
    // repository's git folder, whose forged admin folder sits directly in it.
    const common = path.join(folder, 'store', '.git');
    const files = {
      HEAD: 'ref: refs/heads/main\n',
      'refs/heads/main': `${SHA1}\n`,
      'worktrees/.git': 'gitdir: wt\n',
      'worktrees/wt/gitdir': '../.git\n',
      'worktrees/wt/HEAD': 'ref: refs/heads/main\n',
      'worktrees/wt/commondir': '../..\n',
    };
    for (const [name, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(common, name)), { recursive: true });
      fs.writeFileSync(path.join(common, name), text);
    }
    fs.mkdirSync(path.join(common, 'objects'));
    const found = shadow.classify(fs.realpathSync(path.join(common, 'worktrees')));
    assert.deepEqual([found.kind, found.reason], ['not-served', 'gitfile-not-linked-worktree']);
  });

  it('Scenario: Given a root path with a control character when classified then it is not served', () => {
    const found = shadow.classify(path.join(path.sep, `x${String.fromCharCode(10)}y`));
    assert.deepEqual([found.kind, found.reason], ['not-served', 'control-character']);
  });
});

describe('Feature: the builder reads only the file lstat saw', () => {
  /** lstat of `file` answers for `instead` (as after a swap between the calls), for one scenario. */
  function lstatAnswers(t, file, instead) {
    const original = fs.lstatSync;
    t.mock.method(fs, 'lstatSync', (name, ...rest) =>
      original(name === file ? instead : name, ...rest),
    );
  }

  it('Scenario: Given HEAD swapped for another file between lstat and open when classified then HEAD is dropped', t => {
    const root = handMadeRepository(folder);
    const other = path.join(folder, 'other-head');
    fs.writeFileSync(other, 'ref: refs/heads/main\n');
    lstatAnswers(t, path.join(root, '.git', 'HEAD'), other);
    assert.deepEqual(
      [shadow.classify(root).kind, shadow.classify(root).reason],
      ['not-served', 'head'],
    );
  });

  it('Scenario: Given a loose ref swapped for another file between lstat and open when the refs are read then the ref is dropped', t => {
    const root = handMadeRepository(folder);
    const other = path.join(folder, 'other-ref');
    fs.writeFileSync(other, `${SHA1}\n`);
    lstatAnswers(t, path.join(root, '.git', 'refs', 'heads', 'main'), other);
    const refs = shadow.readLooseRefs(path.join(root, '.git', 'refs'));
    assert.deepEqual(Object.keys(refs), ['refs/tags/v1']);
  });

  it(
    'Scenario: Given HEAD a link that lstat reported as its target when classified then the open does not follow it',
    { skip: WINDOWS && 'O_NOFOLLOW is a flag of Linux and macOS' },
    t => {
      const root = handMadeRepository(folder);
      const head = path.join(root, '.git', 'HEAD');
      const target = path.join(folder, 'outside-head');
      fs.writeFileSync(target, 'ref: refs/heads/main\n');
      fs.rmSync(head);
      fs.symlinkSync(target, head);
      const original = fs.lstatSync;
      t.mock.method(fs, 'lstatSync', (name, ...rest) =>
        name === head ? fs.statSync(name, ...rest) : original(name, ...rest),
      );
      assert.equal(shadow.classify(root).reason, 'head');
    },
  );
});

/** A repository written by hand: what git init and one commit leave, minus the objects. */
function handMadeRepository(base) {
  const root = path.join(base, 'repo');
  const lines = Array.from(
    { length: 9000 },
    (_, n) => `${'0'.repeat(40)} ${SHA1} A <a@b> 1 +0000\tline ${n}\n`,
  ).join('');
  const files = {
    '.git/HEAD': 'ref: refs/heads/main\n',
    '.git/config':
      '[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n' +
      '[remote "origin"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[core]\n\tpager = tlmark\n',
    '.git/refs/heads/main': `${SHA1}\n`,
    '.git/refs/tags/v1': `${'b'.repeat(40)}\n`,
    '.git/packed-refs': `# pack-refs with: peeled \n${'c'.repeat(40)} refs/heads/old\n`,
    '.git/index': 'DIRC-made-up-index',
    '.git/info/exclude': '*.log\n',
    '.git/shallow': `${'d'.repeat(40)}\n`,
    '.git/ORIG_HEAD': `${SHA1}\n`,
    '.git/hooks/post-index-change': '#!/bin/sh\n',
    '.git/logs/HEAD': lines,
    'a.txt': 'alpha\n',
  };
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
  fs.mkdirSync(path.join(root, '.git', 'objects', 'info'), { recursive: true });
  fs.mkdirSync(path.join(root, '.git', 'objects', 'pack'));
  return fs.realpathSync(root);
}

function filesUnder(top) {
  return fs
    .readdirSync(top, { recursive: true })
    .map(String)
    .filter(name => fs.statSync(path.join(top, name)).isFile())
    .map(name => name.split(path.sep).join('/'))
    .sort();
}

/** Every folder and file of the repository gets an old time, so a change shows. */
function age(root) {
  for (const name of ['', ...fs.readdirSync(root, { recursive: true }).map(String)])
    fs.utimesSync(path.join(root, name), OLD, OLD);
}

/** Write a file the way git writes a ref: a lock file renamed over it. */
function replaceFile(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(`${file}.lock`, text);
  fs.renameSync(`${file}.lock`, file);
}

const CHANGES = {
  commit: root => {
    replaceFile(path.join(root, '.git', 'refs', 'heads', 'main'), `${'e'.repeat(40)}\n`);
    replaceFile(path.join(root, '.git', 'index'), 'DIRC-another-index');
  },
  'new-branch': root => replaceFile(path.join(root, '.git', 'refs', 'heads', 'topic'), `${SHA1}\n`),
  'update-ref-in-a-new-folder': root =>
    replaceFile(path.join(root, '.git', 'refs', 'notes', 'commits'), `${SHA1}\n`),
  delete: root => fs.unlinkSync(path.join(root, '.git', 'refs', 'tags', 'v1')),
  'pack-refs': root => {
    replaceFile(path.join(root, '.git', 'packed-refs'), `${SHA1} refs/heads/main\n`);
    fs.unlinkSync(path.join(root, '.git', 'refs', 'heads', 'main'));
  },
  checkout: root => replaceFile(path.join(root, '.git', 'HEAD'), 'ref: refs/heads/old\n'),
};

describe('Feature: generations of the tool own git directory', () => {
  let builder;
  beforeEach(() => {
    fs.mkdirSync(path.join(folder, 'shadow-parent'));
    builder = shadow.createShadowBuilder({
      base: path.join(folder, 'shadow-parent'),
      listIndex: NO_ENTRIES,
    });
  });
  afterEach(() => builder.close());

  it('Scenario: Given a served folder when a generation is built then it holds the checked copies and nothing else', async () => {
    const root = handMadeRepository(folder);
    const made = await builder.shadowFor(root);
    assert.equal(made.gitDir, made.generation.split(path.sep).join('/'));
    assert.ok(!made.gitDir.includes('\\'));
    assert.deepEqual(made.env, { GIT_DIR: made.gitDir, GIT_WORK_TREE: root });
    assert.ok(!shadow.inside(made.generation, root));
    assert.deepEqual(filesUnder(made.generation), [
      'HEAD',
      'ORIG_HEAD',
      'config',
      'index',
      'info/exclude',
      'logs/HEAD',
      'objects/info/alternates',
      'packed-refs',
      'shallow',
    ]);
    const config = fs.readFileSync(path.join(made.generation, 'config'), 'utf8');
    assert.ok(config.includes(`program = "${made.gitDir}/no-signature-program"`));
    assert.ok(!config.includes('pager') && config.includes('filemode = false'));
    assert.ok(config.includes('[remote "origin"]'));
    assert.equal(
      fs.readFileSync(path.join(made.generation, 'objects', 'info', 'alternates'), 'utf8'),
      `${path.join(root, '.git', 'objects').split(path.sep).join('/')}\n`,
    );
    assert.equal(
      fs.readFileSync(path.join(made.generation, 'packed-refs'), 'utf8'),
      `# pack-refs with: sorted \n${SHA1} refs/heads/main\n${'c'.repeat(40)} refs/heads/old\n` +
        `${'b'.repeat(40)} refs/tags/v1\n`,
    );
    const source = fs.statSync(path.join(root, '.git', 'index'));
    const copy = fs.statSync(path.join(made.generation, 'index'));
    assert.ok(copy.mtimeMs <= source.mtimeMs && source.mtimeMs - copy.mtimeMs < 1);
    const tail = fs.readFileSync(path.join(made.generation, 'logs', 'HEAD'));
    assert.ok(tail.length > 0 && tail.length <= shadow.LOG_TAIL);
    assert.ok(
      tail.toString().endsWith('line 8999\n') && tail.toString().startsWith('0'.repeat(40)),
    );
  });

  const contentsOf = generation =>
    Object.fromEntries(
      filesUnder(generation).map(name => [
        name,
        fs.readFileSync(path.join(generation, name), 'hex'),
      ]),
    );
  const tampers = {
    'config-appended': generation =>
      fs.appendFileSync(path.join(generation, 'config'), '[pretty]\n\tmine = format:TAMPERED-%h\n'),
    'same-size-head': generation => {
      const head = path.join(generation, 'HEAD');
      fs.writeFileSync(head, fs.readFileSync(head, 'utf8').replace('main', 'evil'));
    },
    'attributes-added': generation =>
      fs.writeFileSync(path.join(generation, 'info', 'attributes'), '* diff=tampered\n'),
    'hooks-folder-added': generation => fs.mkdirSync(path.join(generation, 'hooks')),
    'config-worktree-added': generation =>
      fs.writeFileSync(path.join(generation, 'config.worktree'), '[core]\n\tbare = true\n'),
    'file-removed': generation => fs.rmSync(path.join(generation, 'packed-refs')),
  };
  for (const [tamper, apply] of Object.entries(tampers)) {
    it(`Scenario: Given a generation changed after its build (${tamper}) when asked again then it is built again as it was`, async () => {
      const root = handMadeRepository(folder);
      const first = await builder.shadowFor(root);
      const before = contentsOf(first.generation);
      apply(first.generation);
      const again = await builder.shadowFor(root);
      assert.deepEqual(contentsOf(again.generation), before);
      assert.ok(!fs.existsSync(path.join(again.generation, 'hooks')));
    });
  }

  // The record is taken before any git starts, from the bytes the builder wrote; git reads the
  // generation's configuration while it lists the index, so a change in that time is refused.
  const FSMONITOR = '[core]\n\tfsmonitor = tlmark-fsmonitor\n';
  it('Scenario: Given a file of the generation changed while git lists its index when the build ends then it is never handed out', async () => {
    const root = handMadeRepository(folder);
    fs.mkdirSync(path.join(folder, 'listing-parent'));
    const made = shadow.createShadowBuilder({
      base: path.join(folder, 'listing-parent'),
      listIndex: async generation => {
        fs.appendFileSync(path.join(generation, 'config'), FSMONITOR);
        return Buffer.alloc(0);
      },
    });
    try {
      await assert.rejects(made.shadowFor(root), shadow.NotServed);
      assert.deepEqual(fs.readdirSync(made.base), ['held']);
    } finally {
      made.close();
    }
  });

  it("Scenario: Given a file changed between the builder's write and its record when the build ends then it is never handed out", async t => {
    const root = handMadeRepository(folder);
    const real = shadow.buildGeneration;
    t.mock.method(shadow, 'buildGeneration', (...args) => {
      real(...args);
      fs.appendFileSync(path.join(args[2], 'config'), FSMONITOR);
    });
    await assert.rejects(builder.shadowFor(root), shadow.NotServed);
    t.mock.restoreAll();
    const again = await builder.shadowFor(root);
    assert.ok(
      !fs.readFileSync(path.join(again.generation, 'config'), 'utf8').includes('fsmonitor'),
    );
  });

  it('Scenario: Given an unchanged generation when asked again then it is handed out without a build', async t => {
    const root = handMadeRepository(folder);
    const first = await builder.shadowFor(root);
    t.mock.method(shadow, 'buildGeneration', () => assert.fail('built'));
    assert.deepEqual(await builder.shadowFor(root), first);
  });

  // An index of a few MiB: the record of each file covers all of it, past the first MiB.
  const largeIndex = root => {
    const index = path.join(root, '.git', 'index');
    fs.writeFileSync(index, Buffer.alloc(3 * 1024 * 1024 + 17, 0x61));
    fs.utimesSync(index, OLD, OLD);
  };

  it('Scenario: Given a generation whose index of more than 3 MiB is changed in its last byte when asked again then it is built again as it was', async () => {
    const root = handMadeRepository(folder);
    largeIndex(root);
    const first = await builder.shadowFor(root);
    const index = path.join(first.generation, 'index');
    const before = fs.readFileSync(index);
    const descriptor = fs.openSync(index, 'r+');
    fs.writeSync(descriptor, Buffer.from('b'), 0, 1, before.length - 1);
    fs.closeSync(descriptor);
    const again = await builder.shadowFor(root);
    assert.deepEqual(fs.readFileSync(path.join(again.generation, 'index')), before);
  });

  it('Scenario: Given an unchanged generation with an index of more than 3 MiB when asked again then no file of it is read whole', async t => {
    const root = handMadeRepository(folder);
    largeIndex(root);
    const first = await builder.shadowFor(root);
    const read = fs.readFileSync;
    t.mock.method(fs, 'readFileSync', (file, ...rest) => {
      assert.ok(!shadow.inside(path.resolve(String(file)), first.generation), String(file));
      return read(file, ...rest);
    });
    assert.deepEqual(await builder.shadowFor(root), first);
  });

  it('Scenario: Given an unchanged generation with an index of more than 3 MiB when asked again then it is handed out without a build', async t => {
    const root = handMadeRepository(folder);
    largeIndex(root);
    const first = await builder.shadowFor(root);
    t.mock.method(shadow, 'buildGeneration', () => assert.fail('built'));
    assert.deepEqual(await builder.shadowFor(root), first);
  });

  const parentOf = () => path.join(folder, 'protected-parent');
  const protectedBuilder = (protect, parent = parentOf()) => {
    fs.mkdirSync(parentOf(), { recursive: true });
    return shadow.createShadowBuilder({
      base: parent,
      listIndex: NO_ENTRIES,
      protectFolder: protect,
      // The grant is a stand-in here, so its read-back is too (the scenarios below read it).
      ownerOnly: () => true,
      windows: true,
    });
  };

  // The grant is given the path mkdtemp returned, in the parent's spelling (on GitHub's Windows
  // runner the 8.3 name C:\Users\RUNNER~1\..., CI run 47473613699), and made.base is its native real
  // path (C:\Users\runneradmin\...): the folders are compared by their real paths.
  // While the grant runs, the builder holds the base pinned on Windows (no other program can list or
  // move it), so there the names the builder writes are looked for one by one.
  const contents = base => {
    if (!WINDOWS) return fs.readdirSync(base);
    assert.throws(() => fs.readdirSync(base), { code: 'EBUSY' });
    return ['held', 'access-list'].filter(name => fs.existsSync(path.join(base, name)));
  };
  const otherSpelling = ' and the parent spelled otherwise than its real path, as an 8.3 name is';
  for (const spelling of ['', otherSpelling])
    it(
      `Scenario: Given Windows${spelling} when the base is made then it gets the owner-only access list once, before anything is written in it`,
      { skip: spelling !== '' && !WINDOWS ? 'two spellings of one folder on Windows only' : false },
      async () => {
        const root = handMadeRepository(folder);
        const seen = [];
        const parent = spelling ? parentOf().toUpperCase() : parentOf();
        const made = protectedBuilder(base => seen.push([base, contents(base)]), parent);
        try {
          const first = await made.shadowFor(root);
          await made.shadowFor(root);
          const real = seen.map(([base, names]) => [fs.realpathSync.native(base), names]);
          assert.deepEqual(real, [[made.base, []]]);
          assert.ok(shadow.inside(first.generation, made.base));
        } finally {
          made.close();
        }
      },
    );

  const failures = {
    'the grant fails': () => {
      throw new Error('icacls failed');
    },
    'a file is planted before the grant': base => fs.writeFileSync(path.join(base, 'config'), 'x'),
    'the folder is swapped before the grant': base => {
      fs.renameSync(base, `${base}-moved`);
      fs.mkdirSync(base);
    },
  };
  for (const [failure, protect] of Object.entries(failures))
    it(`Scenario: Given Windows and ${failure} when the base is made then no generation is built and the base is removed`, async () => {
      const root = handMadeRepository(folder);
      const made = protectedBuilder(protect);
      try {
        await assert.rejects(made.shadowFor(root));
        const left = fs.readdirSync(parentOf()).filter(name => !name.endsWith('-moved'));
        assert.deepEqual(left, []);
      } finally {
        made.close();
      }
    });

  // The base is read back after its making, never trusted from mkdtemp or the grant: here mkdtemp's
  // stand-in makes a plain folder (on Windows one that inherits its parent's entries, read back with
  // the real icacls /save; on Linux and macOS one open to others) and the grant does nothing.
  it('Scenario: Given a base folder another principal may use when the base is made then it is refused and removed', async t => {
    const root = handMadeRepository(folder);
    fs.mkdirSync(parentOf(), { recursive: true });
    t.mock.method(fs, 'mkdtempSync', prefix => {
      const made = `${prefix}plain`;
      fs.mkdirSync(made);
      if (!WINDOWS) fs.chmodSync(made, 0o755);
      return made;
    });
    const made = shadow.createShadowBuilder({
      base: parentOf(),
      listIndex: NO_ENTRIES,
      protectFolder: () => {},
    });
    try {
      await assert.rejects(made.shadowFor(root), shadow.NotServed);
      assert.deepEqual(fs.readdirSync(parentOf()), []);
    } finally {
      made.close();
    }
  });

  it(
    'Scenario: Given Windows when the base is made with the real grant then its access list read back is the owner-only one and it serves',
    { skip: !WINDOWS && 'an access list of Windows' },
    async () => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      const made = shadow.createShadowBuilder({ base: parentOf(), listIndex: NO_ENTRIES });
      try {
        const first = await made.shadowFor(root);
        assert.ok(shadow.inside(first.generation, made.base));
      } finally {
        made.close();
      }
    },
  );

  // GitHub's Windows runner gives every folder made in its TEMP explicit copies of its parent's
  // entries, none marked inherited, which icacls /inheritance:r keeps and /grant:r replaces only for
  // the three SIDs it names (CI run 47473613699: the runner's own account stayed, and every base was
  // refused). The grant's /reset removes them first. The stand-in for mkdtemp makes that state with
  // icacls /inheritance:d (the one test-only icacls form the process guard allows); the builder's
  // own grant and read-back are real.
  it(
    "Scenario: Given Windows and a base whose entries are explicit copies of its parent's, as on GitHub's Windows runner, when the base is made with the real grant then the read-back sees the owner-only list and it serves",
    { skip: !WINDOWS && 'an access list of Windows' },
    async t => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      t.mock.method(fs, 'mkdtempSync', prefix => {
        const made = `${prefix}explicit`;
        fs.mkdirSync(made);
        icacls(made, [made, '/inheritance:d']);
        const before = accessList(made);
        assert.ok(explicitForeignEntry(before), before);
        return made;
      });
      const made = shadow.createShadowBuilder({ base: parentOf(), listIndex: NO_ENTRIES });
      try {
        const first = await made.shadowFor(root);
        assert.ok(shadow.inside(first.generation, made.base));
        assert.equal(explicitForeignEntry(accessList(made.base)), false);
      } finally {
        made.close();
      }
    },
  );

  // Another account that TEMP lets rename entries could swap the folder mkdtemp made for a link to
  // a protected folder of this user's (another builder's base) while icacls starts. The builder
  // holds that folder pinned from before the grant, so the swap fails; and each icacls call of the
  // grant acts on the entry the path names, never on the folder a link leads to (a /reset there
  // would open that folder to its parent's entries). icacls never follows a junction, but it
  // follows a symbolic link to a folder unless /L closes the call (measured). The other folder
  // holds explicit entries the grant keeps and a /reset would remove.
  const OWNER_ONLY_GRANT = [
    '/inheritance:r',
    '/grant:r',
    '*S-1-5-18:(OI)(CI)F',
    '*S-1-5-32-544:(OI)(CI)F',
    '*S-1-3-4:(OI)(CI)F',
  ];
  // Another protected folder of this user's with explicit entries, and its list; null when this
  // account may not make a link of the kind.
  const otherProtected = kind => {
    const other = path.join(folder, 'other-base');
    fs.mkdirSync(other);
    try {
      fs.symlinkSync(other, path.join(folder, 'link-probe'), kind);
    } catch (error) {
      if (error.code !== 'EPERM') throw error;
      return null;
    }
    icacls(other, [other, '/inheritance:d']);
    icacls(other, [other, ...OWNER_ONLY_GRANT, '/L']);
    const before = accessList(other);
    assert.ok(explicitForeignEntry(before), before);
    return { other, before };
  };
  for (const [kind, label] of [
    ['junction', 'a junction'],
    ['dir', 'a symbolic link'],
  ])
    it(
      `Scenario: Given Windows and ${label} to another protected folder when the real grant is given to the link then that folder's access list is unchanged`,
      { skip: !WINDOWS && 'an access list of Windows' },
      async t => {
        const protectedFolder = otherProtected(kind);
        if (protectedFolder === null) {
          t.skip('this account may not make a symbolic link');
          return;
        }
        const { other, before } = protectedFolder;
        const link = path.join(folder, 'swapped-base');
        fs.symlinkSync(other, link, kind);
        shadow.protectFolder(link);
        assert.equal(accessList(other), before);
        assert.deepEqual(fs.readdirSync(other), []);
      },
    );

  it(
    'Scenario: Given Windows and another account that tries to swap the folder mkdtemp made for a junction to another protected folder before the real grant when the base is made then the swap fails, that folder is unchanged and the base is the folder mkdtemp made',
    { skip: !WINDOWS && 'an access list of Windows' },
    async () => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      const { other, before } = otherProtected('junction');
      const attempts = [];
      let protectedBase = null;
      const made = shadow.createShadowBuilder({
        base: parentOf(),
        listIndex: NO_ENTRIES,
        protectFolder: base => {
          try {
            fs.rmdirSync(base);
            fs.symlinkSync(other, base, 'junction');
            attempts.push('swapped');
          } catch (error) {
            attempts.push(error.code);
          }
          protectedBase = base;
          shadow.protectFolder(base);
        },
      });
      try {
        await made.shadowFor(root);
        assert.deepEqual(attempts, ['EBUSY']);
        assert.equal(fs.realpathSync.native(protectedBase), made.base);
        assert.equal(accessList(other), before);
        assert.deepEqual(fs.readdirSync(other), []);
      } finally {
        made.close();
      }
    },
  );

  // The read-back must read the folder mkdtemp made: before the builder holds its file there,
  // another account that may rename entries of TEMP could put a link or another folder in its
  // place for the read alone and the folder mkdtemp made back afterwards (same file number).
  it('Scenario: Given the base being made when its access list is read back then the builder already holds its file in it, so on Windows the folder cannot be swapped meanwhile', async () => {
    const root = handMadeRepository(folder);
    fs.mkdirSync(parentOf(), { recursive: true });
    const seen = [];
    const made = shadow.createShadowBuilder({
      base: parentOf(),
      listIndex: NO_ENTRIES,
      protectFolder: () => {},
      ownerOnly: base => {
        seen.push(fs.readdirSync(base));
        if (WINDOWS) assert.throws(() => fs.renameSync(base, `${base}-moved`), { code: 'EPERM' });
        return true;
      },
      windows: true,
    });
    try {
      await made.shadowFor(root);
      assert.deepEqual(seen, [['held']]);
    } finally {
      made.close();
    }
  });

  // Holding the file proves nothing unless it was opened in the folder mkdtemp made: another
  // account that TEMP lets rename entries could rename that folder away for the held file's open
  // alone, put a junction to a folder of its own in its place, and put the folder back afterwards.
  // The held file would then pin that account's folder, and the folder mkdtemp made could be
  // swapped again for every later path read (the review of a1f684b). The stand-in for that account
  // wraps fs.openSync around the held file's open; the grant and the read-back are real.
  it(
    "Scenario: Given Windows and another account that puts a junction to its own folder in the base's place for the held file's open when the base is made then the folder cannot be moved and the held file is in the folder mkdtemp made",
    { skip: !WINDOWS && 'a junction and the sharing of an open folder of Windows' },
    async t => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      const theirs = path.join(folder, 'their-folder');
      fs.mkdirSync(theirs);
      const open = fs.openSync;
      const attempts = [];
      t.mock.method(fs, 'openSync', (file, ...rest) => {
        if (path.basename(String(file)) !== 'held') return open(file, ...rest);
        const base = path.dirname(String(file));
        try {
          fs.renameSync(base, `${base}-away`);
        } catch (error) {
          attempts.push(error.code);
          return open(file, ...rest);
        }
        fs.symlinkSync(theirs, base, 'junction');
        try {
          return open(file, ...rest);
        } finally {
          fs.unlinkSync(base);
          fs.renameSync(`${base}-away`, base);
          attempts.push('moved');
        }
      });
      const made = shadow.createShadowBuilder({ base: parentOf(), listIndex: NO_ENTRIES });
      try {
        await made.shadowFor(root);
        assert.deepEqual(attempts, ['EBUSY']);
        assert.deepEqual(fs.readdirSync(theirs), []);
        assert.ok(fs.readdirSync(made.base).includes('held'));
      } finally {
        made.close();
      }
    },
  );

  // Another account that TEMP grants Modify can open the folder mkdtemp made for its attributes
  // alone before the grant, which no share mode guards (the pin included), and keep that handle
  // after it. Through it the account can turn the still empty folder into a junction to a folder
  // of its own and back (FSCTL_SET_REPARSE_POINT; the file number stays): for the held file's open,
  // so the held file lies in its folder, and for the listing, so the listing shows that folder's
  // held file (the review of 4ac737b). Node cannot set a reparse point, so the stand-in for that
  // account gives the two calls what the junction would; the folder mkdtemp made, the grant and the
  // read-back are real.
  it(
    "Scenario: Given Windows and another account that turns the empty base into a junction to its own folder for the held file's open and the listing when the base is made then it is refused and nothing of the builder's is left",
    {
      skip:
        !WINDOWS && 'a junction and the renaming of a folder that holds an open file of Windows',
    },
    async t => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      const theirs = path.join(folder, 'their-folder');
      fs.mkdirSync(theirs);
      const open = fs.openSync;
      const list = fs.readdirSync;
      let base = null;
      t.mock.method(fs, 'openSync', (file, ...rest) => {
        if (path.basename(String(file)) !== 'held') return open(file, ...rest);
        base = path.dirname(String(file));
        return open(path.join(theirs, 'held'), ...rest);
      });
      t.mock.method(fs, 'readdirSync', (file, ...rest) =>
        base !== null && String(file) === base ? list(theirs, ...rest) : list(file, ...rest),
      );
      const made = shadow.createShadowBuilder({ base: parentOf(), listIndex: NO_ENTRIES });
      try {
        await assert.rejects(made.shadowFor(root), { name: 'NotServed', reason: 'base' });
        assert.deepEqual(list(theirs), ['held']);
        assert.deepEqual(list(parentOf()), []);
      } finally {
        made.close();
      }
    },
  );

  // The second review of part 7: a proof made by renaming the base needs the pin closed, and in
  // the moment between the pin's close and the rename another account that TEMP lets delete entries
  // could swap in a folder of its own that holds an open file (or, perhaps, hold a named stream of
  // the base open), so that the rename fails with EPERM although the held file lies in its folder.
  // The stand-in gives the held file's open and the listing what the junction would, and makes a
  // rename of the base fail with EPERM; the folder mkdtemp made, the grant and the read-back are
  // real.
  const renameFailsWithEperm = (t, base) => {
    const rename = fs.renameSync;
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (base() !== null && String(from) === base())
        throw Object.assign(new Error('EPERM: operation not permitted'), { code: 'EPERM' });
      return rename(from, to);
    });
  };
  it(
    "Scenario: Given Windows and another account that sends the held file's open and the listing into its own folder and makes a rename of the base fail with EPERM when the base is made then it is refused and nothing of the builder's is left",
    { skip: !WINDOWS && 'a junction and the sharing of an open folder of Windows' },
    async t => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      const theirs = path.join(folder, 'their-folder');
      fs.mkdirSync(theirs);
      const open = fs.openSync;
      const list = fs.readdirSync;
      let base = null;
      t.mock.method(fs, 'openSync', (file, ...rest) => {
        if (path.basename(String(file)) !== 'held') return open(file, ...rest);
        base = path.dirname(String(file));
        return open(path.join(theirs, 'held'), ...rest);
      });
      t.mock.method(fs, 'readdirSync', (file, ...rest) =>
        base !== null && String(file) === base ? list(theirs, ...rest) : list(file, ...rest),
      );
      renameFailsWithEperm(t, () => base);
      const made = shadow.createShadowBuilder({ base: parentOf(), listIndex: NO_ENTRIES });
      try {
        await assert.rejects(made.shadowFor(root), { name: 'NotServed', reason: 'base' });
        assert.deepEqual(list(theirs), ['held']);
        assert.deepEqual(list(parentOf()), []);
      } finally {
        made.close();
      }
    },
  );

  // The junction may still be in place when the builder asks where its held file lies: the native
  // real path then names that account's folder. The stand-in answers for the held file's path what
  // the junction would.
  it(
    "Scenario: Given Windows and another account whose junction still sends the base to its own folder when the builder reads the held file's real path when the base is made then it is refused",
    { skip: !WINDOWS && 'a junction and the sharing of an open folder of Windows' },
    async t => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      const theirs = path.join(folder, 'their-folder');
      fs.mkdirSync(theirs);
      const open = fs.openSync;
      const list = fs.readdirSync;
      const real = fs.realpathSync.native;
      let base = null;
      t.mock.method(fs, 'openSync', (file, ...rest) => {
        if (path.basename(String(file)) !== 'held') return open(file, ...rest);
        base = path.dirname(String(file));
        return open(path.join(theirs, 'held'), ...rest);
      });
      t.mock.method(fs, 'readdirSync', (file, ...rest) =>
        base !== null && String(file) === base ? list(theirs, ...rest) : list(file, ...rest),
      );
      t.mock.method(fs.realpathSync, 'native', (file, ...rest) =>
        base !== null && String(file) === path.join(base, 'held')
          ? real(path.join(theirs, 'held'), ...rest)
          : real(file, ...rest),
      );
      renameFailsWithEperm(t, () => base);
      const made = shadow.createShadowBuilder({ base: parentOf(), listIndex: NO_ENTRIES });
      try {
        await assert.rejects(made.shadowFor(root), { name: 'NotServed', reason: 'base' });
        assert.deepEqual(list(parentOf()), []);
      } finally {
        made.close();
      }
    },
  );

  // A file named held in the base proves nothing unless it is the file the builder holds open: the
  // stand-in leaves a file of that name in the base while the builder's own held file lies in that
  // account's folder.
  it(
    "Scenario: Given Windows and a file named held in the base that is not the builder's open file when the base is made then it is refused and nothing of the builder's is left",
    { skip: !WINDOWS && 'a junction and the sharing of an open folder of Windows' },
    async t => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      const theirs = path.join(folder, 'their-folder');
      fs.mkdirSync(theirs);
      const open = fs.openSync;
      let base = null;
      t.mock.method(fs, 'openSync', (file, ...rest) => {
        if (path.basename(String(file)) !== 'held') return open(file, ...rest);
        base = path.dirname(String(file));
        fs.closeSync(open(file, 'wx'));
        return open(path.join(theirs, 'held'), ...rest);
      });
      renameFailsWithEperm(t, () => base);
      const made = shadow.createShadowBuilder({ base: parentOf(), listIndex: NO_ENTRIES });
      try {
        await assert.rejects(made.shadowFor(root), { name: 'NotServed', reason: 'base' });
        assert.deepEqual(fs.readdirSync(parentOf()), []);
      } finally {
        made.close();
      }
    },
  );

  // So that nobody can swap the base between the proof and the pin's close, the builder asks where
  // its held file lies while its pin is still open (nobody can then open the base to rename it), and
  // never renames the base: a sharing violation another account causes cannot refuse an honest
  // base.
  it(
    'Scenario: Given Windows when the base is made then the held file is proved in it while the pin is open and the base is never renamed',
    { skip: !WINDOWS && 'the sharing of an open folder of Windows' },
    async t => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      const real = fs.realpathSync.native;
      const rename = fs.renameSync;
      const pinned = [];
      const renamed = [];
      t.mock.method(fs.realpathSync, 'native', (file, ...rest) => {
        if (path.basename(String(file)) === 'held') {
          try {
            fs.closeSync(
              fs.openSync(path.dirname(String(file)), fs.constants.O_RDONLY | 0x10000000),
            );
            pinned.push('opened');
          } catch (error) {
            pinned.push(error.code);
          }
        }
        return real(file, ...rest);
      });
      t.mock.method(fs, 'renameSync', (from, to) => {
        if (path.dirname(String(from)) === parentOf()) renamed.push(String(from));
        return rename(from, to);
      });
      const made = shadow.createShadowBuilder({ base: parentOf(), listIndex: NO_ENTRIES });
      try {
        await made.shadowFor(root);
        assert.deepEqual(pinned, ['EBUSY']);
        assert.deepEqual(renamed, []);
        assert.deepEqual(fs.readdirSync(made.base).includes('held'), true);
      } finally {
        made.close();
      }
    },
  );

  it('Scenario: Given Linux or macOS when the base is made then no access list is set (mkdtemp makes it 0700)', async () => {
    const root = handMadeRepository(folder);
    fs.mkdirSync(parentOf(), { recursive: true });
    const made = shadow.createShadowBuilder({
      base: parentOf(),
      listIndex: NO_ENTRIES,
      protectFolder: () => assert.fail('protected'),
      ownerOnly: () => true,
      windows: false,
    });
    try {
      assert.notEqual(await made.shadowFor(root), null);
    } finally {
      made.close();
    }
  });

  for (const windows of [true, false])
    it(`Scenario: Given the folder mkdtemp made swapped for a link before the builder looked (${windows ? 'Windows' : 'Linux or macOS'}) when the base is made then it is refused and nothing is written through it`, async t => {
      const root = handMadeRepository(folder);
      fs.mkdirSync(parentOf(), { recursive: true });
      const elsewhere = path.join(folder, 'elsewhere');
      fs.mkdirSync(elsewhere);
      fs.writeFileSync(path.join(elsewhere, 'keep.txt'), 'kept');
      t.mock.method(fs, 'mkdtempSync', prefix => {
        const made = `${prefix}swapped`;
        makeLink(made, elsewhere, 'dir');
        return made;
      });
      const made = shadow.createShadowBuilder({
        base: parentOf(),
        listIndex: NO_ENTRIES,
        protectFolder: () => {},
        windows,
      });
      try {
        await assert.rejects(made.shadowFor(root), shadow.NotServed);
        assert.deepEqual(fs.readdirSync(elsewhere), ['keep.txt']);
      } finally {
        made.close();
      }
    });

  it('Scenario: Given the base replaced by another folder after a build when asked again then the outside refusal answers and nothing is built there', async t => {
    const root = handMadeRepository(folder);
    await builder.shadowFor(root);
    const base = builder.base;
    const other = path.join(folder, 'another-folder');
    fs.mkdirSync(other);
    const lstat = fs.lstatSync;
    t.mock.method(fs, 'lstatSync', (file, ...rest) =>
      lstat(normcaseOf(String(file)) === normcaseOf(base) ? other : file, ...rest),
    );
    await assert.rejects(builder.shadowFor(root), shadow.NotServed);
    age(root);
    replaceFile(path.join(root, '.git', 'refs', 'heads', 'changed'), `${SHA1}\n`);
    await assert.rejects(builder.shadowFor(root), shadow.NotServed);
    assert.deepEqual(fs.readdirSync(other), []);
  });

  it(
    'Scenario: Given the base renamed and a folder made in its place when asked again then the outside refusal answers and the new folder stays empty',
    { skip: WINDOWS && 'on Windows the builder holds a file in the base, so no rename' },
    async () => {
      const root = handMadeRepository(folder);
      await builder.shadowFor(root);
      const base = builder.base;
      fs.renameSync(base, `${base}-moved`);
      fs.mkdirSync(base);
      try {
        await assert.rejects(builder.shadowFor(root), shadow.NotServed);
        assert.deepEqual(fs.readdirSync(base), []);
      } finally {
        fs.rmdirSync(base);
        fs.renameSync(`${base}-moved`, base);
      }
    },
  );

  it(
    'Scenario: Given a builder that made its base when the base or the folder above it is renamed then Windows refuses until the builder closes',
    { skip: !WINDOWS && 'Windows refuses to rename a folder that holds an open file' },
    async () => {
      const root = handMadeRepository(folder);
      await builder.shadowFor(root);
      const base = builder.base;
      const parent = path.dirname(base);
      for (const each of [base, parent])
        assert.throws(() => fs.renameSync(each, `${each}-moved`), { code: 'EPERM' });
      assert.notEqual(await builder.shadowFor(root), null);
      builder.close();
      assert.ok(!fs.existsSync(base));
      fs.renameSync(parent, `${parent}-moved`);
      fs.renameSync(`${parent}-moved`, parent);
    },
  );

  for (const name of ['info/exclude', 'shallow', 'ORIG_HEAD', 'logs/HEAD']) {
    it(`Scenario: Given ${name} as a link when a generation is built then it is absent`, async t => {
      const root = handMadeRepository(folder);
      const outside = path.join(folder, 'outside-file');
      fs.writeFileSync(outside, 'OUTSIDE-TOKEN\n');
      fs.unlinkSync(path.join(root, '.git', name));
      if (!makeLink(path.join(root, '.git', name), outside, 'file'))
        return t.skip('symbolic links are unavailable on this system');
      const made = await builder.shadowFor(root);
      assert.ok(!fs.existsSync(path.join(made.generation, name)));
      for (const file of filesUnder(made.generation))
        assert.ok(
          !fs.readFileSync(path.join(made.generation, file), 'utf8').includes('OUTSIDE-TOKEN'),
        );
    });
  }

  for (const [where, name] of [
    ['logs', 'HEAD'],
    ['info', 'exclude'],
  ]) {
    it(`Scenario: Given the folder ${where} of ${where}/${name} as a link when a generation is built then the file is absent`, async t => {
      const root = handMadeRepository(folder);
      const outside = path.join(folder, 'outside-folder');
      fs.mkdirSync(outside);
      fs.writeFileSync(path.join(outside, name), 'OUTSIDE-TOKEN\n');
      fs.rmSync(path.join(root, '.git', where), { recursive: true });
      if (!makeLink(path.join(root, '.git', where), outside, 'dir'))
        return t.skip('symbolic links are unavailable on this system');
      const made = await builder.shadowFor(root);
      assert.ok(!fs.existsSync(path.join(made.generation, where, name)));
      for (const file of filesUnder(made.generation))
        assert.ok(
          !fs.readFileSync(path.join(made.generation, file), 'utf8').includes('OUTSIDE-TOKEN'),
        );
    });
  }

  it('Scenario: Given a link inside refs when a generation is built then the folder is not served', async t => {
    const root = handMadeRepository(folder);
    fs.writeFileSync(path.join(folder, 'outside-ref'), `${SHA1}\n`);
    if (
      !makeLink(
        path.join(root, '.git', 'refs', 'heads', 'linked'),
        path.join(folder, 'outside-ref'),
        'file',
      )
    )
      return t.skip('symbolic links are unavailable on this system');
    await assert.rejects(builder.shadowFor(root), { name: 'NotServed', reason: 'refs' });
  });

  it('Scenario: Given a folder link inside refs when a generation is built then the folder is not served', async () => {
    const root = handMadeRepository(folder);
    fs.mkdirSync(path.join(folder, 'outside-refs'));
    fs.writeFileSync(path.join(folder, 'outside-refs', 'x'), `${SHA1}\n`);
    assert.ok(
      makeLink(
        path.join(root, '.git', 'refs', 'heads', 'linked'),
        path.join(folder, 'outside-refs'),
        'dir',
      ),
    );
    await assert.rejects(builder.shadowFor(root), { name: 'NotServed', reason: 'refs' });
  });

  it('Scenario: Given a folder without git data or not served when asked then null or the reason', async () => {
    fs.mkdirSync(path.join(folder, 'plain'));
    assert.equal(await builder.shadowFor(path.join(folder, 'plain')), null);
    const root = handMadeRepository(folder);
    fs.writeFileSync(path.join(root, '.git', 'config'), '[core]\n\trepositoryformatversion = 2\n');
    await assert.rejects(builder.shadowFor(root), { name: 'NotServed', reason: 'format-version' });
  });

  for (const [where, kind] of [
    ['objects/ab', 'dir'],
    ['objects/pack/pack-1.pack', 'file'],
    ['objects/ab/cdef', 'file'],
    ['objects/info/commit-graphs', 'dir'],
  ]) {
    it(`Scenario: Given a link at ${where} when a generation is built then the folder is not served`, async t => {
      const root = handMadeRepository(folder);
      const sibling = path.join(folder, 'sibling-store');
      fs.mkdirSync(path.join(sibling, 'ab'), { recursive: true });
      fs.writeFileSync(path.join(sibling, 'blob'), 'sibling object\n');
      const place = path.join(root, '.git', ...where.split('/'));
      fs.mkdirSync(path.dirname(place), { recursive: true });
      const target = kind === 'dir' ? path.join(sibling, 'ab') : path.join(sibling, 'blob');
      if (!makeLink(place, target, kind)) return t.skip('symbolic links are unavailable here');
      await assert.rejects(builder.shadowFor(root), { name: 'NotServed', reason: 'objects' });
    });
  }

  it('Scenario: Given an index name that starts with a byte-order mark below a link leading outside when a generation is built then it is not served', async t => {
    // The name keeps its U+FEFF in both runtimes, so the folder looked at is the link itself.
    const root = handMadeRepository(folder);
    const linked = `${String.fromCharCode(0xfeff)}l`;
    const outside = path.join(folder, 'outside-folder');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'secret.txt'), 'secret\n');
    if (!makeLink(path.join(root, linked), outside, 'dir'))
      return t.skip('symbolic links are unavailable here');
    const listing = Buffer.concat([
      Buffer.from(`100644 ${'a'.repeat(40)} 0\t`),
      Buffer.from(`${linked}/secret.txt`, 'utf8'),
      Buffer.alloc(1),
    ]);
    fs.mkdirSync(path.join(folder, 'shadow-parent-listing'));
    const withListing = shadow.createShadowBuilder({
      base: path.join(folder, 'shadow-parent-listing'),
      listIndex: async () => listing,
    });
    try {
      await assert.rejects(withListing.shadowFor(root), {
        name: 'NotServed',
        reason: 'index-link',
      });
    } finally {
      withListing.close();
    }
  });

  it('Scenario: Given plain folders and files in the object store when a generation is built then it is served', async () => {
    const root = handMadeRepository(folder);
    fs.mkdirSync(path.join(root, '.git', 'objects', 'ab'));
    fs.writeFileSync(path.join(root, '.git', 'objects', 'ab', 'cdef'), 'x');
    fs.writeFileSync(path.join(root, '.git', 'objects', 'pack', 'pack-1.pack'), 'PACK');
    assert.notEqual(await builder.shadowFor(root), null);
  });

  it('Scenario: Given a base inside the reviewed folder when asked then it is not served', async () => {
    const root = handMadeRepository(folder);
    const insideRoot = shadow.createShadowBuilder({ base: root, listIndex: NO_ENTRIES });
    try {
      await assert.rejects(insideRoot.shadowFor(root), { reason: 'shadow-inside-root' });
    } finally {
      insideRoot.close();
    }
  });

  it('Scenario: Given a base in a sibling folder whose name starts with the reviewed folder name when asked then it is served', async () => {
    const root = handMadeRepository(folder);
    fs.mkdirSync(`${root}-shadow`);
    const beside = shadow.createShadowBuilder({ base: `${root}-shadow`, listIndex: NO_ENTRIES });
    try {
      const made = await beside.shadowFor(root);
      // The generation is spelled from the base's native real path (long names), while root comes
      // from fs.realpathSync, which keeps an 8.3 short name (C:\Users\RUNNER~1 on GitHub's runner).
      const besideReal = fs.realpathSync.native(`${root}-shadow`);
      assert.ok(normcaseOf(made.generation).startsWith(normcaseOf(besideReal) + path.sep));
    } finally {
      beside.close();
    }
  });

  it('Scenario: Given a reviewed folder spelled through a link to a folder outside the base when asked then it is served', async t => {
    const root = handMadeRepository(folder);
    const alias = path.join(folder, 'alias');
    if (!makeLink(alias, root, 'dir')) return t.skip('symbolic links are unavailable here');
    const made = await builder.shadowFor(alias);
    assert.equal(made.workTree, alias);
  });

  // A link gives one folder a second spelling, as an 8.3 short name does on a volume that makes
  // them (GitHub's Windows runner: C:\Users\RUNNER~1); the base is spelled by its native real path.
  it('Scenario: Given a reviewed folder spelled through a link that holds the base when asked then it is not served', async t => {
    const root = handMadeRepository(path.join(folder, 'real'));
    const alias = path.join(folder, 'alias');
    if (!makeLink(alias, root, 'dir')) return t.skip('symbolic links are unavailable here');
    const insideRoot = shadow.createShadowBuilder({ base: root, listIndex: NO_ENTRIES });
    try {
      await assert.rejects(insideRoot.shadowFor(alias), { reason: 'shadow-inside-root' });
    } finally {
      insideRoot.close();
    }
  });

  it('Scenario: Given a reviewed folder inside the base spelled through a link when asked then it is not served', async t => {
    const base = builder.base;
    handMadeRepository(base);
    const alias = path.join(folder, 'alias');
    if (!makeLink(alias, base, 'dir')) return t.skip('symbolic links are unavailable here');
    await assert.rejects(builder.shadowFor(path.join(alias, 'repo')), {
      reason: 'shadow-inside-root',
    });
  });

  it('Scenario: Given a folder without git data that holds the base when asked then it has no git data', async () => {
    // A drive's root or a home folder holds the temporary folder: with no .git no generation is
    // used, so where the base lies does not matter.
    const root = path.join(folder, 'plain');
    fs.mkdirSync(path.join(root, 'tmp'), { recursive: true });
    const insideRoot = shadow.createShadowBuilder({
      base: path.join(root, 'tmp'),
      listIndex: NO_ENTRIES,
    });
    try {
      assert.equal(await insideRoot.shadowFor(root), null);
    } finally {
      insideRoot.close();
    }
  });

  for (const [change, apply] of Object.entries(CHANGES)) {
    it(`Scenario: Given the change "${change}" when the fingerprint is taken again then it differs`, () => {
      const root = handMadeRepository(folder);
      age(root);
      const before = shadow.fingerprint(shadow.classify(root));
      assert.equal(shadow.fingerprint(shadow.classify(root)), before);
      apply(root);
      assert.notEqual(shadow.fingerprint(shadow.classify(root)), before);
    });
  }

  it('Scenario: Given an unchanged repository when asked again then the generation is reused, and a change makes a new one', async () => {
    const root = handMadeRepository(folder);
    age(root);
    const first = await builder.shadowFor(root);
    assert.deepEqual(await builder.shadowFor(root), first);
    const made = [first.generation];
    for (let number = 0; number < 4; number++) {
      age(root);
      replaceFile(path.join(root, '.git', 'refs', 'heads', `b${number}`), `${SHA1}\n`);
      made.push((await builder.shadowFor(root)).generation);
    }
    assert.equal(new Set(made).size, 5);
    assert.deepEqual(
      made.filter(generation => fs.existsSync(generation)),
      made.slice(-shadow.KEPT_GENERATIONS),
    );
  });

  it('Scenario: Given four calls at once for one root when they ask then one generation is built', async t => {
    const root = handMadeRepository(folder);
    let builds = 0;
    const real = shadow.buildGeneration;
    shadow.buildGeneration = (...args) => {
      builds += 1;
      return real(...args);
    };
    t.after(() => {
      shadow.buildGeneration = real;
    });
    const answers = await Promise.all([1, 2, 3, 4].map(() => builder.shadowFor(root)));
    assert.equal(builds, 1);
    assert.equal(new Set(answers.map(answer => answer.generation)).size, 1);
  });

  it('Scenario: Given a build that fails when asked again then no half-built generation is used', async t => {
    const root = handMadeRepository(folder);
    const real = shadow.buildGeneration;
    shadow.buildGeneration = (_root, _classification, generation) => {
      fs.writeFileSync(path.join(generation, 'HEAD'), 'half\n');
      throw new shadow.NotServed('index');
    };
    t.after(() => {
      shadow.buildGeneration = real;
    });
    await assert.rejects(builder.shadowFor(root), { reason: 'index' });
    assert.deepEqual(fs.readdirSync(builder.base), ['held']);
  });

  it('Scenario: Given a builder when it closes then its base is removed', async () => {
    const root = handMadeRepository(folder);
    const made = await builder.shadowFor(root);
    const { base } = builder;
    assert.ok(made.generation.startsWith(base));
    builder.close();
    assert.ok(!fs.existsSync(base));
  });

  // Where a builder that is given no parent makes its base: in the temporary folder, made 0700 by
  // mkdtemp on Linux and macOS (the sticky bit of /tmp keeps other users from renaming it; the
  // hosted Workbench's is the profile's own).
  it(
    'Scenario: Given no parent named when the base is made then it lies directly in the temporary folder',
    { skip: WINDOWS && 'on Windows the base is made only in a private parent (rows below)' },
    () => {
      const made = shadow.createShadowBuilder({ listIndex: NO_ENTRIES });
      try {
        const { base } = made;
        assert.equal(
          normcaseOf(path.dirname(base)),
          normcaseOf(fs.realpathSync.native(os.tmpdir())),
        );
        assert.ok(path.basename(base).startsWith('threatlint-git-shadow-'));
        if (!WINDOWS) assert.equal(fs.lstatSync(base).mode & 0o777, 0o700);
      } finally {
        made.close();
      }
    },
  );

  // The private parent of the base on Windows (the owner's decision of 2026-12-05): the rows run
  // the Windows rules on every system with stand-ins for the places, the user's SID, the read of an
  // access list (OPEN_SDDL for each folder named open, OWNER_ONLY_SDDL for every other), the grant
  // and the read-back; the folders are real.
  const FAKE_USER = 'S-1-5-21-1000-2000-3000-1001';
  const OWNER_ONLY_SDDL = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)';
  // TEMP as measured on this machine: a sandbox group may write it and delete its entries.
  const OPEN_SDDL = `D:PAI(A;OICI;0x1301ff;;;S-1-5-21-1000-2000-3000-1004)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;${FAKE_USER})`;
  const placesBuilder = (temp, home, open = [], options = {}) => {
    const opened = new Set(open.map(each => normcaseOf(each)));
    const reads = [];
    const made = shadow.createShadowBuilder({
      listIndex: NO_ENTRIES,
      windows: true,
      places: () => ({ temp, home }),
      userSid: () => FAKE_USER,
      readList: (each, into) => {
        assert.ok(fs.lstatSync(into).isDirectory(), into);
        reads.push(normcaseOf(each));
        return opened.has(normcaseOf(each)) ? OPEN_SDDL : OWNER_ONLY_SDDL;
      },
      protectFolder: () => {},
      ownerOnly: () => true,
      ...options,
    });
    return { made, reads };
  };
  const profileWithTemp = (...parts) => {
    const home = path.join(folder, 'profile');
    const temp = path.join(home, ...(parts.length ? parts : ['Temp']));
    fs.mkdirSync(temp, { recursive: true });
    return { home, temp };
  };
  const privateFolderOf = home => path.join(home, ...shadow.PRIVATE_FOLDER);
  const sameFolder = (left, right) =>
    normcaseOf(fs.realpathSync.native(left)) === normcaseOf(fs.realpathSync.native(right));

  it('Scenario: Given Windows and a private temporary folder when the base is made then it lies there, and the private folder the lists are read into is made too', () => {
    const { home, temp } = profileWithTemp('AppData', 'Local', 'Temp');
    const { made, reads } = placesBuilder(temp, home);
    try {
      assert.ok(sameFolder(path.dirname(made.base), temp));
      assert.ok(fs.lstatSync(privateFolderOf(home)).isDirectory());
      const top = path.join(home, '.threatlint');
      const walked = [top, home, temp, path.dirname(temp), path.dirname(path.dirname(temp)), home];
      assert.deepEqual(
        reads,
        walked.map(each => normcaseOf(each)),
      );
    } finally {
      made.close();
    }
  });

  for (const open of ['temp', 'local', 'profile-parent-only'])
    it(`Scenario: Given Windows and a folder another account may write on the temporary folder's way up (${open}) when the base is made then only one up to the profile folder moves it`, () => {
      const { home, temp } = profileWithTemp('AppData', 'Local', 'Temp');
      const named = { temp, local: path.dirname(temp), 'profile-parent-only': folder }[open];
      const { made } = placesBuilder(temp, home, [named]);
      try {
        const expected = open === 'profile-parent-only' ? temp : privateFolderOf(home);
        assert.ok(sameFolder(path.dirname(made.base), expected));
      } finally {
        made.close();
      }
    });

  for (const rootOpen of [false, true])
    it(`Scenario: Given Windows and a temporary folder outside the profile folder (the drive root ${rootOpen ? 'open' : 'private'}) when the base is made then every folder up to the drive root counts`, () => {
      const home = path.join(folder, 'profile');
      fs.mkdirSync(home);
      const temp = path.join(folder, 'elsewhere', 'Temp');
      fs.mkdirSync(temp, { recursive: true });
      const { root } = path.parse(path.resolve(folder));
      const { made, reads } = placesBuilder(temp, home, rootOpen ? [root] : []);
      try {
        const expected = rootOpen ? privateFolderOf(home) : temp;
        assert.ok(sameFolder(path.dirname(made.base), expected));
        assert.ok(reads.includes(normcaseOf(root)));
      } finally {
        made.close();
      }
    });

  for (const open of ['profile', 'threatlint'])
    it(`Scenario: Given Windows and neither the temporary folder nor the private folder private (${open} open) when the base is made then it is refused and no base is made`, () => {
      const { home, temp } = profileWithTemp();
      const named = open === 'profile' ? home : path.join(home, '.threatlint');
      const { made } = placesBuilder(temp, home, [temp, named]);
      try {
        assert.throws(() => made.base, { name: 'NotServed', reason: 'base' });
        assert.deepEqual(fs.readdirSync(temp), []);
        assert.deepEqual(fs.readdirSync(privateFolderOf(home)), []);
      } finally {
        made.close();
      }
    });

  it('Scenario: Given Windows and a temporary folder that is a link when the base is made then it lies in the private folder', t => {
    const { home, temp: realTemp } = profileWithTemp('real-temp');
    const temp = path.join(home, 'Temp');
    if (!makeLink(temp, realTemp, 'dir')) {
      t.skip('this account may not make a link to a folder');
      return;
    }
    const { made } = placesBuilder(temp, home);
    try {
      assert.ok(sameFolder(path.dirname(made.base), privateFolderOf(home)));
      assert.deepEqual(fs.readdirSync(realTemp), []);
    } finally {
      made.close();
    }
  });

  it('Scenario: Given Windows and the private folder as a link when the base is made then it is refused and nothing is written through it', t => {
    const { home, temp } = profileWithTemp();
    const elsewhere = path.join(folder, 'elsewhere');
    fs.mkdirSync(elsewhere);
    fs.mkdirSync(path.join(home, '.threatlint'));
    if (!makeLink(privateFolderOf(home), elsewhere, 'dir')) {
      t.skip('this account may not make a link to a folder');
      return;
    }
    const { made } = placesBuilder(temp, home, [temp]);
    try {
      assert.throws(() => made.base, { name: 'NotServed', reason: 'base' });
      assert.deepEqual(fs.readdirSync(elsewhere), []);
    } finally {
      made.close();
    }
  });

  it('Scenario: Given Windows and the private folder left with another access list when the base is made then it gets the owner-only list again before use', () => {
    const { home, temp } = profileWithTemp();
    fs.mkdirSync(privateFolderOf(home), { recursive: true });
    const granted = [];
    let first = true;
    const { made } = placesBuilder(temp, home, [temp], {
      protectFolder: each => granted.push(normcaseOf(each)),
      ownerOnly: each => {
        if (!sameFolder(each, privateFolderOf(home)) || !first) return true;
        first = false;
        return false;
      },
    });
    try {
      assert.ok(sameFolder(path.dirname(made.base), privateFolderOf(home)));
      // The private folder once; the base gets its own grant as before (protectFolder is shared).
      assert.equal(granted[0], normcaseOf(privateFolderOf(home)));
      assert.equal(granted.filter(each => each === normcaseOf(privateFolderOf(home))).length, 1);
    } finally {
      made.close();
    }
  });

  it('Scenario: Given Windows and a private folder that cannot be made owner-only when the base is made then it is refused', () => {
    const { home, temp } = profileWithTemp();
    const { made } = placesBuilder(temp, home, [temp], { ownerOnly: () => false });
    try {
      assert.throws(() => made.base, { name: 'NotServed', reason: 'base' });
      assert.deepEqual(fs.readdirSync(privateFolderOf(home)), []);
      assert.deepEqual(fs.readdirSync(temp), []);
    } finally {
      made.close();
    }
  });

  it('Scenario: Given Windows and no user SID when the base is made then it is refused and nothing is read or made', () => {
    const { home, temp } = profileWithTemp();
    const { made, reads } = placesBuilder(temp, home, [], { userSid: () => null });
    try {
      assert.throws(() => made.base, { name: 'NotServed', reason: 'base' });
      assert.deepEqual(reads, []);
      assert.equal(fs.existsSync(path.join(home, '.threatlint')), false);
      assert.deepEqual(fs.readdirSync(temp), []);
    } finally {
      made.close();
    }
  });

  // Linux and macOS (and the hosted Workbench) are unchanged: mkdtemp makes the base 0700 in the
  // temporary folder, whose sticky bit keeps other users from renaming it.
  it('Scenario: Given Linux or macOS rules when the base is made then no place, SID or access list is read and it lies in the temporary folder', () => {
    const made = shadow.createShadowBuilder({
      listIndex: NO_ENTRIES,
      windows: false,
      places: () => assert.fail('places read'),
      userSid: () => assert.fail('SID read'),
      readList: () => assert.fail('access list read'),
      protectFolder: () => assert.fail('protected'),
      ownerOnly: () => true,
    });
    try {
      assert.equal(
        normcaseOf(path.dirname(made.base)),
        normcaseOf(fs.realpathSync.native(os.tmpdir())),
      );
    } finally {
      made.close();
    }
  });

  // The real reads on Windows: the user's SID from whoami, and access lists saved by icacls into
  // the private folder; the made-up profile folder and temporary folder get the owner-only list
  // with the builder's own grant (the calls the process guard allows).
  it(
    'Scenario: Given Windows and the real reads when the base is made in a private temporary folder then it lies there, and the user SID and the lists read are real',
    { skip: !WINDOWS && 'access lists and SIDs of Windows' },
    () => {
      const { home, temp } = profileWithTemp();
      shadow.protectFolder(home);
      shadow.protectFolder(temp);
      const user = shadow.currentUserSid();
      assert.match(user ?? '', /^S-1-5-/);
      const made = shadow.createShadowBuilder({
        listIndex: NO_ENTRIES,
        places: () => ({ temp, home }),
      });
      try {
        assert.ok(sameFolder(path.dirname(made.base), temp));
        const into = privateFolderOf(home);
        assert.equal(shadow.privateDacl(shadow.readAccessListInto(temp, into), user), true);
        assert.equal(shadow.privateDacl(shadow.readAccessListInto(into, into), user), true);
        assert.deepEqual(fs.readdirSync(into), []);
      } finally {
        made.close();
      }
    },
  );

  it('Scenario: Given the user line endings when a generation is built then they come before the repository values', async () => {
    const root = handMadeRepository(folder);
    const withUser = shadow.createShadowBuilder({
      base: path.join(folder, 'shadow-parent'),
      user: [['core.autocrlf', 'true']],
      listIndex: NO_ENTRIES,
    });
    try {
      const made = await withUser.shadowFor(root);
      const config = fs.readFileSync(path.join(made.generation, 'config'), 'utf8');
      assert.ok(config.indexOf('autocrlf = true') < config.indexOf('filemode = false'));
    } finally {
      withUser.close();
    }
  });

  it(
    'Scenario: Given a Windows path when the configuration names the generation then it is written with forward slashes',
    { skip: !WINDOWS && 'only Windows paths hold backslashes' },
    () => {
      const text = shadow.configText(shadow.readSettings(''), 'C:\\base\\gen');
      assert.ok(text.includes('program = "C:/base/gen/no-signature-program"'));
    },
  );
});

/**
 * A real folder root (with a file and a sub-folder) beside a folder outside; each link is [where
 * in root, what it names: 'outside', 'inside', 'missing', 'file' or another link's place in root].
 * Null where the system cannot make a link.
 */
function folderWithLinks(base, ...links) {
  const root = path.join(base, 'root');
  fs.mkdirSync(path.join(root, 'src', 'deep'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.txt'), 'a\n');
  fs.mkdirSync(path.join(base, 'outside'));
  const targets = {
    outside: path.join(base, 'outside'),
    inside: path.join(root, 'src'),
    missing: path.join(base, 'missing'),
    file: path.join(root, 'src', 'a.txt'),
  };
  for (const [place, target] of links) {
    fs.mkdirSync(path.dirname(path.join(root, place)), { recursive: true });
    const named = targets[target] ?? path.join(root, target);
    // A junction needs its target when it is made: the folder goes once the link exists.
    if (target === 'missing') fs.mkdirSync(named);
    if (!makeLink(path.join(root, place), named, target === 'file' ? 'file' : 'dir')) return null;
    if (target === 'missing') fs.rmdirSync(named);
  }
  return fs.realpathSync(root);
}

describe('Feature: folder links in the work tree (decision 7)', () => {
  for (const [id, links, leadsOutside] of [
    ['no link', [], false],
    ['a junction leading outside', [['linked', 'outside']], true],
    ['a deep junction leading outside', [['src/deep/linked', 'outside']], true],
    ['a junction staying inside', [['linked', 'inside']], false],
    ['a junction to nothing', [['linked', 'missing']], false],
    [
      'a chain leading outside',
      [
        ['first', 'outside'],
        ['second', 'first'],
      ],
      true,
    ],
    [
      'a chain staying inside',
      [
        ['second', 'inside'],
        ['third', 'second'],
      ],
      false,
    ],
    ['a link in .git', [['.git/linked', 'outside']], false],
    ['a link in a nested .git', [['src/.git/linked', 'outside']], false],
  ]) {
    it(`Scenario: Given ${id} when the work tree is walked then only a link leading outside counts`, async t => {
      const root = folderWithLinks(folder, ...links);
      if (root === null) return t.skip('links are unavailable on this system');
      assert.equal(await shadow.outsideFolderLink(root), leadsOutside);
    });
  }

  it('Scenario: Given a link to a file outside when the work tree is walked then it does not count', async t => {
    const root = path.join(folder, 'root');
    fs.mkdirSync(root);
    fs.writeFileSync(path.join(folder, 'outside.txt'), 'x\n');
    if (!makeLink(path.join(root, 'linked.txt'), path.join(folder, 'outside.txt'), 'file'))
      return t.skip('symbolic links to files are unavailable on this system');
    assert.equal(await shadow.outsideFolderLink(fs.realpathSync(root)), false);
  });

  it('Scenario: Given a folder walked once when a link is added then the builder keeps its answer', async () => {
    const root = folderWithLinks(folder);
    const made = shadow.createShadowBuilder({ base: folder, listIndex: NO_ENTRIES });
    try {
      assert.equal(await made.linksOutside(root), false);
      makeLink(path.join(root, 'linked'), path.join(folder, 'outside'), 'dir');
      assert.equal(await shadow.outsideFolderLink(root), true);
      assert.equal(await made.linksOutside(root), false);
    } finally {
      made.close();
    }
  });
});

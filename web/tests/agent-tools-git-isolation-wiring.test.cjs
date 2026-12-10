'use strict';

/**
 * Feature: the Workbench's Bash tool starts git with the tool's own git directory.
 *
 * For a folder that holds a .git the tool builds a small git directory of its own
 * (web/lib/git-shadow.cjs) and starts git with GIT_DIR naming it and GIT_WORK_TREE naming the
 * folder; the argument list does not change. A folder the builder cannot serve gets the existing
 * 'Tool error: Command path is outside the repository' and no git starts. Every spelling of the
 * tool's own folder in git's answer, a failure's 'Command failed' text included, is written .git.
 * In the hosted Workbench the folder lives in the profile's own temporary folder (decision 8 of
 * 2026-12-03). Rows with a recorder stand-in for execFile start nothing; rows with real git run
 * only in scratch repositories in the test's own temporary folder, under the process guard, each
 * with a positive control that plain git acts there.
 */
const { describe, it, beforeEach, afterEach } = require('node:test');
// On Windows the tools' git builder reads the profile folder: a made-up one (private-home.cjs).
const { usePrivateHome, usePrivateProfile } = require('./helpers/private-home.cjs');

usePrivateHome();
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { gitEnvironment } = require('./helpers/test-git.cjs');
const { profileEnvironment } = require('../lib/profile-workers.cjs');

const OUTSIDE = 'Tool error: Command path is outside the repository';

/**
 * A private copy of tools.cjs (so a builder of its own) whose execFile records each start and
 * answers with answer(file, args, options), by default "ok".
 */
function loadTools(answer = () => [null, { stdout: 'ok\n', stderr: '' }]) {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args, options });
    process.nextTick(() => callback(...answer(file, args, options)));
  };
  try {
    return { tools: require(modulePath), calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

/** A private copy of tools.cjs that starts real git. */
function loadRealTools() {
  const modulePath = require.resolve('../lib/tools.cjs');
  delete require.cache[modulePath];
  try {
    return require(modulePath);
  } finally {
    delete require.cache[modulePath];
  }
}

function write(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}

/** A repository written by hand: HEAD, one ref, an empty object store (no git starts). */
function handMadeRepository(base, name = 'repo') {
  const root = path.join(base, name);
  write(path.join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  write(path.join(root, '.git', 'refs', 'heads', 'main'), `${'a'.repeat(40)}\n`);
  fs.mkdirSync(path.join(root, '.git', 'objects'), { recursive: true });
  write(path.join(root, 'a.txt'), 'alpha\n');
  return fs.realpathSync(root);
}

const insideFolder = (file, folder) => {
  const relative = path.relative(folder, file);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
};

/** process.env's temporary-folder variables set to folder for one scenario. */
function withTemporaryFolder(t, folder) {
  const saved = Object.fromEntries(
    ['TMPDIR', 'TEMP', 'TMP'].map(name => [name, process.env[name]]),
  );
  for (const name of Object.keys(saved)) process.env[name] = folder;
  t.after(() => {
    for (const [name, value] of Object.entries(saved))
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
  });
}

/**
 * A temporary folder that does not exist for one test t, and on Windows a profile folder that
 * does not exist either: the builder then has no folder to make its base in (on Windows it would
 * otherwise take the private folder under the profile folder).
 */
function withNoUsableFolder(t, missing) {
  withTemporaryFolder(t, missing);
  const saved = process.env.USERPROFILE;
  process.env.USERPROFILE = missing;
  t.after(() => {
    if (saved === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = saved;
  });
}

let folder;
beforeEach(() => {
  folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-wiring-')));
});
afterEach(() => fs.rmSync(folder, { recursive: true, force: true, maxRetries: 20 }));

describe('Feature: the Bash tool starts git with the tool own git directory', () => {
  it('Scenario: Given a folder with a git folder when the Bash tool starts git then GIT_DIR names the tool own directory outside the folder and the arguments are unchanged', async () => {
    const root = handMadeRepository(folder);
    fs.mkdirSync(path.join(folder, 'plain'));
    const plain = fs.realpathSync(path.join(folder, 'plain'));
    const { tools, calls } = loadTools();
    assert.equal(await tools.executeTool('Bash', { command: 'git status' }, root), 'ok\n');
    await tools.executeTool('Bash', { command: 'git status' }, plain);
    const [served, unserved] = calls;
    assert.deepEqual(served.args, unserved.args);
    const { GIT_DIR: gitDir, GIT_WORK_TREE: workTree } = served.options.env;
    assert.equal(workTree, root);
    assert.ok(!gitDir.includes('\\') && fs.existsSync(gitDir), gitDir);
    assert.ok(!insideFolder(fs.realpathSync.native(gitDir), fs.realpathSync.native(root)), gitDir);
    assert.ok(fs.existsSync(path.join(gitDir, 'objects', 'info', 'alternates')));
    assert.equal(unserved.options.env.GIT_DIR, '.git');
    assert.equal(unserved.options.env.GIT_WORK_TREE, undefined);
  });

  const unservable = {
    'a .git file that names another repository': () => {
      handMadeRepository(folder, 'elsewhere');
      write(path.join(folder, 'forged', '.git'), 'gitdir: ../elsewhere/.git\n');
      return fs.realpathSync(path.join(folder, 'forged'));
    },
    'alternates that name a store': () => {
      const root = handMadeRepository(folder);
      write(path.join(root, '.git', 'objects', 'info', 'alternates'), `${folder}/store\n`);
      return root;
    },
  };
  for (const [shape, build] of Object.entries(unservable)) {
    it(`Scenario: Given ${shape} when the Bash tool runs git then the outside refusal answers and nothing starts`, async () => {
      const root = build();
      const { tools, calls } = loadTools();
      assert.equal(await tools.executeTool('Bash', { command: 'git log -1' }, root), OUTSIDE);
      assert.equal(calls.length, 0);
    });
  }

  it('Scenario: Given a temporary folder the builder cannot write in when the Bash tool runs git then the outside refusal answers and nothing starts', async t => {
    const root = handMadeRepository(folder);
    withNoUsableFolder(t, path.join(folder, 'missing-temporary-folder'));
    const { tools, calls } = loadTools();
    assert.equal(await tools.executeTool('Bash', { command: 'git log -1' }, root), OUTSIDE);
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given a program that is not git when the Bash tool starts it then no git directory is asked for', async () => {
    const root = handMadeRepository(folder);
    const { tools, calls } = loadTools();
    tools.gitShadowFor = () => assert.fail('asked for a git directory');
    assert.equal(await tools.executeTool('Bash', { command: 'cat a.txt' }, root), 'ok\n');
    assert.equal(calls[0].options.env.GIT_DIR, undefined);
  });

  it('Scenario: Given git answers or fails with the tool own directory in its text when the Bash tool returns it then every spelling reads .git', async () => {
    const root = handMadeRepository(folder);
    const spelled = gitDir =>
      `${gitDir}/info/exclude\n${gitDir.split('/').join('\\')}\\hooks\n${gitDir.split('/').join(path.sep)}${path.sep}x\n`;
    const answered = loadTools((file, args, options) => [
      null,
      { stdout: spelled(options.env.GIT_DIR), stderr: '' },
    ]);
    const expected = `.git/info/exclude\n.git\\hooks\n.git${path.sep}x\n`;
    assert.equal(
      await answered.tools.executeTool('Bash', { command: 'git status' }, root),
      expected,
    );
    const failed = loadTools((file, args, options) => [
      Object.assign(
        new Error(`Command failed: git status\nfatal: ${spelled(options.env.GIT_DIR)}`),
        {
          code: 128,
        },
      ),
    ]);
    const reply = await failed.tools.executeTool('Bash', { command: 'git status' }, root);
    assert.equal(reply, `Tool error: Command failed: git status\nfatal: ${expected}`);
  });
});

describe('Feature: in the hosted Workbench the tool own git directory lives in the profile temporary folder', () => {
  it('Scenario: Given the profile worker environment when the Bash tool runs git in a clone then the git directory is in the profile temporary folder, writable and outside the clone', async t => {
    const profile = path.join(folder, 'profile');
    const env = profileEnvironment(profile, { PATH: process.env.PATH });
    fs.mkdirSync(env.TMPDIR, { recursive: true });
    assert.equal(env.TEMP, env.TMPDIR);
    withTemporaryFolder(t, env.TMPDIR);
    // The hosted Workbench's docker workers run on Linux. A process-mode worker (loopback
    // development) may run on Windows, where it follows the private-parent rule with its profile
    // folder as the end of the walk (the next Feature); here the profile's folders are made private
    // on Windows, so the builder takes the temporary folder as its base's parent there too.
    usePrivateProfile(t, profile, env.TMPDIR);
    // A clone, as the profile keeps them: a folder of its own in the same temporary folder.
    const clone = handMadeRepository(
      fs.mkdtempSync(path.join(env.TMPDIR, 'threatlint-repo-')),
      'repo',
    );
    const { tools, calls } = loadTools();
    assert.equal(await tools.executeTool('Bash', { command: 'git status' }, clone), 'ok\n');
    // Native real paths on both sides: the builder's folder is spelled so, and TEMP may hold an
    // 8.3 name that fs.realpathSync keeps (GitHub's Windows runner: C:\Users\RUNNER~1\...).
    const gitDir = fs.realpathSync.native(calls[0].options.env.GIT_DIR);
    assert.ok(insideFolder(gitDir, fs.realpathSync.native(env.TMPDIR)), gitDir);
    assert.ok(!insideFolder(gitDir, fs.realpathSync.native(clone)), gitDir);
    fs.accessSync(gitDir, fs.constants.W_OK);
    // A repository that holds the temporary folder (the profile itself) is refused.
    const whole = handMadeRepository(folder, 'profile');
    assert.equal(await tools.executeTool('Bash', { command: 'git status' }, whole), OUTSIDE);
    assert.equal(calls.length, 1);
  });
});

// The Windows rules of the private parent (git-shadow.cjs privateParent) for a process-mode profile
// worker (THREATLINT_PROFILE_MODE=process, loopback development, which runs on Windows too):
// profile-workers.cjs sets USERPROFILE to the profile folder and TEMP to its tmp, so the builder's
// own places are those two and the walk ends at the profile folder. The rows run the Windows rules
// on every system with stand-ins for the user's SID, the read of an access list (OPEN_SDDL for each
// folder named open, OWNER_ONLY_SDDL for every other), the grant and its read-back; the folders are
// real and no program starts.
const FAKE_USER = 'S-1-5-21-1000-2000-3000-1001';
const OWNER_ONLY_SDDL = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)';
// A folder that inherits Modify for another account (Authenticated Users, as a folder made under a
// drive's root inherits it), as icacls /save writes it.
const OPEN_SDDL = `D:AI(A;OICIID;0x1301bf;;;AU)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;${FAKE_USER})`;
const sameCase = file =>
  process.platform === 'win32' ? path.resolve(file).toLowerCase() : path.resolve(file);

/**
 * For one test t: the process environment of a profile worker for profile (profileEnvironment's
 * HOME, USERPROFILE, TEMP, TMP and TMPDIR), and the tools' builder made with the Windows rules and
 * the stand-ins above, each folder in open read as OPEN_SDDL. Returns the folders whose lists the
 * builder read, in order.
 */
function asWindowsProcessWorker(t, profile, open) {
  const env = profileEnvironment(profile, { PATH: process.env.PATH });
  fs.mkdirSync(env.TEMP, { recursive: true });
  const names = ['HOME', 'USERPROFILE', 'TEMP', 'TMP', 'TMPDIR'];
  const saved = Object.fromEntries(names.map(name => [name, process.env[name]]));
  for (const name of names) process.env[name] = env[name];
  const shadowModule = require('../lib/git-shadow.cjs');
  const original = shadowModule.createShadowBuilder;
  const opened = new Set(open.map(sameCase));
  const reads = [];
  shadowModule.createShadowBuilder = (options = {}) =>
    original({
      ...options,
      windows: true,
      userSid: () => FAKE_USER,
      readList: each => {
        reads.push(sameCase(each));
        return opened.has(sameCase(each)) ? OPEN_SDDL : OWNER_ONLY_SDDL;
      },
      protectFolder: () => {},
      ownerOnly: () => true,
    });
  t.after(() => {
    shadowModule.createShadowBuilder = original;
    for (const [name, value] of Object.entries(saved))
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
  });
  return { env, reads };
}

describe('Feature: a Windows process-mode profile worker makes its base only in a private parent, its profile folder ending the walk', () => {
  it('Scenario: Given a Windows process-mode profile worker whose profile folder others may write when the Bash tool runs git then the outside refusal answers, nothing starts and no base is made', async t => {
    const holder = path.join(folder, 'state', 'profiles');
    const profile = path.join(holder, 'user-1');
    const temp = path.join(profile, 'tmp');
    // The profile folder inherits the list of the folder that holds it, and so does its tmp.
    const { env, reads } = asWindowsProcessWorker(t, profile, [holder, profile, temp]);
    assert.equal(sameCase(env.TEMP), sameCase(temp));
    const clone = handMadeRepository(fs.mkdtempSync(path.join(temp, 'threatlint-repo-')), 'repo');
    const { tools, calls } = loadTools();
    assert.equal(await tools.executeTool('Bash', { command: 'git status' }, clone), OUTSIDE);
    assert.equal(calls.length, 0);
    assert.deepEqual(
      fs.readdirSync(temp).filter(name => name.startsWith('threatlint-git-shadow-')),
      [],
    );
    assert.deepEqual(fs.readdirSync(path.join(profile, '.threatlint', 'git-shadow')), []);
    assert.ok(reads.includes(sameCase(profile)), reads.join('\n'));
  });

  it('Scenario: Given a Windows process-mode profile worker whose profile folder is private while the folder that holds it is not when the Bash tool runs git then the base is in the profile temporary folder and no list above the profile folder is read', async t => {
    const holder = path.join(folder, 'state', 'profiles');
    const profile = path.join(holder, 'user-1');
    const temp = path.join(profile, 'tmp');
    const { reads } = asWindowsProcessWorker(t, profile, [holder, path.dirname(holder)]);
    const clone = handMadeRepository(fs.mkdtempSync(path.join(temp, 'threatlint-repo-')), 'repo');
    const { tools, calls } = loadTools();
    assert.equal(await tools.executeTool('Bash', { command: 'git status' }, clone), 'ok\n');
    const gitDir = fs.realpathSync.native(calls[0].options.env.GIT_DIR);
    assert.ok(insideFolder(gitDir, fs.realpathSync.native(temp)), gitDir);
    assert.ok(reads.includes(sameCase(profile)), reads.join('\n'));
    for (const each of reads) assert.ok(insideFolder(each, sameCase(profile)), each);
  });
});

/** A scratch repository with two committed files, built by the test's own neutral git. */
function scratchRepository(top, name = 'repo') {
  const root = path.join(top, name);
  fs.mkdirSync(root, { recursive: true });
  const env = { ...gitEnvironment(), HOME: path.join(top, 'home') };
  delete env.XDG_CONFIG_HOME;
  const git = (...args) =>
    childProcess
      .execFileSync('git', args, { cwd: root, env, encoding: 'utf8', windowsHide: true })
      .trim();
  git('init', '-q', '-b', 'main');
  git('config', 'core.autocrlf', 'false');
  write(path.join(root, 'a.txt'), 'alpha one\n');
  write(path.join(root, 'b.txt'), 'beta one\n');
  git('add', '-A');
  git('commit', '-q', '--no-verify', '-m', 'base');
  return { root: fs.realpathSync(root), git };
}

/** What plain git prints in root (the positive control), with the test's neutral environment. */
function plainGit(top, root, args) {
  const env = { ...gitEnvironment(), HOME: path.join(top, 'home') };
  delete env.XDG_CONFIG_HOME;
  const result = childProcess.spawnSync('git', args, {
    cwd: root,
    env,
    encoding: 'utf8',
    windowsHide: true,
  });
  return `${result.stdout}${result.stderr}`;
}

const TOKEN = 'OUTSIDE-TOKEN-5c2e';

const sha1 = data => require('node:crypto').createHash('sha1').update(data).digest();
const uint32 = value => {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32BE(value);
  return buffer;
};
const fanoutOf = first =>
  Buffer.concat(Array.from({ length: 256 }, (_, n) => uint32(+(n >= first))));

/**
 * A pack holding one blob and its version-2 index, written by hand into dir (as git pack-objects
 * would write them; no git starts): { blob, packName }, packName naming the index file.
 */
function handPack(dir, text) {
  const zlib = require('node:zlib');
  const body = Buffer.from(text);
  const oid = sha1(Buffer.concat([Buffer.from(`blob ${body.length}\0`), body]));
  const header = [];
  let size = body.length;
  let byte = (3 << 4) | (size & 0x0f);
  size >>= 4;
  while (size) {
    header.push(byte | 0x80);
    byte = size & 0x7f;
    size >>= 7;
  }
  header.push(byte);
  const entry = Buffer.concat([Buffer.from(header), zlib.deflateSync(body)]);
  const unsigned = Buffer.concat([Buffer.from('PACK'), uint32(2), uint32(1), entry]);
  const pack = Buffer.concat([unsigned, sha1(unsigned)]);
  const checksum = pack.subarray(pack.length - 20);
  const index = Buffer.concat([
    Buffer.from([0xff, 0x74, 0x4f, 0x63]),
    uint32(2),
    fanoutOf(oid[0]),
    oid,
    uint32(zlib.crc32(entry)),
    uint32(12),
    checksum,
  ]);
  const name = `pack-${checksum.toString('hex')}`;
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${name}.pack`), pack);
  fs.writeFileSync(path.join(dir, `${name}.idx`), Buffer.concat([index, sha1(index)]));
  return { blob: oid.toString('hex'), packName: `${name}.idx` };
}

/** A multi-pack-index written by hand: one pack named packName holding blob at offset 12. */
function handMultiPackIndex(dir, packName, blob) {
  const oid = Buffer.from(blob, 'hex');
  const names = Buffer.from(`${packName}\0`);
  const chunks = [
    ['PNAM', Buffer.concat([names, Buffer.alloc((4 - (names.length % 4)) % 4)])],
    ['OIDF', fanoutOf(oid[0])],
    ['OIDL', oid],
    ['OOFF', Buffer.concat([uint32(0), uint32(12)])],
  ];
  const head = Buffer.concat([
    Buffer.from('MIDX'),
    Buffer.from([1, 1, chunks.length, 0]),
    uint32(1),
  ]);
  let offset = head.length + 12 * (chunks.length + 1);
  const table = [];
  for (const [id, data] of [...chunks, ['\0\0\0\0', Buffer.alloc(0)]]) {
    const place = Buffer.alloc(8);
    place.writeBigUInt64BE(BigInt(offset));
    table.push(Buffer.from(id, 'latin1'), place);
    offset += data.length;
  }
  const body = Buffer.concat([head, ...table, ...chunks.map(([, data]) => data)]);
  fs.writeFileSync(path.join(dir, 'multi-pack-index'), Buffer.concat([body, sha1(body)]));
}

/** A version-2 index written by hand whose entries name names (zero stat data, one blob). */
function craftedIndex(root, names) {
  const crypto = require('node:crypto');
  const entries = [...names]
    .sort((left, right) => Buffer.compare(Buffer.from(left), Buffer.from(right)))
    .map(name => {
      const head = Buffer.alloc(40);
      head.writeUInt32BE(0o100644, 24);
      const encoded = Buffer.from(name);
      const flags = Buffer.alloc(2);
      flags.writeUInt16BE(Math.min(encoded.length, 0xfff));
      const entry = Buffer.concat([head, Buffer.alloc(20, 0x8b), flags, encoded]);
      return Buffer.concat([entry, Buffer.alloc(8 - (entry.length % 8))]);
    });
  const header = Buffer.alloc(12);
  header.write('DIRC', 0, 'latin1');
  header.writeUInt32BE(2, 4);
  header.writeUInt32BE(names.length, 8);
  const body = Buffer.concat([header, ...entries]);
  const digest = crypto.createHash('sha1').update(body).digest();
  fs.writeFileSync(path.join(root, '.git', 'index'), Buffer.concat([body, digest]));
}
const VECTORS = [
  {
    id: 'mailmap.file naming an outside mailmap',
    build(top, root) {
      const mailmap = write(
        path.join(top, 'outside', 'mailmap'),
        `${TOKEN} <threatlint-test@example.invalid>\n`,
      );
      fs.appendFileSync(
        path.join(root, '.git', 'config'),
        `[mailmap]\n\tfile = ${mailmap.split(path.sep).join('/')}\n`,
      );
      return 'git log -1';
    },
    acted: output => output.includes(TOKEN),
  },
  {
    id: 'core.excludesFile naming an outside ignore file, through check-ignore -v',
    build(top, root) {
      const ignore = write(path.join(top, 'outside', 'ignore'), `probe-${TOKEN}.txt\n`);
      fs.appendFileSync(
        path.join(root, '.git', 'config'),
        `[core]\n\texcludesFile = ${ignore.split(path.sep).join('/')}\n`,
      );
      write(path.join(root, `probe-${TOKEN}.txt`), 'probe\n');
      return `git check-ignore -v probe-${TOKEN}.txt`;
    },
    acted: output => output.includes('outside/ignore'),
  },
  {
    id: 'diff.orderFile naming an outside order file',
    build(top, root) {
      const order = write(path.join(top, 'outside', 'order'), 'b.txt\na.txt\n');
      fs.appendFileSync(
        path.join(root, '.git', 'config'),
        `[diff]\n\torderFile = ${order.split(path.sep).join('/')}\n`,
      );
      write(path.join(root, 'a.txt'), 'alpha two\n');
      write(path.join(root, 'b.txt'), 'beta two\n');
      return 'git diff --name-only';
    },
    acted: output => output.startsWith('b.txt\na.txt'),
  },
  {
    id: 'a configuration git cannot parse',
    build(top, root) {
      fs.writeFileSync(path.join(root, '.git', 'config'), 'this is not a configuration file\n');
      return "git log -1 '--format=%s'";
    },
    acted: output => output.includes('bad config line 1'),
  },
  {
    id: 'core.worktree naming an outside folder',
    build(top, root) {
      const outside = path.join(top, 'outside-tree');
      write(path.join(outside, `${TOKEN}.txt`), 'outside\n');
      fs.appendFileSync(
        path.join(root, '.git', 'config'),
        `[core]\n\tworktree = ${outside.split(path.sep).join('/')}\n`,
      );
      return 'git status --porcelain';
    },
    acted: output => output.includes(TOKEN),
  },
];

describe("Feature: the git the Bash tool starts reads nothing the reviewed repository's own .git names", () => {
  for (const vector of VECTORS) {
    it(`Scenario: Given ${vector.id} when the Bash tool runs git then plain git acts and the tool's git does not`, async t => {
      const top = folder;
      const { root } = scratchRepository(top);
      const command = vector.build(top, root);
      const words = command
        .split(' ')
        .slice(1)
        .map(word => word.replace(/^'|'$/g, ''));
      const control = plainGit(top, root, words);
      if (!vector.acted(control)) return t.skip(`plain git does not act on this git: ${control}`);
      const output = await loadRealTools().executeTool('Bash', { command }, root);
      assert.equal(vector.acted(output), false, output);
    });
  }

  it("Scenario: Given an ignored file listed in info/exclude when the Bash tool runs git check-ignore -v then git names .git/info/exclude, as it does for the repository's own", async () => {
    const { root } = scratchRepository(folder);
    write(path.join(root, '.git', 'info', 'exclude'), '*.log\n');
    write(path.join(root, 'x.log'), 'log\n');
    const output = await loadRealTools().executeTool(
      'Bash',
      { command: 'git check-ignore -v x.log' },
      root,
    );
    assert.equal(output, plainGit(folder, root, ['check-ignore', '-v', 'x.log']));
    assert.equal(output, '.git/info/exclude:1:*.log\tx.log\n');
  });

  it('Scenario: Given a folder without .git inside a larger repository when the Bash tool runs git then plain git answers from the enclosing repository and the tool names the missing .git', async t => {
    const { root: outer, git } = scratchRepository(folder, 'outer');
    write(path.join(outer, 'top-secret.txt'), `${TOKEN} enclosing\n`);
    write(path.join(outer, 'inner', 'app.py'), 'x = 1\n');
    git('add', '-A');
    git('commit', '-q', '--no-verify', '-m', 'outer');
    const inner = path.join(outer, 'inner');
    const control = plainGit(folder, inner, ['show', 'HEAD:top-secret.txt']);
    if (!control.includes(TOKEN)) return t.skip(`plain git does not find it here: ${control}`);
    const output = await loadRealTools().executeTool(
      'Bash',
      { command: 'git show HEAD:top-secret.txt' },
      inner,
    );
    assert.ok(!output.includes(TOKEN), output);
    assert.match(output, /fatal: not a git repository: '\.git'/);
  });

  it('Scenario: Given a folder without .git when the Bash tool runs git diff of two files then git compares them', async () => {
    const root = path.join(folder, 'plain');
    write(path.join(root, 'a.txt'), 'alpha\n');
    write(path.join(root, 'b.txt'), 'beta\n');
    const output = await loadRealTools().executeTool(
      'Bash',
      { command: 'git diff --exit-code a.txt b.txt' },
      fs.realpathSync(root),
    );
    // A difference makes git exit with 1, which the tool reports as a failed command.
    assert.match(output, /^Tool error: Command failed: /);
    assert.doesNotMatch(output, /not a git repository/);
  });

  for (const name of ['../outside/x', '/etc/passwd', 'a//b']) {
    it(`Scenario: Given the index name ${name} when the Bash tool runs git then the outside refusal answers`, async () => {
      const { root } = scratchRepository(folder);
      craftedIndex(root, ['a.txt', name]);
      const output = await loadRealTools().executeTool('Bash', { command: 'git diff' }, root);
      assert.equal(output, OUTSIDE);
    });
  }

  it('Scenario: Given an index git cannot list when the Bash tool runs git then the outside refusal answers', async () => {
    const { root } = scratchRepository(folder);
    fs.writeFileSync(path.join(root, '.git', 'index'), 'DIRC-not-an-index');
    const output = await loadRealTools().executeTool('Bash', { command: 'git log -1' }, root);
    assert.equal(output, OUTSIDE);
  });

  for (const [where, leadsOutside] of [
    ['outside the folder', true],
    ['inside the folder', false],
  ]) {
    it(`Scenario: Given an index entry below a folder link that leads ${where} when the Bash tool runs git then ${leadsOutside ? 'the outside refusal answers' : 'git answers'}`, async () => {
      const { root, git } = scratchRepository(folder);
      write(path.join(root, 'linked', 'x.txt'), 'inside\n');
      git('add', '-A');
      git('commit', '-q', '--no-verify', '-m', 'linked');
      fs.rmSync(path.join(root, 'linked'), { recursive: true });
      const target = leadsOutside ? path.join(folder, 'outside') : path.join(root, 'real');
      write(path.join(target, 'x.txt'), `${TOKEN}\n`);
      fs.symlinkSync(target, path.join(root, 'linked'), 'junction');
      const output = await loadRealTools().executeTool(
        'Bash',
        { command: "git log -1 '--format=%s'" },
        root,
      );
      assert.equal(output, leadsOutside ? OUTSIDE : 'linked\n');
    });
  }

  it('Scenario: Given an index entry whose folder name starts with a byte-order mark and is a link leading outside when the Bash tool runs git grep then plain git prints the outside file and the tool refuses', async t => {
    const { root } = scratchRepository(folder);
    const linked = `${String.fromCharCode(0xfeff)}l`;
    const outside = path.join(folder, 'outside-bom');
    write(path.join(outside, 'secret.txt'), `${TOKEN} outside\n`);
    // The hand-made index records a made-up blob: only the outside file read through the link
    // holds the token.
    craftedIndex(root, ['a.txt', `${linked}/secret.txt`]);
    fs.symlinkSync(outside, path.join(root, linked), 'junction');
    const control = plainGit(folder, root, ['grep', '-n', TOKEN]);
    if (!control.includes(`${TOKEN} outside`))
      return t.skip(`plain git grep does not read through the link here: ${control}`);
    const output = await loadRealTools().executeTool(
      'Bash',
      { command: `git grep -n ${TOKEN}` },
      root,
    );
    assert.equal(output, OUTSIDE);
  });

  it("Scenario: Given a fan-out folder of the object store that is a junction to a sibling's when the Bash tool runs git show then plain git prints the sibling's blob and the tool refuses", async t => {
    const sibling = scratchRepository(folder, 'sibling');
    write(path.join(sibling.root, 'private.txt'), `${TOKEN} private\n`);
    sibling.git('add', '-A');
    sibling.git('commit', '-q', '--no-verify', '-m', 'private');
    const blob = sibling.git('rev-parse', 'HEAD:private.txt');
    const { root } = scratchRepository(folder, 'hostile');
    const fanout = path.join(root, '.git', 'objects', blob.slice(0, 2));
    fs.rmSync(fanout, { recursive: true, force: true });
    fs.symlinkSync(
      path.join(sibling.root, '.git', 'objects', blob.slice(0, 2)),
      fanout,
      'junction',
    );
    const control = plainGit(folder, root, ['show', blob]);
    if (!control.includes(TOKEN)) return t.skip(`plain git does not reach it here: ${control}`);
    const output = await loadRealTools().executeTool('Bash', { command: `git show ${blob}` }, root);
    assert.equal(output, OUTSIDE);
  });

  for (const spelling of ['another letter case', 'a non-ASCII name'])
    for (const command of [
      'git rev-parse --git-common-dir',
      'git rev-parse --git-path config',
      'git rev-parse --shared-index-path',
      'git check-ignore -v probe-ignored.txt',
    ])
      it(`Scenario: Given the temporary folder spelled with ${spelling} when the Bash tool runs ${command} then no reply holds the tool own folder`, async t => {
        if (spelling === 'another letter case' && process.platform !== 'win32')
          return t.skip('only Windows reads one folder in any letter case');
        const { root, git } = scratchRepository(folder);
        git('update-index', '--split-index');
        write(path.join(root, '.git', 'info', 'exclude'), 'probe-ignored.txt\n');
        write(path.join(root, 'probe-ignored.txt'), 'ignored\n');
        const parent = path.join(
          folder,
          spelling === 'a non-ASCII name' ? `tmp-${String.fromCharCode(0xe9)}` : 'Temp-Case',
        );
        fs.mkdirSync(parent);
        withTemporaryFolder(t, spelling === 'a non-ASCII name' ? parent : parent.toLowerCase());
        // On Windows the base is made only in a private parent: this temporary folder is made one.
        usePrivateProfile(t, folder, parent);
        const reply = await loadRealTools().executeTool('Bash', { command }, root);
        assert.ok(!reply.includes('threatlint-git-shadow'), reply);
        assert.ok(reply.includes('.git') && !reply.startsWith('Tool error'), reply);
      });

  // GitHub's Windows runner spells its temporary folder with an 8.3 short name
  // (C:\Users\RUNNER~1\AppData\Local\Temp), which fs.realpathSync keeps (executeTool's root) and git
  // does not: git takes its working folder's final path (long names, links followed), and git
  // rev-parse --shared-index-path prints the tool's folder relative to that. This machine may make
  // no short names, so a junction gives the folder that holds both the reviewed folder and the
  // temporary folder a second spelling, and fs.realpathSync is made to keep it, as it keeps a short
  // name.
  for (const command of ['git rev-parse --shared-index-path', 'git rev-parse --git-common-dir'])
    it(`Scenario: Given the reviewed folder in a second spelling that fs.realpathSync keeps when the Bash tool runs ${command} then no reply holds the tool own folder`, async t => {
      const real = path.join(folder, 'real');
      const { root, git } = scratchRepository(real);
      git('update-index', '--split-index');
      const temporary = path.join(real, 'tmp');
      fs.mkdirSync(temporary);
      withTemporaryFolder(t, temporary);
      // On Windows the base is made only in a private parent: this temporary folder is made one.
      usePrivateProfile(t, real, temporary);
      const alias = path.join(folder, 'alias');
      fs.symlinkSync(real, alias, 'junction');
      const spelled = file =>
        sameCase(file).startsWith(sameCase(real) + path.sep)
          ? path.join(alias, path.relative(real, file))
          : file;
      const original = fs.realpathSync;
      fs.realpathSync = Object.assign((file, options) => spelled(original(file, options)), {
        native: original.native,
      });
      let reply;
      try {
        assert.equal(fs.realpathSync(root), path.join(alias, 'repo'));
        reply = await loadRealTools().executeTool('Bash', { command }, root);
      } finally {
        fs.realpathSync = original;
      }
      assert.ok(!reply.includes('threatlint-git-shadow'), reply);
      assert.ok(reply.includes('.git') && !reply.startsWith('Tool error'), reply);
    });

  it('Scenario: Given the tool own git directory changed after its build when the Bash tool runs git again then git reads it as built', async () => {
    const { root } = scratchRepository(folder);
    const tools = loadRealTools();
    const first = await tools.executeTool('Bash', { command: 'git log -1 --format=%s' }, root);
    assert.equal(first, 'base\n');
    const { generation } = await tools.gitShadowFor(root);
    fs.appendFileSync(path.join(generation, 'config'), '[pretty]\n\tmine = format:TAMPERED-%h\n');
    const reply = await tools.executeTool('Bash', { command: 'git log -1 --pretty=mine' }, root);
    assert.ok(!reply.includes('TAMPERED'), reply);
    assert.ok(reply.includes('invalid --pretty format: mine'), reply);
  });

  it('Scenario: Given a multi-pack-index that names a pack beside the folder when the Bash tool runs git show then plain git prints the outside blob and the tool does not', async t => {
    const { blob, packName } = handPack(path.join(folder, 'outside-pack'), `${TOKEN} midx\n`);
    const { root } = scratchRepository(folder, 'hostile');
    handMultiPackIndex(
      path.join(root, '.git', 'objects', 'pack'),
      `../../../../outside-pack/${packName}`,
      blob,
    );
    const control = plainGit(folder, root, ['show', blob]);
    if (!control.includes(TOKEN)) return t.skip(`plain git does not reach it here: ${control}`);
    const output = await loadRealTools().executeTool('Bash', { command: `git show ${blob}` }, root);
    assert.ok(!output.includes(TOKEN), output);
  });

  // git joins a commit-graph chain line to graph-<line>.graph with any '..' kept. The graph it names
  // here is a file beside the folder (not a graph: the suite's guard permits no commit-graph write),
  // so plain git opens it and answers otherwise than when it is gone. The tool's git reads no
  // commit-graph (core.commitGraph=false): it answers the same in the three states.
  for (const command of ['git log --format=%H%x20%P', 'git rev-list --count HEAD']) {
    it(`Scenario: Given a commit-graph chain naming a file beside the folder when the Bash tool runs ${command} then plain git opens it and the tool answers as without the chain`, async t => {
      const { root } = scratchRepository(folder, 'hostile');
      const graph = 'ab'.repeat(20);
      const outside = path.join(folder, 'outside-graph', `graph-${graph}.graph`);
      write(outside, `CGPH${TOKEN} not a graph\n`.repeat(8));
      const graphs = path.join(root, '.git', 'objects', 'info', 'commit-graphs');
      fs.mkdirSync(path.join(graphs, `graph-${graph}`), { recursive: true });
      const chain = path.join(graphs, 'commit-graph-chain');
      write(chain, `${graph}/../../../../../../outside-graph/graph-${graph}\n`);
      const words = command.split(' ').slice(1);
      const tools = loadRealTools();
      const run = () => tools.executeTool('Bash', { command }, root);
      const plainThere = plainGit(folder, root, words);
      const toolThere = await run();
      fs.renameSync(outside, `${outside}.moved`);
      const plainGone = plainGit(folder, root, words);
      const toolGone = await run();
      fs.rmSync(chain);
      const toolWithout = await run();
      if (plainThere === plainGone)
        return t.skip(`plain git does not open the file the chain names here: ${plainThere}`);
      assert.ok(!toolWithout.startsWith('Tool error'), toolWithout);
      assert.equal(toolThere, toolWithout);
      assert.equal(toolGone, toolWithout);
    });
  }

  it("Scenario: Given an alternates line of a no-break space whose store names a sibling's when the Bash tool runs git show then plain git prints the sibling's blob and the tool refuses", async t => {
    const sibling = scratchRepository(folder, 'sibling');
    write(path.join(sibling.root, 'private.txt'), `${TOKEN} private\n`);
    sibling.git('add', '-A');
    sibling.git('commit', '-q', '--no-verify', '-m', 'private');
    const blob = sibling.git('rev-parse', 'HEAD:private.txt');
    const { root } = scratchRepository(folder, 'hostile');
    const objects = path.join(root, '.git', 'objects');
    const space = String.fromCharCode(0xa0);
    // git trims nothing: the line names the store objects/<no-break space>, whose own alternates
    // names the sibling's store.
    write(path.join(objects, 'info', 'alternates'), `${space}\n`);
    write(
      path.join(objects, space, 'info', 'alternates'),
      `${path.join(sibling.root, '.git', 'objects').split(path.sep).join('/')}\n`,
    );
    const control = plainGit(folder, root, ['show', blob]);
    if (!control.includes(TOKEN)) return t.skip(`plain git does not reach it here: ${control}`);
    const output = await loadRealTools().executeTool('Bash', { command: `git show ${blob}` }, root);
    assert.equal(output, OUTSIDE);
  });

  // git describe --dirty is proven in the command line suite: the process guard here allows only
  // the subcommands the suite needs, and describe is not one of them.
  for (const [command, words] of [
    ['git status --porcelain', ['status', '--porcelain']],
    [
      'git status --porcelain --ignore-submodules=none',
      ['status', '--porcelain', '--ignore-submodules=none'],
    ],
    ['git diff', ['diff']],
  ]) {
    it(`Scenario: Given a submodule with a dirty work tree and a split index when the Bash tool runs ${command} then plain git looks into the submodule and the tool's git does not, and the repository's index files are unchanged`, async t => {
      const { root, git } = scratchRepository(folder, 'super');
      const sub = path.join(root, 'sub');
      fs.mkdirSync(sub);
      const subEnv = { ...gitEnvironment(), HOME: path.join(folder, 'home') };
      const subGit = (...args) =>
        childProcess
          .execFileSync('git', args, { cwd: sub, env: subEnv, encoding: 'utf8', windowsHide: true })
          .trim();
      subGit('init', '-q', '-b', 'main');
      write(path.join(sub, 's.txt'), 'sub one\n');
      subGit('add', '-A');
      subGit('commit', '-q', '--no-verify', '-m', 'sub');
      const pointer = subGit('rev-parse', 'HEAD');
      write(
        path.join(root, '.gitmodules'),
        '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n\tignore = none\n',
      );
      git('add', '.gitmodules');
      git('update-index', '--add', '--cacheinfo', `160000,${pointer},sub`);
      git('commit', '-q', '--no-verify', '-m', 'add sub');
      git('update-index', '--split-index');
      write(path.join(sub, 's.txt'), 'sub one\nsub dirty\n');
      const indexFiles = () =>
        fs
          .readdirSync(path.join(root, '.git'))
          .filter(name => name.includes('index'))
          .sort()
          .map(name => [name, fs.readFileSync(path.join(root, '.git', name)).toString('base64')]);
      const before = indexFiles();
      assert.ok(before.some(([name]) => name.startsWith('sharedindex.')));
      const control = plainGit(folder, root, words);
      if (!/sub|dirty/.test(control)) return t.skip(`plain git does not look into it: ${control}`);
      const output = await loadRealTools().executeTool('Bash', { command }, root);
      assert.doesNotMatch(output, /sub|dirty/);
      assert.deepEqual(indexFiles(), before);
    });
  }

  // git update-index --skip-worktree prints 'Ignoring path git~1' and exits 0, so an unmarked entry
  // would let git open the submodule (and run what its own configuration names).
  for (const [command, words] of [
    ['git status --porcelain', ['status', '--porcelain']],
    ['git diff', ['diff']],
  ]) {
    it(`Scenario: Given a dirty submodule named git~1 when the Bash tool runs ${command} then plain git looks into it and the outside refusal answers`, async t => {
      const { root, git } = scratchRepository(folder, 'super');
      const sub = path.join(root, 'git~1');
      // On a volume that makes 8.3 short names, .git already answers to git~1, and mkdir fails.
      if (fs.existsSync(sub)) return t.skip('git~1 is another name of .git here');
      fs.mkdirSync(sub);
      if (fs.statSync(sub).ino === fs.statSync(path.join(root, '.git')).ino)
        return t.skip('git~1 is another name of .git here');
      const subEnv = { ...gitEnvironment(), HOME: path.join(folder, 'home') };
      const subGit = (...args) =>
        childProcess
          .execFileSync('git', args, { cwd: sub, env: subEnv, encoding: 'utf8', windowsHide: true })
          .trim();
      subGit('init', '-q', '-b', 'main');
      write(path.join(sub, 's.txt'), 'sub one\n');
      subGit('add', '-A');
      subGit('commit', '-q', '--no-verify', '-m', 'sub');
      const pointer = subGit('rev-parse', 'HEAD');
      // A hand-made index could hold the name; git's own update-index needs protectNTFS off.
      git('config', 'core.protectNTFS', 'false');
      git('update-index', '--add', '--cacheinfo', `160000,${pointer},git~1`);
      write(path.join(sub, 's.txt'), 'sub one\nsub dirty\n');
      const control = plainGit(folder, root, words);
      if (!control.includes('git~1')) return t.skip(`plain git does not look into it: ${control}`);
      const output = await loadRealTools().executeTool('Bash', { command }, root);
      assert.equal(output, OUTSIDE);
    });
  }

  it('Scenario: Given an index whose submodule entry git ignores when the builder marks it then the copy listed again says it is not marked, and an honest one is', async () => {
    const shadowModule = require('../lib/git-shadow.cjs');
    const { root, git } = scratchRepository(folder, 'marks');
    const pointer = git('rev-parse', 'HEAD');
    git('config', 'core.protectNTFS', 'false');
    git('update-index', '--add', '--cacheinfo', `160000,${pointer},git~1`);
    git('update-index', '--add', '--cacheinfo', `160000,${pointer},sub`);
    // The builder's git reads this configuration (GIT_DIR names it): protectNTFS back on, as in a
    // generation, whose configuration never sets it.
    git('config', 'core.protectNTFS', 'true');
    const gitDir = path.join(root, '.git');
    assert.equal(await shadowModule.markSkipWorktree(gitDir, ['git~1', 'sub']), false);
    assert.equal(await shadowModule.markSkipWorktree(gitDir, ['sub']), false);
    git('config', 'core.protectNTFS', 'false');
    git('update-index', '--force-remove', 'git~1');
    git('config', 'core.protectNTFS', 'true');
    assert.equal(await shadowModule.markSkipWorktree(gitDir, ['sub']), true);
  });

  it('Scenario: Given info/grafts as a link to an outside file when the Bash tool runs git log then the outside text is not read', async t => {
    const { root } = scratchRepository(folder);
    const target = write(path.join(folder, 'outside', 'grafts'), `${TOKEN}\n`);
    try {
      fs.mkdirSync(path.join(root, '.git', 'info'), { recursive: true });
      fs.symlinkSync(target, path.join(root, '.git', 'info', 'grafts'), 'file');
    } catch (error) {
      if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code))
        return t.skip('symbolic links are unavailable on this system');
      throw error;
    }
    const control = plainGit(folder, root, ['log', '-1']);
    if (!control.includes(TOKEN)) return t.skip(`plain git does not read it here: ${control}`);
    const output = await loadRealTools().executeTool('Bash', { command: 'git log -1' }, root);
    assert.ok(!output.includes(TOKEN), output);
  });
});

// The git commands that walk untracked files: git on Windows walks through a junction there. The
// abbreviation --no-ind of --no-index is proven by the command line suite: the process guard makes
// git refuse every abbreviated option (GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS).
const UNTRACKED_WALKS = [
  `git grep --untracked -n ${TOKEN}`,
  'git ls-files --others',
  'git status --porcelain -uall',
];
const JUNCTION_REASON = 'a junction is a Windows link; git on Linux and macOS meets a symlink';
// The name of the file behind the link: what git prints when it walks the link. Never the token
// alone, which a failing command's echo of its arguments holds.
const NAME = `${TOKEN}.txt`;

/** A link to a folder outside root holding a file named and filled with the token. */
function linkOutside(top, root) {
  const target = path.join(top, 'outside-linked');
  write(path.join(target, NAME), `${TOKEN} behind the link\n`);
  fs.symlinkSync(target, path.join(root, 'linked'), 'junction');
}

describe('Feature: a folder that holds a link to another folder', () => {
  for (const command of UNTRACKED_WALKS) {
    it(
      `Scenario: Given a junction leading outside when the Bash tool runs ${command} then plain git walks it and the outside refusal answers`,
      { skip: process.platform !== 'win32' && JUNCTION_REASON },
      async t => {
        const { root } = scratchRepository(folder);
        linkOutside(folder, root);
        const control = plainGit(folder, root, command.split(' ').slice(1));
        if (!control.includes(NAME)) return t.skip(`plain git does not walk it here: ${control}`);
        const output = await loadRealTools().executeTool('Bash', { command }, root);
        assert.equal(output, OUTSIDE);
      },
    );
  }

  it(
    'Scenario: Given a folder with a junction leading outside when the Bash tool runs git status then no git starts for it',
    { skip: process.platform !== 'win32' && JUNCTION_REASON },
    async () => {
      const root = path.join(folder, 'plain');
      write(path.join(root, 'a.txt'), 'alpha one\n');
      linkOutside(folder, root);
      const { tools, calls } = loadTools();
      for (const command of UNTRACKED_WALKS)
        assert.equal(await tools.executeTool('Bash', { command }, fs.realpathSync(root)), OUTSIDE);
      assert.deepEqual(calls, []);
    },
  );

  for (const [command, expected] of [
    ["git log -1 '--format=%s'", 'base\n'],
    ["git show --stat '--format=%s' HEAD", 'a.txt'],
    ['git diff HEAD --stat', ''],
    ['git blame HEAD -- a.txt', 'alpha one'],
  ]) {
    it(
      `Scenario: Given a junction leading outside when the Bash tool runs ${command} then git answers`,
      { skip: process.platform !== 'win32' && JUNCTION_REASON },
      async () => {
        const { root } = scratchRepository(folder);
        linkOutside(folder, root);
        const output = await loadRealTools().executeTool('Bash', { command }, root);
        assert.ok(!output.startsWith('Tool error') && !output.includes(NAME), output);
        assert.ok(output.includes(expected), output);
      },
    );
  }

  for (const command of UNTRACKED_WALKS) {
    it(
      `Scenario: Given a junction that stays inside when the Bash tool runs ${command} then git answers`,
      { skip: process.platform !== 'win32' && JUNCTION_REASON },
      async () => {
        const { root } = scratchRepository(folder);
        write(path.join(root, 'inner', `${TOKEN}.txt`), `${TOKEN} inside\n`);
        fs.symlinkSync(path.join(root, 'inner'), path.join(root, 'linked'), 'junction');
        const output = await loadRealTools().executeTool('Bash', { command }, root);
        assert.ok(!output.startsWith('Tool error') && output.includes(NAME), output);
      },
    );
  }

  for (const command of UNTRACKED_WALKS) {
    it(
      `Scenario: Given a symlinked folder leading outside on Linux or macOS when the Bash tool runs ${command} then git does not follow it and nothing is refused`,
      { skip: process.platform === 'win32' && 'on Windows a folder link here is a junction' },
      async () => {
        const { root } = scratchRepository(folder);
        linkOutside(folder, root);
        const control = plainGit(folder, root, command.split(' ').slice(1));
        const output = await loadRealTools().executeTool('Bash', { command }, root);
        assert.ok(!control.includes(NAME), control);
        assert.ok(!output.includes(NAME) && output !== OUTSIDE, output);
      },
    );
  }
});

/**
 * process.env.HOME (which the tools pass to git) set to top/home for one scenario, the home of the
 * positive control (plainGit), with the user's own ignore or attributes file written there.
 */
function withUserFile(t, top, name, text) {
  const home = path.join(top, 'home');
  write(path.join(home, '.config', 'git', name), text);
  const saved = process.env.HOME;
  process.env.HOME = home;
  t.after(() => {
    if (saved === undefined) delete process.env.HOME;
    else process.env.HOME = saved;
  });
}

const USER_FILE_VECTORS = [
  {
    id: 'the user own ignore file, through check-ignore -v',
    name: 'ignore',
    text: 'probe-untracked.txt\n',
    command: 'git check-ignore -v probe-untracked.txt',
    acted: output => output.includes('.config/git/ignore'),
  },
  {
    id: 'the user own ignore file, through status',
    name: 'ignore',
    text: 'probe-untracked.txt\n',
    command: 'git status --porcelain',
    acted: output => !output.includes('probe-untracked.txt'),
  },
  {
    id: 'the user own attributes file, through diff',
    name: 'attributes',
    text: '*.txt -diff\n',
    command: 'git diff',
    acted: output => output.includes('Binary files'),
  },
];

describe("Feature: the git the tools start reads neither of the user's own ignore and attributes files", () => {
  // The two rows of the interim table that stay (core.excludesFile and core.attributesFile empty,
  // tools.cjs gitEnvironment): the tool's own git directory does not replace them, since its
  // configuration leaves both keys unset and git then reads HOME/.config/git/ignore and attributes.
  for (const vector of USER_FILE_VECTORS) {
    it(`Scenario: Given ${vector.id} when the Bash tool runs git then plain git reads it and the tool's git does not`, async t => {
      const { root } = scratchRepository(folder);
      write(path.join(root, 'a.txt'), 'alpha two\n');
      write(path.join(root, 'probe-untracked.txt'), 'untracked\n');
      withUserFile(t, folder, vector.name, vector.text);
      const control = plainGit(folder, root, vector.command.split(' ').slice(1));
      if (!vector.acted(control))
        return t.skip(`plain git does not read it on this git: ${control}`);
      const output = await loadRealTools().executeTool('Bash', { command: vector.command }, root);
      assert.equal(vector.acted(output), false, output);
    });
  }

  it("Scenario: Given the user own attributes file marks text files binary when the Grep tool searches then plain git skips the file and the tool's git returns the match", async t => {
    const { root } = scratchRepository(folder);
    withUserFile(t, folder, 'attributes', '*.txt -diff\n');
    const control = plainGit(folder, root, [
      'grep',
      '--no-index',
      '-I',
      '-n',
      'alpha',
      '--',
      'a.txt',
    ]);
    if (control.includes('alpha one'))
      return t.skip(`plain git does not read it on this git: ${control}`);
    const output = await loadRealTools().executeTool('Grep', { pattern: 'alpha' }, root);
    assert.equal(output, 'a.txt:1:alpha one\n');
  });
});

describe("Feature: the Grep tool's git", () => {
  it('Scenario: Given a folder with a junction and a directory symbolic link leading outside when the Grep tool searches then only the files inside are searched', async t => {
    const { root } = scratchRepository(folder);
    write(path.join(root, 'inside.txt'), `${TOKEN} inside\n`);
    linkOutside(folder, root);
    try {
      fs.symlinkSync(path.join(folder, 'outside-linked'), path.join(root, 'dirlink'), 'dir');
    } catch (error) {
      if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code))
        return t.skip('directory symbolic links are unavailable on this system');
      throw error;
    }
    const output = await loadRealTools().executeTool('Grep', { pattern: TOKEN }, root);
    assert.equal(output, `inside.txt:1:${TOKEN} inside\n`);
  });

  it('Scenario: Given a .git/config git cannot parse when the Grep tool searches then plain git fails and the tool returns the matches', async () => {
    const { root } = scratchRepository(folder);
    fs.writeFileSync(path.join(root, '.git', 'config'), 'this is not a configuration file\n');
    const control = plainGit(folder, root, ['grep', '--no-index', '-n', 'alpha', '--', 'a.txt']);
    assert.match(control, /bad config line 1/);
    const output = await loadRealTools().executeTool('Grep', { pattern: 'alpha' }, root);
    assert.equal(output, 'a.txt:1:alpha one\n');
  });

  it('Scenario: Given a folder without .git inside a repository whose .git/config git cannot parse when the Grep tool searches then the tool returns the matches', async () => {
    const { root } = scratchRepository(folder);
    write(path.join(root, 'inner', 'x.txt'), 'alpha inner\n');
    fs.writeFileSync(path.join(root, '.git', 'config'), 'this is not a configuration file\n');
    const inner = fs.realpathSync(path.join(root, 'inner'));
    const output = await loadRealTools().executeTool('Grep', { pattern: 'alpha' }, inner);
    assert.equal(output, 'x.txt:1:alpha inner\n');
  });

  it('Scenario: Given two Grep calls in one process when git starts then GIT_DIR names one empty folder of the tool own, outside the folder, and GIT_WORK_TREE names the folder', async () => {
    const { root } = scratchRepository(folder);
    const { tools, calls } = loadTools();
    await tools.executeTool('Grep', { pattern: 'alpha' }, root);
    await tools.executeTool('Grep', { pattern: 'beta' }, root);
    assert.equal(calls.length, 2);
    const [first, second] = calls.map(({ options }) => options.env);
    assert.equal(first.GIT_DIR, second.GIT_DIR);
    assert.equal(first.GIT_WORK_TREE, root);
    assert.ok(!first.GIT_DIR.includes('\\'), first.GIT_DIR);
    assert.deepEqual(fs.readdirSync(first.GIT_DIR), []);
    assert.ok(!insideFolder(fs.realpathSync.native(first.GIT_DIR), fs.realpathSync.native(root)));
  });

  for (const shape of ['a repository', 'a folder without .git'])
    it(`Scenario: Given a temporary folder the builder cannot make its base in when the Grep tool searches ${shape} then the outside refusal answers with no error number or temporary path and nothing starts`, async t => {
      const root =
        shape === 'a repository'
          ? handMadeRepository(folder)
          : (write(path.join(folder, 'plain', 'a.txt'), 'alpha x\n'),
            fs.realpathSync(path.join(folder, 'plain')));
      const missing = path.join(folder, 'missing-temporary-folder');
      withNoUsableFolder(t, missing);
      const { tools, calls } = loadTools();
      const reply = await tools.executeTool('Grep', { pattern: 'alpha' }, root);
      assert.equal(reply, OUTSIDE);
      assert.ok(!reply.includes('ENOENT') && !reply.includes(missing), reply);
      assert.equal(calls.length, 0);
    });

  it('Scenario: Given a folder with no file to search and a temporary folder the builder cannot use when the Grep tool searches then it answers that nothing matched, as before', async t => {
    fs.mkdirSync(path.join(folder, 'empty'));
    withNoUsableFolder(t, path.join(folder, 'missing-temporary-folder'));
    const { tools, calls } = loadTools();
    const reply = await tools.executeTool('Grep', { pattern: 'alpha' }, path.join(folder, 'empty'));
    assert.equal(reply, '(no matches within inspection limits)');
    assert.equal(calls.length, 0);
  });

  for (const [change, apply] of [
    ['removed', dir => fs.rmSync(dir, { recursive: true, force: true })],
    ['given a file', dir => fs.writeFileSync(path.join(dir, 'config'), '[core]\n\tbare = true\n')],
  ])
    it(`Scenario: Given the Grep tool's empty folder ${change} after a search when the Grep tool searches again then git starts with an empty folder again`, async () => {
      const { root } = scratchRepository(folder);
      const { tools, calls } = loadTools();
      await tools.executeTool('Grep', { pattern: 'alpha' }, root);
      apply(calls[0].options.env.GIT_DIR);
      await tools.executeTool('Grep', { pattern: 'beta' }, root);
      assert.equal(calls.length, 2);
      const second = calls[1].options.env.GIT_DIR;
      assert.deepEqual(fs.readdirSync(second), []);
      assert.ok(!insideFolder(fs.realpathSync.native(second), fs.realpathSync.native(root)));
    });
});

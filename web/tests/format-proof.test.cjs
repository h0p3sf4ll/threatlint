'use strict';
// Feature: the formatting proof accepts only changes that leave a file the same program.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const prettier = require('prettier');
const proof = require('../scripts/format-proof.cjs');

const REPO_ROOT = path.join(__dirname, '..', '..');
const SCRIPT = proof.parseOptionsFor('web/lib/sample.cjs');

const SAME_PROGRAM = [
  {
    change: 'indentation',
    before: 'function f(){\nreturn 1}\n',
    after: 'function f() {\n  return 1;\n}\n',
  },
  {
    change: 'line wrapping',
    before: 'const x = call(alpha, beta, gamma);\n',
    after: 'const x = call(\n  alpha,\n  beta,\n  gamma,\n);\n',
  },
  {
    change: 'quotes',
    before: 'const s = "it\'s";\nconst t = "plain";\n',
    after: "const s = 'it\\'s';\nconst t = 'plain';\n",
  },
  {
    change: 'semicolons',
    before: 'let a = 1\nlet b = 2\n',
    after: 'let a = 1;\nlet b = 2;\n',
  },
  {
    change: 'trailing commas',
    before: 'f([1, 2], { a: 1 });\n',
    after: 'f([1, 2,], { a: 1, },);\n',
  },
  {
    change: 'redundant parentheses',
    before: 'const y = (a + (b * c));\nconst g = (z) => (z);\n',
    after: 'const y = a + b * c;\nconst g = z => z;\n',
  },
  {
    change: 'hexadecimal spelling of a number',
    before: 'const n = 0XFF;\n',
    after: 'const n = 255;\n',
  },
  {
    change: 'trailing zero of a decimal',
    before: 'const price = 1.50;\n',
    after: 'const price = 1.5;\n',
  },
  {
    change: 'spelling of a bigint',
    before: 'const big = 0xFFn;\n',
    after: 'const big = 255n;\n',
  },
  {
    change: 'quotes around a directive',
    before: '"use strict";\nf();\n',
    after: "'use strict';\nf();\n",
  },
  {
    change: 'a re-indented block comment',
    before: 'function f() {\n      /* note\n         more */\n  return 1;\n}\n',
    after: 'function f() {\n  /* note\n   more */\n  return 1;\n}\n',
  },
  {
    change: 'trailing spaces after a line comment',
    before: '// keep this   \nf();\n',
    after: '// keep this\nf();\n',
  },
  {
    change: 'a semicolon added before a line pragma',
    before: 'foo(bar) // eslint-disable-line no-undef\n',
    after: 'foo(bar); // eslint-disable-line no-undef\n',
  },
  {
    change: 'a re-indented next-line pragma',
    before: 'if (x) {\n// eslint-disable-next-line no-undef\nfoo(bar)\n}\n',
    after: 'if (x) {\n  // eslint-disable-next-line no-undef\n  foo(bar);\n}\n',
  },
  {
    change: 'a c8 pragma kept above its statement',
    before: '/* c8 ignore next 2 */\nif (a)\n  b()\nc()\n',
    after: '/* c8 ignore next 2 */\nif (a)\n  b();\nc();\n',
  },
  {
    change: 'a hash-bang whose line end became LF',
    before: '#!/usr/bin/env node\r\nmain()\r\n',
    after: '#!/usr/bin/env node\nmain();\n',
  },
  {
    change: 'a byte-order mark kept',
    before: '\uFEFFx()\n',
    after: '\uFEFFx();\n',
  },
];

const DIFFERENT_PROGRAM = [
  {
    change: 'an operator changed',
    before: 'const r = a + b;\n',
    after: 'const r = a - b;\n',
  },
  {
    change: 'a literal changed',
    before: 'const limit = 10;\n',
    after: 'const limit = 11;\n',
  },
  {
    change: 'a statement removed',
    before: 'first();\nsecond();\n',
    after: 'first();\n',
  },
  {
    change: 'two statements swapped',
    before: 'first();\nsecond();\n',
    after: 'second();\nfirst();\n',
  },
  {
    change: 'an identifier renamed',
    before: 'let count = 1;\n',
    after: 'let total = 1;\n',
  },
  {
    change: 'loose equality made strict',
    before: 'if (a == b) f();\n',
    after: 'if (a === b) f();\n',
  },
  {
    change: 'an await removed',
    before: 'async function f() {\n  await g();\n}\n',
    after: 'async function f() {\n  g();\n}\n',
  },
  {
    change: 'an optional chain removed',
    before: 'const v = a?.b;\n',
    after: 'const v = a.b;\n',
  },
  {
    change: 'a regular-expression flag changed',
    before: 'const re = /token/g;\n',
    after: 'const re = /token/gi;\n',
  },
  {
    change: "a template literal's text changed",
    before: 'const m = `hi ${name}`;\n',
    after: 'const m = `hello ${name}`;\n',
  },
  {
    change: 'a directive removed',
    before: "'use strict';\nf();\n",
    after: 'f();\n',
  },
  {
    change: 'a comment removed',
    before: '// explains why\nf();\n',
    after: 'f();\n',
    reason: /comments differ at comment 1 .*removed/,
  },
  {
    change: 'a comment added',
    before: 'f();\n',
    after: 'f(); // added\n',
    reason: /comments differ at comment 1 .*added/,
  },
  {
    change: "a suppression comment's text changed",
    before: '// eslint-disable-next-line no-undef\nf();\n',
    after: '// eslint-disable-next-line no-unused-vars\nf();\n',
  },
  {
    change: 'a property key changed',
    before: 'const o = { alpha: 1 };\n',
    after: 'const o = { beta: 1 };\n',
  },
  {
    change: 'a default parameter changed',
    before: 'function f(a = 1) {\n  return a;\n}\n',
    after: 'function f(a = 2) {\n  return a;\n}\n',
  },
  {
    change: 'a missing break',
    before: 'switch (k) {\n  case 1:\n    a();\n    break;\n  case 2:\n    b();\n}\n',
    after: 'switch (k) {\n  case 1:\n    a();\n  case 2:\n    b();\n}\n',
  },
  {
    change: 'a changed label',
    before: 'outer: for (;;) {\n  break outer;\n}\n',
    after: 'inner: for (;;) {\n  break inner;\n}\n',
  },
  {
    change: 'a string literal changed',
    before: "f('a');\n",
    after: "f('b');\n",
  },
  {
    change: 'a regular-expression pattern changed',
    before: 'const re = /a+/g;\n',
    after: 'const re = /a*/g;\n',
  },
  {
    change: "a template literal's raw text changed",
    before: 'const s = String.raw`\\x41`;\n',
    after: 'const s = String.raw`A`;\n',
  },
  {
    change: "a directive's spelling changed",
    before: "'use\\x20strict';\nf();\n",
    after: "'use strict';\nf();\n",
  },
  {
    change: 'a parenthesized string became a directive',
    before: "('use strict');\nf();\n",
    after: "'use strict';\nf();\n",
  },
  {
    change: 'a bigint changed',
    before: 'const big = 1n;\n',
    after: 'const big = 2n;\n',
  },
  {
    change: 'the sign of a zero changed',
    before: 'const z = -0;\n',
    after: 'const z = +0;\n',
  },
  {
    change: 'a space added at the start of a comment',
    before: '//eslint-disable\nf();\n',
    after: '// eslint-disable\nf();\n',
  },
  {
    change: 'an ordinary comment moved past code',
    before: 'a();\n// later\nb();\n',
    after: 'a();\nb();\n// later\n',
  },
  {
    change: 'a c8 pragma moved to the next statement',
    before: '/* c8 ignore next */\nif (a) b();\nc();\n',
    after: 'if (a) b();\n/* c8 ignore next */\nc();\n',
  },
  {
    change: 'a @ts-ignore moved to the next statement',
    before: '// @ts-ignore\nconst a = b;\nconst c = d;\n',
    after: 'const a = b;\n// @ts-ignore\nconst c = d;\n',
  },
  {
    change: 'a next-line pragma moved to the end of its line',
    before: '// eslint-disable-next-line no-undef\nfoo(bar);\n',
    after: 'foo(bar); // eslint-disable-next-line no-undef\n',
  },
  {
    change: 'a line pragma moved to a line of its own',
    before: 'foo(\n  bar // eslint-disable-line no-undef\n);\n',
    after: 'foo(\n  bar\n  // eslint-disable-line no-undef\n);\n',
  },
  {
    change: 'a next-line pragma moved onto the line before it',
    before: 'const a = 1;\n// eslint-disable-next-line no-undef\nconst b = u;\n',
    after: 'const a = 1 // eslint-disable-next-line no-undef\n;\nconst b = u;\n',
  },
  {
    change: 'the line under a next-line pragma wrapped',
    before: '// eslint-disable-next-line no-undef\nf(alpha, beta);\n',
    after: '// eslint-disable-next-line no-undef\nf(\n  alpha,\n  beta,\n);\n',
  },
  {
    change: 'a comment moved out of its block',
    before: 'if (a) {\n  b();\n  // end\n}\n',
    after: 'if (a) {\n  b();\n}\n// end\n',
  },
  {
    change: 'the second line covered by c8 ignore next 2 split',
    before: '/* c8 ignore next 2 */\nf();\ng(); h();\n',
    after: '/* c8 ignore next 2 */\nf();\ng();\nh();\n',
  },
  {
    change: 'a line covered by c8 ignore next 2 moved up',
    before: '/* c8 ignore next 2 */\nif (a)\n  b();\nc();\n',
    after: '/* c8 ignore next 2 */\nif (a) b();\nc();\n',
  },
  {
    change: 'a hash-bang became a line comment',
    before: '#!/usr/bin/env node\nmain();\n',
    after: '///usr/bin/env node\nmain();\n',
  },
  {
    change: 'a byte-order mark removed',
    before: '\uFEFFx();\n',
    after: 'x();\n',
  },
  {
    change: 'a byte-order mark added',
    before: 'x();\n',
    after: '\uFEFFx();\n',
  },
];

// A realistic CommonJS module written in the dense style the formatter will rewrite.
const SAMPLE = [
  '"use strict";',
  "const fs = require('node:fs'), path = require('node:path');",
  '/**',
  '   * Reads a report.',
  '   * @param {string} file',
  '   */',
  '// threatlint-ignore: fixture path only',
  'function readReport(file, { limit = 0X10, strict = true } = {}) {',
  '  const text = fs.readFileSync(path.resolve(file), "utf8"); if (!text) return null;',
  '  const rows = text.split(/\\r?\\n/g).filter((row) => (row.trim() !== ""));',
  '  // eslint-disable-next-line eqeqeq',
  '  if (limit != null && rows.length > limit) throw new Error(`Too many rows: ${rows.length}`);',
  '  return { rows, strict, size: 1.50, counts: { total: rows.length, empty: 0, }, };',
  '}',
  'async function load(files) { const out = []; for (const file of files) { out.push(await',
  'Promise.resolve(readReport(file)?.rows ?? [])); } return out; }',
  "module.exports = { readReport, load, 'quoted-key': true };",
  '',
].join('\n');

function git(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

// A throwaway repository whose base is a tree id, so no commit or identity is needed.
function withRepository(files, edit, paths = []) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'format-proof-'));
  try {
    git(dir, ['init', '-q']);
    git(dir, ['config', 'core.autocrlf', 'false']);
    for (const [name, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), text);
    }
    git(dir, ['add', '--all']);
    const base = git(dir, ['write-tree']).trim();
    edit(dir);
    const lines = [];
    const io = { out: line => lines.push(line), err: line => lines.push(line) };
    const code = proof.main(['--base', base, ...paths], io, dir);
    return { code, output: lines.join('\n') };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('Feature: a formatting-only change is proven to be the same program', () => {
  for (const row of SAME_PROGRAM) {
    it(`Scenario: Given ${row.change} when the texts are compared then they are the same`, () => {
      const result = proof.compareSources(row.before, row.after, SCRIPT);
      assert.equal(result.same, true, result.reason);
    });
  }
});

describe('Feature: a change of meaning is rejected with the place where it differs', () => {
  for (const row of DIFFERENT_PROGRAM) {
    it(`Scenario: Given ${row.change} when the texts are compared then the proof fails`, () => {
      const result = proof.compareSources(row.before, row.after, SCRIPT);
      assert.equal(result.same, false);
      assert.match(result.reason, /line \d+/);
      if (row.reason) assert.match(result.reason, row.reason);
    });
  }

  it('Scenario: Given new text that does not parse when compared then the proof fails', () => {
    const result = proof.compareSources('f(1);\n', 'f(1;\n', SCRIPT);
    assert.equal(result.same, false);
    assert.match(result.reason, /new text does not parse/);
  });
});

describe('Feature: parse options follow the kind of file', () => {
  it('Scenario: Given a .mjs file when options are chosen then it parses as a module', () => {
    assert.equal(proof.parseOptionsFor('web/scripts/tool.mjs').sourceType, 'module');
  });

  it('Scenario: Given CommonJS when options are chosen then a top-level return is allowed', () => {
    const result = proof.compareSources('return;\n', 'return;\n', SCRIPT);
    assert.equal(result.same, true, result.reason);
  });

  it('Scenario: Given a classic web/public script when parsed then top-level return fails', () => {
    const options = proof.parseOptionsFor('web/public/app.js');
    assert.equal(options.sourceType, 'script');
    assert.throws(() => proof.parseSource('return;\n', options), SyntaxError);
  });

  it('Scenario: Given a hash-bang line when the texts are compared then it parses', () => {
    const before = '#!/usr/bin/env node\nmain()\n';
    const after = '#!/usr/bin/env node\nmain();\n';
    assert.equal(proof.compareSources(before, after, SCRIPT).same, true);
  });
});

describe('Feature: Prettier output with the repository configuration is proven equivalent', () => {
  it('Scenario: Given a dense sample when Prettier formats it then the proof passes', async () => {
    const filepath = path.join(REPO_ROOT, 'web', 'lib', 'format-proof-sample.cjs');
    const config = await prettier.resolveConfig(filepath, { editorconfig: false });
    assert.equal(config.printWidth, 100);
    const formatted = await prettier.format(SAMPLE, { ...config, filepath });
    assert.notEqual(formatted, SAMPLE);
    const result = proof.compareSources(SAMPLE, formatted, SCRIPT);
    assert.equal(result.same, true, result.reason);
  });

  it('Scenario: Given a pragma over a split line when formatted then it fails', async () => {
    const filepath = path.join(REPO_ROOT, 'web', 'lib', 'format-proof-sample.cjs');
    const config = await prettier.resolveConfig(filepath, { editorconfig: false });
    const source = '// threatlint-ignore: reviewed\nconst a = f(1), b = g(2);\n';
    const formatted = await prettier.format(source, { ...config, filepath });
    const result = proof.compareSources(source, formatted, SCRIPT);
    assert.equal(result.same, false);
    assert.match(result.reason, /the code after pragma .* changed/);
  });
});

describe('Feature: the command line names each file that differs', () => {
  it('Scenario: Given a reformatted file when the proof runs then it exits 0', () => {
    const files = { 'lib/a.cjs': 'const a = { x: 1, y: "two" }\n' };
    const result = withRepository(files, dir => {
      fs.writeFileSync(path.join(dir, 'lib/a.cjs'), "const a = { x: 1, y: 'two' };\n");
    });
    assert.equal(result.code, 0, result.output);
    assert.match(result.output, /1 file\(s\) compared/);
  });

  it('Scenario: Given a changed and a broken file when the proof runs then both are named', () => {
    const files = { 'lib/a.cjs': 'a(1);\n', 'lib/b.js': 'b(2);\n', 'notes.md': '# n\n' };
    const result = withRepository(files, dir => {
      fs.writeFileSync(path.join(dir, 'lib/a.cjs'), 'a(2);\n');
      fs.writeFileSync(path.join(dir, 'lib/b.js'), 'b(2;\n');
      fs.writeFileSync(path.join(dir, 'notes.md'), '# changed\n');
    });
    assert.equal(result.code, 1);
    assert.match(result.output, /FAIL lib\/a\.cjs: syntax tree differs at .*old line 1/);
    assert.match(result.output, /FAIL lib\/b\.js: the new text does not parse/);
    assert.match(result.output, /FAIL notes\.md: not a JavaScript file/);
  });

  it('Scenario: Given a moved pragma when the proof runs then it exits 1 and names it', () => {
    const files = { 'lib/a.cjs': '/* c8 ignore next */\nif (a) b();\nc();\n' };
    const result = withRepository(files, dir => {
      const moved = 'if (a) b();\n/* c8 ignore next */\nc();\n';
      fs.writeFileSync(path.join(dir, 'lib/a.cjs'), moved);
    });
    assert.equal(result.code, 1, result.output);
    assert.match(result.output, /FAIL lib\/a\.cjs: comments moved at comment 1 .*moved past code/);
  });

  it('Scenario: Given a newly added JavaScript file when the proof runs then it fails', () => {
    const result = withRepository({ 'lib/a.cjs': 'a();\n' }, dir => {
      fs.writeFileSync(path.join(dir, 'lib/new.cjs'), 'b();\n');
      git(dir, ['add', 'lib/new.cjs']);
    });
    assert.equal(result.code, 1, result.output);
    assert.match(result.output, /FAIL lib\/new\.cjs: the file is new/);
  });

  it('Scenario: Given a file made executable when the proof runs then it fails', () => {
    const result = withRepository({ 'lib/a.cjs': 'a();\n' }, dir => {
      fs.chmodSync(path.join(dir, 'lib/a.cjs'), 0o755);
      git(dir, ['update-index', '--chmod=+x', 'lib/a.cjs']);
    });
    assert.equal(result.code, 1, result.output);
    assert.match(result.output, /FAIL lib\/a\.cjs: the file mode changed from 100644 to 100755/);
  });

  it('Scenario: Given an explicit non-JavaScript path when the proof runs then it fails', () => {
    const result = withRepository(
      { 'a.cjs': 'a();\n', 'b.json': '{}\n' },
      dir => {
        fs.writeFileSync(path.join(dir, 'b.json'), '{ }\n');
      },
      ['b.json'],
    );
    assert.equal(result.code, 1, result.output);
    assert.match(result.output, /FAIL b\.json: not a JavaScript file/);
  });

  it('Scenario: Given the repository reached through a linked folder when an explicit path is given then the file is named from the repository root', t => {
    // CI runners spell the temp folder two ways (RUNNER~1 on Windows, /var and /private/var on
    // macOS), and git reports the root by its real name. A link reproduces that everywhere.
    const real = fs.mkdtempSync(path.join(os.tmpdir(), 'format-proof-'));
    const link = `${real}-link`;
    fs.symlinkSync(real, link, 'junction');
    t.after(() => {
      // A junction is removed like a folder and a symbolic link like a file; its target is untouched.
      if (process.platform === 'win32') fs.rmdirSync(link);
      else fs.unlinkSync(link);
      fs.rmSync(real, { recursive: true, force: true });
    });
    git(real, ['init', '-q']);
    git(real, ['config', 'core.autocrlf', 'false']);
    fs.writeFileSync(path.join(real, 'a.cjs'), 'a();\n');
    fs.writeFileSync(path.join(real, 'b.json'), '{}\n');
    git(real, ['add', '--all']);
    const base = git(real, ['write-tree']).trim();
    fs.writeFileSync(path.join(real, 'b.json'), '{ }\n');
    const lines = [];
    const io = { out: line => lines.push(line), err: line => lines.push(line) };

    const code = proof.main(['--base', base, 'b.json'], io, link);

    assert.equal(code, 1, lines.join('\n'));
    assert.match(lines.join('\n'), /FAIL b\.json: not a JavaScript file/);
  });

  it('Scenario: Given a deleted file when the proof runs then it fails', () => {
    const result = withRepository({ 'gone.cjs': 'x();\n' }, dir => {
      fs.rmSync(path.join(dir, 'gone.cjs'));
    });
    assert.equal(result.code, 1);
    assert.match(result.output, /FAIL gone\.cjs: the file was deleted/);
  });

  it('Scenario: Given no --base when the command runs then it is a usage error', () => {
    const lines = [];
    const code = proof.main([], { out: line => lines.push(line), err: line => lines.push(line) });
    assert.equal(code, 2);
    assert.match(lines.join('\n'), /--base is required/);
  });
});

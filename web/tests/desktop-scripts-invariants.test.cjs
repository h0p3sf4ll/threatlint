'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');

const WEB = path.join(__dirname, '..');

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-scripts-'));
  const options = { recursive: true, force: true, maxRetries: 20, retryDelay: 250 };
  t.after(() => fs.rmSync(directory, options));
  return directory;
}

function globToRegExp(pattern) {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  const source = escaped
    .replaceAll('**/', '\u0000')
    .replaceAll('**', '\u0001')
    .replaceAll('*', '[^/]*')
    .replaceAll('\u0000', '(?:.*/)?')
    .replaceAll('\u0001', '.*');
  return new RegExp(`^${source}$`);
}

function packagedBy(files) {
  const include = files.filter(item => !item.startsWith('!')).map(globToRegExp);
  const negated = files.filter(item => item.startsWith('!'));
  const exclude = negated.map(item => globToRegExp(item.slice(1)));
  return file => include.some(re => re.test(file)) && !exclude.some(re => re.test(file));
}

/** Static require closure of the desktop entry points: literal require() calls only. */
function requireClosure(entries) {
  const seen = new Set();
  const packages = new Set();
  const pending = entries.map(entry => path.join(WEB, entry));
  while (pending.length) {
    const file = pending.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    if (!/\.c?js$/.test(file)) continue;
    const source = fs.readFileSync(file, 'utf8');
    for (const [, , specifier] of source.matchAll(/require\(\s*(['"])([^'"]+)\1\s*\)/g)) {
      if (specifier.startsWith('.')) {
        pending.push(require.resolve(specifier, { paths: [path.dirname(file)] }));
      } else if (!specifier.startsWith('node:')) {
        const parts = specifier.split('/');
        packages.add(specifier.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0]);
      }
    }
  }
  const relative = [...seen].map(file => path.relative(WEB, file).split(path.sep).join('/'));
  return { files: relative.sort(), packages: [...packages].sort() };
}

describe('Feature: packaged desktop require closure', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(WEB, 'package.json'), 'utf8'));
  const entries = ['desktop/main.cjs', 'desktop/preload.cjs', 'desktop/splash-preload.cjs'];
  const closure = requireClosure(entries);

  it(
    'Scenario: Given the desktop entry points when packaged' + ' then every required file ships',
    () => {
      const shipped = packagedBy(manifest.build.files);
      assert.equal(manifest.main, 'desktop/main.cjs');
      assert.ok(closure.files.includes('server.js'));
      assert.ok(closure.files.length > 20, 'the closure must reach into lib/');
      assert.deepEqual(
        closure.files.filter(file => !shipped(file)),
        [],
      );
    },
  );

  it(
    'Scenario: Given runtime desktop code when it requires files' + ' then scripts/ is never used',
    () => {
      const outside = closure.files.filter(file => /^(scripts|tests|examples|\.\.)\//.test(file));
      assert.deepEqual(outside, []);
    },
  );

  it('Scenario: Given runtime desktop code when it requires packages then they ship too', () => {
    const shipped = new Set(Object.keys(manifest.dependencies));
    // Electron is the runtime itself; playwright is a lazy optional browser in lib/runtime.
    const known = new Set(['electron', 'playwright']);
    const unshipped = closure.packages.filter(name => !shipped.has(name) && !known.has(name));
    assert.deepEqual(unshipped, []);
  });
});

describe('Feature: desktop build fingerprint', () => {
  function fixture(t) {
    const base = temporary(t);
    const web = path.join(base, 'web');
    const write = (relative, value) => {
      const target = path.join(base, relative);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, value);
    };
    const script = path.join(web, 'scripts', 'desktop-sync.cjs');
    write(
      path.join('web', 'scripts', 'desktop-sync.cjs'),
      fs.readFileSync(path.join(WEB, 'scripts', 'desktop-sync.cjs')),
    );
    // desktop-sync.cjs loads it first, like every entry point (tests/program-search.test.cjs).
    write(
      path.join('web', 'lib', 'program-search.cjs'),
      fs.readFileSync(path.join(WEB, 'lib', 'program-search.cjs')),
    );
    write(path.join('web', 'package.json'), '{"version":"1.0.0"}');
    write(path.join('web', 'server.js'), 'server');
    write(path.join('web', 'lib', 'a.cjs'), 'lib a');
    write(path.join('web', 'public', 'app.js'), 'app');
    write(path.join('web', 'desktop', 'main.cjs'), 'main');
    write(path.join('src', 'threatlint', 'cli.py'), 'print(1)');
    t.after(() => {
      delete require.cache[script];
    });
    const { fingerprint } = require(script);
    return { fingerprint, write, base };
  }

  it('Scenario: Given the packaged inputs when hashed then a 16-hex fingerprint is stable', t => {
    const { fingerprint } = fixture(t);
    const first = fingerprint();
    assert.match(first, /^[0-9a-f]{16}$/);
    assert.equal(fingerprint(), first);
  });

  it(
    'Scenario: Given one changed byte in any input when hashed' + ' then the fingerprint changes',
    t => {
      const { fingerprint, write } = fixture(t);
      const before = fingerprint();
      for (const [file, original] of [
        [path.join('web', 'lib', 'a.cjs'), 'lib a'],
        [path.join('web', 'public', 'app.js'), 'app'],
        [path.join('web', 'desktop', 'main.cjs'), 'main'],
        [path.join('web', 'server.js'), 'server'],
        [path.join('src', 'threatlint', 'cli.py'), 'print(1)'],
      ]) {
        write(file, `${original}!`);
        assert.notEqual(fingerprint(), before, file);
        write(file, original);
        assert.equal(fingerprint(), before, file);
      }
    },
  );

  it(
    'Scenario: Given a renamed file with the same bytes when hashed' +
      ' then the fingerprint changes',
    t => {
      const { fingerprint, write, base } = fixture(t);
      const before = fingerprint();
      fs.rmSync(path.join(base, 'web', 'lib', 'a.cjs'));
      write(path.join('web', 'lib', 'b.cjs'), 'lib a');
      assert.notEqual(fingerprint(), before);
    },
  );

  it(
    'Scenario: Given caches and non-packaged files when hashed' +
      ' then the fingerprint ignores them',
    t => {
      const { fingerprint, write } = fixture(t);
      const before = fingerprint();
      write(path.join('web', 'lib', '.DS_Store'), 'finder');
      write(path.join('src', 'threatlint', '__pycache__', 'cli.cpython-312.pyc'), 'bytecode');
      write(path.join('web', 'tests', 'new.test.cjs'), 'test');
      write(path.join('web', 'scripts', 'other.cjs'), 'script');
      write(path.join('web', 'node_modules', 'x', 'index.js'), 'dependency');
      write(path.join('web', 'release', 'win-unpacked', 'Threatlint.exe'), 'binary');
      assert.equal(fingerprint(), before);
    },
  );
});

describe('Feature: headless MCP client example state directory', () => {
  function runClient(argv) {
    const recorded = { transports: [], errors: [], connects: 0 };
    let finish;
    const done = new Promise(resolve => {
      finish = resolve;
    });
    const examples = path.join(WEB, 'examples');
    const stubs = {
      // Inert here: its effect is on the real process (tests/program-search.test.cjs).
      '../lib/program-search.cjs': {},
      'node:fs': fs,
      'node:path': path,
      'node:timers/promises': { setTimeout: async () => {} },
      '@modelcontextprotocol/sdk/client/index.js': {
        Client: class {
          async connect() {
            recorded.connects += 1;
            throw new Error('stopped before any tool call');
          }
          async close() {}
        },
      },
      '@modelcontextprotocol/sdk/client/stdio.js': {
        StdioClientTransport: class {
          constructor(options) {
            recorded.transports.push(options);
          }
          async close() {}
        },
      },
    };
    const fakeProcess = {
      argv: ['node', 'mcp-client.cjs', ...argv],
      env: { PATH: 'p' },
      execPath: 'fake-node',
      exitCode: undefined,
    };
    const report = message => {
      recorded.errors.push(message);
      finish();
    };
    const console = { log: () => {}, error: report };
    const module = { exports: {} };
    const source = fs.readFileSync(path.join(examples, 'mcp-client.cjs'), 'utf8');
    vm.runInNewContext(source, {
      module,
      process: fakeProcess,
      console,
      __dirname: examples,
      require: name => {
        if (!Object.hasOwn(stubs, name)) throw new Error(`unexpected require ${name}`);
        return stubs[name];
      },
    });
    return done.then(() => ({ ...recorded, exitCode: fakeProcess.exitCode }));
  }

  const INSIDE =
    'Use a state directory outside the scanned repository so profile files do not ' +
    'affect the scan';

  function layout(t) {
    const root = fs.realpathSync(temporary(t));
    const repo = path.join(root, 'repo');
    fs.mkdirSync(repo);
    return { root, repo };
  }

  it(
    'Scenario: Given a state dir inside the repository when started' + ' then it is refused',
    async t => {
      const { repo } = layout(t);
      for (const state of [
        repo,
        path.join(repo, 'state'),
        path.join(repo, 'a', 'b'),
        path.join(repo, '..hidden'),
      ]) {
        const result = await runClient([repo, state]);
        assert.deepEqual(result.errors, [INSIDE], state);
        assert.equal(result.exitCode, 1);
        assert.deepEqual(result.transports, [], 'no MCP server is started');
      }
    },
  );

  it(
    'Scenario: Given links into the repository when started' + ' then realpaths are compared',
    async t => {
      const { root, repo } = layout(t);
      const link = path.join(root, 'link-to-repo');
      fs.symlinkSync(repo, link, 'junction');
      for (const [repoArgument, state] of [
        [repo, path.join(link, 'state')],
        [link, path.join(repo, 'state')],
      ]) {
        const result = await runClient([repoArgument, state]);
        assert.deepEqual(result.errors, [INSIDE], state);
        assert.deepEqual(result.transports, []);
      }
    },
  );

  it('Scenario: Given relative paths when started then the usage line is printed', async () => {
    const usage = 'Usage: node web/examples/mcp-client.cjs ABSOLUTE_REPO_PATH ABSOLUTE_STATE_DIR';
    const absolute = path.join(os.tmpdir(), 'threatlint-absolute');
    for (const argv of [[], ['repo', absolute], [absolute, 'state']]) {
      const result = await runClient(argv);
      assert.deepEqual(result.errors, [usage]);
      assert.deepEqual(result.transports, []);
    }
  });

  it(
    'Scenario: Given a sibling state dir when started' + ' then the server gets that resolved dir',
    async t => {
      const { root, repo } = layout(t);
      const state = path.join(root, 'repo-state');
      const result = await runClient([repo, state]);
      assert.equal(result.transports.length, 1);
      const [transport] = result.transports;
      assert.equal(transport.command, 'fake-node');
      assert.deepEqual([...transport.args], [path.join(WEB, 'scripts', 'mcp.cjs')]);
      assert.equal(transport.env.THREATLINT_STATE_DIR, state);
      assert.equal(result.connects, 1);
    },
  );
});

describe('Feature: MCP reference generation uses inert services', () => {
  const scripts = path.join(WEB, 'scripts');
  const source = fs.readFileSync(path.join(scripts, 'mcp-reference.cjs'), 'utf8');
  const reference = path.resolve(scripts, '..', '..', 'docs', 'mcp-tools.md');
  const spec = path.resolve(scripts, '..', 'public', 'mcp-openapi.json');
  // One tool per grouped name, so render() succeeds and the --check branch is reached.
  // A group row may sit on one line or be wrapped over several; the names read the same.
  const grouped = [
    ...source.matchAll(/^ {2}\[\s*'[^']+',\s*'[^']+',\s*\[([^\]]+)\],?\s*\],$/gm),
  ].flatMap(([, names]) => names.match(/'[^']+'/g).map(name => name.slice(1, -1)));
  const tools = grouped.map(name => ({
    name,
    description: `Does ${name}.`,
    annotations: { readOnlyHint: true },
    inputSchema: { type: 'object', properties: {} },
  }));

  function runReference(argv, existing) {
    const recorded = { servers: [], writes: [], reads: [], logs: [], errors: [] };
    let finish;
    const done = new Promise(resolve => {
      finish = resolve;
    });
    const stubs = {
      // Inert here: its effect is on the real process (tests/program-search.test.cjs).
      '../lib/program-search.cjs': {},
      'node:path': path,
      'node:fs': {
        existsSync: file => existing?.[file] !== undefined,
        readFileSync: file => {
          recorded.reads.push(file);
          return existing[file];
        },
        writeFileSync: (file, content) => recorded.writes.push({ file, content }),
      },
      '@modelcontextprotocol/sdk/client/index.js': {
        Client: class {
          async connect() {}
          async listTools() {
            return { tools };
          }
          async close() {}
        },
      },
      '@modelcontextprotocol/sdk/inMemory.js': {
        InMemoryTransport: { createLinkedPair: () => [{}, {}] },
      },
      '../lib/mcp.cjs': {
        createMcpServer: options => {
          recorded.servers.push(options);
          return { connect: async () => {}, close: async () => {} };
        },
      },
    };
    const fakeProcess = { argv: ['node', 'mcp-reference.cjs', ...argv], exitCode: undefined };
    const console = {
      log: message => {
        recorded.logs.push(message);
        finish();
      },
      error: message => {
        recorded.errors.push(message);
        finish();
      },
    };
    vm.runInNewContext(source, {
      module: { exports: {} },
      __dirname: scripts,
      process: fakeProcess,
      console,
      require: name => {
        if (!Object.hasOwn(stubs, name)) throw new Error(`unexpected require ${name}`);
        return stubs[name];
      },
    });
    return done.then(() => ({ ...recorded, exitCode: fakeProcess.exitCode }));
  }

  const STALE =
    'MCP reference is stale. Run npm --prefix web run docs:mcp and commit ' + 'docs/mcp-tools.md.';

  it(
    'Scenario: Given --check when the reference is generated' + ' then only frozen stubs back it',
    async () => {
      assert.ok(grouped.length > 50, 'the grouped tool names were read from the script');
      const { servers, writes, errors } = await runReference(['--check'], undefined);
      assert.deepEqual(errors, [STALE]);
      assert.deepEqual(writes, []);
      assert.equal(servers.length, 1);
      const { store, ...services } = servers[0];
      assert.deepEqual(Object.keys(services).sort(), [
        'avitRuns',
        'conversations',
        'designInputs',
        'history',
        'intelligence',
        'reports',
        'reviews',
        'runtime',
        'scanImports',
        'scannerBatch',
        'securityScanner',
        'sources',
        'twoShellFleet',
        'workspaces',
      ]);
      for (const [name, service] of Object.entries(services)) {
        assert.equal(Object.isFrozen(service), true, name);
        assert.deepEqual(Reflect.ownKeys(service), [], name);
      }
      assert.deepEqual(Object.keys(store), ['sessions']);
      assert.equal(store.sessions.size, 0);
    },
  );

  it(
    'Scenario: Given no flag when the reference is generated' +
      ' then docs/mcp-tools.md and the OpenAPI document are written once',
    async () => {
      const result = await runReference([], undefined);
      assert.deepEqual(result.errors, []);
      assert.deepEqual(
        result.writes.map(write => write.file),
        [reference, spec],
      );
      // The three discovery calls, then every tool.
      const { paths } = JSON.parse(result.writes[1].content);
      assert.deepEqual(
        Object.keys(paths).slice(3),
        grouped.map(name => `/api/mcp#${name}`),
      );
      assert.match(result.writes[0].content, /^---\ntitle: "MCP tool reference"/);
      assert.ok(result.writes[0].content.includes(`exposes **${tools.length} tools**`));
      assert.deepEqual(result.reads, [], 'generation does not read the old reference');
    },
  );

  it(
    'Scenario: Given --check with a stale or current reference when checked' +
      ' then it compares and never writes',
    async () => {
      const { writes } = await runReference([], undefined);
      const generated = Object.fromEntries(writes.map(({ file, content }) => [file, content]));
      const edited = file => ({ ...generated, [file]: `${generated[file]}\nedited by hand\n` });
      const stale = await runReference(['--check'], edited(reference));
      assert.deepEqual(stale.errors, [STALE]);
      assert.equal(stale.exitCode, 1);
      assert.deepEqual(stale.reads, [reference]);
      assert.deepEqual(stale.writes, []);
      const staleSpec = await runReference(['--check'], edited(spec));
      assert.deepEqual(staleSpec.errors, [
        STALE.replace('docs/mcp-tools.md', 'web/public/mcp-openapi.json'),
      ]);
      const crlf = Object.fromEntries(
        writes.map(({ file, content }) => [file, content.replaceAll('\n', '\r\n')]),
      );
      const current = await runReference(['--check'], crlf);
      assert.deepEqual(current.errors, []);
      assert.deepEqual(current.logs, [
        `MCP reference matches all ${tools.length} registered tools.`,
      ]);
      assert.equal(current.exitCode, undefined);
      assert.deepEqual(current.writes, []);
    },
  );

  it('Scenario: Given an unknown argument when started then nothing is discovered', async () => {
    for (const argv of [['--write'], ['--check', '--check']]) {
      const result = await runReference(argv, undefined);
      assert.deepEqual(result.errors, ['Usage: node scripts/mcp-reference.cjs [--check]']);
      assert.deepEqual(result.servers, []);
      assert.deepEqual(result.writes, []);
    }
  });
});

describe('Feature: profile image smoke cleans up only its own Docker volumes', () => {
  function runSmoke(t) {
    const root = temporary(t);
    const recorded = { execs: [], managers: [], closes: 0, stderr: [] };
    const uuids = [
      'abcdef12-3456-4789-8abc-def012345678',
      '11111111-1111-4111-8111-111111111111',
      '22222222-2222-4222-8222-222222222222',
    ];
    let finish;
    const done = new Promise(resolve => {
      finish = resolve;
    });
    const scripts = path.join(WEB, 'scripts');
    const stubs = {
      // Inert here: its effect is on the real process (tests/program-search.test.cjs).
      '../lib/program-search.cjs': {},
      'node:assert/strict': assert,
      'node:crypto': { randomUUID: () => uuids.shift() },
      'node:fs': fs,
      'node:os': { tmpdir: () => root },
      'node:path': path,
      'node:http': {},
      'node:util': require('node:util'),
      'node:child_process': {
        execFile: (command, args, callback) => {
          recorded.execs.push([command, [...args]]);
          callback(null, { stdout: '', stderr: '' });
        },
      },
      '../lib/profile-workers.cjs': {
        createProfileWorkers: options => {
          recorded.managers.push({ ...options });
          return {
            acquire: async () => {
              throw new Error('Docker is not used in tests');
            },
            close: async () => {
              recorded.closes += 1;
            },
          };
        },
      },
    };
    const fakeProcess = {
      env: {},
      exitCode: undefined,
      stdout: { write: () => {} },
      stderr: {
        write: text => {
          recorded.stderr.push(text);
          finish();
        },
      },
    };
    vm.runInNewContext(fs.readFileSync(path.join(scripts, 'profile-image-smoke.cjs'), 'utf8'), {
      module: { exports: {} },
      __dirname: scripts,
      process: fakeProcess,
      require: name => {
        if (!Object.hasOwn(stubs, name)) throw new Error(`unexpected require ${name}`);
        return stubs[name];
      },
    });
    return done.then(() => ({ ...recorded, root, exitCode: fakeProcess.exitCode }));
  }

  it(
    'Scenario: Given a failing smoke run when it cleans up' +
      ' then only the two exact named volumes are removed',
    async t => {
      const result = await runSmoke(t);
      assert.deepEqual(result.stderr, ['Docker is not used in tests\n']);
      assert.equal(result.exitCode, 1);
      assert.deepEqual(result.execs, [
        ['docker', ['volume', 'rm', 'threatlint-ci-abcdef12-11111111-1111-4111-8111-111111111111']],
        ['docker', ['volume', 'rm', 'threatlint-ci-abcdef12-22222222-2222-4222-8222-222222222222']],
      ]);
      assert.equal(result.closes, 1);
      assert.equal(result.managers.length, 1);
      const [manager] = result.managers;
      assert.equal(manager.namespace, 'ci-abcdef12');
      assert.equal(manager.mode, 'docker');
      assert.equal(manager.image, 'threatlint-profile:local');
      assert.equal(path.dirname(manager.directory), result.root);
      assert.equal(fs.existsSync(manager.directory), false, 'the profile directory is removed');
    },
  );
});

describe('Feature: video builder drives only local fixtures', () => {
  const source = fs.readFileSync(path.join(WEB, 'scripts', 'build-videos.cjs'), 'utf8');

  it(
    'Scenario: Given the video scenes when pages and APIs are opened' +
      ' then every target is the loopback Workbench',
    () => {
      const gotos = [...source.matchAll(/page\.goto\(([^)]*)\)/g)].map(match => match[1]);
      const fetches = [...source.matchAll(/\bfetch\(([^,)]*)/g)].map(match => match[1]);
      assert.ok(gotos.length >= 7);
      assert.equal(fetches.length, 2);
      for (const target of [...gotos, ...fetches]) {
        assert.match(target, /^(ctx\.base|`\$\{ctx\.base\}\/[^`$]*`)$/, target);
      }
      assert.ok(source.includes('base: `http://127.0.0.1:${workbench.server.address().port}`'));
      assert.ok(source.includes('demoUrl: `http://127.0.0.1:${demo.address().port}`'));
      const listens = [...source.matchAll(/\.listen\(([^,]*), '([^']*)'/g)];
      assert.deepEqual(
        listens.map(match => [match[1], match[2]]),
        [
          ['0', '127.0.0.1'],
          ['0', '127.0.0.1'],
        ],
      );
      assert.ok(source.includes('target: ctx.demoUrl'), 'runtime scans hit the local demo app');
    },
  );

  it(
    'Scenario: Given the video Workbench when it is created' +
      ' then the model and source accounts are fakes',
    () => {
      const call = source.match(/createWorkbench\(\{([\s\S]*?)\}\)/);
      assert.ok(call, 'the Workbench is created in build-videos.cjs');
      assert.match(call[1], /sourceManagers: fakeSourceManagers\(repo\)/);
      assert.match(call[1], /runProvider: async args =>/);
      assert.match(source, /if \(args\.purpose === 'chat'\) return chatAnswer\(args\);/);
      assert.match(source, /storageDir: path\.join\(WORK, 'state'\)/);
    },
  );
});

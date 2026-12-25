'use strict';

// The Workbench front end's threatlint:* document events are documented in
// web/tests/ui-events.json. These scenarios specify the static scanner that reads the scripts
// and the check that holds the catalogue to the code.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  checkCatalogue,
  checkTestNames,
  scanIpc,
  scanScript,
  scanTestNames,
} = require('./helpers/ui-events.cjs');

const only = (source, options) => scanScript(source, 'page.js', options);

const WEB = path.join(__dirname, '..');
const PUBLIC = path.join(WEB, 'public');
const catalogue = JSON.parse(fs.readFileSync(path.join(__dirname, 'ui-events.json'), 'utf8'));
const read = file => fs.readFileSync(file, 'utf8');
const listed = (dir, extension) =>
  fs
    .readdirSync(dir)
    .filter(name => name.endsWith(extension))
    .sort();

/** Scans every script in web/public; edit(file, source) may change a source in memory. */
function publicScans(edit = (_file, source) => source) {
  return listed(PUBLIC, '.js').map(file =>
    scanScript(edit(file, read(path.join(PUBLIC, file))), file, {
      relays: catalogue.relays[file] || [],
    }),
  );
}

const desktopIpc = () =>
  ['main.cjs', 'preload.cjs'].flatMap(file => scanIpc(read(path.join(WEB, 'desktop', file)), file));

/** Event names and text of the web/tests files, keyed by file name, for pinnedBy. */
function testFiles() {
  const names = {};
  const text = {};
  for (const file of listed(__dirname, '.cjs')) {
    if (file === path.basename(__filename)) continue;
    text[file] = read(path.join(__dirname, file));
    names[file] = [...new Set(scanTestNames(text[file], file).names.map(item => item.name))];
  }
  return { names, text };
}

/** The web/tests/helpers files, sub-folders included, as helpers/<path>; not ui-events.cjs. */
function helperFiles(dir = path.join(__dirname, 'helpers'), prefix = 'helpers') {
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name))
    .flatMap(entry => {
      const relative = `${prefix}/${entry.name}`;
      if (entry.isDirectory()) return helperFiles(path.join(dir, entry.name), relative);
      return entry.name.endsWith('.cjs') && relative !== 'helpers/ui-events.cjs' ? [relative] : [];
    });
}

const realCheck = (scans = publicScans()) =>
  checkCatalogue(catalogue, { scans, ipc: desktopIpc(), tests: testFiles() });

const disagree = problems =>
  'The front-end events and web/tests/ui-events.json disagree. Each line names the file:line ' +
  'or the entry and what to edit; a commit that moves, adds or removes a dispatch or listen ' +
  `site edits the entry in the same commit:\n${problems.join('\n')}`;

const misnamed = problems =>
  'A test, helper or script names a threatlint: event that web/tests/ui-events.json does not ' +
  'catalogue. Each line names the file:line and the name: fix the spelling, or catalogue the ' +
  `event if the code really dispatches or hears it:\n${problems.join('\n')}`;

describe('Feature: the scanner finds threatlint dispatch and listen sites on document', () => {
  it(
    'Scenario: Given a dispatch with an object detail, when scanned, then one dispatch site ' +
      'records its top-level keys and bubbles false',
    () => {
      const scan = only(
        "document.dispatchEvent(new CustomEvent('threatlint:x', { detail: { a: 1, b } }));",
      );
      assert.deepEqual(scan.problems, []);
      assert.deepEqual(scan.sites, [
        {
          name: 'threatlint:x',
          file: 'page.js',
          line: 1,
          role: 'dispatch',
          detail: { kind: 'object', keys: ['a', 'b'], spread: false },
          bubbles: false,
        },
      ]);
    },
  );

  it('Scenario: Given an init with bubbles true, when scanned, then the site bubbles', () => {
    const scan = only(
      "document.dispatchEvent(new CustomEvent('threatlint:x', { bubbles: true, detail: {} }));",
    );
    assert.equal(scan.sites[0].bubbles, true);
  });

  it(
    'Scenario: Given no init, an identifier detail, a frozen object and a spread, when ' +
      'scanned, then the details read none, opaque, the frozen keys and a spread',
    () => {
      const scan = only(
        [
          "document.dispatchEvent(new CustomEvent('threatlint:a'));",
          "document.dispatchEvent(new CustomEvent('threatlint:b', { detail: job }));",
          "document.dispatchEvent(new CustomEvent('threatlint:c', { detail: Object.freeze({ k }) }));",
          "document.dispatchEvent(new CustomEvent('threatlint:d', { detail: { ...rest, k: 1 } }));",
        ].join('\n'),
      );
      assert.deepEqual(scan.problems, []);
      assert.deepEqual(
        scan.sites.map(site => site.detail),
        [
          { kind: 'none', keys: [], spread: false },
          { kind: 'opaque', keys: [], spread: false },
          { kind: 'object', keys: ['k'], spread: false },
          { kind: 'object', keys: ['k'], spread: true },
        ],
      );
    },
  );

  it(
    'Scenario: Given a declared relay, when it is called with a literal name, then the call ' +
      'is a dispatch whose detail is its second argument',
    () => {
      const source = [
        'const emit = (name, detail) => document.dispatchEvent(new CustomEvent(name, { detail }));',
        "emit('threatlint:x', { a: 1 });",
      ].join('\n');
      const scan = only(source, { relays: ['emit'] });
      assert.deepEqual(scan.problems, []);
      assert.deepEqual(
        scan.sites.map(site => [site.name, site.line, site.role, site.detail.keys]),
        [['threatlint:x', 2, 'dispatch', ['a']]],
      );
    },
  );

  it(
    'Scenario: Given the same relay call with no relay declared, when scanned, then the ' +
      'literal is reported as an unclassified use and so is the relay body',
    () => {
      const source = [
        'const emit = (name, detail) => document.dispatchEvent(new CustomEvent(name, { detail }));',
        "emit('threatlint:x', { a: 1 });",
      ].join('\n');
      const scan = only(source);
      assert.deepEqual(scan.sites, []);
      assert.equal(scan.problems.length, 2);
      assert.match(scan.problems[0], /^page\.js:1 .*dynamic event name/);
      assert.match(scan.problems[1], /^page\.js:2 .*threatlint:x.*neither a dispatch nor a listen/);
    },
  );

  it(
    'Scenario: Given a declared relay whose CustomEvent bubbles, when it is called, then the ' +
      'call site reads bubbles from the relay init as a direct site does',
    () => {
      const source = [
        "emit('threatlint:x', { a: 1 });",
        'function emit(name, detail) {',
        '  document.dispatchEvent(new CustomEvent(name, { bubbles: true, detail }));',
        '}',
      ].join('\n');
      const scan = only(source, { relays: ['emit'] });
      assert.deepEqual(scan.problems, []);
      assert.deepEqual(
        scan.sites.map(site => [site.name, site.bubbles]),
        [['threatlint:x', true]],
      );
    },
  );

  it(
    'Scenario: Given a declared relay that dispatches on an element, builds no CustomEvent or ' +
      'passes an init that is not a literal, when scanned, then each is a problem',
    () => {
      const relay = body => `const emit = (name, detail) => ${body};\nemit('threatlint:x');`;
      const element = only(relay('node.dispatchEvent(new CustomEvent(name, { detail }))'), {
        relays: ['emit'],
      });
      assert.match(
        element.problems.join('\n'),
        /^page\.js:1 relay "emit" dispatches not on document/m,
      );
      const none = only(relay('console.log(name, detail)'), { relays: ['emit'] });
      assert.match(
        none.problems.join('\n'),
        /^page\.js: relay "emit" never dispatches a CustomEvent on document/m,
      );
      const opaque = only(relay('document.dispatchEvent(new CustomEvent(name, init))'), {
        relays: ['emit'],
      });
      assert.match(opaque.problems.join('\n'), /relay "emit" .*its init is not an object literal/);
      // A relay that already has a problem is not also reported as never dispatching, and one
      // relay's problem does not silence another's, even one whose name begins with it.
      for (const scan of [element, opaque]) {
        assert.equal(
          scan.problems.filter(problem => /never dispatches/.test(problem)).length,
          0,
          scan.problems.join('\n'),
        );
      }
      const two = only(
        [
          'const emit = (name, detail) => node.dispatchEvent(new CustomEvent(name, { detail }));',
          'const emitAll = (name, detail) => console.log(name, detail);',
          "emit('threatlint:x');",
          "emitAll('threatlint:y');",
        ].join('\n'),
        { relays: ['emit', 'emitAll'] },
      );
      assert.match(two.problems.join('\n'), /relay "emitAll" never dispatches/);
    },
  );

  it(
    'Scenario: Given a threatlint literal compared with ===, used as the right operand of a + ' +
      'or as the left operand of a + (the bare prefix or a longer text), when scanned, then each ' +
      'is reported once: a left operand of a + only by the concatenation problem',
    () => {
      const scan = only(
        [
          "if (name === 'threatlint:x') f();",
          "const a = prefix + 'threatlint:y';",
          "document.addEventListener('threatlint:' + name, f);",
          "document.addEventListener('threatlint:z-' + name, f);",
        ].join('\n'),
      );
      const lines = scan.problems.map(problem => problem.split(' ')[0]);
      assert.deepEqual(lines, ['page.js:1', 'page.js:2', 'page.js:3', 'page.js:4']);
      assert.match(scan.problems[0], /threatlint:x in a position that is neither/);
      assert.match(scan.problems[1], /threatlint:y in a position that is neither/);
      assert.match(scan.problems[2], /dynamic event name by concatenation/);
      assert.match(scan.problems[3], /dynamic event name by concatenation/);
    },
  );

  it('Scenario: Given a declared relay that the file does not define, then a problem', () => {
    const scan = only("emit('threatlint:x');", { relays: ['emit'] });
    assert.ok(scan.problems.some(problem => /relay "emit" .*not defined/.test(problem)));
  });

  it('Scenario: Given a listener on document, when scanned, then one listen site', () => {
    const scan = only("document.addEventListener('threatlint:x', event => event.detail.a);");
    assert.deepEqual(scan.problems, []);
    assert.deepEqual(
      scan.sites.map(site => [site.name, site.role]),
      [['threatlint:x', 'listen']],
    );
  });

  it(
    'Scenario: Given a window listener or a dispatch on an element, when scanned, then each ' +
      'is reported as not on document',
    () => {
      const scan = only(
        [
          "window.addEventListener('threatlint:x', f);",
          "node.dispatchEvent(new CustomEvent('threatlint:x'));",
        ].join('\n'),
      );
      assert.deepEqual(scan.sites, []);
      assert.equal(scan.problems.length, 2);
      for (const problem of scan.problems) assert.match(problem, /not on document/);
    },
  );

  it(
    'Scenario: Given names built by concatenation, by a template or passed as a variable, ' +
      'when scanned, then each is reported as a dynamic event name',
    () => {
      const scan = only(
        [
          "document.addEventListener('threatlint:' + name, f);",
          'document.addEventListener(`threatlint:${name}`, f);',
          'document.dispatchEvent(new CustomEvent(name));',
        ].join('\n'),
      );
      assert.deepEqual(scan.sites, []);
      assert.deepEqual(
        scan.problems.map(problem => /^page\.js:(\d+) .*dynamic event name/.exec(problem)?.[1]),
        ['1', '2', '3'],
      );
    },
  );

  it(
    'Scenario: Given a threatlint literal in any other position, when scanned, then it is ' +
      'reported as unclassified',
    () => {
      const scan = only("const names = ['threatlint:x'];");
      assert.equal(scan.problems.length, 1);
      assert.match(scan.problems[0], /neither a dispatch nor a listen/);
    },
  );

  it('Scenario: Given text that is not JavaScript, when scanned, then one parse problem', () => {
    const scan = only('document.addEventListener(');
    assert.deepEqual(scan.sites, []);
    assert.match(scan.problems[0], /^page\.js: could not be parsed/);
  });
});

// A catalogue with one documented event, and the sites of code that matches it.
function fixture() {
  const catalogue = {
    relays: {},
    ipcChannels: {},
    events: {
      'threatlint:x': {
        kind: 'notice',
        summary: 'Something happened.',
        dispatchers: ['a.js'],
        listeners: ['b.js'],
        detail: { id: 'The id.' },
        bubbles: false,
        pinnedBy: ['x.test.cjs'],
      },
    },
  };
  const scans = [
    scanScript(
      "document.dispatchEvent(new CustomEvent('threatlint:x', { detail: { id } }));",
      'a.js',
    ),
    scanScript("document.addEventListener('threatlint:x', event => event.detail.id);", 'b.js'),
  ];
  const tests = { names: { 'x.test.cjs': ['threatlint:x'] }, text: { 'x.test.cjs': '' } };
  return { catalogue, scans, tests };
}

const check = ({ catalogue, scans, tests, ipc = [] }) =>
  checkCatalogue(catalogue, { scans, ipc, tests });

describe('Feature: the catalogue check names the entry and the file to edit', () => {
  it('Scenario: Given code and catalogue that agree, when checked, then no problem', () => {
    assert.deepEqual(check(fixture()), []);
  });

  it(
    'Scenario: Given code dispatching a name with no entry, when checked, then the problem ' +
      'names file:line and says to add it',
    () => {
      const f = fixture();
      f.scans.push(scanScript("document.dispatchEvent(new CustomEvent('threatlint:y'));", 'c.js'));
      const problems = check(f);
      assert.equal(problems.length, 1);
      assert.match(problems[0], /^c\.js:1 dispatches threatlint:y/);
      assert.match(
        problems[0],
        /add an entry for it under "events" in web\/tests\/ui-events\.json/,
      );
    },
  );

  it(
    'Scenario: Given a dispatch from a file the entry does not list, when checked, then the ' +
      'problem shows the files found next to the files declared',
    () => {
      const f = fixture();
      f.scans[0] = scanScript(
        "document.dispatchEvent(new CustomEvent('threatlint:x', { detail: { id } }));",
        'moved.js',
      );
      const problems = check(f);
      assert.deepEqual(problems, [
        'threatlint:x: "dispatchers" is ["a.js"] in web/tests/ui-events.json, but the code ' +
          'dispatches it from ["moved.js"] (moved.js:1): set "dispatchers" to ["moved.js"]',
      ]);
    },
  );

  it('Scenario: Given a listener in an undeclared file, when checked, then a problem', () => {
    const f = fixture();
    f.scans.push(scanScript("document.addEventListener('threatlint:x', f);", 'c.js'));
    const problems = check(f);
    assert.equal(problems.length, 1);
    assert.match(problems[0], /"listeners" is \["b\.js"\].*set "listeners" to \["b\.js","c\.js"\]/);
  });

  it('Scenario: Given an entry that awaits its listener, when checked, then nothing is wrong until something hears the event', () => {
    const f = fixture();
    const heard = f.scans;
    f.catalogue.events['threatlint:x'].awaitsListener = 'What comes next.';
    assert.deepEqual(check(f), [
      'threatlint:x is heard now: remove "awaitsListener" from its entry',
    ]);
    f.catalogue.events['threatlint:x'].listeners = [];
    f.scans = heard.map(scan => ({
      ...scan,
      sites: scan.sites.filter(site => site.role === 'dispatch'),
    }));
    assert.deepEqual(check(f), []);
  });

  it(
    'Scenario: Given an entry that nothing dispatches or hears, when checked, then a ' +
      'problem says so',
    () => {
      const f = fixture();
      f.scans = [];
      const problems = check(f).join('\n');
      assert.match(problems, /threatlint:x is never dispatched/);
      assert.match(problems, /threatlint:x is never heard/);
    },
  );

  it(
    'Scenario: Given details that disagree with the entry, when checked, then each ' +
      'undeclared, unsent, unexpected or literal detail is a problem',
    () => {
      const sending = detail =>
        scanScript(
          `document.dispatchEvent(new CustomEvent('threatlint:x', { detail: ${detail} }));`,
          'a.js',
        );
      const f = fixture();
      f.scans[0] = sending('{ id, extra }');
      assert.match(check(f).join('\n'), /a\.js:1 sends key "extra" in threatlint:x/);
      f.scans[0] = sending('{}');
      assert.match(check(f).join('\n'), /declares detail key "id", which no dispatch site sends/);
      f.catalogue.events['threatlint:x'].detail = null;
      assert.match(check(f).join('\n'), /a\.js:1 sends a detail with threatlint:x/);
      f.catalogue.events['threatlint:x'].detail = { $passThrough: 'The job.' };
      f.scans[0] = sending('{ id }');
      assert.match(check(f).join('\n'), /a\.js:1 sends an object literal.*\$passThrough/);
      f.catalogue.events['threatlint:x'].detail = { id: 'The id.' };
      f.scans[0] = sending('job');
      assert.match(check(f).join('\n'), /a\.js:1 sends an opaque detail/);
    },
  );

  it('Scenario: Given a bubbles flag that differs from the entry, when checked, then a problem', () => {
    const f = fixture();
    f.scans[0] = scanScript(
      "document.dispatchEvent(new CustomEvent('threatlint:x', { bubbles: true, detail: { id } }));",
      'a.js',
    );
    assert.match(check(f).join('\n'), /a\.js:1 dispatches threatlint:x with bubbles true/);
  });

  it(
    'Scenario: Given pinnedBy naming a missing test or one that never names the event, when ' +
      'checked, then each is a problem',
    () => {
      const f = fixture();
      f.catalogue.events['threatlint:x'].pinnedBy = ['gone.test.cjs'];
      assert.match(check(f).join('\n'), /pinnedBy names gone\.test\.cjs, which does not exist/);
      f.tests.names['gone.test.cjs'] = ['threatlint:other'];
      assert.match(check(f).join('\n'), /gone\.test\.cjs never names threatlint:x/);
    },
  );

  it(
    'Scenario: Given listener checks, when an input validation has no pinning scenario, a UI ' +
      'hint names no server route or a kind is unknown, then each is a problem',
    () => {
      const f = fixture();
      const entry = f.catalogue.events['threatlint:x'];
      entry.listenerChecks = [
        { kind: 'input-validation', check: 'A', pinnedBy: { file: 'x.test.cjs', scenario: 'Q' } },
        { kind: 'ui-hint', check: 'B' },
        { kind: 'security-control', check: 'C' },
      ];
      const problems = check(f).join('\n');
      assert.match(problems, /input-validation check "A" .*scenario "Q" .*not found/);
      assert.match(problems, /ui-hint check "B" must name the server route/);
      assert.match(problems, /check "C" has kind "security-control"/);
      f.tests.text['x.test.cjs'] = 'it(Q)';
      entry.listenerChecks = [
        { kind: 'input-validation', check: 'A', pinnedBy: { file: 'x.test.cjs', scenario: 'Q' } },
        { kind: 'ui-hint', check: 'B', server: 'POST /api/run' },
      ];
      assert.deepEqual(check(f), []);
    },
  );

  it(
    'Scenario: Given unsorted file lists or entries out of order, when checked, then a problem ' +
      'asks for sorted order',
    () => {
      const f = fixture();
      f.catalogue.events['threatlint:x'].listeners = ['c.js', 'b.js'];
      f.scans.push(scanScript("document.addEventListener('threatlint:x', f);", 'c.js'));
      assert.match(check(f).join('\n'), /"listeners" must be sorted/);
      f.catalogue.events = { 'threatlint:z': {}, ...f.catalogue.events };
      assert.match(check(f).join('\n'), /"events" must be in alphabetical order/);
    },
  );

  it(
    'Scenario: Given a desktop IPC channel that shares a DOM event name, when checked, then ' +
      'the entry must say so, and the channel list must match the desktop code',
    () => {
      const f = fixture();
      f.catalogue.ipcChannels = { 'threatlint:x': 'The menu asks for the picker.' };
      const ipc = [{ name: 'threatlint:x', file: 'main.cjs', line: 3 }];
      assert.match(
        check({ ...f, ipc }).join('\n'),
        /threatlint:x is also a desktop IPC channel: give its entry an "ipc" note/,
      );
      f.catalogue.events['threatlint:x'].ipc = 'Shares the name; the IPC path never uses it.';
      assert.deepEqual(check({ ...f, ipc }), []);
      const extra = [...ipc, { name: 'threatlint:pick', file: 'preload.cjs', line: 9 }];
      assert.match(
        check({ ...f, ipc: extra }).join('\n'),
        /preload\.cjs:9 uses IPC channel threatlint:pick.*add it to "ipcChannels"/,
      );
      assert.match(check(f).join('\n'), /"ipcChannels" lists threatlint:x, which no desktop/);
    },
  );
});

describe('Feature: the name reader sees the event names tests write and build', () => {
  const names = source => scanTestNames(source, 'x.test.cjs');

  it(
    'Scenario: Given whole names in calls, arrays and expectations, when read, then each is ' +
      'found with its line, while longer prefixes and URIs are skipped',
    () => {
      const read = names(
        [
          "f.emit('threatlint:navigate', { view: 'settings' });",
          "const seen = [['threatlint:view', {}]];",
          "const key = 'threatlint:chain:' + id;",
          "const uri = 'threatlint://agents';",
          "const channel = 'ipc:threatlint:select-findings';",
          'const finding = `threatlint:finding:${id}`;',
        ].join('\n'),
      );
      assert.deepEqual(read, {
        names: [
          { name: 'threatlint:navigate', line: 1 },
          { name: 'threatlint:view', line: 2 },
        ],
        problems: [],
      });
    },
  );

  it(
    'Scenario: Given threatlint:${name} in a loop over a const array of short names, when ' +
      'read, then each full name is found, from the nearest declaration',
    () => {
      const read = names(
        [
          "const EVENTS = ['outer'];",
          "describe('d', () => {",
          "  const EVENTS = ['workspace', 'runtime-evidence'];",
          '  for (const name of EVENTS) {',
          '    document.addEventListener(`threatlint:${name}`, record);',
          '  }',
          '});',
          "for (const short of ['view']) on(`threatlint:${short}`);",
        ].join('\n'),
      );
      assert.deepEqual(read.problems, []);
      assert.deepEqual(
        read.names.map(item => item.name),
        ['threatlint:workspace', 'threatlint:runtime-evidence', 'threatlint:view'],
      );
    },
  );

  it(
    'Scenario: Given threatlint:${name} whose values cannot be resolved, when read, then a ' +
      'problem names the line',
    () => {
      const read = names(
        [
          'const make = name => `threatlint:${name}`;',
          'for (const name of list()) on(`threatlint:${name}`);',
        ].join('\n'),
      );
      assert.deepEqual(read.names, []);
      assert.deepEqual(
        read.problems.map(problem => problem.split(' ')[0]),
        ['x.test.cjs:1', 'x.test.cjs:2'],
      );
    },
  );
});

describe('Feature: web/tests/ui-events.json documents every front-end event as it is today', () => {
  it(
    'Scenario: Given the scripts in web/public, the desktop IPC code and the tests, when ' +
      'checked against the catalogue, then there is no problem',
    () => {
      const problems = realCheck();
      assert.deepEqual(problems, [], disagree(problems));
    },
  );

  it('Scenario: Given the pages in web/public, when read, then none names a threatlint: event', () => {
    for (const file of listed(PUBLIC, '.html')) {
      assert.equal(read(path.join(PUBLIC, file)).includes('threatlint:'), false, file);
    }
  });

  it(
    'Scenario: Given the real app.js with one listened name renamed in memory, when checked, ' +
      'then the unknown name and the entry nobody hears any more are both reported',
    () => {
      const scans = publicScans((file, source) =>
        file === 'app.js'
          ? source.replace(
              "addEventListener('threatlint:open-report'",
              "addEventListener('threatlint:open-reports'",
            )
          : source,
      );
      const problems = realCheck(scans).join('\n');
      assert.match(problems, /^app\.js:\d+ listens for threatlint:open-reports, which is not/m);
      assert.match(problems, /^threatlint:open-report is never heard/m);
      assert.match(problems, /^threatlint:open-report: "listeners" is \["app\.js"\]/m);
    },
  );
});

describe('Feature: the catalogue and the developer guide claim only the checks that exist', () => {
  const flat = text => text.replace(/\s+/g, ' ');
  const guideSection = () => {
    const guide = read(path.join(WEB, '..', 'docs', 'development.md'));
    const start = guide.indexOf('## Workbench front-end events');
    assert.notEqual(start, -1, 'docs/development.md has no "Workbench front-end events" section');
    const end = guide.indexOf('\n## ', start + 1);
    return guide.slice(start, end === -1 ? undefined : end);
  };

  it(
    'Scenario: Given the catalogue description and the guide section on events, when read, ' +
      'then neither says every listener checks its detail, and both say a listener must not ' +
      'trust it, point to listenerChecks and leave enforcement to the server',
    () => {
      for (const [where, text] of [
        ['web/tests/ui-events.json "description"', flat(catalogue.description)],
        ['docs/development.md "Workbench front-end events"', flat(guideSection())],
      ]) {
        assert.doesNotMatch(text, /\b(each|every|all) listeners? (check|validate)/i, where);
        assert.match(text, /a listener must not trust its detail/, where);
        assert.match(text, /listenerChecks/, where);
        assert.match(text, /the server enforces roles, permissions and workspaces/, where);
      }
    },
  );
});

describe('Feature: tests and scripts name only catalogued events', () => {
  const small = {
    events: { 'threatlint:view': {} },
    ipcChannels: { 'threatlint:select-findings': '' },
  };
  const reading = (file, source, desktop = false) => ({
    file,
    desktop,
    ...scanTestNames(source, file),
  });

  it(
    'Scenario: Given a front-end test naming a misspelled event or an IPC channel, when ' +
      'checked, then each is reported with its line and what to edit',
    () => {
      const source = [
        "emit('threatlint:view');",
        "emit('threatlint:veiw');",
        "emit('threatlint:select-findings');",
      ].join('\n');
      const problems = checkTestNames(small, [reading('x.test.cjs', source)]);
      assert.equal(problems.length, 2);
      assert.match(problems[0], /^x\.test\.cjs:2 names threatlint:veiw, which is not a catalogued/);
      assert.match(problems[0], /add it under "events" in web\/tests\/ui-events\.json/);
      assert.match(problems[1], /^x\.test\.cjs:3 names threatlint:select-findings/);
    },
  );

  it(
    'Scenario: Given a desktop test, when it names an IPC channel and an event, then only ' +
      'the event is reported',
    () => {
      const source = "send('threatlint:select-findings'); send('threatlint:view');";
      const problems = checkTestNames(small, [reading('desktop-x.test.cjs', source, true)]);
      assert.equal(problems.length, 1);
      assert.match(problems[0], /threatlint:view, which is not a desktop IPC channel/);
    },
  );

  it(
    'Scenario: Given a threatlint:${name} loop over a misspelled short name, when checked, ' +
      'then the built name is reported',
    () => {
      const source = "for (const name of ['veiw']) on(`threatlint:${name}`);";
      const problems = checkTestNames(small, [reading('x.test.cjs', source)]);
      assert.match(problems.join('\n'), /x\.test\.cjs:1 names threatlint:veiw/);
    },
  );

  it(
    'Scenario: Given the files in web/tests, its helpers and web/scripts, when their names are ' +
      'checked, then every one is a catalogued event, or an IPC channel in a desktop test',
    () => {
      const reads = [
        ...listed(__dirname, '.cjs')
          .filter(file => file !== path.basename(__filename))
          .map(file =>
            reading(file, read(path.join(__dirname, file)), file.startsWith('desktop-')),
          ),
        ...helperFiles().map(file => reading(file, read(path.join(__dirname, file)))),
        ...listed(path.join(WEB, 'scripts'), '.cjs').map(file =>
          reading(`scripts/${file}`, read(path.join(WEB, 'scripts', file))),
        ),
      ];
      assert.ok(reads.some(item => item.names.length > 0));
      assert.ok(reads.some(item => item.file === 'helpers/render-proof/pages.cjs'));
      assert.equal(
        reads.some(item => item.file === 'helpers/ui-events.cjs'),
        false,
      );
      const problems = checkTestNames(catalogue, reads);
      assert.deepEqual(problems, [], misnamed(problems));
    },
  );
});

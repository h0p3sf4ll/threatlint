'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const AGENTS_LIB = require.resolve('../lib/agents.cjs');
const { parseReport } = require('../lib/reports.cjs');

const BOT_FILE = path.resolve(__dirname, '../../teams-app/bot.js');
const AGENT = 'appsec-threat-modeler';
const CONTRACT = { evidenceMode: 'source', inputs: 'In', outputs: 'Out', boundaries: 'No' };
const ROLE = {
  label: 'Threat model',
  category: 'Analysis',
  initials: 'TM',
  description: 'Map it.',
  deliverable: 'A model.',
};

const temps = [];
after(() => {
  for (const dir of temps) {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  }
});

function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-agents-skills-'));
  temps.push(dir);
  return dir;
}

// A one-agent data folder with its roles file; options override one part of the registry.
function dataDir(options = {}) {
  const nl = options.newline || '\n';
  const skillId = options.skillId || 'threatlint-alpha';
  const skillName = options.skillName || skillId;
  const dir = tempDir();
  fs.mkdirSync(path.join(dir, 'agents'));
  fs.mkdirSync(path.join(dir, 'skills', 'threatlint-alpha'), { recursive: true });
  const skills = { [AGENT]: [skillId] };
  const contracts = options.contracts || { [AGENT]: { ...CONTRACT } };
  const registry = { schemaVersion: options.schema ?? 1, reportStyle: 'Plain.', agents: contracts };
  fs.writeFileSync(path.join(dir, 'agent-skills.json'), JSON.stringify(skills));
  fs.writeFileSync(path.join(dir, 'agent-contracts.json'), JSON.stringify(registry));
  // options.roles === null leaves the roles file out.
  const roles =
    options.roles === undefined
      ? { schemaVersion: 1, agents: { [AGENT]: { ...ROLE } } }
      : options.roles;
  if (roles !== null) fs.writeFileSync(path.join(dir, 'agent-roles.json'), JSON.stringify(roles));
  const agent = options.agentRaw ?? `---${nl}name: ${AGENT}${nl}---${nl}AGENT BODY${nl}`;
  fs.writeFileSync(path.join(dir, 'agents', `${AGENT}.md`), agent);
  const skill =
    options.skillRaw ??
    `---${nl}name: ${skillName}${nl}description: "Use it"${nl}---${nl}ALPHA BODY${nl}`;
  fs.writeFileSync(path.join(dir, 'skills', 'threatlint-alpha', 'SKILL.md'), skill);
  return dir;
}

// agents.cjs reads THREATLINT_DATA_DIR once at load, so each scenario loads a fresh copy.
function loadAgents(dir) {
  const previous = process.env.THREATLINT_DATA_DIR;
  delete require.cache[AGENTS_LIB];
  if (dir) process.env.THREATLINT_DATA_DIR = dir;
  else delete process.env.THREATLINT_DATA_DIR;
  try {
    return require(AGENTS_LIB);
  } finally {
    delete require.cache[AGENTS_LIB];
    if (previous === undefined) delete process.env.THREATLINT_DATA_DIR;
    else process.env.THREATLINT_DATA_DIR = previous;
  }
}

// Evaluates only the Teams prompt loader against a recording fake fs; no bot or listener starts.
function teamsLoader(files) {
  const source = fs.readFileSync(BOT_FILE, 'utf8');
  const loader = source.match(/function loadAgentPrompt\(agentId\) \{[\s\S]*?\n\}/)[0];
  const reads = [];
  const fakeFs = {
    existsSync: file => Object.hasOwn(files, path.normalize(file)),
    readFileSync: file => {
      reads.push(path.normalize(file));
      if (!Object.hasOwn(files, path.normalize(file))) throw new Error(`ENOENT ${file}`);
      return files[path.normalize(file)];
    },
  };
  const DATA_DIR = path.join(path.sep, 'data');
  const context = { fs: fakeFs, path, DATA_DIR, AGENTS_DIR: path.join(DATA_DIR, 'agents') };
  return { load: vm.runInNewContext(`(${loader})`, context), reads, DATA_DIR };
}

function finding(prefix, label, word) {
  return (
    `# Report\n\n#### [${prefix}-001] — Synthetic finding\n\n**Severity**: HIGH\n` +
    `**Confidence**: CONFIRMED\n**${label}**: ${word}\n**Evidence**: \`src/app.js:10\`\n` +
    'Proposed fix: validate input.\n'
  );
}

describe('Feature: the Workbench agent registry fails closed on a bad contract or skill', () => {
  it(
    'Scenario: Given a valid synthetic registry, when it is loaded, then the prompt is ' +
      'composed and the contracts are frozen',
    () => {
      const { AGENTS, CONTRACTS } = loadAgents(dataDir());
      assert.ok(
        AGENTS[AGENT].systemPrompt.startsWith(
          'AGENT BODY\n\n## Required Skill Workflows\n\n### Required skill: threatlint-alpha\n\n' +
            'ALPHA BODY\n\n## Report Writing\n\nPlain.\n\n## Execution and Handoff Contract',
        ),
      );
      assert.ok(Object.isFrozen(CONTRACTS));
      assert.ok(Object.isFrozen(CONTRACTS[AGENT]));
    },
  );

  const refusals = [
    ['schema version 2', { schema: 2 }, /Agent contracts must cover exactly the canonical/],
    ['no contract for the agent', { contracts: {} }, /Agent contracts must cover exactly/],
    [
      'an extra contract',
      { contracts: { [AGENT]: CONTRACT, 'appsec-extra': CONTRACT } },
      /Agent contracts must cover exactly/,
    ],
    [
      'an unknown evidence mode',
      { contracts: { [AGENT]: { ...CONTRACT, evidenceMode: 'model' } } },
      new RegExp(`Invalid agent contract: ${AGENT}`),
    ],
    [
      'blank inputs',
      { contracts: { [AGENT]: { ...CONTRACT, inputs: '  ' } } },
      /Invalid agent contract/,
    ],
    [
      'non-text outputs',
      { contracts: { [AGENT]: { ...CONTRACT, outputs: 3 } } },
      /Invalid agent contract/,
    ],
    ['a traversal skill ID', { skillId: '../threatlint-alpha' }, /Invalid skill: \.\.\/threatlint/],
    [
      'a skill whose name differs from its folder',
      { skillName: 'threatlint-beta' },
      /Invalid skill definition: threatlint-alpha/,
    ],
    [
      'an agent file without frontmatter',
      { agentRaw: 'AGENT BODY\n' },
      /Missing Markdown frontmatter/,
    ],
    [
      'a skill without a description',
      { skillRaw: '---\nname: threatlint-alpha\n---\nALPHA BODY\n' },
      /Invalid skill definition: threatlint-alpha/,
    ],
    [
      'a skill with an empty body',
      { skillRaw: '---\nname: threatlint-alpha\ndescription: "Use it"\n---\n\n' },
      /Invalid skill definition: threatlint-alpha/,
    ],
    ['a declared skill whose SKILL.md is missing', { skillId: 'threatlint-missing' }, /ENOENT/],
  ];
  for (const [name, options, message] of refusals) {
    it(`Scenario: Given ${name}, when the registry is loaded, then loading throws`, () => {
      assert.throws(() => loadAgents(dataDir(options)), message);
    });
  }

  it(
    'Scenario: Given agent and skill files with CRLF line endings, when loaded, then no ' +
      'frontmatter reaches the prompt',
    () => {
      const { AGENTS } = loadAgents(dataDir({ newline: '\r\n' }));
      const prompt = AGENTS[AGENT].systemPrompt;
      assert.ok(prompt.startsWith('AGENT BODY\n\n## Required Skill Workflows'));
      assert.doesNotMatch(prompt, /name:|^---/m);
    },
  );
});

/** Adds a second agent with its own skill list, contract and role to a dataDir() folder. */
function addAgent(dir, id, role) {
  const read = name => JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
  const write = (name, value) => fs.writeFileSync(path.join(dir, name), JSON.stringify(value));
  const skills = read('agent-skills.json');
  const contracts = read('agent-contracts.json');
  const roles = read('agent-roles.json');
  skills[id] = ['threatlint-alpha'];
  contracts.agents[id] = { ...CONTRACT };
  roles.agents[id] = role;
  write('agent-skills.json', skills);
  write('agent-contracts.json', contracts);
  write('agent-roles.json', roles);
  fs.writeFileSync(path.join(dir, 'agents', `${id}.md`), `---\nname: ${id}\n---\nSECOND BODY\n`);
  return dir;
}

const rolesDoc = agents => ({ schemaVersion: 1, agents });
const roleDoc = fields => rolesDoc({ [AGENT]: { ...ROLE, ...fields } });

describe('Feature: the Workbench agent roles are validated and frozen at load', () => {
  it(
    'Scenario: Given a valid roles file, when the registry is loaded, then the agent carries ' +
      'its role untransformed and the table is frozen',
    () => {
      const description = '  Map it, & keep *-Shell.  ';
      const { AGENTS, ROLES } = loadAgents(dataDir({ roles: roleDoc({ description }) }));
      const agent = AGENTS[AGENT];
      assert.deepEqual(
        [agent.label, agent.category, agent.initials, agent.description, agent.deliverable],
        ['Threat model', 'Analysis', 'TM', description, 'A model.'],
      );
      assert.equal(agent.color, '#77dcc0');
      assert.equal(agent.emoji, 'TM');
      assert.ok(Object.isFrozen(ROLES));
      assert.ok(Object.isFrozen(ROLES[AGENT]));
    },
  );

  it(
    'Scenario: Given an Adversarial role, when the registry is loaded, then its colour is the ' +
      'adversarial one',
    () => {
      const { AGENTS } = loadAgents(dataDir({ roles: roleDoc({ category: 'Adversarial' }) }));
      assert.equal(AGENTS[AGENT].color, '#f39591');
    },
  );

  const coverage = /^Error: Agent roles must cover exactly the canonical agent registry$/;
  const invalid = new RegExp(`^Error: Invalid agent role: ${AGENT}$`);
  const roleRefusals = [
    ['a roles file without the agent', rolesDoc({}), coverage],
    [
      'a roles file with an extra agent',
      rolesDoc({ [AGENT]: ROLE, 'appsec-extra': ROLE }),
      coverage,
    ],
    ['roles schema version 2', { schemaVersion: 2, agents: { [AGENT]: ROLE } }, coverage],
    ['a roles file without an agents object', { schemaVersion: 1 }, coverage],
    ['roles given as an array', { schemaVersion: 1, agents: [ROLE] }, coverage],
    ['an empty label', roleDoc({ label: '' }), invalid],
    ['a whitespace description', roleDoc({ description: '   ' }), invalid],
    ['a non-text deliverable', roleDoc({ deliverable: 3 }), invalid],
    ['an unknown category', roleDoc({ category: 'Review' }), invalid],
    ['lower-case initials', roleDoc({ initials: 'tm' }), invalid],
    ['three initials', roleDoc({ initials: 'TMX' }), invalid],
    ['a field outside the closed set', roleDoc({ icon: 'shield' }), invalid],
    [
      'a role without its deliverable',
      rolesDoc({ [AGENT]: { ...ROLE, deliverable: undefined } }),
      invalid,
    ],
    ['a role that is not an object', rolesDoc({ [AGENT]: 'Threat model' }), invalid],
  ];
  for (const [name, document, message] of roleRefusals) {
    it(`Scenario: Given ${name}, when the registry is loaded, then loading throws`, () => {
      assert.throws(() => loadAgents(dataDir({ roles: document })), message);
    });
  }

  it(
    'Scenario: Given two agents with the same initials, when the registry is loaded, then the ' +
      'second is refused',
    () => {
      const dir = addAgent(dataDir(), 'appsec-code-reviewer', { ...ROLE, label: 'Code review' });
      assert.throws(() => loadAgents(dir), /^Error: Invalid agent role: appsec-code-reviewer$/);
    },
  );

  it(
    'Scenario: Given a second agent with its own role, when the registry is loaded, then both ' +
      'agents load in registry order',
    () => {
      const second = { ...ROLE, label: 'Code review', initials: 'CR' };
      const { AGENTS } = loadAgents(addAgent(dataDir(), 'appsec-code-reviewer', second));
      assert.deepEqual(Object.keys(AGENTS), [AGENT, 'appsec-code-reviewer']);
      assert.equal(AGENTS['appsec-code-reviewer'].label, 'Code review');
    },
  );

  it('Scenario: Given a data folder without agent-roles.json, when loaded, then loading throws', () => {
    assert.throws(() => loadAgents(dataDir({ roles: null })), /ENOENT.*agent-roles\.json/);
  });

  it(
    'Scenario: Given broken contracts and broken roles, when the registry is loaded, then the ' +
      'contracts refusal wins',
    () => {
      const dir = dataDir({ contracts: {}, roles: rolesDoc({}) });
      assert.throws(() => loadAgents(dir), /^Error: Agent contracts must cover exactly/);
    },
  );

  it(
    'Scenario: Given broken roles and a broken skill, when the registry is loaded, then the ' +
      'roles refusal wins',
    () => {
      const dir = dataDir({ roles: rolesDoc({}), skillId: '../threatlint-alpha' });
      assert.throws(() => loadAgents(dir), coverage);
    },
  );
});

describe('Feature: the Teams prompt loader reads the shared registry', () => {
  const badIds = [
    ['a parent-directory traversal', '../../escape'],
    ['a traversal that ends in a valid-looking name', '../threatlint-alpha'],
    ['a valid prefix followed by traversal', 'threatlint-alpha/../../escape'],
    ['an absolute path', path.join(path.sep, 'escape')],
    ['Windows separators', '..\\..\\escape'],
    ['uppercase letters', 'threatlint-ALPHA'],
    ['a trailing newline', 'threatlint-alpha\n'],
    ['a non-string ID', ['threatlint-alpha']],
  ];
  for (const [name, badId] of badIds) {
    it(
      `Scenario: Given a registry skill ID with ${name}, when the Teams prompt is loaded, then ` +
        'loading throws and no file outside the skills folder is read',
      () => {
        const root = path.join(path.sep, 'data');
        const outside = path.normalize(path.join(root, '..', 'escape', 'SKILL.md'));
        const alpha = path.join(root, 'skills', 'threatlint-alpha', 'SKILL.md');
        const agentFile = path.join(root, 'agents', `${AGENT}.md`);
        const registryFile = path.join(root, 'agent-skills.json');
        const files = {
          [agentFile]: `---\nname: ${AGENT}\n---\nAGENT BODY\n`,
          [registryFile]: JSON.stringify({ [AGENT]: ['threatlint-alpha', badId] }),
          [alpha]: '---\nname: threatlint-alpha\n---\nALPHA BODY\n',
          [outside]: 'SMUGGLED OUTSIDE TEXT',
        };
        const { load, reads } = teamsLoader(files);
        assert.throws(() => load(AGENT), /Invalid skill ID in registry for appsec-threat-modeler/);
        assert.deepEqual(
          reads.filter(file => ![agentFile, registryFile, alpha].includes(file)),
          [],
        );
      },
    );
  }

  // Defect, pinned as it is today: the Teams loader strips only LF frontmatter, so a CRLF
  // agent or skill file leaks its frontmatter (agents.cjs and skills.py accept CRLF).
  it(
    'Scenario: Given CRLF agent and skill files, when the Teams prompt is loaded, then the ' +
      'frontmatter stays in the prompt',
    () => {
      const root = path.join(path.sep, 'data');
      const files = {
        [path.join(root, 'agents', `${AGENT}.md`)]:
          `---\r\nname: ${AGENT}\r\n---\r\nAGENT BODY\r\n`,
        [path.join(root, 'agent-skills.json')]: JSON.stringify({ [AGENT]: ['threatlint-alpha'] }),
        [path.join(root, 'skills', 'threatlint-alpha', 'SKILL.md')]:
          '---\r\nname: threatlint-alpha\r\n---\r\nALPHA BODY\r\n',
      };
      const prompt = teamsLoader(files).load(AGENT);
      assert.ok(prompt.startsWith(`---\r\nname: ${AGENT}`));
      assert.match(prompt, /name: threatlint-alpha/);
    },
  );
});

describe('Feature: the verdict words agents are told to use are the words the parser reads', () => {
  const { AGENTS } = loadAgents();
  const vocabularies = [
    ['appsec-verify-fix', 'VF', ['REMEDIATED', 'PARTIALLY FIXED', 'STILL PRESENT', 'REGRESSED']],
    [
      'appsec-threat-delta',
      'TD',
      ['RESOLVED', 'PARTIALLY FIXED', 'STILL PRESENT', 'REGRESSED', 'NEW', 'CANT ASSESS'],
    ],
  ];
  for (const [agentId, prefix, words] of vocabularies) {
    for (const word of words) {
      it(
        `Scenario: Given ${agentId}, when a finding reports Verdict ${word}, then the prompt ` +
          'defines the word and the parser reads it as the disposition',
        () => {
          // The verdict-definition table row, not any mention of the word anywhere in the prompt.
          assert.ok(AGENTS[agentId].systemPrompt.includes(`\n| **${word}** | `));
          const [parsed] = parseReport(finding(prefix, 'Verdict', word), agentId).findings;
          assert.equal(parsed.disposition, word);
        },
      );
    }
  }

  it(
    'Scenario: Given appsec-verify-fix, when its report template is read, then the Verdict ' +
      'field offers exactly the four parsed verdict words',
    () => {
      assert.ok(
        AGENTS['appsec-verify-fix'].systemPrompt.includes(
          '\n**Verdict**: REMEDIATED / PARTIALLY FIXED / STILL PRESENT / REGRESSED\n',
        ),
      );
    },
  );

  it(
    'Scenario: Given a threat-delta finding written to its template label, when parsed, then ' +
      'its verdict is read as the disposition',
    () => {
      const prompt = AGENTS['appsec-threat-delta'].systemPrompt;
      assert.ok(
        prompt.includes(
          '\n**Verdict**: **RESOLVED / PARTIALLY FIXED / STILL PRESENT / REGRESSED / NEW / ' +
            'WONT FIX / CANT ASSESS**\n',
        ),
      );
      assert.doesNotMatch(prompt, /\*\*Current Verdict\*\*:/);
      const report = finding('TD', 'Verdict', 'RESOLVED');
      const [parsed] = parseReport(report, 'appsec-threat-delta').findings;
      assert.equal(parsed.disposition, 'RESOLVED');
    },
  );

  it(
    'Scenario: Given a threat-delta finding with the accepted-risk verdict, when parsed, then ' +
      'WONT FIX and the table name WONT FIX / ACCEPTED are both read as WONT FIX',
    () => {
      assert.ok(
        AGENTS['appsec-threat-delta'].systemPrompt.includes('\n| **WONT FIX / ACCEPTED** | '),
      );
      for (const word of ['WONT FIX', 'WONT FIX / ACCEPTED']) {
        const [parsed] = parseReport(
          finding('TD', 'Verdict', word),
          'appsec-threat-delta',
        ).findings;
        assert.equal(parsed.disposition, 'WONT FIX', word);
      }
    },
  );

  // Defect, pinned as it is today: the parser knows the spelling the template offers, not the
  // apostrophe form or the table's second name alone, so those verdicts are not read.
  it(
    "Scenario: Given a threat-delta finding with WON'T FIX or ACCEPTED alone, when parsed, then " +
      'no disposition is read',
    () => {
      for (const word of ["WON'T FIX", 'ACCEPTED']) {
        const [parsed] = parseReport(
          finding('TD', 'Verdict', word),
          'appsec-threat-delta',
        ).findings;
        assert.equal(parsed.disposition, '', word);
      }
    },
  );

  it(
    'Scenario: Given the FP reviewer, when a FALSE POSITIVE rests on a conservative default, ' +
      'then the parser keeps it an unverified TRUE POSITIVE',
    () => {
      const prompt = AGENTS['appsec-fp-reviewer'].systemPrompt;
      assert.ok(prompt.includes('**Disposition**: TRUE POSITIVE | FALSE POSITIVE'));
      assert.ok(prompt.includes('CONSERVATIVE DEFAULT'));
      const report =
        `${finding('FP', 'Disposition', 'FALSE POSITIVE')}` +
        '**Decision basis**: CONSERVATIVE DEFAULT\n';
      const [parsed] = parseReport(report, 'appsec-fp-reviewer').findings;
      assert.equal(parsed.disposition, 'TRUE POSITIVE');
      assert.equal(parsed.unverified, true);
    },
  );
});

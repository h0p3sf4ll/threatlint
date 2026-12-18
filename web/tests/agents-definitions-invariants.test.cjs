'use strict';
/**
 * Feature: the agent definitions stay compatible with the Workbench tool policy and report parser.
 *
 * The role text of each agent is what the Workbench, Claude Code, Codex and Copilot send to the
 * model. These pins check the commands that text tells the model to run against the Workbench's
 * enforcing Bash policy (web/lib/tools.cjs), and the headings and field labels it prescribes
 * against the report parser (web/lib/reports.cjs). No command is executed and no model is called.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

// The pins describe the packaged definitions, never a developer's override directory.
delete process.env.THREATLINT_DATA_DIR;

const { AGENTS } = require('../lib/agents.cjs');
const { parseReadCommand } = require('../lib/tools.cjs');
const { parseReport } = require('../lib/reports.cjs');

const IDS = Object.keys(AGENTS).sort();
const WORKFLOWS_HEADING = '\n\n## Required Skill Workflows\n\n';

function roleText(id) {
  const prompt = AGENTS[id].systemPrompt.replace(/\r\n?/g, '\n');
  const end = prompt.indexOf(WORKFLOWS_HEADING);
  assert.ok(end > 0, `${id}: no "## Required Skill Workflows" heading`);
  return prompt.slice(0, end);
}

const SHELL_FENCES = ['', 'bash', 'sh', 'shell'];
// Report-template lines share untagged fences with commands: headings, labels and placeholders.
const NOT_A_COMMAND = /^(?:#{1,6} |\*\*[^*]+\*\*:|\[[^\]]+\]$)/;

/** Every line in a shell or untagged fence, whatever word it starts with. */
function snippets(id) {
  const found = [];
  let tag = null;
  for (const raw of roleText(id).split('\n')) {
    const line = raw.trim();
    if (line.startsWith('```')) {
      tag = tag === null ? line.slice(3).trim() : null;
    } else if (SHELL_FENCES.includes(tag) && line && !NOT_A_COMMAND.test(line)) {
      found.push(line);
    }
  }
  return found;
}

function withPlaceholdersFilled(line) {
  // A placeholder such as <base> stands for one plain value.
  return line.replace(/<[^<>]*>/g, 'x');
}

const REPO_NAME =
  "git remote get-url origin 2>/dev/null | sed 's/.*[:/]\\([^/]*\\)" +
  "\\(\\.git\\)\\{0,1\\}$/\\1/' || basename $(pwd)";
const HISTORY = [
  'git log --all --full-history --oneline | head -100',
  'git log --all -p --follow -- "*.env" "*.key" "*.pem" "*secret*" "*credential*" | head -500',
  'git grep -i "api_key\\|secret\\|password\\|token\\|private_key" $(git rev-list --all) ' +
    '| head -200',
];
const VERIFY_HISTORY = 'git log -p path/to/file | grep -A5 -B5 "<pattern>"';

// Defect, pinned as it is today: these embedded commands use pipes, redirection, command
// substitution or `git remote`, so the Workbench Bash tool refuses every one of them and the model
// wastes a tool call. Delete a row once its snippet is made policy-valid.
const REJECTED = {
  'appsec-api-security-reviewer': [REPO_NAME],
  'appsec-auth-reviewer': [REPO_NAME],
  'appsec-cicd-auditor': [REPO_NAME],
  'appsec-code-reviewer': [REPO_NAME],
  'appsec-dependency-auditor': [REPO_NAME],
  'appsec-iac-reviewer': [REPO_NAME],
  'appsec-secrets-scanner': [...HISTORY, REPO_NAME],
  'appsec-threat-modeler': [REPO_NAME],
  'appsec-verify-fix': [VERIFY_HISTORY],
};
const ACCEPTED = {
  'appsec-code-reviewer': [
    'git diff <base>..<head> --stat',
    'git log <base>..<head> --oneline',
    'git diff <base>..<head>',
    'git diff HEAD',
    'git diff --cached',
  ],
  'appsec-threat-delta': [
    'git log --oneline --since="<prior report date or SHA>" -- <paths in prior report scope>',
    'git diff <prior SHA>..HEAD -- <scoped paths>',
  ],
  'appsec-verify-fix': [
    'grep -rn "<vulnerable pattern>" <scoped paths>',
    'grep -rn "<pattern>" <paths>',
  ],
};

function permittedCommands(id) {
  const markers = [
    '**Bash is read-only.** Permitted',
    'Shell/execute access is only for local read-only inspection:',
  ];
  const lines = roleText(id)
    .split('\n')
    .filter(line => markers.some(marker => line.includes(marker)));
  if (!lines.length) return [];
  assert.equal(lines.length, 1, id);
  const listed = lines[0].split(/\.\s+(?=No |Do not |Never )/)[0];
  return [...listed.matchAll(/`([^`]+)`/g)].map(match => match[1]);
}

const HOST_ONLY = [
  'detect-4shell',
  'threatlint detect-xshell scan',
  'threatlint detect-xshell scan --path . --format markdown',
];

describe('Feature: the commands agents are told to run meet the Workbench Bash policy', () => {
  it(
    'Scenario: Given every fenced command in the role texts, when the Workbench policy parses it, ' +
      'then exactly the known shell pipelines are refused and the rest are accepted',
    () => {
      const rejected = {};
      const accepted = {};
      for (const id of IDS) {
        for (const line of snippets(id)) {
          const target = parseReadCommand(withPlaceholdersFilled(line)) ? accepted : rejected;
          (target[id] ||= []).push(line);
        }
      }
      assert.deepEqual(rejected, REJECTED);
      assert.deepEqual(accepted, ACCEPTED);
    },
  );

  it(
    'Scenario: Given the read-only replacement an editor might reach for, when it is parsed, ' +
      'then `git remote` is refused too',
    () => {
      assert.equal(parseReadCommand('git remote get-url origin'), null);
      assert.equal(parseReadCommand('git remote -v'), null);
    },
  );

  it(
    'Scenario: Given every command a role lists as Permitted, when the Workbench policy parses ' +
      'it, then only the host-installed detector is refused',
    () => {
      const listed = new Set(IDS.flatMap(permittedCommands));
      assert.ok(listed.size >= 15, 'too few permitted commands found to prove the check');
      const refused = [...listed].filter(command => !parseReadCommand(command)).sort();
      assert.deepEqual(refused, HOST_ONLY);
      const holders = IDS.filter(id => permittedCommands(id).some(c => HOST_ONLY.includes(c)));
      assert.deepEqual(holders, ['appsec-chain-analyst', 'appsec-xshell-detector']);
    },
  );
});

/** The `#### [XX-NNN] — Title` template a role prescribes, with the agent's own initials. */
function findingTemplate(id) {
  const initials = AGENTS[id].initials;
  const pattern = new RegExp(`#### \\[(?:[^\\]\\n]* )?${initials}-NNN\\] — [^\`\\n]*`);
  const match = pattern.exec(roleText(id));
  return match && match[0];
}

function findingReport(heading, lines) {
  return ['# Review: demo', '', '## TIER 2 — TECHNICAL REVIEW', '', heading, '', ...lines, ''].join(
    '\n',
  );
}

const NO_OWN_TEMPLATE = [
  'appsec-attack-tree',
  'appsec-red-team',
  'appsec-threat-delta',
  'appsec-verify-fix',
];

/** The heading and the label lines under it, or null when the template is a one-line sentence. */
function templateBlock(id) {
  const role = roleText(id);
  const lines = role.slice(role.indexOf(findingTemplate(id))).split('\n');
  if (lines[1] !== '') return null;
  const block = [lines[0]];
  for (const line of lines.slice(1)) {
    if (line !== '' && !line.startsWith('**')) break;
    block.push(line);
  }
  return block;
}

// What the parser reads from each agent's own template block once its scale is filled in.
const BLOCK_VALUES = {
  'appsec-api-security-reviewer': ['HIGH', 'PLAUSIBLE'],
  'appsec-architecture-reviewer': ['HIGH', 'PLAUSIBLE'],
  'appsec-auth-reviewer': ['HIGH', 'PLAUSIBLE'],
  'appsec-chain-analyst': ['HIGH', 'PLAUSIBLE'],
  'appsec-cicd-auditor': ['HIGH', 'PLAUSIBLE'],
  'appsec-code-reviewer': ['HIGH', 'PLAUSIBLE'],
  'appsec-compliance-checker': ['HIGH', 'PLAUSIBLE'],
  'appsec-dependency-auditor': ['HIGH', 'PLAUSIBLE'],
  'appsec-findings-reviewer': ['HIGH', 'PLAUSIBLE'],
  'appsec-iac-reviewer': ['HIGH', 'PLAUSIBLE'],
  'appsec-secrets-scanner': ['HIGH', 'PLAUSIBLE'],
  'appsec-threat-modeler': ['HIGH', 'PLAUSIBLE'],
  'appsec-vulnerability-scanner': ['HIGH', 'PLAUSIBLE'],
};

// The one-line templates name the fields in prose right after the heading.
const INLINE_FIELDS = {
  'appsec-ai-security-reviewer': '`. Include severity, confidence,',
  'appsec-business-logic-reviewer': '`. Include severity, confidence,',
  'appsec-client-security-reviewer': '`. Include severity, confidence,',
  'appsec-crypto-reviewer': '`. Include severity, confidence,',
  'appsec-privacy-reviewer': '`. Include severity, confidence,',
  'appsec-runtime-reviewer': '` for findings. Include severity, confidence,',
  'appsec-secure-codegen-reviewer': '`. Include severity, confidence,',
  'appsec-security-test-planner': 'risk/severity/confidence basis',
  'appsec-xshell-detector': '`. Include `**Severity**:` and `**Confidence**:` lines',
};

describe('Feature: the report shapes agents prescribe are the shapes the Workbench parses', () => {
  it(
    'Scenario: Given the agents, when their finding-ID templates are read, then all but the four ' +
      'known exceptions prescribe one with their own initials',
    () => {
      const missing = IDS.filter(id => !findingTemplate(id));
      assert.deepEqual(missing, NO_OWN_TEMPLATE);
    },
  );

  for (const id of IDS.filter(agent => INLINE_FIELDS[agent])) {
    it(
      `Scenario: Given ${id}, when its one-line ID template is read and a finding is written to ` +
        'it, then the template asks for severity and confidence and the parser reads both',
      () => {
        const role = roleText(id);
        const template = findingTemplate(id);
        const rest = role.slice(role.indexOf(template) + template.length).split('\n')[0];
        assert.ok(rest.includes(INLINE_FIELDS[id]), `${id}: ${rest.slice(0, 80)}`);
        const initials = AGENTS[id].initials;
        const heading = template.replace(/\[[^\]]*NNN\]/, `[${initials}-007]`);
        // The one-line template names the fields in prose; the shared skills supply these labels.
        const report = findingReport(heading, [
          '**Severity**: HIGH',
          '**Confidence**: PLAUSIBLE',
          '**Disposition**: TRUE POSITIVE',
          '**Evidence**: `src/app.js:12`',
          '**Proposed fix**: parameterize the query. Regression test and acceptance: NOT RUN.',
        ]);
        const { findings, quality } = parseReport(report, id);
        assert.equal(findings.length, 1);
        assert.equal(findings[0].id, `${initials}-007`);
        assert.equal(findings[0].severity, 'HIGH');
        assert.equal(findings[0].confidence, 'PLAUSIBLE');
        assert.deepEqual(quality.issues, []);
      },
    );
  }

  it(
    'Scenario: Given the agents with a finding template, when it is classified, then each has ' +
      'either a label block or a one-line template',
    () => {
      const own = IDS.filter(id => !NO_OWN_TEMPLATE.includes(id));
      const block = own.filter(id => templateBlock(id));
      assert.deepEqual(block, Object.keys(BLOCK_VALUES).sort());
      assert.deepEqual(
        own.filter(id => !templateBlock(id)),
        Object.keys(INLINE_FIELDS).sort(),
      );
    },
  );

  for (const id of Object.keys(BLOCK_VALUES).sort()) {
    it(
      `Scenario: Given ${id}, when its own template block is filled in and parsed, then the ` +
        'labels it prescribes are the ones the parser reads',
      () => {
        const initials = AGENTS[id].initials;
        const lines = templateBlock(id).map(line =>
          line
            .replace(/\[[^\]]*NNN\]/, `[${initials}-007]`)
            .replace(/CRITICAL [/|] HIGH [/|] MEDIUM [/|] LOW(?: [/|] INFO)?/, 'HIGH')
            .replace(/CONFIRMED [/|] PLAUSIBLE [/|] THEORETICAL/, 'PLAUSIBLE'),
        );
        const report = findingReport(lines[0], lines.slice(1));
        const { findings } = parseReport(report, id);
        assert.equal(findings.length, 1);
        assert.equal(findings[0].id, `${initials}-007`);
        assert.deepEqual([findings[0].severity, findings[0].confidence], BLOCK_VALUES[id]);
      },
    );
  }

  // Defect, pinned as it is today: only these roles (with their shared skills) name the exact
  // `**Severity**:` and `**Confidence**:` labels the parser reads; the others ask for "severity,
  // confidence" in prose, so a model may write a label the parser reports as UNSPECIFIED.
  const LABELS = {
    'appsec-api-security-reviewer': [true, true],
    'appsec-auth-reviewer': [true, true],
    'appsec-architecture-reviewer': [true, true],
    'appsec-chain-analyst': [true, true],
    'appsec-cicd-auditor': [true, true],
    'appsec-code-reviewer': [true, true],
    'appsec-dependency-auditor': [true, true],
    'appsec-findings-reviewer': [true, true],
    'appsec-iac-reviewer': [true, true],
    'appsec-secrets-scanner': [true, true],
    'appsec-threat-delta': [true, true],
    'appsec-threat-modeler': [true, true],
    'appsec-vulnerability-scanner': [true, true],
    'appsec-xshell-detector': [true, true],
    'appsec-compliance-checker': [true, true],
    'appsec-red-team': [false, true],
    'appsec-verify-fix': [false, true],
  };
  it(
    'Scenario: Given each composed prompt, when the parsed labels are looked up, then exactly the ' +
      'known agents name **Severity**: and **Confidence**:',
    () => {
      for (const id of IDS) {
        const prompt = AGENTS[id].systemPrompt;
        const named = [prompt.includes('**Severity**:'), prompt.includes('**Confidence**:')];
        assert.deepEqual(named, LABELS[id] || [false, false], id);
      }
    },
  );

  for (const id of IDS.filter(agent => agent !== 'appsec-verify-fix')) {
    it(
      `Scenario: Given ${id}, when a report opens with its Tier 1 heading, then the parser takes ` +
        'that section as the executive summary',
      () => {
        const heading = /^#{2,3} T(?:IER|ier) 1 — .+$/m.exec(roleText(id));
        assert.ok(heading, `${id}: no Tier 1 heading`);
        const level = heading[0].indexOf(' ');
        const report = [
          '# Review: demo',
          '',
          heading[0],
          '',
          'Decision: no material findings in the inspected ' + 'scope.',
          '',
          `${'#'.repeat(level)} Next part`,
          '',
          'Detail.',
        ].join('\n');
        const parsed = parseReport(report, id);
        assert.ok(parsed.summary.startsWith(heading[0]), id);
        assert.ok(!parsed.summary.includes('Next part'), id);
      },
    );
  }

  it(
    'Scenario: Given a code-reviewer finding followed by its required Security-Positive Changes ' +
      'section, when parsed, then the finding body stops at that section',
    () => {
      assert.match(roleText('appsec-code-reviewer'), /^### Security-Positive Changes$/m);
      const report = findingReport('#### [CR-001] — Raw SQL in search', [
        '**Severity**: HIGH',
        '**Confidence**: CONFIRMED',
        '**Evidence**: `src/search.js:7`',
        '**Mitigation**: parameterize the query.',
        '',
        '### Security-Positive Changes',
        '',
        'Added CSRF middleware at `src/app.js:3`.',
      ]);
      const [finding] = parseReport(report, 'appsec-code-reviewer').findings;
      assert.ok(!finding.body.includes('CSRF'));
      assert.deepEqual(finding.evidence, ['src/search.js:7']);
    },
  );

  // Defect, pinned as it is today: the parser ends a finding only at a level-3 heading it knows
  // (Residual Risk, Remediation Roadmap, Security-Positive Changes, Tier N, ...). Every other
  // section a role prescribes after its findings is read into the last finding's body, so its
  // path:line references count as that finding's evidence. Move a heading to ENDS once fixed.
  const TRAILING = {
    'appsec-api-security-reviewer': {
      ends: ['Prioritized Remediation Roadmap', 'Residual Risk'],
      swallowed: [],
    },
    'appsec-architecture-reviewer': { ends: [], swallowed: [] },
    'appsec-auth-reviewer': {
      ends: ['Prioritized Remediation Roadmap', 'Residual Risk'],
      swallowed: ['Privilege Escalation Paths'],
    },
    'appsec-chain-analyst': {
      ends: ['Residual Risk and Coverage Gaps'],
      swallowed: ['Unchained Findings'],
    },
    'appsec-cicd-auditor': {
      ends: ['Prioritized Remediation Roadmap', 'Residual Risk'],
      swallowed: ['Secret Exposure Map', 'Action Provenance Audit'],
    },
    'appsec-code-reviewer': {
      ends: ['Security-Positive Changes', 'Residual Risk and Open Questions'],
      swallowed: [],
    },
    'appsec-compliance-checker': {
      ends: [],
      swallowed: [
        'Residual Compliance Gaps (No Prior Finding)',
        'Not-Assessable Controls',
        'Prioritized Remediation by Regulatory Impact',
        'Suggested Audit Evidence Package',
      ],
    },
    'appsec-dependency-auditor': {
      ends: ['Residual Risk'],
      swallowed: ['Dependency Inventory', 'Recommended Audit Commands'],
    },
    'appsec-findings-reviewer': { ends: ['TIER 3 — ENGINEERING ACTION PLAN'], swallowed: [] },
    'appsec-iac-reviewer': {
      ends: ['Prioritized Remediation Roadmap', 'Residual Risk'],
      swallowed: [],
    },
    'appsec-secrets-scanner': {
      ends: ['Residual Risk'],
      swallowed: ['Secret Management Assessment'],
    },
    'appsec-threat-delta': {
      ends: [],
      swallowed: [
        'New Components / Files Not in Prior Scope',
        'Removed / Archived Components',
        'Recommendation',
        'Remediation Velocity',
        'Aging Open Findings',
      ],
    },
    // The Finding Review layout: TIER 3 is a level-2 heading and its sections are bold labels.
    'appsec-threat-modeler': { ends: [], swallowed: [] },
    'appsec-vulnerability-scanner': {
      ends: ['Residual Risk and Coverage Gaps'],
      swallowed: ['Chain Findings', 'Broken Chains', 'Compensating Controls Considered'],
    },
  };
  it(
    'Scenario: Given the level-3 sections each role prescribes after its finding template, when ' +
      'one follows a finding, then exactly the known ones end the finding body',
    () => {
      const seen = {};
      for (const id of IDS) {
        const role = roleText(id);
        const start = role.search(/^#### \[/m);
        if (start < 0) continue;
        const titles = [...role.slice(start).matchAll(/^### (.+)$/gm)].map(match => match[1]);
        seen[id] = { ends: [], swallowed: [] };
        for (const title of titles) {
          const report = findingReport('#### [XX-001] — Raw SQL in search', [
            '**Severity**: HIGH',
            '',
            `### ${title}`,
            '',
            'See `src/later.js:3`.',
          ]);
          const [finding] = parseReport(report, id).findings;
          const swallowed = finding.evidence.includes('src/later.js:3');
          seen[id][swallowed ? 'swallowed' : 'ends'].push(title);
        }
      }
      assert.deepEqual(seen, TRAILING);
    },
  );

  // verify-fix names its HIGH / MEDIUM / LOW scale "Coverage", so it is never read as confidence.
  it(
    'Scenario: Given a verify-fix verdict with its coverage scale, when parsed, then the ' +
      'verdict is read and the coverage is not taken for a confidence',
    () => {
      const role = roleText('appsec-verify-fix');
      assert.match(role, /^\*\*Coverage\*\*: HIGH \/ MEDIUM \/ LOW$/m);
      assert.doesNotMatch(role, /^\*\*Confidence\*\*: HIGH \/ MEDIUM \/ LOW$/m);
      const report = findingReport('#### [VF-001] — SQL injection in search', [
        '**Verdict**: REMEDIATED',
        '**Severity**: HIGH',
        '**Coverage**: HIGH',
        '**Fix confirmed at**: `db/queries.js:47`',
      ]);
      const [finding] = parseReport(report, 'appsec-verify-fix').findings;
      assert.equal(finding.disposition, 'REMEDIATED');
      assert.equal(finding.confidence, 'UNSPECIFIED');
    },
  );

  it(
    'Scenario: Given a threat-delta finding written to its template, when parsed, then its ' +
      'current severity, confidence and WONT FIX verdict are read',
    () => {
      const role = roleText('appsec-threat-delta');
      assert.match(role, /^\*\*Prior Severity\*\*: /m);
      assert.doesNotMatch(role, /^\*\*Current Severity\*\*: /m);
      assert.match(role, /^\| \*\*WONT FIX \/ ACCEPTED\*\* \|/m);
      assert.match(role, /^\*\*Verdict\*\*: \*\*.* \/ WONT FIX \/ CANT ASSESS\*\*$/m);
      assert.match(role, /^\*\*Severity\*\*: CRITICAL \/ HIGH \/ MEDIUM \/ LOW \/ INFO \(/m);
      assert.match(role, /^\*\*Confidence\*\*: CONFIRMED \/ PLAUSIBLE \/ THEORETICAL \(/m);
      const report = findingReport('#### [DELTA-001] — Open redirect', [
        '**Prior Severity**: HIGH',
        '**Verdict**: WONT FIX',
        '**Severity**: HIGH (Same versus prior)',
        '**Confidence**: CONFIRMED (evidence quality for this verdict and severity)',
        '**Evidence**: `src/redirect.js:9`',
      ]);
      const [finding] = parseReport(report, 'appsec-threat-delta').findings;
      assert.equal(finding.id, 'DELTA-001');
      assert.equal(finding.severity, 'HIGH');
      assert.equal(finding.confidence, 'CONFIRMED');
      assert.equal(finding.disposition, 'WONT FIX');
    },
  );
});

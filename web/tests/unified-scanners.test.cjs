'use strict';
// CodeSonar and Datadog SAIST SARIF imports, and Google Gemini as a model provider.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { parseScanReport, reportMarkdown } = require('../lib/scan-import.cjs');
const { configuredKey, listModels, GEMINI_API } = require('../lib/model-catalog.cjs');
const { providerRequest } = require('../lib/pipeline.cjs');
const { normalizeEffort } = require('../lib/effort.cjs');
const { openAiTurn } = require('../lib/providers.cjs');

const sarif = (driver, results, rules = []) =>
  Buffer.from(
    JSON.stringify({
      version: '2.1.0',
      runs: [{ tool: { driver: { ...driver, rules } }, results }],
    }),
  );
const location = (uri, line) => [
  { physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } },
];

test('CodeSonar SARIF keeps its own origin, rule metadata, CWE, rank and a precise tuning target', async () => {
  const parsed = await parseScanReport(
    sarif(
      { name: 'CodeSonar', organization: 'CodeSecure' },
      [
        {
          ruleId: 'BUF.OVERRUN',
          level: 'warning',
          message: { text: 'Buffer overrun of buf' },
          locations: location('src/net/packet.c', 88),
          partialFingerprints: { primaryLocationLineHash: 'abc123' },
          properties: { rank: 12.5, 'security-severity': '8.1' },
        },
      ],
      [
        {
          id: 'BUF.OVERRUN',
          shortDescription: { text: 'Buffer Overrun' },
          help: { text: 'Bound the copy by the destination size.' },
          properties: { tags: ['CWE:120'], warningClass: 'Buffer Overrun' },
        },
      ],
    ),
  );
  assert.equal(parsed.findings.length, 1);
  const [finding] = parsed.findings;
  assert.equal(finding.scanner, 'codesonar');
  assert.equal(finding.severity, 'HIGH');
  assert.equal(finding.cwe, 'CWE-120');
  assert.match(finding.title, /^Buffer Overrun: /);
  assert.equal(finding.classification.rank, '12.5');
  assert.deepEqual(finding.tuning, {
    scanner: 'codesonar',
    rule: 'BUF.OVERRUN',
    path: 'src/net/packet.c',
    line: 88,
  });
  assert.match(
    reportMarkdown(parsed, new Map(), { filename: 'codesonar.sarif' }),
    /CodeSonar \(static analysis\)/,
  );
});

test('Datadog SAIST SARIF records its AI validation as a scanner opinion and keeps the data flow', async () => {
  const parsed = await parseScanReport(
    sarif({ name: 'datadog-saist' }, [
      {
        ruleId: 'python-ai_sast/sql-injection',
        level: 'error',
        message: { text: 'User input reaches a SQL query' },
        locations: location('app/db.py', 14),
        properties: { confidence: 'high', verdict: 'TRUE_POSITIVE' },
        codeFlows: [
          {
            threadFlows: [
              {
                locations: [
                  { location: location('app/views.py', 3)[0] },
                  { location: location('app/db.py', 14)[0] },
                ],
              },
            ],
          },
        ],
      },
    ]),
  );
  const [finding] = parsed.findings;
  assert.equal(finding.scanner, 'datadog-saist');
  assert.equal(finding.severity, 'HIGH');
  assert.equal(finding.classification.scannerVerdict, 'TRUE_POSITIVE');
  assert.match(finding.description, /app\/views\.py:3 → app\/db\.py:14/);
  assert.match(
    reportMarkdown(parsed, new Map(), { filename: 'saist.sarif' }),
    /scanner opinion, not a verdict/,
  );
});

test('choosing SARIF accepts CodeSonar and SAIST files; choosing another scanner does not', async () => {
  const file = sarif({ name: 'CodeSonar' }, [{ ruleId: 'X', message: { text: 'x' } }]);
  assert.equal((await parseScanReport(file, { source: 'sarif' })).findings[0].scanner, 'codesonar');
  assert.equal(
    (await parseScanReport(file, { source: 'codesonar' })).findings[0].scanner,
    'codesonar',
  );
  await assert.rejects(parseScanReport(file, { source: 'datadog-saist' }), /does not match/);
  const plain = await parseScanReport(
    sarif({ name: 'Snyk Code' }, [{ ruleId: 'Y', message: { text: 'y' } }]),
  );
  assert.equal(plain.findings[0].scanner, 'snyk code');
  assert.equal(plain.findings[0].tuning, null);
});

test('Gemini keys come from the session, GEMINI_API_KEY, then GOOGLE_API_KEY', () => {
  assert.deepEqual(configuredKey('gemini', ' typed ', { env: { GEMINI_API_KEY: 'g' } }), {
    key: 'typed',
    source: 'session',
  });
  assert.deepEqual(
    configuredKey('gemini', '', { env: { GEMINI_API_KEY: 'g', GOOGLE_API_KEY: 'o' } }),
    { key: 'g', source: 'GEMINI_API_KEY' },
  );
  assert.deepEqual(configuredKey('gemini', '', { env: { GOOGLE_API_KEY: 'o' } }), {
    key: 'o',
    source: 'GOOGLE_API_KEY',
  });
});

test('Gemini lists only chat models from its OpenAI-compatible endpoint', async () => {
  let seen;
  const models = await listModels(
    'gemini',
    { key: 'k' },
    {
      fetchImpl: async (url, options) => {
        seen = [url, options.headers.Authorization];
        return {
          ok: true,
          status: 200,
          json: async () => ({
            data: [
              { id: 'models/gemini-3.8-flash' },
              { id: 'models/gemini-embedding-001' },
              { id: 'models/gemini-4-argon' },
              { id: 'models/imagen-4' },
            ],
          }),
        };
      },
    },
  );
  assert.deepEqual(seen, [`${GEMINI_API}/models`, 'Bearer k']);
  assert.deepEqual(
    models.map(m => m.id),
    ['gemini-4-argon', 'gemini-3.8-flash'],
  );
  await assert.rejects(listModels('gemini', { key: '' }), /GEMINI_API_KEY/);
});

test('a Gemini run request targets the Gemini endpoint with its own key and effort levels', () => {
  const settings = providerRequest({
    provider: 'gemini',
    model: 'gemini-3.8-flash',
    geminiApiKey: 'gk',
    effort: 'high',
  });
  assert.deepEqual(
    [settings.provider, settings.baseUrl, settings.key, settings.effort],
    ['gemini', GEMINI_API, 'gk', 'high'],
  );
  assert.equal(normalizeEffort('gemini', 'xhigh'), null);
});

test('Gemini thought signatures are kept on streamed tool calls', async () => {
  const lines =
    [
      {
        choices: [
          {
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: 'c1',
                  extra_content: { google: { thought_signature: 'sig' } },
                  function: { name: 'read_file', arguments: '{}' },
                },
              ],
            },
          },
        ],
      },
      { choices: [{ delta: {}, finish_reason: 'tool_calls' }] },
    ]
      .map(event => `data: ${JSON.stringify(event)}\n`)
      .join('') + 'data: [DONE]\n';
  const original = global.fetch;
  global.fetch = async () => ({
    ok: true,
    status: 200,
    body: (async function* () {
      yield new TextEncoder().encode(lines);
    })(),
  });
  try {
    const turn = await openAiTurn({
      baseUrl: GEMINI_API,
      model: 'gemini-3.8-flash',
      messages: [],
      key: 'k',
      onEvent: () => {},
    });
    assert.deepEqual(turn.calls[0].extra_content, { google: { thought_signature: 'sig' } });
  } finally {
    global.fetch = original;
  }
});

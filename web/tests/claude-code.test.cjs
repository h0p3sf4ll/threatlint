'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after, describe, it } = require('node:test');
const claudeCode = require('../lib/claude-code.cjs');
const { providerRequest } = require('../lib/pipeline.cjs');
const CLAUDE_NAME = process.platform === 'win32' ? 'claude.exe' : 'claude';
const fixtureDirs = [];

after(() => {
  for (const dir of fixtureDirs) fs.rmSync(dir, { recursive: true, force: true });
});

/** A PATH holding an executable `claude` stub, so executable() resolves without a real install. */
function fakeInstall() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-claude-bin-'));
  fixtureDirs.push(dir);
  fs.writeFileSync(path.join(dir, CLAUDE_NAME), '#!/bin/sh\n', { mode: 0o755 });
  return {
    PATH: dir,
    ANTHROPIC_API_KEY: 'sk-ant-should-not-pass',
    ANTHROPIC_AUTH_TOKEN: 'token-should-not-pass',
    HOME: dir,
  };
}

/** spawn() stand-in: records the call, then replays stream-json lines and an exit code. */
function fakeSpawn(lines, { code = 0, stderr = '' } = {}) {
  const calls = [];
  const spawnImpl = (file, args, options) => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.kill = signal => {
      child.killed = signal;
    };
    child.stdin = {
      end: input => {
        calls.push({
          file,
          args,
          options,
          input,
          systemPrompt: fs.readFileSync(args[args.indexOf('--system-prompt-file') + 1], 'utf8'),
        });
        setImmediate(() => {
          child.stdout.emit('data', lines.map(line => JSON.stringify(line)).join('\n') + '\n');
          if (stderr) child.stderr.emit('data', stderr);
          child.emit('close', code);
        });
      },
    };
    return child;
  };
  return { calls, spawnImpl };
}

const RESULT = {
  type: 'result',
  subtype: 'success',
  is_error: false,
  result: '# Threat model\n\nTM-001 …',
};
const CLOUD_ENV = {
  CLAUDE_CODE_USE_BEDROCK: '1',
  CLAUDE_CODE_USE_MANTLE: '1',
  CLAUDE_CODE_USE_VERTEX: '1',
  CLAUDE_CODE_USE_FOUNDRY: '1',
  CLAUDE_CODE_USE_ANTHROPIC_AWS: '1',
  ANTHROPIC_BASE_URL: 'https://different-provider.example',
  AWS_BEARER_TOKEN_BEDROCK: 'bedrock-key',
  BEDROCK_API_KEY: 'other-bedrock-key',
  AWS_ENDPOINT_URL_BEDROCK_RUNTIME: 'https://runtime-override.example',
  AWS_ENDPOINT_URL_BEDROCK_MANTLE: 'https://mantle-override.example',
  CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST: '1', // inherited from a host process, it would hide the login
};
const LOGIN_ENV = {
  CLAUDE_CODE_OAUTH_TOKEN: 'subscription-token',
  NODE_EXTRA_CA_CERTS: '/company/ca.pem',
  HTTPS_PROXY: 'http://company-proxy:8080',
};

function assertLoginEnvironment(actual, original) {
  for (const name of ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', ...Object.keys(CLOUD_ENV)])
    assert.equal(actual[name], undefined, name);
  for (const name of ['PATH', 'HOME', ...Object.keys(LOGIN_ENV)])
    assert.equal(actual[name], original[name], name);
  assert.equal(
    actual.CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST,
    undefined,
    'never set: with it the CLI ignores the claude.ai login and reports not signed in',
  );
  assert.equal(original.CLAUDE_CODE_USE_BEDROCK, '1', 'the parent environment is not modified');
}

describe('Claude Code provider', () => {
  it('runs claude -p locked down to read-only tools, without API keys, and returns the report', async () => {
    const env = { ...fakeInstall(), ...CLOUD_ENV, ...LOGIN_ENV };
    const { calls, spawnImpl } = fakeSpawn([
      {
        type: 'assistant',
        message: {
          content: [
            { type: 'text', text: 'Looking at the routes.' },
            { type: 'tool_use', id: 't1', name: 'Grep', input: { pattern: 'app.get' } },
          ],
        },
      },
      {
        type: 'user',
        message: { content: [{ type: 'tool_result', tool_use_id: 't1', content: 'src/app.js:4' }] },
      },
      RESULT,
    ]);
    const events = [];
    const report = await claudeCode.runClaudeCode({
      systemPrompt: 'You are the threat modeler.',
      userMessage: 'Analyze /repo',
      model: 'claude-opus-5-5',
      repoPath: os.tmpdir(),
      onEvent: event => events.push(event),
      env,
      spawnImpl,
    });
    assert.equal(report, RESULT.result);
    const [call] = calls;
    for (const flag of ['-p', '--restricted', '--strict-mcp-config', '--no-session-persistence'])
      assert.ok(call.args.includes(flag), flag);
    assert.equal(call.args[call.args.indexOf('--tools') + 1], 'Read,Grep,Glob');
    assert.equal(call.args[call.args.indexOf('--permission-mode') + 1], 'dontAsk');
    assert.equal(call.args[call.args.indexOf('--model') + 1], 'claude-opus-5-5');
    assert.ok(
      !call.args.some(arg => arg.includes('threat modeler') || arg.includes('Analyze')),
      'prompts never appear in argv',
    );
    assert.equal(call.systemPrompt, 'You are the threat modeler.');
    assert.equal(call.input, 'Analyze /repo');
    assert.equal(call.options.env.ANTHROPIC_API_KEY, undefined);
    assert.equal(call.options.env.ANTHROPIC_AUTH_TOKEN, undefined);
    assertLoginEnvironment(call.options.env, env);
    assert.equal(call.options.cwd, os.tmpdir());
    assert.deepEqual(
      events.map(event => event.type),
      ['text_chunk', 'tool_executing', 'tool_result'],
    );
    assert.ok(
      !fs.existsSync(call.args[call.args.indexOf('--system-prompt-file') + 1]),
      'the prompt file is removed',
    );
  });

  it('checks login status with the same provider isolation as agent runs', async () => {
    const env = { ...fakeInstall(), ...CLOUD_ENV, ...LOGIN_ENV };
    let captured;
    const status = await claudeCode.status({
      env,
      execFileImpl: (file, args, options, callback) => {
        captured = { file, args, options };
        callback(null, JSON.stringify({ loggedIn: true, authMethod: 'claude.ai' }));
      },
    });
    assert.deepEqual(captured.args, ['auth', 'status']);
    assertLoginEnvironment(captured.options.env, env);
    assert.equal(status.loggedIn, true);
    assert.equal(status.source, 'Claude Code login (claude.ai)');
  });

  it('hands images to Claude Code as files in an added directory', async () => {
    const env = fakeInstall();
    const { calls, spawnImpl } = fakeSpawn([RESULT]);
    await claudeCode.runClaudeCode({
      systemPrompt: 's',
      userMessage: 'Model this',
      images: [
        { name: 'board.png', mediaType: 'image/png', data: Buffer.from('png').toString('base64') },
      ],
      repoPath: os.tmpdir(),
      env,
      spawnImpl,
    });
    const [call] = calls;
    const dir = call.args[call.args.indexOf('--add-dir') + 1];
    assert.match(call.input, /Image files \(open each with the Read tool\):\n1\. .*1-board\.png/);
    assert.ok(call.input.includes(dir), 'the listed path is inside the added directory');
  });

  it('folds chat history into the prompt', () => {
    assert.equal(
      claudeCode.withHistory(
        [
          { role: 'user', content: 'Hi' },
          { role: 'assistant', content: 'Hello' },
        ],
        'Next?',
      ),
      'Conversation so far:\n\nUser: Hi\n\nAssistant: Hello\n\nUser: Next?',
    );
  });

  it('finds claude on PATH', () => {
    const env = fakeInstall();
    assert.equal(claudeCode.executable({ env, home: env.HOME }), path.join(env.PATH, CLAUDE_NAME));
  });

  it("stops a run that stalls with no output and reports Claude Code's last error line", async () => {
    const env = fakeInstall();
    let child;
    const spawnImpl = (_file, _args) => {
      child = new EventEmitter();
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      child.kill = signal => {
        child.killed = signal;
        setImmediate(() => child.emit('close', null));
      };
      child.stdin = {
        end: () =>
          setImmediate(() => {
            child.stdout.emit(
              'data',
              JSON.stringify({
                type: 'assistant',
                message: {
                  content: [{ type: 'tool_use', id: 't1', name: 'Grep', input: { pattern: 'x' } }],
                },
              }) + '\n',
            );
            child.stderr.emit('data', 'API Error: 529 Overloaded. Retrying in 64 seconds\n');
          }),
      };
      return child;
    };
    const started = Date.now();
    await assert.rejects(
      () =>
        claudeCode.runClaudeCode({
          systemPrompt: 's',
          userMessage: 'u',
          repoPath: os.tmpdir(),
          env,
          spawnImpl,
          idleMs: 80,
          idleCheckMs: 10,
        }),
      error =>
        /^Claude Code stalled: no output for 0 minutes/.test(error.message) &&
        /Last message from Claude Code: API Error: 529 Overloaded/.test(error.message),
    );
    assert.equal(child.killed, 'SIGTERM', 'the stuck process is stopped');
    assert.ok(Date.now() - started < 5000, 'the stall is detected long before the overall limit');
  });

  it('explains a missing install, a failed run, and a sign-in problem', async () => {
    await assert.rejects(
      () => claudeCode.runClaudeCode({ systemPrompt: 's', userMessage: 'u', claudePath: null }),
      /not installed/,
    );
    const env = fakeInstall();
    await assert.rejects(
      () =>
        claudeCode.runClaudeCode({
          systemPrompt: 's',
          userMessage: 'u',
          repoPath: os.tmpdir(),
          env,
          spawnImpl: fakeSpawn(
            [
              {
                type: 'result',
                subtype: 'error_max_turns',
                is_error: true,
                result: 'Reached max turns',
              },
            ],
            { code: 1 },
          ).spawnImpl,
        }),
      /Reached max turns/,
    );
    await assert.rejects(
      () =>
        claudeCode.runClaudeCode({
          systemPrompt: 's',
          userMessage: 'u',
          repoPath: os.tmpdir(),
          env,
          spawnImpl: fakeSpawn([], { code: 1, stderr: 'Invalid API key · Please run /login' })
            .spawnImpl,
        }),
      /run `claude` in a terminal to sign in/i,
    );
    await assert.rejects(
      () =>
        claudeCode.runClaudeCode({
          systemPrompt: 's',
          userMessage: 'u',
          repoPath: os.tmpdir(),
          env,
          spawnImpl: fakeSpawn(
            [
              {
                type: 'result',
                subtype: 'success',
                is_error: true,
                result: 'Credit balance is too low',
              },
            ],
            { code: 1 },
          ).spawnImpl,
        }),
      /API-billed Anthropic Console account.*\/login/,
    );
  });

  it('cancels the child process when the run is aborted', async () => {
    const env = fakeInstall();
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(
      () =>
        claudeCode.runClaudeCode({
          systemPrompt: 's',
          userMessage: 'u',
          repoPath: os.tmpdir(),
          env,
          signal: controller.signal,
          spawnImpl: fakeSpawn([RESULT]).spawnImpl,
        }),
      /cancelled/,
    );
  });

  it('needs no API key and follows the Claude model policy', () => {
    const settings = providerRequest({ provider: 'claude-code' }, 'review');
    assert.equal(settings.provider, 'claude-code');
    assert.equal(settings.key, null);
    assert.equal(settings.model, 'claude-opus-5-5');
  });
});

/**
 * Feature: a Claude Code token signs the CLI in where no terminal can (the web version). A token from
 * `claude setup-token`, typed for the session, reaches the CLI only as CLAUDE_CODE_OAUTH_TOKEN.
 */
describe('Feature: a Claude Code token from claude setup-token signs the CLI in', () => {
  const TOKEN = 'sk-ant-oat01-synthetic-session-token';

  it('Scenario: Given a session token and an inherited one, when Claude Code runs, then the child gets only the session token and still no API key', async () => {
    const env = { ...fakeInstall(), CLAUDE_CODE_OAUTH_TOKEN: 'sk-ant-oat01-inherited' };
    const { calls, spawnImpl } = fakeSpawn([RESULT]);
    await claudeCode.runClaudeCode({
      systemPrompt: 's',
      userMessage: 'Model this',
      repoPath: os.tmpdir(),
      key: TOKEN,
      env,
      spawnImpl,
    });
    const childEnv = calls[0].options.env;
    assert.equal(childEnv.CLAUDE_CODE_OAUTH_TOKEN, TOKEN);
    assert.equal(childEnv.ANTHROPIC_API_KEY, undefined);
    assert.equal(childEnv.ANTHROPIC_AUTH_TOKEN, undefined);
    assert.ok(!calls[0].args.includes(TOKEN), 'the token is never an argument');
  });

  it('Scenario: Given no session token, when Claude Code runs, then an inherited token is left for the CLI as before', async () => {
    const env = { ...fakeInstall(), CLAUDE_CODE_OAUTH_TOKEN: 'sk-ant-oat01-inherited' };
    const { calls, spawnImpl } = fakeSpawn([RESULT]);
    await claudeCode.runClaudeCode({
      systemPrompt: 's',
      userMessage: 'Model this',
      repoPath: os.tmpdir(),
      key: null,
      env,
      spawnImpl,
    });
    assert.equal(calls[0].options.env.CLAUDE_CODE_OAUTH_TOKEN, 'sk-ant-oat01-inherited');
  });

  it('Scenario: Given Windows and an inherited token in another case, when the child environment is built with a session token, then only one variable holds it', () => {
    const env = childEnvFor({ Claude_Code_OAuth_Token: 'sk-ant-oat01-inherited' }, 'win32');
    assert.deepEqual(
      Object.keys(env).filter(name => name.toUpperCase() === 'CLAUDE_CODE_OAUTH_TOKEN'),
      ['CLAUDE_CODE_OAUTH_TOKEN'],
    );
    assert.equal(env.CLAUDE_CODE_OAUTH_TOKEN, TOKEN);
  });
  function childEnvFor(env, platform) {
    return claudeCode.childEnv(env, platform, TOKEN);
  }

  it('Scenario: Given a session token, when login status is checked, then the CLI sees the token and the source is the session', async () => {
    let captured;
    const status = await claudeCode.status({
      env: fakeInstall(),
      token: TOKEN,
      execFileImpl: (_file, _args, options, callback) => {
        captured = options.env;
        callback(null, JSON.stringify({ loggedIn: true, authMethod: 'oauth_token' }));
      },
    });
    assert.equal(captured.CLAUDE_CODE_OAUTH_TOKEN, TOKEN);
    assert.deepEqual([status.loggedIn, status.source], [true, 'session']);
  });

  it('Scenario: Given a claudeCodeToken, when the route is resolved, then it is the key; without one the key is null; an Anthropic API key there is refused', () => {
    const message = { provider: 'claude-code', model: 'claude-opus-5-5' };
    assert.equal(providerRequest({ ...message, claudeCodeToken: ` ${TOKEN} ` }).key, TOKEN);
    assert.equal(providerRequest({ ...message, apiKey: 'sk-ant-api03-other' }).key, null);
    assert.throws(
      () => providerRequest({ ...message, claudeCodeToken: 'sk-ant-api03-synthetic' }),
      /This is an Anthropic API key\. Choose the Claude provider/,
    );
    assert.throws(
      () => providerRequest({ ...message, claudeCodeToken: 'two words' }),
      /Paste the one token/,
    );
  });

  it('Scenario: Given the web version and a token, when Load models runs for Claude Code, then the status check gets the token and the models are listed with the session as source', async () => {
    const { listConfiguredModels } = require('../lib/model-discovery.cjs');
    const seen = [];
    const result = await listConfiguredModels(
      { provider: 'claude-code', key: TOKEN },
      {
        env: { THREATLINT_PROFILE_WORKER: '1' },
        claudeCodeStatus: async options => {
          seen.push(options);
          return { installed: true, loggedIn: true, source: 'session' };
        },
      },
    );
    assert.deepEqual(seen, [{ token: TOKEN }]);
    assert.equal(result.source, 'session');
    assert.deepEqual(
      result.models.map(model => model.id),
      [
        'claude-opus-5-6',
        'claude-sonnet-5-6',
        'claude-haiku-5-5',
        'claude-fable-5-2',
        'claude-opus-5-5',
        'claude-sonnet-5-5',
        'claude-fable-5-1',
      ],
    );
  });

  it('Scenario: Given the web version and no token, when Load models runs for Claude Code, then the error says to paste a claude setup-token token, not to open a terminal', async () => {
    const { listConfiguredModels } = require('../lib/model-discovery.cjs');
    await assert.rejects(
      listConfiguredModels(
        { provider: 'claude-code' },
        {
          env: { THREATLINT_PROFILE_WORKER: '1' },
          claudeCodeStatus: async options => {
            assert.equal(options, undefined);
            return { installed: true, loggedIn: false, source: null };
          },
        },
      ),
      error =>
        error.status === 401 &&
        /claude setup-token/.test(error.message) &&
        !/in a terminal/.test(error.message),
    );
  });
});

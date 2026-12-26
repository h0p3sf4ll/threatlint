'use strict';

/**
 * Claude Code provider: run an agent through the user's own Claude Code login (`claude -p`) instead of an API key.
 *
 * Threatlint never reads or handles the login: it starts the installed `claude` CLI, which authenticates itself.
 * Every run is locked down because the repository under review is untrusted:
 *   --restricted              no command- or code-running tools; user, project, and local settings files are ignored
 *                             (so a scanned repo's .claude/settings.json hooks never run); file tools stay inside cwd
 *   --tools Read,Grep,Glob    the only tools available, so nothing can be written
 *   --strict-mcp-config       no MCP servers
 *   --permission-mode dontAsk anything not allowed is denied instead of prompting
 *   --no-session-persistence  nothing is saved to Claude Code's session history
 * API keys, provider-selection flags, and endpoint overrides are removed from the child environment so the
 * Claude Code login is used even when the parent process also has Bedrock or another cloud provider configured.
 * CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST is never set: it tells the CLI the host owns authentication, so it ignores the user's claude.ai login.
 * The system prompt goes through a 0600 temp file and the user message through stdin, so neither appears in argv.
 */

const { spawn, execFile } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { StringDecoder } = require('node:string_decoder');
const { superviseChild } = require('./child-lifecycle.cjs');
const { isAbsoluteEntry } = require('./program-search.cjs');

const READ_ONLY_TOOLS = ['Read', 'Grep', 'Glob'];
const STATUS_TIMEOUT_MS = 15_000;
const RUN_TIMEOUT_MS = Number(process.env.THREATLINT_CLAUDE_CODE_TIMEOUT_MS) || 60 * 60_000;
// No output for this long means the run is stuck (typically API rate limiting or overload retries); stop it early.
const IDLE_TIMEOUT_MS = Number(process.env.THREATLINT_CLAUDE_CODE_IDLE_MS) || 15 * 60_000;

/** Claude Code's last error line (often a rate-limit or overload message), for stall and timeout reports. */
function lastErrorLine(stderr) {
  const line = String(stderr || '')
    .trim()
    .split('\n')
    .map(item => item.trim())
    .filter(Boolean)
    .pop();
  return line ? ` Last message from Claude Code: ${line.slice(0, 240)}` : '';
}
// Credit/billing errors come from API (Console) billing: the CLI is not on the user's Claude subscription login.
const BILLING_ERROR = /credit balance|billing|purchase credits|insufficient credits/i;
const SUBSCRIPTION_HINT =
  'Claude Code is signed in to an API-billed Anthropic Console account, not your Claude subscription. Run `claude` in a terminal, use /logout, then /login and choose your Claude account (Pro/Max/Team/Enterprise), then retry.';
const STRIPPED_ENV = [
  'ANTHROPIC_API_KEY',
  'ANTHROPIC_AUTH_TOKEN',
  'ANTHROPIC_BASE_URL',
  'CLAUDE_CODE_USE_BEDROCK',
  'CLAUDE_CODE_USE_MANTLE',
  'CLAUDE_CODE_USE_VERTEX',
  'CLAUDE_CODE_USE_FOUNDRY',
  'CLAUDE_CODE_USE_ANTHROPIC_AWS',
  'AWS_BEARER_TOKEN_BEDROCK',
  'BEDROCK_API_KEY',
  'AWS_ENDPOINT_URL_BEDROCK_RUNTIME',
  'AWS_ENDPOINT_URL_BEDROCK_MANTLE',
];
/** The variable the CLI reads a `claude setup-token` token from. */
const TOKEN_ENV = 'CLAUDE_CODE_OAUTH_TOKEN';
// Models offered in Settings, current ones first; Claude Code also accepts any model ID it supports.
// The list is fixed, so a new Claude model is offered only once it is added here.
const MODELS = [
  { id: 'claude-opus-5-6', name: 'Claude Opus 5.6' },
  { id: 'claude-sonnet-5-6', name: 'Claude Sonnet 5.6' },
  { id: 'claude-haiku-5-5', name: 'Claude Haiku 5.5' },
  { id: 'claude-fable-5-2', name: 'Claude Fable 5.2' },
  { id: 'claude-opus-5-5', name: 'Claude Opus 5.5' },
  { id: 'claude-sonnet-5-5', name: 'Claude Sonnet 5.5' },
  { id: 'claude-fable-5-1', name: 'Claude Fable 5.1' },
];

/** The `claude` executable: PATH first, then the installer's usual locations (apps started from Finder get a minimal PATH). */
function executable({ env = process.env, home = os.homedir() } = {}) {
  const name = process.platform === 'win32' ? 'claude.exe' : 'claude';
  const dirs = [
    ...String(env.PATH || '').split(path.delimiter),
    path.join(home, '.local/bin'),
    path.join(home, '.claude/local'),
    '/opt/homebrew/bin',
    '/usr/local/bin',
  ];
  // Absolute folders only: an empty or relative PATH entry ('.') names the working folder, and on
  // Windows a rooted one without a drive (\tools, and the two macOS folders above) names a folder
  // on the drive of the run's working folder, the repository, where libuv would start what was
  // found on this process's drive.
  return (
    dirs
      .filter(dir => isAbsoluteEntry(dir, process.platform))
      .map(dir => path.join(dir, name))
      .find(file => {
        try {
          fs.accessSync(file, fs.constants.X_OK);
          return true;
        } catch {
          return false;
        }
      }) || null
  );
}

// Never set CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST: it tells the CLI the host owns authentication, so the CLI ignores
// the user's claude.ai login and reports "not signed in". Settings-file overrides are already excluded from runs by
// --restricted, which ignores user, project, and local settings.
// On Windows a variable name matches in any case (Anthropic_Api_Key is ANTHROPIC_API_KEY to the CLI).
// The CLI starts in the reviewed repository and starts programs there by their bare names, so its
// env holds only the absolute PATH entries and, on Windows, NoDefaultCurrentDirectoryInExePath
// (program-search.cjs), whatever env the caller gives.
// token: a Claude Code token typed for this session (`claude setup-token`). It is given to the CLI as
// CLAUDE_CODE_OAUTH_TOKEN, in place of any inherited one; the web version has no terminal to sign the CLI in.
function childEnv(env = process.env, platform = process.platform, token = '') {
  const { keepAbsolutePath, withProgramSearch } = require('./program-search.cjs');
  const copy = { ...env };
  const stripped = [
    ...STRIPPED_ENV,
    'CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST',
    ...(token ? [TOKEN_ENV] : []),
  ];
  if (platform !== 'win32') for (const name of stripped) delete copy[name];
  else {
    const upper = new Set(stripped.map(name => name.toUpperCase()));
    for (const name of Object.keys(copy)) if (upper.has(name.toUpperCase())) delete copy[name];
  }
  if (token) copy[TOKEN_ENV] = token;
  return keepAbsolutePath(withProgramSearch(copy, platform), platform);
}

/**
 * { installed, loggedIn, authMethod, source } from `claude auth status`; never throws. With a session token the
 * CLI reports itself signed in without checking the token; the first run does.
 */
function status({ env = process.env, execFileImpl = execFile, token = '' } = {}) {
  const file = executable({ env });
  if (!file) return Promise.resolve({ installed: false, loggedIn: false, source: null });
  return new Promise(resolve => {
    execFileImpl(
      file,
      ['auth', 'status'],
      { env: childEnv(env, process.platform, token), timeout: STATUS_TIMEOUT_MS },
      (_error, stdout) => {
        let parsed = {};
        try {
          parsed = JSON.parse(String(stdout || '{}'));
        } catch {
          /* older CLI or unexpected output */
        }
        const loggedIn = parsed.loggedIn === true;
        resolve({
          installed: true,
          loggedIn,
          authMethod: parsed.authMethod || null,
          source: !loggedIn
            ? null
            : token
              ? 'session'
              : `Claude Code login (${parsed.authMethod || 'signed in'})`,
        });
      },
    );
  });
}

/** argv for one locked-down headless run. */
function command(model, systemPromptFile, extraDirs = [], effort = '') {
  return [
    '-p',
    '--output-format',
    'stream-json',
    '--verbose',
    '--restricted',
    '--tools',
    READ_ONLY_TOOLS.join(','),
    '--strict-mcp-config',
    '--permission-mode',
    'dontAsk',
    '--no-session-persistence',
    '--system-prompt-file',
    systemPromptFile,
    ...extraDirs.flatMap(dir => ['--add-dir', dir]),
    ...(model ? ['--model', model] : []),
    ...(effort ? ['--effort', effort] : []),
  ];
}

/** Earlier chat turns, folded into the prompt (each headless run is a fresh session). */
function withHistory(history, userMessage) {
  const turns = (history || []).map(
    turn =>
      `${turn.role === 'assistant' ? 'Assistant' : 'User'}: ${typeof turn.content === 'string' ? turn.content : JSON.stringify(turn.content)}`,
  );
  return turns.length
    ? `Conversation so far:\n\n${turns.join('\n\n')}\n\nUser: ${userMessage}`
    : userMessage;
}

/** Maps one stream-json event to Workbench progress events; returns the final result event when it arrives. */
function handleEvent(event, onEvent) {
  if (event.type === 'assistant') {
    for (const block of event.message?.content || []) {
      if (block.type === 'text' && block.text) onEvent({ type: 'text_chunk', text: block.text });
      if (block.type === 'tool_use')
        onEvent({ type: 'tool_executing', tool: block.name, input: block.input, id: block.id });
    }
  } else if (event.type === 'user') {
    for (const block of event.message?.content || [])
      if (block.type === 'tool_result')
        onEvent({ type: 'tool_result', id: block.tool_use_id, preview: 'Inspection completed' });
  } else if (event.type === 'result') return event;
  return null;
}

/** Runs one agent and resolves to its final report text. */
async function runClaudeCode({
  systemPrompt,
  userMessage,
  images = [],
  history = [],
  model,
  effort = '',
  repoPath,
  onEvent = () => {},
  signal,
  // A Claude Code token typed for this session (the route's key), or null to use the CLI's own login.
  key = null,
  env = process.env,
  spawnImpl = spawn,
  claudePath = executable({ env }),
  idleMs = IDLE_TIMEOUT_MS,
  idleCheckMs = 5000,
}) {
  const file = claudePath;
  if (!file)
    throw new Error(
      'Claude Code is not installed. Install it (https://claude.com/claude-code), run `claude` once to sign in, then retry.',
    );
  if (signal?.aborted) throw Object.assign(new Error('Run cancelled'), { name: 'AbortError' });
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-claude-code-'));
  const promptFile = path.join(temp, 'system-prompt.md');
  fs.writeFileSync(promptFile, systemPrompt, { mode: 0o600 });
  // Images become files in their own directory, added with --add-dir so the restricted Read tool may open them.
  const imageDir = path.join(temp, 'images');
  const imagePaths = images.map((image, index) => {
    fs.mkdirSync(imageDir, { recursive: true, mode: 0o700 });
    const file = path.join(
      imageDir,
      `${index + 1}-${path.basename(image.name).replace(/[^\w.-]/g, '_')}`,
    );
    fs.writeFileSync(file, Buffer.from(image.data, 'base64'), { mode: 0o600 });
    return file;
  });
  const prompt = imagePaths.length
    ? `${userMessage}\n\nImage files (open each with the Read tool):\n${imagePaths.map((file, index) => `${index + 1}. ${file}`).join('\n')}`
    : userMessage;
  try {
    return await new Promise((resolve, reject) => {
      const child = spawnImpl(
        file,
        command(model, promptFile, imagePaths.length ? [imageDir] : [], effort),
        {
          cwd: repoPath,
          env: childEnv(env, process.platform, typeof key === 'string' ? key : ''),
          stdio: ['pipe', 'pipe', 'pipe'],
        },
      );
      let buffer = '',
        stderr = '',
        result = null,
        lastOutput = Date.now(),
        lastCheck = Date.now();
      // Chunks can end inside a multi-byte character; the decoder holds the partial bytes.
      const decoder = new StringDecoder('utf8');
      const idle = setInterval(() => {
        const now = Date.now();
        // A gap far longer than the check interval means the computer slept: time asleep is not a stall.
        if (now - lastCheck > idleCheckMs * 6) lastOutput += now - lastCheck - idleCheckMs;
        lastCheck = now;
        if (now - lastOutput < idleMs) return;
        lifecycle.stop(
          new Error(
            `Claude Code stalled: no output for ${Math.round(idleMs / 60000)} minutes, so the run was stopped (often API rate limiting or overload).${lastErrorLine(stderr)}`,
          ),
        );
      }, idleCheckMs);
      const settle = done => value => {
        clearInterval(idle);
        done(value);
      };
      const lifecycle = superviseChild(child, {
        signal,
        timeoutMs: RUN_TIMEOUT_MS,
        timeoutMessage: () =>
          `Claude Code did not finish within ${Math.round(RUN_TIMEOUT_MS / 60000)} minutes.${lastErrorLine(stderr)}`,
        startMessage: 'Claude Code could not start. Check the installed CLI.',
        resolve: settle(resolve),
        reject: settle(reject),
        onClose(code, finish) {
          if (result && !result.is_error && result.subtype === 'success' && code === 0)
            return finish(null, String(result.result || ''));
          const reason = result?.result || stderr.trim().split('\n').pop() || `exit code ${code}`;
          const login = BILLING_ERROR.test(reason)
            ? ` ${SUBSCRIPTION_HINT}`
            : /log ?in|auth|credential|unauthori[sz]ed/i.test(reason)
              ? ' Run `claude` in a terminal to sign in, then retry.'
              : '';
          finish(new Error(`Claude Code run failed: ${String(reason).slice(0, 300)}.${login}`));
        },
      });
      child.stdout.on('data', chunk => {
        lastOutput = Date.now();
        if (lifecycle.settled || lifecycle.stopping) return;
        buffer += decoder.write(chunk);
        const lines = buffer.split('\n');
        buffer = lines.pop();
        for (const line of lines) {
          if (!line.trim()) continue;
          let event;
          try {
            event = JSON.parse(line);
          } catch {
            continue;
          }
          result = handleEvent(event, onEvent) || result;
        }
      });
      child.stderr.on('data', chunk => {
        stderr = (stderr + chunk).slice(-4000);
      });
      child.stdin.on?.('error', () =>
        lifecycle.stop(new Error('Claude Code could not receive the review request')),
      );
      child.stdin.end(withHistory(history, prompt));
    });
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

module.exports = {
  runClaudeCode,
  status,
  executable,
  command,
  handleEvent,
  withHistory,
  childEnv,
  MODELS,
  READ_ONLY_TOOLS,
};

'use strict';

/**
 * Feature: a release always carries the team library's project, and the values cannot leak or misfire
 * (web/scripts/write-bundled-org.cjs and its step in .github/workflows/desktop-release.yml and
 * desktop-build.yml).
 *
 * Every push to main publishes desktop-latest, which every self-updating install takes at its next
 * launch, so a bundled org.json reaches everyone, and the app requires a sign-in, which needs it. The
 * release's step therefore fails (--require) while the repository variable THREATLINT_SUPABASE_SIGN_IN
 * is unset, takes the key from an Actions secret (masked in the public log, never given to fork pull
 * requests), and publishes from main only. The unpublished build of desktop-build.yml does without a
 * project while the variable is unset, and never runs the step for a pull request.
 *
 * The workflow scenarios read the YAML; the script scenarios run the real script with node in a
 * temporary working folder, as the workflow runs it in web/, and check its exit code, its output
 * and the file. No scenario reaches the network.
 */
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it, after } = require('node:test');
const yaml = require('js-yaml');
const { writeBundledOrg, MESSAGES } = require('../scripts/write-bundled-org.cjs');

const ROOT = path.resolve(__dirname, '..', '..');
const SCRIPT = path.resolve(__dirname, '..', 'scripts', 'write-bundled-org.cjs');
const WORKFLOWS = path.join(ROOT, '.github', 'workflows');
const STEP = 'Team library project (org.json)';
const COMMAND = 'node scripts/write-bundled-org.cjs';
const ENV = Object.freeze({
  SIGN_IN: '${{ vars.THREATLINT_SUPABASE_SIGN_IN }}',
  SUPABASE_URL: '${{ vars.THREATLINT_SUPABASE_URL }}',
  SUPABASE_KEY: '${{ secrets.THREATLINT_SUPABASE_PUBLISHABLE_KEY }}',
});
const FROM_MAIN = "github.repository == 'h0p3sf4ll/threatlint' && github.ref == 'refs/heads/main'";
const URL_VALUE = 'https://abcdefghijklmnopqrst.supabase.co';
const KEY_VALUE = 'sb_publishable_example';
const HOST = 'abcdefghijklmnopqrst.supabase.co';
const jwt = claims =>
  [{ alg: 'HS256', typ: 'JWT' }, claims]
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.') + '.c2lnbmF0dXJl';

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-bundled-org-'));
after(() => fs.rmSync(scratch, { recursive: true, force: true }));
let folders = 0;
/** A new, empty working folder for one run. */
const folder = () => {
  const made = path.join(scratch, `run-${++folders}`);
  fs.mkdirSync(made);
  return made;
};

/** The workflow's text and its parsed form. */
function workflow(name) {
  const text = fs.readFileSync(path.join(WORKFLOWS, name), 'utf8');
  return { text, parsed: yaml.load(text) };
}

/** The steps of job in workflow name, and the index of the org.json step among them. */
function stepsOf(name, job) {
  const steps = workflow(name).parsed.jobs[job].steps;
  const found = steps.map((step, index) => [step, index]).filter(([step]) => step.name === STEP);
  assert.equal(found.length, 1, `${name} ${job}: the step is there once`);
  return { steps, step: found[0][0], index: found[0][1] };
}

/**
 * Runs the script as the workflow does: node in its own process, in cwd, with only these values in
 * its environment (and PATH, so node starts; on Windows also SystemRoot, which a Windows program
 * needs to start). Answers { status, stdout, stderr, file, written }.
 */
function run(values = {}, { argv = [], cwd = folder(), extraEnv = {} } = {}) {
  const windows = process.platform === 'win32' ? { SystemRoot: process.env.SystemRoot || '' } : {};
  const result = spawnSync(process.execPath, [SCRIPT, ...argv], {
    cwd,
    env: { PATH: process.env.PATH, ...windows, ...extraEnv, ...values },
    encoding: 'utf8',
    timeout: 30_000,
  });
  const file = path.join(cwd, 'build-assets', 'org.json');
  return {
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
    file,
    written: fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null,
  };
}

const valid = (overrides = {}) => ({
  SIGN_IN: 'github',
  SUPABASE_URL: URL_VALUE,
  SUPABASE_KEY: KEY_VALUE,
  ...overrides,
});

/** A refused run: exit 1, no file, the expected line, and neither value anywhere in the output. */
function assertRefused(result, line, values) {
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.equal(result.written, null, 'no org.json is written');
  assert.equal(result.stdout, `${line}\n`);
  assert.equal(result.stderr, '');
  for (const value of [values.SUPABASE_URL, values.SUPABASE_KEY].filter(Boolean))
    assert.equal((result.stdout + result.stderr).includes(value), false, 'no value is echoed');
}

describe('Feature: the release workflows run the org.json step where the plan places it', () => {
  for (const [name, job, before, after, command] of [
    [
      'desktop-release.yml',
      'build',
      'Icons and build stamp',
      'Build installers',
      `${COMMAND} --require`,
    ],
    ['desktop-build.yml', 'build', 'Unit tests', 'Package (unsigned)', COMMAND],
  ]) {
    it(`Scenario: Given ${name} when its ${job} job is read then the step runs exactly ${command} in web/, after ${before} and before ${after}`, () => {
      const { steps, step, index } = stepsOf(name, job);
      assert.equal(step.run, command);
      assert.equal(step['working-directory'], 'web');
      assert.equal(steps[index - 1].name, before);
      assert.ok(steps[index + 1].name.startsWith(after), steps[index + 1].name);
    });

    it(`Scenario: Given ${name} when the step's env is read then it is exactly the sign-in and URL variables and the key secret`, () => {
      const { step } = stepsOf(name, job);
      assert.deepEqual(step.env, ENV);
    });

    it(`Scenario: Given ${name} when the step's run line is read then no expression is pasted into the shell`, () => {
      const { step } = stepsOf(name, job);
      assert.equal(step.run.includes('${{'), false);
      // The text too: the parsed run is one line, and no other line of the file runs the script.
      const lines = workflow(name)
        .text.split('\n')
        .filter(line => line.includes('write-bundled-org') && !line.trim().startsWith('#'));
      assert.deepEqual(
        lines.map(line => line.trim()),
        [`run: ${command}`],
      );
    });

    it(`Scenario: Given ${name} when every value is read then the key is only ever a secret and the URL and method only variables`, () => {
      const { text } = workflow(name);
      assert.doesNotMatch(text, /vars\.THREATLINT_SUPABASE_PUBLISHABLE_KEY/);
      assert.doesNotMatch(text, /secrets\.THREATLINT_SUPABASE_(?:URL|SIGN_IN)\b/);
      assert.equal(text.match(/THREATLINT_SUPABASE_PUBLISHABLE_KEY/g).length, 1);
    });
  }

  it('Scenario: Given desktop-build.yml when the step is read then a pull request build never runs it, while a push still does', () => {
    const { parsed } = workflow('desktop-build.yml');
    assert.ok('pull_request' in parsed.on, 'the build runs for pull requests');
    const { step } = stepsOf('desktop-build.yml', 'build');
    assert.equal(step.if, "github.event_name != 'pull_request'");
  });

  it('Scenario: Given desktop-release.yml when its jobs are read then both build and publish run only on main of this repository, so a dispatch from a branch publishes nothing', () => {
    const { parsed } = workflow('desktop-release.yml');
    assert.deepEqual(Object.keys(parsed.on).sort(), ['push', 'workflow_dispatch']);
    assert.deepEqual(parsed.on.push.branches, ['main']);
    for (const job of ['build', 'publish']) assert.equal(parsed.jobs[job].if, FROM_MAIN, job);
    // The step itself has no condition of its own: the job's main check covers it.
    assert.equal(stepsOf('desktop-release.yml', 'build').step.if, undefined);
  });
});

describe('Feature: the script writes org.json only for a valid GitHub project', () => {
  it('Scenario: Given THREATLINT_SUPABASE_SIGN_IN unset when the step runs then it says so, exits 0 and writes nothing, even with the URL and key set', () => {
    for (const values of [
      {},
      { SUPABASE_URL: URL_VALUE, SUPABASE_KEY: KEY_VALUE },
      { SIGN_IN: '  ' },
    ]) {
      const result = run(values);
      assert.equal(result.status, 0, result.stdout);
      assert.equal(result.stdout, `${MESSAGES.unset}\n`);
      assert.equal(
        result.stdout,
        '::notice::THREATLINT_SUPABASE_SIGN_IN is not set; this build carries no team library project.\n',
      );
      assert.equal(result.written, null);
      assert.equal(fs.existsSync(path.dirname(result.file)), false, 'not even build-assets/');
    }
  });

  it('Scenario: Given the sign-in method set to anything but github when the step runs then it fails and writes nothing', () => {
    for (const method of ['email', 'GitHubs', 'true', 'github,email']) {
      const values = valid({ SIGN_IN: method });
      assertRefused(
        run(values),
        '::error::THREATLINT_SUPABASE_SIGN_IN must be github, or unset.',
        values,
      );
    }
  });

  it('Scenario: Given github with the URL or the key missing when the step runs then it names the variable and the secret to set', () => {
    for (const values of [
      valid({ SUPABASE_URL: '' }),
      valid({ SUPABASE_KEY: '' }),
      valid({ SUPABASE_URL: '', SUPABASE_KEY: '' }),
      { SIGN_IN: 'github' },
    ])
      assertRefused(
        run(values),
        '::error::Set the variable THREATLINT_SUPABASE_URL and the secret THREATLINT_SUPABASE_PUBLISHABLE_KEY.',
        values,
      );
  });

  it('Scenario: Given github and a URL that is not a Supabase project origin when the step runs then it says why without repeating the URL', () => {
    for (const [url, problem] of [
      ['http://abcdefghijklmnopqrst.supabase.co', 'it must start with https://'],
      [`${URL_VALUE}/rest/v1`, 'it must be the project URL alone, with no path'],
      [
        `${URL_VALUE}?apikey=x`,
        'it must be the project URL alone, such as https://<project>.supabase.co',
      ],
      [
        'https://user:pass@abcdefghijklmnopqrst.supabase.co',
        'it must not carry a user name or password',
      ],
      ['not a url', 'it must be the project URL alone, such as https://<project>.supabase.co'],
      ['abcdefghijklmnopqrst.supabase.co', 'it is not a URL'],
      [
        'https://library.acme.example',
        'its host must be a Supabase project host (<project>.supabase.co); a release bundles no other host',
      ],
      [
        'https://abcdefghijklmnopqrst.supabase.co:8443',
        'its host must be a Supabase project host (<project>.supabase.co); a release bundles no other host',
      ],
    ]) {
      const values = valid({ SUPABASE_URL: url });
      const result = run(values);
      assertRefused(result, `::error::THREATLINT_SUPABASE_URL: ${problem}.`, values);
      assert.equal(result.stdout.includes('library.acme.example'), false);
    }
  });

  it('Scenario: Given a custom domain listed in THREATLINT_SUPABASE_ALLOWED_HOSTS on the runner when the step runs then it is still refused: a release bundles only a Supabase project host', () => {
    const values = valid({ SUPABASE_URL: 'https://library.acme.example' });
    const result = run(values, {
      extraEnv: { THREATLINT_SUPABASE_ALLOWED_HOSTS: 'library.acme.example' },
    });
    assert.equal(result.status, 1);
    assert.equal(result.written, null);
  });

  it('Scenario: Given github and a key that is not a publishable key when the step runs then it fails without echoing the key', () => {
    for (const key of [
      'sb_secret_abcdefghijklmnop',
      jwt({ role: 'anon', iss: 'supabase' }),
      jwt({ role: 'service_role', iss: 'supabase' }),
      'sb_publishable_!!',
      'sb_publishable_has space',
      'not-a-key',
    ]) {
      const values = valid({ SUPABASE_KEY: key });
      assertRefused(
        run(values),
        "::error::THREATLINT_SUPABASE_PUBLISHABLE_KEY must be the project's publishable key (sb_publishable_…).",
        values,
      );
    }
  });

  it('Scenario: Given github with a valid URL and publishable key when the step runs then build-assets/org.json holds exactly the three keys and the host is printed', () => {
    const result = run(valid());
    assert.equal(result.status, 0, result.stdout);
    assert.equal(result.stdout, `Team library project: ${HOST}\n`);
    assert.equal(result.stderr, '');
    assert.equal(
      result.written,
      `{"supabaseUrl":"${URL_VALUE}","supabasePublishableKey":"${KEY_VALUE}","supabaseSignIn":"github"}\n`,
    );
    assert.deepEqual(Object.keys(JSON.parse(result.written)), [
      'supabaseUrl',
      'supabasePublishableKey',
      'supabaseSignIn',
    ]);
    assert.equal(result.stdout.includes(KEY_VALUE), false, 'the key is never printed');
  });

  it('Scenario: Given the method in another case with spaces and the URL with a trailing slash when the step runs then it is read as github and the origin alone is written', () => {
    const result = run(valid({ SIGN_IN: ' GitHub ', SUPABASE_URL: `${URL_VALUE}/` }));
    assert.equal(result.status, 0, result.stdout);
    assert.equal(JSON.parse(result.written).supabaseUrl, URL_VALUE);
    assert.equal(JSON.parse(result.written).supabaseSignIn, 'github');
  });

  it('Scenario: Given an existing build-assets folder when the step runs then org.json is written beside what is there', () => {
    const cwd = folder();
    fs.mkdirSync(path.join(cwd, 'build-assets'));
    fs.writeFileSync(path.join(cwd, 'build-assets', 'build-info.json'), '{}\n');
    const result = run(valid(), { cwd });
    assert.equal(result.status, 0);
    assert.equal(
      fs.readFileSync(path.join(cwd, 'build-assets', 'build-info.json'), 'utf8'),
      '{}\n',
    );
    assert.ok(result.written);
  });

  it('Scenario: Given --require, as the release runs it, when THREATLINT_SUPABASE_SIGN_IN is unset then the step fails, and with github it writes as before', () => {
    const missing = run(
      { SUPABASE_URL: URL_VALUE, SUPABASE_KEY: KEY_VALUE },
      { argv: ['--require'] },
    );
    assert.equal(missing.status, 1);
    assert.equal(missing.written, null);
    assert.equal(missing.stdout, `${MESSAGES.required}\n`);
    assert.match(missing.stdout, /^::error::THREATLINT_SUPABASE_SIGN_IN is not set/);
    const set = run(valid(), { argv: ['--require'] });
    assert.equal(set.status, 0);
    assert.ok(set.written);
  });

  it('Scenario: Given an argument the step does not know when it runs then it fails and writes nothing', () => {
    const result = run(valid(), { argv: ['--force'] });
    assert.equal(result.status, 1);
    assert.equal(result.written, null);
    assert.equal(result.stdout, `${MESSAGES.usage}\n`);
  });

  it('Scenario: Given the file the step wrote when the desktop app reads it as its bundled org.json then the team library signs in with GitHub at that project', () => {
    const result = run(valid());
    const keys = [
      'THREATLINT_HOME',
      'THREATLINT_BUNDLED_ORG',
      'THREATLINT_SUPABASE_URL',
      'THREATLINT_SUPABASE_PUBLISHABLE_KEY',
      'THREATLINT_SUPABASE_SIGN_IN',
      'THREATLINT_SUPABASE_ALLOWED_HOSTS',
    ];
    const saved = Object.fromEntries(keys.map(key => [key, process.env[key]]));
    try {
      for (const key of keys) delete process.env[key];
      // No home org.json: only the bundled one (main.cjs sets THREATLINT_BUNDLED_ORG when packaged).
      process.env.THREATLINT_HOME = folder();
      process.env.THREATLINT_BUNDLED_ORG = result.file;
      const { sharedLibraryConfig } = require('../lib/shared-library/config.cjs');
      assert.deepEqual(sharedLibraryConfig({}), {
        url: URL_VALUE,
        key: KEY_VALUE,
        host: HOST,
        signIn: 'github',
      });
    } finally {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });

  it('Scenario: Given the script loaded as a module when it is called then nothing is written until it is asked, and the answer matches the process run', () => {
    const cwd = folder();
    assert.equal(fs.existsSync(path.join(cwd, 'build-assets')), false);
    const answer = writeBundledOrg({ argv: [], env: valid(), cwd });
    assert.equal(answer.code, 0);
    assert.equal(
      answer.content,
      fs.readFileSync(path.join(cwd, 'build-assets', 'org.json'), 'utf8'),
    );
    assert.deepEqual(writeBundledOrg({ env: {}, cwd: folder() }), {
      code: 0,
      lines: [MESSAGES.unset],
    });
  });
});

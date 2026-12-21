'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');

const POLICY_PATH = path.join(__dirname, '..', 'desktop', 'security-policy.cjs');
const PORT = 43123;
const ORIGIN = `http://127.0.0.1:${PORT}`;
const SOCKET_ORIGIN = `ws://127.0.0.1:${PORT}`;

const policy = () => require(POLICY_PATH);

describe('Feature: desktop security policy module', () => {
  it(
    'Scenario: Given security-policy.cjs when it is evaluated with a require that throws' +
      ' then it loads and exports exactly the policy',
    () => {
      const source = fs.readFileSync(POLICY_PATH, 'utf8');
      const module = { exports: {} };
      const context = {
        module,
        exports: module.exports,
        require: name => {
          throw new Error(`security-policy.cjs required ${name}`);
        },
      };
      vm.runInNewContext(source, context, { filename: POLICY_PATH });
      assert.deepEqual(Object.keys(module.exports).sort(), [
        'FINDINGS_EXTENSIONS',
        'FINDINGS_MAX_BYTES',
        'FINDINGS_NAME',
        'isSignInUrl',
        'isStartLink',
        'withinOrigin',
      ]);
      assert.deepEqual(Object.keys(policy()).sort(), Object.keys(module.exports).sort());
    },
  );
});

describe('Feature: desktop origin rule', () => {
  it('Scenario: Given the Workbench origin when a URL is inside it then it is within', () => {
    const { withinOrigin } = policy();
    for (const url of [`${ORIGIN}/`, `${ORIGIN}/#/reports`, `${ORIGIN}/api/config`]) {
      assert.equal(withinOrigin(url, ORIGIN), true, url);
    }
    assert.equal(withinOrigin(`${SOCKET_ORIGIN}/socket`, SOCKET_ORIGIN), true);
  });

  it(
    'Scenario: Given the Workbench origin when a URL is the bare origin or a look-alike' +
      ' then it is not within',
    () => {
      const { withinOrigin } = policy();
      for (const url of [
        ORIGIN,
        `http://127.0.0.1:${PORT}0/`,
        `http://127.0.0.1:${PORT + 1}/`,
        `http://127.0.0.1:${PORT}@evil.test/`,
        `http://user@127.0.0.1:${PORT}/`,
        `http://127.0.0.1:${PORT}.evil.test/`,
        `http://localhost:${PORT}/`,
        `http://[::1]:${PORT}/`,
        `https://127.0.0.1:${PORT}/`,
        `${SOCKET_ORIGIN}/socket`,
        'https://example.test/',
        'data:text/html,<script>alert(1)</script>',
        'file:///etc/passwd',
        'javascript:alert(1)',
        '',
      ]) {
        assert.equal(withinOrigin(url, ORIGIN), false, url);
      }
      for (const url of [
        SOCKET_ORIGIN,
        `ws://127.0.0.1:${PORT}0/socket`,
        `ws://127.0.0.1:${PORT}@evil.test/socket`,
        `wss://127.0.0.1:${PORT}/socket`,
        `${ORIGIN}/socket`,
      ]) {
        assert.equal(withinOrigin(url, SOCKET_ORIGIN), false, url);
      }
    },
  );
});

describe('Feature: desktop sign-in link rule', () => {
  const PROJECT = 'https://abcdefghijklmnopqrst.supabase.co';

  it(
    'Scenario: Given a sign-in authorization URL in any spelling' +
      ' then it is a sign-in URL, so the desktop never opens it from the page',
    () => {
      const { isSignInUrl } = policy();
      for (const url of [
        `${PROJECT}/auth/v1/authorize?provider=github&redirect_to=http://127.0.0.1:9/x`,
        `${PROJECT}/auth/v1/authorize`,
        `${PROJECT}/auth/v1/authorize/`,
        `${PROJECT}/AUTH/V1/Authorize?provider=github`,
        `${PROJECT}//auth//v1//authorize`,
        `${PROJECT}/auth/v1/%61uthorize?provider=github`,
        'https://other.example.test/auth/v1/authorize?provider=github',
        'https://github.com/login/oauth/authorize?client_id=Iv1.example',
        'https://GitHub.com/login/oauth/authorize/?client_id=Iv1.example',
        'https://www.github.com/login/oauth/authorize?client_id=Iv1.example',
        'https://github.com./login/oauth/authorize',
        'https://github.com/login/oauth/%61uthorize',
        // Userinfo, an explicit or another port, and backslashes do not change the route.
        'https://user:pw@github.com/login/oauth/authorize',
        'https://github.com:443/login/oauth/authorize',
        `${PROJECT}:8443/auth/v1/authorize`,
        'https://github.com\\login\\oauth\\authorize',
        // GitHub's sign-in pages continue to return_to once signed in, relative or absolute,
        // and through one another.
        'https://github.com/login?return_to=%2Flogin%2Foauth%2Fauthorize%3Fclient_id%3DIv1.example%26state%3Ds1',
        'https://github.com/session?return_to=/login/oauth/authorize?client_id=Iv1.example',
        'https://github.com/sessions/two-factor?return_to=%2Flogin%2Foauth%2Fauthorize',
        `https://github.com/login?return_to=${encodeURIComponent(`${PROJECT}/auth/v1/authorize`)}`,
        'https://github.com/login?return_to=%2Flogin%3Freturn_to%3D%252Flogin%252Foauth%252Fauthorize',
        'https://github.com/login?return_to=%2Fdocs&return_to=%2Flogin%2Foauth%2Fauthorize',
        // The sign-up pages continue to return_to too, and a path parameter does not hide a page.
        'https://github.com/join?return_to=%2Flogin%2Foauth%2Fauthorize%3Fclient_id%3DIv1.example',
        'https://github.com/signup?return_to=%2Flogin%2Foauth%2Fauthorize',
        'https://github.com/login;x?return_to=%2Flogin%2Foauth%2Fauthorize',
        'https://github.com/login/oauth/authorize;x?client_id=Iv1.example',
        `${PROJECT}/auth/v1/authorize;x?provider=github`,
        // A return_to that a browser reads as another host may still be a path to GitHub.
        'https://github.com/login?return_to=%2F%2Flogin%2Foauth%2Fauthorize',
        'https://github.com/login?return_to=%5C%5Clogin%2Foauth%2Fauthorize',
        'https://github.com/login?return_to=%2F%5Clogin%2Foauth%2Fauthorize',
        // Unparseable, or a path that cannot be decoded: refused rather than guessed at.
        'https://',
        `${PROJECT}/auth/v1/%E0%A4%A`,
      ]) {
        assert.equal(isSignInUrl(url), true, url);
      }
    },
  );

  it('Scenario: Given GitHub sign-in pages that lead to one another more than three times then the link is refused rather than followed further', () => {
    const { isSignInUrl } = policy();
    const chain = pages =>
      `https://github.com${Array(pages)
        .fill('/login')
        .reduce((target, page) => `${page}?return_to=${encodeURIComponent(target)}`, '/docs')}`;
    assert.equal(isSignInUrl(chain(3)), false);
    assert.equal(isSignInUrl(chain(4)), true);
  });

  it('Scenario: Given an ordinary https link then it is not a sign-in URL', () => {
    const { isSignInUrl } = policy();
    for (const url of [
      'https://example.test/advisory',
      'https://github.com/octocat/hello-world/issues/1',
      'https://github.com/login',
      'https://github.com/login?return_to=%2Foctocat%2Fhello-world',
      'https://github.com/join?return_to=%2Foctocat%2Fhello-world',
      'https://github.com/signup',
      'https://github.com/login;x',
      'https://github.com/login?return_to=%2F%2Fexample.test%2Fdocs',
      'https://example.test/login?return_to=%2Flogin%2Foauth%2Fauthorize',
      'https://github.com/octocat?return_to=%2Flogin%2Foauth%2Fauthorize',
      'https://example.test/docs/login/oauth/authorize',
      `${PROJECT}/auth/v1/user`,
      `${PROJECT}/auth/v1/authorized`,
      `${PROJECT}/rest/v1/threatlint_members`,
      'https://example.test/?next=/auth/v1/authorize',
    ]) {
      assert.equal(isSignInUrl(url), false, url);
    }
  });
});

describe('Feature: desktop sign-in start link rule', () => {
  const ID = 'AbCdEfGhIjKlMnOp_-0123';

  it('Scenario: Given the Workbench’s own one-time start link then it is the start link', () => {
    const { isStartLink } = policy();
    assert.equal(isStartLink(`${ORIGIN}/auth/github/start/${ID}`, ORIGIN), true);
  });

  it(
    'Scenario: Given anything else, a look-alike, another host or port, extra text or no origin' +
      ' then it is not the start link',
    () => {
      const { isStartLink } = policy();
      for (const [url, origin] of [
        [`http://127.0.0.1:${PORT + 1}/auth/github/start/${ID}`, ORIGIN],
        [`http://127.0.0.1:${PORT}0/auth/github/start/${ID}`, ORIGIN],
        [`http://127.0.0.1:${PORT}@evil.test/auth/github/start/${ID}`, ORIGIN],
        [`http://user@127.0.0.1:${PORT}/auth/github/start/${ID}`, ORIGIN],
        [`http://localhost:${PORT}/auth/github/start/${ID}`, ORIGIN],
        [`https://127.0.0.1:${PORT}/auth/github/start/${ID}`, ORIGIN],
        [`${ORIGIN}/auth/github/callback/${ID}`, ORIGIN],
        [`${ORIGIN}/auth/github/start/${ID.slice(1)}`, ORIGIN],
        [`${ORIGIN}/auth/github/start/${ID}A`, ORIGIN],
        [`${ORIGIN}/auth/github/start/${ID}/`, ORIGIN],
        [`${ORIGIN}/auth/github/start/${ID}?x=1`, ORIGIN],
        [`${ORIGIN}/auth/github/start/${ID}#x`, ORIGIN],
        [`${ORIGIN}/auth/github/start/${ID.slice(3)}%2F`, ORIGIN],
        [`${ORIGIN}/Auth/GitHub/Start/${ID}`, ORIGIN],
        [`${ORIGIN}/auth/github/start/${ID}`, ''],
        [`${ORIGIN}/auth/github/start/${ID}`, undefined],
        [`/auth/github/start/${ID}`, ''],
        [undefined, ORIGIN],
        [{ toString: () => `${ORIGIN}/auth/github/start/${ID}` }, ORIGIN],
      ]) {
        assert.equal(isStartLink(url, origin), false, `${String(url)} ${String(origin)}`);
      }
    },
  );
});

describe('Feature: desktop findings file rule', () => {
  it(
    'Scenario: Given the findings constants when read' +
      ' then the extensions are frozen and the limit is the 5 MB the refusal names',
    () => {
      const { FINDINGS_EXTENSIONS, FINDINGS_MAX_BYTES } = policy();
      assert.ok(Object.isFrozen(FINDINGS_EXTENSIONS));
      assert.deepEqual([...FINDINGS_EXTENSIONS], ['sarif', 'json', 'md', 'txt']);
      // FINDINGS_NAME is built from these, so each must be a plain word with nothing to escape.
      for (const extension of FINDINGS_EXTENSIONS) assert.match(extension, /^[a-z0-9]+$/);
      // main.cjs refuses larger files with 'Choose a findings file smaller than 5 MB'.
      assert.equal(FINDINGS_MAX_BYTES, 5 * 1024 * 1024);
    },
  );

  it(
    'Scenario: Given the findings name pattern when compared with the original literal' +
      ' then it has the same source and only the i flag',
    () => {
      const { FINDINGS_NAME } = policy();
      assert.ok(Object.isFrozen(FINDINGS_NAME));
      assert.equal(FINDINGS_NAME.source, /\.(sarif|json|md|txt)$/i.source);
      assert.equal(FINDINGS_NAME.flags, 'i');
    },
  );

  it('Scenario: Given an allowed findings name when tested twice then it matches both times', () => {
    const { FINDINGS_NAME, FINDINGS_EXTENSIONS } = policy();
    const names = ['scan.sarif', 'scan.json', 'notes.md', 'notes.txt', 'UPPER.SARIF'];
    names.push(path.join('reports', 'scan.sarif'), 'C:\\reports\\scan.json', '/tmp/notes.md');
    for (const extension of FINDINGS_EXTENSIONS) {
      names.push(`a.${extension}`, `A.${extension.toUpperCase()}`);
    }
    for (const name of names) {
      assert.equal(FINDINGS_NAME.test(name), true, name);
      assert.equal(FINDINGS_NAME.test(name), true, `${name} a second time`);
    }
  });

  it('Scenario: Given another findings name when tested then it does not match', () => {
    const { FINDINGS_NAME } = policy();
    for (const name of [
      'scan.exe',
      'scan.sarif.exe',
      'scan.html',
      'sarif',
      'scan.jsonl',
      'scan.sarif ',
      'scan.json.',
      path.join('dir.json', 'scan'),
      '',
    ]) {
      assert.equal(FINDINGS_NAME.test(name), false, name);
    }
  });
});

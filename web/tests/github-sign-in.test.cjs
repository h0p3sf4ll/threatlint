'use strict';

/**
 * Feature: the pieces of a GitHub sign-in to the team library that hold no state
 * (web/lib/shared-library/github-sign-in.cjs): PKCE, the nonce and start id, the authorize URL, the
 * one-time start link, the callback query's allow-list, the failure texts, and who GitHub says
 * signed in.
 *
 * Every scenario passes its own random source and clock where it needs them; nothing here reaches
 * the network.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const {
  createAttempt,
  authorizeUrl,
  startLink,
  callbackQuery,
  failureText,
  githubIdentityOf,
  isAuthorizeUrl,
  ATTEMPT_MS,
  CONFIRM_MS,
  LOGIN,
  NONCE,
  TEXTS,
} = require('../lib/shared-library/github-sign-in.cjs');
const { TEXTS: SESSION_TEXTS } = require('../lib/shared-library/session.cjs');
const { UNREACHABLE } = require('../lib/routes/shared-library.cjs');

const HOST = 'abcdefghijklmnopqrst.supabase.co';
const CONFIG = Object.freeze({ url: `https://${HOST}`, key: 'sb_publishable_example', host: HOST });
const PORT = 41234;
const CODE = '0f8fad5b-d9cb-469f-a165-70867728950e';
const NOW = 1_765_700_000_000;

/** A random source that answers 1, 2, 3, ... in every byte of each call, so each value differs. */
function countingBytes() {
  let call = 0;
  return size => Buffer.alloc(size, ++call);
}

const identity = (overrides = {}, data = {}) => ({
  identity_id: '9e9a1d6c-3f6e-4f61-9b1f-8d0e3b1f0a11',
  id: '583231',
  user_id: '33333333-3333-4333-8333-333333333333',
  provider: 'github',
  identity_data: {
    sub: '583231',
    provider_id: '583231',
    preferred_username: 'octocat',
    user_name: 'octocat',
    full_name: 'The Octocat',
    name: 'The Octocat',
    email: 'octocat@example.com',
    ...data,
  },
  ...overrides,
});

describe('Feature: an attempt is a fresh PKCE pair, a nonce and a start id', () => {
  it('Scenario: Given random bytes and a clock, when an attempt is made, then the verifier is 43 characters, the challenge its S256, and the nonce and start id differ', () => {
    const attempt = createAttempt({ port: PORT, randomBytes: crypto.randomBytes, now: () => NOW });
    assert.equal(attempt.verifier.length, 43);
    assert.match(attempt.verifier, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(
      attempt.challenge,
      crypto.createHash('sha256').update(attempt.verifier).digest('base64url'),
    );
    assert.match(attempt.nonce, NONCE);
    assert.match(attempt.startId, NONCE);
    assert.equal(attempt.nonce.length, 22);
    assert.equal(attempt.startId.length, 22);
    assert.notEqual(attempt.nonce, attempt.startId);
    assert.equal(attempt.expiresAt, NOW + ATTEMPT_MS);
    assert.equal(ATTEMPT_MS, 5 * 60_000, 'Supabase forgets the flow after 300 s');
    assert.equal(CONFIRM_MS, 2 * 60_000);
  });

  it('Scenario: Given a port, when the redirect is made, then it is the 127.0.0.1 callback with the nonce in its path, never localhost', () => {
    const attempt = createAttempt({ port: PORT, randomBytes: countingBytes(), now: () => NOW });
    assert.equal(
      attempt.redirectTo,
      `http://127.0.0.1:${PORT}/auth/github/callback/${attempt.nonce}`,
    );
    assert.equal(attempt.redirectTo.includes('localhost'), false);
  });

  it('Scenario: Given a random source that repeats itself or answers short, when an attempt is made, then it is refused', () => {
    assert.throws(
      () =>
        createAttempt({ port: PORT, randomBytes: size => Buffer.alloc(size, 7), now: () => NOW }),
      /fresh bytes/,
    );
    assert.throws(
      () => createAttempt({ port: PORT, randomBytes: () => Buffer.alloc(4), now: () => NOW }),
      /fresh bytes/,
    );
  });

  it('Scenario: Given no port, a port out of range or a text, when an attempt or a start link is made, then it is refused', () => {
    for (const port of [undefined, 0, 65536, '3000', 1.5])
      assert.throws(() => createAttempt({ port, now: () => NOW }), /Workbench port/, String(port));
    assert.throws(() => startLink(0, 'x'), /Workbench port/);
  });
});

describe('Feature: the authorize URL and the start link', () => {
  const attempt = createAttempt({ port: PORT, randomBytes: countingBytes(), now: () => NOW });

  it('Scenario: Given an attempt, when the authorize URL is made, then it is the project’s /auth/v1/authorize with exactly the GitHub provider, the redirect, the challenge and s256', () => {
    const url = new URL(authorizeUrl(CONFIG, attempt));
    assert.equal(url.origin, CONFIG.url);
    assert.equal(url.pathname, '/auth/v1/authorize');
    assert.deepEqual(Object.fromEntries(url.searchParams), {
      provider: 'github',
      redirect_to: attempt.redirectTo,
      code_challenge: attempt.challenge,
      code_challenge_method: 's256',
    });
    assert.equal([...url.searchParams.keys()].length, 4, 'each key once');
    assert.equal(url.searchParams.has('code_verifier'), false, 'the verifier never leaves memory');
    assert.equal(authorizeUrl(CONFIG, attempt).includes(attempt.verifier), false);
    assert.equal(isAuthorizeUrl(CONFIG, url.href), true);
  });

  it('Scenario: Given select_account is asked for, when the authorize URL is made, then prompt=select_account is added, and only then', () => {
    const asked = new URL(authorizeUrl(CONFIG, attempt, { selectAccount: true }));
    assert.equal(asked.searchParams.get('prompt'), 'select_account');
    assert.equal(new URL(authorizeUrl(CONFIG, attempt)).searchParams.has('prompt'), false);
    assert.equal(
      new URL(authorizeUrl(CONFIG, attempt, { selectAccount: false })).searchParams.has('prompt'),
      false,
    );
  });

  it('Scenario: Given a port and a start id, when the start link is made, then it is the Workbench’s own 127.0.0.1 start route', () => {
    assert.equal(
      startLink(PORT, attempt.startId),
      `http://127.0.0.1:${PORT}/auth/github/start/${attempt.startId}`,
    );
  });

  it('Scenario: Given URLs that are not the project’s authorize URL, when they are checked, then only the project’s own path passes', () => {
    for (const [url, expected] of [
      [`${CONFIG.url}/auth/v1/authorize?provider=github`, true],
      [`${CONFIG.url}/auth/v1/authorize`, true],
      [`https://bbbbbbbbbbbbbbbbbbbb.supabase.co/auth/v1/authorize`, false],
      [`http://${HOST}/auth/v1/authorize`, false],
      [`${CONFIG.url}/auth/v1/authorize/extra`, false],
      [`${CONFIG.url}/auth/v1/token`, false],
      [`https://evil.example/auth/v1/authorize`, false],
      [`https://${HOST}.evil.example/auth/v1/authorize`, false],
      ['https://github.com/login/oauth/authorize', false],
      ['not a url', false],
      [undefined, false],
    ])
      assert.equal(isAuthorizeUrl(CONFIG, url), expected, String(url));
  });
});

describe('Feature: the callback query is allowed only in two exact shapes', () => {
  it('Scenario: Given one code of GoTrue’s shape, when the query is read, then the code is taken', () => {
    assert.deepEqual(callbackQuery(`?code=${CODE}`), { code: CODE });
    assert.deepEqual(callbackQuery(`code=${CODE.toUpperCase()}`), { code: CODE.toUpperCase() });
  });

  it('Scenario: Given error fields, when the query is read, then they are taken as they came, each once', () => {
    assert.deepEqual(
      callbackQuery('?error=access_denied&error_description=The+user+has+denied+your+application'),
      {
        error: {
          error: 'access_denied',
          errorCode: '',
          description: 'The user has denied your application',
        },
      },
    );
    assert.deepEqual(callbackQuery('?error_code=signup_disabled'), {
      error: { error: '', errorCode: 'signup_disabled', description: '' },
    });
  });

  it('Scenario: Given anything else, when the query is read, then it is refused (null)', () => {
    for (const search of [
      '',
      '?',
      undefined,
      null,
      '?access_token=x',
      `?code=${CODE}&code=${CODE}`,
      '?code=not-a-uuid',
      '?code=',
      `?code=${CODE}&state=x`,
      `?code=${CODE}&error=access_denied`,
      '?error=access_denied&error=server_error',
      '?error=access_denied&state=x',
      `?error=${'x'.repeat(501)}`,
      '?token_type=bearer&access_token=x&refresh_token=y',
      `?code=${CODE}%00`,
    ])
      assert.equal(callbackQuery(search), null, String(search));
    assert.notEqual(callbackQuery(`?error=${'x'.repeat(500)}`), null, '500 characters still pass');
  });
});

describe('Feature: every failure has its own plain text, and nothing from outside is echoed', () => {
  it('Scenario: Given each error a callback or the exchange can carry, when it is put into words, then the text is the one for its cause', () => {
    for (const [given, code, message] of [
      [{ error: 'access_denied' }, 'cancelled', 'Sign-in was cancelled at GitHub.'],
      [
        {
          error: 'access_denied',
          errorCode: 'provider_email_needs_verification',
          description:
            'Unverified email with github. A confirmation email has been sent to your github email',
        },
        'provider_email_needs_verification',
        'GitHub has not verified your email address, so a confirmation email was sent to it. Open the link in that email, or verify the address on GitHub, then try again.',
      ],
      // The same code when Supabase sent nothing: another user of the project has the address.
      ...['Unverified email with github. Verify the email with github in order to sign in', ''].map(
        description => [
          { error: 'access_denied', errorCode: 'provider_email_needs_verification', description },
          'provider_email_needs_verification',
          'GitHub has not verified your email address, and no confirmation email was sent: another account of this library may already use that address. Verify the address on GitHub, then try again, or ask the library owner.',
        ],
      ),
      [
        { error: 'access_denied', errorCode: 'email_exists' },
        'email_exists',
        'GitHub has not verified your email address, and no confirmation email was sent: another account of this library may already use that address. Verify the address on GitHub, then try again, or ask the library owner.',
      ],
      [
        {
          error: 'server_error',
          errorCode: 'unexpected_failure',
          description: 'Error sending confirmation email',
        },
        'unexpected_failure',
        'GitHub has not verified your email address, and this team library cannot send a confirmation email to it. Verify the address on GitHub, then try again, or ask the library owner.',
      ],
      [
        { error: 'invalid_request', errorCode: 'email_address_invalid' },
        'email_address_invalid',
        'GitHub has not verified your email address, and this team library cannot send a confirmation email to it. Verify the address on GitHub, then try again, or ask the library owner.',
      ],
      [
        { error: 'invalid_request', errorCode: 'email_address_not_authorized' },
        'email_address_not_authorized',
        'GitHub has not verified your email address, and this team library cannot send a confirmation email to it. Verify the address on GitHub, then try again, or ask the library owner.',
      ],
      [
        { error: 'server_error', errorCode: 'over_email_send_rate_limit' },
        'over_email_send_rate_limit',
        'GitHub has not verified your email address, and no new confirmation email can be sent right now. If you already have one, open its link. Otherwise verify the address on GitHub or wait an hour, then try again.',
      ],
      [
        { error: 'access_denied', errorCode: 'signup_disabled' },
        'signup_disabled',
        'This team library is not accepting new sign-ins. Ask the library owner.',
      ],
      [{ errorCode: 'flow_state_expired' }, 'expired', 'The sign-in expired. Try again.'],
      [{ errorCode: 'flow_state_not_found' }, 'expired', 'The sign-in expired. Try again.'],
      [{ errorCode: 'expired' }, 'expired', 'The sign-in expired. Try again.'],
      [
        { errorCode: 'bad_code_verifier' },
        'bad_code_verifier',
        'The sign-in did not finish (bad_code_verifier). Try again.',
      ],
      [
        { errorCode: 'validation_failed' },
        'validation_failed',
        'The sign-in did not finish (validation_failed). Try again.',
      ],
      [
        { error: 'server_error', errorCode: 'unexpected_failure' },
        'unexpected_failure',
        'The sign-in did not finish (unexpected_failure). Try again.',
      ],
      [
        { error: 'server_error' },
        'server_error',
        'The sign-in did not finish (server_error). Try again.',
      ],
      [
        { errorCode: 'github_off' },
        'github_off',
        'This team library does not offer GitHub sign-in yet. Ask the library owner.',
      ],
      [
        { errorCode: 'identity' },
        'identity',
        'This sign-in is not a GitHub account Threatlint can use. Try again with GitHub.',
      ],
      [
        { errorCode: 'not_signed_in' },
        'not_signed_in',
        'Your account can also sign in another way, so the library refuses it. Ask the library owner to remove the other sign-in method.',
      ],
      [
        { errorCode: 'limit' },
        'limit',
        'The library is not accepting new people today. Try again tomorrow.',
      ],
      [
        { errorCode: 'not_confirmed' },
        'not_confirmed',
        'The sign-in was not confirmed in time. Try again.',
      ],
      [{ errorCode: 'not_me' }, 'not_me', 'Sign-in cancelled. Nothing was saved.'],
    ])
      assert.deepEqual(failureText(given), { code, message }, JSON.stringify(given));
  });

  it('Scenario: Given a text that more than one module says, when the copies are compared, then each is the session’s own: too many requests and an unreachable library are the email code’s texts, kept nowhere else for the GitHub sign-in', () => {
    assert.equal(UNREACHABLE, SESSION_TEXTS.library_unavailable());
    assert.equal(Object.hasOwn(TEXTS, 'rate_limited'), false);
    assert.equal(Object.hasOwn(TEXTS, 'library_unavailable'), false);
  });

  it('Scenario: Given a code that is not a plain code, or none, when it is put into words, then it is shown as unknown and never echoed', () => {
    for (const given of [
      { errorCode: '<script>alert(1)</script>' },
      { error: 'Some Error' },
      { errorCode: 'x'.repeat(65) },
      {},
      { errorCode: 42 },
    ]) {
      const { code, message } = failureText(given);
      assert.equal(code, 'unknown', JSON.stringify(given));
      assert.equal(message, 'The sign-in did not finish (unknown). Try again.');
    }
    const described = failureText({
      error: 'server_error',
      errorCode: 'unexpected_failure',
      description: 'Unable to exchange <b>secret</b>',
    });
    assert.equal(described.message.includes('secret'), false, 'the description is never shown');
  });
});

describe('Feature: who signed in comes from the GitHub identity Supabase controls, never user_metadata', () => {
  it('Scenario: Given one GitHub identity, when it is read, then the account number, the lower-case login and the name come back', () => {
    assert.deepEqual(
      githubIdentityOf({ identities: [identity({}, { preferred_username: 'OctoCat' })] }),
      { githubId: '583231', login: 'octocat', name: 'The Octocat' },
    );
    // user_name is GitHub's login when preferred_username is missing.
    assert.equal(
      githubIdentityOf({ identities: [identity({}, { preferred_username: undefined })] }).login,
      'octocat',
    );
  });

  it('Scenario: Given user_metadata that names another account, when the identity is read, then the identity’s own account number wins', () => {
    const user = {
      user_metadata: {
        provider_id: '1',
        sub: '1',
        user_name: 'admin',
        preferred_username: 'admin',
      },
      identities: [identity()],
    };
    assert.deepEqual(githubIdentityOf(user), {
      githubId: '583231',
      login: 'octocat',
      name: 'The Octocat',
    });
  });

  it('Scenario: Given users that are not exactly one GitHub account, when they are read, then none is taken (null)', () => {
    const email = {
      id: '33333333-3333-4333-8333-333333333333',
      provider: 'email',
      identity_data: { sub: '33333333-3333-4333-8333-333333333333' },
    };
    for (const [name, user] of [
      ['no user', null],
      ['no identities', { user_metadata: { provider_id: '583231', sub: '583231' } }],
      ['empty identities', { identities: [] }],
      [
        'two GitHub identities',
        { identities: [identity(), identity({ id: '1000001' }, { sub: '1000001' })] },
      ],
      ['only an email identity', { identities: [email] }],
      ['a non-numeric id', { identities: [identity({ id: 'octocat' }, { sub: 'octocat' })] }],
      ['a leading zero', { identities: [identity({ id: '0583231' }, { sub: '0583231' })] }],
      [
        'twenty digits',
        { identities: [identity({ id: '1'.repeat(20) }, { sub: '1'.repeat(20) })] },
      ],
      ['a numeric id as a number', { identities: [identity({ id: 583231 })] }],
      ['sub that differs', { identities: [identity({}, { sub: '1' })] }],
      ['no identity_data', { identities: [identity({ identity_data: null })] }],
      ['identities not a list', { identities: { 0: identity() } }],
    ])
      assert.equal(githubIdentityOf(user), null, name);
    // An email identity beside the GitHub one does not change who GitHub says it is; 0004 refuses
    // such an account itself (not_signed_in).
    assert.equal(githubIdentityOf({ identities: [identity(), email] }).githubId, '583231');
  });

  it('Scenario: Given the username of a company-managed account (an underscore and a short code), when read, then it is the login, and an underscore anywhere else is not one', () => {
    const loginOf = login =>
      githubIdentityOf({
        identities: [identity({}, { preferred_username: login, user_name: login })],
      }).login;
    assert.equal(loginOf('mona-cat_octo'), 'mona-cat_octo');
    assert.equal(loginOf('Mona-Cat_Octo'), 'mona-cat_octo');
    assert.equal(loginOf('12345678_company'), '12345678_company');
    assert.equal(loginOf(`${'a'.repeat(34)}_octo`), `${'a'.repeat(34)}_octo`, '39 characters');
    for (const refused of [
      '_octo',
      'octo_',
      'mona__octo',
      'mona_cat_octo',
      'mona_o-cto',
      `${'a'.repeat(35)}_octo`,
      'mona_octo\n',
    ])
      assert.equal(loginOf(refused), null, JSON.stringify(refused));
  });

  it('Scenario: Given the username rule is written in the server, the page and migration 0004, when compared, then every copy is the same', () => {
    const ROOT = path.join(__dirname, '..', '..');
    const read = file => fs.readFileSync(path.join(ROOT, file), 'utf8');
    const pageRule = /const LOGIN = \/(.+)\/;/.exec(read('web/public/shared-library.js'))[1];
    assert.equal(pageRule, LOGIN.source);
    const sql = read('deploy/supabase/migrations/0004_threatlint_organizations.sql');
    const rules = [...sql.matchAll(/login\s*!?~\s*'([^']+)'/g)].map(match => match[1]);
    assert.equal(rules.length, 9, 'three tables, their upgrade and three functions');
    assert.deepEqual([...new Set(rules)], [LOGIN.source]);
  });

  it('Scenario: Given a login that is not a GitHub login, or a name holding an email, newlines or format characters, when read, then the login is null and the name one clean line or null', () => {
    const odd = githubIdentityOf({
      identities: [identity({}, { preferred_username: 'octo cat', user_name: 'octo cat' })],
    });
    assert.equal(odd.login, null);
    assert.equal(
      githubIdentityOf({ identities: [identity({}, { preferred_username: '-octocat' })] }).login,
      null,
    );
    assert.equal(
      githubIdentityOf({ identities: [identity({}, { preferred_username: 'a'.repeat(40) })] })
        .login,
      null,
    );
    assert.equal(
      githubIdentityOf({ identities: [identity({}, { full_name: 'octocat@example.com' })] }).name,
      null,
    );
    const rtl = String.fromCodePoint(0x202e);
    const zeroWidth = String.fromCodePoint(0x200b);
    const cleaned = githubIdentityOf({
      identities: [
        identity({}, { full_name: `The${rtl} Octo${zeroWidth}cat\n${'x'.repeat(200)}` }),
      ],
    }).name;
    assert.ok(cleaned.length <= 80);
    assert.equal(/[\u0000-\u001f\u200b\u202e]/.test(cleaned), false);
    assert.ok(cleaned.startsWith('The Octocat'));
    assert.equal(
      githubIdentityOf({ identities: [identity({}, { full_name: '', name: '' })] }).name,
      null,
    );
  });
});

describe('Feature: the sign-in files hold no character a reviewer cannot see, even before git tracks them', () => {
  // tests/test_source_hygiene.py reads only the files git tracks, so a new file is first checked
  // once it is committed, in CI. These are read from disk. The classes follow that test: format
  // characters (zero-width, bidirectional), separators, private use, spaces other than U+0020,
  // controls other than tab, newline and return, and the fillers, blanks, selectors and
  // default-ignorable code points it lists. Every one is written as an escape, so this file passes
  // its own check.
  const UNSEEN =
    /[\p{Cf}\p{Zl}\p{Zp}\p{Co}]|[^\P{Zs} ]|[^\P{Cc}\t\n\r]|[\u{34f}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180d}\u{180f}\u{2065}\u{2800}\u{3164}\u{fe00}-\u{fe0e}\u{ffa0}\u{fff0}-\u{fff8}\u{e0000}-\u{e0fff}]/gu;
  const WEB = path.join(__dirname, '..');
  const LIBRARY = path.join(WEB, 'lib', 'shared-library');
  const FILES = [
    ...fs
      .readdirSync(LIBRARY)
      .filter(name => name.endsWith('.cjs'))
      .map(name => path.join(LIBRARY, name)),
    path.join(WEB, 'lib', 'org-config.cjs'),
    path.join(WEB, 'lib', 'routes', 'github-sign-in.cjs'),
    path.join(WEB, 'lib', 'routes', 'shared-library.cjs'),
    path.join(WEB, 'lib', 'routes', 'shared-organizations.cjs'),
    path.join(WEB, 'lib', 'routes', 'shared-members.cjs'),
    path.join(WEB, 'lib', 'routes', 'shared-github-access.cjs'),
    path.join(WEB, 'lib', 'github-lookup.cjs'),
    path.join(WEB, 'desktop', 'main.cjs'),
    path.join(WEB, 'desktop', 'security-policy.cjs'),
    path.join(WEB, 'public', 'shared-organizations.js'),
    __filename,
    path.join(__dirname, 'shared-organizations-ui.test.cjs'),
    path.join(__dirname, 'organization-reports-ui.test.cjs'),
    path.join(__dirname, 'shared-library-github-session.test.cjs'),
    path.join(__dirname, 'github-sign-in-routes.test.cjs'),
    path.join(__dirname, 'shared-library-routes.test.cjs'),
    path.join(__dirname, 'shared-library-organization-state.test.cjs'),
    path.join(__dirname, 'shared-library-organizations.test.cjs'),
    path.join(__dirname, 'shared-library-organizations-routes.test.cjs'),
    path.join(__dirname, 'shared-library-members.test.cjs'),
    path.join(__dirname, 'github-access.test.cjs'),
    path.join(__dirname, 'github-lookup.test.cjs'),
    path.join(__dirname, 'shared-library-organization-repository.test.cjs'),
    path.join(__dirname, 'shared-library-organization-publisher.test.cjs'),
    path.join(__dirname, 'shared-library-organization-switch.test.cjs'),
    path.join(__dirname, 'shared-library-organization-people.test.cjs'),
    path.join(__dirname, 'supabase-orgs-fake.test.cjs'),
    path.join(__dirname, 'helpers', 'supabase-auth-stub.cjs'),
    path.join(__dirname, 'helpers', 'supabase-orgs-fake.cjs'),
    path.join(__dirname, 'helpers', 'supabase-orgs-library-fake.cjs'),
    path.join(__dirname, 'helpers', 'organization-library.cjs'),
    path.join(__dirname, 'helpers', 'organizations-conformance.cjs'),
    path.join(__dirname, 'shared-library-organizations-conformance.test.cjs'),
  ];

  /** Each unseen character of text as "line: U+XXXX". */
  function unseenIn(text) {
    return [...text.matchAll(UNSEEN)].map(match => {
      const line = text.slice(0, match.index).split('\n').length;
      const code = match[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
      return `${line}: U+${code}`;
    });
  }

  it('Scenario: Given the characters a reviewer cannot see, when text holding them is searched, then each is found, and the visible punctuation of these files is not', () => {
    const hidden = [0x200b, 0x202e, 0x2066, 0xfeff, 0x00a0, 0x001b, 0xe000, 0xfe0e, 0xe0001];
    for (const code of hidden)
      assert.deepEqual(unseenIn(`a\n${String.fromCodePoint(code)}b`), [
        `2: U+${code.toString(16).toUpperCase().padStart(4, '0')}`,
      ]);
    assert.deepEqual(unseenIn('a\u{2019}b \u{2014} \u{2026}\tc\r\n\u{e9}\u{1f600}\u{fe0f}'), []);
  });

  it('Scenario: Given the sign-in sources and tests as they are on disk, when they are searched, then none holds a character a reviewer cannot see', () => {
    assert.ok(FILES.length > 8, 'the files were found');
    const found = FILES.flatMap(file =>
      unseenIn(fs.readFileSync(file, 'utf8')).map(at => `${path.relative(WEB, file)}:${at}`),
    );
    assert.deepEqual(found, [], 'write each one as an escape (tests/test_source_hygiene.py)');
  });
});

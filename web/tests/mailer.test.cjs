'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createMailer, invitationMessage, RESEND_URL } = require('../lib/mailer.cjs');
const { createMailFixture } = require('./helpers/mailer.cjs');

const EXPIRES = Date.UTC(2026, 11, 25, 14, 0);
const URL_VALUE = 'https://app.threatlint.dev/invite#t=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
function invitation(overrides = {}) {
  return {
    organization: 'Acme Security',
    inviter: { name: 'Alice Admin', email: 'alice@acme.test' },
    role: 'analyst',
    url: URL_VALUE,
    email: 'Bob@Acme.test',
    expiresAt: EXPIRES,
    ...overrides,
  };
}

describe('Feature: the invitation email text', () => {
  it('Scenario: Given an invitation, when its message is built, then the subject and plain text are exactly the agreed wording', () => {
    const message = invitationMessage(invitation());
    assert.equal(message.subject, 'Threatlint: Invitation to join Acme Security');
    assert.equal(
      message.text,
      [
        'Hello,',
        '',
        'Alice Admin (alice@acme.test) invited you to join the Acme Security organization in Threatlint as an analyst.',
        '',
        'Accept the invitation:',
        URL_VALUE,
        '',
        "Sign in with GitHub, Apple or your organization's single sign-on. You don't need a password, and you won't be asked to create an organization of your own.",
        '',
        'This invitation was sent to bob@acme.test. If you sign in with an account that uses a different email address (for example, the email on your GitHub account), an administrator of Acme Security will confirm that account before you get access.',
        '',
        'This invitation expires on 25 December 2026, 14:00 UTC and can be used once. If it has expired, ask your administrator to send a new one.',
        '',
        "If you weren't expecting this invitation, you can ignore this email. Nothing happens unless you accept it.",
        '',
        'Threatlint Support',
        'support@threatlint.dev',
        '',
      ].join('\n'),
    );
  });

  it('Scenario: Given each role, when the message is built, then the role comes from the fixed phrase map', () => {
    for (const [role, phrase] of [
      ['viewer', 'as a viewer.'],
      ['analyst', 'as an analyst.'],
      ['administrator', 'as an administrator.'],
    ])
      assert.ok(invitationMessage(invitation({ role })).text.includes(phrase), role);
    assert.throws(() => invitationMessage(invitation({ role: 'owner' })), { status: 400 });
  });

  it('Scenario: Given names with markup, when the HTML is built, then every value is escaped and the button text is fixed', () => {
    const { html } = invitationMessage(
      invitation({
        organization: 'R&D <b>"Team"</b>',
        inviter: { name: "O'Neil <script>", email: 'o@acme.test' },
      }),
    );
    assert.ok(html.startsWith('<!DOCTYPE html>'));
    assert.ok(html.includes('R&amp;D &lt;b&gt;&quot;Team&quot;&lt;/b&gt;'));
    assert.ok(html.includes('O&#39;Neil &lt;script&gt; (o@acme.test)'));
    assert.ok(!/<script|<img|<b>/i.test(html));
    assert.ok(html.includes(`<a href="${URL_VALUE}"`));
    assert.ok(html.includes('>Accept invitation</a>'));
    assert.equal(html.split(URL_VALUE).length - 1, 2, 'the button and the plain fallback');
  });

  it('Scenario: Given an invitation, when the HTML is built, then it carries every paragraph of the plain text and the support footer', () => {
    const message = invitationMessage(invitation());
    const paragraph = value => `">${value.replace(/'/g, '&#39;')}</p>`;
    assert.ok(message.html.includes(paragraph('Hello,')));
    const paragraphs = message.text
      .split('\n\n')
      .slice(1)
      .filter(
        value =>
          !value.startsWith('Accept the invitation:') && !value.startsWith('Threatlint Support'),
      );
    assert.equal(paragraphs.length, 5);
    for (const value of paragraphs) assert.ok(message.html.includes(paragraph(value)), value);
    assert.ok(message.html.includes(`>Or copy this link into your browser:<br>${URL_VALUE}</p>`));
    assert.ok(message.html.includes('>Threatlint Support<br>support@threatlint.dev</p>'));
  });

  it('Scenario: Given names with line breaks, controls, bidirectional and zero-width characters, when the message is built, then they are removed and spaces collapsed', () => {
    const message = invitationMessage(
      invitation({
        organization: 'Acme\r\nBcc: x\u202e\u200b  Team\u0007',
        inviter: { name: 'Al\u200dice\n\nAdmin', email: 'alice@acme.test' },
      }),
    );
    assert.equal(message.subject, 'Threatlint: Invitation to join Acme Bcc: x Team');
    assert.ok(message.text.startsWith('Hello,\n\nAlice Admin (alice@acme.test) invited'));
    assert.ok(!/[\r\u202e\u200b\u200d\u0007]/.test(message.subject + message.text + message.html));
  });

  it('Scenario: Given long names, when the message is built, then the organization is capped at 120 and the inviter at 80 characters', () => {
    const message = invitationMessage(
      invitation({
        organization: 'O'.repeat(200),
        inviter: { name: 'N'.repeat(200), email: 'n@acme.test' },
      }),
    );
    assert.equal(message.subject, `Threatlint: Invitation to join ${'O'.repeat(120)}`);
    assert.ok(message.text.includes(`${'N'.repeat(80)} (n@acme.test) invited`));
  });

  it('Scenario: Given an organization name that looks like a web or email address, when the message is built, then the invitation is refused with 409', () => {
    for (const organization of [
      'https://evil.test',
      'Visit www.example',
      'pay@evil.test',
      'Acme.io',
      'login.acme-security.com now',
      'login-acme\uff0ecom',
      'acme\u3002com',
      'acme\uff61com',
      'acme\ufe52com',
      'it\uff20acme\uff0ecom',
      '\uff57\uff57\uff57\uff0eacme',
      '10.0.0.1',
    ])
      assert.throws(() => invitationMessage(invitation({ organization })), {
        status: 409,
        message:
          "Rename the organization before sending invitations: names that look like web or email addresses can't appear in invitation emails.",
      });
    for (const organization of ['Acme Inc.', 'Acme 2.0', 'Team 10.4.1'])
      assert.doesNotThrow(() => invitationMessage(invitation({ organization })), organization);
  });

  it('Scenario: Given an inviter name that looks like an address or no inviter email, when the message is built, then it says an administrator of the organization invited you', () => {
    for (const inviter of [
      { name: 'support@evil.test', email: 'alice@acme.test' },
      { name: 'evil.test', email: 'alice@acme.test' },
      { name: 'evil\uff0etest', email: 'alice@acme.test' },
      { name: 'evil\u3002test', email: 'alice@acme.test' },
      { name: 'it\uff20evil', email: 'alice@acme.test' },
      { name: 'Admin 192.168.1.10', email: 'alice@acme.test' },
      { name: 'Alice', email: '' },
      undefined,
    ])
      assert.ok(
        invitationMessage(invitation({ inviter })).text.includes(
          '\n\nAn administrator of Acme Security invited you to join the Acme Security organization',
        ),
      );
  });

  it('Scenario: Given an unusable link or email, when the message is built, then it is refused', () => {
    assert.throws(() => invitationMessage(invitation({ url: 'javascript:alert(1)' })), TypeError);
    assert.throws(
      () => invitationMessage(invitation({ url: 'http://app.example.test/invite' })),
      TypeError,
    );
    assert.doesNotThrow(() =>
      invitationMessage(invitation({ url: 'http://127.0.0.1:3000/invite#t=x' })),
    );
    assert.throws(() => invitationMessage(invitation({ email: 'not an email' })), { status: 400 });
  });
});

describe('Feature: the gateway sends mail through Resend', () => {
  it('Scenario: Given no mail settings, when the mailer is created, then there is no mailer', () => {
    assert.equal(createMailer({ apiKey: undefined, from: undefined, replyTo: undefined }), null);
    assert.equal(createMailer({ apiKey: '', from: '', replyTo: '' }), null);
  });

  it('Scenario: Given only a sender or reply-to address, when the mailer is created, then startup fails naming the missing key', () => {
    for (const options of [
      { apiKey: undefined, from: 'Threatlint <support@threatlint.dev>', replyTo: undefined },
      { apiKey: undefined, from: undefined, replyTo: 'help@threatlint.dev' },
    ])
      assert.throws(() => createMailer(options), /THREATLINT_MAIL_API_KEY/);
  });

  it('Scenario: Given an invalid key or address, when the mailer is created, then startup fails without echoing the key', () => {
    assert.throws(
      () => createMailer({ apiKey: 're_bad key', from: undefined, replyTo: undefined }),
      error => !error.message.includes('re_bad'),
    );
    assert.throws(
      () => createMailer({ apiKey: 're_ok', from: 'Threatlint <support>', replyTo: undefined }),
      /THREATLINT_MAIL_FROM/,
    );
    assert.throws(
      () =>
        createMailer({
          apiKey: 're_ok',
          from: undefined,
          replyTo: 'help@threatlint.dev\r\nBcc: x@evil.test',
        }),
      /THREATLINT_MAIL_REPLY_TO/,
    );
  });

  it('Scenario: Given a configured key, when an email is sent, then one JSON POST with the default sender goes to Resend and refuses redirects', async () => {
    const fixture = createMailFixture();
    const mailer = createMailer({
      ...fixture.options,
      from: undefined,
      replyTo: 'help@threatlint.dev',
      transport: fixture.fetch,
    });
    assert.ok(Object.isFrozen(mailer));
    const message = invitationMessage(invitation());
    const result = await mailer.send({ to: 'Bob@Acme.test', ...message });
    assert.equal(result.id, fixture.sent[0].id);
    const [request] = fixture.requests;
    assert.equal(request.url, RESEND_URL);
    assert.equal(request.init.method, 'POST');
    assert.equal(request.init.redirect, 'error');
    assert.ok(request.init.signal instanceof AbortSignal);
    assert.equal(new Headers(request.init.headers).get('content-type'), 'application/json');
    assert.deepEqual(JSON.parse(request.init.body), {
      from: 'Threatlint <support@threatlint.dev>',
      to: ['bob@acme.test'],
      subject: 'Threatlint: Invitation to join Acme Security',
      text: message.text,
      html: message.html,
      reply_to: 'help@threatlint.dev',
    });
    assert.equal(new Headers(request.init.headers).get('idempotency-key'), null);
  });

  it('Scenario: Given an idempotency key, when an email is sent, then it goes in the Idempotency-Key header, and a malformed key is refused before any request', async () => {
    const fixture = createMailFixture();
    const mailer = createMailer({
      ...fixture.options,
      from: undefined,
      replyTo: undefined,
      transport: fixture.fetch,
    });
    const message = invitationMessage(invitation());
    await mailer.send({ to: 'bob@acme.test', ...message, idempotencyKey: 'invitation-abc-0123' });
    assert.equal(
      new Headers(fixture.requests[0].init.headers).get('idempotency-key'),
      'invitation-abc-0123',
    );
    for (const idempotencyKey of ['', 'a b', 'x\r\ny', 'k'.repeat(257), 42])
      await assert.rejects(
        mailer.send({ to: 'bob@acme.test', ...message, idempotencyKey }),
        TypeError,
      );
    assert.equal(fixture.requests.length, 1);
  });

  it('Scenario: Given a provider error, a network failure or an oversized answer, when an email is sent, then the caller gets one 503 that never carries the key', async () => {
    const fixture = createMailFixture();
    const mailer = createMailer({
      ...fixture.options,
      from: undefined,
      replyTo: undefined,
      transport: fixture.fetch,
    });
    const message = invitationMessage(invitation());
    const expected = error =>
      error.status === 503 &&
      error.code === 'invitation_email_unavailable' &&
      !JSON.stringify({ message: error.message, cause: String(error.cause) }).includes(
        fixture.options.apiKey,
      );
    fixture.fail();
    await assert.rejects(mailer.send({ to: 'bob@acme.test', ...message }), expected);
    fixture.fail(() => new Response('x'.repeat(70 * 1024)));
    await assert.rejects(mailer.send({ to: 'bob@acme.test', ...message }), expected);
    fixture.fail(() => Response.json({ ok: true }));
    await assert.rejects(mailer.send({ to: 'bob@acme.test', ...message }), expected);
    const broken = createMailer({
      ...fixture.options,
      from: undefined,
      replyTo: undefined,
      transport: async () => {
        throw new Error(`request failed with ${fixture.options.apiKey}`);
      },
    });
    await assert.rejects(broken.send({ to: 'bob@acme.test', ...message }), expected);
    const wrongKey = createMailer({
      apiKey: 're_other',
      from: undefined,
      replyTo: undefined,
      transport: fixture.fetch,
    });
    await assert.rejects(wrongKey.send({ to: 'bob@acme.test', ...message }), expected);
    assert.equal(fixture.sent.length, 0);
  });

  it('Scenario: Given a subject with a line break or a second recipient, when an email is sent, then it is refused before any request', async () => {
    const fixture = createMailFixture();
    const mailer = createMailer({
      ...fixture.options,
      from: undefined,
      replyTo: undefined,
      transport: fixture.fetch,
    });
    const message = invitationMessage(invitation());
    await assert.rejects(
      mailer.send({ ...message, to: 'bob@acme.test', subject: 'Hi\r\nBcc: x@evil.test' }),
      TypeError,
    );
    await assert.rejects(mailer.send({ ...message, to: 'a@acme.test, b@acme.test' }), TypeError);
    assert.equal(fixture.requests.length, 0);
  });
});

'use strict';

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { resolveSecret, secretFromBody, HOSTED_REFUSAL } = require('../lib/secret-source.cjs');

const NAME = '/team/fixture/token';
const ARN = 'arn:aws:ssm:us-west-2:123456789012:parameter/team/fixture/token';

/** A recording reader that answers `values` by name, or throws `failure`. */
function reader(values = {}, failure = null) {
  const calls = [];
  const read = async (names, options) => {
    calls.push({ names, options });
    if (failure) throw failure;
    return Object.fromEntries(names.filter(name => name in values).map(n => [n, values[n]]));
  };
  return { read, calls };
}

describe('Feature: a connect form secret is typed or read from one Parameter Store reference', () => {
  it('Scenario: Given a typed value, when resolveSecret runs, then it returns the value and reads nothing', async () => {
    const aws = reader();
    assert.equal(
      await resolveSecret({ value: 'typed-secret' }, { readParameters: aws.read, env: {} }),
      'typed-secret',
    );
    assert.equal(aws.calls.length, 0);
  });

  it('Scenario: Given a reference with a profile and region, when resolveSecret runs, then it reads exactly that name with them and returns the trimmed value', async () => {
    const aws = reader({ [ARN]: '  fixture-decrypted-value\n' });
    const secret = await resolveSecret(
      { parameter: { parameter: ARN, profile: 'work-sso', region: 'eu-west-1' } },
      { readParameters: aws.read, env: {} },
    );
    assert.equal(secret, 'fixture-decrypted-value');
    assert.deepEqual(aws.calls, [
      { names: [ARN], options: { profile: 'work-sso', region: 'eu-west-1' } },
    ]);
  });

  it('Scenario: Given a reference with an empty profile and region, when resolveSecret runs, then the reader gets neither, so its own organization defaults apply', async () => {
    const aws = reader({ [NAME]: 'fixture-value' });
    await resolveSecret(
      { parameter: { parameter: NAME, profile: '', region: '' } },
      { readParameters: aws.read, env: {} },
    );
    assert.deepEqual(aws.calls[0].options, {});
  });

  it('Scenario: Given both a value and a reference, or neither, when resolveSecret runs, then it answers 400 and reads nothing', async () => {
    const aws = reader({ [NAME]: 'fixture-value' });
    for (const input of [{ value: 'typed', parameter: { parameter: NAME } }, {}]) {
      await assert.rejects(
        resolveSecret(input, { readParameters: aws.read, env: {} }),
        error => error.status === 400 && /Parameter Store reference/.test(error.message),
      );
    }
    assert.equal(aws.calls.length, 0);
  });

  it('Scenario: Given an invalid name, profile, region or extra key, when resolveSecret runs, then it answers a fixed 400 before AWS runs', async () => {
    const aws = reader();
    for (const parameter of [
      { parameter: '--endpoint-url=https://example.invalid' },
      { parameter: 'name with spaces' },
      { parameter: '' },
      { parameter: NAME, profile: '--debug' },
      { parameter: NAME, region: 'us-west-2 --endpoint-url' },
      { parameter: NAME, endpoint: 'https://example.invalid' },
      [NAME],
      NAME,
    ]) {
      await assert.rejects(
        resolveSecret({ parameter }, { readParameters: aws.read, env: {} }),
        error => error.status === 400,
        JSON.stringify(parameter),
      );
    }
    assert.equal(aws.calls.length, 0);
  });

  it('Scenario: Given a hosted profile worker or the gateway, when a reference is resolved, then it answers the fixed hosted 400 and reads nothing', async () => {
    const aws = reader({ [NAME]: 'fixture-value' });
    const parameter = { parameter: NAME };
    for (const options of [
      { env: { THREATLINT_PROFILE_WORKER: '1' } },
      { env: {}, hosted: true },
    ]) {
      await assert.rejects(
        resolveSecret({ parameter }, { ...options, readParameters: aws.read }),
        error => error.status === 400 && error.message === HOSTED_REFUSAL,
      );
    }
    assert.equal(
      HOSTED_REFUSAL,
      'AWS Parameter Store is available in the desktop app. Enter the secret instead.',
    );
    assert.equal(aws.calls.length, 0);
    // A typed secret still works there.
    assert.equal(
      await resolveSecret({ value: 'typed' }, { env: { THREATLINT_PROFILE_WORKER: '1' } }),
      'typed',
    );
  });

  it('Scenario: Given AWS fails, answers no value or answers a blank one, when resolveSecret runs, then it answers one fixed sentence without AWS output', async () => {
    const failure = Object.assign(new Error('fixture-private-stderr'), { status: 403 });
    for (const aws of [reader({}, failure), reader({}), reader({ [NAME]: '   ' })]) {
      await assert.rejects(
        resolveSecret({ parameter: { parameter: NAME } }, { readParameters: aws.read, env: {} }),
        error => {
          assert.equal(error.status, 502);
          assert.equal(
            error.message,
            `AWS Parameter Store could not read ${NAME}. Sign in with your AWS profile and try again.`,
          );
          return true;
        },
      );
    }
  });
});

describe('Feature: a request body names its secret as <field> or <field>Parameter', () => {
  it('Scenario: Given a blank or missing field and no reference, when secretFromBody runs, then it is null so the saved secret is kept', async () => {
    for (const body of [{}, { token: '' }, { token: '   ' }, { tokenParameter: null }, null])
      assert.equal(await secretFromBody(body, 'token', { env: {} }), null);
  });

  it('Scenario: Given <field>Parameter, when secretFromBody runs, then the reference is read and its value returned', async () => {
    const aws = reader({ [NAME]: 'fixture-value' });
    assert.equal(
      await secretFromBody({ patParameter: { parameter: NAME } }, 'pat', {
        readParameters: aws.read,
        env: {},
      }),
      'fixture-value',
    );
  });

  it('Scenario: Given both <field> and <field>Parameter, when secretFromBody runs, then it answers 400', async () => {
    await assert.rejects(
      secretFromBody({ token: 'typed', tokenParameter: { parameter: NAME } }, 'token', { env: {} }),
      error => error.status === 400,
    );
  });
});

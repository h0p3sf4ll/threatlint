'use strict';

const crypto = require('node:crypto');

/** An in-memory Resend endpoint served through an injected fetch. Nothing leaves the machine. */
function createMailFixture() {
  const sent = [],
    requests = [];
  let failure;
  const options = { apiKey: 're_fixture_mail_key' };
  async function fetch(input, init = {}) {
    requests.push({ url: String(input), init });
    if (String(input) !== 'https://api.resend.com/emails') throw new Error('Unexpected mail URL');
    if (new Headers(init.headers).get('authorization') !== `Bearer ${options.apiKey}`)
      return Response.json({ name: 'validation_error' }, { status: 401 });
    const body = JSON.parse(init.body);
    if (failure) {
      const response = failure(body);
      failure = undefined;
      if (response) return response;
    }
    const id = crypto.randomUUID();
    sent.push({ id, ...body });
    return Response.json({ id });
  }
  return {
    options,
    fetch,
    sent,
    requests,
    /** The link in the latest email to `to`. */
    link(to) {
      const message = sent.findLast(item => item.to.includes(to));
      return message?.text.match(/^(https?:\/\/\S+\/invite#t=\S+)$/m)?.[1];
    },
    /** The token in the latest email to `to`. */
    token(to) {
      return this.link(to)?.split('#t=')[1];
    },
    /** The next request is answered by `respond(body)`, or by a 503 when none is given. */
    fail(respond = () => Response.json({ name: 'application_error' }, { status: 503 })) {
      failure = respond;
    },
  };
}

module.exports = { createMailFixture };

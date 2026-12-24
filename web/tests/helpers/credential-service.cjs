'use strict';

/**
 * The credential service of a project (deploy/supabase/functions/threatlint-credentials), run in Node
 * as Supabase runs it, with a key made for this test run.
 *
 *   KEY                            its key, in base64
 *   codec                          the records codec with the same key: it opens what the service seals
 *                                  and seals what the service opens
 *   credentialService(fetchImpl, options)   resolves to its handler: a Request in, a Response out.
 *                                  fetchImpl is how it reaches the database
 */
const crypto = require('node:crypto');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { createRecordCodec } = require('../../lib/organization-records/codec.cjs');
const { PROJECT_URL } = require('./supabase-auth-stub.cjs');

const DIRECTORY = path.join(__dirname, '../../../deploy/supabase/functions/threatlint-credentials');
const secret = crypto.randomBytes(32);
const KEY = secret.toString('base64');
const codec = createRecordCodec({ key: secret });

async function credentialService(fetchImpl, options = {}) {
  const { createCredentialService } = await import(
    pathToFileURL(path.join(DIRECTORY, 'service.mjs')).href
  );
  return createCredentialService({ projectUrl: PROJECT_URL, key: KEY, fetchImpl, ...options });
}

/** A project without the service: what Supabase answers for a function that is not there. */
const noService = async () => async () =>
  Response.json(
    { code: 'NOT_FOUND', message: 'Requested function was not found' },
    { status: 404 },
  );

module.exports = { DIRECTORY, KEY, codec, credentialService, noService };

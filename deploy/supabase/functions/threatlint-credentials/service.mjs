/**
 * The credential service of a project with organizations (deploy/supabase/organizations-contract.md
 * §11): the only place that holds the key of the organizations' saved secrets. The database keeps
 * sealed values and no key; this service keeps the key and no values; a computer keeps neither.
 *
 *   createCredentialService({ projectUrl, key, previousKeys, fetchImpl }) -> handle(request)
 *     key           32 random bytes in base64
 *     previousKeys  earlier keys, separated by commas: they still open what they sealed
 *
 * POST, JSON in and out, with the caller's own access token and the project's publishable key:
 *
 *   { action: 'status' }
 *       -> { ready: true }: the service is there and has a usable key
 *   { action: 'seal', organization, integration, provider, fields, secrets: { <name>: <text> } }
 *       -> { secrets: { <name>: <sealed> } }, for an administrator of an organization that is not
 *       suspended. Nothing is saved: threatlint_save_integration takes the sealed values
 *   { action: 'open', organization, integration, purpose }
 *       -> what threatlint_use_integration answers, with each secret opened
 *
 * It decides nothing about people. Sealing and opening first ask the database, as the caller, and a refusal
 * is answered as the database gave it: the token is checked there, and so are the membership, the
 * role, the suspension and the receipt. What a secret is bound to is made here from the database's own
 * answer, so a sealed value that was moved to another organization, connection or address does not open.
 *
 * The format is that of web/lib/organization-records/codec.cjs (AES-256-GCM, 'v1:<key id>:<base64 of iv
 * | tag | ciphertext>'), and the binding that of sealBinding() in
 * web/lib/organization-data/integration-providers.cjs; the test compares both. An error is
 * { code, message } in the form of the database's. None, and no log line, holds a secret, a token or
 * the key.
 */
import { BINDINGS } from './bindings.mjs';

const BINDING_VERSION = 'threatlint-integration-secret-v1';
const MAX_BODY_BYTES = 128 * 1024;
/** Sealed, this stays below the 64 KiB that the database takes. */
const MAX_SECRET_BYTES = 32 * 1024;
const ANSWER_MS = 20_000;
const SEALED = /^v1:([0-9a-f]{8}):([A-Za-z0-9+/]+={0,2})$/;
const ORGANIZATION = /^org_[A-Za-z0-9]{1,128}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const PURPOSE = /^[a-z][a-z-]{0,39}$/;
const BEARER = /^Bearer [A-Za-z0-9._~+/-]+=*$/;

const encoder = new TextEncoder();
const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);

class Refusal extends Error {
  constructor(status, body) {
    super('refused');
    this.status = status;
    this.body = body;
  }
}
/** A refusal in the form the database raises: P0001 and '<code>: <text>'. */
const refuse = (code, text, status = 400) =>
  new Refusal(status, { code: 'P0001', message: `${code}: ${text}` });
const invalid = text => refuse('invalid', text);

const answer = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });

// ── The keys ─────────────────────────────────────────────────────────────────────────────────────

function bytesOf(base64) {
  const text = atob(base64);
  return Uint8Array.from(text, each => each.charCodeAt(0));
}
function base64Of(bytes) {
  let text = '';
  for (const each of bytes) text += String.fromCharCode(each);
  return btoa(text);
}

async function keyOf(base64) {
  const secret = bytesOf(base64.trim());
  if (secret.length !== 32) throw new Error('not 32 bytes');
  const mac = await crypto.subtle.importKey(
    'raw',
    secret,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const id = new Uint8Array(
    await crypto.subtle.sign('HMAC', mac, encoder.encode('threatlint key id')),
  );
  const material = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return {
    id: [...id.subarray(0, 4)].map(each => each.toString(16).padStart(2, '0')).join(''),
    encryption: await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: new Uint8Array(0),
        info: encoder.encode('threatlint-records-encryption-v1'),
      },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    ),
  };
}

async function readKeys(key, previousKeys) {
  const [current, ...previous] = await Promise.all(
    [key, ...previousKeys.split(',').filter(each => each.trim())].map(keyOf),
  );
  return { current, byId: new Map([...previous, current].map(each => [each.id, each])) };
}

// ── Sealing ──────────────────────────────────────────────────────────────────────────────────────

/** The text a secret is sealed with: whose it is, and where it is sent and as whom. */
function bindingOf({ organization, integration, provider, name, fields }) {
  const { kind, secrets } = BINDINGS[provider];
  return encoder.encode(
    JSON.stringify([
      BINDING_VERSION,
      organization,
      integration,
      provider,
      kind,
      name,
      ...secrets[name].filter(field => fields[field]).map(field => [field, fields[field]]),
    ]),
  );
}

async function seal({ current }, text, binding) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: binding },
      current.encryption,
      encoder.encode(text),
    ),
  );
  // Web Crypto puts the 16-byte tag last; the format has it before the ciphertext.
  const bytes = new Uint8Array(12 + sealed.length);
  bytes.set(iv, 0);
  bytes.set(sealed.subarray(-16), 12);
  bytes.set(sealed.subarray(0, -16), 28);
  return `v1:${current.id}:${base64Of(bytes)}`;
}

async function open({ byId }, value, binding) {
  const [, id, base64] = SEALED.exec(value);
  const bytes = bytesOf(base64);
  const sealed = new Uint8Array(bytes.length - 12);
  sealed.set(bytes.subarray(28), 0);
  sealed.set(bytes.subarray(12, 28), bytes.length - 28);
  const text = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: binding },
    byId.get(id).encryption,
    sealed,
  );
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(text);
}

// ── The service ──────────────────────────────────────────────────────────────────────────────────

/** The JSON object a request holds; it stops reading at the limit, whatever length was declared. */
async function readBody(request) {
  const decoder = new TextDecoder();
  let size = 0;
  let text = '';
  for await (const chunk of request.body ?? []) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw refuse('invalid', 'the request is too large', 413);
    text += decoder.decode(chunk, { stream: true });
  }
  let body;
  try {
    body = JSON.parse(text + decoder.decode());
  } catch {
    throw invalid('the request is not JSON');
  }
  if (!isObject(body)) throw invalid('the request is not an object');
  return body;
}

export function createCredentialService({
  projectUrl,
  key,
  previousKeys = '',
  fetchImpl = globalThis.fetch,
}) {
  let keys = null;
  /** Without a usable key nothing is asked of the database, so no receipt is written for nothing. */
  async function requireKeys() {
    keys ??= readKeys(key, previousKeys).catch(() => null);
    const read = await keys;
    if (!read) throw refuse('not_configured', 'the credential service has no usable key', 503);
    return read;
  }

  /** Asks the database as the caller; a refusal goes back as it is. */
  async function ask(request, name, args) {
    let response;
    let body;
    try {
      response = await fetchImpl(`${projectUrl}/rest/v1/rpc/${name}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          Authorization: request.headers.get('authorization'),
          apikey: request.headers.get('apikey') ?? '',
        },
        body: JSON.stringify(args),
        redirect: 'error',
        signal: AbortSignal.timeout(ANSWER_MS),
      });
      body = await response.json();
    } catch {
      throw refuse('unavailable', 'the database did not answer', 503);
    }
    if (!response.ok)
      throw new Refusal(response.status, {
        code: String(body?.code ?? ''),
        message: String(body?.message ?? ''),
      });
    return body;
  }

  /** What the database says of the organization to one of its administrators; anyone else is refused. */
  async function askAsAdministrator(request, organization) {
    const state = await ask(request, 'threatlint_organization_state', { p_org: organization });
    if (state?.role !== 'administrator')
      throw new Refusal(403, {
        code: '42501',
        message: 'forbidden: only an administrator of this organization can do this',
      });
    return state;
  }

  async function sealAll(request, { organization, integration, provider, fields, secrets }) {
    if (!Object.hasOwn(BINDINGS, String(provider))) throw invalid('this provider is not known');
    if (!isObject(fields) || Object.values(fields).some(value => typeof value !== 'string'))
      throw invalid('the fields are not complete');
    if (!isObject(secrets) || !Object.keys(secrets).length) throw invalid('there is no secret');
    for (const [name, text] of Object.entries(secrets)) {
      if (!Object.hasOwn(BINDINGS[provider].secrets, name))
        throw invalid('this provider has no secret of that name');
      if (typeof text !== 'string' || !text || encoder.encode(text).length > MAX_SECRET_BYTES)
        throw invalid('a secret is a text of 1 byte to 32 KiB');
    }
    const read = await requireKeys();
    const state = await askAsAdministrator(request, organization);
    if (state.suspended !== false) throw refuse('suspended', 'this organization is suspended');
    const sealed = {};
    for (const [name, text] of Object.entries(secrets))
      sealed[name] = await seal(
        read,
        text,
        bindingOf({ organization, integration, provider, name, fields }),
      );
    return { secrets: sealed };
  }

  async function openAll(request, { organization, integration, purpose }) {
    if (typeof purpose !== 'string' || !PURPOSE.test(purpose))
      throw invalid('say what the connection is used for');
    const read = await requireKeys();
    // The database opens a connection that is turned off for a test, and testing is an administrator's.
    if (purpose === 'test') await askAsAdministrator(request, organization);
    const used = await ask(request, 'threatlint_use_integration', {
      p_org: organization,
      p_integration: integration,
      p_purpose: purpose,
    });
    const secrets = {};
    try {
      for (const [name, value] of Object.entries(used.secrets))
        secrets[name] = await open(
          read,
          value,
          bindingOf({
            organization,
            integration,
            provider: used.provider,
            name,
            fields: used.fields,
          }),
        );
    } catch {
      throw refuse('unreadable', 'a saved secret could not be opened; enter it again', 409);
    }
    return { ...used, secrets };
  }

  async function status() {
    await requireKeys();
    return { ready: true };
  }

  /** The actions on one connection. */
  const ABOUT_ONE = { seal: sealAll, open: openAll };

  return async function handle(request) {
    try {
      if (request.method !== 'POST') throw refuse('invalid', 'only POST is answered', 405);
      // The Workbench asks from its own server. No page of a browser has a reason to.
      if (request.headers.get('origin'))
        throw new Refusal(403, { code: '42501', message: 'forbidden: not for a web page' });
      if (!BEARER.test(request.headers.get('authorization') ?? ''))
        throw new Refusal(401, { code: 'PGRST301', message: 'a sign-in is required' });
      const body = await readBody(request);
      if (body.action === 'status') return answer(200, await status());
      if (!Object.hasOwn(ABOUT_ONE, String(body.action))) throw invalid('this action is not known');
      if (typeof body.organization !== 'string' || !ORGANIZATION.test(body.organization))
        throw invalid('the organization is missing');
      if (typeof body.integration !== 'string' || !UUID.test(body.integration))
        throw invalid('the connection is missing');
      return answer(200, await ABOUT_ONE[body.action](request, body));
    } catch (error) {
      if (error instanceof Refusal) return answer(error.status, error.body);
      // The error itself is not logged: it could name what was sent.
      console.error('The credential service failed.');
      return answer(500, { code: 'XX000', message: 'the credential service failed' });
    }
  };
}

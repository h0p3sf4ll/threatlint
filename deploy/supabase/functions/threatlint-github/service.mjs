/**
 * The GitHub access service of a project with organizations (deploy/supabase/organizations-contract.md
 * §13): the only place that holds the private key of the project's Threatlint GitHub App. It asks GitHub who is a
 * member of a linked GitHub organization and records the answers in the database.
 *
 *   createGithubService({ projectUrl, secretKeys, serviceRoleKey, appId, privateKey,
 *                         fetchImpl, now, timers }) -> handle(request)
 *     secretKeys      the project's secret keys as Supabase gives them: { "default": "sb_secret_…" }
 *     serviceRoleKey  the older key, used when there is no secret key
 *     privateKey      the App's key: the PEM as GitHub gives it (PKCS#1) or PKCS#8, or that PEM in
 *                     base64 on one line
 *     timers          { signal(ms), wait(ms) }: an AbortSignal that aborts, a promise that resolves, after ms
 *
 * POST, JSON in and out, with the caller's own access token and the project's publishable key:
 *
 *   { action: 'status' }
 *       -> { ready: true, app: { name, installUrl } }
 *   { action: 'check', scope: 'all' | 'mine' }
 *       -> { joined, ended, refused, complete, more, throttled }: how many organizations the caller joined and lost,
 *       why one refused them ('full', 'limit', 'invited'), whether everything asked was answered,
 *       whether there are more links to look at, and whether it was too early to look at all of them
 *   { action: 'connect', organization, githubOrganization, role }
 *       -> what threatlint_svc_github_connect answers, for an owner of the GitHub organization
 *
 * It decides nothing about rights in Threatlint. Who calls is what the database answers to the
 * caller's own token, never a value of the request. The caller's token goes to the database only, and the App's
 * key and GitHub's tokens go to GitHub only.
 *
 * An answer of GitHub counts only when it is certain. Whatever else happens (a refusal, a limit, an
 * outage, an answer of another form) leaves the person unanswered: nobody joins and nobody is
 * removed. An error is { code, message } in the form of the database's. None, and no log line, holds a
 * token or a key.
 */
const GITHUB = 'https://api.github.com';
const MAX_BODY_BYTES = 16 * 1024;
/** One request to GitHub. */
const ANSWER_MS = 8_000;
/** A whole check: GitHub is asked until ASK_MS, and what it answered is recorded until CHECK_MS. */
const CHECK_MS = 12_000;
const ASK_MS = 10_000;
/** Connecting, and what the database may take after it. */
const CONNECT_MS = 20_000;
/** The database hands out the next links of a pass this long after the last ones. */
const NEXT_BATCH_MS = 2_100;
/** Less time than this is too short for another batch. */
const BATCH_MS = 3_000;
const CONCURRENCY = 8;
const MINUTE = 60_000;
const APP_KEPT_MS = 60 * MINUTE;
const INSTALLATIONS_KEPT_MS = 5 * MINUTE;
const MAX_PAGES = 100;
const MAX_PEOPLE = 50;

const ORGANIZATION = /^org_[A-Za-z0-9]{1,128}$/;
const GITHUB_ORGANIZATION = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const LOGIN = /^(?=.{1,39}$)[A-Za-z0-9][A-Za-z0-9-]*(?:_[A-Za-z0-9]+)?$/;
const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const BEARER = /^Bearer [A-Za-z0-9._~+/-]+=*$/;
const TOKEN = /^[\x21-\x7e]{1,4096}$/;
const JWT = /^[\w-]+\.[\w-]+\.[\w-]+$/;
const SECRET_KEY = /^sb_secret_[\w-]+$/;
const PEM =
  /^-----BEGIN (RSA )?PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END (?:RSA )?PRIVATE KEY-----$/;
const ROLES = ['administrator', 'analyst', 'viewer'];
const REFUSED = ['full', 'limit', 'invited'];
/** A refusal of 0007, or a wait that ran out: the person who connects is told it as it is. */
const isTold = ({ code, message }) =>
  (['P0001', '42501'].includes(code) && /^[a-z_]+: /.test(message)) ||
  ['55P03', '57014'].includes(code);

const encoder = new TextEncoder();
const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const isNumber = value => Number.isSafeInteger(value) && value > 0;
const sameName = (one, other) => one.toLowerCase() === other.toLowerCase();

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
const forbidden = text => new Refusal(403, { code: '42501', message: `forbidden: ${text}` });
const unavailable = who => refuse('unavailable', `${who} did not answer`, 503);
/**
 * One text for every reason once GitHub was asked about the organization, so that nobody but an owner
 * learns that the App is installed there. How long the answer takes still differs; the database's
 * limit of 10 tries an hour bounds that.
 */
const notAnOwner = () =>
  forbidden(
    'Threatlint could not confirm that you are an owner of this GitHub organization. Check that the name is right and belongs to an organization, not a personal account, that you are one of its owners, and that the Threatlint app is installed there, is not suspended, may read the members and is not kept out by an IP allow list, or GitHub did not answer; try again later',
  );

const answer = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });

// ── The App's key ────────────────────────────────────────────────────────────────────────────────

const bytesOf = base64 =>
  Uint8Array.from(atob(base64.replace(/\s/g, '')), each => each.charCodeAt(0));
const base64Url = bytes =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replaceAll('=', '');

/** One DER element: its tag, its length and what it holds. */
function der(tag, ...parts) {
  const size = parts.reduce((sum, part) => sum + part.length, 0);
  const length = [];
  for (let rest = size; rest > 0; rest = Math.floor(rest / 256)) length.unshift(rest % 256);
  const head = size < 128 ? [tag, size] : [tag, 0x80 + length.length, ...length];
  const element = new Uint8Array(head.length + size);
  element.set(head);
  let at = head.length;
  for (const part of parts) {
    element.set(part, at);
    at += part.length;
  }
  return element;
}
/** Version 0 and the algorithm rsaEncryption, which PKCS#8 puts before the key of PKCS#1. */
const PKCS8_VERSION = [0x02, 0x01, 0x00];
const RSA_ALGORITHM = [
  ...[0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86],
  ...[0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00],
];

async function signingKeyOf(text) {
  const given = text.trim();
  const pem = given.startsWith('-----') ? given : new TextDecoder().decode(bytesOf(given)).trim();
  const [, pkcs1, base64] = PEM.exec(pem);
  const bytes = bytesOf(base64);
  return crypto.subtle.importKey(
    'pkcs8',
    pkcs1 ? der(0x30, PKCS8_VERSION, RSA_ALGORITHM, der(0x04, bytes)) : bytes,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign'],
  );
}

/** The headers that carry the project's secret key: a key of the new form is no token. */
function serviceHeaders(secretKeys, serviceRoleKey) {
  let key = serviceRoleKey.trim();
  try {
    const keys = JSON.parse(secretKeys);
    key = keys.default ?? Object.values(keys)[0] ?? key;
  } catch {
    // A project without the new keys has the older one.
  }
  if (SECRET_KEY.test(key)) return { apikey: key };
  if (JWT.test(key)) return { apikey: key, Authorization: `Bearer ${key}` };
  throw new Error('no key');
}

// ── Reading ──────────────────────────────────────────────────────────────────────────────────────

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

function parsed(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}
/** A header that holds a whole number, or null. */
function numberIn(headers, name) {
  const value = headers.get(name) ?? '';
  return /^\d{1,12}$/.test(value) ? Number(value) : null;
}

/** What GitHub says of an installation, or null when the answer has another form. */
function installationIn(body) {
  const { id, account, suspended_at: suspendedAt = null, permissions } = isObject(body) ? body : {};
  if (!isNumber(id) || !isNumber(account?.id) || !LOGIN.test(String(account.login))) return null;
  return {
    ...{ id, githubOrgId: account.id, login: account.login, type: account.type },
    readsMembers: ['read', 'write'].includes(permissions?.members),
    state: suspendedAt === null ? 'active' : 'suspended',
  };
}

/** The candidates the database hands out, or null when the answer has another form. */
function batchIn(body) {
  const isLink = link =>
    UUID.test(String(link?.id)) &&
    [link.appId, link.installationId, link.githubOrgId].every(isNumber) &&
    Array.isArray(link.people) &&
    link.people.length <= MAX_PEOPLE &&
    link.people.every(isNumber) &&
    ['undefined', 'boolean'].includes(typeof link.join);
  const usable =
    !Number.isNaN(Date.parse(body?.asOf)) && Array.isArray(body.links) && body.links.every(isLink);
  return usable ? body : null;
}

/** Runs at most `size` pieces of work at once, in the order in which they came. */
function gateOf(size) {
  const waiting = [];
  let free = size;
  return async work => {
    if (free) free -= 1;
    else await new Promise(go => waiting.push(go));
    try {
      return await work();
    } finally {
      const next = waiting.shift();
      if (next) next();
      else free += 1;
    }
  };
}

// ── The service ──────────────────────────────────────────────────────────────────────────────────

const TIMERS = {
  signal: ms => AbortSignal.timeout(ms),
  wait: ms => new Promise(done => setTimeout(done, ms)),
};
/** The credential of the App itself; an installation's is its number. */
const APP = 'app';
/** What a question that was not sent, or that this service itself cut short, comes back with. */
const NOT_ASKED = Object.freeze({ asked: false, status: 0, body: null });

export function createGithubService({
  projectUrl,
  secretKeys = '',
  serviceRoleKey = '',
  appId,
  privateKey,
  fetchImpl = globalThis.fetch,
  now = Date.now,
  timers = TIMERS,
}) {
  // Kept in memory while this instance runs, and nowhere else.
  let settings = null;
  let appToken = null;
  let app = null;
  let installations = null;
  /** What GitHub said of single installations, by number: used where the list says nothing of them. */
  const alone = new Map();
  const tokens = new Map();
  /** What is being asked of GitHub for everybody: calls at the same moment share the one answer. */
  const underway = new Map();
  /** Until when a credential is not used, after GitHub said that it asked too much. */
  const stops = new Map();
  /** Whether less than half of a credential's requests is left, and until when that holds. */
  const budgets = new Map();

  async function readSettings() {
    if (!/^[1-9]\d{0,14}$/.test(appId.trim())) throw new Error('no App ID');
    const service = serviceHeaders(secretKeys, serviceRoleKey);
    return { appId: Number(appId), service, key: await signingKeyOf(privateKey) };
  }
  async function requireSettings() {
    settings ??= readSettings().catch(() => null);
    const read = await settings;
    if (!read)
      throw refuse('not_configured', 'the GitHub access service has no usable App ID and key', 503);
    return read;
  }

  /** What one request to this service shares: its time, its places, and what GitHub answered it. */
  const callOf = (askMs, wholeMs) => ({
    ...{ askUntil: now() + askMs, until: now() + wholeMs, gate: gateOf(CONCURRENCY) },
    ...{ tokens: new Map(), people: new Map() },
    // Whether a question about a link was never sent, for lack of time or because the App may not ask.
    cut: false,
  });

  // ── The database ─────────────────────────────────────────────────────────────────────────────

  async function ask(call, name, args, headers) {
    const left = call.until - now();
    if (left <= 0) throw unavailable('the database');
    let response;
    let body;
    try {
      response = await fetchImpl(`${projectUrl}/rest/v1/rpc/${name}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...headers },
        body: JSON.stringify(args),
        redirect: 'error',
        signal: timers.signal(left),
      });
      const text = await response.text();
      body = text ? JSON.parse(text) : null;
    } catch {
      throw unavailable('the database');
    }
    if (!response.ok)
      throw new Refusal(response.status, {
        code: String(body?.code ?? ''),
        message: String(body?.message ?? ''),
      });
    return body;
  }

  /** The GitHub number of whoever sent the request, as the database knows it from their token. */
  async function callerOf(call, request, args = {}) {
    const said = await ask(call, 'threatlint_github_caller', args, {
      Authorization: request.headers.get('authorization'),
      apikey: request.headers.get('apikey') ?? '',
    });
    if (!isNumber(said?.githubId)) throw unavailable('the database');
    return said.githubId;
  }

  /** Asks as the service. What the database thinks of the service's own key is not the caller's matter. */
  async function askAsService(call, name, args) {
    const { service } = await requireSettings();
    try {
      return await ask(call, name, args, service);
    } catch (error) {
      if (error instanceof Refusal && isTold(error.body)) throw error;
      throw unavailable('the database');
    }
  }

  // ── GitHub ───────────────────────────────────────────────────────────────────────────────────

  /** Notes what GitHub said about the credential's limits; true when it refused for one. */
  function limited(credential, { status, headers }, body) {
    const remaining = numberIn(headers, 'x-ratelimit-remaining');
    const limit = numberIn(headers, 'x-ratelimit-limit');
    const reset = (numberIn(headers, 'x-ratelimit-reset') ?? 0) * 1000;
    if (remaining !== null && limit !== null)
      budgets.set(credential, { low: remaining < limit / 2, until: reset });
    if (status !== 403 && status !== 429) return false;
    const wait = numberIn(headers, 'retry-after');
    const refusedForLimit =
      status === 429 ||
      wait !== null ||
      remaining === 0 ||
      /rate limit/i.test(String(body?.message));
    if (!refusedForLimit) return false;
    const given = wait !== null ? now() + wait * 1000 : remaining === 0 ? reset : 0;
    stops.set(credential, Math.max(given, now() + MINUTE));
    return true;
  }
  const isStopped = credential => (stops.get(credential) ?? 0) > now();
  const isLow = credential => {
    const budget = budgets.get(credential);
    return Boolean(budget?.low) && budget.until > now();
  };

  /**
   * One request to GitHub: { asked, status, body }. It never throws. Status 0 is no answer, and 429 every
   * refusal for a limit, so 403 is always about the organization itself.
   */
  const askGithub = (call, credential, token, path, { method = 'GET', body } = {}) =>
    call.gate(async () => {
      const left = call.askUntil - now();
      if (left <= 0 || isStopped(credential)) {
        if (left <= 0 || credential === APP) call.cut = true;
        return NOT_ASKED;
      }
      const signal = timers.signal(Math.min(ANSWER_MS, left));
      try {
        const response = await fetchImpl(`${GITHUB}${path}`, {
          method,
          headers: {
            Accept: 'application/vnd.github+json',
            Authorization: `Bearer ${token}`,
            'User-Agent': 'threatlint-github',
            'X-GitHub-Api-Version': '2022-11-28',
            ...(body ? { 'Content-Type': 'application/json' } : {}),
          },
          ...(body ? { body: JSON.stringify(body) } : {}),
          redirect: 'error',
          signal,
        });
        const said = parsed(await response.text());
        const status = limited(credential, response, said) ? 429 : response.status;
        return { asked: true, status, body: said, headers: response.headers };
      } catch {
        // A question that ran out of this check's time says nothing about GitHub.
        if (signal.aborted && left < ANSWER_MS) {
          call.cut = true;
          return NOT_ASKED;
        }
        return { asked: true, status: 0, body: null };
      }
    });

  async function askAsApp(call, path, options) {
    const { appId: issuer, key } = await requireSettings();
    if (!appToken || appToken.until <= now()) {
      const seconds = Math.floor(now() / 1000);
      const part = value => base64Url(encoder.encode(JSON.stringify(value)));
      const signed = `${part({ alg: 'RS256', typ: 'JWT' })}.${part({
        ...{ iat: seconds - 60, exp: seconds + 9 * 60, iss: String(issuer) },
      })}`;
      const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, encoder.encode(signed));
      appToken = {
        value: `${signed}.${base64Url(new Uint8Array(signature))}`,
        until: now() + 5 * MINUTE,
      };
    }
    return askGithub(call, APP, appToken.value, path, options);
  }

  /** The answer of read(), or of the one that another call began for the same key. */
  async function shared(call, key, read) {
    if (!underway.has(key))
      underway.set(
        key,
        read().finally(() => underway.delete(key)),
      );
    const found = await underway.get(key);
    // Cut short by the time of the call that began it: this one has no answer either.
    if ((found?.said ?? found)?.asked === false) call.cut = true;
    return found;
  }

  /** A token of the installation that reads members and nothing else: { value, kept } or { said }. */
  async function tokenOf(call, installation) {
    const known = tokens.get(installation);
    if (known && known.until > now()) return { value: known.value, kept: true };
    return shared(call, installation, () => readToken(call, installation));
  }
  /** Without a token, said has status 0, and refused when GitHub did not let the App have one. */
  async function readToken(call, installation) {
    const said = await askAsApp(call, `/app/installations/${installation}/access_tokens`, {
      method: 'POST',
      body: { permissions: { members: 'read' } },
    });
    const { token, expires_at: expiresAt } = isObject(said.body) ? said.body : {};
    if (said.status !== 201 || !TOKEN.test(String(token ?? '')) || !Date.parse(expiresAt)) {
      const { status } = said;
      const noToken = [403, 404, 422].includes(status);
      return { said: { ...said, status: 0, noToken, refused: status === 403 } };
    }
    tokens.set(installation, { value: token, until: Date.parse(expiresAt) - 5 * MINUTE });
    return { value: token, kept: false };
  }

  /** Asks with the installation's token; one that was kept and is no longer taken is renewed once. */
  async function askAsInstallation(call, installation, path) {
    if (!call.tokens.has(installation)) call.tokens.set(installation, tokenOf(call, installation));
    const first = call.tokens.get(installation);
    const token = await first;
    if (!token.value) return token.said;
    const said = await askGithub(call, installation, token.value, path);
    if (said.status !== 401) return said;
    // Everybody whose question met the old token waits for the same new one.
    if (call.tokens.get(installation) === first) {
      tokens.delete(installation);
      if (!token.kept) return said;
      call.tokens.set(installation, tokenOf(call, installation));
    }
    const next = await call.tokens.get(installation);
    return next.value ? askGithub(call, installation, next.value, path) : next.said;
  }

  /** Whether what was read of installations may still be used. */
  const isKept = read => Boolean(read) && read.readFrom + INSTALLATIONS_KEPT_MS > now();

  /**
   * The installations of the App: { byId, readFrom }, { unlisted: true, readFrom } when GitHub refuses
   * the list, as it does for the IP allow list of a single organization, or null while it does not list
   * them all. A refusal is kept as long as a list, so that no caller can have it asked for on every call.
   */
  async function installationsOf(call) {
    if (isKept(installations)) return installations;
    return shared(call, 'installations', () => readInstallations(call));
  }
  async function readInstallations(call) {
    const readFrom = now();
    const byId = new Map();
    for (let page = 1; page <= MAX_PAGES; page += 1) {
      const said = await askAsApp(call, `/app/installations?per_page=100&page=${page}`);
      if (!said.asked) return NOT_ASKED;
      if (said.status === 403) {
        installations = { unlisted: true, readFrom };
        return installations;
      }
      if (said.status !== 200 || !Array.isArray(said.body)) return null;
      for (const installation of said.body.map(installationIn))
        if (installation) byId.set(installation.id, installation);
      if (!/rel="next"/.test(said.headers.get('link') ?? '')) break;
    }
    installations = { byId, readFrom };
    return installations;
  }

  /**
   * One installation, asked for alone now: { found, gone, refused, readFrom }, or NOT_ASKED. Only this
   * answer says that one is gone. An answer that says something is kept as long as the list.
   */
  async function readInstallation(call, id) {
    const readFrom = now();
    const said = await askAsApp(call, `/app/installations/${id}`);
    if (!said.asked) return NOT_ASKED;
    const found = said.status === 200 ? installationIn(said.body) : null;
    const read = { found, gone: said.status === 404, refused: said.status === 403, readFrom };
    if (read.found || read.gone || read.refused) alone.set(id, read);
    return read;
  }
  /**
   * What was read of an installation, for a link: { state, login, readFrom }. It counts only while it is
   * that of the same GitHub organization. state null: no usable answer, and refused when GitHub did not
   * let the App have one; undefined: not asked.
   */
  function placeOf(link, read) {
    const { found, readFrom } = read;
    if (read.asked === false) return { state: undefined };
    if (read.gone) return { state: 'gone', login: null, readFrom };
    if (read.refused) return { state: null, refused: true, readFrom };
    return found?.githubOrgId === link.githubOrgId && found.id === link.installationId
      ? { state: found.state, login: found.login, readFrom }
      : { state: null };
  }
  /**
   * The place of a link that the list says nothing of. While less than half of the App's requests is
   * left, they are for the links with members to ask about.
   */
  async function placeAlone(call, link) {
    const { installationId: id } = link;
    if (isKept(alone.get(id))) return placeOf(link, alone.get(id));
    if (isLow(APP) && !link.people.length) return { state: undefined };
    return placeOf(link, await shared(call, `alone:${id}`, () => readInstallation(call, id)));
  }

  /** The person of a GitHub number: { login }, { gone: true } or { said } without a usable answer. */
  async function readPerson(call, installation, person) {
    const said = await askAsInstallation(call, installation, `/user/${person}`);
    if (said.status === 404) return { gone: true };
    const { id, login } = said.status === 200 && isObject(said.body) ? said.body : {};
    return id === person && LOGIN.test(String(login)) ? { login } : { said };
  }
  /**
   * A login is asked for once in a call, whatever the number of links. That a person is not found
   * holds only for the installation that asked: GitHub shows a company's managed accounts to its own
   * organizations only.
   */
  async function personOf(call, installation, person) {
    const first = call.people.get(person);
    if (first) {
      const known = await first;
      if (known.login) return known;
    }
    const read = readPerson(call, installation, person);
    if (!first) call.people.set(person, read);
    return read;
  }

  /**
   * What GitHub says of one membership: { member: true, role }, { member: false }, { doubt: true } for an answer
   * that a new name could explain as well, or { said }.
   */
  async function readMembership(call, installation, organization, person, login) {
    const said = await askAsInstallation(
      call,
      installation,
      `/orgs/${encodeURIComponent(organization.login)}/memberships/${encodeURIComponent(login)}`,
    );
    if (said.status === 404) return { doubt: true };
    const { user, organization: of, state, role } = isObject(said.body) ? said.body : {};
    if (said.status !== 200 || !isNumber(user?.id) || !isNumber(of?.id)) return { said };
    if (user.id !== person || of.id !== organization.githubOrgId) return { doubt: true };
    return state === 'active' && ['admin', 'member'].includes(role)
      ? { member: true, role }
      : { member: false };
  }

  // ── Checking ─────────────────────────────────────────────────────────────────────────────────

  /**
   * One question about one person of a link: { person, login, member } where member is true, false,
   * null (GitHub was asked and gave no usable answer) or undefined (it was not asked), and doubt,
   * refused or noToken when the installation has to be read again.
   */
  async function askAbout(call, link, place, person, known) {
    const open = { person, login: known ?? null };
    const found = known ? { login: known } : await personOf(call, link.installationId, person);
    if (found.gone) return { ...open, member: false };
    const told = found.login
      ? await readMembership(
          call,
          link.installationId,
          { login: place.login, githubOrgId: link.githubOrgId },
          person,
          found.login,
        )
      : found;
    const login = found.login ?? null;
    if (!told.said) return { person, login, member: told.member, doubt: told.doubt };
    const { asked, status, noToken, refused = status === 403 } = told.said;
    return { person, login, member: asked ? null : undefined, refused, noToken };
  }

  /**
   * What GitHub says of a link: { place, checks }, with a member for each person. place.refused says that
   * GitHub refused a question, with the state only when that was read after the refusal. Someone who
   * may only join (link.join) and is not found is left out. Most of them are no members, and reading
   * the installation again for each would use up the App's requests, which its members need; a name
   * that changed is found by the next look.
   */
  async function askLink(call, link, place) {
    const checks = new Map(link.people.map(person => [person, { person, login: null }]));
    let open = link.people.map(person => ({ person }));
    // Once with the names that are known, and once more with new ones when a name has changed.
    for (let round = 0; round < 2 && open.length; round += 1) {
      const said = await Promise.all(
        open.map(({ person, login }) => askAbout(call, link, place, person, login)),
      );
      for (const each of said)
        if (link.join && each.doubt) checks.delete(each.person);
        else checks.set(each.person, each);
      const doubts = said.filter(each => each.doubt && !link.join);
      open = [];
      if (!doubts.length && !said.some(each => each.refused || each.noToken)) break;
      const again = placeOf(link, await readInstallation(call, link.installationId));
      if (again.state === 'suspended' || again.state === 'gone')
        return { place: again, checks: [] };
      const refused = again.refused || said.some(each => each.refused);
      if (again.state !== 'active') {
        for (const each of doubts) each.member = again.state;
        // GitHub refuses a suspended App too, so the state from before is not known to hold any more,
        // unless somebody was answered about.
        const answered = [...checks.values()].some(({ member }) => typeof member === 'boolean');
        if (refused && !answered) place = { state: null, refused: true };
        break;
      }
      const sameOrganization = sameName(again.login, place.login);
      place = { ...again, refused: refused || place.refused };
      const names = await Promise.all(
        doubts.map(({ person }) => readPerson(call, link.installationId, person)),
      );
      for (const [at, each] of doubts.entries()) {
        const { login, gone, said: none } = names[at];
        const same = login && sameOrganization && sameName(login, each.login);
        each.member = gone || same ? false : none && !none.asked ? undefined : null;
        if (login && !same) open.push({ person: each.person, login });
      }
    }
    return { place, checks: [...checks.values()] };
  }

  /** The time of an answer that was read `age` ms before the database said what time it is. */
  const earlier = (asOf, age) => (age > 0 ? new Date(Date.parse(asOf) - age).toISOString() : asOf);

  /** Asks about one link and records it. Answers what the database did, or null, and what is open. */
  async function checkLink(call, link, listed, batch) {
    const { appId: ours } = await requireSettings();
    // Another App's installation is not visible to this one, which says nothing about it.
    if (link.appId !== ours) return { complete: true };
    // While less than half of the requests is left, they are for those who are members already.
    if (link.join && (isLow(APP) || isLow(link.installationId))) return { complete: false };
    let place = { state: listed === null ? null : undefined };
    if (listed?.byId || listed?.unlisted) {
      const found = listed.byId?.get(link.installationId);
      place = found
        ? placeOf(link, { found, readFrom: listed.readFrom })
        : await placeAlone(call, link);
    }
    if (place.state === undefined) return { complete: false };
    let checks = [];
    if (place.state === 'active') ({ place, checks } = await askLink(call, link, place));
    else if (place.state === null)
      checks = link.people.map(person => ({ person, login: null, member: null }));
    const known = checks.filter(({ member }) => typeof member === 'boolean');
    const sent = checks.filter(({ member }) => member !== undefined);
    const complete = place.state !== null && known.length === checks.length;
    // An answer about a person is one about the installation now, however old the list is.
    const isOld = !known.length && place.readFrom < batch.answeredAt;
    const withState = place.refused || (place.state !== null && (!isOld || !sent.length));
    if (!withState && !sent.length) return { complete };
    try {
      const said = await askAsService(call, 'threatlint_svc_github_record', {
        p_link: link.id,
        p_app: ours,
        p_as_of:
          withState && isOld ? earlier(batch.asOf, batch.answeredAt - place.readFrom) : batch.asOf,
        p_installation: withState
          ? {
              ...{ state: place.state, login: place.login ?? null },
              ...(place.refused ? { refused: true } : {}),
            }
          : null,
        p_checks: sent.map(({ person, login, member }) => ({ githubId: person, login, member })),
      });
      return { complete: complete && isObject(said) && said.busy !== true, said };
    } catch {
      return { complete: false };
    }
  }

  async function check(request, { scope }) {
    if (scope !== 'all' && scope !== 'mine') throw invalid('the scope is all or mine');
    await requireSettings();
    const call = callOf(ASK_MS, CHECK_MS);
    const actor = await callerOf(call, request);
    const total = { joined: 0, ended: 0, refused: [], complete: true, more: false };
    const isActor = each => each === actor;
    const links = gateOf(CONCURRENCY);
    for (let first = true; ; first = false) {
      let body;
      try {
        body = await askAsService(call, 'threatlint_svc_github_candidates', {
          p_actor: actor,
          p_scope: scope,
        });
      } catch {
        if (first) throw unavailable('the database');
        return { ...total, complete: false };
      }
      const batch = batchIn(body);
      if (!batch) throw unavailable('the database');
      const passes = scope === 'all' && batch.throttled !== true;
      if (first) total.throttled = batch.throttled === true;
      const handed = { asOf: batch.asOf, answeredAt: now() };
      const listed = batch.links.length ? await installationsOf(call) : null;
      const done = await Promise.all(
        batch.links.map(link => links(() => checkLink(call, link, listed, handed))),
      );
      for (const { complete, said } of done) {
        total.complete &&= complete;
        total.joined += [said?.joined].flat().filter(isActor).length;
        total.ended += [said?.ended].flat().filter(isActor).length;
        for (const each of Array.isArray(said?.refused) ? said.refused : [])
          if (isActor(each?.githubId) && REFUSED.includes(each.reason))
            total.refused = [...new Set([...total.refused, each.reason])];
      }
      if (!passes) return total;
      total.more = batch.more === true;
      // Links nobody could ask about are handed out again.
      if (call.cut || (batch.links.length && listed === null)) return { ...total, more: true };
      try {
        await askAsService(call, 'threatlint_svc_github_scanned', {
          p_actor: actor,
          p_position: batch.position ?? null,
          p_done: !total.more,
        });
      } catch {
        return { ...total, complete: false, more: true };
      }
      if (!total.more || now() + NEXT_BATCH_MS + BATCH_MS > call.askUntil) return total;
      await timers.wait(NEXT_BATCH_MS);
    }
  }

  // ── Connecting ───────────────────────────────────────────────────────────────────────────────

  /** The App's own installation in the GitHub organization of that name. */
  async function installationAt(call, name) {
    // Whatever keeps this first question from being sent is the same for every name.
    if (isLow(APP)) throw unavailable('GitHub');
    const said = await askAsApp(call, `/orgs/${encodeURIComponent(name)}/installation`);
    if (!said.asked) throw unavailable('GitHub');
    if (said.status === 401) throw keyRefused();
    const found = said.status === 200 ? installationIn(said.body) : null;
    const usable =
      found?.type === 'Organization' &&
      found.state === 'active' &&
      found.readsMembers &&
      sameName(found.login, name);
    if (!usable) throw notAnOwner();
    return found;
  }

  async function connect(request, { organization, githubOrganization, role = 'administrator' }) {
    if (typeof organization !== 'string' || !ORGANIZATION.test(organization))
      throw invalid('the organization is missing');
    if (typeof githubOrganization !== 'string' || !GITHUB_ORGANIZATION.test(githubOrganization))
      throw invalid('this is not the name of a GitHub organization');
    if (!ROLES.includes(role)) throw invalid('this role is not known');
    const { appId: ours } = await requireSettings();
    const call = callOf(CONNECT_MS, CONNECT_MS + ANSWER_MS);
    const actor = await callerOf(call, request, { p_org: organization });
    const place = await installationAt(call, githubOrganization);
    // The organization's requests are for its own members first.
    if (isLow(place.id)) throw notAnOwner();
    const { login } = await readPerson(call, place.id, actor);
    if (!login) throw notAnOwner();
    const told = await readMembership(call, place.id, place, actor, login);
    if (!told.member || told.role !== 'admin') throw notAnOwner();
    return askAsService(call, 'threatlint_svc_github_connect', {
      p_actor: actor,
      p_org: organization,
      p_app: ours,
      p_installation: place.id,
      p_github_org: place.githubOrgId,
      p_login: place.login,
      p_role: role,
    });
  }

  // ── The App ──────────────────────────────────────────────────────────────────────────────────

  const keyRefused = () =>
    refuse('not_configured', 'GitHub does not take the App ID and key of this project', 503);

  async function status(request) {
    await requireSettings();
    const call = callOf(ASK_MS, CHECK_MS);
    await callerOf(call, request);
    if (!app || app.until <= now()) {
      const said = await shared(call, 'app', () => askAsApp(call, '/app'));
      if (said.status === 401) throw keyRefused();
      const { slug, name } = said.status === 200 && isObject(said.body) ? said.body : {};
      if (!SLUG.test(String(slug)) || typeof name !== 'string' || !name || name.length > 100)
        throw unavailable('GitHub');
      const installUrl = `https://github.com/apps/${slug}/installations/new`;
      app = { said: { name, installUrl }, until: now() + APP_KEPT_MS };
    }
    return { ready: true, app: app.said };
  }

  const ACTIONS = { status, check, connect };

  return async function handle(request) {
    try {
      if (request.method !== 'POST') throw refuse('invalid', 'only POST is answered', 405);
      // The Workbench asks from its own server. No page of a browser has a reason to.
      if (request.headers.get('origin')) throw forbidden('not for a web page');
      if (!BEARER.test(request.headers.get('authorization') ?? ''))
        throw new Refusal(401, { code: 'PGRST301', message: 'a sign-in is required' });
      const body = await readBody(request);
      if (!Object.hasOwn(ACTIONS, String(body.action))) throw invalid('this action is not known');
      return answer(200, await ACTIONS[body.action](request, body));
    } catch (error) {
      if (error instanceof Refusal) return answer(error.status, error.body);
      // The error itself is not logged: it could name what was sent.
      console.error('The GitHub access service failed.');
      return answer(500, { code: 'XX000', message: 'the GitHub access service failed' });
    }
  };
}

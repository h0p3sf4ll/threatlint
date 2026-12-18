'use strict';

/**
 * The ServiceNow HTTP client: one JSON request with a timeout, no redirects and an optional size
 * cap, the client-credentials token request, and ServiceNowStepError, the error of one step of a
 * report attachment or AVIT post. Each transport error carries a `reason` (timeout, network, http,
 * non-json, cut-off, too-large or no-token) so stepFailure can say which step failed, against which
 * record, with which upstream HTTP status, and what to do about it; summaryRenderFailure is the step
 * before any request, when the one-page summary cannot be rendered. In a web profile worker the
 * remedies say what the member can do there (their own profile's Settings, which needs the
 * administrator role) and what only the administrator of the Threatlint server can, instead of this
 * computer or its environment. servicenow.cjs loads this file on first use.
 */

const { HttpError } = require('./http.cjs');

const HTTP_TIMEOUT_MS = 30_000;
const SETTINGS = 'Settings → Integrations → ServiceNow AVIT';

/**
 * Whether this runs in a web profile worker. There the Threatlint server, not the member's computer,
 * sends each request; the worker's environment is a fixed set the web gateway chooses, so the member
 * cannot set a variable (the gateway passes on its own THREATLINT_SNOW_ISST_TABLE and
 * THREATLINT_SNOW_ALLOWED_HOSTS, see profile-workers.cjs); and the ServiceNow connection belongs to
 * the member's own profile, saved in its Settings, which only the administrator role may change (no
 * one saves it for another member). The desktop keeps its own wording.
 */
const webWorker = () => process.env.THREATLINT_PROFILE_WORKER === '1';

/**
 * The remedy clause for a server environment variable, lower case and without a full stop: on the
 * desktop "set NAME to <value>" (with add, "add <value> to NAME"). The web gateway passes the
 * ServiceNow table and host settings it holds to its profile workers, so a web profile's member is
 * told to ask the administrator of the Threatlint server to make that change on the web gateway.
 */
function serverSetting(name, value, { add = false } = {}) {
  const change = add ? `add ${value} to ${name}` : `set ${name} to ${value}`;
  return webWorker()
    ? `ask the administrator of the Threatlint server to ${change} on the web gateway, which passes it to profile workers`
    : change;
}

/**
 * The remedy clause to check `what` (such as "the instance URL") in ServiceNow Settings, lower case
 * and without a full stop. In a web profile worker the connection is the member's own, saved for their
 * profile, and changing it needs the administrator role, so the clause says both.
 */
function checkInSettings(what) {
  return webWorker()
    ? `check ${what} saved for your profile in ${SETTINGS} (changing it needs the administrator role)`
    : `check ${what} in ${SETTINGS}`;
}

/**
 * What a member of a web profile can do instead of an upload Threatlint cannot make for them: attach
 * the report by hand. A clause, lower case and without a full stop.
 */
const ATTACH_BY_HAND =
  'download the report from the Report library and attach it to the record in ServiceNow by hand';

/** `clause` with its first letter in upper case, to start a sentence. */
const sentence = clause => `${clause.charAt(0).toUpperCase()}${clause.slice(1)}`;

/** The request timed out (the same error whether the headers or the body were late). */
const timedOut = timeoutMs =>
  Object.assign(
    new HttpError('ServiceNow request timed out. Narrow the AVIT filters or retry.', 504),
    { reason: 'timeout', timeoutMs },
  );

async function requestJson(
  fetchImpl,
  url,
  options,
  signal,
  withHeaders = false,
  maxBytes = Infinity,
  timeoutMs = HTTP_TIMEOUT_MS,
) {
  let response;
  try {
    // redirect: 'error' keeps the bearer token and client secret on the validated instance.
    response = await fetchImpl(url, {
      ...options,
      headers: { Accept: 'application/json', ...options.headers },
      redirect: 'error',
      signal: signal
        ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
        : AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    if (error.name === 'TimeoutError' || error.name === 'AbortError') throw timedOut(timeoutMs);
    const cause = error.cause?.message || error.message;
    throw Object.assign(new HttpError(`ServiceNow request failed: ${cause}`, 502), {
      reason: 'network',
      networkError: String(cause),
    });
  }
  if (!response.ok) {
    const hint =
      {
        401: ' Check the client ID and secret.',
        403: ' The OAuth client lacks access to this operation.',
      }[response.status] || '';
    throw Object.assign(new HttpError(`ServiceNow returned HTTP ${response.status}.${hint}`, 502), {
      upstreamStatus: response.status,
      reason: 'http',
    });
  }
  const tooLarge = () =>
    Object.assign(new HttpError('ServiceNow AVIT metrics page is too large', 502), {
      reason: 'too-large',
    });
  try {
    let data;
    if (Number.isFinite(maxBytes)) {
      if (Number(response.headers?.get?.('content-length') || 0) > maxBytes) throw tooLarge();
      if (response.body && Symbol.asyncIterator in response.body) {
        const chunks = [];
        let size = 0;
        for await (const chunk of response.body) {
          size += chunk.length;
          if (size > maxBytes) throw tooLarge();
          chunks.push(Buffer.from(chunk));
        }
        data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } else if (typeof response.text === 'function') {
        const body = await response.text();
        if (Buffer.byteLength(body) > maxBytes) throw tooLarge();
        data = JSON.parse(body);
      } else data = await response.json(); // test transports may only expose json().
    } else data = await response.json();
    return withHeaders ? { data, headers: response.headers } : data;
  } catch (error) {
    if (error instanceof HttpError) throw error;
    if (signal?.aborted) throw error;
    // The timeout also bounds reading the body: a body still arriving when it fires timed out, and is
    // not a page that is not JSON.
    if (error?.name === 'TimeoutError' || error?.name === 'AbortError') throw timedOut(timeoutMs);
    // Only a body that parses as something other than JSON is a page that is not JSON (a parse error
    // from another realm, such as a test transport's, is matched by name).
    if (error instanceof SyntaxError || error?.name === 'SyntaxError')
      throw Object.assign(new HttpError('ServiceNow returned a non-JSON response', 502), {
        reason: 'non-json',
      });
    // Anything else broke the read itself (the connection closed mid-body): ServiceNow had answered.
    const cause = error?.cause?.message || error?.message || 'the connection closed';
    throw Object.assign(new HttpError(`ServiceNow's response was cut off: ${cause}`, 502), {
      reason: 'cut-off',
      networkError: String(cause),
    });
  }
}

async function accessToken({ instance, clientId, clientSecret }, fetchImpl, signal) {
  const token = (
    await requestJson(
      fetchImpl,
      `${instance}/oauth_token.do`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'client_credentials',
          client_id: clientId,
          client_secret: clientSecret,
        }).toString(),
      },
      signal,
    )
  ).access_token;
  if (typeof token !== 'string' || !token)
    throw Object.assign(
      new HttpError(
        'ServiceNow did not issue an access token (client-credentials grant may be disabled)',
        502,
      ),
      { reason: 'no-token' },
    );
  return token;
}

// ── Step errors ──────────────────────────────────────────────────────────────

/** The steps of a report attachment or AVIT post, in the order they run. */
const STEPS = Object.freeze([
  'credentials',
  'summary-render',
  'token',
  'lookup',
  'table',
  'list',
  'delete',
  'upload-report',
  'upload-summary',
  'update-record',
]);

/** What each step's request is called in a sentence. */
const STEP_LABELS = Object.freeze({
  token: 'the OAuth token request',
  lookup: 'the record lookup',
  table: 'the ISST table lookup',
  list: 'the attachment list',
  delete: 'the deletion',
  'upload-report': 'the report upload',
  'upload-summary': 'the one-page summary upload',
  'update-record': 'the AVIT update',
});
const UPLOAD_STEPS = new Set(['upload-report', 'upload-summary']);

/**
 * One failed step of a report attachment or AVIT post. The message is `<lead>: <what> (HTTP n).
 * <remedy>`, where the lead defaults to "Could not upload the report to <record>"; `reason` is the
 * same text without the lead, for a summary that names the record itself. record, step and
 * upstreamStatus (when ServiceNow answered with an error status) are fields as well, so an HTTP
 * error body and a persisted upload outcome can carry them. An error of a step that ran after the
 * report itself was attached (upload-summary, update-record) also carries attached (the attachments
 * ServiceNow confirmed, as { name, sysId }), removed and the record's url, so the outcome can say the
 * report is on the record.
 */
class ServiceNowStepError extends HttpError {
  constructor({ record, step, what, remedy = '', status = 502, upstreamStatus, code, lead }) {
    const detail = String(what).replace(/\.+$/, '');
    const reason = `${detail}${upstreamStatus ? ` (HTTP ${upstreamStatus})` : ''}.${remedy ? ` ${remedy}` : ''}`;
    super(`${lead || `Could not upload the report to ${record}`}: ${reason}`, status);
    this.name = 'ServiceNowStepError';
    this.record = record;
    this.step = step;
    this.what = detail;
    this.remedy = remedy;
    this.reason = reason;
    if (upstreamStatus) this.upstreamStatus = upstreamStatus;
    if (code) this.code = code;
  }
}

/** The remedy for an HTTP error status ServiceNow gave one step (table: the table the step used). */
function httpRemedy(step, status, table) {
  const on = table ? `the ${table} table` : "the record's table";
  if (status === 401)
    return `${sentence(checkInSettings('the client ID and secret'))}; the secret may have been rotated or the OAuth client deactivated.`;
  if (status === 429)
    return 'ServiceNow is rate-limiting the integration account; wait a minute, then retry.';
  if (status >= 500)
    return 'Retry; if it persists, ask the ServiceNow admin to check the instance logs.';
  if (status === 413 && UPLOAD_STEPS.has(step))
    return 'The file is larger than this instance accepts as an attachment; ask the ServiceNow admin to raise the attachment size limit.';
  if (step === 'token' && [400, 403].includes(status))
    return `${sentence(checkInSettings('the client ID and secret'))}, and ask the ServiceNow admin to allow the client-credentials grant for this OAuth application.`;
  if (status === 403 || (status === 404 && ['lookup', 'table'].includes(step))) {
    if (step === 'lookup') return `Give the integration account read access to ${on}, then retry.`;
    if (step === 'table')
      return `Give the integration account read access to sys_db_object, or ${serverSetting('THREATLINT_SNOW_ISST_TABLE', 'the concrete ISST table')}, then retry.`;
    if (step === 'list')
      return `Give the integration account read access to attachments on ${on}, then retry.`;
    if (step === 'delete')
      return `Give the integration account delete rights on attachments for ${on}, or delete the earlier Threatlint report from the record by hand, then retry.`;
    if (UPLOAD_STEPS.has(step))
      return `Give the integration account create rights on attachments for ${on}, then retry.`;
    if (step === 'update-record')
      return `Give the integration account write access to work notes, state and substate on ${on}, then post again.`;
  }
  if (status === 404)
    return webWorker()
      ? `ServiceNow did not find the record or the endpoint; check the number, or ${checkInSettings('the instance URL')}, then retry.`
      : `ServiceNow did not find the record or the endpoint; check the number and the instance URL in ${SETTINGS}, then retry.`;
  return "Check the record and the integration account's access in ServiceNow, then retry.";
}

/** The what, remedy and statuses of a transport or domain error, as one step reports it. */
function describeFailure(error, step, table) {
  if (error instanceof ServiceNowStepError)
    return {
      what: error.what,
      remedy: error.remedy,
      status: error.status,
      upstreamStatus: error.upstreamStatus,
      code: error.code,
    };
  const label = STEP_LABELS[step] || 'the request';
  switch (error?.reason) {
    case 'http':
      return {
        what:
          error.upstreamStatus >= 500
            ? `${label} failed inside ServiceNow`
            : `ServiceNow rejected ${label}`,
        upstreamStatus: error.upstreamStatus,
        status: 502,
        remedy: httpRemedy(step, error.upstreamStatus, table),
      };
    case 'timeout':
      return {
        what: `${label} timed out after ${Math.round((error.timeoutMs || HTTP_TIMEOUT_MS) / 1000)} seconds`,
        status: 504,
        remedy: UPLOAD_STEPS.has(step)
          ? "ServiceNow may still have stored the file; check the record's attachments, then retry (a retry replaces it)."
          : 'Check that the instance is reachable, then retry.',
      };
    case 'network':
      return {
        what: `${label} could not reach ServiceNow (${error.networkError})`,
        status: 502,
        remedy: webWorker()
          ? `The Threatlint server cannot reach the instance: ${checkInSettings('the instance URL')}, or ask the administrator of the Threatlint server to check its network access to ServiceNow, then retry.`
          : `Check the instance URL in ${SETTINGS} and that this computer can reach it, then retry.`,
      };
    case 'cut-off':
      return {
        what: `ServiceNow's answer to ${label} was cut off (${error.networkError})`,
        status: 502,
        remedy: UPLOAD_STEPS.has(step)
          ? "ServiceNow may still have stored the file; check the record's attachments, then retry (a retry replaces it)."
          : 'Check that the instance is reachable, then retry.',
      };
    case 'non-json':
      return {
        what: `ServiceNow answered ${label} with a page that is not JSON, often a sign-in or maintenance page`,
        status: 502,
        remedy: `${sentence(checkInSettings('the instance URL'))}, then retry.`,
      };
    case 'no-token':
      return {
        what: 'ServiceNow answered the OAuth token request without an access token',
        status: 502,
        remedy:
          'Ask the ServiceNow admin to allow the client-credentials grant for this OAuth application, then retry.',
      };
    default:
      return {
        what: String(error?.message || 'the request failed'),
        status:
          Number.isInteger(error?.status) && error.status >= 400 && error.status < 600
            ? error.status
            : 502,
        code: typeof error?.code === 'string' ? error.code : undefined,
      };
  }
}

/**
 * The ServiceNowStepError for `error`, thrown while `step` ran for `record` (table: the table it used;
 * lead: a lead other than "Could not upload the report to <record>"). A caller's own abort, and an
 * error that already names its step when no other lead is given, are returned unchanged; with a lead,
 * a step error keeps its own what, remedy and statuses under the new lead and step.
 */
function stepFailure(error, { record, step, table = '', lead, signal } = {}) {
  if (signal?.aborted) return error;
  if (error instanceof ServiceNowStepError && !lead) return error;
  return new ServiceNowStepError({
    record: record || error?.record,
    step: step || error?.step,
    lead,
    ...describeFailure(error, step, table),
  });
}

const SUMMARY_PREFIX = /^The one-page summary could not be generated, so nothing was posted: /;

/**
 * What to do about a one-page summary that could not be rendered, by why (one-pager.cjs failureKind):
 * Python could not run the renderer, the report's Markdown is gone, the report has no structured
 * finding, or the renderer gave another reason (its own words are the cause, and no Python hint).
 */
function summaryRemedy(kind) {
  if (kind === 'python')
    return webWorker()
      ? 'Ask the administrator of the Threatlint server to check that its profile workers can run Python 3 with the threatlint package, then retry.'
      : 'Check that Python 3 is installed (or set THREATLINT_PYTHON), then retry.';
  if (kind === 'markdown')
    return "The saved report's Markdown file is missing: save the review again (or import the scan report again), then retry.";
  if (kind === 'no-findings')
    return 'The report has no structured finding to summarize, so a retry fails the same way: review the scan again so the report lists its findings, then post again.';
  return 'Check the saved report, then retry.';
}

/**
 * The summary-render step of an upload to `record`: the one-page summary could not be produced, so
 * nothing was sent. kind (one-pager.cjs failureKind) chooses the remedy; the renderer's message is the
 * cause, and its HTTP status (else 500) and code are kept.
 */
function summaryRenderFailure(error, record, kind) {
  let cause = String(error?.message || 'no output')
    .replace(SUMMARY_PREFIX, '')
    .replace(/\.+$/, '');
  // Python's own start message names THREATLINT_PYTHON, which a web profile's member cannot set.
  if (kind === 'python' && webWorker())
    cause = cause
      .replace(/\s*(?:Check|Set) THREATLINT_PYTHON\b[^.]*(?:\.|$)/g, '')
      .replace(/[.\s]+$/, '');
  return new ServiceNowStepError({
    record,
    step: 'summary-render',
    status:
      Number.isInteger(error?.status) && error.status >= 400 && error.status < 600
        ? error.status
        : 500,
    code: typeof error?.code === 'string' ? error.code : undefined,
    what: `the one-page summary could not be rendered, so nothing was uploaded (${cause})`,
    remedy: summaryRemedy(kind),
  });
}

module.exports = {
  requestJson,
  accessToken,
  ServiceNowStepError,
  stepFailure,
  describeFailure,
  summaryRenderFailure,
  serverSetting,
  checkInSettings,
  webWorker,
  ATTACH_BY_HAND,
  STEPS,
  SETTINGS,
  HTTP_TIMEOUT_MS,
};

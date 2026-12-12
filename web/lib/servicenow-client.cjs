'use strict';

/**
 * The ServiceNow HTTP client: one JSON request with a timeout, no redirects and an optional size
 * cap, the client-credentials token request, and ServiceNowStepError, the error of one step of a
 * report attachment or AVIT post. Each transport error carries a `reason` (timeout, network, http,
 * non-json, too-large or no-token) so stepFailure can say which step failed, against which record,
 * with which upstream HTTP status, and what to do about it. servicenow.cjs loads this file on first use.
 */

const { HttpError } = require('./http.cjs');

const HTTP_TIMEOUT_MS = 30_000;
const SETTINGS = 'Settings → Scanning & triage → ServiceNow';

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
    if (error.name === 'TimeoutError' || error.name === 'AbortError')
      throw Object.assign(
        new HttpError('ServiceNow request timed out. Narrow the AVIT filters or retry.', 504),
        { reason: 'timeout', timeoutMs },
      );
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
    throw Object.assign(new HttpError('ServiceNow returned a non-JSON response', 502), {
      reason: 'non-json',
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
 * error body and a persisted upload outcome can carry them.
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
    return `Check the client ID and secret in ${SETTINGS}; the secret may have been rotated or the OAuth client deactivated.`;
  if (status === 429)
    return 'ServiceNow is rate-limiting the integration account; wait a minute, then retry.';
  if (status >= 500)
    return 'Retry; if it persists, ask the ServiceNow admin to check the instance logs.';
  if (status === 413 && UPLOAD_STEPS.has(step))
    return 'The file is larger than this instance accepts as an attachment; ask the ServiceNow admin to raise the attachment size limit.';
  if (step === 'token' && [400, 403].includes(status))
    return `Check the client ID and secret in ${SETTINGS}, and ask the ServiceNow admin to allow the client-credentials grant for this OAuth application.`;
  if (status === 403 || (status === 404 && ['lookup', 'table'].includes(step))) {
    if (step === 'lookup') return `Give the integration account read access to ${on}, then retry.`;
    if (step === 'table')
      return 'Give the integration account read access to sys_db_object, or set THREATLINT_SNOW_ISST_TABLE to the concrete ISST table, then retry.';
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
    return `ServiceNow did not find the record or the endpoint; check the number and the instance URL in ${SETTINGS}, then retry.`;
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
        remedy: `Check the instance URL in ${SETTINGS} and that this computer can reach it, then retry.`,
      };
    case 'non-json':
      return {
        what: `ServiceNow answered ${label} with a page that is not JSON, often a sign-in or maintenance page`,
        status: 502,
        remedy: `Check the instance URL in ${SETTINGS}, then retry.`,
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

module.exports = {
  requestJson,
  accessToken,
  ServiceNowStepError,
  stepFailure,
  describeFailure,
  STEPS,
  SETTINGS,
  HTTP_TIMEOUT_MS,
};

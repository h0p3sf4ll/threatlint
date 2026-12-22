'use strict';

/**
 * What the team library's route modules share (lib/routes/shared-library.cjs and
 * lib/routes/shared-organizations.cjs): how a POST step answers. It is here because a route module
 * requires no other one (tests/architecture.test.cjs).
 *
 * A refused step answers { error, code } with its HTTP status: 409 shared_library_off when no team
 * library is configured, the step's own HttpError as it is, and 503 library_unavailable for anything
 * else, whose kind and code are logged and nothing more.
 */
const { handle, HttpError } = require('../http.cjs');

const OFF = 'No team library is configured for this Workbench.';
const UNREACHABLE =
  'The shared library could not be reached. Check your connection and try again shortly.';

function refusal(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}

/** The answer for a failed step: a Workbench HttpError as it is, anything else 503 (logged). */
function answerable(error, log) {
  if (
    error instanceof HttpError &&
    Number.isInteger(error.status) &&
    error.status >= 400 &&
    error.status < 600
  )
    return error;
  log(
    `Shared library: a request failed (${[error?.kind, error?.code].filter(Boolean).join(' ') || error?.name || 'error'}).`,
  );
  return refusal(UNREACHABLE, 503, 'library_unavailable');
}

const bodyOf = req =>
  req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};

/** step(work) is a route handler that answers what work(body, req) does, as the header says. */
function routeSteps(shared, log) {
  return work =>
    handle(async req => {
      if (!shared) throw refusal(OFF, 409, 'shared_library_off');
      try {
        return await work(bodyOf(req), req);
      } catch (error) {
        throw answerable(error, log);
      }
    });
}

module.exports = { routeSteps, answerable, OFF, UNREACHABLE };

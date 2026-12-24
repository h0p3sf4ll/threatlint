'use strict';

/**
 * What an organization's data answers, for both apps: the desktop Workbench asks the project with the
 * person's own session (shared-library/organization-reads.cjs, functions threatlint_<name>), the web
 * gateway with its own key and the person's GitHub number (threatlint_gw_<name>).
 *
 *   createOrganizationData({ now, maxFindings, log }) -> { of(place), forget() }
 *
 *   place = { org, name, reader, call, isOpen }: metric-facts.cjs's org, reader and call, and
 *     name      what the organization is called
 *     isOpen()  whether that person still has it open. An answer that arrives later is dropped
 *   call decides what a refusal says: an HttpError of its goes to the page as it is.
 *
 *   of(place) -> {
 *     id, name,
 *     metricFacts()  the facts Metrics counts (metric-facts.cjs read()), each with the newest decision
 *                    of the organization on its finding, and decisions: the 'decisions' number they
 *                    were complete at, or null for a project that has none. When the decisions cannot
 *                    be read and none are known, the facts come without them: decisions is null then,
 *                    and decisionsUnread true
 *     changes()      the change numbers of threatlint_organization_state, one for each part of the
 *                    organization ({ library, members, ... }): a page reloads only what has another
 *                    number than before. Asking writes no event
 *     decisions      the triage decisions (decisions.cjs of())
 *   }
 *   Both throw HttpErrors: 409 organization_changed once it is not open any more, 503
 *   needs_connection when the project does not give them and nothing complete is there to show; the
 *   text says whether it could not be reached.
 *
 *   forget() drops everything kept: on a switch, a sign-out and a lost access.
 */
const { HttpError } = require('../http.cjs');
const { createOrganizationDecisions } = require('./decisions.cjs');
const { createMetricFacts, isAccessOver } = require('./metric-facts.cjs');
const { organizationChanged } = require('./refusals.cjs');

/** Whether no answer came at all (client.cjs). A project that did answer is no matter of the connection. */
const isUnreachable = error => error?.kind === 'unavailable' && !error.status;
const needsConnection = (name, error, what) =>
  Object.assign(
    new HttpError(
      isUnreachable(error)
        ? `Needs a connection: ${name} cannot be reached, so its ${what} cannot be shown. Try again when you are back online.`
        : `The ${what} of ${name} cannot be read right now. Try again in a minute.`,
      503,
    ),
    { code: 'needs_connection' },
  );

/** How often the numbers are read again because the library changed between them and the decisions. */
const ROUNDS = 3;

/** facts with the decisions of known on them; versions says which version of a report was counted. */
function withDecisions(facts, versions, known) {
  const places = new Map();
  return facts.map(fact => {
    const { reportId } = fact;
    const position = places.get(reportId) ?? 0;
    places.set(reportId, position + 1);
    const report = known.reports.get(reportId);
    // What was decided about another version says nothing about this one.
    if (fact.empty || report?.version !== versions.get(reportId)) return fact;
    const decided = report.findings.get(position);
    return decided ? { ...fact, disposition: decided.disposition } : fact;
  });
}

function createOrganizationData({
  now,
  maxFindings,
  log = message => console.error(message),
} = {}) {
  const metricFacts = createMetricFacts({ now, maxFindings, log });
  const decisions = createOrganizationDecisions({ now, log });

  /** The newest decisions, the last known ones, or null when they cannot be read and none are known. */
  async function decisionsIfRead(place) {
    try {
      return await decisions.of(place).latest();
    } catch (error) {
      if (error instanceof HttpError || isAccessOver(error)) throw error;
      log(`Organization data: Metrics counts without the decisions (${error?.code || 'error'}).`);
      return null;
    }
  }

  async function decidedFacts(place) {
    for (let round = 1; ; round++) {
      const { versions, ...numbers } = await metricFacts.read(place);
      const known = await decisionsIfRead(place);
      if (!known) return { ...numbers, decisions: null, decisionsUnread: true };
      const current = numbers.current && known.current;
      if (current && known.library !== numbers.change && round < ROUNDS) continue;
      return {
        ...numbers,
        facts: withDecisions(numbers.facts, versions, known),
        decisions: known.change,
        at: Math.min(numbers.at, known.at),
        current,
      };
    }
  }

  async function answer({ name, isOpen }, work, what = 'numbers') {
    let answered;
    try {
      answered = await work();
    } catch (error) {
      if (error instanceof HttpError) throw error;
      if (!isOpen()) throw organizationChanged();
      log(`Organization data: a request failed (${error?.code || error?.name || 'error'}).`);
      throw needsConnection(name, error, what);
    }
    if (!isOpen()) throw organizationChanged();
    return answered;
  }

  /** The decisions of place, with the errors of this module. */
  function decisionsOf(place) {
    const { known, history, ...asking } = decisions.of(place);
    const told = Object.entries(asking).map(([name, ask]) => [
      name,
      (...args) => answer(place, () => ask(...args), 'decisions'),
    ]);
    return { known, history, ...Object.fromEntries(told) };
  }

  return {
    of: place => ({
      id: place.org,
      name: place.name,
      decisions: decisionsOf(place),
      metricFacts: () => answer(place, () => decidedFacts(place)),
      changes: () =>
        answer(
          place,
          async () => (await place.call('organization_state', { p_org: place.org })).changes,
        ),
    }),
    forget() {
      metricFacts.forget();
      decisions.forget();
    },
  };
}

module.exports = { createOrganizationData };

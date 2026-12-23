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
 *     metricFacts()  the facts Metrics counts (metric-facts.cjs read())
 *     changes()      the change numbers of threatlint_organization_state, one for each part of the
 *                    organization ({ library, members, ... }): a page reloads only what has another
 *                    number than before. Asking writes no event
 *   }
 *   Both throw HttpErrors: 409 organization_changed once it is not open any more, 503
 *   needs_connection when the project does not give them and nothing complete is there to show; the
 *   text says whether it could not be reached.
 *
 *   forget() drops everything kept: on a switch, a sign-out and a lost access.
 */
const { HttpError } = require('../http.cjs');
const { createMetricFacts } = require('./metric-facts.cjs');
const { organizationChanged } = require('./refusals.cjs');

/** Whether no answer came at all (client.cjs). A project that did answer is no matter of the connection. */
const isUnreachable = error => error?.kind === 'unavailable' && !error.status;
const needsConnection = (name, error) =>
  Object.assign(
    new HttpError(
      isUnreachable(error)
        ? `Needs a connection: ${name} cannot be reached, so its numbers cannot be shown. Try again when you are back online.`
        : `The numbers of ${name} cannot be read right now. Try again in a minute.`,
      503,
    ),
    { code: 'needs_connection' },
  );

function createOrganizationData({ log = message => console.error(message), ...options } = {}) {
  const metricFacts = createMetricFacts({ log, ...options });

  async function answer({ name, isOpen }, work) {
    let answered;
    try {
      answered = await work();
    } catch (error) {
      if (error instanceof HttpError) throw error;
      if (!isOpen()) throw organizationChanged();
      log(`Organization data: a request failed (${error?.code || error?.name || 'error'}).`);
      throw needsConnection(name, error);
    }
    if (!isOpen()) throw organizationChanged();
    return answered;
  }

  return {
    of: place => ({
      id: place.org,
      name: place.name,
      metricFacts: () => answer(place, () => metricFacts.read(place)),
      changes: () =>
        answer(
          place,
          async () => (await place.call('organization_state', { p_org: place.org })).changes,
        ),
    }),
    forget: metricFacts.forget,
  };
}

module.exports = { createOrganizationData };

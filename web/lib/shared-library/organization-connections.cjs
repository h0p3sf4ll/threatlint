'use strict';

/**
 * The open organization's connections, for the runs and requests that need one: ticket triage, source
 * control and the CLI's hand-off. None of this computer's own stands in for them.
 *
 *   createOrganizationConnections({ configuration, open, scope })
 *     configuration  createOrganizationConfiguration()'s list() and use()
 *     open()         the open organization { id, name }, or null
 *     scope()        the same as work keeps it: { project, githubId, org }, or null (work-scope.cjs)
 *   -> rows({ kind, provider, purpose, work })
 *
 * rows() answers null while no organization is open: the person's own connections are used then. Else
 * the organization's connections of that kind that are on and have a secret, as a page sees them
 * (integrations.cjs), each with open(): the same connection with its secrets, asked of the project at
 * that moment for `purpose`. So a computer receives a secret only when something uses it (a review set
 * hands the CLI every source connection, as it cannot know which repositories it will need), and the
 * project decides every time whether the person still may.
 *
 *   provider  only this provider's; when there is none, a 412 says what is missing
 *   work      what the caller's results are for (work-scope.cjs): refused 409 organization_changed when
 *             another organization, or none, is open by now, or another person is signed in: a secret is
 *             received by, and allowed for, whoever is signed in. Left out: whichever is open. open()
 *             asks the same again, for the scope that rows() answered
 */
const { HttpError } = require('../http.cjs');
const { sameScope } = require('../work-scope.cjs');

/** Why work that started for `started` gets no connection now that `now` is the scope. */
function changedText(started, now) {
  if (started && !now)
    return 'No organization is open any more, so its connections cannot be used. Sign in, open it again, then start this again.';
  if (started && started.githubId !== now.githubId)
    return 'Somebody else is signed in than when this started. Load the page again, then start it again.';
  return 'Another organization is open than when this started. Load the page again, then start it again.';
}

function createOrganizationConnections({ configuration, open, scope }) {
  function requireScope(started) {
    const now = scope();
    if (!sameScope(started, now))
      throw Object.assign(new HttpError(changedText(started, now), 409), {
        code: 'organization_changed',
      });
  }

  async function rows({ kind, provider, purpose, work = scope() }) {
    requireScope(work);
    const organization = open();
    if (!organization) return null;
    const usable = (await configuration.list(organization.id)).filter(
      row =>
        row.kind === kind &&
        row.enabled &&
        row.secrets.length > 0 &&
        (provider === undefined || row.provider === provider),
    );
    if (provider !== undefined && !usable.length) {
      const { providerOf } = require('../organization-data/integration-providers.cjs');
      throw new HttpError(
        `${organization.name} has no ${providerOf(provider).label} connection with a token. An administrator of ${organization.name} can add one in Settings → Integrations.`,
        412,
      );
    }
    return usable.map(row => ({
      ...row,
      open: async () => {
        requireScope(work);
        return configuration.use(organization.id, row.id, purpose);
      },
    }));
  }

  return { rows };
}

module.exports = { createOrganizationConnections };

'use strict';

/**
 * The requests of a page about the open organization, which name the one that the page was loaded with
 * in the query (?organization=<id>, or none).
 *
 *   organizationRequests({ organizationFor }) -> inOrganization(work, options)
 *     organizationFor(req)   the open organization's data (organization-data/index.cjs of()), or null
 *     inOrganization         a handler: work(open, req, res) answers with an organization open, 409
 *                            organization_changed when the page shows another one, or none; with none
 *                            open the request goes on to the next handler. options are handle()'s
 */
const { handle, sendError } = require('../http.cjs');
const { organizationChanged } = require('./refusals.cjs');

function organizationRequests({ organizationFor }) {
  async function openFor(req) {
    const open = (await organizationFor(req)) ?? null;
    const named = req.query.organization;
    if (named !== undefined && named !== (open?.id ?? 'none')) throw organizationChanged();
    return open;
  }

  return (work, options = {}) =>
    async (req, res, next) => {
      let open;
      try {
        open = await openFor(req);
      } catch (error) {
        return sendError(res, error);
      }
      if (!open) return next();
      return handle(() => work(open, req, res), options)(req, res);
    };
}

module.exports = { organizationRequests };

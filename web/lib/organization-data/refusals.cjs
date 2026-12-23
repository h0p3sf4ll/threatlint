'use strict';

/** The refusals about the open organization that more than one part answers or acts on, in one place. */
const { HttpError } = require('../http.cjs');

/** The project's codes that say the person has no access to the organization (any more, or not yet). */
const NOT_A_MEMBER = new Set(['not_member', 'not_accepted']);

/** What was asked for was for an organization that is not the one open now, if one is open at all. */
const organizationChanged = () =>
  Object.assign(new HttpError('The open organization has changed. Load the page again.', 409), {
    code: 'organization_changed',
  });

module.exports = { NOT_A_MEMBER, organizationChanged };

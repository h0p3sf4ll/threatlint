'use strict';

/**
 * The open organization's data on the desktop (organization-data/index.cjs), asked with the person's
 * own session.
 *
 *   createOrganizationReads({ client, session, organizations, organization, now, log })
 *     organization()   the open organization's target (publish-target.cjs), null or undefined
 *   -> { open(), close() }
 *     open()   what organization-data's of() answers for the open organization, or null with none open
 *
 * - What was read is dropped as soon as another organization, none, or another person is there.
 * - A refusal that says that the person's place in the organization is over is confirmed by one sync
 *   first (organizations.lostAccess): only then it is told as lost, and as confirmed again when the sync
 *   finds that. Everything else, a web filter's 403 among it, is told as an outage.
 */
const { createOrganizationData } = require('../organization-data/index.cjs');
const { isAccessOver } = require('../organization-data/metric-facts.cjs');
const { confirmedAgain, organizationFailure } = require('./organizations.cjs');

function createOrganizationReads({ client, session, organizations, organization, now, log }) {
  const data = createOrganizationData({ now, log });
  let shown = '';

  /** The open organization's target; forgets what was read for another one, or another person. */
  function current() {
    const open = organization() ?? null;
    const key = open ? `${open.context.pin.epoch} ${open.org}` : '';
    if (key !== shown) data.forget();
    shown = key;
    return open;
  }

  const callOf =
    ({ org, name, context: { pin } }) =>
    async (called, args) => {
      try {
        return await session.withTokenFor(pin, token =>
          client.rpc(`threatlint_${called}`, args, { token }),
        );
      } catch (error) {
        if (!isAccessOver(error)) throw error;
        const said = await organizations.lostAccess(org, pin);
        if (said === 'kept') throw confirmedAgain();
        if (said !== 'lost') throw organizations.pausedRefusal(org) ?? error;
        throw organizationFailure({ kind: 'forbidden', code: 'not_member' }, { name });
      }
    };

  const unsubscribe = organizations.onChange(current);

  return {
    open() {
      const open = current();
      return (
        open &&
        data.of({
          org: open.org,
          name: open.name,
          reader: open.reader.id,
          call: callOf(open),
          isOpen: open.isOpen,
        })
      );
    },
    close() {
      unsubscribe();
      data.forget();
    },
  };
}

module.exports = { createOrganizationReads };

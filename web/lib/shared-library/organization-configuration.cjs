'use strict';

/**
 * The connections and settings of the open organization on the desktop
 * (organization-data/integrations.cjs), asked with the person's own session.
 *
 *   createOrganizationConfiguration({ session, client, organizations, sealer, log })
 *     sealer  integrations.cjs's, or null while this Workbench has none
 *   -> { open(), read(org), save(org, form), remove(org, id), setDefault(org, id), history(org, id),
 *        setSetting(org, setting), settle(), close() }
 *
 *   open()  the open organization { id, name, role }, or null; waits for the saved sign-in to be read
 *   The others are those of integrations.cjs for org, refused 409 organization_changed unless org is
 *   the open one, and otherwise as organization-turns.cjs says.
 */
const { createOrganizationIntegrations } = require('../organization-data/integrations.cjs');
const { createOrganizationTurns } = require('./organization-turns.cjs');

function createOrganizationConfiguration({ session, client, organizations, sealer = null, log }) {
  const integrations = createOrganizationIntegrations({ sealer });
  const turns = createOrganizationTurns({
    session,
    client,
    organizations,
    what: 'connections and settings',
    log,
  });

  const step =
    name =>
    async (org, ...args) => {
      const who = await turns.requirePerson();
      return turns.run(who, org, { step: name }, turn =>
        integrations
          .of({
            org,
            name: turn.open.name,
            role: turn.open.role,
            reader: who.githubId,
            call: (called, values) => turn.call(`threatlint_${called}`, values),
            change: turn.change,
          })
          [name](...args),
      );
    };

  return {
    async open() {
      if (session.method !== 'github') return null;
      await session.load();
      return organizations.active();
    },
    read: step('read'),
    save: step('save'),
    remove: step('remove'),
    setDefault: step('setDefault'),
    history: step('history'),
    setSetting: step('setSetting'),
    settle: turns.settle,
    close: turns.close,
  };
}

module.exports = { createOrganizationConfiguration };

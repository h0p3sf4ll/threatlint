'use strict';

/**
 * The connections of the open organization on the desktop, and the choice of its model
 * (organization-data/integrations.cjs), asked with the person's own session.
 *
 *   createOrganizationConfiguration({ session, client, organizations, log })
 *   -> { open(), read(org), save(org, form), remove(org, id), setDefault(org, id), history(org, id),
 *        chooseModel(org, choice), organizationModel(org), modelConnection(org, form), list(org),
 *        use(org, id, purpose), settle(), close() }
 *
 *   open()  the open organization { id, name, role }, or null; waits for the saved sign-in to be read
 *   The others are those of integrations.cjs for org, refused 409 organization_changed unless org is
 *   the open one, and otherwise as organization-turns.cjs says.
 *
 * Secrets are sealed and opened by the project's credential service, which asks the database with the
 * same session; this computer never has the key.
 */
const {
  createOrganizationIntegrations,
  isServiceMissing,
} = require('../organization-data/integrations.cjs');
const { createOrganizationTurns } = require('./organization-turns.cjs');

const CREDENTIAL_SERVICE = 'threatlint-credentials';

function createOrganizationConfiguration({ session, client, organizations, log }) {
  const integrations = createOrganizationIntegrations();
  const turns = createOrganizationTurns({
    session,
    client,
    organizations,
    what: 'connections',
    log,
  });

  /** Once the credential service answered, it is not asked again whether it is there. */
  let serviceFound = false;
  function credentialsOf({ who, org }) {
    const ask = (body, secrets) =>
      session.withTokenFor(who, token =>
        client.invoke(CREDENTIAL_SERVICE, body, { token, secrets }),
      );
    return {
      async ready() {
        if (serviceFound) return true;
        try {
          serviceFound = (await ask({ action: 'status' }))?.ready === true;
          return serviceFound;
        } catch (error) {
          // Any other failure is not a missing service: saving a secret says what is wrong then.
          return !isServiceMissing(error);
        }
      },
      seal: async request =>
        (
          await ask(
            { action: 'seal', organization: org, ...request },
            Object.values(request.secrets),
          )
        )?.secrets,
      open: request => ask({ action: 'open', organization: org, ...request }),
    };
  }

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
            credentials: credentialsOf(turn),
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
    chooseModel: step('chooseModel'),
    organizationModel: step('organizationModel'),
    modelConnection: step('modelConnection'),
    list: step('list'),
    use: step('use'),
    settle: turns.settle,
    close: turns.close,
  };
}

module.exports = { createOrganizationConfiguration };

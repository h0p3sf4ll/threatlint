'use strict';

/**
 * The organization records (lib/organization-records) for tests:
 *
 * - TEST_KEY, a fixed 32-byte encryption key, and testCodec() sealing with it;
 * - recordsFake(): an available store that only records saveOrganizations calls (calls) and fails
 *   the next one after fail(), for services that never reach an invitation;
 * - STORES: [name, open, options] of every store an invitation scenario runs against, the
 *   document store always and the Supabase store against a real PostgreSQL with the migrations
 *   (helpers/supabase-pg.cjs) when THREATLINT_TEST_DATABASE_URL allows it. open(t, { directory,
 *   issuer, saved, notSaved, now }) answers { records, reopen(), rows(collection),
 *   edit(collection, change) }: reopen() is a new store on the same data (a gateway restart), rows
 *   reads a table (camelCase columns, as the document store keeps them) and edit changes every row
 *   behind the store, as a project owner in the SQL editor would.
 */
const fs = require('node:fs');
const path = require('node:path');
const { createRecordCodec } = require('../../lib/organization-records/codec.cjs');
const {
  createDocumentOrganizationRecords,
} = require('../../lib/organization-records/document.cjs');
const {
  createSupabaseOrganizationRecords,
} = require('../../lib/organization-records/supabase.cjs');
const { SKIP, SECRET_KEY } = require('./supabase-pg.cjs');

const TEST_KEY = Buffer.alloc(32, 7);
const PREVIOUS_KEY = Buffer.alloc(32, 9);
const TABLES = Object.freeze({
  organizations: 'threatlint_organizations',
  invitations: 'threatlint_invitations',
  tokens: 'threatlint_invitation_tokens',
  claims: 'threatlint_invitation_claims',
  events: 'threatlint_invitation_events',
});

const testCodec = (options = {}) => createRecordCodec({ key: TEST_KEY, ...options });

function recordsFake() {
  const calls = [];
  let failNext = false;
  return {
    available: true,
    calls,
    fail() {
      failNext = true;
    },
    async saveOrganizations(companies) {
      if (failNext) {
        failNext = false;
        throw Object.assign(new Error('database down'), { status: 503 });
      }
      calls.push(companies.map(company => ({ ...company })));
    },
  };
}

/** The document store of directory, as a loopback gateway keeps it. */
function documentStore(t, { directory, issuer, saved, notSaved, now, codec = testCodec() }) {
  const file = path.join(directory, 'management', 'invitations.json');
  const read = () => JSON.parse(fs.readFileSync(file, 'utf8'));
  const reopen = () =>
    createDocumentOrganizationRecords({ directory, issuer, codec, saved, notSaved, now });
  return {
    records: reopen(),
    reopen,
    file,
    rows: async collection => (fs.existsSync(file) ? read()[collection] : []),
    edit: async (collection, change) => {
      const data = read();
      data[collection].forEach(change);
      fs.writeFileSync(file, JSON.stringify(data));
    },
  };
}

const camel = name => name.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase());
const snake = name => name.replace(/[A-Z]/g, letter => `_${letter.toLowerCase()}`);

/** The rows of a table as the document store keeps them: camelCase, bigint times as numbers. */
async function tableRows(project, collection) {
  const { rows } = await project.db.query(`SELECT * FROM public.${TABLES[collection]}`);
  return rows.map(row =>
    Object.fromEntries(
      Object.entries(row).map(([key, value]) => [
        camel(key),
        (key.endsWith('_at') || (collection === 'events' && key === 'id')) && value !== null
          ? Number(value)
          : value,
      ]),
    ),
  );
}

/** The Supabase store on a throwaway project with every migration (opt-in, see SKIP). */
async function pgStore(t, { issuer, now, codec = testCodec() }) {
  const { supabaseProject } = require('./supabase-pg.cjs');
  const project = await supabaseProject(t);
  const reopen = () =>
    createSupabaseOrganizationRecords({
      url: project.url,
      key: SECRET_KEY,
      codec,
      issuer,
      fetchImpl: project.fetchImpl,
      now,
    });
  return {
    records: reopen(),
    reopen,
    project,
    rows: collection => tableRows(project, collection),
    edit: async (collection, change) => {
      for (const row of await tableRows(project, collection)) {
        const next = { ...row };
        change(next);
        for (const [key, value] of Object.entries(next))
          if (value !== row[key])
            await project.db.query(
              `UPDATE public.${TABLES[collection]} SET ${snake(key)} = $1 WHERE id = $2`,
              [value, row.id],
            );
      }
    },
  };
}

const STORES = Object.freeze([
  ['document', async (t, options) => documentStore(t, options), {}],
  ['supabase', pgStore, { skip: SKIP }],
]);

module.exports = {
  TEST_KEY,
  PREVIOUS_KEY,
  SECRET_KEY,
  TABLES,
  STORES,
  testCodec,
  recordsFake,
  documentStore,
  pgStore,
};

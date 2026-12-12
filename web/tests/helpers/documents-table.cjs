'use strict';

/**
 * An in-memory stand-in for the gateway database's documents table: query(text, params) understands
 * exactly the statements lib/data/documents.cjs sends (whitespace-insensitive) and refuses any other, so
 * a test fails when the adapter starts sending SQL this fake does not model. Rows are
 * name -> { version, body }, as in migration 0002_documents.
 *
 * beforeUpsert(names, bodies), when set, runs before a batch upsert is applied: it may throw (the
 * statement fails and nothing is applied, as one Postgres statement would) or return a promise that
 * holds the statement until the test settles it.
 */
const assert = require('node:assert/strict');

function compact(text) {
  return String(text).replace(/\s+/g, ' ').trim();
}

function createDocumentsTable(initial = {}) {
  const rows = new Map(Object.entries(initial).map(([name, body]) => [name, { version: 1, body }]));
  const calls = [];
  const fake = {
    rows,
    calls,
    beforeUpsert: null,
    /** The batches the adapter sent, as [{ names, bodies }], in order. */
    upserts: () =>
      calls
        .filter(call => /^INSERT INTO documents .* unnest\(/.test(compact(call.text)))
        .map(call => ({ names: call.params[0], bodies: call.params[1] })),
    /** How many transactions ran. A transaction whose work throws restores the rows it began with. */
    transactions: 0,
    async transaction(work) {
      fake.transactions++;
      const before = [...rows].map(([name, row]) => [name, { ...row }]);
      try {
        return await work({ query: (text, params) => fake.query(text, params) });
      } catch (error) {
        rows.clear();
        for (const [name, row] of before) rows.set(name, row);
        throw error;
      }
    },
    /** name -> body for every row. */
    bodies: () => Object.fromEntries([...rows].map(([name, row]) => [name, row.body])),
    async query(text, params = []) {
      assert.ok(Array.isArray(params), 'SQL parameters must be an array');
      const sql = compact(text);
      calls.push({ text: sql, params });
      if (sql === 'SELECT name, body FROM documents')
        return {
          rows: [...rows].map(([name, row]) => ({ name, body: row.body })),
          rowCount: rows.size,
        };
      if (sql === 'SELECT body FROM documents WHERE name = $1') {
        const row = rows.get(params[0]);
        return { rows: row ? [{ body: row.body }] : [], rowCount: row ? 1 : 0 };
      }
      if (
        sql ===
        'INSERT INTO documents (name, version, body, updated_at) VALUES ($1, 1, $2, now()) ON CONFLICT (name) DO NOTHING RETURNING name'
      ) {
        if (rows.has(params[0])) return { rows: [], rowCount: 0 };
        rows.set(params[0], { version: 1, body: params[1] });
        return { rows: [{ name: params[0] }], rowCount: 1 };
      }
      if (
        sql ===
        'INSERT INTO documents (name, version, body, updated_at) SELECT batch.name, 1, batch.body, now() FROM unnest($1::text[], $2::text[]) AS batch (name, body) ON CONFLICT (name) DO UPDATE SET version = documents.version + 1, body = EXCLUDED.body, updated_at = EXCLUDED.updated_at'
      ) {
        const [names, bodies] = params;
        assert.equal(names.length, bodies.length, 'one body per document name');
        // Postgres refuses ON CONFLICT DO UPDATE touching one row twice in a statement.
        assert.equal(new Set(names).size, names.length, 'a batch names each document once');
        if (fake.beforeUpsert) await fake.beforeUpsert(names, bodies);
        names.forEach((name, index) => {
          const row = rows.get(name);
          rows.set(name, { version: row ? row.version + 1 : 1, body: bodies[index] });
        });
        return { rows: [], rowCount: names.length };
      }
      throw new Error(`The documents table fake does not model this statement: ${sql}`);
    },
  };
  return fake;
}

module.exports = { createDocumentsTable };

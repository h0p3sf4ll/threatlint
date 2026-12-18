'use strict';

/**
 * An in-memory stand-in for the gateway database's documents and documents_imports tables:
 * query(text, params) understands exactly the statements lib/data/documents.cjs sends
 * (whitespace-insensitive) and refuses any other, so a test fails when the adapter starts sending SQL
 * this fake does not model. Rows are name -> { version, body, updatedAt }, as in migration
 * 0002_documents (updatedAt is a Date, the time of the row's last write; a test may set it), and
 * imports are name -> { sha256, version, importedAt, fileMtimeNs }, as in migrations
 * 0004_documents_imports and 0005_documents_import_file_times (fileMtimeNs is decimal text or null).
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
  const rows = new Map(
    Object.entries(initial).map(([name, body]) => [
      name,
      { version: 1, body, updatedAt: new Date() },
    ]),
  );
  const imports = new Map();
  const calls = [];
  const fake = {
    rows,
    imports,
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
      const recorded = [...imports].map(([name, record]) => [name, { ...record }]);
      try {
        return await work({ query: (text, params) => fake.query(text, params) });
      } catch (error) {
        rows.clear();
        for (const [name, row] of before) rows.set(name, row);
        imports.clear();
        for (const [name, record] of recorded) imports.set(name, record);
        throw error;
      }
    },
    /** name -> body for every row. */
    bodies: () => Object.fromEntries([...rows].map(([name, row]) => [name, row.body])),
    async query(text, params = []) {
      assert.ok(Array.isArray(params), 'SQL parameters must be an array');
      const sql = compact(text);
      calls.push({ text: sql, params });
      // bigint columns come back from pg as strings.
      if (sql === 'SELECT name, body, version, updated_at FROM documents')
        return {
          rows: [...rows].map(([name, row]) => ({
            name,
            body: row.body,
            version: String(row.version),
            updated_at: row.updatedAt,
          })),
          rowCount: rows.size,
        };
      if (sql === 'SELECT name, sha256, version, imported_at, file_mtime_ns FROM documents_imports')
        return {
          rows: [...imports].map(([name, record]) => ({
            name,
            sha256: record.sha256,
            version: record.version === null ? null : String(record.version),
            imported_at: record.importedAt ?? new Date(),
            file_mtime_ns: record.fileMtimeNs ?? null,
          })),
          rowCount: imports.size,
        };
      if (sql === 'SELECT body, version FROM documents WHERE name = $1') {
        const row = rows.get(params[0]);
        return {
          rows: row ? [{ body: row.body, version: String(row.version) }] : [],
          rowCount: row ? 1 : 0,
        };
      }
      if (
        sql ===
        'INSERT INTO documents (name, version, body, updated_at) VALUES ($1, 1, $2, now()) ON CONFLICT (name) DO NOTHING RETURNING version'
      ) {
        if (rows.has(params[0])) return { rows: [], rowCount: 0 };
        rows.set(params[0], { version: 1, body: params[1], updatedAt: new Date() });
        return { rows: [{ version: '1' }], rowCount: 1 };
      }
      if (
        sql ===
        'UPDATE documents SET version = version + 1, body = $2, updated_at = now() WHERE name = $1 AND version = $3 RETURNING version'
      ) {
        const row = rows.get(params[0]);
        if (!row || String(row.version) !== params[2]) return { rows: [], rowCount: 0 };
        rows.set(params[0], { version: row.version + 1, body: params[1], updatedAt: new Date() });
        return { rows: [{ version: String(row.version + 1) }], rowCount: 1 };
      }
      if (
        sql ===
        'INSERT INTO documents_imports (name, sha256, version, imported_at, file_mtime_ns) VALUES ($1, $2, $3, now(), $4) ON CONFLICT (name) DO UPDATE SET sha256 = EXCLUDED.sha256, version = EXCLUDED.version, imported_at = EXCLUDED.imported_at, file_mtime_ns = EXCLUDED.file_mtime_ns'
      ) {
        assert.match(params[1], /^[0-9a-f]{64}$/, 'a sha256 in hex');
        assert.ok(params[2] === null || /^\d+$/.test(params[2]), 'a version or null');
        assert.match(params[3], /^\d+$/, 'a file time in nanoseconds');
        imports.set(params[0], {
          sha256: params[1],
          version: params[2],
          importedAt: new Date(),
          fileMtimeNs: params[3],
        });
        return { rows: [], rowCount: 1 };
      }
      if (
        sql ===
        'INSERT INTO documents (name, version, body, updated_at) SELECT batch.name, 1, batch.body, now() FROM unnest($1::text[], $2::text[]) AS batch (name, body) ON CONFLICT (name) DO UPDATE SET version = documents.version + 1, body = EXCLUDED.body, updated_at = EXCLUDED.updated_at RETURNING name, version'
      ) {
        const [names, bodies] = params;
        assert.equal(names.length, bodies.length, 'one body per document name');
        // Postgres refuses ON CONFLICT DO UPDATE touching one row twice in a statement.
        assert.equal(new Set(names).size, names.length, 'a batch names each document once');
        if (fake.beforeUpsert) await fake.beforeUpsert(names, bodies);
        const saved = names.map((name, index) => {
          const row = rows.get(name);
          const version = row ? row.version + 1 : 1;
          rows.set(name, { version, body: bodies[index], updatedAt: new Date() });
          return { name, version: String(version) };
        });
        return { rows: saved, rowCount: saved.length };
      }
      throw new Error(`The documents table fake does not model this statement: ${sql}`);
    },
  };
  return fake;
}

module.exports = { createDocumentsTable };

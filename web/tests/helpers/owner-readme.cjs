'use strict';

/**
 * What the project owner's README (deploy/supabase/README.md) tells them to run on a project with
 * organizations, for the suites that run it on a real database:
 *
 *   readmeStatements(marker, { '<org_id>': org })  the SQL statements of section 8 in its ```sql block
 *                    that contains marker, with each placeholder replaced: comments dropped, split at
 *                    semicolons
 *   runAsOwner(db, statements)  runs them one after another on one connection, as the SQL editor does
 */
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

const README = path.join(__dirname, '..', '..', '..', 'deploy', 'supabase', 'README.md');
const HEADING = '8. Organizations (migration 0004)';

/** Every ```sql block of section 8, each as its text. */
function readmeBlocks() {
  const section = fs
    .readFileSync(README, 'utf8')
    .split(/^## /m)
    .find(part => part.startsWith(HEADING));
  assert.ok(section, `README section ${HEADING}`);
  return [...section.matchAll(/```sql\n([\s\S]*?)```/g)].map(match => match[1]);
}

function readmeStatements(marker, values = {}) {
  const block = readmeBlocks().find(sql => sql.includes(marker));
  assert.ok(block, `README ${HEADING}: a sql block with ${marker}`);
  return Object.entries(values)
    .reduce((sql, [placeholder, value]) => sql.replaceAll(placeholder, value), block)
    .replace(/^\s*--.*$/gm, '')
    .split(';')
    .map(statement => statement.trim())
    .filter(Boolean);
}

async function runAsOwner(db, statements) {
  const client = await db.pool.connect();
  try {
    for (const statement of statements) await client.query(statement);
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

module.exports = { README, readmeBlocks, readmeStatements, runAsOwner };

'use strict';

/**
 * Pins for the team library's rule that nothing is ever deleted (deploy/supabase): the files are read
 * as text, so these scenarios run everywhere, without a database.
 *
 * - migrations/0002_threatlint_history_encryption_directory.sql, without its comments, has no DELETE,
 *   TRUNCATE or DROP TABLE statement and no foreign key that cascades or sets null on delete. (Its
 *   triggers are BEFORE DELETE and BEFORE TRUNCATE, and its foreign key loop names the actions it
 *   replaces inside a string: neither is one of those statements.)
 * - migrations/0001_threatlint_shared_library.sql holds the guard that makes a run read-only on a
 *   project with later migrations, before it creates anything.
 * - The SQL blocks of deploy/supabase/README.md, which the owner runs, delete nothing.
 * - In the Workbench, web/lib/shared-library/repository.cjs removes Storage objects only in
 *   legacyRemove (a project with only migration 0001), and web/lib/supabase-directory.cjs calls only
 *   the threatlint_directory_* functions.
 *
 * What runs against PostgreSQL is in the opt-in suites shared-library-rls, shared-library-migration
 * and supabase-directory-rls.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const MIGRATIONS = path.join(ROOT, 'deploy', 'supabase', 'migrations');
const README = path.join(ROOT, 'deploy', 'supabase', 'README.md');
const REPOSITORY = path.join(ROOT, 'web', 'lib', 'shared-library', 'repository.cjs');
const DIRECTORY = path.join(ROOT, 'web', 'lib', 'supabase-directory.cjs');

/** The text of the migration whose file name starts with number. */
function migration(number) {
  const name = fs.readdirSync(MIGRATIONS).find(file => file.startsWith(`${number}_`));
  assert.ok(name, `deploy/supabase/migrations/${number}_*.sql`);
  return fs.readFileSync(path.join(MIGRATIONS, name), 'utf8');
}

/** SQL without its -- comments (a -- inside a string literal is kept). */
function withoutSqlComments(sql) {
  let out = '';
  let quoted = false;
  for (let index = 0; index < sql.length; index++) {
    const char = sql[index];
    if (char === "'") quoted = !quoted;
    if (!quoted && char === '-' && sql[index + 1] === '-') {
      const end = sql.indexOf('\n', index);
      if (end < 0) break;
      index = end - 1;
      continue;
    }
    out += char;
  }
  return out;
}

/** JavaScript without its comments: what follows // or sits between /* and *\/ outside a string. */
function withoutJsComments(source) {
  let out = '';
  let quote = null;
  for (let index = 0; index < source.length; index++) {
    const char = source[index];
    if (quote) {
      out += char;
      if (char === '\\') out += source[++index] ?? '';
      else if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"' || char === '`') {
      quote = char;
      out += char;
    } else if (char === '/' && source[index + 1] === '/') {
      index = source.indexOf('\n', index) - 1;
      if (index < 0) break;
    } else if (char === '/' && source[index + 1] === '*') {
      index = source.indexOf('*/', index + 2) + 1;
    } else out += char;
  }
  return out;
}

/** The [start, end) span of the body of the function named name in source, braces included. */
function functionBody(source, name) {
  const header = new RegExp(`function ${name}\\s*\\(`).exec(source);
  assert.ok(header, `function ${name}`);
  const open = source.indexOf('{', source.indexOf(')', header.index));
  let depth = 0;
  let quote = null;
  for (let index = open; index < source.length; index++) {
    const char = source[index];
    if (quote) {
      if (char === '\\') index++;
      else if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"' || char === '`') quote = char;
    else if (char === '{') depth++;
    else if (char === '}' && --depth === 0) return [open, index + 1];
  }
  throw new Error(`The body of function ${name} does not end`);
}

describe('Feature: the team library never deletes', () => {
  describe('Rule: the migrations delete nothing and protect themselves', () => {
    it('Scenario: Given migration 0002 without its comments when its statements are read then it has no DELETE, TRUNCATE or DROP TABLE and no foreign key that cascades or sets on delete', () => {
      const sql = withoutSqlComments(migration('0002')).toLowerCase();
      assert.doesNotMatch(sql, /\bdelete\s+from\b/);
      // "before truncate on" is the trigger that refuses a TRUNCATE, not one.
      assert.doesNotMatch(sql, /\btruncate\b(?!\s+on\b)/);
      assert.doesNotMatch(sql, /\bdrop\s+table\b/);
      assert.doesNotMatch(sql, /\bon\s+delete\s+cascade\b/);
      assert.doesNotMatch(sql, /\bon\s+delete\s+set\b/);
      // Its own foreign keys all restrict deletes, and its triggers refuse both.
      assert.match(sql, /\bon delete restrict\b/);
      assert.match(sql, /before delete on %s/);
      assert.match(sql, /before truncate on %s/);
    });

    it('Scenario: Given migration 0001 when it is read then the guard that makes a run on a project with later migrations read-only comes before its first create', () => {
      const sql = withoutSqlComments(migration('0001'));
      const guard = sql.search(
        /to_regclass\('public\.threatlint_report_versions'\) is not null then\s+perform set_config\('transaction_read_only', 'on', true\);\s+perform set_config\('default_transaction_read_only', 'on', false\);/,
      );
      const firstCreate = sql.search(/^create\b/m);
      assert.ok(guard > 0, 'the guard');
      assert.ok(firstCreate > 0, 'a create statement');
      assert.ok(guard < firstCreate, 'the guard runs before the first create');
      // It follows the preconditions, so a project without Supabase still gets their message.
      assert.ok(sql.indexOf('This migration needs a Supabase project') < guard);
    });
  });

  describe('Rule: what the owner runs deletes nothing', () => {
    it("Scenario: Given the README's SQL blocks when they are read then none of them deletes a row", () => {
      const text = fs.readFileSync(README, 'utf8');
      const blocks = [...text.matchAll(/```sql\n([\s\S]*?)```/g)].map(match => match[1]);
      assert.ok(blocks.length >= 8, `${blocks.length} sql blocks`);
      for (const block of blocks) {
        assert.doesNotMatch(block, /\bdelete\s+from\b/i, block);
        assert.doesNotMatch(block, /\btruncate\b/i, block);
      }
      // The purge marks deleted reports instead of removing them.
      assert.ok(
        blocks.some(block => /update public\.threatlint_reports\s+set purged_at/.test(block)),
      );
    });
  });

  describe('Rule: the Workbench and the gateway call no delete', () => {
    it('Scenario: Given the shared library repository when its code is read then Storage objects are removed only in legacyRemove, for a project with only migration 0001', () => {
      const source = withoutJsComments(fs.readFileSync(REPOSITORY, 'utf8'));
      const [start, end] = functionBody(source, 'legacyRemove');
      const calls = [...source.matchAll(/\bremoveObjects\b/g)].map(match => match.index);
      assert.ok(calls.length >= 1, 'legacyRemove calls removeObjects');
      for (const at of calls)
        assert.ok(at > start && at < end, `removeObjects at offset ${at} is outside legacyRemove`);
      // Every other cleanup moves files to the archive.
      assert.match(source, /client\.moveObject\(/);
      assert.match(source, /threatlint_archive_plan/);
    });

    it('Scenario: Given the Supabase directory module when its code is read then it calls only the threatlint_directory_* functions', () => {
      const source = withoutJsComments(fs.readFileSync(DIRECTORY, 'utf8'));
      const endpoints = [...source.matchAll(/\/(?:rest|auth|storage|graphql)\/v1\/[^`'"\s]*/g)].map(
        match => match[0],
      );
      assert.ok(endpoints.length >= 1, 'an endpoint');
      for (const endpoint of endpoints)
        assert.ok(endpoint.startsWith('/rest/v1/rpc/threatlint_directory_'), endpoint);
      assert.equal([...source.matchAll(/\bfetchImpl\s*\(/g)].length, 1, 'one way out');
      assert.doesNotMatch(source, /method:\s*['"](?:DELETE|PATCH|PUT)['"]/);
    });
  });
});

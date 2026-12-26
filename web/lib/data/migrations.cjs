'use strict';

/**
 * The gateway's PostgreSQL schema, as ordered migrations that database.cjs migrate() applies once each
 * under an advisory lock and records in schema_migrations.
 *
 * Migrations are expand-only: never drop, rename or narrow a column or table here. The deployment
 * update script rolls back code but never the schema, so the previous release must keep working
 * against every schema a later release created. Append a new migration with the next id; never
 * edit one that has shipped (an applied id is not run again).
 *
 * Every library table is keyed by scope first (org:<organizationId> or personal:<userId>), and every
 * repository query filters by it.
 */
const MIGRATIONS = Object.freeze([
  Object.freeze({
    id: '0001_report_library',
    sql: `
CREATE TABLE IF NOT EXISTS library_reports (
  scope text NOT NULL,
  id text NOT NULL,
  owner_id text NOT NULL,
  owner_name text NOT NULL DEFAULT '',
  agent_id text NOT NULL DEFAULT '',
  label text NOT NULL DEFAULT '',
  title text NOT NULL DEFAULT '',
  source_kind text NOT NULL DEFAULT 'other',
  source_label text NOT NULL DEFAULT '',
  workspace text NOT NULL DEFAULT '',
  created_at bigint NOT NULL,
  summary text NOT NULL DEFAULT '',
  quality jsonb NOT NULL DEFAULT '{}'::jsonb,
  conversion_note text NOT NULL DEFAULT '',
  finding_count integer NOT NULL DEFAULT 0,
  severity_counts jsonb NOT NULL DEFAULT '{}'::jsonb,
  upload jsonb,
  local jsonb,
  version text NOT NULL DEFAULT '',
  published_at bigint NOT NULL,
  updated_at bigint NOT NULL,
  deleted_at bigint,
  deleted_by text,
  PRIMARY KEY (scope, id)
);
CREATE INDEX IF NOT EXISTS library_reports_scope_created
  ON library_reports (scope, created_at DESC, id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS library_reports_scope_owner ON library_reports (scope, owner_id);

CREATE TABLE IF NOT EXISTS library_artifacts (
  scope text NOT NULL,
  report_id text NOT NULL,
  format text NOT NULL CHECK (format IN ('md', 'pdf', 'docx')),
  content bytea NOT NULL,
  sha256 text NOT NULL,
  size integer NOT NULL,
  content_type text NOT NULL,
  PRIMARY KEY (scope, report_id, format),
  FOREIGN KEY (scope, report_id) REFERENCES library_reports (scope, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS library_findings (
  scope text NOT NULL,
  report_id text NOT NULL,
  position integer NOT NULL,
  finding_id text NOT NULL,
  title text NOT NULL DEFAULT '',
  severity text NOT NULL DEFAULT 'UNSPECIFIED',
  severity_rank smallint NOT NULL DEFAULT 5,
  confidence text NOT NULL DEFAULT 'UNSPECIFIED',
  disposition text NOT NULL DEFAULT '',
  unverified boolean NOT NULL DEFAULT false,
  rule text NOT NULL DEFAULT '',
  cwe text NOT NULL DEFAULT '',
  scanner text NOT NULL DEFAULT '',
  location text,
  fingerprint text NOT NULL DEFAULT '',
  body text NOT NULL DEFAULT '',
  evidence jsonb NOT NULL DEFAULT '[]'::jsonb,
  located boolean NOT NULL DEFAULT false,
  created_at bigint NOT NULL,
  owner_id text NOT NULL,
  PRIMARY KEY (scope, report_id, position),
  FOREIGN KEY (scope, report_id) REFERENCES library_reports (scope, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS library_findings_scope_order
  ON library_findings (scope, severity_rank, created_at DESC, finding_id);
CREATE INDEX IF NOT EXISTS library_findings_scope_report
  ON library_findings (scope, report_id, finding_id);
CREATE INDEX IF NOT EXISTS library_findings_scope_owner ON library_findings (scope, owner_id);
`,
  }),
  Object.freeze({
    id: '0002_documents',
    sql: `
CREATE TABLE IF NOT EXISTS documents (
  name text NOT NULL,
  version bigint NOT NULL DEFAULT 0,
  body text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (name)
);
`,
  }),
  Object.freeze({
    id: '0003_library_finding_order',
    sql: `
-- Natural finding-id order (FP-2 before FP-10): library-model.cjs findingIdKey, compared COLLATE "C".
ALTER TABLE library_findings ADD COLUMN IF NOT EXISTS id_key text NOT NULL DEFAULT '';
UPDATE library_findings SET id_key = finding_id WHERE id_key = '';
CREATE INDEX IF NOT EXISTS library_findings_scope_natural_order
  ON library_findings (scope, severity_rank, created_at DESC, id_key COLLATE "C");
`,
  }),
  Object.freeze({
    id: '0004_documents_imports',
    sql: `
-- Where each documents row came from (lib/data/documents.cjs loadDocumentSnapshot): the sha256 of the
-- file text it was last imported from, and the row version that import left (null when the row already
-- differed from the file when this was recorded). A start can then tell a file that changed after its
-- import (the gateway ran from files in between) from a row the gateway changed since.
CREATE TABLE IF NOT EXISTS documents_imports (
  name text NOT NULL,
  sha256 text NOT NULL,
  version bigint,
  imported_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (name)
);
`,
  }),
  Object.freeze({
    id: '0005_documents_import_file_times',
    sql: `
-- The modification time (nanoseconds since the epoch, by the gateway host's clock) of the file each
-- documents row was imported from. A start imports a changed file again only when it is newer than the
-- imported one, so a file restored from an older backup can never roll a record back. Null for records
-- kept before this column existed.
ALTER TABLE documents_imports ADD COLUMN IF NOT EXISTS file_mtime_ns bigint;
`,
  }),
  Object.freeze({
    id: '0006_library_found_counts',
    sql: `
-- In how many live reports of a library each known finding was found: 1 the first time, one more each
-- time another report has it again. known_key says which finding it is (library-model.cjs
-- knownFindingKeys). It is empty in a row that a release before this column wrote: no count is shown
-- for that one until its report is published again. A row here stays when its count falls to 0.
ALTER TABLE library_findings ADD COLUMN IF NOT EXISTS known_key text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS library_known_findings (
  scope text NOT NULL,
  finding_key text NOT NULL,
  found_count integer NOT NULL CHECK (found_count >= 0),
  PRIMARY KEY (scope, finding_key)
);
UPDATE library_findings f SET known_key = k.known_key
FROM (
  SELECT n.scope, n.report_id, n.position,
    encode(sha256(convert_to(n.known || E'\\n' || (row_number() OVER (
      PARTITION BY n.scope, n.report_id, n.known ORDER BY n.position
    ))::text, 'UTF8')), 'hex') AS known_key
  FROM (
    SELECT g.scope, g.report_id, g.position, r.workspace || E'\\n'
      || CASE WHEN g.rule = '' THEN g.title ELSE g.rule END || E'\\n'
      || CASE WHEN strpos(g.location, '://') > 0 THEN g.location
        ELSE regexp_replace(coalesce(g.location, ''), '(:[0-9]+(-[0-9]+)?){1,2}$', '') END AS known
    FROM library_findings g
      JOIN library_reports r ON r.scope = g.scope AND r.id = g.report_id
  ) n
) k
WHERE f.scope = k.scope AND f.report_id = k.report_id AND f.position = k.position
  AND f.known_key = '';
CREATE INDEX IF NOT EXISTS library_findings_scope_known ON library_findings (scope, known_key);
INSERT INTO library_known_findings (scope, finding_key, found_count)
SELECT f.scope, f.known_key, count(*) FROM library_findings f
WHERE f.known_key <> '' GROUP BY f.scope, f.known_key
ON CONFLICT (scope, finding_key) DO UPDATE SET found_count = EXCLUDED.found_count;
`,
  }),
]);

module.exports = { MIGRATIONS };

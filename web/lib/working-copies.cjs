'use strict';

/**
 * Working on another member's report. Asking about a report, triage, tuning, tickets, attachments and
 * one-page summaries need it saved in a workspace of this computer. open(id) reads a report of the open
 * organization with the person's own session and saves it in a workspace of its own: the working copy.
 *
 *   createWorkingCopies({ store, reports, library, work }) -> {
 *     open(id, { organization }),   { organization, previewUrl, sessionId, version, isNew }: the copy of the
 *                                   version the library has now. The one made before is used again while
 *                                   the version is the same. The person's own report that this computer
 *                                   has already needs no copy: isNew is false and version null
 *     state(id)                     { organization, version }: the version the library has now, null for a
 *                                   deleted report, so a page can say that a copy is of an older one
 *   }
 *
 * store and reports are those of the scope open now (work-scope.cjs), and library the switch
 * (shared-library/switch.cjs). organization is what the page shows: another one open now is 409.
 *
 * - A copy belongs to the organization and the person, like all other work: with another organization
 *   open, none, or access lost, it is not shown.
 * - It keeps the report's id, so a decision, a ticket or a tuning names the same report for everyone, and
 *   report.copyOf = { report, version, title, owner } says what it is a copy of, exactly.
 * - It is no report of the person: the local library never lists, counts or publishes it
 *   (report-library.cjs). What they make from it is: a new report of their own, whose source.basedOn
 *   names the report it was made from (report-writer.cjs).
 * - Once a newer version is opened, actions that name the report use that copy. The older one stays with
 *   what was made in its workspace, to be read (metadata() says superseded).
 * - The repository of the report is not on this computer: the workspace is an empty folder. Finding
 *   Review works on the report's own text; what reads source code is refused by requireRepository().
 *
 * The text comes from another person. It is checked against the hash it was published with
 * (organization-repository.cjs), its file and folder names are made here, and a model gets it as
 * evidence, like every other report.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { HttpError } = require('./http.cjs');
const { isKnownAgentId } = require('./agents.cjs');
const { OWN_WORK, scopeKey } = require('./work-scope.cjs');

const KIND = 'library-copy';
const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });

const isWorkingCopy = session => session?.provenance?.kind === KIND;

/** What report id is a copy of in the workspace at repoPath, or null when it is no copy. */
function copyIn(store, id, repoPath) {
  for (const session of store.sessions.values())
    if (isWorkingCopy(session) && session.repoPath === repoPath)
      return session.reports.find(report => report.id === id)?.copyOf ?? null;
  return null;
}

/** Refuses what reads source code in the workspace of a working copy, which has none. */
function requireRepository(session, what) {
  if (isWorkingCopy(session))
    throw refusal(
      `This workspace holds a working copy of a report, without the source code it is about. Open the repository on this computer to ${what}.`,
      409,
      'no_repository',
    );
}

/** A folder name from the name another person gave a workspace. */
function folderName(workspace) {
  const name = String(workspace || '')
    .normalize('NFKD')
    .replace(/[^\w.-]+/g, '-')
    .replace(/\.{2,}/g, '.')
    .replace(/^[-.]+|[-.]+$/g, '')
    .slice(0, 60)
    .replace(/[-.]+$/, '');
  return `copy-of-${name || 'report'}`;
}

function createWorkingCopies({ store, reports, library, work = OWN_WORK }) {
  /** Copies being made, by scope and report: a second click waits for the first. */
  const making = new Map();

  function folderFor(workspace) {
    const base = store.directory
      ? path.join(store.directory, 'library-copies', crypto.randomUUID())
      : fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-library-copy-'));
    const folder = path.join(base, folderName(workspace));
    fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
    return folder;
  }

  async function copy({ report, version }, organization) {
    const { id, title, label, agentId, markdown, workspace, sourceKind } = report;
    if (!isKnownAgentId(agentId))
      throw refusal(
        'This report was made by a newer version of Threatlint. Update Threatlint to work on it.',
        409,
        'not_supported',
      );
    if (!markdown.trim())
      throw refusal('The text of this report is no longer in the library.', 404, 'not_found');
    // A model reads where a workspace comes from: not whose report this is, nor its title.
    const provenance = { kind: KIND, repository: workspace, report: id, version };
    const sessionId = store.create(folderFor(workspace), false, null, organization, provenance);
    return reports.save(agentId, markdown, sessionId, {
      title,
      label,
      source: { kind: sourceKind },
      context: organization,
      copyOf: { report: id, version, title, owner: report.owner?.name || '' },
    });
  }

  async function make(id, named) {
    const organization = work.start(named);
    if (!organization)
      throw refusal('Open the organization of this report first.', 409, 'organization_changed');
    const { organization: open, version, report } = await library.edition(id);
    const answer = ({ previewUrl, sessionId }, more) => ({
      ...{ organization: open, previewUrl, sessionId },
      ...more,
    });
    // detach() in the switch leaves the link only when this computer holds the report.
    if (report.mine && report.sessionId) return answer(report, { version: null, isNew: false });
    const kept = reports.find(id)?.report;
    if (kept?.copyOf?.version === version)
      return answer(reports.metadata(kept), { version, isNew: false });
    const made = await copy({ report, version }, organization);
    return answer(reports.metadata(made), { version, isNew: true });
  }

  function open(id, { organization } = {}) {
    const key = `${scopeKey(work.current())} ${id}`;
    if (!making.has(key))
      making.set(
        key,
        make(id, organization ?? null).finally(() => making.delete(key)),
      );
    return making.get(key);
  }

  return { open, state: id => library.editionOf(id) };
}

module.exports = { createWorkingCopies, copyIn, requireRepository };

'use strict';

/**
 * Which organization is open in a Workbench's data folder, as the text of the sign-in file there says
 * it (session.cjs owns the file): for a program that has no session of its own, the stdio MCP server,
 * which reads the file itself (mcp-app-client.cjs). Whether the person still belongs to the
 * organization is for the app to find out.
 *
 * It follows session.cjs: what leaves knowsPerson() false there leaves the answer open here.
 */
const { sharedLibraryConfig } = require('./config.cjs');
const { readOrganizations } = require('./organization-state.cjs');

/**
 * { id, name } of the organization that the file's text (null without a file) says is open, or null:
 * nobody is signed in with GitHub, the last Workbench there had no team library or signed in by email
 * (githubSessionPaused), its project has no organizations, or the person works without one. Throws when that cannot be told: the text is no
 * JSON, the project ended the sign-in while an organization was open (organizationEnded), it has not
 * said yet which organizations the person has, or the settings of the team library are not valid.
 */
function openOrganizationIn(text) {
  const saved = (text === null ? null : JSON.parse(text)) ?? {};
  const person = saved.githubSession;
  if (!person) {
    if (saved.organizationEnded && saved.organizationEnded === saved.project)
      throw new Error('The library ended the sign-in while an organization was open');
    return null;
  }
  if (saved.githubSessionPaused === true) {
    if (sharedLibraryConfig()?.error)
      throw new Error('The settings of the team library are not valid');
    return null;
  }
  if (person.schema === '0001') return null;
  // The key as personKey() makes it; the records hold only valid ones.
  const record = readOrganizations(saved.organizations)[`${saved.project}|${person.githubId}`];
  if (!record || !person.schema)
    throw new Error('The project has not said which organizations the person has');
  if (!record.active) return null;
  const entry = record.entries.find(({ id }) => id === record.active);
  return { id: record.active, name: entry?.name ?? 'your organization' };
}

module.exports = { openOrganizationIn };

'use strict';

/**
 * Which organization is open in a Workbench's data folder, as the sign-in file there says it
 * (session.cjs owns the file): for a program that has no session of its own, the stdio MCP server.
 * It only reads. Whether the person still belongs to the organization is for the app to find out.
 *
 * It follows session.cjs: what leaves knowsPerson() false there leaves the answer open here.
 */
const fs = require('node:fs');
const path = require('node:path');
const { sharedLibraryConfig } = require('./config.cjs');
const { readOrganizations } = require('./organization-state.cjs');
const { FILE } = require('./session-file.cjs');

/** The file's content, or {} without one. Throws the system's error, or one without a code for text that is no JSON. */
function signInFile(storageDir) {
  let text;
  try {
    text = fs.readFileSync(path.join(storageDir, FILE), 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return {};
    throw error;
  }
  return JSON.parse(text) ?? {};
}

/**
 * { id, name } of the organization open in storageDir, or null: nobody is signed in with GitHub, the
 * last Workbench there had no team library or signed in by email (githubSessionPaused), its project has
 * no organizations, or the person works without one. Throws when that cannot be told: the file cannot be
 * read, the project ended the sign-in while an organization was open (organizationEnded), it has not
 * said yet which organizations the person has, or the settings of the team library are not valid.
 */
function openOrganizationIn(storageDir) {
  const saved = signInFile(storageDir);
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

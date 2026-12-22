'use strict';

/**
 * One local Workbench store per operating-system user, <userData>/workbench, as before 18 December
 * 2026. That day's build (85be01ff) signed in with Auth0 before the Workbench started and gave each
 * account its own store, <userData>/accounts/<id>/workbench. The first account to sign in started
 * with a copy of <userData>/workbench, and accounts/local-data.json records which account got it and
 * when. migrateDesktopStores folds those stores back once, when that is provably safe, and otherwise
 * leaves them where they are and says where:
 *
 * - No account store: nothing changes.
 * - Adopted: exactly one account store, and either it received the copy and nothing under
 *   <userData>/workbench changed after the copy, or there was no copy and no workbench folder, or an
 *   empty one (then it is the only data there is). Its folder is renamed to workbench.adopting, the
 *   old workbench (if any) to workbench-before-sign-in-<stamp>, then workbench.adopting to workbench.
 * - Parked: anything else (two or more account stores, a store without that proof, a link). The
 *   workbench folder stays the store, every account store stays where it is, and the person is told
 *   where they are. When a copy was made, workbench's team library sign-in is cleared: the account
 *   store has probably refreshed the copied token since, and Supabase refuses a refresh token two
 *   rotations old and answers one a rotation old with the account store's current pair (the two
 *   would share one session).
 *
 * store-migration.json (written atomically, mode 0600) says what was decided. Before the first
 * rename it records the intent ('adopting': the account, its copy time and the kept name), and before
 * the sign-in is cleared it records 'parking', so a launch that stops part-way is finished by the next
 * one with the same facts. The outcome ('none', 'adopted' or 'parked') is written last. Once it
 * exists, a launch only removes account.json, looks for account stores used again since (an older
 * build still installed) and repairs report paths.
 *
 * Every step is a rename inside userData. An adoption that fails part-way puts back what it moved, so
 * the Workbench runs either on workbench, which the next launch checks again before moving it, or,
 * when there is no workbench (or only an empty one), on workbench.adopting, which the next launch
 * renames to workbench. A crash leaves workbench.adopting, which the next launch finishes, or puts
 * back when workbench was used meanwhile. Nothing here deletes a store file, follows a symbolic link
 * (lstat everywhere: a link is never walked, adopted or started on), or leaves userData. A rename or
 * a read refused with EPERM, EBUSY or EACCES (antivirus or the search indexer on Windows) is tried 10
 * times, 200 ms apart, so a moment's refusal never decides anything. Elsewhere only EBUSY is: EPERM
 * and EACCES there are a folder's permissions, which no wait changes, and every launch would pay the
 * 2 seconds of tries for each one. A step that still fails is
 * logged as its kind and code only, and the answer names the folder that holds the data, so the
 * Workbench never starts an empty workbench folder while workbench.adopting holds the reports; it
 * also names the account stores it does not open, so the person is told even then.
 *
 * <userData>/account.json (the Auth0 refresh token, sealed) is removed unread: nothing uses it.
 *
 * The Workbench keeps absolute paths in sessions.json: each report's files, and the folders of its
 * scan-import and scanner-review workspaces. A store that came from accounts/<id>/workbench, or ran
 * as workbench.adopting, still names that folder, so at every launch paths under such a folder that
 * no longer exists are pointed at the store. A parked store renamed to workbench by hand
 * (docs/profiles.md) therefore opens with its reports too, even after the accounts folder is removed.
 *
 *   migrateDesktopStores(userData, { log, now, fs, wait, platform })
 *     -> Promise<{ result, store, adoptedFrom, notice }>, never rejected
 *     result: 'none' | 'adopted' | 'parked' | 'error'; store: the folder to start the Workbench on;
 *     adoptedFrom: the id (32 hex) of the account whose store it is, 'unknown' (UNKNOWN_PROFILE of
 *     lib/shared-library/legacy-profile.cjs) when it is certainly an account store whose id cannot
 *     be told, else null. The team library's sharing rule lets only that account share the reports
 *     saved there before it signs in, so an error answer names it too whenever it can (see
 *     adoptedOf). notice: null or { folders, signedOut },
 *     the account stores (absolute paths) not shown to the person yet, or used again since. An
 *     'error' answer's notice may instead be { folders, signedOut: false, unfinished: true }: the
 *     first launch has not decided yet (or its record cannot be read), and the next one tries again.
 *   markNoticeShown(userData, folders, { log, now, fs, wait, platform }) -> Promise<boolean>, never rejected
 *     records that the notice for those folders was shown. main.cjs does not call it for an
 *     unfinished notice: nothing was decided, and the launch that decides says what it decided.
 *   olderStoresPresent(userData) -> boolean, synchronous, never throws
 *     whether userData holds an accounts folder or workbench.adopting: something to fold back.
 *
 * fs is node:fs/promises (tests pass a recording or failing one); wait(ms) the pause between tries;
 * platform process.platform, which decides which refusals are tried again.
 */
const crypto = require('node:crypto');
const path = require('node:path');
// The sign-in file alone: session.cjs would load the Workbench's agents before main.cjs sets
// THREATLINT_DATA_DIR for them.
const { forgetStoredSession, hasStoredSession } = require('../lib/shared-library/session-file.cjs');
const { UNKNOWN_PROFILE } = require('../lib/shared-library/legacy-profile.cjs');

const STORE = 'workbench';
const ADOPTING = 'workbench.adopting';
const KEPT = 'workbench-before-sign-in-';
const ACCOUNTS = 'accounts';
const COPY_MARKER = 'local-data.json';
const ACCOUNT_FILE = 'account.json';
const RECORD_FILE = 'store-migration.json';
const SESSIONS_FILE = 'sessions.json';
const RECORD_VERSION = 1;
const ACCOUNT_ID = /^[0-9a-f]{32}$/;
/** A record with one of these results was written by a launch that stopped part-way. */
const PENDING = new Set(['adopting', 'parking']);
const RESULTS = new Set(['none', 'adopted', 'parked', ...PENDING]);
const TRIES = 10;
const TRY_WAIT_MS = 200;
/**
 * What Windows answers while another program holds a file in the folder for a moment. Elsewhere
 * EPERM and EACCES are permissions, which do not pass, so only EBUSY is tried again.
 */
const retryCodes = platform =>
  new Set(platform === 'win32' ? ['EPERM', 'EBUSY', 'EACCES'] : ['EBUSY']);
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
/** The latest time a Date can hold, in milliseconds. */
const LATEST_MS = 8.64e15;

/** 2026-12-20T22:49:00.123Z -> 20261220T224900Z: Windows refuses ':' in a folder name. */
function stamp(ms) {
  return new Date(ms)
    .toISOString()
    .replace(/\.\d+Z$/, 'Z')
    .replace(/[-:]/g, '');
}

/** A failed step: its kind and the error's code, which is all that is ever logged. */
function failure(kind, error) {
  return Object.assign(new Error(`Store migration: ${kind} failed`), {
    kind,
    code: typeof error?.code === 'string' ? error.code : 'error',
  });
}

/** A relative path kept in store-migration.json, with forward slashes, inside userData. */
function relativeOf(userData, folder) {
  const relative = path.relative(userData, folder);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) return null;
  return relative.split(path.sep).join('/');
}

function folderOf(userData, relative) {
  return path.join(userData, ...relative.split('/'));
}

function validRelative(value) {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length < 512 &&
    !value.startsWith('/') &&
    !value.includes('\\') &&
    value.split('/').every(part => part && part !== '.' && part !== '..')
  );
}

/** A kept folder's name: one folder directly in userData, never a path elsewhere. */
function validKept(value) {
  return validRelative(value) && value.startsWith(KEPT) && !value.includes('/');
}

/** A store-migration.json value with every field it needs, or null. */
function validRecord(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (value.version !== RECORD_VERSION || !RESULTS.has(value.result)) return null;
  if (!Number.isFinite(Date.parse(value.at))) return null;
  const stores = Array.isArray(value.stores) ? value.stores : [];
  if (!stores.every(validRelative)) return null;
  const notified = value.notified ?? {};
  if (!notified || typeof notified !== 'object' || Array.isArray(notified)) return null;
  for (const [relative, at] of Object.entries(notified))
    if (!validRelative(relative) || !Number.isFinite(Date.parse(at))) return null;
  const adoption = value.result === 'adopted' || value.result === 'adopting';
  const from = adoption && ACCOUNT_ID.test(value.from ?? '') ? value.from : null;
  // An intent that does not name the account it moves cannot be finished.
  if (value.result === 'adopting' && !from) return null;
  return {
    version: RECORD_VERSION,
    result: value.result,
    ...(adoption ? { from, keptAs: validKept(value.keptAs) ? value.keptAs : null } : {}),
    ...(value.result === 'adopting'
      ? { copiedAt: Number.isFinite(Date.parse(value.copiedAt)) ? value.copiedAt : null }
      : {}),
    at: value.at,
    stores: [...new Set(stores)],
    notified: { ...notified },
    signedOut: value.signedOut === true,
  };
}

function operations({ userData, fs, wait, log, platform = process.platform }) {
  const RETRY_CODES = retryCodes(platform);
  /**
   * action(), tried again 200 ms apart, 10 times in all, while the answer is a momentary refusal
   * (EPERM, EBUSY or EACCES on Windows, EBUSY elsewhere).
   * Reads are tried again like the renames: a launch that decided on a read refused for a moment
   * would park for good a store it could have adopted. Any other error, or the last, is thrown.
   */
  async function tried(action) {
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await action();
      } catch (error) {
        if (attempt >= TRIES || !RETRY_CODES.has(error?.code)) throw error;
        await wait(TRY_WAIT_MS);
      }
    }
  }

  const readdir = folder => tried(() => fs.readdir(folder));
  const readText = file => tried(() => fs.readFile(file, 'utf8'));

  /** lstat, or null when nothing is there. */
  async function entry(file) {
    try {
      return await tried(() => fs.lstat(file));
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return null;
      throw failure('lstat', error);
    }
  }

  async function rename(from, to) {
    try {
      await tried(() => fs.rename(from, to));
    } catch (error) {
      throw failure('rename', error);
    }
  }

  /** Replaces file atomically: a new 0600 file beside it, renamed over it. */
  async function writeAtomic(file, text) {
    const temporary = `${file}.${crypto.randomUUID()}.tmp`;
    let ours = false;
    try {
      await fs.writeFile(temporary, text, { mode: 0o600, flag: 'wx' });
      ours = true;
      await rename(temporary, file);
    } catch (error) {
      if (ours) await fs.rm(temporary, { force: true }).catch(() => {});
      throw error?.kind ? error : failure('write', error);
    }
  }

  const recordFile = path.join(userData, RECORD_FILE);

  /** store-migration.json: null when there is none; an unreadable or invalid one is a failure. */
  async function readRecord() {
    const stats = await entry(recordFile);
    if (!stats) return null;
    if (!stats.isFile()) throw failure('record', { code: 'ENOTFILE' });
    let value;
    try {
      value = JSON.parse(await readText(recordFile));
    } catch (error) {
      throw failure('record', error?.code ? error : { code: 'EINVALID' });
    }
    const record = validRecord(value);
    if (!record) throw failure('record', { code: 'EINVALID' });
    return record;
  }

  async function writeRecord(record) {
    await writeAtomic(recordFile, `${JSON.stringify(record, null, 2)}\n`);
  }

  /**
   * A store as the notice and the re-scan see it. changedAt is the later of the folder's and its
   * sessions.json's modification times: the Workbench rewrites sessions.json whenever it saves.
   */
  async function described(relative, folder, stats, id) {
    const link = stats.isSymbolicLink();
    const sessions = link ? null : await entry(path.join(folder, SESSIONS_FILE));
    return {
      id,
      relative,
      folder,
      changedAt: Math.max(stats.mtimeMs, sessions?.isFile() ? sessions.mtimeMs : 0),
      link,
    };
  }

  /**
   * The account stores: each accounts/<32 hex>/workbench folder, as { id, relative, folder,
   * changedAt, link }. A link (the accounts folder, an account folder or its workbench) is listed
   * with link: true and never followed.
   */
  async function accountStores() {
    const root = path.join(userData, ACCOUNTS);
    const stats = await entry(root);
    if (!stats) return [];
    if (stats.isSymbolicLink()) return [await described(ACCOUNTS, root, stats, null)];
    if (!stats.isDirectory()) return [];
    let names;
    try {
      names = await readdir(root);
    } catch (error) {
      throw failure('list', error);
    }
    const stores = [];
    for (const name of names.sort()) {
      if (!ACCOUNT_ID.test(name)) continue;
      const account = path.join(root, name);
      const accountStats = await entry(account);
      if (!accountStats) continue;
      if (accountStats.isSymbolicLink()) {
        stores.push(await described(`${ACCOUNTS}/${name}`, account, accountStats, name));
        continue;
      }
      if (!accountStats.isDirectory()) continue;
      const folder = path.join(account, STORE);
      const storeStats = await entry(folder);
      if (!storeStats || !(storeStats.isDirectory() || storeStats.isSymbolicLink())) continue;
      stores.push(await described(`${ACCOUNTS}/${name}/${STORE}`, folder, storeStats, name));
    }
    return stores;
  }

  /**
   * Every store a notice can name: the account stores, and workbench.adopting when it is a folder
   * (it is parked where it is when it could not go back to its account folder).
   */
  async function parkable() {
    const stores = await accountStores();
    const folder = path.join(userData, ADOPTING);
    const stats = await entry(folder);
    if (stats?.isDirectory()) stores.push(await described(ADOPTING, folder, stats, null));
    return stores;
  }

  /**
   * accounts/<id>/workbench: whether it is there, and whether its account folder is a real folder
   * (not a link) that it can be renamed back into.
   */
  async function accountHome(id) {
    const account = path.join(userData, ACCOUNTS, id);
    const folder = path.join(account, STORE);
    const real =
      Boolean((await entry(path.join(userData, ACCOUNTS)))?.isDirectory()) &&
      Boolean((await entry(account))?.isDirectory());
    return { folder, real, there: real && Boolean(await entry(folder)) };
  }

  /**
   * accounts/local-data.json: null when there is none; { account, copiedAt } when it names an
   * account and a time; {} when it exists but says neither (it still means a copy may exist).
   */
  async function copyMarker() {
    const root = path.join(userData, ACCOUNTS);
    if (!(await entry(root))?.isDirectory()) return null;
    const file = path.join(root, COPY_MARKER);
    const stats = await entry(file);
    if (!stats) return null;
    if (!stats.isFile()) return {};
    try {
      const value = JSON.parse(await readText(file));
      const copiedAt = Date.parse(value?.copiedAt);
      if (ACCOUNT_ID.test(value?.account ?? '') && Number.isFinite(copiedAt))
        return { account: value.account, copiedAt };
    } catch {
      /* Unreadable: a copy may still have been made, so it is no proof either way. */
    }
    return {};
  }

  /**
   * Whether the folder, or anything under it, was modified after ms. Links are not followed. A part
   * that still cannot be read after its tries counts as changed: nothing then proves it was not.
   */
  async function changedAfter(folder, ms) {
    try {
      const root = await entry(folder);
      if (!root || root.mtimeMs > ms) return true;
      const pending = [folder];
      while (pending.length) {
        const current = pending.pop();
        for (const name of await readdir(current)) {
          const stats = await entry(path.join(current, name));
          if (!stats) continue;
          if (stats.mtimeMs > ms) return true;
          if (stats.isDirectory()) pending.push(path.join(current, name));
        }
      }
      return false;
    } catch (error) {
      log(`Store migration: walk failed (${error?.code || 'error'}), so it counts as changed.`);
      return true;
    }
  }

  /** Whether folder has no entries at all; one that still cannot be read is not empty. */
  async function isEmptyFolder(folder) {
    try {
      return (await readdir(folder)).length === 0;
    } catch {
      return false;
    }
  }

  /** The ids of the accounts/<32 hex> entries that are folders (not links). */
  async function accountIds() {
    const root = path.join(userData, ACCOUNTS);
    if (!(await entry(root))?.isDirectory()) return [];
    let names;
    try {
      names = await readdir(root);
    } catch (error) {
      throw failure('list', error);
    }
    const ids = [];
    for (const name of names.sort())
      if (ACCOUNT_ID.test(name) && (await entry(path.join(root, name)))?.isDirectory())
        ids.push(name);
    return ids;
  }

  /** workbench-before-sign-in-<stamp>, or with -2, -3… when that name is taken. */
  async function keptName(ms) {
    const base = `${KEPT}${stamp(ms)}`;
    for (let n = 1; n < 100; n += 1) {
      const name = n === 1 ? base : `${base}-${n}`;
      if (!(await entry(path.join(userData, name)))) return name;
    }
    throw failure('rename', { code: 'EEXIST' });
  }

  /**
   * Clears the team library sign-in saved in folder, with the renames' tries (the file is replaced
   * by a rename too). Answers whether it was cleared; a failure is logged and never thrown, so the
   * stores are still parked and the person still told.
   */
  async function forgetSignIn(folder) {
    try {
      return await tried(async () => forgetStoredSession(folder));
    } catch (error) {
      log(`Store migration: sign-out failed (${error?.code || 'error'}).`);
      return false;
    }
  }

  return {
    tried,
    entry,
    readText,
    rename,
    writeAtomic,
    readRecord,
    writeRecord,
    accountStores,
    parkable,
    accountHome,
    accountIds,
    copyMarker,
    changedAfter,
    isEmptyFolder,
    keptName,
    forgetSignIn,
  };
}

/** The strings anywhere in a parsed JSON value, each passed through change (which may return it). */
function mapStrings(value, change) {
  if (typeof value === 'string') return change(value);
  if (Array.isArray(value)) return value.map(item => mapStrings(item, change));
  if (value && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, mapStrings(item, change)]),
    );
  return value;
}

/**
 * Points sessions.json's paths under a folder that no longer exists, an accounts/<id>/workbench or
 * workbench.adopting, at store. A folder behind a link is never looked through, so it never counts
 * as gone. Best effort: a failure is logged, the reports stay listed, and the next launch tries again.
 */
async function relocateReportPaths(ops, { userData, store, log }) {
  try {
    const file = path.join(store, SESSIONS_FILE);
    if (!(await ops.entry(store))?.isDirectory() || !(await ops.entry(file))?.isFile()) return;
    const accounts = path.join(userData, ACCOUNTS);
    const adopting = path.join(userData, ADOPTING);
    const text = await ops.readText(file);
    const spelled = folder => JSON.stringify(folder).slice(1, -1);
    // Most launches stop here: the file names neither folder (as JSON spells it).
    if (!text.includes(spelled(accounts + path.sep)) && !text.includes(spelled(adopting))) return;
    const records = JSON.parse(text);
    const sep = escapeRegExp(path.sep);
    const tail = new RegExp(`^([0-9a-f]{32})${sep}${STORE}(?=$|${sep})`);
    /** The folder a saved path lies in, as an account id or ADOPTING, and that folder's length. */
    const located = value => {
      if (value.startsWith(accounts + path.sep)) {
        const match = tail.exec(value.slice(accounts.length + 1));
        return match && { key: match[1], length: accounts.length + 1 + match[0].length };
      }
      if (value === adopting || value.startsWith(adopting + path.sep))
        return { key: ADOPTING, length: adopting.length };
      return null;
    };
    const keys = new Set();
    mapStrings(records, value => {
      const found = located(value);
      if (found) keys.add(found.key);
      return value;
    });
    const gone = new Set();
    for (const key of keys) {
      if (key === ADOPTING) {
        if (store !== adopting && !(await ops.entry(adopting))) gone.add(key);
        continue;
      }
      // A missing accounts folder (removed after a recovery) means every account store is gone. A
      // link in place of the accounts folder or of the account folder is never looked through.
      const accountsStats = await ops.entry(accounts);
      if (accountsStats?.isSymbolicLink()) continue;
      if (accountsStats?.isDirectory()) {
        const account = path.join(accounts, key);
        const accountStats = await ops.entry(account);
        if (accountStats?.isSymbolicLink()) continue;
        if (accountStats?.isDirectory() && (await ops.entry(path.join(account, STORE)))) continue;
      }
      gone.add(key);
    }
    if (!gone.size) return;
    let moved = 0;
    const relocated = mapStrings(records, value => {
      const found = located(value);
      if (!found || !gone.has(found.key)) return value;
      moved += 1;
      return store + value.slice(found.length);
    });
    // The Workbench's own format (store.cjs save), so its next save changes nothing else.
    await ops.writeAtomic(file, JSON.stringify(relocated, null, 2));
    log(`Store migration: ${moved} saved paths now point at the local store.`);
  } catch (error) {
    log(`Store migration: relocate failed (${error?.code || 'error'}).`);
  }
}

function escapeRegExp(text) {
  return text.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&');
}

/**
 * The record after this launch's look at the stores: a store that is not listed yet and changed
 * after the record was written has been used again (an older build), so it is added. The folders to
 * tell the person about are those never shown, and those changed since they were shown.
 */
function rescan(record, stores, userData) {
  const at = Date.parse(record.at);
  const listed = new Set(record.stores);
  const folders = [];
  let added = false;
  for (const store of stores) {
    const shown = record.notified[store.relative];
    if (!listed.has(store.relative)) {
      if (store.changedAt <= at) continue;
      listed.add(store.relative);
      added = true;
      folders.push(store.relative);
    } else if (shown === undefined || store.changedAt > Date.parse(shown))
      folders.push(store.relative);
  }
  const next = added ? { ...record, stores: [...listed] } : record;
  const notice = folders.length
    ? {
        folders: folders.map(relative => folderOf(userData, relative)),
        // The sign-in was cleared when the stores were parked: said with the first notice only.
        signedOut: record.signedOut && Object.keys(record.notified).length === 0,
      }
    : null;
  return { record: next, added, notice };
}

async function migrate(userData, { log, now, fs, wait, platform }) {
  const ops = operations({ userData, fs, wait, log, platform });
  const local = path.join(userData, STORE);
  const context = {
    ops,
    userData,
    local,
    adopting: path.join(userData, ADOPTING),
    now,
    at: () => new Date(now()).toISOString(),
    log,
  };

  // The Auth0 refresh token of that build: removed unread, whatever else this launch finds.
  const accountFile = path.join(userData, ACCOUNT_FILE);
  try {
    const stats = await ops.entry(accountFile);
    if (stats && !stats.isDirectory()) await fs.rm(accountFile, { force: true });
  } catch (error) {
    log(`Store migration: account-file failed (${error?.code || 'error'}).`);
  }

  let record = await ops.readRecord();
  if (!record || PENDING.has(record.result)) record = await firstLaunch(context, record);

  const seen = rescan(record, await ops.parkable(), userData);
  if (seen.added)
    await ops.writeRecord(seen.record).catch(error => {
      log(`Store migration: record failed (${error?.code || 'error'}).`);
    });
  await relocateReportPaths(ops, { userData, store: local, log });
  return {
    result: record.result,
    store: local,
    // An adoption that resumed without its intent and could not tell the account still adopted one.
    adoptedFrom: record.result === 'adopted' ? record.from || UNKNOWN_PROFILE : null,
    notice: seen.notice,
  };
}

/** The first launch, or the one after a launch that stopped part-way (pending is its record). */
async function firstLaunch(context, pending) {
  const { ops, userData, local, adopting } = context;
  const adoptingStats = await ops.entry(adopting);
  if (adoptingStats) {
    // Something else in its place (a link or a file) is never moved or started on.
    if (!adoptingStats.isDirectory()) throw failure('adopting', { code: 'ENOTDIR' });
    return resumeAdopting(context, pending);
  }
  if (pending?.result === 'adopting') {
    // No workbench.adopting: either the last rename happened and the outcome was not written, or
    // nothing was moved (or all of it was put back) and this launch decides again.
    const kept = pending.keptAs && path.join(userData, pending.keptAs);
    if (
      !(await ops.accountHome(pending.from)).there &&
      (await ops.entry(local))?.isDirectory() &&
      (!kept || (await ops.entry(kept))?.isDirectory())
    )
      return recordAdopted(context, { from: pending.from, keptAs: pending.keptAs });
  }
  return decide(context, pending);
}

/** The table's first launch: none, adopt or park. */
async function decide(context, pending) {
  const { ops, local } = context;
  const stores = await ops.accountStores();
  if (!stores.length)
    return writeOutcome(context, { result: 'none', stores: [], signedOut: false });
  const marker = await ops.copyMarker();
  const localStats = await ops.entry(local);
  // An empty workbench holds no data: a launch whose fold-back failed may have made it.
  const noLocalData = !localStats || (localStats.isDirectory() && (await ops.isEmptyFolder(local)));
  const [only] = stores;
  let adopt = false;
  if (stores.length === 1 && !only.link) {
    if (marker?.account === only.id)
      adopt =
        noLocalData ||
        (localStats.isDirectory() && !(await ops.changedAfter(local, marker.copiedAt)));
    else adopt = !marker && noLocalData;
  }
  if (adopt) return adoptStore(context, { only, marker });
  return park(context, { stores: stores.map(store => store.relative), marker, pending });
}

/**
 * Renames the account store to workbench.adopting, workbench (if any) to its kept name, then
 * workbench.adopting to workbench. The intent is recorded first, so a launch that stops part-way is
 * finished by the next one with the same account and names.
 */
async function adoptStore(context, { only, marker }) {
  const { ops, userData, local, adopting, now, at } = context;
  const keptAs = (await ops.entry(local)) ? await ops.keptName(now()) : null;
  await ops.writeRecord({
    version: RECORD_VERSION,
    result: 'adopting',
    from: only.id,
    copiedAt: Number.isFinite(marker?.copiedAt) ? new Date(marker.copiedAt).toISOString() : null,
    keptAs,
    at: at(),
    stores: [],
    notified: {},
    signedOut: false,
  });
  try {
    await ops.rename(only.folder, adopting);
    if (keptAs) await ops.rename(local, path.join(userData, keptAs));
    await ops.rename(adopting, local);
  } catch (error) {
    await undoAdopting(context, { home: only.folder, kept: keptAs });
    throw error;
  }
  return recordAdopted(context, { from: only.id, keptAs });
}

/**
 * Puts back what a failed adoption moved in this launch, as far as it can. With workbench in place
 * (never moved, or moved back) the account store goes home too: the Workbench runs on workbench, and
 * the next launch decides again, so work saved meanwhile is never renamed away unchecked. With no
 * workbench, the account store stays as workbench.adopting and the Workbench runs on it, so the
 * person sees their reports; the next launch makes it workbench. An empty workbench that was kept
 * aside stays aside, as if there had been none: put back, it would open the Workbench on nothing
 * while the reports wait, and anything saved there would park the only store with data. Never throws.
 */
async function undoAdopting(context, { home, kept }) {
  const { ops, userData, local, adopting, log } = context;
  try {
    const keptFolder = kept && path.join(userData, kept);
    if (keptFolder && !(await ops.entry(local)) && (await ops.entry(keptFolder))) {
      const emptyAside =
        Boolean((await ops.entry(adopting))?.isDirectory()) &&
        Boolean((await ops.entry(keptFolder))?.isDirectory()) &&
        (await ops.isEmptyFolder(keptFolder));
      if (!emptyAside) await ops.rename(keptFolder, local);
    }
    if (home && (await ops.entry(local)) && (await ops.entry(adopting)) && !(await ops.entry(home)))
      await ops.rename(adopting, home);
  } catch (error) {
    log(`Store migration: undo failed (${error?.code || 'error'}).`);
  }
}

/**
 * workbench.adopting is there: a launch stopped between the renames, or could not put it back. It
 * becomes workbench, after workbench (if any) is kept under a new name, but only when that workbench
 * is empty or provably unchanged since the copy. Otherwise a launch ran on it meanwhile: the account
 * store goes back to its account folder and is parked.
 */
async function resumeAdopting(context, pending) {
  const { ops, local } = context;
  const intent = pending?.result === 'adopting' ? pending : null;
  // Without the intent the account is the one account folder left without a store.
  const from = intent ? intent.from : await emptiedAccount(ops);
  let copiedAt = intent?.copiedAt ? Date.parse(intent.copiedAt) : null;
  if (!intent) {
    const marker = await ops.copyMarker();
    if (from && marker?.account === from) copiedAt = marker.copiedAt;
  }
  const localStats = await ops.entry(local);
  if (localStats) {
    const unused =
      localStats.isDirectory() &&
      ((await ops.isEmptyFolder(local)) ||
        (copiedAt !== null && !(await ops.changedAfter(local, copiedAt))));
    if (!unused) return putBack(context, { from, pending });
  }
  return completeAdoption(context, { from, plannedKept: intent?.keptAs ?? null });
}

/** The last renames of an adoption that resumed: workbench (if any) kept, then the store moved in. */
async function completeAdoption(context, { from, plannedKept }) {
  const { ops, userData, local, adopting, now } = context;
  let keptAs = null;
  let moved = false;
  if (await ops.entry(local)) {
    keptAs =
      plannedKept && !(await ops.entry(path.join(userData, plannedKept)))
        ? plannedKept
        : await ops.keptName(now());
    await ops.rename(local, path.join(userData, keptAs));
    moved = true;
  } else if (plannedKept && (await ops.entry(path.join(userData, plannedKept)))?.isDirectory())
    // An earlier launch kept it already.
    keptAs = plannedKept;
  try {
    await ops.rename(adopting, local);
  } catch (error) {
    if (moved) {
      const home = from && (await ops.accountHome(from));
      await undoAdopting(context, { home: home?.real ? home.folder : null, kept: keptAs });
    }
    throw error;
  }
  return recordAdopted(context, { from, keptAs });
}

/**
 * workbench was used while workbench.adopting waited: the account store goes back to its account
 * folder and the launch decides again, which parks it. With nowhere to go back to, it is parked as
 * workbench.adopting.
 */
async function putBack(context, { from, pending }) {
  const { ops, adopting } = context;
  const home = from ? await ops.accountHome(from) : null;
  if (home?.real && !home.there) {
    await ops.rename(adopting, home.folder);
    return decide(context, pending);
  }
  const stores = (await ops.parkable()).map(store => store.relative);
  return park(context, { stores, marker: await ops.copyMarker(), pending });
}

/**
 * Parks the stores: workbench stays the store. When a copy was made, workbench's team library
 * sign-in is cleared, and 'parking' is recorded first so a launch that stops after clearing it still
 * tells the person to sign in again.
 */
async function park(context, { stores, marker, pending }) {
  const { ops, local, log, at } = context;
  let signedOut = false;
  if (marker && (await ops.entry(local))?.isDirectory()) {
    let present = false;
    try {
      present = await ops.tried(async () => hasStoredSession(local));
    } catch (error) {
      log(`Store migration: sign-out failed (${error?.code || 'error'}).`);
    }
    if (present) {
      await ops.writeRecord({
        version: RECORD_VERSION,
        result: 'parking',
        at: at(),
        stores,
        notified: {},
        signedOut: true,
      });
      signedOut = await ops.forgetSignIn(local);
    } else signedOut = pending?.result === 'parking' && pending.signedOut;
  }
  return writeOutcome(context, { result: 'parked', stores, signedOut });
}

async function recordAdopted(context, { from, keptAs }) {
  // Any account store still here (an older build made one meanwhile) is parked.
  const remaining = await context.ops.accountStores();
  return writeOutcome(context, {
    result: 'adopted',
    from,
    keptAs,
    stores: remaining.map(store => store.relative),
    signedOut: false,
  });
}

/** Writes the outcome, the record's last state. */
async function writeOutcome(context, { result, from, keptAs, stores, signedOut }) {
  const record = {
    version: RECORD_VERSION,
    result,
    ...(result === 'adopted' ? { from: from ?? null, keptAs: keptAs ?? null } : {}),
    at: context.at(),
    stores,
    notified: {},
    signedOut,
  };
  await context.ops.writeRecord(record);
  return validRecord(record);
}

/** The id of the one accounts/<id> folder that has no workbench folder, or null. */
async function emptiedAccount(ops) {
  const withStore = new Set((await ops.accountStores()).map(store => store.id));
  const found = (await ops.accountIds()).filter(id => !withStore.has(id));
  return found.length === 1 ? found[0] : null;
}

function safeLog(log) {
  return line => {
    try {
      log?.(line);
    } catch {
      /* Logging is best effort. */
    }
  };
}

/**
 * The answer when a step failed. The store is workbench, or workbench.adopting when there is
 * certainly no workbench and it is a real folder (never a link or a file). Its saved paths are
 * pointed at it. Nothing is recorded. The notice:
 *
 * - After a finished first launch (a final record that can be read), what a launch that worked would
 *   say: only the stores not shown yet, or used again since, so a failure later on never brings back
 *   a notice the person has answered.
 * - Before it, or when the record cannot be read, every store it does not open, marked unfinished:
 *   the person is told where their reports are this time, and that the next launch tries again
 *   (which may still adopt them). It is not recorded as shown; the launch that decides says what it
 *   decided.
 *
 * Never rejects.
 */
async function errorAnswer(userData, { log, fs, wait, platform }) {
  const local = path.join(userData, STORE);
  const adopting = path.join(userData, ADOPTING);
  try {
    const ops = operations({ userData, fs, wait, log, platform });
    // undefined: could not tell.
    const look = file => ops.entry(file).catch(() => undefined);
    const store =
      (await look(local)) === null && (await look(adopting))?.isDirectory() ? adopting : local;
    await relocateReportPaths(ops, { userData, store, log });
    const stores = (await ops.parkable().catch(() => [])).filter(found => found.folder !== store);
    // undefined: the record is there but cannot be read, or is not valid.
    const record = await ops.readRecord().catch(() => undefined);
    let notice = null;
    if (record && !PENDING.has(record.result)) notice = rescan(record, stores, userData).notice;
    else if (stores.length)
      notice = { folders: stores.map(found => found.folder), signedOut: false, unfinished: true };
    const adoptedFrom = await adoptedOf(ops, { store, adopting, record });
    return { result: 'error', store, adoptedFrom, notice };
  } catch {
    return { result: 'error', store: local, adoptedFrom: null, notice: null };
  }
}

/**
 * Whose account store an error answer's store is, as far as this launch can tell: the team
 * library's sharing rule must hold on the launch that runs on it too. workbench.adopting is always
 * an account store: the one the intent names, or one whose id is not known (UNKNOWN_PROFILE, which
 * only restricts). workbench is one when the record says it was adopted, or when an intent's renames
 * all happened and only its outcome could not be written (workbench.adopting is gone and the account
 * folder holds no store); when that cannot be looked at, it counts as that account's, which also
 * only restricts. Otherwise null: without a readable record this launch cannot tell, and the
 * session's people file keeps what an earlier launch said. Never rejects.
 */
async function adoptedOf(ops, { store, adopting, record }) {
  if (store === adopting) return record?.result === 'adopting' ? record.from : UNKNOWN_PROFILE;
  if (record?.result === 'adopted') return record.from || UNKNOWN_PROFILE;
  if (record?.result !== 'adopting') return null;
  try {
    const renamed = !(await ops.entry(adopting)) && !(await ops.accountHome(record.from)).there;
    return renamed ? record.from : null;
  } catch {
    return record.from;
  }
}

async function migrateDesktopStores(
  userData,
  {
    log,
    now = Date.now,
    fs = require('node:fs').promises,
    wait = pause,
    platform = process.platform,
  } = {},
) {
  const say = safeLog(log);
  try {
    return await migrate(userData, { log: say, now, fs, wait, platform });
  } catch (error) {
    say(`Store migration: ${error?.kind || 'step'} failed (${error?.code || 'error'}).`);
    return errorAnswer(userData, { log: say, fs, wait, platform });
  }
}

async function markNoticeShown(
  userData,
  folders,
  {
    log,
    now = Date.now,
    fs = require('node:fs').promises,
    wait = pause,
    platform = process.platform,
  } = {},
) {
  const say = safeLog(log);
  try {
    const ops = operations({ userData, fs, wait, log: say, platform });
    const record = await ops.readRecord();
    if (!record || PENDING.has(record.result)) return false;
    // A store whose time is ahead of the clock (saved while it ran fast) counts as shown at that
    // time; otherwise the notice would come back at every launch until the clock caught up.
    const changed = new Map(
      (await ops.parkable().catch(() => [])).map(store => [store.relative, store.changedAt]),
    );
    const notified = { ...record.notified };
    for (const folder of folders || []) {
      const relative = relativeOf(userData, folder);
      if (!relative || !record.stores.includes(relative)) continue;
      const shown = Math.min(Math.ceil(Math.max(now(), changed.get(relative) ?? 0)), LATEST_MS);
      notified[relative] = new Date(shown).toISOString();
    }
    await ops.writeRecord({ ...record, notified });
    return true;
  } catch (error) {
    say(`Store migration: notice failed (${error?.code || 'error'}).`);
    return false;
  }
}

/**
 * Whether userData holds what the 18 December build left: an accounts folder, or workbench.adopting
 * from a fold-back that has not finished. A run from a source checkout uses the installed app's
 * userData folder (both are named after package.json), so main.cjs folds back there too. Never throws.
 */
function olderStoresPresent(userData) {
  const { lstatSync } = require('node:fs');
  return [ACCOUNTS, ADOPTING].some(name => {
    try {
      lstatSync(path.join(userData, name));
      return true;
    } catch {
      return false;
    }
  });
}

module.exports = {
  migrateDesktopStores,
  markNoticeShown,
  olderStoresPresent,
  RECORD_FILE,
  stamp,
};

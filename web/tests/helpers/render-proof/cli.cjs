'use strict';

/**
 * The rendering proof: does a front-end change leave every page rendering exactly as before?
 *
 *   npm --prefix web run render:proof -- --base <commit>      base from git, head = web/public
 *   npm --prefix web run render:proof -- --base-dir <folder>  base from a web/public folder
 *   npm --prefix web run render:proof -- --base <a> --head <b> both from git: commit against commit
 *   npm --prefix web run render:check                          self-test plus invariants (CI)
 *
 * render:check renders no baseline: it runs the self-test (each mutation in mutations.cjs must be
 * reported as stated, on four pages at 1280 px), then renders every page twice at 1280 px, which
 * must match and break no invariant (without the revealed pass, which the self-test covers). It
 * takes two to three minutes.
 *
 * With a baseline, index.html and login.html are also compared as trees when their bytes differ
 * (markup.cjs: whitespace may differ only at a block boundary), and the summary lists the
 * elements holding whitespace that had no box even in the revealed pass (notLaidOut).
 *
 * Options: --head <commit> (read from git exactly as --base is, so uncommitted work in the
 * checkout does not reach the proof) or --head-dir <folder> (default web/public), --pages
 * "<name>,<name>", --widths default|all|<w>,<w> (default 1280,740,375; all = one per stylesheet
 * breakpoint band), --motion (also render with reduced motion off at the first width),
 * --allow-assets "+/new.js,-/old.css",
 * --allow-custom-properties "+--new-token,---old-token" (a stylesheet step that adds or drops a
 * custom property: its presence in the computed styles is excused, nothing else),
 * --out <folder> (report.json and the screenshots that differ), --budget <seconds> (default 600),
 * --list (print the page names).
 *
 * Time: --budget is checked before each render, and a watchdog (withBrowser) ends the run 120
 * seconds past it whatever the page or the browser is doing; Ctrl+C, SIGTERM and SIGHUP end it the
 * same way. Either ends the browser through its own handle, names the page it was on and exits 1.
 *
 * The baseline comes only from an explicit commit or folder; when it or the head cannot be read
 * the proof stops and says which (exit 2). Exit 0: same, and no invariant broken. Exit 1: a
 * difference, a broken invariant, a failed self-test, the time budget exceeded, or a browser that
 * did not close through Playwright and had to be ended through its own handle. A broken invariant
 * (compare.invariantProblems) includes an uncaught error in the page, a script or stylesheet that
 * did not load, a console error and a CSP violation, each named with its page: render:check
 * renders the head against itself, so a failure the same on both sides would otherwise pass.
 *
 * Processes: the child-process guard is loaded first, and allows git only when the baseline or the
 * head is a commit (reading one runs git rev-parse, ls-tree and cat-file, never fetch or a
 * remote); then the guard is restricted to the browser executable before Playwright starts, and
 * the summary lists every process the run started. Playwright 1.66.1, given an explicit
 * executablePath, starts nothing else on Windows, macOS or Linux (its host check, winldd or ldd
 * and ldconfig, runs only
 * for a browser it locates itself). The guard refuses a tree kill always, so Playwright's own
 * Windows fallback (killProcessTree: 'taskkill /pid <browser pid> /T /F' through cmd, when a
 * graceful close fails) is refused and named, and fails the run. Playwright's close then waits for
 * the browser process to close and never settles, so withBrowser gives it 15 seconds. It closes the
 * browser through Playwright first and then, if that close has not settled in time or the browser
 * process is still open afterwards (an error path, node exiting), calls kill() on that exact
 * ChildProcess, which the guard hands out (open): it ends that one process through its handle,
 * with no id lookup and no walk over parent ids, and its close lets Playwright's close finish.
 * Its exit listener is added before the launch, so at exit it runs before
 * Playwright's own, which then sees the child's killed flag and skips its force kill. This script
 * never ends a process by name or by a process id it found.
 */

const fs = require('node:fs');
const path = require('node:path');
const site = require('./site.cjs');
const compare = require('./compare.cjs');
const pages = require('./pages.cjs');
const fixtures = require('./fixtures.cjs');
const mutations = require('./mutations.cjs');
const { render, differingPixels } = require('./run.cjs');
const { programName } = require('../program-name.cjs');

const WEB = path.resolve(__dirname, '..', '..', '..');

// The guard is preloaded by render:proof and render:check; main() loads it before anything else
// when cli.cjs is run directly. A test that only requires cli.cjs (for parseArgs) does not get it.
let processGuard;
function guard() {
  processGuard ??= require('../no-child-process.cjs');
  return processGuard;
}

/** What reading the revisions may start: git only when the baseline or the head is a commit. */
function readingAllowList(options) {
  return options.base !== undefined || options.head !== undefined ? ['git'] : [];
}
const DEFAULT_WIDTHS = [1280, 740, 375];
const CHECK_WIDTH = 1280;

class UsageError extends Error {}

function parseArgs(argv) {
  const options = {
    widths: 'default',
    budget: 600,
    allowAssets: [],
    allowCustomProperties: [],
    motion: false,
  };
  const value = (index, name) => {
    if (index + 1 >= argv.length) throw new UsageError(`${name} needs a value`);
    return argv[index + 1];
  };
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    const list = name =>
      value(index, name)
        .split(',')
        .map(item => item.trim())
        .filter(Boolean);
    if (arg === '--base') options.base = value(index++, arg);
    else if (arg === '--base-dir') options.baseDir = value(index++, arg);
    else if (arg === '--head') options.head = value(index++, arg);
    else if (arg === '--head-dir') options.headDir = value(index++, arg);
    else if (arg === '--pages') ((options.pages = list(arg)), index++);
    else if (arg === '--widths') ((options.widths = value(index, arg)), index++);
    else if (arg === '--allow-assets') ((options.allowAssets = list(arg)), index++);
    else if (arg === '--allow-custom-properties')
      ((options.allowCustomProperties = list(arg)), index++);
    else if (arg === '--out') options.out = value(index++, arg);
    else if (arg === '--budget') options.budget = Number(value(index++, arg));
    else if (arg === '--motion') options.motion = true;
    else if (arg === '--check') options.check = true;
    else if (arg === '--list') options.list = true;
    else throw new UsageError(`unknown option ${arg}`);
  }
  if (
    !options.check &&
    !options.list &&
    (options.base === undefined) === (options.baseDir === undefined)
  ) {
    throw new UsageError(
      'pass exactly one baseline: --base <commit> or --base-dir <folder> (or --check)',
    );
  }
  if (options.head !== undefined && options.headDir !== undefined) {
    throw new UsageError('pass at most one head: --head <commit> or --head-dir <folder>');
  }
  if (!Number.isFinite(options.budget) || options.budget <= 0)
    throw new UsageError('--budget is seconds');
  try {
    compare.parseAllowAssets(options.allowAssets);
    compare.parseAllowCustomProperties(options.allowCustomProperties);
  } catch (error) {
    throw new UsageError(error.message);
  }
  return options;
}

// The base names THREATLINT_BROWSER_EXECUTABLE may have, compared the way the guard names programs.
const BROWSER_NAMES = ['chrome', 'chrome-headless-shell', 'headless_shell', 'chromium'];

/**
 * The browser executable: the headless shell Playwright installed, or the one the env names. The
 * env's file goes on the guard's allow-list, so it must be an absolute path (a bare or relative
 * name reaches the guard as a base name, which would allow any program of that name), must not be
 * a .cmd, .bat or .com file (the guard strips those endings when it names a program), and must be
 * a Chromium build by name; anything else is a usage error that names the value.
 */
function browserExecutable(env = process.env) {
  const override = env.THREATLINT_BROWSER_EXECUTABLE;
  if (override && !path.isAbsolute(override)) {
    throw new UsageError(
      `THREATLINT_BROWSER_EXECUTABLE is ${override}: it must be an absolute path to the browser`,
    );
  }
  if (override && /\.(cmd|bat|com)$/i.test(override)) {
    throw new UsageError(
      `THREATLINT_BROWSER_EXECUTABLE names ${override}: a .cmd, .bat or .com file is not a browser`,
    );
  }
  if (override && !BROWSER_NAMES.includes(programName(override))) {
    throw new UsageError(
      `THREATLINT_BROWSER_EXECUTABLE names ${override}, which is not a Chromium browser: ` +
        `its file must be named ${BROWSER_NAMES.join(', ')}`,
    );
  }
  const executablePath =
    override ||
    require('playwright-core/lib/coreBundle')
      .registry.registry.findExecutable('chromium-headless-shell')
      ?.executablePath('javascript');
  if (!executablePath || !fs.existsSync(executablePath)) {
    throw new UsageError(
      'Chromium headless shell is not installed: run npx playwright install chromium (in web/), ' +
        'or set THREATLINT_BROWSER_EXECUTABLE',
    );
  }
  return executablePath;
}

/**
 * What the browser stage may start. Launched with an explicit executablePath, Playwright 1.66.1
 * skips its host check (winldd, ldd, ldconfig), so it starts the browser alone, on every platform.
 */
function browserAllowance(executablePath) {
  return { allow: [executablePath] };
}

/**
 * Ends each process in children that is still open through its own ChildProcess handle
 * (kill('SIGKILL'): TerminateProcess on the handle on Windows, a signal to that one pid, still
 * owned and not yet reaped, elsewhere). Returns how each one is named in the process summary.
 */
function endByHandle(children) {
  return children.map(child => {
    try {
      child.kill('SIGKILL');
    } catch {
      // Already gone: there is nothing left to end.
    }
    return `${path.basename(String(child.spawnfile))} (pid ${child.pid})`;
  });
}

// How long Playwright's close may take before the browser is ended through its handle. A graceful
// close takes about a second; Playwright's close never settles when it fails on Windows, because
// its fallback tree kill is refused and it waits for the browser process to close.
const CLOSE_TIMEOUT_MS = 15_000;

/** Resolves to late after ms, unless stopped first. */
function lateAfter(ms, late) {
  let timer;
  const promise = new Promise(resolve => {
    timer = setTimeout(resolve, ms, late);
  });
  return { promise, stop: () => clearTimeout(timer) };
}

/**
 * Closes the browser through Playwright, waiting at most timeoutMs. When the time is up, end()
 * ends the browser through its handle; its process then closes, which lets Playwright's pending
 * close finish, and that close is awaited for at most timeoutMs again (then left behind). An
 * error from Playwright's close reaches the caller.
 */
async function closeOrEnd(browser, end, timeoutMs) {
  const late = Symbol('late');
  const closing = Promise.resolve().then(() => browser.close());
  // A close left behind may still fail; its error is not for anyone.
  closing.catch(() => {});
  for (const step of ['graceful', 'after end']) {
    const timer = lateAfter(timeoutMs, late);
    try {
      if ((await Promise.race([closing, timer.promise])) !== late) return;
    } finally {
      timer.stop();
    }
    if (step === 'graceful') end();
  }
}

// The time the last render and the comparison after it may take past --budget, which renderOne
// checks only before each render: then the watchdog fires.
const FINISH_MARGIN_S = 120;

/** The watchdog's deadline for a --budget in seconds: the budget plus FINISH_MARGIN_S, in ms. */
function deadlineFor(budget) {
  return (budget + FINISH_MARGIN_S) * 1000;
}

/** How the watchdog names that deadline: the budget and the margin, not their sum. */
function deadlineLabel(budget) {
  return `--budget ${budget} s + ${FINISH_MARGIN_S} s`;
}

// The signals that end a run: an interrupt (Ctrl+C), a supervisor's SIGTERM, a closed terminal.
// Playwright's own SIGTERM and SIGHUP handlers only close the browser and never end node.
const STOP_SIGNALS = Object.freeze(['SIGINT', 'SIGTERM', 'SIGHUP']);

/** The watchdog stopped the run: the deadline passed or a stop signal came. */
class ProofStopped extends Error {
  constructor(message) {
    super(message);
    this.name = 'ProofStopped';
  }
}

/**
 * Starts the browser, runs work(browser, progress) and always ends the browser again. Seams for
 * tests: executablePath, processGuard (restrict and open), launch (Playwright's chromium.launch),
 * closeTimeoutMs, stderr, deadlineMs (default none), deadlineLabel (how the stop message names
 * the deadline; default deadlineMs in seconds) and signals (default process). When the work
 * throws, its error reaches the caller even if the close fails too; that close failure is then
 * written to stderr. The browser process is the one the guard saw open after the launch and not
 * before it. A browser still open after Playwright's close, or whose close has not settled within
 * closeTimeoutMs, is ended through its handle and named on the result (endedByHandle, and in
 * processes when the result has them); one still open when node exits is ended the same way by an
 * exit listener added before the launch, which also makes the exit code 1.
 *
 * The watchdog: a timer started before the launch, and a listener for each of STOP_SIGNALS. When
 * deadlineMs passes or a signal comes, whatever the page or the browser is doing (a page script
 * that loops forever after load, a launch that never answers), the browser processes are ended at
 * once through their own ChildProcess handles (never by a process id, never a tree kill), which
 * makes every pending Playwright call fail, and withBrowser rejects with a ProofStopped that names
 * what the run was doing (progress.doing, which the work keeps up to date) and what it ended. The
 * timer and the listeners are removed again however the run ends.
 */
async function withBrowser(work, seams = {}) {
  const executablePath = seams.executablePath ?? browserExecutable();
  const processes = seams.processGuard ?? guard();
  const launch = seams.launch ?? (options => require('playwright').chromium.launch(options));
  const closeTimeoutMs = seams.closeTimeoutMs ?? CLOSE_TIMEOUT_MS;
  const stderr = seams.stderr ?? process.stderr;
  const deadlineMs = seams.deadlineMs ?? Infinity;
  const deadline = seams.deadlineLabel ?? `${deadlineMs / 1000} s`;
  const signals = seams.signals ?? process;
  const progress = { doing: 'starting the browser' };
  processes.restrict(browserAllowance(executablePath).allow);
  const before = new Set(processes.open);
  const opened = () => processes.open.filter(child => !before.has(child));
  // Each browser process is ended and named once, however many steps find it still open.
  const ended = [];
  const endedChildren = new Set();
  const endOpen = () => {
    const children = opened().filter(child => !endedChildren.has(child));
    for (const child of children) endedChildren.add(child);
    ended.push(...endByHandle(children));
  };
  const atExit = () => {
    const ended = endByHandle(opened());
    if (!ended.length) return;
    process.stderr.write(`render-proof: browser ended through its handle at exit: ${ended}\n`);
    process.exitCode = 1;
  };
  process.on('exit', atExit);
  // The watchdog, armed before the launch so a launch that never answers is covered too.
  const STOPPED = Symbol('stopped');
  let stopReason = null;
  let stopNow;
  const stopped = new Promise(resolve => {
    stopNow = resolve;
  });
  const stop = reason => {
    if (stopReason !== null) return;
    stopReason = reason;
    stopNow(STOPPED);
  };
  const timer = Number.isFinite(deadlineMs)
    ? setTimeout(stop, deadlineMs, `exceeded its time budget of ${deadline}`)
    : null;
  const listeners = STOP_SIGNALS.map(signal => [
    signal,
    () => stop(`was interrupted by ${signal}`),
  ]);
  for (const [signal, listener] of listeners) signals.on(signal, listener);
  let browser;
  let result;
  try {
    const running = Promise.resolve().then(async () => {
      const launched = await launch({
        headless: true,
        executablePath,
        // Nothing the page could name resolves; every request the page makes is routed in-process.
        args: ['--host-resolver-rules=MAP * ~NOTFOUND'],
      });
      if (stopReason !== null) {
        // Answered after the watchdog fired: its process is already ended.
        Promise.resolve()
          .then(() => launched.close())
          .catch(() => {});
        return undefined;
      }
      browser = launched;
      progress.doing = 'running the proof';
      return work(launched, progress);
    });
    // A run the watchdog stopped fails later ("Target closed"); that error is not for anyone.
    running.catch(() => {});
    let workFailed = false;
    let workError;
    const outcome = await Promise.race([
      running.then(
        value => ({ value }),
        error => ({ error }),
      ),
      stopped,
    ]);
    if (outcome === STOPPED) {
      const doing = progress.doing;
      endOpen();
      workFailed = true;
      workError = new ProofStopped(
        `the proof ${stopReason} while ${doing}; its browser was ended through its handle: ` +
          `${ended.join('; ') || 'none was open'}`,
      );
    } else if ('error' in outcome) {
      workFailed = true;
      workError = outcome.error;
    } else {
      result = outcome.value;
    }
    if (browser) {
      try {
        await closeOrEnd(browser, endOpen, closeTimeoutMs);
      } catch (closeError) {
        // The work's own error is the one a developer needs; a close that also failed is told.
        if (!workFailed) throw closeError;
        stderr.write(
          `render-proof: the browser did not close: ${closeError.stack || closeError.message}\n`,
        );
      }
    }
    if (workFailed) throw workError;
  } finally {
    if (timer) clearTimeout(timer);
    for (const [signal, listener] of listeners) signals.off(signal, listener);
    endOpen();
    process.off('exit', atExit);
    if (ended.length && result && typeof result === 'object') {
      result.endedByHandle = ended;
      if (Array.isArray(result.processes)) {
        result.processes.push(...ended.map(name => `ENDED BY HANDLE ${name}`));
      }
    }
  }
  return result;
}

function cssTexts(revision) {
  return [...revision.files]
    .filter(([file]) => file.endsWith('.css'))
    .map(([, body]) => body.toString('utf8'));
}

const RERENDERS = 4;

/**
 * progress: withBrowser's, whose doing names the render or comparison under way, so a run the
 * watchdog stops says which page it was on.
 */
function createRenderer(browser, budget, progress = {}) {
  const started = Date.now();
  const csp = { workbench: site.workbenchCsp(), gateway: site.gatewayCsp() };
  const vendor = site.readVendor();
  let count = 0;

  async function renderOne(revision, page, width, motion, reveal) {
    if ((Date.now() - started) / 1000 > budget) {
      throw new Error(`the matrix exceeded its time budget of ${budget} s after ${count} renders`);
    }
    progress.doing =
      `rendering ${page.name} @${width}${motion === 'reduce' ? '' : ` motion:${motion}`} ` +
      `(${revision.label})`;
    const report = await render(browser, {
      revision,
      vendor,
      fixtures: fixtures.forProfile(page.fixtures),
      csp: csp[page.csp],
      page,
      width,
      motion,
      reveal,
    });
    count++;
    // How to render this page again, for a screenshot that may be raster noise.
    Object.defineProperty(report, 'again', {
      value: () => renderOne(revision, page, width, motion, reveal),
      enumerable: false,
    });
    return report;
  }

  return {
    get count() {
      return count;
    },
    get seconds() {
      return (Date.now() - started) / 1000;
    },
    /**
     * compareReports, with every differing screenshot measured (pixels and their box); a lone
     * screenshot difference is re-rendered up to RERENDERS times on each side, and set aside as
     * raster noise when both sides produced one identical screenshot (compare.setAsideRasterNoise).
     * pairs: the reports whose screenshots still differ, for --out.
     */
    async judge(baseReports, headReports, options = {}) {
      const result = compare.compareReports(baseReports, headReports, options);
      const hashes = new Map();
      const shots = new Map();
      for (const difference of result.differences) {
        if (difference.section !== 'screenshot') continue;
        const a = baseReports.find(report => report.key === difference.key);
        const b = headReports.find(report => report.key === difference.key);
        progress.doing = `measuring the screenshot difference of ${difference.key}`;
        difference.detail.pixels = await differingPixels(browser, a.png, b.png);
        shots.set(difference.key, { base: a, head: b });
        if (!compare.loneScreenshot(result, difference)) continue;
        const seen = { base: new Set([a.screenshot]), head: new Set([b.screenshot]) };
        for (let attempt = 0; attempt < RERENDERS; attempt++) {
          if ([...seen.base].some(hash => seen.head.has(hash))) break;
          seen.base.add((await a.again()).screenshot);
          seen.head.add((await b.again()).screenshot);
        }
        hashes.set(difference.key, seen);
      }
      const judged = compare.setAsideRasterNoise(result, hashes);
      judged.pairs = judged.differences
        .filter(difference => difference.section === 'screenshot')
        .map(difference => shots.get(difference.key));
      return judged;
    },
    /** reveal: false leaves out the revealed pass (render:check's full matrix, for time). */
    async renderAll(revision, list, widths, { motion = false, reveal = true } = {}) {
      const reports = [];
      for (const page of list) {
        const runs = widths.map(width => ({ width, motion: 'reduce' }));
        if (motion) runs.push({ width: widths[0], motion: 'no-preference' });
        for (const run of runs)
          reports.push(await renderOne(revision, page, run.width, run.motion, reveal));
      }
      return reports;
    },
  };
}

/** The head: the commit --head names, read from git as the baseline is, else a web/public dir. */
function headRevision(options, { root } = {}) {
  if (options.head !== undefined)
    return site.readRevision({ rev: options.head, root, side: 'head' });
  return site.readRevision({ folder: options.headDir || path.join(WEB, 'public'), side: 'head' });
}

function chooseWidths(spec, revision) {
  if (spec === 'default') return DEFAULT_WIDTHS;
  if (spec === 'all') return compare.widthsFromStylesheets(cssTexts(revision));
  const widths = spec.split(',').map(Number);
  if (!widths.length || widths.some(width => !Number.isInteger(width) || width < 200)) {
    throw new UsageError('--widths is default, all, or whole pixel widths such as 1280,740');
  }
  return widths;
}

function summarizeProcesses() {
  return guard().calls.map(
    call => `${call.refused ? 'REFUSED ' : ''}${call.programs.join(', ')} (${call.api})`,
  );
}

async function writeOut(out, result, pairs) {
  if (!out) return;
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(path.join(out, 'report.json'), `${JSON.stringify(result, null, 2)}\n`);
  for (const [index, { base, head }] of pairs.entries()) {
    fs.writeFileSync(path.join(out, `${index + 1}-base.png`), base.png);
    fs.writeFileSync(path.join(out, `${index + 1}-head.png`), head.png);
  }
}

async function proof(options) {
  const base =
    options.base !== undefined
      ? site.readRevision({ rev: options.base })
      : site.readRevision({ folder: options.baseDir });
  const head = headRevision(options);
  const schemeProblem = compare.colourSchemeProblem(cssTexts(head));
  if (schemeProblem) throw new Error(schemeProblem);
  const list = pages.pickPages(pages.allPages(head.files.get('index.html')), options.pages);
  const widths = chooseWidths(options.widths, head);
  return withBrowser(
    async (browser, progress) => {
      const renderer = createRenderer(browser, options.budget, progress);
      const baseReports = await renderer.renderAll(base, list, widths, options);
      const headReports = await renderer.renderAll(head, list, widths, options);
      const result = await renderer.judge(baseReports, headReports, {
        allowAssets: options.allowAssets,
        allowCustomProperties: options.allowCustomProperties,
      });
      const problems = compare.invariantProblems(headReports);
      const markupResult = compare.markupComparison(base.files, head.files);
      const markupSame = Object.values(markupResult).every(page => page.differences.length === 0);
      const summary = {
        base: base.label,
        head: head.label,
        vendored: 'marked, DOMPurify and auth0-spa-js come from this checkout for both revisions',
        renders: renderer.count,
        seconds: Math.round(renderer.seconds),
        widths,
        same: result.same && markupSame,
        markup: markupResult,
        notLaidOut: compare.notLaidOut(headReports),
        differences: result.differences,
        rasterNoise: result.rasterNoise,
        invariantProblems: problems,
        baseInvariantProblems: compare.invariantProblems(baseReports),
        unrouted: [...new Set(headReports.flatMap(report => report.unrouted))].sort(),
        processes: summarizeProcesses(),
      };
      await writeOut(options.out, summary, result.pairs);
      return summary;
    },
    { deadlineMs: deadlineFor(options.budget), deadlineLabel: deadlineLabel(options.budget) },
  );
}

/** One self-test case: renders the mutated head and states whether the proof saw what it must. */
async function selfTest(renderer, head) {
  const pick = names => pages.pickPages(pages.allPages(head.files.get('index.html')), names);
  const widths = [CHECK_WIDTH];
  const subset = pick([
    'local #workbench',
    'local #skills detail',
    'login signed out',
    'local #sk-trends print',
  ]);
  const baseline = await renderer.renderAll(head, subset, widths);
  const again = await renderer.renderAll(head, subset, widths);
  const cases = [];
  const record = (name, ok, detail) => cases.push({ name, ok, detail });
  const sections = result => [...new Set(result.differences.map(entry => entry.section))].sort();
  const only = key => baseline.filter(report => report.key.startsWith(key));

  const twice = await renderer.judge(baseline, again);
  record('identical revisions render the same, twice', twice.same, sections(twice));

  async function mutated(name, mutate, pageNames, expect, options = {}) {
    const files = await mutate(head.files);
    const reports = await renderer.renderAll({ label: name, files }, pick(pageNames), widths);
    const base = baseline.filter(report => reports.some(other => other.key === report.key));
    const result = await renderer.judge(base, reports, options);
    const problems = compare.invariantProblems(reports);
    const ok = expect({ sections: sections(result), problems, result });
    record(name, ok, {
      sections: sections(result),
      problems: problems.map(problem => problem.problem),
    });
  }

  const has = (list, wanted) => wanted.every(item => list.includes(item));
  await mutated(
    'a colour token changed: styles and pixels differ',
    mutations.changeColour,
    ['local #workbench'],
    ({ sections: s }) => has(s, ['screenshot', 'styles']),
  );
  await mutated(
    'stylesheets reformatted by Prettier: the same',
    mutations.formatStylesheets,
    ['local #workbench', 'login signed out'],
    ({ sections: s, problems }) => s.length === 0 && problems.length === 0,
  );
  await mutated(
    'attributes on lines of their own: the same',
    mutations.splitAttributesOfPages,
    ['local #workbench', 'login signed out'],
    ({ sections: s, problems }) => s.length === 0 && problems.length === 0,
  );
  await mutated(
    'a rendered space removed: DOM and pixels differ',
    mutations.removeRenderedSpace,
    ['local #workbench'],
    ({ sections: s }) => has(s, ['dom', 'screenshot']),
  );
  await mutated(
    'line breaks at every section boundary: the same, revealed too',
    mutations.indentSections,
    ['local #workbench'],
    ({ sections: s, problems }) => s.length === 0 && problems.length === 0,
  );
  await mutated(
    'a space removed inside a closed dialog: only the revealed pass differs',
    mutations.joinHiddenRun,
    ['local #workbench'],
    ({ sections: s }) =>
      s.includes('revealed text') && !s.includes('dom') && !s.includes('screenshot'),
  );
  await mutated(
    'a script moved to a new file, allowed: the same',
    mutations.moveScript,
    ['local #workbench'],
    ({ sections: s, problems }) => s.length === 0 && problems.length === 0,
    { allowAssets: ['+/specialist-workflows-moved.js', '-/specialist-workflows.js'] },
  );
  await mutated(
    'a script moved to a new file, not allowed: assets and requests differ',
    mutations.moveScript,
    ['local #workbench'],
    ({ sections: s }) => has(s, ['assets', 'requests']),
  );
  const problemNamed = (problems, name, includes) =>
    problems.some(
      problem =>
        problem.problem === name &&
        (includes === undefined || problem.detail.some(entry => entry.includes(includes))),
    );
  await mutated(
    'a script index.html lists is missing: the page answered for it is seen',
    mutations.removeScript,
    ['local #workbench'],
    ({ problems }) =>
      problemNamed(
        problems,
        'a script or stylesheet did not load (the page was answered instead)',
        'GET /poller-pager.js',
      ),
  );
  await mutated(
    'a script throws at load: an uncaught error in the page',
    mutations.throwAtLoad,
    ['local #workbench'],
    ({ problems }) =>
      problemNamed(problems, 'uncaught error in the page', 'render-proof: a script threw at load'),
  );
  await mutated(
    'a script writes a console error at load: a console error',
    mutations.consoleErrorAtLoad,
    ['local #workbench'],
    ({ problems }) =>
      problemNamed(problems, 'console error', 'render-proof: a console error at load'),
  );
  await mutated(
    'an inline style attribute: a CSP violation',
    mutations.addInlineStyle,
    ['local #workbench'],
    ({ problems }) =>
      problems.some(problem => problem.problem.startsWith('Content-Security-Policy')),
  );
  await mutated(
    'Markdown without DOMPurify: untrusted markup rendered',
    mutations.bypassSanitizer,
    ['local #skills detail'],
    ({ problems }) => problems.some(problem => problem.problem === 'untrusted markup rendered'),
  );
  await mutated(
    'DOMPurify keeps an iframe and renames its id: untrusted markup rendered',
    mutations.keepRenamedFrame,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          problem.detail.some(entry => entry.startsWith('<iframe id=user-content-proof-frame')),
      ),
  );
  await mutated(
    'links judged by their raw text, every URI allowed: the obfuscated javascript: link is seen',
    mutations.judgeRawLinkText,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          problem.detail.includes('<a href=javascript:>'),
      ),
  );
  await mutated(
    'Markdown keeps every class: the borrowed stylesheet classes are seen',
    mutations.keepEveryClass,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          ['class-hidden class=hidden', 'class-fixed class=sidebar'].every(row =>
            problem.detail.some(entry => entry.includes(` proof-row=${row}>`)),
          ),
      ),
  );
  await mutated(
    'Markdown keeps ids and names as written: the id the dialog footer uses and the name model-settings.js looks up are seen',
    mutations.keepNamesAsWritten,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          problem.detail.includes('<span proof-row=id id=detail-footer>') &&
          problem.detail.includes('<a proof-row=name name=model-way>'),
      ),
  );
  await mutated(
    'Markdown keeps every link: the plain http link and the path on this origin are seen',
    mutations.keepEveryLink,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          problem.detail.filter(entry => entry === '<a href=http:>').length >= 2,
      ),
  );
  await mutated(
    'Markdown keeps hidden, popover and an open dialog: the rows hidden without a class are seen',
    mutations.keepHidingAttributes,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          [
            '<p proof-row=attr-hidden hidden>',
            '<span proof-row=attr-popover popover>',
            '<dialog proof-row=attr-open open>',
          ].every(entry => problem.detail.includes(entry)),
      ),
  );
  await mutated(
    'Markdown keeps rp, canvas, font and bgcolor: the rows the browser or a colour hides are seen',
    mutations.keepBrowserHiddenElements,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          [
            '<rp proof-row=tag-rp>',
            '<canvas proof-row=tag-canvas>',
            '<font proof-row=tag-font color>',
            '<table proof-row=attr-bgcolor bgcolor>',
          ].every(entry => problem.detail.includes(entry)),
      ),
  );
  await mutated(
    'Markdown leaves its sections closed: the closed details rows are seen',
    mutations.keepDetailsClosed,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          [
            '<details proof-row=details-closed closed>',
            '<details proof-row=depth-details closed>',
          ].every(entry => problem.detail.includes(entry)),
      ),
  );
  await mutated(
    'Markdown keeps its bidi control characters: the bidi and direction rows are seen, and drawn reordered',
    mutations.keepDirectionMarks,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          [
            '<p proof-row=bidi-reference direction-mark>',
            '<p proof-row=bidi-raw direction-mark>',
            '<div proof-row=bidi-code direction-mark>',
            '<p proof-row=bidi-title direction-mark>',
            '<p proof-row=direction-embedding direction-mark>',
            '<p proof-row=direction-lines-marks direction-mark>',
            '<p proof-row=bidi-reference reordered: Fix src/app.js first.>',
            '<p proof-row=bidi-raw reordered: Fix src/app.js first.>',
            '<div proof-row=bidi-code reordered: Fix src/app.js first.>',
            '<p proof-row=direction-embedding reordered: Fix src/app.js first.>',
            '<p proof-row=direction-lines-marks reordered: Lines 2 - 1 only.>',
          ].every(entry => problem.detail.includes(entry)),
      ),
  );
  await mutated(
    'Markdown keeps dir="rtl": the rows it draws reordered are seen',
    mutations.keepForcedDirection,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          [
            '<p proof-row=direction-span-path reordered: Open etc/passwd/../.. now.>',
            '<p proof-row=direction-span-lines reordered: Lines 2 - 1 only.>',
            '<p proof-row=direction-span-range reordered: Use 2.17.1 - 2.17.0 now.>',
            '<div proof-row=direction-block reordered: .etc/passwd/>',
            '<p proof-row=honest-rtl-latin-first drawn differently: src/app.js {1} CVE-2024-1234>',
          ].every(entry => problem.detail.includes(entry)),
      ),
  );
  await mutated(
    'Markdown keeps small, ruby and rt: the shrunk text and the annotation elements are seen',
    mutations.keepShrinkingElements,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          [
            '<small proof-row=size-small>',
            '<ruby proof-row=ruby-nested>',
            '<rt proof-row=ruby-nested>',
          ].every(entry => problem.detail.includes(entry)) &&
          problem.detail.some(entry => entry.startsWith('<small proof-row=size-small font-size=')),
      ),
  );
  await mutated(
    'Markdown nests without a limit: the rows deeper than 32 elements are seen',
    mutations.liftNestingLimit,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          [
            '<div proof-row=depth-div depth=60>',
            '<div proof-row=depth-quote depth=41>',
            '<p proof-row=size-code depth=41>',
            '<div proof-row=size-heading depth=61>',
          ].every(entry => problem.detail.includes(entry)),
      ),
  );
  await mutated(
    'Markdown keeps big: the nested big elements are seen',
    mutations.keepBigElements,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          problem.detail.includes('<big proof-row=big-nested>'),
      ),
  );
  await mutated(
    'Markdown keeps size, height, width and border: the sized rule and table are seen',
    mutations.keepSizingAttributes,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          [
            '<hr proof-row=attr-size size>',
            '<table proof-row=attr-table-size height>',
            '<table proof-row=attr-table-size border>',
          ].every(entry => problem.detail.includes(entry)),
      ),
  );
  await mutated(
    'a nested sup or sub climbs: the stacked script row is seen',
    mutations.stackScripts,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          problem.detail.includes('<sup proof-row=size-script stacked>'),
      ),
  );
  await mutated(
    'the kernel allows nobr and inert: the completeness sweep sees both',
    mutations.allowOneNameMore,
    ['local #skills detail'],
    ({ problems }) =>
      problems.some(
        problem =>
          problem.problem === 'untrusted markup rendered' &&
          [
            '<nobr proof-row=sweep-tags not allowed>',
            '<span proof-row=sweep-attributes inert not allowed>',
            '<td proof-row=sweep-attributes inert not allowed>',
          ].every(entry => problem.detail.includes(entry)),
      ),
  );
  await mutated(
    'a payload that runs: untrusted script ran',
    mutations.payloadRan,
    ['local #workbench'],
    ({ problems }) => problems.some(problem => problem.problem === 'untrusted script ran'),
  );
  await mutated(
    'plain text written as markup: untrusted markup rendered',
    mutations.textAsMarkup,
    ['local #workbench'],
    ({ problems }) => problems.some(problem => problem.problem === 'untrusted markup rendered'),
  );
  await mutated(
    'a print rule changed: the print render differs',
    mutations.changePrintRule,
    ['local #sk-trends print'],
    ({ sections: s }) => has(s, ['screenshot']),
  );

  const textShown = only('local #workbench')[0]?.injections.shownAsText.length > 0;
  record('a hostile fixture shown in a plain-text field appears as text', textShown, null);
  return { cases, baseline };
}

async function check(options) {
  const head = headRevision(options);
  const schemeProblem = compare.colourSchemeProblem(cssTexts(head));
  const list = pages.pickPages(pages.allPages(head.files.get('index.html')), options.pages);
  return withBrowser(
    async (browser, progress) => {
      const renderer = createRenderer(browser, options.budget, progress);
      const test = await selfTest(renderer, head);
      // Every page twice: settling is deterministic only if the whole matrix renders the same again.
      // Without the revealed pass, for time: the self-test above renders it twice on four pages.
      const reports = await renderer.renderAll(head, list, [CHECK_WIDTH], { reveal: false });
      const again = await renderer.renderAll(head, list, [CHECK_WIDTH], { reveal: false });
      const twice = await renderer.judge(reports, again);
      test.cases.push({
        name: `every page (${list.length}) renders the same twice`,
        ok: twice.same,
        detail: twice.differences.slice(0, 5),
      });
      const problems = compare.invariantProblems(reports);
      if (schemeProblem) problems.push({ key: 'stylesheets', problem: schemeProblem });
      const summary = {
        head: head.label,
        renders: renderer.count,
        seconds: Math.round(renderer.seconds),
        selfTest: test.cases,
        rasterNoise: twice.rasterNoise,
        invariantProblems: problems,
        pages: reports.map(report => report.key),
        unrouted: [...new Set(reports.flatMap(report => report.unrouted))].sort(),
        processes: summarizeProcesses(),
      };
      summary.same = test.cases.every(entry => entry.ok) && problems.length === 0;
      await writeOut(options.out, summary, []);
      return summary;
    },
    { deadlineMs: deadlineFor(options.budget), deadlineLabel: deadlineLabel(options.budget) },
  );
}

function print(summary) {
  const lines = [];
  lines.push(`rendering proof: ${summary.renders} renders in ${summary.seconds} s`);
  if (summary.selfTest) {
    for (const entry of summary.selfTest) {
      lines.push(
        `  ${entry.ok ? 'ok  ' : 'FAIL'} ${entry.name}${entry.ok ? '' : ` ${JSON.stringify(entry.detail)}`}`,
      );
    }
  }
  for (const difference of summary.differences || []) {
    const { detail } = difference;
    if (!Array.isArray(detail?.first)) {
      lines.push(
        `  differs: ${difference.key} [${difference.section}] ${JSON.stringify(detail).slice(0, 400)}`,
      );
      continue;
    }
    // Every difference of the section, one line each, as compare.cjs bounded() lists them.
    lines.push(
      `  differs: ${difference.key} [${difference.section}] ${detail.count} difference(s)`,
    );
    for (const entry of detail.first) lines.push(`    ${JSON.stringify(entry).slice(0, 400)}`);
    if (detail.more) lines.push(`    ... and ${detail.more} more`);
  }
  for (const [file, page] of Object.entries(summary.markup || {})) {
    lines.push(
      `  markup ${file}: ${page.differences.length} differences, ${page.sites} whitespace gaps at block boundaries`,
    );
    for (const difference of page.differences) {
      lines.push(`  markup differs: ${file} ${JSON.stringify(difference).slice(0, 400)}`);
    }
  }
  if (summary.notLaidOut) {
    lines.push(
      `  not laid out even when revealed (${summary.notLaidOut.length}; whitespace there is proven by the markup comparison alone):`,
    );
    for (const element of summary.notLaidOut) lines.push(`    ${element}`);
  }
  for (const noise of summary.rasterNoise || []) {
    lines.push(`  raster noise (set aside): ${noise.key} ${JSON.stringify(noise.pixels)}`);
  }
  for (const problem of summary.invariantProblems) {
    lines.push(
      `  broken: ${problem.key}: ${problem.problem} ${JSON.stringify(problem.detail ?? '')}`,
    );
  }
  if (summary.unrouted?.length) {
    lines.push(`  unrouted (answered 404 by the site): ${summary.unrouted.join('; ')}`);
  }
  lines.push(`  processes started: ${summary.processes.join('; ') || 'none'}`);
  if (summary.endedByHandle) {
    lines.push(
      `  FAIL the browser did not close through Playwright and was ended through its handle: ` +
        summary.endedByHandle.join('; '),
    );
  }
  lines.push(summary.same && !summary.invariantProblems.length ? 'SAME' : 'DIFFERENT');
  process.stdout.write(`${lines.join('\n')}\n`);
}

async function main(argv = process.argv.slice(2)) {
  guard();
  let options;
  try {
    options = parseArgs(argv);
    guard().restrict(readingAllowList(options));
    if (options.list) {
      const head = headRevision(options);
      for (const page of pages.allPages(head.files.get('index.html')))
        process.stdout.write(`${page.name}\n`);
      return 0;
    }
    const summary = options.check ? await check(options) : await proof(options);
    print(summary);
    return summary.same && summary.invariantProblems.length === 0 && !summary.endedByHandle ? 0 : 1;
  } catch (error) {
    if (error instanceof UsageError || error instanceof site.RevisionUnreadable) {
      process.stderr.write(`render-proof: ${error.message}\n`);
      return 2;
    }
    // A run the watchdog stopped says why and where; its stack says nothing more.
    const text = error instanceof ProofStopped ? error.message : error.stack || error.message;
    process.stderr.write(`render-proof: ${text}\n`);
    return 1;
  }
}

// How long node may stay up once main has returned (a handle Playwright left open) before it is
// made to exit with main's code: the run is over, and nothing it started is still open.
const EXIT_GRACE_MS = 5000;

module.exports = {
  parseArgs,
  readingAllowList,
  browserExecutable,
  browserAllowance,
  withBrowser,
  endByHandle,
  headRevision,
  deadlineFor,
  deadlineLabel,
  ProofStopped,
  main,
};

if (require.main === module) {
  main().then(code => {
    process.exitCode = code;
    setTimeout(() => process.exit(), EXIT_GRACE_MS).unref();
  });
}

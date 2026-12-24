'use strict';

/* global window, document, location, createImageBitmap, OffscreenCanvas */
// (Browser globals: the functions that use them run inside the page through Playwright.)

/**
 * Renders one revision of web/public in headless Chromium against routed static answers and
 * returns a report per render. Nothing listens: every request the page makes is answered by
 * site.cjs through Playwright routing, the WebSocket by a fake that never connects, and requests
 * for any other origin are aborted (and Chromium's own resolver maps every host to nothing).
 *
 * Settling is deterministic: one fresh context per render with a fixed viewport, device scale 1,
 * en-US, UTC, dark scheme, service workers blocked and a fixed Date (clock.setFixedTime); answers
 * are fulfilled one at a time in the order the page asked for them; after load the page must be
 * quiet (no new request) for QUIET_MS, then capture.settle() waits for fonts and images, finishes
 * or cancels every animation, and screenshots are taken with animations disabled and the caret
 * hidden. After every capture, one more pass lays out what the page hides (closed details and
 * dialogs, hidden attributes and classes, other undisplayed elements) and captures the DOM and the
 * visible text again (revealed), with the elements that still have no box (notLaidOut).
 *
 * The browser is launched by the caller and closed through Playwright's own handle (see cli.cjs).
 */

const crypto = require('node:crypto');
const capture = require('./capture.cjs');
const { ORIGIN, createSite, embedsOf } = require('./site.cjs');
const { KERNEL_SANITIZE_CONFIG } = require('../markdown-sanitizer.cjs');
const { DRAWN_ORDER } = require('./fixtures.cjs');

// The kernel's lists as the tests write them out, not as the revision under proof holds them, so a
// revision that allows one name more is seen by the sweep rows (capture.injections).
const KERNEL_LISTS = {
  tags: [...KERNEL_SANITIZE_CONFIG.ALLOWED_TAGS],
  attributes: [...KERNEL_SANITIZE_CONFIG.ALLOWED_ATTR],
};

const QUIET_MS = 250;
// The narrowest width at which capture.drawnOrder reads the rows: render:check's width.
const DRAWN_ORDER_WIDTH = 1280;
const SETTLE_LIMIT_MS = 15_000;
const HEIGHT = 900;
// 2026-01-15 09:30 UTC: every view that shows a date or an age shows the same one.
const CLOCK = Date.UTC(2026, 0, 15, 9, 30, 0);

/** The desktop preload's bridge (desktop/preload.cjs) with inert stand-ins for its IPC calls. */
function installDesktopBridge() {
  // Past the login page, which would cover every view.
  if (location.protocol.startsWith('http'))
    sessionStorage.setItem('threatlint.login-continued', '1');
  Object.defineProperty(window, 'threatlintDesktop', {
    value: Object.freeze({
      isDesktop: true,
      version: '1.0.0',
      selectRepository: () => Promise.resolve(null),
      selectFindings: () => Promise.resolve(null),
      onChooseRepository: () => () => {},
    }),
  });
}

/** Records every CSP violation the page reports, before any page script runs. */
function recordViolations() {
  window.__renderProofViolations = [];
  document.addEventListener('securitypolicyviolation', event => {
    window.__renderProofViolations.push(
      `${event.effectiveDirective} ${event.blockedURI || '(inline)'} ${event.sourceFile ? event.sourceFile.replace(location.origin, '') : ''}:${event.lineNumber}`,
    );
  });
}

function pathOf(url) {
  const target = new URL(url);
  return target.origin === ORIGIN ? `${target.pathname}${target.search}` : url;
}

async function waitForQuiet(state) {
  const started = Date.now();
  let seen = -1;
  let quietSince = Date.now();
  for (;;) {
    await new Promise(resolve => setTimeout(resolve, 50));
    await state.queue;
    if (state.requests.length !== seen) {
      seen = state.requests.length;
      quietSince = Date.now();
    } else if (Date.now() - quietSince >= QUIET_MS) {
      return;
    }
    if (Date.now() - started > SETTLE_LIMIT_MS) {
      throw new Error(`the page did not settle within ${SETTLE_LIMIT_MS} ms (still requesting)`);
    }
  }
}

/**
 * render(browser, { revision, vendor, fixtures, csp, page, width, motion, screenshot, reveal })
 * -> report (reveal: false leaves out the revealed pass).
 * page: { name, profile, path, desktop?, actions? ([{ click } | { dispatch } | { bodyClass } |
 * { specimen }]), media?, styles, textMarkers }; fixtures and csp are the ones for page.profile. A
 * specimen action adds the proof's own markup (capture.specimen). A dispatch action delivers a
 * click event to the first match without pointer checks, for a control another element covers at
 * some widths (the sidebar's workspace list under its bottom bar).
 */
async function render(browser, options) {
  const {
    revision,
    vendor,
    fixtures,
    csp,
    page: spec,
    width,
    motion = 'reduce',
    reveal = true,
  } = options;
  const site = createSite({ files: revision.files, vendor, fixtures, profile: spec.profile, csp });
  // The page's own HTML, as the site answers it: what it declares is not an injection.
  const served = site.answer({ method: 'GET', url: `${ORIGIN}${spec.path}` });
  const declared = embedsOf(served.body ? served.body.toString('utf8') : '');
  const context = await browser.newContext({
    viewport: { width, height: HEIGHT },
    deviceScaleFactor: 1,
    locale: 'en-US',
    timezoneId: 'UTC',
    colorScheme: 'dark',
    reducedMotion: motion,
    serviceWorkers: 'block',
  });
  const state = { requests: [], socket: [], queue: Promise.resolve() };
  try {
    await context.route('**/*', route => {
      const request = route.request();
      state.requests.push(`${request.method()} ${pathOf(request.url())}`);
      const answer = site.answer({ method: request.method(), url: request.url() });
      // One at a time, in the order asked: the page sees its answers in a fixed order.
      state.queue = state.queue.then(() =>
        answer.abort
          ? route.abort(answer.abort)
          : route.fulfill({ status: answer.status, headers: answer.headers, body: answer.body }),
      );
      return state.queue;
    });
    await context.routeWebSocket(/.*/, ws => {
      state.socket.push(`open ${pathOf(ws.url())}`);
      ws.onMessage(message => state.socket.push(`send ${String(message)}`));
    });
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', error => pageErrors.push(String(error.message).split('\n')[0]));
    // Every console message of type error, the browser's own included (a script refused for its
    // MIME type, a failed resource, a CSP refusal): compare.invariantProblems sorts them.
    const consoleErrors = [];
    page.on('console', message => {
      if (message.type() === 'error') consoleErrors.push(String(message.text()).split('\n')[0]);
    });
    await page.addInitScript(recordViolations);
    if (spec.desktop) await page.addInitScript(installDesktopBridge);
    await page.clock.setFixedTime(new Date(CLOCK));
    if (spec.media) await page.emulateMedia({ media: spec.media });
    await page.goto(`${ORIGIN}${spec.path}`, { waitUntil: 'load' });
    await waitForQuiet(state);
    for (const action of spec.actions || []) {
      if (action.click) await page.click(action.click, { timeout: SETTLE_LIMIT_MS });
      if (action.dispatch) {
        await page.dispatchEvent(action.dispatch, 'click', null, { timeout: SETTLE_LIMIT_MS });
      }
      if (action.bodyClass) {
        await page.evaluate(name => document.body.classList.add(name), action.bodyClass);
      }
      if (action.specimen) await page.evaluate(capture.specimen, action.specimen);
      await waitForQuiet(state);
    }
    const running = await page.evaluate(capture.settle);
    const shot =
      options.screenshot === false
        ? null
        : await page.screenshot({ fullPage: true, animations: 'disabled', caret: 'hide' });
    const report = {
      key: `${spec.name} @${width}${motion === 'reduce' ? '' : ` motion:${motion}`}`,
      assets: await page.evaluate(capture.assets),
      ...(await page.evaluate(capture.rendered)),
      styles: await page.evaluate(capture.styles, spec.styles),
      injections: await page.evaluate(capture.injections, {
        textMarkers: spec.textMarkers || [],
        declared,
        allowed: KERNEL_LISTS,
      }),
      violations: await page.evaluate(() => window.__renderProofViolations),
      requests: [...state.requests],
      socket: [...state.socket],
      foreign: site.foreign,
      unrouted: site.unrouted,
      missing: site.missing,
      pageErrors: [...pageErrors],
      consoleErrors: [...consoleErrors],
      running,
      screenshot: shot ? crypto.createHash('sha256').update(shot).digest('hex') : null,
    };
    // Text drawn in another order than it is written took over the page's direction: each such
    // row joins the injections (capture.drawnOrder, against the recorded fixtures.DRAWN_ORDER).
    // Read only at DRAWN_ORDER_WIDTH and wider, where every row fits on its line: at a narrower
    // width a row wraps, and where a line breaks depends on the fonts.
    if (width >= DRAWN_ORDER_WIDTH) {
      report.injections.found.push(...(await page.evaluate(capture.drawnOrder, DRAWN_ORDER)));
    }
    // Last, because it changes the page: everything hidden laid out, for the whitespace there.
    if (reveal) {
      const revealed = await page.evaluate(capture.rendered, { reveal: true });
      report.revealed = { tree: revealed.tree, text: revealed.text };
      report.notLaidOut = revealed.notLaidOut;
    }
    Object.defineProperty(report, 'png', { value: shot, enumerable: false });
    return report;
  } finally {
    await context.close();
  }
}

/**
 * Counts the pixels that differ between two PNG screenshots by decoding both in the page (no
 * decoder dependency in Node). Returns { width, height, differing, box: [left, top, right,
 * bottom] of the differing pixels } or a size mismatch.
 */
async function differingPixels(browser, a, b) {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    return await page.evaluate(
      async ([left, right]) => {
        async function decode(base64) {
          const bitmap = await createImageBitmap(
            await (await fetch(`data:image/png;base64,${base64}`)).blob(),
          );
          const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
          const context2d = canvas.getContext('2d');
          context2d.drawImage(bitmap, 0, 0);
          return context2d.getImageData(0, 0, bitmap.width, bitmap.height);
        }
        const [one, two] = await Promise.all([decode(left), decode(right)]);
        if (one.width !== two.width || one.height !== two.height) {
          return { size: [`${one.width}x${one.height}`, `${two.width}x${two.height}`] };
        }
        let differing = 0;
        const box = [Infinity, Infinity, -1, -1];
        for (let index = 0; index < one.data.length; index += 4) {
          if (
            one.data[index] !== two.data[index] ||
            one.data[index + 1] !== two.data[index + 1] ||
            one.data[index + 2] !== two.data[index + 2] ||
            one.data[index + 3] !== two.data[index + 3]
          ) {
            differing++;
            const x = (index / 4) % one.width;
            const y = Math.floor(index / 4 / one.width);
            box[0] = Math.min(box[0], x);
            box[1] = Math.min(box[1], y);
            box[2] = Math.max(box[2], x);
            box[3] = Math.max(box[3], y);
          }
        }
        return { width: one.width, height: one.height, differing, box: differing ? box : null };
      },
      [a.toString('base64'), b.toString('base64')],
    );
  } finally {
    await context.close();
  }
}

module.exports = { render, differingPixels, CLOCK, HEIGHT, QUIET_MS };

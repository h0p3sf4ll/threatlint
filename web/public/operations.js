'use strict';

// The composition root of the Sources and Runtime pages. Its URL is frozen, so it stays the file
// index.html loads last of the Operations scripts; everything else it ran before is in
// operations-shared.js (what both pages share), sources-page.js (the Sources page),
// runtime-request.js (the Runtime request builder) and runtime-scan.js (the Runtime page). It
// holds only what touches both pages: the start-up guard, the view observer, resize, pagehide and
// pageshow.
// - initialize reads each module's namespace once, as window.<Name>, and refuses to start before
//   it marks the form ready or wires anything when one is missing: its one console error names
//   poller-pager.js or operations-shared.js when that is what did not load (the modules that read
//   it define nothing), or else every module whose namespace is missing, and both views show one
//   fixed sentence in place of their content. A script that reads the missing file as it loads
//   (sources-page.js and runtime-scan.js read poller-pager.js; three of the modules read the
//   kernel) throws its own load error before that, so the console holds those too. It creates the request builder and the Runtime
//   page, handing each the other's functions, and its handlers use these bindings afterwards,
//   never window again, so a second evaluation of the scripts changes nothing it wired; at its
//   end it waits once for window.ThreatlintProfile.ready before the web sign-in options. $ is its
//   own getElementById alias.
// - The parent (app.js) owns view navigation and both handoffs; nothing here reads its state.
(() => {
  const $ = id => document.getElementById(id);
  // Bound once at initialize.
  let sources = null;
  let request = null;
  let scan = null;
  function viewActivated() {
    if (!$('view-sources').hidden) sources.listOnce();
    if (!$('view-runtime').hidden) scan.scheduleEdges();
  }
  function wireLifecycle() {
    const views = new MutationObserver(viewActivated);
    for (const id of ['view-sources', 'view-runtime'])
      views.observe($(id), { attributes: true, attributeFilter: ['hidden', 'class'] });
    if (typeof ResizeObserver !== 'undefined')
      new ResizeObserver(scan.scheduleEdges).observe($('runtime-graph-board'));
    window.addEventListener('resize', scan.scheduleEdges);
    window.addEventListener('pagehide', () => {
      scan.stopPolling();
      sources.pageHidden();
      request.clearAuthInputs();
    });
    window.addEventListener('pageshow', scan.pageShown);
  }
  // When the pages do not start, each view hides its content and shows one fixed sentence, so no
  // control stays in reach. Built without the kernel, which may be what did not load.
  function unavailable() {
    for (const id of ['view-sources', 'view-runtime']) {
      const view = $(id);
      for (const child of view.children) child.hidden = true;
      const notice = document.createElement('p');
      notice.className = 'form-error';
      notice.setAttribute('role', 'alert');
      notice.textContent =
        'The Sources and Runtime pages did not start: reload the page to try again.';
      view.append(notice);
    }
  }
  function initialize() {
    if (!$('view-sources') || !$('view-runtime') || $('runtime-scan-form').dataset.operationsReady)
      return;
    const loaded = {
      'operations-shared.js': window.ThreatlintOperationsShared,
      'sources-page.js': window.ThreatlintSourcesPage,
      'runtime-request.js': window.ThreatlintRuntimeRequest,
      'runtime-scan.js': window.ThreatlintRuntimeScan,
    };
    // What the modules read as they load: without one, the modules that read it define nothing,
    // so only the script that did not load is named.
    const needed = {
      'poller-pager.js': window.ThreatlintPollerPager,
      'operations-shared.js': loaded['operations-shared.js'],
    };
    const absent = table => Object.keys(table).filter(file => !table[file]);
    const missing = absent(needed).length ? absent(needed) : absent(loaded);
    if (missing.length) {
      console.error(`The Sources and Runtime pages did not start. Missing: ${missing.join(', ')}.`);
      unavailable();
      return;
    }
    $('runtime-scan-form').dataset.operationsReady = 'true';
    sources = loaded['sources-page.js'];
    request = loaded['runtime-request.js'].create({
      browser: () => scan.browser(),
      forgetBrowser: () => scan.forgetBrowser(),
      changed: () => scan.syncRuntimeControls(),
    });
    scan = loaded['runtime-scan.js'].create({ request });
    sources.wire();
    scan.wire();
    wireLifecycle();
    sources.providerChanged();
    request.renderAuthFields();
    scan.renderScan();
    sources.syncSourceControls();
    viewActivated();
    Promise.resolve(window.ThreatlintProfile?.ready)
      .then(request.configureWebAuthentication)
      .catch(() => {});
  }
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', initialize, { once: true });
  else initialize();
})();

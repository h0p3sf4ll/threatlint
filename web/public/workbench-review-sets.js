'use strict';

// Finding triage's review sets: ServiceNow sets (pasted AVIT, SCTASK and ISST lists), DefectDojo
// and SonarQube sets (findings by reference or by filter), each a run on the Workbench, and report
// sets (scan imports) running side by side. It owns the list beside the triage pane
// (#review-sets), which entry is selected and what the pane shows: the new-set form, the selected
// set's run view (fpreview-run.js for ServiceNow, scanner-run.js for DefectDojo and SonarQube),
// or a report set's summary card. Every Workbench set keeps its own run view, which goes on
// applying the set's events while detached, so switching is instant; only the selected view is
// mounted in #fpreview-results, which keeps the element ids inside a view unique on the page.
//
// Rows render from the Workbench's summaries (avit_runs, avit_run_update and avit_run_removed for
// ServiceNow sets; scanner_runs, scanner_run_update and scanner_run_removed for DefectDojo and
// SonarQube sets) and, for report sets, from GET /api/scan-import and scan_import_update. This
// browser session keeps each set's log (threatlint.fpreview.run.v2.<runId>, written by its view)
// and an index of them, so the sets show at once on load and survive a Workbench restart, then
// marked interrupted. scanners.js starts DefectDojo and SonarQube sets from its own forms; this
// module selects the new set and answers the form through threatlint:scanner-set-reply.
(createReviewSets => {
  window.ThreatlintWorkbenchReviewSets = Object.freeze({ createReviewSets });
})(function createReviewSets(env, shell) {
  const { el, button } = env.window.ThreatlintKernel;
  const { document, setTimeout, clearTimeout } = env;
  const { $, state, request, toast, showView, profile } = shell;

  const INDEX_KEY = 'threatlint.fpreview.runs.v2';
  const LOG_PREFIX = 'threatlint.fpreview.run.v2.';
  const V1_KEY = 'threatlint.fpreview.run.v1';
  const SELECTED_KEY = 'threatlint.fpreview.selected.v2';
  // The Workbench instance each family of sets was last listed by in this browser session.
  const WORKBENCH_KEY = 'threatlint.fpreview.workbench.v1';
  const DISMISSED_KEY = 'threatlint.reviewsets.dismissed.v1';
  const MAX_STORED_SETS = 8;
  const MAX_DISMISSED = 100;
  const MAX_REPORTS = 10;
  const REPORT_WINDOW_MS = 12 * 60 * 60 * 1000;
  const START_TIMEOUT_MS = 15_000;
  const REPORT_RECHECK_MS = 5000;
  const NOT_CONFIRMED =
    'The Workbench has not confirmed the new set. If it is not in Review sets, start it again.';
  const NOT_CONNECTED_DISMISS =
    'The Workbench is not connected. Dismiss the set once it reconnects.';
  // Stacked in one column (styles.css), the pane sits below the whole list.
  const STACKED = '(max-width: 1000px)';
  const ACTIVE = new Set(['expanding', 'searching', 'running', 'stopping']);
  const LIVE_REPORT = new Set(['queued', 'parsing', 'triaging']);
  // [pill label, .operations-pill state]
  const SET_STATUS = {
    expanding: ['Expanding', 'is-running'],
    searching: ['Searching', 'is-running'],
    running: ['Reviewing', 'is-running'],
    stopping: ['Stopping', 'is-stopped'],
    complete: ['Complete', ''],
    cancelled: ['Stopped', 'is-stopped'],
    error: ['Failed', 'is-failed'],
    interrupted: ['Interrupted', 'is-failed'],
    // Finished on the Workbench while this page was away, then dismissed or retained out there: not a failure, but
    // its outcome is no longer known here.
    ended: ['Ended', 'is-stopped'],
  };
  // Each kind of Workbench set: its monogram and name, the results its progress shows (each a
  // .seg-<result> segment, the result in kebab case), and the socket actions that fetch its log,
  // stop it and dismiss it. Every kind counts towards the Workbench's set limit.
  const SCANNER = {
    results: ['falsePositive', 'truePositive', 'ambiguous', 'error', 'skipped'],
    attach: 'scanner_batch_attach',
    cancel: 'scanner_batch_cancel',
    dismiss: 'scanner_run_dismiss',
  };
  const KINDS = {
    servicenow: {
      monogram: 'SN',
      label: 'ServiceNow',
      results: ['closed', 'noted', 'blocked', 'error', 'skipped'],
      attach: 'avit_batch_attach',
      cancel: 'avit_batch_cancel',
      dismiss: 'avit_run_dismiss',
    },
    dojo: { ...SCANNER, monogram: 'DD', label: 'DefectDojo' },
    sonar: { ...SCANNER, monogram: 'SQ', label: 'SonarQube' },
  };
  const SCANNER_KINDS = ['dojo', 'sonar'];
  const REPORT_STATUS = {
    queued: ['Queued', 'is-running'],
    parsing: ['Parsing', 'is-running'],
    triaging: ['Triaging', 'is-running'],
    done: ['Complete', ''],
    error: ['Failed', 'is-failed'],
    cancelled: ['Stopped', 'is-stopped'],
  };
  const REPORT_DETAIL = {
    queued: 'Queued. It starts when an import slot is free.',
    parsing: 'Parsing the report into findings…',
    triaging: 'Triaging each finding against the evidence…',
  };
  // [monogram, label] per scan source, as scan-import.js names them.
  const SOURCES = {
    invicti: ['IN', 'Invicti'],
    mobsf: ['MO', 'MobSF'],
    defectdojo: ['DD', 'DefectDojo'],
    sonarqube: ['SQ', 'SonarQube'],
    generic: ['SC', 'Scanner PDF'],
    semgrep: ['SG', 'Semgrep'],
    trivy: ['TV', 'Trivy'],
    sarif: ['SF', 'SARIF'],
    codesonar: ['CS', 'CodeSonar'],
    'datadog-saist': ['DS', 'Datadog SAIST'],
    'owasp-abap': ['AB', 'OWASP ABAP Code Scanner'],
    tickets: ['TK', 'Tracker tickets'],
  };

  /**
   * runId -> { runId, kind (a KINDS key), summary (the Workbench's, or null), view, name,
   * createdAt, stopRequested, evicted (its stored log was dropped to make room), attaching (its
   * log was asked for) }
   */
  const sets = new Map();
  /** scan import id -> its summary as GET /api/scan-import or scan_import_update has it */
  const reports = new Map();
  const stoppingReports = new Set();
  /** One set per GET /api/scan-import in flight: the imports a live update named meanwhile. */
  const listings = new Set();
  /** The timer that reads the imports again (null without a live one), and those updated since it was set. */
  let recheck = null;
  const renewed = new Set();
  /** list key ('set:<runId>' or 'report:<id>') -> the row's elements and its latest model */
  const rows = new Map();
  /** The families ('servicenow', 'scanner') the Workbench has listed to this page. */
  const heard = new Set();
  /** Entries this page dismissed since the last render: their leaving is not announced. */
  const dismissedHere = new Set();
  let limits = null;
  let selected = 'new';
  let pending = null;
  let lastRequest = null;
  let requests = 0;
  let dismissed = null;
  /** The report card shown in the pane, updated in place while it shows the same report. */
  let reportCard = null;
  let rowSerial = 0;

  // ── Helpers ──
  const text = value => (value == null ? '' : String(value));
  const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
  const kebab = name => name.replace(/[A-Z]/g, letter => `-${letter.toLowerCase()}`);
  const canReview = () => profile?.permissions?.review !== false;
  const time = value => {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? 0 : date.getTime();
  };
  const clock = value =>
    time(value)
      ? new Date(time(value)).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      : '';
  const scannerKind = tool => (SCANNER_KINDS.includes(tool) ? tool : null);
  /**
   * The kind of a set in a message of `family`: the avit_* messages speak of ServiceNow sets
   * only, and a scanner_* one names its tool (a summary's kind, an event's tool).
   */
  const kindIn = (family, tool) => (family === 'servicenow' ? 'servicenow' : scannerKind(tool));
  // This browser session's set logs, and the profile's own (lasting) list of dismissed reports.
  const sessionStore = () => profile?.sessionStorage || env.sessionStorage;
  const profileStore = () => profile?.storage || env.localStorage;
  function read(store, key, fallback) {
    try {
      return JSON.parse(store().getItem(key) ?? 'null') ?? fallback;
    } catch {
      return fallback;
    }
  }
  function write(store, key, value) {
    try {
      store().setItem(key, JSON.stringify(value));
      return true;
    } catch {
      return false;
    }
  }
  function forget(store, key) {
    try {
      store().removeItem(key);
    } catch {
      /* nothing was stored */
    }
  }
  /** Sends on the runner socket; false when it is not open. */
  function send(message) {
    if (state.ws?.readyState !== 1) return false;
    state.ws.send(JSON.stringify(message));
    return true;
  }
  function announce(message) {
    $('review-sets-status').textContent = message;
  }
  /**
   * A set's or a report's lifecycle news, in one live region: the list's status line while Finding
   * triage is shown, a toast on any other view (the status line is hidden there). Both at once
   * would be spoken twice.
   */
  function notify(message, error = false) {
    if (state.view === 'fpreview') announce(message);
    else toast(message, error);
  }
  /** "Set 1" or "3 sets": a sentence's subject for several sets named together. */
  function subject(names) {
    return names.length === 1 ? names[0] : `${names.length} sets`;
  }
  const familyOf = kind => (kind === 'servicenow' ? 'servicenow' : 'scanner');
  const setText = (node, value) => {
    if (node.textContent !== value) node.textContent = value;
  };
  /** A control a keyboard user can be on: shown and not disabled. */
  const usable = element => !!element && !element.hidden && !element.disabled;

  // ── Workbench sets ──
  /** The set with this runId; a new one is of `kind`. */
  function setFor(runId, kind = 'servicenow') {
    if (!sets.has(runId))
      sets.set(runId, {
        runId,
        kind,
        summary: null,
        view: null,
        name: '',
        createdAt: null,
        stopRequested: false,
        evicted: false,
        attaching: false,
      });
    return sets.get(runId);
  }
  function nameOf(set) {
    return set.summary?.name || set.name || 'Review set';
  }
  /**
   * A set's name from its first event, as the Workbench names it: "Set 2 · Payments", or "Set 2"
   * unnamed. A user's name never stands alone, so it cannot pass for another set's number.
   */
  function nameFrom(event) {
    const label = text(event?.label);
    const number = event?.seq ? `Set ${event.seq}` : '';
    return number && label ? `${number} · ${label}` : number || label;
  }
  /** "Set 2 · Payments" when the set has a name of its own, else its name. */
  function titleOf(set) {
    const { seq, label } = set.summary || {};
    return seq && label ? `Set ${seq} · ${label}` : nameOf(set);
  }
  /** The set as announcements and toasts name it: "Set 3 · DefectDojo" for a scanner set. */
  function spokenName(set) {
    return set.kind === 'servicenow' ? nameOf(set) : `${nameOf(set)} · ${KINDS[set.kind].label}`;
  }
  /** The run as this page has it locally (null before its first event). */
  function localOf(set) {
    const local = set.view?.summary();
    return local && local.status !== 'idle' ? local : null;
  }
  function statusOf(set) {
    return set.summary?.status || localOf(set)?.status || 'running';
  }
  const stored = set => !!localOf(set) && !set.evicted;
  const shown = set => !!set.summary || !!localOf(set);
  /** The set's run view, created detached on first use; null when its view script did not load. */
  function viewFor(set) {
    if (set.view) return set.view;
    const options = {
      storeKey: LOG_PREFIX + set.runId,
      title: titleOf(set),
      onStop: canReview() ? () => stopSet(set.runId) : null,
      onSaveError: () => evictOldest(set.runId),
    };
    if (set.kind === 'servicenow') {
      if (env.window.ThreatlintFpRun)
        set.view = env.window.ThreatlintFpRun.create(null, {
          ...options,
          getServiceNowInstance: () => state.preferences.snowInstance,
        });
    } else if (env.window.ThreatlintScannerRun) {
      set.view = env.window.ThreatlintScannerRun.create(null, {
        ...options,
        tool: set.kind,
        // Posting a finding is scanners.js's confirmed dialog, as for an imported scan; the set's runId
        // lets the Workbench record the post in this set's log.
        onPost: canReview()
          ? post => env.window.ThreatlintScanners?.post({ ...post, runId: set.runId })
          : null,
      });
    }
    return set.view;
  }
  /** A set leaves this page: its row, its view and its stored log. */
  function drop(set) {
    set.view?.discard();
    sets.delete(set.runId);
    saveIndex();
  }

  // ── Persistence ──
  /** The index of the sets whose logs this session stores: at most MAX_STORED_SETS, newest first. */
  function saveIndex() {
    const entries = [...sets.values()]
      .filter(stored)
      .map(set => ({
        runId: set.runId,
        kind: set.kind,
        name: nameOf(set),
        status: statusOf(set),
        createdAt: set.summary?.createdAt || set.createdAt || localOf(set).startedAt,
      }))
      .sort((a, b) => time(b.createdAt) - time(a.createdAt));
    while (entries.length > MAX_STORED_SETS) {
      // The oldest finished set goes first; only when every stored set is running, the oldest.
      const finished = entries.findLast(entry => !ACTIVE.has(entry.status));
      const victim = finished || entries.at(-1);
      evict(sets.get(victim.runId));
      entries.splice(entries.indexOf(victim), 1);
    }
    write(sessionStore, INDEX_KEY, entries);
  }
  /** Drops a set's stored log; the set stays on the page until it is dismissed or reloaded. */
  function evict(set) {
    set.evicted = true;
    set.view?.discard();
  }
  /** A full session store: frees the oldest finished set's log other than `keep`'s. */
  function evictOldest(keep) {
    const victim = [...sets.values()]
      .filter(set => set.runId !== keep && stored(set) && !ACTIVE.has(statusOf(set)))
      .sort((a, b) => time(localOf(a).startedAt) - time(localOf(b).startedAt))[0];
    if (!victim) return false;
    evict(victim);
    saveIndex();
    return true;
  }
  /** The single run an earlier version kept becomes one stored set. */
  function migrateV1() {
    const events = read(sessionStore, V1_KEY, null);
    forget(sessionStore, V1_KEY);
    if (!Array.isArray(events) || events[0]?.type !== 'fp_run_start') return;
    const runId = text(events[0].runId) || 'earlier-review-set';
    const last = events.at(-1);
    const status =
      last.type === 'avit_batch_complete'
        ? last.cancelled
          ? 'cancelled'
          : 'complete'
        : last.type === 'avit_batch_error'
          ? 'error'
          : 'running';
    if (!write(sessionStore, LOG_PREFIX + runId, events)) return;
    const index = read(sessionStore, INDEX_KEY, []);
    write(sessionStore, INDEX_KEY, [
      ...(Array.isArray(index) ? index : []),
      {
        runId,
        kind: 'servicenow',
        name: 'Earlier review set',
        status,
        createdAt: events[0].at || null,
      },
    ]);
  }
  /** Shows this session's sets before the Workbench is reached; the server's lists then decide. */
  function restoreReviewSets() {
    migrateV1();
    const entries = read(sessionStore, INDEX_KEY, []);
    for (const entry of Array.isArray(entries) ? entries : []) {
      if (typeof entry?.runId !== 'string' || !entry.runId || sets.has(entry.runId)) continue;
      // An entry from before DefectDojo and SonarQube sets names no kind: it is a ServiceNow set.
      const set = setFor(entry.runId, scannerKind(entry.kind) || 'servicenow');
      set.name = text(entry.name);
      set.createdAt = entry.createdAt || null;
      if (!viewFor(set)?.restore()) sets.delete(entry.runId);
    }
    saveIndex();
    const remembered = read(sessionStore, SELECTED_KEY, 'new');
    select(typeof remembered === 'string' ? remembered : 'new');
  }

  // ── Workbench messages ──
  function handleReviewSetEvent(event) {
    switch (event.type) {
      case 'avit_runs':
        listed(event, 'servicenow');
        break;
      case 'scanner_runs':
        listed(event, 'scanner');
        break;
      case 'avit_run_update':
        updated(event.run, 'servicenow');
        break;
      case 'scanner_run_update':
        updated(event.run, 'scanner');
        break;
      case 'avit_run_removed':
      case 'scanner_run_removed':
        removed(event.runId);
        break;
      case 'avit_run_created':
        created(event);
        break;
      case 'scanner_run_created':
        scannerCreated(event);
        break;
      case 'avit_batch_replay':
        replayed(event, 'servicenow');
        break;
      case 'scanner_batch_replay':
        replayed(event, kindIn('scanner', event.events?.[0]?.tool));
        break;
      case 'avit_batch_cancel_ack':
      case 'scanner_batch_cancel_ack':
        cancelAcknowledged(event);
        break;
      case 'avit_run_dismiss_ack':
      case 'scanner_run_dismiss_ack':
        // The set already left this page; a refused dismiss (it is running again elsewhere)
        // brings it back through the next lifecycle update.
        break;
      case 'avit_batch_error':
        if (event.runId) runEvent(event);
        else startFailed(event);
        break;
      case 'scanner_batch_error':
        if (event.runId) runEvent(event);
        else scannerStartFailed(event);
        break;
      case 'scan_import_update':
        reportUpdated(event);
        break;
      default:
        runEvent(event);
    }
  }
  /**
   * A Workbench set's own event: fp_run_start, avit_batch_start, sctask_item, avit_item,
   * avit_batch_complete and a run's error for ServiceNow; scanner_run_start, scanner_batch_start,
   * scanner_item, scanner_posted, scanner_batch_complete and a run's error for DefectDojo and
   * SonarQube.
   */
  function runEvent(event) {
    if (typeof event.runId !== 'string' || !event.runId) return;
    // A post joins a log this page shows; a set it has no log of brings the post with its log.
    if (
      event.type === 'scanner_posted' &&
      !(sets.has(event.runId) && localOf(sets.get(event.runId)))
    )
      return;
    // A scanner set's events name its tool; one this page has not seen yet must, to get a view.
    const kind = kindIn(event.type.startsWith('scanner_') ? 'scanner' : 'servicenow', event.tool);
    if (!sets.has(event.runId) && !kind) return;
    const set = setFor(event.runId, kind);
    if (event.type === 'fp_run_start' || event.type === 'scanner_run_start') {
      set.name ||= nameFrom(event);
      set.createdAt ||= event.at || null;
    }
    const view = viewFor(set);
    if (!view) return;
    view.handle(event);
    if (
      [
        'fp_run_start',
        'avit_batch_complete',
        'avit_batch_error',
        'scanner_run_start',
        'scanner_batch_complete',
        'scanner_batch_error',
      ].includes(event.type)
    ) {
      saveIndex();
      render();
    }
    if (selected === `set:${set.runId}` && $('fpreview-results').firstChild !== view.element)
      showPane();
  }
  /**
   * The Workbench's sets of a family on every (re)connect, before the logs of the running ones:
   * avit_runs lists the ServiceNow sets and scanner_runs the DefectDojo and SonarQube ones, and
   * each list speaks only of its own family.
   */
  function listed({ runs, limits: given, instance }, family) {
    limits = given || limits;
    heard.add(family);
    const restarted = restartedSince(family, instance);
    const summaries = new Map(
      (Array.isArray(runs) ? runs : [])
        .filter(run => typeof run?.runId === 'string' && kindIn(family, run.kind))
        .map(run => [run.runId, run]),
    );
    const lost = [];
    for (const set of [...sets.values()]) {
      if (kindIn(family, set.kind) !== set.kind) continue;
      // Each list follows a fresh connection: a log asked for on the one before may never come.
      set.attaching = false;
      if (summaries.has(set.runId)) continue;
      set.summary = null;
      if (!localOf(set)) sets.delete(set.runId);
      else if (set.view.running) {
        interrupt(set, restarted);
        lost.push(spokenName(set));
      }
    }
    // One sentence for every set at once: each announcement would replace the one before it.
    if (lost.length)
      announce(
        restarted
          ? `${subject(lost)} ${lost.length === 1 ? 'was' : 'were'} interrupted when the Workbench restarted${lost.length === 1 ? '' : `: ${lost.join(', ')}`}.`
          : `${subject(lost)} ended while this page was away, and the Workbench no longer has ${lost.length === 1 ? 'its' : 'their'} outcome${lost.length === 1 ? '' : `: ${lost.join(', ')}`}.`,
      );
    for (const summary of summaries.values()) {
      const set = setFor(summary.runId, kindIn(family, summary.kind));
      set.summary = summary;
      // A stop asked for before a reconnect may never have arrived: the summary says what holds.
      set.stopRequested = false;
      set.view?.setStopping(summary.status === 'stopping');
      set.view?.setTitle(titleOf(set));
      // It finished while this page was away, or one of its findings was posted meanwhile: fetch
      // its final log.
      if (
        !summary.active &&
        (set.view?.running || (localOf(set) && (summary.posted ?? 0) > (set.view.posted ?? 0)))
      )
        send({ action: KINDS[set.kind].attach, runId: set.runId });
    }
    explainLimits();
    saveIndex();
    render();
    // The selected set may now have a log to show, or need one fetched.
    if (selected.startsWith('set:')) showPane();
  }
  function updated(summary, family) {
    const kind = kindIn(family, summary?.kind);
    if (typeof summary?.runId !== 'string' || !kind) return;
    const set = setFor(summary.runId, kind);
    const before = set.summary?.status;
    set.summary = summary;
    set.view?.setTitle(titleOf(set));
    if (summary.status === 'stopping') set.view?.setStopping(true);
    if (before && before !== summary.status) changed(set, before);
    if (before !== summary.status) saveIndex();
    render();
  }
  /**
   * Whether the Workbench restarted since it last listed this family to this browser session: the
   * instance id it lists with changed. Only then were the running sets it no longer lists
   * interrupted; with the same id they finished and were dismissed or retained out meanwhile. A
   * list or a session with no id counts as a restart, as before ids were sent.
   */
  function restartedSince(family, instance) {
    const seen = read(sessionStore, WORKBENCH_KEY, {});
    const known = seen && typeof seen === 'object' && !Array.isArray(seen) ? seen : {};
    if (typeof instance !== 'string' || !instance) return true;
    const restarted = known[family] !== instance;
    if (restarted) write(sessionStore, WORKBENCH_KEY, { ...known, [family]: instance });
    return restarted;
  }
  /** Announces a set's status change seen live; replays and snapshots stay quiet. */
  function changed(set, before) {
    const name = spokenName(set);
    const summary = set.summary;
    if (summary.status === 'stopping') {
      // This page's own stop is announced with its acknowledgement.
      if (!set.stopRequested) announce(`${name} is stopping.`);
      return;
    }
    if (!ACTIVE.has(before) || ACTIVE.has(summary.status)) return;
    notify(
      summary.status === 'error'
        ? `${name} failed: ${text(summary.error?.message) || 'the run could not finish'}`
        : `${name} ${summary.status === 'cancelled' ? 'stopped' : 'complete'} · ${resultsText(set.kind, summary.results)}`,
      summary.status === 'error',
    );
  }
  function removed(runId) {
    const set = sets.get(runId);
    if (!set) return;
    set.summary = null;
    // A set whose log this session stores stays until it is dismissed here.
    if (!stored(set)) sets.delete(runId);
    render();
  }
  /** A set's log: the Workbench's snapshot of each running set on connect, or one this page asked for. */
  function replayed({ runId, events, missing, active }, kind) {
    // This page always names the set it attaches to, so an answer without one is not for it. A set
    // it does not hold arrives only as a running set's log on connect (active): an answer to an
    // attach for a set since dismissed here would bring that set back, stored for good.
    if (typeof runId !== 'string' || !runId || (!sets.has(runId) && (active !== true || !kind)))
      return;
    const set = setFor(runId, kind);
    set.attaching = false;
    if (missing || !events?.length) {
      // The Workbench no longer keeps it: only a log this session stored can still show it.
      if (missing) set.summary = null;
      if (!shown(set)) sets.delete(runId);
    } else {
      set.createdAt ||= events[0]?.at || null;
      set.name ||= nameFrom(events[0]);
      viewFor(set)?.replay(events);
      saveIndex();
    }
    render();
    if (selected === `set:${runId}`) showPane();
  }
  /**
   * A set this page showed running that the Workbench no longer lists: interrupted when it
   * restarted, or else finished while this page was away and since dismissed or retained out, its
   * outcome unknown here (ended).
   */
  function interrupt(set, restarted) {
    const servicenow = set.kind === 'servicenow';
    if (restarted)
      set.view.interrupt(
        servicenow
          ? 'The Workbench restarted while this set was running; reviews already finished are recorded in ServiceNow'
          : 'The Workbench restarted while this set was running; findings already reviewed keep their reports in Findings. Start the rest again in a new set.',
      );
    else
      set.view.interrupt(
        servicenow
          ? 'This set finished while this page was disconnected, and the Workbench no longer lists it (it was dismissed or cleared). Check ServiceNow for its results.'
          : 'This set finished while this page was disconnected, and the Workbench no longer lists it (it was dismissed or cleared). Findings it reviewed keep their reports in Findings.',
        true,
      );
  }

  // ── Starting a set ──
  /**
   * Called by the form just before it sends run_avit_batch with the returned request id: notes
   * entered numbers that a running set already has (the Workbench shares that result) and keeps
   * the start button busy until the Workbench answers, for at most START_TIMEOUT_MS.
   */
  function beginReviewSet(tokens) {
    requests += 1;
    const requestId = `set-${Date.now().toString(36)}-${requests}`;
    lastRequest = requestId;
    $('fpreview-overlap').textContent = overlapNote(tokens);
    clearTimeout(pending);
    pending = setTimeout(() => {
      pending = null;
      busy(false);
      $('fpreview-error').textContent = NOT_CONFIRMED;
    }, START_TIMEOUT_MS);
    busy(true);
    return requestId;
  }
  function busy(starting) {
    $('fpreview-start').disabled = starting;
    $('fpreview-start').textContent = starting ? 'Starting…' : 'Start review set';
  }
  function settleStart() {
    clearTimeout(pending);
    pending = null;
    busy(false);
  }
  function overlapNote(tokens) {
    const notes = [];
    for (const set of sets.values()) {
      const input = set.kind === 'servicenow' ? localOf(set)?.input : null;
      if (!input || !ACTIVE.has(statusOf(set))) continue;
      const known = new Set([...input.avits, ...input.sctasks, ...input.issts]);
      const shared = tokens.filter(token => known.has(token));
      if (shared.length)
        notes.push(
          `${shared[0]}${shared.length > 1 ? ` and ${shared.length - 1} more are` : ' is'} already in ${nameOf(set)}; this set will use that set's result.`,
        );
    }
    return notes.join(' ');
  }
  /** Selects a set this page just started; the form hides, so keyboard focus follows to its row. */
  function selectStarted(set) {
    const key = `set:${set.runId}`;
    const fromForm = $('review-set-new').contains(document.activeElement);
    select(key);
    if (fromForm) rows.get(key)?.main.focus({ preventScroll: true });
  }
  function created({ requestId, runId }) {
    if (!requestId || requestId !== lastRequest || typeof runId !== 'string') return;
    lastRequest = null;
    // Past START_TIMEOUT_MS the form is the user's again, and may already hold the next list: a
    // late confirmation leaves it and the selection alone, and only takes back the timeout's error.
    const waiting = pending !== null;
    settleStart();
    const note = $('fpreview-overlap').textContent;
    $('fpreview-overlap').textContent = '';
    const set = setFor(runId);
    if (waiting) {
      $('fpreview-avits').value = '';
      $('fpreview-label').value = '';
      selectStarted(set);
    } else if ($('fpreview-error').textContent === NOT_CONFIRMED)
      $('fpreview-error').textContent = '';
    announce(`${nameOf(set)} started.${note ? ` ${note}` : ''}`);
  }
  function startFailed({ requestId, message }) {
    if (requestId && requestId !== lastRequest) return;
    lastRequest = null;
    settleStart();
    $('fpreview-overlap').textContent = '';
    $('fpreview-error').textContent = text(message) || 'The review set could not start.';
  }
  /**
   * The Workbench accepted a DefectDojo or SonarQube start. It answers only the socket that
   * started the set, so the set is this page's: select it, and let the form (scanners.js) reset.
   */
  function scannerCreated({ requestId, runId, tool }) {
    const kind = scannerKind(tool);
    if (typeof runId !== 'string' || !runId || !kind) return;
    const set = setFor(runId, kind);
    selectStarted(set);
    announce(`${spokenName(set)} started.`);
    replyToScannerForm({ requestId, tool, runId, message: '' });
  }
  /** A DefectDojo or SonarQube start the Workbench refused: the form that sent it says why. */
  function scannerStartFailed({ requestId, tool, message }) {
    replyToScannerForm({
      requestId,
      tool,
      runId: null,
      message: text(message) || 'The review set could not start.',
    });
  }
  /** runId is the new set's, or null when the start was refused, and message then says why. */
  function replyToScannerForm({ requestId, tool, runId, message }) {
    document.dispatchEvent(
      new CustomEvent('threatlint:scanner-set-reply', {
        detail: { requestId, tool, runId, message },
      }),
    );
  }

  // ── Stopping and dismissing ──
  function stopSet(runId) {
    const set = sets.get(runId);
    if (!set) return;
    if (!send({ action: KINDS[set.kind].cancel, runId })) {
      toast('The Workbench is not connected. Stop the set once it reconnects.', true);
      return;
    }
    set.stopRequested = true;
    set.view?.setStopping(true);
    render();
  }
  function cancelAcknowledged({ runId, accepted }) {
    const set = runId ? sets.get(runId) : null;
    if (!set) return;
    set.stopRequested = false;
    const name = spokenName(set);
    if (accepted) {
      notify(
        set.kind === 'servicenow'
          ? `Stopping ${name}. Service updates already underway may finish.`
          : `Stopping ${name}. Findings already reviewed keep their reports in Findings.`,
      );
    } else {
      set.view?.setStopping(false);
      announce(`${name} had already finished.`);
    }
    render();
  }
  /**
   * Dismisses a set here and on the Workbench. A set the Workbench may still hold (it listed it, or
   * it was restored from this session before its family's list came) stays when the Workbench is
   * not connected, as the next list would only bring it back: false then.
   */
  function dismissSet(set) {
    if (
      (set.summary || !heard.has(familyOf(set.kind))) &&
      !send({ action: KINDS[set.kind].dismiss, runId: set.runId })
    )
      return false;
    dismissedHere.add(`set:${set.runId}`);
    drop(set);
    return true;
  }

  // ── Report sets ──
  const live = job => LIVE_REPORT.has(job.status);
  /** Keeps whichever copy of an import is newer: a list can be older than an update it crossed. */
  function newer(current, job) {
    return current && (current.updatedAt ?? 0) > (job.updatedAt ?? 0) ? current : job;
  }
  async function loadReports() {
    // The list and the live updates come over separate connections: an import created while the
    // list is on its way can be announced live before the list, which does not have it yet.
    const crossed = new Set();
    listings.add(crossed);
    let items;
    try {
      items = await request('/api/scan-import');
    } catch {
      recheckReports();
      return; // the rows keep what the live updates said
    } finally {
      listings.delete(crossed);
    }
    items = Array.isArray(items) ? items : Array.isArray(items?.imports) ? items.imports : [];
    const listedReports = new Map(
      items
        .filter(job => typeof job?.id === 'string')
        .map(job => [job.id, newer(reports.get(job.id), job)]),
    );
    for (const id of crossed)
      if (!listedReports.has(id) && reports.has(id)) listedReports.set(id, reports.get(id));
    const before = [...reports.values()];
    reports.clear();
    for (const [id, job] of listedReports) reports.set(id, job);
    recheckReports();
    for (const job of before) if (reports.has(job.id)) reportEnded(job, reports.get(job.id));
    render();
  }
  /**
   * Reads the imports again after a while when a live one had no update: another Threatlint program on
   * this computer may run it, and that one sends its updates to nobody here.
   */
  function recheckReports() {
    if (recheck !== null || ![...reports.values()].some(live)) return;
    renewed.clear();
    recheck = setTimeout(() => {
      recheck = null;
      if ([...reports.values()].some(job => live(job) && !renewed.has(job.id))) void loadReports();
      else recheckReports();
    }, REPORT_RECHECK_MS);
  }
  /** Says that an import ended, when it was live before. */
  function reportEnded(before, job) {
    if (live(job)) return;
    stoppingReports.delete(job.id);
    if (!before || !live(before)) return;
    const outcome = { done: 'triaged', error: 'failed', cancelled: 'stopped' }[job.status];
    const name = reportNames(visibleReports()).get(job.id) || reportName(job);
    notify(`${name} ${outcome || 'finished'}.`, job.status === 'error');
  }
  function reportUpdated({ id, status, detail, scanImport }) {
    if (typeof id !== 'string' || !id) return;
    for (const crossed of listings) crossed.add(id);
    const before = reports.get(id);
    const job = {
      ...before,
      ...(scanImport && typeof scanImport === 'object' ? scanImport : {}),
      id,
    };
    if (typeof status === 'string') job.status = status;
    if (detail !== undefined) job.detail = detail;
    reports.set(id, job);
    renewed.add(id);
    recheckReports();
    reportEnded(before, job);
    render();
  }
  function reportName(job) {
    return text(job.title) || text(job.filename) || 'Scan report';
  }
  /**
   * Each listed report's name. Reports have no set number, so one that shares its name with
   * another (the same file uploaded twice) says when it started, "shop-scan.pdf, started 14:02",
   * and one still the same is numbered by start, "… (2)": rows, controls and announcements
   * otherwise could not be told apart.
   */
  function reportNames(jobs) {
    const names = new Map();
    for (const [name, group] of groupBy(jobs, reportName)) {
      const timed = job =>
        group.length > 1 && clock(job.createdAt)
          ? `${name}, started ${clock(job.createdAt)}`
          : name;
      for (const [label, same] of groupBy(group, timed))
        same
          .sort((a, b) => time(a.createdAt) - time(b.createdAt))
          .forEach((job, index) =>
            names.set(job.id, same.length > 1 ? `${label} (${index + 1})` : label),
          );
    }
    return names;
  }
  function groupBy(items, keyOf) {
    const groups = new Map();
    for (const item of items) {
      const key = keyOf(item);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(item);
    }
    return groups;
  }
  /** Report sets dismissed in this profile, kept across sessions (the Workbench keeps the imports). */
  function dismissedReports() {
    if (!dismissed) {
      const ids = read(profileStore, DISMISSED_KEY, []);
      dismissed = Array.isArray(ids) ? ids.filter(id => typeof id === 'string') : [];
    }
    return new Set(dismissed);
  }
  /** Live imports, then those finished in the last REPORT_WINDOW_MS, at most MAX_REPORTS. */
  function visibleReports() {
    const dismissed = dismissedReports();
    const now = Date.now();
    return [...reports.values()]
      .filter(
        job =>
          !dismissed.has(job.id) &&
          (live(job) || now - time(job.updatedAt ?? job.createdAt) <= REPORT_WINDOW_MS),
      )
      .sort((a, b) => live(b) - live(a) || time(b.createdAt) - time(a.createdAt))
      .slice(0, MAX_REPORTS);
  }
  async function stopReport(job, name) {
    stoppingReports.add(job.id);
    render();
    try {
      const result = await request(`/api/scan-import/${encodeURIComponent(job.id)}/cancel`, {
        method: 'POST',
        body: '{}',
      });
      if (result?.accepted) announce(`Stopping ${name}.`);
      else {
        stoppingReports.delete(job.id);
        announce(`${name} had already finished.`);
      }
    } catch (error) {
      stoppingReports.delete(job.id);
      toast(error.message, true);
    }
    render();
  }
  function dismissReport(job) {
    dismissed = [...dismissedReports(), job.id].slice(-MAX_DISMISSED);
    write(profileStore, DISMISSED_KEY, dismissed);
    dismissedHere.add(`report:${job.id}`);
    return true;
  }
  function openReport(job) {
    showView('scanimport');
    document.dispatchEvent(
      new CustomEvent('threatlint:scan-import-follow', { detail: { id: job.id } }),
    );
  }

  // ── List ──
  /**
   * ServiceNow: "9 closed · 2 noted · 1 error", closed and noted always. DefectDojo and
   * SonarQube: "5 false positive · 3 true positive · 1 error", both verdicts always. The other
   * results show when there are any.
   */
  function resultsText(kind, results = {}) {
    const parts =
      kind === 'servicenow'
        ? [`${results.closed || 0} closed`, `${results.noted || 0} noted`]
        : [
            `${results.falsePositive || 0} false positive`,
            `${results.truePositive || 0} true positive`,
          ];
    if (results.ambiguous) parts.push(`${results.ambiguous} ambiguous`);
    if (results.blocked) parts.push(`${results.blocked} blocked`);
    if (results.error) parts.push(plural(results.error, 'error'));
    if (results.skipped) parts.push(`${results.skipped} skipped`);
    return parts.join(' · ');
  }
  function countsText(set, status, { total, done, results, groups }) {
    // A set that ended before it listed its records (its setup check failed, say) reviewed none
    // of them.
    if (total == null && !ACTIVE.has(status)) return 'Nothing reviewed';
    if (set.kind !== 'servicenow') {
      if (status === 'searching') return `Searching ${KINDS[set.kind].label}…`;
      if (total == null) return 'Starting…';
    } else if (total == null)
      return groups?.total ? `Reading ${plural(groups.total, 'task')}…` : 'Reading the tasks…';
    return `${done || 0} / ${total} · ${resultsText(set.kind, results)}`;
  }
  /**
   * "AVIT…, SCTASK…, ISST… +12 more" for ServiceNow, "123, DOJO-124 +3 more" or "by filter"
   * before the search for DefectDojo and SonarQube: the first records entered, from the summary
   * or the view.
   */
  function previewOf(set, summary, local) {
    let preview, count;
    if (set.kind !== 'servicenow') {
      const filter = summary ? summary.input?.filter === true : local.input.filter;
      // Before the search the summary's preview stands for the filter, not for a finding.
      if (summary && summary.total == null && filter) return 'by filter';
      preview = summary
        ? Array.isArray(summary.preview)
          ? summary.preview
          : []
        : local.input.references.slice(0, 3);
      count = summary ? (summary.total ?? summary.input?.references ?? 0) : local.total;
      if (!preview.length) return filter ? 'by filter' : '';
    } else if (summary) {
      preview = Array.isArray(summary.preview) ? summary.preview : [];
      const { avits = 0, sctasks = 0, issts = 0 } = summary.input || {};
      count = avits + sctasks + issts;
    } else {
      const all = [...local.input.avits, ...local.input.sctasks, ...local.input.issts];
      preview = all.slice(0, 3);
      count = all.length;
    }
    if (!preview.length) return '';
    return `${preview.join(', ')}${count > preview.length ? ` +${count - preview.length} more` : ''}`;
  }
  function setModel(set) {
    const kind = KINDS[set.kind];
    const summary = set.summary;
    // The Workbench's summary when there is one; the view's own count walks every card.
    const local = summary ? null : localOf(set);
    const status = summary?.status || local.status;
    const active = ACTIVE.has(status);
    const counts = summary
      ? {
          total: summary.total,
          done: summary.done,
          results: summary.results,
          groups: summary.groups,
        }
      : { total: local.total, done: local.done, results: local.results };
    const name = nameOf(set);
    const created = summary?.createdAt || set.createdAt || local?.startedAt;
    return {
      key: `set:${set.runId}`,
      kind: set.kind,
      kindLabel: kind.label,
      name,
      spoken: spokenName(set),
      title: titleOf(set),
      monogram: kind.monogram,
      meta: [
        set.kind === 'servicenow' ? '' : kind.label,
        previewOf(set, summary, local),
        clock(created) && `started ${clock(created)}`,
      ]
        .filter(Boolean)
        .join(' · '),
      status,
      pill: Object.hasOwn(SET_STATUS, status) ? SET_STATUS[status] : [text(status), ''],
      active,
      createdAt: time(created),
      progress: {
        total: counts.total,
        results: counts.results || {},
        keys: kind.results,
        indeterminate:
          active && (status === 'expanding' || status === 'searching' || counts.total == null),
      },
      counts: countsText(set, status, counts),
      canStop: active && canReview(),
      stopping: status === 'stopping' || set.stopRequested,
      canDismiss: !active && canReview(),
      stop: () => stopSet(set.runId),
      dismiss: () => dismissSet(set),
    };
  }
  function reportModel(job, name = reportName(job)) {
    const status = Object.hasOwn(REPORT_STATUS, job.status) ? job.status : 'queued';
    const running = LIVE_REPORT.has(status);
    const [monogram, label] = Object.hasOwn(SOURCES, job.source)
      ? SOURCES[job.source]
      : ['SC', text(job.source) || 'Scan report'];
    const counts = job.counts || {};
    return {
      key: `report:${job.id}`,
      kind: 'report',
      kindLabel: label,
      name,
      spoken: name,
      title: name,
      monogram,
      meta: [
        label,
        text(job.model?.model),
        clock(job.createdAt) && `started ${clock(job.createdAt)}`,
      ]
        .filter(Boolean)
        .join(' · '),
      status,
      pill: REPORT_STATUS[status],
      active: running,
      createdAt: time(job.createdAt),
      progress: running ? { indeterminate: true } : null,
      counts: running
        ? text(job.detail) || REPORT_DETAIL[status]
        : status === 'done'
          ? `${plural(counts.total || 0, 'finding')} · ${counts.tp || 0} TP · ${counts.fp || 0} FP · ${counts.unverified || 0} unverified`
          : text(job.error),
      canStop: running && canReview(),
      stopping: stoppingReports.has(job.id),
      canDismiss: !running && canReview(),
      stop: () => void stopReport(job, name),
      dismiss: () => dismissReport(job),
      job,
    };
  }
  function models() {
    const visible = visibleReports();
    const names = reportNames(visible);
    return [
      ...[...sets.values()].filter(shown).map(setModel),
      ...visible.map(job => reportModel(job, names.get(job.id))),
    ];
  }
  /** Whether a selection key names something this page can show (a set just created counts). */
  function known(key) {
    if (key === 'new') return true;
    const id = key.slice(key.indexOf(':') + 1);
    if (key.startsWith('set:')) return sets.has(id);
    return key.startsWith('report:') && visibleReports().some(job => job.id === id);
  }
  /**
   * One row per entry, built once and repainted in place so focus and the selection survive
   * updates; its progress has one segment per result its kind counts.
   */
  function rowFor(model) {
    if (rows.has(model.key)) return rows.get(model.key);
    const key = model.key;
    const id = `review-set-row-${++rowSerial}`;
    const item = el('li', 'review-set-row');
    const main = el('button', 'review-set-main');
    main.type = 'button';
    main.setAttribute('aria-controls', 'triage-pane');
    main.addEventListener('click', () => {
      select(key);
      // Stacked in one column, the selected set's view is below the whole list: bring it into view.
      if (env.window.matchMedia?.(STACKED)?.matches)
        $('triage-pane').scrollIntoView?.({ block: 'start' });
    });
    const monogram = el('span', 'agent-monogram review-set-monogram');
    monogram.setAttribute('aria-hidden', 'true');
    const body = el('span', 'review-set-body');
    const head = el('span', 'review-set-head');
    const title = el('span', 'review-set-title');
    title.id = `${id}-title`;
    // The kind, which the monogram shows, for the row's name; ServiceNow rows say it nowhere else.
    const kind = el('span', 'review-set-kind');
    kind.id = `${id}-kind`;
    kind.hidden = true;
    const pill = el('span', 'operations-pill');
    pill.id = `${id}-pill`;
    head.append(title, kind, pill);
    const meta = el('span', 'review-set-meta small subtle');
    meta.id = `${id}-meta`;
    // The counts below say the same in words, so the bar is decoration for assistive technology.
    const bar = el('span', 'fp-progress review-set-progress');
    bar.setAttribute('aria-hidden', 'true');
    const segments = Object.fromEntries(
      (model.progress?.keys || []).map(result => {
        const segment = el('span', `fp-progress-seg seg-${kebab(result)}`);
        bar.append(segment);
        return [result, segment];
      }),
    );
    const counts = el('span', 'review-set-counts small');
    counts.id = `${id}-counts`;
    body.append(head, meta, bar, counts);
    main.append(monogram, body);
    // A name that holds still (title, kind, status), and the progress as the description: a screen
    // reader speaks a focused control's name again whenever it changes, and the counts change with
    // every record reviewed.
    main.setAttribute('aria-labelledby', `${title.id} ${kind.id} ${pill.id}`);
    main.setAttribute('aria-describedby', `${meta.id} ${counts.id}`);
    const row = {
      item,
      main,
      monogram,
      title,
      kind,
      pill,
      meta,
      bar,
      segments,
      counts,
      model: null,
    };
    // Stopping… is aria-disabled, not disabled, so a keyboard user's focus stays on it.
    row.stop = button('Stop', 'button secondary small-button', () => {
      if (!row.model.stopping) row.model.stop();
    });
    row.dismiss = button('Dismiss', 'button secondary small-button', () => {
      const next = neighbour(row.item);
      if (row.model.dismiss() === false) {
        toast(NOT_CONNECTED_DISMISS, true);
        return;
      }
      render();
      (next?.querySelector('.review-set-main') || $('review-sets-new')).focus();
    });
    const actions = el('span', 'review-set-actions');
    actions.append(row.stop, row.dismiss);
    item.append(main, actions);
    rows.set(key, row);
    return row;
  }
  function neighbour(item) {
    return item.nextElementSibling || item.previousElementSibling;
  }
  function paint(row, model) {
    row.model = model;
    row.item.dataset.status = model.status;
    row.item.dataset.kind = model.kind;
    row.item.classList.toggle('selected', selected === model.key);
    if (selected === model.key) row.main.setAttribute('aria-current', 'true');
    else row.main.removeAttribute('aria-current');
    setText(row.monogram, model.monogram);
    setText(row.title, model.title);
    setText(row.kind, model.kindLabel);
    // In its own case, for assistive technology; styles.css shows it in capitals.
    setText(row.pill, model.pill[0]);
    row.pill.className = `operations-pill ${model.pill[1]}`.trim();
    setText(row.meta, model.meta);
    setText(row.counts, model.counts);
    row.bar.hidden = !model.progress;
    if (model.progress) {
      row.bar.classList.toggle('indeterminate', model.progress.indeterminate);
      const { total, results = {} } = model.progress;
      for (const [result, segment] of Object.entries(row.segments))
        segment.style.width =
          total && !model.progress.indeterminate
            ? `${((results[result] || 0) / total) * 100}%`
            : '0%';
    }
    row.stop.hidden = !model.canStop;
    if (model.stopping) row.stop.setAttribute('aria-disabled', 'true');
    else row.stop.removeAttribute('aria-disabled');
    setText(row.stop, model.stopping ? 'Stopping…' : 'Stop');
    row.stop.setAttribute('aria-label', `Stop ${model.name}`);
    row.dismiss.hidden = !model.canDismiss;
    row.dismiss.setAttribute('aria-label', `Dismiss ${model.name}`);
  }
  /** Puts the rows in order, touching the list only when the order changed. */
  function place(list, entries) {
    const items = entries.map(model => {
      const row = rowFor(model);
      paint(row, model);
      return row.item;
    });
    const current = [...list.children];
    if (items.length !== current.length || items.some((item, index) => item !== current[index]))
      list.replaceChildren(...items);
  }
  function render() {
    if (selected !== 'new' && !known(selected)) {
      // The selected entry left: dismissed here, or removed from outside (another page's Dismiss,
      // the Workbench's retention, the report limits). The form takes the pane, and focus inside
      // the pane moves to New review set, which is now the current entry.
      const gone = rows.get(selected)?.model;
      const paneFocused = $('fpreview-results').contains(document.activeElement);
      const here = dismissedHere.has(selected);
      select('new');
      if (gone && !here) announce(`${gone.spoken} was removed from Review sets.`);
      if (paneFocused) $('review-sets-new').focus({ preventScroll: true });
      dismissedHere.clear();
      return;
    }
    const entries = models();
    const newest = (a, b) => b.createdAt - a.createdAt;
    const running = entries.filter(model => model.active).sort(newest);
    const finished = entries.filter(model => !model.active).sort(newest);
    const focused = document.activeElement;
    const holder = focused
      ? [...rows.entries()].find(([, row]) => row.item.contains(focused))
      : null;
    const before = [...$('review-sets-running').children, ...$('review-sets-finished').children];
    place($('review-sets-running'), running);
    place($('review-sets-finished'), finished);
    for (const key of [...rows.keys()])
      if (!entries.some(model => model.key === key)) rows.delete(key);
    if (holder) keepFocus(focused, holder, before);
    dismissedHere.clear();
    $('review-sets-running-count').textContent = String(running.length);
    $('review-sets-running-group').hidden = !running.length;
    $('review-sets-finished-count').textContent = String(finished.length);
    $('review-sets-finished-group').hidden = !finished.length;
    $('review-sets-clear').hidden = !canReview();
    $('review-sets-empty').hidden = entries.length > 0;
    if (selected === 'new') $('review-sets-new').setAttribute('aria-current', 'true');
    else $('review-sets-new').removeAttribute('aria-current');
    const count = $('fpreview-nav-count');
    count.textContent = String(running.length);
    count.hidden = !running.length;
    count.setAttribute('aria-label', `${plural(running.length, 'review set')} running`);
    if (limits) {
      // Scan imports have their own queue; every other kind counts towards the set limit.
      const counted = running.filter(model => model.kind !== 'report').length;
      $('review-sets-limits').textContent =
        `${counted} of ${limits.sets} ServiceNow, DefectDojo and SonarQube sets running · ${plural(limits.slots, 'review slot')} shared by all sets`;
    }
    if (selected.startsWith('report:')) showPane();
  }
  /**
   * Keyboard focus that was in a row stays in the list: on the same control when the row moved (a
   * set finishing goes from Running to Finished), on the row's Dismiss or the row itself when the
   * control is gone (Stop, once the set ends), and on the nearest remaining row, or New review set,
   * when the row left the list.
   */
  function keepFocus(focused, [key, row], before) {
    let target;
    if (rows.has(key)) target = usable(focused) ? focused : [row.dismiss, row.main].find(usable);
    else {
      const index = before.indexOf(row.item);
      const remaining = item => [...rows.values()].some(other => other.item === item);
      const next = [...before.slice(index + 1), ...before.slice(0, index).reverse()].find(
        remaining,
      );
      target = next?.querySelector('.review-set-main') || $('review-sets-new');
    }
    if (target && document.activeElement !== target) target.focus({ preventScroll: true });
  }
  /** The parallel-reviews note, with the Workbench's own shared slot count once it is known. */
  function explainLimits() {
    if (!limits) return;
    $('fpreview-concurrency-note').textContent =
      `Reviews at once in this set, from 1 to 8; choose 1 for sequential reviews, or fewer for local models and provider rate limits. All running sets share ${plural(limits.slots, 'review slot')}, so a set may wait for a free one, and service updates run one at a time across all sets. Stopping a set cancels its queued and active reviews; updates already underway may finish.`;
  }

  // ── Selection and the pane ──
  function select(key) {
    selected = known(key) ? key : 'new';
    write(sessionStore, SELECTED_KEY, selected);
    showPane();
    render();
  }
  function showPane() {
    const pane = $('fpreview-results');
    const form = $('review-set-new');
    form.hidden = selected !== 'new';
    pane.hidden = selected === 'new';
    if (selected === 'new') {
      reportCard = null;
      pane.replaceChildren();
      return;
    }
    const id = selected.slice(selected.indexOf(':') + 1);
    if (selected.startsWith('report:')) {
      const model = models().find(entry => entry.key === selected);
      if (model) showReport(pane, model);
      return;
    }
    reportCard = null;
    const set = sets.get(id);
    if (set.view && localOf(set)) {
      if (pane.firstChild !== set.view.element) {
        pane.replaceChildren(set.view.element);
        set.view.mounted?.();
      }
      return;
    }
    // No log here yet. A running set's events arrive by themselves (broadcast, and replayed on
    // every connect); a finished one from before this session is fetched once.
    const waiting = el('section', 'fp-run review-set-loading');
    const note = el(
      'p',
      'small subtle',
      state.connected
        ? `Loading the history of ${nameOf(set)}…`
        : 'Connect to the Workbench to load the history of this set.',
    );
    note.setAttribute('role', 'status');
    waiting.append(el('h2', '', titleOf(set)), note);
    pane.replaceChildren(waiting);
    if (set.summary && !set.summary.active && !set.attaching)
      set.attaching = send({ action: KINDS[set.kind].attach, runId: id });
  }
  /**
   * A report set's summary card; Open follows the import in the scan report view. It is built once
   * per report and then updated in place, as a triaging import reports each tool call: a card
   * rebuilt each time would move a screen reader's place, and refocus a new button, on every tick.
   * Its actions are rebuilt only when which of them it offers changes.
   */
  function showReport(pane, model) {
    if (reportCard?.key !== model.key || pane.firstChild !== reportCard.element) {
      reportCard = reportCardFor(model);
      pane.replaceChildren(reportCard.element);
    }
    const card = reportCard;
    card.model = model;
    setText(card.heading, model.title);
    setText(card.meta, model.meta);
    setText(card.detail, model.counts);
    card.detail.classList.toggle('fp-status-warn', model.status === 'error');
    setText(card.pill, model.pill[0]);
    card.pill.className = `operations-pill ${model.pill[1]}`.trim();
    setText(card.open, 'Open in scan report view');
    card.open.setAttribute('aria-label', `Open ${model.name} in the scan report view`);
    const offered = JSON.stringify([model.canStop, model.canDismiss]);
    if (card.offered !== offered) {
      card.offered = offered;
      reportActions(card);
    }
    if (card.stop) {
      setText(card.stop, model.stopping ? 'Stopping…' : 'Stop');
      // aria-disabled, not disabled, so a keyboard user's focus stays on it.
      if (model.stopping) card.stop.setAttribute('aria-disabled', 'true');
      else card.stop.removeAttribute('aria-disabled');
      card.stop.setAttribute('aria-label', `Stop ${model.name}`);
    }
    card.dismiss?.setAttribute('aria-label', `Dismiss ${model.name}`);
  }
  function reportCardFor(model) {
    const element = el('section', 'report-card review-set-report');
    element.setAttribute('aria-labelledby', 'review-set-report-title');
    const monogram = el('span', 'agent-monogram', model.monogram);
    monogram.setAttribute('aria-hidden', 'true');
    const info = el('div', 'report-card-info');
    const heading = el('h2', 'operations-break');
    heading.id = 'review-set-report-title';
    const meta = el('p', 'operations-break');
    const detail = el('p', 'review-set-report-detail');
    info.append(heading, meta, detail);
    const actions = el('div', 'report-card-actions');
    const pill = el('span', 'operations-pill');
    const card = { key: model.key, element, heading, meta, detail, pill, actions, model };
    card.open = button('Open in scan report view', 'button primary small-button', () =>
      openReport(card.model.job),
    );
    card.open.dataset.action = 'open';
    actions.append(pill, card.open);
    element.append(monogram, info, actions);
    return card;
  }
  /** Stop while the import runs, Dismiss once it ended; focus on one that went moves to another. */
  function reportActions(card) {
    const focused = card.actions.contains(document.activeElement) ? document.activeElement : null;
    card.stop?.remove();
    card.dismiss?.remove();
    card.stop = card.dismiss = null;
    if (card.model.canStop) {
      card.stop = button('Stop', 'button secondary small-button', () => {
        if (!card.model.stopping) card.model.stop();
      });
      card.stop.dataset.action = 'stop';
      card.actions.append(card.stop);
    }
    if (card.model.canDismiss) {
      card.dismiss = button('Dismiss', 'button secondary small-button', () => {
        card.model.dismiss();
        select('new');
        $('review-sets-new').focus();
      });
      card.dismiss.dataset.action = 'dismiss';
      card.actions.append(card.dismiss);
    }
    if (focused && !card.actions.contains(focused))
      (
        card.actions.querySelector(`[data-action="${focused.dataset.action}"]`) ||
        card.dismiss ||
        card.open
      ).focus();
  }
  /**
   * Dismisses every finished entry. A set that ran on the Workbench leaves it for every page, with
   * its log and the Post its reviewed findings still offer, and nothing brings it back: clearing
   * one asks first.
   */
  function clearFinished() {
    const finished = models().filter(model => !model.active);
    if (!finished.length) return;
    if (
      finished.some(model => model.kind !== 'report') &&
      typeof env.window.confirm === 'function' &&
      !env.window.confirm(
        `Clear ${plural(finished.length, 'finished review set')}? Sets that ran on the Workbench leave Review sets on every page, with their logs and any Post still offered for a reviewed finding. This cannot be undone.`,
      )
    )
      return;
    let cleared = 0;
    for (const model of finished) if (model.dismiss() !== false) cleared++;
    render();
    if (cleared) announce(`${plural(cleared, 'finished review set')} cleared.`);
    if (cleared < finished.length)
      toast('The Workbench is not connected. Clear the finished sets once it reconnects.', true);
    // The Clear finished button goes with the last finished set.
    if ($('review-sets-finished-group').hidden) $('review-sets-new').focus();
  }

  function wireReviewSets() {
    $('review-sets-new').addEventListener('click', () => {
      select('new');
      ($('triage-source') || $('fpreview-avits')).focus();
    });
    $('review-sets-clear').addEventListener('click', clearFinished);
    document.addEventListener('threatlint:view', event => {
      if (event.detail?.view === 'fpreview') void loadReports();
    });
    // The sonarreview and dojoreview shortcuts choose a scanner source in the new-set form.
    document.addEventListener('threatlint:triage-source', () => select('new'));
  }

  return { beginReviewSet, handleReviewSetEvent, restoreReviewSets, wireReviewSets };
});

/**
 * DefectDojo and SonarQube review sets: one set's status, progress and a card per finding.
 *
 * A DefectDojo or SonarQube review (by references, or by a filter the Workbench searches first) is a review set like
 * a ServiceNow one: it belongs to the Workbench, keeps going when the page is left or reloaded, and its events
 * (scanner_run_start, scanner_batch_start, scanner_item, scanner_batch_complete, scanner_batch_error) are applied
 * here live or as a replayed log. Nothing is written to the tool during the review: each decided finding offers its
 * own confirmed Post, which the review-sets list hands to scanners.js. The Workbench records a confirmed post in the
 * set's log (scanner_posted), so every page and every replay shows the finding posted and offers Post no more; this
 * view also keeps its own record of a post made here, for a set the Workbench no longer has.
 *
 * As fpreview-run.js: create(null) builds the view detached and hands it out as `element`, so the review-sets list
 * (workbench-review-sets.js) keeps a view per set applying its events and mounts only the selected one. Cards are
 * found through the view's own map, never by id, so a detached view works, and the ids inside it stay unique on the
 * page. sessionStorage keeps the log under the view's storeKey. All values are set as text.
 */
(() => {
  'use strict';
  const { el } = window.ThreatlintKernel;
  // Past this many stored events only final results and set events are kept, as fpreview-run.js does.
  const MAX_STORED = 4000;
  const TOOLS = { dojo: 'DefectDojo', sonar: 'SonarQube' };
  const STAGES = {
    queued: 'Queued',
    fetching: 'Fetching',
    checkout: 'Cloning',
    // The words fpreview-run.js uses for the same stages.
    triage: 'Reviewing',
    reported: 'Report saved',
    error: 'Error',
    cancelled: 'Cancelled',
  };
  // The results a final scanner_item counts as, in the order the progress bar shows them, with the
  // class of each one's segment (styles.css).
  const RESULTS = ['falsePositive', 'truePositive', 'ambiguous', 'error', 'skipped'];
  const SEGMENTS = {
    falsePositive: 'seg-false-positive',
    truePositive: 'seg-true-positive',
    ambiguous: 'seg-ambiguous',
    error: 'seg-error',
    skipped: 'seg-skipped',
  };
  const RUN_STATUS = {
    searching: 'Searching',
    running: 'Reviewing',
    complete: 'Complete',
    cancelled: 'Stopped',
    error: 'Failed',
    interrupted: 'Interrupted',
    ended: 'Ended · outcome unavailable',
  };
  const STATUS_STAGE = {
    searching: 'triage',
    running: 'triage',
    complete: 'done',
    cancelled: 'cancelled',
    error: 'error',
    interrupted: 'cancelled',
    ended: 'cancelled',
  };
  // Only a decided verdict is posted; an ambiguous one stays a report in Findings.
  const POSTABLE = new Set(['FALSE POSITIVE', 'TRUE POSITIVE']);

  const text = value => (value == null ? '' : String(value));
  const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
  const clock = at => {
    const date = new Date(at);
    return Number.isNaN(date.getTime())
      ? ''
      : date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  };
  const strings = value =>
    Array.isArray(value) ? value.filter(item => typeof item === 'string') : [];
  /** The Workbench's bucket rule for a final scanner_item. */
  function resultOf(event) {
    if (event.stage === 'error') return 'error';
    if (event.stage === 'cancelled') return 'skipped';
    if (event.disposition === 'FALSE POSITIVE') return 'falsePositive';
    return event.disposition === 'TRUE POSITIVE' ? 'truePositive' : 'ambiguous';
  }
  /** "5 false positive · 3 true positive · 1 error": the two verdicts always, the rest when there are any. */
  function resultsText(tally) {
    const parts = [`${tally.falsePositive} false positive`, `${tally.truePositive} true positive`];
    if (tally.ambiguous) parts.push(`${tally.ambiguous} ambiguous`);
    if (tally.error) parts.push(plural(tally.error, 'error'));
    if (tally.skipped) parts.push(`${tally.skipped} skipped`);
    return parts.join(' · ');
  }
  /** The report fields a card uses: a stored log keeps no findings or summaries. */
  function slim(event) {
    if (!event.report || typeof event.report !== 'object') return event;
    const { id, sessionId, previewUrl, pdfUrl, docxUrl, source } = event.report;
    return {
      ...event,
      report: {
        id,
        sessionId,
        previewUrl,
        pdfUrl,
        docxUrl,
        source: { semgrep: source?.semgrep === true },
      },
    };
  }
  function concurrency(execution, fallback) {
    return Number.isInteger(execution?.maxConcurrency) &&
      execution.maxConcurrency >= 1 &&
      execution.maxConcurrency <= 8
      ? execution.maxConcurrency
      : fallback;
  }
  const storage = () => window.ThreatlintProfile?.sessionStorage || sessionStorage;

  /**
   * options: tool ('dojo' or 'sonar'), storeKey (this view's sessionStorage log), title (the heading), onStop
   * (shows a Stop button in the header while the set runs and calls it on press), onPost(post) (offers Post on
   * each decided finding; post is { tool, reference, disposition, unverified, reportId, semgrep, posted(lines) })
   * and onSaveError(error) (a failed save; return true when space was freed, and the save is tried once more).
   */
  function create(
    root,
    {
      tool = 'dojo',
      storeKey = '',
      title: heading = 'Review set',
      onStop = null,
      onPost = null,
      onSaveError = null,
    } = {},
  ) {
    const label = TOOLS[tool] || 'Scanner';
    let run,
      persist = true,
      saveTimer = null,
      stored = [],
      replaying = false,
      stopping = false,
      discarded = false;
    const container = root || el('div', 'fp-run-view');

    // ── Layout ──
    const section = el('section', 'fp-run hidden');
    section.id = 'scanner-run';
    section.setAttribute('aria-labelledby', 'scanner-run-title');
    const header = el('header', 'fp-run-header');
    const spinner = el('span', 'fp-spinner');
    spinner.setAttribute('aria-hidden', 'true');
    const title = el('h2', '', heading);
    title.id = 'scanner-run-title';
    const status = el('span', 'avit-stage');
    status.id = 'scanner-run-status';
    const started = el('time', 'fp-run-time small subtle');
    header.append(spinner, title, status, started);
    // The one obvious place to stop the set this view shows; the review-sets list has the same action.
    const stop = onStop ? el('button', 'button secondary small-button fp-run-stop', 'Stop') : null;
    if (stop) {
      stop.type = 'button';
      stop.hidden = true;
      stop.addEventListener('click', () => {
        if (!stopping) onStop();
      });
      header.append(stop);
    }
    const bar = el('div', 'fp-progress');
    bar.id = 'scanner-progress';
    bar.setAttribute('role', 'progressbar');
    bar.setAttribute('aria-label', 'Findings reviewed');
    bar.setAttribute('aria-valuemin', '0');
    const segments = Object.fromEntries(
      RESULTS.map(result => {
        const segment = el('span', `fp-progress-seg ${SEGMENTS[result]}`);
        bar.append(segment);
        return [result, segment];
      }),
    );
    const counts = el('p', 'fp-run-counts');
    counts.id = 'scanner-counts';
    counts.setAttribute('aria-live', 'polite');
    const source = el('p', 'fp-run-tasks small subtle');
    source.id = 'scanner-source';
    const note = el('p', 'fp-run-note small');
    note.id = 'scanner-run-note';
    section.append(header, bar, counts, source, note);
    const cards = el('div', 'fpreview-cards scanner-cards');
    container.replaceChildren(section, cards);

    function reset() {
      run = {
        status: 'idle',
        total: 0,
        maxConcurrency: 1,
        items: new Map(),
        // The findings shown as posted.
        posted: new Set(),
        startedAt: null,
        input: { references: [], filter: false },
        model: '',
        error: '',
        // Whether any finding got under way: a set that fails before then did not start.
        progressed: false,
      };
      cards.replaceChildren();
      section.classList.add('hidden');
    }
    const running = () => run.status === 'searching' || run.status === 'running';

    // ── Cards ──
    function card(reference) {
      if (run.items.has(reference)) return run.items.get(reference);
      const node = el('article', 'avit-card scanner-card');
      node.id = `scanner-${tool}-${reference}`;
      const head = el('header');
      const spin = el('span', 'fp-spinner');
      spin.setAttribute('aria-hidden', 'true');
      const stage = el('span', 'avit-stage stage-queued', 'Queued');
      const disposition = el('span', 'avit-disposition');
      const updated = el('time', 'avit-updated small subtle');
      head.append(spin, el('span', 'avit-id', reference), stage, disposition, updated);
      const item = {
        node,
        stage,
        disposition,
        updated,
        detail: el('div', 'avit-detail'),
        outcome: el('ul', 'avit-outcome'),
        actions: el('div', 'avit-actions'),
        // "Result from Set 2": another review set reviewed this finding, and this one shows that result.
        shared: el('div', 'fp-shared small subtle'),
        post: null,
        result: null,
        active: false,
        tools: 0,
      };
      node.append(head, item.detail, item.outcome, item.actions, item.shared);
      cards.append(node);
      run.items.set(reference, item);
      return item;
    }
    function activate(item) {
      if (item.result) return;
      item.active = true;
      item.node.classList.add('active');
    }
    function update(event, at) {
      const item = card(event.reference);
      if (event.agentTool) {
        item.tools += Number.isInteger(event.repeat) && event.repeat > 0 ? event.repeat : 1;
        item.detail.textContent = `Inspecting the repository (${plural(item.tools, 'tool call')})…`;
        activate(item);
        return;
      }
      if (Object.hasOwn(STAGES, event.stage)) {
        item.stage.textContent = STAGES[event.stage];
        item.stage.className = `avit-stage stage-${event.stage === 'reported' ? 'done' : event.stage}`;
      }
      item.updated.textContent = clock(at);
      item.updated.dateTime = at;
      if (event.detail) item.detail.textContent = text(event.detail);
      if (event.disposition) {
        item.disposition.className = 'avit-disposition disposition-badge';
        item.disposition.textContent = text(event.disposition);
      }
      if (!event.done) {
        if (event.stage !== 'queued') activate(item);
        return;
      }
      item.result = resultOf(event);
      item.active = false;
      item.node.classList.remove('active');
      item.node.dataset.result = item.result;
      const owner = typeof event.sharedFrom?.name === 'string' ? event.sharedFrom.name : '';
      item.shared.textContent = owner ? `Result from ${owner}` : '';
      if (event.report && typeof event.report === 'object') reportActions(item, event);
    }
    function reportActions(item, event) {
      const report = event.report;
      const read = el('button', 'button secondary small-button', 'Read report ↗');
      read.type = 'button';
      read.addEventListener('click', () =>
        document.dispatchEvent(
          new CustomEvent('threatlint:open-report', {
            detail: { sessionId: report.sessionId, previewUrl: report.previewUrl },
          }),
        ),
      );
      item.actions.replaceChildren(read);
      const documentUrl = report.pdfUrl || report.docxUrl;
      // The Workbench serves a report's files itself: only a path on this origin becomes a link.
      if (typeof documentUrl === 'string' && /^\/(?![/\\])/.test(documentUrl)) {
        const file = el('a', 'button secondary small-button', report.pdfUrl ? '↓ PDF' : '↓ Word');
        file.href = window.ThreatlintProfile?.url?.(documentUrl) || documentUrl;
        file.download = '';
        item.actions.append(file);
      }
      if (onPost && POSTABLE.has(event.disposition) && typeof report.id === 'string') {
        const post = el('button', 'button primary small-button', `Post to ${label}…`);
        post.type = 'button';
        post.dataset.post = 'true';
        post.addEventListener('click', () =>
          onPost({
            tool,
            reference: event.reference,
            disposition: event.disposition,
            unverified: event.unverified,
            reportId: report.id,
            semgrep: report.source?.semgrep === true,
            posted: lines =>
              handle({ type: 'scanner_posted', reference: event.reference, lines: strings(lines) }),
          }),
        );
        item.actions.append(post);
        item.post = post;
      }
    }
    /** A confirmed post: what the tool did replaces the finding's Post. */
    function posted(event) {
      const item = run.items.get(event.reference);
      if (!item) return;
      run.posted.add(event.reference);
      item.post?.remove();
      item.post = null;
      // The review's own "Nothing was posted to <tool>." no longer holds: the post takes its place, ahead of the
      // " · reviewed in <set>" a set showing another set's result adds. A post can arrive twice (this page's record,
      // then the Workbench's), so the sentence is added once.
      const note = `Posted to ${label}.`;
      const detail = item.detail.textContent;
      if (!detail.includes(note))
        item.detail.textContent = /Nothing was posted to [^.]*\./.test(detail)
          ? detail.replace(/Nothing was posted to [^.]*\./, note)
          : `${detail} ${note}`.trim();
      item.outcome.replaceChildren(...strings(event.lines).map(line => el('li', '', line)));
    }

    // ── Summary ──
    function tally() {
      const results = Object.fromEntries(RESULTS.map(result => [result, 0]));
      for (const item of run.items.values()) if (item.result) results[item.result]++;
      return results;
    }
    function summarize() {
      section.classList.remove('hidden');
      const results = tally();
      const total = Math.max(run.total, run.items.size);
      const done = RESULTS.reduce((sum, result) => sum + results[result], 0);
      const active = [...run.items.values()].filter(item => item.active).length;
      const queued = Math.max(0, total - done - active);
      const live = running();
      const indeterminate = live && (run.status === 'searching' || !total);
      bar.classList.toggle('indeterminate', indeterminate);
      bar.setAttribute('aria-valuemax', String(total));
      if (indeterminate) {
        bar.removeAttribute('aria-valuenow');
        bar.setAttribute('aria-valuetext', `Searching ${label} for the matching findings`);
      } else {
        bar.setAttribute('aria-valuenow', String(done));
        bar.setAttribute(
          'aria-valuetext',
          `${done} of ${plural(total, 'finding')} reviewed${live ? `, ${active} active, ${queued} queued` : ''}`,
        );
      }
      for (const result of RESULTS)
        segments[result].style.width =
          total && !indeterminate ? `${(results[result] / total) * 100}%` : '0%';
      // A polite live region, summarized on every event (each tool call too): its nodes are
      // replaced only when its words change, as new nodes are spoken again even when they say the same.
      const rest = `${live ? ` · ${active} active · ${queued} queued` : ''} · ${resultsText(results)}`;
      if (counts.textContent !== `${done} / ${total}${rest}`)
        counts.replaceChildren(
          el('strong', 'fp-count-done', `${done} / ${total}`),
          document.createTextNode(rest),
        );
      status.textContent =
        live && stopping
          ? `Stopping · ${done} of ${total} reviewed`
          : run.status === 'running' && total
            ? `${done} of ${total} reviewed · ${active} active`
            : run.status === 'error' && !run.progressed
              ? // As fpreview-run.js says of a set that failed before any record got under way.
                'Did not start'
              : RUN_STATUS[run.status] || '';
      status.className = `avit-stage stage-${STATUS_STAGE[run.status] || 'queued'}`;
      if (stop) {
        // Stopping… is aria-disabled, not disabled, so a keyboard user's focus stays on it; once the
        // set ends and Stop hides, focus goes to the set's heading instead of the page.
        if (stopping) stop.setAttribute('aria-disabled', 'true');
        else stop.removeAttribute('aria-disabled');
        stop.textContent = stopping ? 'Stopping…' : 'Stop';
        if (!live && !stop.hidden && document.activeElement === stop) {
          stop.hidden = true;
          title.tabIndex = -1;
          title.focus();
        }
        stop.hidden = !live;
      }
      section.classList.toggle('active', live);
      section.setAttribute('aria-busy', String(live));
      if (run.startedAt) {
        started.textContent = `Started ${clock(run.startedAt)}`;
        started.dateTime = run.startedAt;
      }
      const entered = run.input.references.length;
      const chosen = run.input.filter
        ? entered
          ? `${plural(entered, 'finding')} entered and a filter search`
          : 'Findings from a filter search'
        : `${plural(entered, 'finding')} entered`;
      source.textContent = `${label} · ${chosen}${run.model ? ` · ${run.model}` : ''}. Nothing is posted to ${label} until you confirm each finding.`;
      const notes = [];
      if (live)
        notes.push(
          `Up to ${plural(run.maxConcurrency, 'review')} at once in this set, in the review slots all sets share.`,
        );
      if (run.error) notes.push(run.error);
      note.textContent = notes.join(' ');
      note.className = `fp-run-note small ${run.error ? 'fp-status-warn' : ''}`.trim();
    }
    /** Nothing is still in progress once the set ends: stop every spinner. */
    function settle() {
      stopping = false;
      for (const item of run.items.values()) {
        item.active = false;
        item.node.classList.remove('active');
      }
    }

    // ── Events ──
    function apply(event) {
      const at = event.at || new Date().toISOString();
      switch (event.type) {
        case 'scanner_run_start': {
          reset();
          const references = strings(event.references);
          run.status = event.filter === true ? 'searching' : 'running';
          run.startedAt = at;
          run.input = { references, filter: event.filter === true };
          run.model = text(event.model);
          run.total = references.length;
          run.maxConcurrency = concurrency(event.execution, run.maxConcurrency);
          for (const reference of references) card(reference);
          break;
        }
        case 'scanner_batch_start': {
          const references = strings(event.references);
          run.status = 'running';
          run.total = references.length;
          run.maxConcurrency = concurrency(event.execution, run.maxConcurrency);
          // The search's findings join the entered ones, and the cards follow the set's order.
          for (const reference of references) cards.append(card(reference).node);
          break;
        }
        case 'scanner_item':
          if (typeof event.reference !== 'string' || !event.reference) return;
          run.progressed = true;
          update(event, at);
          break;
        case 'scanner_posted':
          posted(event);
          break;
        case 'scanner_batch_complete':
          run.status = event.cancelled ? 'cancelled' : 'complete';
          settle();
          break;
        case 'scanner_batch_error':
          run.status = 'error';
          run.error = text(event.message) || 'The set could not finish';
          settle();
          break;
        case 'scanner_interrupted':
          if (!running()) return;
          // ended: the Workbench finished the set while this page was away and no longer has it, so
          // its outcome is unknown here; not a failure.
          run.status = event.ended === true ? 'ended' : 'interrupted';
          run.error = text(event.detail);
          settle();
          break;
        default:
          return;
      }
      if (!replaying) summarize();
    }

    // ── Session persistence ──
    function remember(event) {
      if (!persist) return;
      if (event.type === 'scanner_run_start') stored = [];
      // A post this page records and the Workbench's record of it are one post: the later one is kept.
      if (event.type === 'scanner_posted')
        stored = stored.filter(
          other => other.type !== 'scanner_posted' || other.reference !== event.reference,
        );
      const last = stored.at(-1);
      // Consecutive tool calls on one finding are stored as one event with a repeat count.
      if (event.agentTool && last?.agentTool && last.reference === event.reference)
        last.repeat = (last.repeat || 1) + 1;
      else if (stored.length < MAX_STORED || event.done || event.type !== 'scanner_item')
        stored.push(slim(event));
      clearTimeout(saveTimer);
      saveTimer = setTimeout(save, 200);
    }
    function save(retry = true) {
      if (discarded) return;
      try {
        storage().setItem(storeKey, JSON.stringify(stored));
      } catch (error) {
        // The set stays on the page; a full store may make room by dropping an older set's log.
        if (retry && onSaveError?.(error)) save(false);
      }
    }
    function handle(event) {
      const stamped = event.at ? event : { ...event, at: new Date().toISOString() };
      if (
        stamped.type !== 'scanner_run_start' &&
        !run.startedAt &&
        stamped.type !== 'scanner_batch_error'
      )
        apply({ type: 'scanner_run_start', at: stamped.at, tool, references: [], filter: false });
      remember(stamped);
      apply(stamped);
    }
    /** Applies a whole log (restore and replay) with one summary at the end, storing nothing. */
    function applyAll(events) {
      persist = false;
      replaying = true;
      try {
        for (const event of events) if (event && typeof event === 'object') apply(event);
      } catch {
        // A log this page cannot read ends there; the Workbench's replay brings the rest.
      } finally {
        replaying = false;
        persist = true;
      }
      if (run.status !== 'idle') summarize();
    }
    /** Shows this browser session's copy of the set on load, before the Workbench is reached. */
    function restore() {
      let events = [];
      try {
        events = JSON.parse(storage().getItem(storeKey) || '[]');
      } catch {
        events = [];
      }
      if (!Array.isArray(events) || events[0]?.type !== 'scanner_run_start') return false;
      stored = events;
      applyAll(events);
      return true;
    }
    /**
     * Replaces the view with the Workbench's log of the set. This page's own record of a post stays on it where the
     * Workbench's log has none (a post the Workbench could not record in the set).
     */
    function replay(events) {
      if (!Array.isArray(events) || events[0]?.type !== 'scanner_run_start') return false;
      const recorded = new Set(
        events.filter(event => event?.type === 'scanner_posted').map(event => event.reference),
      );
      const posts = stored.filter(
        event => event.type === 'scanner_posted' && !recorded.has(event.reference),
      );
      applyAll([...events, ...posts]);
      stored = [
        ...events
          .filter(
            (event, index) => index < MAX_STORED || event.done || event.type !== 'scanner_item',
          )
          .map(slim),
        ...posts,
      ];
      clearTimeout(saveTimer);
      save();
      return true;
    }

    function setTitle(name) {
      title.textContent = name;
      stop?.setAttribute('aria-label', `Stop ${name}`);
    }

    reset();
    setTitle(heading);
    return {
      element: container,
      setTitle,
      /** A stop was asked for (or refused: false); the header says so until the set ends. */
      setStopping(flag) {
        stopping = !!flag && running();
        if (run.status !== 'idle') summarize();
      },
      /** The set as this view has it, for a list row when the Workbench has no summary of it. */
      summary() {
        const results = tally();
        return {
          status: run.status,
          total: Math.max(run.total, run.items.size),
          done: RESULTS.reduce((sum, result) => sum + results[result], 0),
          results,
          startedAt: run.startedAt,
          input: { references: [...run.input.references], filter: run.input.filter },
        };
      },
      /** Forgets this view's stored log, and stops writing it for good. */
      discard() {
        clearTimeout(saveTimer);
        discarded = true;
        try {
          storage().removeItem(storeKey);
        } catch {
          /* nothing was stored */
        }
      },
      handle,
      restore,
      replay,
      /** The set no longer runs on the Workbench: interrupted, or `ended` there while this page was away. */
      interrupt(detail, ended = false) {
        handle({ type: 'scanner_interrupted', detail, ...(ended ? { ended: true } : {}) });
      },
      get running() {
        return running();
      },
      /** How many findings this view shows as posted, to compare with the Workbench's summary. */
      get posted() {
        return run.posted.size;
      },
    };
  }

  window.ThreatlintScannerRun = Object.freeze({ create });
})();

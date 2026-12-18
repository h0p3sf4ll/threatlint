/**
 * Finding triage: "ServiceNow updates to retry", the finished reviews whose ServiceNow update did
 * not complete.
 *
 * The Workbench keeps such a review's redacted report and PDF (web/lib/pending-writebacks.cjs) so
 * its ServiceNow update can be retried without a new review. This panel lists them as the
 * Workbench sends them (avit_writeback_pending, newest first): the AVIT, linked through
 * fpreview-run.js's recordLink (which owns the record-link check), the disposition, the ServiceNow
 * instance it was kept for, when it was kept, how many attempts failed, when it is deleted, and
 * the last error. Retry update and Discard call the page's callbacks; both are disabled while the
 * page cannot act (canAct: not connected) and while any retry is in progress, whether this page
 * started it (setRetrying) or the Workbench reports one (begin, sent to every page that watches
 * the review sets as avit_writeback_started, or render). Review sets may run meanwhile: the
 * Workbench runs a retry beside them, and refuses it while a set is reviewing that AVIT. A retry
 * whose last attempt may have been applied in part (outcomeUnknown) asks first, and tells the
 * page it was confirmed (the Workbench refuses it otherwise). A review whose update is already on
 * the AVIT (alreadyUpdated) offers only Discard. The panel is hidden while nothing is kept; when
 * its last item goes while it had focus, the page's focusFallback() moves focus out of it.
 * Every value from the Workbench is set as text.
 */
(() => {
  'use strict';
  const { el, button } = window.ThreatlintKernel;
  const DATE_TIME = { dateStyle: 'medium', timeStyle: 'short' };
  const DATE = { dateStyle: 'medium' };
  const UNAVAILABLE = 'Retry update and Discard are available when the Workbench is connected.';

  const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
  /** A <time> showing an ISO timestamp in local time, or the value itself when unreadable. */
  function time(value, options) {
    const date = new Date(value);
    const valid = typeof value === 'string' && !Number.isNaN(date.getTime());
    const node = el('time', '', valid ? date.toLocaleString([], options) : String(value ?? ''));
    if (valid) node.dateTime = value;
    return node;
  }
  /** The https origin of a ServiceNow instance value, or '' when it names none. */
  function originOf(value) {
    try {
      const url = new URL(String(value || ''));
      return url.protocol === 'https:' ? url.origin : '';
    } catch {
      return '';
    }
  }
  const hostOf = origin => (origin ? new URL(origin).host : '');
  const usable = item =>
    !!item && typeof item.id === 'string' && !!item.id && typeof item.avit === 'string';

  /**
   * options: retry(item) and discard(item) send the request and return true when it was sent;
   * canAct() says whether the page may act now; getServiceNowInstance() gives the configured
   * instance (record links of items kept without one, and the instance-change note);
   * focusFallback() moves focus to the page's stable element when the last item goes while the
   * panel had it. Discard asks window.confirm first, and so does a retry of an outcomeUnknown item;
   * retry(item, { confirmed }) says whether the user confirmed it.
   */
  function create(root, options = {}) {
    const {
      retry = () => false,
      discard = () => false,
      canAct = () => false,
      getServiceNowInstance = () => '',
      focusFallback = () => {},
    } = options;
    let items = [],
      reported = null, // the retry the Workbench last reported in progress
      started = null, // the retry this page asked for, until it ends
      progress = { id: null, detail: '' };

    const header = el('header', 'fp-pending-header');
    const title = el('h2', '', 'ServiceNow updates to retry');
    title.id = 'fpreview-pending-title';
    title.tabIndex = -1;
    const count = el('span', 'fp-pending-count small subtle');
    header.append(title, count);
    const note = el(
      'p',
      'fp-pending-note small subtle',
      'These reviews finished, but ServiceNow did not complete their update. Retry update sends the kept report to ServiceNow without a new review. Kept reviews are deleted 14 days after they were kept.',
    );
    const status = el('p', 'fp-pending-status small');
    status.id = 'fpreview-pending-status';
    status.setAttribute('role', 'status');
    status.setAttribute('aria-live', 'polite');
    const list = el('ul', 'fp-pending-list');
    list.id = 'fpreview-pending-list';
    root.setAttribute('aria-labelledby', title.id);
    root.replaceChildren(header, note, status, list);
    root.hidden = true;

    const current = () => started || reported;
    function instance() {
      try {
        return getServiceNowInstance() || '';
      } catch {
        return '';
      }
    }

    function onRetry(item) {
      if (current() || !canAct() || item.alreadyUpdated === true) return;
      // The last attempt's reply was lost: ServiceNow may hold part of the update already.
      const confirmed =
        item.outcomeUnknown === true &&
        window.confirm(
          `ServiceNow may already have applied part of this update to ${item.avit}. Check the AVIT first: retrying can add a second work note or closure. Retry anyway?`,
        );
      if (item.outcomeUnknown === true && !confirmed) return;
      if (!retry(item, { confirmed })) return;
      started = item.id;
      progress = { id: item.id, detail: '' };
      draw();
    }
    function onDiscard(item) {
      if (current() || !canAct()) return;
      const question = `Discard the kept review of ${item.avit}? ServiceNow is not updated with it, and the review cannot be recovered: only a new review of ${item.avit} replaces it.`;
      if (!window.confirm(question)) return;
      discard(item);
    }

    function itemNode(item, busy) {
      const node = el('li', 'fp-pending-item');
      node.dataset.id = item.id;
      const kept = originOf(item.instance);
      const configured = originOf(instance());
      const head = el('div', 'fp-pending-head');
      head.append(
        window.ThreatlintFpRun?.recordLink?.(item.avit, item.url || '', kept || instance()) ||
          el('span', 'avit-id', item.avit),
      );
      if (item.disposition)
        head.append(el('span', 'avit-disposition disposition-badge', item.disposition));
      node.append(head);
      if (item.id === busy) {
        node.classList.add('retrying');
        node.setAttribute('aria-busy', 'true');
        const working = el('span', 'fp-pending-progress small');
        const spinner = el('span', 'fp-spinner');
        spinner.setAttribute('aria-hidden', 'true');
        working.append(spinner, 'Updating ServiceNow…');
        head.append(working);
        if (progress.id === item.id && progress.detail)
          node.append(el('p', 'fp-pending-step small subtle', progress.detail));
      }
      const attempts = Number.isInteger(item.attempts) ? item.attempts : 0;
      const meta = el('p', 'fp-pending-meta small subtle');
      meta.append(
        kept ? `Kept for ${hostOf(kept)} on ` : 'Kept ',
        time(item.createdAt, DATE_TIME),
        ` · ${plural(attempts, 'attempt')} · deleted after `,
        time(item.expiresAt, DATE),
      );
      node.append(meta);
      const updated = item.alreadyUpdated === true;
      // The Workbench refuses the retry while ServiceNow is set to another instance; say so here (an item already
      // updated is never retried, so it only says to discard it).
      if (!updated && kept && configured && kept !== configured)
        node.append(
          el(
            'p',
            'fp-pending-instance small fp-status-warn',
            `ServiceNow is now set to ${hostOf(configured)}. Set it back to ${hostOf(kept)} to retry this update, or discard it.`,
          ),
        );
      if (item.lastError)
        node.append(el('p', 'fp-pending-error small', `Last error: ${item.lastError}`));
      if (updated)
        node.append(
          el(
            'p',
            'fp-pending-updated small fp-status-warn',
            `ServiceNow already has this review's update for ${item.avit}. Discard it: a retry would add the work note or closure again.`,
          ),
        );
      if (item.fixPrNotOpened === true)
        node.append(
          el(
            'p',
            'fp-pending-fixpr small fp-status-warn',
            'This review proposed a fix PR. A retry only updates ServiceNow and does not open it: the reviewed checkout was deleted. Review the AVIT again to propose the fix.',
          ),
        );
      const actions = el('div', 'fp-pending-actions');
      const again = button(
        'Retry update',
        'button secondary small-button',
        () => onRetry(item),
        `Retry update for ${item.avit}`,
      );
      again.dataset.action = 'retry';
      const drop = button(
        'Discard',
        'button danger small-button',
        () => onDiscard(item),
        `Discard the kept review of ${item.avit}`,
      );
      drop.dataset.action = 'discard';
      if (updated) actions.append(drop);
      else actions.append(again, drop);
      node.append(actions);
      return node;
    }

    /** Enables the buttons only while the page may act and no retry runs, and says why not. */
    function paint() {
      const busy = current();
      const allowed = !!canAct();
      for (const control of list.querySelectorAll('button')) control.disabled = !!busy || !allowed;
      const avit = items.find(item => item.id === busy)?.avit;
      status.textContent = !items.length
        ? ''
        : busy
          ? `Updating ServiceNow for ${avit || 'a kept review'}…`
          : allowed
            ? ''
            : UNAVAILABLE;
    }
    /** Moves focus out of the hidden panel, to the page's stable element, when it had it. */
    function leave() {
      try {
        focusFallback();
      } catch {
        /* the page has nowhere to send it */
      }
    }
    /**
     * Redraws the list. A button that had focus keeps it; focus elsewhere in the list goes to the
     * heading; when the last item went while the panel had focus, focusFallback() moves it.
     */
    function draw() {
      const active = document.activeElement;
      const inside = !!active && root.contains(active);
      const inList = inside && list.contains(active);
      // A button by its action, or the item's record link: put back on the same item after the redraw.
      const key = !inList
        ? ''
        : active.dataset?.action || (String(active.tagName).toUpperCase() === 'A' ? 'link' : '');
      const focused = key ? { id: active.closest('.fp-pending-item')?.dataset.id, key } : null;
      root.hidden = !items.length;
      count.textContent = items.length ? plural(items.length, 'kept review') : '';
      list.replaceChildren(...items.map(item => itemNode(item, current())));
      paint();
      if (!items.length) {
        if (inside) leave();
        return;
      }
      if (!inList) return;
      const node = focused
        ? [...list.querySelectorAll('.fp-pending-item')].find(
            item => item.dataset.id === focused.id,
          )
        : null;
      const control = !node
        ? null
        : focused.key === 'link'
          ? node.querySelector('.fp-pending-head a')
          : [...node.querySelectorAll('button')].find(b => b.dataset.action === focused.key);
      if (control && !control.disabled) control.focus();
      else title.focus();
    }
    /** After the page's connection or run state changed: the same list, its buttons updated. */
    function refresh() {
      paint();
      const active = document.activeElement;
      if (active && list.contains(active) && active.disabled && items.length) title.focus();
    }

    return {
      /** The kept reviews (avit_writeback_pending items) and the retry in progress, if any. */
      render(next, retrying = null) {
        items = Array.isArray(next) ? next.filter(usable) : [];
        reported = typeof retrying === 'string' && retrying ? retrying : null;
        draw();
      },
      /** The retry this page started (id), or null when it ended or can no longer be followed. */
      setRetrying(id) {
        const next = typeof id === 'string' && id ? id : null;
        if (!next && reported === started) reported = null;
        started = next;
        if (!next) progress = { id: null, detail: '' };
        draw();
      },
      /** The Workbench started a retry (avit_writeback_started, sent to every page). */
      begin(id) {
        if (typeof id !== 'string' || !id) return;
        reported = id;
        if (progress.id !== id && !started) progress = { id, detail: '' };
        draw();
      },
      /**
       * A retry ended (avit_writeback_done, or avit_writeback_error naming it). Returns true when
       * this page started it, so only that page reports how it ended.
       */
      end(id) {
        if (typeof id !== 'string' || !id) return false;
        const mine = id === started;
        if (mine) started = null;
        if (reported === id) reported = null;
        if (progress.id === id) progress = { id: null, detail: '' };
        draw();
        return mine;
      },
      /** A step of the retry in progress (an avit_item with writebackRetry): shown on its item. */
      step(event) {
        const id = event?.writebackRetry;
        if (!id || id !== current() || event.done || !event.detail) return;
        progress = { id, detail: String(event.detail) };
        draw();
      },
      refresh,
      /** The AVIT of a kept review, for messages that carry only its id. */
      avitOf(id) {
        return items.find(item => item.id === id)?.avit || null;
      },
      /** Whether a kept review of this AVIT is listed. */
      keeps(avit) {
        return !!avit && items.some(item => item.avit === avit);
      },
      /** The retry in progress: this page's, or the one the Workbench reported. */
      get retrying() {
        return current();
      },
      /** The retry this page started and still waits for. */
      get started() {
        return started;
      },
    };
  }

  window.ThreatlintFpPending = { create };
})();

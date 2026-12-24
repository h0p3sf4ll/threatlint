'use strict';

/**
 * The triage decisions of the open organization on the pages that show a finding: the findings table and
 * the report reader (workbench-reports.js) and Evidence & paths (finding-intelligence.js). The newest of
 * each finding is read once and kept while the page is open, and again only when a change number of the
 * organization moved (GET /api/organization/changes, asked every minute while such a page is shown).
 * With no organization open, and in the web app, it asks for nothing.
 *
 *   window.ThreatlintDecisions = {
 *     isOn()             whether the page shows the decisions of an organization
 *     check()            asks what changed and reads it; never rejects. Every minute and on focus it is
 *                        asked by itself while a sign-in is there, and once somebody has signed in again
 *     newest(finding)    the newest decision on { reportId, position, id, fingerprint }, or null
 *     history(reportId)  GET /api/organization/decisions/<id>
 *     note()             what to say beside the decisions: that the library has none, or how old these are
 *     said(decision)     '@login, date'
 *     list(decisions)    a list of decisions, newest first, as elements
 *   }
 *   threatlint:decisions   dispatched on document when the decisions or the note changed. Its detail is
 *                          { reports }: the ids of the reports with another decision than before, or
 *                          null when it may be any
 *
 * Reasons and evidence were written by other people: they are only ever set as text.
 */
(() => {
  const { el } = window.ThreatlintKernel;
  const CHECK_MS = 60 * 1000;
  /** A focus right after a check asks nothing. */
  const FOCUS_GAP_MS = 5 * 1000;
  const VIEWS = ['view-reports', 'view-intelligence', 'report-dialog'];
  const $ = id => document.getElementById(id);
  const organization = () =>
    window.ThreatlintProfile?.web ? null : (window.ThreatlintProfile?.organization ?? null);

  const state = {
    /** The newest decision of each decided finding, by report and position. */
    findings: new Map(),
    /** The change numbers they were read at, as text, and when that was last confirmed. */
    readAt: null,
    confirmedAt: null,
    isCurrent: true,
    /** What the server says about them, and why the last check failed. */
    notice: '',
    failure: '',
    checkedAt: 0,
    checking: null,
    isWatching: false,
  };
  const keyOf = (reportId, position) => `${reportId} ${position}`;
  const dateLabel = value => new Date(value).toLocaleString();

  async function api(path) {
    const { id } = organization();
    const url = `${path}?organization=${encodeURIComponent(id)}`;
    const response = await (window.ThreatlintProfile?.fetch || fetch)(url, { cache: 'no-store' });
    const answer = await response.json();
    if (response.ok && (answer.organization?.id ?? null) === id) return answer;
    // The status tells the page that another organization is open, or none (shared-organizations.js).
    if (response.ok || answer.code === 'organization_changed')
      void window.ThreatlintSharedLibrary?.api('/api/shared-library').catch(() => {});
    const message = answer.error || 'The decisions could not be read. Try again in a minute.';
    throw Object.assign(new Error(message), { code: answer.code });
  }

  function note() {
    if (state.isCurrent) return state.notice;
    return state.confirmedAt
      ? `The decisions of ${organization().name} as of ${dateLabel(state.confirmedAt)}. Newer ones cannot be read right now.`
      : state.failure;
  }

  async function read() {
    const { changes } = await api('/api/organization/changes');
    const numbers = `${changes.library} ${changes.decisions}`;
    if (numbers === state.readAt) {
      Object.assign(state, { isCurrent: true, confirmedAt: Date.now() });
      return;
    }
    const answer = await api('/api/organization/decisions');
    Object.assign(state, {
      findings: new Map(answer.findings.map(each => [keyOf(each.report, each.position), each])),
      readAt: answer.current ? numbers : null,
      confirmedAt: answer.at,
      isCurrent: answer.current,
      notice: answer.notice || '',
    });
  }

  /** The reports whose decisions differ between two such Maps of findings. */
  function changedReports(before, after) {
    const differs = key => JSON.stringify(before.get(key)) !== JSON.stringify(after.get(key));
    const changed = [...new Set([...before.keys(), ...after.keys()])].filter(differs);
    return [...new Set(changed.map(key => (after.get(key) ?? before.get(key)).report))];
  }

  /** isMissed: a page may have been refused meanwhile, so all of them draw the decisions again. */
  async function checkNow(isMissed) {
    const before = { findings: state.findings, note: note() };
    try {
      await read();
    } catch (error) {
      Object.assign(state, { isCurrent: false, failure: error.message });
    }
    const reports = changedReports(before.findings, state.findings);
    const isSaidOtherwise = isMissed || before.note !== note();
    if (reports.length || isSaidOtherwise)
      document.dispatchEvent(
        new CustomEvent('threatlint:decisions', {
          detail: { reports: isSaidOtherwise ? null : reports },
        }),
      );
  }

  function check({ isMissed = false } = {}) {
    if (!organization()) return Promise.resolve();
    watch();
    state.checkedAt = Date.now();
    state.checking ??= checkNow(isMissed).finally(() => {
      state.checking = null;
    });
    return state.checking;
  }

  function isShown() {
    const report = $('report-dialog');
    return VIEWS.some(id => (id === 'report-dialog' ? report?.open : $(id)?.hidden === false));
  }
  /** While nobody is signed in the server refuses, and the desktop's login page covers this one. */
  function isSignedOut() {
    const status = window.ThreatlintSharedLibrary?.status?.();
    return Boolean(status) && status.state !== 'signed_in';
  }
  function checkIfShown() {
    if (
      isSignedOut() ||
      document.hidden ||
      !isShown() ||
      Date.now() - state.checkedAt < FOCUS_GAP_MS
    )
      return;
    void check();
  }
  function watch() {
    if (state.isWatching) return;
    state.isWatching = true;
    window.addEventListener('focus', checkIfShown);
    setInterval(checkIfShown, CHECK_MS);
  }

  /** The newest decision on a finding of a list. A row that says something else now has none. */
  function newest({ reportId, position, id, fingerprint }) {
    const found = state.findings.get(keyOf(reportId, position));
    return found && found.findingId === id && found.fingerprint === fingerprint ? found : null;
  }

  const said = ({ by, at }) => `${by?.login ? `@${by.login}` : 'A member'}, ${dateLabel(at)}`;

  const placeOf = ({ path, line, reference }) =>
    [path && `${path}${line ? `:${line}` : ''}`, reference].filter(Boolean).join(' · ');
  function entry(decision) {
    const item = el('li', 'decision-entry');
    item.append(
      el('strong', '', decision.disposition),
      el('span', 'small subtle', ` ${said(decision)}`),
      el('p', 'small', decision.reason),
    );
    if (decision.safeBehavior)
      item.append(el('p', 'small', `Verified safe behavior: ${decision.safeBehavior}`));
    for (const { claim } of decision.basis) item.append(el('p', 'small', `Basis: ${claim}`));
    for (const evidence of decision.evidence) {
      const verified = evidence.verified ? 'Verified' : 'Reported';
      item.append(el('p', 'small subtle', `${verified} evidence: ${placeOf(evidence)}`));
      if (evidence.quote) item.append(el('pre', '', evidence.quote));
      if (evidence.method)
        item.append(el('p', 'small subtle', `How it was verified: ${evidence.method}`));
    }
    return item;
  }
  function list(decisions) {
    const all = el('ul', 'decision-list');
    all.append(...[...decisions].reverse().map(entry));
    return all;
  }

  document.addEventListener('threatlint:view', event => {
    if (['reports', 'intelligence'].includes(event.detail?.view)) void check();
  });
  // The desktop goes on with this page after its person has signed in again (shared-library.js).
  document.addEventListener('threatlint:signed-in', () => {
    if (isShown()) void check({ isMissed: true });
  });

  window.ThreatlintDecisions = Object.freeze({
    isOn: () => organization() !== null,
    check: () => check(),
    newest,
    history: reportId => api(`/api/organization/decisions/${encodeURIComponent(reportId)}`),
    note,
    said,
    list,
  });
})();

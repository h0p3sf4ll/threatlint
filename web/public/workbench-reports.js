'use strict';

// The Workbench shell's Findings page and report reader: the findings table and the Report
// library (every saved report the viewer may read, from GET /api/library/*: on the desktop every
// workspace's, in web mode the whole company's, each marked with its owner), the reader's tabs and
// findings, and their handoffs. app.js creates it with env and the shell names it needs.
(createReports => {
  window.ThreatlintWorkbenchReports = Object.freeze({ createReports });
})(function createReports(env, shell) {
  const { el, renderReportMarkdown: safeMarkdown } = env.window.ThreatlintKernel;
  const { document, window, location, setTimeout, clearTimeout } = env;
  const {
    $,
    state,
    profile,
    button,
    toast,
    request,
    agentById,
    showView,
    openSession,
    refreshSessions,
    setAttachment,
    choosePipeline,
    publishContext,
    FINDINGS_REVIEWER,
    tuneSourceScanner,
    openFalsePositiveActions,
  } = shell;
  // The severities the server parses a finding to (web/lib/reports.cjs). A badge's class comes
  // from this list, never from what a saved report holds; any other value is UNSPECIFIED.
  const SEVERITY_CLASSES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
  // What a library report's sourceKind is called when the server sends no sourceLabel.
  const SOURCE_LABELS = Object.freeze({
    'agent-review': 'Specialist review',
    'scan-import': 'Scan report upload',
    'scanner-review': 'Scanner review',
    'mcp-client-review': 'MCP client review',
    'runtime-scan': 'Runtime scan',
    'security-scan': 'Security scan',
    other: 'Other',
  });
  // The pill a report's ServiceNow upload shows, by upload state (classes from this fixed list).
  const UPLOAD_PILLS = Object.freeze({
    succeeded: 'operations-pill is-connected',
    pending: 'operations-pill is-running',
    uploading: 'operations-pill is-running',
    failed: 'operations-pill is-failed',
  });
  // Rows per request: the server's default page (GET /api/library/findings and /reports).
  const PAGE_SIZE = 50;
  // Typing in a search box reloads its list once the typing pauses for this long (ms).
  const SEARCH_DELAY = 300;
  // Report ids a handoff may name: the server's ids are UUIDs, so anything longer is not one.
  const MAX_REPORT_ID = 200;
  // The prefixes a report reader URL may have: the Workbench's own report JSON and the library's.
  const READER_PREFIXES = ['/api/report/', '/api/library/reports/'];
  // The viewer's own reports the shared library did not take, as GET /api/library/reports names
  // them: at most this many entries, each title and reason cut to these lengths.
  const UNPUBLISHED_MAX = 20;
  const UNPUBLISHED_TITLE_MAX = 200;
  const UNPUBLISHED_REASON_MAX = 300;
  // The longest ServiceNow upload message a library card shows.
  const UPLOAD_MESSAGE_MAX = 500;
  // Reports whose one-page summary covers the whole review rather than one finding. The server's
  // list is REVIEW_KINDS in web/lib/one-pager.cjs; web/tests/one-pager.test.cjs keeps them in step.
  const WHOLE_REVIEW_ONE_PAGER = new Set(['appsec-threat-modeler', 'appsec-architecture-reviewer']);
  // Specialists whose default one-pager covers the whole review; a named finding still gets its own
  // page. The list is SECURITY_REVIEWERS in web/lib/one-pager.cjs (web/tests/one-pager.test.cjs).
  const SECURITY_REVIEW_ONE_PAGER = new Set([
    'appsec-ai-security-reviewer',
    'appsec-api-security-reviewer',
    'appsec-auth-reviewer',
    'appsec-business-logic-reviewer',
    'appsec-chain-analyst',
    'appsec-cicd-auditor',
    'appsec-client-security-reviewer',
    'appsec-code-reviewer',
    'appsec-crypto-reviewer',
    'appsec-dependency-auditor',
    'appsec-iac-reviewer',
    'appsec-privacy-reviewer',
    'appsec-runtime-reviewer',
    'appsec-secrets-scanner',
    'appsec-secure-codegen-reviewer',
    'appsec-vulnerability-scanner',
    'appsec-xshell-detector',
  ]);
  // A review with no finding has a page only when it says it found nothing material: the same
  // pattern as _NO_MATERIAL in src/threatlint/review_one_pager.py and NO_MATERIAL in
  // web/lib/one-pager.cjs (web/tests/one-pager.test.cjs). Saved reports carry the server's answer for
  // the whole report as noMaterial; the summary is only TIER 1, so it is the fallback for older ones.
  const NO_MATERIAL_FINDINGS =
    /^(?![ \t]*>)(?:.*(?:\bno material (?:findings|threats|security regressions)\b|\bno chains in the supplied findings\b|\*\*(?:threats|findings) reviewed\*\*(?::|[ \t]*[—–-])[ \t]*(?:0|none)\b)|[ \t]{0,3}#{2,6}[ \t]+(?:\S[^\n]*?[ \t])?(?:risk[ \t]+level|overall[ \t]+risk)[ \t]*\r?\n(?:[ \t]*\r?\n)*[ \t]*(?:\*\*)?(?:clean|no chains)\b|[ \t]*(?:[-*+][ \t]+)?(?:\*\*[ \t]*)?(?:[^\s*:][^*\n:]*?)?\b(?:risk|security|exposure)[ \t]+level(?:\*\*)?[ \t]*(?::|[—–]|-(?=[ \t])|is\b)(?:\*\*)?[ \t]*(?:\*\*)?(?:clean|no chains)\b)/im;

  /**
   * One of the Findings page's lists. Each request takes the next sequence number, and an answer
   * whose number is no longer the latest (the filters changed while it was on its way) is dropped.
   * total is what the page shows (never fewer than the rows), reported the total the server last
   * gave, and pages how many pages the rows came from. notice says why the list started again;
   * stale marks a list a background check found changed while the reader was paging or using it;
   * recheck holds a background check that came while a page was loading, for when it is done.
   */
  const newList = () => ({
    items: [],
    total: 0,
    reported: 0,
    pages: 0,
    sequence: 0,
    loading: false,
    loaded: false,
    error: '',
    notice: '',
    stale: false,
    recheck: false,
  });
  const library = {
    findings: newList(),
    reports: newList(),
    // The viewer's own reports the shared library refused or could not take: [{ id, title, reason }].
    unpublished: [],
    // What the server says about where the list came from (the reports answer's notice): a desktop
    // signed in to a team library that could not reach it answers from this computer and says so,
    // as it does for a member it signed out, or whose earlier reports it does not list.
    notice: '',
    // The same from the findings answer, shown in the Findings section.
    findingsNotice: '',
    facets: null,
    facetsSequence: 0,
    facetsPending: null,
    // The report the findings table is narrowed to: { id, title } or null.
    scope: null,
    // A report card to bring into view once the library lists it (threatlint:show-findings).
    spotlight: '',
    timers: {},
  };
  // The finding the reader opened at (a row of the findings table): { report, findingId }, kept
  // while that report stays open, so a later render of its findings (the review overview) marks
  // the same card and keeps the focus on it.
  let readerFocus = null;

  const web = () => profile?.web === true;
  // Whether the library is shared with others: the web portal's, or a desktop Workbench signed in
  // to a team's library (shared-library.js). Owners, Only mine, Yours and the unpublished notice
  // follow it; who may delete a report is canDelete's.
  const shared = () => web() || profile?.shared === true;
  // The organization this page was loaded with ({ id, slug, name, role }), whose library the page
  // shows, or null: none is open, or the team library has no organizations.
  const organization = () =>
    !web() && profile?.shared === true && text(profile.organization?.id)
      ? profile.organization
      : null;
  // A team library without organizations lists only what was shared with it: On this computer lists
  // what is saved here instead, shared or not. With an organization, its menu leads to these.
  const besideLibrary = () => !web() && profile?.shared === true && !organization();
  const chosenHere = id => besideLibrary() && $(id).checked;
  const whole = value => (Number.isInteger(value) && value >= 0 ? value : 0);
  const count = (value, noun) => `${value} ${noun}${value === 1 ? '' : 's'}`;
  const text = value => (typeof value === 'string' ? value.trim() : '');
  const reportTitle = report => text(report?.title) || text(report?.label) || 'Untitled report';
  const libraryReaderUrl = id => `/api/library/reports/${encodeURIComponent(id)}`;
  const clip = (value, max) => (value.length > max ? `${value.slice(0, max - 1)}…` : value);
  // What tells a row of a list from its neighbours. A report is its id, which no other report has.
  // A finding's report and id are not enough (a report may repeat a finding id, and the library
  // lists both), so a finding is everything that names it: its report, id, title, severity, rule,
  // CWE, scanner, location and fingerprint, but not its triage outcome or how often it was found,
  // which may change while it is shown without moving it. Two findings may still match in all of these, so they never serve
  // to drop a row as already shown.
  const findingIdentity = finding =>
    JSON.stringify([
      text(finding?.reportId) || text(finding?.report?.id),
      ...['id', 'title', 'severity', 'rule', 'cwe', 'scanner', 'fingerprint'].map(name =>
        text(finding?.[name]),
      ),
      finding?.location ?? null,
    ]);
  const reportKey = report => text(report?.id);

  /** A server path under /api/ (never another origin or a protocol-relative URL), else ''. */
  function apiPath(value) {
    return typeof value === 'string' && /^\/api\/[^/\\]/.test(value) ? value : '';
  }

  /**
   * A report reader URL: a literal /api/report/ or /api/library/reports/ path that the URL parser
   * (and so fetch) also resolves inside the same prefix, else ''. fetch resolves dot segments
   * (also %2e) and backslashes first, so the path it would request is the one judged.
   */
  function readerUrl(value) {
    if (typeof value !== 'string') return '';
    const prefix = READER_PREFIXES.find(item => value.startsWith(item));
    if (!prefix) return '';
    const requested = new URL(value, 'http://workbench.invalid').pathname;
    return requested.startsWith(prefix) ? value : '';
  }

  /**
   * The reader URL a listed report names, or '' for one that waits to be delivered: that opens from the
   * library's own address, whose answer says whether it still waits. Its saved copy does not know.
   */
  const listedUrl = report => (report?.waiting === true ? '' : readerUrl(report?.previewUrl));

  /** A report id a handoff may name: a non-empty string of at most MAX_REPORT_ID characters. */
  function reportIdFrom(value) {
    return typeof value === 'string' && value.trim() && value.length <= MAX_REPORT_ID ? value : '';
  }

  function sourceLabel(report) {
    const label = text(report?.sourceLabel);
    if (label) return label;
    const kind = report?.sourceKind;
    return typeof kind === 'string' && Object.hasOwn(SOURCE_LABELS, kind)
      ? SOURCE_LABELS[kind]
      : SOURCE_LABELS.other;
  }

  function validDate(value) {
    if (value === null || value === undefined || value === '') return null;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  function formatDate(value) {
    const date = validDate(value);
    return date
      ? date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
      : 'Unknown date';
  }
  function formatDateTime(value) {
    const date = validDate(value);
    return date
      ? date.toLocaleString(undefined, {
          year: 'numeric',
          month: 'short',
          day: 'numeric',
          hour: '2-digit',
          minute: '2-digit',
        })
      : 'Unknown date';
  }

  /** `path` with each filled parameter appended, URI-encoded and in the order given. */
  function query(path, parameters) {
    const pairs = Object.entries(parameters)
      .filter(
        ([, value]) => value !== '' && value !== false && value !== null && value !== undefined,
      )
      .map(([name, value]) => `${name}=${encodeURIComponent(value === true ? '1' : value)}`);
    return pairs.length ? `${path}?${pairs.join('&')}` : path;
  }

  /** A download link to a server path, scoped to the web profile. */
  function downloadLink(label, url, accessibleLabel) {
    const link = el('a', 'button secondary small-button', label);
    link.href = profile?.url?.(url) || url;
    link.download = '';
    link.setAttribute('aria-label', accessibleLabel);
    return link;
  }

  function severityBadge(severity) {
    const known = SEVERITY_CLASSES.has(severity) ? severity : 'UNSPECIFIED';
    return el('span', `severity-badge severity-${known}`, text(severity) || 'UNSPECIFIED');
  }

  /**
   * The owner line of a library report in a shared library: the owner's name and, when it is the
   * viewer, Yours. One that the open organization's library does not have yet says so (waiting). A
   * report of the viewer's own that names no owner (a desktop answered from this computer after the
   * library signed it out) carries the viewer's name (else "You"), never "Unknown owner". One listed
   * because it is saved on this computer says only that.
   */
  function ownerNodes(report) {
    if (report?.here === true) return [el('span', 'library-elsewhere', 'On this computer')];
    const name =
      text(report?.owner?.name) ||
      (report?.mine === true
        ? text(profile?.user?.name) || text(profile?.user?.displayName) || 'You'
        : 'Unknown owner');
    const nodes = [el('span', 'library-owner', name)];
    if (report?.mine === true) nodes.push(el('span', 'library-yours', 'Yours'));
    if (report?.waiting === true) nodes.push(el('span', 'library-elsewhere', 'Not delivered yet'));
    return nodes;
  }

  /** "A", "A and B", "A, B and C": record numbers as the server's upload messages list them. */
  function listOf(numbers) {
    return numbers.length > 1
      ? `${numbers.slice(0, -1).join(', ')} and ${numbers.at(-1)}`
      : numbers[0] || '';
  }

  /**
   * Whether an upload message says no more than its pill: closing stops and ellipses, the
   * "the report" of the server's lines, and record numbers joined by commas or by "and" (older
   * uploads list them with commas) make no difference. A message cut off with an ellipsis (the
   * line of an upload to many records, past UPLOAD_MESSAGE_MAX) that the pill begins with says no
   * more than the pill either.
   */
  function sameAsPill(message, pill) {
    const bare = value =>
      value
        .replace(/[.…\s]+$/u, '')
        .replace(/ the report to /u, ' to ')
        .replace(/,\s+|\s+and\s+/gu, ', ');
    const said = bare(message);
    return said === bare(pill) || (/…\s*$/u.test(message) && bare(pill).startsWith(said));
  }

  /**
   * The ServiceNow upload of a library report as { pill, className, detail, tone, title }, or
   * null when there was nothing to upload. detail is a line of its own under the pill: the reason
   * a failed upload names (tone 'failed'); otherwise the upload's message when it says more than
   * the pill. A succeeded upload warns (tone 'warning') only when a record's report was attached
   * but a later step failed (the server's "Uploaded to X, but …", or the record's warning when the
   * line does not say what failed);
   * anything else the message adds, such as where an upload in progress has got to, is a note.
   */
  function uploadStatus(upload) {
    if (!upload || typeof upload !== 'object') return null;
    const records = (Array.isArray(upload.records) ? upload.records : []).filter(record =>
      text(record?.number),
    );
    const numbers = wanted =>
      listOf(
        records
          .filter(record => !wanted || record.state === wanted)
          .map(record => text(record.number)),
      );
    const message = clip(text(upload.message), UPLOAD_MESSAGE_MAX);
    const className = Object.hasOwn(UPLOAD_PILLS, upload.state)
      ? UPLOAD_PILLS[upload.state]
      : 'operations-pill is-stopped';
    const beyond = pill => (message && !sameAsPill(message, pill) ? message : '');
    if (upload.state === 'succeeded') {
      const pill = `Uploaded to ${numbers() || 'ServiceNow'}`;
      // A record whose report was attached but whose summary or record update failed.
      const warning = clip(
        text(records.find(record => record.state === 'succeeded' && text(record.warning))?.warning),
        UPLOAD_MESSAGE_MAX,
      );
      // The server's line names what failed ("…, but …") unless it was cut off first, as the line
      // of an upload to many records is: the record's warning then shows instead of that list.
      const named = /, but /u.test(message);
      return {
        pill,
        className,
        detail: warning && !named ? warning : beyond(pill) || warning,
        tone: warning || named ? 'warning' : 'note',
        title: message,
      };
    }
    if (upload.state === 'pending' || upload.state === 'uploading') {
      const pill = `Uploading to ${numbers() || 'ServiceNow'}…`;
      return { pill, className, detail: beyond(pill), tone: 'note', title: message };
    }
    if (upload.state === 'failed') {
      const failed = numbers('failed') || numbers();
      const uploaded = numbers('succeeded');
      const reason =
        text(records.find(record => record.state === 'failed' && text(record.message))?.message) ||
        message ||
        'The upload failed and the server gave no reason. Retry it from the scan report upload page.';
      return {
        pill: `${uploaded ? `Uploaded to ${uploaded} · ` : ''}Not uploaded${failed ? ` to ${failed}` : ''}`,
        className,
        detail: clip(reason, UPLOAD_MESSAGE_MAX),
        tone: 'failed',
        title: message || reason,
      };
    }
    const pill = 'ServiceNow upload status unknown';
    return { pill, className, detail: beyond(pill), tone: 'note', title: message };
  }

  // ── Workspace stats (Review code) ──

  /** The open workspace's saved reports, for the Review code stats and the journey. */
  async function refreshReports() {
    if (!state.session) {
      state.reports = [];
      return;
    }
    state.reports = await request(`/api/session/${state.session.id}/reports`);
    // A working copy is not a report that was saved here (lib/working-copies.cjs).
    const saved = state.reports.filter(report => !report.copyOf).length;
    $('stat-reports').textContent = saved;
    $('stat-reports-note').textContent = saved
      ? profile?.web
        ? 'Saved to your profile · ready for handoff'
        : `Saved ${organization() ? `for ${organization().name}` : 'locally'} · ready for handoff`
      : 'Ready when you are';
    publishContext();
  }

  // ── The library: counts, findings table and report list ──

  /**
   * A request to the library (GET /api/library/*). With an organization open its answers name the
   * organization they are for; one for another organization, or none, is never shown as the open
   * one's (another tab switched, or access was lost). The status then decides: when it names
   * another organization than this page was loaded with, the page loads again with that one, so this
   * cannot repeat for the same difference. Otherwise the request is sent once more. An answer
   * without the key (no organizations) is taken as it is.
   */
  async function libraryRequest(url) {
    const open = organization();
    if (!open) return request(url);
    const differs = answer =>
      Boolean(answer) &&
      typeof answer === 'object' &&
      answer.organization !== undefined &&
      (answer.organization?.id ?? null) !== open.id;
    let refused = null;
    const ask = async () => {
      try {
        return await request(url);
      } catch (error) {
        // The local server refuses (409) what it asked for one organization when another opened.
        if (error?.status !== 409) throw error;
        refused = error;
        return { organization: null };
      }
    };
    const answer = await ask();
    if (!differs(answer)) return answer;
    await confirmOpen(open);
    refused = null;
    const again = await ask();
    if (!differs(again)) return again;
    throw (
      refused ||
      new Error(
        `The answer was not for ${open.name}, so it is not shown. Load the page again, or try again in a minute.`,
      )
    );
  }

  /**
   * Returns while the status still names the organization this page was loaded with (open, null for
   * none). Else this throws, and the page loads again: shared-organizations.js, which hears the
   * status too, does that by its own rule (a review that runs in this window would be stopped by it,
   * and what is typed in the start forms is kept). Only without that script this does.
   */
  let reloading = false;
  async function confirmOpen(open) {
    const url = '/api/shared-library';
    const organizations = window.ThreatlintSharedLibrary;
    const status = await (organizations
      ? organizations.api(url)
      : request(url, { cache: 'no-store' }));
    if ((status?.organization?.active?.id ?? null) === (open?.id ?? null)) return;
    const changed = open
      ? `${open.name} is no longer open on this computer.`
      : 'An organization was opened on this computer.';
    if (state.running)
      throw new Error(`${changed} The page loads again when the review that is running here ends.`);
    if (organizations) throw new Error(`${changed} Load the page again.`);
    // The page's lists ask together: one of them loads it again.
    if (!reloading) location.reload();
    reloading = true;
    throw new Error(`${changed} Loading the page again…`);
  }

  /**
   * After a change elsewhere (a review, an agent or a scan import finished): reloads the findings
   * count (the nav count and the page summary) and, while the Findings page is shown, checks its
   * two lists without moving the rows, pages or focus the reader has (checkList). Never rejects.
   * Concurrent count loads share one request unless force (after a change the pending one may
   * predate).
   */
  function refreshLibrary({ force = false } = {}) {
    const loads = [loadFacets({ force })];
    if (state.view === 'reports') loads.push(checkList(FINDINGS), checkList(REPORTS));
    return Promise.all(loads).then(() => undefined);
  }

  /**
   * Reloads the count and, while the Findings page is shown, both lists from their first page:
   * on entering the page, on ↻ Refresh and after a delete. Never rejects.
   */
  function reloadLibrary({ force = false } = {}) {
    const loads = [loadFacets({ force })];
    if (state.view === 'reports') loads.push(loadFindings(), loadLibraryReports());
    return Promise.all(loads).then(() => undefined);
  }

  function loadFacets({ force = false } = {}) {
    if (library.facetsPending && !force) return library.facetsPending;
    const sequence = ++library.facetsSequence;
    const pending = (async () => {
      try {
        const facets = await libraryRequest('/api/library/facets');
        if (sequence !== library.facetsSequence) return;
        if (!facets || typeof facets !== 'object' || !Number.isInteger(facets.findings))
          throw new Error('the server answered without a findings count');
        library.facets = facets;
        $('report-nav-count').textContent = String(whole(facets.findings));
        $('report-nav-count').removeAttribute('title');
      } catch (error) {
        if (sequence !== library.facetsSequence) return;
        library.facets = null;
        $('report-nav-count').textContent = '–';
        $('report-nav-count').setAttribute(
          'title',
          `The findings count could not be loaded: ${error.message}`,
        );
      } finally {
        if (sequence === library.facetsSequence) library.facetsPending = null;
      }
      renderLibrarySummary();
    })();
    library.facetsPending = pending;
    return pending;
  }

  /** Whether the person only views the open organization's library: they start no work for it. */
  const viewer = () => organization()?.role === 'viewer';
  const nothingToView = () =>
    `There are no reports from ${organization().name} yet. Its analysts and administrators start the reviews.`;
  /** An empty list while the open organization cannot be reached: it says nothing of its reports. */
  const unreachable = list => organization() !== null && list.waiting;
  const notReached = () =>
    `The reports of ${organization().name} are shown when it can be reached again.`;

  /** Where the library's findings and reports come from, as the page says it. */
  function libraryScope(facets) {
    // Not the library: it cannot be reached, and these are the person's own.
    if (organization() && facets?.waiting === true)
      return `that ${whole(facets.reports) === 1 ? 'waits' : 'wait'} on this computer to be delivered to ${organization().name}`;
    if (!shared()) return 'saved on this computer, from every workspace';
    if (organization()) return `that everyone in ${organization().name} sees`;
    if (!web()) return 'shared with every member of your team’s library';
    const company = text(profile.user?.company?.name);
    return company ? `shared with everyone at ${company}` : 'saved to your personal profile';
  }

  function renderLibrarySummary() {
    const facets = library.facets;
    let summary = `Findings and reports ${libraryScope()}.`;
    if (facets) {
      summary = `${count(whole(facets.findings), 'finding')} in ${count(whole(facets.reports), 'report')} ${libraryScope(facets)}`;
      if (shared() && facets.waiting !== true && facets.mine && typeof facets.mine === 'object')
        summary += ` · yours: ${count(whole(facets.mine.findings), 'finding')} in ${count(whole(facets.mine.reports), 'report')}`;
      summary += '.';
    }
    $('reports-workspace').textContent = summary;
  }

  function findingFilters() {
    return {
      q: $('findings-search').value.trim(),
      severity: $('findings-severity').value,
      disposition: $('findings-disposition').value,
      source: $('findings-source').value,
      report: library.scope?.id || '',
      mine: shared() && !chosenHere('findings-here') && $('findings-mine').checked,
      here: chosenHere('findings-here'),
    };
  }
  function reportFilters() {
    return {
      q: $('library-search').value.trim(),
      source: $('library-source').value,
      mine: shared() && !chosenHere('library-here') && $('library-mine').checked,
      here: chosenHere('library-here'),
    };
  }
  const filtered = filters => Object.values(filters).some(Boolean);

  // The two lists: the answer's array key, what tells a row from its neighbours (rowOf) and
  // whether no two rows share it (unique), the page URL at an offset, the render, the status line
  // and Refresh button, and the elements whose focus a background check keeps.
  const FINDINGS = {
    list: library.findings,
    key: 'findings',
    noun: 'finding',
    rowOf: findingIdentity,
    unique: false,
    url: (offset, limit) => query('/api/library/findings', { ...findingFilters(), offset, limit }),
    render: options => renderFindingsTable(options),
    received: page => {
      library.findingsNotice = clip(text(page.notice), UNPUBLISHED_REASON_MAX);
    },
    status: 'findings-status',
    refresh: 'findings-refresh',
    regions: ['findings-rows', 'findings-empty', 'findings-more', 'findings-refresh'],
  };
  const REPORTS = {
    list: library.reports,
    key: 'reports',
    noun: 'report',
    rowOf: reportKey,
    unique: true,
    url: (offset, limit) => query('/api/library/reports', { ...reportFilters(), offset, limit }),
    render: options => renderReports(options),
    received: page => {
      library.unpublished = unpublishedFrom(page.unpublished);
      library.notice = clip(text(page.notice), UNPUBLISHED_REASON_MAX);
    },
    status: 'library-status',
    refresh: 'library-refresh',
    regions: ['report-list', 'library-more', 'library-refresh'],
  };

  /** One page of a list: the answer, which must hold an array under the list's key. */
  async function fetchPage(spec, offset, limit = PAGE_SIZE) {
    const page = await libraryRequest(spec.url(offset, limit));
    if (!page || !Array.isArray(page[spec.key]))
      throw new Error(
        `the server answered without a ${spec.key} list. Reload the page; if this persists, the Workbench server is older than this page.`,
      );
    return page;
  }

  /** Puts a page into a list, replacing its rows or (append) after them. */
  function takePage(spec, page, append) {
    const { list } = spec;
    if (append) {
      // loadPage checked that the page lines up with the rows shown, so it follows them as it is.
      // In a list whose rows each have their own key, a row shown already (one that moved down
      // while another came in above) is not shown twice; the next Load more then starts over.
      // Findings have no such key, and two of them may be alike, so none is dropped.
      const shown = spec.unique ? new Set(list.items.map(spec.rowOf)) : null;
      const rows = page[spec.key];
      list.items = [
        ...list.items,
        ...(shown ? rows.filter(item => !shown.has(spec.rowOf(item))) : rows),
      ];
      list.pages += 1;
    } else {
      list.items = page[spec.key];
      list.pages = 1;
    }
    list.reported = whole(page.total);
    // Only what waits on this computer: the organization cannot be reached.
    list.waiting = page.waiting === true;
    list.total = Math.max(list.reported, list.items.length);
    list.loaded = true;
    spec.received?.(page);
  }

  /**
   * Loads one page of a list: the first page (replacing its rows) or, with more, the next one
   * (appended). Pages are counted by offset, so the next page starts one row early, at the last
   * row shown: when another row is there, rows were published or deleted above it meanwhile (the
   * total may be the same) and the offsets no longer line up, so a row would show twice or never.
   * Then the list starts again from its first page, and its status line says why. A list a
   * background check marked changed stays marked after Load more appends (its first rows may be
   * outdated), until it loads from its first page again.
   */
  async function loadPage(spec, { more = false } = {}) {
    const { list } = spec;
    const sequence = ++list.sequence;
    const before = list.items.length;
    // The last row shown, which the next page must start with.
    const last = more && before ? spec.rowOf(list.items[before - 1]) : null;
    list.loading = true;
    list.error = '';
    list.notice = '';
    if (!more) list.stale = false;
    spec.render({ before });
    let appended = false;
    let restarted = false;
    try {
      let page =
        last === null ? await fetchPage(spec, 0) : await fetchPage(spec, before - 1, PAGE_SIZE + 1);
      if (sequence !== list.sequence) return;
      if (last !== null) {
        const [overlap, ...rest] = page[spec.key];
        if (overlap && spec.rowOf(overlap) === last) page = { ...page, [spec.key]: rest };
        else {
          page = await fetchPage(spec, 0);
          if (sequence !== list.sequence) return;
          restarted = true;
          list.stale = false;
          list.notice = `The ${spec.noun}s changed while more were loading, so the list starts again from the top.`;
        }
      }
      appended = more && !restarted;
      takePage(spec, page, appended);
    } catch (error) {
      if (sequence !== list.sequence) return;
      list.error = `Could not load ${more ? `more ${spec.noun}s` : `${spec.noun}s`}: ${error.message}`;
      if (!more) {
        list.items = [];
        list.total = 0;
        list.reported = 0;
        list.pages = 0;
      }
    }
    list.loading = false;
    spec.render({ before: appended ? before : 0, restarted });
    // A change signalled while this page was on its way may not be in it: check for it now.
    if (list.recheck) {
      list.recheck = false;
      void checkList(spec);
    }
  }

  function loadFindings({ more = false } = {}) {
    return loadPage(FINDINGS, { more });
  }

  function loadLibraryReports({ more = false } = {}) {
    return loadPage(REPORTS, { more });
  }

  /** Whether the keyboard focus is inside one of the elements with these ids. */
  function holdsFocus(ids) {
    const active = document.activeElement;
    return !!active && ids.some(id => $(id).contains(active));
  }

  /**
   * After a change elsewhere, checks a list the page shows against the server's first page
   * without disturbing what the reader is doing. An answer equal to what is shown changes
   * nothing. A list of one page, with no focus in it and no reader open over it, takes the new
   * page. Otherwise (pages added with Load more, a focused row, an open reader) the rows, pages
   * and focus stay, and the list says it changed and offers Refresh. A check that fails changes
   * nothing: the next one, or Refresh, tries again. A check that comes, or whose answer comes, while
   * a page is loading runs once that load is done (loadPage), since the page may predate the change.
   */
  async function checkList(spec) {
    const { list } = spec;
    if (list.loading) {
      list.recheck = true;
      return;
    }
    if (!list.loaded && !list.error) return;
    // A list that failed to load holds nothing to keep: load it again.
    if (!list.items.length && list.error) {
      if (!holdsFocus(spec.regions)) await loadPage(spec);
      return;
    }
    const sequence = list.sequence;
    let page;
    try {
      page = await fetchPage(spec, 0);
    } catch {
      return;
    }
    if (list.loading) {
      list.recheck = true;
      return;
    }
    // A load that started and ended meanwhile may have appended to rows that predate the change.
    if (sequence !== list.sequence) {
      await checkList(spec);
      return;
    }
    const rows = page[spec.key];
    if (
      whole(page.total) === list.reported &&
      JSON.stringify(rows) === JSON.stringify(list.items.slice(0, rows.length))
    ) {
      spec.received?.(page);
      spec.render({ before: 0, quiet: true });
      return;
    }
    if (list.pages <= 1 && !holdsFocus(spec.regions) && !$('report-dialog').open) {
      list.error = '';
      list.notice = '';
      list.stale = false;
      takePage(spec, page, false);
      spec.render({ before: 0 });
      return;
    }
    spec.received?.(page);
    list.stale = true;
    spec.render({ before: 0, quiet: true });
  }

  /**
   * The status line of a list: what is shown out of how many, loading, or what failed (in full
   * when rows stay on view; otherwise the list's empty state gives the reason), after why the
   * list started again or before the news that it changed.
   */
  function listStatus(list, noun) {
    if (list.loading && !list.items.length) return `Loading ${noun}s…`;
    if (list.error) return list.items.length ? list.error : `The ${noun}s could not be loaded.`;
    if (!list.loaded) return '';
    const shown = list.total
      ? `Showing ${list.items.length} of ${count(list.total, noun)}.`
      : `No ${noun}s to show.`;
    const stale = list.stale ? ` New or updated ${noun}s are available.` : '';
    return `${list.notice ? `${list.notice} ` : ''}${shown}${stale}`;
  }

  /** A list's status line and its Refresh button, shown once a background check found it changed. */
  function renderListStatus(spec) {
    const { list } = spec;
    $(spec.status).textContent = listStatus(list, spec.noun);
    $(spec.status).classList.toggle('library-error', !!list.error);
    $(spec.refresh).hidden = !list.stale || list.loading;
  }

  /**
   * Reloads a list from its first page for a control that goes once the reload starts (Refresh
   * after a background check, Try again): the section's heading takes the focus first.
   */
  function refreshList(spec, heading) {
    $(heading).focus?.();
    void loadPage(spec);
  }

  function scheduleSearch(name, load) {
    clearTimeout?.(library.timers[name]);
    library.timers[name] = setTimeout(() => {
      library.timers[name] = undefined;
      void load();
    }, SEARCH_DELAY);
  }
  function searchNow(name, load) {
    clearTimeout?.(library.timers[name]);
    library.timers[name] = undefined;
    void load();
  }

  /**
   * Mode-dependent controls: Only mine and the Owner column exist in a shared library only, and On
   * this computer, which Only mine does not narrow, only beside a team library.
   */
  function applyMode() {
    for (const list of ['findings', 'library']) {
      $(`${list}-mine-filter`).hidden = !shared();
      $(`${list}-here-filter`).hidden = !besideLibrary();
      $(`${list}-mine`).disabled = chosenHere(`${list}-here`);
    }
    $('findings-owner-heading').hidden = !shared();
  }

  /** An answer's notice in the element id. Unchanged, it is not written (nor read out) again. */
  function showNotice(id, notice) {
    const line = $(id);
    if (line.textContent !== notice) line.textContent = notice;
    line.hidden = !notice;
  }

  /**
   * The findings table. quiet updates only the status line (a background check that keeps the
   * rows). After Load more the first new row takes the focus the vanishing button may have had,
   * and after the list started again from the top, its first row does.
   */
  function renderFindingsTable({ before = 0, restarted = false, quiet = false } = {}) {
    const list = library.findings;
    applyMode();
    renderListStatus(FINDINGS);
    renderFindingsNotice();
    if (quiet) return;
    const rows = list.items.map(findingRow);
    $('findings-rows').replaceChildren(...rows);
    $('findings-table').hidden = !rows.length;
    $('findings-more').hidden = list.items.length >= list.total || !list.loaded;
    $('findings-more').disabled = list.loading;
    $('findings-more').textContent =
      list.loading && list.items.length ? 'Loading…' : 'Load more findings';
    renderScope();
    renderFindingsEmpty();
    if (list.loading || (!before && !restarted)) return;
    const first = rows[restarted ? 0 : before]?.querySelector('button');
    if (first) first.focus?.();
    else if ($('findings-more').hidden) $('findings-heading').focus?.();
  }

  function renderScope() {
    const scope = library.scope;
    $('findings-report-scope').hidden = !scope;
    if (!scope) return;
    const title =
      scope.title ||
      text(library.findings.items.find(item => item.report?.id === scope.id)?.report?.title);
    $('findings-report-name').textContent = title
      ? `Showing only the findings of "${title}".`
      : 'Showing only the findings of one report.';
  }

  function renderFindingsEmpty() {
    const list = library.findings;
    const empty = $('findings-empty');
    empty.replaceChildren();
    empty.hidden = list.items.length > 0 || list.loading || (!list.loaded && !list.error);
    if (empty.hidden) return;
    if (list.error) {
      empty.append(
        el('h3', '', 'Findings could not be loaded.'),
        el('p', '', list.error),
        // The button goes as the reload starts, so the section's heading keeps the focus.
        button('Try again', 'button secondary', () => refreshList(FINDINGS, 'findings-heading')),
      );
      return;
    }
    if (filtered(findingFilters())) {
      empty.append(
        el('h3', '', 'No findings match these filters.'),
        el('p', '', 'Clear the search, choose All in a filter, or show every report again.'),
        button('Clear filters', 'button secondary', clearFindingFilters),
      );
      return;
    }
    if (unreachable(list)) {
      empty.append(el('h3', '', 'No findings to show now.'), el('p', '', notReached()));
      return;
    }
    const someReports = whole(library.facets?.reports) > 0 || library.reports.items.length > 0;
    if (!someReports && viewer()) {
      empty.append(el('h3', '', 'No findings yet.'), el('p', '', nothingToView()));
      return;
    }
    empty.append(
      el('h3', '', someReports ? 'No structured findings yet.' : 'No findings yet.'),
      el(
        'p',
        '',
        someReports
          ? 'The saved reports hold no parsed finding blocks. Read a report in the Report library below for its conclusions, scope, and limitations.'
          : shared()
            ? 'Run a specialist from Review code or triage a scan report: every finding saved in this library appears here, with the report it came from.'
            : 'Run a specialist from Review code or triage a scan report: every finding saved on this computer appears here, with the report it came from.',
      ),
      button('See a sample findings report ↗', 'button secondary', openExample),
    );
  }

  // ── The shared decisions of an organization (organization-decisions.js) ────────

  /** The page's shared decisions while an organization is open, else null. */
  const sharedDecisions = () =>
    organization() && window.ThreatlintDecisions?.isOn() ? window.ThreatlintDecisions : null;
  /** How to draw the decision of a row of the findings table again. */
  const decisionCells = new WeakMap();

  /** The newest decision on a finding of the table, drawn into node; nothing without one. */
  function drawDecision(node, finding) {
    const decided = sharedDecisions()?.newest(finding);
    node.replaceChildren();
    if (decided)
      node.append(
        el('span', 'disposition-badge', `Decided: ${decided.disposition}`),
        el('span', 'library-location', sharedDecisions().said(decided)),
      );
  }
  /** Draws them all again where they stand: the rows, their order and the focus stay. */
  function redrawDecisions() {
    for (const row of $('findings-rows').children) decisionCells.get(row)?.();
    const note = sharedDecisions()?.note() || '';
    $('findings-decisions-note').textContent = note;
    $('findings-decisions-note').hidden = !note;
    void loadDecisions(state.report);
  }

  /**
   * Reads every decision about the open report and puts each on its finding: on the same place, ID and
   * text only, since the copy on this computer may be of another version than the library's.
   */
  async function loadDecisions(report) {
    if (!sharedDecisions() || !report?.id || report.example || !$('report-dialog').open) return;
    let answer;
    try {
      answer = await sharedDecisions().history(report.id);
    } catch (error) {
      answer = { failure: error.message };
    }
    if (state.report !== report) return;
    const before = JSON.stringify([report.decisionNote, report.decisionsRead]);
    report.decisionNote = answer.failure || answer.notice || sharedDecisions().note();
    if (!answer.failure) {
      report.decisionsRead = answer.findings;
      const byId = new Map(answer.decisions.map(decision => [decision.id, decision]));
      (report.findings || []).forEach((finding, position) => {
        // A working copy of another version than the library's: its findings may say something else.
        const other = report.copyOf && report.copyOf.version !== answer.version;
        const row = answer.findings.find(
          each =>
            !other &&
            each.positions.includes(position) &&
            each.findingId === finding.id &&
            each.fingerprint === finding.fingerprint,
        );
        finding.decisions = row ? row.decisions.map(id => byId.get(id)) : [];
        finding.reviewedDisposition = finding.decisions.at(-1)?.disposition;
      });
    }
    if (before !== JSON.stringify([report.decisionNote, report.decisionsRead])) renderFindings();
  }

  /** What is decided about a finding of the reader, and its history. */
  function decisionHistory(finding) {
    const newest = finding.decisions.at(-1);
    const details = el('details', 'decision-history');
    const count = finding.decisions.length;
    details.append(
      el(
        'summary',
        '',
        `Decided: ${newest.disposition} · ${sharedDecisions().said(newest)}${count > 1 ? ` · ${count} decisions` : ''}`,
      ),
      sharedDecisions().list(finding.decisions),
    );
    return details;
  }

  /** In how many reports the finding is, as a cell: a known one that was found again says so. */
  function foundCell(finding) {
    const found = whole(finding?.foundCount);
    const cell = el('td');
    if (!found) cell.append(el('span', 'subtle', 'Not counted'));
    else if (found === 1) cell.append('1');
    else cell.append(el('span', 'disposition-badge', `Found again · ${found} times`));
    return cell;
  }

  function findingRow(finding) {
    const report = finding?.report && typeof finding.report === 'object' ? finding.report : {};
    const row = el('tr');
    const title = text(finding?.title) || text(finding?.id) || 'Untitled finding';
    // The finding's own title names the button; its row holds its ID, report and owner.
    const open = button(title, 'text-button library-finding-open', () => void openFinding(finding));
    const what = el('td', 'library-wrap');
    what.append(open);
    if (text(finding?.location))
      what.append(el('span', 'library-location', text(finding.location)));
    const severity = el('td');
    severity.append(severityBadge(finding?.severity));
    const disposition = el('td');
    if (text(finding?.disposition))
      disposition.append(
        el(
          'span',
          'disposition-badge',
          finding.unverified === true
            ? `${text(finding.disposition)} · UNVERIFIED`
            : text(finding.disposition),
        ),
      );
    else disposition.append(el('span', 'subtle', 'None'));
    if (sharedDecisions()) {
      const decision = el('div', 'library-decision');
      disposition.append(decision);
      const draw = () => drawDecision(decision, finding);
      decisionCells.set(row, draw);
      draw();
    }
    row.append(
      el('td', 'library-mono', text(finding?.id)),
      what,
      severity,
      disposition,
      foundCell(finding),
      el('td', '', sourceLabel(report)),
      el('td', 'library-wrap', reportTitle(report)),
    );
    if (shared()) {
      const owner = el('td');
      owner.append(...ownerNodes(report));
      row.append(owner);
    }
    row.append(el('td', '', formatDate(report.createdAt)));
    return row;
  }

  /** Opens the report a row of the findings table came from, at that finding. */
  async function openFinding(finding) {
    const url =
      listedUrl(finding?.report) ||
      (reportIdFrom(finding?.reportId) ? libraryReaderUrl(finding.reportId) : '');
    if (!url) {
      toast('This finding names no report to open. Refresh the Findings page and try again.', true);
      return;
    }
    try {
      await openLibraryUrl(url, finding?.reportId || finding?.report?.id, {
        findingId: text(finding.id),
      });
    } catch (error) {
      toast(error.message, true);
    }
  }

  // Clear filters goes with the empty state it sits in, so the search box takes the focus.
  function clearFindingFilters() {
    $('findings-search').value = '';
    $('findings-severity').value = '';
    $('findings-disposition').value = '';
    $('findings-source').value = '';
    $('findings-mine').checked = false;
    $('findings-here').checked = false;
    library.scope = null;
    $('findings-search').focus?.();
    void loadFindings();
  }
  function clearReportFilters() {
    $('library-search').value = '';
    $('library-source').value = '';
    $('library-mine').checked = false;
    $('library-here').checked = false;
    $('library-search').focus?.();
    void loadLibraryReports();
  }

  /**
   * Narrows the findings table to one report's findings, every other filter cleared. here: the report
   * was listed as saved on this computer, where its findings are too.
   */
  function scopeFindings(reportId, title = '', here = false) {
    $('findings-search').value = '';
    $('findings-severity').value = '';
    $('findings-disposition').value = '';
    $('findings-source').value = '';
    $('findings-mine').checked = false;
    $('findings-here').checked = here;
    library.scope = { id: reportId, title };
  }

  /**
   * The viewer's own reports the shared library did not take (web mode): at most
   * UNPUBLISHED_MAX entries of { id, title, reason }, each cut to its length; [] for anything else.
   */
  function unpublishedFrom(value) {
    if (!Array.isArray(value)) return [];
    return value
      .filter(item => item && typeof item === 'object')
      .slice(0, UNPUBLISHED_MAX)
      .map(item => ({
        id: text(item.id),
        title: clip(text(item.title) || 'Untitled report', UNPUBLISHED_TITLE_MAX),
        reason: clip(
          text(item.reason) || 'The library gave no reason. Ask your administrator.',
          UNPUBLISHED_REASON_MAX,
        ),
      }));
  }

  /**
   * One line of the unpublished notice. A report the library holds an earlier version of comes
   * with a reason that starts "Not updated" (the card lists that version): the line says so first.
   */
  function unpublishedLine(entry) {
    const updated = /^Not updated( yet)?:\s*/u.exec(entry.reason);
    const place = organization() ? `${organization().name}’s library` : 'the shared library';
    if (!updated) return `Not in ${place}: ${entry.title} — ${entry.reason}`;
    const reason = entry.reason.slice(updated[0].length);
    return `Not updated in ${place}${updated[1] || ''}: ${entry.title} — ${reason.charAt(0).toUpperCase()}${reason.slice(1)}`;
  }

  /**
   * In a shared library, one plain line per own report the shared library refused or could not
   * take; beside it, the answer's notice (the desktop showing this computer's reports because the
   * team library could not be reached).
   */
  function renderUnpublished() {
    const entries = shared() ? library.unpublished : [];
    $('library-unpublished').replaceChildren(
      ...entries.map(entry => el('li', '', unpublishedLine(entry))),
    );
    $('library-unpublished').hidden = !entries.length;
    if (organization())
      $('library-unpublished').setAttribute(
        'aria-label',
        `Your reports that ${organization().name}’s library has not published or updated`,
      );
    const notice = shared() ? library.notice : '';
    showNotice('library-notice', notice);
  }

  /**
   * In a shared library, the findings answer's notice (the desktop showing this computer's findings,
   * and why), as the Report library shows its own: a findings-only reload says it too.
   */
  function renderFindingsNotice() {
    const notice = shared() ? library.findingsNotice : '';
    showNotice('findings-notice', notice);
  }

  /** A report card's Read report button: its first. */
  const readButton = card => card?.querySelector('button') || null;

  /**
   * The Report library: one card per report, or what to do when there is none. quiet updates
   * only the status line and the unpublished notice. After Load more the first new card's Read
   * report takes the focus the vanishing button may have had; after the list started again from
   * the top, the first card's does.
   */
  function renderReports({ before = 0, restarted = false, quiet = false } = {}) {
    const list = library.reports;
    applyMode();
    renderListStatus(REPORTS);
    renderUnpublished();
    if (quiet) return;
    $('library-more').hidden = list.items.length >= list.total || !list.loaded;
    $('library-more').disabled = list.loading;
    $('library-more').textContent =
      list.loading && list.items.length ? 'Loading…' : 'Load more reports';
    const container = $('report-list');
    container.replaceChildren();
    if (list.items.length) {
      const cards = list.items.map(reportCard);
      container.append(...cards);
      const spotlight =
        library.spotlight && cards.find(card => card.dataset.reportId === library.spotlight);
      if (spotlight) {
        library.spotlight = '';
        spotlight.setAttribute('aria-current', 'true');
        spotlight.scrollIntoView?.({ block: 'center' });
      }
      if (!list.loading && (before || restarted)) {
        const first = readButton(cards[restarted ? 0 : before]);
        if (first) first.focus?.();
        else if ($('library-more').hidden) $('library-heading').focus?.();
      }
      return;
    }
    if (list.loading || (!list.loaded && !list.error)) return;
    const empty = el('div', 'empty-state');
    if (list.error) {
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'The report library could not be loaded.'),
        el('p', '', list.error),
        // The button goes as the reload starts, so the section's heading keeps the focus.
        button('Try again', 'button secondary', () => refreshList(REPORTS, 'library-heading')),
      );
    } else if (filtered(reportFilters())) {
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'No reports match these filters.'),
        el('p', '', 'Clear the search or choose All sources to see every saved report.'),
        button('Clear filters', 'button secondary', clearReportFilters),
      );
    } else if (unreachable(list)) {
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'No reports to show now.'),
        el('p', '', notReached()),
      );
    } else if (viewer()) {
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'No reports yet.'),
        el('p', '', nothingToView()),
      );
    } else {
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'Your next decision starts here.'),
        el(
          'p',
          '',
          shared()
            ? 'Run a specialist from Review code or triage a scan report. Every report saved to this library is listed here, with its owner and downloads.'
            : 'Run a specialist from Review code or triage a scan report. Every report saved on this computer is listed here, with its downloads.',
        ),
        button('See a sample findings report ↗', 'button secondary', openExample),
      );
    }
    container.append(empty);
    if (restarted && !list.loading) $('library-heading').focus?.();
  }

  function reportCard(report) {
    const title = reportTitle(report);
    const agent = agentById(report.agentId);
    const card = el('article', 'report-card library-report');
    card.dataset.reportId = text(report.id);
    const info = el('div', 'report-card-info');
    const findings = whole(report.findingCount);
    info.append(
      el('h3', '', title),
      el(
        'p',
        '',
        [
          sourceLabel(report),
          text(report.workspace),
          formatDateTime(report.createdAt),
          count(findings, 'finding'),
        ]
          .filter(Boolean)
          .join(' · '),
      ),
    );
    const badges = el('div', 'library-report-badges');
    if (shared()) badges.append(...ownerNodes(report));
    // The viewer's own report saved by their Workbench on another computer: it reads and downloads
    // here, but what needs the saved copy (asking, triage, one pagers) runs on that computer.
    if (shared() && report.mine === true && !here(report))
      badges.append(el('span', 'library-elsewhere', 'Saved from another computer'));
    const upload = uploadStatus(report.upload);
    if (upload) {
      const pill = el('span', upload.className, upload.pill);
      if (upload.title) pill.setAttribute('title', upload.title);
      badges.append(pill);
    }
    if (badges.children.length) info.append(badges);
    if (upload?.detail)
      info.append(
        el(
          'p',
          upload.tone === 'failed'
            ? 'library-upload-message'
            : `library-upload-message ${upload.tone === 'warning' ? 'is-warning' : 'is-note'}`,
          upload.detail,
        ),
      );
    const issues = Number.isInteger(report.quality?.issueCount)
      ? whole(report.quality.issueCount)
      : Array.isArray(report.quality?.issues)
        ? report.quality.issues.length
        : 0;
    if (issues)
      info.append(
        el(
          'div',
          'report-card-status',
          `${count(issues, 'format item')} need${issues === 1 ? 's' : ''} review`,
        ),
      );
    const actions = el('div', 'report-card-actions');
    actions.append(
      button(
        'Read report ↗',
        'button primary small-button',
        () => {
          const url = listedUrl(report) || libraryReaderUrl(report.id);
          openLibraryUrl(url, report.id).catch(error => toast(error.message, true));
        },
        `Read report: ${title}`,
      ),
    );
    if (findings)
      actions.append(
        button(
          'View findings',
          'button secondary small-button',
          () => showFindings({ reportId: report.id, title, here: report.here === true }),
          `View findings of ${title}`,
        ),
      );
    for (const [label, url, format] of [
      ['↓ Markdown', report.mdUrl, 'Markdown'],
      ['↓ PDF', report.pdfUrl, 'PDF'],
      ['↓ Word', report.docxUrl, 'Word'],
    ]) {
      if (apiPath(url))
        actions.append(downloadLink(label, apiPath(url), `Download ${title} as ${format}`));
    }
    // The one-page PDF summary: of the whole review, or of its top finding (onePagerTitle).
    const summaryUrl = apiPath(onePagerUrl(report));
    if (summaryUrl) {
      const page = downloadLink(
        '↓ One page',
        summaryUrl,
        `Download a one-page PDF summary of ${title}`,
      );
      page.title = onePagerTitle(report);
      actions.append(page);
    }
    if (canDelete(report))
      actions.append(
        button(
          'Delete…',
          'button danger small-button',
          event => deleteReport(report, event.currentTarget),
          `Delete ${title}`,
        ),
      );
    card.append(el('span', 'agent-monogram', agent?.initials || 'TL'), info, actions);
    return card;
  }

  /**
   * Owners delete their own reports; in web mode, members who manage findings delete any, and in an
   * organization its administrators and analysts delete any, and a viewer none.
   */
  function canDelete(report) {
    if (organization()) return ['administrator', 'analyst'].includes(organization().role);
    return report.mine === true || (web() && profile?.permissions?.manageFindings === true);
  }

  async function deleteReport(report, control) {
    const title = reportTitle(report);
    const company = web() && text(profile.user?.company?.name);
    const open = organization();
    const owner =
      report.mine === false
        ? ` It was saved by ${text(report.owner?.name) || 'another member'}.`
        : '';
    const audience = company
      ? ` Everyone at ${company} loses access to it.`
      : open
        ? report.waiting === true
          ? ''
          : ` Everyone in ${open.name} loses access to it.`
        : shared() && !web()
          ? ' Every member of your team’s library loses access to it.'
          : '';
    // A desktop with a team library it is not signed in to deletes only this computer's copy.
    const away =
      !shared() &&
      profile?.sharedLibrary?.configured === true &&
      profile.sharedLibrary.schema !== '0004'
        ? ' If you shared it with your team library, it stays there until you sign in and delete it in the Report library.'
        : '';
    if (
      !window.confirm(
        `Delete "${title}" from the report library?${owner}${audience} Downloaded copies and tracker attachments will remain.${away}`,
      )
    )
      return;
    control.disabled = true;
    // The question named the organization, so the request does too: from a page left open after a
    // switch or a sign-out, the server deletes nothing (409). The status then decides, as for an
    // answer of the library.
    const meant =
      profile?.sharedLibrary?.schema === '0004' ? { organization: open?.id || 'none' } : {};
    try {
      await request(query(libraryReaderUrl(report.id), meant), {
        method: 'DELETE',
      }).catch(async error => {
        if (error.status === 409 && !web()) await confirmOpen(open);
        throw error;
      });
    } catch (error) {
      toast(`Could not delete "${title}": ${error.message}`, true);
      control.disabled = false;
      return;
    }
    if (state.report?.id === report.id) {
      $('report-dialog').close();
      state.report = null;
    }
    document.dispatchEvent(
      new CustomEvent('threatlint:report-deleted', { detail: { reportId: report.id } }),
    );
    forgetRunReport(report.id);
    toast('Report deleted from the library.');
    // The card goes with its Delete button: the next card (else the one before) takes the focus.
    const items = library.reports.items;
    const index = items.findIndex(item => item.id === report.id);
    const neighbour = index < 0 ? '' : reportKey(items[index + 1] || items[index - 1]);
    await reloadLibrary({ force: true });
    const card = neighbour
      ? [...$('report-list').children].find(item => item.dataset.reportId === neighbour)
      : null;
    (readButton(card) || $('library-heading')).focus?.();
    try {
      if (report.sessionId && state.session?.id === report.sessionId) await refreshReports();
      await refreshSessions();
    } catch (error) {
      toast(
        `The report was deleted, but the workspaces could not be refreshed: ${error.message}`,
        true,
      );
    }
  }

  /**
   * Shows the Findings page (threatlint:show-findings): narrowed to one report's findings when
   * reportId names one, and at the Report library, with that report's card in view, when section
   * is 'library'. Untrusted: an id of another shape shows every finding.
   */
  function showFindings(detail) {
    const reportId = reportIdFrom(detail?.reportId);
    const toLibrary = detail?.section === 'library';
    if (reportId) {
      const listed = library.reports.items.find(item => item.id === reportId);
      scopeFindings(
        reportId,
        text(detail?.title) || (listed ? reportTitle(listed) : ''),
        (detail?.here ?? listed?.here) === true,
      );
    } else library.scope = null;
    library.spotlight = toLibrary ? reportId : '';
    // Entering the page reloads all of it (the threatlint:view listener). On it already, only the
    // findings table changes, so the Report library keeps the pages already loaded.
    if (state.view === 'reports') {
      void loadFindings();
      if (library.spotlight) renderReports();
    } else showView('reports');
    $(toLibrary ? 'report-library' : 'findings-section').scrollIntoView?.({ block: 'start' });
  }

  // ── The reader ──

  /**
   * Shows the Findings page unless it is already shown: showing it again would reload its lists
   * and drop the pages the reader loaded.
   */
  function enterFindings() {
    if (state.view !== 'reports') showView('reports');
  }

  /**
   * Opens a report another view names (threatlint:open-report): by reportId through the library,
   * with no workspace switch, or by its reader URL (readerUrl), switching first to the workspace
   * of a Workbench report when no review runs. Anything else is ignored.
   */
  function openRequestedReport(detail) {
    const { sessionId, previewUrl } = detail || {};
    const reportId = reportIdFrom(detail?.reportId);
    if (reportId) {
      enterFindings();
      return openReportUrl(libraryReaderUrl(reportId)).catch(error => toast(error.message, true));
    }
    const url = readerUrl(previewUrl);
    if (!url) return Promise.resolve();
    const switching =
      url.startsWith('/api/report/') &&
      sessionId &&
      sessionId !== state.session?.id &&
      !state.running;
    return (switching ? openSession({ id: sessionId }) : Promise.resolve())
      .then(() => {
        enterFindings();
        return openReportUrl(url);
      })
      .catch(error => toast(error.message, true));
  }

  async function openReportUrl(url, options) {
    const report = await (url.startsWith('/api/library/') ? libraryRequest(url) : request(url));
    openReport(report, options);
  }
  /**
   * Opens a library report or finding by its reader URL. When that is this Workbench's saved copy
   * (/api/report/…) and the copy is gone (404: deleted here after the list loaded, or a shared
   * report whose copy on this computer was deleted while signed out), the library's copy opens.
   */
  async function openLibraryUrl(url, reportId, options) {
    try {
      await openReportUrl(url, options);
    } catch (error) {
      const id = reportIdFrom(reportId);
      if (error?.status !== 404 || !url.startsWith('/api/report/') || !id) throw error;
      await openReportUrl(libraryReaderUrl(id), options);
    }
  }
  async function openExample() {
    try {
      openReport(await request('/api/examples/fp-review'));
    } catch (error) {
      toast(error.message, true);
    }
  }
  // Another member's report (mine === false): its actions that need the report in the viewer's
  // own Workbench (ask, attach, triage, tuning, resolve, ticket, one pager) are not offered.
  const foreign = report => report?.mine === false;
  // Whether this Workbench holds the report's saved copy: a library report then reads from it
  // (/api/report/…) and names its workspace (sessionId, which the library gives only for a copy
  // saved here). A desktop signed in to a team library also lists the viewer's own reports saved
  // on another computer, which read from the library copy only.
  const here = report =>
    !report?.id || !!report.sessionId || String(report.previewUrl || '').startsWith('/api/report/');
  // The actions that need the saved copy in this Workbench: the viewer's own report, saved here, or
  // their working copy of another report of the open organization (lib/working-copies.cjs), the newest.
  const workable = report => !foreign(report) && here(report) && !report?.copyOf?.superseded;
  // Whether the viewer may get a working copy of a report that this Workbench does not hold.
  const mayWorkOn = report =>
    !!organization() && !!report?.id && !report.example && profile?.permissions?.review !== false;
  // How many parsed findings a report has: its findings (a saved report, the reader's payload) or,
  // on a Report library card, which lists none, its findingCount.
  const findingTotal = report =>
    Array.isArray(report?.findings) ? report.findings.length : whole(report?.findingCount);
  function onePagerUrl(report, findingId) {
    if (report?.example || !workable(report) || !report?.previewUrl?.endsWith('/json')) return '';
    const download = report.previewUrl.replace(/\/json$/, '/onepager');
    const wholeReview =
      findingTotal(report) ||
      (report.markdown
        ? NO_MATERIAL_FINDINGS.test(report.markdown)
        : (report.noMaterial ?? NO_MATERIAL_FINDINGS.test(report.summary || '')))
        ? download
        : '';
    // A Threat Model or Architecture Review has one page for the whole review and none per finding.
    if (WHOLE_REVIEW_ONE_PAGER.has(report.agentId)) return findingId ? '' : wholeReview;
    // A specialist's default page covers the whole review; a named finding gets its own page.
    if (SECURITY_REVIEW_ONE_PAGER.has(report.agentId) && !findingId) return wholeReview;
    if (!findingTotal(report)) return '';
    return findingId ? `${download}?finding=${encodeURIComponent(findingId)}` : download;
  }
  function onePagerTitle(report) {
    return WHOLE_REVIEW_ONE_PAGER.has(report.agentId) ||
      SECURITY_REVIEW_ONE_PAGER.has(report.agentId)
      ? 'One-page PDF summary of the whole review'
      : 'One-page PDF summary of the top finding';
  }
  /** The button that makes, or opens again, the working copy of a report's newest version. */
  function workOnControl(report, label) {
    const control = button(label, 'button primary small-button', async () => {
      control.disabled = true;
      try {
        const query = `organization=${encodeURIComponent(organization()?.id ?? 'none')}`;
        const { previewUrl } = await request(
          `/api/working-copies/${encodeURIComponent(report.id)}?${query}`,
          { method: 'POST' },
        );
        if (state.report !== report || !$('report-dialog').open) return;
        const findingId = readerFocus?.report === report ? readerFocus.findingId : '';
        await openReportUrl(previewUrl, { findingId });
        await refreshSessions();
      } catch (error) {
        toast(error.message, true);
      } finally {
        control.disabled = false;
      }
    });
    return control;
  }

  /** Says what a working copy is, and when the library has another version of the report by now. */
  function drawWorkingCopy(report, into) {
    const { owner, version, superseded } = report.copyOf;
    into.append(
      el(
        'p',
        'report-shared-note',
        `Your working copy of ${text(owner) ? `${text(owner)}'s report` : 'this report'}. The source code is not on this computer. A Finding Review of it is saved as a new report of yours.`,
      ),
    );
    const changed = el('div', 'report-working-copy');
    into.append(changed);
    const newer = () =>
      changed.replaceChildren(
        el('p', 'report-shared-note', 'There is a newer version of this report.'),
        ...(mayWorkOn(report) ? [workOnControl(report, 'Work on the newest version')] : []),
      );
    if (superseded) newer();
    else if (organization())
      libraryRequest(`/api/working-copies/${encodeURIComponent(report.id)}`)
        .then(now => {
          if (state.report !== report) return;
          if (now.version === null)
            changed.replaceChildren(
              el('p', 'report-shared-note', 'This report was deleted from the library.'),
            );
          else if (now.version !== version) newer();
        })
        // Offline, or the page is about to load again: the copy stays readable.
        .catch(() => {});
  }

  function openReport(report, { findingId = '' } = {}) {
    state.report = report;
    state.reportSelections = [];
    $('report-reader-title').textContent = report.example
      ? 'Findings & remediation · Example'
      : report.title || report.label || 'Security findings report';
    $('report-reader-eyebrow').textContent = report.example
      ? 'SYNTHETIC EXAMPLE · NOT A SCAN'
      : 'SOURCE-GROUNDED / HUMAN REVIEW REQUIRED';
    const quality = $('report-quality');
    quality.replaceChildren();
    quality.className = 'report-quality';
    quality.classList.toggle('example', !!report.example);
    quality.classList.toggle('warning', !report.example && !!report.quality?.issues?.length);
    quality.append(
      document.createTextNode(
        report.example
          ? 'Illustrative report only. These are fictional paths and findings, not results from your repository.'
          : 'Automated format checks are not a security approval. Proposed fixes and tests require engineering review.',
      ),
    );
    // Read from this computer: it waits to be delivered, or access to the organization was lost.
    const notice =
      report.waiting === true
        ? 'Not delivered yet: this report is on this computer only.'
        : organization()
          ? clip(text(report.notice), UNPUBLISHED_REASON_MAX)
          : '';
    if (notice) quality.append(el('p', 'report-shared-note', notice));
    if (report.copyOf) drawWorkingCopy(report, quality);
    else if (foreign(report) || (!report.example && !here(report))) {
      const saved = foreign(report)
        ? `Saved by ${text(report.owner?.name) || 'another member'}.`
        : 'Saved from another computer.';
      const runs = foreign(report)
        ? "run in the owner's Workbench"
        : 'run in the Workbench that saved it';
      quality.append(
        el(
          'p',
          'report-shared-note',
          mayWorkOn(report)
            ? `${saved} To ask about it, triage it or get a one pager, work on it: Threatlint makes a working copy on this computer.`
            : `${saved} Asking, triage, tuning, tickets, ServiceNow attachments and one pagers ${runs}, so they are not offered here.`,
        ),
      );
      if (mayWorkOn(report)) quality.append(workOnControl(report, 'Work on this report'));
    }
    if (report.quality?.issues?.length) {
      const details = el('details');
      details.append(el('summary', '', `${report.quality.issues.length} report-format warnings`));
      const list = el('ul');
      for (const issue of report.quality.issues) list.append(el('li', '', issue));
      details.append(list);
      quality.append(details);
    }
    $('report-ask').hidden = !!report.example || !report.id || !workable(report);
    $('report-attach-review').hidden =
      !!report.example || !report.id || report.agentId !== FINDINGS_REVIEWER || !workable(report);
    $('download-pdf').textContent = !report.pdfUrl && report.docxUrl ? '↓ Word' : '↓ PDF';
    $('download-onepager').title = onePagerTitle(report);
    for (const [id, url] of [
      ['download-md', report.mdUrl],
      ['download-pdf', report.pdfUrl || report.docxUrl],
      ['download-onepager', onePagerUrl(report)],
    ]) {
      $(id).classList.toggle('hidden', !url || !!report.example);
      if (url) $(id).href = profile?.url?.(url) || url;
      else $(id).removeAttribute('href');
    }
    $('reader-finding-count').textContent = report.findings?.length || 0;
    $('severity-filter').value = '';
    $('disposition-filter').value = '';
    safeMarkdown($('report-markdown'), report.markdown);
    selectReportTab(findingId ? 'findings' : 'full');
    readerFocus = findingId ? { report, findingId } : null;
    const focused = renderFindings();
    if (!$('report-dialog').open) $('report-dialog').showModal();
    if (focused) {
      focused.scrollIntoView?.({ block: 'start' });
      focused.focus?.();
    } else if (findingId)
      toast(
        `${findingId} is not among this report's parsed findings; every finding is shown.`,
        true,
      );
    if (sharedDecisions()) {
      void loadDecisions(report);
      return;
    }
    // A library payload names its workspace itself: only a workspace report falls back to the open one.
    const sessionId = report.sessionId || (here(report) ? state.session?.id : null);
    if (!report.example && report.id && sessionId && workable(report))
      void request(`/api/intelligence/overview?sessionId=${encodeURIComponent(sessionId)}`)
        .then(overview => {
          if (state.report !== report) return;
          for (const finding of report.findings || []) {
            const reviewed = overview.revisionFindings?.find(
              item =>
                item.provenance.sourceId === report.id &&
                item.sourceFindingId === finding.id &&
                item.reviewHistory?.length,
            );
            if (reviewed) finding.reviewedDisposition = reviewed.reviewHistory.at(-1).disposition;
          }
          renderFindings();
        })
        .catch(() => {});
  }
  /**
   * Hands a report or finding to the Ask Threatlint view; chat.js owns the conversation. Chat
   * answers in the open workspace and refuses a report of another, and the Findings page lists
   * every workspace's reports: so a report of another workspace opens that workspace first, as
   * Triage finding does, which waits while a review runs. Never rejects.
   */
  async function askAbout(context, question) {
    const sessionId = state.report?.sessionId;
    if (sessionId && sessionId !== state.session?.id) {
      if (state.running) {
        toast(
          'Wait for the current review to finish: this report is in another workspace, and asking about it opens that workspace.',
          true,
        );
        return;
      }
      try {
        await openSession({ id: sessionId });
      } catch (error) {
        toast(error.message, true);
        return;
      }
    }
    if ($('report-dialog').open) $('report-dialog').close();
    showView('chat');
    document.dispatchEvent(new CustomEvent('threatlint:ask', { detail: { context, question } }));
  }
  function selectReportTab(tab) {
    const full = tab === 'full';
    $('report-tab-full').classList.toggle('active', full);
    $('report-tab-findings').classList.toggle('active', !full);
    $('report-markdown').classList.toggle('hidden', !full);
    $('report-findings').classList.toggle('hidden', full);
    $('finding-filters').classList.toggle('hidden', full);
    document.querySelector('.report-reader-body').scrollTop = 0;
  }
  let pushButton = null;
  /**
   * The reader's one "Push findings…" button, made on first use beside Resolve selected. It hands
   * the reader's selection, else every finding of the report, to Management's push dialog, where
   * the user can change the findings and chooses the tracker.
   */
  function pushControl() {
    if (pushButton) return pushButton;
    pushButton = button('Push findings…', 'button secondary small-button', () => {
      $('report-dialog').close();
      document.dispatchEvent(
        new CustomEvent('threatlint:ticket-push', {
          detail: {
            reportId: state.report.id,
            sessionId: state.report.sessionId || state.session?.id,
            findingIds: state.reportSelections?.length
              ? [...state.reportSelections]
              : (state.report.findings || []).map(finding => finding.id),
          },
        }),
      );
    });
    $('finding-filters').insertBefore(pushButton, $('report-resolve-selected'));
    return pushButton;
  }
  /** The report whose cards the reader shows, and the place in it of the finding of each card. */
  let drawnReport = null;
  const cardPlaces = new WeakMap();
  /** What tells a control of a card from the others after the card was drawn again. */
  const controlName = control =>
    control.closest('.decision-history')
      ? 'decided'
      : control.getAttribute('aria-label') || control.textContent;
  /**
   * What the person has open and where the keyboard is, before the cards of the same report are drawn
   * again. Answers the function that puts both back; it says whether it moved the focus.
   */
  function keepPlace(list) {
    if (drawnReport !== state.report) return () => false;
    const active = document.activeElement;
    const isOpen = card => card.querySelector('.decision-history')?.open;
    const before = [...list.children].map(card => ({
      ...{ place: cardPlaces.get(card), isOpen: isOpen(card) },
      focus: active && active !== card && card.contains(active) ? controlName(active) : null,
    }));
    return () => {
      let moved = false;
      for (const card of list.children) {
        const kept = before.find(each => each.place === cardPlaces.get(card));
        if (!kept || kept.place === undefined) continue;
        const history = card.querySelector('.decision-history');
        if (history && kept.isOpen) history.open = true;
        if (kept.focus === null) continue;
        const control = [
          ...card.querySelectorAll('.decision-history > summary, button, input, a'),
        ].find(each => controlName(each) === kept.focus);
        control?.focus();
        moved = !!control;
      }
      return moved;
    };
  }
  /** Lists the open report's findings as the reader's filters allow; returns the focused card. */
  function renderFindings() {
    const severity = $('severity-filter').value,
      disposition = $('disposition-filter').value;
    const findings = (state.report?.findings || []).filter(
      finding =>
        (!severity || finding.severity === severity) &&
        (!disposition || (finding.reviewedDisposition || finding.disposition) === disposition),
    );
    const list = $('report-findings');
    const target = readerFocus?.report === state.report ? readerFocus.findingId : '';
    // A render replaces the cards: the focus on the target card moves to its replacement.
    const refocus = !!target && !!document.activeElement && list.contains(document.activeElement);
    const putBack = keepPlace(list);
    list.replaceChildren();
    drawnReport = state.report;
    if (state.report?.decisionNote)
      list.append(el('p', 'report-shared-note', state.report.decisionNote));
    const own = !state.report?.example && state.report?.id && workable(state.report);
    const canReview =
      own &&
      (state.report.sessionId || state.session?.id) &&
      profile?.permissions?.review !== false;
    let focused = null;
    $('report-resolve-selected').hidden = !canReview;
    $('report-resolve-selected').disabled = !state.reportSelections?.length;
    $('report-resolve-selected').textContent =
      `Resolve selected (${state.reportSelections?.length || 0})`;
    pushControl().hidden = !(
      own &&
      state.report.findings?.length &&
      profile?.permissions?.manageFindings !== false
    );
    for (const finding of findings) {
      const card = el('article', 'finding-card');
      cardPlaces.set(card, state.report.findings.indexOf(finding));
      if (target && finding.id === target && !focused) {
        focused = card;
        card.tabIndex = -1;
        card.setAttribute('aria-current', 'true');
      }
      const header = el('div', 'finding-card-header');
      if (canReview) {
        const label = el('label', 'check-row', ' Select for resolution'),
          select = el('input');
        select.type = 'checkbox';
        select.setAttribute('aria-label', `Select ${finding.id} for resolution`);
        select.checked = state.reportSelections.includes(finding.id);
        select.disabled = finding.reviewedDisposition === 'REMEDIATED';
        select.addEventListener('change', () => {
          state.reportSelections = select.checked
            ? [...new Set([...state.reportSelections, finding.id])]
            : state.reportSelections.filter(id => id !== finding.id);
          $('report-resolve-selected').disabled =
            !state.reportSelections.length || state.reportSelections.length > 100;
          $('report-resolve-selected').textContent =
            `Resolve selected (${state.reportSelections.length})`;
        });
        label.prepend(select);
        card.append(label);
      }
      header.append(
        el('span', 'finding-id', finding.id),
        el('h3', '', finding.title),
        el(
          'span',
          `severity-badge severity-${SEVERITY_CLASSES.has(finding.severity) ? finding.severity : 'UNSPECIFIED'}`,
          finding.severity,
        ),
      );
      if (finding.disposition) header.append(el('span', 'disposition-badge', finding.disposition));
      if (finding.reviewedDisposition)
        header.append(el('span', 'disposition-badge', `Reviewed: ${finding.reviewedDisposition}`));
      const body = el('div', 'markdown');
      safeMarkdown(body, finding.body);
      const decided = finding.decisions?.length ? [decisionHistory(finding)] : [];
      const actions = el('div', 'finding-card-actions');
      if (canReview)
        actions.append(
          button('Triage finding', 'button primary small-button', () => {
            if (state.running) {
              toast('Wait for the current review to finish before preparing triage.', true);
              return;
            }
            const report = state.report;
            const prepare = async () => {
              if (report.sessionId && report.sessionId !== state.session?.id)
                await openSession({ id: report.sessionId });
              setAttachment({
                name: `${finding.id}-finding.md`,
                content: `# Finding to review\n\nSource report: ${report.id}\n\n## [${finding.id}] ${finding.title}\n${finding.body}`,
              });
              choosePipeline([FINDINGS_REVIEWER], '');
              $('report-dialog').close();
              showView('workbench');
              toast('Finding attached for triage. Review the context and start when ready.');
            };
            void prepare().catch(error => toast(error.message, true));
          }),
        );
      if (
        own &&
        state.report.agentId === FINDINGS_REVIEWER &&
        finding.disposition === 'FALSE POSITIVE'
      ) {
        const origin =
          /\*\*Scanner origin\*\*:\s*(.+)/i.exec(finding.body)?.[1]?.toLowerCase() ||
          (state.report.source?.tool === 'sonar'
            ? 'sonarqube'
            : state.report.source?.scanner || '');
        if (
          /sonarqube|^trivy$|^codesonar$|^datadog-saist$|^owasp-abap$|^mobsf(?:scan)?$/.test(origin)
        )
          actions.append(
            button('Tune source scanner…', 'button primary small-button', () =>
              tuneSourceScanner(finding, origin),
            ),
          );
        // A copy does not say which scanner a finding came from; an AVIT it names can still be closed.
        else if (!origin && state.report.copyOf && !/\bAVIT\d{7,15}\b/i.test(finding.body))
          actions.append(
            el(
              'span',
              'small subtle',
              'This copy does not say which scanner the finding came from. Its owner can tune it from the original report.',
            ),
          );
        else if (!origin || /semgrep/.test(origin))
          actions.append(
            button('Close FP & tune Semgrep…', 'button primary small-button', () =>
              openFalsePositiveActions(finding),
            ),
          );
        else
          actions.append(
            el('span', 'small subtle', 'Establish the original scanner and rule before tuning.'),
          );
      }
      if (own && profile?.permissions?.manageFindings !== false)
        actions.append(
          button('Create tracker ticket…', 'button secondary small-button', () => {
            $('report-dialog').close();
            document.dispatchEvent(
              new CustomEvent('threatlint:ticket-create', {
                detail: {
                  reportId: state.report.id,
                  sessionId: state.report.sessionId || state.session?.id,
                  findingId: finding.id,
                },
              }),
            );
          }),
        );
      if (own)
        actions.append(
          button('✦ Ask how to fix this', 'button secondary small-button', () => {
            void askAbout(
              {
                type: 'finding',
                reportId: state.report.id,
                findingId: finding.id,
                label: `${finding.id} · ${finding.title}`,
              },
              `How do I fix ${finding.id} in this codebase? Show the change and a regression test.`,
            );
          }),
        );
      const summaryUrl = onePagerUrl(state.report, finding.id);
      if (summaryUrl)
        actions.append(
          downloadLink(
            '↓ One pager (PDF)',
            summaryUrl,
            `Download the one-page PDF summary for ${finding.id}`,
          ),
        );
      card.append(header, ...decided, body, actions);
      list.append(card);
    }
    if (!findings.length) {
      const empty = el('div', 'empty-state');
      empty.append(
        el('h3', '', 'No findings match this view.'),
        el(
          'p',
          '',
          state.report?.findings?.length
            ? 'Adjust the severity or disposition filter.'
            : 'No structured finding blocks were detected. Read the full report for conclusions, scope, and limitations.',
        ),
      );
      list.append(empty);
    }
    if (!putBack() && refocus) focused?.focus?.();
    return focused;
  }
  /** The Findings page (findings table and Report library) and the reader. */
  function wireReportReader() {
    document.addEventListener('threatlint:decisions', redrawDecisions);
    $('refresh-reports').addEventListener('click', () => {
      void reloadLibrary({ force: true });
      refreshReports().catch(error => toast(error.message, true));
    });
    $('preview-example').addEventListener('click', openExample);
    $('reports-example').addEventListener('click', openExample);
    $('report-tab-full').addEventListener('click', () => selectReportTab('full'));
    $('report-tab-findings').addEventListener('click', () => selectReportTab('findings'));
    $('report-ask').addEventListener('click', () => {
      void askAbout(
        { type: 'report', reportId: state.report.id, label: `${state.report.label} report` },
        'What should I fix first in this report, and why?',
      );
    });
    $('report-attach-review').addEventListener('click', () =>
      document.dispatchEvent(
        new CustomEvent('threatlint:attach-review-servicenow', { detail: state.report }),
      ),
    );
    $('severity-filter').addEventListener('change', renderFindings);
    $('disposition-filter').addEventListener('change', renderFindings);
    $('report-resolve-selected').addEventListener('click', async () => {
      if (state.running || !state.reportSelections?.length) return;
      const report = state.report,
        findingIds = [...state.reportSelections],
        sessionId = report.sessionId || state.session?.id;
      const control = $('report-resolve-selected');
      control.disabled = true;
      try {
        if (sessionId !== state.session?.id) await openSession({ id: sessionId });
        const result = await request('/api/intelligence/sync', {
          method: 'POST',
          body: JSON.stringify({ sessionId }),
        });
        const selected = result.overview.revisionFindings.filter(
          item =>
            item.provenance.sourceId === report.id && findingIds.includes(item.sourceFindingId),
        );
        if (selected.length !== findingIds.length)
          throw new Error(
            'Some selected findings could not be imported into the evidence ledger. Refresh the report and retry.',
          );
        $('report-dialog').close();
        showView('intelligence');
        document.dispatchEvent(
          new CustomEvent('threatlint:resolve-selection', {
            detail: { session: state.session, overview: result.overview, findings: selected },
          }),
        );
      } catch (error) {
        toast(error.message, true);
      } finally {
        control.disabled = false;
      }
    });
    // The findings table's filters: a select or a box reloads at once, typing once it pauses,
    // and Enter in the search box at once.
    $('findings-filters').addEventListener('submit', event => {
      event.preventDefault();
      searchNow('findings', loadFindings);
    });
    $('findings-search').addEventListener('input', () => scheduleSearch('findings', loadFindings));
    for (const id of [
      'findings-severity',
      'findings-disposition',
      'findings-source',
      'findings-mine',
      'findings-here',
    ])
      $(id).addEventListener('change', () => searchNow('findings', loadFindings));
    // Showing every report hides this button with its line, so the search box takes the focus.
    $('findings-report-clear').addEventListener('click', () => {
      library.scope = null;
      $('findings-search').focus?.();
      void loadFindings();
    });
    $('findings-more').addEventListener('click', () => void loadFindings({ more: true }));
    $('findings-refresh').addEventListener('click', () =>
      refreshList(FINDINGS, 'findings-heading'),
    );
    $('library-filters').addEventListener('submit', event => {
      event.preventDefault();
      searchNow('reports', loadLibraryReports);
    });
    $('library-search').addEventListener('input', () =>
      scheduleSearch('reports', loadLibraryReports),
    );
    for (const id of ['library-source', 'library-mine', 'library-here'])
      $(id).addEventListener('change', () => searchNow('reports', loadLibraryReports));
    $('library-more').addEventListener('click', () => void loadLibraryReports({ more: true }));
    $('library-refresh').addEventListener('click', () => refreshList(REPORTS, 'library-heading'));
    // Each visit to the Findings page reloads it: other members (web) and other views add reports.
    document.addEventListener('threatlint:view', event => {
      if (event.detail?.view === 'reports') void reloadLibrary();
    });
    // The desktop goes on with this page after its person has signed in again (shared-library.js).
    document.addEventListener('threatlint:signed-in', () => void reloadLibrary());
    applyMode();
    renderLibrarySummary();
  }

  // ── This run's reports ──
  // Every reviewer of the run in progress or just finished, grouped by repository: its detailed
  // PDF, its one-page summary and its Markdown, each downloaded on its own. run: { entries, groupName }
  // where each entry is { sessionId, agentId, report } for a saved report or { sessionId, agentId,
  // message } for a reviewer that saved none; groupName(sessionId) names a repository.
  const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  function runFindingSummary(report) {
    const findings = report.findings || [];
    if (!findings.length) return 'No parsed findings';
    const highest = SEVERITY_ORDER.find(severity =>
      findings.some(finding => finding.severity === severity),
    );
    return `${findings.length} finding${findings.length === 1 ? '' : 's'}${highest ? ` · highest ${highest}` : ''}`;
  }
  function runDownloads(report) {
    const detailed = report.pdfUrl || report.docxUrl;
    return [
      [detailed, report.pdfUrl ? '↓ Detailed PDF' : '↓ Detailed Word', 'detailed', 'Full report'],
      [onePagerUrl(report), '↓ One page', 'onepager', onePagerTitle(report)],
      [report.mdUrl, '↓ Markdown', 'markdown', 'Report source in Markdown'],
    ].filter(([url]) => url);
  }
  function runResultItem(entry, controls) {
    const agent = agentById(entry.agentId);
    const item = el('li', entry.report ? 'run-result' : 'run-result is-missing');
    const name = el('div', 'run-result-name');
    name.append(
      el('span', 'run-result-initials', agent?.initials || '•'),
      el('strong', '', entry.report?.label || entry.label || agent?.label || entry.agentId),
    );
    item.append(name);
    if (!entry.report) {
      item.append(el('span', 'small subtle run-result-meta', entry.message || 'No report saved'));
      return item;
    }
    const meta = [runFindingSummary(entry.report)];
    if (!entry.report.pdfUrl && !entry.report.docxUrl) meta.push('PDF unavailable');
    item.append(el('span', 'small subtle run-result-meta', meta.join(' · ')));
    const links = el('div', 'run-result-links');
    for (const [url, label, kind, title] of runDownloads(entry.report)) {
      const link = el('a', `button secondary small-button run-result-${kind}`, label);
      link.href = profile?.url?.(url) || url;
      link.download = '';
      link.title = title;
      controls.set(`${entry.report.id}:${kind}`, link);
      links.append(link);
    }
    const read = button('Read ↗', 'text-button', () =>
      openReportUrl(entry.report.previewUrl).catch(error => toast(error.message, true)),
    );
    controls.set(`${entry.report.id}:read`, read);
    links.append(read);
    item.append(links);
    return item;
  }
  // A deleted report keeps its reviewer's row in the run list, without links to a report that is gone.
  function forgetRunReport(reportId) {
    if (!state.run?.entries.some(entry => entry.report?.id === reportId)) return;
    state.run.entries = state.run.entries.map(entry =>
      entry.report?.id === reportId
        ? {
            sessionId: entry.sessionId,
            agentId: entry.agentId,
            label: entry.report.label,
            message: 'Report deleted',
          }
        : entry,
    );
    renderRunResults(state.run);
  }
  // The run list's links and Read buttons by report and kind, to put focus back after a redraw.
  let runControls = new Map();
  function renderRunResults(run) {
    const entries = run?.entries || [];
    $('run-results').classList.toggle('hidden', !entries.length);
    const list = $('run-results-list');
    // The list is redrawn as each reviewer finishes; a keyboard user keeps their place in it.
    const focused = [...runControls].find(([, control]) => control === document.activeElement)?.[0];
    const controls = new Map();
    runControls = controls;
    list.replaceChildren();
    const groups = new Map();
    for (const entry of entries) {
      if (!groups.has(entry.sessionId)) groups.set(entry.sessionId, []);
      groups.get(entry.sessionId).push(entry);
    }
    for (const [sessionId, grouped] of groups) {
      const group = el('section', 'run-results-group');
      group.append(el('h4', '', run.groupName?.(sessionId) || 'Repository'));
      const items = el('ul', 'run-results-items');
      for (const entry of grouped) items.append(runResultItem(entry, controls));
      group.append(items);
      list.append(group);
    }
    const saved = entries.filter(entry => entry.report).length;
    $('run-results-count').textContent = `${saved} of ${entries.length}`;
    if (focused) controls.get(focused)?.focus({ preventScroll: true });
  }

  return {
    refreshReports,
    refreshLibrary,
    openReportUrl,
    openRequestedReport,
    showFindings,
    wireReportReader,
    renderRunResults,
  };
});

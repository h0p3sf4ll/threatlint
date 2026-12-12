'use strict';

// The Workbench shell's Findings page and report reader: the findings table and the Report
// library (every saved report the viewer may read, from GET /api/library/*: on the desktop every
// workspace's, in web mode the whole company's, each marked with its owner), the reader's tabs and
// findings, and their handoffs. app.js creates it with env and the shell names it needs.
(createReports => {
  window.ThreatlintWorkbenchReports = Object.freeze({ createReports });
})(function createReports(env, shell) {
  const { el, renderReportMarkdown: safeMarkdown } = env.window.ThreatlintKernel;
  const { document, window, setTimeout, clearTimeout } = env;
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
    FP_REVIEWER,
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

  // The Findings page's two lists. Each request takes the next sequence number, and an answer
  // whose number is no longer the latest (the filters changed while it was on its way) is dropped.
  const library = {
    findings: { items: [], total: 0, sequence: 0, loading: false, loaded: false, error: '' },
    reports: { items: [], total: 0, sequence: 0, loading: false, loaded: false, error: '' },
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
  const whole = value => (Number.isInteger(value) && value >= 0 ? value : 0);
  const count = (value, noun) => `${value} ${noun}${value === 1 ? '' : 's'}`;
  const text = value => (typeof value === 'string' ? value.trim() : '');
  const reportTitle = report => text(report?.title) || text(report?.label) || 'Untitled report';
  const libraryReaderUrl = id => `/api/library/reports/${encodeURIComponent(id)}`;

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

  /** The owner line of a library report in web mode: the owner's name and, when it is the viewer, Yours. */
  function ownerNodes(report) {
    const name = text(report?.owner?.name) || 'Unknown owner';
    const nodes = [el('span', 'library-owner', name)];
    if (report?.mine === true) nodes.push(el('span', 'library-yours', 'Yours'));
    return nodes;
  }

  /**
   * The ServiceNow upload of a library report as { pill, className, detail, title }, or null when
   * there was nothing to upload. detail is the reason a failed upload names, for its own line.
   */
  function uploadStatus(upload) {
    if (!upload || typeof upload !== 'object') return null;
    const records = (Array.isArray(upload.records) ? upload.records : []).filter(record =>
      text(record?.number),
    );
    const numbers = wanted =>
      records
        .filter(record => !wanted || record.state === wanted)
        .map(record => text(record.number))
        .join(', ');
    const message = text(upload.message);
    const className = Object.hasOwn(UPLOAD_PILLS, upload.state)
      ? UPLOAD_PILLS[upload.state]
      : 'operations-pill is-stopped';
    if (upload.state === 'succeeded')
      return {
        pill: `Uploaded to ${numbers() || 'ServiceNow'}`,
        className,
        detail: '',
        title: message,
      };
    if (upload.state === 'pending' || upload.state === 'uploading')
      return {
        pill: `Uploading to ${numbers() || 'ServiceNow'}…`,
        className,
        detail: '',
        title: message,
      };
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
        detail: reason,
        title: message || reason,
      };
    }
    return { pill: 'ServiceNow upload status unknown', className, detail: '', title: message };
  }

  // ── Workspace stats (Review code) ──

  /** The open workspace's saved reports, for the Review code stats and the journey. */
  async function refreshReports() {
    if (!state.session) {
      state.reports = [];
      return;
    }
    state.reports = await request(`/api/session/${state.session.id}/reports`);
    $('stat-reports').textContent = state.reports.length;
    $('stat-reports-note').textContent = state.reports.length
      ? profile?.web
        ? 'Saved to your profile · ready for handoff'
        : 'Saved locally · ready for handoff'
      : 'Ready when you are';
    publishContext();
  }

  // ── The library: counts, findings table and report list ──

  /**
   * Reloads the findings count (the nav count and the page summary) and, while the Findings page
   * is shown, its two lists. Never rejects: each part shows its own failure. Concurrent count
   * loads share one request unless force (after a change that the pending one may predate).
   */
  function refreshLibrary({ force = false } = {}) {
    const loads = [loadFacets({ force })];
    if (state.view === 'reports') loads.push(loadFindings(), loadLibraryReports());
    return Promise.all(loads).then(() => undefined);
  }

  function loadFacets({ force = false } = {}) {
    if (library.facetsPending && !force) return library.facetsPending;
    const sequence = ++library.facetsSequence;
    const pending = (async () => {
      try {
        const facets = await request('/api/library/facets');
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

  /** Where the library's findings and reports come from, as the page says it. */
  function libraryScope() {
    if (!web()) return 'saved on this computer, from every workspace';
    const company = text(profile.user?.company?.name);
    return company ? `shared with everyone at ${company}` : 'saved to your personal profile';
  }

  function renderLibrarySummary() {
    const facets = library.facets;
    let summary = `Findings and reports ${libraryScope()}.`;
    if (facets) {
      summary = `${count(whole(facets.findings), 'finding')} in ${count(whole(facets.reports), 'report')} ${libraryScope()}`;
      if (web() && facets.mine && typeof facets.mine === 'object')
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
      mine: web() && $('findings-mine').checked,
    };
  }
  function reportFilters() {
    return {
      q: $('library-search').value.trim(),
      source: $('library-source').value,
      mine: web() && $('library-mine').checked,
    };
  }
  const filtered = filters => Object.values(filters).some(Boolean);

  /**
   * Loads one page of a library list into `list`: the first page (replacing its rows) or, with
   * more, the next one (appended). The answer must hold an array under `key`.
   */
  async function loadPage(list, { url, key, more, render, noun }) {
    const sequence = ++list.sequence;
    const before = list.items.length;
    list.loading = true;
    list.error = '';
    render({ before });
    try {
      const page = await request(url(more ? before : 0));
      if (sequence !== list.sequence) return;
      if (!page || !Array.isArray(page[key]))
        throw new Error(
          `the server answered without a ${key} list. Reload the page; if this persists, the Workbench server is older than this page.`,
        );
      list.items = more ? [...list.items, ...page[key]] : page[key];
      list.total = Math.max(whole(page.total), list.items.length);
      list.loaded = true;
    } catch (error) {
      if (sequence !== list.sequence) return;
      list.error = `Could not load ${more ? `more ${noun}` : noun}: ${error.message}`;
      if (!more) {
        list.items = [];
        list.total = 0;
      }
    }
    list.loading = false;
    render({ before: more ? before : 0 });
  }

  function loadFindings({ more = false } = {}) {
    return loadPage(library.findings, {
      url: offset =>
        query('/api/library/findings', { ...findingFilters(), offset, limit: PAGE_SIZE }),
      key: 'findings',
      more,
      render: renderFindingsTable,
      noun: 'findings',
    });
  }

  function loadLibraryReports({ more = false } = {}) {
    return loadPage(library.reports, {
      url: offset =>
        query('/api/library/reports', { ...reportFilters(), offset, limit: PAGE_SIZE }),
      key: 'reports',
      more,
      render: renderReports,
      noun: 'reports',
    });
  }

  /**
   * The status line of a list: what is shown out of how many, loading, or what failed (in full
   * when rows stay on view; otherwise the list's empty state gives the reason).
   */
  function listStatus(list, noun) {
    if (list.loading && !list.items.length) return `Loading ${noun}s…`;
    if (list.error) return list.items.length ? list.error : `The ${noun}s could not be loaded.`;
    if (!list.loaded) return '';
    if (!list.total) return `No ${noun}s to show.`;
    return `Showing ${list.items.length} of ${count(list.total, noun)}.`;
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

  /** Mode-dependent controls: Only mine and the Owner column exist in web mode only. */
  function applyMode() {
    $('findings-mine-filter').hidden = !web();
    $('library-mine-filter').hidden = !web();
    $('findings-owner-heading').hidden = !web();
  }

  function renderFindingsTable({ before = 0 } = {}) {
    const list = library.findings;
    applyMode();
    $('findings-status').textContent = listStatus(list, 'finding');
    $('findings-status').classList.toggle('library-error', !!list.error);
    const rows = list.items.map(findingRow);
    $('findings-rows').replaceChildren(...rows);
    $('findings-table').hidden = !rows.length;
    $('findings-more').hidden = list.items.length >= list.total || !list.loaded;
    $('findings-more').disabled = list.loading;
    $('findings-more').textContent =
      list.loading && list.items.length ? 'Loading…' : 'Load more findings';
    renderScope();
    renderFindingsEmpty();
    // After Load more, the first new row takes the focus the vanishing button may have had.
    if (before && rows.length > before && !list.loading)
      rows[before].querySelector('button')?.focus?.();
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
        button('Try again', 'button secondary', () => void loadFindings()),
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
    const someReports = whole(library.facets?.reports) > 0 || library.reports.items.length > 0;
    empty.append(
      el('h3', '', someReports ? 'No structured findings yet.' : 'No findings yet.'),
      el(
        'p',
        '',
        someReports
          ? 'The saved reports hold no parsed finding blocks. Read a report in the Report library below for its conclusions, scope, and limitations.'
          : web()
            ? 'Run a specialist from Review code or triage a scan report: every finding saved in this library appears here, with the report it came from.'
            : 'Run a specialist from Review code or triage a scan report: every finding saved on this computer appears here, with the report it came from.',
      ),
      button('See a sample findings report ↗', 'button secondary', openExample),
    );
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
    row.append(
      el('td', 'library-mono', text(finding?.id)),
      what,
      severity,
      disposition,
      el('td', '', sourceLabel(report)),
      el('td', 'library-wrap', reportTitle(report)),
    );
    if (web()) {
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
      readerUrl(finding?.report?.previewUrl) ||
      (reportIdFrom(finding?.reportId) ? libraryReaderUrl(finding.reportId) : '');
    if (!url) {
      toast('This finding names no report to open. Refresh the Findings page and try again.', true);
      return;
    }
    try {
      await openReportUrl(url, { findingId: text(finding.id) });
    } catch (error) {
      toast(error.message, true);
    }
  }

  function clearFindingFilters() {
    $('findings-search').value = '';
    $('findings-severity').value = '';
    $('findings-disposition').value = '';
    $('findings-source').value = '';
    $('findings-mine').checked = false;
    library.scope = null;
    void loadFindings();
  }
  function clearReportFilters() {
    $('library-search').value = '';
    $('library-source').value = '';
    $('library-mine').checked = false;
    void loadLibraryReports();
  }

  /** Narrows the findings table to one report's findings, every other filter cleared. */
  function scopeFindings(reportId, title = '') {
    $('findings-search').value = '';
    $('findings-severity').value = '';
    $('findings-disposition').value = '';
    $('findings-source').value = '';
    $('findings-mine').checked = false;
    library.scope = { id: reportId, title };
  }

  /** The Report library: one card per report, or what to do when there is none. */
  function renderReports() {
    const list = library.reports;
    applyMode();
    $('library-status').textContent = listStatus(list, 'report');
    $('library-status').classList.toggle('library-error', !!list.error);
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
      return;
    }
    if (list.loading || (!list.loaded && !list.error)) return;
    const empty = el('div', 'empty-state');
    if (list.error) {
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'The report library could not be loaded.'),
        el('p', '', list.error),
        button('Try again', 'button secondary', () => void loadLibraryReports()),
      );
    } else if (filtered(reportFilters())) {
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'No reports match these filters.'),
        el('p', '', 'Clear the search or choose All sources to see every saved report.'),
        button('Clear filters', 'button secondary', clearReportFilters),
      );
    } else {
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'Your next decision starts here.'),
        el(
          'p',
          '',
          web()
            ? 'Run a specialist from Review code or triage a scan report. Every report saved to this library is listed here, with its owner and downloads.'
            : 'Run a specialist from Review code or triage a scan report. Every report saved on this computer is listed here, with its downloads.',
        ),
        button('See a sample findings report ↗', 'button secondary', openExample),
      );
    }
    container.append(empty);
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
    if (web()) badges.append(...ownerNodes(report));
    const upload = uploadStatus(report.upload);
    if (upload) {
      const pill = el('span', upload.className, upload.pill);
      if (upload.title) pill.setAttribute('title', upload.title);
      badges.append(pill);
    }
    if (badges.children.length) info.append(badges);
    if (upload?.detail) info.append(el('p', 'library-upload-message', upload.detail));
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
          const url = readerUrl(report.previewUrl) || libraryReaderUrl(report.id);
          openReportUrl(url).catch(error => toast(error.message, true));
        },
        `Read report: ${title}`,
      ),
    );
    if (findings)
      actions.append(
        button(
          'View findings',
          'button secondary small-button',
          () => showFindings({ reportId: report.id, title }),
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

  /** Owners delete their own reports; in web mode, members who manage findings delete any. */
  function canDelete(report) {
    return report.mine === true || (web() && profile?.permissions?.manageFindings === true);
  }

  async function deleteReport(report, control) {
    const title = reportTitle(report);
    const company = web() && text(profile.user?.company?.name);
    const owner =
      report.mine === false
        ? ` It was saved by ${text(report.owner?.name) || 'another member'}.`
        : '';
    const audience = company ? ` Everyone at ${company} loses access to it.` : '';
    if (
      !window.confirm(
        `Delete "${title}" from the report library?${owner}${audience} Downloaded copies and tracker attachments will remain.`,
      )
    )
      return;
    control.disabled = true;
    try {
      await request(`/api/library/reports/${encodeURIComponent(report.id)}`, { method: 'DELETE' });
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
    toast('Report deleted from the library.');
    await refreshLibrary({ force: true });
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
      scopeFindings(reportId, text(detail?.title) || (listed ? reportTitle(listed) : ''));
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
   * Opens a report another view names (threatlint:open-report): by reportId through the library,
   * with no workspace switch, or by its reader URL (readerUrl), switching first to the workspace
   * of a Workbench report when no review runs. Anything else is ignored.
   */
  function openRequestedReport(detail) {
    const { sessionId, previewUrl } = detail || {};
    const reportId = reportIdFrom(detail?.reportId);
    if (reportId) {
      showView('reports');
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
        showView('reports');
        return openReportUrl(url);
      })
      .catch(error => toast(error.message, true));
  }

  async function openReportUrl(url, options) {
    const report = await request(url);
    openReport(report, options);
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
  function onePagerUrl(report, findingId) {
    if (
      report?.example ||
      foreign(report) ||
      !report?.findings?.length ||
      !report.previewUrl?.endsWith('/json')
    )
      return '';
    const download = report.previewUrl.replace(/\/json$/, '/onepager');
    return findingId ? `${download}?finding=${encodeURIComponent(findingId)}` : download;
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
    if (foreign(report))
      quality.append(
        el(
          'p',
          'report-shared-note',
          `Saved by ${text(report.owner?.name) || 'another member'}. Asking, triage, tuning, tickets, ServiceNow attachments and one pagers run in the owner's Workbench, so they are not offered here.`,
        ),
      );
    if (report.quality?.issues?.length) {
      const details = el('details');
      details.append(el('summary', '', `${report.quality.issues.length} report-format warnings`));
      const list = el('ul');
      for (const issue of report.quality.issues) list.append(el('li', '', issue));
      details.append(list);
      quality.append(details);
    }
    $('report-ask').hidden = !!report.example || !report.id || foreign(report);
    $('report-attach-review').hidden =
      !!report.example || !report.id || report.agentId !== FP_REVIEWER || foreign(report);
    $('download-pdf').textContent = !report.pdfUrl && report.docxUrl ? '↓ Word' : '↓ PDF';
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
    const sessionId = report.sessionId || state.session?.id;
    if (!report.example && report.id && sessionId && !foreign(report))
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
  // Hands a report or finding to the Ask Threatlint view; chat.js owns the conversation.
  function askAbout(context, question) {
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
    list.replaceChildren();
    const own = !state.report?.example && state.report?.id && !foreign(state.report);
    const canReview =
      own &&
      (state.report.sessionId || state.session?.id) &&
      profile?.permissions?.review !== false;
    let focused = null;
    $('report-resolve-selected').hidden = !canReview;
    $('report-resolve-selected').disabled = !state.reportSelections?.length;
    $('report-resolve-selected').textContent =
      `Resolve selected (${state.reportSelections?.length || 0})`;
    for (const finding of findings) {
      const card = el('article', 'finding-card');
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
              choosePipeline([FP_REVIEWER], '');
              $('report-dialog').close();
              showView('workbench');
              toast('Finding attached for triage. Review the context and start when ready.');
            };
            void prepare().catch(error => toast(error.message, true));
          }),
        );
      if (own && state.report.agentId === FP_REVIEWER && finding.disposition === 'FALSE POSITIVE') {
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
          button('✦ Ask how to fix this', 'button secondary small-button', () =>
            askAbout(
              {
                type: 'finding',
                reportId: state.report.id,
                findingId: finding.id,
                label: `${finding.id} · ${finding.title}`,
              },
              `How do I fix ${finding.id} in this codebase? Show the change and a regression test.`,
            ),
          ),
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
      card.append(header, body, actions);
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
    if (refocus) focused?.focus?.();
    return focused;
  }
  /** The Findings page (findings table and Report library) and the reader. */
  function wireReportReader() {
    $('refresh-reports').addEventListener('click', () => {
      void refreshLibrary({ force: true });
      refreshReports().catch(error => toast(error.message, true));
    });
    $('preview-example').addEventListener('click', openExample);
    $('reports-example').addEventListener('click', openExample);
    $('report-tab-full').addEventListener('click', () => selectReportTab('full'));
    $('report-tab-findings').addEventListener('click', () => selectReportTab('findings'));
    $('report-ask').addEventListener('click', () =>
      askAbout(
        { type: 'report', reportId: state.report.id, label: `${state.report.label} report` },
        'What should I fix first in this report, and why?',
      ),
    );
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
    ])
      $(id).addEventListener('change', () => searchNow('findings', loadFindings));
    $('findings-report-clear').addEventListener('click', () => {
      library.scope = null;
      void loadFindings();
    });
    $('findings-more').addEventListener('click', () => void loadFindings({ more: true }));
    $('library-filters').addEventListener('submit', event => {
      event.preventDefault();
      searchNow('reports', loadLibraryReports);
    });
    $('library-search').addEventListener('input', () =>
      scheduleSearch('reports', loadLibraryReports),
    );
    for (const id of ['library-source', 'library-mine'])
      $(id).addEventListener('change', () => searchNow('reports', loadLibraryReports));
    $('library-more').addEventListener('click', () => void loadLibraryReports({ more: true }));
    // Each visit to the Findings page reloads it: other members (web) and other views add reports.
    document.addEventListener('threatlint:view', event => {
      if (event.detail?.view === 'reports') void refreshLibrary();
    });
    applyMode();
    renderLibrarySummary();
  }

  return {
    refreshReports,
    refreshLibrary,
    openReportUrl,
    openRequestedReport,
    showFindings,
    wireReportReader,
  };
});

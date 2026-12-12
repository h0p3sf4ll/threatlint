'use strict';

/**
 * Triage a scan report: upload a PDF or supported XML/JSON export, follow its triage, stop it, open
 * or download the saved findings report, and post the outcome to ServiceNow. Several imports may
 * run at once; the page follows one. Independent of app.js state: workspace and model come from
 * threatlint:context, live job updates from threatlint:scan-import-update, and reports open
 * through threatlint:open-report.
 * CSP-safe: DOM nodes and textContent only. Every value from a scan report is rendered as text.
 */
(() => {
  const { el, button, toast } = window.ThreatlintKernel;
  const $ = id => document.getElementById(id);
  // The scan import endpoint accepts files up to 25 MB before base64 encoding.
  const MAX_BYTES = 25 * 1024 * 1024;
  const MAX_EVIDENCE_CHARS = 16_000;
  const POLL_MS = 1000;
  // With live updates arriving for the followed job, a poll only covers a lost connection.
  const LIVE_FALLBACK_MS = 5000;
  const STEPS = ['queued', 'parsing', 'triaging', 'done'];
  const STATUS_LABELS = {
    queued: 'Queued',
    parsing: 'Parsing',
    triaging: 'Triaging',
    done: 'Done',
    error: 'Error',
    cancelled: 'Stopped',
  };
  const STATUS_DETAIL = {
    queued: 'Queued. The runner starts it shortly.',
    parsing: 'Parsing the report into findings…',
    triaging: 'Triaging each finding against the evidence…',
  };
  const SOURCES = {
    invicti: 'Invicti',
    mobsf: 'MobSF',
    defectdojo: 'DefectDojo',
    sonarqube: 'SonarQube',
    generic: 'Scanner PDF',
    semgrep: 'Semgrep',
    trivy: 'Trivy',
    sarif: 'SARIF',
    codesonar: 'CodeSonar',
    'datadog-saist': 'Datadog SAIST',
    'owasp-abap': 'OWASP ABAP Code Scanner',
    tickets: 'Tracker tickets',
    auto: 'Auto-detect',
  };
  // The severities a finding badge names as a class; any other value names severity-UNSPECIFIED.
  const SEVERITY_CLASSES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
  const AVIT = /^AVIT\d{7,15}$/;
  const TICKET = /^(?:(?:AVIT|ISST)\d{7,15}|SCTASK\d{7,10})$/;
  // Import ids are server UUIDs; an event naming anything else is not followed.
  const IMPORT_ID = /^[\w-]{1,64}$/;
  const state = {
    workspaceChosen: false,
    file: null,
    context: null,
    job: null,
    jobId: null,
    lastStep: 'queued',
    report: null,
    submitting: false,
    posting: false,
    snow: null,
    // Live updates have arrived for the followed job, so polling falls back to LIVE_FALLBACK_MS.
    liveUpdates: false,
    // The import a stop was asked for: it reads Stopping… until it ends. Cleared if the stop fails.
    stopping: null,
    // The last history list loaded, which live updates keep current; null until one loads.
    history: null,
  };
  // The followed job's Stop button, placed in its panel header by wire().
  let stopButton = null;
  // History rows by import id, so a live update redraws one row.
  const historyRows = new Map();

  // Help for this page, merged into /api/help by insights.js (server entries win on a shared key or id).
  window.ThreatlintHelpExtras = {
    tooltips: {
      'scanimport-source':
        'Use Auto-detect for PDF reports and supported XML or JSON exports. Choose a specific format if you know which export you have.',
      'scanimport-workspace':
        'For source-based review, pick the workspace at the scanned revision. For findings about a deployed service, add evidence from the matching environment.',
      'scanimport-avit':
        'Optional ServiceNow destination. Enter an AVIT, ISST, or SCTASK now or when you post.',
      'scanimport-servicenow':
        'Choose an AVIT, ISST, or SCTASK and confirm the attachment. Scan imports keep the existing AVIT verdict workflow. ISST and SCTASK posting attaches the report only.',
      'scanimport-disposition':
        'TRUE POSITIVE = supported or retained as unverified when safety is not proven. FALSE POSITIVE = evidence disproves the finding beyond reasonable doubt.',
    },
    topics: [
      {
        id: 'scan-import',
        title: 'Triage a scan report (Finding Review)',
        minutes: 2,
        steps: [
          'Export a detailed report with individual findings. Choose PDF with selectable text, or use a supported XML or JSON export.',
          'Open Test → Triage a scan report and drop the file, or press Choose file.',
          'Leave Report format on Auto-detect unless you know the export format. Select the workspace at the scanned revision, or add sanitized evidence from the matching deployment.',
          'Choose a model in Settings. Press Triage findings to review the evidence. Without a model, the import extracts findings for later review.',
          'Several imports can run at once. Start another while one triages, follow any of them from History, and press Stop to end one before anything is posted.',
          'Review the counts and the findings table, then press Open report, or download it as Markdown or PDF. It is also listed in Findings.',
          'To post a result, choose a connected tracker and review what will change before confirming.',
        ],
      },
    ],
  };

  async function api(url, options = {}) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(url, {
      cache: 'no-store',
      ...options,
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    });
    const payload = await response.json().catch(() => ({}));
    if (response.status === 413)
      throw new Error(payload.error || 'The report is too large for the runner to accept.');
    if (!response.ok || payload?.error)
      throw new Error(payload?.error || `Request failed (${response.status})`);
    return payload;
  }
  // An import that failed or was stopped carries its reason in an error field, so reading the job
  // succeeds or fails on the HTTP status alone.
  async function readJob(id) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(
      `/api/scan-import/${encodeURIComponent(id)}`,
      { cache: 'no-store' },
    );
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload?.error || `Request failed (${response.status})`);
    return payload;
  }
  const text = value => (value == null ? '' : String(value));
  const count = value => (Number.isFinite(Number(value)) ? Number(value) : 0);
  const repoName = repoPath => text(repoPath).split(/[\\/]/).findLast(Boolean) || text(repoPath);
  const sourceLabel = source => SOURCES[source] || (source ? text(source) : 'Scan');
  function formatTime(value) {
    const date = new Date(
      typeof value === 'number' || /^\d+$/.test(text(value)) ? Number(value) : value,
    );
    return Number.isNaN(date.getTime())
      ? ''
      : date.toLocaleString(undefined, {
          month: 'short',
          day: 'numeric',
          hour: '2-digit',
          minute: '2-digit',
        });
  }
  function normalizeTicket(value) {
    return text(value).trim().toUpperCase();
  }
  function ticketError(value, required) {
    if (!value) return required ? 'Enter an AVIT, ISST, or SCTASK number to post to.' : '';
    return TICKET.test(value)
      ? ''
      : `Invalid ServiceNow ticket number: ${value}. Use an AVIT or ISST with 7 to 15 digits, or an SCTASK with 7 to 10 digits.`;
  }

  // ── Form ─────────────────────────────────────────────────────────────────
  function setError(message, { reveal = false } = {}) {
    const alert = $('scanimport-error');
    alert.textContent = message || '';
    if (message && reveal && !$('view-scanimport').hidden)
      alert.scrollIntoView({ block: 'nearest' });
  }
  function setAvitError(message) {
    $('scanimport-avit-error').textContent = message;
    if (message) $('scanimport-avit').setAttribute('aria-invalid', 'true');
    else $('scanimport-avit').removeAttribute('aria-invalid');
  }
  const reviewSettings = () => (state.context?.ready ? state.context.settings : null);
  const MODEL_REVIEW_HINT = 'Choose a model in Settings.';
  function updateControls() {
    const start = $('scanimport-start');
    const settings = reviewSettings();
    // A new import may start while others run; the page then follows the new one.
    start.disabled = !state.file || state.submitting;
    start.textContent = settings ? 'Triage findings' : 'Import without review';
    const model = state.context?.models?.review || settings?.model;
    $('scanimport-model').textContent = settings
      ? `Review model: ${model || settings.provider}.`
      : MODEL_REVIEW_HINT;
  }
  function setFile(file) {
    if (!file) return;
    if (!/\.(pdf|xml|json|sarif)$/i.test(file.name)) {
      rejectFile(
        `Unsupported file: ${file.name}. Choose a PDF report or a supported XML or JSON export.`,
      );
      return;
    }
    if (!file.size) {
      rejectFile(`${file.name} is empty. Export the scan report again.`);
      return;
    }
    if (file.size > MAX_BYTES) {
      rejectFile(
        `${file.name} is ${(file.size / 1024 / 1024).toFixed(1)} MB. The limit is 25 MB. Export a smaller report or split it.`,
      );
      return;
    }
    setError('');
    state.file = file;
    $('scanimport-file-name').textContent =
      `${file.name} · ${file.size < 1024 * 1024 ? `${Math.max(1, Math.round(file.size / 1024))} KB` : `${(file.size / 1024 / 1024).toFixed(1)} MB`}`;
    $('scanimport-file-name').title = file.name;
    $('scanimport-remove').classList.remove('hidden');
    $('scanimport-drop').classList.add('has-file');
    updateControls();
  }
  function clearFile() {
    setError('');
    state.file = null;
    $('scanimport-file').value = '';
    $('scanimport-file-name').textContent = 'No file selected';
    $('scanimport-file-name').title = '';
    $('scanimport-remove').classList.add('hidden');
    $('scanimport-drop').classList.remove('has-file');
    updateControls();
  }
  function rejectFile(message) {
    clearFile();
    setError(message);
  }
  function readBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).replace(/^data:[^,]*,/, ''));
      reader.onerror = () => reject(new Error(`Could not read ${file.name}.`));
      reader.readAsDataURL(file);
    });
  }
  async function loadWorkspaces() {
    const picker = $('scanimport-workspace');
    const previous = state.workspaceChosen
      ? picker.value
      : picker.value || state.context?.session?.id || '';
    let sessions = [];
    try {
      sessions = await api('/api/sessions');
    } catch {
      /* the picker stays optional */
    }
    const options = [Object.assign(el('option', '', 'No source context'), { value: '' })];
    for (const session of sessions) {
      const option = el('option', '', repoName(session.repoPath));
      option.value = session.id;
      option.title = text(session.repoPath);
      options.push(option);
    }
    picker.replaceChildren(...options);
    picker.value = sessions.some(session => session.id === previous) ? previous : '';
  }
  async function submit(event) {
    event.preventDefault();
    setError('');
    const file = state.file;
    if (!file) {
      setError('Choose a scan report first.', { reveal: true });
      return;
    }
    const number = normalizeTicket($('scanimport-avit').value);
    const invalid = ticketError(number, false);
    setAvitError(invalid);
    if (invalid) {
      $('scanimport-avit').focus();
      return;
    }
    const evidenceInput = $('scanimport-evidence');
    const evidenceDraft = evidenceInput.value;
    const supportingEvidence = evidenceDraft.trim();
    if (supportingEvidence.length > MAX_EVIDENCE_CHARS) {
      setError('Keep supporting evidence to 16,000 characters or fewer.', { reveal: true });
      return;
    }
    if (supportingEvidence && !reviewSettings()) {
      setError(`Supporting evidence requires model review. ${MODEL_REVIEW_HINT}`, { reveal: true });
      return;
    }
    state.submitting = true;
    updateControls();
    try {
      const content = await readBase64(file);
      // Model selection is shared with the other review views.
      const settings = reviewSettings();
      if (supportingEvidence && !settings)
        throw new Error(`Supporting evidence requires model review. ${MODEL_REVIEW_HINT}`);
      const body = {
        ...settings,
        filename: file.name,
        content,
        source: $('scanimport-source').value,
        execution: window.ThreatlintPlatformControls.batchOptions('scanimport'),
      };
      if ($('scanimport-workspace').value) body.workspaceId = $('scanimport-workspace').value;
      if ($('scanimport-source-url').value.trim()) {
        body.sourceUrl = $('scanimport-source-url').value.trim();
        body.sourceBranch = $('scanimport-source-branch').value.trim();
      }
      if (number) body[AVIT.test(number) ? 'avit' : 'number'] = number;
      if (supportingEvidence) body.supportingEvidence = supportingEvidence;
      const created = await api('/api/scan-import', { method: 'POST', body: JSON.stringify(body) });
      $('scanimport-avit').value = number;
      startJob(
        {
          id: created.id,
          status: created.status || 'queued',
          source: body.source,
          title: file.name,
          number,
        },
        true,
      );
      if (evidenceInput.value === evidenceDraft) evidenceInput.value = '';
      if (state.file === file) clearFile();
    } catch (error) {
      if (state.file === file) setError(error.message, { reveal: true });
    } finally {
      state.submitting = false;
      updateControls();
    }
  }

  // ── Progress and result ──────────────────────────────────────────────────
  function isLive(status) {
    return ['queued', 'parsing', 'triaging'].includes(status);
  }
  // The server enforces the review permission; a viewer is not offered actions it would refuse.
  const canReview = () => window.ThreatlintProfile?.permissions?.review !== false;
  // Stopped reuses the shared amber operations pill; every other status has a scanimport tone.
  const pillClass = status =>
    status === 'cancelled'
      ? 'operations-pill is-stopped'
      : `operations-pill scanimport-pill-${status}`;
  // The server names the step a live import is on ("Triaging findings 21–40 of 75"); a detail that
  // only repeats the status label adds nothing.
  function progressDetail(job) {
    const detail = text(job.detail).trim();
    return detail && detail !== STATUS_LABELS[job.status] ? detail : '';
  }
  // What the panel last drew, so a live state that arrives twice (a live update, then a fallback
  // poll after a quiet spell) is drawn once. A failed poll clears it, as its message replaced the
  // status.
  let drawn = null;
  const drawKey = job => JSON.stringify([job.id, job.status, job.updatedAt, job.detail]);
  // Bumped by every follow, so a slower lookup for an earlier follow is dropped.
  let follows = 0;
  function startJob(job, fresh) {
    follows++;
    jobPoller.stop();
    state.jobId = job.id;
    // The History highlight follows the import the panel shows, now that several run at once.
    for (const [id, row] of historyRows) row.classList.toggle('selected', id === job.id);
    state.job = job;
    state.report = null;
    state.lastStep = 'queued';
    state.liveUpdates = false;
    renderJob(job);
    $('scanimport-job').hidden = false;
    if (fresh) $('scanimport-job').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    jobPoller.start(0); // following the same job again replaces its poll and drops the old answer
  }
  async function followById(id) {
    const ticket = ++follows;
    try {
      const job = await readJob(id);
      if (ticket === follows) startJob(job, true);
    } catch (error) {
      if (ticket === follows) toast(`Could not open the import: ${error.message}`, true);
    }
  }
  // One chain per followed job: the next poll leaves POLL_MS after a live answer (LIVE_FALLBACK_MS
  // once live updates arrive), three times POLL_MS after a failed one. An answer for a job no
  // longer followed is dropped by the poller, and so is one a live update overtook (liveUpdate).
  const jobPoller = window.ThreatlintPollerPager.createPoller({
    request: () => readJob(state.jobId),
    onResult(job) {
      try {
        if (isLive(job.status)) {
          if (drawKey(job) !== drawn) {
            state.job = job;
            renderJob(job);
          }
          return state.liveUpdates ? LIVE_FALLBACK_MS : POLL_MS;
        }
        state.job = job;
        renderJob(job);
        updateControls();
        void loadHistory();
        if (job.status === 'done') void resolveReport(job);
      } catch {
        // An answer the page cannot render stops polling, as it always has; it is not retried.
      }
      return null;
    },
    onError(error) {
      drawn = null;
      $('scanimport-status').textContent =
        `Could not read the import status: ${error.message} Retrying…`;
      return POLL_MS * 3;
    },
  });
  /**
   * app.js relays every scan_import_update the Workbench sends. Any script can dispatch the event,
   * so only a job summary naming the id it came with is used, and only as text. A live state of
   * the followed job is drawn here and pushes its next poll back; a finished one is read once by a
   * poll, which brings the findings a summary leaves out.
   */
  function liveUpdate(event) {
    const job = event.detail?.scanImport;
    if (
      !job ||
      typeof job.id !== 'string' ||
      job.id !== event.detail.id ||
      !IMPORT_ID.test(job.id) ||
      !Object.hasOwn(STATUS_LABELS, job.status)
    )
      return;
    updateHistory(job);
    // A job shown finished changes only when it is posted, which its dialogs report.
    if (job.id !== state.jobId || !isLive(state.job?.status)) return;
    if (!isLive(job.status)) {
      jobPoller.start(0);
      return;
    }
    state.liveUpdates = true;
    if (drawKey(job) !== drawn) {
      state.job = job;
      renderJob(job);
    }
    jobPoller.start(LIVE_FALLBACK_MS);
  }
  async function stopJob() {
    const job = state.job;
    if (!job || !isLive(job.status) || state.stopping === job.id) return;
    state.stopping = job.id;
    renderJob(job);
    try {
      const { accepted } = await api(`/api/scan-import/${encodeURIComponent(job.id)}/cancel`, {
        method: 'POST',
        body: '{}',
      });
      // Accepted: the live update or the next poll shows it stopped. Not accepted: it had already
      // ended, so read how.
      if (!accepted) {
        state.stopping = null;
        if (job.id === state.jobId) jobPoller.start(0);
      }
    } catch (error) {
      state.stopping = null;
      if (job.id === state.jobId) {
        renderJob(state.job);
        $('scanimport-status').textContent = `Could not stop the import: ${error.message}`;
      }
    }
  }
  function renderSteps(status) {
    if (STEPS.includes(status)) state.lastStep = status;
    const reached = STEPS.indexOf(state.lastStep);
    for (const item of $('scanimport-steps').children) {
      const index = STEPS.indexOf(item.dataset.step);
      // A stopped import leaves the step it reached unmarked: neither failed nor still running.
      item.className =
        status === 'error' && index === reached
          ? 'error'
          : index < reached || status === 'done'
            ? 'complete'
            : index === reached && status !== 'cancelled'
              ? 'current'
              : '';
      if (item.className === 'current') item.setAttribute('aria-current', 'step');
      else item.removeAttribute('aria-current');
    }
  }
  function renderJob(job) {
    const status = STATUS_LABELS[job.status] ? job.status : 'queued';
    $('scanimport-job-eyebrow').textContent = `${sourceLabel(job.source).toUpperCase()} IMPORT`;
    $('scanimport-job-title').textContent = text(job.title) || 'Triaging scan report';
    $('scanimport-job-target').textContent = job.target ? `Target · ${text(job.target)}` : '';
    const pill = $('scanimport-job-status');
    pill.textContent = STATUS_LABELS[status].toUpperCase();
    pill.className = pillClass(status);
    renderSteps(status);
    const output = $('scanimport-status');
    const total = count(job.counts?.total);
    const parsedOnly = status === 'done' && total > 0 && job.reviewedCount === 0;
    const warning = ['triaging', 'done'].includes(status) ? text(job.warning) : '';
    const live = isLive(job.status);
    const stopping = live && state.stopping === job.id;
    output.classList.toggle('scanimport-status-error', status === 'error');
    output.classList.toggle(
      'fp-status-warn',
      parsedOnly || !!warning || stopping || status === 'cancelled',
    );
    if (status === 'error') output.textContent = errorMessage(job.error);
    else if (status === 'cancelled')
      output.textContent = text(job.error) || 'Stopped before triage finished.';
    else if (status === 'done') {
      const summary = parsedOnly ? 'Report saved without model review' : 'Triage complete';
      const reportStatus = job.reportUnavailable
        ? 'The saved report has been removed from Findings.'
        : 'Saved in Findings.';
      output.textContent = `${summary} · ${total} finding${total === 1 ? '' : 's'}. ${reportStatus}${warning ? ` ${warning}` : ''}`;
    } else if (stopping) output.textContent = 'Stopping…';
    else output.textContent = warning || progressDetail(job) || STATUS_DETAIL[status];
    if (stopButton) {
      stopButton.hidden = !live || !canReview();
      stopButton.disabled = stopping;
      stopButton.setAttribute('aria-label', `Stop import ${text(job.title) || job.id}`);
    }
    $('scanimport-result').hidden = status !== 'done';
    if (status === 'done') renderResult(job);
    drawn = drawKey(job);
    updateControls();
  }
  function errorMessage(error) {
    const message = text(error) || 'The import failed.';
    if (/model/i.test(message) && /(configur|choose|select|no )/i.test(message))
      return `${message} Choose a model in Settings, then import the file again.`;
    return message;
  }
  function renderResult(job) {
    const counts = job.counts || {};
    $('scanimport-count-total').textContent = count(counts.total);
    $('scanimport-count-tp').textContent = count(counts.tp);
    $('scanimport-count-fp').textContent = count(counts.fp);
    const legacy = counts.unverified == null && counts.ambiguous != null;
    $('scanimport-count-unverified').textContent = count(
      legacy ? counts.ambiguous : counts.unverified,
    );
    $('scanimport-count-unverified-label').textContent = legacy
      ? 'Ambiguous'
      : 'Unverified true positives';
    const rows = (Array.isArray(job.findings) ? job.findings : []).map(finding => {
      const row = el('tr');
      const cell = (value, className) => {
        const td = el('td', className);
        if (value instanceof Node) td.append(value);
        else td.textContent = text(value);
        return td;
      };
      const severity = text(finding.severity).toUpperCase() || 'UNSPECIFIED';
      const badge = el(
        'span',
        `severity-badge severity-${SEVERITY_CLASSES.has(severity) ? severity : 'UNSPECIFIED'}`,
        severity,
      );
      const disposition = text(finding.disposition).toUpperCase();
      const dispositionBadge = disposition
        ? el(
            'span',
            `disposition-badge scanimport-disposition-${disposition === 'TRUE POSITIVE' ? 'tp' : disposition === 'FALSE POSITIVE' ? 'fp' : 'ambiguous'}`,
            disposition,
          )
        : '—';
      row.append(
        cell(finding.id, 'scanimport-mono'),
        cell(finding.title, 'scanimport-wrap'),
        cell(badge),
        cell(dispositionBadge),
        cell(finding.confidence || '—'),
        cell(finding.location || '—', 'scanimport-mono scanimport-wrap'),
      );
      return row;
    });
    if (!rows.length) {
      const row = el('tr');
      const td = el('td', 'operations-empty-note', 'The report contained no findings.');
      td.colSpan = 6;
      row.append(td);
      rows.push(row);
    }
    $('scanimport-findings').replaceChildren(...rows);
    setReportLinks(state.report);
    $('scanimport-post').disabled = !job.reportId;
    // scanners.js offers Post to DefectDojo / SonarQube for the same finished import.
    document.dispatchEvent(new CustomEvent('threatlint:scanimport-job', { detail: job }));
  }
  function setReportLinks(report) {
    for (const [id, url] of [
      ['scanimport-download-md', report?.mdUrl],
      ['scanimport-download-pdf', report?.pdfUrl || report?.docxUrl],
    ]) {
      const link = $(id);
      if (url) {
        link.href = window.ThreatlintProfile?.url?.(url) || url;
        link.removeAttribute('aria-disabled');
        link.removeAttribute('tabindex');
      } else {
        link.removeAttribute('href');
        link.setAttribute('aria-disabled', 'true');
        link.tabIndex = -1;
      }
    }
    $('scanimport-download-pdf').title =
      report && !report.pdfUrl && !report.docxUrl
        ? 'The PDF could not be generated on this machine'
        : '';
    $('scanimport-open-report').disabled = !report;
  }
  // The finished import is a normal saved report: find its metadata (download and reader URLs) by id.
  async function resolveReport(job) {
    if (!job.reportId) {
      setReportLinks(null);
      return;
    }
    let found = null;
    if (job.report?.previewUrl)
      found = { report: job.report, sessionId: job.report.sessionId || job.workspaceId || null };
    else {
      try {
        const sessions = await api('/api/sessions');
        const preferred = job.workspaceId || $('scanimport-workspace').value;
        sessions.sort((a, b) => (b.id === preferred) - (a.id === preferred));
        for (const session of sessions) {
          const reports = await api(`/api/session/${encodeURIComponent(session.id)}/reports`).catch(
            () => [],
          );
          const report = reports.find(item => item.id === job.reportId);
          if (report) {
            found = { report, sessionId: session.id };
            break;
          }
        }
      } catch {
        /* shown below */
      }
    }
    if (job.id !== state.jobId) return;
    if (state.job?.reportUnavailable) return;
    state.report = found ? { ...found.report, sessionId: found.sessionId } : null;
    setReportLinks(state.report);
    if (!found)
      $('scanimport-status').textContent =
        'Triage complete, but the saved report could not be found in any workspace. Refresh Findings, or import the file again.';
  }
  function openReport() {
    if (!state.report) return;
    document.dispatchEvent(
      new CustomEvent('threatlint:open-report', {
        detail: { sessionId: state.report.sessionId, previewUrl: state.report.previewUrl },
      }),
    );
  }

  // ── ServiceNow ───────────────────────────────────────────────────────────
  function updateServiceNowSteps() {
    const number = normalizeTicket($('scanimport-snow-avit').value);
    const counts = state.snow?.counts;
    const avitUpdate = Boolean(counts && count(counts.total) && AVIT.test(number));
    const unverified = count(counts?.unverified);
    $('scanimport-snow-attachment').textContent = avitUpdate
      ? 'Attach the PDF report to the AVIT.'
      : 'Attach the saved review. Uses the PDF when available and Markdown otherwise.';
    $('scanimport-snow-verdict').textContent = avitUpdate
      ? count(counts.fp) === count(counts.total)
        ? 'Close this AVIT as Closed / False Positive after its evidence is attached.'
        : `Add a work note on this AVIT${unverified ? ` (${unverified} unverified finding${unverified === 1 ? '' : 's'})` : ''}.`
      : 'Attachment only.';
  }

  function openServiceNow(report) {
    if (state.posting || $('scanimport-snow-dialog').open) return;
    if (report) {
      if (!report.id || report.agentId !== 'appsec-fp-reviewer') return;
      state.snow = { reportId: report.id };
      $('scanimport-snow-summary').textContent = text(
        report.title || report.label || 'Finding Review',
      );
      $('scanimport-snow-avit').value = '';
    } else {
      const job = state.job;
      if (job?.status !== 'done' || !job.reportId || job.reportUnavailable) return;
      state.snow = { jobId: job.id, reportId: job.reportId, counts: job.counts };
      $('scanimport-snow-summary').textContent = text(job.title || 'Scan import');
      const savedNumber = job.number || (typeof job.avit === 'string' ? job.avit : '');
      $('scanimport-snow-avit').value = savedNumber || normalizeTicket($('scanimport-avit').value);
    }
    updateServiceNowSteps();
    $('scanimport-snow-error').textContent = '';
    $('scanimport-snow-result').replaceChildren();
    $('scanimport-snow-confirm').disabled = false;
    $('scanimport-snow-confirm').hidden = false;
    $('scanimport-snow-cancel').textContent = 'Cancel';
    $('scanimport-snow-dialog').showModal();
    $('scanimport-snow-avit').focus();
  }
  async function postServiceNow(event) {
    event.preventDefault();
    const destination = state.snow;
    if (state.posting || !destination) return;
    const number = normalizeTicket($('scanimport-snow-avit').value);
    const invalid = ticketError(number, true);
    $('scanimport-snow-error').textContent = invalid;
    if (invalid) {
      $('scanimport-snow-avit').focus();
      return;
    }
    state.posting = true;
    $('scanimport-snow-confirm').disabled = true;
    const result = $('scanimport-snow-result');
    result.replaceChildren(el('p', 'field-note small', `Posting to ${number}…`));
    try {
      const url = destination.jobId
        ? `/api/scan-import/${encodeURIComponent(destination.jobId)}/servicenow`
        : '/api/servicenow/attach-review';
      const body =
        destination.jobId && AVIT.test(number)
          ? { avit: number }
          : { number, ...(!destination.jobId ? { reportId: destination.reportId } : {}) };
      const response = await api(url, {
        method: 'POST',
        body: JSON.stringify({ ...body, confirm: true }),
      });
      if (destination.jobId && state.job?.id === destination.jobId)
        state.job = { ...state.job, number };
      const actions = Array.isArray(response.actions) ? response.actions : [];
      const list = el('ul', 'scanimport-snow-actions');
      for (const action of actions)
        list.append(
          el(
            'li',
            '',
            typeof action === 'string'
              ? action
              : [
                  action.action || action.type,
                  action.number || action.finding || action.id,
                  action.detail || action.result || action.status,
                ]
                  .filter(Boolean)
                  .map(text)
                  .join(' · '),
          ),
        );
      // A posted review can still carry a warning (a rule not tuned, a fix PR not prepared): it is not a clean success.
      const warned = actions.some(
        action =>
          action && typeof action === 'object' && (action.fixPrWarning || action.scannerWarning),
      );
      result.replaceChildren(
        el(
          'p',
          `field-note small ${response.ok === false || warned ? 'fp-status-warn' : 'fp-status-ok'}`,
          response.ok === false
            ? `Review the outcome for ${number}.`
            : warned
              ? `Posted to ${number}. Review the warnings below.`
              : `Posted to ${number}.`,
        ),
        list,
      );
      $('scanimport-snow-confirm').hidden = true;
      $('scanimport-snow-cancel').textContent = 'Close';
      if (response.ok !== false) toast(`Posted to ServiceNow ${number}.`);
    } catch (error) {
      result.replaceChildren();
      let message = error.message;
      if (/not readable|cannot read|not found|no access|permission/i.test(message))
        message += ' Check the ticket number and the integration account’s access.';
      $('scanimport-snow-error').textContent = message;
      $('scanimport-snow-confirm').disabled = false;
    } finally {
      state.posting = false;
    }
  }

  // ── History ──────────────────────────────────────────────────────────────
  async function loadHistory() {
    let items;
    try {
      items = await api('/api/scan-import');
    } catch (error) {
      state.history = null;
      historyRows.clear();
      $('scanimport-history').replaceChildren(
        el(
          'li',
          'operations-empty-note fp-status-warn',
          `Import history is unavailable: ${error.message}`,
        ),
      );
      return;
    }
    renderHistory(
      Array.isArray(items) ? items : Array.isArray(items?.imports) ? items.imports : [],
    );
  }
  function renderHistory(items) {
    const list = $('scanimport-history');
    state.history = items;
    historyRows.clear();
    if (!items.length) {
      list.replaceChildren(
        el(
          'li',
          'operations-empty-note',
          'No imports yet. Your imported scan reports appear here.',
        ),
      );
      return;
    }
    list.replaceChildren(
      ...items.map(item => {
        const row = historyRow(item);
        historyRows.set(item.id, row);
        return row;
      }),
    );
  }
  // A live update redraws its import's row; an import the list does not have yet (started in
  // another tab or by an MCP client) is the newest, so it goes first.
  function updateHistory(job) {
    if (!state.history) return;
    const index = state.history.findIndex(item => item.id === job.id);
    if (index < 0) {
      renderHistory([job, ...state.history]);
      return;
    }
    state.history[index] = job;
    const row = historyRow(job);
    historyRows.get(job.id)?.replaceWith(row);
    historyRows.set(job.id, row);
  }
  function historyRow(item) {
    const row = el(
      'li',
      `report-card scanimport-history-item${item.id === state.jobId ? ' selected' : ''}`,
    );
    const info = el('div', 'report-card-info');
    const counts = item.counts || {};
    const when = formatTime(item.createdAt || item.created || item.updatedAt);
    const reviewCount =
      counts.unverified == null && counts.ambiguous != null
        ? `${count(counts.ambiguous)} ambiguous`
        : `${count(counts.unverified)} unverified TP`;
    const meta = [
      sourceLabel(item.source),
      item.target ? text(item.target) : '',
      when,
      item.status === 'done'
        ? `${count(counts.tp)} TP · ${count(counts.fp)} FP · ${reviewCount}`
        : '',
      isLive(item.status) ? progressDetail(item) : '',
    ]
      .filter(Boolean)
      .join(' · ');
    info.append(
      el('h3', 'operations-break', text(item.title) || 'Scan import'),
      el('p', 'operations-break', meta),
    );
    if (['error', 'cancelled'].includes(item.status) && item.error)
      info.append(el('div', 'report-card-status', text(item.error)));
    const status = STATUS_LABELS[item.status] ? item.status : 'queued';
    const actions = el('div', 'report-card-actions');
    actions.append(
      el('span', pillClass(status), STATUS_LABELS[status].toUpperCase()),
      button(
        status === 'done' ? 'View result' : isLive(status) ? 'Follow' : 'Details',
        'button secondary small-button',
        () => startJob(item, false),
        `View import ${text(item.title) || item.id}`,
      ),
    );
    row.append(
      el(
        'span',
        'agent-monogram',
        { mobsf: 'MO', invicti: 'IN', defectdojo: 'DD', sonarqube: 'SQ' }[item.source] || 'SC',
      ),
      info,
      actions,
    );
    return row;
  }

  // ── Wiring ───────────────────────────────────────────────────────────────
  function wire() {
    const drop = $('scanimport-drop');
    $('scanimport-choose').addEventListener('click', () => $('scanimport-file').click());
    $('scanimport-file').addEventListener('change', event => {
      setFile(event.target.files[0]);
      event.target.value = '';
    });
    $('scanimport-remove').addEventListener('click', clearFile);
    for (const type of ['dragenter', 'dragover'])
      drop.addEventListener(type, event => {
        event.preventDefault();
        drop.classList.add('dragging');
      });
    drop.addEventListener('dragleave', event => {
      if (!drop.contains(event.relatedTarget)) drop.classList.remove('dragging');
    });
    drop.addEventListener('drop', event => {
      event.preventDefault();
      drop.classList.remove('dragging');
      const files = event.dataTransfer?.files;
      if (files?.length > 1) {
        rejectFile('Drop one scan report at a time.');
        return;
      }
      setFile(files?.[0]);
    });
    // A file dropped outside the zone must not navigate the window away (browser and Electron alike).
    for (const type of ['dragover', 'drop'])
      window.addEventListener(type, event => {
        if (!drop.contains(event.target) && event.dataTransfer?.types?.includes('Files'))
          event.preventDefault();
      });
    $('scanimport-form').insertBefore(
      window.ThreatlintPlatformControls.batchControls('scanimport'),
      $('scanimport-start').parentElement,
    );
    $('scanimport-form').addEventListener('submit', event => {
      submit(event).catch(error => setError(error.message, { reveal: true }));
    });
    $('scanimport-avit').addEventListener('input', () => setAvitError(''));
    $('scanimport-source-url').addEventListener('input', () => {
      if ($('scanimport-source-url').value.trim()) {
        $('scanimport-workspace').value = '';
        state.workspaceChosen = true;
      }
    });
    $('scanimport-workspace').addEventListener('change', () => {
      state.workspaceChosen = true;
    });
    $('scanimport-open-repo').addEventListener('click', () => $('choose-repo').click());
    $('scanimport-refresh').addEventListener('click', () => {
      void loadHistory();
      void loadWorkspaces();
    });
    $('scanimport-open-report').addEventListener('click', openReport);
    $('scanimport-post').addEventListener('click', () => openServiceNow());
    // Stop sits under the followed job's title and shows only while that job is live.
    stopButton = button('Stop', 'button secondary small-button', () => void stopJob());
    stopButton.hidden = true;
    $('scanimport-job-target').after(stopButton);
    document.addEventListener('threatlint:triage-accepted', event => startJob(event.detail, true));
    document.addEventListener('threatlint:scan-import-update', liveUpdate);
    // The review-sets list opens a report set here by id, as the history's Follow does.
    document.addEventListener('threatlint:scan-import-follow', event => {
      const id = event.detail?.id;
      if (typeof id !== 'string' || !IMPORT_ID.test(id)) return;
      const known = state.jobId === id ? state.job : state.history?.find(item => item.id === id);
      if (known) startJob(known, true);
      else void followById(id);
    });
    document.addEventListener('threatlint:attach-review-servicenow', event =>
      openServiceNow(event.detail),
    );
    $('scanimport-snow-avit').addEventListener('input', () => {
      $('scanimport-snow-error').textContent = '';
      updateServiceNowSteps();
    });
    $('scanimport-snow-form').addEventListener('submit', postServiceNow);
    $('scanimport-snow-cancel').addEventListener('click', () =>
      $('scanimport-snow-dialog').close(),
    );
    for (const id of ['scanimport-download-md', 'scanimport-download-pdf'])
      $(id).addEventListener('click', event => {
        if (!$(id).getAttribute('href')) event.preventDefault();
      });
    document.addEventListener('threatlint:context', event => {
      const previous = state.context?.session?.id;
      state.context = event.detail;
      updateControls();
      if (
        event.detail.session?.id &&
        event.detail.session.id !== previous &&
        !$('view-scanimport').hidden
      ) {
        state.workspaceChosen = false;
        $('scanimport-workspace').value = '';
        void loadWorkspaces();
      }
    });
    document.addEventListener('threatlint:report-deleted', event => {
      if (state.job?.reportId !== event.detail?.reportId) return;
      state.report = null;
      state.job = { ...state.job, reportId: null, reportUnavailable: true, report: null };
      renderJob(state.job);
    });
    document.addEventListener('threatlint:view', event => {
      if (event.detail.view === 'scanimport') {
        void loadWorkspaces();
        void loadHistory();
      }
    });
    document.dispatchEvent(new CustomEvent('threatlint:request-context'));
    if (!$('view-scanimport').hidden) {
      void loadWorkspaces();
      void loadHistory();
    }
  }
  if (!$('view-scanimport')) return;
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();

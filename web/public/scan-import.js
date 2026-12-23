'use strict';

/**
 * Triage a scan report: upload a PDF or supported XML/JSON export, follow its triage, stop it, and
 * follow the automatic upload of the saved report to the ServiceNow record entered with it, retry a
 * failed upload, and post the outcome to ServiceNow on request. Several imports may run at once;
 * the page follows one. The saved report itself lives on the Findings page and in its Report
 * library, which this page opens through threatlint:show-findings.
 * Independent of app.js state: workspace and model come from threatlint:context, and live job
 * updates from threatlint:scan-import-update.
 * CSP-safe: DOM nodes and textContent only. Every value from a scan report or from ServiceNow is
 * rendered as text, and a record link opens only an https URL the kernel accepts.
 */
(() => {
  const { el, button, toast, checkedHttpsUrl } = window.ThreatlintKernel;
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
  // The upload of the saved report to the job's ServiceNow record: its pill text and the
  // operations-pill state class that colours it. An upload whose report is attached but a later
  // step failed (its one-page summary, or an AVIT's verdict) reads Uploaded in the warning tone.
  const WARNED_TONE = 'is-stopped';
  const UPLOAD_STATES = {
    pending: { label: 'Upload queued', tone: 'is-running' },
    uploading: { label: 'Uploading', tone: 'is-running' },
    succeeded: { label: 'Uploaded', tone: 'is-connected' },
    failed: { label: 'Not uploaded', tone: 'is-failed' },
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
  // The longest reason GET /api/library/reports gives for a report it did not take.
  const UNPUBLISHED_REASON_MAX = 300;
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
    // The followed job's last published and last settled states, so threatlint:scanimport-job
    // and the history reload happen once per change rather than once per poll.
    published: null,
    settled: null,
    uploadShown: null,
    // The shared library's answer for the followed finished report (web portal): { key, note }.
    library: null,
    submitting: false,
    posting: false,
    retrying: false,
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
        'Optional AVIT, ISST, or SCTASK. When triage finishes, the saved report is attached to this record automatically and the result shows whether the upload succeeded. If it fails, fix the cause and press Retry upload, or post again with Post to ServiceNow… when the result says so.',
      'scanimport-servicenow':
        'Attach the report to a ServiceNow record after confirming. Scan imports keep the existing AVIT verdict workflow. ISST and SCTASK posting attaches the report only.',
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
          'Optionally enter the AVIT, ISST, or SCTASK the report belongs to. When triage finishes, the saved report is attached to that record automatically.',
          'Choose a model in Settings. Press Triage findings to review the evidence. Without a model, the import extracts findings for later review.',
          'Several imports can run at once. Start another while one triages, follow any of them from History, and press Stop to end one before anything is posted.',
          'Review the counts and whether the ServiceNow upload succeeded. If it failed, the result names the cause; fix it and press Retry upload. A failed Post to ServiceNow… is posted again from that dialog.',
          'Press View findings to see each finding on the Findings page. The saved report is in the Report library, where you can read it or download it as Markdown or PDF.',
          'To post a verdict or attach the report to another record or tracker, review what will change before confirming.',
        ],
      },
    ],
  };

  /**
   * Same-origin JSON request through the profile fetch. A refusal throws an Error carrying the
   * server's message, the HTTP status and, when the body names them, its code, step and record.
   */
  async function api(url, options = {}) {
    const response = await (window.ThreatlintProfile?.fetch || fetch)(url, {
      cache: 'no-store',
      ...options,
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    });
    const payload = await response.json().catch(() => ({}));
    if (response.ok && !payload?.error) return payload;
    const fallback =
      response.status === 413
        ? 'The report is too large for the runner to accept.'
        : `Request failed (${response.status})`;
    const error = new Error(text(payload?.error) || fallback);
    error.status = response.status;
    for (const key of ['code', 'step', 'record'])
      if (typeof payload?.[key] === 'string' && payload[key]) error[key] = payload[key];
    throw error;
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
    const numberDraft = $('scanimport-avit').value;
    const number = normalizeTicket(numberDraft);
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
        ...window.ThreatlintProfile?.startsFor?.(),
      };
      if ($('scanimport-workspace').value) body.workspaceId = $('scanimport-workspace').value;
      if ($('scanimport-source-url').value.trim()) {
        body.sourceUrl = $('scanimport-source-url').value.trim();
        body.sourceBranch = $('scanimport-source-branch').value.trim();
      }
      if (number) body[AVIT.test(number) ? 'avit' : 'number'] = number;
      if (supportingEvidence) body.supportingEvidence = supportingEvidence;
      const created = await api('/api/scan-import', { method: 'POST', body: JSON.stringify(body) });
      // One import, one record: the saved report replaces earlier Threatlint reports on the record
      // it is attached to, so the next import is attached only to a number entered for it.
      if ($('scanimport-avit').value === numberDraft) $('scanimport-avit').value = '';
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
  /** Whether the job's ServiceNow upload has yet to finish, so the job is still followed. */
  function uploadBusy(upload) {
    return upload?.state === 'pending' || upload?.state === 'uploading';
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
    state.lastStep = 'queued';
    state.published = null;
    state.settled = null;
    state.uploadShown = null;
    state.liveUpdates = false;
    setUploadError('');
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
  // once live updates arrive), three times POLL_MS after a failed one. A finished triage is still
  // followed while its ServiceNow upload runs. An answer for a job no longer followed is dropped by
  // the poller, and so is one a live update overtook (liveUpdate).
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
        const settled = `${job.status}|${job.upload?.state || ''}`;
        if (settled !== state.settled) {
          state.settled = settled;
          void loadHistory();
        }
        if (uploadBusy(job.upload)) return POLL_MS;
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
   * poll, which draws the result from the import as the server holds it and reloads the history.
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
    renderStatus(job);
    renderStop(job);
    renderUpload(job);
    $('scanimport-result').hidden = status !== 'done';
    if (status === 'done') renderResult(job);
    drawn = drawKey(job);
    updateControls();
    checkLibrary(job).catch(() => {});
  }
  /** The Stop button, shown while the followed job is live and the viewer may review. */
  function renderStop(job) {
    if (!stopButton) return;
    const live = isLive(job.status);
    stopButton.hidden = !live || !canReview();
    stopButton.disabled = live && state.stopping === job.id;
    stopButton.setAttribute('aria-label', `Stop import ${text(job.title) || job.id}`);
  }
  /** The live status line: the step, the error, or the finished import's counts and report. */
  function renderStatus(job) {
    const status = STATUS_LABELS[job.status] ? job.status : 'queued';
    const output = $('scanimport-status');
    const total = count(job.counts?.total);
    const parsedOnly = status === 'done' && total > 0 && job.reviewedCount === 0;
    const warning = ['triaging', 'done'].includes(status) ? text(job.warning) : '';
    const libraryStatus = status === 'done' && !job.reportUnavailable ? libraryNote(job) : '';
    const stopping = isLive(job.status) && state.stopping === job.id;
    output.classList.toggle('scanimport-status-error', status === 'error');
    output.classList.toggle(
      'fp-status-warn',
      parsedOnly || !!warning || !!libraryStatus || stopping || status === 'cancelled',
    );
    if (status === 'error') output.textContent = errorMessage(job.error);
    else if (status === 'cancelled')
      output.textContent = text(job.error) || 'Stopped before triage finished.';
    else if (status === 'done') {
      const summary = parsedOnly ? 'Report saved without model review' : 'Triage complete';
      const reportStatus = job.reportUnavailable
        ? 'The saved report has been deleted from the Report library.'
        : libraryStatus || 'Posted to Findings; the report is in the Report library.';
      // The warning ("not triaged: …") starts its own sentence after the report status.
      const note = warning ? ` ${warning.charAt(0).toUpperCase()}${warning.slice(1)}` : '';
      output.textContent = `${summary} · ${total} finding${total === 1 ? '' : 's'}. ${reportStatus}${note}`;
    } else if (stopping) output.textContent = 'Stopping…';
    else output.textContent = warning || progressDetail(job) || STATUS_DETAIL[status];
  }

  // ── Shared Report library (web portal, or a desktop signed in to a team library) ──
  /**
   * Whether the Report library is shared: the web portal's, which the company shares, or a desktop
   * Workbench signed in to a team's library (ThreatlintProfile.shared), which publishes the same way.
   */
  const webMode = () =>
    window.ThreatlintProfile?.web === true || window.ThreatlintProfile?.shared === true;
  const libraryKey = job => `${text(job.id)}|${text(job.reportId)}`;
  /** `value` as a sentence: its first letter in upper case and a closing full stop. */
  function asSentence(value) {
    const line = text(value).trim();
    if (!line) return '';
    const upper = `${line.charAt(0).toUpperCase()}${line.slice(1)}`;
    return /[.!?…]$/.test(upper) ? upper : `${upper}.`;
  }
  /**
   * What the shared Report library says about this finished import's report, as the status line's
   * report sentence and its reason, or '' while nothing is known against "the report is in the
   * Report library" (the desktop library takes every report).
   */
  function libraryNote(job) {
    return state.library?.key === libraryKey(job) ? state.library.note : '';
  }
  /**
   * The reason of an `unpublished` entry starts with what the library did; each pattern gives the
   * status line's report sentence for it and whether that is final (no later read can change it):
   * "Not updated" (the library still lists an earlier version), "… yet" (it tries again later), or a
   * refusal of a report it does not hold. The rest of the reason follows as its own sentence.
   */
  const LIBRARY_OUTCOMES = [
    [
      /^not updated yet:\s*/i,
      'Posted to Findings; the report is in the Report library, but its latest changes are not there yet.',
      false,
    ],
    [
      /^not updated:\s*/i,
      'Posted to Findings; the report is in the Report library, but its latest changes were not added.',
      true,
    ],
    [/^not published yet:\s*/i, 'The report is not in the shared Report library yet.', false],
    [/^(?:not published:\s*)?/i, 'The report was not added to the shared Report library.', true],
  ];
  // How long to wait before each further read while the library has neither taken nor refused the
  // report: its sync of the member's profile may still be running when the import finishes.
  const LIBRARY_RECHECK_MS = [2500, 5000, 10000, 20000];
  const pause = ms =>
    new Promise(resolve => {
      if (typeof setTimeout === 'function') setTimeout(resolve, ms);
    });
  /**
   * One read of the shared library for report reportId: { note, settled }, note null when it says
   * nothing new, or null when the library could not be read. The report's findings are asked for
   * first: for a report the library does not hold yet that makes the gateway sync the member's
   * profile urgently, so the list read next knows whether the library took the report.
   */
  async function readLibrary(reportId) {
    let held = false;
    try {
      const findings = await api(
        `/api/library/findings?report=${encodeURIComponent(reportId)}&limit=1`,
      );
      held = count(findings?.total) > 0;
    } catch {
      // The list below still names a refusal.
    }
    let page;
    try {
      page = await api('/api/library/reports?mine=1&limit=1');
    } catch {
      return null;
    }
    const listed = item => item && typeof item === 'object' && text(item.id) === reportId;
    held ||= (Array.isArray(page?.reports) ? page.reports : []).some(listed);
    const entry = (Array.isArray(page?.unpublished) ? page.unpublished : []).find(listed);
    if (!entry) return { note: held ? '' : null, settled: held };
    const reason = text(entry.reason).trim().slice(0, UNPUBLISHED_REASON_MAX);
    const [pattern, sentence, final] = LIBRARY_OUTCOMES.find(([prefix]) => prefix.test(reason));
    const why = asSentence(reason.replace(pattern, '')) || 'The library gave no reason.';
    return { note: `${sentence} ${why}`, settled: final };
  }
  /**
   * In the web portal the gateway may refuse a finished report (too many findings, too large, over
   * the company's quota) or a new version of one it holds. GET /api/library/reports names the
   * viewer's own reports it did not take in `unpublished` ({ id, title, reason }). Followed once per
   * finished report: read until the library holds the report or names it there (at most
   * LIBRARY_RECHECK_MS.length more reads), and what it says replaces "the report is in the Report
   * library". An unanswered read, or following another import, ends it and changes nothing.
   */
  async function checkLibrary(job) {
    if (!webMode() || job.status !== 'done' || !text(job.reportId) || job.reportUnavailable) return;
    const key = libraryKey(job);
    if (state.library?.key === key) return;
    // This check is current while state.library is this object: following another import, or
    // this one again later, starts a check of its own and ends this one.
    const check = { key, note: '' };
    state.library = check;
    const current = () => state.library === check;
    for (let attempt = 0; ; attempt++) {
      const outcome = await readLibrary(text(job.reportId));
      if (!current() || !outcome) return;
      if (outcome.note !== null && outcome.note !== check.note) {
        check.note = outcome.note;
        if (state.job && libraryKey(state.job) === key && state.job.status === 'done')
          renderStatus(state.job);
      }
      if (outcome.settled || attempt >= LIBRARY_RECHECK_MS.length) return;
      await pause(LIBRARY_RECHECK_MS[attempt]);
      if (!current()) return;
    }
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
    const saved = Boolean(job.reportId) && !job.reportUnavailable;
    $('scanimport-view-findings').disabled = !saved;
    $('scanimport-post').disabled = !saved;
    publish(job);
  }
  // scanners.js offers Post to DefectDojo / SonarQube for the same finished import, and the shell
  // refreshes its workspaces. Published once per change of the finished job, not once per poll.
  function publish(job) {
    const key = [job.id, job.status, job.reportId || '', job.upload?.state || ''].join('|');
    if (key === state.published) return;
    state.published = key;
    document.dispatchEvent(new CustomEvent('threatlint:scanimport-job', { detail: job }));
  }
  /** Shows the finished import on the Findings page: its findings, or its Report library entry. */
  function showFindings(section) {
    const reportId = state.job?.reportUnavailable ? undefined : state.job?.reportId || undefined;
    if (section === 'findings' && !reportId) return;
    document.dispatchEvent(
      new CustomEvent('threatlint:show-findings', { detail: { reportId, section } }),
    );
  }

  // ── ServiceNow upload status ─────────────────────────────────────────────
  /** The records of an upload that name a number; anything else in the list is ignored. */
  function uploadRecords(upload) {
    const records = Array.isArray(upload?.records) ? upload.records : [];
    return records.filter(record => record && typeof record === 'object' && text(record.number));
  }
  /** Whether a record got the report but a later step did not happen (record.warning says which). */
  const warned = record => record.state === 'succeeded' && Boolean(text(record.warning).trim());
  /**
   * The server's one-line summary ("Uploaded to ISST0035859.", "Uploaded to ISST0035859, but <what
   * failed>" or "Not uploaded to ISST0035859: <the specific reason>"). Without one, the same lines
   * are built from the records: one per outcome, and a waiting line for records still in progress.
   */
  function uploadSummary(upload) {
    const summary = text(upload.message).trim();
    if (summary) return summary;
    const records = uploadRecords(upload);
    const numbers = list => list.map(record => text(record.number)).join(', ');
    if (!records.length)
      return uploadBusy(upload)
        ? 'Uploading the report to ServiceNow…'
        : upload.state === 'succeeded'
          ? 'Uploaded to ServiceNow.'
          : 'Not uploaded to ServiceNow: no reason was recorded. Retry the upload.';
    const lines = [];
    const succeeded = records.filter(record => record.state === 'succeeded' && !warned(record));
    if (succeeded.length) lines.push(`Uploaded to ${numbers(succeeded)}.`);
    for (const record of records.filter(warned))
      lines.push(`Uploaded to ${text(record.number)}, but ${text(record.warning).trim()}`);
    for (const record of records.filter(item => item.state === 'failed'))
      lines.push(
        `Not uploaded to ${text(record.number)}: ${text(record.message) || 'no reason was recorded. Retry the upload.'}`,
      );
    const waiting = records.filter(record => !['succeeded', 'failed'].includes(record.state));
    if (waiting.length)
      lines.push(
        upload.state === 'pending'
          ? `Waiting to upload the report to ${numbers(waiting)}…`
          : `Uploading the report to ${numbers(waiting)}…`,
      );
    return lines.join(' ');
  }
  function setUploadError(message) {
    $('scanimport-upload-error').textContent = message;
  }
  /**
   * Moves keyboard focus from Retry upload to the upload's line (tabindex="-1") before the button is
   * disabled or hidden, so focus does not fall back to the page; the line says where the upload
   * stands. Nothing moves when the button does not have the focus.
   */
  function keepFocusFromRetry() {
    if (document.activeElement === $('scanimport-upload-retry'))
      $('scanimport-upload-message').focus();
  }
  /**
   * Tells assistive technology the upload's outcome. #scanimport-upload-live stays in the page (it is
   * not inside the hidden upload panel), so a change of its text is announced even when the panel
   * appears with an outcome already final; it changes only when the line does.
   */
  function announceUpload(line) {
    const live = $('scanimport-upload-live');
    if (live.textContent !== line) live.textContent = line;
  }
  function renderUpload(job) {
    const upload = job.upload && typeof job.upload === 'object' ? job.upload : null;
    const known = upload && UPLOAD_STATES[upload.state];
    $('scanimport-upload').hidden = !known;
    if (!known) {
      $('scanimport-upload-records').replaceChildren();
      $('scanimport-upload-retry').hidden = true;
      $('scanimport-upload-hint').hidden = true;
      announceUpload('');
      return;
    }
    // A retry's error stays until the upload it was about changes.
    const shown = [upload.state, upload.attempts, upload.finishedAt].join('|');
    if (shown !== state.uploadShown) {
      state.uploadShown = shown;
      setUploadError('');
    }
    const records = uploadRecords(upload);
    const pill = $('scanimport-upload-state');
    pill.textContent = known.label.toUpperCase();
    pill.className = `operations-pill ${upload.state === 'succeeded' && records.some(warned) ? WARNED_TONE : known.tone}`;
    const line = uploadSummary(upload);
    $('scanimport-upload-message').textContent = line;
    announceUpload(line);
    // A link per uploaded record whose address the server gave as a plain https URL, named by
    // its number when the upload went to several records.
    const opened = records
      .filter(record => record.state === 'succeeded')
      .map(record => ({ number: text(record.number), href: checkedHttpsUrl(text(record.url)) }))
      .filter(record => record.href);
    $('scanimport-upload-records').replaceChildren(
      ...opened.map(({ number, href }) => {
        const label = `Open ${records.length > 1 ? number : 'record'} ↗`;
        const link = el('a', 'button secondary small-button', label);
        link.href = href;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.setAttribute('aria-label', `Open ${number} in ServiceNow (new tab)`);
        return link;
      }),
    );
    // Retry upload only when the server says a retry redoes what did not finish: a failed upload to
    // the import's own record (upload.retryable), or its one-page summary that was not attached
    // (upload.completable). Anything else is posted again the way it was posted (repostHint).
    const usable = job.status === 'done' && !job.reportUnavailable;
    const offered = usable && (upload.retryable === true || upload.completable === true);
    const retry = $('scanimport-upload-retry');
    if (!offered || state.retrying) keepFocusFromRetry();
    retry.hidden = !offered;
    retry.disabled = state.retrying;
    const hint = $('scanimport-upload-hint');
    hint.hidden = !(
      usable &&
      !offered &&
      !uploadBusy(upload) &&
      records.some(record => record.state === 'failed' || warned(record))
    );
    hint.textContent = hint.hidden ? '' : repostHint(job);
  }
  /** Whether the job's last outcome is a confirmed post that did not do everything it was asked to. */
  function unfinishedPost(job) {
    const upload = job?.upload;
    return (
      upload?.trigger === 'manual' &&
      uploadRecords(upload).some(record => record.state === 'failed' || warned(record))
    );
  }
  /** Whether that post was of a finding-id=AVIT mapping (made through the API or an MCP client). */
  function mappingPost(job) {
    const upload = job?.upload;
    return (
      upload?.trigger === 'manual' && (upload.mapping === true || uploadRecords(upload).length > 1)
    );
  }
  /**
   * The one record whose unfinished Post to ServiceNow… the dialog can post again, or ''. Only a
   * post to a single record: a post of a finding-id=AVIT mapping (upload.mapping, made through the
   * API or an MCP client) is posted again the way it was, since the dialog posting one of its AVITs
   * would regroup every finding under that AVIT.
   */
  function repostRecord(job) {
    if (!unfinishedPost(job) || mappingPost(job)) return '';
    const [record] = uploadRecords(job.upload);
    return record.state === 'failed' || warned(record) ? normalizeTicket(record.number) : '';
  }
  /** What to do about an upload that Retry upload cannot redo, by how it was made. */
  function repostHint(job) {
    const record = repostRecord(job);
    if (record) return `Fix the cause, then post to ${record} again with Post to ServiceNow…`;
    if (mappingPost(job))
      return 'Fix the cause, then post the finding-id=AVIT mapping again through the API or MCP client that posted it. Post to ServiceNow… posts to one record.';
    return 'Fix the cause, then post again with Post to ServiceNow…';
  }
  /**
   * Asks the server to attach the saved report to the job's record again, then follows it. While the
   * request runs the button is disabled, and once accepted it is hidden, so a focused button first
   * hands the focus to the upload's line; when the retry is refused and the button is usable again,
   * it gets the focus back.
   */
  async function retryUpload() {
    const job = state.job;
    if (!job?.id || state.retrying) return;
    state.retrying = true;
    const retry = $('scanimport-upload-retry');
    const focused = document.activeElement === retry;
    keepFocusFromRetry();
    retry.disabled = true;
    setUploadError('');
    let follow = false;
    try {
      const summary = await api(`/api/scan-import/${encodeURIComponent(job.id)}/upload`, {
        method: 'POST',
        body: JSON.stringify({ confirm: true }),
      });
      if (state.jobId !== job.id) return;
      if (summary?.id === job.id) {
        state.job = summary;
        renderJob(summary);
      }
      follow = true;
    } catch (error) {
      if (state.jobId !== job.id) return;
      setUploadError(`Could not retry the upload: ${error.message}`);
      // 409: the import is not finished or an upload already runs; show where it stands.
      follow = error.status === 409;
    } finally {
      state.retrying = false;
      if (state.jobId === job.id) renderUpload(state.job);
      if (
        focused &&
        !retry.hidden &&
        !retry.disabled &&
        document.activeElement === $('scanimport-upload-message')
      )
        retry.focus();
    }
    if (follow) jobPoller.start(POLL_MS);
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
      if (!report.id || report.agentId !== 'appsec-findings-reviewer') return;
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
      // After a post that did not finish, the record the result says to post again (repostRecord),
      // or nothing for a mapping, which the dialog cannot post: never the import's own record in its
      // place. Otherwise this job's own record (the import form may already hold the next report's).
      $('scanimport-snow-avit').value = unfinishedPost(job)
        ? repostRecord(job)
        : normalizeTicket(job.number || (typeof job.avit === 'string' ? job.avit : ''));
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
      // A posted review can still carry a warning (a rule not tuned, a fix PR not prepared): it is
      // not a clean success. (warned() is about an upload record, not a posted action.)
      const postWarned = actions.some(
        action =>
          action && typeof action === 'object' && (action.fixPrWarning || action.scannerWarning),
      );
      result.replaceChildren(
        el(
          'p',
          `field-note small ${response.ok === false || postWarned ? 'fp-status-warn' : 'fp-status-ok'}`,
          response.ok === false
            ? `Review the outcome for ${number}.`
            : postWarned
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
      // The server's message names the record, the step that failed and what to do about it.
      $('scanimport-snow-error').textContent = error.message;
      $('scanimport-snow-confirm').disabled = false;
    } finally {
      state.posting = false;
    }
    // The server records a confirmed post, successful or not, as the job's upload outcome.
    if (destination.jobId && destination.jobId === state.jobId) jobPoller.start(0);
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
    const upload = historyUpload(item.upload);
    if (upload) info.append(upload);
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
  /** A history row's one-line upload outcome; the full reason is on the job's result. */
  function historyUpload(upload) {
    if (!upload || typeof upload !== 'object' || !UPLOAD_STATES[upload.state]) return null;
    // The records the outcome is about: the uploaded ones, the failed ones, or all while it runs.
    const records = uploadRecords(upload).filter(
      record => !['succeeded', 'failed'].includes(upload.state) || record.state === upload.state,
    );
    const numbers = records.map(record => text(record.number)).join(', ') || 'ServiceNow';
    if (upload.state === 'succeeded' && records.some(warned))
      return el(
        'p',
        'small operations-break fp-status-warn',
        `Uploaded to ${numbers}, but not every step was applied. View the result for what failed${upload.completable === true ? ' and to retry' : ''}.`,
      );
    if (upload.state === 'succeeded')
      return el('p', 'small operations-break fp-status-ok', `Uploaded to ${numbers}.`);
    if (upload.state === 'failed')
      return el(
        'p',
        'small operations-break fp-status-warn',
        `Not uploaded to ${numbers}. View the result for the reason${upload.retryable === true ? ' and to retry' : ''}.`,
      );
    return el('p', 'small operations-break subtle', `Uploading to ${numbers}…`);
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
    $('scanimport-view-findings').addEventListener('click', () => showFindings('findings'));
    $('scanimport-view-library').addEventListener('click', () => showFindings('library'));
    $('scanimport-upload-retry').addEventListener('click', () => {
      void retryUpload();
    });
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

'use strict';

/**
 * Triage a scan report: upload a PDF or supported XML/JSON export, follow its triage and the
 * automatic upload of the saved report to the ServiceNow record entered with it, retry a failed
 * upload, and post the outcome to ServiceNow on request. The saved report itself lives on the
 * Findings page and in its Report library, which this page opens through threatlint:show-findings.
 * Independent of app.js state; workspace and model come from threatlint:context.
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
  const STEPS = ['queued', 'parsing', 'triaging', 'done'];
  const STATUS_LABELS = {
    queued: 'Queued',
    parsing: 'Parsing',
    triaging: 'Triaging',
    done: 'Done',
    error: 'Error',
  };
  const STATUS_DETAIL = {
    queued: 'Queued. The runner starts it shortly.',
    parsing: 'Parsing the report into findings…',
    triaging: 'Triaging each finding against the evidence…',
  };
  // The upload of the saved report to the job's ServiceNow record: its pill text and the
  // operations-pill state class that colours it.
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
  const AVIT = /^AVIT\d{7,15}$/;
  const TICKET = /^(?:(?:AVIT|ISST)\d{7,15}|SCTASK\d{7,10})$/;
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
    submitting: false,
    posting: false,
    retrying: false,
    snow: null,
  };

  // Help for this page, merged into /api/help by insights.js (server entries win on a shared key or id).
  window.ThreatlintHelpExtras = {
    tooltips: {
      'scanimport-source':
        'Use Auto-detect for PDF reports and supported XML or JSON exports. Choose a specific format if you know which export you have.',
      'scanimport-workspace':
        'For source-based review, pick the workspace at the scanned revision. For findings about a deployed service, add evidence from the matching environment.',
      'scanimport-avit':
        'Optional AVIT, ISST, or SCTASK. When triage finishes, the saved report is attached to this record automatically and the result shows whether the upload succeeded. If it fails, fix the cause and press Retry upload.',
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
          'Review the counts and whether the ServiceNow upload succeeded. If it failed, the result names the cause; fix it and press Retry upload.',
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
    start.disabled = !state.file || state.submitting || isLive(state.job?.status);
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
  function startJob(job, fresh) {
    jobPoller.stop();
    state.jobId = job.id;
    state.job = job;
    state.lastStep = 'queued';
    state.published = null;
    state.settled = null;
    state.uploadShown = null;
    setUploadError('');
    renderJob(job);
    $('scanimport-job').hidden = false;
    if (fresh) $('scanimport-job').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    jobPoller.start(0); // following the same job again replaces its poll and drops the old answer
  }
  // One chain per followed job: the next poll leaves POLL_MS after a live answer, three times that
  // after a failed one. A finished triage is still followed while its ServiceNow upload runs. An
  // answer for a job no longer followed is dropped by the poller.
  const jobPoller = window.ThreatlintPollerPager.createPoller({
    request: () => api(`/api/scan-import/${encodeURIComponent(state.jobId)}`),
    onResult(job) {
      try {
        state.job = job;
        renderJob(job);
        if (isLive(job.status)) return POLL_MS;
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
      $('scanimport-status').textContent =
        `Could not read the import status: ${error.message} Retrying…`;
      return POLL_MS * 3;
    },
  });
  function renderSteps(status) {
    if (STEPS.includes(status)) state.lastStep = status;
    const reached = STEPS.indexOf(state.lastStep);
    for (const item of $('scanimport-steps').children) {
      const index = STEPS.indexOf(item.dataset.step);
      item.className =
        status === 'error' && index === reached
          ? 'error'
          : index < reached || status === 'done'
            ? 'complete'
            : index === reached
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
    pill.className = `operations-pill scanimport-pill-${status}`;
    renderSteps(status);
    const output = $('scanimport-status');
    const total = count(job.counts?.total);
    const parsedOnly = status === 'done' && total > 0 && job.reviewedCount === 0;
    const warning = ['triaging', 'done'].includes(status) ? text(job.warning) : '';
    output.classList.toggle('scanimport-status-error', status === 'error');
    output.classList.toggle('fp-status-warn', parsedOnly || !!warning);
    if (status === 'error') output.textContent = errorMessage(job.error);
    else if (status === 'done') {
      const summary = parsedOnly ? 'Report saved without model review' : 'Triage complete';
      const reportStatus = job.reportUnavailable
        ? 'The saved report has been deleted from the Report library.'
        : 'Posted to Findings; the report is in the Report library.';
      // The warning ("not triaged: …") starts its own sentence after the report status.
      const note = warning ? ` ${warning.charAt(0).toUpperCase()}${warning.slice(1)}` : '';
      output.textContent = `${summary} · ${total} finding${total === 1 ? '' : 's'}. ${reportStatus}${note}`;
    } else output.textContent = warning || STATUS_DETAIL[status];
    renderUpload(job);
    $('scanimport-result').hidden = status !== 'done';
    if (status === 'done') renderResult(job);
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
  /**
   * The server's one-line summary ("Uploaded to ISST0035859." or "Not uploaded to ISST0035859:
   * <the specific reason>"). Without one, the same lines are built from the records: one per
   * outcome, and a waiting line for records still in progress.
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
    const succeeded = records.filter(record => record.state === 'succeeded');
    if (succeeded.length) lines.push(`Uploaded to ${numbers(succeeded)}.`);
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
  function renderUpload(job) {
    const upload = job.upload && typeof job.upload === 'object' ? job.upload : null;
    const known = upload && UPLOAD_STATES[upload.state];
    $('scanimport-upload').hidden = !known;
    if (!known) {
      $('scanimport-upload-records').replaceChildren();
      $('scanimport-upload-retry').hidden = true;
      return;
    }
    // A retry's error stays until the upload it was about changes.
    const shown = [upload.state, upload.attempts, upload.finishedAt].join('|');
    if (shown !== state.uploadShown) {
      state.uploadShown = shown;
      setUploadError('');
    }
    const pill = $('scanimport-upload-state');
    pill.textContent = known.label.toUpperCase();
    pill.className = `operations-pill ${known.tone}`;
    $('scanimport-upload-message').textContent = uploadSummary(upload);
    // A link per uploaded record whose address the server gave as a plain https URL, named by
    // its number when the upload went to several records.
    const records = uploadRecords(upload);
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
    const retry = $('scanimport-upload-retry');
    retry.hidden = upload.state !== 'failed' || job.status !== 'done' || !!job.reportUnavailable;
    retry.disabled = state.retrying;
  }
  /** Asks the server to attach the saved report to the job's record again, then follows it. */
  async function retryUpload() {
    const job = state.job;
    if (!job?.id || state.retrying) return;
    state.retrying = true;
    $('scanimport-upload-retry').disabled = true;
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
      // Only this job's own record: the import form may already hold the next report's number.
      $('scanimport-snow-avit').value = normalizeTicket(
        job.number || (typeof job.avit === 'string' ? job.avit : ''),
      );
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
      result.replaceChildren(
        el(
          'p',
          `field-note small ${response.ok === false ? 'fp-status-warn' : 'fp-status-ok'}`,
          response.ok === false ? `Review the outcome for ${number}.` : `Posted to ${number}.`,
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
    const list = $('scanimport-history');
    let items;
    try {
      items = await api('/api/scan-import');
    } catch (error) {
      list.replaceChildren(
        el(
          'li',
          'operations-empty-note fp-status-warn',
          `Import history is unavailable: ${error.message}`,
        ),
      );
      return;
    }
    items = Array.isArray(items) ? items : Array.isArray(items?.imports) ? items.imports : [];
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
        ]
          .filter(Boolean)
          .join(' · ');
        info.append(
          el('h3', 'operations-break', text(item.title) || 'Scan import'),
          el('p', 'operations-break', meta),
        );
        if (item.status === 'error' && item.error)
          info.append(el('div', 'report-card-status', text(item.error)));
        const upload = historyUpload(item.upload);
        if (upload) info.append(upload);
        const status = STATUS_LABELS[item.status] ? item.status : 'queued';
        const actions = el('div', 'report-card-actions');
        actions.append(
          el(
            'span',
            `operations-pill scanimport-pill-${status}`,
            STATUS_LABELS[status].toUpperCase(),
          ),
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
      }),
    );
  }
  /** A history row's one-line upload outcome; the full reason is on the job's result. */
  function historyUpload(upload) {
    if (!upload || typeof upload !== 'object' || !UPLOAD_STATES[upload.state]) return null;
    // The records the outcome is about: the uploaded ones, the failed ones, or all while it runs.
    const records = uploadRecords(upload).filter(
      record => !['succeeded', 'failed'].includes(upload.state) || record.state === upload.state,
    );
    const numbers = records.map(record => text(record.number)).join(', ') || 'ServiceNow';
    if (upload.state === 'succeeded')
      return el('p', 'small operations-break fp-status-ok', `Uploaded to ${numbers}.`);
    if (upload.state === 'failed')
      return el(
        'p',
        'small operations-break fp-status-warn',
        `Not uploaded to ${numbers}. View the result for the reason and to retry.`,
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
    document.addEventListener('threatlint:triage-accepted', event => startJob(event.detail, true));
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

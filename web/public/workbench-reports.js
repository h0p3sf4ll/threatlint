'use strict';

// The Workbench shell's report library and reader: the saved reports, the reader's tabs and
// findings, and their handoffs. app.js creates it with env and the shell names it needs.
(createReports => {
  window.ThreatlintWorkbenchReports = Object.freeze({ createReports });
})(function createReports(env, shell) {
  const { el, renderReportMarkdown: safeMarkdown } = env.window.ThreatlintKernel;
  const { document, window } = env;
  const {
    $,
    state,
    profile,
    button,
    toast,
    request,
    agentById,
    formatTime,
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
    'appsec-xshell-detector',
  ]);
  // A review with no finding has a page only when it says it found nothing material: the same
  // pattern as _NO_MATERIAL in src/threatlint/review_one_pager.py and NO_MATERIAL in
  // web/lib/one-pager.cjs (web/tests/one-pager.test.cjs). Saved reports carry the server's answer for
  // the whole report as noMaterial; the summary is only TIER 1, so it is the fallback for older ones.
  const NO_MATERIAL_FINDINGS =
    /^(?![ \t]*>)(?:.*(?:\bno material (?:findings|threats|security regressions)\b|\bno chains in the supplied findings\b|\*\*(?:threats|findings) reviewed\*\*(?::|[ \t]*[—–-])[ \t]*(?:0|none)\b)|[ \t]{0,3}#{2,6}[ \t]+(?:\S[^\n]*?[ \t])?(?:risk[ \t]+level|overall[ \t]+risk)[ \t]*\r?\n(?:[ \t]*\r?\n)*[ \t]*(?:\*\*)?(?:clean|no chains)\b|[ \t]*(?:[-*+][ \t]+)?(?:\*\*[ \t]*)?(?:[^\s*:][^*\n:]*?)?\b(?:risk|security|exposure)[ \t]+level(?:\*\*)?[ \t]*(?::|[—–]|-(?=[ \t])|is\b)(?:\*\*)?[ \t]*(?:\*\*)?(?:clean|no chains)\b)/im;
  async function refreshReports() {
    if (!state.session) {
      state.reports = [];
      renderReports();
      return;
    }
    state.reports = await request(`/api/session/${state.session.id}/reports`);
    $('stat-reports').textContent = state.reports.length;
    $('report-nav-count').textContent = state.reports.reduce(
      (sum, report) => sum + (report.findings?.length || 0),
      0,
    );
    $('stat-reports-note').textContent = state.reports.length
      ? profile?.web
        ? 'Saved to your profile · ready for handoff'
        : 'Saved locally · ready for handoff'
      : 'Ready when you are';
    renderReports();
    publishContext();
  }
  function renderReports() {
    const list = $('report-list');
    list.replaceChildren();
    if (!state.reports.length) {
      const empty = el('div', 'empty-state');
      empty.append(
        el('span', 'empty-symbol', '▤'),
        el('h3', '', 'Your next decision starts here.'),
        el(
          'p',
          '',
          state.session
            ? 'Run a specialist to create your first source-grounded findings report. Reports stay available when you return.'
            : 'Open a repository to access its saved reports, or explore the clearly labelled example.',
        ),
        button('See a sample findings report ↗', 'button secondary', openExample),
      );
      list.append(empty);
      return;
    }
    for (const report of state.reports) {
      const agent = agentById(report.agentId);
      const card = el('article', 'report-card');
      const info = el('div', 'report-card-info');
      info.append(
        el('h3', '', report.title || report.label),
        el(
          'p',
          '',
          `${formatTime(report.timestamp)} · ${report.findings?.length || 0} parsed findings · ${report.hasPdf ? 'Markdown + PDF' : report.hasDocx ? 'Markdown + Word' : 'Markdown'}`,
        ),
      );
      if (report.quality?.issues?.length)
        info.append(
          el(
            'div',
            'report-card-status',
            `${report.quality.issues.length} format item${report.quality.issues.length > 1 ? 's' : ''} need review`,
          ),
        );
      const actions = el('div', 'report-card-actions');
      actions.append(
        button('Read report ↗', 'button primary small-button', () =>
          openReportUrl(report.previewUrl).catch(error => toast(error.message, true)),
        ),
      );
      const download = el('a', 'button secondary small-button', '↓ Markdown');
      download.href = profile?.url?.(report.mdUrl) || report.mdUrl;
      download.download = '';
      actions.append(download);
      const documentUrl = report.pdfUrl || report.docxUrl;
      if (documentUrl) {
        const file = el('a', 'button secondary small-button', report.pdfUrl ? '↓ PDF' : '↓ Word');
        file.href = profile?.url?.(documentUrl) || documentUrl;
        file.download = '';
        actions.append(file);
      }
      const summaryUrl = onePagerUrl(report);
      if (summaryUrl) {
        const page = el('a', 'button secondary small-button', '↓ One page');
        page.href = profile?.url?.(summaryUrl) || summaryUrl;
        page.download = '';
        page.title = onePagerTitle(report);
        actions.append(page);
      }
      actions.append(
        button(
          'Delete…',
          'button danger small-button',
          event => deleteReport(report, event.currentTarget),
          `Delete ${report.title || report.label}`,
        ),
      );
      card.append(el('span', 'agent-monogram', agent?.initials || 'TL'), info, actions);
      list.append(card);
    }
  }
  async function deleteReport(report, control) {
    if (
      !window.confirm(
        `Delete "${report.title || report.label}" from this workspace? Downloaded copies and tracker attachments will remain.`,
      )
    )
      return;
    control.disabled = true;
    try {
      await request(
        `/api/session/${encodeURIComponent(report.sessionId)}/reports/${encodeURIComponent(report.id)}`,
        { method: 'DELETE' },
      );
      if (state.report?.id === report.id) {
        $('report-dialog').close();
        state.report = null;
      }
      document.dispatchEvent(
        new CustomEvent('threatlint:report-deleted', { detail: { reportId: report.id } }),
      );
      forgetRunReport(report.id);
      if (state.session?.id === report.sessionId) await refreshReports();
      await refreshSessions();
      toast('Saved report deleted.');
    } catch (error) {
      toast(error.message, true);
    } finally {
      control.disabled = false;
    }
  }
  async function openReportUrl(url) {
    const report = await request(url);
    openReport(report);
  }
  async function openExample() {
    try {
      openReport(await request('/api/examples/fp-review'));
    } catch (error) {
      toast(error.message, true);
    }
  }
  function onePagerUrl(report, findingId) {
    if (report?.example || !report?.previewUrl?.endsWith('/json')) return '';
    const download = report.previewUrl.replace(/\/json$/, '/onepager');
    const wholeReview =
      report.findings?.length ||
      (report.markdown
        ? NO_MATERIAL_FINDINGS.test(report.markdown)
        : (report.noMaterial ?? NO_MATERIAL_FINDINGS.test(report.summary || '')))
        ? download
        : '';
    // A Threat Model or Architecture Review has one page for the whole review and none per finding.
    if (WHOLE_REVIEW_ONE_PAGER.has(report.agentId)) return findingId ? '' : wholeReview;
    // A specialist's default page covers the whole review; a named finding gets its own page.
    if (SECURITY_REVIEW_ONE_PAGER.has(report.agentId) && !findingId) return wholeReview;
    if (!report.findings?.length) return '';
    return findingId ? `${download}?finding=${encodeURIComponent(findingId)}` : download;
  }
  function onePagerTitle(report) {
    return WHOLE_REVIEW_ONE_PAGER.has(report.agentId) ||
      SECURITY_REVIEW_ONE_PAGER.has(report.agentId)
      ? 'One-page PDF summary of the whole review'
      : 'One-page PDF summary of the top finding';
  }
  function openReport(report) {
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
    if (report.quality?.issues?.length) {
      const details = el('details');
      details.append(el('summary', '', `${report.quality.issues.length} report-format warnings`));
      const list = el('ul');
      for (const issue of report.quality.issues) list.append(el('li', '', issue));
      details.append(list);
      quality.append(details);
    }
    $('report-ask').hidden = !!report.example || !report.id;
    $('report-attach-review').hidden =
      !!report.example || !report.id || report.agentId !== FP_REVIEWER;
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
    selectReportTab('full');
    renderFindings();
    if (!$('report-dialog').open) $('report-dialog').showModal();
    const sessionId = report.sessionId || state.session?.id;
    if (!report.example && report.id && sessionId)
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
  function renderFindings() {
    const severity = $('severity-filter').value,
      disposition = $('disposition-filter').value;
    const findings = (state.report?.findings || []).filter(
      finding =>
        (!severity || finding.severity === severity) &&
        (!disposition || (finding.reviewedDisposition || finding.disposition) === disposition),
    );
    const list = $('report-findings');
    list.replaceChildren();
    const canReview =
      !state.report?.example &&
      state.report?.id &&
      (state.report.sessionId || state.session?.id) &&
      profile?.permissions?.review !== false;
    $('report-resolve-selected').hidden = !canReview;
    $('report-resolve-selected').disabled = !state.reportSelections?.length;
    $('report-resolve-selected').textContent =
      `Resolve selected (${state.reportSelections?.length || 0})`;
    for (const finding of findings) {
      const card = el('article', 'finding-card');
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
      if (
        !state.report.example &&
        state.report.id &&
        state.report.agentId === FP_REVIEWER &&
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
      if (
        !state.report.example &&
        state.report.id &&
        profile?.permissions?.manageFindings !== false
      )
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
      if (!state.report.example && state.report.id)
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
      if (summaryUrl) {
        const summary = el('a', 'button secondary small-button', '↓ One pager (PDF)');
        summary.href = profile?.url?.(summaryUrl) || summaryUrl;
        summary.download = '';
        summary.setAttribute('aria-label', `Download the one-page PDF summary for ${finding.id}`);
        actions.append(summary);
      }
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
  }
  /** The report library and reader. */
  function wireReportReader() {
    $('refresh-reports').addEventListener('click', () =>
      refreshReports().catch(error => toast(error.message, true)),
    );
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

  return { refreshReports, renderReports, openReportUrl, wireReportReader, renderRunResults };
});

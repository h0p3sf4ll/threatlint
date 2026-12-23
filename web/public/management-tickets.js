'use strict';

// The tickets part of the Management page: the ticket and import dialogs. management.js calls
// createTicketDialogs once and passes, by name, every page global and helper these functions
// use; no browser global but window is defined here (see eslint.config.cjs). Sessions and
// reports are requested through api at each call, so they always belong to the current profile.
// The ticket dialog has three modes: create (one finding), close (one false positive) and push
// (several findings of one report, each sent on its own through the idempotent create route).
(window.ThreatlintManagement ||= {}).createTicketDialogs = function createTicketDialogs({
  $,
  state,
  api,
  node,
  option,
  toast,
  can,
  providerFor,
  noTickets,
  pullOnly,
  automaticServiceNow,
  loadFindings,
}) {
  function trackerConnections() {
    if (noTickets) return [];
    return state.connections.filter(
      c => c.kind === 'tracker' && c.enabled !== false && !pullOnly(c),
    );
  }
  function selectedConnectionLabel(c) {
    return `${c.name} · ${providerFor(c.provider)?.label || c.provider}${c.isDefault ? ' · default' : ''}`;
  }
  function fillTrackers(select) {
    const trackers = trackerConnections();
    select.replaceChildren(
      option(
        '',
        trackers.length
          ? 'Choose an issue tracker'
          : noTickets
            ? 'No issue tracker can be used yet'
            : 'Add an issue tracker in Settings first',
      ),
      ...trackers.map(c => option(c.id, selectedConnectionLabel(c))),
    );
    select.value =
      trackers.find(c => c.isDefault)?.id || (trackers.length === 1 ? trackers[0].id : '');
  }
  /** The "Finding" select and its label, shown in create and close and replaced by checkboxes in push. */
  function showFindingSelect(visible) {
    const select = $('management-ticket-finding');
    select.hidden = !visible;
    select.required = visible;
    for (const label of select.labels || []) label.hidden = !visible;
  }
  async function openTicket(mode, finding = null) {
    if (
      !can('manageFindings') ||
      (mode === 'close' &&
        (automaticServiceNow(finding) ||
          pullOnly(state.connections.find(c => c.id === finding?.connectionId))))
    )
      return;
    state.ticket = { mode, finding };
    $('management-ticket-form').reset();
    $('management-ticket-error').textContent = noTickets;
    $('management-ticket-submit').disabled = Boolean(noTickets);
    $('management-ticket-preview').textContent = '';
    const closing = mode === 'close',
      pushing = mode === 'push';
    $('management-ticket-title').textContent = closing
      ? `Close ${finding.externalId} as false positive`
      : pushing
        ? 'Push findings to a tracker'
        : 'Create a ticket';
    $('management-ticket-eyebrow').textContent = closing
      ? 'EVIDENCE-BACKED CLOSURE'
      : pushing
        ? 'FINDINGS TO TICKETS'
        : 'FINDING TO TICKET';
    $('management-ticket-description').textContent = closing
      ? `Select the false-positive review for this exact ticket. Its Original finding field must name ${finding.reviewReference || finding.externalId} or the full ticket URL. The server verifies the decision and evidence.`
      : pushing
        ? 'Choose the tracker and the findings to push. Each finding becomes its own ticket; a finding already pushed to that tracker keeps its ticket.'
        : 'Choose a saved finding and the tracker that owns remediation.';
    showFindingSelect(!pushing);
    $('management-ticket-tracker-row').hidden = closing;
    $('management-ticket-tracker').required = !closing;
    fillTrackers($('management-ticket-tracker'));
    $('management-close-confirm-row').hidden = !closing;
    $('management-close-confirm').required = closing;
    $('management-ticket-submit').textContent = closing
      ? 'Confirm false-positive closure'
      : pushing
        ? 'Push findings'
        : 'Create ticket';
    $('management-ticket-note').textContent = closing
      ? 'Only a verified FALSE POSITIVE review can close this ticket.'
      : pushing
        ? 'Findings are pushed one at a time; pushing stops if the tracker or your role refuses access.'
        : 'The ticket includes the finding and its report reference.';
    $('management-ticket-workspace').replaceChildren(option('', 'Loading workspaces…'));
    $('management-ticket-report').replaceChildren();
    $('management-ticket-finding').replaceChildren();
    $('management-ticket-dialog').showModal();
    try {
      state.sessions = await api('/api/sessions');
      const sessions = state.sessions.filter(s => s.reportCount > 0);
      $('management-ticket-workspace').replaceChildren(
        option(
          '',
          sessions.length
            ? 'Choose a report workspace'
            : 'Run a review first to create a saved report',
        ),
        ...sessions.map(s =>
          option(s.id, String(s.repoPath).split(/[\\/]/).filter(Boolean).slice(-2).join('/')),
        ),
      );
      const selected =
        sessions.find(s => s.id === (state.ticket.finding?.sessionId || state.contextSession))
          ?.id ||
        sessions[0]?.id ||
        '';
      $('management-ticket-workspace').value = selected;
      if (selected) await loadTicketReports();
    } catch (error) {
      $('management-ticket-error').textContent = error.message;
    }
  }
  async function loadTicketReports() {
    const workspace = $('management-ticket-workspace').value;
    state.reports = [];
    $('management-ticket-report').replaceChildren(option('', 'Loading reports…'));
    $('management-ticket-finding').replaceChildren();
    $('management-ticket-preview').textContent = '';
    if (!workspace) {
      $('management-ticket-report').replaceChildren(option('', 'Choose a workspace first'));
      return;
    }
    try {
      const reports = await api(`/api/session/${encodeURIComponent(workspace)}/reports`);
      if (workspace !== $('management-ticket-workspace').value) return;
      state.reports = reports.filter(
        report => state.ticket.mode !== 'close' || report.agentId === 'appsec-findings-reviewer',
      );
      $('management-ticket-report').replaceChildren(
        option(
          '',
          state.reports.length
            ? 'Choose a report'
            : state.ticket.mode === 'close'
              ? 'No false-positive reviews in this workspace'
              : 'No saved reports',
        ),
        ...state.reports.map(r =>
          option(r.id, `${r.title || r.label} · ${new Date(r.timestamp).toLocaleString()}`),
        ),
      );
      const matching =
        state.reports.find(r => r.id === state.ticket.finding?.reportId)?.id ||
        state.reports[0]?.id ||
        '';
      $('management-ticket-report').value = matching;
      fillTicketFindings();
    } catch (error) {
      $('management-ticket-error').textContent = error.message;
    }
  }
  /**
   * Push mode: one checkbox per finding of the chosen report, checked when the reader handed it
   * over (its selection, else every finding), each with a status slot for its push result. All
   * text is set with textContent.
   */
  function fillPushFindings(report) {
    const chosen = state.ticket.finding?.findingIds;
    const preset =
      Array.isArray(chosen) && chosen.length > 0 && report?.id === state.ticket.finding?.reportId;
    state.ticket.rows = (report?.findings || []).map(finding => {
      const checkbox = node('input');
      checkbox.type = 'checkbox';
      checkbox.value = finding.id;
      checkbox.checked = !preset || chosen.includes(finding.id);
      const label = node('label', 'checkbox-label');
      label.append(checkbox, node('span', '', `${finding.id} · ${finding.title}`));
      return { finding, checkbox, label, status: node('span', 'small subtle') };
    });
    $('management-ticket-preview').replaceChildren(
      ...(state.ticket.rows.length
        ? state.ticket.rows.flatMap(row => [row.label, row.status, node('br')])
        : [node('span', '', 'No structured findings in this report')]),
    );
  }
  function fillTicketFindings() {
    const report = state.reports.find(r => r.id === $('management-ticket-report').value);
    if (state.ticket.mode === 'push') {
      fillPushFindings(report);
      return;
    }
    const findings = (report?.findings || []).filter(
      f => state.ticket.mode !== 'close' || (f.disposition === 'FALSE POSITIVE' && !f.unverified),
    );
    $('management-ticket-finding').replaceChildren(
      option(
        '',
        findings.length
          ? 'Choose a finding'
          : state.ticket.mode === 'close'
            ? 'No verified false positives in this report'
            : 'No structured findings in this report',
      ),
      ...findings.map(f => option(f.id, `${f.id} · ${f.title}`)),
    );
    $('management-ticket-finding').value =
      findings.find(f => f.id === state.ticket.finding?.findingId)?.id || findings[0]?.id || '';
    updateTicketPreview();
  }
  function updateTicketPreview() {
    const report = state.reports.find(r => r.id === $('management-ticket-report').value);
    const finding = report?.findings?.find(f => f.id === $('management-ticket-finding').value);
    $('management-ticket-preview').textContent = finding
      ? [finding.severity, finding.disposition, ...(finding.evidence || []).slice(0, 2)]
          .filter(Boolean)
          .join(' · ')
      : '';
  }
  /**
   * Pushes the checked findings one by one through the idempotent create route, so a finding
   * already pushed to this tracker returns its ticket instead of a second one. Each row shows
   * created, already pushed or failed with the reason; a 401 or 403 stops the rest.
   */
  async function pushFindings() {
    const connectionId = $('management-ticket-tracker').value,
      reportId = $('management-ticket-report').value;
    const rows = (state.ticket.rows || []).filter(row => row.checkbox.checked);
    if (!rows.length) {
      $('management-ticket-error').textContent = 'Choose at least one finding to push.';
      return;
    }
    const counts = { created: 0, existing: 0, failed: 0 };
    for (const row of rows) row.status.textContent = ' · waiting';
    for (const [index, row] of rows.entries()) {
      row.status.textContent = ' · pushing…';
      try {
        const payload = await api('/api/management/findings/create', {
          method: 'POST',
          body: { reportId, findingId: row.finding.id, connectionId },
        });
        const ticket = payload.finding?.externalId ? ` as ${payload.finding.externalId}` : '';
        counts[payload.existing ? 'existing' : 'created'] += 1;
        row.status.textContent = payload.existing
          ? ` · already pushed${ticket}`
          : ` · created${ticket}`;
        row.checkbox.checked = false;
      } catch (error) {
        counts.failed += 1;
        row.status.textContent = ` · failed: ${error.message}`;
        // A refused token or role, or a rate limit, fails every remaining finding the same way.
        if ([401, 403, 429].includes(error.status)) {
          for (const rest of rows.slice(index + 1)) rest.status.textContent = ' · not pushed';
          $('management-ticket-error').textContent =
            `Pushing stopped: ${error.message} ${error.status === 429 ? 'Wait for the rate limit to reset' : 'Check the tracker token and your role'}, then push the remaining findings again.`;
          break;
        }
      }
    }
    await loadFindings();
    $('management-ticket-note').textContent =
      `${counts.created} created · ${counts.existing} already pushed · ${counts.failed} failed`;
    if (!counts.failed) toast('Findings pushed and linked to their tickets.');
  }
  async function submitTicket(event) {
    event.preventDefault();
    if (!can('manageFindings')) return;
    if (state.ticket.mode === 'push') {
      const b = $('management-ticket-submit');
      b.disabled = true;
      $('management-ticket-error').textContent = '';
      try {
        await pushFindings();
      } catch (error) {
        $('management-ticket-error').textContent = error.message;
      } finally {
        b.disabled = false;
      }
      return;
    }
    const b = $('management-ticket-submit');
    b.disabled = true;
    $('management-ticket-error').textContent = '';
    try {
      const closing = state.ticket.mode === 'close';
      const body = {
        reportId: $('management-ticket-report').value,
        findingId: $('management-ticket-finding').value,
        ...(closing
          ? { confirm: $('management-close-confirm').checked }
          : { connectionId: $('management-ticket-tracker').value }),
      };
      const path = closing
        ? `/api/management/findings/${encodeURIComponent(state.ticket.finding.id)}/close`
        : '/api/management/findings/create';
      await api(path, { method: 'POST', body });
      $('management-ticket-dialog').close();
      await loadFindings();
      toast(
        closing
          ? 'False-positive closure confirmed by the tracker.'
          : 'Ticket created and linked to the finding.',
      );
    } catch (error) {
      $('management-ticket-error').textContent = error.message;
    } finally {
      b.disabled = false;
    }
  }
  function openImport() {
    if (!can('manageFindings')) return;
    $('management-import-form').reset();
    fillTrackers($('management-import-tracker'));
    $('management-import-error').textContent = '';
    $('management-import-dialog').showModal();
  }
  async function submitImport(event) {
    event.preventDefault();
    const b = $('management-import-submit');
    b.disabled = true;
    $('management-import-error').textContent = '';
    try {
      const payload = await api('/api/management/findings/import', {
        method: 'POST',
        body: {
          connectionId: $('management-import-tracker').value,
          ids: $('management-import-ids').value,
        },
      });
      await loadFindings();
      if (payload.errors?.length)
        $('management-import-error').textContent =
          `${payload.findings?.length || 0} imported. ${payload.errors.map(e => `${e.id}: ${e.error}`).join(' · ')}`;
      else {
        $('management-import-dialog').close();
        toast('Tickets imported.');
      }
    } catch (error) {
      $('management-import-error').textContent = error.message;
    } finally {
      b.disabled = false;
    }
  }
  $('management-create').addEventListener('click', () => openTicket('create'));
  $('management-ticket-workspace').addEventListener('change', loadTicketReports);
  $('management-ticket-report').addEventListener('change', fillTicketFindings);
  $('management-ticket-finding').addEventListener('change', updateTicketPreview);
  $('management-ticket-form').addEventListener('submit', submitTicket);
  $('management-import').addEventListener('click', openImport);
  $('management-import-form').addEventListener('submit', submitImport);
  return { trackerConnections, openTicket };
};

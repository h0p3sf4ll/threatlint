'use strict';

// The tickets part of the Management page: the ticket and import dialogs. management.js calls
// createTicketDialogs once and passes, by name, every page global and helper these functions
// use; no browser global but window is defined here (see eslint.config.cjs). Sessions and
// reports are requested through api at each call, so they always belong to the current profile.
(window.ThreatlintManagement ||= {}).createTicketDialogs = function createTicketDialogs({
  $,
  state,
  api,
  option,
  toast,
  can,
  providerFor,
  pullOnly,
  automaticServiceNow,
  loadFindings,
}) {
  function trackerConnections() {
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
        trackers.length ? 'Choose an issue tracker' : 'Add an issue tracker in Settings first',
      ),
      ...trackers.map(c => option(c.id, selectedConnectionLabel(c))),
    );
    select.value =
      trackers.find(c => c.isDefault)?.id || (trackers.length === 1 ? trackers[0].id : '');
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
    $('management-ticket-error').textContent = '';
    $('management-ticket-preview').textContent = '';
    const closing = mode === 'close';
    $('management-ticket-title').textContent = closing
      ? `Close ${finding.externalId} as false positive`
      : 'Create a ticket';
    $('management-ticket-eyebrow').textContent = closing
      ? 'EVIDENCE-BACKED CLOSURE'
      : 'FINDING TO TICKET';
    $('management-ticket-description').textContent = closing
      ? `Select the false-positive review for this exact ticket. Its Original finding field must name ${finding.reviewReference || finding.externalId} or the full ticket URL. The server verifies the decision and evidence.`
      : 'Choose a saved finding and the tracker that owns remediation.';
    $('management-ticket-tracker-row').hidden = closing;
    $('management-ticket-tracker').required = !closing;
    fillTrackers($('management-ticket-tracker'));
    $('management-close-confirm-row').hidden = !closing;
    $('management-close-confirm').required = closing;
    $('management-ticket-submit').textContent = closing
      ? 'Confirm false-positive closure'
      : 'Create ticket';
    $('management-ticket-note').textContent = closing
      ? 'Only a verified FALSE POSITIVE review can close this ticket.'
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
        report => state.ticket.mode !== 'close' || report.agentId === 'appsec-fp-reviewer',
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
  function fillTicketFindings() {
    const report = state.reports.find(r => r.id === $('management-ticket-report').value);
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
  async function submitTicket(event) {
    event.preventDefault();
    if (!can('manageFindings')) return;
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

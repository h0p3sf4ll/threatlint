'use strict';

// The Workbench shell's false-positive actions: scanner tuning and the dialog that closes an AVIT
// and ignores Semgrep matches. app.js creates it with env and the shell names it needs.
(createFalsePositives => {
  window.ThreatlintWorkbenchFalsePositives = Object.freeze({ createFalsePositives });
})(function createFalsePositives(env, shell) {
  const { el } = env.window.ThreatlintKernel;
  const { document, window, setTimeout } = env;
  const { $, state, request, toast, repoName, servicenowReady } = shell;
  /** The question about a SonarQube issue: which one it is, and where, as the server will use them. */
  async function sonarQuestion(finding) {
    const query = `reportId=${encodeURIComponent(state.report.id)}&findingId=${encodeURIComponent(finding.id)}`;
    const { issue, server } = await request(`/api/triage/scanner-tuning?${query}`);
    return {
      scope: `Mark SonarQube issue ${issue} on ${server} as a false positive? ${finding.id} of this report names it.`,
      confirmed: { issue, server },
    };
  }
  async function tuneSourceScanner(finding, origin) {
    let target;
    try {
      target = JSON.parse(/^\*\*Scanner target\*\*:\s*(.+)$/m.exec(finding.body)?.[1] || 'null');
    } catch {
      /* Metadata is shown in the finding. */
    }
    target ||= state.report.source?.tuning;
    const label = {
      codesonar: 'CodeSonar',
      'datadog-saist': 'Datadog SAIST',
      'owasp-abap': 'OWASP ABAP Code Scanner',
      mobsf: 'MobSF',
      mobsfscan: 'MobSF',
    }[origin];
    let confirmed = {};
    let scope =
      label === 'MobSF'
        ? `Save a 90-day MobSF exception for ${target?.rule || 'this rule'} in ${target?.path || 'this file'}? Future Workbench scans skip it while that file stays exactly as reviewed.`
        : label
          ? `Prepare a 90-day ${label} false-positive exception for ${target?.rule || 'this rule'} in ${target?.path || 'this file'}? Nothing changes in ${label} until you apply it there.`
          : origin === 'trivy' && target
            ? `Save a 90-day exception for ${target.rule} in ${target.path}${target.purl ? ` (${target.purl})` : ''}? This affects every match of that ID within this scope. With matching source, future Workbench Trivy scans use it only for the exact reviewed file bytes. Merge the download into external Trivy configuration. No validation scan has run.`
            : '';
    try {
      if (!scope) ({ scope, confirmed } = await sonarQuestion(finding));
      if (!window.confirm(scope)) return;
      const result = await request('/api/triage/scanner-tuning', {
        method: 'POST',
        body: JSON.stringify({
          ...{ reportId: state.report.id, findingId: finding.id, confirm: true },
          ...confirmed,
        }),
      });
      if (result.content) {
        const url = URL.createObjectURL(
          new Blob([result.content], { type: result.type || 'application/yaml' }),
        );
        const link = document.createElement('a');
        link.href = url;
        link.download = result.filename;
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
      toast(result.detail || `${result.scanner}: ${result.action}`);
    } catch (error) {
      toast(error.message, true);
    }
  }
  // Pre-fills from the finding's Original finding line: "AVIT000000095938462; rule.id; path/file.js:42".
  function falsePositiveTarget(finding) {
    const original = /Original finding\W*:\s*(.+)/i.exec(finding.body)?.[1] || '';
    const avits = [
      ...new Set(
        (
          original.match(/AVIT\d{7,15}/gi) ||
          finding.title.match(/AVIT\d{7,15}/gi) ||
          finding.body.match(/AVIT\d{7,15}/gi) ||
          []
        ).map(item => item.toUpperCase()),
      ),
    ];
    const location = finding.evidence?.[0] || '';
    const [path, line] = location.split(':');
    const rule =
      original
        .split(/[;,]/)
        .map(part => part.replaceAll(/[`*]/g, '').trim())
        .find(
          part =>
            /^[\w-]+(?:\.[\w-]+){2,}$/.test(part) &&
            !/\.(?:js|ts|py|java|go|rb|cs|php|tsx|jsx)$/.test(part),
        ) || '';
    return {
      avit: avits.length === 1 ? avits[0] : '',
      rule,
      path: path || '',
      line: /^\d+$/.test(line || '') ? line : '',
    };
  }
  function fpStatus(id, text, tone = '') {
    const node = $(id);
    node.textContent = text;
    node.className = `field-note small ${tone ? `fp-status-${tone}` : ''}`;
  }
  function fpTarget() {
    return {
      rule: $('fp-semgrep-rule').value.trim(),
      repo: $('fp-semgrep-repo').value.trim(),
      path: $('fp-semgrep-path').value.trim(),
      line: $('fp-semgrep-line').value.trim() || null,
      deployment: $('fp-semgrep-deployment').value.trim() || undefined,
    };
  }
  // The Semgrep project the dialog last suggested, so a later report can replace it.
  let suggestedProject = '';
  /**
   * The workspace the open report was saved in: the Findings page opens reports from every
   * workspace, so the open one is used only for a report that names none. null when the report's
   * workspace is not listed.
   */
  function reportWorkspace() {
    const sessionId = state.report?.sessionId;
    if (!sessionId || sessionId === state.session?.id) return state.session || null;
    return (state.sessions || []).find(item => item.id === sessionId) || null;
  }
  /** The Semgrep project of a workspace: its repository, else its folder's name; '' for none. */
  function semgrepProject(workspace) {
    if (!workspace?.repoPath) return '';
    return workspace.provenance?.repository || repoName(workspace.repoPath);
  }
  function openFalsePositiveActions(finding) {
    const target = falsePositiveTarget(finding);
    state.fpAction = { finding, avit: target.avit, matches: [], deployment: null };
    $('fp-action-title').textContent = `${finding.id} · ${finding.title}`;
    $('fp-action-summary').textContent = target.avit
      ? `ServiceNow ${target.avit} · FALSE POSITIVE · confidence ${finding.confidence}`
      : `FALSE POSITIVE · confidence ${finding.confidence} · no AVIT number found in this finding`;
    $('fp-snow-section').hidden = !target.avit;
    $('fp-close-avit').hidden = !target.avit;
    $('fp-close-avit').disabled = false;
    $('fp-attachment-name').textContent = target.avit
      ? `${target.avit}-threatlint-fp-review.md`
      : '';
    fpStatus(
      'fp-snow-status',
      servicenowReady()
        ? ''
        : 'ServiceNow is not configured. Add the instance, client ID, and secret in Settings first.',
      servicenowReady() ? '' : 'warn',
    );
    $('fp-semgrep-rule').value = target.rule;
    $('fp-semgrep-path').value = target.path;
    $('fp-semgrep-line').value = target.line;
    // A project the reader typed stays; one this dialog suggested follows the report.
    const typed = $('fp-semgrep-repo').value;
    const suggestion = semgrepProject(reportWorkspace());
    if (!typed || typed === suggestedProject) $('fp-semgrep-repo').value = suggestion;
    suggestedProject = suggestion;
    $('fp-semgrep-matches').replaceChildren();
    fpStatus('fp-semgrep-status', '');
    $('fp-action-error').textContent = '';
    $('fp-ignore-semgrep').disabled = true;
    $('fp-action-dialog').showModal();
  }
  async function closeAvitFalsePositive() {
    const action = state.fpAction;
    if (!action?.avit) return;
    if (!servicenowReady()) {
      fpStatus('fp-snow-status', 'Configure ServiceNow in Settings first.', 'warn');
      return;
    }
    if (
      !window.confirm(
        `Close ${action.avit} in ServiceNow as Closed / False Positive and attach this report?`,
      )
    )
      return;
    $('fp-close-avit').disabled = true;
    fpStatus('fp-snow-status', `Attaching the report and closing ${action.avit}…`);
    try {
      const result = await request('/api/servicenow/close-false-positive', {
        method: 'POST',
        body: JSON.stringify({
          reportId: state.report.id,
          findingId: action.finding.id,
          servicenow: {
            instance: state.preferences.snowInstance,
            clientId: state.credentials.snowClientId,
            clientSecret: state.credentials.snowClientSecret,
          },
        }),
      });
      const files = result.attachments.map(item => item.name).join(', ');
      if (result.detail)
        fpStatus(
          'fp-snow-status',
          result.detail,
          result.error || result.scannerWarning || result.fixPrWarning ? 'warn' : 'ok',
        );
      else if (result.closed)
        fpStatus(
          'fp-snow-status',
          `${result.avit} closed as false positive. Attached ${files}.`,
          'ok',
        );
      else {
        fpStatus(
          'fp-snow-status',
          `${result.avit}: report attached (${files}) and work note added, but ServiceNow kept state ${result.state} / ${result.substate} (likely pending approval).`,
          'warn',
        );
        $('fp-close-avit').disabled = false;
      }
    } catch (error) {
      fpStatus('fp-snow-status', error.message, 'warn');
      $('fp-close-avit').disabled = false;
    }
  }
  async function findSemgrepMatches() {
    const action = state.fpAction;
    if (!action) return;
    $('fp-action-error').textContent = '';
    $('fp-semgrep-find').disabled = true;
    $('fp-ignore-semgrep').disabled = true;
    fpStatus('fp-semgrep-status', 'Reading the Semgrep token and searching open findings…');
    $('fp-semgrep-matches').replaceChildren();
    try {
      const result = await request('/api/semgrep/false-positive/matches', {
        method: 'POST',
        body: JSON.stringify({
          reportId: state.report.id,
          findingId: action.finding.id,
          target: fpTarget(),
        }),
      });
      action.matches = result.matches;
      action.deployment = result.deployment.slug;
      for (const match of result.matches) {
        const label = el('label');
        const box = el('input');
        box.type = 'checkbox';
        box.checked = true;
        box.value = String(match.id);
        label.append(
          box,
          document.createTextNode(
            `#${match.id} · ${match.rule} · ${match.path}:${match.line ?? '?'}${match.ref ? ` · ${match.ref}` : ''}`,
          ),
        );
        $('fp-semgrep-matches').append(label);
      }
      fpStatus(
        'fp-semgrep-status',
        result.matches.length
          ? `${result.matches.length} open finding${result.matches.length > 1 ? 's' : ''} in ${result.deployment.name || result.deployment.slug} match this rule and file.`
          : 'No open Semgrep findings match this rule, project, and file. Check the rule ID and paths.',
        result.matches.length ? '' : 'warn',
      );
      $('fp-ignore-semgrep').disabled = !result.matches.length;
    } catch (error) {
      fpStatus('fp-semgrep-status', error.message, 'warn');
    } finally {
      $('fp-semgrep-find').disabled = false;
    }
  }
  async function ignoreSemgrepFalsePositive() {
    const action = state.fpAction;
    if (!action?.matches.length) return;
    const issueIds = [...$('fp-semgrep-matches').querySelectorAll('input:checked')].map(box =>
      Number(box.value),
    );
    if (!issueIds.length) {
      fpStatus('fp-semgrep-status', 'Select at least one finding to ignore.', 'warn');
      return;
    }
    if (
      !window.confirm(
        `Ignore ${issueIds.length} Semgrep finding${issueIds.length > 1 ? 's' : ''} as false positive?`,
      )
    )
      return;
    $('fp-ignore-semgrep').disabled = true;
    fpStatus('fp-semgrep-status', 'Updating Semgrep triage…');
    try {
      const result = await request('/api/semgrep/false-positive/ignore', {
        method: 'POST',
        body: JSON.stringify({
          reportId: state.report.id,
          findingId: action.finding.id,
          target: { ...fpTarget(), deployment: action.deployment },
          issueIds,
        }),
      });
      fpStatus(
        'fp-semgrep-status',
        `Semgrep ignored ${result.triaged} finding${result.triaged === 1 ? '' : 's'} as false positive (including the same fingerprint on other branches).`,
        'ok',
      );
    } catch (error) {
      fpStatus('fp-semgrep-status', error.message, 'warn');
      $('fp-ignore-semgrep').disabled = false;
    }
  }
  /** The false-positive action dialog. */
  function wireFalsePositiveActions() {
    $('fp-close-avit').addEventListener('click', closeAvitFalsePositive);
    $('fp-semgrep-find').addEventListener('click', findSemgrepMatches);
    $('fp-ignore-semgrep').addEventListener('click', ignoreSemgrepFalsePositive);
    $('fp-action-form').addEventListener('submit', event => event.preventDefault());
    for (const id of [
      'fp-semgrep-rule',
      'fp-semgrep-repo',
      'fp-semgrep-path',
      'fp-semgrep-line',
      'fp-semgrep-deployment',
    ])
      $(id).addEventListener('input', () => {
        $('fp-ignore-semgrep').disabled = true;
      });
  }

  return { tuneSourceScanner, openFalsePositiveActions, wireFalsePositiveActions };
});

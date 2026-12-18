'use strict';

// The pull-request part of the Management page: Open pull request on an Issue inbox row, and the
// selection that opens pull requests for several rows at once. management.js calls
// createPullRequests once and passes, by name, every page global and helper these functions use;
// no browser global but window is defined here (see eslint.config.cjs).
//
// A pull request is opened by the Finding triage review set, never here: the rows are handed to
// app.js (threatlint:open-fix-prs), which starts one set with fix PRs on. Each true positive with a
// validated fix gets its PR exactly as any review set opens it, and the same people are asked to
// review: branch-policy reviewers, code owners, and the developers who last changed the code.
// Only open ServiceNow AVITs can be opened this way, as the set reviews AVITs, and only while a
// source control connection is enabled under Settings → Integrations.
(window.ThreatlintManagement ||= {}).createPullRequests = function createPullRequests({
  $,
  document,
  confirm,
  CustomEvent,
  state,
  node,
  button,
  can,
  isClosed,
  automaticServiceNow,
}) {
  const AVIT = /^AVIT\d{7,15}$/;
  // The AVIT numbers of the selected rows. A row leaves it when it is no longer offered.
  const selected = new Set();
  // The rows renderFindings last showed that may open a pull request, by AVIT number.
  let offered = new Map();

  /** True when an enabled source control connection exists in this workspace. */
  function scmConnected() {
    return state.connections.some(c => c.kind === 'scm' && c.enabled !== false);
  }
  /** True when this inbox row is an open ServiceNow AVIT, the only rows a review set takes. */
  function eligible(finding) {
    return (
      automaticServiceNow(finding) &&
      typeof finding.externalId === 'string' &&
      AVIT.test(finding.externalId) &&
      !isClosed(finding)
    );
  }
  function allowed() {
    return can('review') && scmConnected();
  }
  function openPullRequests(avits) {
    const list = [...new Set(avits)].filter(avit => AVIT.test(avit));
    if (!list.length || !allowed()) return false;
    const many = list.length > 1;
    if (
      !confirm(
        `Open ${many ? `pull requests for ${list.length} AVITs` : `a pull request for ${list[0]}`}?\n\n` +
          `Finding triage reviews ${many ? 'them' : 'it'} in one review set with fix PRs on. ` +
          'A true positive with a validated fix gets a pull request against its reviewed branch, and ' +
          'branch-policy reviewers, code owners and the developers who last changed the code are ' +
          'asked to review it. Like every review set, the set also attaches its report to each AVIT ' +
          'in ServiceNow and closes proven false positives.',
      )
    )
      return false;
    document.dispatchEvent(new CustomEvent('threatlint:open-fix-prs', { detail: { avits: list } }));
    for (const avit of list) selected.delete(avit);
    refreshSelection();
    return true;
  }
  /** The checkbox and Open pull request button for one row, or null when the row has none. */
  function rowControls(finding) {
    if (!eligible(finding) || !scmConnected()) return null;
    const avit = finding.externalId;
    offered.set(avit, finding);
    const checkbox = node('input', 'management-pr-select');
    checkbox.type = 'checkbox';
    checkbox.checked = selected.has(avit);
    checkbox.disabled = !can('review');
    checkbox.setAttribute('aria-label', `Select ${avit} to open a pull request`);
    checkbox.addEventListener('change', () => {
      if (checkbox.checked) selected.add(avit);
      else selected.delete(avit);
      refreshSelection();
    });
    const open = button('Open pull request', () => openPullRequests([avit]));
    open.disabled = !can('review');
    return { checkbox, open };
  }
  /** Called before renderFindings draws its rows: the rows it draws are offered afresh. */
  function beginRender() {
    offered = new Map();
  }
  /** Called after renderFindings draws its rows: drops rows no longer offered and redraws the bar. */
  function refreshSelection() {
    for (const avit of [...selected]) if (!offered.has(avit)) selected.delete(avit);
    const bar = $('management-pr-selection');
    bar.hidden = !offered.size;
    const count = selected.size;
    $('management-pr-selection-status').textContent = count
      ? `${count} AVIT${count === 1 ? '' : 's'} selected.`
      : 'Select open AVITs to open pull requests for their proposed fixes.';
    $('management-pr-open').textContent =
      count > 1 ? `Open ${count} pull requests` : 'Open pull request';
    $('management-pr-open').disabled = !count || !allowed();
    $('management-pr-select-all').disabled = !can('review') || count === offered.size;
    $('management-pr-clear').disabled = !count;
  }
  function selectAll(all) {
    if (all) for (const avit of offered.keys()) selected.add(avit);
    else selected.clear();
    for (const checkbox of $('management-findings').querySelectorAll('.management-pr-select'))
      checkbox.checked = all && !checkbox.disabled;
    refreshSelection();
  }
  $('management-pr-select-all').addEventListener('click', () => selectAll(true));
  $('management-pr-clear').addEventListener('click', () => selectAll(false));
  $('management-pr-open').addEventListener('click', () => openPullRequests([...selected]));
  return {
    scmConnected,
    eligible,
    rowControls,
    beginRender,
    refreshSelection,
    openPullRequests,
    selected,
  };
};

/* Repository evidence, explicit review attestations, and offline export/coaching previews. */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  if (!$('view-intelligence')) return;
  const state = {
    session: null,
    data: null,
    scopedData: null,
    scopeReady: false,
    selected: [],
    chainRows: [],
    linkRows: [],
    coachingRows: [],
    generation: 0,
    scopeGeneration: 0,
    coachingGeneration: 0,
    /** A colleague's decision is waiting until nothing is being written (decisionsChanged). */
    isBehind: false,
  };
  let resolutionSelected = [],
    resolving = false;
  const resolvable = finding =>
    !finding.decisionUnread &&
    !finding.lookAlikes &&
    !['FALSE POSITIVE', 'REMEDIATED'].includes(finding.disposition);
  function resolutionControls() {
    $('intelligence-selection-count').textContent = `${resolutionSelected.length} selected`;
    $('intelligence-resolve-selected').disabled = !resolutionSelected.length || resolving;
  }
  /**
   * With an organization open, the newest decision that each finding is shown with: the project refuses
   * a decision when someone else has made another one since.
   */
  function openedWith(findings) {
    if (!viewData()?.decisions) return {};
    const newest = findings.map(item => {
      const shown = item.decisionUnread?.lastKnown ?? item.reviewHistory;
      return [item.id, shown.at(-1)?.id ?? null];
    });
    return { from: Object.fromEntries(newest) };
  }
  /** What each control of a form held when it was drawn: anything else was typed or chosen since. */
  const drawnValues = new WeakMap();
  const valueOf = control => (control.type === 'checkbox' ? control.checked : control.value);
  function formsDrawn(id) {
    for (const control of $(id).querySelectorAll('input, select, textarea'))
      drawnValues.set(control, valueOf(control));
  }
  /** Whether a form of the evidence is open, has the keyboard, or holds something that is not saved. */
  function isWriting() {
    // Drawing the findings again closes these, also when nothing is typed yet.
    const reviews = [...$('intelligence-findings').querySelectorAll('form')];
    if (reviews.some(form => form.parentNode.open)) return true;
    if ($('intelligence-bulk-review').querySelector('form')) return true;
    const isUsed = control =>
      control === document.activeElement ||
      (drawnValues.has(control) && drawnValues.get(control) !== valueOf(control));
    return [
      ...reviews.flatMap(form => [...form.querySelectorAll('input, select, textarea')]),
      ...['chain-form', 'coaching-form'].flatMap(id => [
        ...$(id).querySelectorAll('input, select, textarea'),
      ]),
    ].some(isUsed);
  }
  function bulkReview() {
    if (!resolutionSelected.length || resolving) return;
    const ids = [...resolutionSelected],
      sessionId = state.session?.id,
      opened = openedWith(allFindings().filter(item => ids.includes(item.id)));
    const container = $('intelligence-bulk-review');
    container.replaceChildren();
    const form = node('form', undefined, 'intelligence-form panel');
    form.append(
      node('h3', `Resolve ${ids.length} selected findings`),
      node(
        'p',
        'Record the fix and verification that apply to every selected finding. The batch is saved only if every decision passes the evidence checks.',
        'small subtle',
      ),
    );
    const reference = field(form, 'Fix or test reference', 'input', {
      required: true,
      maxLength: 2000,
    });
    const quote = field(form, 'Verification result for the selected findings', 'textarea', {
      required: true,
      rows: 3,
      maxLength: 12000,
    });
    const method = field(form, 'How you verified the fixes', 'textarea', {
      required: true,
      rows: 2,
      maxLength: 2000,
    });
    const reason = field(form, 'Resolution rationale', 'textarea', {
      required: true,
      rows: 2,
      maxLength: 4000,
    });
    const attest = field(
      form,
      ' I verified that this fix and result apply to every selected finding.',
      'input',
      { type: 'checkbox', required: true },
    );
    const submit = node('button', 'Confirm resolution', 'button primary small-button');
    submit.type = 'submit';
    const output = node('output');
    output.setAttribute('aria-live', 'polite');
    form.append(
      submit,
      button('Cancel', () => {
        container.replaceChildren();
        catchUp();
      }),
      output,
    );
    container.append(form);
    formsDrawn('intelligence-bulk-review');
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (!attest.checked || resolving || sessionId !== state.session?.id) return;
      resolving = true;
      submit.disabled = true;
      resolutionControls();
      try {
        await request(
          '/findings/resolve',
          {
            findingIds: ids,
            confirm: true,
            review: {
              reason: reason.value,
              newEvidence: [
                {
                  reference: reference.value,
                  quote: quote.value,
                  kind: 'remediation',
                  verification: 'verified',
                  verificationMethod: method.value,
                },
              ],
              basis: [{ claim: reason.value, evidenceIds: [0] }],
              ...opened,
            },
          },
          sessionId,
        );
        if (state.session?.id === sessionId) {
          resolutionSelected = [];
          container.replaceChildren();
          await refresh();
        }
      } catch (error) {
        output.textContent = error.message;
      } finally {
        resolving = false;
        submit.disabled = false;
        resolutionControls();
      }
    });
  }
  function node(tag, content, className) {
    const result = document.createElement(tag);
    if (content !== undefined) result.textContent = content;
    if (className) result.className = className;
    return result;
  }
  function button(label, action) {
    const result = node('button', label, 'button secondary small-button');
    result.type = 'button';
    result.addEventListener('click', action);
    return result;
  }
  /** A control for work on findings: not offered to a viewer (role-controls.js). */
  function forTriage(node) {
    node.dataset.needs = 'manageFindings';
    return node;
  }
  function field(parent, label, kind = 'input', options = {}) {
    const wrapper = node('label', label),
      input = node(kind);
    Object.assign(input, options);
    input.setAttribute('aria-label', label.trim());
    wrapper.append(input);
    parent.append(wrapper);
    return input;
  }
  function choices(select, values, placeholder) {
    const before = select.value;
    select.replaceChildren();
    if (placeholder !== undefined) {
      const option = node('option', placeholder);
      option.value = '';
      select.append(option);
    }
    for (const [value, label] of values) {
      const option = node('option', label);
      option.value = value;
      select.append(option);
    }
    if (values.some(([value]) => value === before)) select.value = before;
  }
  const shortRevision = finding =>
    `${finding.provenance.branch} · ${finding.provenance.commit.slice(0, 12)} · files ${finding.provenance.contentDigest.slice(0, 10)}`;
  const allFindings = () => state.data?.revisionFindings || state.data?.findings || [];
  const viewData = () => state.scopedData || state.data;
  const selectedFindings = () =>
    state.selected.map(id => allFindings().find(item => item.id === id)).filter(Boolean);
  const evidenceLabel = item =>
    `${item.kind}: ${item.path || item.reference}${item.line ? `:${item.line}` : ''} · ${item.quote.slice(0, 70) || 'reference only'}`;
  async function request(url, body, sessionId = state.session?.id) {
    if (!sessionId) throw new Error('Open a workspace first.');
    if (window.ThreatlintProfile) await window.ThreatlintProfile.ready;
    const response = await (window.ThreatlintProfile?.fetch || fetch)(
      `/api/intelligence${url}${body === undefined ? `${url.includes('?') ? '&' : '?'}sessionId=${encodeURIComponent(sessionId)}` : ''}`,
      body === undefined
        ? {}
        : {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...body, sessionId }),
          },
    );
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Evidence request failed');
    return result;
  }
  function clear() {
    resolutionSelected = [];
    $('intelligence-bulk-review').replaceChildren();
    resolutionControls();
    state.data = null;
    state.scopedData = null;
    state.scopeReady = false;
    state.scopeGeneration++;
    state.coachingGeneration++;
    state.selected = [];
    state.chainRows = [];
    state.linkRows = [];
    state.coachingRows = [];
    for (const id of [
      'intelligence-summary',
      'intelligence-findings',
      'intelligence-composites',
      'intelligence-trends',
      'coaching-findings',
      'coaching-result',
    ])
      $(id).replaceChildren();
    $('repository-progress').replaceChildren(
      node('p', 'Open a workspace to see its evidence history.', 'subtle'),
    );
    $('intelligence-status').textContent = state.session
      ? 'Loading workspace evidence…'
      : 'Open a workspace to load its findings.';
    $('coaching-opt-in').checked = false;
    $('coaching-status').textContent = '';
    $('chain-status').textContent = '';
    for (const id of ['intelligence-branch', 'intelligence-revision', 'intelligence-disposition'])
      $(id).value = '';
    renderChain();
  }
  async function refresh(sync = false) {
    if (!state.session) {
      clear();
      return;
    }
    const generation = ++state.generation,
      sessionId = state.session.id;
    state.scopeGeneration++;
    $('intelligence-status').textContent = sync
      ? 'Importing saved reports and refreshing evidence…'
      : 'Loading workspace evidence…';
    try {
      const result = await request(sync ? '/sync' : '/overview', sync ? {} : undefined, sessionId);
      if (generation !== state.generation || sessionId !== state.session?.id) return;
      state.data = sync ? result.overview : result;
      state.isBehind = false;
      state.selected = state.selected.filter(id => allFindings().some(item => item.id === id));
      renderFilters();
      await loadScope();
      if (generation === state.generation && result.errors?.length)
        $('intelligence-status').textContent +=
          ` ${result.errors.length} saved report(s) need import review: ${result.errors.map(item => item.error).join('; ')}`;
    } catch (error) {
      if (generation === state.generation) $('intelligence-status').textContent = error.message;
    }
  }
  function renderFilters() {
    choices(
      $('intelligence-branch'),
      [
        ...new Set(
          state.data.repositories
            .flatMap(repo => repo.branches.map(item => item.branch))
            .concat(allFindings().map(item => item.provenance.branch)),
        ),
      ].map(value => [value, value]),
      'All observed branches',
    );
    const observations = state.data.observations || allFindings();
    const revisions = observations.filter(
      item =>
        !$('intelligence-branch').value ||
        item.provenance.branch === $('intelligence-branch').value,
    );
    choices(
      $('intelligence-revision'),
      [
        ...new Map(
          revisions.map(({ provenance }) => [
            JSON.stringify([provenance.commit, provenance.contentDigest]),
            `${provenance.commit.slice(0, 12)} · files ${provenance.contentDigest.slice(0, 10)}`,
          ]),
        ).entries(),
      ],
      'Latest observation per issue',
    );
  }
  async function loadScope() {
    state.scopeReady = false;
    const generation = ++state.scopeGeneration,
      sessionId = state.session?.id;
    const branch = $('intelligence-branch').value,
      revision = $('intelligence-revision').value;
    const query = [];
    if (branch) query.push(`branch=${encodeURIComponent(branch)}`);
    if (revision) {
      const [commit, digest] = JSON.parse(revision);
      query.push(
        `commit=${encodeURIComponent(commit)}`,
        `contentDigest=${encodeURIComponent(digest)}`,
      );
    }
    for (const id of [
      'intelligence-summary',
      'intelligence-findings',
      'intelligence-composites',
      'intelligence-trends',
    ])
      $(id).replaceChildren();
    $('chain-submit').disabled = true;
    $('intelligence-status').textContent = 'Loading selected evidence scope…';
    try {
      const result = query.length
        ? await request(`/overview?${query.join('&')}`, undefined, sessionId)
        : state.data;
      if (generation !== state.scopeGeneration || sessionId !== state.session?.id) return;
      state.scopedData = result;
      state.scopeReady = true;
      const visible = new Set((result.revisionFindings || result.findings).map(item => item.id));
      state.selected = state.selected.filter(id => visible.has(id));
      render();
      $('intelligence-status').textContent =
        `${result.summary.findings} logical findings in ${branch || 'all observed branches'}${revision ? ' at the selected revision' : ', using the latest observation per issue'}. Summary and chains follow this scope; the decision filter applies to finding cards.${decisionsNote(result)}`;
    } catch (error) {
      if (generation === state.scopeGeneration)
        $('intelligence-status').textContent = error.message;
    }
  }
  function renderSummary() {
    const summary = viewData().summary;
    $('intelligence-summary').replaceChildren();
    // Which findings are open depends on what was decided about them.
    const unread = summary.decisionsUnread;
    for (const [label, value, note] of [
      ['Open findings', summary.open, 'Current logical issues'],
      ['High / critical', summary.high + summary.critical, 'Reported severity'],
      ['Verified remediated', summary.verifiedRemediated, 'Evidence-backed decisions'],
      [
        'Open priority points',
        summary.openRiskPoints,
        summary.unknownSeverity
          ? `${summary.unknownSeverity} unknown severities unscored`
          : 'Severity rubric · not CVSS',
      ],
    ]) {
      const card = node('div', undefined, 'stat-card'),
        inner = node('div');
      inner.append(
        node('span', unread ? '–' : String(value), 'stat-value'),
        node('span', label, 'stat-label'),
      );
      card.append(
        inner,
        node('span', unread ? `Decisions on ${unread} findings not read` : note, 'stat-note'),
      );
      $('intelligence-summary').append(card);
    }
    if (viewData().chainSummary?.current) {
      const chains = viewData().chainSummary,
        card = node('div', undefined, 'stat-card'),
        inner = node('div');
      inner.append(
        node('span', `${chains.maxContextualPriorityPoints}/10`, 'stat-value'),
        node('span', 'Highest chain priority', 'stat-label'),
      );
      card.append(
        inner,
        node(
          'span',
          `${chains.criticalImpact} critical / ${chains.highImpact} high impact · ${chains.provisional} provisional`,
          'stat-note',
        ),
      );
      $('intelligence-summary').append(card);
    }
  }
  function reviewForm(finding, title = 'Review evidence and record a decision') {
    const details = node('details', undefined, 'platform-advanced');
    details.addEventListener('toggle', catchUp);
    details.append(node('summary', title));
    details.append(
      node(
        'p',
        'This records your explicit review. It does not run an exploit, validate a quote, or execute a test. Preserve unknowns in the decision rationale.',
        'small subtle',
      ),
    );
    const form = node('form', undefined, 'intelligence-form');
    const decision = field(form, 'Decision', 'select');
    choices(
      decision,
      ['TRUE POSITIVE', 'FALSE POSITIVE', 'REMEDIATED'].map(value => [value, value]),
    );
    const kind = field(form, 'Evidence purpose', 'select');
    choices(kind, [
      ['source', 'Source / reachability'],
      ['impact', 'Observed terminal impact'],
      ['remediation', 'Verified remediation'],
      ['introduction', 'Verified introduction (private coaching)'],
    ]);
    const file = field(form, 'Evidence path or reference', 'input', {
      required: true,
      maxLength: 2000,
      value: finding.evidence[0]?.path || finding.evidence[0]?.reference || '',
    });
    const line = field(form, 'Line (when a source location)', 'input', {
      type: 'number',
      min: '1',
      value: finding.evidence[0]?.line || '',
    });
    const quote = field(form, 'New evidence quote / observed result', 'textarea', {
      required: true,
      rows: 3,
      maxLength: 12000,
    });
    const method = field(form, 'How you verified this evidence', 'textarea', {
      required: true,
      rows: 2,
      maxLength: 2000,
      placeholder: 'Name the inspected caller / control, or the actual test and result.',
    });
    const claim = field(form, 'Decision basis', 'textarea', {
      required: true,
      rows: 2,
      placeholder: 'The specific claim this evidence establishes.',
    });
    const reason = field(form, 'Decision rationale and limits', 'textarea', {
      required: true,
      rows: 2,
    });
    const safe = field(form, 'Verified safe behavior (required for false positive)', 'textarea', {
      rows: 2,
    });
    const refutes = field(form, 'Original decision basis refuted by this new evidence', 'select');
    choices(
      refutes,
      finding.reviewHistory.flatMap(event =>
        event.basis.map(basis => [basis.id, `${event.disposition}: ${basis.claim}`]),
      ),
      'None · required to reopen a closed decision',
    );
    const attest = field(
      form,
      ' I independently reviewed this evidence and its relevance to this exact finding.',
      'input',
      { type: 'checkbox', required: true },
    );
    const submit = node('button', 'Record reviewed decision', 'button primary small-button');
    submit.type = 'submit';
    const status = node('output', '', 'operations-status');
    status.setAttribute('aria-live', 'polite');
    form.append(submit, status);
    details.append(form);
    decision.addEventListener('change', () => {
      safe.required = decision.value === 'FALSE POSITIVE';
      if (decision.value === 'REMEDIATED') kind.value = 'remediation';
    });
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (!attest.checked) return;
      submit.disabled = true;
      const sessionId = state.session?.id;
      try {
        const evidence = {
          path: file.value,
          ...(line.value ? { line: Number(line.value) } : {}),
          quote: quote.value,
          kind: kind.value,
          verification: 'verified',
          verificationMethod: method.value,
          refutes: refutes.value,
        };
        await request(
          `/findings/${encodeURIComponent(finding.id)}/reviews`,
          {
            disposition: decision.value,
            reason: reason.value,
            newEvidence: [evidence],
            basis: [{ claim: claim.value, evidenceIds: [0] }],
            safeBehavior: safe.value,
            ...openedWith([finding]),
          },
          sessionId,
        );
        if (state.session?.id === sessionId) await refresh();
      } catch (error) {
        status.textContent = error.message;
      } finally {
        submit.disabled = false;
      }
    });
    return details;
  }
  /** Who made a decision of an organization; a decision of this computer names nobody. */
  const memberOf = event => (event.by?.login ? `@${event.by.login}` : 'a member');
  const decidedBy = event =>
    event?.by ? ` by ${memberOf(event)}, ${new Date(event.at).toLocaleString()}` : '';
  /** What to say about the decisions of the open organization, or ''. */
  function decisionsNote({ decisions }) {
    if (!decisions) return '';
    const { organization, available, current, at, unread } = decisions;
    if (!available)
      return ` The library of ${organization.name} cannot keep shared decisions yet, so none can be recorded. The library owner has to update it.`;
    if (current) return ` Decisions are shared with everyone in ${organization.name}.`;
    if (!at) return ` ${unread}`;
    return ` These are the decisions of ${organization.name} as of ${new Date(at).toLocaleString()}. Newer ones cannot be read right now.`;
  }
  /** What is decided about a finding, in a few words. */
  function dispositionOf(finding) {
    const { decisionUnread, lookAlikes, disposition, reviewHistory } = finding;
    if (lookAlikes) return 'Findings that look the same are decided differently';
    if (!decisionUnread) return `${disposition}${decidedBy(reviewHistory.at(-1))}`;
    const last = decisionUnread.lastKnown.map(event => `${event.disposition}${decidedBy(event)}`);
    return last.length ? `Last known decision: ${last.join('; ')}` : 'Decision not read';
  }
  /**
   * Another member decided something about a report of this workspace. What is being written on the page
   * stays: the page is read again when that is done.
   */
  function decisionsChanged({ detail }) {
    if (!state.session || !state.data || $('view-intelligence').hidden) return;
    const reports = detail?.reports;
    if (reports && !allFindings().some(item => reports.includes(item.provenance.sourceId))) return;
    state.isBehind = true;
    if (isWriting())
      $('intelligence-status').textContent =
        'A decision was recorded since this page was loaded. The page shows it once your form is saved, or empty and closed. Refresh evidence shows it now, without what you typed.';
    else void refresh();
  }
  /** Reads what decisionsChanged() held back, once nothing is being written any more. */
  function catchUp() {
    if (!state.isBehind) return;
    // The keyboard is nowhere while it moves from one field to the next.
    setTimeout(() => {
      if (state.isBehind && state.session && !resolving && !isWriting()) void refresh();
    }, 0);
  }
  function renderFindings() {
    const findings = (
      $('intelligence-revision').value ? viewData().revisionFindings : viewData().findings
    ).filter(
      item =>
        !$('intelligence-disposition').value ||
        item.disposition === $('intelligence-disposition').value,
    );
    resolutionSelected = resolutionSelected.filter(id =>
      findings.some(item => item.id === id && resolvable(item)),
    );
    resolutionControls();
    $('intelligence-select-all').checked =
      findings.some(resolvable) &&
      findings.filter(resolvable).every(item => resolutionSelected.includes(item.id));
    const container = $('intelligence-findings');
    container.replaceChildren();
    if (!findings.length)
      container.append(
        node(
          'p',
          'No findings match this view. Refresh evidence to import saved reports, or run a security scan.',
          'subtle',
        ),
      );
    for (const finding of findings) {
      const card = node('article', undefined, 'platform-finding panel');
      card.setAttribute('data-finding-id', finding.id);
      const resolution = node('label', ' Select for resolution', 'check-row'),
        checkbox = node('input');
      checkbox.type = 'checkbox';
      checkbox.checked = resolutionSelected.includes(finding.id);
      checkbox.disabled = !resolvable(finding) || resolving;
      checkbox.setAttribute('aria-label', `Select ${finding.title} for resolution`);
      checkbox.addEventListener('change', () => {
        resolutionSelected = checkbox.checked
          ? [...new Set([...resolutionSelected, finding.id])]
          : resolutionSelected.filter(id => id !== finding.id);
        resolutionControls();
      });
      resolution.prepend(checkbox);
      card.append(resolution);
      card.append(
        node('h3', finding.title),
        node(
          'p',
          `${finding.severity} · ${dispositionOf(finding)} · ${shortRevision(finding)}`,
          'small subtle',
        ),
        node(
          'p',
          `Reported confidence: ${finding.confidence || 'UNSPECIFIED'} · Source: ${finding.source || 'not recorded'} · Rule: ${finding.ruleId || 'not recorded'}`,
          'small subtle',
        ),
      );
      if (finding.recommendation)
        card.append(node('p', `Suggested improvement: ${finding.recommendation}`));
      if (finding.severityConflict)
        card.append(
          node(
            'p',
            `Severity observations disagree: ${finding.observedSeverities.join(', ')}. The highest reported priority is retained.`,
            'small subtle',
          ),
        );
      if (finding.reportedDisposition && finding.reportedDisposition !== 'OPEN')
        card.append(
          node(
            'p',
            `Original reported decision: ${finding.reportedDisposition}. Reviewer decisions are recorded separately.`,
            'small subtle',
          ),
        );
      const selectLabel = node('label', ' Include in reviewed chain', 'check-row advanced-only'),
        select = node('input');
      select.type = 'checkbox';
      select.checked = state.selected.includes(finding.id);
      select.addEventListener('change', () => {
        state.selected = select.checked
          ? [...state.selected, finding.id]
          : state.selected.filter(id => id !== finding.id);
        renderChain();
      });
      selectLabel.prepend(select);
      card.append(selectLabel);
      const reviews = reviewsOf(finding);
      card.append(
        forTriage(
          button('Triage finding', () => {
            reviews[0].form.open = true;
            reviews[0].form.scrollIntoView?.({ block: 'nearest' });
          }),
        ),
      );
      for (const { said, evidence, form } of reviews)
        card.append(...(said ? [node('p', said, 'small')] : []), evidence, forTriage(form));
      container.append(card);
    }
    formsDrawn('intelligence-findings');
  }
  /**
   * The evidence and the form of a finding. Of findings that look the same and are decided differently,
   * each group has its own, so that a person decides about one of them knowing what was decided.
   */
  function reviewsOf(finding) {
    if (!finding.lookAlikes)
      return [{ evidence: evidenceRecords(finding), form: reviewForm(finding) }];
    const all = finding.lookAlikes.reduce((sum, { places }) => sum + places, 0);
    return finding.lookAlikes.map(({ places, ...history }) => {
      const newest = history.reviewHistory.at(-1);
      const decided = newest ? `${newest.disposition}${decidedBy(newest)}` : 'not decided';
      const one = { ...finding, ...history };
      return {
        said: `${places} of ${all} findings that look the same: ${decided}`,
        evidence: evidenceRecords(one),
        form: reviewForm(one, `Review evidence and record a decision for the ${places} ${decided}`),
      };
    });
  }
  function evidenceRecords(finding) {
    const evidence = node('details');
    evidence.append(
      node(
        'summary',
        `${finding.evidence.length} evidence record(s) · ${finding.reviewHistory.length} review decision(s)`,
      ),
    );
    for (const item of finding.evidence) {
      evidence.append(
        node('p', `${item.verification.toUpperCase()} · ${evidenceLabel(item)}`, 'small'),
      );
      if (item.quote) evidence.append(node('pre', item.quote));
      if (item.verificationMethod)
        evidence.append(
          node('p', `Reviewer verification: ${item.verificationMethod}`, 'small subtle'),
        );
      evidence.append(
        node(
          'p',
          `Evidence ID: ${item.id}${item.refutes ? ` · Refutes decision basis: ${item.refutes}` : ''}`,
          'small subtle',
        ),
      );
    }
    for (const event of finding.reviewHistory) {
      evidence.append(
        node(
          'p',
          `${new Date(event.at).toLocaleString()}${event.by ? ` · ${memberOf(event)}` : ''} · ${event.disposition}: ${event.reason}`,
          'small',
        ),
      );
      for (const basis of event.basis)
        evidence.append(
          node(
            'p',
            `Decision basis (${basis.id}): ${basis.claim} · Evidence: ${basis.evidenceIds.join(', ')}`,
            'small',
          ),
        );
      if (event.safeBehavior)
        evidence.append(node('p', `Verified safe behavior: ${event.safeBehavior}`, 'small'));
    }
    if (!finding.evidence.length)
      evidence.append(node('p', 'No evidence location was recorded.', 'subtle'));
    return evidence;
  }
  function renderChain() {
    const findings = selectedFindings();
    $('chain-members').replaceChildren();
    $('chain-links').replaceChildren();
    state.chainRows = [];
    state.linkRows = [];
    if (findings.length < 2)
      $('chain-members').append(
        node('p', 'Select at least two findings above after reviewing their evidence.', 'subtle'),
      );
    findings.forEach((finding, index) => {
      const section = node('fieldset');
      section.append(node('legend', `${index + 1}. ${finding.title}`));
      const role = field(section, 'Role in this path', 'select');
      choices(role, [
        ['vulnerability', 'Verified vulnerability'],
        ['context', 'Context / enabling condition'],
      ]);
      if (finding.disposition === 'FALSE POSITIVE') role.value = 'context';
      const rationale = field(section, 'Why this finding matters to the path', 'textarea', {
        required: true,
        rows: 2,
      });
      if (index)
        section.append(
          button('Move earlier', () => {
            [state.selected[index - 1], state.selected[index]] = [
              state.selected[index],
              state.selected[index - 1],
            ];
            renderChain();
          }),
        );
      state.chainRows.push({ findingId: finding.id, role, rationale });
      $('chain-members').append(section);
      if (index < findings.length - 1) {
        const next = findings[index + 1],
          edge = node('fieldset');
        edge.append(node('legend', `${index + 1} → ${index + 2}: prerequisite to effect`));
        const rationale = field(
          edge,
          'How does the first effect enable the next step?',
          'textarea',
          { required: true, rows: 2 },
        );
        const evidence = field(edge, 'Verified supporting evidence', 'select', { required: true });
        choices(
          evidence,
          [...finding.evidence, ...next.evidence]
            .filter(item => item.verification === 'verified')
            .map(item => [item.id, evidenceLabel(item)]),
          'Choose reviewed evidence',
        );
        state.linkRows.push({ prerequisite: finding.id, effect: next.id, rationale, evidence });
        $('chain-links').append(edge);
      }
    });
    choices(
      $('chain-impact-evidence'),
      (findings.at(-1)?.evidence || [])
        .filter(item => item.verification === 'verified' && item.kind === 'impact')
        .map(item => [item.id, evidenceLabel(item)]),
      'Choose verified impact evidence on the final finding',
    );
    $('chain-submit').disabled = findings.length < 2 || !state.scopeReady;
    formsDrawn('chain-form');
  }
  async function saveChain(event) {
    event.preventDefault();
    if (!state.scopeReady) return;
    $('chain-submit').disabled = true;
    const sessionId = state.session?.id;
    try {
      await request(
        '/composites',
        {
          title: $('chain-title').value,
          contributors: state.chainRows.map(row => ({
            findingId: row.findingId,
            role: row.role.value,
            rationale: row.rationale.value,
          })),
          links: state.linkRows.map(row => ({
            prerequisite: row.prerequisite,
            effect: row.effect,
            rationale: row.rationale.value,
            evidenceIds: [row.evidence.value],
          })),
          impact: {
            severity: $('chain-impact-level').value,
            description: $('chain-impact').value,
            evidenceIds: [$('chain-impact-evidence').value],
          },
          complexity: {
            level: $('chain-complexity').value,
            rationale: $('chain-complexity-rationale').value,
          },
          riskRationale: $('chain-risk-rationale').value,
          coverage: $('chain-coverage').value,
          uncertainty: $('chain-uncertainty')
            .value.split('\n')
            .map(value => value.trim())
            .filter(Boolean),
        },
        sessionId,
      );
      if (sessionId === state.session?.id) {
        await refresh();
        $('chain-status').textContent =
          'Reviewed chain saved. Original findings and decisions are preserved.';
      }
    } catch (error) {
      $('chain-status').textContent = error.message;
    } finally {
      $('chain-submit').disabled = state.selected.length < 2 || !state.scopeReady;
    }
  }
  function download(payload, name) {
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }),
    );
    const link = node('a');
    link.href = url;
    link.download = name;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  function renderComposites() {
    const container = $('intelligence-composites');
    container.replaceChildren();
    if (!viewData().composites.length)
      container.append(
        node(
          'p',
          'No reviewed exploit chains in this scope. Component count alone never creates a composite finding.',
          'subtle',
        ),
      );
    for (const composite of viewData().composites) {
      const card = node('article', undefined, 'platform-finding panel');
      card.append(
        node('h3', composite.title),
        node(
          'p',
          `${composite.severity} impact · ${composite.confidence} · ${composite.assessmentStatus}`,
          'small subtle',
        ),
        node('p', composite.impact.description),
        node('p', shortRevision(composite), 'small subtle'),
        node('p', composite.riskRationale),
        node(
          'p',
          `Complexity: ${composite.complexity.level} — ${composite.complexity.rationale}`,
          'small',
        ),
        node('p', `Coverage: ${composite.coverage}`, 'small'),
      );
      if (composite.riskAssessment)
        card.append(
          node(
            'p',
            `${composite.riskAssessment.priority} contextual priority · ${composite.riskAssessment.points}/10${composite.riskAssessment.provisional ? ' · provisional' : ''}`,
            'small',
          ),
          node('p', composite.riskAssessment.rationale, 'small'),
          node('p', composite.riskAssessment.calibration, 'small subtle'),
        );
      const list = node('ol');
      for (const contributor of composite.contributors)
        list.append(
          node(
            'li',
            `${allFindings().find(item => item.id === contributor.findingId)?.title || contributor.findingId}: ${contributor.relevance}; standalone ${contributor.standaloneDisposition}. ${contributor.rationale}`,
          ),
        );
      card.append(
        node('h4', 'Retained component assessments'),
        list,
        node('h4', 'Reviewed prerequisite-to-effect links'),
      );
      const links = node('ul');
      for (const link of composite.links)
        links.append(
          node(
            'li',
            `${allFindings().find(item => item.id === link.prerequisite)?.title || link.prerequisite} → ${allFindings().find(item => item.id === link.effect)?.title || link.effect}: ${link.rationale} Evidence: ${link.evidenceIds.join(', ')}.`,
          ),
        );
      card.append(
        links,
        node('p', `Terminal impact evidence: ${composite.impact.evidenceIds.join(', ')}`, 'small'),
        node(
          'p',
          `Uncertainty: ${composite.uncertainty.join('; ') || 'None recorded by reviewer'}`,
          'small subtle',
        ),
        node('p', composite.scoring, 'small subtle'),
      );
      const status = node('output', '', 'operations-status');
      status.setAttribute('aria-live', 'polite');
      const preview = button('Download ServiceNow preview', async () => {
        preview.disabled = true;
        const sessionId = state.session?.id;
        try {
          const payload = await request(
            `/composites/${encodeURIComponent(composite.id)}/servicenow-preview`,
            {},
            sessionId,
          );
          if (sessionId !== state.session?.id) return;
          download(payload, `${composite.id}-servicenow-preview.json`);
          status.textContent = 'Preview downloaded. No ServiceNow records were written.';
        } catch (error) {
          status.textContent = error.message;
        } finally {
          preview.disabled = false;
        }
      });
      if (composite.assessmentStatus === 'needs-reassessment') {
        preview.disabled = true;
        status.textContent = 'A component review changed. Reassess the chain before exporting it.';
      }
      if (composite.assessmentStatus === 'decisions-not-read') {
        preview.disabled = true;
        status.textContent =
          'The decisions on its components could not be read, so the chain cannot be exported now.';
      }
      card.append(preview, status);
      container.append(card);
    }
  }
  function trendTable(data, scopeLabel) {
    const table = node('table', undefined, 'intelligence-table'),
      caption = node('caption', `Recorded findings and verified improvement · ${scopeLabel}`);
    table.append(caption);
    const head = node('thead'),
      row = node('tr');
    for (const label of ['Observed', 'Open', 'Priority points', 'Verified fixed', 'Coverage']) {
      const cell = node('th', label);
      cell.scope = 'col';
      row.append(cell);
    }
    head.append(row);
    table.append(head);
    const body = node('tbody');
    for (const point of (data?.trends || []).slice(-30)) {
      const row = node('tr');
      for (const value of [
        new Date(point.at).toLocaleString(),
        ...(point.decisionsUnread
          ? ['Not known', 'Not known', 'Not known']
          : [point.open, point.openRiskPoints, point.verifiedRemediated]),
        point.coverage,
      ])
        row.append(node('td', String(value)));
      body.append(row);
    }
    table.append(body);
    return table;
  }
  function renderTrends() {
    for (const id of ['intelligence-trends', 'repository-progress']) {
      const data = id === 'intelligence-trends' ? viewData() : state.data;
      const scopeLabel =
        id === 'intelligence-trends'
          ? `${$('intelligence-branch').value || 'all observed branches'}${$('intelligence-revision').value ? ' / selected revision' : ''}`
          : 'all observed workspace branches';
      $(id).replaceChildren();
      if (!data.trends.length)
        $(id).append(
          node('p', 'No observation history yet. Run a scan or refresh saved reports.', 'subtle'),
        );
      else $(id).append(trendTable(data, scopeLabel));
      for (const repo of data.repositories)
        for (const branch of repo.branches)
          $(id).append(
            node(
              'p',
              `${repo.repo.name} / ${branch.branch}: ${branch.decisionsUnread ? 'unresolved findings not known' : `${branch.open} unresolved`}; ${branch.notReobserved} not reobserved in the latest scan. Coverage: ${branch.coverage.status} (${branch.coverage.scope}). ${branch.coverage.limitations.join(' ')}`,
              'small subtle',
            ),
          );
    }
  }
  function renderCoaching() {
    clearCoachingPreview();
    const container = $('coaching-findings');
    container.replaceChildren();
    state.coachingRows = [];
    const eligible = state.data.findings.filter(
      item =>
        ['TRUE POSITIVE', 'REMEDIATED'].includes(item.disposition) &&
        item.evidence.some(
          evidence => evidence.kind === 'introduction' && evidence.verification === 'verified',
        ),
    );
    if (!eligible.length)
      container.append(
        node(
          'p',
          'No eligible introduced issues. In Repository risk, review a finding and add independently verified introduction evidence. A commit author is not sufficient.',
          'subtle',
        ),
      );
    for (const finding of eligible) {
      const group = node('fieldset'),
        include = field(group, ` Include my verified introduced issue: ${finding.title}`, 'input', {
          type: 'checkbox',
        });
      const exposure = field(group, 'Observed exposure', 'select');
      choices(exposure, [
        ['unknown', 'Unknown'],
        ['internet', 'Internet'],
        ['internal', 'Internal'],
        ['local', 'Local'],
      ]);
      const evidence = field(group, 'Evidence for known exposure', 'select');
      choices(
        evidence,
        finding.evidence
          .filter(item => item.verification === 'verified')
          .map(item => [item.id, evidenceLabel(item)]),
        'Required when exposure is known',
      );
      state.coachingRows.push({ finding, include, exposure, evidence });
      container.append(group);
    }
    formsDrawn('coaching-form');
  }
  function clearCoachingPreview() {
    state.coachingGeneration++;
    $('coaching-result').replaceChildren();
    $('coaching-status').textContent = '';
  }
  async function previewCoaching(event) {
    event.preventDefault();
    if (!$('coaching-opt-in').checked) return;
    clearCoachingPreview();
    const generation = state.coachingGeneration,
      sessionId = state.session?.id;
    try {
      const result = await request(
        '/developer-risk-preview',
        {
          optIn: true,
          subject: 'My private coaching preview',
          observedChangeCount: Number($('coaching-sample').value),
          observations: state.coachingRows
            .filter(row => row.include.checked)
            .map(row => ({
              findingId: row.finding.id,
              introduced: true,
              introductionEvidenceIds: row.finding.evidence
                .filter(item => item.kind === 'introduction' && item.verification === 'verified')
                .map(item => item.id),
              exposure: row.exposure.value,
              exposureEvidenceIds: row.evidence.value ? [row.evidence.value] : [],
            })),
        },
        sessionId,
      );
      if (
        generation !== state.coachingGeneration ||
        sessionId !== state.session?.id ||
        !$('coaching-opt-in').checked
      )
        return;
      $('coaching-status').textContent =
        result.score === null
          ? 'Insufficient verified observations for an index.'
          : `Private coaching priority: ${result.score}/100 · ${result.confidence} confidence.`;
      $('coaching-result').replaceChildren(
        node(
          'p',
          `${result.includedIssues} verified issues / ${result.observedChangeCount} reviewed changes. ${result.excluded.length} records excluded. This preview is not persisted.`,
          'small',
        ),
        node('p', result.formula, 'small subtle'),
      );
      for (const detail of result.details || []) {
        const finding = allFindings().find(item => item.id === detail.findingId);
        $('coaching-result').append(
          node('h4', finding?.title || detail.findingId),
          node(
            'p',
            `${detail.severity} weight ${detail.severityWeight} × ${detail.exposure} exposure ${detail.exposureFactor} × recurrence ${detail.recurrenceFactor} × ${detail.disposition} remediation ${detail.remediationFactor} = ${detail.points} points.`,
            'small',
          ),
          node(
            'p',
            `Introduction evidence: ${detail.evidenceIds.join(', ')}. Exposure evidence: ${detail.exposureEvidenceIds.join(', ') || 'Unknown exposure; no claim of verified reachability.'}`,
            'small subtle',
          ),
        );
      }
      for (const excluded of result.excluded)
        $('coaching-result').append(
          node(
            'p',
            `Excluded ${allFindings().find(item => item.id === excluded.findingId)?.title || excluded.findingId}: ${excluded.reason}`,
            'small',
          ),
        );
      const list = node('ul');
      for (const step of result.improvementSteps) list.append(node('li', step));
      $('coaching-result').append(list);
      for (const limit of result.limitations)
        $('coaching-result').append(node('p', limit, 'small subtle'));
    } catch (error) {
      if (
        generation === state.coachingGeneration &&
        sessionId === state.session?.id &&
        $('coaching-opt-in').checked
      )
        $('coaching-status').textContent = error.message;
    }
  }
  function render() {
    renderSummary();
    renderFindings();
    renderChain();
    renderComposites();
    renderTrends();
    renderCoaching();
  }
  function wire() {
    document.addEventListener('threatlint:resolve-selection', async event => {
      const { session, overview, findings } = event.detail || {};
      if (!session?.id || !overview || !Array.isArray(findings) || !findings.length) return;
      const generation = ++state.generation;
      state.scopeGeneration++;
      state.scopedData = null;
      state.session = session;
      state.data = overview;
      renderFilters();
      $('intelligence-branch').value = findings[0].provenance.branch;
      renderFilters();
      $('intelligence-revision').value = JSON.stringify([
        findings[0].provenance.commit,
        findings[0].provenance.contentDigest,
      ]);
      $('intelligence-disposition').value = '';
      await loadScope();
      if (generation !== state.generation || state.session?.id !== session.id) return;
      resolutionSelected = findings.filter(resolvable).map(item => item.id);
      renderFindings();
      bulkReview();
    });
    $('intelligence-resolve-selected').addEventListener('click', bulkReview);
    $('intelligence-select-all').addEventListener('change', () => {
      resolutionSelected = $('intelligence-select-all').checked
        ? ($('intelligence-revision').value ? viewData().revisionFindings : viewData().findings)
            .filter(
              item =>
                resolvable(item) &&
                (!$('intelligence-disposition').value ||
                  item.disposition === $('intelligence-disposition').value),
            )
            .map(item => item.id)
            .slice(0, 100)
        : [];
      renderFindings();
    });
    $('intelligence-refresh').addEventListener('click', () => {
      void refresh(true);
    });
    $('repository-progress-refresh').addEventListener('click', () => {
      void refresh(true);
    });
    for (const id of ['intelligence-branch', 'intelligence-revision'])
      $(id).addEventListener('change', () => {
        if (state.data) {
          renderFilters();
          void loadScope();
        }
      });
    $('intelligence-disposition').addEventListener('change', () => {
      if (state.scopeReady) renderFindings();
    });
    document.addEventListener('threatlint:decisions', decisionsChanged);
    for (const id of [
      ...['intelligence-findings', 'intelligence-bulk-review'],
      ...['chain-form', 'coaching-form'],
    ])
      for (const type of ['focusout', 'input', 'change']) $(id).addEventListener(type, catchUp);
    $('chain-form').addEventListener('submit', saveChain);
    $('coaching-form').addEventListener('submit', previewCoaching);
    $('coaching-form').addEventListener('input', clearCoachingPreview);
    $('coaching-form').addEventListener('change', clearCoachingPreview);
    $('coaching-opt-in').addEventListener('change', clearCoachingPreview);
    document.addEventListener('threatlint:context', event => {
      const changed = state.session?.id !== event.detail.session?.id;
      state.session = event.detail.session;
      if (changed) {
        state.generation++;
        clear();
        if (state.session && (!$('view-intelligence').hidden || !$('view-metrics').hidden))
          void refresh(true);
      }
    });
    document.addEventListener('threatlint:view', event => {
      if (['intelligence', 'metrics'].includes(event.detail.view)) void refresh(true);
    });
    document.addEventListener('threatlint:intelligence-updated', () => {
      if (state.session && (!$('view-intelligence').hidden || !$('view-metrics').hidden))
        void refresh();
    });
    document.dispatchEvent(new CustomEvent('threatlint:request-context'));
  }
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', wire, { once: true });
  else wire();
})();

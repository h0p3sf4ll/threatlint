'use strict';

// The Runtime page, moved verbatim from operations.js: scan state, start, poll (through
// createPoller), cancel and the demonstration, the manual browser session, the rendering of the
// runner's evidence (graph, inspector, events, findings, requests, coverage, export links) and the
// evidence and Ask handoffs. Five small functions are new: browser, forgetBrowser, stopPolling and
// pageShown give operations.js and runtime-request.js what they need of this page's state, and
// create binds the request builder.
// - Reads at load: window.ThreatlintKernel (el, button), window.ThreatlintPollerPager (its poller)
//   and window.ThreatlintOperationsShared (status, InputError, localError, api and the
//   untrusted-text helpers); without the shared helpers it defines nothing, and operations.js
//   names the script that did not load. The export links read window.ThreatlintProfile (its url)
//   when they are drawn. $ is this file's own getElementById alias.
// - Receives through create({ request }): the runtime-request.js instance, whose authorization,
//   browserScope, scanRequest, clearAuthInputs, clearRoleSecrets, renderAuthFields and addRole it
//   binds once; it never reads window.ThreatlintRuntimeRequest. scopeEdited builds the session's
//   scope key with that browserScope.
// - Exposes window.ThreatlintRuntimeScan, frozen { create }; create returns the frozen wire,
//   renderScan, scheduleEdges, stopPolling, pageShown, browser, forgetBrowser and
//   syncRuntimeControls, for operations.js only. A second create is refused.
(() => {
  const { el, button } = window.ThreatlintKernel;
  const shared = window.ThreatlintOperationsShared;
  if (!shared) return;
  const { InputError, status, localError, api, idOf, text, redactText } = shared;
  const $ = id => document.getElementById(id);
  // The request builder's functions, set once by create().
  let authorization = null;
  let browserScope = null;
  let scanRequest = null;
  let clearAuthInputs = null;
  let clearRoleSecrets = null;
  let renderAuthFields = null;
  let addRole = null;
  const LIVE_STATES = new Set([
    'pending',
    'queued',
    'starting',
    'running',
    'scanning',
    'in-progress',
    'cancelling',
    'canceling',
  ]);
  const TERMINAL_STATES = new Set([
    'complete',
    'completed',
    'finished',
    'done',
    'success',
    'succeeded',
    'cancelled',
    'canceled',
    'stopped',
    'aborted',
    'failed',
    'error',
    'timeout',
    'timed-out',
  ]);
  const FAILED_STATES = new Set(['failed', 'error', 'timeout', 'timed-out']);
  const STOPPED_STATES = new Set(['cancelled', 'canceled', 'stopped', 'aborted']);
  const NODE_STATES = new Set([
    'pending',
    'running',
    'observed',
    'blocked',
    'failed',
    'not-tested',
  ]);
  const STAGES = [
    { label: 'Scope & authority', kinds: ['target'], icon: '◇' },
    { label: 'Identity', kinds: ['identity'], icon: '◎' },
    { label: 'Entrypoint', kinds: ['request'], icon: '↗' },
    { label: 'Response / control', kinds: ['response', 'control'], icon: '⊡' },
    { label: 'Finding observation', kinds: ['finding'], icon: '⌁' },
    { label: 'Impact hypothesis', kinds: ['impact'], icon: '∴' },
  ];
  const runtime = {
    scan: null,
    scanId: '',
    demo: false,
    submitting: false,
    demoLoading: false,
    cancelRequested: false,
    browser: null,
    browserBusy: false,
    selectedNode: '',
    graphSignature: '',
    nodeElements: new Map(),
    graphFrame: null,
    announcedStatus: '',
  };
  const SENSITIVE_KEYS = [
    /auth|cookie|token|password|secret|credential/i,
    /api.?key|storage.?state/i,
    /local.?storage|session.?storage|session.?id/i,
    /headers|body/i,
  ];
  function safeValue(value, depth = 0) {
    if (depth > 10) return '[detail omitted]';
    if (typeof value === 'string') return redactText(value);
    if (value == null || typeof value === 'boolean') return value;
    if (typeof value === 'number') return Number.isFinite(value) ? value : null;
    if (Array.isArray(value)) return value.slice(0, 2000).map(item => safeValue(item, depth + 1));
    if (typeof value !== 'object') return null;
    const entries = Object.entries(value).slice(0, 100);
    return Object.fromEntries(
      entries
        .filter(([key]) => !['__proto__', 'constructor', 'prototype'].includes(key))
        .map(([key, item]) => [
          redactText(key),
          SENSITIVE_KEYS.some(pattern => pattern.test(key))
            ? '[redacted]'
            : safeValue(item, depth + 1),
        ]),
    );
  }
  function safeScan(payload) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload))
      throw new Error('Invalid scan state.');
    // Never spread the API object: auth profiles, browser handles, and provider material are not evidence.
    const snapshot = {};
    for (const key of [
      'id',
      'status',
      'target',
      'startedAt',
      'finishedAt',
      'requests',
      'findings',
      'nodes',
      'edges',
      'events',
      'coverage',
    ]) {
      if (Object.hasOwn(payload, key)) snapshot[key] = safeValue(payload[key]);
    }
    snapshot.id = idOf(snapshot.id);
    snapshot.status = text(snapshot.status, 'unknown').toLowerCase();
    for (const key of ['findings', 'nodes', 'edges', 'events'])
      if (!Array.isArray(snapshot[key])) snapshot[key] = [];
    snapshot.coverage =
      snapshot.coverage && typeof snapshot.coverage === 'object' ? snapshot.coverage : {};
    return snapshot;
  }
  function pretty(value) {
    return typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  }
  function running() {
    return !runtime.demo && !!runtime.scan && LIVE_STATES.has(runtime.scan.status);
  }
  function runtimeLocked() {
    return (
      runtime.submitting ||
      runtime.demoLoading ||
      runtime.browserBusy ||
      running() ||
      (!!runtime.scanId && !runtime.scan)
    );
  }
  function syncRuntimeControls() {
    const locked = runtimeLocked();
    $('runtime-configuration').disabled = locked;
    $('runtime-start').disabled =
      locked ||
      !$('runtime-authorized').checked ||
      ($('runtime-auth-type').value === 'browser-session' && !runtime.browser?.ready);
    $('runtime-start').textContent = runtime.submitting
      ? 'Starting authorized scan…'
      : '▶ Start authorized scan';
    $('runtime-demo').disabled = locked;
    $('runtime-clear-auth').disabled = locked;
    $('runtime-compare-anonymous').disabled = locked || $('runtime-auth-type').value === 'none';
    $('runtime-browser-start').disabled =
      locked || !$('runtime-authorized').checked || !$('runtime-target').value.trim();
    $('runtime-browser-finish').disabled =
      locked || !runtime.browser || runtime.browser.ready || !$('runtime-authorized').checked;
    $('runtime-refresh').disabled =
      !runtime.scanId || runtime.demo || scanPoller.inFlight || runtime.submitting;
    $('runtime-cancel').disabled = !running() || runtime.cancelRequested;
    const transferable =
      !!runtime.scan && !runtime.demo && TERMINAL_STATES.has(runtime.scan.status);
    $('runtime-review-evidence').disabled = !transferable || scanPoller.inFlight;
    $('runtime-ask').disabled = !transferable;
    syncExportLinks(transferable);
  }
  function syncExportLinks(transferable) {
    const scan = encodeURIComponent(runtime.scanId);
    for (const format of ['json', 'md', 'html']) {
      const link = $(`runtime-export-${format}`);
      link.setAttribute('aria-disabled', String(!transferable));
      link.tabIndex = transferable ? 0 : -1;
      if (transferable) {
        const url = `/api/runtime/scans/${scan}/export?format=${format}`;
        link.href = window.ThreatlintProfile?.url?.(url) || url;
        link.download = `runtime-evidence.${format}`;
        link.referrerPolicy = 'no-referrer';
      } else link.removeAttribute('href');
    }
  }
  function scopeEdited(event) {
    if (event.target.id !== 'runtime-authorized') $('runtime-authorized').checked = false;
    if (runtime.browser) {
      let matches = false;
      try {
        const target = new URL($('runtime-target').value).href;
        // The same key as browserScope, from the fields as typed rather than the checked scope.
        matches =
          runtime.browser.scope ===
          browserScope({
            target,
            authorization: {
              allowPrivate: $('runtime-allow-private').checked,
              reason: $('runtime-authorization-reason').value.trim(),
            },
          });
      } catch {
        /* An incomplete target is not the signed-in scope. */
      }
      if (!matches) {
        runtime.browser = null;
        $('runtime-browser-status').textContent =
          'The target or authorization changed. Complete manual sign-in again for the new scope.';
      }
    }
    syncRuntimeControls();
  }
  async function startBrowser() {
    if (runtimeLocked()) return;
    let config;
    try {
      config = authorization();
    } catch (error) {
      localError(error, 'runtime-status', 'Check the authorized target.');
      return;
    }
    runtime.browserBusy = true;
    runtime.browser = null;
    syncRuntimeControls();
    $('runtime-browser-status').textContent =
      'Asking the local runner to open its sign-in browser…';
    try {
      const payload = await api('/api/runtime/auth/browser/start', {
        method: 'POST',
        body: config,
      });
      if (!idOf(payload?.id) || payload.mode !== 'interactive')
        throw new Error('Invalid browser response.');
      runtime.browser = { id: idOf(payload.id), scope: browserScope(config), ready: false };
      $('runtime-browser-status').textContent =
        'Complete sign-in manually in the runner-opened browser, including any SSO, MFA, passkey, or SAML steps. Then choose Finish sign-in.';
      status(
        'runtime-status',
        'Manual sign-in requested. No scan has started and authentication is not yet established.',
      );
    } catch (error) {
      const unavailable = error.status === 501 || error.status === 503;
      $('runtime-browser-status').textContent = unavailable
        ? 'Interactive sign-in is unavailable on this runner. Use imported cookies or an explicit token / header instead.'
        : 'The runner could not open a sign-in browser. Check local browser automation availability or use another explicit authentication method.';
      status(
        'runtime-status',
        'Manual browser sign-in could not be started. No authentication bypass or automatic SSO fallback was attempted.',
        'error',
      );
    } finally {
      runtime.browserBusy = false;
      syncRuntimeControls();
    }
  }
  async function finishBrowser() {
    if (runtimeLocked() || !runtime.browser || runtime.browser.ready) return;
    let config;
    try {
      config = authorization();
      if (runtime.browser.scope !== browserScope(config))
        throw new InputError(
          'The target changed. Start a new manual sign-in for this scope.',
          'runtime-browser-start',
        );
    } catch (error) {
      localError(error, 'runtime-status', 'Check the authorized target.');
      return;
    }
    runtime.browserBusy = true;
    syncRuntimeControls();
    $('runtime-browser-status').textContent = 'Finishing the manually completed sign-in…';
    try {
      const payload = await api(
        `/api/runtime/auth/browser/${encodeURIComponent(runtime.browser.id)}/finish`,
        { method: 'POST', body: {} },
      );
      if (!idOf(payload?.id) || payload.type !== 'browser-session')
        throw new Error('Invalid browser session.');
      runtime.browser = { id: idOf(payload.id), scope: browserScope(config), ready: true };
      $('runtime-browser-status').textContent =
        'Cookie session ready in runner memory. This does not automate client JavaScript or replay localStorage tokens. Start the authorized scan when ready.';
      status(
        'runtime-status',
        'Manual browser session is ready for this target. Authentication effectiveness will be observed, not assumed.',
      );
    } catch {
      $('runtime-browser-status').textContent =
        'Sign-in could not be finished. Complete the manual steps in the runner browser, then retry Finish sign-in. No session has been marked ready.';
      status(
        'runtime-status',
        'The browser session was not acknowledged. No scan has started.',
        'error',
      );
    } finally {
      runtime.browserBusy = false;
      syncRuntimeControls();
    }
  }
  // Poll once at a time, schedule only after the response, and stop at a terminal state.
  const scanPoller = window.ThreatlintPollerPager.createPoller({
    async request(signal) {
      const id = runtime.scanId;
      syncRuntimeControls(); // Refresh and the evidence handoff wait while this poll is in flight.
      return { id, payload: await api(`/api/runtime/scans/${encodeURIComponent(id)}`, { signal }) };
    },
    onResult({ id, payload }) {
      if (id !== runtime.scanId) return null;
      const snapshot = safeScan(payload);
      if (snapshot.id !== id) throw new Error('Mismatched scan state.');
      runtime.scan = snapshot;
      if (TERMINAL_STATES.has(snapshot.status)) runtime.cancelRequested = false;
      renderScan();
      announceScanStatus(snapshot.status);
      return LIVE_STATES.has(snapshot.status) ? 1200 : null;
    },
    onError(error) {
      if (error.name !== 'AbortError') {
        runtime.announcedStatus = '';
        status(
          'runtime-status',
          'Scan state could not be refreshed. Automatic polling is paused to avoid repeated requests. Use Refresh to resume; the runner may still be active.',
          'error',
        );
      }
      return null;
    },
    onSettle: () => syncRuntimeControls(),
  });
  async function startScan(event) {
    event.preventDefault();
    if (runtimeLocked()) return;
    let body;
    try {
      body = scanRequest();
    } catch (error) {
      localError(error, 'runtime-status', 'Check the scan configuration before continuing.');
      return;
    }
    scanPoller.stop();
    runtime.submitting = true;
    runtime.demo = false;
    runtime.scan = null;
    runtime.scanId = '';
    runtime.selectedNode = '';
    runtime.announcedStatus = '';
    runtime.cancelRequested = false;
    clearAuthInputs();
    clearRoleSecrets();
    renderScan();
    syncRuntimeControls();
    status(
      'runtime-status',
      'Submitting the explicitly authorized scope to the local runner…',
      'busy',
    );
    $('runtime-scan-status').textContent = 'STARTING REQUEST';
    try {
      const payload = await api('/api/runtime/scans', {
        method: 'POST',
        body: { ...body, ...window.ThreatlintProfile?.startsFor?.() },
      });
      if (!idOf(payload?.id)) throw new Error('Invalid scan response.');
      runtime.scanId = idOf(payload.id);
      $('runtime-scan-status').textContent = 'AWAITING STATE';
      status(
        'runtime-status',
        'Scan accepted. Waiting for runner-returned execution evidence…',
        'busy',
      );
      runtime.submitting = false;
      void refreshScan();
    } catch {
      status(
        'runtime-status',
        'The runner did not acknowledge the scan. Auth fields have been cleared. Check runner state before trying again.',
        'error',
      );
      $('runtime-scan-status').textContent = 'NOT ACKNOWLEDGED';
    } finally {
      runtime.submitting = false;
      syncRuntimeControls();
    }
  }
  function refreshScan() {
    if (!runtime.scanId || runtime.demo || runtime.submitting) return;
    scanPoller.now(); // Nothing while a poll is in flight; otherwise polls at once.
  }
  function scanStatusMessage(state) {
    if (LIVE_STATES.has(state))
      return [
        'The runner is observing the authorized scope. Only returned observations appear below.',
        'busy',
      ];
    if (FAILED_STATES.has(state))
      return [
        'The runner reports a failed scan. Any displayed observations are partial; review coverage before drawing conclusions.',
        'error',
      ];
    if (TERMINAL_STATES.has(state))
      return [
        'Scan ended. Review observations and untested coverage; neither completion nor zero findings is a security approval.',
        '',
      ];
    return [
      'The runner returned an unrecognized state. Automatic polling is paused; use Refresh to check it.',
      '',
    ];
  }
  function announceScanStatus(state) {
    if (runtime.announcedStatus === state) return;
    runtime.announcedStatus = state;
    status('runtime-status', ...scanStatusMessage(state));
  }
  async function cancelScan() {
    if (!running() || runtime.cancelRequested) return;
    runtime.cancelRequested = true;
    syncRuntimeControls();
    status(
      'runtime-status',
      'Requesting a stop. Waiting for the runner to acknowledge its final state…',
      'busy',
    );
    try {
      await api(`/api/runtime/scans/${encodeURIComponent(runtime.scanId)}/cancel`, {
        method: 'POST',
        body: {},
      });
      status(
        'runtime-status',
        'Stop requested. Only a runner-returned terminal state confirms the scan has ended.',
        'busy',
      );
      if (!scanPoller.inFlight) void refreshScan();
    } catch {
      runtime.cancelRequested = false;
      status(
        'runtime-status',
        'The stop request was not acknowledged. The scan may still be active; refresh its state or retry Stop scan.',
        'error',
      );
    } finally {
      syncRuntimeControls();
    }
  }
  async function loadDemo() {
    if (runtimeLocked()) return;
    runtime.demoLoading = true;
    syncRuntimeControls();
    status(
      'runtime-status',
      'Loading a synthetic demonstration from the local runner. No target request is being made.',
      'busy',
    );
    try {
      const payload = await api('/api/examples/runtime');
      const snapshot = safeScan(payload?.scan || payload);
      snapshot.example = true;
      snapshot.synthetic = true;
      scanPoller.stop();
      runtime.scan = snapshot;
      runtime.scanId = '';
      runtime.demo = true;
      runtime.selectedNode = '';
      runtime.cancelRequested = false;
      renderScan();
      status(
        'runtime-status',
        'SYNTHETIC DEMONSTRATION. All displayed evidence is illustrative; no target was contacted. Configure and authorize your own scope to run a real scan.',
      );
    } catch {
      status(
        'runtime-status',
        'The demonstration is unavailable on this runner. No sample results were invented and no target was contacted.',
        'error',
      );
    } finally {
      runtime.demoLoading = false;
      syncRuntimeControls();
    }
  }
  // Structured execution evidence only. No HTML report fragments or invented graph edges.
  function requestRecords(scan) {
    if (Array.isArray(scan?.requests)) return scan.requests;
    if (Array.isArray(scan?.requests?.items)) return scan.requests.items;
    if (Array.isArray(scan?.requests?.records)) return scan.requests.records;
    return [];
  }
  function count(value) {
    return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
  }
  function httpStatus(request) {
    const value =
      request?.statusCode ??
      request?.status ??
      request?.response?.statusCode ??
      request?.response?.status;
    const code = Number(value);
    return Number.isInteger(code) && code >= 100 && code <= 599 ? code : null;
  }
  function timeLabel(value, fallback = 'Time not supplied') {
    if (!value) return fallback;
    const date = new Date(value);
    return Number.isNaN(date.getTime())
      ? fallback
      : date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }
  function renderScanLabels() {
    $('runtime-demo-banner').hidden = !runtime.demo;
    $('runtime-chain-title').textContent = runtime.demo
      ? 'The demonstration evidence chain'
      : 'The live evidence chain';
    $('runtime-events-title').textContent = runtime.demo
      ? 'Demonstration events'
      : 'Observed events';
    $('runtime-requests-label').textContent = runtime.demo
      ? 'Simulated requests'
      : 'Requests executed';
  }
  function scanBadgeText(scan) {
    if (runtime.demo) return 'DEMONSTRATION';
    return scan ? scan.status.toUpperCase().replaceAll('-', ' ') : 'NOT RUN';
  }
  function renderScanBadge(scan) {
    const badge = $('runtime-scan-status');
    badge.textContent = scanBadgeText(scan);
    badge.className = 'operations-pill';
    if (running()) badge.classList.add('is-running');
    if (!runtime.demo && FAILED_STATES.has(scan?.status)) badge.classList.add('is-failed');
    if (!runtime.demo && STOPPED_STATES.has(scan?.status)) badge.classList.add('is-stopped');
  }
  function targetSummary(scan) {
    if (!scan) return 'No target contacted by this view. No execution evidence yet.';
    const target = text(scan.target, 'Target not supplied');
    if (runtime.demo) return `Synthetic fixture · ${target} · no target contacted`;
    const finished = scan.finishedAt ? ' → ' + timeLabel(scan.finishedAt) : '';
    return `${target} · ${timeLabel(scan.startedAt, 'Start time not supplied')}${finished}`;
  }
  function totalRequests(scan) {
    const direct = count(scan.requests);
    if (direct !== null) return direct;
    if (Array.isArray(scan.requests)) return scan.requests.length;
    return count(scan.requests?.total) ?? count(scan.requests?.count);
  }
  // Counts from per-request records when present, otherwise from runner-supplied coverage totals.
  function scanMetrics(scan) {
    if (!scan) return { total: null, responses: null, denied: null, findings: null };
    const records = requestRecords(scan),
      responded = records.filter(record => httpStatus(record) !== null);
    const fromRecords = records.length > 0;
    return {
      total: totalRequests(scan),
      responses: fromRecords ? responded.length : count(scan.coverage?.responseCount),
      denied: fromRecords
        ? responded.filter(record => [401, 403].includes(httpStatus(record))).length
        : count(scan.coverage?.deniedResponses),
      findings: scan.findings.length,
    };
  }
  function renderScan() {
    const scan = runtime.scan;
    renderScanLabels();
    renderScanBadge(scan);
    $('runtime-target-summary').textContent = targetSummary(scan);
    const metrics = scanMetrics(scan);
    $('runtime-metric-requests').textContent = metrics.total ?? '—';
    $('runtime-metric-responses').textContent = metrics.responses ?? '—';
    $('runtime-metric-denied').textContent = metrics.denied ?? '—';
    $('runtime-metric-findings').textContent = metrics.findings ?? '—';
    renderGraph();
    renderEvents();
    renderFindings();
    renderRequests();
    renderCoverage();
    syncRuntimeControls();
  }
  function graphData() {
    const nodes = (runtime.scan?.nodes || [])
      .filter(
        node =>
          node &&
          typeof node === 'object' &&
          idOf(node.id) &&
          STAGES.some(stage => stage.kinds.includes(node.kind)),
      )
      .map(node => ({
        ...node,
        id: idOf(node.id),
        status: NODE_STATES.has(node.status) ? node.status : 'not-tested',
        label: text(node.label, 'Unlabelled observation'),
      }));
    const unique = [...new Map(nodes.map(node => [node.id, node])).values()];
    const ids = new Set(unique.map(node => node.id));
    const edges = (runtime.scan?.edges || [])
      .filter(edge => edge && ids.has(idOf(edge.from)) && ids.has(idOf(edge.to)))
      .map(edge => ({ from: idOf(edge.from), to: idOf(edge.to), label: text(edge.label) }));
    if (!$('runtime-chain-only')?.checked) return { nodes: unique, edges };
    // Keep only nodes on a path that reaches a finding: ancestors and descendants of every finding.
    const keep = new Set();
    for (const node of unique.filter(item => item.kind === 'finding'))
      for (const id of chainOf(node.id, edges)) keep.add(id);
    return {
      nodes: unique.filter(node => keep.has(node.id)),
      edges: edges.filter(edge => keep.has(edge.from) && keep.has(edge.to)),
    };
  }
  function chainOf(id, edges) {
    const result = new Set([id]);
    for (const [forward, backward] of [
      ['from', 'to'],
      ['to', 'from'],
    ]) {
      const queue = [id];
      while (queue.length) {
        const current = queue.shift();
        for (const edge of edges)
          if (edge[forward] === current && !result.has(edge[backward])) {
            result.add(edge[backward]);
            queue.push(edge[backward]);
          }
      }
    }
    return result;
  }
  function markChain() {
    const { edges } = graphData();
    const chain = runtime.selectedNode ? chainOf(runtime.selectedNode, edges) : new Set();
    for (const [nodeId, element] of runtime.nodeElements) {
      element.classList.toggle('in-chain', chain.has(nodeId) && nodeId !== runtime.selectedNode);
      element.classList.toggle('out-of-chain', chain.size > 1 && !chain.has(nodeId));
    }
    return chain;
  }
  function nodeCard(node, stage) {
    const hypothesis = node.kind === 'impact';
    const card = button(
      '',
      `runtime-node is-${node.status}${hypothesis ? ' is-hypothesis' : ''}`,
      () => selectNode(node.id),
    );
    card.dataset.runtimeNodeId = node.id;
    card.setAttribute('aria-pressed', String(runtime.selectedNode === node.id));
    const prefix = runtime.demo ? 'Synthetic demonstration · ' : '';
    const state = hypothesis ? 'impact hypothesis, not validated' : node.status;
    card.setAttribute('aria-label', `${prefix}${stage.label} · ${node.label} · ${state}`);
    const kind = el('span', 'runtime-node-type');
    kind.append(
      el('b', '', stage.icon),
      document.createTextNode(hypothesis ? 'Hypothesis' : node.kind),
    );
    card.append(kind, el('strong', '', node.label));
    const detail = typeof node.detail === 'string' ? node.detail : '';
    if (detail)
      card.append(el('small', '', detail.length > 110 ? detail.slice(0, 110) + '…' : detail));
    card.append(
      el(
        'span',
        'runtime-node-status',
        hypothesis ? 'Not validated' : node.status.replaceAll('-', ' '),
      ),
    );
    runtime.nodeElements.set(node.id, card);
    return card;
  }
  function emptyStage(index) {
    const empty = el('div', 'runtime-stage-empty');
    empty.append(
      el('span', '', 'NOT TESTED'),
      document.createTextNode(
        index === 5
          ? 'No validated impact evidence. No impact is inferred.'
          : 'No execution observation returned for this stage.',
      ),
    );
    return empty;
  }
  function stageSection(stage, index, nodes) {
    const section = el('section', 'runtime-stage');
    const heading = el('h3', 'runtime-stage-heading');
    heading.id = `runtime-stage-${index}`;
    heading.append(
      el('span', '', String(index + 1).padStart(2, '0')),
      document.createTextNode(stage.label),
    );
    section.setAttribute('aria-labelledby', heading.id);
    const list = el('div', 'runtime-stage-nodes');
    const members = nodes.filter(node => stage.kinds.includes(node.kind));
    list.append(...members.map(node => nodeCard(node, stage)));
    if (!members.length) list.append(emptyStage(index));
    section.append(heading, list);
    return section;
  }
  function renderGraph() {
    const data = graphData();
    const signature = JSON.stringify([runtime.demo, data.nodes, data.edges]);
    if (signature === runtime.graphSignature) {
      scheduleEdges();
      return;
    }
    runtime.graphSignature = signature;
    const focusedId = document.activeElement?.dataset?.runtimeNodeId;
    runtime.nodeElements.clear();
    if (!data.nodes.some(node => node.id === runtime.selectedNode))
      runtime.selectedNode = data.nodes[0]?.id || '';
    $('runtime-graph-stages').replaceChildren(
      ...STAGES.map((stage, index) => stageSection(stage, index, data.nodes)),
    );
    renderNodeDetail();
    markChain();
    if (focusedId) runtime.nodeElements.get(focusedId)?.focus({ preventScroll: true });
    scheduleEdges();
  }
  function selectNode(id) {
    runtime.selectedNode = id;
    for (const [nodeId, element] of runtime.nodeElements)
      element.setAttribute('aria-pressed', String(id === nodeId));
    renderNodeDetail();
    markChain();
    scheduleEdges();
  }
  function nodePill(node) {
    if (node.kind === 'impact') return 'IMPACT HYPOTHESIS / NOT VALIDATED';
    return `${node.kind.toUpperCase()} / ${node.status.toUpperCase().replaceAll('-', ' ')}`;
  }
  function nodeEvidence(node) {
    const parts = [el('span', 'operations-pill', nodePill(node))];
    if (node.detail) parts.push(el('p', 'small subtle', pretty(node.detail)));
    if (node.kind === 'impact')
      parts.push(
        el(
          'p',
          'small subtle',
          'A connected impact node is a hypothesis. This observer does not establish exploit success or business impact.',
        ),
      );
    if (node.evidence == null)
      parts.push(
        el(
          'p',
          'small subtle',
          'No supporting evidence was returned for this node. Its label or graph position alone does not establish a finding.',
        ),
      );
    else parts.push(el('pre', '', pretty(node.evidence)));
    return parts;
  }
  function chainPath(node, nodes, edges) {
    const chain = chainOf(node.id, edges);
    const chainNodes = nodes.filter(item => chain.has(item.id));
    if (chainNodes.length < 2) return [];
    const path = el('ol', 'runtime-chain-path');
    for (const stage of STAGES) {
      for (const item of chainNodes.filter(candidate => stage.kinds.includes(candidate.kind))) {
        const step = el('li', `is-${item.status}${item.id === node.id ? ' current' : ''}`);
        step.append(el('b', '', stage.label), document.createTextNode(item.label));
        path.append(step);
      }
    }
    return [el('p', 'runtime-node-link-label', 'FULL ATTACK CHAIN'), path];
  }
  function connectionRow(edge, node, nodes) {
    const outgoing = edge.from === node.id;
    const otherId = outgoing ? edge.to : edge.from;
    const other = nodes.find(item => item.id === otherId);
    const row = el('li');
    row.append(
      button(`${outgoing ? '→' : '←'} ${other?.label || otherId}`, 'text-button', () =>
        selectNode(otherId),
      ),
    );
    if (edge.label) row.append(el('span', '', `· ${edge.label}`));
    return row;
  }
  function connectionList(node, nodes, edges) {
    const connections = edges.filter(edge => edge.from === node.id || edge.to === node.id);
    if (!connections.length) return [];
    const list = el('ul', 'runtime-node-links');
    list.append(...connections.map(edge => connectionRow(edge, node, nodes)));
    return [el('p', 'runtime-node-link-label', 'RUNNER-RETURNED CONNECTIONS'), list];
  }
  function renderNodeDetail() {
    const { nodes, edges } = graphData();
    const node = nodes.find(item => item.id === runtime.selectedNode);
    const detail = $('runtime-node-detail');
    detail.replaceChildren();
    detail.append(
      el('div', 'eyebrow', runtime.demo ? 'SYNTHETIC DEMONSTRATION NODE' : 'NODE INSPECTOR'),
    );
    const title = el('h3', '', node ? node.label : 'Evidence has a context.');
    title.id = 'runtime-node-detail-title';
    detail.append(title);
    if (!node) {
      detail.append(
        el(
          'p',
          'small subtle',
          'Select a returned node to inspect its evidence and connected steps. No graph results have been invented.',
        ),
      );
      return;
    }
    detail.append(
      ...nodeEvidence(node),
      ...chainPath(node, nodes, edges),
      ...connectionList(node, nodes, edges),
    );
  }
  function scheduleEdges() {
    if (runtime.graphFrame !== null) return;
    runtime.graphFrame = requestAnimationFrame(() => {
      runtime.graphFrame = null;
      drawEdges();
    });
  }
  const roundTenth = number => Math.round(number * 10) / 10;
  // Side-by-side cards connect horizontally; stacked or distant cards connect vertically.
  function edgeGeometry(from, to, bounds) {
    if (
      to.left > from.right + 8 &&
      Math.abs(to.top - from.top) < Math.max(from.height, to.height) + 50
    ) {
      const start = [from.right - bounds.left + 2, from.top - bounds.top + from.height / 2];
      const end = [to.left - bounds.left - 2, to.top - bounds.top + to.height / 2];
      const middle = (start[0] + end[0]) / 2;
      return {
        end,
        controls: [
          [middle, start[1]],
          [middle, end[1]],
        ],
        start,
      };
    }
    const down = to.top >= from.top;
    const start = [
      from.left - bounds.left + from.width / 2,
      (down ? from.bottom + 2 : from.top - 2) - bounds.top,
    ];
    const end = [
      to.left - bounds.left + to.width / 2,
      (down ? to.top - 2 : to.bottom + 2) - bounds.top,
    ];
    const middle = (start[1] + end[1]) / 2;
    return {
      end,
      controls: [
        [start[0], middle],
        [end[0], middle],
      ],
      start,
    };
  }
  function edgePath({ start, controls, end }) {
    const point = ([x, y]) => `${roundTenth(x)} ${roundTenth(y)}`;
    return `M${point(start)} C${point(controls[0])} ${point(controls[1])} ${point(end)}`;
  }
  function edgeElements(edge, geometry, flags) {
    const hypothesisClass = flags.hypothesis ? ' hypothesis' : '';
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute(
      'class',
      `runtime-edge${hypothesisClass}${flags.selected ? ' selected' : ''}`,
    );
    path.setAttribute('d', edgePath(geometry));
    const end = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    end.setAttribute('class', `runtime-edge-end${hypothesisClass}`);
    end.setAttribute('cx', String(roundTenth(geometry.end[0])));
    end.setAttribute('cy', String(roundTenth(geometry.end[1])));
    end.setAttribute('r', '2.4');
    return [path, end];
  }
  function drawEdges() {
    const board = $('runtime-graph-board'),
      svg = $('runtime-graph-edges');
    if (!board.clientWidth || !board.clientHeight || $('view-runtime').hidden) return;
    const bounds = board.getBoundingClientRect();
    svg.setAttribute('viewBox', `0 0 ${board.clientWidth} ${board.clientHeight}`);
    svg.replaceChildren();
    const data = graphData(),
      byId = new Map(data.nodes.map(node => [node.id, node]));
    const chain = runtime.selectedNode ? chainOf(runtime.selectedNode, data.edges) : new Set();
    const isImpact = id => byId.get(id)?.kind === 'impact';
    for (const edge of data.edges) {
      const from = runtime.nodeElements.get(edge.from)?.getBoundingClientRect();
      const to = runtime.nodeElements.get(edge.to)?.getBoundingClientRect();
      if (!from || !to) continue;
      const flags = {
        hypothesis: isImpact(edge.from) || isImpact(edge.to),
        selected: chain.size > 1 && chain.has(edge.from) && chain.has(edge.to),
      };
      svg.append(...edgeElements(edge, edgeGeometry(from, to, bounds), flags));
    }
  }
  function eventMessage(event) {
    if (typeof event === 'string') return event;
    return text(
      event?.message || event?.label || event?.title || event?.type,
      'Event returned without a description.',
    );
  }
  function eventRow(event) {
    const row = el('li', `runtime-event${event?.status === 'failed' ? ' is-failed' : ''}`);
    row.append(
      el('span', 'runtime-event-time', timeLabel(event?.timestamp || event?.at || event?.time)),
      el('p', '', eventMessage(event)),
    );
    const hasEvidence =
      event && typeof event === 'object' && (event.detail != null || event.evidence != null);
    if (hasEvidence) {
      const details = el('details');
      details.append(
        el('summary', '', 'Inspect event evidence'),
        el('pre', 'runtime-evidence-pre', pretty(event.evidence ?? event.detail)),
      );
      row.append(details);
    }
    return row;
  }
  function eventCountLabel(events) {
    if (!runtime.scan) return 'NOT RUN';
    return `${events.length} ${runtime.demo ? 'SYNTHETIC' : 'RETURNED'}`;
  }
  function renderEvents() {
    const events = runtime.scan?.events || [],
      list = $('runtime-events');
    $('runtime-event-count').textContent = eventCountLabel(events);
    list.replaceChildren(...events.slice(-200).map(eventRow));
    if (!events.length)
      list.append(
        el(
          'li',
          'operations-empty-note',
          runtime.scan
            ? 'No event observations were returned.'
            : 'Events appear only after the runner returns them.',
        ),
      );
    if (events.length > 200)
      list.prepend(
        el(
          'li',
          'operations-empty-note',
          'Showing the latest 200 returned events. The export contains the available snapshot.',
        ),
      );
  }
  const KNOWN_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'INFORMATIONAL']);
  function findingCard(finding) {
    const item =
      typeof finding === 'object' && finding !== null ? finding : { description: text(finding) };
    const card = el('article', 'runtime-finding'),
      heading = el('div', 'runtime-finding-head');
    const severity = text(item.severity).toUpperCase();
    heading.append(
      el('h3', '', text(item.title || item.label || item.id, 'Returned observation')),
      el('span', 'runtime-finding-severity', KNOWN_SEVERITIES.has(severity) ? severity : 'REVIEW'),
    );
    card.append(
      heading,
      el(
        'p',
        '',
        text(
          item.description || item.detail || item.summary || item.message,
          'Review the returned evidence and scope before assigning significance.',
        ),
      ),
      el(
        'p',
        '',
        runtime.demo
          ? 'Synthetic observation. Not evidence from your environment.'
          : 'Runner-returned observation. Not an independently confirmed exploit.',
      ),
    );
    const details = el('details');
    details.append(
      el('summary', '', 'Inspect returned evidence'),
      el('pre', 'runtime-evidence-pre', pretty(item)),
    );
    card.append(details);
    return card;
  }
  function renderFindings() {
    const findings = runtime.scan?.findings || [],
      container = $('runtime-findings');
    $('runtime-findings-count').textContent = runtime.scan ? findings.length : '—';
    container.replaceChildren(...findings.map(findingCard));
    if (!findings.length)
      container.append(
        el(
          'p',
          'operations-empty-note',
          runtime.scan
            ? 'No finding observations returned within this scope. Untested paths, identities, and impacts remain unknown.'
            : 'No evidence loaded. This is not a clean bill of health.',
        ),
      );
  }
  function identityLabel(record) {
    if (typeof record?.identity === 'object')
      return text(
        record.identity?.label || record.identity?.name || record.identity?.type,
        'Not supplied',
      );
    return text(record?.identity || record?.profile, 'Not supplied');
  }
  function requestRow(record) {
    const row = el('tr'),
      code = httpStatus(record);
    const milliseconds = count(record?.durationMs ?? record?.elapsedMs);
    row.append(
      el('td', '', identityLabel(record)),
      el('td', '', text(record?.path || record?.url, 'Not supplied')),
      el('td', [401, 403].includes(code) ? 'http-denied' : '', code ?? '—'),
      el('td', '', milliseconds === null ? '—' : `${milliseconds} ms`),
    );
    return row;
  }
  function renderRequests() {
    const records = requestRecords(runtime.scan);
    $('runtime-requests').replaceChildren(...records.map(requestRow));
    const source = runtime.demo ? 'synthetic' : 'returned';
    $('runtime-request-summary').textContent = records.length
      ? `${records.length} ${source} request records. A denial or success status alone does not prove correct authorization.`
      : 'No per-request records returned. Aggregate counts, if supplied, do not establish per-path coverage.';
  }
  function renderCoverage() {
    const coverage = runtime.scan?.coverage || {},
      container = $('runtime-coverage');
    container.replaceChildren();
    const entries = Object.entries(coverage);
    if (!entries.length) {
      container.append(
        el(
          'p',
          'small subtle',
          'The runner has not supplied coverage details. Do not infer that absent paths or checks were tested.',
        ),
      );
      return;
    }
    if (runtime.demo)
      container.append(
        el(
          'p',
          'operations-notice',
          'Illustrative coverage only. No real environment has been observed.',
        ),
      );
    const list = el('dl');
    for (const [key, value] of entries) {
      const row = el('div', 'runtime-coverage-pair');
      const label = key.replace(/([a-z])([A-Z])/g, '$1 $2').replaceAll('_', ' ');
      row.append(el('dt', '', label), el('dd', '', value == null ? 'Not supplied' : pretty(value)));
      list.append(row);
    }
    container.append(list);
  }
  function reviewEvidence() {
    if (!runtime.scan || runtime.demo || !TERMINAL_STATES.has(runtime.scan.status)) return;
    const content = JSON.stringify(safeScan(runtime.scan));
    if (new TextEncoder().encode(content).length > 5 * 1024 * 1024) {
      status(
        'runtime-status',
        'The evidence snapshot exceeds the shared attachment limit. Download the export and select a narrower scope for specialist review.',
        'error',
      );
      return;
    }
    // Parent integration accepts this attachment; credentials never enter this event.
    document.dispatchEvent(
      new CustomEvent('threatlint:runtime-evidence', {
        bubbles: true,
        detail: { name: 'runtime-evidence.json', content },
      }),
    );
    status(
      'runtime-status',
      'Evidence handoff requested. The shared Workbench integration must accept the attachment; specialist review requires an explicit run.',
    );
  }
  function askAboutScan() {
    if (!runtime.scanId || runtime.demo) return;
    const context = {
      type: 'scan',
      scanId: runtime.scanId,
      label: `Runtime scan · ${text(runtime.scan?.target)}`,
    };
    document.dispatchEvent(new CustomEvent('threatlint:navigate', { detail: { view: 'chat' } }));
    document.dispatchEvent(
      new CustomEvent('threatlint:ask', {
        detail: {
          context,
          question: 'Which runtime finding is most serious, and which source file causes it?',
        },
      }),
    );
  }
  function guardDisabledLink(event) {
    if (event.currentTarget.getAttribute('aria-disabled') === 'true') event.preventDefault();
  }
  function wireRuntime() {
    $('runtime-source-mode').addEventListener('change', () => {
      const sourceMode = $('runtime-source-mode').value === 'source';
      $('runtime-source-fields').hidden = !sourceMode;
      $('runtime-target').required = !sourceMode;
      $('runtime-target').disabled = sourceMode;
      $('runtime-target').closest('.operations-field').hidden = sourceMode;
      $('runtime-allow-private').closest('label').hidden = sourceMode;
      if (sourceMode)
        $('runtime-max-requests').value = Math.min(40, Number($('runtime-max-requests').value));
      document.dispatchEvent(new CustomEvent('threatlint:request-context'));
    });
    $('runtime-scan-form').addEventListener('submit', startScan);
    $('runtime-auth-type').addEventListener('change', () => {
      clearAuthInputs();
      renderAuthFields();
    });
    $('runtime-clear-auth').addEventListener('click', () => {
      clearAuthInputs();
      syncRuntimeControls();
      status(
        'runtime-status',
        'Authentication inputs and the form’s browser-session handle were cleared. Runner-held sessions expire separately.',
      );
    });
    $('runtime-browser-start').addEventListener('click', startBrowser);
    $('runtime-browser-finish').addEventListener('click', finishBrowser);
    $('runtime-demo').addEventListener('click', loadDemo);
    $('runtime-add-role').addEventListener('click', addRole);
    $('runtime-chain-only').addEventListener('change', () => {
      runtime.graphSignature = '';
      renderGraph();
    });
    $('runtime-cancel').addEventListener('click', cancelScan);
    $('runtime-refresh').addEventListener('click', () => {
      void refreshScan();
    });
    $('runtime-review-evidence').addEventListener('click', reviewEvidence);
    $('runtime-ask').addEventListener('click', askAboutScan);
    for (const id of ['runtime-target', 'runtime-paths', 'runtime-authorization-reason'])
      $(id).addEventListener('input', scopeEdited);
    for (const id of ['runtime-authorized', 'runtime-allow-private'])
      $(id).addEventListener('change', scopeEdited);
    for (const id of ['runtime-export-json', 'runtime-export-md', 'runtime-export-html'])
      $(id).addEventListener('click', guardDisabledLink);
  }
  // The form's manual browser session, as runtime-request.js sees it.
  function browser() {
    return runtime.browser;
  }
  function forgetBrowser() {
    runtime.browser = null;
  }
  // operations.js stops the poll first on pagehide, and re-polls on a persisted pageshow.
  function stopPolling() {
    scanPoller.stop();
  }
  function pageShown(event) {
    if (event.persisted && runtime.scanId && !runtime.demo) void refreshScan();
  }
  let created = false;
  function create({ request }) {
    if (created) throw new Error('runtime-scan.js is already created.');
    created = true;
    ({
      authorization,
      browserScope,
      scanRequest,
      clearAuthInputs,
      clearRoleSecrets,
      renderAuthFields,
      addRole,
    } = request);
    return Object.freeze({
      wire: wireRuntime,
      renderScan,
      scheduleEdges,
      stopPolling,
      pageShown,
      browser,
      forgetBrowser,
      syncRuntimeControls,
    });
  }
  window.ThreatlintRuntimeScan = Object.freeze({ create });
})();

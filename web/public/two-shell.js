'use strict';

/** *-Shell exposure: choose sources, repositories and branches; appsec-xshell-detector reviews them on the user's selected model. */
(() => {
  const $ = id => document.getElementById(id);
  const state = {
    sources: [],
    unavailable: [],
    // The keys of the sources that the person unticked: a list drawn again ticks only the others.
    unticked: new Set(),
    chosen: new Map(),
    search: '',
    scanId: null,
    loaded: false,
    context: null,
    job: null,
  };
  const STATUS_LABEL = {
    collected: 'Sent to the model',
    'not-applicable': 'No dependency files',
    error: 'Could not read',
  };
  const PHASE_LABEL = {
    collecting: 'Collecting lockfiles and build files',
    analysing: 'The model is reviewing',
    done: 'Done',
  };
  // Source providers the *-Shell collector reads (the Workbench's scannable connections).
  const PROVIDER_NAMES = {
    github: 'GitHub',
    'azure-devops': 'Azure DevOps',
    bitbucket: 'Bitbucket',
    'bitbucket-server': 'Bitbucket Data Center',
    gitlab: 'GitLab',
  };
  function node(tag, text, className) {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    return element;
  }
  async function request(url, body, { text = false } = {}) {
    if (window.ThreatlintProfile) await window.ThreatlintProfile.ready;
    const response = await (window.ThreatlintProfile?.fetch || fetch)(
      url,
      body === undefined
        ? {}
        : {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
          },
    );
    if (text && response.ok) return response.text();
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || 'The request could not be completed.');
    return result;
  }
  function status(message, kind = '') {
    const output = $('twoshell-status');
    output.textContent = message;
    output.classList.toggle('error', kind === 'error');
    output.classList.toggle('busy', kind === 'busy');
  }
  const radio = name => document.querySelector(`input[name="${name}"]:checked`)?.value;
  const selectedSources = () =>
    [
      ...document.querySelectorAll('#twoshell-sources input[type=checkbox]:checked:not(:disabled)'),
    ].map(input => input.value);
  const setTicked = (source, ticked) =>
    ticked ? state.unticked.delete(source.key) : state.unticked.add(source.key);
  const running = () => jobPoller.active;

  function controls() {
    const sources = selectedSources();
    const named = radio('twoshell-branch-scope') === 'named';
    $('twoshell-branch-list').disabled = !named || running();
    const pickerOn = radio('twoshell-repo-scope') === 'selected';
    $('twoshell-picker').hidden = !pickerOn;
    const chosenCount = sources.reduce((total, id) => total + (state.chosen.get(id)?.size || 0), 0);
    $('twoshell-repo-count').textContent = pickerOn ? `${chosenCount} CHOSEN` : 'ALL';
    const branchesOk = !named || $('twoshell-branch-list').value.trim() !== '';
    // Choosing repositories needs at least one pick; checked sources with no picks are left out of the scan.
    const reposOk = !pickerOn || chosenCount > 0;
    const modelOk = !!state.context?.ready && !!state.context?.settings?.provider;
    $('twoshell-start').disabled =
      running() || !sources.length || !branchesOk || !reposOk || !modelOk;
    renderModel();
    $('twoshell-cancel').hidden = !running();
    $('twoshell-all-sources').checked =
      state.sources.length > 0 && sources.length === state.sources.length;
  }

  /** The review runs on the provider and model chosen in Settings; nothing is evaluated by the Workbench itself. */
  function renderModel() {
    const target = $('twoshell-model');
    if (!target) return;
    const context = state.context;
    if (!context?.ready || !context.settings?.provider) {
      target.replaceChildren(
        node('span', 'Choose a model provider in Settings to run this review. '),
      );
      const open = node('button', 'Open Settings →', 'text-button');
      open.type = 'button';
      open.addEventListener('click', () =>
        document.dispatchEvent(
          new CustomEvent('threatlint:settings-open', { detail: { section: 'model' } }),
        ),
      );
      target.append(open);
      return;
    }
    const model = context.models?.review || context.settings.model || 'default model';
    target.replaceChildren(
      node('span', 'Runs on '),
      node('strong', `${context.settings.provider} · ${model}`),
      node('span', ' (your Settings choice).'),
    );
  }

  function renderSources() {
    const list = $('twoshell-sources');
    const live = state.sources;
    // Saved sources that could not connect stay visible (disabled) so a configured source never looks missing.
    const unavailable = (state.unavailable || []).map(source => {
      const item = node('li');
      const label = node('label', undefined, 'checkbox-label');
      const input = node('input');
      input.type = 'checkbox';
      input.disabled = true;
      const copy = node('span');
      copy.append(
        node('strong', source.label || source.account || 'Saved source'),
        node(
          'small',
          ` · ${PROVIDER_NAMES[source.provider] || source.provider} · not connected: ${source.reason || 'check its token in Settings'}`,
          'subtle',
        ),
      );
      label.append(input, copy);
      item.append(label);
      return item;
    });
    if (!live.length) {
      const empty = node(
        'li',
        unavailable.length
          ? 'No saved source is connected yet. '
          : 'No connected GitHub, Azure DevOps, Bitbucket or GitLab sources. ',
        'operations-empty-note',
      );
      const link = node('button', 'Connect a source →', 'text-button');
      link.type = 'button';
      link.addEventListener('click', () =>
        document.querySelector('#view-twoshell [data-go-view="sources"]')?.click(),
      );
      empty.append(link);
      list.replaceChildren(empty, ...unavailable);
      renderPickerSources();
      return;
    }
    list.replaceChildren(
      ...live.map(source => {
        const item = node('li');
        const label = node('label', undefined, 'checkbox-label');
        const input = node('input');
        input.type = 'checkbox';
        input.value = source.id;
        input.checked = !state.unticked.has(source.key);
        input.addEventListener('change', () => {
          setTicked(source, input.checked);
          renderPickerSources();
          controls();
        });
        const copy = node('span');
        copy.append(
          node('strong', source.label || source.account),
          node(
            'small',
            ` · ${source.source || PROVIDER_NAMES[source.provider] || source.provider}`,
            'subtle',
          ),
        );
        label.append(input, copy);
        item.append(label);
        return item;
      }),
      ...unavailable,
    );
    renderPickerSources();
  }

  function renderPickerSources() {
    const select = $('twoshell-picker-source');
    const previous = select.value;
    const ids = selectedSources();
    select.replaceChildren(
      ...state.sources
        .filter(source => ids.includes(source.id))
        .map(source => {
          const option = node('option', source.label || source.account);
          option.value = source.id;
          return option;
        }),
    );
    if (ids.includes(previous)) select.value = previous;
    if (select.value !== previous) void loadRepositories(true);
  }

  async function loadSources() {
    if (window.ThreatlintProfile?.permissions?.review === false) return;
    if (!running()) status('Loading saved and connected sources…', 'busy');
    try {
      // Session connections are memory-only: activate the sources saved in Settings first (the server
      // resolves their tokens; the browser only passes record IDs), exactly as the Sources page does.
      let saved = [];
      try {
        saved = await (window.ThreatlintSources?.activateSaved?.() ?? []);
      } catch {
        saved = [];
      }
      const all = await request('/api/scm/connections');
      const scm = Object.keys(PROVIDER_NAMES);
      const live = new Map(
        saved.filter(item => item.connected !== false).map(item => [item.id, item]),
      );
      state.sources = (Array.isArray(all) ? all : [])
        .filter(item => item.connected !== false && scm.includes(item.provider))
        .map(item => ({
          ...item,
          label: live.get(item.id)?.label || item.label,
          // A saved source gets another id each time it is connected.
          key: live.get(item.id)?.savedConnectionId || item.id,
        }));
      state.unavailable = saved.filter(
        item => item.connected === false && scm.includes(item.provider),
      );
      renderSources();
      state.loaded = true;
      const notUsed = window.ThreatlintSources?.savedNotUsed?.();
      if (!running()) {
        if (state.sources.length)
          status(
            `${state.sources.length} connected source${state.sources.length === 1 ? '' : 's'} ready. Choose what to scan.`,
          );
        else if (notUsed) status(notUsed);
        else if (state.unavailable.length)
          status(
            `${state.unavailable.length} saved source${state.unavailable.length === 1 ? '' : 's'} could not connect. Check the token and permissions in Settings, then Refresh.`,
            'error',
          );
        else
          status(
            'Connect a GitHub, Azure DevOps, Bitbucket or GitLab source to scan repositories.',
          );
      }
    } catch (error) {
      status(error.message, 'error');
    }
    controls();
  }

  // Only the latest page is shown, and the page number moves only when a page is kept. A source
  // change or a search resets it; More asks for the next page only while the list has more.
  const repositoryPager = window.ThreatlintPollerPager.createPager();
  async function loadRepositories(reset) {
    const sourceId = $('twoshell-picker-source').value;
    const list = $('twoshell-repositories');
    if (reset) repositoryPager.reset();
    if ($('twoshell-picker').hidden) return;
    if (!sourceId) {
      // A shown picker with no source left lists nothing: neither a superseded load's note nor the
      // repositories of a source that is no longer ticked stays behind.
      if (reset) {
        list.replaceChildren();
        $('twoshell-more').hidden = true;
      }
      return;
    }
    if (reset) {
      list.replaceChildren(node('li', 'Loading repositories…', 'operations-empty-note'));
      $('twoshell-more').hidden = true;
    }
    try {
      const loaded = await repositoryPager.load(!reset, page => {
        const query = new URLSearchParams({ page: String(page) });
        if (state.search) query.set('search', state.search);
        return request(
          `/api/scm/connections/${encodeURIComponent(sourceId)}/repositories?${query}`,
        );
      });
      if (loaded.stale) return;
      const result = loaded.payload;
      if (reset) list.replaceChildren();
      const chosen = state.chosen.get(sourceId) || new Set();
      state.chosen.set(sourceId, chosen);
      for (const repository of result.repositories || []) {
        const item = node('li', undefined, 'scm-repository');
        const label = node('label', undefined, 'checkbox-label two-shell-repo');
        const input = node('input');
        input.type = 'checkbox';
        input.value = repository.fullName;
        input.checked = chosen.has(repository.fullName);
        input.addEventListener('change', () => {
          if (input.checked) chosen.add(repository.fullName);
          else chosen.delete(repository.fullName);
          controls();
        });
        const copy = node('span', undefined, 'scm-repository-copy');
        copy.append(
          node('strong', repository.fullName),
          node(
            'small',
            repository.defaultBranch ? `default: ${repository.defaultBranch}` : 'no default branch',
          ),
        );
        label.append(input, copy);
        item.append(label);
        list.append(item);
      }
      if (!list.children.length)
        list.append(node('li', 'No repositories match.', 'operations-empty-note'));
      repositoryPager.commit(loaded.page, !!result.hasMore);
      $('twoshell-more').hidden = !result.hasMore;
    } catch (error) {
      list.replaceChildren(node('li', error.message, 'operations-empty-note'));
    }
    controls();
  }

  function selection() {
    const branchScope = radio('twoshell-branch-scope');
    const branches =
      branchScope === 'named'
        ? $('twoshell-branch-list')
            .value.split(',')
            .map(item => item.trim())
            .filter(Boolean)
        : branchScope;
    const pick = radio('twoshell-repo-scope') === 'selected';
    const ids = pick
      ? selectedSources().filter(id => state.chosen.get(id)?.size)
      : selectedSources();
    return {
      connections: ids.map(connectionId => ({
        connectionId,
        repositories: pick ? [...state.chosen.get(connectionId)] : 'all',
        branches,
      })),
      ...(state.context?.settings || {}),
    };
  }

  function tile(label, value, tone) {
    const card = node(
      'div',
      undefined,
      `platform-coverage-card two-shell-tile${tone ? ` tone-${tone}` : ''}`,
    );
    card.append(node('span', String(value ?? 0), 'two-shell-tile-value'), node('strong', label));
    return card;
  }

  function renderJob(job) {
    state.job = job;
    const progress = job.progress || {};
    const total = progress.total || job.summary?.targets || 0;
    const analysing = job.status === 'running' && job.phase === 'analysing';
    $('twoshell-progress').max = Math.max(total, 1);
    if (analysing) $('twoshell-progress').removeAttribute('value');
    else $('twoshell-progress').value = Math.min(progress.done || 0, Math.max(total, 1));
    $('twoshell-progress-label').textContent =
      job.status === 'running'
        ? analysing
          ? `${PHASE_LABEL.analysing} · ${job.model?.provider || ''} · ${job.model?.model || ''}${job.analysis?.toolCalls ? ` · ${job.analysis.toolCalls} file reads` : ''}`
          : `${PHASE_LABEL.collecting} · ${progress.done || 0} of ${total || '…'} repository branches`
        : `${job.status === 'completed' ? 'Completed' : job.status === 'cancelled' ? 'Cancelled' : 'Failed'} · ${progress.done || 0} of ${total} repository branches collected`;
    const summary = job.summary || {
      collected: progress.collected,
      notApplicable: progress.notApplicable,
      errors: progress.errors,
    };
    const report = job.reports?.[0];
    $('twoshell-tiles').replaceChildren(
      tile('Sent to the model', summary.collected, ''),
      tile('No dependency files', summary.notApplicable),
      tile('Could not read', summary.errors, summary.errors ? 'warn' : ''),
      ...(report
        ? [
            tile(
              'Findings in the report',
              report.findingCount ?? 0,
              report.findingCount ? 'bad' : 'good',
            ),
          ]
        : []),
    );
    const rows = $('twoshell-rows');
    const results = job.results;
    if (results) {
      const order = { error: 0, collected: 1, 'not-applicable': 2 };
      const sorted = [...results].sort(
        (a, b) =>
          (order[a.status] ?? 3) - (order[b.status] ?? 3) ||
          String(a.repository).localeCompare(String(b.repository)),
      );
      rows.replaceChildren(
        ...(sorted.length
          ? sorted.slice(0, 2000).map(resultRow)
          : [emptyRow('No repository branches matched this selection.')]),
      );
      if (sorted.length > 2000)
        rows.append(
          emptyRow(
            `Showing 2,000 of ${sorted.length} rows. Download the collection summary for every branch.`,
          ),
        );
    } else if (job.recent?.length) {
      rows.replaceChildren(...[...job.recent].reverse().slice(0, 200).map(resultRow));
    } else
      rows.replaceChildren(
        emptyRow(
          job.status === 'running' ? 'Planning targets…' : job.error || job.note || 'No results.',
        ),
      );
    const done = job.status === 'completed';
    $('twoshell-download-json').disabled = !done;
    $('twoshell-download-md').disabled = !(done && report?.previewUrl);
  }
  function emptyRow(message) {
    const row = node('tr');
    const cell = node('td', message, 'subtle');
    cell.colSpan = 5;
    row.append(cell);
    return row;
  }
  function resultRow(result) {
    // Only a status the server sends (STATUS_LABEL's own keys) names a class.
    const known = Object.hasOwn(STATUS_LABEL, result.status);
    const row = node('tr', undefined, `two-shell-row${known ? ` status-${result.status}` : ''}`);
    const repo =
      [result.project, result.repository].filter(Boolean).join(' / ') || result.repository || '—';
    const detail =
      result.status === 'error'
        ? result.error || 'Could not be read'
        : result.commit
          ? `@ ${String(result.commit).slice(0, 12)}`
          : '—';
    const providerName =
      { ...PROVIDER_NAMES, 'bitbucket-server': 'Bitbucket DC' }[result.provider] || result.provider;
    row.append(
      node('td', `${providerName} · ${repo}`),
      node('td', result.branch || '—'),
      node('td', STATUS_LABEL[result.status] || result.status),
      node('td', result.files === undefined ? '—' : String(result.files)),
      node('td', detail),
    );
    return row;
  }

  const scanUrl = () => `/api/detect-xshell/scans/${encodeURIComponent(state.scanId)}`;
  /** Shows one poll answer; true while the scan is still running. */
  function showJob(job) {
    renderJob(job);
    if (job.status === 'running') {
      status(
        job.phase === 'analysing'
          ? `${PHASE_LABEL.analysing} the files from ${job.summary?.collected ?? '…'} repository branches.`
          : `${PHASE_LABEL.collecting}… ${job.progress.done} of ${job.progress.total || '…'} repository branches.`,
        'busy',
      );
      return true;
    }
    if (job.status === 'completed') {
      const report = job.reports?.[0];
      const gaps = job.summary?.errors
        ? ` ${job.summary.errors} branch${job.summary.errors === 1 ? '' : 'es'} could not be read; the report lists them as coverage gaps.`
        : '';
      if (!report)
        status(job.note || 'Nothing was sent to the model.', job.summary?.errors ? 'error' : '');
      else
        status(
          report.findingCount
            ? `The model's report has ${report.findingCount} finding${report.findingCount === 1 ? '' : 's'}${report.topSeverity ? `, highest ${report.topSeverity}` : ''}. Open the report for upgrade paths.${gaps}`
            : `The model's report has no findings. Open it to check its coverage notes.${gaps}`,
          report.findingCount || gaps ? 'error' : '',
        );
    } else status(job.error || `Review ${job.status}.`, 'error');
    return false;
  }
  // One poll at a time: the next one leaves 1.5 s after each answer while the scan runs.
  const jobPoller = window.ThreatlintPollerPager.createPoller({
    request: () => request(scanUrl()),
    onResult: job => (showJob(job) ? 1500 : null),
    onError(error) {
      status(error.message, 'error');
      return null;
    },
    onSettle: () => {
      if (!jobPoller.active) controls();
    },
  });
  /** A finished scan shown when the view opens is read once, not polled. */
  async function pollOnce() {
    try {
      if (!showJob(await request(scanUrl()))) controls();
    } catch (error) {
      status(error.message, 'error');
      controls();
    }
  }

  async function start(event) {
    event.preventDefault();
    if ($('twoshell-start').disabled) return;
    try {
      status('Starting the scan…', 'busy');
      const { id } = await request('/api/detect-xshell/scans', {
        ...selection(),
        ...window.ThreatlintProfile?.startsFor?.(),
      });
      state.scanId = id;
      jobPoller.start(0);
      controls();
    } catch (error) {
      status(error.message, 'error');
      controls();
    }
  }

  async function downloadSummary() {
    if (!state.scanId) return;
    try {
      const body = await request(
        `/api/detect-xshell/scans/${encodeURIComponent(state.scanId)}/report?format=json`,
        undefined,
        { text: true },
      );
      const url = URL.createObjectURL(new Blob([body], { type: 'application/json' }));
      const link = node('a');
      link.href = url;
      link.download = `xshell-collection-${state.scanId}.json`;
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (error) {
      status(error.message, 'error');
    }
  }
  function openReport() {
    const report = state.job?.reports?.[0];
    if (!report?.previewUrl) return;
    document.dispatchEvent(
      new CustomEvent('threatlint:open-report', {
        detail: { sessionId: state.job.sessionId, previewUrl: report.previewUrl },
      }),
    );
  }

  async function resume() {
    try {
      const jobs = await request('/api/detect-xshell/scans');
      const latest = Array.isArray(jobs) ? jobs[0] : null;
      if (!latest || state.scanId) return;
      state.scanId = latest.id;
      if (latest.status === 'running') jobPoller.start(0);
      else await pollOnce();
    } catch {
      /* No retained scans yet. */
    }
  }

  function init() {
    if (!$('view-twoshell')) return;
    $('twoshell-form').addEventListener('submit', start);
    $('twoshell-refresh').addEventListener('click', () => void loadSources());
    $('twoshell-all-sources').addEventListener('change', event => {
      for (const input of document.querySelectorAll('#twoshell-sources input[type=checkbox]'))
        input.checked = event.target.checked;
      for (const source of state.sources) setTicked(source, event.target.checked);
      renderPickerSources();
      controls();
    });
    for (const input of document.querySelectorAll('input[name="twoshell-repo-scope"]'))
      input.addEventListener('change', () => {
        controls();
        if (!$('twoshell-picker').hidden) void loadRepositories(true);
      });
    for (const input of document.querySelectorAll('input[name="twoshell-branch-scope"]'))
      input.addEventListener('change', controls);
    $('twoshell-branch-list').addEventListener('input', controls);
    $('twoshell-picker-source').addEventListener('change', () => void loadRepositories(true));
    $('twoshell-search-button').addEventListener('click', () => {
      state.search = $('twoshell-search').value.trim();
      void loadRepositories(true);
    });
    $('twoshell-search').addEventListener('keydown', event => {
      if (event.key === 'Enter') {
        event.preventDefault();
        state.search = event.target.value.trim();
        void loadRepositories(true);
      }
    });
    $('twoshell-more').addEventListener('click', () => {
      if (repositoryPager.hasMore) void loadRepositories(false);
    });
    $('twoshell-cancel').addEventListener('click', async () => {
      if (!state.scanId) return;
      try {
        await request(`/api/detect-xshell/scans/${encodeURIComponent(state.scanId)}/cancel`, {});
        status('Cancelling…', 'busy');
      } catch (error) {
        status(error.message, 'error');
      }
    });
    $('twoshell-download-json').addEventListener('click', () => void downloadSummary());
    $('twoshell-download-md').addEventListener('click', openReport);
    document.addEventListener('threatlint:context', event => {
      state.context = event.detail;
      controls();
    });
    document.dispatchEvent(new CustomEvent('threatlint:request-context'));
    document.addEventListener('threatlint:view', event => {
      if (event.detail.view === 'twoshell') {
        void loadSources();
        void resume();
      }
    });
    // The desktop asked no source while nobody was signed in (shared-library.js), and an organization's
    // sources were disconnected at the sign-out.
    document.addEventListener('threatlint:signed-in', () => {
      if (!$('view-twoshell').hidden) void loadSources();
    });
    if (location.hash === '#twoshell') {
      void loadSources();
      void resume();
    }
    controls();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

'use strict';

// The Workbench shell's custom workflows: the "Build a custom workflow" card, the dialog that
// names a workflow and chooses its specialists and its repositories and branches, and a card per
// saved workflow with Edit and Delete. Workflows are kept in the profile's storage under
// threatlint.custom-workflows.v1 as { version: 1, workflows: [...] }. Delete is soft: it sets
// deletedAt and hides the workflow, and the record stays. A stored record this build cannot read
// is kept as it is and never shown. app.js creates it with env and the shell names it needs.
(createCustomWorkflows => {
  window.ThreatlintWorkbenchCustomWorkflows = Object.freeze({ createCustomWorkflows });
})(function createCustomWorkflows(env, shell) {
  const { el } = env.window.ThreatlintKernel;
  const { document } = env;
  const {
    $,
    state,
    button,
    toast,
    preferencesStorage,
    choosePipeline,
    setTargets,
    renderPresets,
    canonicalAgentId,
    MAX_TARGETS,
  } = shell;
  const KEY = 'threatlint.custom-workflows.v1',
    VERSION = 1,
    MAX_NAME = 80,
    MAX_AGENTS = 64,
    MAX_WORKFLOWS = 50;
  const ID = /^[A-Za-z0-9_-]{1,64}$/,
    AGENT = /^[a-z0-9-]{1,80}$/,
    CONTROL = /[\u0000-\u001f\u007f]/;
  /** Characters as a reader counts them (grapheme clusters where the page can split them). */
  function visibleLength(text) {
    if (typeof Intl === 'object' && typeof Intl.Segmenter === 'function')
      return [...new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(text)].length;
    return [...text].length;
  }
  const time = value => typeof value === 'string' && !Number.isNaN(Date.parse(value));
  const strings = (value, max, pattern) =>
    Array.isArray(value) &&
    value.length <= max &&
    value.every(item => typeof item === 'string' && pattern.test(item)) &&
    new Set(value).size === value.length;
  /**
   * The specialists with a retired agent id read as the current one (once, if both are named). A
   * card can be drawn before /api/config names the retired ids, so a workflow is mapped again when
   * it is used. The stored record changes only when the workflow is saved.
   */
  const currentAgents = agents => [...new Set(agents.map(canonicalAgentId))];
  /** A stored record as a workflow, or null when this build cannot read it. */
  function workflowFrom(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    const { id, name, agents, targets, createdAt, updatedAt, deletedAt = null } = value;
    if (typeof id !== 'string' || !ID.test(id)) return null;
    if (typeof name !== 'string' || !name.trim() || CONTROL.test(name)) return null;
    if (visibleLength(name.trim()) > MAX_NAME) return null;
    if (!strings(agents, MAX_AGENTS, AGENT) || !agents.length) return null;
    if (!strings(targets, MAX_TARGETS, /^[^\u0000-\u001f]{1,200}$/)) return null;
    if (!time(createdAt) || !time(updatedAt) || !(deletedAt === null || time(deletedAt)))
      return null;
    return {
      id,
      name: name.trim(),
      agents: currentAgents(agents),
      targets: [...targets],
      createdAt,
      updatedAt,
      deletedAt,
    };
  }
  /**
   * { workflows, kept, writable }: the readable workflows, the records kept verbatim (unreadable
   * or a repeated id) and whether saving may write the key. Storage that is not JSON, or not this
   * shape, reads as empty and is replaced on save; another version is never overwritten.
   */
  function read() {
    let data = null;
    try {
      data = JSON.parse(preferencesStorage.getItem(KEY) || 'null');
    } catch {
      return { workflows: [], kept: [], writable: true };
    }
    if (!data || typeof data !== 'object' || Array.isArray(data))
      return { workflows: [], kept: [], writable: true };
    if (data.version !== VERSION)
      return { workflows: [], kept: [], writable: typeof data.version !== 'number' };
    if (!Array.isArray(data.workflows)) return { workflows: [], kept: [], writable: true };
    const workflows = [];
    const kept = [];
    for (const record of data.workflows) {
      const workflow = workflowFrom(record);
      if (workflow && !workflows.some(item => item.id === workflow.id)) workflows.push(workflow);
      else kept.push(record);
    }
    return { workflows, kept, writable: true };
  }
  /** Writes every workflow and kept record; false (with the reason shown) when it cannot. */
  function write({ workflows, kept }) {
    try {
      preferencesStorage.setItem(
        KEY,
        JSON.stringify({ version: VERSION, workflows: [...workflows, ...kept] }),
      );
      return true;
    } catch (error) {
      toast(`Custom workflows could not be saved in this browser profile: ${error.message}`, true);
      return false;
    }
  }
  const live = () => read().workflows.filter(workflow => !workflow.deletedAt);
  const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 'S'}`;
  const newId = () =>
    `cw-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10) || '0'}`;

  /** Selects the workflow's repositories and branches that still exist; false when that failed. */
  async function applyTargets(workflow) {
    const present = workflow.targets.filter(id => state.sessions.some(item => item.id === id));
    try {
      if (present.length) await setTargets(present);
      return true;
    } catch (error) {
      toast(error.message, true);
      return false;
    }
  }
  /**
   * Uses a saved workflow: its repositories and branches that still exist, then its specialists.
   * True when the workflow was applied; false (with the reason shown) when it was not.
   */
  async function useWorkflow(chosen) {
    if (state.running) return false;
    const workflow = { ...chosen, agents: currentAgents(chosen.agents) };
    const available = workflow.agents.filter(id => state.agents.some(agent => agent.id === id));
    if (!available.length) {
      toast(
        `None of the specialists in ${workflow.name} is available. Edit it to choose others.`,
        true,
      );
      return false;
    }
    if (!(await applyTargets(workflow))) return false;
    choosePipeline(available, `custom:${workflow.id}`);
    const missingTargets = workflow.targets.filter(
      id => !state.targets.some(target => target.id === id),
    ).length;
    const missingAgents = workflow.agents.length - available.length;
    const gaps = [
      missingTargets &&
        `${missingTargets} of its repositories and branches ${missingTargets === 1 ? 'is' : 'are'} no longer available`,
      missingAgents &&
        `${missingAgents} of its specialists ${missingAgents === 1 ? 'is' : 'are'} no longer available`,
    ].filter(Boolean);
    if (gaps.length)
      toast(`${workflow.name}: ${gaps.join('; ')}. Edit it to choose others.`, 'warning');
    return true;
  }

  /** The selected repositories and branches, as the dialog lists them. */
  function renderTargets() {
    const list = $('custom-workflow-targets');
    list.replaceChildren(
      ...state.targets.map(target => {
        const name = String(target.repoPath || target.id)
          .split(/[\\/]/)
          .filter(Boolean)
          .pop();
        const branch =
          typeof target.provenance?.branch === 'string' ? ` · ${target.provenance.branch}` : '';
        const item = el('li', '', `${name || target.id}${branch}`);
        item.title = target.repoPath || '';
        return item;
      }),
    );
    if (!state.targets.length)
      list.append(
        el('li', 'subtle', 'None selected. The workflow then reviews whatever is selected.'),
      );
    $('custom-workflow-target-count').textContent = `${state.targets.length} of ${MAX_TARGETS}`;
    $('custom-workflow-add-target').disabled = state.running || state.targets.length >= MAX_TARGETS;
  }
  /** The specialists, checked as the workflow (or, for a new one, the pipeline) has them. */
  function renderAgents(chosen) {
    $('custom-workflow-agent-range').textContent = state.agents.length
      ? `1 to ${Math.min(MAX_AGENTS, state.agents.length)}`
      : '';
    $('custom-workflow-agents').replaceChildren(
      ...state.agents.map(agent => {
        const label = el('label', 'checkbox-label');
        const input = el('input');
        input.type = 'checkbox';
        input.value = agent.id;
        input.checked = chosen.includes(agent.id);
        label.append(input, el('span', '', agent.label || agent.id));
        return label;
      }),
    );
  }
  function openDialog(workflow) {
    if (state.running) return;
    $('custom-workflow-id').value = workflow?.id || '';
    $('custom-workflow-title').textContent = workflow
      ? 'Edit custom workflow'
      : 'Build a custom workflow';
    $('custom-workflow-name').value = workflow?.name || '';
    $('custom-workflow-error').textContent = '';
    renderAgents(workflow ? workflow.agents : state.pipeline);
    renderTargets();
    if (!$('custom-workflow-dialog').open) $('custom-workflow-dialog').showModal();
    $('custom-workflow-name').focus();
  }
  /**
   * Opens the dialog on a saved workflow with its repositories and branches selected, so saving
   * keeps them. A workflow none of whose specialists is available still selects its targets; when
   * they cannot be selected the dialog stays closed rather than show another selection.
   */
  async function editWorkflow(chosen) {
    if (state.running) return;
    const workflow = { ...chosen, agents: currentAgents(chosen.agents) };
    const usable = workflow.agents.some(id => state.agents.some(agent => agent.id === id));
    const applied = usable ? await useWorkflow(workflow) : await applyTargets(workflow);
    if (applied) openDialog(workflow);
  }
  function deleteWorkflow(workflow) {
    if (state.running) return;
    if (
      !env.confirm(
        `Delete the custom workflow ${workflow.name}? It is hidden from your workflows; its saved record is kept.`,
      )
    )
      return;
    const stored = read();
    const record = stored.workflows.find(item => item.id === workflow.id && !item.deletedAt);
    if (!stored.writable || !record) {
      toast('This custom workflow could not be deleted. Reload the page and try again.', true);
      return;
    }
    const now = new Date().toISOString();
    record.deletedAt = now;
    record.updatedAt = now;
    if (!write(stored)) return;
    if (state.preset === `custom:${workflow.id}`) state.preset = '';
    renderPresets();
    toast(`${workflow.name} deleted.`);
  }
  /** The dialog's refusal, or null: the trimmed name, and 1 to every registered specialist. */
  function problem(name, agents, others) {
    if (!name) return 'Name this workflow.';
    if (CONTROL.test(name)) return 'Use a name without control characters.';
    if (visibleLength(name) > MAX_NAME) return `Use a name of up to ${MAX_NAME} characters.`;
    if (others.some(item => item.name.toLowerCase() === name.toLowerCase()))
      return 'Another custom workflow has this name.';
    if (!agents.length) return 'Choose at least one specialist.';
    if (agents.length > Math.min(MAX_AGENTS, state.agents.length))
      return `Choose up to ${state.agents.length} specialists.`;
    return null;
  }
  function saveWorkflow(event) {
    event.preventDefault();
    if (state.running) return;
    const id = $('custom-workflow-id').value;
    const name = $('custom-workflow-name').value.trim();
    const checked = [...$('custom-workflow-agents').querySelectorAll('input')]
      .filter(input => input.checked)
      .map(input => input.value);
    const targets = state.targets.map(target => target.id).slice(0, MAX_TARGETS);
    const stored = read();
    const current = stored.workflows.filter(item => !item.deletedAt);
    // The pipeline order matters (sequential and upstream-evidence runs follow it): keep the
    // workflow's, or for a new one the pipeline's, order and add newly checked specialists after.
    const base = (id && current.find(item => item.id === id)?.agents) || state.pipeline;
    const agents = [
      ...base.filter(agent => checked.includes(agent)),
      ...checked.filter(agent => !base.includes(agent)),
    ];
    const refusal =
      (!stored.writable &&
        'Custom workflows in this profile were saved by a newer Threatlint and cannot be changed here.') ||
      problem(
        name,
        agents,
        current.filter(item => item.id !== id),
      ) ||
      (!id && current.length >= MAX_WORKFLOWS && `Keep up to ${MAX_WORKFLOWS} custom workflows.`);
    const record = id ? current.find(item => item.id === id) : null;
    const error = refusal || (id && !record && 'This custom workflow no longer exists.');
    if (error) {
      $('custom-workflow-error').textContent = error;
      return;
    }
    const now = new Date().toISOString();
    const saved = record || { id: newId(), createdAt: now, deletedAt: null };
    Object.assign(saved, { name, agents, targets, updatedAt: now });
    if (!record) stored.workflows.push(saved);
    if (!write(stored)) return;
    $('custom-workflow-dialog').close();
    choosePipeline(agents, `custom:${saved.id}`);
    toast(`${name} saved. Choose it under Start with a workflow to use it again.`);
  }

  /** The builder card, then a card per saved workflow, for #workflow-presets. */
  function customWorkflowCards() {
    const build = button('', 'workflow-card custom-workflow-new', () => openDialog(null));
    build.disabled = state.running;
    const top = el('div', 'workflow-top');
    top.append(el('span', 'workflow-icon', '＋'), el('span', 'workflow-arrow', '↗'));
    const meta = el('div', 'workflow-meta');
    meta.append(
      el('span', '', state.agents.length ? `UP TO ${state.agents.length} AGENTS` : 'ANY AGENTS'),
      el('b', '', 'YOUR PLAYBOOK'),
    );
    build.append(
      top,
      el('h3', '', 'Build a custom workflow'),
      el(
        'p',
        '',
        'Choose any specialists and the repositories and branches they review, and save it to your profile.',
      ),
      meta,
    );
    return [
      build,
      ...live().map(workflow => {
        const selected = state.preset === `custom:${workflow.id}`;
        const card = el(
          'article',
          `workflow-card custom-workflow-card${selected ? ' selected' : ''}`,
        );
        card.dataset.workflowId = workflow.id;
        const choose = button('', 'custom-workflow-choose', () => {
          void useWorkflow(workflow);
        });
        const head = el('div', 'workflow-top');
        head.append(el('span', 'workflow-icon', '◇'), el('span', 'workflow-arrow', '↗'));
        choose.append(
          head,
          el('h3', '', workflow.name),
          el(
            'p',
            '',
            workflow.agents
              .map(id => state.agents.find(agent => agent.id === id)?.label || id)
              .join(', '),
          ),
        );
        const actions = el('div', 'custom-workflow-actions');
        const edit = button(
          'Edit',
          'text-button',
          () => {
            void editWorkflow(workflow);
          },
          `Edit ${workflow.name}`,
        );
        const remove = button(
          'Delete',
          'text-button',
          () => deleteWorkflow(workflow),
          `Delete ${workflow.name}`,
        );
        const footer = el('div', 'workflow-meta');
        footer.append(
          el(
            'span',
            '',
            `${plural(workflow.agents.length, 'AGENT')} · ${plural(workflow.targets.length, 'TARGET')}`,
          ),
          actions,
        );
        actions.append(edit, remove);
        for (const control of [choose, edit, remove]) control.disabled = state.running;
        card.append(choose, footer);
        return card;
      }),
    ];
  }
  /** The dialog's form and its repository button; the target list follows the shell's context. */
  function wireCustomWorkflows() {
    $('custom-workflow-form').addEventListener('submit', saveWorkflow);
    $('custom-workflow-add-target').addEventListener('click', () =>
      document.dispatchEvent(
        new CustomEvent('threatlint:choose-repository', { detail: { add: true } }),
      ),
    );
    document.addEventListener('threatlint:context', () => {
      if ($('custom-workflow-dialog').open) renderTargets();
    });
  }

  return { customWorkflowCards, wireCustomWorkflows };
});

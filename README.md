<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/banner.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/media/banner-light.svg">
    <img src="docs/media/banner.svg" alt="Threatlint: evidence-led security reviews where developers work" width="100%">
  </picture>
</p>

<p align="center">
  <img alt="26 specialists" src="https://img.shields.io/badge/specialists-26-8ce5c7?style=flat-square">
  <img alt="30 focused skills" src="https://img.shields.io/badge/skills-30-8ce5c7?style=flat-square">
  <img alt="Cloud or local models" src="https://img.shields.io/badge/models-cloud%20or%20local-8ce5c7?style=flat-square">
  <img alt="MIT license" src="https://img.shields.io/badge/license-MIT-0284C7?style=flat-square">
</p>

# Threatlint

## Security should help you ship, not hand you another unread report

A scanner can give you hundreds of findings. Your next decision is smaller:
**Which one matters, why is it reachable, and what should we do about it?**

Threatlint brings evidence-led security reviewers into your editor, pull request,
terminal, and Workbench. It connects a finding to inspected code, explains the
attacker path, and proposes a fix and a regression assertion.

**Find. Explain. Act.** Less time translating security output into engineering work.
More time making the next change with a clear reason.

Workbench also supports [centralized findings management](docs/integrations.md) in Jira Cloud,
Azure Boards, and GitHub Issues, with multiple organization connections and basic role controls.

### Security platform foundation

The Workbench now connects **scan → understand → fix → measure**. Guided mode provides a
starting path for developers who want help with their code; Advanced mode exposes scoped
parallel workers, independent provider challenge and evidence-backed exploit chains.

- **Security scanner:** local SAST/secret patterns, selected IaC checks and dependency hygiene,
  with optional installed Semgrep and Trivy engines. Coverage and missing engines stay visible.
- **Non-deterministic code scanning:** `threatlint code-scan` has a model read your source for
  flaws that rules miss and adds the findings whose quoted code checks out to your existing
  scanners' results, as merged JSON or SARIF. Results vary between runs, so it adds to
  deterministic scanners rather than replacing them.
- **Reviewed fixes:** inspect a supported change, apply it to the bound source snapshot and
  rescan. Explicit policies cover exact Python debug settings, recognized unsafe YAML loaders
  and disabled requests TLS verification. Other fixes remain recommendations; application tests still need to run.
- **Connected risk:** view findings by repository, branch and revision, review causal attack
  paths, and track verified improvement. Component counts never automatically inflate severity.
- **Independent perspectives:** opt into two or three providers, one challenge round and a
  consolidated report with disagreements retained. More model votes are not proof.
- **Bounded parallel work:** control workers and model-run budgets in Workbench reviews,
  scanner-review/import batches and explicit independent CLI source scopes.

ServiceNow chain export and private developer coaching are explicitly **offline preview
stubs**. This is a foundation for local testing, not a claim of complete scanner coverage.
Read [what changed, benefits and limits](docs/security-platform.md) and
[validation evidence](docs/platform-validation.md) and the
[original-request audit](docs/request-completion.md) for scope and validation details.

### What a useful answer looks like

An illustrative finding, not a result from your repository:

> **CR-001 · HIGH · `api/customers.py:42`**
>
> **Why it matters:** a request-controlled ID is concatenated into a SQL query.
>
> **Next action:** bind the ID as a query parameter.
>
> **Acceptance check:** submit a synthetic injection-shaped ID and assert that it
> cannot change query structure or return another customer's data. **NOT RUN.**

That is the handoff: a location, an explanation, a proposed change, and a way to
check it. Missing evidence stays an explicit unknown—not a confident-sounding guess.

## Try the workflow that fits your day

### Start in your editor

From this checkout, install the CLI and add instructions/hooks to your target repository:

```bash
python3 -m pip install -e .
cd /path/to/your-repository
threatlint ide install
threatlint guard . --fail-on medium
```

The offline guard reports known-insecure patterns with file/line locations and
secure alternatives. Review matches rather than treating them as automatic
vulnerabilities. Exit `1` means a finding met your threshold; a clean result is
not a security approval.

**Next:** [IDE setup and guard behavior](docs/ide.md).

### Add a model to the scanners you already run

Threatlint can scan code non-deterministically. Semgrep, Trivy, SonarQube and the built-in
scanner give the same matches for the same code every time. A model reads the code instead:
it can follow data across files and catch missing authorization or business-logic flaws that no
rule describes. It can also miss them on the next run. Use it to add to your scanners, not to
replace them.

```bash
threatlint security-scanner scan --repo . --engine semgrep > ../scan.json
threatlint code-scan --repo . --provider claude-code --merge ../scan.json --output ../combined.json
threatlint code-scan --provider claude --passes 3 --sarif threatlint-ai.sarif   # for GitHub code scanning
```

Each reported finding must quote code that exists in the file it names, or it is dropped. Merged
results show which model findings another scanner also reported. `--passes` records how many
independent runs found each flaw.

> **Works better with security-cleared models.** General-purpose models sometimes decline or water
> down vulnerability analysis of real code. Code scanning works better if you have Anthropic's
> **Cyber Verification Program (CVP)**, OpenAI's **Daybreak**, or are using an **ablated local
> model** (refusals removed) through LM Studio. See [model access](docs/code-scanning.md#model-access).

**Next:** [Scan code with a model](docs/code-scanning.md).

### Use MCP or automate from a script

Threatlint's MCP server works without opening the Workbench UI. Connect an MCP client,
open a local workspace or check out a connected repository, run scans and background
specialist reviews, review findings, and export reports. Use the client's own model with
Threatlint's specialist prompts and repository tools, or select a configured provider.

```bash
python -m pip install -e .
npm --prefix web ci
node web/examples/mcp-client.cjs /absolute/path/to/repository /absolute/path/to/mcp-profile
```

The example runs the model-free baseline scanner in the requested profile. Read the
[MCP and headless workflow guide](docs/mcp.md) for stdio/HTTP client configuration,
tools, resources, prompts, polling, and artifact exports.

### Prefer a visual review?

For a hosted Workbench using Auth0 sign-in at `https://app.threatlint.dev`, see the
[web app deployment guide](docs/web-app.md). GitHub, Apple or approved
enterprise SSO identities receive an isolated runtime and persistent settings.
The guide covers Auth0 tenant configuration, Docker setup and environment
variables. The web app has no local password login.

From this checkout:

```bash
npm --prefix web ci
npm --prefix web start
```

Open the link `npm start` prints (it works once, within 10 minutes; press Enter there for a new one).
View the bundled sample report before configuring a
model, run **Test → Security scanner** without a model, or connect a provider and review a repository.
Claude supports your Claude Code login, an Anthropic API key, or an Amazon Bedrock API key.
Choose the method in Settings; see [credential setup](docs/setup.md#cloud-providers).

The desktop app uses the same Workbench:

```bash
npm --prefix web run desktop
```

It requires a sign-in to a team library, which you [set up first](docs/profiles.md#if-the-app-says-that-it-cannot-sign-in)
in a checkout; `npm --prefix web start` does not.

**Next:** [your first Workbench review](docs/workbench.md).

### Already using an AI coding assistant?

Run one installer from your target repository:

```bash
threatlint install --local -y            # Claude Code
threatlint install --copilot --local -y  # Copilot agents and complete skills
```

Then choose a specialist or, in Claude Code, run `/security-review`.
For Codex, local models, cloud providers, and client-specific setup, use the
[setup guide](docs/setup.md).

## From a code question to a team decision

| Your question | Start here | The useful outcome |
| --- | --- | --- |
| "Where should I start securing this code?" | Guided mode → Security scanner | Ranked findings, visible coverage, supported fixes and a rescan |
| "What are my scanners missing?" | `threatlint code-scan` | Model-reported, quote-checked findings added to your scanner results, with pass agreement |
| "Could these findings combine?" | Repository risk → reviewed chain | A causal path with final impact, difficulty, evidence and preserved individual decisions |
| "Are we improving?" | Metrics → repository progress | Historical observations, verified remediation and coverage context |
| "What can go wrong in this feature?" | Threat model (optionally with design diagrams, data-flow/architecture diagrams, specs, and source as inputs) | Assets, trust boundaries, attack paths, priorities, and design-drift notes |
| "Did this change weaken a control?" | Security code review | Source-backed findings and a merge recommendation |
| "Is this scanner result actionable?" | False-positive review (AVITs, SCTASKs, ISSTs) or Triage a scan report (PDF, supported XML or JSON) | Disposition, missing evidence, proposed fixes, acceptance criteria |
| "Can one role see another role's data?" | Authorized runtime workflow | Identity-aware observations to correlate with source |
| "Was the root cause fixed?" | Fix verification | A remediation verdict, residual paths, and validation gaps |
| "Where should the portfolio focus?" | Sidekick | Loadouts, vReports, ownership, trends, and action history |

Pick a [specialist by outcome](docs/agents.md). The 26 agents receive shared
evidence/reporting workflows plus domain-specific skills, with explicit inputs, outputs,
and boundaries for each assignment. Read the [agentic-workflow learning path](docs/learning.md)
for a practical introduction using race-engineering metaphors.

## One workflow, several places to use it

- **While writing:** instructions for AI assistants, deterministic guard checks,
  and a VS Code extension.
- **Before merge:** Workbench playbooks, branch/diff review, and warn-first CI
  templates. Adopt blocking gates deliberately.
- **In the PR:** findings and `/threatlint` conversations where configured.
- **During triage:** ServiceNow AVITs, ADO work items, Jira tickets, GitHub issues, Semgrep/Trivy/SARIF reports, DefectDojo (findings management), SonarQube (scanning), and [community integrations](docs/integrations/README.md).
- **Across the team:** redacted report exports, dashboards, and a Teams bot for
  supplied evidence.

### See the experience

[![Threatlint overview](docs/media/overview.gif)](web/public/media/overview.mp4)

[Watch the narrated overview](web/public/media/overview.mp4) ·
[First review](web/public/media/first-review.mp4) ·
[Authenticated runtime workflow](web/public/media/runtime-scan.mp4)

The demonstrations use local fixtures and synthetic examples, not results from your repository.
They are existing recordings and may differ from the latest controls. More videos are available
in the Workbench under **Learn & videos**; [media provenance and capture instructions](docs/media/README.md)
explain how to refresh them from the real app.
The existing voiceovers are synthetic; the [human narration workflow](docs/narration.md)
provides scripts and recording guidance for their replacement.

## Learn the system, not just the buttons

Start with the [guided learning path](docs/learning.md): inspect a synthetic report, choose a
specialist, connect source and design evidence, understand the model/tool loop, and plan safe
parallel work. Each lesson has a small exercise and an observable checkpoint.

For a threat model, choose **Model a system**, use **Select repo / branch**, and add architecture
notes, specifications, or diagrams with **Add supporting docs**. The review compares design
intent against the selected source. See the [step-by-step walkthrough](docs/workbench.md#model-a-system-from-source-and-design).

The current browser captures use a disposable synthetic repository and model/source adapters;
they are interface demonstrations, not results from production code.

![Security scanner showing ranked findings and explicit coverage](docs/media/security-scanner.png)

<details><summary>Explore the current review and remediation interface</summary>

![Review a supported change before applying and rescanning](docs/media/security-fix-review.png)
![Select a repository branch for a threat model](docs/media/threat-model-source.png)
![Provide source, supporting documents and review context](docs/media/threat-model-setup.png)
![Advanced scoped workers and independent provider controls](docs/media/parallel-provider-controls.png)
![Repository-wide finding history and revision-aware review](docs/media/repository-risk.png)
![An explicitly reviewed synthetic chain with complexity and priority rationale](docs/media/synthetic-composite-evidence.png)
![Repository evidence history on the Metrics page](docs/media/repository-progress.png)

</details>

<p align="center"><img src="docs/media/architecture.svg" alt="Threatlint architecture: shared specialist contracts, separate execution runtimes, advisory reports, and separately authorized operational workflows" width="100%"></p>

The [architecture guide](docs/architecture.md) links each boundary to implementation and explains
where evidence travels. Shared instructions are not a shared sandbox; a report-format check
is not independent verification of a vulnerability.

## Clear boundaries build trust

**Analysis agents propose; operational workflows can act.**

- Analysis is read-only with respect to repository source. Reports include
  inspected evidence, assumptions, and validation status.
- Proposed fixes and tests are not automatically applied or executed.
- Runtime work requires an authorized target and appropriate session state.
  SSO/MFA may require a manual handoff; do not bypass authentication.
- Resolution, closure, rule publishing, comments, issues, and optional auto-fix
  are separate write-capable workflows. Read their scope and controls before use.
- Cloud providers receive the source/evidence sent to them. Local-model options
  avoid a cloud model provider, but integrations may still contact their services.
- A model review, a clean guard result, and a compliance mapping are not security
  certification or proof of exploitability.

Use the [report guide](docs/reports.md) to turn findings into an accountable
engineering handoff without overstating what was verified.

## Go straight to the next task

| Task | Guide |
| --- | --- |
| Install for Claude, Copilot, Codex, or terminal use | [Setup](docs/setup.md) |
| Review code visually or inspect authorized runtime evidence | [Workbench](docs/workbench.md) |
| Add non-deterministic, model-driven findings to your existing scanners | [Code scanning](docs/code-scanning.md) |
| Collect an SBOM (CycloneDX or SPDX) or an AIBOM of models, AI services and MCP servers, stored in any folder | [SBOM and AIBOM](docs/bom.md) |
| Choose one of the 26 specialists | [Agent guide](docs/agents.md) |
| Learn AI, agentic workflows, parallelism, and AppSec through practical exercises | [Learning path](docs/learning.md) |
| See the architecture, data flows, and every agent and skill on one page | [Architecture](docs/architecture.md) |
| Add instructions, guard hooks, or the VS Code extension | [IDE guide](docs/ide.md) |
| Start warn-first reviews in GitHub or Azure Pipelines | [CI templates](docs/ci-templates.md) |
| Configure this repository's GitHub workflows | [GitHub Actions](docs/github-actions.md) |
| Connect a GitHub App | [GitHub authentication](docs/github-app.md) |
| Triage ServiceNow findings and resolve results | [ServiceNow AVR integration](docs/avit-integration.md) |
| Manage queues and validate a handler with a canary | [AVIT orchestrator](docs/avit-orchestrator.md) |
| Bring portfolio data into a vReport | [Sidekick](docs/sidekick.md) |
| Review findings from a findings platform or scanning tool | [Integrations](docs/integrations/README.md): [DefectDojo](docs/integrations/defectdojo.md) (findings management) · [SonarQube](docs/integrations/sonarqube.md) (scanning) |
| Add your own integration | [Writing an integration](docs/integrations/authoring.md) |
| Attack a running build in an isolated sandbox | [Runtime red team](docs/runtime-redteam.md) |
| Gate a repo through SAST then DAST/MAST with fail-fast disqualification | [Assurance gate](docs/assurance.md) |
| Read trends from reports and synced ServiceNow, DefectDojo, Jira, ADO Boards, or GitHub findings | [Dashboards](docs/dashboards.md) |
| Export a report or fix missing Word output | [Reports](docs/reports.md) |
| Discuss supplied evidence in Teams | [Teams](docs/teams.md) |
| Test, extend, or understand the Python modules | [Development](docs/development.md) |

## Models

Use an explicit model when a task needs one. Otherwise, each provider follows its
configured defaults. Claude security-analysis and general-assistance policy,
environment overrides, and file settings are documented in
[model configuration](docs/setup.md#models).

## Start with one change

Choose a repository you know. Review one change or triage one finding. Ask for the
evidence, the next action, and the acceptance check. Judge the result on whether
it makes that engineering decision easier—not on how long the report is.

**Ready?** [Set up your preferred workflow](docs/setup.md), or
[open the Workbench guide](docs/workbench.md).

---

[MIT license](LICENSE) · [Contributing and source design](docs/development.md)

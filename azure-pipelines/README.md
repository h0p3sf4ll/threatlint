# Threatlint for Azure Pipelines

See security findings before making them a build requirement. Start with one
analysis agent in **warn** mode, download its report, and triage the evidence.
Comments, work items, blocking, and source fixes are separate choices.

## Generic templates (recommended)

| Template | Use it to… |
| --- | --- |
| [`templates/threatlint-job.yml`](templates/threatlint-job.yml) | Create one job per agent, including both repository checkouts |
| [`templates/threatlint-steps.yml`](templates/threatlint-steps.yml) | Run one agent inside an existing job with your own checkout paths |

These templates publish reports and propose fixes; they do not commit or push
source changes. See the [full parameter reference](../docs/ci-templates.md#azure-pipelines)
and [complete caller example](../docs/examples/azure-caller.yml).

## Quick start

1. Create a GitHub service connection that can read Threatlint.
2. Add `ANTHROPIC_API_KEY` as a **secret** pipeline variable.
3. Add this to your host pipeline, replacing the resource ref and connection:

```yaml
resources:
  repositories:
    - repository: threatlint
      type: github
      name: Threatlint/threatlint
      ref: <reviewed-commit-sha>
      endpoint: <your-github-service-connection>

jobs:
  - template: azure-pipelines/templates/threatlint-job.yml@threatlint
    parameters:
      agents: [appsec-code-reviewer]
      anthropicApiKey: $(ANTHROPIC_API_KEY)
      gateMode: warn
      commentOnPr: false
      uploadSarif: false
```

The job checks out your source at `$(Pipeline.Workspace)/s/source` and Threatlint
at `$(Pipeline.Workspace)/s/.threatlint`. Download the Markdown pipeline artifact
after the run. Configure your host's triggers/build-validation policy for the
repository provider; importing a template does not enable PR validation.

## Gating

The generic templates default to `failOnSeverity: high` and `gateMode: warn`.
A HIGH/PLAUSIBLE finding warns and marks the gate **SucceededWithIssues**; it does
not fail it. THEORETICAL findings remain report-only. Setup/provider errors can
still fail a warn-mode job.

After triaging results, set `gateMode: fail` and make the job required by branch
policy to block on qualifying findings. `failOnSeverity: none` disables the gate.
The generic gate warns when there is no readable report (missing, empty, or not UTF-8 text) in warn
mode and fails in fail mode;
a passing gate is not proof of complete coverage.

## Opt into publication

- **PR comments:** set `commentOnPr: true` and grant the project's build service
  **Contribute to pull requests**. Comments use `System.AccessToken` and only
  support Azure Repos PR builds.
- **SARIF:** set `uploadSarif: true` to publish `CodeAnalysisLogs`; viewing it
  needs an appropriate SARIF viewer or Advanced Security configuration.
- **GitHub Models:** set `provider: github-models` and pass a GitHub credential
  as `githubToken`. `System.AccessToken` is an Azure DevOps token, not a GitHub token.

Comments and SARIF default to **true** in the generic templates; the starter
explicitly turns them off.

## Existing per-agent templates

Files such as [`pr-review.yml`](pr-review.yml) remain available for existing callers.
Their parameters differ from the generic templates:

| Per-agent parameter | Default | Generic equivalent / purpose |
| --- | --- | --- |
| `gateSeverity` | `CRITICAL` | `failOnSeverity` defaults to `high`; per-agent empty string disables gating |
| `gateMode` | `warn` | Same warn/fail choice |
| `createWorkItems` | `false` | Not supported: `true` only logs a warning that no work items were created |
| `minIssueSeverity` | `HIGH` | Work-item threshold, independent of gating |
| `githubToken` | empty | As in the generic templates; pass a GitHub credential for GitHub Models. It defaulted to `$(System.AccessToken)`, which sent the Azure DevOps job token to GitHub Models |
| `threatlintRepository` | `threatlint` | The alias of the Threatlint repository resource the job checks out |

Analysis templates accept `provider` (`claude`, `openai`, `github-models`),
`model`, and provider credentials (`anthropicApiKey`, `openaiApiKey`, `githubToken`).
Check the chosen YAML for its additional inputs; these are not auto-fix parameters.

`pr-review.yml` reviews the pull request's own changes with either provider. On
the merge commit an Azure PR build checks out, the diff starts at the commit's
first parent (the target branch as merged); on a build that is no merge, at the
merge base with `origin/<target branch>`; otherwise at the previous commit.

`api-security.yml`, `auth-review.yml`, `cicd-audit.yml`, `compliance-check.yml`,
`dependency-audit.yml`, `iac-review.yml`, `red-team.yml` and `secrets-scan.yml` share
their job through [`templates/internal-per-agent-job.yml`](templates/internal-per-agent-job.yml).
That template is **internal**: do not call it from your own pipelines, because its
parameters may change in any release. Call the per-agent file, or a generic template.

### The Threatlint repository resource

Each per-agent template checks out two repositories, as the generic job does:
your source at `$(Pipeline.Workspace)/s/source` and Threatlint at
`$(Pipeline.Workspace)/s/.threatlint` (`fetchDepth: 1`, no persisted credentials).
The helpers (`appsec_api.py`, `gate_report.py`, the SARIF converter) and
detect-xshell's package come from that pinned checkout, never from your
repository. The pipeline that uses a template must therefore declare the
resource, pinned to a reviewed commit:

```yaml
resources:
  repositories:
    - repository: threatlint            # or your alias, passed as threatlintRepository
      type: github
      name: Threatlint/threatlint
      ref: <reviewed-commit-sha>
      endpoint: <your-github-service-connection>

jobs:
  - template: azure-pipelines/pr-review.yml@threatlint
    parameters:
      anthropicApiKey: $(ANTHROPIC_API_KEY)
```

If the resource is missing, the first install step stops with
`Threatlint was not found at <path>. Check out the Threatlint repository resource
that the threatlintRepository parameter names (default: threatlint).`

Caller values reach the scripts through each step's environment, never pasted
into script text: `TL_MODEL` (the `model` parameter, which must match
`^[A-Za-z0-9._:/@-]{1,120}$` or the first step fails with "Invalid model name"),
`TL_TARGET` (red-team's `target`, threat-model's `target`, compliance-check's
`frameworks`), `TL_DEEP` (threat-model's `deep`) and `TL_FAIL_ON`
(detect-xshell's `failOn`). Job variables such as `TL_ROOT`, `REPORT_FILE` and
the gate settings are read-only, and the steps that run the model or print its
report may set no variables (`target: settableVariables: none`) and run in
restricted mode (`target: commands: restricted`), so a `##vso[task.setvariable]`
line in model or report text cannot move those variables, and Azure refuses
most other logging commands from those steps, such as artifact uploads. A
model step stops before calling the model unless the model name was accepted
(in detect-xshell the step itself checks the name). These limits apply to
logging commands only: they do not stop code that runs as the agent's user
from changing files that later steps read.

### Migrating from an earlier per-agent template

- **Resource alias.** The job checks out the resource named by
  `threatlintRepository` (default `threatlint`). If you imported Threatlint
  under another alias, pass it to every per-agent template, `chain-findings.yml`
  included, for example `threatlintRepository: tl`;
  otherwise Azure refuses the whole run when it is queued, because the job
  checks out a repository alias the pipeline does not declare.
- **GitHub Models credential.** `githubToken` no longer defaults to
  `$(System.AccessToken)`. A pipeline with `provider: github-models` must pass a
  GitHub credential as `githubToken`; without one the model step stops with
  `GH_TOKEN or GITHUB_TOKEN must be set for github-models provider.`
- **Pin the resource.** A resource with no `ref`, or a branch `ref`, follows
  that branch, so it picks up every Threatlint change as soon as it merges.
  Pin `ref` to a reviewed commit SHA.
- **Repository authorization.** The job now checks out a second repository.
  The first run may pause until someone authorizes the pipeline to use the
  resource (and, for an Azure Repos resource, the project's job-authorization
  scope must allow it).
- **Working directory.** Steps that read your repository run in
  `$(Pipeline.Workspace)/s/source`; the report, SARIF and gate steps read only
  the report and the Threatlint checkout. Scripts you copied from an older
  template that run `.github/scripts/...` from your checkout no longer match.
- **Work items.** `createWorkItems: true` never created work items (its writer
  script never existed); it now logs a warning and maps no token.

## PR conversations

Ask `/threatlint why is CR-002 high?` to discuss a report without applying a fix.
Setup requires an Incoming WebHook/service hook and PR-comment permission:
[chat setup and author restrictions](../docs/ci-templates.md#azure-devops) ·
[steps template](templates/threatlint-pr-chat.yml) ·
[caller example](../docs/examples/azure-pr-chat-caller.yml).

## Auto-fix

[`auto-fix.yml`](auto-fix.yml) is **write-enabled**: it saves the model response
to `CHANGES.md`, stages changes, commits and pushes a branch, and opens a PR.
The current template does not apply the response as source patches; a generated
PR is not proof of remediation. Review its inputs/credentials separately,
authorize writes explicitly, and require human review. Keep it out of the
minimal report-only setup.

Its `model` parameter is checked as in the per-agent pipelines: a name that does
not match `^[A-Za-z0-9._:/@-]{1,120}$` fails the first script step (Install
Anthropic SDK) with "Invalid model name", and the fix step does not start.

Its credential is scoped to the push:

- the checkout keeps no credentials (`persistCredentials: false`), so the job
  token is not in `.git/config` while the model step runs;
- only the push and pull-request steps map `System.AccessToken`. The push copies
  the fix branch into a fresh bare repository and pushes from there with no
  system, user or checkout configuration, no hooks (`--no-verify`,
  `core.hooksPath=/dev/null`), and the token as an extra header scoped to
  `http.<Build.Repository.Uri>.extraheader` through `GIT_CONFIG_COUNT`, which
  needs git 2.31 or later on the agent;
- the model's reply is written to `CHANGES.md` only; it is not printed to the
  log, and the fix step may set no pipeline variables;
- pushing and opening the PR need an Azure Repos repository
  (`Build.Repository.Provider` is `TfsGit`) and the build service's
  **Contribute** and **Contribute to pull requests** permissions. Any other
  provider, or a refused request (401, 404, 409), fails the step with an error
  saying why.

---
title: "Reusable CI templates"
description: "Add reusable Threatlint checks to GitHub Actions, Azure Pipelines, Bitbucket Pipelines, Jenkins or GitLab CI/CD."
---

# Reusable CI templates

:::info At a glance
- **What it's for:** Add Threatlint checks to GitHub Actions, Azure Pipelines, Bitbucket Pipelines, Jenkins or GitLab CI/CD with ready-made templates.
- **Who it's for:** Whoever maintains your build pipelines.
- **Before you start:** Permission to edit pipeline files and store secrets.
:::

Review evidence before blocking merges. Start with one agent in **warn** mode,
then opt into comments, Code Scanning, or blocking. These generic analysis
templates publish reports, not source commits.
[Auto-fix is separate](github-actions.md#auto-fix-is-a-separate-write-path).

| Platform | File | Kind | Use when |
| --- | --- | --- | --- |
| GitHub Actions | [`.github/workflows/threatlint-reusable.yml`](../.github/workflows/threatlint-reusable.yml) | Reusable workflow (`workflow_call`) | One matrix job per agent; accepts the workflow's fixed write-permission set |
| GitHub Actions | [`.github/actions/threatlint/action.yml`](../.github/actions/threatlint/action.yml) | Composite action | Control job permissions and embed one agent in a job |
| Azure Pipelines | [`azure-pipelines/templates/threatlint-job.yml`](../azure-pipelines/templates/threatlint-job.yml) | Job template | One job per agent, checkouts handled for you |
| Azure Pipelines | [`azure-pipelines/templates/threatlint-steps.yml`](../azure-pipelines/templates/threatlint-steps.yml) | Steps template | Embed Threatlint in an existing job |
| GitLab CI/CD | [`gitlab-ci/threatlint.gitlab-ci.yml`](../gitlab-ci/threatlint.gitlab-ci.yml) | Include template (`spec: inputs`) | One job per include in merge-request pipelines, with a Code Quality report |

Copy-ready callers: [GitHub](examples/github-caller.yml) · [Azure DevOps](examples/azure-caller.yml) · [GitLab](../gitlab-ci/gitlab-ci.example.yml).

To add another CI system to Threatlint itself, follow [Add a CI system](../CONTRIBUTING.md#add-a-ci-system).

## GitHub Actions

### 60-second setup

1. Add `OPENAI_API_KEY` under **Settings → Secrets and variables → Actions**.
2. Create `.github/workflows/security.yml`:

```yaml
name: Security
on:
  pull_request:
permissions:
  contents: read
jobs:
  threatlint:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: { fetch-depth: 0, persist-credentials: false }
      - uses: h0p3sf4ll/threatlint/.github/actions/threatlint@<full-commit-sha>
        with:
          provider: openai
          openai-api-key: ${{ secrets.OPENAI_API_KEY }}
          gate-mode: warn
          comment-on-pr: 'false'
          upload-sarif: 'false'
```

Replace `<full-commit-sha>` with a reviewed 40-character Threatlint commit SHA.
The default agent is `appsec-code-reviewer`, and the default threshold is `high`.
Download the Markdown artifact from the completed run. Warn mode keeps **findings**
from failing the severity gate; setup, authentication, and analysis errors can
still fail the job.

### Composite action inside your own job

Use the step above in an existing job. Outputs are `report-path`, `sarif-path`,
and `mode`. To use Claude instead, set `provider: claude`, pass
`anthropic-api-key`, and grant `id-token: write` for the Claude Code Action's
authentication flow. Review the [GitHub setup prerequisites](github-actions.md#before-enabling).

### Opt into publication and multiple agents

For the composite action, enable each feature deliberately:

| Feature | Input | Additional job permission |
| --- | --- | --- |
| PR summary comment | `comment-on-pr: 'true'` | `pull-requests: write` |
| GitHub Code Scanning | `upload-sarif: 'true'` | `security-events: write` |
| Claude provider | `provider: claude` + API secret | `id-token: write` |

A PR comment that cannot be posted (no token, or one without `pull-requests: write`) is a
warning, never a failed job, as on GitLab, Bitbucket and Azure. SARIF conversion reads the
report leniently and only warns when it cannot open it, so the gate alone decides the result.
Code Scanning must be available for the repository. Generic templates do **not**
create issues; use the [per-agent workflows](github-actions.md) for issue filing.

The reusable workflow creates one job per agent, but **currently declares all three
write permissions unconditionally**. Its caller must grant them even with publication
disabled. Choose the composite action for narrower permissions.

```yaml
jobs:
  threatlint:
    permissions:
      contents: read
      pull-requests: write
      security-events: write
      id-token: write
    uses: h0p3sf4ll/threatlint/.github/workflows/threatlint-reusable.yml@<full-commit-sha>
    with:
      agents: appsec-code-reviewer,appsec-secrets-scanner
      threatlint-ref: <full-commit-sha>
      gate-mode: warn
    secrets:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

Pin `uses:` and `threatlint-ref` to the **same SHA**. The second checkout, at
`.threatlint/`, supplies the action, scripts, and canonical agent/skill definitions.
`threatlint-ref` is required, and its first job refuses anything but a 40-character
lowercase commit SHA (`threatlint: threatlint-ref must be a reviewed 40-character commit
SHA`) before any job that holds your secrets starts, as the GitLab template does.

The check enforces an immutable 40-character commit SHA. It does not show that anyone
reviewed that commit. You still need to check that the SHA is on a protected branch or a
release tag of `threatlint-repository`, and that it equals the SHA on the `uses:` line. A
commit that exists only in a fork can be served through the parent repository. zizmor's
`impostor-commit` audit is one way to check.

**Breaking change.** `threatlint-ref` used to default to `main`, so a caller who pinned only
the `uses:` line still ran the action, scripts and agent definitions from a moving branch,
with its secrets. A caller that omits `threatlint-ref` now fails at start-up with GitHub's
missing-input error, and one that passes a branch or a tag fails in the first job. Set it
to the same reviewed commit SHA as the `uses:` line.

### Inputs

| Reusable workflow | Composite action | Default | Description |
| --- | --- | --- | --- |
| `agents` | `agent` | `appsec-code-reviewer` | Comma-separated agent IDs (workflow, max 20) or a single ID (action). Any agent in the [agent catalogue](agents.md). A retired ID (`appsec-fp-reviewer`) runs the agent that replaced it (`appsec-findings-reviewer`), and the report, SARIF, artifact and SARIF category are named after the new ID. |
| `provider` | `provider` | `claude` | `claude` (agentic, reads the repo) or `openai` (prompt-based). Legacy `github-models` input remains in some templates, but its inference service is retired. |
| `model` | `model` | provider default (`claude-opus-5-5` for `claude`) | Model override, e.g. `claude-opus-5-5` or `gpt-4o`. |
| `target` | `target` | `''` | Component, path, or objective; intended as analysis scope, not overriding instructions. |
| — | `findings-file` | `''` | SARIF/JSON/Markdown evidence for `appsec-findings-reviewer` and specialist agents. |
| — | `base` / `head` | PR base/head; push `before`/`GITHUB_SHA`; otherwise `HEAD~1`/`GITHUB_SHA` | Diff range; base falls back to `HEAD` if no parent exists. A value with a control character or whitespace, or starting with `-`, fails the step with an error annotation; every other ref name or revision is accepted. Pass only trusted refs or commit SHAs, never a pull request title, comment or other free text: shell metacharacters such as `;`, `&` and `$(` are valid in ref names, pass this check and reach the agent's prompt. |
| `fail-on-severity` | `fail-on-severity` | `high` | Gate threshold: `none`, `low`, `medium`, `high`, `critical`. |
| `gate-mode` | `gate-mode` | `warn` | `warn` annotates findings at or above the threshold and keeps the job green; `fail` fails the job. |
| `upload-sarif` | `upload-sarif` | `true` | Upload to GitHub Code Scanning (category `threatlint-<agent>`). |
| `comment-on-pr` | `comment-on-pr` | `true` | Post the executive summary on the pull request. |
| `python-version` | `python-version` | `3.12` | Python used by the bundled scripts. |
| `max-turns` | `max-turns` | `25` | Claude Code turn budget per agent. |
| `timeout-minutes` | — | `30` | Per-agent job timeout. |
| `runs-on` | — | `ubuntu-latest` | Runner label. |
| `threatlint-repository` / `threatlint-ref` | — | `InfoSec-Actions/threatlint` / required | Where to load Threatlint from (set the repository for forks/mirrors). `threatlint-ref` is a reviewed 40-character commit SHA, the same as the `uses:` line; anything else is refused before any job holds a secret. |

### Secrets and permissions

| Secret | Needed for |
| --- | --- |
| `ANTHROPIC_API_KEY` | `provider: claude` |
| `OPENAI_API_KEY` | `provider: openai` |

The reusable workflow skips fork PR analysis. For the composite, add the
same-repository guard shown in the quick start; it is not built into the action. With
`provider: claude`, the Claude action itself also skips a fork's pull request: there is no
review, and the job stays green in warn mode. In a private repository that gives forks its
secrets, the step fails instead when the author has no write access.

A self-hosted runner must be version 2.327.1 or later: most of the pinned actions run on Node 24.

Do not select `github-models` for a new caller. [GitHub Models is retired](https://github.blog/changelog/2026-07-30-github-models-is-now-retired/), including its inference API; a job token does not provide a working model endpoint. Existing automatic model workflows reject that selection explicitly.

GitHub Copilot's separate Workbench and CLI providers are described in [Model providers](model-providers.md).

## Azure Pipelines

### Setup

Use the [warn-mode Azure quick start](../azure-pipelines/README.md#quick-start)
or [complete caller](examples/azure-caller.yml). Pin the repository resource to a
reviewed revision, pass provider keys as secret variables, and explicitly disable
`commentOnPr`/`uploadSarif` for the first run. For an Azure Repos mirror, use
`type: git` instead of `type: github`.

`threatlint-job.yml` creates one job per agent, checks out `self` to `$(Pipeline.Workspace)/s/source`
and Threatlint to `$(Pipeline.Workspace)/s/.threatlint`, then runs `threatlint-steps.yml`. If your
resource alias is not `threatlint`, set `threatlintRepository`.

### Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `agents` (job) / `agent` (steps) | `[appsec-code-reviewer]` / `appsec-code-reviewer` | Agent IDs to run. A retired ID runs the agent that replaced it, and its report, SARIF and artifact take the new ID. |
| `provider` | `claude` | `claude` runs the headless CLI with analysis-only agent instructions; `openai` uses `appsec_api.py`. Do not use the legacy retired `github-models` option. |
| `model` | `''` | Model override. |
| `target` | `''` | Scope passed to every agent. |
| `findingsFile` | `''` | Evidence file for triage/specialist agents. |
| `failOnSeverity` | `high` | Gate threshold: `none`, `low`, `medium`, `high`, `critical`. |
| `gateMode` | `warn` | On a gate hit, `warn` logs warnings and marks **SucceededWithIssues**; `fail` fails the job. |
| `uploadSarif` | `true` | Publishes SARIF as the `CodeAnalysisLogs` artifact (SARIF SAST Scans Tab / Advanced Security). |
| `commentOnPr` | `true` | Creates an Azure Repos PR thread with the executive summary. Skipped for non-PR builds and GitHub-hosted repos. |
| `pythonVersion` | `3.12` | `UsePythonVersion@0` spec. |
| `maxTurns` | `25` | Claude turn budget. |
| `claudeCodeVersion` | `2.1.302` | Exact `@anthropic-ai/claude-code` version. npm installs it, without the key, into an empty temporary folder outside the checkout, and the step runs that copy: never `npx` in the checkout, whose `node_modules` or `.npmrc` could supply another `claude`. |
| `anthropicApiKey` / `openaiApiKey` | `''` | Provider credentials — pass secret variables, never literals. The legacy `githubToken` input does not restore GitHub Models. |
| `pool`, `timeoutInMinutes`, `dependsOn` (job only) | `ubuntu-latest`, `30`, `[]` | Job placement. |
| `threatlintRepository` (job only) | `threatlint` | Repository resource alias to check out. |
| `threatlintPath`, `sourcePath` (steps only) | `$(Build.SourcesDirectory)/.threatlint`, `$(Build.SourcesDirectory)` | Where the two checkouts live when you embed the steps yourself. |

To publish Azure Repos comments, set `commentOnPr: true` and grant the project's
build service **Contribute to pull requests**; the template uses `System.AccessToken`.
Set `uploadSarif: true` to publish `CodeAnalysisLogs`; viewing it requires the
appropriate SARIF viewer or Advanced Security setup. These options default to
**true** in the generic templates, so the starter explicitly disables them.

## Bitbucket Pipelines

Bitbucket Pipelines, Jenkins and [GitLab CI/CD](#gitlab-cicd) run the same shared script, [`ci/threatlint-run.sh`](../ci/threatlint-run.sh). It resolves the agent, runs it on Claude, OpenAI or GitHub Models, writes `threatlint-reports/threatlint-<agent>.md` and SARIF, then gates. The script is configured with `TL_*` variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `TL_AGENT` | `appsec-code-reviewer` | Agent to run. A retired ID (`appsec-fp-reviewer`) is still accepted and mapped to the agent that replaced it (`appsec-findings-reviewer`). The reports are named after the new ID (`threatlint-appsec-findings-reviewer.md`); the GitLab MR note and Code Quality report and the Bitbucket PR comment map the retired ID the same way, so they work with either ID. |
| `TL_PROVIDER` | `claude` | `claude`, `openai` or `github-models` |
| `TL_FAIL_ON` | `high` | `none`, `low`, `medium`, `high` or `critical` |
| `TL_GATE_MODE` | `warn` | `warn` reports qualifying findings; `fail` fails the step |
| `TL_TARGET`, `TL_FINDINGS`, `TL_MODEL` | empty | Scope, an untrusted findings file to verify, model override |
| `TL_BASE_BRANCH` | the PR target | Diff base branch; Bitbucket, Jenkins multibranch and GitLab merge-request builds set it automatically |
| `TL_BASE_SHA` | the MR diff base | Exact diff base commit; GitLab merge-request pipelines set it from `CI_MERGE_REQUEST_DIFF_BASE_SHA`, and it wins over the branch |

1. Copy the step from [`bitbucket-pipelines/bitbucket-pipelines.example.yml`](../bitbucket-pipelines/bitbucket-pipelines.example.yml) into your `bitbucket-pipelines.yml`, and set `THREATLINT_REF` to a reviewed Threatlint commit.
2. Add `ANTHROPIC_API_KEY` as a **Secured** repository variable.
3. Optional PR comments: add a repository access token with **Pull requests: Write** as the Secured variable `BITBUCKET_ACCESS_TOKEN`. A comment never fails the build. The step starts the runner with `env -u BITBUCKET_ACCESS_TOKEN` (the shared pipeline also removes `THREATLINT_CLONE_TOKEN`), so the runner and the agent don't inherit the token; only the after-script that posts the comment does. This hides the token from honest code only: the agent runs as the same user in the same container, and a process there can still read the step shell's environment. Give the token no more than **Pull requests: Write** on this repository.

Bitbucket Pipelines has no "warning" status, so warn mode prints the findings and passes. Download the `threatlint-reports` artifact to read the report.

On Bitbucket Cloud Premium you can share one pipeline across a workspace instead. Mirror Threatlint into the workspace and import [`bitbucket-pipelines/threatlint-shared-pipelines.yml`](../bitbucket-pipelines/threatlint-shared-pipelines.yml) as `threatlint-review@threatlint`. Imported pipelines are configured only through variables; the file's header lists them. Set `THREATLINT_REF` to the full commit SHA that the imported ref points to: the step accepts any ref, and prints the commit it checked out in the build log (for an annotated tag, the commit the tag points to, not the tag object).

## Jenkins

Register this repository as a Global Pipeline Library named `threatlint`, pinned to a reviewed commit, and call the step:

```groovy
@Library('threatlint@<reviewed-commit-sha>') _
pipeline {
  agent { label 'linux' }   // git, bash, python3; Node.js 18+ for the Claude provider
  stages {
    stage('Threatlint') {
      steps { threatlint(agent: 'appsec-code-reviewer', failOnSeverity: 'high', gateMode: 'warn', ref: '<reviewed-commit-sha>') }
    }
  }
}
```

The step ([`vars/threatlint.groovy`](../vars/threatlint.groovy)) reads the key from a **Secret text** credential: `anthropic-api-key` by default, or pass `credentialsId`. It fetches Threatlint at `ref`, runs the shared script, and archives `threatlint-reports/**`. The shared script installs the pinned Claude Code with npm into an empty temporary folder outside the workspace and runs that copy, so a `node_modules` or `.npmrc` the pull request commits cannot replace it. The workspace still holds the pull request's code while the key is bound, and while the shared script removes the checkout's `.claude/` folder and `.mcp.json` (so its own agents, skills, settings and hooks are not used) and stages only Threatlint's agent and skills, Claude Code still reads the checkout's `CLAUDE.md` and runs Bash over the pull request's content with the key set, so do not bind the credential for pull requests from forks or other untrusted authors, even when the Jenkinsfile comes from the trusted target branch. Warn mode marks the build **UNSTABLE** when findings reach the threshold or there is no readable report (missing, empty, or not UTF-8 text); fail mode fails it. If you'd rather not use a shared library, copy [`jenkins/Jenkinsfile.example`](../jenkins/Jenkinsfile.example). With the Warnings Next Generation plugin, `recordIssues` can show the SARIF findings on the build page.

## GitLab CI/CD

[`gitlab-ci/threatlint.gitlab-ci.yml`](../gitlab-ci/threatlint.gitlab-ci.yml) is an includable template for GitLab 17.0 or later. It runs the [shared script](#bitbucket-pipelines) in merge-request pipelines, keeps `threatlint-reports/` (the Markdown report and SARIF) as job artifacts, and publishes a Code Quality report, so findings appear in the merge-request widget on every GitLab tier.

1. In **Settings → CI/CD → Variables**, add `ANTHROPIC_API_KEY` (or `OPENAI_API_KEY` with `provider: openai`) as a **Masked** variable.
2. Include the template in `.gitlab-ci.yml`, pinned to a reviewed Threatlint commit. Use the same 40-character SHA in the URL and in `threatlint-ref`:

```yaml
include:
  - remote: https://raw.githubusercontent.com/h0p3sf4ll/threatlint/<reviewed-commit-sha>/gitlab-ci/threatlint.gitlab-ci.yml
    inputs:
      threatlint-ref: <reviewed-commit-sha>
      agent: appsec-code-reviewer
      gate: warn
```

3. Open a merge request, then read the `threatlint-<agent>` artifact and the Code Quality widget.

A raw URL at a commit SHA can't change after you review it. To keep the template in your own project instead, copy it to, for example, `.gitlab/threatlint.gitlab-ci.yml` and include it with `- local: .gitlab/threatlint.gitlab-ci.yml` and the same inputs. Either way the job fetches Threatlint's scripts at `threatlint-ref`; set `threatlint-repository` to a reviewed mirror to avoid GitHub at run time. [`gitlab-ci/gitlab-ci.example.yml`](../gitlab-ci/gitlab-ci.example.yml) is a complete `.gitlab-ci.yml`.

| Input | Default | Purpose |
| --- | --- | --- |
| `threatlint-ref` | required | Reviewed 40-character Threatlint commit SHA. GitLab refuses to create the pipeline for anything else |
| `agent` | `appsec-code-reviewer` | Agent to run |
| `provider` | `claude` | `claude` or `openai` |
| `gate` | `warn` | `warn` or `fail` (see below) |
| `fail-on` | `high` | `none`, `low`, `medium`, `high` or `critical` |
| `comment` | `true` | Create or update one merge-request note when `THREATLINT_GITLAB_TOKEN` is set |
| `rules` | merge-request pipelines | When the job runs, as a list of `rules:` entries |
| `model`, `target` | empty | Model override; scope (never instructions) |
| `stage`, `image`, `timeout` | `test`, `python:3.12`, `60 minutes` | Placement. The job has `needs: []`, so it starts at once. For Claude, Node.js and npm are installed with `apt-get` when the image has no `npm` |
| `job-name` | `threatlint` | Include the template again with another `job-name` and `agent` to run a second agent |
| `threatlint-repository` | `https://github.com/h0p3sf4ll/threatlint.git` | Where Threatlint is fetched from |

The job clones full history (`GIT_DEPTH: 0`) and diffs from `CI_MERGE_REQUEST_DIFF_BASE_SHA`, falling back to the target branch (`CI_MERGE_REQUEST_TARGET_BRANCH_NAME`) and then `HEAD~1`.

### Variables and the merge-request note

| Variable | Needed for | How to store it |
| --- | --- | --- |
| `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` | The provider | Masked |
| `THREATLINT_GITLAB_TOKEN` | Optional merge-request note | Masked. A project access token with the **`api`** scope and the **Reporter** role |

`CI_JOB_TOKEN` can't write merge-request notes, so the note needs its own token. Create it in the project's **Settings → Access tokens** with the Reporter role, only the `api` scope, and an expiry date. [`ci/gitlab_mr_comment.py`](../ci/gitlab_mr_comment.py) sends it only to an `https` `CI_API_V4_URL`, doesn't follow redirects and never prints it. It updates its earlier note instead of adding another, and skips with exit 0 outside a merge-request pipeline, without a token, or when the API URL isn't `https`. It keeps the report's executive tier only, defuses quick actions (`/merge`, `/approve`) and `@` mentions in the report text, and redacts known credential values. The job unsets the token before the runner starts, so the runner and the agent don't inherit it; only `after_script`, which posts the note, receives it. This hides the token from honest code only: the agent runs as the same user in the same container, and a process there can still read the job shell's environment (for example in `/proc`). Keep the token to the `api` scope and the Reporter role on this project. A note never fails the job.

The runner and the agent still hold GitLab's own `CI_JOB_TOKEN`, which GitLab gives every job, also inside `CI_REGISTRY_PASSWORD`, `CI_DEPENDENCY_PROXY_PASSWORD`, `CI_REPOSITORY_URL` and the clone's origin URL. The template leaves it set, because the runner fetches the merge-request diff base from `origin`. The agent runs Bash over code the merge request controls, so treat the job token as reachable by the change under review: while the job runs, it can do what your project lets a job token do, such as pushing to this project's container and package registries. In **Settings → CI/CD → Job token permissions**, keep the job token allowlist to the projects that need it, and don't let this project's job token reach other projects' registries or repositories.

**Masked or Protected?** Mark both variables **Masked** (or **Masked and hidden**). GitLab passes a **Protected** variable only to pipelines on protected branches and tags, so a merge request from an unprotected branch runs without it: the job fails without the provider key, and the note is skipped without the token. An unprotected variable can be read by anyone who can push a branch and edit `.gitlab-ci.yml` in it, so keep Developer access tight or review only protected branches. Merge requests from forks run in the fork's project by default and get none of your variables.

### Gate and job status

| `gate` | Findings at or above `fail-on` | Job status |
| --- | --- | --- |
| `warn` (default) | `gate_report.py --warn-exit-code 3` exits 3, which `allow_failure: exit_codes: [3]` accepts | **Passed with warnings**. "Pipelines must succeed" still allows the merge |
| `fail` | Exits 1 | **Failed**. With "Pipelines must succeed", the merge is blocked |

No readable report (missing, empty, or not UTF-8 text) takes the same routes: exit 3 in `warn`, and exit 2 from `gate_report.py` in `fail`.
Setup, authentication and analysis errors exit 2 and fail the job in both modes: the runner turns a failed model call, whatever its own exit code, into 2, so it can never pass as the warning code 3.

### Code Quality

After the run, [`ci/sarif_to_gitlab_codequality.py`](../ci/sarif_to_gitlab_codequality.py) converts the SARIF into `threatlint-reports/gl-code-quality-report.json` for `artifacts:reports:codequality`. Severities map CRITICAL, HIGH, MEDIUM, LOW and INFO to blocker, critical, major, minor and info. Paths are relative to the repository, and each finding has a stable SHA-256 fingerprint. The merge-request widget compares the report with the target branch's latest Code Quality report; without one there, it can't tell new findings from existing ones. Other Code Quality views, such as inline diff annotations, depend on your GitLab tier.

## \*-Shell exposure scans (\*-2Shell and \*-4Shell)

Add `appsec-xshell-detector` to the `agents` input (GitHub) or list (Azure) to review the
caller's repository like any other specialist. For a deterministic gate with no model, and
for scans across many repositories, use the dedicated templates:

| Platform | Template | What it does |
| --- | --- | --- |
| GitHub Actions | [`appsec-detect-xshell.yml`](../.github/workflows/appsec-detect-xshell.yml) | Covers \*-2Shell (React2Shell, Next.js, PHP2Shell, WP2Shell, Node2Shell) and \*-4Shell (Log4Shell, Spring4Shell, Text4Shell, Java4Shell). On lockfile, Maven/Gradle build, jar, or runtime pin (Dockerfile, `.nvmrc`, `.tool-versions`, `composer.lock`, Python lockfile) changes, weekly, or on demand: runs `threatlint detect-xshell scan`, then the agent verifies the findings. Run it manually with `fleet: true` to scan the repositories and branches the fleet credentials can reach in GitHub and Azure DevOps: leave `targets` empty for every repository's default branch, or pass a `targets` JSON to pick connections, repositories, and branches. |
| Azure Pipelines | [`azure-pipelines/detect-xshell.yml`](../azure-pipelines/detect-xshell.yml) | The same repository scan as a job template; `provider: none` keeps it deterministic. |

Fleet scans read lockfiles, Maven/Gradle build files and runtime pins through the SCM APIs (jars are recognised by name from the file tree) and never clone. Give them read-only
credentials: `THREATLINT_FLEET_GITHUB_TOKEN` (contents and metadata read, or a GitHub App
installation token), `THREATLINT_FLEET_ADO_PAT` (Code read), and the
`THREATLINT_FLEET_ADO_ORG` variable.

## Chaining findings into attack chains

`appsec-chain-analyst` turns findings that other ThreatLint runs already produced into attack chains, rating a chain above its most severe finding only when every link is verified in source, and naming the cheapest fix that breaks it.

**GitHub Actions:** `.github/workflows/appsec-chain-findings.yml` (**AppSec Chain Findings**) runs after **AppSec Scheduled Review** succeeds on the default branch, weekly (Monday 09:00 UTC), and on demand with optional `target` and `lookback_days` (1-90, default 14) inputs. It downloads the newest report artifact of each other AppSec workflow from that window, taken only from runs on this repository's default branch whose commit is on that branch's history, so a tag or other ref with the same name does not count (`appsec-<kind>-report-<run id>`; it needs `actions: read`), treats them as untrusted data, and then reports, uploads SARIF (tool `appsec-chain-analyst`, finding prefix `FC`), gates and opens issues like the other workflows. With no recent reports it exits with a notice, spends nothing on a model, and skips the gate, so the run passes in either gate mode.

**Azure Pipelines:** `azure-pipelines/chain-findings.yml` wraps the shared job template; pass the prior report as `findingsFile` (Markdown, SARIF or JSON, up to 5 MB), for example after a `DownloadPipelineArtifact` step, and list the producing jobs in `dependsOn`. Pass `threatlintRepository` when you imported Threatlint under an alias other than `threatlint`.

## Gating

The gate step runs [`gate_report.py`](../.github/scripts/gate_report.py) on findings at or above
`fail-on-severity` that are **CONFIRMED** or **PLAUSIBLE** (the templates exclude THEORETICAL).
`none` disables the gate. What happens next depends on the gate mode:

| Mode | Findings at or above the threshold | No readable report | Job result |
| --- | --- | --- | --- |
| `warn` (default) | One `::warning::` (GitHub) or `##vso[task.logissue type=warning]` (Azure) per finding | Warning | Green / **SucceededWithIssues** |
| `fail` | One error annotation per finding | Error | Failed |

For example, a **HIGH / PLAUSIBLE** finding at a `high` threshold warns in `warn`
mode and fails in `fail` mode. A **HIGH / THEORETICAL** finding stays in the report
but does not hit this gate. A finding whose severity or confidence the gate cannot read
hits the gate too ("severity unreadable"), unless the field it can read is below the threshold.
A finding that `appsec-findings-reviewer` judged **FALSE POSITIVE**, with the safe behavior it
verified, stays in the report and does not hit the gate, become a SARIF result or open an issue.
A report that is empty or not UTF-8 text counts as no readable report, like a missing one. A report with text but no finding headings (`### [CR-001] — Title`; any capital-letter ID prefix, such as threat-delta's `DELTA-001`) passes;
inspect report completeness before making the check required.
Red-team and attack-tree reports have no gateable finding headings, so `fail-on` has no effect for
`appsec-red-team` and `appsec-attack-tree` on any CI system: their gate passes every run.

After triaging representative PRs, set `gate-mode: fail` (GitHub) or `gateMode: fail`
(Azure) and configure branch protection/build policy to require that job. Per-agent
GitHub workflows use `APPSEC_GATE_MODE`; see their [different defaults](github-actions.md#warn-vs-fail).

A pass is not security approval. Choose a threshold that fits your review process,
then read the report and its residual risks.

## Exit codes

`threatlint` commands exit 0 on success and 1 on failure. The codes below say more, and CI pipelines, the
Workbench and Claude Code read them as numbers, so none of them changes value. The CI runner's own codes are
not CLI codes either: a `warn` gate exits 3 from `gate_report.py --warn-exit-code 3`, set through `TL_WARN_EXIT`
in `ci/threatlint-run.sh`, which GitLab accepts through `allow_failure` and Jenkins (`vars/threatlint.groovy`)
turns into an UNSTABLE build (see [Gate and job status](#gate-and-job-status)). The runner's own exit 2 comes
from `die()` (an invalid setting, no Threatlint at `TL_ROOT`, an unknown agent, a missing API key, a failed
Claude Code or `openai` SDK install, or a failed analysis, whatever exit code the model call returned) or, in `fail` mode, from
`gate_report.py` when there is no readable report; neither is the 2 in the table below.

| Code | Command | Meaning | Output | Read by |
| --- | --- | --- | --- | --- |
| 0 | any; `threatlint` with no command | Success. With no command, the help is printed | | Everything |
| 1 | any | The command failed. An unexpected error also exits 1, with a traceback | An error message, on stdout for `run` and on stderr for most others | Everything |
| 2 | any | The command line is invalid (argparse) | `usage:` and the error on stderr | Workbench \*-Shell fleet review (the CLI rejected the `detect-xshell` arguments) |
| 2 | `guard --hook` | A file the agent just wrote has findings at medium or above. This is a `PostToolUse` hook: the write has already happened. Claude Code passes the findings back to the agent so it rewrites the code; the write is not prevented or undone | The findings on stderr | Claude Code ([IDE setup](ide.md)) |
| 2 | `guard --staged` | git finds no repository here | `threatlint guard: --staged requires a git repository` on stderr | |
| 2 | `ide install` | A name in `--editors` is unknown, or `--target` is not a directory. Nothing is written | The reason on stderr | |
| 3 | `avit` actions (`resolve`, `semgrep`, `note` and the others that change an AVIT) | Semgrep triage was blocked before any Semgrep write (a confirmed pre-write scope block) | `BLOCKED: ...` on stderr | Workbench AVIT batch |
| 3 | `detect-xshell --fail-on SEVERITY` | A CONFIRMED or PLAUSIBLE finding at or above the severity. THEORETICAL findings do not count | The report as usual | CI pipelines ([\*-Shell exposure](detect-xshell.md)) |
| 3 | `one-pager` | The report has no structured finding (`#### [ID] — Title`) to summarize. This holds for a Threat Model, an Architecture Review or a specialist security review too, unless the report states that it has no material findings or threats (a specialist may instead state a CLEAN or NO CHAINS risk level): that review gets its APPROVED or LOW RISK page | `ERROR: ...` on stderr | Workbench (HTTP 409, `one_pager_no_findings`) |
| 4 | `avit` actions | The Semgrep rule was not tuned | `! Rule not tuned: ...` on stdout | Workbench AVIT batch |
| 5 | `avit` actions | The AVIT was closed with its report; a Semgrep step was logged for repair later (`threatlint avit tuning-backlog`) | `! Semgrep follow-up needed ...` on stdout | Workbench AVIT batch ([ServiceNow AVR integration](avit-integration.md)) |
| 6 | `avit resolve`, and `avit dast` when its resolve step fails this way | ServiceNow did not complete the write-back: it could not be reached, refused or failed the request, failed a request to remove an earlier Threatlint report or to confirm its removal, or did not confirm a write (including a new report attachment); or the ServiceNow session could not start (credentials, the instance address, the TLS trust store). The error says what was left on the AVIT. Resolving again with the same report, once the cause is fixed, converges, because earlier Threatlint reports are replaced first. When the error says ServiceNow may or may not have applied a request (its reply was lost, or ServiceNow or a gateway returned HTTP 500, 502 or 504 to a write), check the AVIT first: the work note or closure may already be there. `--unless-newer-report` refusing because a newer Threatlint report is on the AVIT exits 1, not 6, and so does an earlier report ServiceNow still lists after accepting its deletion, since resolving again meets the same refusal | `ERROR: ...` on stderr | CI jobs and scripts that resolve AVITs: resolve again with the same report. Workbench ServiceNow review sets keep the review for a ServiceNow update retry |

Limits: `run --targets-file` exits with the batch's own code. Integration commands added by plugins choose their
own codes. `python -m threatlint.one_pager` rejects a bad command line with 2 from its own parser. It draws
the Finding Review page only, so it has no `--review`; Threat Model, Architecture Review and specialist security review pages come from
`threatlint one-pager` (`python -m threatlint.review_one_pager`), which also exits 2 when `--review` and
`--finding` are given together. Ctrl-C ends a command through the interrupt (130 in POSIX shells) unless the
command handles it. `sidekick` returns 2 for an
action it has no branch for, which no command line reaches because argparse rejects an unknown action first.

A new exit code, or a new meaning for one, adds a row here and a scenario that drives the command line in
`tests/test_exit_code_invariants.py`. Changing a value is a `[behaviour]` change for every reader in the last column.

## Conversing with Threatlint on pull requests

Report comments invite follow-up questions. Comment on the pull
request (or reply to a review comment) starting with `/threatlint`, or mention `@threatlint`:

```text
/threatlint why is CR-002 high?
/threatlint suggest a fix for the SQL finding
@threatlint propose a regression assertion for SG-001
```

Replies use bounded question/thread history, PR metadata, diff (GitHub) or changed
files at the source commit (Azure), and the latest report comment. Report markers
start with `<!-- threatlint:report`; replies carry `<!-- threatlint:chat -->` to
avoid self-replies. [`threatlint_chat.py`](../.github/scripts/threatlint_chat.py)
and its sibling `_chat_*.py` modules use the standard library. Replies advise;
they do not apply patches or execute tests.

| Provider | Credential | Default model |
| --- | --- | --- |
| `claude` | `ANTHROPIC_API_KEY` | `claude-opus-5-5` (`THREATLINT_GENERAL_MODEL` overrides) |
| `openai` | `OPENAI_API_KEY` | `gpt-4o` |
| `lmstudio` | none (`LMSTUDIO_BASE_URL`, self-hosted agents only) | the loaded model |

### GitHub

Copy [the caller example](examples/github-pr-chat-caller.yml) to
`.github/workflows/threatlint-chat.yml`; pin `uses:` and `threatlint-ref` to the same
reviewed SHA and add the provider secret. A called workflow requires `threatlint-ref`, and
its first step refuses anything but a 40-character lowercase commit SHA before Threatlint
is checked out. An empty value is refused too, also when the call empties
`threatlint-repository`. As with the reusable workflow, the check enforces an immutable
commit SHA, not a reviewed one: check that the SHA is on a protected branch or a release
tag of `threatlint-repository` and equals the `uses:` SHA. If copying
[`threatlint-pr-chat.yml`](../.github/workflows/threatlint-pr-chat.yml) instead,
include `threatlint_chat.py` and every sibling `_chat_*.py` module in
`.github/scripts/` on the default branch. That copied workflow reads
`THREATLINT_CHAT_PROVIDER` / `THREATLINT_CHAT_MODEL` repository variables. It has no
inputs on its comment triggers, so it skips the ref check and loads the chat script from
its own default branch, as before.

Maintainers: on the first real run of a copied `threatlint-pr-chat.yml`, confirm that a
`/threatlint` comment gets past the "Check threatlint-ref" step. That path depends on how
GitHub renders `toJSON(inputs)` on comment triggers.

**Breaking change.** `threatlint-ref` used to default to `main`, and an empty value fell back
to the caller's default branch. A caller that omits it now fails at start-up with GitHub's
missing-input error, and one that passes a branch, a tag or an empty value fails in the
first step.

- Triggers: `issue_comment` (pull requests only) and `pull_request_review_comment`, when the comment
  starts with `/threatlint` or mentions `@threatlint`.
- Only `OWNER`, `MEMBER`, and `COLLABORATOR` authors are answered. Bots are ignored.
- Permissions: `contents: read`, `pull-requests: write`, `issues: write`.
- A reply to a review comment goes into that review thread; otherwise a PR comment is added.

### Azure DevOps

Azure Pipelines has no comment trigger, so a service hook sends each new PR comment to an
**Incoming WebHook** pipeline resource:

1. **Project settings → Service connections → New → Incoming WebHook.** WebHook name and
   connection name: `threatlint-comments`. Set a secret so deliveries are HMAC-verified.
2. **Project settings → Service hooks → + → Web Hooks → "Pull request commented on"**, filtered to
   the repository. URL:
   `https://dev.azure.com/<org>/_apis/public/distributedtask/webhooks/threatlint-comments?api-version=6.0-preview`,
   with the same secret.
3. Create a pipeline from [`docs/examples/azure-pr-chat-caller.yml`](examples/azure-pr-chat-caller.yml)
   and add `ANTHROPIC_API_KEY` (or `OPENAI_API_KEY`) as a secret variable.
4. **Repos → Security → "\<Project\> Build Service (\<org\>)" → Contribute to pull requests: Allow.**
   Replies are posted with `System.AccessToken` into the same thread as the question.
5. Set `allowedAuthors` to the permitted commenters' comma-separated `uniqueName`
   values when access should be restricted. Its default is empty: anyone who can
   comment can invoke the chat. Azure hooks do not supply a repository-role check.

The template is [`azure-pipelines/templates/threatlint-pr-chat.yml`](../azure-pipelines/templates/threatlint-pr-chat.yml).
Comments by the build service, system comments, and Threatlint's own replies are ignored.

### Security model

- **Untrusted input is delimited.** Question, conversation, description, diff, and report
  use random per-request tags and instructions to treat them as data. This reduces
  delimiter spoofing; it does not guarantee resistance to model prompt injection.
- **No PR code runs.** The workflows check out only Threatlint (GitHub: the base repository's default
  branch or the pinned Threatlint ref; Azure: the Threatlint repository). The diff and files are read
  through the REST API.
- **No injection through expressions.** Event text reaches the script through the event payload file
  (GitHub) or a JSON env variable (Azure), never through `${{ }}` inside a script body.
- **Bounded, with pattern-based redaction.** Context and replies have size caps.
  Recognized token/key patterns are replaced with redaction markers; unknown secret
  formats may remain. Do not send sensitive material on the assumption it will be removed.
- **Advisory only.** Threatlint never pushes, approves, or resolves threads. If the model call fails,
  it posts a short apology without any error details.

## Security notes

- In the generic analysis templates, caller inputs reach shell steps through
  environment variables; agent/model tokens are validated. This is not a claim
  about every legacy or auto-fix workflow.
- Generic analysis checkouts disable credential persistence. Their third-party
  GitHub actions use full commit SHA pins.
- Before the Claude provider starts Claude Code, it removes the workspace's `.claude/` directory
  and `.mcp.json`. Claude Code then finds only Threatlint's canonical agent and `threatlint-*`
  skill files: in a rebuilt `.claude/` on GitLab, Bitbucket, Jenkins and Azure, and in a folder
  outside the workspace with the GitHub composite action and reusable workflow. The checkout is
  the change under review: an agent or skill it defines (Claude Code goes by the frontmatter
  `name:`, so any file name counts) could otherwise replace the reviewer and decide its own gate
  verdict, and its `.claude/settings.json`, `.claude/settings.local.json`, hooks or MCP servers
  could run its own commands with the model key in their environment. A `.claude` committed as a
  symlink is removed as a link: nothing outside the checkout is written or deleted. So the run
  uses none of the checkout's own agents, skills, commands or settings, and while it runs the
  working tree has no `.claude/` of the checkout's (the agent still sees changes to it through
  `git diff`). With the GitHub composite action and reusable workflow, Claude Code reads no
  project configuration at all: on a pull request the Claude action puts a trusted branch's
  `.claude/`, `.mcp.json` and `CLAUDE.md` (normally the base branch's) back into the workspace,
  and the run loads none of them. It does not read the runner account's `~/.claude` either, so
  set limits such as deny rules in managed settings or on the job and runner, and variables such
  as `ANTHROPIC_BASE_URL` in the job's `env`. On the other systems it still reads the checkout's
  `CLAUDE.md` files, and may load a skill from a `.claude/skills` folder in a subdirectory it
  works in, so there, with `fail` gating on untrusted changes, treat the verdict as advisory
  unless your CI also controls those files. The setup writes runner-local support files, not
  source fixes; persistent/self-hosted workspaces need their own cleanup and isolation policy.
- GitLab, Bitbucket and Jenkins remove a `threatlint-reports/` folder the checkout commits
  before they fetch Threatlint, and the shared runner removes its report and SARIF paths before
  any step that can fail on the checkout's content. A report the change under review plants is
  never posted as the Threatlint note, Code Quality report or PR comment, nor kept as an artifact.
  The GitLab and Bitbucket steps after the run take the agent ID only from the caller's `TL_AGENT`
  (a retired ID mapped to its replacement), never from a file the agent could write, so a run cannot
  choose which report is posted or overwrite another Threatlint job's MR note or PR comment.
- Review which source/report content the selected provider receives. Claude can
  inspect repository files; prompt-based providers receive a bounded snapshot.
  Read-only agent instructions are not an execution sandbox.

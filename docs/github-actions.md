---
title: "GitHub Actions"
description: "Run security reviews in GitHub Actions and configure the permissions and publication options."
---

# GitHub Actions

:::info At a glance
- **What it's for:** Run Threatlint reviews automatically in GitHub Actions on pull requests and schedules.
- **Who it's for:** Teams using GitHub for code and CI.
- **Before you start:** Admin access to the repository and a model provider key stored as a secret.
:::

Put evidence beside a change, then decide what should block a merge. Start with
the [warn-mode, report-only caller](ci-templates.md#60-second-setup). It disables
PR comments and Code Scanning and needs only `contents: read` with the OpenAI
provider. Add publication permissions and blocking only after reviewing results.

For another repository, prefer [pinned reusable callers](ci-templates.md) over
copied workflows.

## Included Workflows

The two workflows below are the main entry points. Other
[`appsec-*.yml` workflows](../.github/workflows/) cover individual specialists and
scheduled analysis; [`appsec-auto-fix.yml`](#auto-fix-is-a-separate-write-path) is
a separate write path.

Automatic model reviews are optional integrations that require provider setup.
Their **Model review configuration** job always reports whether a review can run.
With no provider configuration or opt-in, it records **No AI security review ran**
and the paid model job is skipped. Tests, builds and other checks remain separate.
Set the repository variable `APPSEC_REVIEWS_ENABLED=true` and add the selected
provider's credential to enable automatic reviews. Manual dispatches always
request a real review and fail explicitly if its credential is unavailable.

Existing configured analysis remains active: a selected `APPSEC_PROVIDER`, an
existing Anthropic/OpenAI credential, or `APPSEC_GATE_MODE=fail` enables preflight
even without the new opt-in variable. Missing credentials then fail the run;
a blocking gate cannot become an unconfigured skip. Fork restrictions, the PR
review's draft restriction, reports, publication and severity gates still apply.
A successful configuration job is not a completed security review: the separate
review job must run successfully and produce its report. No model review has
been completed when only the configuration check passes.

| Workflow | File | Trigger | Provider | Output |
| --- | --- | --- | --- | --- |
| AppSec PR Review | [.github/workflows/appsec-pr-review.yml](../.github/workflows/appsec-pr-review.yml) | Non-draft, same-repository PR | `APPSEC_PROVIDER` variable (default: `claude`) | Report artifact (30 days), PR summary, SARIF, qualifying issues |
| AppSec Threat Model | [.github/workflows/appsec-threat-model.yml](../.github/workflows/appsec-threat-model.yml) | Manual `workflow_dispatch` | Dispatch input (default: `claude`) | Report artifact (90 days), SARIF, optional issues |

Their agents propose changes rather than edit source. **Publication is not read-only:**
these workflows upload artifacts/SARIF, the PR workflow posts a comment, and both
can create issues and labels. They request write permissions for those actions.
The generic [composite action](ci-templates.md) gives you finer opt-in control.

The separate [Security scanner workflow](../.github/workflows/security-scanner.yml)
provides a bounded, model-free baseline on PR open, reopen, synchronize, and
ready-for-review events, or manual dispatch. It records SAST, dependency hygiene,
secret, and selected infrastructure findings with explicit coverage limits. It
then installs pinned versions of Semgrep and Trivy and runs them on the same revision,
and installs and runs [MobSF](mobsf.md) only when the repository is an Android or iOS app.
The run summary lists which engines ran. It does not claim complete detection.

**Semgrep Pro.** Store a [Semgrep](https://semgrep.dev) token as the repository secret
`SEMGREP_APP_TOKEN`, and this workflow and the
[Semgrep workflow](../.github/workflows/semgrep.yml) use Semgrep Pro. Use a secret, not a
variable: everyone who can read the settings can read a variable. The command asks for the
token, so it does not stay in your shell history:

```bash
gh secret set SEMGREP_APP_TOKEN
```

Without the token, or when it has no Pro access, they use Semgrep Community and the run says
so. GitHub gives pull requests from forks and from Dependabot no such secrets, so those also
use Community.

**False positives.** When [AppSec reviews are on](#2-configure-automatic-model-reviews) with a model provider,
`appsec-findings-reviewer` judges the scanner's findings against the source. A finding it proves
false stays in the report with the reason and does not count for the gate; one it cannot
disprove stays open. One run reviews up to 40 findings, those in the files the pull request
changes first, then the most severe, and warns when some were left. This uses your model
provider and can cost money. Without one, the findings are saved unreviewed. The separate
Semgrep workflow is not reviewed by a model: it fails on any finding and saves
`semgrep-results.json` in its artifact for 14 days. Pro follows data between files, so it can
report findings that Community did not. Fix a real one. For one you proved false, put the reason
and `// nosemgrep: <full rule id>` on the lines above it: that rule is then silent there, also
after the code changes. In this repository a test lists every such exception.

**Found again.** The `security-scanner-<run id>` artifact holds `security-scanner.sarif`.
Upload it, or the Semgrep workflow's `semgrep-results.json`, under **Finding triage → Scan
report upload** to add the findings to your library: one
that another report has already is shown as **Found again**, and its count goes up by one. The
workflow cannot do this itself, as it has no access to your library. See
[Times found](reports.md#times-found).

It checks out the trusted tool revision separately from the PR revision and treats
target code as data. Same-repository PRs receive a compact severity-sorted summary
and, for eligible newly added diff lines, native GitHub suggestions tied to the
current PR head. **Commit suggestion** changes the PR branch; the resulting
`synchronize` event runs the scan again. Fork scans retain artifacts without an
elevated comment-publishing step. See [Scanner coverage and remediation](security-scanner.md).

### Cancelled checks of the Threatlint repository

GitHub counts a cancelled check as a failed one, also when it cancelled the job itself because no
machine was free, which happens most with Macs. A cancelled job does not fail a pull request here:
[Cancelled checks](../.github/workflows/cancelled-checks.yml) looks at each run that ends cancelled
or failed. When jobs were cancelled and none failed, it removes the run, with the results of its
jobs that had passed, and puts a neutral check on the commit, such as **Tests (cancelled)**. To run
the checks again, push, or close and reopen the pull request.

These still count:

- A run in which a job failed. Cancelling the repeat of a failed job does not hide the failure.
- A job that ran out of time, because the change itself may make it hang.
- **Security gate**, **Semgrep source scan** and **Only dev merges into main**, which `main` requires.
  A cancelled one has found nothing out, so run it again.
- Runs of `main`, and the [desktop release](../.github/workflows/desktop-release.yml), which
  publishes nothing until the apps for macOS, Windows and Linux are built. Runs of `dev` are treated
  like those of a pull request, because the pull request from `dev` into `main` shows them.

On a pull request the Mac app is built by a
[workflow of its own](../.github/workflows/desktop-build-macos.yml), so the results for Windows and
Linux stay when no Mac was free. The macOS tests wait only a minute for one:
[a second workflow](../.github/workflows/tests-macos-skip.yml) then removes them.

A new workflow that runs for pull requests has to be added to the list in `cancelled-checks.yml`,
which works only once it is on the default branch. `tests/test_ci_github_workflows_invariants.py`
checks the list.

### The security gate of the Threatlint repository

[Security gate](../.github/workflows/security-gate.yml) runs only in `Threatlint/threatlint`:
for pull requests into `main` and `dev`, for every push to them, and before a
[desktop release](../.github/workflows/desktop-release.yml), which builds and publishes nothing
until the gate has passed for its commit. A copy of the repository skips it. The per-agent
reviews keep [their own gate settings](#warn-vs-fail).

A failed check stops a merge only when a branch rule requires it. The rules of `main` and `dev` require
**Security gate** and **Semgrep source scan** ([Two branches and their
rules](development.md#two-branches-and-their-rules)). Before that, open an ordinary pull request and
check that its gate gets past CodeQL: without an analysis, no pull request passes.

**What blocks.** An open code scanning or Dependabot alert that is critical, high or medium, and an
advisory of that severity that GitHub lists for a package of the commit. A code scanning rule
without a security severity counts by its own severity: error is high, warning is medium, note is
low, and anything else is medium. The gate first waits, for up to 45 minutes, until CodeQL has
analyzed the commit in every category that the last three analyzed commits of `main` have.

**Vulnerable packages.** GitHub can list an advisory for a package and still have no Dependabot alert
for it, so an empty list of alerts is not enough. On `main`, before a release and on a pull request,
the gate also reads GitHub's comparison of the dependencies of the repository's first commit, which
had no lockfile, with the commit under test. That comparison leaves out files without saying so: of
all workflows, it lists one. The gate therefore fails when a lockfile is missing from it, and looks up
these exact versions in GitHub's advisory database itself:

- actions in `.github/workflows` and in `action.yml` files;
- Python packages with `==` in `pyproject.toml` and in requirements files.

Write the exact version of an action next to its commit, as in `# v4.3.0`. With `# v4` or no version,
every advisory that the action ever had counts.

The spelling of a name does not matter: `jinja2` also finds the advisories of `Jinja2`, and `python_jose`
those of `python-jose`. For an action, only upper and lower case do not matter. To know the spellings, the
gate reads the names in all advisories for actions and for Python, which takes about a minute.

Every critical, high or medium advisory blocks, unless a person dismissed the Dependabot alert for the
same package, file and advisory. A dismissal covers only the versions in the range that the alert
names: another vulnerable version of the package in that file still blocks. An alert that a rule or an
app dismissed does not count. An advisory with an open alert counts once. An advisory without an alert
cannot be dismissed: update the package. To see these advisories, run `npm audit` in `web` and in
`docs-site`, and look up actions and Python packages in the
[advisory database](https://github.com/advisories).

On a pull request, the gate judges the packages that the branch would have after the merge. Dependabot's
alerts are about `main`, so on `dev` and on a pull request into it, an alert that the change fixes does
not block while `main` still has the old version. A pull request
passes when it fixes every vulnerable package, and is blocked while one is left, also one that it did
not add. So fix all of them in one pull request. A lockfile can hold several versions of one package:
update all of them.

**What the run shows.** The repository is public, and so are the logs, summaries, annotations and
artifacts of its runs. GitHub shows open code scanning and Dependabot alerts only to people with
write access. The gate therefore publishes how many alerts are open by severity and tool, and their
numbers with links. The links open only for people with write access. It never publishes the rule,
file, line, message or package of an alert. An advisory without an alert has no number, so the gate
gives only the count.

Two other checks do show places. GitHub marks a new code scanning alert on the changed lines of the
pull request that adds it, for everyone who can read the pull request. **Semgrep source scan** keeps
its results as a public artifact.

**Not evaluated is not a pass.** The gate also fails in these cases:

- GitHub refuses or garbles an answer, a CodeQL analysis ended with an error, or CodeQL did not
  finish in time. After a language is removed from the CodeQL setup, this lasts until three later
  commits were analyzed: the gate cannot tell a removed language from one that failed.
- GitHub marks its comparison of the dependencies as incomplete, three times within a minute, lists no
  package at all, or leaves out a lockfile. Run the gate again in a few minutes.
- A newer commit of the branch was analyzed first. The alerts then describe that commit, so use its
  run. For a desktop release, start **Desktop release** on `main`: a newer commit that changes only
  the docs starts none.
- The pull request comes from a fork. GitHub runs no CodeQL analysis for it: a maintainer who has read
  the change can push it to a branch of the repository.
- Dependabot opened the pull request. GitHub's default CodeQL setup did not analyze any of its pull
  requests here, so the gate ends at once. A maintainer who has read the change can push it to a new
  branch, open a pull request from there and close Dependabot's:

  ```bash
  git fetch origin
  git push origin origin/DEPENDABOT_BRANCH:refs/heads/NEW_BRANCH
  ```
- Somebody started the gate by hand on a branch other than `main`. Open a pull request instead.

**What is not covered.**

- Secret scanning alerts: the workflow's token cannot read them. Push protection stops new secrets.
- On a pull request, CodeQL may report only on the lines that changed. The gate on `main` reads
  every open alert.
- Alerts of other code scanning tools, such as the model reviews of this repository, count when they
  are there, but the gate does not wait for them. Run it again when such a review ends after the gate.
  An alert that such a review found on an earlier commit still blocks, on a pull request and on
  `main`. The summary counts these alerts, and no fix is proposed for them.
- GitHub's comparison lists no advisories for a package that a file names with a range of versions, as
  `pyproject.toml` does, and it can leave out a file that is no lockfile. The gate looks up only the
  exact versions above. For any other package only an open Dependabot alert blocks. The gate therefore
  passes a pull request that adds a vulnerable one, and the gate on `main` blocks after the merge only
  when GitHub has made an alert. For the same reason, an open alert for such a package also blocks the
  pull request that fixes it: the owner decides about that merge.

**Fixing with Claude Code.** It is off until the Actions secret `ANTHROPIC_API_KEY` exists. With it,
a gate that found something starts Claude Code once per commit, on the 10 most severe findings that
a change to the source can fix. Vulnerable packages and alerts from an earlier commit are left out.
It then opens a **draft** pull request against the branch that was tested, from a branch named
`security-fix/<commit>-<run>`. Nothing is merged. `THREATLINT_SCAN_MODEL` sets the model. While
alerts stay open, every new commit starts another paid run, also when an earlier proposal still
waits for its review. The same secret also turns on the [automatic model
reviews](#included-workflows), which cost money on every run.

- **The proposal is public.** The branch and the draft pull request show the code that is wrong and
  how to fix it, before the fix is merged. The patch is also a public artifact for one day.
- The job with the model reads the alerts itself, for the commit that the gate judged, and prints
  none of them. The model gets the findings as a file. It can read the repository and edit its own
  copy, and has no shell and no GitHub token. All the job leaves is a patch.
- The log of the model's step hides what the model reads and writes, also when debug logging is on. An
  error that Claude Code reports is shown.
- When Claude Code stops at its turn or time limit, the pull request holds what it had changed and
  says so.
- A script refuses the patch when it is empty or too large, deletes a file, removes or skips a test,
  silences a scanner, or touches `.github/`, `.claude/`, an instruction file, an agent, skill or
  command, a package manifest, a lockfile, `conftest.py` or another test configuration, the settings
  of ESLint or Ruff, a git file or a link. It knows the usual ways to skip a test, not all of them, so
  read what the patch changes in tests.
- The script runs before the patch becomes an artifact, so a refused patch is not published, and the
  reason names no file. A second job, without model or key, checks the patch again and opens the pull
  request.
- To let it do that, turn on **Settings → Actions → General → Allow GitHub Actions to create and
  approve pull requests**. While that is off, the run's summary links to the branch instead.
- Checks of a pull request that a workflow opened wait for a person: read the change, then select
  **Approve workflows to run**. The gate then judges the fix like any other change.

**Fix a sensitive finding privately.** Use this when nobody should see the problem before the fix is
out:

1. Leave the `ANTHROPIC_API_KEY` secret out, or delete it before the next commit reaches the gate.
   Every commit with an open alert starts a public proposal while the secret exists.
2. On GitHub, open **Security → Advisories** and create a draft security advisory. Only its
   collaborators and the repository's administrators can read it.
3. In the advisory, start a temporary private fork and fix the problem there. GitHub runs no
   workflows in that fork, so run the tests on your own computer.
4. Merge the fix from the advisory. The change is public from then on, and the gate judges it on
   `main`.

To let other people report a problem without a public issue, turn on **Private vulnerability
reporting** in the repository's security settings.

**AI Scan alerts.** A push starts no AI Scan, and GitHub closes such an alert by itself only when
the line it names changes. After the fix, start an AI Scan on `main`. If the alert stays open
although the code is fixed, close it on GitHub with the owner's yes. Then run the gate again.

**False positives.** Dismiss the alert on GitHub, with the reason, only after the repository's
owner has agreed. Do not silence it with a comment in the code. Then run the gate again.

## Supported Providers

| Provider | How it authenticates | Capability |
| --- | --- | --- |
| `claude` | `ANTHROPIC_API_KEY` repository secret (or `CLAUDE_CODE_OAUTH_TOKEN`) | Full agentic loop — reads files, runs git commands, walks the codebase interactively |
| `openai` | `OPENAI_API_KEY` repository secret | Prompt-based — diff and key context files are bundled into the request |
| `github-models` (retired) | No longer available | GitHub retired the inference API on July 30, 2026; automatic preflight fails explicitly and requires another provider. |

A larger tool surface is not a coverage guarantee. Review provider data handling
and allowed tools before enabling analysis.

## Before Enabling

You need repository administrator access to complete this setup.

### 1. Install required services

**For `claude` (default):**
1. Install the [Claude GitHub App](https://github.com/apps/claude) on the repository or organization.
2. Create an Anthropic API key in the [Claude Console](https://console.anthropic.com), or generate a subscription token with `claude setup-token`.
3. Add the secret to GitHub under **Settings** > **Secrets and variables** > **Actions**:

   | Authentication method | Secret name |
   | --- | --- |
   | Anthropic API key | `ANTHROPIC_API_KEY` |
   | Claude subscription token | `CLAUDE_CODE_OAUTH_TOKEN` |

   When using `CLAUDE_CODE_OAUTH_TOKEN`, replace the `anthropic_api_key` input with `claude_code_oauth_token: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}` in both workflow files.

**Push-triggered scans:** secrets, CI/CD, and IaC workflows use the standalone
`claude-code-action/base-action`. The PR/issue wrapper does not accept `push`
events; changing its version or supplying a prompt does not fix that mismatch.
These scans need the Anthropic API key, not a Claude GitHub App installation.
Their credential preflight fails explicitly if the secret is unavailable.
For an organization secret, grant access to this repository. A successful test
or desktop build is not evidence that a model-backed scan ran.

**For `openai`:**
1. Create an API key at [platform.openai.com/api-keys](https://platform.openai.com/api-keys).
2. Add `OPENAI_API_KEY` as a repository or organization secret.

**For `github-models`:**
GitHub Models, including its inference API, was [retired on July 30,
2026](https://docs.github.com/en/github-models). Select `claude` or `openai` and
configure its provider secret. A GitHub token is not a replacement for that
provider credential.

### 2. Configure automatic model reviews

Under **Settings → Secrets and variables → Actions → Variables**, set
`APPSEC_REVIEWS_ENABLED=true` and choose `APPSEC_PROVIDER=claude` (default) or
`APPSEC_PROVIDER=openai`. This covers automatic PR, specialist, push-triggered
and scheduled model reviews. The configuration job receives only booleans for
credential availability; actual keys remain confined to the review job.
`APPSEC_MIN_ISSUE_SEVERITY` controls issue filing: `HIGH` by default; valid values
are `CRITICAL`, `HIGH`, `MEDIUM`, and `LOW`.

### 3. Keep the workflow's support files together

Prefer a pinned reusable caller instead of copying workflows. If you maintain a
copied per-agent workflow, carry its matching scripts and agent/skill definitions
from the **same revision**. Copying only `appsec_api.py` is insufficient: it imports
sibling prompt/helper modules.

```bash
mkdir -p /path/to/your-repo/.github/scripts
cp .github/scripts/*.py /path/to/your-repo/.github/scripts/
```

For Claude, also retain the required `.claude/agents/` and `.claude/skills/`
definitions and applicable project instructions. Publication uses
`post_pr_comment.py`, `to_sarif.py`, `gate_report.py`, and `create_issues.py`;
the API provider uses `appsec_api.py` and its sibling modules.

## Enable the Workflows

1. Review triggers, source data sent to providers, scripts, agent definitions, and token permissions.
2. Before enabling automatic PR runs, remove unwanted issue/comment/SARIF steps and their write permissions. The shipped PR workflow enables them.
3. Merge the reviewed workflow/support files to the default branch and add provider secrets.
4. Confirm Actions are enabled, then run a scoped manual threat model with `create_issues: false`.

## GitHub Issues for Findings

`create_issues.py` files one issue per qualifying report finding:

**What gets filed:**
- A `#### [ID] — Title` finding with any capital-letter ID prefix (`TM-001`, `FC-001`,
  threat-delta's `DELTA-001`), the headings the gate reads; `to_sarif.py` reads the same ones
- Severity at or above the configured threshold (default: HIGH)
- THEORETICAL skipped unless `--include-theoretical` is passed. The script does
  not reject UNKNOWN confidence, so check report fields before trusting issue counts.
- Not judged a **FALSE POSITIVE** by `appsec-findings-reviewer` with the safe behavior it verified
- No existing open issue with the same finding ID in its title

It creates missing `security` and `severity:<level>` labels
(`critical`, `high`, `medium`, or `low`).
The body includes the full finding block and metadata for the report date,
severity/confidence, triggering PR (if supplied), and workflow run.

**Deduplication is ID-based, not root-cause-based.** An open issue with `[CR-001]`
in its title suppresses another `CR-001`, even if a later report uses that ID for a
different bug. Review skips; do not treat issue counts as finding coverage.

## Run an Initial Threat Model

1. Open **Actions → AppSec Threat Model → Run workflow**; select branch and provider.
2. Set `target`, for example `src/auth` or `payments webhook`. Blank means autonomous
   discovery and evidence-supported scope selection.
3. Set **create issues** to `false` for the first run (default: `true`); choose a
   minimum severity when enabling filing.
4. Download the Markdown report from the run's **Artifacts** section.

## Automatic Pull-Request Review

**AppSec PR Review** runs on non-draft PR open, reopen, synchronize, and ready-for-review
events. It publishes the full report artifact, comments a summary, and automatically
files qualifying issues unless you remove that step.

Fork PRs are skipped. Same-repository changes are still untrusted input; review
allowed agent tools and runner isolation rather than treating this guard as a sandbox.

## Warn vs fail

The per-agent workflows read two repository variables
(**Settings → Secrets and variables → Actions → Variables**). **AppSec Red Team** and
**AppSec Attack Tree** are report-only and run no gate: their reports describe scenarios and
attack-tree leaves, not `[XX-NNN]` findings with a severity, so a gate would pass every run.

| Variable | Default | Meaning |
| --- | --- | --- |
| `APPSEC_GATE_SEVERITY` | `CRITICAL` | CONFIRMED/PLAUSIBLE findings at or above this level hit the gate. Empty/unset falls back to `CRITICAL`. |
| `APPSEC_GATE_MODE` | `warn` | `warn` adds a `::warning::` annotation per finding and keeps the check green. `fail` fails the check so branch protection can block the merge. |

For example, `HIGH` + `warn` annotates a HIGH/PLAUSIBLE finding without failing the
gate. Change mode to `fail` and make the job required in branch protection to block.
Other setup or provider failures can fail a warn-mode run.

When there is no readable report (missing, empty, or not UTF-8 text), the gated per-agent workflows still run `gate_report.py`,
like the generic templates: it warns in `warn` mode and fails the check in `fail`
mode. An empty
`APPSEC_GATE_SEVERITY` does **not** disable gating because the workflow expression
uses `|| 'CRITICAL'`; remove/condition the gate step if maintaining a report-only
copy, or use the generic template's `fail-on-severity: none`.

## Conversing on pull requests

Comment `/threatlint <question>` on a pull request, for example `/threatlint why is CR-002 high?`, and
[`threatlint-pr-chat.yml`](../.github/workflows/threatlint-pr-chat.yml) replies in the same
conversation using the configured model, the PR diff, and the latest Threatlint report comment.
Only owners, members, and collaborators can invoke it, and PR code is never checked out. See
[Conversing with Threatlint on pull requests](ci-templates.md#conversing-with-threatlint-on-pull-requests).

## Security Controls

The included workflows use these safeguards:

- `pull_request`, not `pull_request_target`, for PR review.
- A same-repository branch guard before the PR job runs.
- `contents: read`; PR review also requests `pull-requests: write` for comments,
  `issues: write` for filing, and `security-events: write` for SARIF.
- `id-token: write`, required by the Claude Code Action's GitHub App authentication flow,
  only in workflows that run the full `anthropics/claude-code-action`; the workflows that run
  its `base-action` (CI/CD audit, IaC review, secrets scan, chain findings, *-Shell detection, security gate)
  do not grant it.
- `persist-credentials: false` on every checkout in a job that runs a model, so the job token
  is not left in `.git/config` where the model's Bash tool could read it.
- Full SHA pins for `actions/checkout` and `anthropics/claude-code-action`
  (not every action in these per-agent workflows is SHA-pinned).
- Job timeouts and per-PR concurrency cancellation. In this repository, every workflow that runs for pull
  requests has a `concurrency` group, so outdated runs do not hold the few machines GitHub gives at once.
- Agent instructions prohibit source modification; the allowed Bash tool is not
  itself a read-only execution sandbox.
- Fork PR skipping to prevent secret exposure.

The official Claude GitHub App has broader permissions than these workflow jobs. Review its permission request with your organization before installation. Organizations that need a narrower integration can follow the official Claude Code Action guidance for a custom GitHub App.

## Customize Safely

### Switch Provider for PR Review

Set the `APPSEC_PROVIDER` repository variable to `claude` or `openai` without editing the workflow file. `github-models` is retired and the automatic configuration check rejects it.

### Change the Provider Model

For Claude, set `THREATLINT_SCAN_MODEL` (default: `claude-opus-5-5`).
For OpenAI, add `--model <model-id>` to `appsec_api.py`; the bundled default is
`gpt-4o`. Confirm model access with your provider before changing it. Legacy
GitHub Models flags do not restore the retired inference service.

### Change Triggering Paths

To run the PR review only when risk-bearing files change, add a `paths` filter under `on.pull_request` in [appsec-pr-review.yml](../.github/workflows/appsec-pr-review.yml):

```yaml
on:
  pull_request:
    paths:
      - "src/**"
      - "infra/**"
      - ".github/workflows/**"
```

### Suppress Issue Creation for PR Review

Remove the **Create GitHub issues for findings** step and its `issues: write`
permission for reports without issue filing. For manual threat models, choose
`create_issues: false`; that input does not narrow the workflow's declared permissions.

### Auto-fix is a separate write path

[Apply security fix and rescan](../.github/workflows/appsec-auto-fix.yml) runs only
through maintainer-initiated **workflow_dispatch**. Issue and PR comments do not
trigger edits. The compact scanner comment links to this workflow for supported
fixes that cannot be offered as a native diff suggestion.

1. Open **Actions → Apply security fix and rescan → Run workflow**.
2. Enter `base_branch` and the full `expected_sha`, which must be the current head
   of that branch.
3. Leave `finding_id` blank to cover every eligible finding at that commit, or enter
   one ID to cover only that finding. Each run lists the first 50 eligible IDs, with
   the proposed line for each, on its summary page; `proposals.json` in the evidence
   artifact holds all of them. GitHub fixes a form's choices in the
   workflow file, so the form cannot list the findings of the commit you enter.
4. Leave both application checkboxes off and `auto_apply_rule` at `none` to prepare
   a proposal artifact only. After reviewing it, `apply_reviewed_fix` authorizes
   every edit the run covers. Alternatively, select one supported rule in
   `auto_apply_rule`, which leaves the findings of other rules alone:
   `TL-DEBUG-ENABLED`, `TL-PY-YAML`, or `TL-TLS-VERIFY-OFF`. That selection explicitly
   authorizes the corresponding narrow transformation without per-edit approval;
   review its [compatibility limits](security-scanner.md#review-and-apply) first.
   The older `auto_apply_debug_policy` checkbox remains a DEBUG-only option.
   Application checkboxes default to `false`; the rule selector defaults to `none`.
5. Review the draft PR and run application checks before merging. The workflow
   never merges automatically.

With a blank `finding_id`, all the edits go into one draft PR after one rescan. A
finding whose edit would not clear it is left unchanged and listed under **Not
fixed** in the draft PR and the run summary. If the rescan does not validate the
rest, every file is restored and nothing is published. An ID that is mistyped or
not eligible stops the run; it never widens to all findings.

The trusted implementation rechecks repository/branch/commit/current content,
rejects protected and symlink paths, parses Python syntax, applies only allowlisted
edits, rescans, and checks the remote base head again before pushing. Only the
validated files enter the commit. Application tests are **not run**.
Configure required reviewers on the `security-fixes` environment and protect the
destination branch. A draft PR opened with `GITHUB_TOKEN` may not start unrelated
CI workflows automatically; use your approved CI trigger/token configuration
before merging.

Deploy the reviewed scanner implementation to the trusted base/default branch
before enabling these workflows. The introduction PR cannot use its own new code
as the trusted implementation: readiness checks explicitly fail **not evaluated**
until that deployment. When adapting this to another repository, use a separate,
reviewed, pinned Threatlint tool checkout and retain the application checkout as
data. The [scanner guide](security-scanner.md#github-review-and-rescan) describes
bootstrap and support-file requirements.

Requests to “suggest a fix” in [PR chat](ci-templates.md#conversing-with-threatlint-on-pull-requests)
remain advisory. `/threatlint <question>` still replies with explanations; it does
not authorize or dispatch this write workflow.

### Update Action Pins

The `# v6` and `# v1` comments identify the release each SHA was resolved from. When upgrading, resolve the intended release tag to a full commit SHA, update the `uses:` line, and review the upstream release notes before merging.

## Troubleshooting

| Symptom | Likely cause and action |
| --- | --- |
| Workflow is absent from the Actions tab | Confirm the workflow file is on the default branch and Actions are enabled. |
| Authentication failure (Claude) | Confirm `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN` exists, is valid, and is accessible to the workflow. |
| Authentication failure (OpenAI) | Confirm `OPENAI_API_KEY` is set as a repository or organization secret. |
| GitHub Models configuration is rejected | Select `claude` or `openai` and configure that provider's credential; a GitHub token cannot restore the retired inference API. |
| Claude Code Action cannot authenticate to GitHub | Confirm the Claude GitHub App is installed and `id-token: write` remains granted. |
| PR review did not run | Check whether the PR is draft, from a fork, or did not match a configured trigger. |
| Full report is not visible on the pull request | PR review posts a summary; download the full Markdown artifact from the Actions run. Manual threat models do not post PR summaries. |
| No issues created after analysis | Check that the report file was written. The **Create GitHub issues for findings** step logs the count of parsed findings and skipped reasons. |
| Issues not labeled correctly | Confirm `GH_TOKEN` / `GITHUB_TOKEN` has `issues: write`. The script auto-creates labels if they are absent. |
| Agent does not find project instructions | Confirm `.claude/agents/` and `CLAUDE.md` are present on the branch checked out by the workflow. |
| Report misses relevant context | Check the scoped inputs and snapshot limits; narrow the question or use Claude for repository traversal. No provider guarantees full coverage. |
| Run takes too long or costs too much | Narrow the workflow trigger, reduce `--max-turns` in the Claude step, or give the manual workflow a precise target. |
| Security scanner reports trusted implementation missing | Validate the introduction locally, deploy the reviewed implementation to the trusted base/default branch, then rerun. Coverage was not evaluated. |
| Fix workflow rejects the expected revision | The branch changed after the scan. Scan its new head and review a fresh proposal; do not replace the expected SHA without reviewing the new snapshot. |
| No native suggestion appears | Only the deterministic allowlist and newly added diff lines qualify. Use the advisory recommendation or the reviewed workflow link; arbitrary model-generated edits are not applied. |

## References

- [Claude Code GitHub Actions](https://code.claude.com/docs/en/github-actions)
- [Claude Code Action repository](https://github.com/anthropics/claude-code-action)
- [GitHub Models documentation](https://docs.github.com/en/github-models)
- [OpenAI API reference](https://platform.openai.com/docs/api-reference)
- [GitHub Actions security hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)

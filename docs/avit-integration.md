---
title: "ServiceNow AVR (AVIT) workflows"
description: "Fetch, review, and resolve ServiceNow AVIT findings with recorded evidence and explicit write actions."
---

# ServiceNow AVR triage integration: from finding to recorded decision

:::info At a glance
- **What it's for:** Review ServiceNow AVIT vulnerability records with evidence and write the outcome back after you confirm.
- **Who it's for:** Teams that track vulnerabilities in ServiceNow.
- **Before you start:** ServiceNow access with an OAuth client, and a model provider.
:::

A scanner alert is not yet a decision. Threatlint connects a ServiceNow
Application Vulnerable Item (AVIT) to its source or runtime evidence, produces a
review report, and records the outcome where the team tracks the work.
Proven false positives can be closed. True positives, including conservative decisions
with unresolved evidence, keep their uncertainty and need follow-up.

**Review and write-back are separate responsibilities.** The reviewer supplies the
evidence and disposition. The CLI or Workbench performs authorized ServiceNow and
Semgrep writes. The optional [orchestrator](avit-orchestrator.md) only schedules
application-supplied handlers; it does not automate this integration by itself.

For a read-only issue inbox, use **Issue management → Pull issues** instead. That
workflow reads AVITs using the existing ServiceNow settings; it does not run a model,
attach a review, close an AVIT, or tune a rule. This guide covers the separate review
and write-back workflow.

## Shortest working path

In your own terminal, complete setup. Never paste credentials into chat:

```bash
threatlint setup
threatlint setup --check
```

Then, in Claude Code with Threatlint installed:

```text
/fp-review AVIT000000095938462
```

Claude Code, Codex, Copilot, and the Claude API use the same headless review and
write-back runner. Select the provider you are signed in to (or supply the
Claude API key):

```bash
threatlint run fp-review --provider codex \
  --avit AVIT000000095938462 --resolve-avits --yes
# Or discover every AVIT associated with an ISST's exact repository and branch:
threatlint run fp-review --provider copilot \
  --isst ISST0035374 --resolve-avits --yes
```

Use `claude-code`, `claude`, `codex`, or `copilot` for `--provider`. Repeat
`--avit` for additional records or `--isst` for additional tasks. An ISST run
reads its organization, project, repository name or URL, and branch (including
a linked scan assessment when the task stores those fields there), then
reviews the AVITs matching that exact identity. Do not combine `--isst` with
an explicit AVIT list. This command fetches each AVIT,
checks out its recorded repository and branch, reviews the evidence, attaches
its PDF report and one-page PDF summary, and applies the disposition. It prints each result and removes
the temporary checkout and report files. An AVIT with a true-positive verdict
gets the report and a work note while staying open. A false positive gets the
report, a closure request, and scoped Semgrep triage. For SAST and Secrets, the
runner also asks the selected model to repair a missing or invalid rule proposal.
If the proposal fails validation, the AVIT can still close with its PDF report. If re-examining the code during that repair establishes a true positive instead, Threatlint continues as a true positive: it attaches the revised report with a disposition-history note, adds the true-positive work note, leaves the AVIT open, and opens a fix PR when the patch validates. A later revision that returns to false positive stops without changing the AVIT, so it is never closed on conflicting evidence. The CLI
does this without Dia or UI actions. Omit `--resolve-avits --yes` for a
report-only AVIT review.

For an ISST, Threatlint also attaches each true-positive PDF report and its
one-page summary to the ISST and comments with direct links to those attachments. If every associated
AVIT completes as a false positive, it comments that the ISST and SCAN request
can be closed; it does not change the ISST state. A partial review or any true
positive keeps that closure suggestion out of the comment.

Or open **Finding triage** in the Workbench, select **ServiceNow** as the finding
source, enter an AVIT, SCTASK, or ISST, and choose **Start review set** with the
configured model. The desktop app requires a [sign-in](profiles.md#sign-in-to-the-desktop-app);
`npm start` does not. The selected model and connected services still need their own configured
access. **These workflows can write to ServiceNow and Semgrep**; use records and credentials you are
authorized to change.

For explicit control, run the underlying stages:

```bash
threatlint avit fetch AVIT000000095938462 -o avit.md
threatlint avit checkout AVIT000000095938462 --dir avit-checkout
# Review avit.md against avit-checkout; create review.md and review.pdf.
threatlint avit resolve AVIT000000095938462 \
  --report review.md --pdf review.pdf --checkout avit-checkout
```

The CLI asks before writing. Add `--yes` only after reviewing the verdict for a
noninteractive run. The report must name this AVIT in `**Original finding**:` and
state `**Disposition**: TRUE POSITIVE` or `FALSE POSITIVE`.
If the evidence cannot establish either claim, use **TRUE POSITIVE** with
`**Decision basis**: CONSERVATIVE DEFAULT` and name the gaps. Legacy `AMBIGUOUS`
reports are normalized to this unverified decision without discarding their uncertainty.
`resolve` reads Markdown and attaches the PDF report (or a Word file from earlier runs); it does not generate either report.
It renders the one-page PDF summary from the Markdown and attaches it beside the full
report as `[ONE PAGER SUMMARY] <report name>.pdf`. If the summary cannot be
rendered, `resolve` stops before changing the AVIT. To preview the summary first, run
`threatlint one-pager review.md summary.pdf --avit AVIT...`.
Use `--snow-instance URL` or saved instance settings, and `--aws-profile PROFILE`
when credentials come from a named AWS profile. Fetch also accepts repeated
`--avit` values or `--avit-file` containing a list of numbers.

**Read the operation receipts.** ServiceNow can override requested state values.
Threatlint records attachment, closure, finding triage, and rule deployment separately.
After verified FP attachment and closure, `avit resolve` exits `3` when the Semgrep
triage scope cannot be isolated and `4` when rule tuning could not complete.
A combined scope and tuning refusal returns `4` with both reasons. When ServiceNow
does not complete the write-back (it cannot be reached, refuses or fails a request, or
does not confirm a write), or the ServiceNow session cannot start (credentials, the
instance address, the TLS trust store), `avit resolve` exits `6`: fix the cause and
resolve again with the same report. Other operational failures return `1`. See [Exit codes](ci-templates.md#exit-codes). A close skipped because another
writer already closed or changed the AVIT returns `0` with a `SKIPPED:` line, and
a step that waited out another Threatlint process's lock returns `1`; see
[Concurrent writers](#concurrent-writers).

The headless runner emits a `finding_review_result` JSON summary. A closed FP with
`status: "rule_not_tuned"` or `"triage_blocked"` counts as a completed AVIT.
An operational scanner failure after closure sets `closed: true`,
`status: "semgrep_error"` and makes the batch exit nonzero. A TRUE POSITIVE
counts as completed once its report is attached, including when its fix PR is
skipped, blocked pending evidence (`pull_request.status: "blocked"` with
`unverified: true`), or not prepared because its validated evidence got no valid
patch (`"blocked"` with `unverified: false`; the runner prints a `!` warning).
The confirmed (not unverified) evidence still failing validation after the
follow-ups, or a fix PR publication error, clears completion and makes the
batch exit nonzero.

## One-time setup

Setup checks for ServiceNow OAuth credentials, an Azure DevOps PAT, a Semgrep
API token, and the local Semgrep executable. Model review and ServiceNow write-back
can proceed when Semgrep is unavailable. Cloud triage requires the API token.
Validating new rule proposals also requires the local engine.
In the app, service credentials are under **Settings → Integrations**: choose **Connect** on the **ServiceNow AVR** row, and connect each Azure DevOps organization on the **Azure DevOps** row.

| Need | Configure / verify |
| --- | --- |
| ServiceNow instance and OAuth client | `threatlint setup` / `threatlint setup --check` |
| Azure DevOps service-account PAT in Parameter Store | `threatlint ado service-account --parameter <adoPatParameter> --organization <org> --aws-profile <profile> --region <region>` / `threatlint ado status` |
| Semgrep deployment token with Web API access | `threatlint semgrep login` / `threatlint semgrep status` |
| Local Semgrep executable | Install the CLI and verify `semgrep --version`; Community Edition satisfies this installation check |
| False-positive rule proof | A Semgrep login and matching Pro engine: `semgrep login`, then `semgrep install-semgrep-pro`. Rule proof does not fall back to Community Edition |
| GitHub-hosted source | `threatlint github login` ([GitHub App](github-app.md)) or `gh auth login`; verify `threatlint github status` |
| AWS-backed credentials, if used | `threatlint aws login`; verify `aws sts get-caller-identity --profile appsec` |

Ordinary [security scans](security-scanner.md) can use Semgrep CE without a login.
That is separate from the Pro proof and authenticated platform operations used by
false-positive tuning here.

When `adoPatParameter` is configured, it is the authoritative credential source
for the listed `adoOrganizations`, ahead of personal PATs in environment variables
or local credential stores. The service-account PAT is read at runtime and kept
only in memory, so Parameter Store rotation takes effect without copying a new
secret into local settings. An unavailable parameter or an organization outside
the configured list stops ADO access instead of using a personal identity.
`--aws-profile` selects the AWS identity for the run; `awsProfile` is the configured
default. Use Code: Read & write and repository permission to create branches and
pull requests for proposed fixes. Legacy `threatlint ado login` remains available
only when no shared parameter is configured.

For `--isst`, the ServiceNow OAuth client needs read access to the `task` table
or `sys_db_object` metadata, read and comment/attachment access to the concrete
ISST task table, read access to a linked scan assessment when used, and read
access to AVITs. The CLI follows `task.sys_class_name` or a unique Information
Security task class in metadata. Set
`THREATLINT_SNOW_ISST_TABLE` when the instance hides both discovery paths.
An empty task response can also mean the OAuth client lacks row access; grant
the table ACL before relying on an ISST run.

Organization defaults are optional. Environment variables override
`~/.threatlint/org.json`:

| `org.json` key | Environment variable |
| --- | --- |
| `ssoUrl` | `THREATLINT_AWS_SSO_PORTAL_URL` |
| `awsProfile` | `THREATLINT_AWS_PROFILE` |
| `awsRegion` | `THREATLINT_AWS_REGION` |
| `adoPatParameter` | `THREATLINT_ADO_PAT_PARAMETER` |
| `adoOrganizations` | `THREATLINT_ADO_ORGANIZATIONS` |
| `snowClientIdParameter` | `THREATLINT_SNOW_CLIENT_ID_PARAMETER` |
| `snowClientSecretParameter` | `THREATLINT_SNOW_CLIENT_SECRET_PARAMETER` |
| `semgrepTokenParameter` | `THREATLINT_SEMGREP_TOKEN_PARAMETER` |
| `semgrepDeployment` | `THREATLINT_SEMGREP_DEPLOYMENT` |

```json
{
  "ssoUrl": "<your-aws-sso-url>",
  "snowClientIdParameter": "/<prefix>/servicenow/client-id",
  "snowClientSecretParameter": "/<prefix>/servicenow/client-secret",
  "semgrepTokenParameter": "/<prefix>/semgrep-token",
  "semgrepDeployment": "<deployment-id>"
}
```

Unset parameter names disable that Parameter Store lookup; configure credentials
through setup, login commands, or Workbench Settings instead. ServiceNow settings
use `~/.threatlint/servicenow.json`; Azure DevOps and Semgrep use the OS credential
store when available, with owner-only JSON fallbacks. A secret saved in these files is
encrypted with the key in `secrets.key` beside them (see
[Secrets at rest](workbench.md#secrets-at-rest)). `THREATLINT_HOME` relocates
this configuration. On Windows, `~` means `%USERPROFILE%`.

Behind a TLS-inspecting proxy, Threatlint can build
private per-process `~/.threatlint/ca-bundle-*.pem` files from macOS/Windows trust
stores and pass them to its HTTPS clients and external tools. Cleanup is best
effort on normal process exit. Fix certificate trust rather than disabling TLS.

## Process flow

```mermaid
flowchart TD
    A["Fetch AVIT evidence"] --> B["Checkout source when available"]
    B --> C["Review; write Markdown and PDF reports"]
    C --> D["Confirm write-back; attach PDF report and one-page summary"]
    D --> E{"Disposition"}
    E -- "TRUE POSITIVE" --> F["Add work note with evidence gaps; leave state unchanged"]
    E -- "FALSE POSITIVE" --> G["Request closure; report stored state"]
    G --> H{"CodeSecurity and Semgrep enabled?"}
    H -- no --> I["Inspect outcome"]
    H -- yes --> J["Match and ignore finding"]
    J --> K["SAST / Secrets: attempt proof-gated rule tuning"]
    K --> I
```

### Scope and repository target

AVIT numbers accept `AVIT` plus 7–15 digits. Non-CodeSecurity records are also
reviewable: use their affected asset, scan details, proof, and vulnerability
definition, plus source when present. They do not receive the resolver's Semgrep
step.

CodeSecurity classification prefers ServiceNow's evaluated `sysrule_view` rule;
when unavailable, it falls back to SCM Tool and Repository fields. Security
Finding Source selects SAST, SCA, or Secrets; it does not decide review scope.
A Semgrep Supply Chain rule ID (`ssc-…`) marks a finding as SCA even when its
Finding Source is blank.

Checkout uses form labels resolved through `sys_documentation`: SCM Tool,
Organization Name, Project Name, Repository, Project Branch, and File Path.

- **Azure DevOps:** `https://dev.azure.com/{Organization}/{Project}/_git/{Repository}`.
  Each organization uses its own saved PAT, with Entra authentication as a fallback.
- **GitHub:** `https://github.com/{Organization}/{Repository}`.
- **Bitbucket Cloud:** SCM Tool `Bitbucket`; `https://bitbucket.org/{Organization = workspace}/{Repository}`.
- **Bitbucket Data Center:** SCM Tool `Bitbucket Data Center` (or `Bitbucket Server`, `Stash`); `{server}/scm/{Project = key}/{Repository}.git`,
  with the server from the Organization Name, `THREATLINT_BITBUCKET_URL`, or the one saved server. See [Bitbucket](bitbucket.md).
- **GitLab:** SCM Tool `GitLab.com`, `GitLab Self-Managed`, `GitLab Dedicated` or `GitLab`; `{instance}/{Organization = group path}/{Repository}.git`,
  with a self-managed instance from the Organization Name, `THREATLINT_GITLAB_URL`, or the one saved instance. See [GitLab](gitlab.md#servicenow-avits).
- **Renames:** after an ADO “not found,” Threatlint can follow the repository GUID
  retained by Semgrep to its current name. Semgrep matching keeps the original name.
- **Deleted branch:** checkout can fall back to the default branch and reports it.
  This is not evidence that the finding was absent on the scanned branch.
- **Large repository:** after `THREATLINT_CLONE_TIMEOUT` (default 600 seconds), ADO
  can download the flagged folder through the Items API; GitHub can use sparse
  checkout. State the reduced review scope.
- **No repository:** other-tool findings can be reviewed from AVIT evidence alone.

Clones are shallow and single-branch. Git credentials are supplied through the
environment rather than embedded in clone URLs.

For SAST, trace the source to the sink. For SCA, establish the resolved version and
whether the vulnerable feature is reachable. For Secrets, assess credential
plausibility without printing the value: cite path, line, and key name instead.

A Secrets true positive is remediated by rotation, not by a code change, so its
**Proposed Fix** never shows before/after code: such code would have to repeat the
credential. The headless review prompt, the Workbench review guidance, and the
evidence follow-ups ask a Secrets review for these steps instead: revoke and rotate
the credential with its issuer, load the replacement at runtime from a secret store
or a CI/CD secret variable, and remove the value from source and Git history. Any
code shown names the variable or secret and uses a placeholder for the value.
Other findings still get concrete before/after fix code.

### Write-back

Threatlint attaches one PDF report and its one-page PDF summary to the AVIT.
A manual `avit resolve` uses `<AVIT>-threatlint-fp-review.pdf` and
`[ONE PAGER SUMMARY] <AVIT>-threatlint-fp-review.pdf`. Workbench and headless
reviews add a UTC timestamp suffix to both names to identify the review. The
summary leads with the verdict and a one-sentence bottom line on a single US
Letter page; the PDF report keeps the full evidence.

`--attachment-name NAME` sets the report name. With `--unless-newer-report`, the
name must carry the timestamp (`<AVIT>-threatlint-fp-review-<YYYYMMDDTHHMMSSffffffZ>.pdf`),
and `resolve` changes nothing and exits `1` when the AVIT already has a Threatlint
report with a later timestamp. A report with the same timestamp is this review's own
earlier upload and is replaced as usual. Only stamped reports count: a manual
`resolve`'s unstamped `<AVIT>-threatlint-fp-review.pdf` is never treated as newer, and
is replaced like any earlier Threatlint report. Use it when resolving a finished
review again after an exit `6`, so an older review never replaces a newer one. A
Workbench retry of a kept review passes this flag.

ServiceNow cannot overwrite an attachment, so every Threatlint write replaces
earlier reports by deleting them first. Before uploading a report for an AVIT,
Threatlint deletes that record's earlier Threatlint reports for the same AVIT:
`<AVIT>-threatlint-fp-review[-<timestamp>].pdf` (or `.docx` from earlier runs), Workbench reviews named
`<AVIT>-threatlint-review-<fingerprint>.pdf`, `.docx`, or `.md`, and the one-page summary
of either. It then checks that ServiceNow no longer lists them. If removal fails or
cannot be verified, Threatlint stops before uploading or updating the record.
Other attachments, including other AVITs' reports on a shared ISST or SCTASK, are
preserved. The same replacement applies to `avit resolve`, the Workbench AVIT and
ticket posts, ISST summaries, and SCTASK updates. Removal and upload are separate
ServiceNow requests. If an upload fails after deletion, Threatlint reports the
failed replacement and stops before the state update. The same applies when the
summary upload is not confirmed after the PDF report: the record state is
unchanged, and rerunning the step replaces both. An SCTASK copies the latest AVIT
report and its summary when the AVIT has one.

| Disposition | ServiceNow request | Semgrep |
| --- | --- | --- |
| FALSE POSITIVE | Close with state `3`, substate `3`; note “Closed by Threatlint as a false positive, see attached report.” | CodeSecurity only: triage, then eligible rule tuning |
| Evidence-backed TRUE POSITIVE | Note “True positive, see attached report.”; no state change. This does not reopen an already closed AVIT. | Unchanged |
| Conservative TRUE POSITIVE | Attach and note the unresolved evidence without claiming verification; no state change. | Unchanged |

`THREATLINT_SNOW_FP_STATE` and `THREATLINT_SNOW_FP_SUBSTATE` override the requested
closure values. Business rules may store something else; read the printed result.
The resolver stops before Semgrep processing when ServiceNow does not retain
the requested closed state.

`--skip-semgrep` leaves Semgrep untouched. `--skip-rule-tuning` permits finding
triage but skips rule replacement. Neither option prevents ServiceNow write-back.

`resolve --checkout DIR` and the standalone `semgrep --checkout` command clean up
checkouts marked as created by Threatlint, including after an error; `--keep-checkout`
retains them. Existing unmarked user repositories and report files are preserved.
If storage disappears or cleanup is blocked, Threatlint reports the remaining cleanup
work without changing a completed triage result. See [Repository storage](setup.md#where-scanned-repositories-are-cloned).

### Concurrent writers

Several Threatlint processes can write to the same records at once: two
Workbenches, a Workbench beside a terminal `threatlint avit resolve`, or a
headless `run fp-review`. So every write holds an advisory lock for its record.
The locks are files under `~/.threatlint/locks/` (`THREATLINT_HOME` relocates
them), shared by every Threatlint process on the machine. They cover writes made
through the Python CLI; writes the Workbench server sends to ServiceNow itself, such
as **Close FP & tune Semgrep…** in the report reader, do not take them (see
[Records in more than one set](#records-in-more-than-one-set)):

| Record | Locked while | Lock folder |
| --- | --- | --- |
| AVIT | `avit resolve` re-reads it, replaces its report and updates it; `avit note`; `avit close-removed` | `locks/avit/` |
| ServiceNow record's reports | Any report replacement (deletion, then upload), including ISST and SCTASK records | `locks/servicenow-record/` |
| Semgrep finding | Triage from its re-read through the write and the read-back (`avit resolve`, `avit semgrep`) | `locks/semgrep-finding/` |
| Semgrep rule | Tuning from reading the live tuned rule through proof, publication and policy activation | `locks/semgrep-rule/` |

A writer that finds its record locked waits up to `THREATLINT_LOCK_TIMEOUT`
seconds (default 30; `0` tries once; at most 3600), then stops before sending
anything for that step:

```text
ERROR: Another Threatlint process (pid 4242, since 2026-12-12 10:05:00 UTC) is updating AVIT000000095938462; this step waited 30 s and sent no write. Retry once that process finishes (THREATLINT_LOCK_TIMEOUT sets how long to wait).
```

That stop exits `1`. After the AVIT has closed, a Semgrep finding or rule that
stays locked is handled like any other Semgrep problem: it is logged for repair
later and `avit resolve` exits `5` (triage) or `4` (rule not tuned). The operating
system releases a lock when its process exits, however it exits, so a crashed run
leaves no stale lock; the lock file itself stays and is reused. The lock orders
Threatlint processes that share one `THREATLINT_HOME`. It does not stop a person,
or a run on another machine, from changing the record, which is why writers also
re-read the record under the lock before they change it:

- **Closing an AVIT** (`resolve` with a false-positive verdict, `close-removed`).
  When the AVIT is already closed, by an earlier run, another process or a person,
  Threatlint attaches nothing, does not close it again and leaves Semgrep
  unchanged. It prints `SKIPPED: <AVIT> is already closed in ServiceNow (...)` and
  exits `0`. When the closure is Threatlint's own false-positive closure, the line
  names `threatlint avit semgrep <AVIT>` for a Semgrep step that still needs doing.
  When its state, substate or `sys_updated_on` differ from what the run read first,
  it prints `SKIPPED: <AVIT> changed in ServiceNow after this run read it (...)`,
  lists the changes, and exits `0` without attaching or closing. Review the current
  record, then resolve again.
- **Adding a note** (a true-positive `resolve`, `avit note`). Notes change no
  state, so they only take the lock; a true positive on a closed AVIT keeps its
  informational result.
- **Ignoring a Semgrep finding.** Triage re-reads each requested finding under its
  lock. One already ignored is reported as
  `✓ Semgrep #<id> already ignored; no triage write needed for it`. One another
  writer moved out of open (fixed, reviewing, provisionally ignored) is reported as
  `! Semgrep #<id> is <state>, not open: another writer changed it ...` and gets no
  write. The triage audit lists the skipped findings (`skipped_changed` when nothing
  was left to write). A requested finding missing from the exact scope still stops
  triage, as before.
- **Tuning a rule.** A second process tuning the same rule waits, then starts from
  the tuned rule the first one left live.

The headless runner counts a close skipped because the AVIT was already closed as
completed (`closed: true`). A close skipped because the AVIT changed is not
completed: the AVIT stays open without this report, and the batch reports it.

### Credential redaction

The reviewer is told never to print a credential; redaction enforces it. Before a
draft reaches a follow-up prompt, the PDF report, its one-page summary, ServiceNow,
or a fix PR, Threatlint replaces every credential-like value it finds in the
flagged file, the other files in its directory, and the AVIT evidence with
`[REDACTED]`. The headless runner (`src/threatlint/avit_redaction.py`) and the
Workbench (`web/lib/checkout-redaction.cjs`) apply the same rules and are tested
against the same cases (`web/tests/fixtures/checkout-redaction-cases.json`):

- Provider token shapes anywhere: OpenAI, GitHub and AWS keys, Okta API tokens,
  and JWTs such as Okta OAuth access tokens.
- The credential after an `Authorization` scheme: `Bearer`, `Basic`, or `SSWS`.
- The value of a credential-named key (password, secret, token, API key, access
  or private key, credential, authorization) in YAML, JSON, `.properties`, `.env`,
  query strings, connection strings, and XML attributes. Short values count: six
  or more characters with a letter and a digit or symbol, such as a short password.
- XML: the text of a credential-named element (`<password>`,
  `<stringProp name="password">`), the `value` of an element whose `name` or `key`
  names a credential (`<add key="ClientSecret" value="…"/>`), JMeter header and
  argument values whose name is a credential (an `Authorization` header, a
  `client_secret` argument), and any long letter-and-digit value in a data file.

References such as `${OKTA_TOKEN}`, `{{ token }}`, or `$TOKEN`, and unquoted
variable names in source code, are kept so the report stays readable. The
evidence follow-up masks the same values in the source excerpts it sends back to
the reviewer. Redaction is a heuristic: review sensitive content before sharing.

### Semgrep tuning

Threatlint correlates a single Semgrep finding by project, branch, file, rule,
and line. An exact line takes precedence over neighboring lines, including when
the exact finding is already ignored. A unique candidate within three lines can
resolve a numeric AVIT or report location. Multiple equally plausible IDs block triage.
A Secrets AVIT names only a service type (for example AWS), which is never treated as a rule:
when no `--semgrep-rule-hash-id` is given, the open Secrets finding at that exact location is
matched and its own `ruleHashId` is used. If findings with different rules share the location,
nothing is changed and you choose one with `--semgrep-rule-hash-id`.
When the AVIT lacks a line, Threatlint looks for an exact, unique single-line
scanner excerpt in the named checkout. The original rule or one exact Semgrep
finding must corroborate that location before any scanner write. Supply the original
scanner line and revision when the excerpt is ambiguous or the checkout has moved.
A Semgrep ignore can immediately affect
other refs with the same fingerprint. Threatlint checks the project's findings
across refs before submitting IDs and stops when it cannot establish the requested
scope. A fingerprint collision leaves the Semgrep findings in place and records
the peer finding IDs, refs, and statuses in the local audit. Independently requested rule tuning
can still proceed through its proof and policy checks. If a write was attempted,
Threatlint checks the affected IDs in the response and reads back their stored
status. An unverified write stops further Semgrep updates.
[Semgrep triage behavior](https://semgrep.dev/docs/for-developers/resolve-findings-through-app#triage-behavior-across-refs-and-branches)

SCA receives triage only because it has no Code or Secrets rule to replace.
Threatlint never attempts rule tuning for SCA: the review prompt asks for no
tuned rule, local `tune-report` skips `ssc-` rules, and `tune_rule` refuses one.
SAST and Secrets rule tuning uses the flagged file and a proposed rule with
fixtures:

1. Start from real rule source:
   `threatlint semgrep rule-base <rule> --kind <sast|secrets> -o rule-base.yaml`.
   This returns an active tuned rule when available, otherwise the original.
2. Put the complete YAML after `**Tuned rule**:` and a fenced fixture block after
   `**Tuned rule fixtures**:` in the report. Keep at least one `ruleid:` true-positive
   case and one `ok:` false-positive case.
3. Validation uses the matching Semgrep Pro engine and requires valid rule syntax, passing `semgrep --test` fixtures, and
   original-rule matches on both fixture shapes. A tuned rule that matches the
   exact flagged checkout line fails validation, even when the original rule
   cannot reproduce the finding locally.
4. After proof, publish `org_private`. Legacy policy replacements enable the
   tuned rule in `MODE_MONITOR` before disabling the original. Unified policies
   select a versioned private rule for the exact project. A direct rule selection
   or an exact open finding must establish the original rule's association.
   Threatlint dry-runs the project exceptions, applies them against the observed
   policy version, and reads the policy back before reporting deployment.
   [Semgrep policy tuning and rollback](semgrep-policies.md)

An existing tuning is checked against the flagged location. If it still reports
the line, the proposed extension must preserve its existing exclusions; conflicting
proposals are rejected. Pro/interfile findings may rely on fixture proof when the
local checkout cannot reproduce the line.

Workbench and the headless runner check the proposed rule and fixtures against
the flagged file. The configured model gets up to two attempts to repair an
invalid proposal. When proof is still missing, Threatlint attaches the reviewed
PDF report, requests closure of the evidence-backed FP, and reports **Rule not
tuned** with the remaining reason. Failed report replacement, unconfirmed
closure, and an explicitly conflicting verdict still require attention.

### Semgrep follow-ups logged for repair later

A Semgrep problem never fails an AVIT review once its report is attached and its
verdict applied. This covers a tuned rule that does not pass its fixtures, a
tuning check that cannot run, triage blocked by findings that share the
fingerprint, and a Semgrep lookup or write that fails after the AVIT closed. The
review completes with a warning, and each case is appended to
`~/.threatlint/semgrep-tuning-backlog.jsonl` (`THREATLINT_HOME` relocates it).
An entry records the AVIT, stage (`tuning`, `triage`, or `semgrep`), reason,
rule, repository, branch, file and line, report attachment name, and any proposed
tuned rule. It never records credentials. List the follow-ups with:

```bash
threatlint avit tuning-backlog          # readable list
threatlint avit tuning-backlog --json   # one JSON object per follow-up
```

When a finding's fingerprint is shared with findings on other branches, Threatlint
never sends the triage write, because Semgrep would also ignore those branches'
findings without evidence about them. If the tuned rule was verified in the same
run, that write is not needed: the review completes normally with **Semgrep
triage not needed**, nothing is logged, and each other branch's finding clears on
its next scan wherever the code is the same. Without a verified tuned rule, the
blocked triage is logged as a `triage` follow-up.

Repair a logged rule with the Semgrep step below once its cause is fixed.
`threatlint avit resolve` exits with code 5 when the AVIT closed but a Semgrep
step was logged for repair later.

## Re-running the Semgrep step

If Semgrep acknowledged extra IDs, use the named triage audit to compare the
submitted and returned IDs. Check each finding's branch, triage history, and
current state in Semgrep before making another write. Reopening a finding can
also affect copies on other refs. Threatlint blocks repeat triage for IDs listed
in an unresolved write audit on this machine. After reconciling the incident,
retain that audit with the resolution record in an archive outside the active
`~/.threatlint/triage/*.json` set.

For an AVIT already displayed as Closed with Threatlint's false-positive note:

```bash
threatlint avit semgrep AVIT000000095938462 --line 42
# Also retry tuning with a reviewed report and a fresh checkout:
threatlint avit semgrep AVIT000000095938462 --line 42 \
  --report review.md --checkout avit-checkout
```

This is a write command, not a preview; it has no confirmation prompt. Select the
deployment with `--semgrep-deployment`, `THREATLINT_SEMGREP_DEPLOYMENT`, or
`semgrepDeployment` in `org.json`. Without a selection, the token must have one
deployment. Findings endpoints use its slug; policies and Secrets use its ID.

## Catalog tasks (SCTASK)

Review the AVITs named in a task before closing the request:

```bash
threatlint sctask avits SCTASK14120565
# Review and resolve each returned AVIT.
threatlint sctask close SCTASK14120565 --yes
```

`/fp-review SCTASK14120565` and the Workbench also accept tasks. Each AVIT gets
its own decision; a requester's proposed verdict is not evidence. Task closure
reads AVIT outcomes and attached PDF reports, copies reports to the task, and
adds a “Closed by Threatlint” summary. It requests Closed Complete (`3`, overridden
by `THREATLINT_SNOW_SCTASK_CLOSED_STATE`) only when every outcome is a decided,
non-conservative TRUE POSITIVE or FALSE POSITIVE with its report; otherwise it
comments and leaves the task open. True-positive
AVITs still need remediation. OAuth access must include `sc_task` and attachments.

## Information Security tasks (ISST)

An ISST identifies its AVITs by its exact repository and branch rather than by a
list in a description. List and summarize them the same way as a catalog task:

```bash
threatlint isst avits ISST0012345
# Review and resolve each returned AVIT.
threatlint isst summarize ISST0012345 --yes
```

`/fp-review ISST0012345` and the Workbench also accept ISSTs, as does
`threatlint run --resolve-avits --isst ISST0012345 --yes`. Summarizing attaches
each **true-positive** AVIT's PDF report to the ISST and adds a comment that lists
the attached reports (and, when every reviewed AVIT was a false positive, notes the
ISST and SCAN request can be closed). **Threatlint never closes an ISST**: true
positives need remediation, so closure stays with the owner. Each false-positive
report stays on its closed AVIT. The ISST's concrete task table is resolved through
`task.sys_class_name` (override with `THREATLINT_SNOW_ISST_TABLE`); OAuth access must
include that table and its attachments.

## Workbench: Finding triage

The Workbench reviews AVITs concurrently, including AVITs expanded from SCTASKs
and ISSTs (an ISST may name any number). Each list you start is a **review set**, and
several sets can run at once, beside DefectDojo and SonarQube sets and scan report and
ticket imports. **Parallel reviews** caps how many of one set's AVITs are in review at
once: it defaults to **3** and accepts **1–8**, and **1** reviews that set one finding at
a time. There is no total AVIT limit. Each review uses its own checkout and report, so a
slow finding does not block the next available review slot. The slots are shared by
every ServiceNow, DefectDojo, and SonarQube set in the Workbench
(`THREATLINT_REVIEW_SLOTS`, default **8**, or **4** in the web app), and up to
`THREATLINT_REVIEW_SETS` of those sets run at once, counted together (default **4**, or
**2** in the web app); a start beyond that is refused until a set finishes or is
stopped. Updates to ServiceNow, Semgrep, and fix PRs, and SCTASK and ISST finalization,
run one at a time across every set and the Workbench's manual writes, so two writers
never update records or tune rules concurrently.

Sets belong to the Workbench, not the page: leaving Finding triage, reloading, closing
the tab, or a dropped connection does not stop them. Returning, from any tab, lists every
set, replays each running set's history, and continues with live progress. **Stop** on
a set's row or header stops that set only, from any tab, and quitting the Workbench ends
every set. The headless CLI (`threatlint avit headless`) has no AVIT limit
either; long lists are fetched from ServiceNow in batches. Each card shows fetch, checkout, model review, report, and
write-back. One failure does not stop the remaining AVITs. Missing repositories
trigger an ADO removal check before a no-report closure is attempted. A SCTASK is
closed once its AVITs have non-conservative decisions and reports; an ISST gets its true-positive reports attached
and a comment and is left open (Threatlint never closes an ISST).

**Stop is not rollback.** Stop prevents the set's queued reviews and updates from
starting and cancels its active review/fetch stages. An external update that has
already started finishes before the set stops. Network or API failures can still
leave partial external updates.

Each set attempts to remove local reports, history entries, and working files even
when a review or external update fails. When the update succeeds, nothing is kept
locally. A copy of the finished redacted report and its PDF is kept when `avit resolve`
exits 6, when it cannot start or reaches its time limit, when it is interrupted or
crashes (it ends without an exit code, or exits 1 without an `ERROR:` line and with a
Python traceback or no `!` outcome line of its own), or when the set is stopped before
the update starts; see [ServiceNow updates to retry](#servicenow-updates-to-retry).
Other failures are not kept, and neither is a review whose update `resolve` already
confirmed (the report attached and the false positive closed or its state kept by
ServiceNow, or the true positive's work note added) before it failed or stopped: a retry
would only add the work note or closure again. Check each result for a successful
attachment before relying on ServiceNow as the retained copy, and address any reported
cleanup warning.
Credential-like values in the flagged file, neighboring files, and the AVIT evidence
are heuristically redacted from the generated report (see
[Credential redaction](#credential-redaction)); still review sensitive content before sharing.

The desktop app bundles Python source under `Resources/python`. It chooses an
interpreter favoring `keyring` (PDF export needs only the standard library); set `THREATLINT_PYTHON` if needed.

### Records in more than one set

Within one set, a record named more than once is reviewed once. Across sets, one set
works on a record at a time: the first set to claim an AVIT, SCTASK, or ISST reviews
and updates it, and every other running set that names it waits and then shows that
result, marked with the set it came from, without a second review or a second
ServiceNow update. A set started after the record was decided reviews it again, as any
rerun does; sets that were already running when it was decided keep using that result.
A waiting record holds no review slot, and each set works through its own
records first. If the set holding an AVIT stops before deciding it, or fails before its
ServiceNow update began, the next waiting set takes the AVIT over and reviews it with its
own model, credentials, and AWS profile. An error once the update began is shown in every
set, so a partly updated AVIT is not updated again. A SCTASK or ISST is different: when its
holder stops before finalizing it, the waiting set does not finish it, and the card asks you
to start that record again in a new set.

This coordination covers one Workbench process. Separate web app users, a stdio MCP
server that runs without the app, and CLI or CI runs (`/fp-review`, `threatlint run fp-review`,
`threatlint avit headless`) are not coordinated with the Workbench or with each other,
so two of them can review the same record. Their write-backs through the Threatlint
CLI, including the Workbench's own `avit resolve` step, hold per-record locks on the
same machine and re-read the AVIT before closing it, so a later writer skips a close
that another one already made (see [Concurrent writers](#concurrent-writers)). Manual
writes in the same Workbench, such as **Close FP & tune Semgrep…** in the report reader,
Sidekick AVIT closures, and posting an uploaded report to ServiceNow, are refused with a
message naming the set while a set holds the record, and otherwise run one at a time with
the sets' updates; see [Writes outside review sets](review-orchestration.md#writes-outside-review-sets).
They update ServiceNow from the Workbench server outside the per-record locks, so another
Workbench or a terminal run does not wait for them. Do not point those at the same
records at the same time.

### ServiceNow updates to retry

A kept review stays in the Workbench state directory (`pending-writebacks/`, readable
only by the Workbench user) for up to 14 days, at most 200 at a time, with the
ServiceNow instance it was reviewed for. The checkout is never kept. At most one review
of an AVIT is kept for each instance: when a newer review of the same AVIT on the same
instance starts its update, in any set, it replaces the kept one, and that set's log
says so.

Retry or discard a kept review under **ServiceNow updates to retry**, above the review
sets on the Finding triage page; each item shows the instance it was kept for. A retry
runs `avit resolve` again with the kept report, the attachment name chosen when it was
kept, `--unless-newer-report`, and no checkout (Semgrep steps for a false positive clone
the AVIT branch themselves). It never opens a fix PR. A retry runs beside the review
sets, so sets can start while it runs and it can start while they run, but one retry
runs at a time in the Workbench. It claims the AVIT as a set does (see
[Records in more than one set](#records-in-more-than-one-set)):

- While a set is reviewing or updating that AVIT, the retry is refused with a message
  naming the set; retry once that set has decided it. When that set's update reaches
  ServiceNow, its newer review replaces the kept one.
- A set that names the AVIT while the retry holds it waits, then shows the retry's
  result, marked as coming from **the ServiceNow update retry of Set N** (the set that
  kept the review), without a second review or update. If the retry ends before its
  update started, the waiting set reviews the AVIT itself.
- Its update takes its turn in the update lane with every set's updates and the
  Workbench's manual writes, and its item says when it is waiting for that turn.
  Quitting the Workbench takes a waiting retry out of the lane, writes nothing, and keeps
  the review; a retry already updating ServiceNow finishes first.

Every open Workbench page shows the retry's progress on its item. While the Workbench
still lists the set that kept the review, the retry's steps are added to that set's log,
so its card and counts show the retry's result after a reload too. A retry is refused,
and ServiceNow is not changed, when ServiceNow is now set to a different instance than
the one the review was kept for (set it back, or discard the review), or when a newer
Threatlint report is already on the AVIT. When an earlier error said ServiceNow may or
may not have applied a PATCH, the Workbench asks before this and every later retry of
that review, and refuses a retry the page did not confirm: check the AVIT first, because
a retry can add a second work note or closure. Errors say so when ServiceNow's reply to
a write was lost, a gateway or ServiceNow returned HTTP 500, 502 or 504 to it, `resolve`
reached its time limit or was stopped by a signal, or it crashed after attaching the
report. A kept review is removed when its retry's update is on the AVIT: a false
positive is attached and closed (or ServiceNow kept its state), or a true positive is
attached and noted, even if `resolve` then failed. After any other outcome it stays kept
with its latest error until you discard it or it expires. If it cannot be removed after
its update reached ServiceNow, it is listed with Discard only, and the Workbench refuses
to retry it; when even that mark cannot be saved, the refusal lasts only until the
Workbench restarts, so discard it. A retry does not finalize a SCTASK or ISST from the
same set again; re-run that task in a new set afterwards.

ServiceNow requests in the CLI get up to three attempts on transient failures: a
failed connection is retried for every request; a lost reply, or HTTP 502 or 504, only
for reads, deletes, and the OAuth token request, since another POST or PATCH may
already have been applied; HTTP 429 and 503 for every request, honoring `Retry-After`
up to 60 s. Other HTTP errors are not retried. When a write's reply is lost or it gets
HTTP 500, 502 or 504, the error says ServiceNow may or may not have applied it; check
the AVIT before resolving again. A TLS certificate failure, or a local TLS configuration
error, is never retried.

## Workbench: report reader

**Close FP & tune Semgrep…** calls `/api/servicenow/close-false-positive`.
The separate `/api/semgrep/false-positive/{matches,ignore}` endpoints re-match
findings server-side. This is a separate Workbench path, not the queue orchestrator.

## Dynamic-scan (Invicti DAST) AVITs

An Invicti Dynamic finding names a URL, not a repository. Supply the source and
branch to validate in a local Docker sandbox, rather than contacting that origin:

```bash
threatlint avit dast AVIT0000000900001 --repo <https-repo-url> --branch <branch> --work dast-run
threatlint avit dast --avit-file tests/fixtures/dast/invicti-xss-search.json \
  --repo <url-or-local-path> --branch <branch> --work dast-fixture
```

The default sequence is **provision → deploy → test → probe → teardown → review**.
It builds the app and detected backing services, uses synthetic configuration,
runs repository tests, and sends at most eight planned vulnerability probes plus
passive response checks. Evidence is written to `evidence.md`; state is
`dast-state.json`. Builds and pulls can use the network; runtime containers use an
internal Docker network with no published ports or checkout mounts. The repository
is cloned under the configurable repo store (see
[Where scanned repositories are cloned](setup.md#where-scanned-repositories-are-cloned)).

Review is a handoff through `review-request.md` unless you explicitly select
`--review-provider lmstudio|openai|claude` (`--model` overrides the model).
The expected report is `fp_review.md`, with the same Original finding/Disposition
fields as above, plus Severity and Confidence. A sandbox missing production TLS,
WAF, proxy, or authentication context cannot prove those edge controls vulnerable.

```text
**Original finding**: <AVIT>; <vulnerability>; Invicti DAST; <METHOD> <path> (<parameter>)
**Disposition**: <TRUE POSITIVE|FALSE POSITIVE>
**Severity**: <CRITICAL|HIGH|MEDIUM|LOW|INFO>
**Confidence**: <CONFIRMED|LIKELY|POSSIBLE>
```

| Control | Use |
| --- | --- |
| Run one stage | `--step STEP --work DIR`, using a stage named above or `resolve` |
| Select app/test behavior | `--service`, `--port`, `--health-path`, `--start-command`, `--test-command` |
| Retain a successful environment | `--keep-env`; later run `--step teardown --work DIR` |
| Explicit write-back | `--step resolve --work DIR` or `--resolve` after a full model-reviewed run; `--report`, `--pdf` (alias `--docx`), `--yes` control inputs/confirmation |
| Review provider | `--review-provider`, `--model`, `--base-url` (LM Studio); prefer provider key environment variables over `--api-key` in shell history |
| Resource limits | `THREATLINT_DAST_CPUS`, `THREATLINT_DAST_MEMORY` |
| Timeouts / images | `THREATLINT_DAST_BUILD_TIMEOUT`, `THREATLINT_DAST_START_TIMEOUT`, `THREATLINT_DAST_TEST_TIMEOUT`, `THREATLINT_DAST_*_IMAGE` |

Only the Docker environment provider is implemented. Resolve renders the PDF when
needed, uses the AVIT resolver, skips Semgrep, and deletes the checkout. No Invicti
API is called: `set_invicti_hook(fn)` supplies an optional callback; otherwise
`invicti_mark_false_positive` only reports the issue ID.

## Pull requests for proposed fixes

Finding triage opens an Azure DevOps, GitHub or Bitbucket PR, or a GitLab merge request, after a true-positive report
has been attached successfully. Bitbucket fix PRs and GitLab fix merge requests push one deterministic commit
to a `threatlint/` branch without changing the checkout; see [Bitbucket](bitbucket.md#proposed-fix-pull-requests) and [GitLab](gitlab.md#proposed-fix-merge-requests). GitHub Enterprise Cloud and Enterprise Server
repositories are supported. The Workbench's **Open PRs for proposed fixes**
option is enabled by default. Headless `run fp-review
--resolve-avits --yes` includes the same step; pass `--no-fix-pr` to skip it.

Before saving or attaching the report, the Workbench uses its configured model
provider to inspect the flagged function, callers, exposure path, controls,
configuration, and tests with read and search tools. Headless mode uses its
selected provider. Threatlint checks the returned evidence and can request up to
two evidence follow-ups on the same checkout. The reviewer receives the original
AVIT and scanner context, bounded source excerpts, the exact gaps, and the prior
draft as untrusted evidence. Threatlint requests a unified diff only after the
true-positive review passes the evidence checks, with up to two follow-ups to
prepare or repair the patch. Secrets findings skip this step, and their prompts ask
for rotation steps instead of fix code.

Preparation requires a non-conservative `CONFIRMED` true positive, substantive
evidence and exploit/exposure reasoning, source references that exist in the
checkout, a fix rationale, regression assertions, and a `**Proposed fix patch**:`
field followed by a fenced `diff` block. The host checks the diff in an isolated
Git index without changing the reviewed files. These checks validate report
structure, source locations, and patch applicability; the reviewer remains
responsible for the semantic evidence and fix assessment.

Only the final report is attached. The publisher rechecks the evidence and
confirms that the target branch still points at the reviewed commit. It then
publishes the proposed change on a separate branch and opens a PR. The PR is
published, not a draft, because drafts notify no one: Azure DevOps adds and
notifies the branch policy's required reviewers, and GitHub requests review
from CODEOWNERS. Threatlint also requests review from up to three developers who
most recently changed the files the fix touches (from the checkout's Git history,
skipping bots and service accounts). On Azure DevOps each author is the account
that pushed their latest commit, which works even when the commit email is a vendor
or personal address; identity search by email (PAT **Identity (Read)** scope) is the
fallback. On GitHub it uses the commit's linked account. An author who cannot be
matched, or who can no longer see the repository, is listed in the result and never
fails the PR. On Azure DevOps, when no author can be added, the people who most
recently pushed to the target branch are asked instead. Read requests that drop on
the network are retried once. A retry
reuses the matching PR or branch; if that PR is still a draft from an earlier
Threatlint version, Threatlint publishes it and requests the same reviewers. The AVIT card and headless result include the PR link.
Static source evidence can confirm a vulnerability without executing an exploit.
Application tests are not run by this publishing step; the PR states that CI and
engineering validation remain due.

Azure DevOps PR publishing needs an identity with permission to create branches,
contribute code, and create pull requests in the repository's organization. In the
Workbench, it uses the Azure DevOps connection saved for that organization in
**Settings → Integrations → Azure DevOps** (a PAT, or a username and password signed
in through Microsoft Entra ID; choose it with **Sign-in type**). The standalone CLI uses
the service-account PAT referenced by the existing `adoPatParameter`, for an
organization in `adoOrganizations`; configure it with `threatlint ado
service-account`. The shared secret is fetched at runtime and not saved locally, and
the CLI never falls back to a personal PAT.

GitHub PR publishing uses the existing GitHub authentication settings. A configured
GitHub App takes priority and never falls back to a personal credential if token
creation fails. Without an App, public GitHub uses `GH_TOKEN` / `GITHUB_TOKEN`, and
Enterprise Server or a data residency host uses `GH_ENTERPRISE_TOKEN` /
`GITHUB_ENTERPRISE_TOKEN`; otherwise the flow uses GitHub CLI credentials for the
configured host.
The App installation needs **Contents: Read and write** and **Pull requests: Read
and write** on the target repository; a PAT needs equivalent repository permissions.
Its private key can use the existing `githubAppPrivateKeyParameter` in AWS Parameter
Store. Configure `THREATLINT_GITHUB_API_URL` or the saved GitHub App API URL as
`https://<enterprise-host>/api/v3` for Enterprise Server, or
`https://api.<subdomain>.ghe.com` for Enterprise Cloud with data residency. The
default is `https://api.github.com`. AVIT checkout and proposed-fix PR operations
use that configured host. See [GitHub App setup](github-app.md).

If further investigation disproves the claim, the final false-positive report
follows the closure and rule-tuning flow. For a true positive that remains
unverified, successful attachment completes the review, and Threatlint shows the
fix PR as blocked with its remaining evidence gaps. A Secrets finding whose
evidence passes the checks never gets a fix PR: the remediation is revoking and
rotating the credential and removing it from source and Git history, and a
patch would have to reproduce the credential, so Threatlint shows the fix PR as
skipped with that reason. If another finding's evidence passes but the patch
follow-ups cannot produce a validated patch, the report stays attached, the
AVIT stays open, and the item ends with the warning **Fix PR not prepared**
(counted as noted in the Workbench; a `!` warning line in headless runs). If the evidence of a confirmed finding still fails
validation after its follow-ups, or fix PR publication fails, Threatlint
reports the error alongside the completed ServiceNow work. Unsupported SCM
providers or
checkouts without the exact reviewed Git branch produce an explicit skip. The
workflow never merges a PR.

For an existing review and checkout, the standalone entry point is:

```sh
threatlint avit fix-pr AVIT000000095938462 \
  --report review.md --checkout /path/to/repo --target reviewed-target.json \
  --aws-profile appsec --yes
```

`reviewed-target.json` contains the JSON repository metadata from `avit checkout`.
The command validates that its repository and branch match the checkout before
publishing.

`threatlint avit prepare-fix AVIT... --report review.md --checkout /path/to/repo
--target reviewed-target.json` performs the shared read-only readiness assessment
and returns JSON with its status, issues, and follow-up instructions. It does not
invoke the reviewer, change a tracker, or open a PR; the Workbench and headless
flows use that assessment to drive the investigations described above.

Every `file:line` citation in a report's **Evidence** and **Exploit path** must
name a readable tracked file in the checkout, with a line range inside that file.
A short citation such as `Startup.cs:28-66` or `Views/Home/Index.cshtml:12` is
accepted when exactly one tracked file ends with that path. If a citation is
ambiguous, missing, or out of range, the assessment names it, for example
`Startup.cs:1 (matches 2 tracked files; cite the full repository-relative path)`,
so the follow-up investigation can correct it. Clock times such as `14:03` are
not treated as citations.

## Data flows

| Data | Route / retention |
| --- | --- |
| OAuth client | Saved config or AWS Parameter Store → ServiceNow token endpoint |
| AVIT evidence | ServiceNow → Markdown → reviewer; treat record content as untrusted data |
| Source | ADO/GitHub → checkout → reviewer/model tools; not just a local-only operation when using a hosted model |
| Report | Reviewer → temporary Markdown/PDF → ServiceNow PDF attachment when upload succeeds; manual CLI stages retain their reports, while headless AVIT workflows and Workbench review sets attempt cleanup even after failure. When a set does not complete the ServiceNow update, the Workbench keeps the redacted report and PDF in `pending-writebacks/` (owner-only) for up to 14 days, at most 200 at a time, until a retry updates ServiceNow or the review is discarded |
| Semgrep token | Credential source → Semgrep API and rule publishing |
| ADO service-account PAT | Configured AWS parameter → runtime memory → Azure DevOps; no local PAT copy |
| Proposed fix | Reviewed diff → isolated applicability check → separate Azure DevOps or GitHub branch and PR with reviewers notified |
| Model input | Prompts and inspected source → selected provider; use approved provider/data settings |

## Known limits

| Symptom | Next action |
| --- | --- |
| ServiceNow kept another state/substate | Inspect stored values and business rules before claiming closure. |
| Wrong/missing repository or branch | Check AVIT form fields, per-organization credentials, rename/default-branch messages, and actual checkout scope. |
| Semgrep unchanged / no match | Check deployment, original project name, file, rule, and flagged line. Do not broaden suppression to make it match. |
| Rule not tuned | Check the validator's diagnostic and include a matching and a nonmatching fixture for the exact tuned rule. |
| Fix PR not prepared | The report is attached and the AVIT left open. Fix the issues named in the detail by hand, or rerun the AVIT after the checkout changes. |
| ServiceNow succeeded, Semgrep failed | Review the recorded tracker outcome and reconcile the affected finding IDs in Semgrep before making further changes. |
| Need a work note only | `threatlint avit note <AVIT> --message "Reason" --yes` leaves state unchanged. |
| `Another Threatlint process (pid …) is updating …` | Another Workbench or terminal run holds that AVIT, finding or rule. The step sent nothing. Let it finish and retry, or raise `THREATLINT_LOCK_TIMEOUT` to wait longer. See [Concurrent writers](#concurrent-writers). |
| `SKIPPED: … already closed` or `… changed in ServiceNow` | Another writer acted first. Read the current AVIT. For a Threatlint false-positive closure that still needs Semgrep triage, run `threatlint avit semgrep <AVIT>`; after a change, resolve again once the record is reviewed. |
| ADO repository appears deleted | `threatlint avit close-removed <AVIT> --yes` checks the credential-visible repository list before closing with “Closed by Threatlint, repo removed.” No report is attached. Access/network failures are not proof of deletion; restricted visibility remains a review concern. |
| Corporate DNS blocks `semgrep.app` | The default API host is `https://semgrep.dev`; `THREATLINT_SEMGREP_API` overrides it. |

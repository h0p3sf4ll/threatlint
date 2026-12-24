---
title: "Advanced review workflows"
description: "Configure specialist workers, provider challenges, and bounded review batches."
---

# Review more source without losing the evidence trail

:::info At a glance
- **What it's for:** Split large reviews across workers, or have several AI providers challenge each other's findings.
- **Who it's for:** Advanced users running big or high-stakes reviews.
- **Before you start:** A working model provider; a second provider for challenges.
:::

Use additional workers when a source review has enough independent files to divide. Use
independent providers when a second assessment is worth the additional source disclosure,
latency, and model usage. Both options produce one report per selected specialist, with
its source assignments, model provenance, disagreements, and remaining evidence gaps.
The existing one-provider, one-worker request remains the default.

![Threatlint source, review, scanner, evidence, and remediation boundaries](media/security-platform.svg)

## Start with a bounded review

In Workbench, select a repository, the specialist roles, and any supporting design inputs.
Set the overall parallel limit, then choose a worker count for the roles that benefit from
source partitioning. Keep upstream consumers after the reports they should use.

For API clients, the existing WebSocket `run_pipeline` message accepts these controls:

```json
{
  "action": "run_pipeline",
  "sessionId": "your-existing-session-id",
  "agentIds": ["appsec-auth-reviewer", "appsec-security-test-planner"],
  "provider": "lmstudio",
  "model": "your-installed-model",
  "target": "Review authentication and authorization in the selected source",
  "organization": "none",
  "execution": {
    "mode": "auto",
    "maxConcurrency": 3,
    "roleWorkers": 1,
    "roleWorkerCounts": {"appsec-auth-reviewer": 2},
    "maxModelRuns": 24
  }
}
```

`organization` says which organization the results are for: its id, or `none`. It is required
while the Workbench is signed in to a team library with organizations, on `run_pipeline`,
`run_scanner_batch` and `POST /api/scan-import` alike. It has to name the organization that is
open then (`none` with none open): `GET /api/shared-library` answers its id as
`organization.active.id`. A request that names another one, or nothing, is refused with the
code `organization_changed` and starts nothing. Signed out, or with a team library that has
no organizations, leave it out or send `none`.

The authentication role receives two disjoint primary source assignments when at least
four files are available. The test planner waits for that role's consolidated report and
runs once. Each worker may inspect other files or supporting documents to understand its
assigned paths. Primary assignment is a task boundary, not a new file-access sandbox;
all model tools retain the existing read-only repository restrictions.

| Request field | Default | Accepted values and meaning |
| --- | --- | --- |
| `execution.mode` | `auto` | `auto` uses the dependency graph; `sequential` forces total concurrency to one and supplies all earlier successful reports |
| `execution.maxConcurrency` | `3` | Integer `1–8`; bounds active roles and total model runs within this pipeline, including workers and challenge rounds |
| `execution.roleWorkers` | `1` | Integer `1–4`; requested workers per participant for eligible source roles |
| `execution.roleWorkerCounts` | `{}` | Selected-agent-ID to integer `1–4`; overrides the global request for that role |
| `execution.maxModelRuns` | `24` | Integer `1–64`; preflight admission budget for the entire pipeline |
| `execution.dependencies` | `{}` | Selected-agent-ID to prerequisite-ID arrays; adds to inferred dependencies |
| `continueOnError` | `false` | `true` allows independent roles to continue after another role fails; failed prerequisites still skip their dependents |

Unknown roles, invalid limits, duplicate role IDs, self-dependencies, and cycles fail before
provider or integration work. Per-role worker overrides may only name selected roles.

## Decide where partitioning helps

Source-oriented specialists receive contiguous partitions of a deterministic, sorted
working-tree inventory. Every inventoried file belongs to exactly one primary scope per
participant. The actual count is:

```text
actual scopes = min(requested workers, max(1, floor(inventoried files / 2)))
```

Findings triage, compliance, attack trees, red-team planning, threat deltas, fix verification,
and security test planning consume shared upstream evidence and remain one scope per
participant. Runtime review also remains one scope because capture evidence cannot safely
be divided by source filenames. The pipeline records why it reduced a worker request.

This policy can reduce elapsed time for independent source inspections. It can also add
context-reading overhead, separate closely coupled code paths, or make a small review
slower. Supporting reads remain available to trace callers and controls across partitions.
No fixed speedup or increased detection rate is claimed.

The inventory is bounded to **2,000 files, 64,000 path characters, and 20,000 directory
entries**. It excludes symlinks and `.git`, `node_modules`, `.venv`, `__pycache__`, and
`release`. Hitting a bound is recorded as truncation. Files outside that inventory are not
assigned, and assignment alone never establishes inspection. The report records each
worker's declared reviewed files and the count it did not report inspecting. The inventory
digest identifies the assigned path list, not an immutable snapshot of file contents.

## Opt in to independent providers

Ensemble review sends repository evidence and supporting design inputs to every selected
provider. It requires overall consent and separate consent/settings for **two or three
distinct provider selections**. Nothing is inherited from the outer request's provider
settings. Existing server-side credentials may still satisfy a selected provider's
credential requirements after explicit consent.

This fragment replaces the outer single-provider configuration for a run:

```json
{
  "ensemble": {
    "enabled": true,
    "consent": true,
    "challengeRounds": 1,
    "participants": [
      {
        "id": "claude-review",
        "consent": true,
        "settings": {
          "provider": "claude",
          "model": "your-selected-claude-model",
          "apiKey": "your-session-only-provider-key"
        }
      },
      {
        "id": "openai-review",
        "consent": true,
        "settings": {
          "provider": "openai",
          "model": "your-selected-openai-model",
          "openaiApiKey": "your-session-only-provider-key"
        }
      }
    ]
  }
}
```

Participant IDs must be distinct, 1–40 characters, using letters, digits, underscores, or
hyphens. `challengeRounds` defaults to `1` and only accepts `1`. Omit `ensemble`, use
`null`, or set `enabled: false` to retain single-provider behavior. Provider selections
identify transports; selecting two transports does not establish different model vendors,
training data, or independent failure modes.

| Provider ID | Participant settings in addition to `provider` |
| --- | --- |
| `claude` | `model`, optional session `apiKey`; configured server credentials can satisfy authentication |
| `claude-code` | `model`, optional `claudeCodeToken` from `claude setup-token`; otherwise the installed client authenticates itself |
| `openai` | `model`, optional session `openaiApiKey` |
| `bedrock` | `model`, optional `bedrockApiKey` and `bedrockRegion` |
| `daybreak` | Supported Daybreak `model`, optional `openaiApiKey`; the existing signed-in Codex fallback remains available |
| `daybreak-bedrock` | Supported Daybreak Bedrock `model`, optional `bedrockApiKey` and `bedrockRegion` |
| `copilot` | `model`, optional `copilotToken`; existing configured authentication remains available |
| `codex` | Optional `model` and `codexDaybreak`; the installed client authenticates itself |
| `lmstudio` | `model` or `lmstudioModel`, optional `lmstudioUrl`; URL validation still applies |

Provider availability, model IDs, and model defaults follow the existing provider catalog
and model policy. These examples are request shapes, not a promise that a named model or
provider is available in a particular account.

## Follow the assessment and challenge sequence

1. Each provider assesses the same requested role and source assignments independently.
   It receives successful ancestor evidence in selected-role order, plus the same authorized
   input documents. It does not see sibling providers' unfinished assessments.
2. All assessment calls must finish with a valid structured response before the challenge
   round begins. The response includes the full specialist report, declared file coverage,
   and structured candidates with citations, assumptions, remediation, and proposed tests.
3. Each participant receives all consolidated candidate observations and declared coverage
   in one bounded challenge round. It must address every candidate exactly once and assess
   coverage, including when no candidates were reported. It can support, dispute, or leave
   a candidate unresolved, with reasons and source evidence. The original requested scope,
   source provenance, ancestor evidence, supporting documents, and design images accompany
   the challenge as well as the assessment.
4. The host renders a deterministic consolidated report. There is no extra model call to
   invent a consensus verdict. Full attributed specialist reports remain available in the
   report, including their system models, matrices, and diagrams.

Deduplication requires an overlapping cited file and line plus a matching reported CWE, or
an identical normalized title when no shared CWE is available. The group retains every
observation, original identifier, model, source location, severity, and assumption.
Different locations remain separate unless an additional observation explicitly bridges
them through shared citations. An observation without a CWE cannot bridge two explicitly
different CWEs; ambiguous identities remain separate. This heuristic groups candidate duplicates; it does not
prove a shared root cause.

The highest reported severity is retained within a group. Confidence never exceeds
**PLAUSIBLE** in the consolidated verdict. Missing or unmatched citations, or a participant's
THEORETICAL confidence, keep the group THEORETICAL. Disputed claims and disposition conflicts
remain visible. Model votes cannot suppress a finding or establish remediation; triage
candidates remain conservative, unverified TRUE POSITIVE decisions pending evidence review.
A literal source quote match establishes the quoted text at a location, not reachability,
exploitability, or control effectiveness.

Model-authored prose is quoted in the final Markdown so it cannot introduce additional
host finding headings or override host-computed verdict fields. All proposed tests stay
**NOT RUN** in the consolidated acceptance section. Provider output is still untrusted
analysis, and reviewer attention remains necessary.

## Estimate the work before starting

For each role, let `W` be its actual primary-scope count and `P` the number of providers.

| Mode | Planned model runs per role |
| --- | --- |
| Existing single-provider, one-scope role | `1` |
| Single-provider partitioned source review | `W` |
| Independent providers plus one challenge round | `P × W + P` |

The pipeline sums these counts before fetching integrations or calling models and rejects
plans over `execution.maxModelRuns`. For example, two source roles with two scopes and two
providers need `2 × (2 × 2 + 2) = 12` model runs. Adding a shared-evidence test planner adds
`2 × 1 + 2 = 4`, bringing the plan to **16**. These are admission counts, not token or currency
estimates. A model run may make several tool-use turns.

Threatlint-owned API loops allow at most **16 model/tool iterations** per advanced assessment;
challenges allow **4**. Native clients own their internal iteration scheduling and retain
their process timeout; these iteration limits do not constrain a native client's internal
tool calls. A structured response is capped at 256,000 characters; a full role report at 96,000.
Each assessment can report at most 40 candidates and 12 citations per candidate. More than
64 deduplicated candidates, or a challenge bundle over 180,000 characters, fails that role
instead of silently omitting evidence. Citation matching is bounded to 512 files, 2 MiB per
file, and 32 MiB total per assessment-consolidation or participant-challenge validation stage.
Over-budget citations remain unverified.

## Interpret progress, failure, and cancellation

The existing `agent_start`, `agent_complete`, `agent_error`, and `agent_skipped` events remain.
`pipeline_start.execution` additionally includes `plannedModelRuns`, per-role `scopes`
(`requestedWorkers`, `scopeCount`, `fileCount`, and any reduction `reason`), and enabled
ensemble participant IDs/provider/model names. It never includes provider credentials.

`review_stage` events contain `agentId`, `stage` (`assessment`, `challenge`, or
`consolidation`), `scopeCount`, and, where applicable, `participantId`, `provider`, `model`,
`workerId`, and `fileCount`. Advanced tool event IDs are prefixed by role, participant,
stage, and scope so simultaneous calls retain distinct identities.

Completed reports preserve `source.execution` and `source.orchestration`. The latter
includes participants, scopes, declared coverage, inventory limits and digest, observations,
challenge responses, coverage challenges, and the host's conservative findings. Credentials
are neither placed in these events nor persisted in report provenance.

A malformed or failed participant fails its entire role. The role saves no partial
consolidated report and cancels/drains its active peers before settling. Dependents are
skipped; already completed reports from other roles remain available. Pipeline cancellation
stops queued dispatch, signals active calls, and retains the repository's busy state until
admitted work settles. Native providers retain their own process supervision limits; these
unit tests do not establish arbitrary descendant-process cleanup on every platform.
The pipeline's `close()` method stops new admission, aborts active runs, and awaits all
tracked run promises, including prerequisite checks and AVIT fetches. Event-delivery errors
also abort and drain active work before their original error is returned to the caller.

Workbench also excludes simultaneous review and Security scanner/fix operations on the same
real repository path, including sessions that alias that path. This is a process-local
coordination control, not a filesystem lock against another editor or another app process.

## Know which workflows use which controls

| Workflow | Existing execution control | New role workers / ensemble |
| --- | --- | --- |
| Workbench specialist review pipeline | Dependency graph; now one pipeline-wide model limiter at `execution.maxConcurrency` | Yes, through `run_pipeline` |
| Workbench conversation/chat | Existing single conversational provider; shared process model admission | No |
| Workbench scan-import batches and DefectDojo/SonarQube review sets | Per-run `execution.maxConcurrency`, default `THREATLINT_BATCH_CONCURRENCY` (3), range 1–8; per-run model budget 64; import queue up to 32 waiting jobs; each import can be stopped on its own; DefectDojo and SonarQube sets count toward `THREATLINT_REVIEW_SETS` and take `THREATLINT_REVIEW_SLOTS` review slots with ServiceNow sets | Independent findings or groups of 20 imported findings; no ensemble |
| Workbench ServiceNow review sets | **Parallel reviews** 1–8, default 3, per set; up to `THREATLINT_REVIEW_SETS` ServiceNow, DefectDojo, and SonarQube sets sharing `THREATLINT_REVIEW_SLOTS` review slots; isolated per-finding checkouts and reports; external updates run one at a time across all sets | No ensemble; write authorization and idempotency unchanged |
| Python CLI specialist runs | `--targets-file`, `--workers` (1–8), `--max-model-runs` (1–64, default 24); shared Python bounded scheduler | Same-role independent explicit source scopes; separate reports, no automatic partition/ensemble |
| Python AVIT queue/orchestrator | Existing queue lifecycle and runner behavior | No; not migrated |
| Sidekick report generation | Existing `--workers`, default 10, clamped 1–32 | No |
| Sidekick bulk triage | Existing `--workers`, default 4, clamped 1–16; ServiceNow client has its existing four-call semaphore | No |
| Security scanner baseline / optional engines | Separate scanner service; at most three active Workbench scans, one operation per repository; optional engines have their own bounds | No model workers; scanner results feed the evidence ledger |
| GitHub scanner and reviewed deterministic fix workflow | Workflow job timeout/concurrency, trusted tool source, exact revision binding, explicit reviewed apply | No model ensemble; fix execution remains separate from read-only analysts |
| Native Codex / Claude Code internal tools | The native client's own scheduling | No new control over the client's internal scheduler |

`THREATLINT_MODEL_CONCURRENCY` continues to cap whole model runs in one Node process
(default 4, range 1–16), including callers outside the review pipeline. Its FIFO waiting
queue is bounded to 128. `THREATLINT_TOOL_CONCURRENCY` continues to bound independent
same-turn inspection calls in Threatlint-owned Node/Python API loops (default 4, range
1–16; at most 64 calls per turn). Multiple processes do not share these admission limits.

## Control independent findings batches

Finding triage exposes **Parallel reviews** in both Guided and Advanced mode. It defaults
to **3** and accepts **1–8**, and it bounds one review set: the ServiceNow list being
started. Fetches, checkouts, and model reviews can overlap; each finding keeps its own
progress and result. Selecting **1** retains sequential reviews within that set.
ServiceNow, Semgrep, fix PR, and SCTASK/ISST updates run one at a time across all sets
and the Workbench's other writes, after the relevant reviews finish. **Stop** cancels a set's queued work and active reviews
while allowing an external update already in progress to finish. The same setting is
available as `execution.maxConcurrency` on `run_avit_batch`. AVIT lists retain no total
finding limit. Several sets can run at once under Workbench-wide limits; see
[Review sets and shared limits](#review-sets-and-shared-limits).

Advanced mode exposes **Parallel reviewers** and **Maximum model runs** in the scan-import,
DefectDojo review, and SonarQube review forms. These use the same bounded mapper and process
model admission as the existing runners. A DefectDojo or SonarQube review is a review set:
its **Parallel reviewers** bounds that set, and its finding reviews also wait for the
Workbench's shared review slots. For JSON API requests, supply:

```json
{"organization": "none", "execution": {"maxConcurrency": 2, "maxModelRuns": 12}}
```

The `execution` field works on `run_scanner_batch` and `POST /api/scan-import`; multipart
imports may encode it as a JSON string. `organization` is the same as on `run_pipeline`
([Start with a bounded review](#start-with-a-bounded-review)); a multipart import sends it as
a field. A script that calls a local Workbench's API sends its
launch secret with each request ([Export and API](dashboards.md#export-and-api)). `mode: "sequential"` forces one active reviewer.
Concurrency defaults to `THREATLINT_BATCH_CONCURRENCY` (3) and accepts 1–8; the model-run
budget defaults to 64 and accepts 1–64. A scanner reference costs one planned model run;
an imported group of up to 20 findings costs one. Imports without a configured model
cost zero and retain unverified findings.

Scanner filters may need one read-only integration lookup to count the selected findings.
An over-budget plan fails before checkouts or model calls. Imports count findings after
parsing and fail the background job before model calls if over budget. Counts describe
whole review calls, not tokens, currency, or native-client internal calls. Each import
stores its execution plan in job and report provenance. Posting findings remains a separate
explicitly authorized operation.

### Review sets and shared limits

A Workbench runs several **review sets** side by side. A ServiceNow set is one
AVIT/SCTASK/ISST list with its own **Parallel reviews**; a DefectDojo or SonarQube set is
one review of explicit references, a filter, or both, with its own **Parallel reviewers**
and model-run budget; a report set is one uploaded scan report or ticket triage import. On
top of each set's own limit, ServiceNow, DefectDojo, and SonarQube sets share these
Workbench-wide controls:

| Control | Default | Accepted values and meaning |
| --- | --- | --- |
| `THREATLINT_REVIEW_SETS` | `4`, or `2` in a hosted per-user worker | Integer `1–8`; ServiceNow, DefectDojo, and SonarQube sets active at once, counted together. A further start of any of them is refused with code `set_limit` until a set finishes or is stopped |
| `THREATLINT_REVIEW_SLOTS` | `8`, or `4` in a hosted per-user worker | Integer `1–16`; AVIT reviews and DefectDojo/SonarQube finding reviews in progress across all sets, and across `start_scanner_review` MCP jobs, admitted first come, first served. Each set also stays within its own **Parallel reviews** or **Parallel reviewers** |
| External update lane | `1`, fixed | ServiceNow resolution and removed-repository closure, fix PRs, Semgrep tuning, SCTASK closure, and ISST summaries from every ServiceNow set, the update of a kept review's retry, and every write made outside the sets (see [Writes outside review sets](#writes-outside-review-sets)); up to 512 updates wait. DefectDojo and SonarQube sets write nothing while they run; posting their results takes the lane |

The limits are read when the Workbench starts, and a value out of range stops it with an
error naming the variable. A hosted gateway passes its own `THREATLINT_REVIEW_SETS` and
`THREATLINT_REVIEW_SLOTS` to every per-user worker it starts, so one setting applies to each
user's Workbench; it checks them by the same rule when it starts and refuses to start with a
value a worker would refuse. A card waiting for a slot or for the update
lane says so. Model calls inside a slot still pass `THREATLINT_MODEL_CONCURRENCY`, so with
more slots than model runs, fetches and checkouts continue while reviews wait for the model.
Report sets keep the scan-import admission: `THREATLINT_BATCH_CONCURRENCY` imports at once
and up to 32 waiting. **Stop** on an import, or `POST /api/scan-import/:id/cancel` (from a
script, with the launch secret), aborts it or removes it from the queue; it ends as `cancelled` and posts nothing. A stop that arrives
while the finished report is being saved lets that save complete, and the import ends `done`.

A ServiceNow set claims an AVIT, SCTASK, or ISST before working on it, keyed by instance
and number. The first set to claim a record reviews and updates it; another set that names
it waits and then reports the same result with `sharedFrom` naming the owner, without a
second review or update. A set started after the record was decided reviews it again, as
any rerun does; the sets that were already running when it was decided keep using that
decision, and never wait on the rerun or review the record again if the rerun stops.
Claims are always taken before a review slot and a slot before the
update lane, and a waiting record holds neither, so sets cannot deadlock on each other;
each set also plans the records another set holds after its own. If the owner stops before
deciding an AVIT, or fails before its update began (fetch, checkout, model, or report
errors, which can come from that set's own model, credentials, or AWS profile), the next
waiting set takes it over and reviews it with its own settings. An error once the update
began is the AVIT's result in every set, so a partly updated AVIT is never updated twice.
A waiting set never expands or finalizes a SCTASK or ISST another set holds; if the owner
stops before finalizing it, including while reading it, the waiting set ends that record as
skipped and asks for it to be started again in a new set.

DefectDojo and SonarQube sets claim each finding, issue, or hotspot by tool, configured
server URL, and reference, always before a review slot. A reference another set is reviewing shows `stage:"queued"`
with `waitingOn` naming the owner, then the owner's final result (stage, disposition,
`findingId`, and report) with `sharedFrom`, so it is reviewed and reported once. If the
owner stops before deciding it, or its review fails (nothing is posted during a review), the
waiting set reviews it itself. Each reference ends with
exactly one final `scanner_item`. `start_scanner_review` jobs over MCP take the same
claims.

Claims, slots, and the update lane belong to one Workbench process. Separate hosted users
(each with their own worker), a stdio MCP server that runs without the app, and Python CLI
or CI runs keep their own and are not coordinated with each other on the same records.

#### Writes outside review sets

A write a person makes in the same Workbench outside the sets respects them. That covers
the report reader's Findings actions (**Close FP & tune Semgrep…**, attaching a review to
an AVIT, SCTASK, or ISST, Semgrep false-positive tuning, and SonarQube false-positive
tuning), Sidekick AVIT closure, reversal and bulk triage, posting a scan import to
ServiceNow, DefectDojo, or SonarQube, and posting a DefectDojo or SonarQube result from a
set's card or with the `post_scanner_review` MCP tool:

- While a set holds a record the write would update, the write is refused with HTTP 409,
  code `record_in_review_set`, and an error naming the set and the record, for example
  `Set 3 is updating AVIT0000000123456; try again when it finishes.` A set holds a
  ServiceNow record while it reviews and updates it, and a DefectDojo or SonarQube finding
  while it reviews it; once the set has decided the record, the write may go ahead. A
  post that names several records is refused whole, and posts nothing, when a set holds
  any of them.
- A write that goes ahead runs in the external update lane, one at a time with every
  set's updates and with other such writes. The claims are checked again when its turn
  comes, so a set that claimed the record while it waited still wins.
- ServiceNow records are keyed by instance and number: the instance in the request's
  ServiceNow credentials, or the saved ServiceNow instance for Sidekick and Semgrep
  tuning. Sidekick's **Close selected** checks each selected AVIT. **Close all matching**,
  and reversing a closure, name their AVITs by query or record ID, so they are refused
  while a set holds any AVIT on that instance. Bulk Semgrep triage names a project and
  rule rather than a record, so it only takes the lane. A Sidekick job waiting for the
  lane says so, and **Stop** takes it out of the lane before it starts.
- A write takes no claim of its own: a set may start reviewing a record while a write to
  it waits or runs, and that set's update then waits in the lane behind it.
- The automatic upload of a scan import's report to the record it names, and **Retry
  upload**, follow the same rule one record at a time, with the saved ServiceNow
  instance: a record a set holds is not uploaded to and its upload status names the set,
  while the import's other records are uploaded. **Retry upload** attaches it once the set
  has decided the record. An upload waiting for the lane shows **Uploading**, and a
  Workbench shutdown takes it out of the lane and marks it interrupted.

Trivy, MobSF, ABAP, CodeSonar, and Datadog SAIST tuning from Findings only saves local
policy files, so it neither checks claims nor takes the lane.

A **Retry update** of a kept review (see
[ServiceNow updates to retry](avit-integration.md#servicenow-updates-to-retry)) is not a
write outside the sets: it claims its AVIT, by instance and number, as a set does. While a
set holds the AVIT it is refused with code `record_in_review_set`, and while it holds the
AVIT a set that names it waits and reports the retry's result with `sharedFrom` naming
`the ServiceNow update retry of Set N` (the set that kept the review), or
`a ServiceNow update retry` when the Workbench no longer lists that set. Its update then
takes the lane. One retry runs at a time (`retry_active`); review sets start and run
beside it.

### Review sets over the WebSocket

Every event of a ServiceNow, DefectDojo, or SonarQube set carries the set's `runId`. A
client follows ServiceNow sets with these messages:

| Client sends | Server replies |
| --- | --- |
| `{"action":"avit_runs_attach"}` | `avit_runs` with `runs` (set summaries, newest first), `limits` (`sets`, `slots`), and `instance`, then one `avit_batch_replay` per active set. Afterwards the socket receives every set's events, plus `avit_run_update` (a changed summary) and `avit_run_removed` (`runId`). Sending it again re-sends the snapshot without a second subscription |
| `run_avit_batch` with the settings, an optional `label` (up to 80 characters), and an optional `requestId` (up to 64 letters, digits, `_`, or `-`) | `avit_run_created` with `requestId` and `runId`; or `avit_batch_error` with `requestId`, `code`, and `message`, and no `runId` |
| `{"action":"avit_batch_attach","runId":"…"}` | `avit_batch_replay` with that set's `runId`, `active`, and `events`; `missing:true` when the set is no longer retained |
| `{"action":"avit_batch_cancel","runId":"…"}` | `avit_batch_cancel_ack` with `runId` and `accepted` |
| `{"action":"avit_run_dismiss","runId":"…"}` | `avit_run_dismiss_ack` with `runId` and `accepted`; only a finished set can be dismissed |

Kept reviews have their own messages. Each is answered on the asking socket, and the
retry's progress and a discard reach every socket that sent `avit_runs_attach` too:

| Client sends | Server replies |
| --- | --- |
| `{"action":"avit_writeback_list"}` | `avit_writeback_pending` with `items` (the kept reviews) and `retrying` (the id of the review being retried, or `null`) |
| `retry_avit_writeback` with `id`, the ServiceNow settings and AWS profile a set sends, and `confirmed:true` for a review whose update ServiceNow may already have applied | `avit_writeback_started` (`id`, `avit`), the retry's `avit_item` steps marked `writebackRetry` (with the `runId` of the set that kept the review while the Workbench lists it, its steps then joining that set's log), then `avit_writeback_done` (`id`, `avit`, `updated`, `kept`, `stage`, `result`, `detail`, `outcomeUnknown`) or `avit_writeback_error` (`id`, `avit`, `code`, `message`). A retry refused before it starts answers only the asking socket with `avit_writeback_error`: `retry_active`, `writeback_missing`, `already_updated`, `instance_mismatch`, `outcome_unknown`, or `record_in_review_set` |
| `{"action":"discard_avit_writeback","id":"…"}` | `avit_writeback_discarded` with `id`, or `avit_writeback_error` (`retry_active` while that review's retry runs); then `avit_writeback_pending` either way |

Without `runId`, `avit_batch_attach` replays the most recently started set, and
`avit_batch_cancel` stops the only active set and refuses (`accepted:false`) when several
are running.

`instance` names this run of the Workbench: the same in both families' lists, and new
whenever the Workbench starts. A set leaves the lists only once it has finished (dismissed,
or past the retention below) or when the Workbench restarts, so a page that showed a set
running and no longer finds it listed marks it interrupted only when `instance` changed;
under the same `instance` the set finished while the page was away, with its outcome no
longer available. An `avit_batch_replay` for a set the page does not hold is a running set's
log (`active:true`); the page ignores any other, such as the answer to an attach sent just
before the set was dismissed.

DefectDojo and SonarQube sets have the parallel `scanner_*` family. Its messages always
name a set by `runId`:

| Client sends | Server replies |
| --- | --- |
| `{"action":"scanner_runs_attach"}` | `scanner_runs` with `runs`, `limits`, and `instance`, then one `scanner_batch_replay` per active DefectDojo or SonarQube set. Afterwards the socket receives every such set's events, plus `scanner_run_update` (a changed summary) and `scanner_run_removed` (`runId`). Sending it again re-sends the snapshot without a second subscription |
| `run_scanner_batch` with `tool` (`dojo` or `sonar`), explicit `references`, a `filter`, or both, `execution`, the `organization` (as on `run_pipeline`), the settings, an optional `label`, and an optional `requestId` (both as for `run_avit_batch`) | `scanner_run_created` with `requestId`, `runId`, and `tool`; or `scanner_batch_error` with `requestId`, `tool`, `code`, and `message`, and no `runId` |
| `{"action":"scanner_batch_attach","runId":"…"}` | `scanner_batch_replay` with that set's `runId`, `active`, and `events`; `missing:true` when the set is no longer retained |
| `{"action":"scanner_batch_cancel","runId":"…"}` | `scanner_batch_cancel_ack` with `runId` and `accepted` |
| `{"action":"scanner_run_dismiss","runId":"…"}` | `scanner_run_dismiss_ack` with `runId` and `accepted`; only a finished set can be dismissed |

A scanner set's log starts with `scanner_run_start` (`runId`, `seq`, `label`, `origin`,
`tool`, the explicit `references`, whether a `filter` was given, `model`, and `execution`).
`scanner_batch_start` follows with every reference once any filter search has run, then a
`scanner_item` for each stage of each reference, and `scanner_batch_complete`. A confirmed
post of a reviewed finding (`POST /api/scanners/:tool/resolve` with the set's `runId`) adds
`scanner_posted` to that set's log, running or finished, and to every watching socket:
`runId`, `tool`, `reference`, the outcome `lines` the tool reported, and `at`, never a
credential. It is recorded only while the set is retained, for the set's tool, and when the
set's final `scanner_item` for that reference holds the posted report; the response's
`recorded` says whether it was. Every other retained set of that tool whose final result for
the reference holds the same report (a set that shared the finding) records the post too, so
no set offers it again. The post itself does not depend on it. A set
summary has the same envelope in both families: `runId`, `seq`, `label`, `name`, `kind`
(`servicenow`, `dojo`, or `sonar`), `origin`, `status`, `active`, `createdAt`,
`finishedAt`, `input`, `preview`, `total`, `done`, `results`, `shared`, `execution`,
`model`, and `error`; a ServiceNow summary adds `groups`, and a scanner summary adds
`posted`, the number of its findings with a recorded post. `label` is the name the user
gave, cleaned to one visible line of at most 80 characters (`null` when nothing visible is
left); `name` is `Set N · label`, or `Set N` without one, so a label never passes for
another set's number. A scanner set's `status` is
`searching` while its filter search runs, then `running`, `stopping`, `complete`,
`cancelled`, or `error`; its `results` count `falsePositive`, `truePositive`, `ambiguous`,
`error`, and `skipped` (stopped before a decision) references. A set stopped during its
search ends `cancelled`, not `error`: it searches no further, and each explicit reference
is skipped. `seq` is shared, so **Set 3** names one set whatever its kind.

The logs of running sets share one bound of 200,000 events, however many sets run: past it,
intermediate stages of records are dropped from the logs, while every final outcome and
every set-level event is kept. A finished set keeps its log within the finished sets' own
bounds: the 12 most recently finished sets of every kind and 400,000 events between them.
Past either, the set that finished first is removed first (`avit_run_removed` or
`scanner_run_removed`), so a long set started before the others is kept when it finishes
last. A set that has just finished goes last: if its own log is over the event bound, it
drops its records' intermediate stages, keeping every final outcome and set-level event.

Closing the socket never stops a set, and the generic `cancel` action stops only the
connection's own `run_pipeline` review, never a review set. Report sets publish their
progress as `scan_import_update` messages.

## Run independent CLI source scopes

For CLI users, a JSON target list supplies independent primary scopes for the same specialist:

```json
["Review authentication in src/auth", "Review authorization in src/api"]
```

```bash
threatlint run auth-review --targets-file scopes.json --workers 2 \
  --max-model-runs 4 --provider codex --output-dir ./review-output
```

The CLI validates every scope and the whole model-run budget before starting. It launches
the normal packaged CLI/provider path for each scope, with at most 1–8 concurrent workers
(default 1). A target file contains 1–64 distinct, nonempty scope strings; the default
admission budget is 24 and maximum 64. Source roles are eligible; runtime and upstream
synthesis roles, supplied findings, AVIT resolution, and write-back options are rejected.
Design inputs and provider options accompany each scope. Keys are inherited privately
through the child environment, removed by CLI argument handling, and excluded from the
generated manifest and child command line.

A unique batch directory contains `batch.json` and one `scope-NNN` directory per target,
with its complete report and owner-readable `execution.log`. Failure stops queued admission,
signals admitted peers, and waits for their processes. SIGINT/SIGTERM follow the same path.
Each subprocess has a two-hour ceiling. POSIX cancellation terminates its process group;
Windows drains the direct child, with native-client descendant cleanup remaining a platform
validation obligation. Independent inspection calls and CLI reviews reuse
`src/threatlint/bounded_work.py`; write-capable workflows keep their established sequencing.

Scopes are explicit user assignments, not automatically proven disjoint source partitions.
Supporting reads may overlap. These are separate complete reviews: the CLI does not claim
cross-scope deduplication, provider consensus, or a repository-wide clean verdict. Use the
Workbench pipeline when a consolidated structured assessment/challenge is required.

## Keep decisions and writes separate

Reviews and scanner observations feed a local evidence ledger. Repository, branch, revision,
source, and evidence provenance remain visible. A scan's absence of a finding does not prove
remediation. Composite attack paths retain their contributors and require explicit evidence
links; their terminal impact is assessed separately rather than summing ordinal severities.

The Security scanner's fix executor is separate from the read-only analyst tools. Its narrow
deterministic allowlist binds a reviewed proposal to source content, applies only an eligible
edit after confirmation or an explicit matching policy, and rescans. Application tests and
runtime behavior remain separate validation obligations.

The architecture includes **offline previews** for ServiceNow parent/related records and
personal developer coaching. The new composite ServiceNow preview does not write to a live
instance. The coaching preview requires explicit opt-in and verified introduction evidence;
it is not an employee ranking or a performance measure. Existing, separately authorized
ServiceNow workflows retain their own behavior.

Next: inspect the completed assessment in [Reports and exports](reports.md), or
use the [Workbench guide](workbench.md) for a simpler single-specialist review.

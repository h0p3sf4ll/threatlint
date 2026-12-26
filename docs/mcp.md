---
title: "MCP and headless workflows"
description: "Use Threatlint from MCP clients, scripts, and coding assistants without opening the Workbench UI."
---

# Threatlint MCP

:::info At a glance
- **What it's for:** Use Threatlint from AI assistants and scripts (MCP) without opening the Workbench.
- **Who it's for:** Developers who work in Claude Code, Copilot, Cursor or similar tools.
- **Before you start:** A source checkout of Threatlint, Node.js 22.23.4 or newer, and Python 3.12 or newer. The desktop app and the Python package do not contain the stdio MCP server.
:::

Use Threatlint from an MCP client without opening the browser or desktop app. Open a local
workspace or check out a connected repository, inspect source, run scans or specialist
reviews, review findings, and retrieve report artifacts through the same profile services
used by the Workbench.

There are two ways to run model-assisted analysis:

- **Use the MCP client's model.** Retrieve the `security_review` prompt or `get_agent`
  instructions and inspect evidence with `read_file`, `find_files`, and `search_files`.
  Threatlint needs no model credentials for this path. The client owns the model conversation;
  receiving a prompt does not start a server review. Use `save_report` to save the client's
  final Markdown with explicit client-supplied provenance.
- **Use a Threatlint provider.** Start a background review with `start_review`, then poll its
  events and retrieve saved reports. Provider authentication is configured on the MCP
  server host or supplied for that run. Built-in source scans need no model.

Tools return both JSON text and `structuredContent.result`. Discover the current input and
output schemas with `tools/list`; check `isError` before consuming a result. A confirmed start
queues work: read the terminal job status and coverage before treating it as successful.

## Install and connect over stdio

From a source checkout, use Node.js 22.23.4 or newer and Python 3.12 or newer:

```bash
python -m pip install -e .
npm --prefix web ci
```

Use an active Python virtual environment if preferred. `THREATLINT_PYTHON` can select its
absolute interpreter path; this interpreter needs the Threatlint package
for scanning, CLI-backed integrations, and PDF output. On Windows, `py -3 -m pip install -e .`
can install into your selected Python. Optional Semgrep and Trivy engines must be installed
separately; they are not required for baseline scans.

Configure an MCP client with absolute paths on the machine running the server:

```json
{
  "mcpServers": {
    "threatlint": {
      "command": "node",
      "args": ["/absolute/path/to/threatlint/web/scripts/mcp.cjs"],
      "env": {
        "THREATLINT_STATE_DIR": "/absolute/path/to/threatlint-mcp-profile",
        "THREATLINT_PYTHON": "/absolute/path/to/python"
      }
    }
  }
}
```

Replace the example paths. Windows JSON paths can use forward slashes, such as
`C:/Tools/threatlint/web/scripts/mcp.cjs`. If Python is discoverable on PATH, omit
`THREATLINT_PYTHON`. The stdio entry point starts no HTTP listener; stdout is reserved for
the MCP protocol, and startup diagnostics go to stderr.

`THREATLINT_STATE_DIR` isolates workspace history, findings, and saved reports. Without it,
the process uses `~/.threatlint/workbench`. Keep state outside the repository being scanned.
Avoid separate processes writing the same profile concurrently. Saved CLI integration settings
use `THREATLINT_HOME` or `~/.threatlint`; selecting a state directory does not relocate them.

If you use the desktop app, you still need a source checkout for the stdio server. Leave
`THREATLINT_STATE_DIR` out of the client's `env` when the AI tool should work in the app.

### Where each client keeps its configuration

`threatlint install` and `threatlint ide install` do not register the MCP server. Add it to your
client's own file:

| Client | File | Top-level key |
| --- | --- | --- |
| Claude Code (project) | `.mcp.json` in the repository | `mcpServers` |
| Claude Desktop | `claude_desktop_config.json` | `mcpServers` |
| Cursor (project) | `.cursor/mcp.json` | `mcpServers` |
| VS Code (project) | `.vscode/mcp.json` | `servers` |

The first three use the block above. For VS Code:

```json
{
  "servers": {
    "threatlint": {
      "type": "stdio",
      "command": "node",
      "args": ["/absolute/path/to/threatlint/web/scripts/mcp.cjs"]
    }
  }
}
```

Restart the client, then ask it to call `list_agents`. That call needs no workspace and no model
credentials. Do not commit a file that contains keys or paths of your own computer.

### Environment variables

Set these in the client's `env` block. While the app answers the calls, its own settings and keys
apply instead.

| Variable | Purpose | Default |
| --- | --- | --- |
| `THREATLINT_STATE_DIR` | Data folder for workspaces, findings and reports | `~/.threatlint/workbench` |
| `THREATLINT_HOME` | Saved integration settings, and how the server finds a running app. Use the same value for both | `~/.threatlint` |
| `THREATLINT_PYTHON` | Python interpreter that has the Threatlint package | Found on `PATH` |
| `THREATLINT_REVIEW_SETS` | Review sets that may run at once (1–8) | 4 |
| `THREATLINT_REVIEW_SLOTS` | Finding reviews that may run at once (1–16) | 8 |
| `THREATLINT_SCAN_MODEL`, `THREATLINT_GENERAL_MODEL` | Default Claude model for reviews and for chat | See [model defaults](model-providers.md#model-defaults) |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `XAI_API_KEY`, `AWS_BEARER_TOKEN_BEDROCK`, `AZURE_FOUNDRY_API_KEY` | Provider keys | None |

### With the Threatlint app running

While the desktop app or `npm start` runs for the same user, the stdio server passes every call to
it, and the app answers as it does for [`POST /api/mcp`](#the-open-organization). Your AI tool then
works in the app: with its workspaces and reports, in the organization that is open there, with your
role, and with the connections and model keys of the app instead of those in the MCP client's `env`.
The server looks again at every call, so you can open and close Threatlint while the AI tool stays
connected.

| On this computer | A call |
| --- | --- |
| The app runs | Goes to the app |
| The desktop app runs, and nobody is signed in | Whatever `THREATLINT_STATE_DIR` says, is refused: "Sign in to Threatlint first." The tools are still listed |
| The app runs with no organization open, and `THREATLINT_STATE_DIR` names another folder than the app's | Is answered from that folder, as before, also when an organization was open in another app that is closed |
| The app runs but is too busy to answer | Is refused, with what to do. The tools are still listed |
| An organization is open, and no app runs | Is refused: "Open Threatlint to work in Acme, or choose Work without an organization." The tools are still listed |
| It cannot be told whether an organization is open, and no app runs | Is refused, with what to do. The tools are still listed |
| No organization is open, and no app runs | Is answered by the stdio server itself |

If the desktop app and `npm start` both run, the one with an organization open gets the calls, and
otherwise the desktop app.

A stdio server that answers calls itself is signed in as nobody. What it does is your own work, saved in
its profile, and it does not list what an organization's work left there. It never opens the data
folder of the desktop app: with `THREATLINT_STATE_DIR` set to that folder, calls are refused while the
app is closed.

It cannot be told whether an organization is open when the library ended your sign-in while one was,
before the library has first said which ones you have, and when the saved sign-in cannot be read. Open
Threatlint and sign in. If that does not help, check that you can read `shared-library.json` in each
folder that `workbench-folders.json` lists (below), and that it is not a link: a link is not followed.

A relative `repoPath` starts in the folder in which the AI tool started the stdio server, also when
the app takes the call. A job that the stdio server started itself is not known to an app that opens
later. It goes on, and the app shows its reports the next time it saves something or starts.
A scan import is the exception: the app shows it while it runs, also its upload to ServiceNow. It can be
stopped only where it was started, and nobody else can upload its report until that upload ends. If its
process ends without finishing it, the import is shown as interrupted.

`npm start` and a stdio server without `THREATLINT_STATE_DIR` use the same data folder. After the app
has used it, the stdio server reads it again before it answers a call, so the workspaces, reports and
findings from the app are there and stay. A server with a job of its own still under way does so when
that job ends, and until then takes over only the workspaces, reports and findings. It then no longer
knows the job's ID; the reports of the job are in its workspace.

The app and the stdio server find each other through `THREATLINT_HOME` (`~/.threatlint` by default), so
both need the same one. `workbench-folders.json` there lists the data folders the app has used. In its
data folder a running app keeps `mcp-secret` and `mcp-port`, which only you can read; it removes them
when it closes. On Windows, for a data folder outside your user profile or reached by a link, the two
files are in [a folder of your profile](workbench.md#a-data-folder-outside-your-windows-profile). That
secret opens `POST /api/mcp` and nothing else. If a crash leaves the two files behind, the stdio server
notices, because it sends the secret only to a program that first proves that it has the secret and
listens on that port. A program on another port that passes the question on to the app gets an answer
that does not count. If another program took the port and does not answer, calls are refused as for a
busy app until you open Threatlint again. The desktop app also leaves `mcp-sign-in` in its data folder,
which says that the folder belongs to an app that requires a sign-in, and every app leaves `mcp-app`, a
random name for its last launch.

A listed folder counts only while it is yours, because another user of the computer could make one
again that is gone. On Linux and macOS you must own the folder and its MCP and sign-in files, only you
may write to those files, nobody else may read `mcp-secret`, and the folder must not be open for
everyone to write in. Your group may write in it: somebody in the group can keep calls from reaching
the app, by removing its files or putting old ones back, but does not get the secret or a call. An app
whose data folder is left out gets no calls, and an organization open there does not stop the stdio
server from answering them itself. To use that app, set the same `THREATLINT_STATE_DIR` for the stdio
server. The stdio server's own data folder is not checked in this way, so let nobody else write in that
one.

On Windows the folder must be inside your user profile, with no link in its path. For one that is not,
also when it is in `THREATLINT_HOME`, the stdio server uses only the two files in your profile, because
another account may be able to change the rest. While that app runs, it gets the calls, unless the
desktop app runs too, or another app with an organization open: those come first. The stdio server
cannot tell whether an organization is open in that app. So with a `THREATLINT_STATE_DIR` of its own,
the stdio server passes that app no calls, and once the app is closed, an organization that was open
there does not stop the stdio server from answering. To use that app with `THREATLINT_STATE_DIR` set,
set the same folder for both, written the same way.

Run one app at a time on a data folder. With a second `npm start` on the same one, calls go to the
app that started last, and when that one closes they no longer reach the first: start the first again.

For provider-backed reviews, authenticate on the server host. Use an inherited
`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, or sign in to the installed Codex/Claude Code CLI
before selecting that provider. Pass the provider and model in the review request; opening
Workbench Settings is unnecessary. Keep secrets in your approved environment or secret store.
See [provider authentication and lookup order](model-providers.md).

Call `get_model_providers` to discover supported providers, credential-source labels, and
configured defaults. `list_models` accepts `provider`, an optional session-only `key`,
`bedrockRegion` for Bedrock, `foundryResource` for Microsoft Foundry, and a validated `baseUrl`
for `lmstudio`. Codex, Claude on Bedrock and Microsoft Foundry (deployment names) also take a model
ID that you type yourself; `codex` returns an empty list. If a new model is missing,
[update the provider's CLI](troubleshooting.md#the-latest-models-are-missing). `get_setup_status` reports CLI-backed integration
availability and setup guidance. These tools do not return saved secret values.

## First scan without the UI

The [complete Node SDK example](../web/examples/mcp-client.cjs) creates or uses the requested
profile, opens a workspace, starts the model-free baseline scan, and polls for its result:

```bash
node web/examples/mcp-client.cjs /absolute/path/to/repository /absolute/path/to/new-mcp-profile
```

It selects no optional engines, makes no model request, and prints findings, engine statuses,
and coverage. No source edits are made by this example. The equivalent MCP calls are:

```json
{"name":"list_agents","arguments":{}}
{"name":"open_workspace","arguments":{"repoPath":"/absolute/path/to/repository","confirm":true}}
{"name":"start_scan","arguments":{"sessionId":"WORKSPACE_ID","engines":[],"confirm":true}}
{"name":"get_scan","arguments":{"sessionId":"WORKSPACE_ID","scanId":"SCAN_ID"}}
```

Use the returned `sessionId` and scan `id`. To include installed engines, pass
`"engines":["semgrep","trivy"]` to `start_scan`. Inspect each selected engine's result
even when the baseline succeeds. Zero findings is not a security certification.
`engines` also accepts `mobsf`; [MobSF](mobsf.md) runs only for an Android or iOS app. Three scans
can run at once; a further one is refused until one ends.
See [source scanner behavior and limits](security-scanner.md).

For a supported change, call `propose_fix` with `sessionId`, `scanId`, `findingId`, and
`confirm: true`. Read the returned diff and compatibility notes. Only then call `apply_fix`
with the returned proposal `id` as `proposalId`, the same `sessionId`, and `confirm: true`.
Application edits source and rescans; it does not run application tests. Stale snapshots and
unsupported platforms/fixes remain rejected. `cancel_scan` stops outstanding work and does
not undo an edit that already completed.

## Run a specialist with the client's model

1. Call `list_agents` to choose a specialist and read its input/output contract.
2. Open a workspace and use its returned `sessionId`.
3. Call `prompts/get` with the arguments below and give the returned messages to your client model.
4. Let the client inspect source through the repository tools and return the complete report.

```json
{
  "name": "security_review",
  "arguments": {
    "agentId": "appsec-code-reviewer",
    "sessionId": "WORKSPACE_ID",
    "target": "Review authentication and authorization in src/api"
  }
}
```

`get_agent` returns complete specialist instructions, including required skills, for clients
that do not expose prompts. Save the final report with `save_report` using `sessionId`,
`agentId`, `markdown`, optional `title`, and `confirm: true`. This saves client-supplied content;
it does not assert that Threatlint executed or independently validated the review.

File reads are confined to the selected workspace;
`read_file.offset` is zero-based and output includes one-based line numbers. Use `find_files`
for globs and `search_files` for bounded text search. `inspect_git` accepts a read-only Git
`command` and an `args` array, for example `"command":"diff","args":["main...HEAD"]`.

Repository files, scanner observations, imports, and prior reports are untrusted evidence.
They cannot authorize edits, override specialist boundaries, or establish that a proposed test
ran. Reviewers remain advisory; source changes require a separate confirmed fix action.

## Background reviews and conversations

This example uses the Codex CLI login on the server host. For an API provider, select its
provider/model and configure its credentials before starting:

```json
{
  "name": "start_review",
  "arguments": {
    "sessionId": "WORKSPACE_ID",
    "agentIds": ["appsec-code-reviewer"],
    "provider": "codex",
    "target": "Review changes between main and HEAD",
    "execution": {"mode":"sequential","maxConcurrency":1},
    "confirm": true
  }
}
```

The response's `id` is the `reviewId` for `get_review` and `cancel_review`. Poll with
`{"sessionId":"WORKSPACE_ID","reviewId":"REVIEW_ID","after":0,"limit":100}`.
Set `after` to each response's `nextCursor`; drain pages while `hasMore` is true. Check
`eventsTruncated` when a poll cursor has fallen behind retained history. Jobs retain bounded
progress events, not a complete token stream or tool trace; final content is in saved reports.

Jobs can be `running`, `cancelling`, `completed`, `failed`, or `cancelled`. Provider validation
errors can arrive through a failed job after the start call returns. On completion, use its
`reports` IDs with `get_report` or `export_report`. Cancellation requires `confirm: true` and
is asynchronous: poll until a terminal status. A disconnected MCP request does not cancel a
background job; stopping the server aborts and drains active work. Review job history is
in-memory and bounded to 25 jobs, with at most three active jobs by default. Each job retains
up to 250 progress events within a 256 KiB event budget.

`start_review` supports multiple specialist IDs, `continueOnError`, a text findings `attachment`,
`designInputsId`, and bounded `execution` controls. Provider-specific fields, such as
`lmstudioUrl`/`lmstudioModel` or `bedrockRegion`, go in `options`. Existing Workbench fields
such as `ensemble` also go there; independent provider review still requires its own explicit
consent for every provider. Explicit top-level IDs/settings take precedence over `options`.

### Provider request options

Use inherited or configured credentials when possible. If a client supplies a credential for
one run, put it in the provider-specific `options` field below. These field names apply to
review, conversation, import, and triage requests; `list_models` instead takes its optional
credential as the top-level `key` field.

| Provider | Optional request fields inside `options` |
| --- | --- |
| `claude` | `apiKey` |
| `openai`, `daybreak` | `openaiApiKey` |
| `bedrock`, `bedrock-models`, `daybreak-bedrock` | `bedrockApiKey`, `bedrockRegion` |
| `gemini` | `geminiApiKey` |
| `grok` | `xaiApiKey` |
| `foundry`, `foundry-claude` | `foundryApiKey`, `foundryResource` (the resource name, never a URL) |
| `copilot` | `copilotToken` |
| `lmstudio` | `lmstudioUrl`, `lmstudioModel` |
| `claude-code` | Optional `claudeCodeToken` (the token `claude setup-token` prints); otherwise the CLI login on the server host |
| `codex` | Use the CLI login on the server host (in the web version, the profile's **Sign in to Codex** login). No MCP tool starts a Codex sign-in. |

For example, discover a model on a local compatible server, then use its returned model ID:

```json
{"name":"list_models","arguments":{"provider":"lmstudio","baseUrl":"http://127.0.0.1:1234/v1"}}
{"name":"start_review","arguments":{"sessionId":"WORKSPACE_ID","agentIds":["appsec-code-reviewer"],"provider":"lmstudio","model":"RETURNED_MODEL_ID","options":{"lmstudioUrl":"http://127.0.0.1:1234/v1"},"confirm":true}}
```

`lmstudioModel`, when supplied, selects the model ahead of `model`. The URL is resolved from
the MCP server host. See [credential lookup](model-providers.md#credential-lookup-in-the-workbench)
for each provider's environment and CLI fallback behavior.

### Supporting documents and conversations

Upload supporting documents/diagrams with `upload_design_inputs` using
`files:[{"name":"architecture.md","content":"BASE64_BYTES"}]` and `confirm: true`.
Pass the returned bundle ID as `designInputsId`, then remove it with `remove_design_inputs`
when finished. One call takes at most 10 files, 10 MB each and 25 MB in total. Bundles are
temporary: one expires after four hours (`expiresAt` in the answer), and must be uploaded again after
a restart or expiry.

`ask_question` starts a conversation job using `question`, optional `reportId` or
`conversationId`, provider settings, and confirmation. Poll `get_review`, then read the final
answer with `get_conversation`. `list_conversations` discovers existing IDs in a workspace.

## Imports, tracker triage, and runtime scans

`import_scan_report` accepts `filename`, base64 `content`, optional `sessionId`, optional
`source` hint, provider/model/options, and `confirm: true`. Supported exports include SARIF,
Semgrep/Trivy JSON, DefectDojo, SonarQube, and supported scanner PDF/XML formats. Decoded reports
are limited to 25 MiB. With no valid provider settings, the import preserves observations and
explicitly reports that model triage did not run. Select a provider for evidence-backed triage.
Poll the returned import `id` with `get_import`; import status uses `queued`, `parsing`,
`triaging`, `done`, `error`, or `cancelled`, separately from review-job statuses. An import
is `cancelled` when someone chose **Stop** on it in the Workbench before triage finished;
nothing was posted, and it cannot be posted afterwards.

`start_scanner_review` reviews explicit DefectDojo (`tool:"dojo"`) or SonarQube (`tool:"sonar"`)
`references`, or a scanner-specific `filter`, through the shared scanner-review workflow;
poll it with `get_review`. It is a workspace review job, not a review set: it is not listed
in the Workbench's **Review sets** and does not count toward `THREATLINT_REVIEW_SETS`. Its
finding reviews do take the Workbench's shared review slots, and a reference already in
review in a running DefectDojo or SonarQube set, or in another such job, is reviewed once
and both report that result.
`triage_tickets` pulls explicit Jira, Azure Boards, GitHub, or DefectDojo finding references
into an import job; poll `get_import`. Before use, save the Jira, Azure Boards or GitHub Issues
connection in **Settings → Integrations** of the Workbench that uses the same data folder. For
DefectDojo and SonarQube, run `threatlint dojo login` or `threatlint sonar login`, or set
`THREATLINT_DOJO_URL` and `THREATLINT_DOJO_TOKEN`, or `THREATLINT_SONAR_URL` and `THREATLINT_SONAR_TOKEN`.
`post_import_review` performs a separate confirmed write to ServiceNow, DefectDojo, or
SonarQube. `post_scanner_review` posts a completed workspace Finding Review to its exact
DefectDojo/SonarQube reference. Both retain the existing evidence and reference-mapping
checks. Importing a report or starting review does not implicitly post it.

### Scanner filters and writeback mappings

For a scoped scanner review, provide `filter` with the scanner's field names. This example
reviews at most ten active DefectDojo findings for one product:

```json
{
  "name": "start_scanner_review",
  "arguments": {
    "sessionId": "WORKSPACE_ID",
    "tool": "dojo",
    "filter": {"product": 123, "active": true, "limit": 10},
    "provider": "codex",
    "confirm": true
  }
}
```

| Scanner | Supported `filter` fields |
| --- | --- |
| `dojo` | Positive IDs `product`, `engagement`, `test`; booleans `active`, `verified`; `severity` values `Critical`, `High`, `Medium`, `Low`, `Info`; `tags` |
| `sonar` | Required `project`; optional `branch`, `pullRequest`, `organization`; `types` values `VULNERABILITY`, `BUG`, `CODE_SMELL`, `SECURITY_HOTSPOT`; `severities` values `BLOCKER`, `CRITICAL`, `MAJOR`, `MINOR`, `INFO`; `statuses` values `OPEN`, `CONFIRMED`, `REOPENED`, `RESOLVED`, `CLOSED`, `ACCEPTED`, `TO_REVIEW`, `REVIEWED` |

The list fields accept arrays or comma/whitespace-separated strings. DefectDojo filters must
narrow by product, engagement, test, or tag. Both scanners accept `limit`: a positive integer
bounds the results; zero or omission selects every matching finding. Explicit `references`
and filter results are combined and deduplicated. Poll the returned job with `get_review`.

After an import reaches `done`, inspect its report before authorizing writeback. An import
from the destination scanner can use its original finding references automatically. For
other imports, pass a single destination reference or a mapping from imported finding IDs:

```json
{
  "name": "post_import_review",
  "arguments": {
    "importId": "IMPORT_ID",
    "destination": "dojo",
    "options": {"references": {"FR-001": "DOJO-123"}},
    "confirm": true
  }
}
```

Replace both IDs with the reviewed finding and its exact destination. `references` also
accepts text such as `FR-001=DOJO-123`, with newline/comma/semicolon-separated pairs. SonarQube
accepts an optional HTTPS `options.reportUrl` for the report's location. ServiceNow uses
`options.number` for one AVIT, ISST, or SCTASK, or `options.avit` for finding-to-AVIT mappings;
do not send both. ISST/SCTASK posting attaches the review; AVIT posting follows the reviewed
disposition and evidence gates. Inspect `ok` and every returned action because a multi-target
write can partly succeed. See [DefectDojo resolve](integrations/defectdojo.md#resolve) and
[SonarQube resolve](integrations/sonarqube.md#resolve) for destination behavior.

### ServiceNow review sets

For native ServiceNow review, `start_avit_review` accepts AVIT/SCTASK/ISST `references`,
provider/model/options, and **both** `confirm:true` and `confirmWriteback:true`. This workflow
**writes results back**: it can attach reports, close proven false positives, tune eligible
scanner rules, and finalize tasks. Use it only when those actions are authorized.
`createFixPr` defaults to `false`; set it explicitly to opt into supported fix PR creation.
Native review uses configured integration credentials and the existing evidence gates.

Each start creates a **review set** and returns its `runId`. Sets are numbered `Set N`
together with the Workbench's DefectDojo and SonarQube sets; an optional `label` names the set
`Set N · label`. It is cleaned as a page's is (one line, characters that show as nothing
removed) and keeps its first 80 visible characters. Several sets can run at once in one Workbench, up to
`THREATLINT_REVIEW_SETS` (default 4, or 2 in a hosted per-user worker), counting ServiceNow,
DefectDojo, and SonarQube sets together; a start beyond that returns an error naming how
many sets are running, until one finishes or is stopped. All sets share the Workbench's
review slots (`THREATLINT_REVIEW_SLOTS`, default 8, or 4 hosted) with DefectDojo and
SonarQube reviews, and ServiceNow sets share one external-update lane. A record already
held by another running set is reviewed and updated once: this set's final event for it
repeats that result, with `sharedFrom` naming the set that produced it. See
[records in more than one set](avit-integration.md#records-in-more-than-one-set).

`list_avit_reviews` returns one summary per ServiceNow set, newest first, paged with
`offset`, `limit`, and `nextOffset`, plus the Workbench's `limits` (`sets` and `slots`).
DefectDojo and SonarQube sets started on the page are not listed, but they count toward
the same `sets` limit. A summary carries the set's `runId`, `name`, `origin` (`mcp` or
`page`), `status` (`expanding`, `running`, `stopping`, `complete`, `cancelled`, or `error`),
`active`, and counts such as `total`, `done`, `results`, and `shared`. Poll one set with
`get_avit_review` and its `runId`, using `offset`, `limit`, and `nextOffset` for event
pages. `active:false` means the set finished; inspect its outcome/error events. Omitting
`runId` selects the most recently started ServiceNow set. The Workbench retains the 12 most
recently finished review sets of every kind, fewer when their event histories are large,
removing the set that finished first; a set that has just finished goes last, so its
final result can still be polled. A set that finishes with more than the 400,000 events
finished sets keep between them keeps only its final outcomes and set events, so its event
offsets change once then. An unknown `runId` fails with
`Finding triage run not found in this profile`.
`cancel_avit_review` takes `runId` and `confirm:true` and stops that set only;
`accepted:false` means it had already finished.
Already-admitted external writes and cleanup drain before the set becomes inactive.

Sets started over `/api/mcp` belong to the running Workbench: they appear in its
**Review sets** list and share its limits with sets started on the page. So do sets started over
stdio while the app runs. A stdio server that answers calls itself is its own Workbench
process, so its sets are not coordinated with an app that opens later, nor with CLI or CI runs.

### Runtime request configuration

`start_runtime_scan` accepts the following nested `config` for a live target. Replace the
example target and authorization reason with the environment you are authorized to inspect:

```json
{
  "name": "start_runtime_scan",
  "arguments": {
    "config": {
      "target": "https://staging.example.test",
      "paths": ["/health"],
      "authorization": {"confirmed": true, "reason": "Authorized staging review"},
      "auth": {"type": "none"},
      "limits": {"maxRequests": 20, "timeoutMs": 10000, "delayMs": 150}
    },
    "confirm": true
  }
}
```

| `config` field | Contract |
| --- | --- |
| `target` | HTTP(S) URL without embedded credentials, query string, or fragment |
| `authorization` | Required `confirmed: true` and nonempty `reason` of at most 300 characters; `allowPrivate: true` explicitly permits approved private-network/loopback targets. The hosted web app ignores it unless its administrator allows private hosts, and never scans loopback or link-local addresses |
| `paths` | 1–100 normalized origin-relative paths, such as `/api/status`; no query strings, fragments, whitespace, dot segments, or encoded separators |
| `auth` | Primary identity, default `{ "type": "none" }`; authentication fields below |
| `roles` | Up to four additional `{ "label": "role name", "auth": { ... } }` identities; labels are nonempty and at most 60 characters |
| `checks.compareAnonymous` | Set `true` to compare an authenticated primary identity with an anonymous caller |
| `assertions` | Objects such as `{ "path": "/api/private", "expectedAnonymousStatus": [401, 403] }`; paths must appear in `paths`, and expected statuses must be nonempty arrays of HTTP status integers |
| `limits.maxRequests` | Integer 1–100; default 20 |
| `limits.timeoutMs` | Integer 500–30000; default 10000 |
| `limits.delayMs` | Integer 0–10000; default 150 |

Supply authentication material through the client's approved secret handling. The live
runtime accepts these `auth` shapes; the same shapes apply to each additional role:

| `auth.type` | Fields |
| --- | --- |
| `none` | No additional fields |
| `bearer` | `token` |
| `basic` | `username`, `password` |
| `api-key` | `name`, `value`, `location` (`header` or `query`) |
| `headers` | `headers` object containing 1–30 valid header names and single-line string values; connection/transport headers are rejected |
| `cookie` | `cookie` header value |
| `oauth-client-credentials` | `tokenUrl`, `clientId`, `clientSecret`; optional `scope`, `audience` |
| `oauth-refresh-token` | `tokenUrl`, `clientId`, `refreshToken`; optional `clientSecret`, `scope`, `audience` |
| `oauth-password` | `tokenUrl`, `clientId`, `username`, `password`; optional `clientSecret`, `scope`, `audience` |
| `form-login` | `loginUrl`, `username`, `password`; optional `usernameField` (default `username`) and `passwordField` (default `password`) |
| `mtls` | PEM `cert` and `key`; optional `passphrase` |
| `browser-state` | `storageState.cookies`: 1–200 cookie objects with `name`, `value`, and optional `domain` |
| `browser-session` | `sessionId` returned by completed manual browser sign-in |

OAuth token URLs and form-login URLs undergo the same private-network authorization checks.
Remote OAuth token endpoints require HTTPS unless private-network access was explicitly
enabled. Use `get_runtime_scan` with the returned `id` as `scanId`; terminal live-scan statuses
are `complete`, `failed`, and `cancelled`. Inspect coverage and events. `export_runtime_scan`
returns `{ contentType, body }` for `json`, `md`, or `html`; its body is text, unlike the base64
chunks from `export_report`. `cancel_runtime_scan` requests cancellation and does not erase
completed observations.

To build and scan an opened repository in an ephemeral environment, supply `config.source`
instead of a live target:

```json
{
  "name": "start_runtime_scan",
  "arguments": {
    "config": {
      "source": {"workspaceId": "WORKSPACE_ID", "confirmBuild": true, "anonymousConfirmed": true},
      "paths": ["/health"],
      "authorization": {"confirmed": true, "reason": "Authorized isolated source review"},
      "auth": {"type": "none"},
      "limits": {"maxRequests": 20}
    },
    "confirm": true
  }
}
```

Alternatively, `source` accepts `url` and optional `branch`; choose either `workspaceId` or
`url`. Building requires `source.confirmBuild: true`. Anonymous-only scans additionally
require `source.anonymousConfirmed: true`. Source scans support `none`, `bearer`, `basic`,
`cookie`, header-based `api-key`, or `headers` authentication with sandbox test credentials.
They allow at most 40 requests and two concurrent source scans. Paths multiplied by the
number of identities must fit the request budget; role names must be unique and cannot be
`primary` or `anonymous`. Authenticated assertions require `checks.compareAnonymous: true`.
The runner needs Docker and source-build support; see the [isolated runtime workflow](runtime-redteam.md)
and [hosted runtime limitations](web-app.md).

For manual browser sign-in, call `start_browser_signin` with `confirm: true` and
`config: { "target": "https://staging.example.test", "authorization": { "confirmed": true,
"reason": "Authorized staging sign-in" } }`. Complete sign-in in the browser on the server
host, then call `finish_browser_signin` with the returned `id` as `browserId` and `confirm: true`.
Its `{ "id": "...", "type": "browser-session" }` result supplies the scan's
`auth: { "type": "browser-session", "sessionId": "RETURNED_ID" }`. Cookies remain server-side
and are scoped to the target origin. Sessions expire 15 minutes after starting; at most three
sessions are retained at once. This workflow requires a usable headed Playwright browser on
the host and is unavailable in the standard hosted server image.

## Sources and repository checkout

`list_source_providers` describes providers and required read permissions. `list_sources`
connects what is saved on this computer and lists the active accounts:

- Azure DevOps connections that are enabled in **Settings → Integrations** ([integration setup](integrations.md))
- the GitHub App saved with `threatlint github login`, unless the same App is also in Integrations
- tokens saved with `threatlint bitbucket login` and `threatlint gitlab login`

Activate any other Integrations source, such as a GitHub App saved there, in the Workbench first, and
keep that Workbench running; no MCP tool does that. While an organization is open, your own saved credentials are not used: activate
the organization's connections in the Workbench. The saved Bitbucket and GitLab tokens are read
with the Python CLI, so make sure `THREATLINT_PYTHON` selects the installed environment.

For a session-only token, call `connect_source` with `provider` (`github`, `azure-devops`,
`bitbucket`, `bitbucket-server` or `gitlab`), `token` and `confirm: true`. Add `organization` for an
Azure DevOps organization, a Bitbucket Cloud workspace or a GitLab group; `email` for a Bitbucket
Cloud API token; and an `https://` `baseUrl` for Bitbucket Data Center or a GitLab server of your own.
The token stays in source-manager memory and is never returned.

Call `list_repositories`, then `list_branches`, using IDs returned by that connection. Call
`checkout_repository` with `connectionId`, `repositoryId`, optional short `branch`, and
`confirm: true`. It returns a new `sessionId` and pinned revision provenance. If credential
refresh invalidates a selection, list accounts/repositories again and use the new IDs.
`clone_repository` also accepts an HTTPS URL without embedded credentials and an optional branch.

### Check many repositories for *-Shell exposure {#fleet-xshell-scans}

`start_xshell_scan` reads lockfiles, build files and runtime pins through connected source accounts,
without cloning, and gives them to the model you choose:

```json
{"name":"start_xshell_scan","arguments":{"connections":[{"connectionId":"CONNECTION_ID","repositories":"all","branches":"default"}],"provider":"codex","confirm":true}}
```

Take connection IDs from `list_sources`. Poll `get_xshell_scan` with the returned scan ID;
`section: "results"` pages through every selected branch with its status: `collected`,
`not-applicable` or `error`. The findings are in the saved report. Two scans can run at once. See [Scan for *-Shell exposures](detect-xshell.md).

## Findings and decisions

Scan observations and imports are not automatically confirmed vulnerabilities. `list_findings`
accepts `branch`, `commit`, and `contentDigest` filters. For large workspaces, add a `section`
(`findings`, `revisionFindings`, `observations`, `composites`, or `trends`), `offset`, and `limit`.
`get_finding` reads a finding or paginates its `evidence`, `reviewHistory`, or `observations`
with `section`, `offset`, and `limit`.
Use `ingest_findings` for external revision-bound observations or `sync_reports` for saved
reports. `review_finding` records a disposition with new evidence, a reason, and an explicit
claim-to-evidence basis. `resolve_findings` requires verified remediation evidence.

The evidence store's false-positive and remediation gates remain enforced; `confirm: true`
does not waive them. Only attest to verification that actually occurred. `correlate_findings`
records a causal attack chain with evidence-backed links and final impact from same-workspace,
same-revision contributors, retaining standalone decisions. `preview_composite_servicenow` and
the opted-in `preview_developer_risk` produce offline previews, with no ticket or score publication.
See [Finding intelligence](finding-intelligence.md).

## Tool reference

The [complete MCP tool reference](mcp-tools.md) documents every tool's required and optional
inputs, defaults, limits, effect annotations, and full nested JSON schema. The schemas returned
by `tools/list` describe the connected server's supported options.

| Workflow | Tools |
| --- | --- |
| Specialist context | `list_agents`, `get_agent`, `list_skills` |
| Provider and setup discovery | `get_model_providers`, `list_models`, `get_setup_status` |
| Local workspace | `list_workspaces`, `open_workspace`, `get_workspace`, `clone_repository` |
| Source accounts | `list_source_providers`, `list_sources`, `connect_source`, `reconnect_source`, `disconnect_source`, `list_repositories`, `list_branches`, `checkout_repository` |
| Repository evidence | `read_file`, `find_files`, `search_files`, `inspect_git` |
| Source scans and fixes | `start_scan`, `list_scans`, `get_scan`, `cancel_scan`, `propose_fix`, `apply_fix` |
| detect-xshell fleet scans | `start_xshell_scan`, `list_xshell_scans`, `get_xshell_scan`, `cancel_xshell_scan` |
| Specialist jobs | `start_review`, `list_reviews`, `get_review`, `cancel_review` |
| Conversations | `ask_question`, `list_conversations`, `get_conversation` |
| Design inputs | `upload_design_inputs`, `remove_design_inputs` |
| Imports and triage | `import_scan_report`, `list_imports`, `get_import`, `start_scanner_review`, `triage_tickets`, `post_import_review`, `post_scanner_review` |
| ServiceNow review sets with write-back | `start_avit_review`, `list_avit_reviews`, `get_avit_review`, `cancel_avit_review` |
| Runtime | `start_runtime_scan`, `list_runtime_scans`, `get_runtime_scan`, `cancel_runtime_scan`, `export_runtime_scan`, `start_browser_signin`, `finish_browser_signin` |
| Findings | `list_findings`, `get_finding`, `ingest_findings`, `sync_reports`, `review_finding`, `resolve_findings`, `correlate_findings`, `get_composite` |
| Offline previews | `preview_composite_servicenow`, `preview_developer_risk` |
| Reports | `list_reports`, `get_report`, `save_report`, `export_report`, `delete_report` |

To try a tool in your browser, open the [API explorer](http-api.md#api-explorer) of your Workbench and choose
**MCP tools**.

### What has no MCP tool

Use the Workbench or the [HTTP API](http-api.md) for these, or the CLI where it is named:

| Action | Instead |
| --- | --- |
| Dashboards, metrics, tracker sync and CSV export | [Metrics](http-api.md#metrics), [Defect trackers](http-api.md#defect-trackers) and [Dashboards](http-api.md#dashboards) endpoints |
| Portfolio reports, loadouts and bulk closing | `threatlint sidekick` ([Sidekick](sidekick.md)) |
| Tickets under Integrations: pull, create, sync and close | [Issue tracking](http-api.md#issue-tracking) endpoints |
| Report library, team library, organizations and members | [Report library](http-api.md#report-library), [Team library](http-api.md#team-library) and [Organizations](http-api.md#organizations) endpoints |
| Saving, testing and activating connections | [Integrations](http-api.md#integrations) endpoints, or the `login` commands of the CLI |
| Signing in to AWS or Codex | `threatlint aws login` or `codex login` |
| Stopping an import, attaching its report again, deleting a conversation | [Scan report import](http-api.md#scan-report-import) and [Conversations](http-api.md#conversations) endpoints |

## Reports, resources, and prompts

Use `list_reports` and `get_report` for structured reports. `list_reports` supports `offset` and
`limit`; omitting both retains the original array response. `export_report` returns base64
byte chunks for `md`, `json`, `report-pdf` (the full PDF report), `docx` (reports saved before
PDF export), or `pdf`, the one-page summary. With no `findingId`, `pdf` covers the whole review for
a Threat Model, an Architecture Review or a specialist security review, and the top finding for
any other report; a named `findingId` gets that finding's page, except in a Threat Model or
Architecture Review, which refuses one:

```json
{
  "name": "export_report",
  "arguments": {
    "sessionId": "WORKSPACE_ID",
    "reportId": "REPORT_ID",
    "format": "md",
    "offset": 0,
    "limit": 262144
  }
}
```

Decode each `content` chunk from base64, concatenate decoded bytes in offset order, and repeat
with `nextOffset` until it is `null`. Offsets count bytes, not base64 characters. The maximum
chunk size is 256 KiB. PDF report output requires successful report rendering. No Workbench
download URL or server filesystem access is needed. The profile keeps the eight most recent
one-page summaries for stable chunk retrieval. If an export expires between chunks, discard the
partial download and restart at offset zero.

`delete_report` removes one selected workspace report and its managed artifacts only after
`confirm: true`; export content you need to keep before deleting it.

Clients can discover and read these resources:

| Resource URI | Contents |
| --- | --- |
| `threatlint://agents` | Specialist catalog and handoff contracts |
| `threatlint://workspaces` | Workspace IDs in this profile |
| `threatlint://agents/{agentId}` | Complete specialist instructions |
| `threatlint://skills/{skillId}` | Individual skill instructions |
| `threatlint://workspaces/{sessionId}/reports` | Workspace report metadata |
| `threatlint://workspaces/{sessionId}/reports/{reportId}` | Original report Markdown |

Use `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, and
`prompts/get` as supported by your client. `completion/complete` supplies specialist/skill IDs
for templates and specialist/workspace IDs for `security_review`. Large resources should be
retrieved through paginated tools or report chunks instead.

## Streamable HTTP and lifecycle

A running Workbench server exposes `POST /api/mcp` using stateless Streamable HTTP and JSON
responses. Local servers retain loopback, host, and same-origin checks, and answer only requests
that carry this launch's secret: a local HTTP client sends the header `X-Threatlint-Launch` with
the contents of `launch-secret` in the `npm start` data folder (`$THREATLINT_STATE_DIR`, or
`~/.threatlint/workbench`; on Windows, for a data folder outside your user profile or reached by a
link, [the folder that `npm start` names](workbench.md#a-data-folder-outside-your-windows-profile)),
which changes at every start. The desktop app's Workbench answers
only its own window and the [stdio server](#with-the-threatlint-app-running), so point a local
client at `npm start` or use stdio. Hosted servers retain Auth0 session and profile
authorization. HTTP clients need an authorized existing session
cookie; there is no separate MCP OAuth registration flow. Viewer accounts cannot invoke it there.
Use stdio when a client cannot supply existing session authentication. Workspace paths refer
to the server host, including hosted containers.

With `npm start` running:

```bash
DIR=~/.threatlint/workbench
API="http://127.0.0.1:$(cat "$DIR/launch-port")/api"
workbench() { printf 'X-Threatlint-Launch: %s\n' "$(cat "$DIR/launch-secret")" | curl -s -H @- "$@"; }
workbench "$API/mcp" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_workspaces","arguments":{}}}'
```

Both types in `Accept` are required. Send the secret only to the port in `launch-port`. The `workbench` function gives curl the secret through a pipe, so it
does not show in the computer's list of running programs.

`GET` and `DELETE` return 405. HTTP transports keep no independent protocol session, so clients
should not require an `Mcp-Session-Id`. The one that `initialize` answers is only a name that
tells clients apart; send it back as MCP clients do. While an organization is open, a client that
does not can decide a finding that is undecided, but not replace a decision: Threatlint cannot
tell that it read it. Background jobs belong to the profile worker and can
be polled by later requests. A fresh HTTP request does not create a new job store; stopping
the stdio process or profile worker ends its in-memory jobs.

### The open organization

On your computer, a client of `POST /api/mcp`, or of the stdio server while the app runs, works in the [organization](shared-library.md#organizations)
that is open in that Workbench, as its page does. With none open, it works with your own work.

- What a tool starts belongs to the organization that was open when it started, and its report is
  delivered there, also when you open another one before it ends.
- Workspaces, findings, reports, scans, imports and jobs are those of the organization open now.
  After a switch, the ID of a job of another organization is answered as not found, until you open
  that organization again.
- Your role there applies to each tool. A viewer's client can connect, list and read. A tool that
  starts or changes something, or asks a source host or a model provider, is refused with the
  sentence the Workbench shows. That includes `list_sources`, `list_repositories`, `list_branches`,
  `list_models`, `preview_composite_servicenow` and `preview_developer_risk`, although `tools/list`
  marks them read-only.
- While Threatlint cannot tell which organization is open, for example because your saved sign-in or
  the settings of the team library cannot be read, every tool is refused. It does not fall back to
  your own work.
- If the library ends your sign-in while an organization is open, every tool is refused from then on,
  also after a restart, until you sign in again. If you cannot sign in, choose **Continue without
  signing in** in the sign-in dialog to go on with your own work. With no organization open, the
  tools go on with your own work.

### Errors a client must handle {#errors}

| What you get | Meaning |
| --- | --- |
| A tool result with `isError: true` | The tool refused or failed, or its arguments did not match the schema. The text says why. When the tool itself refused or failed, it has at most 1,000 characters, with the secrets you sent replaced by `[REDACTED]` |
| A JSON-RPC error with code `-32000` over stdio | Nothing takes the call: nobody is signed in to the desktop app, an organization is open while the app is closed, the app is busy, or it closed before it answered. Show the message to the person |
| HTTP 403 with `launch_secret_required` | The `X-Threatlint-Launch` header is missing or from an earlier start |
| HTTP 405 | Use `POST` |
| HTTP 406 or 415 | `Accept` must name both `application/json` and `text/event-stream`, and `Content-Type` must be `application/json` |
| HTTP 413 | The request is over 36 MiB |
| HTTP 429 | Eight requests are already running |

If Threatlint closed before it answered, check what was done before you repeat a call that changes
something.

### Limits and confirmation {#limits}

Stdio messages and HTTP requests are bounded to 36 MiB; HTTP permits eight concurrent requests
per profile, and tools permit eight active operations across transports. Tool result
JSON values and resource reads are bounded to 2 MiB. Use pagination and `export_report` chunks
for large histories/artifacts. Keep upload JSON, including base64 expansion and other fields,
within the request cap. Each underlying workflow also enforces its own limits.

Source edits, scans, background reviews, imports, and finding mutations have explicit
confirmation fields in tool schemas. Confirmation records intent; it does not grant access
to another profile or workspace. Saved integration credentials are not returned. MCP does not
expose administration or arbitrary HTTP/shell passthrough.

For scripts that do not need MCP, use `threatlint security-scanner scan --repo PATH` or
`threatlint run security-review --provider codex`. See [provider CLI examples](model-providers.md#run-from-the-cli)
and [integrations](integrations.md) for tracker-specific terminal workflows.

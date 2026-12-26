---
title: "WebSocket actions"
description: "Every action of the Threatlint Workbench's WebSocket: start and follow reviews, questions and review sets, with fields and events."
toc_max_heading_level: 2
---

# WebSocket actions

:::info At a glance
- **What it's for:** Start reviews, questions and review sets, and follow them as they run.
- **Who it's for:** Developers who are comfortable with WebSockets and JSON.
- **Before you start:** A local Workbench started with `npm --prefix web start`, and its [launch secret](http-api.md#connect-and-authenticate).
:::

For everything else, use the [HTTP API](http-api.md). To start a review from a script without a WebSocket, use the MCP tool [`start_review`](mcp-tools.md#start_review).

Connect to `ws://127.0.0.1:PORT/` with the header `X-Threatlint-Launch`. A browser cannot set a header on a WebSocket, so the Workbench page sends the secret as the query parameter `launch`.

Send each action as one JSON object, with the action's name in `action`:

```json
{ "action": "run_pipeline", "sessionId": "SESSION_ID", "agentIds": ["appsec-code-reviewer"] }
```

Every message from the Workbench is a JSON object with a `type`. A message that cannot be read, or that names an unknown action, is answered with `type` `error` and a `message`. When you disconnect, a running review pipeline or question of that connection stops; review sets go on.

## `run_pipeline`

Reviews one repository, or several one after another, with the agents you choose. Each agent that completes saves a report.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `sessionId` | string | No | Workspace to review. Required unless `sessionIds` is given. |
| `sessionIds` | array of string | No | 1 to 10 different workspaces, reviewed one after another. Replaces `sessionId`. |
| `agentIds` | array of string | **Yes** | One or more different agent ids from GET /api/agents. All but `appsec-findings-reviewer` need a workspace with source code. |
| `target` | string | No | What to concentrate on, at most 12,000 characters. |
| `attachment` | object | No | A findings file, `{ name, content }`: a .sarif, .json, .md or .txt name of at most 240 characters and text of at most 5 MB. Not together with `avits` or `tickets`. |
| `designInputsId` | string | No | Id of design files uploaded with POST /api/design-inputs. |
| `avits` | string or array of string | No | ServiceNow AVIT numbers to triage: AVIT and 7 to 15 digits, a list or one text separated by spaces, commas or semicolons. Needs the agent `appsec-findings-reviewer` and a single workspace. |
| `servicenow` | object | No | `{ instance, clientId, clientSecret }` for this request. Default: the saved settings. |
| `tickets` | object | No | `{ tracker, references }`: `defectdojo`, `jira`, `azure-devops` or `github`, and at most 200 ticket ids. Needs the agent `appsec-findings-reviewer` and a single workspace. Not together with `avits`. |
| `execution` | object | No | `mode` (`auto`, the default, or `sequential`), `maxConcurrency` (1 to 8, default 3), `roleWorkers` (1 to 4, default 1), `roleWorkerCounts` (agent id to 1 to 4), `maxModelRuns` (1 to 64, default 24) and `dependencies` (agent id to a list of agent ids). |
| `continueOnError` | boolean | No | true goes on with the other agents after one failed. Default false. |
| `ensemble` | object | No | Independent review by several providers: `{ enabled: true, consent: true, participants }` with 2 or 3 participants, each `{ id, consent: true, settings }` with a different provider. Only the first may use `organization`. Replaces the model fields. |
| `provider` | string | No | `claude` (default), `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex`, `lmstudio`, or `organization` for the model of the open organization: send no model, effort or key with it. |
| `model` | string | No | Model id, at most 200 characters. `claude`, `claude-code`, `codex`, `daybreak` and `daybreak-bedrock` have a default, and the last two accept only that one; the others need one. `lmstudio` also takes `lmstudioModel`. |
| `effort` | string | No | `low`, `medium` or `high`; `xhigh` too for `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `grok` and `codex`; `max` only for `claude`, `claude-code`, `bedrock` and `foundry-claude`. Default: that of the provider. |
| (provider settings) | string | No | A key for this request only, instead of the configured one: `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`. Also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, and `codexDaybreak` (boolean). |
| `organization` | string | No | Id of the open organization, or `none`. Required when you are signed in to a team library with organizations; otherwise leave it out. |

**Returns:** Streams `pipeline_start`, then for each agent `agent_start`, `iteration`, `text_chunk`, `tool_executing`, `tool_result`, `review_stage` and `agent_complete` (with `report`), `agent_error` or `agent_skipped`. `avit_fetch`, `avit_loaded`, `ticket_fetch` and `ticket_loaded` report fetched tickets; `pipeline_target` and `pipeline_target_error` separate several workspaces. It ends with `pipeline_complete` (`status`: `complete`, `error` or `cancelled`; `targets` for several workspaces) or `error`.

**Errors:** An `error` event when a pipeline already runs on this connection, the workspace is busy, an input is not valid, a tracker or ServiceNow is not connected, Semgrep is not installed (needed for `appsec-findings-reviewer`), or the open organization is another one (code `organization_changed`). An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first. With several workspaces, one that cannot start gives `pipeline_target_error` and the next one goes on.

**Note:** Sends source code to the model provider. Send every action as one JSON object with its name in `action`; a message may be at most 7 MB. A local Workbench needs the launch secret for the connection. The hosted web app needs a signed-in session that may review, the path `/` and an `Origin` header with the address of the web app itself; the only query parameter it accepts is `profile`, which must be your `user.id`. One connection runs one pipeline and one answer at a time, and closing it stops both.

## `cancel`

Stops the pipeline that this connection started.

**Returns:** No direct reply. The running pipeline ends with `cancelled` and `pipeline_complete` with `status` `cancelled`.

**Note:** Does nothing when no pipeline runs. Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. It does not stop review sets.

## `chat`

Asks the configured model a question about a workspace, report, finding or runtime scan. The model can read the repository, but not change it.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `question` | string | **Yes** | 1 to 8,000 characters. |
| `conversationId` | string | No | Continues an earlier conversation. Leave it out to start one. |
| `sessionId` | string | No | Workspace to ask about. Required for a new conversation. |
| `context` | object | No | For a new conversation: `{ type }` with `workspace` (default), `report` (and `reportId`), `finding` (and `reportId` and `findingId`) or `scan` (and `scanId`). |
| `provider` | string | No | `claude` (default), `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex`, `lmstudio`, or `organization` for the model of the open organization: send no model, effort or key with it. |
| `model` | string | No | Model id, at most 200 characters. `claude`, `claude-code`, `codex`, `daybreak` and `daybreak-bedrock` have a default, and the last two accept only that one; the others need one. `lmstudio` also takes `lmstudioModel`. |
| `effort` | string | No | `low`, `medium` or `high`; `xhigh` too for `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `grok` and `codex`; `max` only for `claude`, `claude-code`, `bedrock` and `foundry-claude`. Default: that of the provider. |
| (provider settings) | string | No | A key for this request only, instead of the configured one: `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`. Also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, and `codexDaybreak` (boolean). |
| `organization` | string | No | Id of the open organization, or `none`. Required when you are signed in to a team library with organizations; otherwise leave it out. |

**Returns:** Streams `chat_start` (with `conversation`), `chat_chunk` (`text`), `chat_tool` (`tool`, `detail`), then `chat_complete` (`conversationId`, `message`) or `chat_error`.

**Errors:** A `chat_error` event when an answer is already running on this connection or in this conversation, or the conversation, workspace, report or finding is not found. A viewer gets `chat_error` with code `role_forbidden`.

**Note:** Sends the question and source code to the model provider. Conversations are saved; when more than 200 exist, the oldest is deleted.

## `chat_cancel`

Stops the answer that this connection is waiting for.

**Returns:** No direct reply. The running question ends with `chat_error` and the message "Stopped.".

**Note:** Does nothing when no answer is being written. The unanswered question is not kept.

## `avit_runs_attach`

Follows every ServiceNow review set, now and later, on this connection.

**Returns:** First `avit_runs` (`runs`, `limits`, `instance`) and one `avit_batch_replay` for each running set (`runId`, `active`, `events`). Then the events of every set, each with its `runId`, and `avit_run_update` (`run`) and `avit_run_removed` (`runId`).

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. `instance` changes when the Workbench restarts, which ends running sets. Sending it again repeats the first answers. Closing the connection only stops following; the sets go on.

## `run_avit_batch`

Reviews a list of ServiceNow records and writes each verdict back to ServiceNow. The set goes on when the connection closes.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `avits` | string or array of string | **Yes** | AVIT, SCTASK and ISST numbers in any mix, separated by spaces, commas, semicolons or new lines; at most 15,000 different ones. An SCTASK or ISST stands for all its AVITs. RITM numbers are refused. |
| `servicenow` | object | No | `{ instance, clientId, clientSecret }` for this set. Default: the saved settings. `clientId` and `clientSecret` count only together. |
| `awsProfile` | string | No | AWS profile for the command line; letters, digits and `_ . @ + -`, at most 128 characters. An invalid name is ignored. |
| `createFixPr` | boolean | No | Whether a pull request with the proposed fix may be opened, for code on Azure DevOps or GitHub. Default: allowed. Send false to prevent it. |
| `execution` | object | No | `mode` (`auto`, the default, or `sequential`) and `maxConcurrency` (1 to 8, default 3). The default of 3 can be changed on the server. `maxModelRuns` is refused. |
| `target` | string | No | Extra guidance for every review. |
| `label` | string | No | Name for the set, at most 80 characters. |
| `modelLabel` | string | No | Model name to show for the set, at most 200 characters. |
| `origin` | string | No | `mcp` marks the set as started by an MCP client; anything else counts as `page`. |
| `requestId` | string | No | Your own id for this start, echoed in the reply. 1 to 64 letters, digits, `_` or `-`. |
| `provider` | string | No | `claude` (default), `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex`, `lmstudio`, or `organization` for the model of the open organization: send no model, effort or key with it. |
| `model` | string | No | Model id, at most 200 characters. `claude`, `claude-code`, `codex`, `daybreak` and `daybreak-bedrock` have a default, and the last two accept only that one; the others need one. `lmstudio` also takes `lmstudioModel`. |
| `effort` | string | No | `low`, `medium` or `high`; `xhigh` too for `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `grok` and `codex`; `max` only for `claude`, `claude-code`, `bedrock` and `foundry-claude`. Default: that of the provider. |
| (provider settings) | string | No | A key for this request only, instead of the configured one: `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`. Also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, and `codexDaybreak` (boolean). |
| `organization` | string | No | Id of the open organization, or `none`. Required when you are signed in to a team library with organizations; otherwise leave it out. |

**Returns:** `avit_run_created` with `requestId` and `runId`. Then the events of the set: `fp_run_start`, `avit_batch_start`, `avit_item` (`avit`, `stage`, `detail`; `done` and `result` at the end), `sctask_item`, and `avit_batch_complete` or `avit_batch_error`. `avit_batch_complete` has `cancelled`.

**Errors:** `avit_batch_error` with the `requestId` when it cannot start: an invalid number, code `set_limit` when the most sets already run (4 by default, 2 on the hosted web app), or `organization_changed`. A set that has started ends with code `setup_incomplete` when settings are missing. A viewer gets code `role_forbidden`.

**Note:** Writes to ServiceNow without a further confirmation: it attaches reports, adds notes, closes false positives, and closes an SCTASK when all its AVITs are decided. An ISST is never closed. It can also open pull requests. Sends source code to the model provider.

## `avit_batch_attach`

Replays the events of one ServiceNow review set and follows it while it runs.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | No | Id of the review set. Default: the most recent one. |

**Returns:** `avit_batch_replay` with `runId`, `active`, `events`, and `missing`: true when there is no such set. For a running set its further events follow, up to `avit_batch_complete` or `avit_batch_error`. Without `runId` and with no set at all, `runId` is null and `missing` is left out.

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. Closing the connection only stops following; the sets go on.

## `avit_batch_cancel`

Stops a running ServiceNow review set.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | No | Id of the review set. Without it, the only running set is stopped; when several run, none is. |

**Returns:** `avit_batch_cancel_ack` with `runId` and `accepted`. The set then ends with `avit_batch_complete` and `cancelled`: true.

**Errors:** An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first.

**Note:** An update to ServiceNow that has already started is finished. It stops the set for everyone who follows it, whoever started it.

## `avit_run_dismiss`

Removes a finished ServiceNow review set from the list.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | **Yes** | Id of the review set. |

**Returns:** `avit_run_dismiss_ack` with `runId` and `accepted`, which is false for a running or unknown set. Connections that follow the sets get `avit_run_removed`.

**Errors:** An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first.

**Note:** Deletes the event log of the set. Saved reports stay.

## `avit_writeback_list`

Lists finished ServiceNow reviews whose update to ServiceNow did not complete.

**Returns:** `avit_writeback_pending` with `items` (each with `id`, `avit`, `disposition`, `url`, `instance`, `createdAt`, `updatedAt`, `expiresAt`, `attempts`, `lastError`, `outcomeUnknown`, `alreadyUpdated`, `fixPrNotOpened`) and `retrying`, the id of the one being retried or null.

**Errors:** `avit_writeback_error` when the kept reviews cannot be read.

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. A kept review is deleted after 14 days.

## `retry_avit_writeback`

Tries the ServiceNow update of a kept review again, without a new review.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `id` | string | **Yes** | `id` of the kept review, from `avit_writeback_list`. |
| `confirmed` | boolean | No | Must be true when `outcomeUnknown` is true, after you have checked the AVIT in ServiceNow. |
| `servicenow` | object | No | `{ instance, clientId, clientSecret }` for this request. Default: the saved settings. It must be the instance the review was made for. |
| `awsProfile` | string | No | AWS profile for the command line; letters, digits and `_ . @ + -`, at most 128 characters. An invalid name is ignored. |
| `organization` | string | No | Id of the open organization, or `none`. Required when you are signed in to a team library with organizations; otherwise leave it out. |

**Returns:** `avit_writeback_started` (`id`, `avit`), the `avit_item` steps, then `avit_writeback_done` (`id`, `avit`, `kept`, `updated`, `stage`, `result`, `detail`, `outcomeUnknown`) or `avit_writeback_error`.

**Errors:** `avit_writeback_error` with a `code`: `retry_active`, `writeback_missing`, `already_updated`, `instance_mismatch`, `outcome_unknown`, `record_in_review_set` or `organization_changed`; `role_forbidden` for a viewer.

**Note:** Writes to ServiceNow. One retry runs at a time.

## `discard_avit_writeback`

Deletes a kept review without updating ServiceNow.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `id` | string | **Yes** | `id` of the kept review, from `avit_writeback_list`. |

**Returns:** `avit_writeback_discarded` with `id`, then the remaining list as `avit_writeback_pending`.

**Errors:** `avit_writeback_error` with code `retry_active` while it is being retried, `writeback_missing` when it is gone, or `role_forbidden` for a viewer.

**Note:** Deletes the kept review for good; there is no confirm field.

## `scanner_runs_attach`

Follows every DefectDojo and SonarQube review set, now and later, on this connection.

**Returns:** First `scanner_runs` (`runs`, `limits`, `instance`) and one `scanner_batch_replay` for each running set (`runId`, `active`, `events`). Then the events of every set, each with its `runId`, and `scanner_run_update` (`run`) and `scanner_run_removed` (`runId`).

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. `instance` changes when the Workbench restarts, which ends running sets. Sending it again repeats the first answers. Closing the connection only stops following; the sets go on.

## `run_scanner_batch`

Reviews findings of DefectDojo or SonarQube and saves a report for each. The set goes on when the connection closes.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `tool` | string | **Yes** | `dojo` or `sonar`; `defectdojo` and `sonarqube` work too. |
| `references` | string or array of string | No | Finding ids, such as `DOJO-123` or `123` for DefectDojo and `SONAR-` or `SONAR-HOTSPOT-` with the key for SonarQube; a list, or one text separated by spaces, commas or semicolons. Give this, `filter` or both. |
| `filter` | object | No | Searches for findings; both this and `references` are reviewed. DefectDojo: `product`, `engagement`, `test`, `tags` (at least one of these four), `active`, `verified`, `severity` (`Critical`, `High`, `Medium`, `Low`, `Info`), `limit`. SonarQube: `project` (required), `branch`, `pullRequest`, `organization`, `types`, `severities`, `statuses`, `limit`. Without `limit` every match is reviewed. |
| `awsProfile` | string | No | AWS profile for the command line; letters, digits and `_ . @ + -`, at most 128 characters. A name that starts with `-` is refused; another invalid name is ignored. |
| `execution` | object | No | `mode` (`auto`, the default, or `sequential`), `maxConcurrency` (1 to 8, default 3) and `maxModelRuns` (1 to 64, default 64). More findings than `maxModelRuns` are refused, so one set reviews at most 64. The default of 3 can be changed on the server. |
| `target` | string | No | Extra guidance for every review. |
| `label` | string | No | Name for the set, at most 80 characters. |
| `modelLabel` | string | No | Model name to show for the set, at most 200 characters. |
| `origin` | string | No | `mcp` marks the set as started by an MCP client; anything else counts as `page`. |
| `requestId` | string | No | Your own id for this start, echoed in the reply. 1 to 64 letters, digits, `_` or `-`. |
| `provider` | string | No | `claude` (default), `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex`, `lmstudio`, or `organization` for the model of the open organization: send no model, effort or key with it. |
| `model` | string | No | Model id, at most 200 characters. `claude`, `claude-code`, `codex`, `daybreak` and `daybreak-bedrock` have a default, and the last two accept only that one; the others need one. `lmstudio` also takes `lmstudioModel`. |
| `effort` | string | No | `low`, `medium` or `high`; `xhigh` too for `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `grok` and `codex`; `max` only for `claude`, `claude-code`, `bedrock` and `foundry-claude`. Default: that of the provider. |
| (provider settings) | string | No | A key for this request only, instead of the configured one: `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`. Also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, and `codexDaybreak` (boolean). |
| `organization` | string | No | Id of the open organization, or `none`. Required when you are signed in to a team library with organizations; otherwise leave it out. |

**Returns:** `scanner_run_created` with `requestId`, `tool` and `runId`. Then the events of the set: `scanner_run_start`, `scanner_batch_start`, `scanner_item` (`reference`, `stage`, `detail`; at the end `done`, `disposition`, `findingId` and `report`), and `scanner_batch_complete` or `scanner_batch_error`.

**Errors:** `scanner_batch_error` with the `requestId` when it cannot start: the tool is not connected, a reference or filter is not valid, code `set_limit` when the most sets already run, or `organization_changed`. A search that finds nothing, or more than `maxModelRuns`, ends the started set with `scanner_batch_error`. A viewer gets code `role_forbidden`.

**Note:** Reads from the scanner and sends source code to the model provider. It posts nothing to the scanner: use POST /api/scanners/:tool/resolve for that.

## `scanner_batch_attach`

Replays the events of one DefectDojo and SonarQube review set and follows it while it runs.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | **Yes** | Id of the review set. |

**Returns:** `scanner_batch_replay` with `runId`, `active`, `events`, and `missing`: true when there is no such set. For a running set its further events follow, up to `scanner_batch_complete` or `scanner_batch_error`. Without `runId`, the answer has `runId` null and `missing` true, also when sets exist.

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. Closing the connection only stops following; the sets go on.

## `scanner_batch_cancel`

Stops a running DefectDojo and SonarQube review set.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | **Yes** | Id of the review set. |

**Returns:** `scanner_batch_cancel_ack` with `runId` and `accepted`. The set then ends with `scanner_batch_complete` and `cancelled`: true.

**Errors:** An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first.

**Note:** It stops the set for everyone who follows it, whoever started it.

## `scanner_run_dismiss`

Removes a finished DefectDojo and SonarQube review set from the list.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | **Yes** | Id of the review set. |

**Returns:** `scanner_run_dismiss_ack` with `runId` and `accepted`, which is false for a running or unknown set. Connections that follow the sets get `scanner_run_removed`.

**Errors:** An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first.

**Note:** Deletes the event log of the set. Saved reports stay.

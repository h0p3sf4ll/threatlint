---
title: "HTTP API reference"
description: "Every HTTP endpoint and WebSocket action of the Threatlint Workbench, with parameters, permissions, results and errors."
toc_max_heading_level: 2
---

# HTTP API reference

:::info At a glance
- **What it's for:** Call the Workbench from your own scripts and programs.
- **Who it's for:** Developers who are comfortable with HTTP and JSON.
- **Before you start:** A local Workbench started with `npm --prefix web start`.
:::

This is the API that the Workbench page itself uses. It has no version number and can change with a release, so pin the Threatlint version you script against. For an AI assistant, or for automation that should keep working across releases, prefer the [MCP server](mcp.md): its tools describe their own inputs. For CI, use the [CLI and CI templates](ci-templates.md).

## Connect and authenticate

`npm start` listens on `http://127.0.0.1:3000`, or on the port in `PORT`, and accepts requests from this computer only. Every start makes a new secret. It is in the file `launch-secret` in the data folder (`$THREATLINT_STATE_DIR`, or `~/.threatlint/workbench`), with the port in `launch-port` beside it. On Windows, a data folder outside your user profile keeps both [in your profile](workbench.md#a-data-folder-outside-your-windows-profile).

Send the secret in the `X-Threatlint-Launch` header, and only to that port:

```bash
DIR=~/.threatlint/workbench
API="http://127.0.0.1:$(cat "$DIR/launch-port")/api"
workbench() { printf 'X-Threatlint-Launch: %s\n' "$(cat "$DIR/launch-secret")" | curl -s -H @- "$@"; }
workbench "$API/sessions"
```

The `workbench` function gives curl the secret through a pipe, so it does not show in the computer's list of running programs.

```powershell
$dir = "$HOME\.threatlint\workbench"
$api = "http://127.0.0.1:$(Get-Content -Raw "$dir\launch-port")/api"
$launch = @{ 'X-Threatlint-Launch' = Get-Content -Raw "$dir\launch-secret" }
Invoke-RestMethod "$api/sessions" -Headers $launch
```

- **Desktop app:** it gives its secret only to its own window, so scripts cannot call it. Use `npm start`, or the [MCP stdio server](mcp.md#with-the-threatlint-app-running).
- **Web app:** requests need the session cookie of a signed-in browser and an active profile. There are no API keys. The [Hosted web app](#hosted-web-app) endpoints exist only there.

## Example: scan a folder

With `API` and `workbench` from above:

```bash
workbench "$API/session/local" -H 'Content-Type: application/json' \
  -d '{"repoPath":"/absolute/path/to/repository"}'
workbench "$API/security-scanner/scans" -H 'Content-Type: application/json' \
  -d '{"sessionId":"SESSION_ID","engines":[]}'
workbench "$API/security-scanner/scans/SCAN_ID"
```

Take `SESSION_ID` from the first answer and `SCAN_ID` from the second. Repeat the last call until the scan has ended, then read its coverage before you rely on the result.

If you are signed in to a team library with organizations, also send `organization` in the second call: the ID of the open one, or `none`. Without it the answer is 409 `organization_changed`. Other calls that start work need it too; their entries say so.

## Requests, permissions and errors

- Send JSON with `Content-Type: application/json`. A body can be up to 7 MB, unless an endpoint says otherwise.
- Each endpoint names the permission it needs. With no organization open, you have all of them for your own work. With one open, your role decides:

| Permission | Administrator | Analyst | Viewer |
| --- | --- | --- | --- |
| `read` | Yes | Yes | Yes |
| `review` | Yes | Yes | No |
| `manageFindings` | Yes | Yes | No |
| `manageSettings` | Yes | No | No |
| `manageMembers` | Yes | No | No |

A failed request answers with a 4xx or 5xx status and JSON: `error` is a sentence for a person, and `code`, when there is one, is for your program. Some integration errors add `step` and `record`. These answers are not repeated for each endpoint:

| Status | `code` | Meaning |
| --- | --- | --- |
| 403 | `launch_secret_required` | The secret is missing or from an earlier start |
| 403 | `sign_in_required` | Desktop app only: nobody is signed in |
| 403 | `role_forbidden` | Your role in the open organization does not allow this |
| 403 | | The request came from another computer or another site |
| 413 | | The body is too large |

The tables below name other errors only where they help you act. Most errors without a more specific status answer 400. The [Integrations](#integrations) and [Issue tracking](#issue-tracking) endpoints, and unexpected failures in the Workbench itself, answer 500.

## Areas

| Area | Endpoints |
| --- | --- |
| [Configuration](#configuration) | 7 |
| [Preferences](#preferences) | 4 |
| [Specialists and skills](#specialists-and-skills) | 2 |
| [Examples and help](#examples-and-help) | 3 |
| [Models](#models) | 2 |
| [Codex sign-in](#codex-sign-in) | 3 |
| [AWS sign-in](#aws-sign-in) | 5 |
| [Workspaces](#workspaces) | 5 |
| [Workspace reports](#workspace-reports) | 6 |
| [Conversations](#conversations) | 3 |
| [Design inputs](#design-inputs) | 2 |
| [Launch access](#launch-access) | 2 |
| [MCP endpoint](#mcp-endpoint) | 3 |
| [Source control](#source-control) | 8 |
| [Security scanner](#security-scanner) | 6 |
| [Shell exposure detection](#shell-exposure-detection) | 10 |
| [Runtime scans](#runtime-scans) | 7 |
| [Scan report import](#scan-report-import) | 7 |
| [Issue trackers](#issue-trackers) | 3 |
| [Scanner connections](#scanner-connections) | 4 |
| [False positive handling](#false-positive-handling) | 6 |
| [Metrics](#metrics) | 8 |
| [Defect trackers](#defect-trackers) | 6 |
| [Dashboards](#dashboards) | 4 |
| [Finding intelligence](#finding-intelligence) | 10 |
| [Report library](#report-library) | 6 |
| [Sidekick](#sidekick) | 19 |
| [Integrations](#integrations) | 11 |
| [Issue tracking](#issue-tracking) | 8 |
| [Team library](#team-library) | 12 |
| [Organizations](#organizations) | 8 |
| [Organization members](#organization-members) | 7 |
| [Organization decisions](#organization-decisions) | 3 |
| [Access](#access) | 1 |
| [WebSocket](#websocket) | 17 |
| [Hosted web app](#hosted-web-app) | 15 |

## Configuration

### `GET /api/config`

Reports what this Workbench can use: which model providers already have a credential, the default Claude models, and the installed Semgrep version. Call it first to check that a script can start work.

**Permission:** `read`.

**Returns:** `desktop`, `persistent`, `build`, `providers` (provider ID to a credential source label, or null; `lmstudio` is not in it because it needs no credential), `modelPolicy` (`scan` and `general` model IDs), `semgrep` (installed version or null), `semgrepAgents`, `agentAliases` (retired agent IDs to current ones) and `servicenow` (setup references and the `instance` from the environment).

**Errors:** 400 or 500: an AWS region, Microsoft Foundry resource or `ANTHROPIC_BASE_URL` set in the environment or in the Claude settings file is not valid.

**Note:** Labels only: no credential is returned. It runs local sign-in and version checks of the installed command-line tools, so it can take a moment.

### `GET /api/setup/status`

Lists the credentials that ServiceNow AVIT reviews need and says which are configured. Use it as a preflight check.

**Permission:** `read`.

**Returns:** `items`: an array of `name`, `configured`, `source` (a label or null) and `fix` (the command or page that sets it up). The array is empty when the check gave no readable result.

**Errors:** 400: Python, which the check needs, was not found or could not start.

**Note:** Runs the Threatlint command-line tool. The check may contact AWS Parameter Store when your setup keeps credentials there. No secret value is returned.

### `GET /api/semgrep/engine`

Checks which Semgrep engine this computer can run: Community Edition or Pro. Call it before a scan that depends on Pro analysis.

**Permission:** `read`.

**Returns:** `engine` (`pro`, `oss` or null), `pro_enabled` (true or null) and `descriptor` (a sentence that explains the result). When the check completes, also `cli_version` and `pro_ready`, and `authenticated` when Semgrep is installed.

**Note:** Contacts Semgrep to verify the login, and runs a tiny scan of made-up code when the Pro engine is installed. The first call can take a minute or more; a completed result is kept for 60 seconds. A failed check still answers 200, with `engine` null.

### `GET /api/semgrep/settings`

Shows whether a Semgrep API token is saved and for which deployment. The token itself is never returned.

**Permission:** `read`.

**Returns:** `hasToken`, `inKeyring`, `deployment` and `path` (the settings file), plus `fromEnvironment` when the token comes from the environment. `cliSource` is added when no token is readable from the environment or the file: it is the source that the command-line tool reports, or null.

### `POST /api/semgrep/settings`

Tests a Semgrep API token and saves it for rule tuning and triage. Send the token itself or an AWS Parameter Store reference, not both.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `token` | body | string | No | 20 to 200 characters: letters, digits and `. _ ~ + / = -`. If it is blank and no reference is sent, nothing changes and the current settings are returned. |
| `tokenParameter` | body | object | No | `parameter` (required: a Parameter Store name or SSM parameter ARN), `profile` and `region` (optional). Refused on the hosted web version. |

**Returns:** The same fields as `GET /api/semgrep/settings`, without `cliSource`.

**Errors:** 400: the token has the wrong format, Semgrep rejected it, or both a token and a reference were sent. 502: Semgrep could not be reached, or Parameter Store could not be read.

**Note:** Contacts Semgrep before saving, and AWS when you send a reference. The token is stored encrypted. If it can see exactly one deployment, that deployment is saved too; otherwise the saved one is kept.

### `GET /api/servicenow/settings`

Shows the ServiceNow connection that the Workbench and the command-line tool share. The client secret is never returned.

**Permission:** `read`.

**Returns:** `instance`, `clientId`, `hasSecret` and `path` (the settings file), plus `fromEnvironment` when the secret comes from the environment.

### `POST /api/servicenow/settings`

Tests a ServiceNow OAuth client and saves it, or removes the saved connection. The instance URL, client ID and secret must all be available together.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `instance` | body | string | No | HTTPS URL of the instance without a path, such as `https://example.service-now.com`. Hosts under `.service-now.com` and `.servicenowservices.com` are accepted. Other domains must be allowed in the `THREATLINT_SNOW_ALLOWED_HOSTS` environment variable. |
| `clientId` | body | string | No | At most 500 characters. |
| `clientSecret` | body | string | No | At most 2000 characters. Leave it out to keep the saved secret, which works only for the instance it was saved for. |
| `clientSecretParameter` | body | object | No | Use instead of `clientSecret`: `parameter` (required: a Parameter Store name or SSM parameter ARN), `profile` and `region` (optional). Refused on the hosted web version. |

**Returns:** The same fields as `GET /api/servicenow/settings`.

**Errors:** 400: a value is missing or invalid, the secret is needed again for a new instance, or ServiceNow did not accept the client. 502: ServiceNow could not be reached, or Parameter Store could not be read.

**Note:** An empty body deletes the saved connection, with no confirmation. It answers 400 instead when the client secret is set in the environment and no instance is. Otherwise it requests an OAuth token from the instance before saving. The secret is stored encrypted; one that comes from the environment is used but not saved.

## Preferences

### `GET /api/model-preferences`

Reads the saved model choices: the provider, and a model and effort level for each provider.

**Permission:** `read`.

**Returns:** `preferences`, or null inside it when nothing was saved. It holds `provider`, `models`, `codexDaybreak`, `bedrockRegion` and `lmstudioUrl`, plus `efforts` and `foundryResource` when set.

**Errors:** 500: the saved file cannot be read or is not valid. The file is left as it is.

### `PUT /api/model-preferences`

Saves the model choices. It replaces all of them, so read the current ones first and send the full set back.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `provider` | body | string | **Yes** | `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex` or `lmstudio`. |
| `models` | body | object | **Yes** | Provider ID to model ID. Each model ID has at most 200 characters. |
| `efforts` | body | object | No | Provider ID to effort level. All accept `low`, `medium` and `high`; `claude`, `claude-code`, `bedrock` and `foundry-claude` also accept `xhigh` and `max`; `daybreak`, `daybreak-bedrock`, `openai`, `grok` and `codex` also accept `xhigh`. An empty value means the default. |
| `codexDaybreak` | body | boolean | No | Default false. |
| `bedrockRegion` | body | string | No | AWS region such as `us-east-1`. At most 64 characters. |
| `foundryResource` | body | string | No | Microsoft Foundry resource name, not a URL. At most 64 characters. |
| `lmstudioUrl` | body | string | No | Model server URL without credentials, query or fragment, at most 2048 characters. Default `http://localhost:1234/v1`. Servers on other computers must use HTTPS. |
| `remoteAuthorizations` | body | any | No | Obsolete. Accepted and ignored. |

**Returns:** `preferences`: the saved values.

**Errors:** 400: an unknown field or an invalid value. 500: the existing file is damaged, or the new one could not be written; the earlier choices are kept.

**Note:** Never send keys here: there is no field for them, and unknown fields are refused.

### `GET /api/ui-preferences`

Reads the saved display mode of the Workbench.

**Permission:** `read`.

**Returns:** `preferences`: an object with `experience`, or null when nothing was saved.

**Errors:** 500: the saved file cannot be read or is not valid. The file is left as it is.

### `PUT /api/ui-preferences`

Saves the display mode of the Workbench.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `experience` | body | string | **Yes** | `guided` or `advanced`. No other field is accepted. |

**Returns:** `preferences`: the saved value.

**Errors:** 400: the body is anything other than a valid `experience`. 500: the existing file is damaged, or the new one could not be written.

## Specialists and skills

### `GET /api/agents`

Lists every security review specialist. Use it to find the agent ID to run or to look up in a report.

**Permission:** `read`.

**Returns:** An array. Each item has `id`, `name`, `label`, `category`, `initials`, `description`, `deliverable`, `contract`, `inputHint` and `skills` (each with `id`, `name` and `description`), plus the display fields `color` and `emoji`.

### `GET /api/skills`

Lists the reusable workflows that the specialists follow, with their full text.

**Permission:** `read`.

**Returns:** An array. Each item has `id`, `name`, `description`, `body` (Markdown) and `agents` (the IDs of the specialists that use it).

## Examples and help

### `GET /api/examples/fp-review`

Returns a built-in sample Finding Review report. Use it to develop against the report format without running a review.

**Permission:** `read`.

**Returns:** `markdown`, `summary`, `findings`, `noMaterial`, `quality` and `example` (always true).

### `GET /api/examples/runtime`

Returns a built-in sample runtime scan with made-up data. Use it to develop against the scan format without scanning anything.

**Permission:** `read`.

**Returns:** `id`, `status`, `target`, `startedAt`, `finishedAt`, `requests`, `findings`, `nodes`, `edges`, `events` and `coverage`.

### `GET /api/help`

Returns the in-app help: short guides, tooltips and the list of videos.

**Permission:** `read`.

**Returns:** `topics` (each with `id`, `title`, `minutes` and `steps`), `tooltips` (key to text) and `videos` (each with `id`, `title`, `file`, `poster`, `topic` and `available`).

## Models

### `POST /api/models`

Lists the models that a provider offers for your credential. Call it to find a valid model ID, or to test a key before you use it.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `provider` | body | string | **Yes** | `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex` or `lmstudio`. |
| `key` | body | string | No | A key or token to use for this request only, at most 4096 characters. Without it, the credential configured on the computer is used. For `claude-code`, send the token that `claude setup-token` prints; an Anthropic API key is refused. Ignored for `codex` and `lmstudio`. |
| `bedrockRegion` | body | string | No | AWS region for `bedrock`, `bedrock-models` and `daybreak-bedrock`. Default: the region configured on the computer, or `us-east-1`. `daybreak-bedrock` always uses `us-east-2` and refuses any other. |
| `foundryResource` | body | string | No | Microsoft Foundry resource name, for `foundry` and `foundry-claude`. Default: the resource configured in the environment. |
| `baseUrl` | body | string | No | Model server URL, for `lmstudio`. Default `http://localhost:1234/v1`. Servers on other computers must use HTTPS. |

**Returns:** `models`: at most 2000 objects with `id` and `name`, or plain ID strings for `lmstudio`. Except for `lmstudio`, also `source` (where the credential came from); some providers add `transport`, `region`, `resource` or `manual` (true when you must type the model or deployment name yourself).

**Errors:** 400: unknown provider or invalid input. 401: no credential, or the provider command-line tool is not installed or signed in. 500: `baseUrl`, or the configured `ANTHROPIC_BASE_URL`, is not valid. 502: the provider refused or could not be reached. 503: the `lmstudio` server did not answer.

**Note:** Most providers are contacted live with your credential. `claude-code`, `daybreak` and `daybreak-bedrock` answer a fixed list; `codex`, `bedrock`, `foundry` and `foundry-claude` answer an empty one. For `copilot`, the GitHub CLI sign-in is read again.

### `GET /api/lmstudio/models`

Lists the models of an LM Studio or other OpenAI-compatible server. Use it to check that the local model server is running.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `baseUrl` | query | string | No | Default `http://localhost:1234/v1`. No credentials, query or fragment; servers on other computers must use HTTPS. |

**Returns:** `models`: an array of model ID strings.

**Errors:** 500: `baseUrl` is not valid. 503: the server did not answer within 5 seconds or returned an error.

**Note:** Contacts the model server. Same result as `POST /api/models` with `provider` set to `lmstudio`.

## Codex sign-in

### `GET /api/codex/login`

Shows the progress of a Codex sign-in started here. Poll it after `POST /api/codex/login`.

**Permission:** `read`.

**Returns:** `state` (`idle`, `starting`, `awaiting_sign_in`, `verifying`, `ready`, `failed` or `cancelled`) and `message`. While waiting for you it adds `verificationUrl` and `userCode`; after a failure `reason`; when signed in `source`.

**Note:** `idle` means that no sign-in was started here. It does not mean that Codex is signed out.

### `POST /api/codex/login`

Starts signing the Codex command-line tool in with a one-time code. A person must open the address and enter the code.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `replace` | body | boolean | No | Must be true to continue when Codex is already signed in, or when that could not be checked. Default false. |

**Returns:** The same fields as `GET /api/codex/login`, usually with `state` set to `starting`. Poll that route for the address and code.

**Errors:** 409: a sign-in, a review or another background job is running, or Codex is already signed in and `replace` is not true (code `codex_signed_in`). 412: Codex is not installed. 429: five sign-ins were already started within 15 minutes.

**Note:** Signs out any current Codex login first. Contacts OpenAI through the Codex tool. The code expires in 15 minutes.

### `DELETE /api/codex/login`

Cancels a Codex sign-in that is in progress.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

**Returns:** The same fields as `GET /api/codex/login`.

**Note:** The earlier Codex login is not restored: starting a sign-in already signed it out. When nothing is running, it only returns the current state.

## AWS sign-in

### `GET /api/aws/login`

Shows the progress of an AWS sign-in started here. The sign-in lets settings forms read secrets from Parameter Store.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

**Returns:** `available`, `profile`, `managed` (true when a company setup is used), `signedIn` (true only after a company sign-in), `state` (`idle`, `starting`, `awaiting_sign_in`, `ready`, `failed` or `cancelled`) and `message`. While waiting it adds `verificationUrl`, and `browser` when known. On the hosted web version, only `available` set to false.

### `POST /api/aws/login`

Starts an AWS SSO sign-in, normally in a private browser window on the computer that runs the Workbench. A person must approve it.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `profile` | body | string | No | AWS profile name. Default: the configured profile, or `appsec`. |
| `browser` | body | string | No | `auto` (default), `chrome`, `edge` or `safari`. |
| `startUrl` | body | string | No | AWS access portal URL, such as `https://example.awsapps.com/start`. Send it to use a profile of your own instead of the company setup. |
| `ssoRegion` | body | string | No | Region of the SSO portal. |
| `accountId` | body | string | No | 12 digits. |
| `role` | body | string | No | Role name. |

**Returns:** The same fields as `GET /api/aws/login`, usually with `state` set to `starting`. Poll that route for the result.

**Errors:** 400: an invalid value, or Python, which a sign-in without a company setup needs, was not found. 403: not available on the hosted web version. 409: another AWS sign-in is running.

**Note:** Contacts AWS and times out after 10 minutes. When a company setup exists and `startUrl` is not sent, the company sign-in is used and the other fields are ignored. Only the desktop app opens the browser for a company sign-in; with `npm start`, open the `verificationUrl` yourself.

### `DELETE /api/aws/login`

Cancels an AWS sign-in that is in progress.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

**Returns:** The same fields as `GET /api/aws/login`, with `state` set to `cancelled`, also when no sign-in was running. On the hosted web version, only `available` set to false.

**Note:** It does not sign out: a company sign-in that is already complete stays active until it expires.

### `GET /api/aws/profiles`

Lists the AWS profiles and browsers on this computer that a sign-in can use.

**Permission:** `manageSettings`.

**Returns:** `available`, `profile` (the default), `cliAvailable`, `profiles` and `browsers`. With a company setup it adds `managed` and `signedIn`, and both lists are empty. On the hosted web version, only `available` set to false.

### `POST /api/aws/setup`

Saves the setup code that an administrator gives out. It names the company sign-in portal and Parameter Store references, and never holds a secret.

**Permission:** `manageSettings`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `code` | body | string | **Yes** | The setup code, or the full `threatlint://setup?c=` link. It must include the sign-in portal and its region. |

**Returns:** The same fields as `GET /api/aws/login`.

**Errors:** 400: the code is not valid. 403: not available on the hosted web version. 409: an AWS sign-in is running.

**Note:** Changes this user's company settings and ends any company AWS session. Settings that the code does not name are kept.

## Workspaces

### `GET /api/fs/browse`

Lists the folders inside a folder on the computer that runs the Workbench. Use it to find a repository to open.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `path` | query | string | No | Folder to list; `~` means the home folder. Default: the home folder. |

**Returns:** `path` (the resolved folder), `parent` (null at the top) and `entries` (each with `name` and `isRepo`), Git repositories first. Files are not listed.

**Errors:** 400: the folder does not exist, cannot be read or is not a folder.

### `GET /api/sessions`

Lists the open workspaces, most recently changed first. A workspace is one repository folder and its reports; its ID is the `sessionId` that other routes take.

**Permission:** `read`.

**Returns:** An array. Each item has `id`, `repoPath`, `reportCount`, `provenance` (where a checkout came from, or null), `createdAt` and `updatedAt` (milliseconds; `updatedAt` moves when a report is saved or deleted).

**Note:** Only workspaces of the organization that is open now are listed.

### `POST /api/session/local`

Opens a folder on the computer that runs the Workbench as a workspace. Call it before a review or scan of local code.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `repoPath` | body | string | **Yes** | Folder path; `~` means the home folder. |

**Returns:** `sessionId` and `repoPath` (the resolved path).

**Errors:** 400: the path is missing, does not exist or is a file.

**Note:** Safe to repeat: the same folder returns its existing workspace. The folder is not changed.

### `POST /api/session/clone`

Clones a Git repository over HTTPS and opens it as a workspace. It answers when the clone is complete.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `url` | body | string | **Yes** | HTTPS URL without a user name or password in it. |
| `branch` | body | string | No | At most 200 characters: letters, digits and `_ . / -`, not starting with `-`. Default: the default branch of the repository. |

**Returns:** `sessionId` and `repoPath`.

**Errors:** 400: an invalid URL or branch, or the clone failed. 503: there is no usable local storage for the clone.

**Note:** Contacts the Git server and uses the Git credentials set up on the computer, except on the hosted web version. Only the latest 20 commits are fetched, and a clone stops after 5 minutes. Each call makes a new workspace.

### `GET /api/session/:id`

Reads one workspace.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Workspace ID. |

**Returns:** `id`, `repoPath`, `reportCount` and `provenance` (where a checkout came from, or null).

**Errors:** 404: no such workspace in the organization that is open now.

## Workspace reports

### `GET /api/session/:id/reports`

Lists the saved reports of a workspace, newest first, with their findings and download links.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Workspace ID. |

**Returns:** An array. Each item has `id`, `agentId`, `label`, `title`, `source`, `sessionId`, `timestamp`, `summary`, `findings`, `noMaterial`, `quality`, `conversionNote`, `hasPdf`, `hasDocx`, `mdUrl`, `pdfUrl`, `docxUrl` and `previewUrl`. A working copy of another member's report adds `copyOf` (`report`, `version`, `title`, `owner` and `superseded`).

**Errors:** 404: no such workspace.

### `DELETE /api/session/:id/reports/:reportId`

Deletes one saved report from a workspace.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Workspace ID. |
| `reportId` | path | string | **Yes** | The `id` of the report. |

**Returns:** `id` of the deleted report.

**Errors:** 404: no such workspace or report. 500: the report could not be deleted; it is kept.

**Note:** Permanent, with no confirmation: the Markdown, PDF and Word files are deleted from this computer. A copy that was already shared in the team library stays there: delete that one with `DELETE /api/library/reports/:id`.

### `GET /api/report/:sessionId/:agentId/:ts/:fmt`

Reads a report as structured JSON, or downloads it as a file. The report list gives ready-made links.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | path | string | **Yes** | Workspace ID. |
| `agentId` | path | string | **Yes** | Specialist ID. Retired IDs also work. |
| `ts` | path | string | **Yes** | The `timestamp` of the report. |
| `fmt` | path | string | **Yes** | `json`, `md`, `pdf` or `docx`. |

**Returns:** For `json`: `markdown`, `summary`, `findings`, `noMaterial` and `quality`, plus the fields of `GET /api/session/:id/reports`. For the others, the file as a download.

**Errors:** 404: no such report, its file is gone, or it has no version in that format.

### `GET /api/report/:sessionId/:agentId/:ts/onepager`

Makes a one-page PDF summary of a report, for a ticket or a hand-off. Depending on the specialist, it covers the whole review or one finding.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | path | string | **Yes** | Workspace ID. |
| `agentId` | path | string | **Yes** | Specialist ID. Retired IDs also work. |
| `ts` | path | string | **Yes** | The `timestamp` of the report. |
| `finding` | query | string | No | Finding ID such as `CR-001`, at most 40 characters. Without it, threat models, architecture reviews and most specialist reviews get a page for the whole review; any other report gets a page for its main finding. Not allowed for threat models and architecture reviews. |

**Returns:** A PDF download (`application/pdf`).

**Errors:** 400: `finding` is not a valid ID or is not allowed for this report, or Python, which makes the PDF, was not found or could not start. 404: the report or finding does not exist, the report file is gone, or there is no finding to export. 409: the report has nothing to summarize (code `one_pager_no_findings`). 500: the PDF could not be made.

**Note:** The PDF is made on each request by the Threatlint command-line tool and is not saved.

### `GET /api/working-copies/:report`

Says which version of a shared report the team library has now. Use it to check whether your working copy is out of date.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `report` | path | string | **Yes** | Report ID in the team library. |

**Returns:** `organization` (`id` and `name`) and `version`, which is null when the report is no longer in the library.

**Errors:** 404: there is no team library here, the ID is not valid, or you lost access to the organization. 409: no organization is open (code `organization_changed`). 503: the library cannot be reached.

**Note:** Contacts the team library.

### `POST /api/working-copies/:report`

Saves a copy of another member's report in a workspace of its own, so that you can triage it or ask about it. If you already have a copy of the current version, that copy is returned.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `report` | path | string | **Yes** | Report ID in the team library. |
| `organization` | query | string | **Yes** | ID of the organization that is open now. |

**Returns:** `organization` (`id` and `name`), `previewUrl`, `sessionId`, `version` and `isNew`. For your own report that is already on this computer, `version` is null and `isNew` is false.

**Errors:** 403: you are a viewer in the organization (code `role_forbidden`). 404: there is no team library here, or the report or its text is not in the library. 409: `organization` is missing or is not the open one (code `organization_changed`), the organization is suspended (code `suspended`), or the report needs a newer Threatlint (code `not_supported`). 503: the library cannot be reached.

**Note:** Contacts the team library and writes files on this computer. The new workspace has no source code in it.

## Conversations

### `GET /api/conversations`

Lists saved conversations with the assistant, most recent first.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | query | string | No | Only conversations about this workspace. |

**Returns:** An array. Each item has `id`, `sessionId`, `title`, `context`, `createdAt`, `updatedAt` and `messageCount`.

**Note:** No HTTP route asks a question: use the MCP tool `ask_question`, or the Workbench page. At most 200 conversations are kept for each organization, and the oldest is dropped first.

### `GET /api/conversations/:id`

Reads one conversation with all its messages.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Conversation ID. |

**Returns:** The fields of `GET /api/conversations`, plus `messages` (each with `role`, `content` and `at`).

**Errors:** 404: no such conversation.

### `DELETE /api/conversations/:id`

Deletes one conversation.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Conversation ID. |

**Returns:** 204 with no content.

**Errors:** 404 with an empty body: no such conversation.

**Note:** Permanent, with no confirmation.

## Design inputs

### `POST /api/design-inputs`

Uploads design documents, diagrams, API specifications or images for a review to use as evidence. Pass the returned ID as `designInputsId` when you start the review.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `files` | body | array of object | **Yes** | 1 to 20 files, each with `name` and `content` (base64). At most 10 MB for each file and 25 MB in total. At most 8 images (PNG, JPEG, GIF or WebP) of 5 MB each. Folders are dropped from a name and unusual characters become `_`; the names must then be different. A file without a name is called `design-input`. |

**Returns:** 201. `id`, `expiresAt` (milliseconds) and `files`: what was read from each, with `name`, `sha256`, `kind` and `bytes`, plus `chars` and `truncated` (the number of characters left out) for text, or `image` set to true.

**Errors:** 400: a file is empty, a duplicate, not valid base64 or of an unsupported type, or there are too many files or images, or an image is over 5 MB. 413: a file is over 10 MB, or the upload over 25 MB.

**Note:** Kept in memory only, for 4 hours or until the Workbench stops; beyond 50 uploads the oldest is dropped. Text is cut at 60,000 characters for each file and 200,000 in total. Nothing is sent to a model until you start a review.

### `DELETE /api/design-inputs/:id`

Removes uploaded design inputs before they expire.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | The ID that the upload returned. |

**Returns:** 204 with no content, also when the ID is unknown or has expired.

## Launch access

### `POST /api/launch`

Exchanges the one-time token of a launch link for the secret that every other API request needs. The Workbench page does this itself; a script normally reads the `launch-secret` file instead.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Launch-Token` | header | string | **Yes** | The value after `#launch=` in the launch link. |

**Returns:** `secret`. Send it as the `X-Threatlint-Launch` header on later requests.

**Errors:** 403: the token was already used or has expired (code `launch_token_used`), or was not sent (code `launch_secret_required`). A Workbench that was not started with `npm start` gives no launch links: it answers 403 `launch_secret_required`, or 404 when the request carries its secret.

**Note:** The token works once, within 10 minutes. The secret changes at every start; treat it like a password.

### `POST /api/launch/link`

Makes a new one-time launch link, to open the Workbench in another browser tab.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Launch` | header | string | No | The launch secret. Send this or a proof. |
| `X-Threatlint-Launch-Proof` | header | string | No | `<challenge>.<proof>`, for a program that must not reveal the secret to whatever listens on the port. The challenge is 32 random bytes in base64url. The proof is the base64url HMAC-SHA256, keyed with the secret, of `threatlint-launch-link:<port>:<challenge>`. |

**Returns:** `link`: a local URL that works once, within 10 minutes.

**Errors:** 403: neither a valid secret nor a valid proof was sent (code `launch_secret_required`). 404: the secret is valid, but this Workbench was not started with `npm start`.

**Note:** At most 10 unused links are kept; a newer one replaces the oldest.

## MCP endpoint

### `POST /api/mcp`

The Model Context Protocol endpoint, over stateless Streamable HTTP. Point an MCP client here to use ThreatLint's tools, resources and prompts from outside the app.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `Accept` | header | string | **Yes** | Must include both `application/json` and `text/event-stream`. |
| `Content-Type` | header | string | **Yes** | `application/json`. |
| `Mcp-Session-Id` | header | string | No | Send back the value that `initialize` returned. It only tells clients apart, so that a new decision about a finding is based on the one your client last read; no session is kept. |
| `MCP-Protocol-Version` | header | string | No | The protocol version agreed at `initialize`. An unsupported version is refused. |
| (JSON-RPC message) | body | object | **Yes** | A JSON-RPC 2.0 message such as `initialize`, `tools/list` or `tools/call`. At most 36 MiB. |

**Returns:** A JSON-RPC response as JSON. The result of a tool is in `result.structuredContent.result`, and the same value is JSON text in `result.content`. 202 with no content when the message is only a notification. The answer to `initialize` carries an `Mcp-Session-Id` header.

**Errors:** 400: not a valid JSON-RPC message, or an unsupported protocol version. 406: the `Accept` header is incomplete. 413: the request is too large. 415: wrong content type. 429: eight MCP requests are already running. A failed tool answers 200 with `isError` set to true.

**Note:** What a call does depends on the tool: some contact external services, change data or need `confirm`. Your role in the open organization is checked for each tool. A tool result can be at most 2 MiB.

### `GET /api/mcp`

Not a way to use MCP: this endpoint offers no event stream. ThreatLint's own stdio server uses it to check that the right app is listening.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Mcp-Challenge` | header | string | No | 32 random bytes in base64url. Answered only while the app accepts calls from a stdio MCP server. |

**Returns:** 405 with a JSON-RPC error and `Allow: POST`. With a valid challenge, 200 with `proof`.

**Note:** Use `POST /api/mcp` for every MCP request.

### `DELETE /api/mcp`

Not supported: the endpoint is stateless, so there is no session to end.

**Permission:** `review`.

**Returns:** Always 405 with a JSON-RPC error and `Allow: POST`.

## Source control

### `GET /api/scm/providers`

Lists the source providers ThreatLint can connect to, with the token permissions each needs and the limits that apply. Read it before building a connection request.

**Permission:** `read`.

**Returns:** `providers` (keyed by provider id, with `tokenPermissions` and flags such as `organizationRequired` or `baseUrlRequired`), `pageSize`, `maxPage`, `maxRepositories`, timeouts and size limits, `customHosts`, `readOnly`.

### `GET /api/scm/connections`

Lists connected source accounts and first tries to connect any saved ones (GitHub App, Azure DevOps, Bitbucket and GitLab). Call it to get the connection ids the other source routes need.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

**Returns:** An array of `id`, `provider`, `label`, `account`, `host` and `connected`. A saved account that could not connect has `connected: false` and a `reason`; its id cannot be used for repository calls. Tokens are never returned.

**Note:** May contact the source providers to connect or renew saved accounts. A saved account that failed is retried at most once a minute. While an organization is open in the Workbench, accounts saved on this computer are not connected or listed.

### `POST /api/scm/reconnect`

Requests a fresh token for the saved GitHub App and reconnects it. Use it after its settings or permissions changed.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `provider` | body | string | **Yes** | Only `github` is accepted. |

**Returns:** The same array as `GET /api/scm/connections`. Check the `connected` field, because a failed reconnect still answers 200.

**Errors:** 400 for any other provider.

**Note:** Contacts GitHub.

### `POST /api/scm/connections`

Connects a source account with a token for this Workbench run. The token is checked against the provider and kept in memory only.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `provider` | body | string | **Yes** | `github`, `github-enterprise-cloud`, `github-enterprise-server`, `azure-devops`, `bitbucket`, `bitbucket-server` or `gitlab`. |
| `token` | body | string | **Yes** | 8 to 4096 printable characters without spaces; up to 8192 with `tokenType` `bearer`. |
| `tokenType` | body | string | No | `installation` for a GitHub App installation token, or `bearer` for a Microsoft Entra token with `azure-devops`. Leave it out for other tokens. |
| `organization` | body | string | No | Required for `azure-devops` (organization) and `bitbucket` (workspace). Optional owner filter for GitHub and group path for `gitlab`. Not accepted for `bitbucket-server`. |
| `email` | body | string | No | Only for `bitbucket`: the Atlassian account email that goes with an API token. Leave it out for an access token. |
| `baseUrl` | body | string | No | HTTPS server URL. Required for `github-enterprise-cloud` (a `ghe.com` address), `github-enterprise-server` and `bitbucket-server`; optional for `gitlab` (default gitlab.com); not accepted for the others. |

**Returns:** 201 with `id`, `provider`, `label`, `account` and `host`.

**Errors:** 400 for unknown body fields or invalid values, 401 or 403 when the provider refuses the token, 429 when 16 connections are already open, 502 or 504 when the provider fails or times out.

**Note:** Contacts the source provider. All provider API calls are read-only.

### `DELETE /api/scm/connections/:id`

Disconnects a source account and forgets its token. Workspaces already checked out from it stay.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Connection id from `GET /api/scm/connections`. |

**Returns:** 204 with no body.

**Errors:** 404 with no body when the connection does not exist.

**Note:** Does not delete a saved account, which can connect again the next time connections are listed.

### `GET /api/scm/connections/:id/repositories`

Lists the repositories a connection can read, up to 100 per page. Call it before listing branches or checking out, because those accept only repositories already listed on the connection.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Connection id from `GET /api/scm/connections`. |
| `search` | query | string | No | Case-insensitive text to find in the name or full name, at most 200 characters. |
| `page` | query | number | No | 1 to 100, default 1. |

**Returns:** `repositories` (each with `id`, `name`, `fullName`, `defaultBranch`, `webUrl`), `page` and `hasMore`.

**Errors:** 400 for an invalid page or search, 401 or 403 when the provider refuses the token, 404 when the connection is gone, 409 when a saved credential was replaced or its connection removed (list the connections again), 429 when an inventory limit is reached. 502 or 504 when the provider fails or times out, 503 when the saved GitHub App credential cannot be refreshed.

**Note:** Contacts the source provider.

### `GET /api/scm/connections/:id/branches`

Lists the branches of one repository, up to 100 per page.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Connection id from `GET /api/scm/connections`. |
| `repositoryId` | query | string | **Yes** | A repository `id` returned earlier by the repositories route on the same connection. |
| `page` | query | number | No | 1 to 100, default 1. |

**Returns:** `branches` (each with `name`), `page` and `hasMore`.

**Errors:** 400 when the repository was not listed on this connection first, 404 when the connection is gone, 409 when a saved credential was replaced or its connection removed, 502 or 504 when the provider fails or times out.

**Note:** Contacts the source provider. Pages already read are answered from memory.

### `POST /api/scm/checkout`

Clones one branch of a listed repository and opens it as a workspace. Use the returned `sessionId` to start scans and reviews.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connectionId` | body | string | **Yes** | Connection id from `GET /api/scm/connections`. |
| `repositoryId` | body | string | **Yes** | A repository `id` returned earlier by the repositories route on the same connection. |
| `branch` | body | string | No | Short branch name, not a tag or commit. Default: the repository's default branch. |

**Returns:** 201 with `sessionId`, `repoPath` and `provenance` (`provider`, `repository`, `branch`, `commit`, `webUrl`).

**Errors:** 400 for an unknown repository or branch or a failed clone, 401 or 403 when the provider refuses access, 404 when the connection is gone, 409 when the branch moved during the checkout or a saved credential was replaced, 429 when four checkouts are running, 502 or 504 when the provider fails or times out, 503 when Git is missing or storage is unavailable.

**Note:** Contacts the source provider and writes a shallow clone (latest commit only) to local disk.

## Security scanner

### `POST /api/security-scanner/scans`

Starts a scan of an open workspace for code, dependency, secret and infrastructure issues. The built-in baseline always runs; poll the scan by id for the result.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Workspace id. |
| `engines` | body | array of string | No | Extra engines to run: `semgrep`, `trivy`, `mobsf`. At most three entries, default none. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

**Returns:** 202 with `id`.

**Errors:** 400 for an unsupported engine, 404 when the workspace is not found, 409 when the repository already has a scan, fix or review running or the workspace has no source code, 429 when three scans are running. 409 `organization_changed` when `organization` is missing or is not the one that is open.

**Note:** Runs on this computer. The extra engines may download rules or vulnerability databases.

### `GET /api/security-scanner/scans`

Lists retained scans, newest first. The last 25 are kept, in memory only.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | query | string | No | Only scans of this workspace. |

**Returns:** An array of scans with the same fields as `GET /api/security-scanner/scans/:id`, findings included.

### `GET /api/security-scanner/scans/:id`

Returns one scan with its findings and coverage. Poll it until `status` is no longer `running`.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |

**Returns:** `id`, `sessionId`, `status`, `startedAt`, `finishedAt`, `requestedEngines`, `engines`, `findings`, `coverage`, `summary` (counts by severity) and `error` on failure. A finished scan reports `partial`, because coverage is never claimed to be complete; `failed` and `cancelled` are the other end states.

**Errors:** 404 when the scan is unknown or no longer retained.

### `POST /api/security-scanner/scans/:id/cancel`

Stops a running scan. It has no effect on a scan that has ended.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |

**Returns:** `ok: true`. The scan then ends with `status` `cancelled`.

**Errors:** 404 when the scan is unknown.

### `POST /api/security-scanner/scans/:id/fixes`

Proposes a one-line fix for a finding, without changing any file. Only findings with `fixAvailable: true` have one.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |
| `findingId` | body | string | **Yes** | The `id` of a finding in this scan. |

**Returns:** 201 with the proposal: `id` (used to apply it), `ruleId`, `path`, `line`, `before`, `after`, `description`, `canApply` and `applyUnavailableReason`.

**Errors:** 400 when the scan has not finished, the finding has no automatic fix, or the repository content changed since the scan; 409 when the repository is busy or the workspace now points to another repository. 404 when the scan is unknown.

### `POST /api/security-scanner/fixes/:id/apply`

Applies a proposed fix to the file in the workspace, then scans again to check that the finding is gone. If the check fails, the original file is restored.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Proposal `id` returned by the fixes route. |
| `confirm` | body | boolean | No | `true` applies the reviewed edit. Required unless `policy` allows it. |
| `policy` | body | object | No | Opt-in to apply without `confirm`: `autoApply: true` and `rules`, a list that includes the proposal's rule and only these rules: `TL-DEBUG-ENABLED`, `TL-PY-YAML`, `TL-TLS-VERIFY-OFF`. |
| `sessionId` | body | string | No | If sent, it must be the workspace the proposal belongs to. |

**Returns:** `status` (`applied`), `path`, `findingId`, `validation`, `reviewRequiredBeforeMerge`, `scan` (the new scan) and `scanId`.

**Errors:** 400 without confirmation, when `canApply` is false, when the repository changed since the proposal or when the check after the edit fails; 404 when the proposal is unknown or belongs to another workspace; 409 when it was already applied, the repository is busy or the workspace now points to another repository.

**Note:** Changes a source file in the workspace. Application tests are not run.

## Shell exposure detection

### `POST /api/detect-xshell/scans`

Starts a review of many repositories for known remote code execution exposures such as React2Shell, Log4Shell and Spring4Shell. ThreatLint downloads only dependency, build and version files, then the chosen model analyses them.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connections` | body | array of object | **Yes** | 1 to 16 different sources. Each has `connectionId`, `repositories` (`all`, the default, or 1 to 1000 names such as `owner/name`, `project/repository` for Azure DevOps or the full path for GitLab) and `branches` (`default`, the default, `all`, or 1 to 20 names or `*` patterns). |
| `provider` | body | string | **Yes** | Model provider id: `claude`, `claude-code`, `bedrock`, `bedrock-models`, `foundry-claude`, `foundry`, `openai`, `daybreak`, `daybreak-bedrock`, `gemini`, `grok`, `copilot`, `codex` or `lmstudio`. |
| `model` | body | string | No | Model id, at most 200 characters. Most providers need one; `claude`, `claude-code`, `codex` and the Daybreak providers have a default. |
| `effort` | body | string | No | Effort level the provider supports, for example `low`, `medium` or `high`. |
| apiKey and other provider fields | body | string | No | Session credential for the provider: `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`. `foundryResource` is not read here. Also read: `bedrockRegion`, `lmstudioUrl`, `lmstudioModel` and `codexDaybreak` (boolean). Leave credentials out when the server has its own. |
| `workers` | body | number | No | Parallel downloads, 1 to 8, default 4. |
| `maxRepositories` | body | number | No | 1 to 200, default 50. |
| `maxBranchesPerRepository` | body | number | No | 1 to 20, default 5. |
| `maxTargets` | body | number | No | Most repository branches to review, 1 to 200, default 100. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

**Returns:** 202 with `id`, `status` and `phase`.

**Errors:** 400 for an invalid selection, a source that is not connected, or missing model settings; 429 when two reviews are already running. 409 `organization_changed` when `organization` is missing or is not the one that is open.

**Note:** Contacts the source providers and sends the collected files to the chosen model provider, which may cost money. Nothing is cloned.

### `GET /api/detect-xshell/scans`

Lists retained reviews, newest first. The last 25 are kept, in memory only.

**Permission:** `read`.

**Returns:** An array of reviews with the fields of the single-review route, without `results`.

### `GET /api/detect-xshell/scans/:id`

Returns the state of one review. Poll it until `status` is `completed`, `failed` or `cancelled`.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |
| `results` | query | string | No | `false` leaves out the per-branch `results`. Included by default once collection has finished. |

**Returns:** `id`, `status`, `phase` (`collecting`, `analysing`, `done`), `progress`, `recent`, `summary`, `results`, `sessionId`, `reports` (the saved reports, each with `id`, `findingCount` and `topSeverity`), `topSeverity`, `note` and `error`.

**Errors:** 404 when the review is unknown.

**Note:** A completed review with no `reports` is not a clean result: read `note`, which says whether files were missing or branches could not be read. `notes`, when present, lists collection gaps.

### `POST /api/detect-xshell/scans/:id/cancel`

Stops a running review. It has no effect on a review that has ended.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |

**Returns:** `ok: true` and `status`, which can still be `running` until the review has stopped.

**Errors:** 404 when the review is unknown.

### `GET /api/detect-xshell/scans/:id/report`

Downloads the list of repository branches that were collected for the model. The findings are in the saved workspace report named in `reports`.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |
| `format` | query | string | No | Only `json`, the default. |

**Returns:** A JSON file download with `schema`, `sessionId`, `reports`, `summary`, `notes` and `results`.

**Errors:** 400 for another format, 404 when the review is unknown, 409 until the review has completed.

### `POST /api/detect-2shell/scans`

Starts a review. Older name, kept for existing clients.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

**Returns:** Same as `POST /api/detect-xshell/scans`.

**Note:** Alias of `POST /api/detect-xshell/scans`, with the same parameters and errors. Use the newer path in new scripts.

### `GET /api/detect-2shell/scans`

Lists retained reviews. Older name, kept for existing clients.

**Permission:** `read`.

**Returns:** Same as `GET /api/detect-xshell/scans`.

**Note:** Alias of `GET /api/detect-xshell/scans`, with the same parameters and errors. Use the newer path in new scripts.

### `GET /api/detect-2shell/scans/:id`

Returns one review. Older name, kept for existing clients.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |

**Returns:** Same as `GET /api/detect-xshell/scans/:id`.

**Note:** Alias of `GET /api/detect-xshell/scans/:id`, with the same parameters and errors. Use the newer path in new scripts.

### `POST /api/detect-2shell/scans/:id/cancel`

Stops a running review. Older name, kept for existing clients.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |

**Returns:** Same as `POST /api/detect-xshell/scans/:id/cancel`.

**Note:** Alias of `POST /api/detect-xshell/scans/:id/cancel`, with the same parameters and errors. Use the newer path in new scripts.

### `GET /api/detect-2shell/scans/:id/report`

Downloads the collection summary. Older name, kept for existing clients.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |

**Returns:** Same as `GET /api/detect-xshell/scans/:id/report`.

**Note:** Alias of `GET /api/detect-xshell/scans/:id/report`, with the same parameters and errors. Use the newer path in new scripts.

## Runtime scans

### `POST /api/runtime/scans`

Starts an authorized check of a running web application: it requests the listed paths and inspects headers, cookies, CORS and access control. Give either a live `target`, or a `source` to build and test in a temporary sandbox.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `authorization` | body | object | **Yes** | `confirmed: true` and `reason` (up to 300 characters) are required. `allowPrivate: true` permits private or loopback targets where the deployment allows them. |
| `target` | body | string | No | HTTP or HTTPS URL without credentials, query or fragment; only its origin is scanned. Required for a live scan, ignored with `source`. |
| `paths` | body | array of string | **Yes** | 1 to 100 paths that start with `/`, without query strings or dot segments. |
| `auth` | body | object | No | Primary identity, default `none`. `type` is one of: `none`, `bearer` (`token`), `basic` (`username`, `password`), `api-key` (`name`, `value`, `location` of `header` or `query`), `headers` (`headers`, an object of 1 to 30), `cookie` (`cookie`), `oauth-client-credentials` (`tokenUrl`, `clientId`, `clientSecret`), `oauth-refresh-token` (`tokenUrl`, `clientId`, `refreshToken`), `oauth-password` (`tokenUrl`, `clientId`, `username`, `password`), `form-login` (`loginUrl`, `username`, `password`, optional `usernameField` and `passwordField`), `mtls` (`cert` and `key` as PEM, optional `passphrase`), `browser-state` (`storageState.cookies`, 1 to 200) or `browser-session` (`sessionId`). The OAuth types also accept `scope` and `audience`, and `oauth-refresh-token` and `oauth-password` an optional `clientSecret`. |
| `roles` | body | array of object | No | Up to 4 more identities to compare, each with `label` (up to 60 characters) and `auth`. With `source`, labels must differ and cannot be `primary` or `anonymous`. |
| `checks` | body | object | No | `compareAnonymous: true` also requests each path without credentials. |
| `assertions` | body | array of object | No | Expected anonymous answers: `path` (one of `paths`) and `expectedAnonymousStatus` (array of HTTP status codes). They need an anonymous identity, so set `checks.compareAnonymous` when `auth` is not `none`. |
| `limits` | body | object | No | `maxRequests` 1 to 100, default 20 (at most 40 with `source`, where it must also cover every path for every identity); `timeoutMs` 500 to 30000, default 10000; `delayMs` 0 to 10000, default 150. |
| `source` | body | object | No | Sandbox scan: either `workspaceId`, or `url` with optional `branch`; plus `confirmBuild: true`, and `anonymousConfirmed: true` when `auth` is `none`. Only `none`, `bearer`, `basic`, `cookie`, `headers` and `api-key` in a header are accepted here. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

**Returns:** 202 with `id`.

**Errors:** 400 for an invalid or unconfirmed request, 404 for an unknown workspace, 409 when the workspace has no source code, 412 when `source.url` is not readable with a connected account, 429 when two scans of the same kind are running. 409 `organization_changed` when `organization` is missing or is not the one that is open.

**Note:** Sends GET requests to the target, plus one POST to the token or login endpoint for each identity that uses an OAuth type or `form-login`. A sandbox scan builds and runs the supplied source in Docker. Scan only systems you are authorized to test.

### `GET /api/runtime/scans`

Lists recent runtime scans, newest first, from the last 25 started in this Workbench run.

**Permission:** `read`.

**Returns:** An array of `id`, `status`, `target`, `startedAt` and `findings` (a count).

### `GET /api/runtime/scans/:id`

Returns one runtime scan with its requests, findings and coverage. Poll it until `status` is `complete`, `failed` or `cancelled`.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |

**Returns:** `id`, `status`, `target`, `startedAt`, `finishedAt`, `requests`, `findings`, `nodes`, `edges`, `events` and `coverage`. Credentials are not included.

**Errors:** 404 when the scan is unknown.

### `POST /api/runtime/scans/:id/cancel`

Stops a running runtime scan.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |

**Returns:** `ok: true`.

**Errors:** 404 when the scan is unknown.

### `GET /api/runtime/scans/:id/export`

Downloads the evidence of one runtime scan. A scan that is still running exports what it has so far.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |
| `format` | query | string | No | `json` (default), `md` or `html`. Any other value gives `json`. |

**Returns:** A file download: `application/json`, `text/markdown` or `text/html`.

**Errors:** 404 when the scan is unknown.

### `POST /api/runtime/auth/browser/start`

Opens a browser window on the Workbench computer so a person can sign in to the target. Use it when the sign-in needs SSO or MFA; it cannot run unattended.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `target` | body | string | **Yes** | HTTP or HTTPS URL to open, without credentials, query or fragment. |
| `authorization` | body | object | **Yes** | `confirmed: true` and `reason` (up to 300 characters); `allowPrivate: true` for a private target. |

**Returns:** 201 with `id` and `mode` (`interactive`).

**Errors:** 400 without confirmation or for an invalid target, 429 when three browser sessions are held, 501 when no browser can be opened on this computer.

**Note:** The session expires 15 minutes after it starts, also once it is finished.

### `POST /api/runtime/auth/browser/:id/finish`

Takes the target's cookies after the person has signed in and closes the browser window. Then start a scan of the same origin with `auth` set to `type` `browser-session` and `sessionId` set to this id.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Browser session id from the start route. |

**Returns:** `id` and `type` (`browser-session`). Cookies are kept in memory and not returned.

**Errors:** 404 when the session is unknown or expired, 409 when the target set no cookies, which also ends the session.

## Scan report import

### `POST /api/scan-import`

Uploads a scanner report and starts triage in the background. Send JSON with base64 content, or `multipart/form-data` with one file part and the other values as text fields.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `Content-Type` | header | string | **Yes** | `application/json` or `multipart/form-data`. |
| `content` | body | string | **Yes** | JSON uploads: the report, base64-encoded. In a multipart upload, send the report as the file part instead. At most 25 MB. |
| `filename` | body | string | No | JSON uploads: the report's file name. The format is detected from the content, not the name. |
| `source` | body | string | No | `auto` (default), `invicti`, `mobsf`, `defectdojo`, `sonarqube`, `generic`, `semgrep`, `trivy`, `sarif`, `codesonar`, `datadog-saist`, `owasp-abap` or `tickets`. A report that does not match is refused. |
| `provider` | body | string | No | Model provider that triages the findings: `claude`, `claude-code`, `bedrock`, `bedrock-models`, `foundry-claude`, `foundry`, `openai`, `daybreak`, `daybreak-bedrock`, `gemini`, `grok`, `copilot`, `codex` or `lmstudio`. `claude` when only `model` or `apiKey` is sent. Without model fields the findings are saved without model review. |
| `model` | body | string | No | Model id for that provider. |
| `effort` | body | string | No | Effort level the provider supports. |
| apiKey and other provider fields | body | string | No | Send `provider` with these. Session credential for the provider, such as `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`; also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, `lmstudioModel` and `codexDaybreak` (boolean, JSON only). |
| `workspaceId` | body | string | No | Open workspace whose code the findings are checked against. |
| `sourceUrl` | body | string | No | HTTPS repository link to check out instead of a workspace; a connected account must be able to read it. Do not send it with `workspaceId`. |
| `sourceBranch` | body | string | No | Branch for `sourceUrl`. Default: the repository's default branch. |
| `number` | body | string | No | One ServiceNow record: AVIT or ISST plus 7 to 15 digits, or SCTASK plus 7 to 10 digits. Do not send it with `avit`. |
| `avit` | body | string or object | No | One AVIT number, or a mapping of finding ids to AVIT numbers as an object, JSON text or `FR-001=AVIT0000001` pairs. |
| `supportingEvidence` | body | string | No | Extra context for the model, at most 16,000 characters. |
| `execution` | body | object | No | `mode` (`auto` or `sequential`), `maxConcurrency` (1 to 8) and `maxModelRuns` (1 to 64, default 64). JSON text is accepted too. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

**Returns:** 201 with `id` and `status` (`queued`). Poll `GET /api/scan-import/:id`.

**Errors:** 400 when the report cannot be recognized or a field is invalid, 404 for an unknown workspace, 409 when the workspace has no source code, 412 when `sourceUrl` is not readable with a connected account, 413 when the upload is over 25 MB or the saved list has no room, 415 for another content type. 409 `organization_changed` when `organization` is missing or is not the one that is open.

**Note:** Sends redacted findings to the chosen model provider. When `number` or `avit` is given, the finished report is attached to those ServiceNow records automatically, without another confirmation. A mapping to more than 25 records is not attached. No other field of the record changes. Invalid model settings do not stop the import: it continues without model review and says so in `warning`.

### `GET /api/scan-import`

Lists saved imports, newest first. The last 200 are kept.

**Permission:** `read`.

**Returns:** An array of imports with the fields of `GET /api/scan-import/:id`, without `findings`.

### `GET /api/scan-import/:id`

Returns one import with its findings and verdicts. Poll it until `status` is `done`, `error` or `cancelled`.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |

**Returns:** `id`, `status` (`queued`, `parsing`, `triaging`, `done`, `error`, `cancelled`), `source`, `title`, `counts` (`total`, `tp`, `fp`, `unverified`), `findings`, `reportId`, `report`, `sessionId`, `warning`, `error`, `upload` (state of the ServiceNow attachment), `servicenow` and `scanners` (results of posts).

**Errors:** 404 when the import is unknown.

**Note:** The ServiceNow attachment can still be running after `status` is `done`; check `upload.state`.

### `POST /api/scan-import/:id/cancel`

Stops an import that is waiting or being triaged. It does not stop a ServiceNow attachment that runs after triage.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |

**Returns:** `id` and `accepted`, which is `false` when the import had already ended.

**Errors:** 404 when the import is unknown, 409 when another ThreatLint program on this computer runs it.

### `POST /api/scan-import/:id/upload`

Attaches the finished report to the import's ServiceNow record again, or for the first time when the import named none. Use it to retry a failed attachment.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |
| `confirm` | body | boolean | **Yes** | Must be `true`. Nothing is uploaded without it. |
| `number` | body | string | No | AVIT, ISST or SCTASK number. Needed only when the import names no record; it cannot replace the import's own record. |

**Returns:** The import, with `upload.state` set to `pending`. The upload runs in the background; poll `GET /api/scan-import/:id`.

**Errors:** 400 without confirmation, without a record, or for more than 25 records; 404 when the import or its report is gone; 409 when triage is not done, an upload is running, the number differs from the import's record, or the last unfinished upload was a verdict post or went to another record, which must be posted again instead.

**Note:** Writes to ServiceNow with the saved connection: it replaces earlier ThreatLint report files on the record and changes no other field.

### `POST /api/scan-import/:id/servicenow`

Posts a finished import to ServiceNow. An AVIT gets the report and its verdict; an ISST or SCTASK record only gets the report.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |
| `confirm` | body | boolean | **Yes** | Must be `true`. Nothing is posted without it. |
| `number` | body | string | No | One AVIT, ISST or SCTASK number. Default: the record named by the import. Do not send it with `avit`. |
| `avit` | body | string or object | No | One AVIT number or a finding-to-AVIT mapping, as for `POST /api/scan-import`. |
| `servicenow` | body | object | No | `instance` (HTTPS URL), `clientId` and `clientSecret`. Each one left out is taken from the saved ServiceNow settings. |
| `provider` | body | string | No | `claude`, `claude-code`, `codex` or `copilot`. Needed to close code-scanner AVITs as false positives; default: the provider used for the import. `model`, `effort` and the provider's credential field are read too. |
| `awsProfile` | body | string | No | AWS profile for that extra code-scanner review. |

**Returns:** `ok` and `actions`, one per record with `number`, `action`, `detail` and, for AVITs, `disposition` and `closed`. With several AVITs a failed one is listed with `error`. `ok` is `false`, still with status 200, when one failed or a false positive was not closed.

**Errors:** 400 without confirmation, a record or ServiceNow credentials, 404 when the import, its report or the AVIT cannot be read, 409 when triage is not done, an upload is running, an AVIT post has no PDF report or its verdicts are only in the report, or a running review set holds the record, 412 when a code-scanner false positive has no supported provider. 502 or 504 when ServiceNow refuses, fails or times out.

**Note:** Writes to ServiceNow. An AVIT whose findings are all false positives is closed; any other AVIT gets a work note and stays open. Closing a code-scanner AVIT runs another model review and can tune Semgrep rules. Earlier ThreatLint report files on the record are replaced. When the import has no findings, an AVIT only gets the report.

### `POST /api/scan-import/:id/scanner`

Posts the verdicts of a finished import to DefectDojo or SonarQube. Findings imported from that tool are matched to themselves; for other reports, give the references.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |
| `tool` | body | string | **Yes** | `dojo` (DefectDojo) or `sonar` (SonarQube). |
| `confirm` | body | boolean | **Yes** | Must be `true`. Nothing is posted without it. |
| `references` | body | string or object | No | One reference for the whole import, or a mapping of finding ids to references as an object, JSON text or pairs such as `FR-001=DOJO-12`. Required when the report did not come from the chosen tool. |
| `reportUrl` | body | string | No | SonarQube only: `https://` link to the full report, named in the comment. |

**Returns:** `ok`, `tool` and `actions`, one per reference with `reference`, `disposition`, `action`, `closed` and `detail`. With several references a failed one is listed with `error`. `ok` is `false` when one failed or a false positive was not closed.

**Errors:** 400 without confirmation or references, 404 when the import, its report or the finding cannot be read, 409 when triage is not done, the verdicts are only in the report, DefectDojo has no PDF report to attach or a running review set holds the finding, 412 when the tool is not connected, 502 when the tool refuses or fails.

**Note:** Writes to the tracker. DefectDojo gets the report files, a note and the status; SonarQube gets a comment and a status change. False positives are closed there.

## Issue trackers

### `GET /api/issue-trackers/:id/settings`

Shows whether an issue tracker is connected and which saved connections triage can use.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | `github`, `jira` or `azure-devops`. |

**Returns:** `id`, `label`, `hasToken`, `source` (`integrations`, `legacy` or `null`) and `connections` (each with `id`, `name`, `isDefault`). Tokens are never returned. Fields of an older settings file, such as `repository` or `project`, are included when there is one.

**Errors:** 400 for an unknown tracker.

### `DELETE /api/issue-trackers/:id/settings`

Removes the tracker settings file left by an older ThreatLint version. Connections saved under Integrations are not changed.

**Permission:** `manageSettings`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | `github`, `jira` or `azure-devops`. |

**Returns:** `id`, `label` and `hasToken`.

**Errors:** 400 for an unknown tracker.

**Note:** Deletes the older saved settings, including their token.

### `POST /api/issue-trackers/:id/triage`

Fetches the named tickets and starts triage as a scan import. Follow it with `GET /api/scan-import/:id`.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | `github`, `jira` or `azure-devops`. |
| `connection` | query | string | No | Id of a saved connection from the settings route. Default: the tracker's default connection, else its first. |
| `references` | body | string | **Yes** | Up to 200 ticket ids separated by spaces, commas or semicolons: `SEC-123` for Jira, `#123` for GitHub, `123` or `ADO-123` for Azure DevOps. |
| `provider` | body | string | No | Model provider that triages the findings: `claude`, `claude-code`, `bedrock`, `bedrock-models`, `foundry-claude`, `foundry`, `openai`, `daybreak`, `daybreak-bedrock`, `gemini`, `grok`, `copilot`, `codex` or `lmstudio`. `claude` when only `model` or `apiKey` is sent. Without model fields the findings are saved without model review. |
| `model` | body | string | No | Model id for that provider. |
| `effort` | body | string | No | Effort level the provider supports. |
| apiKey and other provider fields | body | string | No | Send `provider` with these. Session credential for the provider, such as `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`; also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, `lmstudioModel` and `codexDaybreak` (boolean, JSON only). |
| `workspaceId` | body | string | No | Open workspace whose code the findings are checked against. |
| `sourceUrl` | body | string | No | HTTPS repository link to check out instead of a workspace; a connected account must be able to read it. Do not send it with `workspaceId`. |
| `sourceBranch` | body | string | No | Branch for `sourceUrl`. Default: the repository's default branch. |
| `number` | body | string | No | One ServiceNow record: AVIT or ISST plus 7 to 15 digits, or SCTASK plus 7 to 10 digits. Do not send it with `avit`. |
| `avit` | body | string or object | No | One AVIT number, or a mapping of finding ids to AVIT numbers as an object, JSON text or `FR-001=AVIT0000001` pairs. |
| `supportingEvidence` | body | string | No | Extra context for the model, at most 16,000 characters. |
| `execution` | body | object | No | `mode` (`auto` or `sequential`), `maxConcurrency` (1 to 8) and `maxModelRuns` (1 to 64, default 64). JSON text is accepted too. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

**Returns:** 201 with the import's `id` and `status` (`queued`).

**Errors:** 400 for an unknown tracker, invalid ids or a GitHub pull request, 404 for an unknown connection or workspace, 409 when the workspace has no source code, 412 when the tracker is not connected or `sourceUrl` is not readable with a connected account, 413 when the saved list has no room, 502 when the tracker refuses or fails. 409 `organization_changed` when `organization` is missing or is not the one that is open.

**Note:** Reads from the issue tracker and writes nothing to it. Sends redacted findings to the chosen model provider. When `number` or `avit` is given, the finished report is attached to those ServiceNow records automatically, without another confirmation. A mapping to more than 25 records is not attached. No other field of the record changes. Invalid model settings do not stop the import: it continues without model review and says so in `warning`.

## Scanner connections

### `GET /api/scanners`

Lists the DefectDojo and SonarQube connections and whether each has a token.

**Permission:** `read`.

**Returns:** An array with `tool`, `kind`, `label`, `url`, `hasToken`, `tokenSource` (`saved`, `environment` or `null`) and `path` (the local settings file). Tokens are never returned.

### `GET /api/scanners/:tool/settings`

Shows the saved connection of one tool.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `tool` | path | string | **Yes** | `dojo` (DefectDojo) or `sonar` (SonarQube). |

**Returns:** `tool`, `kind`, `label`, `url`, `hasToken`, `tokenSource` (`saved`, `environment` or `null`) and `path` (the local settings file).

**Errors:** 400 for an unknown tool.

### `POST /api/scanners/:tool/settings`

Saves the URL and API token of DefectDojo or SonarQube. A new token is checked against the server before it is saved.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `tool` | path | string | **Yes** | `dojo` (DefectDojo) or `sonar` (SonarQube). |
| `url` | body | string | No | HTTPS base URL of the server. Required unless you are clearing the connection. |
| `token` | body | string | No | API token, 8 to 400 printable characters without spaces. Leave it out to keep the saved token; required when the URL changes. |
| `tokenParameter` | body | object | No | Read the token from AWS Parameter Store instead: `parameter`, with optional `profile` and `region`. Do not send it with `token`. Not available in the hosted web version. |

**Returns:** `tool`, `kind`, `label`, `url`, `hasToken`, `tokenSource` (`saved`, `environment` or `null`) and `path` (the local settings file).

**Errors:** 400 for an invalid URL or token, or when the token is missing for a new URL; 502 when the server cannot be reached or answers with an error, which includes a refused token, or when Parameter Store cannot be read.

**Note:** Sending neither `url` nor a token deletes the saved connection. A new token is sent to the given server to check it.

### `POST /api/scanners/:tool/resolve`

Posts the verdict of one reviewed finding to DefectDojo or SonarQube. The verdict comes from a saved Finding Review report.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `tool` | path | string | **Yes** | `dojo` (DefectDojo) or `sonar` (SonarQube). |
| `confirm` | body | boolean | **Yes** | Must be `true`. Nothing is posted without it. |
| `reference` | body | string | **Yes** | The finding, such as `DOJO-123`, `SONAR-key` or `SONAR-HOTSPOT-key`. The report must name it as its original finding. |
| `reportId` | body | string | **Yes** | Id of the Finding Review report. |
| `reportUrl` | body | string | No | SonarQube only: `https://` link to the full report. |
| `semgrep` | body | boolean | No | DefectDojo only: `false` is refused when the report came from Semgrep, because rule tuning cannot be skipped. |
| `runId` | body | string | No | Review set the finding came from, so its log records the post. |

**Returns:** `ok`, `reference`, `disposition`, `outcome` (`reference`, `disposition`, `attachments`, `closed` and `url`; empty when the result could not be read), `lines` (what was done, as text) and `recorded` (whether the review set logged it).

**Errors:** 400 without confirmation or when the report has no such finding or verdict, 404 when the report is unknown, 409 when DefectDojo has no PDF report to attach or a running review set holds the finding, 412 when the tool is not connected, 502 when the post fails.

**Note:** Writes to the tracker. For a Semgrep false positive in DefectDojo it also checks out the source and tunes the rule.

## False positive handling

### `GET /api/triage/scanner-tuning`

Says which scanner a false positive came from, so you know what a tuning request will change. For SonarQube it also names the issue and server you must send back.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `reportId` | query | string | **Yes** | Id of a Finding Review report. |
| `findingId` | query | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |

**Returns:** `scanner`, and for SonarQube also `issue` and `server`.

**Errors:** 400 when the report is not a Finding Review or the finding is not a false positive, 404 when the report or finding is unknown, 409 when no exact SonarQube issue is recorded or a working copy does not say which scanner it came from, 412 when SonarQube is not connected.

### `POST /api/triage/scanner-tuning`

Records a confirmed false positive for the scanner it came from, limited to that one finding. SonarQube is updated directly; for Trivy, MobSF, OWASP ABAP, CodeSonar and Datadog SAIST, ThreatLint saves or prepares a local exception.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `confirm` | body | boolean | **Yes** | Must be `true`. Nothing changes without it. |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `findingId` | body | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |
| `issue` | body | string | No | Required for SonarQube: the `issue` returned by the GET route. |
| `server` | body | string | No | Required for SonarQube: the `server` returned by the GET route. |
| `approvedBy` | body | string | No | OWASP ABAP only: name written in the suppression, at most 200 characters. |

**Returns:** `scanner` and `action`. SonarQube adds `reference`, `closed` and `note`; the others add `detail` and `expires`, with `content` and `filename` when a policy file was prepared, and `appliedLocally` for Trivy and MobSF. MobSF answers `action` `not-saved` when the workspace has no matching file.

**Errors:** 400 without confirmation, or when the report is not a Finding Review or the finding is not a false positive, 404 when the report or finding is unknown, 409 when the finding has no exact rule and file, the SonarQube issue or server is not the confirmed one, a running review set holds the issue, or the scanner is not supported here; 412 when SonarQube is not connected, 502 when it refuses or fails.

**Note:** For SonarQube it adds a comment and marks the issue false positive or the hotspot safe. For the others nothing is sent anywhere; exceptions last 90 days, or 180 for OWASP ABAP. For Semgrep, use the `/api/semgrep/false-positive` routes.

### `POST /api/servicenow/attach-review`

Attaches a saved Finding Review report and its one-page summary to one ServiceNow record.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `confirm` | body | boolean | **Yes** | Must be `true`. Nothing is attached without it. |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `number` | body | string | **Yes** | AVIT or ISST plus 7 to 15 digits, or SCTASK plus 7 to 10 digits. |
| `servicenow` | body | object | No | `instance` (HTTPS URL), `clientId` and `clientSecret`. Each one left out is taken from the saved ServiceNow settings. |

**Returns:** `ok` and `actions`, with one entry holding `number`, `action`, `url`, `attachments`, `removed` and `detail`.

**Errors:** 400 without confirmation, for an invalid number, for a report that is not a Finding Review or without ServiceNow credentials; 404 when the report is unknown; 409 when a running review set holds the record or the same report is being attached. 502 or 504 when ServiceNow refuses, fails or times out.

**Note:** Writes to ServiceNow: earlier ThreatLint report files on the record are deleted and replaced. No other field changes.

### `POST /api/servicenow/close-false-positive`

Closes the AVIT that a false positive refers to, with the report attached. The AVIT number is read from the finding.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `findingId` | body | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |
| `servicenow` | body | object | No | `instance` (HTTPS URL), `clientId` and `clientSecret`. Each one left out is taken from the saved ServiceNow settings. |
| `provider` | body | string | No | `claude`, `claude-code`, `codex` or `copilot`. Required when the AVIT came from a code scanner such as Semgrep. `model`, `effort` and the provider's credential field are read too. |
| `awsProfile` | body | string | No | AWS profile for that code-scanner review. |

**Returns:** `avit`, `disposition`, `action` (`closed`, or `close not applied` when ServiceNow kept it open), `closed` and `attachments`; usually also `url`, `state` and `substate`. A code-scanner AVIT returns `detail` and `tuned` instead of those.

**Errors:** 400 when the report is not a Finding Review or the finding is not a false positive, or does not name exactly one AVIT, or without ServiceNow credentials; 404 when the report or finding is unknown or the AVIT cannot be read; 409 when the PDF report is missing or a running review set holds the AVIT, or the code-scanner review is blocked; 412 when a code-scanner AVIT has no supported provider; 502 or 504 when ServiceNow or the code-scanner review fails or times out.

**Note:** Writes to ServiceNow at once: this route has no `confirm` field, so ask the user first. It replaces earlier ThreatLint report files, adds a work note and closes the AVIT. For a code-scanner AVIT it runs another model review, which can tune Semgrep rules and can end with a different verdict.

### `POST /api/semgrep/false-positive/matches`

Previews the open Semgrep findings that match one rule, repository and file. Call it first to get the ids for the ignore route.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `findingId` | body | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |
| `target` | body | object | **Yes** | `rule` (Semgrep rule id), `repo` (Semgrep project name) and `path` (file in the repository) are required. `line` also limits matches to within 3 lines. `deployment` (slug) is needed when the token can access several. |
| `profile` | body | string | No | AWS profile, used only when the Semgrep token is read from Parameter Store. |

**Returns:** `deployment` (`slug`, `name`) and `matches`, each with `id`, `rule`, `path`, `line`, `ref`, `state` and `url`.

**Errors:** 400 when the report is not a Finding Review or the finding is not a false positive, 404 when the report or finding is unknown, 403 when the Semgrep token in Parameter Store cannot be read, 412 when no Semgrep token is configured, 502 when Semgrep refuses or fails.

**Note:** Reads from Semgrep and changes nothing. It searches at most the first 2,000 open findings of the repository.

### `POST /api/semgrep/false-positive/ignore`

Marks chosen Semgrep findings as ignored false positives, with a note that names the report. The matches are looked up again first, and ids that no longer match are skipped.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `findingId` | body | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |
| `target` | body | object | **Yes** | `rule` (Semgrep rule id), `repo` (Semgrep project name) and `path` (file in the repository) are required. `line` also limits matches to within 3 lines. `deployment` (slug) is needed when the token can access several. |
| `profile` | body | string | No | AWS profile, used only when the Semgrep token is read from Parameter Store. |
| `issueIds` | body | array of number | **Yes** | Finding ids from the matches route. At most 50 are accepted. |

**Returns:** `deployment`, `triaged` (how many changed) and `issueIds`.

**Errors:** 400 when the report is not a Finding Review or the finding is not a false positive, or more than 50 matching ids are sent, 404 when the report or finding is unknown, 409 when none of the ids still match or a running review set holds the finding's AVIT, 403 when the Semgrep token in Parameter Store cannot be read, 412 when no Semgrep token is configured, 502 when Semgrep refuses or fails.

**Note:** Writes to Semgrep at once: this route has no `confirm` field, so ask the user first. It does not change the rule itself.

## Metrics

### `GET /api/metrics/preferences`

Returns the finding sources saved as the default selection for the Metrics page.

**Permission:** `read`.

**Returns:** `sources`: an array of source ids, or `["all"]` when none was chosen.

### `POST /api/metrics/preferences`

Saves the default source selection. It is only a stored preference: the query, overview and export routes take their own source.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sources` | body | array of string | No | Source ids: `all`, `report`, `runtime`, `servicenow-avit`, `github`, `jira`, `azure-devops`, `defectdojo`. A comma-separated string also works. Default `all`; a list that contains `all` is saved as `all`. |

**Returns:** `sources`: the saved array.

**Errors:** 400 for an unknown source id or an empty array.

**Note:** Writes the preference to this computer.

### `GET /api/metrics/schema`

Lists the dimensions, metrics and chart types that queries and dashboards accept. Read it before building a query.

**Permission:** `read`.

**Returns:** `dimensions`, `metrics` and `charts`, each an array of strings.

### `GET /api/metrics/sources`

Lists every finding source with its connection state and how many findings it holds. Use it to check what a query can count.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** `selected` (always `all`) and `sources`, each with `id`, `label`, `kind`, `available`, `connected`, `status`, `count` and `lastSyncedAt`. Tracker entries can also have `createdThrough` and `scope`. With an organization open, also `organization`, `change`, `decisions` and, when the numbers may be out of date, `completeAt`.

**Errors:** 409 `organization_changed` when `organization` does not match what is open. 503 `needs_connection` when the open organization cannot be reached.

**Note:** With an organization open, trackers and runtime scans are listed as not yet available with a null `count`.

### `GET /api/metrics/trackers`

Lists the defect trackers with their connection state and last synced snapshot.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** `trackers`: an array with `id`, `label`, `kind`, `available`, `connected`, `status` (`not-connected`, `not-synced` or `synced`), `count`, `lastSyncedAt`, `createdThrough` and `scope`.

**Errors:** 409 `organization_changed` when `organization` does not match what is open.

**Note:** Alias of `GET /api/trackers`. With an organization open, the answer adds `organization` and every tracker has status `not-yet-available` and a null `count`.

### `GET /api/metrics/overview`

Returns the headline security numbers over the chosen sources. Call it for a quick status check or a scheduled summary.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `source` | query | string | No | Comma-separated: `all`, `report`, `runtime`, `servicenow-avit`, `github`, `jira`, `azure-devops`, `defectdojo`. Default `all`. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** `workspaces`, `reports`, `runtimeScans`, `findings`, `open`, `critical`, `high`, `riskScore`, `falsePositiveRate`, `evidenceCoverage`, `last7Days`, `previous7Days` and `topRules` (up to 5 rows of `key` and `value`). `critical` and `high` count open findings; the two rates are whole percentages.

**Errors:** 400 for an unknown source. 409 `not_yet_available` or `organization_changed`, or 503 `needs_connection`, with an organization open.

**Note:** With an organization open, only `all` and `report` can be counted; any other source is 409 `not_yet_available`. `runtimeScans` is then null, and the answer adds `organization`, `change`, `decisions` and, when the numbers may be out of date, `completeAt`.

### `POST /api/metrics/query`

Calculates one metric over the findings, grouped by one dimension, or counts findings by two for a heatmap. Use it to build your own charts or checks. It changes nothing.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `metric` | body | string | No | `findings`, `reports`, `riskScore`, `uniqueFindings` or `evidenceCoverage`. Default `findings`. A heatmap always counts findings. |
| `groupBy` | body | string | No | `severity`, `agent`, `category`, `workspace`, `day`, `week`, `disposition`, `confidence`, `source`, `rule` or `findingType`. Leave it out for one row with the key `total`. For a heatmap it sets the rows, default `agent`. For `agent`, the row keys are labels, not agent ids. |
| `chart` | body | string | No | Only `heatmap` changes the result: it returns a two-dimensional count. |
| `columns` | body | string | No | Heatmap column dimension, from the same list as `groupBy`. Default `severity`. |
| `filters` | body | object | No | Keep only matching findings. `source` takes source ids as an array or comma-separated string. `since` takes a date string. Other keys are finding fields such as `severity`, `agent` (the agent id), `category`, `workspace`, `disposition`, `rule` or `findingType`, each a value or an array of values. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** Normally `metric`, `groupBy`, `rows` (each `key` and `value`) and `total`. For a heatmap: `rows` and `columns` (arrays of keys) and `cells`, an object keyed by row and column joined with a NUL character.

**Errors:** 400 for an unknown metric, dimension or source. 409 `not_yet_available` or `organization_changed`, or 503 `needs_connection`, with an organization open.

**Note:** With an organization open, only `all` and `report` can be counted; any other source is 409 `not_yet_available`.

### `GET /api/metrics/export`

Downloads the findings of the chosen sources as CSV, one row per finding.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `source` | query | string | No | Comma-separated: `all`, `report`, `runtime`, `servicenow-avit`, `github`, `jira`, `azure-devops`, `defectdojo`. Default `all`. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** A `text/csv` attachment with the columns `timestamp`, `source`, `workspace`, `agentId`, `category`, `findingType`, `findingId`, `title`, `severity`, `confidence`, `disposition` and `hasEvidence`.

**Errors:** 400 for an unknown source. 409 `not_yet_available` or `organization_changed`, or 503 `needs_connection`, with an organization open.

**Note:** Cells that a spreadsheet could run as a formula start with an apostrophe. With an organization open, only `all` and `report` can be counted; any other source is 409 `not_yet_available`.

## Defect trackers

### `GET /api/trackers`

Lists the defect trackers with their connection state and last synced snapshot. Use it to decide which tracker to sync.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** `trackers`: an array with `id`, `label`, `kind`, `available`, `connected`, `status` (`not-connected`, `not-synced` or `synced`), `count`, `lastSyncedAt`, `createdThrough` and `scope`.

**Errors:** 409 `organization_changed` when `organization` does not match what is open.

**Note:** `GET /api/metrics/trackers` is an alias. With an organization open, the answer adds `organization` and every tracker has status `not-yet-available` and a null `count`.

### `GET /api/trackers/servicenow-avit/aggregate`

Returns the last AVIT count summary that was loaded, without contacting ServiceNow.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** `summary`: the stored summary, or null when none was loaded. It has the fields that the POST on this path returns.

**Errors:** 409 `not_yet_available` while an organization is open, or `organization_changed` when `organization` does not match what is open.

### `POST /api/trackers/servicenow-avit/aggregate`

Counts the AVITs that match the filters and that the connected ServiceNow account can read, broken down by risk rating, state and substate, and stores the result. No individual AVITs are downloaded.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `filters` | body | object | No | All optional: `riskRating`, `state`, `substate` (numeric choice values, 1 to 3 digits), `assignmentGroup` (32-character sys_id), `source` (up to 100 characters), `createdFrom`, `createdTo` (YYYY-MM-DD, in that order), `scm` (`github` or `ado`), `organization`, `project`, `repository`, `branch` (up to 200 characters each; `project` needs `scm` set to `ado`) and `findingType` (`sast`, `sca`, `secrets` or `dast`). Any other key is refused. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** `source`, `mode`, `scope`, `filters`, `asOf`, `total`, `falsePositive`, `riskRating`, `state`, `substate` and `limitations`. `riskRating`, `state` and `substate` are arrays of `key`, `value` and `count`; each of them and `falsePositive` is null when ServiceNow would not provide it.

**Errors:** 400 for an invalid or unknown filter, or when ServiceNow is not connected. 422 when the instance has no column for a filter you used. 502 or 504 when ServiceNow fails or times out. 409 while another summary is loading, or while an organization is open.

**Note:** Contacts ServiceNow, read-only, for up to 5 minutes. A failure keeps the previous summary.

### `POST /api/trackers/servicenow-avit/items`

Reads one page of up to 100 AVITs from ServiceNow with the same filters as the summary. Call it again with `nextOffset` to read more.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `filters` | body | object | No | All optional: `riskRating`, `state`, `substate` (numeric choice values, 1 to 3 digits), `assignmentGroup` (32-character sys_id), `source` (up to 100 characters), `createdFrom`, `createdTo` (YYYY-MM-DD, in that order), `scm` (`github` or `ado`), `organization`, `project`, `repository`, `branch` (up to 200 characters each; `project` needs `scm` set to `ado`) and `findingType` (`sast`, `sca`, `secrets` or `dast`). Any other key is refused. |
| `offset` | body | number | No | Whole number, 0 or more. Default 0. |

**Returns:** `items` (each `id`, `number`, `title`, `url`, `riskRating`, `state`, `substate`, `source`, `updatedAt`, `organization`, `project`, `repository`, `branch`), `filters`, `nextOffset` (null on the last page) and `asOf`.

**Errors:** 400 for an invalid or unknown filter or offset, or when ServiceNow is not connected. 422 when the instance has no column for a filter you used. 502 or 504 when ServiceNow fails or times out.

**Note:** Contacts ServiceNow, read-only. Nothing is stored. A page can hold fewer than 100 items and still not be the last one. Unlike the summary, it is not refused while an organization is open: it uses the ServiceNow connection saved in ThreatLint, not one of the organization.

### `GET /api/trackers/servicenow-avit/context-values`

Suggests values for one source-control filter, most common first. Use it to find the exact spelling of a repository or branch before filtering.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `field` | query | string | **Yes** | `organization`, `project`, `repository` or `branch`. |
| `q` | query | string | No | Prefix to match, up to 200 characters. |
| `scm` | query | string | No | Narrows the values: `github` or `ado`. |
| `organization` | query | string | No | Narrows the values. Here this is the source-control organization, not a ThreatLint one. |
| `project` | query | string | No | Narrows the values. Needs `scm` set to `ado`. |
| `repository` | query | string | No | Narrows the values. |
| `branch` | query | string | No | Narrows the values. |

**Returns:** `field` and `values`, an array of up to 25 strings.

**Errors:** 400 for an unsupported field or characters, or when ServiceNow is not connected. 422 when the instance has no column for the field. 502 when ServiceNow fails. Running into the time limit gives 400.

**Note:** Contacts ServiceNow, read-only, with a 15-second limit. The filter that `field` names is not used to narrow the values. Unlike the summary, it is not refused while an organization is open: it uses the ServiceNow connection saved in ThreatLint, not one of the organization.

### `POST /api/trackers/:id/sync`

Reads the findings of one connected tracker and replaces its stored snapshot, which the metrics routes then count.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | `servicenow-avit`, `github`, `jira`, `azure-devops` or `defectdojo`. |
| `scope` | body | object | No | Required for `servicenow-avit`, ignored for the others. Either `type` set to `avits` with `avits` (an array or a string of AVIT numbers), or `type` set to `query` with `query`: a ServiceNow filter of up to 2000 characters and 8 clauses joined with `^`, using only `=`, `IN` (up to 30 values) and `sys_created_on>=` (`YYYY-MM-DD HH:MM:SS`, UTC). Fields: `number`, `u_repository`, `repository`, `u_scm_tool`, `scanner`, `source`, `u_security_finding_source`, `assignment_group`, `cmdb_ci`, `application_release`, `state` and `severity`; at least one clause must use a field other than `state`, `severity` and the date. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** `source`, `count`, `lastSyncedAt`, `createdThrough` and `scope`.

**Errors:** 404 for an unknown tracker, or when none of the named AVITs is readable. 400 for an invalid scope or when ServiceNow is not connected. 412 when another tracker is not connected. 413 when a GitHub or Azure DevOps sync passes 10,000 items. 409 when data changed during the sync, or while an organization is open. 502 for a tracker failure, 504 on timeout.

**Note:** Contacts the tracker, read-only, for up to 3 minutes. A failure keeps the previous snapshot. A second request for a tracker that is already syncing gets the result of the running sync, whatever scope it sent.

## Dashboards

### `GET /api/dashboards`

Lists the built-in dashboard and your own dashboards with their widget definitions.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** An array. Each dashboard has `id`, `name` and `widgets`; your own also have `createdAt` and `updatedAt`. The built-in one has the id `default` and `builtIn` true.

**Errors:** 409 `organization_changed` when `organization` does not match what is open.

**Note:** With an organization open, only the built-in dashboard is listed.

### `POST /api/dashboards`

Creates a dashboard from a name and widget definitions.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `name` | body | string | **Yes** | 1 to 80 characters. |
| `widgets` | body | array of object | **Yes** | Up to 24. Each needs `chart` (`kpi`, `bar`, `hbar`, `line`, `donut`, `table`, `heatmap`), `metric`, and `groupBy` unless the chart is `kpi`; a `heatmap` also needs `columns`. Optional: `id`, `title` (cut at 80 characters), `size` (1, 2 or 4, default 2) and `filters` (`severity`, `agent`, `category`, `workspace`, `source`, `disposition`, `since`; each one string of up to 300 characters, and `source` can also be an array of up to 10 ids). `GET /api/metrics/schema` lists the metrics and dimensions. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** Status 201 with the saved dashboard: `id`, `name`, `widgets`, `createdAt` and `updatedAt`.

**Errors:** 400 for an invalid name or widget, or when 50 custom dashboards exist. 409 `not_yet_available` while an organization is open, or `organization_changed` when `organization` does not match what is open.

### `PUT /api/dashboards/:id`

Replaces the name and all widgets of one of your dashboards.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | — |
| `name` | body | string | **Yes** | 1 to 80 characters. |
| `widgets` | body | array of object | **Yes** | Up to 24. Each needs `chart` (`kpi`, `bar`, `hbar`, `line`, `donut`, `table`, `heatmap`), `metric`, and `groupBy` unless the chart is `kpi`; a `heatmap` also needs `columns`. Optional: `id`, `title` (cut at 80 characters), `size` (1, 2 or 4, default 2) and `filters` (`severity`, `agent`, `category`, `workspace`, `source`, `disposition`, `since`; each one string of up to 300 characters, and `source` can also be an array of up to 10 ids). `GET /api/metrics/schema` lists the metrics and dimensions. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** The saved dashboard.

**Errors:** 400 for an invalid name or widget, an unknown id, or the read-only `default` dashboard. 409 `not_yet_available` while an organization is open, or `organization_changed` when `organization` does not match what is open.

**Note:** Send the full widget list: widgets you leave out are removed.

### `DELETE /api/dashboards/:id`

Deletes one of your dashboards.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | — |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

**Returns:** Status 204 with no body.

**Errors:** 404 with no body for an unknown id or the built-in `default` dashboard. 409 `not_yet_available` while an organization is open, or `organization_changed` when `organization` does not match what is open.

**Note:** There is no confirmation and no undo.

## Finding intelligence

### `GET /api/intelligence/overview`

Returns the evidence ledger of one workspace: current findings, scans, attack chains and trends. Call it to list finding ids and their review status.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | query | string | **Yes** | Id of an open workspace. |
| `branch` | query | string | No | Exact match, up to 500 characters. |
| `commit` | query | string | No | Exact match, up to 200 characters. |
| `contentDigest` | query | string | No | Exact match, up to 200 characters. |

**Returns:** `summary`, `repositories`, `findings` (the latest per branch), `revisionFindings`, `observations`, `composites`, `chainSummary`, `trends`, `riskModel` and `limitations`. With an organization open, also `decisions`.

**Errors:** 404 for an unknown workspace. 400 for a filter that is too long.

**Note:** With an organization open, its shared decisions are read first. When they cannot be read, the overview still comes and `decisions.unread` says why. Reports are not imported by this call; use the sync route for that.

### `GET /api/intelligence/findings/:id`

Returns one finding with its evidence, observations and review history. Read it before a review to get the evidence ids.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Finding id from the overview. |
| `sessionId` | query | string | **Yes** | Id of an open workspace. |

**Returns:** The finding: `id`, `title`, `severity`, `confidence`, `ruleId`, `source`, `provenance`, `evidence`, `recommendation`, `observations`, `reviewHistory` and more.

**Errors:** 404 for an unknown finding, a finding of another workspace, or an unknown workspace.

**Note:** With an organization open, its shared decisions are read first. The current decision is the last entry of `reviewHistory`; `reportedDisposition` is only what the source said.

### `POST /api/intelligence/sync`

Adds the findings of all saved reports of a workspace to its evidence ledger. Safe to repeat: reports already added are counted as duplicates.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |

**Returns:** `imported`, `duplicates`, `errors` (each `reportId` and `error`) and `overview`, the refreshed ledger overview.

**Errors:** 404 for an unknown workspace.

**Note:** One report that cannot be read does not stop the others: check `errors` even when the status is 200.

### `POST /api/intelligence/ingestions`

Adds findings from another tool to the evidence ledger of a workspace, tied to a branch and commit. Use it to feed scanner output from a script.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `source` | body | string | **Yes** | Name of the tool, up to 200 characters. |
| `sourceId` | body | string | **Yes** | Your id for this scan or export, up to 200 characters. |
| `findings` | body | array of object | **Yes** | Up to 10,000, and may be empty. Each needs `title` and one of `ruleId`, `rule` or `id`. Optional: `severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNSPECIFIED`, `UNKNOWN`), `confidence`, `category`, `disposition`, `fingerprint`, `recommendation` (or `remediation`), `source`, and `evidence` (up to 100 items with `path`, `line`, `reference`, `quote`, `kind`) or `path`, `line` and `snippet`. `title` can have up to 1000 characters and the rule up to 300. |
| `branch` | body | string | No | Up to 500 characters. Stored as `unknown` when missing. |
| `commit` | body | string | No | Up to 200 characters. Stored as `unknown` when missing. |
| `contentDigest` | body | string | No | Up to 200 characters. Stored as `unknown` when missing. Attack chains need a known branch, commit and digest. |
| `observedAt` | body | string or number | No | Date string or milliseconds since 1970. Default now. |
| `coverage` | body | object | No | `status` (`complete`, `partial`, `unknown` or `failed`), `scope` and `limitations` (the first 50 are kept). |

**Returns:** Status 201 with `ingestion` and `duplicate`. `ingestion.findingIds` lists the ledger ids. Sending the same content again also gives 201, with `duplicate` true.

**Errors:** 404 for an unknown workspace. 400 for an invalid field, when the same source, revision and `sourceId` was already sent with different content, or when the ledger is full (10,000 ingestions or 50,000 findings).

**Note:** Evidence sent here counts as reported, never as verified. The repository always comes from the workspace, whatever the body says. The whole JSON body can be at most 7 MB.

### `POST /api/intelligence/findings/:id/reviews`

Records a decision about one finding, with the evidence it rests on.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Finding id from the overview. |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `disposition` | body | string | **Yes** | `TRUE POSITIVE`, `FALSE POSITIVE` or `REMEDIATED`. |
| `reason` | body | string | **Yes** | Up to 8000 characters. |
| `newEvidence` | body | array of object | **Yes** | Up to 100, and may be empty. Each item takes `path` or `reference`, `line`, `quote`, `kind`, `verification`, `verificationMethod` and `refutes`. An item with `verification` set to `verified` needs a `quote` and a `verificationMethod`. `kind` is free text, default `source`; `remediation`, `impact` and `introduction` have a meaning for remediation, attack chains and the coaching preview. |
| `basis` | body | array of object | **Yes** | 1 to 30. Each has `claim` (up to 4000 characters) and `evidenceIds`: ids of verified evidence, or zero-based positions in `newEvidence`. |
| `safeBehavior` | body | string | No | Required for `FALSE POSITIVE`. Up to 8000 characters. |
| `at` | body | string or number | No | Time of the decision, default now. It must not be before the first observation or the previous decision. Not used with an organization open. |
| `from` | body | object | No | Only with an organization open: maps the finding id to the id of the newest decision you saw, or null for none. When the finding already has a decision, leaving it out is refused with 409 `changed_meanwhile`. |

**Returns:** The finding with its updated `reviewHistory` and `evidence`.

**Errors:** 404 for an unknown finding or workspace. 400 when evidence is missing, unknown or unverified. With an organization open: 403 `role_forbidden`, and 409 `not_shared`, `not_delivered`, `changed_meanwhile`, `library_outdated`, `suspended` or `limit`, and 503 `needs_connection` or `not_confirmed` (check whether the decision was recorded before you send it again).

**Note:** `REMEDIATED` needs new verified evidence of the kind `remediation`, cited in `basis`. Reversing a `FALSE POSITIVE` or `REMEDIATED` decision needs new verified evidence whose `refutes` names a basis id of that decision. With an organization open, the decision is recorded in its shared library for all members.

### `POST /api/intelligence/findings/resolve`

Marks up to 100 findings as remediated with one shared decision. If any finding fails the checks, none is changed.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `confirm` | body | boolean | **Yes** | Must be `true`. |
| `findingIds` | body | array of string | **Yes** | 1 to 100 different finding ids of this workspace. |
| `review` | body | object | **Yes** | `reason`, `newEvidence` and `basis`, and optionally `safeBehavior`, `at` and `from`, as for a single review. It needs new verified evidence of the kind `remediation`, cited in `basis`. The disposition is always `REMEDIATED`. Cite new evidence by its position in `newEvidence`: an evidence id must exist on every finding. |

**Returns:** `resolved`: an array of the updated findings.

**Errors:** 400 without `confirm`, for a wrong number of ids, or when the evidence is not sufficient. 404 for an unknown workspace or finding. With an organization open, the same 403, 409 and 503 refusals as a single review.

**Note:** Records a decision only; it does not close tickets or scanner findings. With an organization open, the decision is recorded in its shared library.

### `POST /api/intelligence/composites`

Saves an attack chain that links 2 to 30 reviewed findings of one revision to a final impact.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `title` | body | string | **Yes** | Up to 1000 characters. |
| `contributors` | body | array of object | **Yes** | 2 to 30. Each has `findingId`, `role` (`vulnerability` or `context`) and `rationale`. At least one must be a `vulnerability`, and each of those needs a `TRUE POSITIVE` review. A `context` finding needs verified evidence. |
| `links` | body | array of object | **Yes** | 1 to 100. Each has `prerequisite` and `effect` (finding ids), `rationale` and `evidenceIds` of verified evidence on either finding. The links must have no cycle and lead to one final finding. |
| `impact` | body | object | **Yes** | `severity` (`CRITICAL`, `HIGH`, `MEDIUM` or `LOW`), `description` and `evidenceIds` of verified evidence of the kind `impact` on the final finding. |
| `complexity` | body | object | **Yes** | `level` (`low`, `moderate` or `high`) and `rationale`. |
| `riskRationale` | body | string | **Yes** | Up to 8000 characters. |
| `uncertainty` | body | array of string | **Yes** | Up to 30 open assumptions. Send an empty array when there are none. |
| `coverage` | body | string | **Yes** | What was and was not examined, up to 8000 characters. |
| `at` | body | string or number | No | Creation time, default now. |

**Returns:** Status 201 with the chain: `id`, `severity`, `riskAssessment`, `confidence`, `contributors`, `links`, `impact` and more. An identical chain is returned as it was first saved, also with 201.

**Errors:** 404 for an unknown workspace or contributing finding. 400 when a rule above is broken, a contributor is remediated, or the findings are not all from the same known branch, commit and content digest. 503 `needs_connection` when the decisions of the open organization cannot be read.

**Note:** With an organization open, its shared decisions are read first.

### `GET /api/intelligence/composites/:id`

Returns one saved attack chain.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Chain id, as returned when it was created or listed in the overview. |
| `sessionId` | query | string | **Yes** | Id of an open workspace. |

**Returns:** The chain: `id`, `title`, `severity`, `provenance`, `contributors`, `links`, `impact`, `complexity`, `riskAssessment`, `uncertainty`, `coverage`, `confidence` and `createdAt`.

**Errors:** 404 for an unknown workspace, a chain of another workspace, or a contributing finding that is missing. 503 `needs_connection` when the decisions of the open organization cannot be read.

**Note:** Only the overview says whether a chain is still current, in `assessmentStatus`.

### `POST /api/intelligence/composites/:id/servicenow-preview`

Builds the parent and related records that a chain would become in ServiceNow, so that you can check or reuse the text.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Chain id, as returned when it was created or listed in the overview. |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |

**Returns:** `mode` (`preview-only`), `liveWritesEnabled` (false), `destination`, `mappingStatus`, `parent`, `related`, `idempotencyPolicy` and `exportDigest`.

**Errors:** 404 for an unknown chain or workspace. 400 when a decision on a contributing finding changed since the chain was saved. 503 `needs_connection` when the decisions of the open organization cannot be read.

**Note:** Does not contact ServiceNow and creates nothing.

### `POST /api/intelligence/developer-risk-preview`

Calculates a private coaching index from issues that a person has agreed to review. It is not a performance score.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `optIn` | body | boolean | No | Must be `true` for a calculation. Otherwise the answer has `optedIn` false and a null `score`. |
| `subject` | body | string | No | Required with `optIn`. A private label, up to 200 characters. |
| `observedChangeCount` | body | number | No | Required with `optIn`. Whole number from 1 to 100,000. Below 5, or when no observation counts, the score is null. |
| `observations` | body | array of object | No | Required with `optIn`, up to 1000. Each has `findingId`, `introduced` (`true` to count), `introductionEvidenceIds`, `exposure` (`internet`, `internal`, `local` or `unknown`) and `exposureEvidenceIds`. `introductionEvidenceIds` must name verified evidence of the kind `introduction`, and only findings decided as `TRUE POSITIVE` or `REMEDIATED` count. |

**Returns:** `mode`, `optedIn` and `score`. With `optIn`, also `subject`, `confidence`, `includedIssues`, `excluded` (with reasons), `details`, `formula`, `improvementSteps` and `limitations`.

**Errors:** 404 for an unknown workspace. 400 for a missing or invalid field after `optIn`. 503 `needs_connection` when the decisions of the open organization cannot be read.

**Note:** Nothing is saved. Observations that do not qualify are left out and listed in `excluded`.

## Report library

### `GET /api/library/reports`

Lists saved reports, newest first, with filters and paging.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `q` | query | string | No | Text to find in the title, label, workspace or source, up to 200 characters. |
| `source` | query | string | No | `agent-review`, `scan-import`, `scanner-review`, `mcp-client-review`, `runtime-scan`, `security-scan` or `other`. |
| `agent` | query | string | No | Agent id, for example `appsec-code-reviewer`. |
| `mine` | query | string | No | `1` or `true` for your own reports only; `0` or `false` for all. Default all. |
| `offset` | query | number | No | Whole number from 0 to 1,000,000. Default 0. |
| `limit` | query | number | No | Whole number from 1 to 200. Default 50. |
| `here` | query | string | No | `1` lists what is saved on this computer instead of the team library. Only used when you are signed in to a team library and no organization is open. |

**Returns:** `reports`, `total`, `offset`, `limit` and `unpublished`. Each report has `id`, `title`, `agentId`, `sourceKind`, `workspace`, `createdAt`, `findingCount`, `severityCounts`, `owner`, `mine`, `formats`, `mdUrl`, `pdfUrl`, `docxUrl`, `sessionId` and more.

**Errors:** 400 for an unknown filter value, a filter given twice, or paging out of range. 503 `library_unavailable` when the team library cannot answer.

**Note:** Answers from the team library or the open organization when there is one, otherwise from this computer. A `notice` field says when the answer is incomplete or comes from this computer instead. With an organization open, the answer adds `organization`.

### `GET /api/library/findings`

Lists findings across all saved reports, most severe first. Use it to search for a rule or export open findings page by page.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `q` | query | string | No | Text to find in the finding id, title, rule, location or report title, up to 200 characters. |
| `severity` | query | string | No | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` or `UNSPECIFIED`. |
| `disposition` | query | string | No | A disposition such as `TRUE POSITIVE`. `NONE` finds findings without one; `UNVERIFIED` finds true positives marked unverified. |
| `source` | query | string | No | `agent-review`, `scan-import`, `scanner-review`, `mcp-client-review`, `runtime-scan`, `security-scan` or `other`. |
| `report` | query | string | No | Only the findings of this report id. |
| `mine` | query | string | No | `1` or `true` for your own reports only; `0` or `false` for all. Default all. |
| `offset` | query | number | No | Whole number from 0 to 1,000,000. Default 0. |
| `limit` | query | number | No | Whole number from 1 to 200. Default 50. |
| `here` | query | string | No | `1` lists what is saved on this computer instead of the team library. Only used when you are signed in to a team library and no organization is open. |

**Returns:** `findings`, `total`, `offset` and `limit`. Each finding has `reportId`, `id`, `title`, `severity`, `confidence`, `disposition`, `unverified`, `rule`, `cwe`, `scanner`, `location`, `fingerprint` and `report`.

**Errors:** 400 for an unknown filter value, a filter given twice, or paging out of range. 503 `library_unavailable` when the team library cannot answer.

**Note:** Answers from the team library or the open organization when there is one, otherwise from this computer. A `notice` field says when the answer is incomplete or comes from this computer instead. With an organization open, the answer adds `organization`.

### `GET /api/library/facets`

Returns the totals behind the library filters. It takes no filters itself.

**Permission:** `read`.

**Returns:** `reports`, `findings`, `mine` (`reports` and `findings`), `severity` and `disposition` (finding counts) and `source` (report counts).

**Errors:** 503 `library_unavailable` when the team library cannot answer.

**Note:** Answers from the team library or the open organization when there is one, otherwise from this computer. A `notice` field says when the answer is incomplete or comes from this computer instead. With an organization open, the answer adds `organization`.

### `GET /api/library/reports/:id`

Returns one report with its full Markdown and its findings.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Report id from the list. |

**Returns:** The fields of the report list plus `markdown`, `summary`, `findings` (with `body` and `evidence`), `conversionNote` and `quality`.

**Errors:** 404 when the report is unknown or its Markdown file is gone. 503 `library_unavailable` when the team library cannot answer.

**Note:** Answers from the team library or the open organization when there is one, otherwise from this computer. A `notice` field says when the answer is incomplete or comes from this computer instead. With an organization open, the answer adds `organization`.

### `GET /api/library/reports/:id/:format`

Downloads a report as a file.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Report id from the list. |
| `format` | path | string | **Yes** | `md`, `pdf` or `docx`. |

**Returns:** An attachment: `text/markdown`, `application/pdf` or `application/vnd.openxmlformats-officedocument.wordprocessingml.document`.

**Errors:** 404 for an unknown report or format, or when the report has no file in that format. 503 `library_unavailable` when the team library cannot answer.

**Note:** Check `formats` in the report list first: not every report has a PDF or Word file.

### `DELETE /api/library/reports/:id`

Deletes a report and its files from the library.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Report id from the list. |
| `organization` | query | string | No | Id of the open organization, or `none` when none is open. Required when your sign-in supports organizations; otherwise it can be left out. |

**Returns:** `ok` true. When your sign-in supports organizations, also `organization`: the open one, or null.

**Errors:** 409 `organization_changed` when `organization` is missing or does not match; nothing is deleted. 403 when your role or ownership does not allow it. 404 for an unknown report. 500 when the files could not be deleted. 503 `library_unavailable` when the team library cannot answer.

**Note:** With a team library or an organization open, deletes the report for everyone who shares it and also removes your copy on this computer; otherwise deletes it from this computer. There is no confirmation field.

## Sidekick

These endpoints run the Threatlint Python package. When Python is not found, they answer 503.

### `GET /api/sidekick/orgs`

Lists the Azure DevOps organizations Sidekick can use. No token is used to answer.

**Permission:** `read`.

**Returns:** `organizations` (array of names) and `default`.

**Note:** The Sidekick routes need Python where ThreatLint runs. Without it they answer 503, and a job ends in the state `error`.

### `GET /api/sidekick/loadouts`

Lists the saved loadouts (named groups of repositories) and the powered loadouts, which rank repositories by open findings.

**Permission:** `read`.

**Returns:** `loadouts`: an object of loadout name to an array of `repo`, `project` and `organization`. `powered`: an object by id with `label`, `query` and, once refreshed, `refreshedAt`, `entries`, `unresolved` and `considered`.

### `GET /api/sidekick/runs`

Lists generated and imported portfolio reports (vReports), newest first.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `loadout` | query | string | No | Exact loadout name. |
| `limit` | query | number | No | 1 to 200, default 20. |
| `offset` | query | number | No | Default 0. |

**Returns:** `runs`: each has `id`, `created_at`, `loadout`, `organization`, `stale_days`, `duration_seconds`, `workbook` (a path on this computer), `imported`, `rows` (the repository count) and totals such as `total_vulns`, `total_critical` and `open_secrets`.

**Note:** Out-of-range numbers are moved to the nearest limit, not refused.

### `GET /api/sidekick/runs/:id/rows`

Returns the per-repository numbers of one portfolio report.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Run id: 32 lowercase hexadecimal characters. |
| `project` | query | string | No | Exact project name. |
| `repository` | query | string | No | Part of the repository name. |
| `limit` | query | number | No | 1 to 1000, default 100. |
| `offset` | query | number | No | Default 0. |

**Returns:** `rows`: each has `repository`, `project`, `organization`, `status`, `error_message`, `total_branches`, `stale_branches`, `open_secrets`, `total_critical`, `critical_over_60d`, `total_high`, `high_over_60d`, `total_vulns`, `total_over_60d`, `repo_manager` and `director`.

**Errors:** 400 for a malformed run id. An unknown id gives an empty array.

**Note:** Out-of-range numbers are moved to the nearest limit, not refused.

### `GET /api/sidekick/runs/:id/workbook`

Downloads the Excel workbook of one portfolio report.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Run id: 32 lowercase hexadecimal characters. |

**Returns:** The `.xlsx` file as an attachment.

**Errors:** 400 for a malformed run id. 404 when the run or its file does not exist.

**Note:** Only the 200 newest runs are searched; an older run gives 404.

### `GET /api/sidekick/trends`

Compares the first and last report of a loadout in a period, with the biggest changes and the effect of repositories joining or leaving.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `loadout` | query | string | **Yes** | 3 to 80 characters: letters, digits, spaces and `_ . @ + -`. |
| `months` | query | number | No | 0 to 120, default 12. 0 means all history. |

**Returns:** `loadout`, `baseline`, `current`, `likeForLike`, `headline` (`before`, `after`, `delta`, `percent`, `posture`), `attribution`, `series`, `movers` (up to 15) and `scope`.

**Errors:** 400 for an invalid name, or when the loadout has no reports yet.

**Note:** When the repositories of the loadout changed, `headline` counts only those present in both reports.

### `GET /api/sidekick/actions`

Returns the history of Sidekick actions, or one action with every record it touched. Use it to find the action id for a reversal.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | query | string | No | Action id: 32 lowercase hexadecimal characters. Returns that action only. |
| `limit` | query | number | No | 1 to 1000, default 200. |

**Returns:** Without `id`: `actions` (each with `id`, `created_at`, `kind`, `reason`, `subject`, `succeeded`, `failed`, `cancelled`, `reversed_by` and `reversible`) and `stats`. With `id`: `action` (null when unknown) and `targets`.

**Errors:** 400 for a malformed id.

**Note:** Out-of-range numbers are moved to the nearest limit, not refused.

### `GET /api/sidekick/owner`

Finds the manager and director responsible for a person or a repository. For a repository, it starts from the committer of its main branch, or else the most recent committer.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `email` | query | string | No | Look up a person. When given, the repository fields are ignored. |
| `refresh` | query | string | No | Any non-empty value skips the cached answer. Only used with `email`. |
| `repository` | query | string | No | Required without `email`. Up to 200 letters, digits, spaces and `. _ -`. |
| `project` | query | string | No | Required without `email`. Same characters as `repository`. |
| `organization` | query | string | No | Azure DevOps organization, up to 50 letters, digits and hyphens. Default: the first configured one. |

**Returns:** `user`, `chain` (the management chain), `repoManager`, `director`, `committerEmail` and `cached`. An unknown person, or a person ServiceNow could not look up, gives a null `user` and an empty `chain`.

**Errors:** 400 for invalid input, when the repository has no committer email, or when ServiceNow or Azure DevOps is not connected.

**Note:** Contacts ServiceNow unless the answer is cached (14 days), and Azure DevOps when looking up a repository. Empty answers are cached too: use `refresh` to ask again.

### `POST /api/sidekick/loadouts`

Creates a loadout, or replaces the one with the same name. Optionally renames an existing one.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `name` | body | string | **Yes** | 3 to 80 characters: letters, digits, spaces and `_ . @ + -`. Powered loadout ids are reserved. |
| `entries` | body | array of object | No | The repositories, each with `repo`, `project` and optional `organization`. Used instead of `text` when it is an array. |
| `text` | body | string | No | One `repo, project, organization` per line; the organization is optional. Up to 200,000 characters; anything longer is cut off. |
| `organization` | body | string | No | For entries that name none. Azure DevOps organization, up to 50 letters, digits and hyphens. Default: the first configured one. |
| `renameFrom` | body | string | No | Current name of the loadout to rename. |

**Returns:** `name`, `entries` (the count), `warnings` (skipped lines), `added` and `removed`.

**Errors:** 400 for an invalid, reserved or already used name.

**Note:** Replaces the whole repository list: sending neither `entries` nor `text` saves an empty loadout.

### `DELETE /api/sidekick/loadouts/:name`

Deletes a loadout. Its past reports stay.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `name` | path | string | **Yes** | 3 to 80 characters: letters, digits, spaces and `_ . @ + -`. |

**Returns:** `deleted`: true, or false when there was no such loadout.

**Errors:** 400 for an invalid name.

**Note:** There is no confirmation and no undo.

### `DELETE /api/sidekick/runs/:id`

Deletes one portfolio report and its workbook file.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Run id: 32 lowercase hexadecimal characters. |

**Returns:** `deleted`: true, or false when there was no such run.

**Errors:** 400 for a malformed id.

**Note:** There is no confirmation and no undo.

### `POST /api/sidekick/branches`

Lists the stale branches of one Azure DevOps repository, oldest first, and saves them as a workbook.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `repository` | body | string | **Yes** | Up to 200 letters, digits, spaces and `. _ -`. |
| `project` | body | string | **Yes** | Same characters as `repository`. |
| `organization` | body | string | No | Azure DevOps organization, up to 50 letters, digits and hyphens. Default: the first configured one. |
| `staleDays` | body | number | No | Age of the last commit in days, 1 to 365, default 90. |

**Returns:** `total` and `stale` (branch counts), `rows` (each `branch`, `last_commit_date`, `last_committer`, `days_stale`) and `workbook` (a path on this computer).

**Errors:** 400 when the command fails, with the reason in `error`.

**Note:** Contacts Azure DevOps, read-only. Each call writes a new workbook on this computer.

### `POST /api/sidekick/import`

Files an existing vReport workbook under a loadout and date, so that it counts in trends.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `content` | body | string | **Yes** | The `.xlsx` file, base64-encoded. It needs `repository` and `project` columns. |
| `loadout` | body | string | **Yes** | 3 to 80 characters: letters, digits, spaces and `_ . @ + -`. |
| `date` | body | string | No | YYYY-MM-DD. Default today. |

**Returns:** `runId`, `rows` (the count) and `workbook` (a path on this computer).

**Errors:** 400 when the file is not a readable workbook, has no usable rows, or the loadout already has a report on that date.

**Note:** The whole JSON body can be at most 7 MB, so the file itself can be about 5 MB.

### `POST /api/sidekick/owner-cache/clear`

Clears the cached ownership answers, so that the next lookups ask ServiceNow again.

**Permission:** `review`.

**Returns:** `cleared`: the number of entries removed.

### `POST /api/sidekick/actions/purge`

Deletes action history older than a number of days.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `days` | body | number | No | 1 to 3650, default 90. |
| `includeReversible` | body | boolean | No | `true` also deletes AVIT closures that can still be reversed. Default false. |

**Returns:** `removed`: the number of actions deleted.

**Note:** There is no confirmation and no undo. A closure deleted from the history can no longer be reversed through ThreatLint. Out-of-range numbers are moved to the nearest limit, not refused.

### `POST /api/sidekick/avit/search`

Searches ServiceNow AVITs by conditions. Use it to check what a bulk closure would match.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `conditions` | body | array of object | No | Each has `field` (`active`, `state`, `number`, `u_repository`, `project_name`, `project_branch`, `vulnerability`, `u_security_finding_source`, `risk_rating` or `normalized_severity`), `operator` (`=`, `!=`, `LIKE`, `NOT LIKE`, `STARTSWITH`, `ENDSWITH`, `ISEMPTY`, `ISNOTEMPTY`), `value`, and `join` (`AND` or `OR`, default `AND`). Only the first 30 are used; the rest are dropped without an error. Leave it out to match every AVIT. `value` is not needed for `ISEMPTY` and `ISNOTEMPTY` and must not contain `^`. |
| `limit` | body | number | No | 1 to 500, default 100. |
| `offset` | body | number | No | Default 0. |

**Returns:** `rows` (each `sys_id`, `number`, `project_name`, `u_repository`, `project_branch`, `vulnerability`, `u_security_finding_source`, `risk_rating`, `state`, `active`) and `total`, which is null when ServiceNow gives no count.

**Errors:** 400 for an unknown field or operator, a missing value, or a ServiceNow failure.

**Note:** Contacts ServiceNow, read-only.

### `POST /api/sidekick/jobs`

Starts long-running Sidekick work and returns at once. Poll `GET /api/sidekick/jobs/:id` for progress and the result.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `kind` | body | string | **Yes** | `report`, `find`, `powered`, `avit-close`, `avit-reverse` or `triage`. |
| `organization` | body | string | No | The ThreatLint organization the work is for: its id, or `none`. Required when your sign-in supports organizations. |
| `loadout` | body | string | No | Required for `report`: the name of a loadout or powered loadout. |
| `staleDays` | body | number | No | For `report`: 1 to 365, default 90. |
| `workers` | body | number | No | For `report`: 1 to 32, default 10. For `triage`: 1 to 16, default 4. |
| `onlyFailedFrom` | body | string | No | For `report`: a run id. Only its failed repositories are run again, and `loadout` is still required. The new report has no loadout name, so it does not count in trends. |
| `names` | body | array of string | No | For `find`: repository names to locate in Azure DevOps, up to 5000. A string with one name per line also works. |
| `id` | body | string | No | Required for `powered`: `secrets-top-20` or `vulnerabilities-top-20`. |
| `reason` | body | string | No | Required for `avit-close` and `avit-reverse`. It is written to each AVIT. Cut at 1000 characters. |
| `records` | body | array of object | No | For `avit-close`: the AVITs to close, up to 5000; the rest are dropped without an error. Each has `sysId` (or `sys_id`), `number`, `state` and `active`, as a search returned them. When given, `conditions` is ignored. Give every record its `number`: without it, a running review set that holds any record of the ServiceNow instance blocks the closure. |
| `conditions` | body | array of object | No | For `avit-close` without `records`: every AVIT that matches is closed. Each has `field` (`active`, `state`, `number`, `u_repository`, `project_name`, `project_branch`, `vulnerability`, `u_security_finding_source`, `risk_rating` or `normalized_severity`), `operator` (`=`, `!=`, `LIKE`, `NOT LIKE`, `STARTSWITH`, `ENDSWITH`, `ISEMPTY`, `ISNOTEMPTY`), `value`, and `join` (`AND` or `OR`, default `AND`). Only the first 30 are used; the rest are dropped without an error. `value` is not needed for `ISEMPTY` and `ISNOTEMPTY`. With neither `records` nor `conditions` the job fails and closes nothing. |
| `actionId` | body | string | No | Required for `avit-reverse`: the id of the closure to reverse. |
| `project` | body | string | No | Required for `triage`: the Semgrep project. |
| `mode` | body | string | No | For `triage`: `sast` or `secrets`. Anything else counts as `sast`. |
| `rule` | body | string | No | Required for `triage` in `sast` mode: the rule whose open findings are ignored. |
| `secretType` | body | string | No | Required for `triage` in `secrets` mode. |
| `note` | body | string | No | Required for `triage`: the note saved with each finding. Cut at 1000 characters. |

**Returns:** `jobId`. The work has only been started: failures, an unknown loadout for example, show up later in the job.

**Errors:** 400 for an unknown kind or a missing field. 409 when a job of the same kind is running. 409 `record_in_review_set` when a running review set holds an AVIT the job could change. 409 `organization_changed` when `organization` is missing or does not match, or `suspended` when the open organization is suspended. 403 for a viewer.

**Note:** `avit-close` and `avit-reverse` change AVITs in ServiceNow, and `triage` marks every open finding of the rule or secret type as a false positive in Semgrep. They start immediately: there is no confirm field. Only `avit-close` can be reversed, with `avit-reverse`, which makes the AVITs active again in state 1, whatever state they had before. `report` and `powered` read Azure DevOps and ServiceNow; `find` reads Azure DevOps.

### `GET /api/sidekick/jobs/:id`

Returns the state, progress and result of a Sidekick job. Poll it until `state` is `done`, `cancelled` or `error`.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | The `jobId` from starting the job. |

**Returns:** `id`, `kind`, `state` (`running`, `cancelling`, `done`, `cancelled` or `error`), `progress`, `log` (the last 20 lines), `result` and `error`. `result` depends on the kind: `report` gives `runId`, `workbook`, `rows` and `failed`; `find` gives `results` and `skipped`; `powered` gives `refreshedAt`, `entries`, `unresolved` and `considered`; `avit-close` gives `actionId`, `closed`, `failed` and `cancelled`; `avit-reverse` gives `actionId`, `reopened` and `failed`; `triage` gives `triaged`, `seeds` and `complete`.

**Errors:** 404 for an unknown job or one of another organization.

**Note:** Jobs are kept in memory: only the last 30, and none after a restart. `done` can still include failed records, so check the counts in `result`.

### `POST /api/sidekick/jobs/:id/cancel`

Asks a running job to stop. Poll the job to see when it has ended.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | The `jobId` from starting the job. |

**Returns:** `state`: `cancelling`, or the final state when the job had already ended.

**Errors:** 404 for an unknown job or one of another organization.

**Note:** Changes already made in ServiceNow or Semgrep stay. A cancelled `avit-close` or `triage` can end as `done` with partial counts, and `avit-reverse`, `find` and `powered` run to the end once started.

## Integrations

### `GET /api/management/connections`

Lists the saved tracker and source-control connections and the providers that can be connected. Call it first to find connection ids and the form fields of each provider.

**Permission:** `read`.

**Returns:** `connections` (each with `id`, `name`, `kind`, `provider`, `enabled`, `isDefault`, `hasToken`, `hasPassword`, `hasPrivateKey` and the provider fields) and `providers` (each with `id`, `label`, `kind`, `fields`, `secrets`). With an organization open the connections also have `hasClientSecret` and `hasApiKey`, and the answer has `organization` and `settings`; each connection then has `revision`, `changedBy`, `changedAt` and `secrets`.

**Errors:** 409 `library_outdated` when the project of the open organization cannot keep connections yet.

**Note:** Saved secrets are never returned. While an organization is open on the desktop, these are the connections of the organization, not your own, and the answer is read from the team library.

### `POST /api/management/connections`

Adds or edits a connection without testing it. Use POST /api/management/connections/connect to have it tested first.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Desktop only: the id of the open organization. Required for a change while an organization is open; leave it out when none is open. A mismatch is refused. |
| `id` | body | string | No | Id of the connection to edit. Leave it out to add one. |
| `provider` | body | string | **Yes** | A provider id from `providers` in GET /api/management/connections, such as `jira`, `azure-boards`, `github-issues`, `defectdojo`, `github`, `github-app`, `azure-devops`, `gitlab` or `bitbucket`. It cannot be changed on an existing connection. |
| `kind` | body | string | **Yes** | Must be the kind of the provider: `tracker` or `scm`. An open organization also has `scanner`, `model` and `records`. |
| `name` | body | string | **Yes** | 1 to 100 characters. |
| `enabled` | body | boolean | No | Default true; only false turns it off. |
| `isDefault` | body | boolean | No | Default false. Makes it the default of its provider; ignored when `enabled` is false. |
| (provider fields) | body | string | No | One top-level property for each entry of the `fields` list of the provider, by its `name`, for example `baseUrl`, `organization`, `project`, `repository` or `issueType`. The entry says whether it is required. |
| token, password, privateKey, clientSecret or apiKey | body | string | No | The secret or secrets that the `secrets` list of the provider names. Needed for a new connection saved on this computer; when editing, leave it blank to keep the saved one. Changing the destination or the account needs the secret again. `clientSecret` and `apiKey` exist only while an organization is open. |
| `revision` | body | number | No | Only while an organization is open: the `revision` of the connection being edited. Default 0, for a new one. |

**Returns:** `connection` (the saved one) and `connections` (all). While an organization is open, the same answer as GET /api/management/connections.

**Errors:** 409 when the limit of 100 connections is reached, the Azure DevOps organization is already connected, or a connection with ticket history would get another destination. With an organization open: 409 `organization_changed` when `organization` does not name the open one; 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); 409 `secrets_unavailable` when a secret is sent and the team library cannot store secrets; 409 `changed_meanwhile` when someone else changed the connection first. 503 `list_not_read` means that the change was made and only the list could not be read again: do not repeat it. 409 `suspended` when the library owner has suspended the organization.

**Note:** Changes settings and needs the administrator role. While an organization is open an unknown field is refused, and a connection may be saved without its secret.

### `POST /api/management/connections/connect`

Tests a connection with its provider and saves it only when the test succeeds. This is the usual way for a script to add a connection.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Desktop only: the id of the open organization. Required for a change while an organization is open; leave it out when none is open. A mismatch is refused. |
| `id` | body | string | No | Id of the connection to edit. Leave it out to add one. |
| `provider` | body | string | **Yes** | A provider id from `providers` in GET /api/management/connections, such as `jira`, `azure-boards`, `github-issues`, `defectdojo`, `github`, `github-app`, `azure-devops`, `gitlab` or `bitbucket`. It cannot be changed on an existing connection. |
| `kind` | body | string | **Yes** | Must be the kind of the provider: `tracker` or `scm`. An open organization also has `scanner`, `model` and `records`. |
| `name` | body | string | **Yes** | 1 to 100 characters. |
| `enabled` | body | boolean | No | Default true; only false turns it off. |
| `isDefault` | body | boolean | No | Default false. Makes it the default of its provider; ignored when `enabled` is false. |
| (provider fields) | body | string | No | One top-level property for each entry of the `fields` list of the provider, by its `name`, for example `baseUrl`, `organization`, `project`, `repository` or `issueType`. The entry says whether it is required. |
| token, password, privateKey, clientSecret or apiKey | body | string | No | The secret or secrets that the `secrets` list of the provider names. Needed for a new connection saved on this computer; when editing, leave it blank to keep the saved one. Changing the destination or the account needs the secret again. `clientSecret` and `apiKey` exist only while an organization is open. |
| tokenParameter, passwordParameter or privateKeyParameter | body | object | No | Instead of typing the secret: `{ parameter, profile, region }`, an AWS Parameter Store name or ARN that the Workbench reads with your AWS session. `profile` and `region` are optional. Refused on the hosted web app and while an organization is open. |
| `revision` | body | number | No | Only while an organization is open: the `revision` of the connection being edited. Default 0, for a new one. |

**Returns:** `connection` (the saved one) and `connections` (all). While an organization is open, the same answer as GET /api/management/connections.

**Errors:** 403 when the provider refuses the credential, 502 when it cannot be reached or Parameter Store cannot be read, 400 for a server on a private network that is not allowed, or when both a secret and its Parameter Store reference are sent, 409, 403 `role_forbidden` and 503 `list_not_read` as for POST /api/management/connections. While an organization is open also 409 `suspended`.

**Note:** Contacts the provider, and AWS when a Parameter Store reference is used. A failed test saves nothing. While an organization is open it only saves, without a test, exactly as POST /api/management/connections does.

### `GET /api/management/connections/import/:source`

Lists what the ThreatLint command line has saved that is not a connection yet, by name only.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `source` | path | string | **Yes** | `ado` (Azure DevOps organizations) or `github-app`. |

**Returns:** `items`, a list of names.

**Errors:** 404 for any other source and on the hosted web app; 503 when the Azure DevOps settings of the command line cannot be read.

**Note:** Always an empty list while an organization is open.

### `POST /api/management/connections/import/:source`

Tests and saves everything that the matching GET lists, as new connections. The command line keeps its own copy.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `source` | path | string | **Yes** | `ado` or `github-app`. |

**Returns:** `imported` (names), `failed` (for `ado`, each with `organization` and `reason`) and `connections`.

**Errors:** 404 when no GitHub App is saved, for any other source and on the hosted web app; 409 when everything is already connected, or while an organization is open; 400 when the GitHub App key comes from an environment variable or its file cannot be read. 403 `role_forbidden` when you are not an administrator.

**Note:** Contacts Azure DevOps or GitHub with the saved credential, and saves that credential, encrypted, with the connection.

### `POST /api/management/connections/:id/default`

Makes an enabled connection the default of its provider. The earlier default of that provider is cleared.

**Permission:** `manageSettings`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |
| `organization` | query | string | No | Desktop only: the id of the open organization. Required for a change while an organization is open; leave it out when none is open. A mismatch is refused. |

**Returns:** `connection` and `connections`. While an organization is open, the same answer as GET /api/management/connections.

**Errors:** 404 when the connection does not exist; 409 when it is turned off or is the ServiceNow source. 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); with an organization open, 409 `organization_changed` when another one is open. 503 `list_not_read` means that the change was made and only the list could not be read again: do not repeat it. 409 `suspended` when the library owner has suspended the organization.

### `DELETE /api/management/connections/:id`

Removes a connection. Its row is kept for the history, without its secrets.

**Permission:** `manageSettings`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |
| `organization` | query | string | No | Desktop only: the id of the open organization. Required for a change while an organization is open; leave it out when none is open. A mismatch is refused. |

**Returns:** `ok` and `connections`. While an organization is open, the same answer as GET /api/management/connections.

**Errors:** 404 when it does not exist; 409 when it has tracked findings or ticket operations: turn it off instead. 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); with an organization open, 409 `organization_changed` when another one is open. 503 `list_not_read` means that the change was made and only the list could not be read again: do not repeat it.

**Note:** Erases the saved secrets of the connection at once; there is no confirm field and no undo.

### `POST /api/management/connections/:id/test`

Checks with the provider that a saved connection still works. A turned-off connection saved on this computer can be tested too.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |

**Returns:** `ok`: true. A failed test is an error answer.

**Errors:** 400 for a server on a private network that is not allowed; 404 when it does not exist; 403 when the provider refuses the credential; 502 when the provider fails or cannot be reached. With an organization open also 409 `not_usable`, `secrets_unavailable` or `unreadable` when its secret cannot be used here. 403 `role_forbidden` when you are not an administrator.

**Note:** Contacts the provider with the saved secret. It changes nothing there.

### `POST /api/management/connections/:id/activate`

Connects a saved source-control connection as a live source for this session, so that its repositories and branches can be listed and checked out.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |

**Returns:** `ok` and `connection` (`id`, `provider`, `label`, `account`, `host`). Use this `connection.id` in the /api/scm routes; it is not the id of the saved connection.

**Errors:** 400 when the connection is not a source-control one; 404 when it does not exist; 409 when it is turned off. 403 `role_forbidden` for a viewer.

**Note:** Contacts the provider. For a GitHub App or a Microsoft Entra sign-in it first gets a short-lived token. Activating the same connection again reuses the live source.

### `GET /api/management/connections/:id/history`

Lists who changed a connection of the open organization, and what they changed, newest first.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |

**Returns:** `id`, `name` and `entries` (each with `at`, `by`, `text` and `changes`, a list of `label`, `from`, `to`).

**Errors:** 404 when no organization is open or the connection is not there; 409 `library_outdated`.

**Note:** Exists only on a desktop Workbench with a team library, while an organization is open. It reads from the team library.

### `POST /api/management/connections/settings`

Sets or clears one setting of the open organization, such as its allowed models or AWS region.

**Permission:** `manageSettings`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | **Yes** | Id of the open organization. |
| `name` | body | string | **Yes** | `scan_model`, `general_model`, `allowed_models`, `aws_start_url`, `aws_sso_region`, `aws_region`, `aws_account_id`, `aws_role`, `sso_url`, `report_footer`, `email_domain` or `secret_validation`. |
| `value` | body | string, array of string or null | **Yes** | An array for `allowed_models` (at most 100 entries), `on` or `off` for `secret_validation`, at most 500 characters for `report_footer`, else a text. null or an empty value clears the setting. |
| `from` | body | number | No | The `id` of the setting value you started from, as GET /api/management/connections lists it, so that a change by someone else is noticed. Default null. |

**Returns:** The same answer as GET /api/management/connections: `organization`, `connections`, `providers` and `settings`.

**Errors:** 400 for an unknown setting or an invalid value; 404 when no organization is open and none is named. 409 `organization_changed` when `organization` does not name the open one; 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); 409 `changed_meanwhile` when someone else changed the setting first. 503 `list_not_read` means that the change was made and only the list could not be read again: do not repeat it. 409 `suspended` when the library owner has suspended the organization.

**Note:** Changes the setting for every member of the organization. Exists only on a desktop Workbench with a team library.

## Issue tracking

### `GET /api/management/issue-sources`

Lists the trackers that issues can be pulled from: each enabled tracker connection, and ServiceNow with the settings of the current profile.

**Permission:** `read`.

**Returns:** `sources` (each with `id`, `provider`, `name`, `available`, and `error` when it cannot be used) and `providers`.

**Note:** ServiceNow is always listed, with the id `servicenow-avit`; `available` says whether it is set up. Both lists are empty while an organization is open on the desktop.

### `GET /api/management/findings`

Lists every ticket that ThreatLint tracks, with its last known state.

**Permission:** `read`.

**Returns:** `findings` (each with `id`, `connectionId`, `provider`, `externalId`, `title`, `state`, `url`, `severity`, `disposition` and `updatedAt`, and `reportId` and `findingId` for a ticket made from a report) and `connections`.

**Note:** Answers what is stored; it does not ask the trackers. Both lists are empty while an organization is open on the desktop.

### `GET /api/management/audit`

Lists what was done with connections and tickets, newest first. The last 2,000 entries are kept.

**Permission:** `read`.

**Returns:** `audit`, a list of entries with `id`, `timestamp`, `actor`, `action`, `target` and `outcome`.

**Note:** The list is empty while an organization is open on the desktop.

### `POST /api/management/findings/pull`

Reads one page of issues from each of several trackers and adds or updates them in the list of tracked tickets. Call it again with the returned cursors to read further pages.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sources` | body | array of object | **Yes** | 1 to 10 different sources, each `{ connectionId, cursor, filters }`. `connectionId` is an id from GET /api/management/issue-sources. `cursor` is `nextCursor` of the previous answer, with the same `filters`. `filters` takes `state` (`all`, `open` or `closed`; default `all`) and, for Jira and Azure Boards, `issueType`. For ServiceNow it takes the AVIT filters instead, `riskRating`, `state`, `substate`, `assignmentGroup`, `source`, `createdFrom`, `createdTo` (dates as YYYY-MM-DD), `scm` (`github` or `ado`), `organization`, `project`, `repository`, `branch` and `findingType` (`sast`, `sca`, `secrets` or `dast`). |

**Returns:** `findings` (the tickets of these pages) and `sources` (each with `connectionId`, `imported`, `nextCursor`, and `error` when that source failed). `nextCursor` is null after the last page.

**Errors:** 400 when `sources` is not valid. Refused with 409 `not_available` while an organization is open on the desktop. 403 `role_forbidden` for a viewer.

**Note:** Contacts each tracker, but changes nothing there. A failing source does not fail the call: read `error` of each source. The whole call is limited to 60 seconds. No other body field is accepted.

### `POST /api/management/findings/import`

Reads specific tickets from one tracker and adds them to the list of tracked tickets.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connectionId` | body | string | **Yes** | An enabled tracker connection, not ServiceNow. |
| `ids` | body | string or array of string | **Yes** | 1 to 100 ticket ids: a list, or one text separated by spaces or commas. The form depends on the tracker, for example `SEC-12`, `42` or `DOJO-123`. |

**Returns:** `findings` (the imported ones) and `errors` (each with `id` and `error`).

**Errors:** 400 when an id does not fit the tracker, which refuses the whole call; 409 for ServiceNow. Refused with 409 `not_available` while an organization is open on the desktop. 403 `role_forbidden` for a viewer.

**Note:** Contacts the tracker, but changes nothing there. It also settles an earlier ticket creation that could not be confirmed, when the ticket holds its ThreatLint reference.

### `POST /api/management/findings/create`

Creates a ticket in a tracker from one finding of a saved report. Asking again for the same finding and connection answers the ticket made before.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connectionId` | body | string | **Yes** | An enabled tracker connection, not ServiceNow. |
| `reportId` | body | string | **Yes** | Id of a saved report, at most 100 characters. |
| `findingId` | body | string | **Yes** | Id of the finding in that report, such as `CR-001`. |

**Returns:** `finding` (the tracked ticket), and `existing`: true when it had been created before.

**Errors:** 404 when the report is not found; 409 for ServiceNow, a finding id that is not unique in the report, or an earlier creation that could not be confirmed; 429 when the tracker limits requests; 502 when it is not known whether the ticket was made. Refused with 409 `not_available` while an organization is open on the desktop. 403 `role_forbidden` for a viewer.

**Note:** Writes to the tracker, and sends the text of the finding there. There is no confirm field. After a 502, look in the tracker first and import the ticket if it is there.

### `POST /api/management/findings/sync`

Reads the current state of tracked tickets again, up to 100 in one call.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connectionId` | body | string | No | Only the tickets of this tracker connection. Default: all trackers. |
| `cursor` | body | string | No | `nextCursor` of the previous answer. |

**Returns:** `findings`, `errors` (each with `id` and `error`), `nextCursor` (null when done), `total` and `skippedReadOnly`.

**Errors:** 400 when the cursor is not valid; 409 when the connection is ServiceNow, whose records are refreshed by a pull. Refused with 409 `not_available` while an organization is open on the desktop. 403 `role_forbidden` for a viewer.

**Note:** Contacts the trackers, but changes nothing there. ServiceNow records are skipped and counted in `skippedReadOnly`.

### `POST /api/management/findings/:id/close`

Closes a tracked ticket as a false positive, with a verified finding of a Finding Review report as the reason.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the tracked ticket (`id` in GET /api/management/findings), not its number in the tracker. |
| `confirm` | body | boolean | **Yes** | Must be true. |
| `reportId` | body | string | **Yes** | Id of the Finding Review report. |
| `findingId` | body | string | **Yes** | Id of the finding in that report, such as `FR-001`. |

**Returns:** `finding` and `verified`: true, once the tracker shows the ticket as closed.

**Errors:** 400 without `confirm`; 404 when the ticket or report is not found; 409 when the finding is not a verified FALSE POSITIVE with evidence, does not name exactly this ticket as its original finding (not asked when ThreatLint made the ticket from this same report and finding), the ticket was already closed by someone else, the tracker did not confirm the closure, or the tracker is ServiceNow. Refused with 409 `not_available` while an organization is open on the desktop. 403 `role_forbidden` for a viewer.

**Note:** Writes to the tracker: it closes the ticket and sends the text of the finding there as the reason.

## Team library

### `GET /api/shared-library`

Tells whether a team library is configured and who is signed in to it. Poll it to follow a sign-in.

**Permission:** `read`.

**Returns:** `configured` and `state` (`off`, `signed_out`, `code_sent`, `signing_in`, `confirming`, `signed_in` or `not_member`), and when a library is configured `project`, `user`, `active`, `restricted`, `consent`, `lastSync` and `notice`. With a GitHub sign-in also `method`, `person`, `signIn`, `confirm`, `error` and `organization`.

**Note:** Answered from memory; it never waits for the library. `configError` says why a configured library cannot be used.

### `POST /api/shared-library/code`

Emails a sign-in code to a member of the library. First step of the email sign-in.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `email` | body | string | **Yes** | Email address of the member. |

**Returns:** The same status as GET /api/shared-library. `state` is `code_sent`.

**Errors:** 409 `shared_library_off` when no team library is configured; 409 `wrong_method` when the library signs in with GitHub; 400 `invalid_email`; 403 `otp_disabled` or `signup_disabled` when the address has no account; 403 `email_address_not_authorized` when the library may not send mail to that address; 429 `rate_limited`.

**Note:** Contacts the team library, which sends an email.

### `POST /api/shared-library/verify`

Signs in with the emailed code. Second step of the email sign-in.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `email` | body | string | **Yes** | The address the code was sent to. |
| `code` | body | string | **Yes** | 6 to 10 digits. |

**Returns:** The same status as GET /api/shared-library.

**Errors:** 400 `invalid_code` or `otp_expired`; 403 `not_member` when the account does not belong to the library, although it is then signed in; 409 `wrong_method`; 500 `not_protected` when the sign-in could not be stored safely.

**Note:** Contacts the team library and replaces any earlier sign-in on this computer.

### `POST /api/shared-library/sign-in`

Starts a GitHub sign-in to the team library. The person finishes it in a browser, then it has to be confirmed.

**Permission:** `read`.

**Returns:** The same status as GET /api/shared-library. `signIn` has `expiresAt`, `opened` and `link`, a one-time link to open when no browser was opened.

**Errors:** 409 `shared_library_off` when no team library is configured; 409 `wrong_method` when the library signs in with an email code; 409 `github_off` when the library does not offer GitHub.

**Note:** Opens a browser where the desktop app can. It replaces a sign-in that is in progress.

### `POST /api/shared-library/sign-in/open`

Opens the link of the running GitHub sign-in in the browser again, while it is unused.

**Permission:** `read`.

**Returns:** The same status as GET /api/shared-library.

**Errors:** 409 `shared_library_off` when no team library is configured; 409 `wrong_method` when the library signs in with an email code.

**Note:** Does nothing when no unused link is there or the Workbench cannot open a browser.

### `POST /api/shared-library/sign-in/cancel`

Cancels the GitHub sign-in in progress.

**Permission:** `read`.

**Returns:** The same status as GET /api/shared-library.

**Errors:** 409 `shared_library_off` when no team library is configured; 409 `wrong_method` when the library signs in with an email code.

**Note:** A sign-in that is already being completed is not stopped.

### `POST /api/shared-library/sign-in/confirm`

Answers the question whether to continue as the GitHub account that signed in. Call it when `state` is `confirming`.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `accept` | body | boolean | **Yes** | true stores the sign-in; false ends it. |

**Returns:** The same status as GET /api/shared-library.

**Errors:** 400 `invalid_confirmation` when `accept` is not a boolean; 409 `nothing_to_confirm` when no sign-in waits; 500 `not_protected` when it could not be stored safely; 409 `wrong_method` when the library signs in with an email code.

**Note:** With true it replaces any earlier sign-in on this computer. A person should give this answer: `confirm` in the status names the account.

### `POST /api/shared-library/welcome`

Records that the welcome dialog was answered with "Continue without signing in".

**Permission:** `read`.

**Returns:** The same status as GET /api/shared-library. `welcome` is false from then on.

**Errors:** 409 `shared_library_off` when no team library is configured; 409 `wrong_method` when the library signs in with an email code; 500 `not_saved`.

### `POST /api/shared-library/consent`

Decides whether reports saved before the sign-in are shared with the team library too.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `shareExisting` | body | boolean | **Yes** | true shares earlier reports as well; false shares only new ones. |

**Returns:** The same status as GET /api/shared-library.

**Errors:** 400 `invalid_consent`; 409 `not_signed_in`; 409 `earlier_reports_not_yours` for true when someone else has used ThreatLint on this computer; 500 `not_saved`.

**Note:** After this answer reports are published to the team library. With true that includes the ones already on this computer.

### `POST /api/shared-library/sync`

Starts publishing reports that the team library does not have yet, without waiting for it to end.

**Permission:** `read`.

**Returns:** The same status as GET /api/shared-library. It shows the state at the start; read `lastSync` later for the result.

**Errors:** 409 `shared_library_off` when no team library is configured.

**Note:** Contacts the team library and uploads reports in the background.

### `POST /api/shared-library/sign-out`

Signs out of the team library on this computer. A GitHub sign-in in progress ends too.

**Permission:** `read`.

**Returns:** The same status as GET /api/shared-library.

**Errors:** 409 `shared_library_off` when no team library is configured.

**Note:** Ends the session at the team library when it can be reached; the sign-out on this computer works either way.

### `POST /api/shared-library/dismiss`

Hides the banner that suggests signing in.

**Permission:** `read`.

**Returns:** The same status as GET /api/shared-library. `bannerDismissed` is true.

**Errors:** 409 `shared_library_off` when no team library is configured; 500 `not_saved`.

## Organizations

### `POST /api/shared-library/organizations/refresh`

Reads the list of your organizations again when the last answer is over 5 minutes old.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `now` | body | boolean | No | true also asks when the answer is newer, at most every 15 seconds. |
| `check` | body | boolean | No | true only confirms that you still have access to the open organization, at most every 50 seconds. |

**Returns:** The same status as GET /api/shared-library. `organization.syncedAt` says when the library last answered; `organization.state` is `offline` when it did not.

**Errors:** 409 `not_signed_in`, `wrong_method` or `no_organizations`.

**Note:** Contacts the team library. A library that cannot be reached is not an error here.

### `POST /api/shared-library/organizations/create`

Creates an organization and opens it. You become its administrator.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `name` | body | string | **Yes** | 1 to 80 characters, without control or invisible characters. |
| `request` | body | string | **Yes** | A UUID you make for this attempt. Send the same one when you try again, so that only one organization is made. |

**Returns:** The same status as GET /api/shared-library.

**Errors:** 400 `invalid_name` or `invalid_request`; 409 `limit`; 409 `not_signed_in`, `wrong_method` or `no_organizations`.

**Note:** Writes to the team library and changes which organization is open.

### `POST /api/shared-library/organizations/accept`

Accepts an invitation to an organization and opens it.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the organization, as listed in `organization.list` of GET /api/shared-library. |

**Returns:** The same status as GET /api/shared-library.

**Errors:** 403 `not_member`; 409 `invitation_ended` or `limit`; 409 `not_signed_in`, `wrong_method` or `no_organizations`; 400 `invalid_organization`.

**Note:** Writes to the team library and changes which organization is open.

### `POST /api/shared-library/organizations/decline`

Declines an invitation to an organization.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the organization, as listed in `organization.list` of GET /api/shared-library. |

**Returns:** The same status as GET /api/shared-library.

**Errors:** 409 `already_accepted` when you are a member already: leave instead; 409 `not_signed_in`, `wrong_method` or `no_organizations`; 400 `invalid_organization`.

**Note:** Writes to the team library. An invitation that has already ended counts as declined.

### `POST /api/shared-library/organizations/open`

Switches the Workbench to one of your organizations. Work started from then on belongs to it.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the organization, as listed in `organization.list` of GET /api/shared-library. |

**Returns:** The same status as GET /api/shared-library.

**Errors:** 403 `not_member`; 409 `not_accepted` or `limit`; 409 `not_signed_in`, `wrong_method` or `no_organizations`; 400 `invalid_organization`.

**Note:** Changes what every later request sees: reports, connections and settings are those of the organization.

### `POST /api/shared-library/organizations/not-now`

Closes the open organization on this computer, so that you work on your own again.

**Permission:** `read`.

**Returns:** The same status as GET /api/shared-library.

**Errors:** 409 `not_signed_in`, `wrong_method` or `no_organizations`; 500 `not_saved`.

**Note:** Works without a connection. You stay a member.

### `POST /api/shared-library/organizations/leave`

Leaves an organization.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the organization, as listed in `organization.list` of GET /api/shared-library. |

**Returns:** The same status as GET /api/shared-library.

**Errors:** 403 `not_member`; 409 `last_admin` when you are its only administrator; 409 `not_signed_in`, `wrong_method` or `no_organizations`; 400 `invalid_organization`.

**Note:** Ends your own access at once; there is no confirm field. An administrator has to add you again.

### `POST /api/shared-library/organizations/delete`

Deletes the open organization for all its members. Only an administrator can.

**Permission:** `manageMembers`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `name` | body | string | **Yes** | The exact name of the organization, as confirmation. |

**Returns:** The same status as GET /api/shared-library.

**Errors:** 400 `name_differs`; 409 `organization_changed` when another organization is open; 403 `forbidden` or `not_member`; 409 `not_signed_in`, `wrong_method` or `no_organizations`.

**Note:** Ends the access of every member. `name` is the confirmation.

## Organization members

### `GET /api/shared-library/members`

Lists the people of the open organization. Every member may ask.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | **Yes** | Id of the open organization. |

**Returns:** `organization`, `role` (yours) and `members` (each with `githubId`, `login`, `name`, `role`, `accepted`, `you`, `addedBy`, `addedAt`). An administrator also gets `invitations` (each with `id`, `login`, `role`, `expiresAt`).

**Errors:** 400 `invalid_organization`; 403 `not_member`; 409 `organization_changed`, `not_signed_in`, `wrong_method` or `no_organizations`.

**Note:** Reads from the team library.

### `POST /api/shared-library/members/find`

Looks up which GitHub account has a username. Do this before adding someone.

**Permission:** `manageMembers`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `login` | body | string | **Yes** | GitHub username, with or without a leading @. Not an email address. |

**Returns:** `result` (`found`, `unknown`, `not_a_person`, `limited` or `unreachable`), and `account` (`githubId`, `login`, `name`) when it is `found`.

**Errors:** 400 `invalid_login`; 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); 409 `organization_changed` when another organization is open; 409 `not_signed_in`, `wrong_method` or `no_organizations`.

**Note:** Sends the username to the public GitHub API, without credentials. It changes nothing.

### `POST /api/shared-library/members/add`

Adds the GitHub account that the find step showed to the open organization. The person still has to accept.

**Permission:** `manageMembers`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `login` | body | string | **Yes** | GitHub username, with or without a leading @. Not an email address. |
| `githubId` | body | string | **Yes** | The `githubId` that find answered for this username. |
| `role` | body | string | **Yes** | `administrator`, `analyst` or `viewer`. |

**Returns:** The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check.

**Errors:** 409 `find_first` when find has not shown this account in the last 10 minutes; 409 `already_member` or `limit`; 400 `invalid_login` or `invalid_role`; 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); 409 `organization_changed` when another organization is open; 409 `not_signed_in`, `wrong_method` or `no_organizations`. 503 `list_not_read` means that the change was made and only the list could not be read again: do not repeat it.

**Note:** Writes to the team library.

### `POST /api/shared-library/members/invite`

Invites whoever signs in with a GitHub username in the next 7 days.

**Permission:** `manageMembers`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `login` | body | string | **Yes** | GitHub username, with or without a leading @. Not an email address. |
| `role` | body | string | **Yes** | `administrator`, `analyst` or `viewer`. |

**Returns:** The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check.

**Errors:** 409 `limit`; 400 `invalid_login` or `invalid_role`; 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); 409 `organization_changed` when another organization is open; 409 `not_signed_in`, `wrong_method` or `no_organizations`. 503 `list_not_read` means that the change was made and only the list could not be read again: do not repeat it.

**Note:** Writes to the team library.

### `POST /api/shared-library/members/revoke`

Withdraws an invitation that nobody has accepted.

**Permission:** `manageMembers`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `invitation` | body | string | **Yes** | `id` of an entry of `invitations`, or the `invitation` of a member who has not accepted. |

**Returns:** The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check.

**Errors:** 404 `not_found`; 400 `invalid_invitation`; 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); 409 `organization_changed` when another organization is open; 409 `not_signed_in`, `wrong_method` or `no_organizations`. 503 `list_not_read` means that the change was made and only the list could not be read again: do not repeat it.

**Note:** Writes to the team library.

### `POST /api/shared-library/members/role`

Changes the role of a member.

**Permission:** `manageMembers`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `member` | body | object | **Yes** | `{ githubId }` (a string) for someone whose number the list shows, or `{ login }` for someone who was added but has not accepted. Not both. |
| `role` | body | string | **Yes** | `administrator`, `analyst` or `viewer`. |

**Returns:** The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check.

**Errors:** 400 `invalid_member` or `invalid_role`; 404 `not_found`; 409 `last_admin`; 409 `account_not_confirmed` when it is not certain whose account the username is; 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); 409 `organization_changed` when another organization is open; 409 `not_signed_in`, `wrong_method` or `no_organizations`. 503 `list_not_read` means that the change was made and only the list could not be read again: do not repeat it.

**Note:** Writes to the team library. Open invitations and additions of an administrator who loses that role can end with it; `notice` says so. For a member named by `login` GitHub may be asked for the account.

### `POST /api/shared-library/members/remove`

Removes a member from the open organization.

**Permission:** `manageMembers`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `member` | body | object | **Yes** | `{ githubId }` (a string) for someone whose number the list shows, or `{ login }` for someone who was added but has not accepted. Not both. |

**Returns:** The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check.

**Errors:** 409 `use_leave` for yourself; 400 `invalid_member`; 404 `not_found`; 409 `last_admin` or `account_not_confirmed`; 403 `role_forbidden` when you are not an administrator (`forbidden` when the team library itself refuses it); 409 `organization_changed` when another organization is open; 409 `not_signed_in`, `wrong_method` or `no_organizations`. 503 `list_not_read` means that the change was made and only the list could not be read again: do not repeat it.

**Note:** Ends the access of that person at once; there is no confirm field. For a member named by `login` GitHub may be asked for the account.

## Organization decisions

### `GET /api/organization/changes`

Answers change numbers for the parts of the open organization. Poll it to reload only what has another number than before.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | The id of the organization you expect to be open, or `none`. When given and different, the request is refused. |

**Returns:** `organization` (`id`, `name`) and `changes`, an object with one number for each part: `library`, `members`, `decisions`, `trackers`, `settings`, `team` and `work`. Both are null when no organization is open.

**Errors:** 409 `organization_changed`; 503 `needs_connection` when the team library cannot be read.

**Note:** Reads from the team library and writes nothing.

### `GET /api/organization/decisions`

Lists the newest triage decision of every decided finding in the open organization.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | The id of the organization you expect to be open, or `none`. When given and different, the request is refused. |

**Returns:** `organization`, `available`, `change`, `current`, `at` and `findings` (each with `report`, `position`, `findingId`, `fingerprint`, `decision`, `disposition`, `by`, `at`). `current` is false when these are the last known ones.

**Errors:** 404 when no organization is open; 409 `organization_changed`; 503 `needs_connection`.

**Note:** `available` is false, with a `notice`, when the team library cannot keep decisions yet.

### `GET /api/organization/decisions/:report`

Answers all triage decisions about one report of the open organization, oldest first.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `report` | path | string | **Yes** | Id of the report. |
| `organization` | query | string | No | The id of the organization you expect to be open, or `none`. When given and different, the request is refused. |

**Returns:** The same top fields as the list, and `report`, `version`, `findings` (each with `positions`, `findingId`, `fingerprint`, `decisions`) and `decisions` (each with `id`, `disposition`, `reason`, `safeBehavior`, `by`, `at`, `evidence`, `basis`).

**Errors:** 404 when no organization is open or the report id is malformed; 409 `organization_changed`; 503 `needs_connection`.

**Note:** A report without decisions answers with empty lists and `version` null.

## Access

### `GET /api/access`

Tells which role you have and what it allows. Call it to find out whether a change would be refused.

**Permission:** `read`.

**Returns:** `role`, `permissions` (`read`, `review`, `manageFindings`, `manageSettings`, `manageMembers`), `roles` and `members`. The desktop adds `explanation` (why you may only view, or null) and `local`: true.

**Note:** On the desktop `members` is always empty and `manageMembers` always false: use GET /api/shared-library/members. On the hosted web app a company administrator gets the member list, checked with the sign-in provider.

## WebSocket

### `run_pipeline`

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
| `ensemble` | object | No | Independent review by several providers: `{ enabled: true, consent: true, participants }` with 2 or 3 participants, each `{ id, consent: true, settings }` with a different provider. Replaces the model fields. |
| `provider` | string | No | `claude` (default), `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex` or `lmstudio`. |
| `model` | string | No | Model id, at most 200 characters. `claude`, `claude-code`, `codex`, `daybreak` and `daybreak-bedrock` have a default, and the last two accept only that one; the others need one. `lmstudio` also takes `lmstudioModel`. |
| `effort` | string | No | `low`, `medium` or `high`; `xhigh` too for `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `grok` and `codex`; `max` only for `claude`, `claude-code`, `bedrock` and `foundry-claude`. Default: that of the provider. |
| (provider settings) | string | No | A key for this request only, instead of the configured one: `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`. Also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, and `codexDaybreak` (boolean). |
| `organization` | string | No | Id of the open organization, or `none`. Required when you are signed in to a team library with organizations; otherwise leave it out. |

**Returns:** Streams `pipeline_start`, then for each agent `agent_start`, `iteration`, `text_chunk`, `tool_executing`, `tool_result`, `review_stage` and `agent_complete` (with `report`), `agent_error` or `agent_skipped`. `avit_fetch`, `avit_loaded`, `ticket_fetch` and `ticket_loaded` report fetched tickets; `pipeline_target` and `pipeline_target_error` separate several workspaces. It ends with `pipeline_complete` (`status`: `complete`, `error` or `cancelled`; `targets` for several workspaces) or `error`.

**Errors:** An `error` event when a pipeline already runs on this connection, the workspace is busy, an input is not valid, a tracker or ServiceNow is not connected, Semgrep is not installed (needed for `appsec-findings-reviewer`), or the open organization is another one (code `organization_changed`). An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first. With several workspaces, one that cannot start gives `pipeline_target_error` and the next one goes on.

**Note:** Sends source code to the model provider. Send every action as one JSON object with its name in `action`; a message may be at most 7 MB. The desktop needs the launch secret for the connection, as the header `X-Threatlint-Launch`, the cookie or the query parameter `launch`. The hosted web app needs a signed-in session that may review, the path `/` and an `Origin` header with the address of the web app itself; the only query parameter it accepts is `profile`, which must be your `user.id`. One connection runs one pipeline and one answer at a time, and closing it stops both.

### `cancel`

Stops the pipeline that this connection started.

**Returns:** No direct reply. The running pipeline ends with `cancelled` and `pipeline_complete` with `status` `cancelled`.

**Note:** Does nothing when no pipeline runs. Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. It does not stop review sets.

### `chat`

Asks the configured model a question about a workspace, report, finding or runtime scan. The model can read the repository, but not change it.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `question` | string | **Yes** | 1 to 8,000 characters. |
| `conversationId` | string | No | Continues an earlier conversation. Leave it out to start one. |
| `sessionId` | string | No | Workspace to ask about. Required for a new conversation. |
| `context` | object | No | For a new conversation: `{ type }` with `workspace` (default), `report` (and `reportId`), `finding` (and `reportId` and `findingId`) or `scan` (and `scanId`). |
| `provider` | string | No | `claude` (default), `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex` or `lmstudio`. |
| `model` | string | No | Model id, at most 200 characters. `claude`, `claude-code`, `codex`, `daybreak` and `daybreak-bedrock` have a default, and the last two accept only that one; the others need one. `lmstudio` also takes `lmstudioModel`. |
| `effort` | string | No | `low`, `medium` or `high`; `xhigh` too for `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `grok` and `codex`; `max` only for `claude`, `claude-code`, `bedrock` and `foundry-claude`. Default: that of the provider. |
| (provider settings) | string | No | A key for this request only, instead of the configured one: `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`. Also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, and `codexDaybreak` (boolean). |
| `organization` | string | No | Id of the open organization, or `none`. Required when you are signed in to a team library with organizations; otherwise leave it out. |

**Returns:** Streams `chat_start` (with `conversation`), `chat_chunk` (`text`), `chat_tool` (`tool`, `detail`), then `chat_complete` (`conversationId`, `message`) or `chat_error`.

**Errors:** A `chat_error` event when an answer is already running on this connection or in this conversation, or the conversation, workspace, report or finding is not found. A viewer gets `chat_error` with code `role_forbidden`.

**Note:** Sends the question and source code to the model provider. Conversations are saved; when more than 200 exist, the oldest is deleted.

### `chat_cancel`

Stops the answer that this connection is waiting for.

**Returns:** No direct reply. The running question ends with `chat_error` and the message "Stopped.".

**Note:** Does nothing when no answer is being written. The unanswered question is not kept.

### `avit_runs_attach`

Follows every ServiceNow review set, now and later, on this connection.

**Returns:** First `avit_runs` (`runs`, `limits`, `instance`) and one `avit_batch_replay` for each running set (`runId`, `active`, `events`). Then the events of every set, each with its `runId`, and `avit_run_update` (`run`) and `avit_run_removed` (`runId`).

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. `instance` changes when the Workbench restarts, which ends running sets. Sending it again repeats the first answers. Closing the connection only stops following; the sets go on.

### `run_avit_batch`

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
| `provider` | string | No | `claude` (default), `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex` or `lmstudio`. |
| `model` | string | No | Model id, at most 200 characters. `claude`, `claude-code`, `codex`, `daybreak` and `daybreak-bedrock` have a default, and the last two accept only that one; the others need one. `lmstudio` also takes `lmstudioModel`. |
| `effort` | string | No | `low`, `medium` or `high`; `xhigh` too for `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `grok` and `codex`; `max` only for `claude`, `claude-code`, `bedrock` and `foundry-claude`. Default: that of the provider. |
| (provider settings) | string | No | A key for this request only, instead of the configured one: `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`. Also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, and `codexDaybreak` (boolean). |
| `organization` | string | No | Id of the open organization, or `none`. Required when you are signed in to a team library with organizations; otherwise leave it out. |

**Returns:** `avit_run_created` with `requestId` and `runId`. Then the events of the set: `fp_run_start`, `avit_batch_start`, `avit_item` (`avit`, `stage`, `detail`; `done` and `result` at the end), `sctask_item`, and `avit_batch_complete` or `avit_batch_error`. `avit_batch_complete` has `cancelled`.

**Errors:** `avit_batch_error` with the `requestId` when it cannot start: an invalid number, code `set_limit` when the most sets already run (4 by default, 2 on the hosted web app), or `organization_changed`. A set that has started ends with code `setup_incomplete` when settings are missing. A viewer gets code `role_forbidden`.

**Note:** Writes to ServiceNow without a further confirmation: it attaches reports, adds notes, closes false positives, and closes an SCTASK when all its AVITs are decided. An ISST is never closed. It can also open pull requests. Sends source code to the model provider.

### `avit_batch_attach`

Replays the events of one ServiceNow review set and follows it while it runs.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | No | Id of the review set. Default: the most recent one. |

**Returns:** `avit_batch_replay` with `runId`, `active`, `events`, and `missing`: true when there is no such set. For a running set its further events follow, up to `avit_batch_complete` or `avit_batch_error`. Without `runId` and with no set at all, `runId` is null and `missing` is left out.

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. Closing the connection only stops following; the sets go on.

### `avit_batch_cancel`

Stops a running ServiceNow review set.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | No | Id of the review set. Without it, the only running set is stopped; when several run, none is. |

**Returns:** `avit_batch_cancel_ack` with `runId` and `accepted`. The set then ends with `avit_batch_complete` and `cancelled`: true.

**Errors:** An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first.

**Note:** An update to ServiceNow that has already started is finished. It stops the set for everyone who follows it, whoever started it.

### `avit_run_dismiss`

Removes a finished ServiceNow review set from the list.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | **Yes** | Id of the review set. |

**Returns:** `avit_run_dismiss_ack` with `runId` and `accepted`, which is false for a running or unknown set. Connections that follow the sets get `avit_run_removed`.

**Errors:** An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first.

**Note:** Deletes the event log of the set. Saved reports stay.

### `avit_writeback_list`

Lists finished ServiceNow reviews whose update to ServiceNow did not complete.

**Returns:** `avit_writeback_pending` with `items` (each with `id`, `avit`, `disposition`, `url`, `instance`, `createdAt`, `updatedAt`, `expiresAt`, `attempts`, `lastError`, `outcomeUnknown`, `alreadyUpdated`, `fixPrNotOpened`) and `retrying`, the id of the one being retried or null.

**Errors:** `avit_writeback_error` when the kept reviews cannot be read.

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. A kept review is deleted after 14 days.

### `retry_avit_writeback`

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

### `discard_avit_writeback`

Deletes a kept review without updating ServiceNow.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `id` | string | **Yes** | `id` of the kept review, from `avit_writeback_list`. |

**Returns:** `avit_writeback_discarded` with `id`, then the remaining list as `avit_writeback_pending`.

**Errors:** `avit_writeback_error` with code `retry_active` while it is being retried, `writeback_missing` when it is gone, or `role_forbidden` for a viewer.

**Note:** Deletes the kept review for good; there is no confirm field.

### `scanner_runs_attach`

Follows every DefectDojo and SonarQube review set, now and later, on this connection.

**Returns:** First `scanner_runs` (`runs`, `limits`, `instance`) and one `scanner_batch_replay` for each running set (`runId`, `active`, `events`). Then the events of every set, each with its `runId`, and `scanner_run_update` (`run`) and `scanner_run_removed` (`runId`).

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. `instance` changes when the Workbench restarts, which ends running sets. Sending it again repeats the first answers. Closing the connection only stops following; the sets go on.

### `run_scanner_batch`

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
| `provider` | string | No | `claude` (default), `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex` or `lmstudio`. |
| `model` | string | No | Model id, at most 200 characters. `claude`, `claude-code`, `codex`, `daybreak` and `daybreak-bedrock` have a default, and the last two accept only that one; the others need one. `lmstudio` also takes `lmstudioModel`. |
| `effort` | string | No | `low`, `medium` or `high`; `xhigh` too for `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `grok` and `codex`; `max` only for `claude`, `claude-code`, `bedrock` and `foundry-claude`. Default: that of the provider. |
| (provider settings) | string | No | A key for this request only, instead of the configured one: `apiKey`, `claudeCodeToken`, `bedrockApiKey`, `foundryApiKey`, `openaiApiKey`, `geminiApiKey`, `xaiApiKey` or `copilotToken`. Also `bedrockRegion`, `foundryResource`, `lmstudioUrl`, and `codexDaybreak` (boolean). |
| `organization` | string | No | Id of the open organization, or `none`. Required when you are signed in to a team library with organizations; otherwise leave it out. |

**Returns:** `scanner_run_created` with `requestId`, `tool` and `runId`. Then the events of the set: `scanner_run_start`, `scanner_batch_start`, `scanner_item` (`reference`, `stage`, `detail`; at the end `done`, `disposition`, `findingId` and `report`), and `scanner_batch_complete` or `scanner_batch_error`.

**Errors:** `scanner_batch_error` with the `requestId` when it cannot start: the tool is not connected, a reference or filter is not valid, code `set_limit` when the most sets already run, or `organization_changed`. A search that finds nothing, or more than `maxModelRuns`, ends the started set with `scanner_batch_error`. A viewer gets code `role_forbidden`.

**Note:** Reads from the scanner and sends source code to the model provider. It posts nothing to the scanner: use POST /api/scanners/:tool/resolve for that.

### `scanner_batch_attach`

Replays the events of one DefectDojo and SonarQube review set and follows it while it runs.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | **Yes** | Id of the review set. |

**Returns:** `scanner_batch_replay` with `runId`, `active`, `events`, and `missing`: true when there is no such set. For a running set its further events follow, up to `scanner_batch_complete` or `scanner_batch_error`. Without `runId`, the answer has `runId` null and `missing` true, also when sets exist.

**Note:** Allowed for every role on the desktop; on the hosted web app a viewer cannot connect. Closing the connection only stops following; the sets go on.

### `scanner_batch_cancel`

Stops a running DefectDojo and SonarQube review set.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | **Yes** | Id of the review set. |

**Returns:** `scanner_batch_cancel_ack` with `runId` and `accepted`. The set then ends with `scanner_batch_complete` and `cancelled`: true.

**Errors:** An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first.

**Note:** It stops the set for everyone who follows it, whoever started it.

### `scanner_run_dismiss`

Removes a finished DefectDojo and SonarQube review set from the list.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `runId` | string | **Yes** | Id of the review set. |

**Returns:** `scanner_run_dismiss_ack` with `runId` and `accepted`, which is false for a running or unknown set. Connections that follow the sets get `scanner_run_removed`.

**Errors:** An `error` event with code `role_forbidden` for a viewer, or `sign_in_required` when a sign-in is needed first.

**Note:** Deletes the event log of the set. Saved reports stay.

## Hosted web app

### `GET /auth/config`

Answers the public sign-in settings of this deployment. No sign-in is needed.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `company` | query | string | No | Short name (slug) of a company workspace, to get its details too. |

**Returns:** `provider`, `domain`, `clientId`, `audience`, `redirectUri`, `connections` and `enabledProviders`, and `company` when one was named.

**Errors:** 404 when the company workspace does not exist.

### `GET /auth/session`

Tells who is signed in with the session cookie, and what they may do.

**Returns:** `user` (`id`, `email`, `displayName`, and `company` in a company workspace), `web`: true, `role` and `permissions`; also `explanation` for a viewer.

**Errors:** 401 when nobody is signed in.

### `POST /auth/session`

Exchanges an access token of the sign-in provider for a ThreatLint session. The sign-in page does this after the browser sign-in.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `Authorization` | header | string | **Yes** | `Bearer` and an access token of the sign-in provider with the `openid` scope, from an interactive GitHub, Apple or enterprise sign-in. |
| `X-Threatlint-Company` | header | string | No | Short name of the company workspace being opened. The token must be for its organization. |

**Returns:** `user`, `role` and `permissions`, and the session cookie `threatlint_session`.

**Errors:** 401 when the identity cannot be verified; 403 for a sign-in type that is not allowed, a machine token, or an organization you do not belong to; 429 after 100 attempts from one address in 15 minutes, or when 4 sign-ins are already running.

**Note:** Contacts the sign-in provider and ends the session the request came with.

### `POST /auth/logout`

Ends the current session.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Profile` | header | string | No | The `user.id` you expect to be signed in as. When it differs, the request is refused with 409. |

**Returns:** `ok`: true. When the database has not confirmed it yet, also `saved`: false and `warning`; the session is over all the same.

**Errors:** 409 `profile_changed`. 503 `database_unavailable` when the sign-out could not be recorded at all: you are still signed in, so try again.

**Note:** Clears the session cookie. It does not end the session at the sign-in provider.

### `GET /auth/organizations`

Lists the company workspaces you belong to.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Profile` | header | string | No | The `user.id` you expect to be signed in as. When it differs, the request is refused with 409. |

**Returns:** `organizations` (each with `slug`, `name`, `organizationId`), `managementAvailable` and `canCreate`.

**Errors:** 401 when nobody is signed in; 409 `profile_changed`; 503 when organizations are not set up on this deployment.

**Note:** Contacts the sign-in provider.

### `POST /auth/organizations`

Creates a company workspace with you as its administrator. Only for someone who belongs to none.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Profile` | header | string | No | The `user.id` you expect to be signed in as. When it differs, the request is refused with 409. |
| `name` | body | string | **Yes** | 1 to 120 characters, without control characters. |
| `idempotencyKey` | body | string | **Yes** | A UUID for this attempt. Send the same one, with the same name, when you try again. |

**Returns:** 201 with `organization` (`slug`, `name`, `organizationId`).

**Errors:** 400 for an invalid name or key; 409 when you already belong to an organization, an earlier creation is unfinished, or the key was used with another name; 429 after 100 such requests in 15 minutes; 503 when creation is not set up or not finished yet: try again with the same key.

**Note:** Creates an organization at the sign-in provider. No other body field is accepted.

### `POST /auth/invitations/accept`

Accepts an emailed invitation to a company workspace, with a personal session of the same account.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `Authorization` | header | string | **Yes** | `Bearer` and an access token of the sign-in provider with the `openid` scope, from an interactive GitHub, Apple or enterprise sign-in. |
| `X-Threatlint-Profile` | header | string | No | The `user.id` you expect to be signed in as. When it differs, the request is refused with 409. |
| `token` | body | string | **Yes** | The token from the invitation link. |

**Returns:** `status` (`accepted`, `member` or `awaiting_approval`), and `company` for the first two. `awaiting_approval` means that an administrator has to approve the account.

**Errors:** 400 for any other body field; 401 when nobody is signed in or the identity cannot be verified; 403 for a sign-in type that is not allowed; 403 `invitation_sign_in_again` when the session is not the personal one of this account; 409 `profile_changed`; 410 when the invitation is no longer valid; 429 after 100 such requests in 15 minutes, after 100 sign-in attempts from one address in 15 minutes, or when 4 sign-ins are already running.

**Note:** Contacts the sign-in provider and can make you a member. No other body field is accepted.

### `GET /api/access/invitations`

Lists the open email invitations of your company workspace.

**Returns:** `invitations`, each with `id`, `email`, `role`, `status` (`pending` or `awaiting_approval`), `createdAt`, `expiresAt`, `invitedBy`, and `claimedBy` while an account waits for approval.

**Errors:** 403 when you are not a company administrator; 503 `invitation_store_unavailable`.

### `POST /api/access/invitations`

Emails someone an invitation to your company workspace. The link works for 7 days.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `email` | body | string | **Yes** | Exact address, at most 254 characters. |
| `role` | body | string | No | `administrator`, `analyst` or `viewer`. Default `viewer`. |

**Returns:** 201 with `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`.

**Errors:** 400 for an invalid address or role; 403 when you are not a company administrator; 409 when this address already has an open invitation or the company has 200 open ones; 429 after 20 invitation emails of the company in 24 hours, or 100 requests in 15 minutes; 503 when email, organizations or the invitation store are not available.

**Note:** Sends an email. No other body field is accepted.

### `POST /api/access/invitations/:id/resend`

Emails a pending invitation again with a new link. The earlier link stops working.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the invitation. |

**Returns:** `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`.

**Errors:** 403 when you are not a company administrator; 404 when it is not an open invitation; 409 when an account already waits for approval; 429 as for a new invitation; 503 when the email could not be sent or the invitations cannot be read or saved.

**Note:** Sends an email. When it cannot be sent, the earlier link keeps working.

### `DELETE /api/access/invitations/:id`

Withdraws an open invitation, so that its link no longer works.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the invitation. |

**Returns:** `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`.

**Errors:** 403 when you are not a company administrator; 404 when it is not an open invitation; 429 after 100 such requests in 15 minutes; 503 when the invitations cannot be read or saved.

**Note:** There is no confirm field.

### `POST /api/access/invitations/:id/approve`

Approves the account that waits for an invitation and makes it a member with the invited role.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the invitation. |
| `subject` | body | string | **Yes** | `claimedBy.subject` of the invitation, so that you decide about the account you were shown. |

**Returns:** `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`.

**Errors:** 400 when `subject` is missing or another field is sent; 403 when you are not a company administrator; 404 when it is not an open invitation; 409 when nothing waits for approval, another account waits now, or the account is already a member; 429 after 100 such requests in 15 minutes; 503 when organizations are not available, or the invitations cannot be read or saved.

**Note:** Gives the account access to the company workspace, through the sign-in provider. It also restores an account that was removed before.

### `POST /api/access/invitations/:id/decline`

Declines the account that waits for an invitation.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the invitation. |
| `subject` | body | string | **Yes** | `claimedBy.subject` of the invitation, so that you decide about the account you were shown. |

**Returns:** `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`.

**Errors:** 400 when `subject` is missing or another field is sent; 403 when you are not a company administrator; 404 when it is not an open invitation; 409 when nothing waits for approval or another account waits now; 429 after 100 such requests in 15 minutes; 503 when the invitations cannot be read or saved.

### `POST /api/access/members`

Changes the role of a current member of your company workspace, or restores one whose access is blocked.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `subject` | body | string | No | `subject` of the member in GET /api/access. Give either this or `userId`. |
| `userId` | body | string | No | `userId` of the member, a UUID. |
| `role` | body | string | **Yes** | `administrator`, `analyst` or `viewer`. |

**Returns:** The same answer as GET /api/access, after the change.

**Errors:** 400 for an unknown field or role; 403 when you are not a company administrator; 404 when the person is not a member: invite them instead; 409 when it would leave no administrator; 503 when the change is in effect but not saved yet.

**Note:** Someone who becomes a viewer has their Workbench stopped, with the reviews it was running.

### `DELETE /api/access/members/:subject`

Removes a member from your company workspace and ends their sessions.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `subject` | path | string | **Yes** | `subject` of the member in GET /api/access, URL-encoded. |

**Returns:** The same answer as GET /api/access, after the change. When you remove yourself: `removed` and `signedOut`, both true, and `saved`: false with a `warning` when the database has not confirmed it yet.

**Errors:** 400 for a malformed subject; 403 when you are not a company administrator; 404 when the person is not a member; 409 when it would leave no administrator; 503 when the removal of someone else is in effect but not saved yet.

**Note:** Removes the membership at the sign-in provider and stops the running reviews of that person. There is no confirm field.

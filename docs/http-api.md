---
title: "HTTP API reference"
description: "Every HTTP endpoint of the Threatlint Workbench, with parameters, permissions, results and errors, and a page to try them in your browser."
toc_max_heading_level: 2
---

# HTTP API reference

:::info At a glance
- **What it's for:** Call the Workbench from your own scripts and programs.
- **Who it's for:** Developers who are comfortable with HTTP and JSON.
- **Before you start:** A local Workbench started with `npm --prefix web start`.
:::

This is the API that the Workbench page itself uses. It has no version number and can change with a release, so pin the Threatlint version you script against. For an AI assistant, or for automation that should keep working across releases, prefer the [MCP server](mcp.md): its tools describe their own inputs. For CI, use the [CLI and CI templates](ci-templates.md).

Reviews, questions and review sets that report as they run use the [WebSocket](websocket.md).

## Try it in your browser {#api-explorer}

The Workbench has an API explorer, where you can read and run every endpoint and every [MCP tool](mcp-tools.md):

1. Open the Workbench, in the browser, the desktop app or the web app.
2. Choose **Learn & videos**, then **Open API explorer** at the end of the page. Under `npm start`, always open it from the Workbench: a tab that you open by its address alone does not have the launch secret.
3. Choose **HTTP API** or **MCP tools**, then an entry.
4. Choose **Try it out**, fill in the values, and choose **Execute**. Under **HTTP API**, the page asks before it sends anything but a GET.

Requests are real. They run with your role on your own workspaces and connections, and some of them start work that costs money, post to other systems or delete data. In the examples, `confirm` and similar fields are `false`: such a request is refused until you set them to `true`. Other requests, such as a sign-out, act as soon as you send them.

The explorer runs in the Workbench, not on this site, because a Workbench refuses requests from other sites. The curl command that it shows leaves out the launch secret. Add it as described below.

For your own tools, such as a client generator, the same descriptions are OpenAPI 3.1 files: `/openapi.json` and `/mcp-openapi.json` on your Workbench.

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

The endpoints below name other errors only where they help you act. Most errors without a more specific status answer 400. The [Integrations](#integrations) and [Issue tracking](#issue-tracking) endpoints, and unexpected failures in the Workbench itself, answer 500.

<!-- Generated from web/public/openapi.json by web/scripts/http-api-reference.cjs. Do not edit below this line. -->

## Areas

| Area | Endpoints |
| --- | --- |
| [Configuration](#configuration) | 7 |
| [Preferences](#preferences) | 5 |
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
| [Integrations](#integrations) | 12 |
| [Issue tracking](#issue-tracking) | 8 |
| [Team library](#team-library) | 12 |
| [Organizations](#organizations) | 8 |
| [Organization members](#organization-members) | 11 |
| [Organization decisions](#organization-decisions) | 3 |
| [Access](#access) | 1 |
| [Hosted web app](#hosted-web-app) | 15 |

## Configuration

### `GET /api/config`

Reports what this Workbench can use: which model providers already have a credential, the default Claude models, and the installed Semgrep version.

**Permission:** `read`.

Call it first to check that a script can start work.

Labels only: no credential is returned. It runs local sign-in and version checks of the installed command-line tools, so it can take a moment.

| Status | Answer |
| --- | --- |
| 200 | `desktop`, `persistent`, `build`, `providers` (provider ID to a credential source label, or null; `lmstudio` is not in it because it needs no credential), `modelPolicy` (`scan` and `general` model IDs), `semgrep` (installed version or null), `semgrepAgents`, `agentAliases` (retired agent IDs to current ones) and `servicenow` (setup references and the `instance` from the environment). |
| 400 | The Bedrock AWS region or the Microsoft Foundry resource set in the environment or in the Claude settings file is not valid. |
| 412 | The Parameter Store region, set in `THREATLINT_AWS_REGION` or the company settings, is not valid. |
| 500 | `ANTHROPIC_BASE_URL`, set in the environment or in the Claude settings file, is not valid. |

### `GET /api/setup/status`

Lists the credentials that ServiceNow AVIT reviews need and says which are configured.

**Permission:** `read`.

Use it as a preflight check.

Runs the Threatlint command-line tool. The check may contact AWS Parameter Store when your setup keeps credentials there. No secret value is returned.

| Status | Answer |
| --- | --- |
| 200 | `items`: an array of `name`, `configured`, `source` (a label or null) and `fix` (the command or page that sets it up). The array is empty when the check gave no readable result. |
| 400 | Python, which the check needs, was not found or could not start. |

### `GET /api/semgrep/engine`

Checks which Semgrep engine this computer can run: Community Edition or Pro.

**Permission:** `read`.

Call it before a scan that depends on Pro analysis.

Contacts Semgrep to verify the login, and runs a tiny scan of made-up code when the Pro engine is installed. The first call can take a minute or more; a completed result is kept for 60 seconds. A failed check still answers 200, with `engine` null.

| Status | Answer |
| --- | --- |
| 200 | `engine` (`pro`, `oss` or null), `pro_enabled` (true or null) and `descriptor` (a sentence that explains the result). When the check completes, also `cli_version` and `pro_ready`, and `authenticated` when Semgrep is installed. |

### `GET /api/semgrep/settings`

Shows whether a Semgrep API token is saved and for which deployment.

**Permission:** `read`.

The token itself is never returned.

| Status | Answer |
| --- | --- |
| 200 | `hasToken`, `inKeyring`, `deployment` and `path` (the settings file), plus `fromEnvironment` when the token comes from the environment. `cliSource` is added when no token is readable from the environment or the file: it is the source that the command-line tool reports, or null. |

### `POST /api/semgrep/settings`

Tests a Semgrep API token and saves it for rule tuning and triage.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

Send the token itself or an AWS Parameter Store reference, not both.

Contacts Semgrep before saving, and AWS when you send a reference. The token is stored encrypted. If it can see exactly one deployment, that deployment is saved too; otherwise the saved one is kept.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `token` | body | string | No | Semgrep API token, 20 to 200 characters: letters, digits and `. _ ~ + / = -`. If it is blank and no reference is sent, nothing changes and the current settings are returned. |
| `tokenParameter` | body | object | No | AWS Parameter Store reference to the token. Use it instead of `token`, not with it. Refused on the hosted web version. |
| `tokenParameter.parameter` | body | string | **Yes** | Parameter Store name or SSM parameter ARN. Limits: at most 2048 characters. |
| `tokenParameter.profile` | body | string | No | AWS profile name. |
| `tokenParameter.region` | body | string | No | AWS region. |

```json
{
  "token": "SEMGREP_TOKEN_PLACEHOLDER"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same fields as `GET /api/semgrep/settings`, without `cliSource`. |
| 400 | The token has the wrong format, Semgrep rejected it, the reference is not valid or not available here, or both a token and a reference were sent. |
| 502 | Semgrep could not be reached, or Parameter Store could not be read. |

### `GET /api/servicenow/settings`

Shows the ServiceNow connection that the Workbench and the command-line tool share.

**Permission:** `read`.

The client secret is never returned.

| Status | Answer |
| --- | --- |
| 200 | `instance`, `clientId`, `hasSecret` and `path` (the settings file), plus `fromEnvironment` when the secret comes from the environment. |

### `POST /api/servicenow/settings`

Tests a ServiceNow OAuth client and saves it, or removes the saved connection.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

The instance URL, client ID and secret must all be available together.

An empty body deletes the saved connection, with no confirmation. It answers 400 instead when the client secret is set in the environment and no instance is. Otherwise it requests an OAuth token from the instance before saving. The secret is stored encrypted; one that comes from the environment is used but not saved.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `instance` | body | string | No | HTTPS URL of the instance without a path. Hosts under `.service-now.com` and `.servicenowservices.com` are accepted. Other domains must be allowed in the `THREATLINT_SNOW_ALLOWED_HOSTS` environment variable. |
| `clientId` | body | string | No | OAuth client ID, at most 500 characters. Limits: at most 500 characters. |
| `clientSecret` | body | string | No | OAuth client secret, at most 2000 characters. Leave it out to keep the saved secret, which works only for the instance it was saved for. Limits: at most 2000 characters. |
| `clientSecretParameter` | body | object | No | AWS Parameter Store reference to the client secret. Use it instead of `clientSecret`, not with it. Refused on the hosted web version. |
| `clientSecretParameter.parameter` | body | string | **Yes** | Parameter Store name or SSM parameter ARN. Limits: at most 2048 characters. |
| `clientSecretParameter.profile` | body | string | No | AWS profile name. |
| `clientSecretParameter.region` | body | string | No | AWS region. |

```json
{
  "instance": "https://YOUR_INSTANCE.service-now.com",
  "clientId": "CLIENT_ID",
  "clientSecret": "CLIENT_SECRET"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same fields as `GET /api/servicenow/settings`. |
| 400 | A value is missing or invalid, both a secret and a reference were sent, the secret is needed again for a new instance, or ServiceNow did not accept the client. |
| 502 | ServiceNow could not be reached, or Parameter Store could not be read. |

## Preferences

### `GET /api/model-preferences`

Reads the saved model choices: the provider, and a model and effort level for each provider.

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | `preferences`, or null inside it when nothing was saved. It holds `provider`, `models`, `codexDaybreak`, `bedrockRegion` and `lmstudioUrl`, plus `efforts`, `foundryResource` and `organizationChoices` when set. |
| 500 | The saved file cannot be read or is not valid. The file is left as it is. |

### `PUT /api/model-preferences`

Saves the model choices.

**Permission:** `read`.

It replaces all of them, so read the current ones first and send the full set back.

Never send keys here: there is no field for them, and unknown fields are refused.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `provider` | body | string | **Yes** | The model provider to use. Values: `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex`, `lmstudio`. |
| `models` | body | object | **Yes** | Provider ID to model ID. Each model ID has at most 200 characters. |
| `models.claude` | body | string | No | Limits: at most 200 characters. |
| `models.claude-code` | body | string | No | Limits: at most 200 characters. |
| `models.bedrock` | body | string | No | Limits: at most 200 characters. |
| `models.foundry-claude` | body | string | No | Limits: at most 200 characters. |
| `models.daybreak` | body | string | No | Limits: at most 200 characters. |
| `models.daybreak-bedrock` | body | string | No | Limits: at most 200 characters. |
| `models.openai` | body | string | No | Limits: at most 200 characters. |
| `models.gemini` | body | string | No | Limits: at most 200 characters. |
| `models.grok` | body | string | No | Limits: at most 200 characters. |
| `models.bedrock-models` | body | string | No | Limits: at most 200 characters. |
| `models.foundry` | body | string | No | Limits: at most 200 characters. |
| `models.copilot` | body | string | No | Limits: at most 200 characters. |
| `models.codex` | body | string | No | Limits: at most 200 characters. |
| `models.lmstudio` | body | string | No | Limits: at most 200 characters. |
| `efforts` | body | object | No | Provider ID to effort level. An empty value means the default. |
| `efforts.claude` | body | string | No | Values: ``, `low`, `medium`, `high`, `xhigh`, `max`. |
| `efforts.claude-code` | body | string | No | Values: ``, `low`, `medium`, `high`, `xhigh`, `max`. |
| `efforts.bedrock` | body | string | No | Values: ``, `low`, `medium`, `high`, `xhigh`, `max`. |
| `efforts.foundry-claude` | body | string | No | Values: ``, `low`, `medium`, `high`, `xhigh`, `max`. |
| `efforts.daybreak` | body | string | No | Values: ``, `low`, `medium`, `high`, `xhigh`. |
| `efforts.daybreak-bedrock` | body | string | No | Values: ``, `low`, `medium`, `high`, `xhigh`. |
| `efforts.openai` | body | string | No | Values: ``, `low`, `medium`, `high`, `xhigh`. |
| `efforts.gemini` | body | string | No | Values: ``, `low`, `medium`, `high`. |
| `efforts.grok` | body | string | No | Values: ``, `low`, `medium`, `high`, `xhigh`. |
| `efforts.bedrock-models` | body | string | No | Values: ``, `low`, `medium`, `high`. |
| `efforts.foundry` | body | string | No | Values: ``, `low`, `medium`, `high`. |
| `efforts.copilot` | body | string | No | Values: ``, `low`, `medium`, `high`. |
| `efforts.codex` | body | string | No | Values: ``, `low`, `medium`, `high`, `xhigh`. |
| `efforts.lmstudio` | body | string | No | Values: ``, `low`, `medium`, `high`. |
| `codexDaybreak` | body | boolean | No | Whether Codex uses the Daybreak model. Default false. Default: `false`. |
| `bedrockRegion` | body | string | No | AWS region such as `us-east-1`. At most 64 characters; empty for none. Limits: at most 64 characters. |
| `foundryResource` | body | string | No | Microsoft Foundry resource name, not a URL. At most 64 characters; empty for none. Limits: at most 64 characters. |
| `lmstudioUrl` | body | string | No | Model server URL without credentials, query or fragment, at most 2048 characters. Servers on other computers must use HTTPS. Default: `http://localhost:1234/v1`. Limits: at most 2048 characters. |
| `remoteAuthorizations` | body | any | No | Obsolete. Accepted and ignored. |
| `organizationChoices` | body | object | No | Organization ID to whether reviews there use its model (`organization`) or your own (`own`). At most 200. Without an entry, the page uses your own model when you have saved one, else the organization's. Each save replaces all entries. |

```json
{
  "provider": "PROVIDER",
  "models": {}
}
```

| Status | Answer |
| --- | --- |
| 200 | `preferences`: the saved values. |
| 400 | An unknown field or an invalid value. |
| 500 | The existing file is damaged, or the new one could not be written; the earlier choices are kept. |

### `GET /api/organization-model`

Reads the model of the open organization and whether it can run.

**Permission:** `read`.

Every member can read it. It holds no key.

Reviews and conversations use this model when you send `organization` as the `provider`.

| Status | Answer |
| --- | --- |
| 200 | `organization` (null while none is open), `model` (null when none is chosen), `problem` (null when there is none) and `supported`. |
| 409 | `paused`: GitHub does not confirm now that you are a member. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `GET /api/ui-preferences`

Reads the saved display mode of the Workbench.

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | `preferences`: an object with `experience`, or null when nothing was saved. |
| 500 | The saved file cannot be read or is not valid. The file is left as it is. |

### `PUT /api/ui-preferences`

Saves the display mode of the Workbench.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `experience` | body | string | **Yes** | The display mode. No other field is accepted. Values: `guided`, `advanced`. |

```json
{
  "experience": "guided"
}
```

| Status | Answer |
| --- | --- |
| 200 | `preferences`: the saved value. |
| 400 | The body is anything other than a valid `experience`. |
| 500 | The existing file is damaged, or the new one could not be written. |

## Specialists and skills

### `GET /api/agents`

Lists every security review specialist.

**Permission:** `read`.

Use it to find the agent ID to run or to look up in a report.

| Status | Answer |
| --- | --- |
| 200 | An array. Each item has `id`, `name`, `label`, `category`, `initials`, `description`, `deliverable`, `contract`, `inputHint` and `skills` (each with `id`, `name` and `description`), plus the display fields `color` and `emoji`. |

### `GET /api/skills`

Lists the reusable workflows that the specialists follow, with their full text.

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | An array. Each item has `id`, `name`, `description`, `body` (Markdown) and `agents` (the IDs of the specialists that use it). |

## Examples and help

### `GET /api/examples/fp-review`

Returns a built-in sample Finding Review report.

**Permission:** `read`.

Use it to develop against the report format without running a review.

| Status | Answer |
| --- | --- |
| 200 | `markdown`, `summary`, `findings`, `noMaterial`, `quality` and `example` (always true). |

### `GET /api/examples/runtime`

Returns a built-in sample runtime scan with made-up data.

**Permission:** `read`.

Use it to develop against the scan format without scanning anything.

| Status | Answer |
| --- | --- |
| 200 | `id`, `status`, `target`, `startedAt`, `finishedAt`, `requests`, `findings`, `nodes`, `edges`, `events` and `coverage`. |

### `GET /api/help`

Returns the in-app help: short guides, tooltips and the list of videos.

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | `topics` (each with `id`, `title`, `minutes` and `steps`), `tooltips` (key to text) and `videos` (each with `id`, `title`, `file`, `poster`, `topic` and `available`). |

## Models

### `POST /api/models`

Lists the models that a provider offers for your credential.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Call it to find a valid model ID, or to test a key before you use it.

Most providers are contacted live with your credential. `claude-code`, `daybreak` and `daybreak-bedrock` answer a fixed list; `codex`, `bedrock`, `foundry` and `foundry-claude` answer an empty one. For `copilot`, the GitHub CLI sign-in is read again.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `provider` | body | string | **Yes** | The provider whose models to list. Values: `claude`, `claude-code`, `bedrock`, `foundry-claude`, `daybreak`, `daybreak-bedrock`, `openai`, `gemini`, `grok`, `bedrock-models`, `foundry`, `copilot`, `codex`, `lmstudio`. |
| `key` | body | string | No | A key or token to use for this request only, at most 4096 characters. Without it, the credential configured on the computer is used. For `claude-code`, send the token that `claude setup-token` prints; an Anthropic API key is refused. Ignored for `codex` and `lmstudio`. Limits: at most 4096 characters. |
| `bedrockRegion` | body | string | No | AWS region for `bedrock`, `bedrock-models` and `daybreak-bedrock`. Default: the region configured on the computer, or `us-east-1`. `daybreak-bedrock` always uses `us-east-2` and refuses any other. |
| `foundryResource` | body | string | No | Microsoft Foundry resource name, for `foundry` and `foundry-claude`. Default: the resource configured in the environment. |
| `baseUrl` | body | string | No | Model server URL, for `lmstudio`. Servers on other computers must use HTTPS. Default: `http://localhost:1234/v1`. |

```json
{
  "provider": "claude"
}
```

| Status | Answer |
| --- | --- |
| 200 | `models`: at most 2000 objects with `id` and `name`, or plain ID strings for `lmstudio`. Except for `lmstudio`, also `source` (where the credential came from); some providers add `transport`, `region`, `resource` or `manual` (true when you must type the model or deployment name yourself). |
| 400 | Unknown provider or invalid input. |
| 401 | No credential, or the provider command-line tool is not installed or signed in. |
| 500 | `baseUrl`, or the configured `ANTHROPIC_BASE_URL`, is not valid. |
| 502 | The provider refused or could not be reached. |
| 503 | The `lmstudio` server did not answer. |

### `GET /api/lmstudio/models`

Lists the models of an LM Studio or other OpenAI-compatible server.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Use it to check that the local model server is running.

Contacts the model server. Same result as `POST /api/models` with `provider` set to `lmstudio`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `baseUrl` | query | string | No | Default `http://localhost:1234/v1`. No credentials, query or fragment; servers on other computers must use HTTPS. Default: `http://localhost:1234/v1`. |

| Status | Answer |
| --- | --- |
| 200 | `models`: an array of model ID strings. |
| 500 | `baseUrl` is not valid. |
| 503 | The server did not answer within 5 seconds or returned an error. |

## Codex sign-in

### `GET /api/codex/login`

Shows the progress of a Codex sign-in started here.

**Permission:** `read`.

Poll it after `POST /api/codex/login`.

`idle` means that no sign-in was started here. It does not mean that Codex is signed out.

| Status | Answer |
| --- | --- |
| 200 | `state` (`idle`, `starting`, `awaiting_sign_in`, `verifying`, `ready`, `failed` or `cancelled`) and `message`. While waiting for you it adds `verificationUrl` and `userCode`; after a failure `reason`; when signed in `source`. |

### `POST /api/codex/login`

Starts signing the Codex command-line tool in with a one-time code.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

A person must open the address and enter the code.

Signs out any current Codex login first. Contacts OpenAI through the Codex tool. The code expires in 15 minutes.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `replace` | body | boolean | No | Must be true to continue when Codex is already signed in, or when that could not be checked: the current login is then signed out. Default false. Default: `false`. |

```json
{
  "replace": false
}
```

| Status | Answer |
| --- | --- |
| 200 | The same fields as `GET /api/codex/login`, usually with `state` set to `starting`. Poll that route for the address and code. |
| 409 | A sign-in, a review or another background job is running, or `codex_signed_in`: Codex is already signed in, or that could not be checked, and `replace` is not true. |
| 412 | Codex is not installed. |
| 429 | Five sign-ins were already started within 15 minutes. |

### `DELETE /api/codex/login`

Cancels a Codex sign-in that is in progress.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

The earlier Codex login is not restored: starting a sign-in already signed it out. When nothing is running, it only returns the current state.

| Status | Answer |
| --- | --- |
| 200 | The same fields as `GET /api/codex/login`. |

## AWS sign-in

### `GET /api/aws/login`

Shows the progress of an AWS sign-in started here.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

The sign-in lets settings forms read secrets from Parameter Store.

| Status | Answer |
| --- | --- |
| 200 | `available`, `profile`, `managed` (true when a company setup is used), `signedIn` (true only after a company sign-in), `state` (`idle`, `starting`, `awaiting_sign_in`, `ready`, `failed` or `cancelled`) and `message`. While waiting it adds `verificationUrl`, and `browser` when known. On the hosted web version, only `available` set to false. |

### `POST /api/aws/login`

Starts an AWS SSO sign-in, normally in a private browser window on the computer that runs the Workbench.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

A person must approve it.

Contacts AWS and times out after 10 minutes. When a company setup exists and `startUrl` is not sent, the company sign-in is used and the other fields are ignored. Only the desktop app opens the browser for a company sign-in; with `npm start`, open the `verificationUrl` yourself.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `profile` | body | string | No | AWS profile name. Default: the configured profile, or `appsec`. |
| `browser` | body | string | No | The browser for the private window. Empty means `auto`. Values: ``, `auto`, `chrome`, `edge`, `safari`. Default: `auto`. |
| `startUrl` | body | string | No | AWS access portal URL, such as `https://example.awsapps.com/start`. Send it to use a profile of your own instead of the company setup. Limits: at most 2048 characters. |
| `ssoRegion` | body | string | No | Region of the SSO portal. Limits: at most 2048 characters. |
| `accountId` | body | string | No | AWS account ID, 12 digits. |
| `role` | body | string | No | Role name. |

```json
{
  "browser": "auto"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same fields as `GET /api/aws/login`, usually with `state` set to `starting`. Poll that route for the result. |
| 400 | An invalid value, or Python, which a sign-in without a company setup needs, was not found. |
| 403 | Not available on the hosted web version. |
| 409 | Another AWS sign-in is running. |

### `DELETE /api/aws/login`

Cancels an AWS sign-in that is in progress.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

It does not sign out: a company sign-in that is already complete stays active until it expires.

| Status | Answer |
| --- | --- |
| 200 | The same fields as `GET /api/aws/login`, with `state` set to `cancelled`, also when no sign-in was running. On the hosted web version, only `available` set to false. |

### `GET /api/aws/profiles`

Lists the AWS profiles and browsers on this computer that a sign-in can use.

**Permission:** `manageSettings`.

| Status | Answer |
| --- | --- |
| 200 | `available`, `profile` (the default), `cliAvailable`, `profiles` and `browsers`. With a company setup it adds `managed` and `signedIn`, and both lists are empty. On the hosted web version, only `available` set to false. |

### `POST /api/aws/setup`

Saves the setup code that an administrator gives out.

**Permission:** `manageSettings`.

It names the company sign-in portal and Parameter Store references, and never holds a secret.

Changes this user's company settings and ends any company AWS session. Settings that the code does not name are kept.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `code` | body | string | **Yes** | The setup code, or the full `threatlint://setup?c=` link. It must include the sign-in portal and its region. |

```json
{
  "code": "SETUP_CODE"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same fields as `GET /api/aws/login`. |
| 400 | The code is not valid. |
| 403 | Not available on the hosted web version. |
| 409 | An AWS sign-in is running. |

## Workspaces

### `GET /api/fs/browse`

Lists the folders inside a folder on the computer that runs the Workbench.

**Permission:** `read`.

Use it to find a repository to open.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `path` | query | string | No | Folder to list; `~` means the home folder. Default: the home folder. Default: `~`. |

| Status | Answer |
| --- | --- |
| 200 | `path` (the resolved folder), `parent` (null at the top) and `entries` (each with `name` and `isRepo`), Git repositories first. Files are not listed. |
| 400 | The folder does not exist, cannot be read or is not a folder. |

### `GET /api/sessions`

Lists the open workspaces, most recently changed first.

**Permission:** `read`.

A workspace is one repository folder and its reports; its ID is the `sessionId` that other routes take.

Only workspaces of the organization that is open now are listed.

| Status | Answer |
| --- | --- |
| 200 | An array. Each item has `id`, `repoPath`, `reportCount`, `provenance` (where a checkout came from, or null), `createdAt` and `updatedAt` (milliseconds; `updatedAt` moves when a report is saved or deleted). |

### `POST /api/session/local`

Opens a folder on the computer that runs the Workbench as a workspace.

**Permission:** `review`.

Call it before a review or scan of local code.

Safe to repeat: the same folder returns its existing workspace. The folder is not changed.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `repoPath` | body | string | **Yes** | Path of the folder to open; `~` means the home folder. |

```json
{
  "repoPath": "/absolute/path/to/repository"
}
```

| Status | Answer |
| --- | --- |
| 200 | `sessionId` and `repoPath` (the resolved path). |
| 400 | The path is missing, does not exist or is a file. |

### `POST /api/session/clone`

Clones a Git repository over HTTPS and opens it as a workspace.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

It answers when the clone is complete.

Contacts the Git server and uses the Git credentials set up on the computer, except on the hosted web version. Only the latest 20 commits are fetched, and a clone stops after 5 minutes. Each call makes a new workspace.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `url` | body | string | **Yes** | HTTPS URL of the Git repository, without a user name or password in it. |
| `branch` | body | string | No | Branch to clone. At most 200 characters: letters, digits and `_ . / -`, not starting with `-`. Default: the default branch of the repository. Limits: at most 200 characters. |

```json
{
  "url": "https://example.com/repository.git"
}
```

| Status | Answer |
| --- | --- |
| 200 | `sessionId` and `repoPath`. |
| 400 | An invalid URL or branch, the clone failed, or `SCM_PRIVATE_HOST`: the hosted web version does not allow a server on a private network. |
| 503 | There is no usable local storage for the clone. |

### `GET /api/session/{id}`

Reads one workspace.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Workspace ID. |

| Status | Answer |
| --- | --- |
| 200 | `id`, `repoPath`, `reportCount` and `provenance` (where a checkout came from, or null). |
| 404 | No such workspace in the organization that is open now. |

## Workspace reports

### `GET /api/session/{id}/reports`

Lists the saved reports of a workspace, newest first, with their findings and download links.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Workspace ID. |

| Status | Answer |
| --- | --- |
| 200 | An array. Each item has `id`, `agentId`, `label`, `title`, `source`, `sessionId`, `timestamp`, `summary`, `findings`, `noMaterial`, `quality`, `conversionNote`, `hasPdf`, `hasDocx`, `mdUrl`, `pdfUrl`, `docxUrl` and `previewUrl`. A working copy of another member's report adds `copyOf` (`report`, `version`, `title`, `owner` and `superseded`). |
| 404 | No such workspace. |

### `DELETE /api/session/{id}/reports/{reportId}`

Deletes one saved report from a workspace.

**Permission:** `review`.

Permanent, with no confirmation: the Markdown, PDF and Word files are deleted from this computer. A copy that was already shared in the team library stays there: delete that one with `DELETE /api/library/reports/:id`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Workspace ID. |
| `reportId` | path | string | **Yes** | The `id` of the report. |

| Status | Answer |
| --- | --- |
| 200 | `id` of the deleted report. |
| 404 | No such workspace or report. |
| 500 | The report could not be deleted; it is kept. |

### `GET /api/report/{sessionId}/{agentId}/{ts}/{fmt}`

Reads a report as structured JSON, or downloads it as a file.

**Permission:** `read`.

The report list gives ready-made links.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | path | string | **Yes** | Workspace ID. |
| `agentId` | path | string | **Yes** | Specialist ID. Retired IDs also work. |
| `ts` | path | string | **Yes** | The `timestamp` of the report. |
| `fmt` | path | string | **Yes** | `json`, `md`, `pdf` or `docx`. Values: `json`, `md`, `pdf`, `docx`. |

| Status | Answer |
| --- | --- |
| 200 | For `json`: `markdown`, `summary`, `findings`, `noMaterial` and `quality`, plus the fields of `GET /api/session/:id/reports`. For the others, the file as a download. |
| 404 | No such report, its file is gone, or it has no version in that format. |

### `GET /api/report/{sessionId}/{agentId}/{ts}/onepager`

Makes a one-page PDF summary of a report, for a ticket or a hand-off.

**Permission:** `read`.

Depending on the specialist, it covers the whole review or one finding.

The PDF is made on each request by the Threatlint command-line tool and is not saved.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | path | string | **Yes** | Workspace ID. |
| `agentId` | path | string | **Yes** | Specialist ID. Retired IDs also work. |
| `ts` | path | string | **Yes** | The `timestamp` of the report. |
| `finding` | query | string | No | Finding ID such as `CR-001`, at most 40 characters. Without it, threat models, architecture reviews and most specialist reviews get a page for the whole review; any other report gets a page for its main finding. Not allowed for threat models and architecture reviews. Limits: at most 40 characters. |

| Status | Answer |
| --- | --- |
| 200 | A PDF download (`application/pdf`). |
| 400 | `finding` is not a valid ID or is not allowed for this report, or Python, which makes the PDF, was not found or could not start. |
| 404 | The report or finding does not exist, the report file is gone, or there is no finding to export. |
| 409 | `one_pager_no_findings`: the report has nothing to summarize. `one_pager_markdown_unavailable`: its Markdown file is gone. |
| 500 | The PDF could not be made. |

### `GET /api/working-copies/{report}`

Says which version of a shared report the team library has now.

**Permission:** `read`.

Use it to check whether your working copy is out of date.

Contacts the team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `report` | path | string | **Yes** | Report ID in the team library. Limits: at most 128 characters. |

| Status | Answer |
| --- | --- |
| 200 | `organization` (`id` and `name`) and `version`, which is null when the report is no longer in the library. |
| 403 | `not_member`: you lost access to the organization. |
| 404 | There is no team library here, the ID is not valid, or the sign-in ended during the request. |
| 409 | `organization_changed`: no organization is open, or another one was opened meanwhile. |
| 503 | `library_unavailable`: the library cannot be reached. |

### `POST /api/working-copies/{report}`

Saves a copy of another member's report in a workspace of its own, so that you can triage it or ask about it.

**Permission:** `review`.

If you already have a copy of the current version, that copy is returned.

Contacts the team library and writes files on this computer. The new workspace has no source code in it.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `report` | path | string | **Yes** | Report ID in the team library. Limits: at most 128 characters. |
| `organization` | query | string | **Yes** | ID of the organization that is open now. |

| Status | Answer |
| --- | --- |
| 200 | `organization` (`id` and `name`), `previewUrl`, `sessionId`, `version` and `isNew`. For your own report that is already on this computer, `version` is null and `isNew` is false. |
| 400 | The copy could not be saved on this computer. |
| 403 | `not_member`: you lost access to the organization. |
| 404 | There is no team library here, the ID is not valid, the report or its text is not in the library, or the sign-in ended during the request. |
| 409 | `organization_changed`: `organization` is missing or is not the open one. `paused`: GitHub does not confirm now that you are a member. `suspended`: the organization is suspended. `not_supported`: the report needs a newer Threatlint. |
| 503 | `library_unavailable`: the library cannot be reached. |

## Conversations

### `GET /api/conversations`

Lists saved conversations with the assistant, most recent first.

**Permission:** `read`.

No HTTP route asks a question: use the MCP tool `ask_question`, or the Workbench page. At most 200 conversations are kept for each organization, and the oldest is dropped first.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | query | string | No | Only conversations about this workspace. |

| Status | Answer |
| --- | --- |
| 200 | An array. Each item has `id`, `sessionId`, `title`, `context`, `createdAt`, `updatedAt` and `messageCount`. |

### `GET /api/conversations/{id}`

Reads one conversation with all its messages.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Conversation ID. |

| Status | Answer |
| --- | --- |
| 200 | The fields of `GET /api/conversations`, plus `messages` (each with `role`, `content` and `at`). |
| 404 | No such conversation. |

### `DELETE /api/conversations/{id}`

Deletes one conversation.

**Permission:** `read`.

Permanent, with no confirmation.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Conversation ID. |

| Status | Answer |
| --- | --- |
| 204 | 204 with no content. |
| 404 | No such conversation. The body is empty. |

## Design inputs

### `POST /api/design-inputs`

Uploads design documents, diagrams, API specifications or images for a review to use as evidence.

**Permission:** `review`.

Pass the returned ID as `designInputsId` when you start the review.

Kept in memory only, for 4 hours or until the Workbench stops; beyond 50 uploads the oldest is dropped. Text is cut at 60,000 characters for each file and 200,000 in total. Nothing is sent to a model until you start a review.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `files` | body | array of object | **Yes** | 1 to 20 files, at most 10 MB for each and 25 MB in total. At most 8 images (PNG, JPEG, GIF or WebP) of 5 MB each. Limits: at most 20 entries. |
| `files[].name` | body | string | No | File name, whose ending tells the type. Folders are dropped and unusual characters become `_`; the names must then be different. Default `design-input`. |
| `files[].content` | body | string | **Yes** | The file in base64, at most 10 MB decoded. |

```json
{
  "files": [
    {
      "name": "architecture.md",
      "content": "IyBBcmNoaXRlY3R1cmUK"
    }
  ]
}
```

| Status | Answer |
| --- | --- |
| 201 | 201. `id`, `expiresAt` (milliseconds) and `files`: what was read from each, with `name`, `sha256`, `kind` and `bytes`, plus `chars` and `truncated` (the number of characters left out) for text, or `image` set to true. |
| 400 | A file is empty, a duplicate, not valid base64 or of an unsupported type, there are too many files or images, or an image is over 5 MB. |
| 413 | A file is over 10 MB, or the upload is over 25 MB. |

### `DELETE /api/design-inputs/{id}`

Removes uploaded design inputs before they expire.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | The ID that the upload returned. |

| Status | Answer |
| --- | --- |
| 204 | 204 with no content, also when the ID is unknown or has expired. |

## Launch access

### `POST /api/launch`

Exchanges the one-time token of a launch link for the secret that every other API request needs.

**Permission:** `read`.

The Workbench page does this itself; a script normally reads the `launch-secret` file instead.

The token works once, within 10 minutes. The secret changes at every start; treat it like a password. The answer opens this Workbench to whoever sees it: do not share it or a picture of it.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Launch-Token` | header | string | **Yes** | The value after `#launch=` in the launch link. Limits: at most 256 characters. |

| Status | Answer |
| --- | --- |
| 200 | `secret`. Send it as the `X-Threatlint-Launch` header on later requests. |
| 403 | `launch_token_used`: the token was already used or has expired. |
| 404 | The request carries the launch secret, but this Workbench was not started with `npm start`, so it gives no launch links. |

### `POST /api/launch/link`

Makes a new one-time launch link, to open the Workbench in another browser tab.

**Permission:** `read`.

At most 10 unused links are kept; a newer one replaces the oldest. The answer opens this Workbench to whoever sees it: do not share it or a picture of it.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Launch` | header | string | No | The launch secret. Send this or a proof. Limits: at most 256 characters. |
| `X-Threatlint-Launch-Proof` | header | string | No | `<challenge>.<proof>`, for a program that must not reveal the secret to whatever listens on the port. The challenge is 32 random bytes in base64url. The proof is the base64url HMAC-SHA256, keyed with the secret, of `threatlint-launch-link:<port>:<challenge>`. |

| Status | Answer |
| --- | --- |
| 200 | `link`: a local URL that works once, within 10 minutes. |
| 404 | The secret is valid, but this Workbench was not started with `npm start`. |

## MCP endpoint

### `GET /api/mcp`

Not a way to use MCP: this endpoint offers no event stream.

**Permission:** `read`.

ThreatLint's own stdio server uses it to check that the right app is listening.

Use `POST /api/mcp` for every MCP request.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Mcp-Challenge` | header | string | No | 32 random bytes in base64url. Answered only while the app accepts calls from a stdio MCP server. |

| Status | Answer |
| --- | --- |
| 405 | 405 with a JSON-RPC error and `Allow: POST`. With a valid challenge, 200 with `proof`. |

### `POST /api/mcp`

The Model Context Protocol endpoint, over stateless Streamable HTTP.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Point an MCP client here to use ThreatLint's tools, resources and prompts from outside the app.

The header `Accept` must include both `application/json` and `text/event-stream`. What a call does depends on the tool: some contact external services, change data or need `confirm`. Your role in the open organization is checked for each tool. A tool result can be at most 2 MiB.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `Mcp-Session-Id` | header | string | No | Send back the value that `initialize` returned. It only tells clients apart, so that a new decision about a finding is based on the one your client last read; no session is kept. Limits: at most 128 characters. |
| `MCP-Protocol-Version` | header | string | No | The protocol version agreed at `initialize`. An unsupported version is refused. Values: `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`, `2024-10-07`. |
| `jsonrpc` | body | `2.0` | **Yes** | Always `2.0`. |
| `id` | body | string or integer | No | Your ID for the request; the answer repeats it. Leave it out only for a notification. |
| `method` | body | string | No | The MCP method, such as `initialize`, `tools/list` or `tools/call`. Every request and notification needs it. |
| `params` | body | object | No | The parameters of the method. For `tools/call`: `name` and `arguments`. |

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/list"
}
```

| Status | Answer |
| --- | --- |
| 200 | A JSON-RPC response as JSON. The result of a tool is in `result.structuredContent.result`, and the same value is JSON text in `result.content`. 202 with no content when the message is only a notification. The answer to `initialize` carries an `Mcp-Session-Id` header. A tool that failed also answers 200, with `result.isError` set to true. |
| 400 | Not a valid JSON-RPC message, more than 100 messages in a batch, or an unsupported protocol version. |
| 406 | The `Accept` header does not include both `application/json` and `text/event-stream`. |
| 413 | The request is over 36 MB. |
| 415 | The content type is not `application/json`. |
| 429 | Eight MCP requests are already running. |
| 500 | The request could not complete. |

### `DELETE /api/mcp`

Not supported: the endpoint is stateless, so there is no session to end.

**Permission:** `review`.

| Status | Answer |
| --- | --- |
| 405 | Always 405 with a JSON-RPC error and `Allow: POST`. |

## Source control

### `GET /api/scm/providers`

Lists the source providers ThreatLint can connect to, with the token permissions each needs and the limits that apply.

**Permission:** `read`.

Read it before building a connection request.

| Status | Answer |
| --- | --- |
| 200 | `providers` (keyed by provider id, with `tokenPermissions` and flags such as `organizationRequired` or `baseUrlRequired`), `pageSize`, `maxPage`, `maxRepositories`, timeouts and size limits, `customHosts`, `readOnly`. |

### `GET /api/scm/connections`

Lists connected source accounts and first tries to connect any saved ones (GitHub App, Azure DevOps, Bitbucket and GitLab).

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Call it to get the connection ids the other source routes need.

May contact the source providers to connect or renew saved accounts. A saved account that failed is retried at most once a minute. While an organization is open in the Workbench, accounts saved on this computer are not connected or listed.

| Status | Answer |
| --- | --- |
| 200 | An array of `id`, `provider`, `label`, `account`, `host` and `connected`. A saved account that could not connect has `connected: false` and a `reason`; its id cannot be used for repository calls. Tokens are never returned. |

### `POST /api/scm/connections`

Connects a source account with a token for this Workbench run.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

The token is checked against the provider and kept in memory only.

Contacts the source provider. All provider API calls are read-only.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `provider` | body | string | **Yes** | The source provider. Values: `github`, `azure-devops`, `bitbucket`, `bitbucket-server`, `gitlab`, `github-enterprise-cloud`, `github-enterprise-server`. |
| `token` | body | string | **Yes** | Access token: 8 to 4096 printable characters without spaces; up to 8192 with `tokenType` `bearer`. Limits: at least 8 characters, at most 8192 characters. |
| `tokenType` | body | string | No | `installation` for a GitHub App installation token, or `bearer` for a Microsoft Entra token with `azure-devops`. Leave it out for other tokens. Values: `installation`, `bearer`. |
| `organization` | body | string | No | Required for `azure-devops` (organization) and `bitbucket` (workspace). Optional owner filter for GitHub and group path for `gitlab`. Not accepted for `bitbucket-server`. Limits: at most 255 characters. |
| `email` | body | string | No | Only for `bitbucket`: the Atlassian account email that goes with an API token. Leave it out for an access token. Limits: at most 254 characters. |
| `baseUrl` | body | string | No | HTTPS server URL. Required for `github-enterprise-cloud` (a `ghe.com` address), `github-enterprise-server` and `bitbucket-server`; optional for `gitlab` (default gitlab.com); not accepted for the others. |

```json
{
  "provider": "github",
  "token": "SOURCE_TOKEN"
}
```

| Status | Answer |
| --- | --- |
| 201 | 201 with `id`, `provider`, `label`, `account` and `host`. |
| 400 | Unknown body fields or invalid values, such as `SCM_INVALID_INPUT`, `SCM_INVALID_PROVIDER`, `SCM_INVALID_TOKEN`, `SCM_INVALID_ORGANIZATION`, `SCM_INVALID_EMAIL` or `SCM_INVALID_HOST`, or `SCM_PRIVATE_HOST`: the server is on a private network that this deployment does not allow. |
| 401 | `SCM_AUTHORIZATION_FAILED`: the provider does not accept the token. |
| 403 | `SCM_AUTHORIZATION_FAILED`: the provider refuses access with this token. |
| 429 | `SCM_LIMIT`: 16 connections are already open. |
| 502 | The provider failed or gave an unsupported answer. |
| 504 | `SCM_TIMEOUT`: the provider did not answer in time. |

### `POST /api/scm/reconnect`

Requests a fresh token for the saved GitHub App and reconnects it.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Use it after its settings or permissions changed.

Contacts GitHub.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `provider` | body | string | **Yes** | The saved account to reconnect. Only `github` is accepted. Values: `github`. |

```json
{
  "provider": "github"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same array as `GET /api/scm/connections`. Check the `connected` field, because a failed reconnect still answers 200. |
| 400 | Any other provider. |

### `DELETE /api/scm/connections/{id}`

Disconnects a source account and forgets its token.

**Permission:** `review`.

Workspaces already checked out from it stay.

Does not delete a saved account, which can connect again the next time connections are listed.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Connection id from `GET /api/scm/connections`. |

| Status | Answer |
| --- | --- |
| 204 | 204 with no body. |
| 404 | The connection does not exist. The body is empty. |

### `GET /api/scm/connections/{id}/repositories`

Lists the repositories a connection can read, up to 100 per page.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Call it before listing branches or checking out, because those accept only repositories already listed on the connection.

Contacts the source provider.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Connection id from `GET /api/scm/connections`. |
| `search` | query | string | No | Case-insensitive text to find in the name or full name, at most 200 characters. Limits: at most 200 characters. |
| `page` | query | integer | No | 1 to 100, default 1. Default: `1`. Limits: at most 100. |

| Status | Answer |
| --- | --- |
| 200 | `repositories` (each with `id`, `name`, `fullName`, `defaultBranch`, `webUrl`), `page` and `hasMore`. |
| 400 | `SCM_INVALID_PAGE` or `SCM_INVALID_INPUT`: the page or search is not valid. `SCM_PRIVATE_HOST`: the server is on a private network that this deployment does not allow. |
| 401 | `SCM_AUTHORIZATION_FAILED`: the provider does not accept the token. |
| 403 | `SCM_AUTHORIZATION_FAILED`: the provider refuses access with this token. |
| 404 | `SCM_CONNECTION_NOT_FOUND`: the connection is gone. |
| 409 | A saved credential was replaced (`SCM_CREDENTIALS_REFRESHED` for the GitHub App) or its connection removed. List the connections again. |
| 429 | `SCM_LIMIT`: an inventory limit is reached. |
| 502 | The provider failed or gave an unsupported answer. |
| 503 | `SCM_SAVED_CREDENTIAL_UNAVAILABLE`: the saved GitHub App credential cannot be refreshed. |
| 504 | `SCM_TIMEOUT`: the provider did not answer in time. |

### `GET /api/scm/connections/{id}/branches`

Lists the branches of one repository, up to 100 per page.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Contacts the source provider. Pages already read are answered from memory.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Connection id from `GET /api/scm/connections`. |
| `repositoryId` | query | string | **Yes** | A repository `id` returned earlier by the repositories route on the same connection. Limits: at most 255 characters. |
| `page` | query | integer | No | 1 to 100, default 1. Default: `1`. Limits: at most 100. |

| Status | Answer |
| --- | --- |
| 200 | `branches` (each with `name`), `page` and `hasMore`. |
| 400 | `SCM_REPOSITORY_NOT_FOUND`: the repository was not listed on this connection first. `SCM_INVALID_PAGE`: the page is not valid. `SCM_PRIVATE_HOST`: the server is on a private network that this deployment does not allow. |
| 401 | `SCM_AUTHORIZATION_FAILED`: the provider does not accept the token. |
| 403 | `SCM_AUTHORIZATION_FAILED`: the provider refuses access with this token. |
| 404 | `SCM_CONNECTION_NOT_FOUND`: the connection is gone. |
| 409 | A saved credential was replaced (`SCM_CREDENTIALS_REFRESHED` for the GitHub App) or its connection removed. List the connections again. |
| 502 | The provider failed or gave an unsupported answer. |
| 503 | `SCM_SAVED_CREDENTIAL_UNAVAILABLE`: the saved GitHub App credential cannot be refreshed. |
| 504 | `SCM_TIMEOUT`: the provider did not answer in time. |

### `POST /api/scm/checkout`

Clones one branch of a listed repository and opens it as a workspace.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Use the returned `sessionId` to start scans and reviews.

Contacts the source provider and writes a shallow clone (latest commit only) to local disk.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connectionId` | body | string | **Yes** | Connection id from `GET /api/scm/connections`. |
| `repositoryId` | body | string | **Yes** | A repository `id` returned earlier by the repositories route on the same connection. |
| `branch` | body | string | No | Short branch name, not a tag or commit. Default: the repository's default branch. Limits: at most 255 characters. |

```json
{
  "connectionId": "CONNECTION_ID",
  "repositoryId": "REPOSITORY_ID"
}
```

| Status | Answer |
| --- | --- |
| 201 | 201 with `sessionId`, `repoPath` and `provenance` (`provider`, `repository`, `branch`, `commit`, `webUrl`). |
| 400 | `SCM_REPOSITORY_NOT_FOUND`: list the repositories of this connection first. `SCM_INVALID_BRANCH` or `SCM_BRANCH_NOT_FOUND`: the branch is not valid or not there. `SCM_PRIVATE_HOST`: the server is on a private network that is not allowed. `SCM_CHECKOUT_FAILED`: the clone failed. |
| 401 | `SCM_AUTHORIZATION_FAILED`: the provider does not accept the credential. |
| 403 | `SCM_AUTHORIZATION_FAILED`: the credential may not read the repository. |
| 404 | `SCM_CONNECTION_NOT_FOUND`: the connection is unknown or was disconnected. |
| 409 | `SCM_BRANCH_MOVED`: the branch changed during the checkout. `SCM_CREDENTIALS_REFRESHED`, or no code: the saved credential was replaced, or the connection was removed or disabled. List the connections again. |
| 429 | `SCM_LIMIT`: four checkouts are running. |
| 502 | `SCM_PROVIDER_FAILED`, `SCM_INVALID_RESPONSE`, `SCM_RESPONSE_TOO_LARGE`, `SCM_GIT_TLS_FAILED` or `SCM_GIT_NETWORK_FAILED`: the provider or the clone connection failed. |
| 503 | `SCM_GIT_NOT_FOUND`: Git is not installed. `SCM_STORAGE_UNAVAILABLE`: no local storage. `SCM_SAVED_CREDENTIAL_UNAVAILABLE`: the saved GitHub App credential could not be refreshed. |
| 504 | `SCM_TIMEOUT`: the provider or the clone took too long. |

## Security scanner

### `GET /api/security-scanner/scans`

Lists retained scans, newest first.

**Permission:** `read`.

The last 25 are kept, in memory only.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | query | string | No | Only scans of this workspace. |

| Status | Answer |
| --- | --- |
| 200 | An array of scans with the same fields as `GET /api/security-scanner/scans/:id`, findings included. |

### `POST /api/security-scanner/scans`

Starts a scan of an open workspace for code, dependency, secret and infrastructure issues.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

The built-in baseline always runs; poll the scan by id for the result.

Runs on this computer. The extra engines may download rules or vulnerability databases.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Workspace id. |
| `engines` | body | array of string | No | Extra engines to run. Default none. Values: `semgrep`, `trivy`, `mobsf`. Limits: at most 3 entries. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

```json
{
  "sessionId": "SESSION_ID",
  "engines": []
}
```

| Status | Answer |
| --- | --- |
| 202 | 202 with `id`. |
| 400 | An engine is not supported. |
| 404 | The workspace is not found. |
| 409 | The repository already has a scan, fix or review running. `no_repository`: the workspace has no source code. `organization_changed`: `organization` is missing or is not the one that is open. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended, so nothing new can start there. |
| 429 | Three scans are running. |
| 503 | The Workbench is closing. |

### `GET /api/security-scanner/scans/{id}`

Returns one scan with its findings and coverage.

**Permission:** `read`.

Poll it until `status` is no longer `running`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |

| Status | Answer |
| --- | --- |
| 200 | `id`, `sessionId`, `status`, `startedAt`, `finishedAt`, `requestedEngines`, `engines`, `findings`, `coverage`, `summary` (counts by severity) and `error` on failure. A finished scan reports `partial`, because coverage is never claimed to be complete; `failed` and `cancelled` are the other end states. |
| 404 | The scan is unknown or no longer retained. |

### `POST /api/security-scanner/scans/{id}/cancel`

Stops a running scan.

**Permission:** `review`.

It has no effect on a scan that has ended.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |

| Status | Answer |
| --- | --- |
| 200 | `ok: true`. The scan then ends with `status` `cancelled`. |
| 404 | The scan is unknown or no longer retained. |

### `POST /api/security-scanner/scans/{id}/fixes`

Proposes a one-line fix for a finding, without changing any file.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Only findings with `fixAvailable: true` have one.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |
| `findingId` | body | string | **Yes** | The `id` of a finding in this scan. Only findings with `fixAvailable: true` have a fix. |

```json
{
  "findingId": "FINDING_ID"
}
```

| Status | Answer |
| --- | --- |
| 201 | 201 with the proposal: `id` (used to apply it), `ruleId`, `path`, `line`, `before`, `after`, `description`, `canApply` and `applyUnavailableReason`. |
| 400 | The scan has not finished, the finding has no automatic fix, or the repository content changed since the scan. |
| 404 | The scan is unknown, or its workspace is no longer open. |
| 409 | The repository has a scan, fix or review running, or the workspace now points to another repository. `no_repository`: the workspace has no source code. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended. |
| 503 | The Workbench is closing. |

### `POST /api/security-scanner/fixes/{id}/apply`

Applies a proposed fix to the file in the workspace, then scans again to check that the finding is gone.

**Permission:** `review`.

If the check fails, the original file is restored.

Changes a source file in the workspace. Application tests are not run.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Proposal `id` returned by the fixes route. |
| `confirm` | body | boolean | No | Must be `true` to apply the reviewed edit, unless `policy` allows it. |
| `policy` | body | object | No | Opt-in to apply without `confirm`. |
| `policy.autoApply` | body | boolean | No | Must be `true` for the opt-in to count. |
| `policy.rules` | body | array of string | No | Rules that may be applied. The list must include the proposal's rule. Values: `TL-DEBUG-ENABLED`, `TL-PY-YAML`, `TL-TLS-VERIFY-OFF`. |
| `sessionId` | body | string | No | If sent, it must be the workspace the proposal belongs to. |

```json
{
  "confirm": false
}
```

| Status | Answer |
| --- | --- |
| 200 | `status` (`applied`), `path`, `findingId`, `validation`, `reviewRequiredBeforeMerge`, `scan` (the new scan) and `scanId`. |
| 400 | The edit is not confirmed, `canApply` is false, the repository changed since the proposal, or the check after the edit failed. The message says whether the file was restored or must be inspected. |
| 404 | The proposal is unknown or belongs to another workspace, or the workspace is no longer open. |
| 409 | The fix was already applied, the repository has a scan, fix or review running, or the workspace now points to another repository. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended. |
| 503 | The Workbench is closing. |

## Shell exposure detection

### `GET /api/detect-xshell/scans`

Lists retained reviews, newest first.

**Permission:** `read`.

The last 25 are kept, in memory only.

| Status | Answer |
| --- | --- |
| 200 | An array of reviews with the fields of the single-review route, without `results`. |

### `POST /api/detect-xshell/scans`

Starts a review of many repositories for known remote code execution exposures such as React2Shell, Log4Shell and Spring4Shell.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

ThreatLint downloads only dependency, build and version files, then the chosen model analyses them.

Contacts the source providers and sends the collected files to the chosen model provider, which may cost money. Nothing is cloned.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connections` | body | array of object | **Yes** | The sources to review, each one once. Limits: at most 16 entries. |
| `connections[].connectionId` | body | string | **Yes** | Id of a connected source, from `GET /api/scm/connections`. |
| `connections[].repositories` | body | string or array of string | No | `all`, or 1 to 1000 names: `owner/name`, `project/repository` for Azure DevOps, or the full path for GitLab. Default: `all`. |
| `connections[].branches` | body | string or array of string | No | `default`, `all`, or 1 to 20 branch names or `*` patterns, as an array or separated by commas. Default: `default`. |
| `provider` | body | string | **Yes** | Model provider that analyses the collected files. `organization` runs the model of the open organization: send no model, effort or key with it. It is refused while no organization is open. Values: `claude`, `claude-code`, `bedrock`, `bedrock-models`, `foundry-claude`, `foundry`, `openai`, `daybreak`, `daybreak-bedrock`, `gemini`, `grok`, `copilot`, `codex`, `lmstudio`, `organization`. |
| `model` | body | string | No | Model id. Most providers need one; `claude`, `claude-code`, `codex` and the Daybreak providers have a default. Limits: at most 200 characters. |
| `effort` | body | string | No | Effort level. Every provider takes `low`, `medium` and `high`. The Claude providers also take `xhigh` and `max`; `openai`, `daybreak`, `daybreak-bedrock`, `grok` and `codex` also take `xhigh`. Default: the provider's own. Values: `low`, `medium`, `high`, `xhigh`, `max`. |
| `apiKey` | body | string | No | Session credential: Anthropic API key, for `claude`. Leave it out when the server has its own. |
| `claudeCodeToken` | body | string | No | Session credential: token from `claude setup-token`, for `claude-code`. Leave it out when the server has its own. |
| `bedrockApiKey` | body | string | No | Session credential: Amazon Bedrock API key, for `bedrock`, `bedrock-models` and `daybreak-bedrock`. Leave it out when the server has its own. |
| `foundryApiKey` | body | string | No | Session credential: Microsoft Foundry resource key, for `foundry` and `foundry-claude`. Leave it out when the server has its own. |
| `openaiApiKey` | body | string | No | Session credential: OpenAI API key, for `openai` and `daybreak`. Leave it out when the server has its own. |
| `geminiApiKey` | body | string | No | Session credential: Gemini API key, for `gemini`. Leave it out when the server has its own. |
| `xaiApiKey` | body | string | No | Session credential: xAI API key, for `grok`. Leave it out when the server has its own. |
| `copilotToken` | body | string | No | Session credential: GitHub token with Copilot access, for `copilot`. Leave it out when the server has its own. |
| `bedrockRegion` | body | string | No | AWS region of the Bedrock providers. |
| `lmstudioUrl` | body | string | No | Model server URL for `lmstudio`, default `http://localhost:1234/v1`. A remote server must use HTTPS. |
| `lmstudioModel` | body | string | No | Model id for `lmstudio`. It is used before `model`. Limits: at most 200 characters. |
| `codexDaybreak` | body | boolean | No | `true` uses Daybreak Blue with `codex`. |
| `workers` | body | integer | No | Parallel downloads. Default: `4`. Limits: at most 8. |
| `maxRepositories` | body | integer | No | Most repositories to review. Default: `50`. Limits: at most 200. |
| `maxBranchesPerRepository` | body | integer | No | Most branches of each repository. Default: `5`. Limits: at most 20. |
| `maxTargets` | body | integer | No | Most repository branches to review in all. Default: `100`. Limits: at most 200. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

```json
{
  "connections": [
    {
      "connectionId": "CONNECTION_ID",
      "repositories": [
        "owner/name"
      ]
    }
  ],
  "provider": "claude"
}
```

| Status | Answer |
| --- | --- |
| 202 | 202 with `id`, `status` and `phase`. |
| 400 | The selection or a limit is not valid, a source is not connected or not supported, or the model settings are missing or not valid. |
| 409 | `organization_changed`: `organization` is missing or is not the one that is open. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended, so nothing new can start there. |
| 429 | Two reviews are already running. |
| 503 | The Workbench is closing, or source connections are not available. |

### `GET /api/detect-xshell/scans/{id}`

Returns the state of one review.

**Permission:** `read`.

Poll it until `status` is `completed`, `failed` or `cancelled`.

A completed review with no `reports` is not a clean result: read `note`, which says whether files were missing or branches could not be read. `notes`, when present, lists collection gaps.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |
| `results` | query | string | No | `false` leaves out the per-branch `results`. Included by default once collection has finished. Values: `true`, `false`. Default: `true`. |

| Status | Answer |
| --- | --- |
| 200 | `id`, `status`, `phase` (`collecting`, `analysing`, `done`), `progress`, `recent`, `summary`, `results`, `sessionId`, `reports` (the saved reports, each with `id`, `findingCount` and `topSeverity`), `topSeverity`, `note` and `error`. |
| 404 | The review is unknown or no longer retained. |

### `POST /api/detect-xshell/scans/{id}/cancel`

Stops a running review.

**Permission:** `review`.

It has no effect on a review that has ended.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |

| Status | Answer |
| --- | --- |
| 200 | `ok: true` and `status`, which can still be `running` until the review has stopped. |
| 404 | The review is unknown or no longer retained. |

### `GET /api/detect-xshell/scans/{id}/report`

Downloads the list of repository branches that were collected for the model.

**Permission:** `read`.

The findings are in the saved workspace report named in `reports`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |
| `format` | query | string | No | Only `json`, the default. Values: `json`. Default: `json`. |

| Status | Answer |
| --- | --- |
| 200 | A JSON file download with `schema`, `sessionId`, `reports`, `summary`, `notes` and `results`. |
| 400 | `format` is not `json`. |
| 404 | The review is unknown or no longer retained. |
| 409 | The review has not completed. |

### `GET /api/detect-2shell/scans`

Lists retained reviews.

**Permission:** `read`.

Older name, kept for existing clients.

Alias of `GET /api/detect-xshell/scans`, with the same parameters and errors. Use the newer path in new scripts.

| Status | Answer |
| --- | --- |
| 200 | Same as `GET /api/detect-xshell/scans`. |

### `POST /api/detect-2shell/scans`

Starts a review.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Older name, kept for existing clients.

Alias of `POST /api/detect-xshell/scans`, with the same parameters and errors. Use the newer path in new scripts.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connections` | body | array of object | **Yes** | The sources to review, each one once. Limits: at most 16 entries. |
| `connections[].connectionId` | body | string | **Yes** | Id of a connected source, from `GET /api/scm/connections`. |
| `connections[].repositories` | body | string or array of string | No | `all`, or 1 to 1000 names: `owner/name`, `project/repository` for Azure DevOps, or the full path for GitLab. Default: `all`. |
| `connections[].branches` | body | string or array of string | No | `default`, `all`, or 1 to 20 branch names or `*` patterns, as an array or separated by commas. Default: `default`. |
| `provider` | body | string | **Yes** | Model provider that analyses the collected files. `organization` runs the model of the open organization: send no model, effort or key with it. It is refused while no organization is open. Values: `claude`, `claude-code`, `bedrock`, `bedrock-models`, `foundry-claude`, `foundry`, `openai`, `daybreak`, `daybreak-bedrock`, `gemini`, `grok`, `copilot`, `codex`, `lmstudio`, `organization`. |
| `model` | body | string | No | Model id. Most providers need one; `claude`, `claude-code`, `codex` and the Daybreak providers have a default. Limits: at most 200 characters. |
| `effort` | body | string | No | Effort level. Every provider takes `low`, `medium` and `high`. The Claude providers also take `xhigh` and `max`; `openai`, `daybreak`, `daybreak-bedrock`, `grok` and `codex` also take `xhigh`. Default: the provider's own. Values: `low`, `medium`, `high`, `xhigh`, `max`. |
| `apiKey` | body | string | No | Session credential: Anthropic API key, for `claude`. Leave it out when the server has its own. |
| `claudeCodeToken` | body | string | No | Session credential: token from `claude setup-token`, for `claude-code`. Leave it out when the server has its own. |
| `bedrockApiKey` | body | string | No | Session credential: Amazon Bedrock API key, for `bedrock`, `bedrock-models` and `daybreak-bedrock`. Leave it out when the server has its own. |
| `foundryApiKey` | body | string | No | Session credential: Microsoft Foundry resource key, for `foundry` and `foundry-claude`. Leave it out when the server has its own. |
| `openaiApiKey` | body | string | No | Session credential: OpenAI API key, for `openai` and `daybreak`. Leave it out when the server has its own. |
| `geminiApiKey` | body | string | No | Session credential: Gemini API key, for `gemini`. Leave it out when the server has its own. |
| `xaiApiKey` | body | string | No | Session credential: xAI API key, for `grok`. Leave it out when the server has its own. |
| `copilotToken` | body | string | No | Session credential: GitHub token with Copilot access, for `copilot`. Leave it out when the server has its own. |
| `bedrockRegion` | body | string | No | AWS region of the Bedrock providers. |
| `lmstudioUrl` | body | string | No | Model server URL for `lmstudio`, default `http://localhost:1234/v1`. A remote server must use HTTPS. |
| `lmstudioModel` | body | string | No | Model id for `lmstudio`. It is used before `model`. Limits: at most 200 characters. |
| `codexDaybreak` | body | boolean | No | `true` uses Daybreak Blue with `codex`. |
| `workers` | body | integer | No | Parallel downloads. Default: `4`. Limits: at most 8. |
| `maxRepositories` | body | integer | No | Most repositories to review. Default: `50`. Limits: at most 200. |
| `maxBranchesPerRepository` | body | integer | No | Most branches of each repository. Default: `5`. Limits: at most 20. |
| `maxTargets` | body | integer | No | Most repository branches to review in all. Default: `100`. Limits: at most 200. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

```json
{
  "connections": [
    {
      "connectionId": "CONNECTION_ID",
      "repositories": [
        "owner/name"
      ]
    }
  ],
  "provider": "claude"
}
```

| Status | Answer |
| --- | --- |
| 202 | Same as `POST /api/detect-xshell/scans`. |
| 400 | The selection or a limit is not valid, a source is not connected or not supported, or the model settings are missing or not valid. |
| 409 | `organization_changed`: `organization` is missing or is not the one that is open. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended, so nothing new can start there. |
| 429 | Two reviews are already running. |
| 503 | The Workbench is closing, or source connections are not available. |

### `GET /api/detect-2shell/scans/{id}`

Returns one review.

**Permission:** `read`.

Older name, kept for existing clients.

Alias of `GET /api/detect-xshell/scans/:id`, with the same parameters and errors. Use the newer path in new scripts.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |
| `results` | query | string | No | `false` leaves out the per-branch `results`. Included by default once collection has finished. Values: `true`, `false`. Default: `true`. |

| Status | Answer |
| --- | --- |
| 200 | Same as `GET /api/detect-xshell/scans/:id`. |
| 404 | The review is unknown or no longer retained. |

### `POST /api/detect-2shell/scans/{id}/cancel`

Stops a running review.

**Permission:** `review`.

Older name, kept for existing clients.

Alias of `POST /api/detect-xshell/scans/:id/cancel`, with the same parameters and errors. Use the newer path in new scripts.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |

| Status | Answer |
| --- | --- |
| 200 | Same as `POST /api/detect-xshell/scans/:id/cancel`. |
| 404 | The review is unknown or no longer retained. |

### `GET /api/detect-2shell/scans/{id}/report`

Downloads the collection summary.

**Permission:** `read`.

Older name, kept for existing clients.

Alias of `GET /api/detect-xshell/scans/:id/report`, with the same parameters and errors. Use the newer path in new scripts.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Review id returned when it started. |
| `format` | query | string | No | Only `json`, the default. Values: `json`. Default: `json`. |

| Status | Answer |
| --- | --- |
| 200 | Same as `GET /api/detect-xshell/scans/:id/report`. |
| 400 | `format` is not `json`. |
| 404 | The review is unknown or no longer retained. |
| 409 | The review has not completed. |

## Runtime scans

### `GET /api/runtime/scans`

Lists recent runtime scans, newest first, from the last 25 started in this Workbench run.

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | An array of `id`, `status`, `target`, `startedAt` and `findings` (a count). |

### `POST /api/runtime/scans`

Starts an authorized check of a running web application: it requests the listed paths and inspects headers, cookies, CORS and access control.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Give either a live `target`, or a `source` to build and test in a temporary sandbox.

Sends GET requests to the target, plus one POST to the token or login endpoint for each identity that uses an OAuth type or `form-login`. A sandbox scan builds and runs the supplied source in Docker. Scan only systems you are authorized to test.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `authorization` | body | object | **Yes** | Your authorization to test the target. |
| `authorization.confirmed` | body | boolean | **Yes** | Must be `true`: you are authorized to test this target. Nothing is sent without it. |
| `authorization.reason` | body | string | **Yes** | Why you may test it. Limits: at most 300 characters. |
| `authorization.allowPrivate` | body | boolean | No | `true` permits private or loopback targets where the deployment allows them. Default: `false`. |
| `target` | body | string | No | HTTP or HTTPS URL without credentials, query or fragment; only its origin is scanned. Required for a live scan, ignored with `source`. |
| `paths` | body | array of string | **Yes** | Paths to request. Each starts with `/` and has no query string or dot segments. Limits: at most 100 entries. |
| `auth` | body | object | No | Primary identity. Default: `type` `none`. |
| `auth.type` | body | string | **Yes** | How this identity signs in. The other fields depend on it. With `source`, only `none`, `bearer`, `basic`, `cookie`, `headers` and `api-key` in a header are accepted. Values: `none`, `bearer`, `basic`, `api-key`, `headers`, `cookie`, `oauth-client-credentials`, `oauth-refresh-token`, `oauth-password`, `form-login`, `mtls`, `browser-state`, `browser-session`. |
| `auth.token` | body | string | No | `bearer`: the token. Limits: at most 10000 characters. |
| `auth.username` | body | string | No | `basic`, `oauth-password` and `form-login`: the user name. Limits: at most 10000 characters. |
| `auth.password` | body | string | No | `basic`, `oauth-password` and `form-login`: the password. Limits: at most 10000 characters. |
| `auth.name` | body | string | No | `api-key`: header or query parameter name. Limits: at most 200 characters. |
| `auth.value` | body | string | No | `api-key`: the key. Limits: at most 10000 characters. |
| `auth.location` | body | string | No | `api-key`: where the key is sent. Values: `header`, `query`. |
| `auth.headers` | body | object | No | `headers`: 1 to 30 request headers by name. Connection headers such as `Host` are refused. |
| `auth.cookie` | body | string | No | `cookie`: the Cookie header value. Limits: at most 32000 characters. |
| `auth.tokenUrl` | body | string | No | The OAuth types: token endpoint URL. Limits: at most 10000 characters. |
| `auth.clientId` | body | string | No | The OAuth types: client ID. Limits: at most 10000 characters. |
| `auth.clientSecret` | body | string | No | Required for `oauth-client-credentials`, optional for the other OAuth types. Limits: at most 10000 characters. |
| `auth.refreshToken` | body | string | No | `oauth-refresh-token`: the refresh token. Limits: at most 10000 characters. |
| `auth.scope` | body | string | No | The OAuth types: scope, optional. Limits: at most 10000 characters. |
| `auth.audience` | body | string | No | The OAuth types: audience, optional. Limits: at most 10000 characters. |
| `auth.loginUrl` | body | string | No | `form-login`: URL the form is posted to. Limits: at most 10000 characters. |
| `auth.usernameField` | body | string | No | `form-login`: name of the user name field. Default: `username`. Limits: at most 100 characters. |
| `auth.passwordField` | body | string | No | `form-login`: name of the password field. Default: `password`. Limits: at most 100 characters. |
| `auth.cert` | body | string | No | `mtls`: client certificate as PEM. Limits: at most 64000 characters. |
| `auth.key` | body | string | No | `mtls`: private key as PEM. Limits: at most 64000 characters. |
| `auth.passphrase` | body | string | No | `mtls`: passphrase of the key, optional. Limits: at most 10000 characters. |
| `auth.storageState` | body | object | No | `browser-state`: exported browser state with 1 to 200 cookies. |
| `auth.storageState.cookies` | body | array of object | **Yes** | Limits: at most 200 entries. |
| `auth.storageState.cookies[].name` | body | string | **Yes** | — |
| `auth.storageState.cookies[].value` | body | string | **Yes** | — |
| `auth.storageState.cookies[].domain` | body | string | No | — |
| `auth.sessionId` | body | string | No | `browser-session`: id of a finished browser sign-in. |
| `roles` | body | array of object | No | More identities to compare with the primary one. Limits: at most 4 entries. |
| `roles[].label` | body | string | **Yes** | Name of the identity. With `source`, labels must differ and cannot be `primary` or `anonymous`. Limits: at most 60 characters. |
| `roles[].auth` | body | object | **Yes** | How this identity signs in, with the same fields as the primary `auth`. |
| `roles[].auth.type` | body | string | **Yes** | How this identity signs in. The other fields depend on it. With `source`, only `none`, `bearer`, `basic`, `cookie`, `headers` and `api-key` in a header are accepted. Values: `none`, `bearer`, `basic`, `api-key`, `headers`, `cookie`, `oauth-client-credentials`, `oauth-refresh-token`, `oauth-password`, `form-login`, `mtls`, `browser-state`, `browser-session`. |
| `roles[].auth.token` | body | string | No | `bearer`: the token. Limits: at most 10000 characters. |
| `roles[].auth.username` | body | string | No | `basic`, `oauth-password` and `form-login`: the user name. Limits: at most 10000 characters. |
| `roles[].auth.password` | body | string | No | `basic`, `oauth-password` and `form-login`: the password. Limits: at most 10000 characters. |
| `roles[].auth.name` | body | string | No | `api-key`: header or query parameter name. Limits: at most 200 characters. |
| `roles[].auth.value` | body | string | No | `api-key`: the key. Limits: at most 10000 characters. |
| `roles[].auth.location` | body | string | No | `api-key`: where the key is sent. Values: `header`, `query`. |
| `roles[].auth.headers` | body | object | No | `headers`: 1 to 30 request headers by name. Connection headers such as `Host` are refused. |
| `roles[].auth.cookie` | body | string | No | `cookie`: the Cookie header value. Limits: at most 32000 characters. |
| `roles[].auth.tokenUrl` | body | string | No | The OAuth types: token endpoint URL. Limits: at most 10000 characters. |
| `roles[].auth.clientId` | body | string | No | The OAuth types: client ID. Limits: at most 10000 characters. |
| `roles[].auth.clientSecret` | body | string | No | Required for `oauth-client-credentials`, optional for the other OAuth types. Limits: at most 10000 characters. |
| `roles[].auth.refreshToken` | body | string | No | `oauth-refresh-token`: the refresh token. Limits: at most 10000 characters. |
| `roles[].auth.scope` | body | string | No | The OAuth types: scope, optional. Limits: at most 10000 characters. |
| `roles[].auth.audience` | body | string | No | The OAuth types: audience, optional. Limits: at most 10000 characters. |
| `roles[].auth.loginUrl` | body | string | No | `form-login`: URL the form is posted to. Limits: at most 10000 characters. |
| `roles[].auth.usernameField` | body | string | No | `form-login`: name of the user name field. Default: `username`. Limits: at most 100 characters. |
| `roles[].auth.passwordField` | body | string | No | `form-login`: name of the password field. Default: `password`. Limits: at most 100 characters. |
| `roles[].auth.cert` | body | string | No | `mtls`: client certificate as PEM. Limits: at most 64000 characters. |
| `roles[].auth.key` | body | string | No | `mtls`: private key as PEM. Limits: at most 64000 characters. |
| `roles[].auth.passphrase` | body | string | No | `mtls`: passphrase of the key, optional. Limits: at most 10000 characters. |
| `roles[].auth.storageState` | body | object | No | `browser-state`: exported browser state with 1 to 200 cookies. |
| `roles[].auth.storageState.cookies` | body | array of object | **Yes** | Limits: at most 200 entries. |
| `roles[].auth.storageState.cookies[].name` | body | string | **Yes** | — |
| `roles[].auth.storageState.cookies[].value` | body | string | **Yes** | — |
| `roles[].auth.storageState.cookies[].domain` | body | string | No | — |
| `roles[].auth.sessionId` | body | string | No | `browser-session`: id of a finished browser sign-in. |
| `checks` | body | object | No | Extra checks. |
| `checks.compareAnonymous` | body | boolean | No | `true` also requests each path without credentials. Default: `false`. |
| `assertions` | body | array of object | No | Expected anonymous answers. They need an anonymous identity, so set `checks.compareAnonymous` when `auth` is not `none`. |
| `assertions[].path` | body | string | **Yes** | One of `paths`. |
| `assertions[].expectedAnonymousStatus` | body | array of integer | **Yes** | HTTP status codes that are right without credentials. |
| `limits` | body | object | No | Request limits. |
| `limits.maxRequests` | body | integer | No | Most requests to send. With `source` at most 40, and enough for every path and identity. Default: `20`. Limits: at most 100. |
| `limits.timeoutMs` | body | integer | No | Timeout of each request in milliseconds. Default: `10000`. Limits: at least 500, at most 30000. |
| `limits.delayMs` | body | integer | No | Pause between requests in milliseconds. Default: `150`. Limits: at most 10000. |
| `source` | body | object | No | Sandbox scan of source code instead of a live `target`: send `workspaceId` or `url`. |
| `source.workspaceId` | body | string | No | Open workspace to build. Do not send it with `url`. |
| `source.url` | body | string | No | HTTPS repository link to check out and build; a connected account must be able to read it. |
| `source.branch` | body | string | No | Branch for `url`. Default: the repository's default branch. |
| `source.confirmBuild` | body | boolean | No | Must be `true`: the supplied source is built and run in Docker. |
| `source.anonymousConfirmed` | body | boolean | No | Must be `true` when `auth` is `none`. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

```json
{
  "authorization": {
    "confirmed": false,
    "reason": "REASON"
  },
  "target": "https://example.com",
  "paths": [
    "/"
  ]
}
```

| Status | Answer |
| --- | --- |
| 202 | 202 with `id`. |
| 400 | A field is not valid, or the authorization or the sandbox build is not confirmed. |
| 401 | With `source.url`: `SCM_AUTHORIZATION_FAILED`, the source provider does not accept the credential. |
| 403 | With `source.url`: `SCM_AUTHORIZATION_FAILED`, the credential may not read the repository. |
| 404 | The source workspace is not found. |
| 409 | `no_repository`: the workspace has no source code. With `source.url`, `SCM_BRANCH_MOVED`: the branch changed during the checkout. `organization_changed`: `organization` is missing or is not the one that is open. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended, so nothing new can start there. |
| 412 | `source.url` is not readable with a connected account. |
| 429 | Two scans of the same kind are running, the sandbox history is full of running scans, or four checkouts are running. |
| 502 | With `source.url`: the source provider failed. |
| 503 | With `source.url`: Git is missing or local storage is not available. |
| 504 | With `source.url`: the source provider took too long. |

### `GET /api/runtime/scans/{id}`

Returns one runtime scan with its requests, findings and coverage.

**Permission:** `read`.

Poll it until `status` is `complete`, `failed` or `cancelled`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |

| Status | Answer |
| --- | --- |
| 200 | `id`, `status`, `target`, `startedAt`, `finishedAt`, `requests`, `findings`, `nodes`, `edges`, `events` and `coverage`. Credentials are not included. |
| 404 | The scan is unknown or no longer retained. |

### `POST /api/runtime/scans/{id}/cancel`

Stops a running runtime scan.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |

| Status | Answer |
| --- | --- |
| 200 | `ok: true`. |
| 404 | The scan is unknown or no longer retained. |

### `GET /api/runtime/scans/{id}/export`

Downloads the evidence of one runtime scan.

**Permission:** `read`.

A scan that is still running exports what it has so far.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Scan id returned when the scan started. |
| `format` | query | string | No | `json` (default), `md` or `html`. Any other value gives `json`. Values: `json`, `md`, `html`. Default: `json`. |

| Status | Answer |
| --- | --- |
| 200 | A file download: `application/json`, `text/markdown` or `text/html`. |
| 404 | The scan is unknown or no longer retained. |

### `POST /api/runtime/auth/browser/start`

Opens a browser window on the Workbench computer so a person can sign in to the target.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Use it when the sign-in needs SSO or MFA; it cannot run unattended.

The session expires 15 minutes after it starts, also once it is finished.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `target` | body | string | **Yes** | HTTP or HTTPS URL to open, without credentials, query or fragment. |
| `authorization` | body | object | **Yes** | Your authorization to test the target. |
| `authorization.confirmed` | body | boolean | **Yes** | Must be `true`: you are authorized to test this target. Nothing is sent without it. |
| `authorization.reason` | body | string | **Yes** | Why you may test it. Limits: at most 300 characters. |
| `authorization.allowPrivate` | body | boolean | No | `true` permits private or loopback targets where the deployment allows them. Default: `false`. |

```json
{
  "target": "https://example.com",
  "authorization": {
    "confirmed": false,
    "reason": "REASON"
  }
}
```

| Status | Answer |
| --- | --- |
| 201 | 201 with `id` and `mode` (`interactive`). |
| 400 | The authorization is not confirmed, or the target is not valid. |
| 429 | Three browser sessions are held. |
| 501 | No browser can be opened on this computer. |

### `POST /api/runtime/auth/browser/{id}/finish`

Takes the target's cookies after the person has signed in and closes the browser window.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Then start a scan of the same origin with `auth` set to `type` `browser-session` and `sessionId` set to this id.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Browser session id from the start route. |

| Status | Answer |
| --- | --- |
| 200 | `id` and `type` (`browser-session`). Cookies are kept in memory and not returned. |
| 400 | The session was already finished, or its browser was closed. |
| 404 | The session is unknown or expired. |
| 409 | The target set no cookies. The session is ended. |

## Scan report import

### `GET /api/scan-import`

Lists saved imports, newest first.

**Permission:** `read`.

The last 200 are kept.

| Status | Answer |
| --- | --- |
| 200 | An array of imports with the fields of `GET /api/scan-import/:id`, without `findings`. |

### `POST /api/scan-import`

Uploads a scanner report and starts triage in the background.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Send JSON with base64 content, or `multipart/form-data` with one file part and the other values as text fields.

Send `application/json` or `multipart/form-data`. Sends redacted findings to the chosen model provider. When `number` or `avit` is given, the finished report is attached to those ServiceNow records automatically, without another confirmation. A mapping to more than 25 records is not attached. No other field of the record changes. Invalid model settings do not stop the import: it continues without model review and says so in `warning`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `content` | body | string | **Yes** | The report, base64-encoded, at most 25 MB decoded. In a `multipart/form-data` upload, send the report as the file part instead. |
| `filename` | body | string | No | The report's file name. The format is detected from the content, not the name. |
| `source` | body | string | No | Scanner the report comes from. A report that does not match is refused. Values: `auto`, `invicti`, `mobsf`, `defectdojo`, `sonarqube`, `generic`, `semgrep`, `trivy`, `sarif`, `codesonar`, `datadog-saist`, `owasp-abap`, `tickets`. Default: `auto`. |
| `provider` | body | string | No | Model provider that triages the findings. `claude` when only `model` or `apiKey` is sent. Without model fields the findings are saved without model review. `organization` runs the model of the open organization: send no model, effort or key with it. When it cannot run, the findings are saved without model review. Values: `claude`, `claude-code`, `bedrock`, `bedrock-models`, `foundry-claude`, `foundry`, `openai`, `daybreak`, `daybreak-bedrock`, `gemini`, `grok`, `copilot`, `codex`, `lmstudio`, `organization`. |
| `model` | body | string | No | Model id for that provider. Limits: at most 200 characters. |
| `effort` | body | string | No | Effort level. Every provider takes `low`, `medium` and `high`. The Claude providers also take `xhigh` and `max`; `openai`, `daybreak`, `daybreak-bedrock`, `grok` and `codex` also take `xhigh`. Default: the provider's own. Values: `low`, `medium`, `high`, `xhigh`, `max`. |
| `apiKey` | body | string | No | Session credential: Anthropic API key, for `claude`. Leave it out when the server has its own. Send `provider` with it. |
| `claudeCodeToken` | body | string | No | Session credential: token from `claude setup-token`, for `claude-code`. Leave it out when the server has its own. Send `provider` with it. |
| `bedrockApiKey` | body | string | No | Session credential: Amazon Bedrock API key, for `bedrock`, `bedrock-models` and `daybreak-bedrock`. Leave it out when the server has its own. Send `provider` with it. |
| `foundryApiKey` | body | string | No | Session credential: Microsoft Foundry resource key, for `foundry` and `foundry-claude`. Leave it out when the server has its own. Send `provider` with it. |
| `openaiApiKey` | body | string | No | Session credential: OpenAI API key, for `openai` and `daybreak`. Leave it out when the server has its own. Send `provider` with it. |
| `geminiApiKey` | body | string | No | Session credential: Gemini API key, for `gemini`. Leave it out when the server has its own. Send `provider` with it. |
| `xaiApiKey` | body | string | No | Session credential: xAI API key, for `grok`. Leave it out when the server has its own. Send `provider` with it. |
| `copilotToken` | body | string | No | Session credential: GitHub token with Copilot access, for `copilot`. Leave it out when the server has its own. Send `provider` with it. |
| `bedrockRegion` | body | string | No | AWS region of the Bedrock providers. |
| `lmstudioUrl` | body | string | No | Model server URL for `lmstudio`, default `http://localhost:1234/v1`. A remote server must use HTTPS. |
| `lmstudioModel` | body | string | No | Model id for `lmstudio`. It is used before `model`. Limits: at most 200 characters. |
| `codexDaybreak` | body | boolean | No | `true` uses Daybreak Blue with `codex`. |
| `foundryResource` | body | string | No | Microsoft Foundry resource name, for `foundry` and `foundry-claude`. |
| `workspaceId` | body | string | No | Open workspace whose code the findings are checked against. |
| `sourceUrl` | body | string | No | HTTPS repository link to check out instead of a workspace; a connected account must be able to read it. Do not send it with `workspaceId`. |
| `sourceBranch` | body | string | No | Branch for `sourceUrl`. Default: the repository's default branch. |
| `number` | body | string | No | One ServiceNow record: AVIT or ISST plus 7 to 15 digits, or SCTASK plus 7 to 10 digits. The finished report is attached to it without another confirmation. Do not send it with `avit`. |
| `avit` | body | string or object or array | No | One AVIT number, or a mapping of finding ids to AVIT numbers as an object, a list of `findingId` and `avit`, JSON text or `FR-001=AVIT0000001` pairs. The finished report is attached to those records, at most 25, without another confirmation. |
| `avit[].findingId` | body | string | No | — |
| `avit[].id` | body | string | No | — |
| `avit[].avit` | body | string | **Yes** | — |
| `supportingEvidence` | body | string | No | Extra context for the model. Limits: at most 16000 characters. |
| `execution` | body | object or string | No | How the triage runs. The same object as JSON text is accepted too. |
| `execution.mode` | body | string | No | `sequential` runs one model call at a time. Values: `auto`, `sequential`. Default: `auto`. |
| `execution.maxConcurrency` | body | integer | No | Most model calls at the same time. Limits: at most 8. |
| `execution.maxModelRuns` | body | integer | No | Most model calls in all. Default: `64`. Limits: at most 64. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

```json
{
  "content": "eyJ2ZXJzaW9uIjoiMi4xLjAiLCJydW5zIjpbeyJ0b29sIjp7ImRyaXZlciI6eyJuYW1lIjoiRXhhbXBsZSJ9fSwicmVzdWx0cyI6W3sicnVsZUlkIjoiZXhhbXBsZS1ydWxlIiwibGV2ZWwiOiJ3YXJuaW5nIiwibWVzc2FnZSI6eyJ0ZXh0IjoiRXhhbXBsZSBmaW5kaW5nIn19XX1dfQ==",
  "filename": "example.sarif"
}
```

| Status | Answer |
| --- | --- |
| 201 | 201 with `id` and `status` (`queued`). Poll `GET /api/scan-import/:id`. |
| 400 | The report is empty or cannot be recognized, does not match `source`, or a field is not valid. |
| 401 | With `sourceUrl`: `SCM_AUTHORIZATION_FAILED`, the source provider does not accept the credential. |
| 403 | With `sourceUrl`: `SCM_AUTHORIZATION_FAILED`, the credential may not read the repository. |
| 404 | The workspace is not found. |
| 409 | `no_repository`: the workspace has no source code. With `sourceUrl`, `SCM_BRANCH_MOVED`: the branch changed during the checkout. `organization_changed`: `organization` is missing or is not the one that is open. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended, so nothing new can start there. |
| 412 | `sourceUrl` is not readable with a connected account. |
| 413 | The report is over 25 MB, or the saved list has no room. |
| 415 | The content type is neither JSON nor `multipart/form-data`. |
| 429 | With `sourceUrl`: four checkouts are running. |
| 502 | With `sourceUrl`: the source provider failed. |
| 503 | The Workbench is closing, or with `sourceUrl`: Git or local storage is not available. |
| 504 | With `sourceUrl`: the source provider took too long. |

### `GET /api/scan-import/{id}`

Returns one import with its findings and verdicts.

**Permission:** `read`.

Poll it until `status` is `done`, `error` or `cancelled`.

The ServiceNow attachment can still be running after `status` is `done`; check `upload.state`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |

| Status | Answer |
| --- | --- |
| 200 | `id`, `status` (`queued`, `parsing`, `triaging`, `done`, `error`, `cancelled`), `source`, `title`, `counts` (`total`, `tp`, `fp`, `unverified`), `findings`, `reportId`, `report`, `sessionId`, `warning`, `error`, `upload` (state of the ServiceNow attachment), `servicenow` and `scanners` (results of posts). |
| 404 | The import is unknown. |

### `POST /api/scan-import/{id}/cancel`

Stops an import that is waiting or being triaged.

**Permission:** `review`.

It does not stop a ServiceNow attachment that runs after triage.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |

| Status | Answer |
| --- | --- |
| 200 | `id` and `accepted`, which is `false` when the import had already ended. |
| 404 | The import is unknown. |
| 409 | Another ThreatLint program on this computer runs the import. |

### `POST /api/scan-import/{id}/upload`

Attaches the finished report to the import's ServiceNow record again, or for the first time when the import named none.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Use it to retry a failed attachment.

Writes to ServiceNow with the saved connection: it replaces earlier ThreatLint report files on the record and changes no other field.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |
| `confirm` | body | boolean | **Yes** | Must be `true` to upload the report. Nothing is uploaded without it. |
| `number` | body | string | No | AVIT, ISST or SCTASK number. Needed only when the import names no record; it cannot replace the import's own record. |

```json
{
  "confirm": false
}
```

| Status | Answer |
| --- | --- |
| 200 | The import, with `upload.state` set to `pending`. The upload runs in the background; poll `GET /api/scan-import/:id`. |
| 400 | The upload is not confirmed, the import names no record, the number is not valid, or there are more than 25 records. |
| 404 | The import or its report is gone. |
| 409 | Triage is not done, an upload is running, the number is not the import's record, or the last unfinished upload was a verdict post or went to another record: post that one again instead. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended. |
| 503 | The Workbench is closing. |

### `POST /api/scan-import/{id}/servicenow`

Posts a finished import to ServiceNow.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

An AVIT gets the report and its verdict; an ISST or SCTASK record only gets the report.

Writes to ServiceNow. An AVIT whose findings are all false positives is closed; any other AVIT gets a work note and stays open. Closing a code-scanner AVIT runs another model review and can tune Semgrep rules. Earlier ThreatLint report files on the record are replaced. When the import has no findings, an AVIT only gets the report.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |
| `confirm` | body | boolean | **Yes** | Must be `true` to post to ServiceNow. Nothing is posted without it. |
| `number` | body | string | No | One AVIT, ISST or SCTASK number. Default: the record named by the import. Do not send it with `avit`. |
| `avit` | body | string or object or array | No | One AVIT number, or a mapping of finding ids to AVIT numbers as an object, a list of `findingId` and `avit`, JSON text or `FR-001=AVIT0000001` pairs. |
| `avit[].findingId` | body | string | No | — |
| `avit[].id` | body | string | No | — |
| `avit[].avit` | body | string | **Yes** | — |
| `servicenow` | body | object | No | ServiceNow connection. Each field left out is taken from the saved ServiceNow settings. |
| `servicenow.instance` | body | string | No | HTTPS URL of the instance, such as `https://INSTANCE.service-now.com`. |
| `servicenow.clientId` | body | string | No | OAuth client ID. Limits: at most 500 characters. |
| `servicenow.clientSecret` | body | string | No | OAuth client secret. Limits: at most 2000 characters. |
| `provider` | body | string | No | Model provider that reviews code-scanner AVITs again before they are closed as false positives. Default: the provider used for the import. `organization` uses the model of the open organization, which has to be an Anthropic key without a gateway address. Values: `claude`, `claude-code`, `codex`, `copilot`, `organization`. |
| `model` | body | string | No | Model id for that provider. Limits: at most 120 characters. |
| `effort` | body | string | No | Effort level the provider supports. Values: `low`, `medium`, `high`, `xhigh`, `max`. |
| `apiKey` | body | string | No | Session credential: Anthropic API key, for `claude`. Leave it out when the server has its own. |
| `claudeCodeToken` | body | string | No | Session credential: token from `claude setup-token`, for `claude-code`. Leave it out when the server has its own. |
| `copilotToken` | body | string | No | Session credential: GitHub token with Copilot access, for `copilot`. Leave it out when the server has its own. |
| `codexDaybreak` | body | boolean | No | `true` uses Daybreak Blue with `codex`. |
| `awsProfile` | body | string | No | AWS profile for that extra code-scanner review. |

```json
{
  "confirm": false
}
```

| Status | Answer |
| --- | --- |
| 200 | `ok` and `actions`, one per record with `number`, `action`, `detail` and, for AVITs, `disposition` and `closed`. With several AVITs a failed one is listed with `error`. `ok` is `false`, still with status 200, when one failed or a false positive was not closed. |
| 400 | The post is not confirmed, names no record or a wrong one, sends both `number` and `avit`, or has no ServiceNow credentials. |
| 404 | The import or its report is gone. `avit_unreadable` or `review_ticket_unreadable`: the record cannot be read in ServiceNow. |
| 409 | Triage is not done, an upload is running, there is no PDF report for an AVIT, or the verdicts are only in the report. The report has no finding to summarize, the same report is already being attached, no copy of it can be attached, or ServiceNow has several possible ISST tables. `record_in_review_set`: a running review set holds the record. `avit_review_blocked`: the code-scanner review was blocked. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended. |
| 412 | A code-scanner false positive has no supported provider. |
| 500 | The one-page summary could not be generated. Nothing was posted. |
| 502 | ServiceNow or the code-scanner review refused or failed. `step` names the ServiceNow step. |
| 504 | ServiceNow took too long. |

### `POST /api/scan-import/{id}/scanner`

Posts the verdicts of a finished import to DefectDojo or SonarQube.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Findings imported from that tool are matched to themselves; for other reports, give the references.

Writes to the tracker. DefectDojo gets the report files, a note and the status; SonarQube gets a comment and a status change. False positives are closed there.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Import id. |
| `tool` | body | string | **Yes** | `dojo` or `defectdojo` for DefectDojo, `sonar` or `sonarqube` for SonarQube. Values: `dojo`, `sonar`, `defectdojo`, `sonarqube`. |
| `confirm` | body | boolean | **Yes** | Must be `true` to post the verdicts. Nothing is posted without it. |
| `references` | body | string or object or array | No | One reference for the whole import, or a mapping of finding ids to references as an object, a list of `findingId` and `reference`, JSON text or pairs such as `FR-001=DOJO-12`. Required when the report did not come from the chosen tool. |
| `references[].findingId` | body | string | No | — |
| `references[].id` | body | string | No | — |
| `references[].reference` | body | string | **Yes** | — |
| `reportUrl` | body | string | No | SonarQube only: `https://` link to the full report, named in the comment. |

```json
{
  "tool": "dojo",
  "confirm": false
}
```

| Status | Answer |
| --- | --- |
| 200 | `ok`, `tool` and `actions`, one per reference with `reference`, `disposition`, `action`, `closed` and `detail`. With several references a failed one is listed with `error`. `ok` is `false` when one failed or a false positive was not closed. |
| 400 | The post is not confirmed, the tool is unknown, references are missing or not valid, or `reportUrl` is not an `https://` link. |
| 404 | The import or its report is gone. `finding_unreadable`: the finding cannot be read in the tool. |
| 409 | Triage is not done, the verdicts are only in the report, or DefectDojo has no PDF report to attach or no finding to summarize. `record_in_review_set`: a running review set holds the finding. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended. |
| 412 | The tool is not connected. |
| 500 | The one-page summary for DefectDojo could not be generated. |
| 502 | The tool refused the request, failed or could not be reached. |

## Issue trackers

### `GET /api/issue-trackers/{id}/settings`

Shows whether an issue tracker is connected and which saved connections triage can use.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | `github`, `jira` or `azure-devops`. Values: `github`, `jira`, `azure-devops`. |

| Status | Answer |
| --- | --- |
| 200 | `id`, `label`, `hasToken`, `source` (`integrations`, `legacy` or `null`) and `connections` (each with `id`, `name`, `isDefault`). Tokens are never returned. Fields of an older settings file, such as `repository` or `project`, are included when there is one. |
| 400 | The tracker is unknown. |

### `DELETE /api/issue-trackers/{id}/settings`

Removes the tracker settings file left by an older ThreatLint version.

**Permission:** `manageSettings`.

Connections saved under Integrations are not changed.

Deletes the older saved settings, including their token.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | `github`, `jira` or `azure-devops`. Values: `github`, `jira`, `azure-devops`. |

| Status | Answer |
| --- | --- |
| 200 | `id`, `label` and `hasToken`. |
| 400 | The tracker is unknown. |

### `POST /api/issue-trackers/{id}/triage`

Fetches the named tickets and starts triage as a scan import.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Follow it with `GET /api/scan-import/:id`.

Reads from the issue tracker and writes nothing to it. Sends redacted findings to the chosen model provider. When `number` or `avit` is given, the finished report is attached to those ServiceNow records automatically, without another confirmation. A mapping to more than 25 records is not attached. No other field of the record changes. Invalid model settings do not stop the import: it continues without model review and says so in `warning`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | `github`, `jira` or `azure-devops`. Values: `github`, `jira`, `azure-devops`. |
| `connection` | query | string | No | Id of a saved connection from the settings route. Default: the tracker's default connection, else its first. |
| `references` | body | string | **Yes** | Up to 200 ticket ids separated by spaces, commas or semicolons: `SEC-123` for Jira, `123` or `#123` for GitHub, `123` or `ADO-123` for Azure DevOps. |
| `provider` | body | string | No | Model provider that triages the findings. `claude` when only `model` or `apiKey` is sent. Without model fields the findings are saved without model review. `organization` runs the model of the open organization: send no model, effort or key with it. When it cannot run, the findings are saved without model review. Values: `claude`, `claude-code`, `bedrock`, `bedrock-models`, `foundry-claude`, `foundry`, `openai`, `daybreak`, `daybreak-bedrock`, `gemini`, `grok`, `copilot`, `codex`, `lmstudio`, `organization`. |
| `model` | body | string | No | Model id for that provider. Limits: at most 200 characters. |
| `effort` | body | string | No | Effort level. Every provider takes `low`, `medium` and `high`. The Claude providers also take `xhigh` and `max`; `openai`, `daybreak`, `daybreak-bedrock`, `grok` and `codex` also take `xhigh`. Default: the provider's own. Values: `low`, `medium`, `high`, `xhigh`, `max`. |
| `apiKey` | body | string | No | Session credential: Anthropic API key, for `claude`. Leave it out when the server has its own. Send `provider` with it. |
| `claudeCodeToken` | body | string | No | Session credential: token from `claude setup-token`, for `claude-code`. Leave it out when the server has its own. Send `provider` with it. |
| `bedrockApiKey` | body | string | No | Session credential: Amazon Bedrock API key, for `bedrock`, `bedrock-models` and `daybreak-bedrock`. Leave it out when the server has its own. Send `provider` with it. |
| `foundryApiKey` | body | string | No | Session credential: Microsoft Foundry resource key, for `foundry` and `foundry-claude`. Leave it out when the server has its own. Send `provider` with it. |
| `openaiApiKey` | body | string | No | Session credential: OpenAI API key, for `openai` and `daybreak`. Leave it out when the server has its own. Send `provider` with it. |
| `geminiApiKey` | body | string | No | Session credential: Gemini API key, for `gemini`. Leave it out when the server has its own. Send `provider` with it. |
| `xaiApiKey` | body | string | No | Session credential: xAI API key, for `grok`. Leave it out when the server has its own. Send `provider` with it. |
| `copilotToken` | body | string | No | Session credential: GitHub token with Copilot access, for `copilot`. Leave it out when the server has its own. Send `provider` with it. |
| `bedrockRegion` | body | string | No | AWS region of the Bedrock providers. |
| `lmstudioUrl` | body | string | No | Model server URL for `lmstudio`, default `http://localhost:1234/v1`. A remote server must use HTTPS. |
| `lmstudioModel` | body | string | No | Model id for `lmstudio`. It is used before `model`. Limits: at most 200 characters. |
| `codexDaybreak` | body | boolean | No | `true` uses Daybreak Blue with `codex`. |
| `foundryResource` | body | string | No | Microsoft Foundry resource name, for `foundry` and `foundry-claude`. |
| `workspaceId` | body | string | No | Open workspace whose code the findings are checked against. |
| `sourceUrl` | body | string | No | HTTPS repository link to check out instead of a workspace; a connected account must be able to read it. Do not send it with `workspaceId`. |
| `sourceBranch` | body | string | No | Branch for `sourceUrl`. Default: the repository's default branch. |
| `number` | body | string | No | One ServiceNow record: AVIT or ISST plus 7 to 15 digits, or SCTASK plus 7 to 10 digits. The finished report is attached to it without another confirmation. Do not send it with `avit`. |
| `avit` | body | string or object or array | No | One AVIT number, or a mapping of finding ids to AVIT numbers as an object, a list of `findingId` and `avit`, JSON text or `FR-001=AVIT0000001` pairs. The finished report is attached to those records, at most 25, without another confirmation. |
| `avit[].findingId` | body | string | No | — |
| `avit[].id` | body | string | No | — |
| `avit[].avit` | body | string | **Yes** | — |
| `supportingEvidence` | body | string | No | Extra context for the model. Limits: at most 16000 characters. |
| `execution` | body | object or string | No | How the triage runs. The same object as JSON text is accepted too. |
| `execution.mode` | body | string | No | `sequential` runs one model call at a time. Values: `auto`, `sequential`. Default: `auto`. |
| `execution.maxConcurrency` | body | integer | No | Most model calls at the same time. Limits: at most 8. |
| `execution.maxModelRuns` | body | integer | No | Most model calls in all. Default: `64`. Limits: at most 64. |
| `organization` | body | string | No | Id of the organization open in the Workbench, or `none` when none is open. Required once this computer is signed in to a team library that has organizations; otherwise leave it out. |

```json
{
  "references": "123"
}
```

| Status | Answer |
| --- | --- |
| 201 | 201 with the import's `id` and `status` (`queued`). |
| 400 | The tracker is unknown, a ticket id or another field is not valid, there are more than 200 ids, or an id is a GitHub pull request. |
| 401 | With `sourceUrl`: `SCM_AUTHORIZATION_FAILED`, the source provider does not accept the credential. |
| 403 | With `sourceUrl`: `SCM_AUTHORIZATION_FAILED`, the credential may not read the repository. |
| 404 | The connection or the workspace is not found. |
| 409 | `no_repository`: the workspace has no source code. With `sourceUrl`, `SCM_BRANCH_MOVED`: the branch changed during the checkout. `organization_changed`: `organization` is missing or is not the one that is open. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended, so nothing new can start there. |
| 412 | The tracker is not connected, or `sourceUrl` is not readable with a connected account. |
| 413 | The saved list has no room. |
| 429 | With `sourceUrl`: four checkouts are running. |
| 502 | The tracker refused the request or failed, or with `sourceUrl` the source provider did. |
| 503 | The Workbench is closing, or with `sourceUrl`: Git or local storage is not available. |
| 504 | With `sourceUrl`: the source provider took too long. |

## Scanner connections

### `GET /api/scanners`

Lists the DefectDojo and SonarQube connections and whether each has a token.

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | An array with `tool`, `kind`, `label`, `url`, `hasToken`, `tokenSource` (`saved`, `environment` or `null`) and `path` (the local settings file). Tokens are never returned. |

### `GET /api/scanners/{tool}/settings`

Shows the saved connection of one tool.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `tool` | path | string | **Yes** | `dojo` (DefectDojo) or `sonar` (SonarQube). Values: `dojo`, `sonar`, `defectdojo`, `sonarqube`. |

| Status | Answer |
| --- | --- |
| 200 | `tool`, `kind`, `label`, `url`, `hasToken`, `tokenSource` (`saved`, `environment` or `null`) and `path` (the local settings file). |
| 400 | The tool is unknown. |

### `POST /api/scanners/{tool}/settings`

Saves the URL and API token of DefectDojo or SonarQube.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

A new token is checked against the server before it is saved.

Sending neither `url` nor a token deletes the saved connection. A new token is sent to the given server to check it.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `tool` | path | string | **Yes** | `dojo` (DefectDojo) or `sonar` (SonarQube). Values: `dojo`, `sonar`, `defectdojo`, `sonarqube`. |
| `url` | body | string | No | HTTPS base URL of the server. Required unless you are clearing the connection: a body with neither `url` nor a token deletes the saved connection. |
| `token` | body | string | No | API token of printable characters without spaces. Leave it out to keep the saved token; required when the URL changes. Limits: at least 8 characters, at most 400 characters. |
| `tokenParameter` | body | object | No | Read the token from AWS Parameter Store instead. Do not send it with `token`. Not available in the hosted web version. |
| `tokenParameter.parameter` | body | string | **Yes** | Parameter Store name or SSM parameter ARN. Limits: at most 2048 characters. |
| `tokenParameter.profile` | body | string | No | AWS profile. |
| `tokenParameter.region` | body | string | No | AWS region. |

```json
{
  "url": "https://example.com",
  "token": "YOUR_API_TOKEN"
}
```

| Status | Answer |
| --- | --- |
| 200 | `tool`, `kind`, `label`, `url`, `hasToken`, `tokenSource` (`saved`, `environment` or `null`) and `path` (the local settings file). |
| 400 | The tool is unknown, the URL or token is not valid, the token is missing for a new URL, SonarQube does not accept the token, or the server is on a private network that is not allowed. |
| 502 | The server cannot be reached or answers with an error, which includes a refused token, or Parameter Store cannot be read. |

### `POST /api/scanners/{tool}/resolve`

Posts the verdict of one reviewed finding to DefectDojo or SonarQube.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

The verdict comes from a saved Finding Review report.

Writes to the tracker. For a Semgrep false positive in DefectDojo it also checks out the source and tunes the rule.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `tool` | path | string | **Yes** | `dojo` (DefectDojo) or `sonar` (SonarQube). Values: `dojo`, `sonar`, `defectdojo`, `sonarqube`. |
| `confirm` | body | boolean | **Yes** | Must be `true` to post the verdict. Nothing is posted without it. |
| `reference` | body | string | **Yes** | The finding, such as `DOJO-123`, `SONAR-key` or `SONAR-HOTSPOT-key`. The report must name it as its original finding. |
| `reportId` | body | string | **Yes** | Id of the Finding Review report. |
| `reportUrl` | body | string | No | SonarQube only: `https://` link to the full report. |
| `semgrep` | body | boolean | No | DefectDojo only: `false` is refused when the report came from Semgrep, because rule tuning cannot be skipped. |
| `runId` | body | string | No | Review set the finding came from, so its log records the post. |

```json
{
  "confirm": false,
  "reference": "DOJO-123",
  "reportId": "REPORT_ID"
}
```

| Status | Answer |
| --- | --- |
| 200 | `ok`, `reference`, `disposition`, `outcome` (`reference`, `disposition`, `attachments`, `closed` and `url`; empty when the result could not be read), `lines` (what was done, as text) and `recorded` (whether the review set logged it). |
| 400 | The post is not confirmed, the tool or reference is not valid, the report is not a Finding Review or has no such finding or verdict, or `reportUrl` is not an `https://` link. |
| 404 | The report is unknown. |
| 409 | DefectDojo has no PDF report to attach. `record_in_review_set`: a running review set holds the finding. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended. |
| 412 | The tool is not connected. |
| 502 | The post failed, or the source for Semgrep tuning could not be checked out. |

## False positive handling

### `GET /api/triage/scanner-tuning`

Says which scanner a false positive came from, so you know what a tuning request will change.

**Permission:** `read`.

For SonarQube it also names the issue and server you must send back.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `reportId` | query | string | **Yes** | Id of a Finding Review report. |
| `findingId` | query | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |

| Status | Answer |
| --- | --- |
| 200 | `scanner`, and for SonarQube also `issue` and `server`. |
| 400 | The report is not a Finding Review, or the finding is not a false positive. |
| 404 | The report or finding is unknown. |
| 409 | No exact SonarQube issue is recorded, or a working copy does not say which scanner the finding came from. |
| 412 | SonarQube is not connected. |

### `POST /api/triage/scanner-tuning`

Records a confirmed false positive for the scanner it came from, limited to that one finding.

**Permission:** `review`.

SonarQube is updated directly; for Trivy, MobSF, OWASP ABAP, CodeSonar and Datadog SAIST, ThreatLint saves or prepares a local exception.

For SonarQube it adds a comment and marks the issue false positive or the hotspot safe. For the others nothing is sent anywhere; exceptions last 90 days, or 180 for OWASP ABAP. For Semgrep, use the `/api/semgrep/false-positive` routes.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `confirm` | body | boolean | **Yes** | Must be `true` to record the false positive. Nothing changes without it. |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `findingId` | body | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |
| `issue` | body | string | No | Required for SonarQube: the `issue` returned by the GET route. |
| `server` | body | string | No | Required for SonarQube: the `server` returned by the GET route. |
| `approvedBy` | body | string | No | OWASP ABAP only: name written in the suppression, cut to 200 characters. Default `Workbench reviewer`. |

```json
{
  "confirm": false,
  "reportId": "REPORT_ID",
  "findingId": "FINDING_ID"
}
```

| Status | Answer |
| --- | --- |
| 200 | `scanner` and `action`. SonarQube adds `reference`, `closed` and `note`; the others add `detail` and `expires`, with `content` and `filename` when a policy file was prepared, and `appliedLocally` for Trivy and MobSF. MobSF answers `action` `not-saved` when the workspace has no matching file. |
| 400 | The change is not confirmed. The report is not a Finding Review, or the finding is not a false positive. |
| 404 | The report or finding is unknown. `finding_unreadable`: SonarQube has no such issue, or the token cannot read it. |
| 409 | The finding has no exact rule and file, a working copy does not say which scanner it came from, the SonarQube issue or server is not the confirmed one, or the scanner is not supported here. `record_in_review_set`: a running review set holds the issue. |
| 412 | SonarQube is not connected. |
| 502 | SonarQube refused the request, failed or could not be reached. |

### `POST /api/servicenow/attach-review`

Attaches a saved Finding Review report and its one-page summary to one ServiceNow record.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Writes to ServiceNow: earlier ThreatLint report files on the record are deleted and replaced. No other field changes.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `confirm` | body | boolean | **Yes** | Must be `true` to attach the report. Nothing is attached without it. |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `number` | body | string | **Yes** | AVIT or ISST plus 7 to 15 digits, or SCTASK plus 7 to 10 digits. |
| `servicenow` | body | object | No | ServiceNow connection. Each field left out is taken from the saved ServiceNow settings. |
| `servicenow.instance` | body | string | No | HTTPS URL of the instance, such as `https://INSTANCE.service-now.com`. |
| `servicenow.clientId` | body | string | No | OAuth client ID. Limits: at most 500 characters. |
| `servicenow.clientSecret` | body | string | No | OAuth client secret. Limits: at most 2000 characters. |

```json
{
  "confirm": false,
  "reportId": "REPORT_ID",
  "number": "AVIT0000001"
}
```

| Status | Answer |
| --- | --- |
| 200 | `ok` and `actions`, with one entry holding `number`, `action`, `url`, `attachments`, `removed` and `detail`. |
| 400 | The attachment is not confirmed, the number is not valid, the report is not a Finding Review, or there are no ServiceNow credentials. |
| 404 | The report is unknown. `review_ticket_unreadable`: the record cannot be read in ServiceNow. |
| 409 | The same report is being attached, no copy of the report can be attached, or the ISST table is not clear. `record_in_review_set`: a running review set holds the record. |
| 500 | The one-page summary could not be generated. Nothing was posted. |
| 502 | ServiceNow refused the request or failed. `step` names the step. |
| 504 | ServiceNow took too long. |

### `POST /api/servicenow/close-false-positive`

Closes the AVIT that a false positive refers to, with the report attached.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

The AVIT number is read from the finding.

Writes to ServiceNow at once: this route has no `confirm` field, so ask the user first. It replaces earlier ThreatLint report files, adds a work note and closes the AVIT. For a code-scanner AVIT it runs another model review, which can tune Semgrep rules and can end with a different verdict.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `findingId` | body | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |
| `servicenow` | body | object | No | ServiceNow connection. Each field left out is taken from the saved ServiceNow settings. |
| `servicenow.instance` | body | string | No | HTTPS URL of the instance, such as `https://INSTANCE.service-now.com`. |
| `servicenow.clientId` | body | string | No | OAuth client ID. Limits: at most 500 characters. |
| `servicenow.clientSecret` | body | string | No | OAuth client secret. Limits: at most 2000 characters. |
| `provider` | body | string | No | Model provider for the extra review. Required when the AVIT came from a code scanner such as Semgrep. `organization` uses the model of the open organization, which has to be an Anthropic key without a gateway address. Values: `claude`, `claude-code`, `codex`, `copilot`, `organization`. |
| `model` | body | string | No | Model id for that provider. Limits: at most 120 characters. |
| `effort` | body | string | No | Effort level the provider supports. Values: `low`, `medium`, `high`, `xhigh`, `max`. |
| `apiKey` | body | string | No | Session credential: Anthropic API key, for `claude`. Leave it out when the server has its own. |
| `claudeCodeToken` | body | string | No | Session credential: token from `claude setup-token`, for `claude-code`. Leave it out when the server has its own. |
| `copilotToken` | body | string | No | Session credential: GitHub token with Copilot access, for `copilot`. Leave it out when the server has its own. |
| `codexDaybreak` | body | boolean | No | `true` uses Daybreak Blue with `codex`. |
| `awsProfile` | body | string | No | AWS profile for that code-scanner review. |

```json
{
  "reportId": "REPORT_ID",
  "findingId": "FINDING_ID"
}
```

| Status | Answer |
| --- | --- |
| 200 | `avit`, `disposition`, `action` (`closed`, or `close not applied` when ServiceNow kept it open), `closed` and `attachments`; usually also `url`, `state` and `substate`. A code-scanner AVIT returns `detail` and `tuned` instead of those. |
| 400 | The report is not a Finding Review, or the finding is not a false positive, or it does not name exactly one AVIT. Also when there are no ServiceNow credentials or a model setting is not valid. |
| 404 | The report or finding is unknown. `avit_unreadable`: the AVIT cannot be read in ServiceNow. |
| 409 | The PDF report is missing, or the report has no finding to summarize. `record_in_review_set`: a running review set holds the AVIT. `avit_review_blocked`: the code-scanner review was blocked. |
| 412 | A code-scanner AVIT has no supported provider. |
| 500 | The one-page summary could not be generated. Nothing was posted. |
| 502 | ServiceNow or the code-scanner review refused or failed. `step` names the ServiceNow step. |
| 504 | ServiceNow took too long. |

### `POST /api/semgrep/false-positive/matches`

Previews the open Semgrep findings that match one rule, repository and file.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Call it first to get the ids for the ignore route.

Reads from Semgrep and changes nothing. It searches at most the first 2,000 open findings of the repository.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `findingId` | body | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |
| `target` | body | object | **Yes** | Where the false positive is: one rule, one project and one file. |
| `target.rule` | body | string | **Yes** | Semgrep rule id. Limits: at least 3 characters, at most 300 characters. |
| `target.repo` | body | string | **Yes** | Semgrep project name, such as `owner/name`. Limits: at most 200 characters. |
| `target.path` | body | string | **Yes** | File in the repository, without `..`. Limits: at most 500 characters. |
| `target.line` | body | integer | No | Limits matches to within 3 lines of this one. |
| `target.deployment` | body | string | No | Deployment slug. Needed when the token can access several. Limits: at most 100 characters. |
| `profile` | body | string | No | AWS profile, used only when the Semgrep token is read from Parameter Store. |

```json
{
  "reportId": "REPORT_ID",
  "findingId": "FINDING_ID",
  "target": {
    "rule": "RULE_ID",
    "repo": "owner/name",
    "path": "path/to/file"
  }
}
```

| Status | Answer |
| --- | --- |
| 200 | `deployment` (`slug`, `name`) and `matches`, each with `id`, `rule`, `path`, `line`, `ref`, `state` and `url`. |
| 400 | The report is not a Finding Review, or the finding is not a false positive, or `target` is not valid. The token cannot access `deployment`, or it can access several and none is chosen. |
| 403 | The Semgrep token in Parameter Store cannot be read. |
| 404 | The report or finding is unknown. |
| 412 | No Semgrep token is configured, or the configured AWS region is not valid. |
| 502 | Semgrep refused the request, failed or could not be reached. |
| 503 | The Semgrep token is in Parameter Store and the AWS CLI is not installed. |

### `POST /api/semgrep/false-positive/ignore`

Marks chosen Semgrep findings as ignored false positives, with a note that names the report.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

The matches are looked up again first, and ids that no longer match are skipped.

Writes to Semgrep at once: this route has no `confirm` field, so ask the user first. It does not change the rule itself.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `reportId` | body | string | **Yes** | Id of a Finding Review report. |
| `findingId` | body | string | **Yes** | Id of a finding in that report with the verdict FALSE POSITIVE. |
| `target` | body | object | **Yes** | Where the false positive is: one rule, one project and one file. |
| `target.rule` | body | string | **Yes** | Semgrep rule id. Limits: at least 3 characters, at most 300 characters. |
| `target.repo` | body | string | **Yes** | Semgrep project name, such as `owner/name`. Limits: at most 200 characters. |
| `target.path` | body | string | **Yes** | File in the repository, without `..`. Limits: at most 500 characters. |
| `target.line` | body | integer | No | Limits matches to within 3 lines of this one. |
| `target.deployment` | body | string | No | Deployment slug. Needed when the token can access several. Limits: at most 100 characters. |
| `profile` | body | string | No | AWS profile, used only when the Semgrep token is read from Parameter Store. |
| `issueIds` | body | array of integer | **Yes** | Finding ids from the matches route. Ids that no longer match are skipped; more than 50 that match are refused. |

```json
{
  "reportId": "REPORT_ID",
  "findingId": "FINDING_ID",
  "target": {
    "rule": "RULE_ID",
    "repo": "owner/name",
    "path": "path/to/file"
  },
  "issueIds": [
    1
  ]
}
```

| Status | Answer |
| --- | --- |
| 200 | `deployment`, `triaged` (how many changed) and `issueIds`. |
| 400 | The report is not a Finding Review, or the finding is not a false positive, `target` is not valid, or more than 50 matching ids are sent. The token cannot access `deployment`, or it can access several and none is chosen. |
| 403 | The Semgrep token in Parameter Store cannot be read. |
| 404 | The report or finding is unknown. |
| 409 | None of the ids still match. `record_in_review_set`: a running review set holds the finding's AVIT. |
| 412 | No Semgrep token is configured, or the configured AWS region is not valid. |
| 502 | Semgrep refused the request, failed or could not be reached. |
| 503 | The Semgrep token is in Parameter Store and the AWS CLI is not installed. |

## Metrics

### `GET /api/metrics/preferences`

Returns the finding sources saved as the default selection for the Metrics page.

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | `sources`: an array of source ids, or `["all"]` when none was chosen. |

### `POST /api/metrics/preferences`

Saves the default source selection.

**Permission:** `read`.

It is only a stored preference: the query, overview and export routes take their own source.

Writes the preference to this computer.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sources` | body | array or string | No | Source ids. A comma-separated string also works. A list that contains `all` is saved as `all`. Values: `all`, `report`, `runtime`, `servicenow-avit`, `github`, `jira`, `azure-devops`, `defectdojo`. Default: `["all"]`. |

```json
{
  "sources": [
    "all"
  ]
}
```

| Status | Answer |
| --- | --- |
| 200 | `sources`: the saved array. |
| 400 | A source id is unknown, or the array is empty. |

### `GET /api/metrics/schema`

Lists the dimensions, metrics and chart types that queries and dashboards accept.

**Permission:** `read`.

Read it before building a query.

| Status | Answer |
| --- | --- |
| 200 | `dimensions`, `metrics` and `charts`, each an array of strings. |

### `GET /api/metrics/sources`

Lists every finding source with its connection state and how many findings it holds.

**Permission:** `read`.

Use it to check what a query can count.

With an organization open, trackers and runtime scans are listed as not yet available with a null `count`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

| Status | Answer |
| --- | --- |
| 200 | `selected` (always `all`) and `sources`, each with `id`, `label`, `kind`, `available`, `connected`, `status`, `count` and `lastSyncedAt`. Tracker entries can also have `createdThrough` and `scope`. With an organization open, also `organization`, `change`, `decisions` and, when the numbers may be out of date, `completeAt`. |
| 409 | `organization_changed`: `organization` is not what is open. |
| 503 | `needs_connection`: the open organization cannot be read now. |

### `GET /api/metrics/trackers`

Lists the defect trackers with their connection state and last synced snapshot.

**Permission:** `read`.

Alias of `GET /api/trackers`. With an organization open, the answer adds `organization` and every tracker has status `not-yet-available` and a null `count`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

| Status | Answer |
| --- | --- |
| 200 | `trackers`: an array with `id`, `label`, `kind`, `available`, `connected`, `status` (`not-connected`, `not-synced` or `synced`), `count`, `lastSyncedAt`, `createdThrough` and `scope`. |
| 409 | `organization_changed`: `organization` is not what is open. |

### `GET /api/metrics/overview`

Returns the headline security numbers over the chosen sources.

**Permission:** `read`.

Call it for a quick status check or a scheduled summary.

With an organization open, only `all` and `report` can be counted; any other source is 409 `not_yet_available`. `runtimeScans` is then null, and the answer adds `organization`, `change`, `decisions` and, when the numbers may be out of date, `completeAt`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `source` | query | string | No | Comma-separated: `all`, `report`, `runtime`, `servicenow-avit`, `github`, `jira`, `azure-devops`, `defectdojo`. Default `all`. Default: `all`. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

| Status | Answer |
| --- | --- |
| 200 | `workspaces`, `reports`, `runtimeScans`, `findings`, `open`, `critical`, `high`, `riskScore`, `falsePositiveRate`, `evidenceCoverage`, `last7Days`, `previous7Days` and `topRules` (up to 5 rows of `key` and `value`). `critical` and `high` count open findings; the two rates are whole percentages. |
| 400 | A source is unknown. |
| 409 | `organization_changed`: `organization` is not what is open. `not_yet_available`: a chosen source cannot be counted while an organization is open. |
| 503 | `needs_connection`: the open organization cannot be read now. |

### `POST /api/metrics/query`

Calculates one metric over the findings, grouped by one dimension, or counts findings by two for a heatmap.

**Permission:** `read`.

Use it to build your own charts or checks. It changes nothing.

With an organization open, only `all` and `report` can be counted; any other source is 409 `not_yet_available`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |
| `metric` | body | string | No | What to calculate. A heatmap always counts findings. Values: `findings`, `reports`, `riskScore`, `uniqueFindings`, `evidenceCoverage`. Default: `findings`. |
| `groupBy` | body | string or null | No | Dimension of the rows. Leave it out for one row with the key `total`. For a heatmap the default is `agent`, and null is refused. For `agent`, the row keys are labels, not agent ids. Values: `severity`, `agent`, `category`, `workspace`, `day`, `week`, `disposition`, `confidence`, `source`, `rule`, `findingType`, `null`. |
| `chart` | body | string | No | Only `heatmap` changes the result: it returns a two-dimensional count. |
| `columns` | body | string | No | Heatmap column dimension. Values: `severity`, `agent`, `category`, `workspace`, `day`, `week`, `disposition`, `confidence`, `source`, `rule`, `findingType`. Default: `severity`. |
| `filters` | body | object | No | Keep only matching findings. Other finding fields work too; each takes one value or an array of values. |
| `filters.source` | body | array or string | No | Source ids, as an array or a comma-separated string. Default `all`. Values: `all`, `report`, `runtime`, `servicenow-avit`, `github`, `jira`, `azure-devops`, `defectdojo`. |
| `filters.since` | body | string | No | Only findings from this date on, such as `2026-01-31`. |
| `filters.severity` | body | string or array | No | — |
| `filters.agent` | body | string or array | No | Agent id. |
| `filters.category` | body | string or array | No | — |
| `filters.workspace` | body | string or array | No | — |
| `filters.disposition` | body | string or array | No | — |
| `filters.confidence` | body | string or array | No | — |
| `filters.rule` | body | string or array | No | — |
| `filters.findingType` | body | string or array | No | — |

```json
{
  "metric": "findings",
  "groupBy": "severity"
}
```

| Status | Answer |
| --- | --- |
| 200 | Normally `metric`, `groupBy`, `rows` (each `key` and `value`) and `total`. For a heatmap: `rows` and `columns` (arrays of keys) and `cells`, an object keyed by row and column joined with a NUL character. |
| 400 | The metric, a dimension or a source is unknown. |
| 409 | `organization_changed`: `organization` is not what is open. `not_yet_available`: a chosen source cannot be counted while an organization is open. |
| 503 | `needs_connection`: the open organization cannot be read now. |

### `GET /api/metrics/export`

Downloads the findings of the chosen sources as CSV, one row per finding.

**Permission:** `read`.

Cells that a spreadsheet could run as a formula start with an apostrophe. With an organization open, only `all` and `report` can be counted; any other source is 409 `not_yet_available`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `source` | query | string | No | Comma-separated: `all`, `report`, `runtime`, `servicenow-avit`, `github`, `jira`, `azure-devops`, `defectdojo`. Default `all`. Default: `all`. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

| Status | Answer |
| --- | --- |
| 200 | A `text/csv` attachment with the columns `timestamp`, `source`, `workspace`, `agentId`, `category`, `findingType`, `findingId`, `title`, `severity`, `confidence`, `disposition` and `hasEvidence`. |
| 400 | A source is unknown. |
| 409 | `organization_changed`: `organization` is not what is open. `not_yet_available`: a chosen source cannot be counted while an organization is open. |
| 503 | `needs_connection`: the open organization cannot be read now. |

## Defect trackers

### `GET /api/trackers`

Lists the defect trackers with their connection state and last synced snapshot.

**Permission:** `read`.

Use it to decide which tracker to sync.

`GET /api/metrics/trackers` is an alias. With an organization open, the answer adds `organization` and every tracker has status `not-yet-available` and a null `count`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

| Status | Answer |
| --- | --- |
| 200 | `trackers`: an array with `id`, `label`, `kind`, `available`, `connected`, `status` (`not-connected`, `not-synced` or `synced`), `count`, `lastSyncedAt`, `createdThrough` and `scope`. |
| 409 | `organization_changed`: `organization` is not what is open. |

### `GET /api/trackers/servicenow-avit/aggregate`

Returns the last AVIT count summary that was loaded, without contacting ServiceNow.

**Permission:** `read`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

| Status | Answer |
| --- | --- |
| 200 | `summary`: the stored summary, or null when none was loaded. It has the fields that the POST on this path returns. |
| 409 | `organization_changed`: `organization` is not what is open. `not_yet_available`: tracker findings are not available while an organization is open. |

### `POST /api/trackers/servicenow-avit/aggregate`

Counts the AVITs that match the filters and that the connected ServiceNow account can read, broken down by risk rating, state and substate, and stores the result.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

No individual AVITs are downloaded.

Contacts ServiceNow, read-only, for up to 5 minutes. A failure keeps the previous summary.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |
| `filters` | body | object | No | Every filter is optional, and an unknown one is refused. Leave them all out to match every AVIT that the account can read. |
| `filters.riskRating` | body | string or integer | No | ServiceNow choice value of the risk rating, 1 to 3 digits. |
| `filters.state` | body | string or integer | No | ServiceNow choice value of the state, 1 to 3 digits. |
| `filters.substate` | body | string or integer | No | ServiceNow choice value of the substate, 1 to 3 digits. |
| `filters.assignmentGroup` | body | string | No | The 32-character sys_id of the group. |
| `filters.source` | body | string | No | Exact finding source. Limits: at most 100 characters. |
| `filters.createdFrom` | body | string | No | First creation day, YYYY-MM-DD. Not after `createdTo`. |
| `filters.createdTo` | body | string | No | Last creation day, YYYY-MM-DD. |
| `filters.scm` | body | string | No | Source control system. Values: `github`, `ado`. |
| `filters.organization` | body | string | No | Exact source-control organization, not a ThreatLint one. Limits: at most 200 characters. |
| `filters.project` | body | string | No | Exact project. Needs `scm` set to `ado`. Limits: at most 200 characters. |
| `filters.repository` | body | string | No | Exact repository. Limits: at most 200 characters. |
| `filters.branch` | body | string | No | Exact branch. Limits: at most 200 characters. |
| `filters.findingType` | body | string | No | Type of finding. Values: `sast`, `sca`, `secrets`, `dast`. |

```json
{
  "filters": {
    "state": "1"
  }
}
```

| Status | Answer |
| --- | --- |
| 200 | `source`, `mode`, `scope`, `filters`, `asOf`, `total`, `falsePositive`, `riskRating`, `state`, `substate` and `limitations`. `riskRating`, `state` and `substate` are arrays of `key`, `value` and `count`; each of them and `falsePositive` is null when ServiceNow would not provide it. |
| 400 | A filter is unknown or invalid, or ServiceNow is not connected. |
| 409 | Another summary is loading. `not_yet_available`: an organization is open. `organization_changed`: `organization` does not match what is open. |
| 422 | The ServiceNow instance has no column for a filter that you used. |
| 502 | ServiceNow failed or gave an unusable answer. |
| 504 | ServiceNow timed out. The previous summary is kept. |

### `POST /api/trackers/servicenow-avit/items`

Reads one page of up to 100 AVITs from ServiceNow with the same filters as the summary.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Call it again with `nextOffset` to read more.

Contacts ServiceNow, read-only. Nothing is stored. A page can hold fewer than 100 items and still not be the last one. Unlike the summary, it is not refused while an organization is open: it uses the ServiceNow connection saved in ThreatLint, not one of the organization.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `filters` | body | object | No | Every filter is optional, and an unknown one is refused. Leave them all out to match every AVIT that the account can read. |
| `filters.riskRating` | body | string or integer | No | ServiceNow choice value of the risk rating, 1 to 3 digits. |
| `filters.state` | body | string or integer | No | ServiceNow choice value of the state, 1 to 3 digits. |
| `filters.substate` | body | string or integer | No | ServiceNow choice value of the substate, 1 to 3 digits. |
| `filters.assignmentGroup` | body | string | No | The 32-character sys_id of the group. |
| `filters.source` | body | string | No | Exact finding source. Limits: at most 100 characters. |
| `filters.createdFrom` | body | string | No | First creation day, YYYY-MM-DD. Not after `createdTo`. |
| `filters.createdTo` | body | string | No | Last creation day, YYYY-MM-DD. |
| `filters.scm` | body | string | No | Source control system. Values: `github`, `ado`. |
| `filters.organization` | body | string | No | Exact source-control organization, not a ThreatLint one. Limits: at most 200 characters. |
| `filters.project` | body | string | No | Exact project. Needs `scm` set to `ado`. Limits: at most 200 characters. |
| `filters.repository` | body | string | No | Exact repository. Limits: at most 200 characters. |
| `filters.branch` | body | string | No | Exact branch. Limits: at most 200 characters. |
| `filters.findingType` | body | string | No | Type of finding. Values: `sast`, `sca`, `secrets`, `dast`. |
| `offset` | body | integer | No | Whole number, 0 or more. Default 0. Default: `0`. |

```json
{
  "filters": {
    "state": "1"
  },
  "offset": 0
}
```

| Status | Answer |
| --- | --- |
| 200 | `items` (each `id`, `number`, `title`, `url`, `riskRating`, `state`, `substate`, `source`, `updatedAt`, `organization`, `project`, `repository`, `branch`), `filters`, `nextOffset` (null on the last page) and `asOf`. |
| 400 | A filter or the offset is invalid, or ServiceNow is not connected. |
| 422 | The ServiceNow instance has no column for a filter that you used. |
| 502 | ServiceNow failed or gave an unusable answer. |
| 504 | ServiceNow timed out. |

### `GET /api/trackers/servicenow-avit/context-values`

Suggests values for one source-control filter, most common first.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Use it to find the exact spelling of a repository or branch before filtering.

Contacts ServiceNow, read-only, with a 15-second limit. The filter that `field` names is not used to narrow the values. Unlike the summary, it is not refused while an organization is open: it uses the ServiceNow connection saved in ThreatLint, not one of the organization.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `field` | query | string | **Yes** | `organization`, `project`, `repository` or `branch`. Values: `organization`, `project`, `repository`, `branch`. |
| `q` | query | string | No | Prefix to match, up to 200 characters. Limits: at most 200 characters. |
| `scm` | query | string | No | Narrows the values: `github` or `ado`. Values: `github`, `ado`. |
| `organization` | query | string | No | Narrows the values. Here this is the source-control organization, not a ThreatLint one. Limits: at most 200 characters. |
| `project` | query | string | No | Narrows the values. Needs `scm` set to `ado`. Limits: at most 200 characters. |
| `repository` | query | string | No | Narrows the values. Limits: at most 200 characters. |
| `branch` | query | string | No | Narrows the values. Limits: at most 200 characters. |

| Status | Answer |
| --- | --- |
| 200 | `field` and `values`, an array of up to 25 strings. |
| 400 | `field` is not supported, a value has unsupported characters, ServiceNow is not connected, or the 15-second limit was reached. |
| 422 | The ServiceNow instance has no column for `field`. |
| 502 | ServiceNow failed or gave an unusable answer. |

### `POST /api/trackers/{id}/sync`

Reads the findings of one connected tracker and replaces its stored snapshot, which the metrics routes then count.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Contacts the tracker, read-only, for up to 3 minutes. A failure keeps the previous snapshot. A second request for a tracker that is already syncing gets the result of the running sync, whatever scope it sent.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | `servicenow-avit`, `github`, `jira`, `azure-devops` or `defectdojo`. Values: `servicenow-avit`, `github`, `jira`, `azure-devops`, `defectdojo`. |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |
| `scope` | body | object | No | Required for `servicenow-avit`, ignored for the others: which AVITs to read. |
| `scope.type` | body | string | **Yes** | `avits`: Read the named AVITs. `query`: Read what a ServiceNow filter finds. Values: `avits`, `query`. |
| `scope.avits` | body | array of string or string | No | With `type` set to `avits`. AVIT numbers: `AVIT` and 7 to 15 digits. A list, or one text with spaces, commas or semicolons between them. |
| `scope.query` | body | string | No | With `type` set to `query`. Up to 8 clauses joined with `^`, using only `=`, `IN` (up to 30 values) and `sys_created_on>=` (`YYYY-MM-DD HH:MM:SS`, UTC). Fields: `number`, `u_repository`, `repository`, `u_scm_tool`, `scanner`, `source`, `u_security_finding_source`, `assignment_group`, `cmdb_ci`, `application_release`, `state` and `severity`. At least one clause must use a field other than `state`, `severity` and the date. Limits: at most 2000 characters. |

```json
{
  "scope": {
    "type": "avits",
    "avits": [
      "AVIT0000000"
    ]
  }
}
```

| Status | Answer |
| --- | --- |
| 200 | `source`, `count`, `lastSyncedAt`, `createdThrough` and `scope`. |
| 400 | The scope is missing or invalid, ServiceNow is not connected, or the saved connection cannot be used. |
| 404 | The tracker is unknown, or none of the named AVITs is readable. |
| 409 | The data changed during the sync. `not_yet_available`: an organization is open. `organization_changed`: `organization` does not match what is open. |
| 412 | The tracker (other than ServiceNow) is not connected. |
| 413 | GitHub or Azure DevOps has more than 10,000 items. |
| 502 | The tracker failed or gave an unusable answer. |
| 504 | The tracker timed out. The previous snapshot is kept. |

## Dashboards

### `GET /api/dashboards`

Lists the built-in dashboard and your own dashboards with their widget definitions.

**Permission:** `read`.

With an organization open, only the built-in dashboard is listed.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

| Status | Answer |
| --- | --- |
| 200 | An array. Each dashboard has `id`, `name` and `widgets`; your own also have `createdAt` and `updatedAt`. The built-in one has the id `default` and `builtIn` true. |
| 409 | `organization_changed`: `organization` does not match what is open. |

### `POST /api/dashboards`

Creates a dashboard from a name and widget definitions.

**Permission:** `review`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |
| `name` | body | string | **Yes** | 1 to 80 characters. Limits: at most 80 characters. |
| `widgets` | body | array of object | **Yes** | Up to 24 widgets. `GET /api/metrics/schema` lists the metrics and dimensions. Limits: at most 24 entries. |
| `widgets[].id` | body | string | No | Up to 40 letters, digits, `_` and `-`. Otherwise it is numbered: `w1`, `w2` and so on. |
| `widgets[].title` | body | string | No | Cut at 80 characters. Default `Widget 1` and so on. |
| `widgets[].chart` | body | string | **Yes** | How the numbers are shown. Values: `kpi`, `bar`, `hbar`, `line`, `donut`, `table`, `heatmap`. |
| `widgets[].metric` | body | string | **Yes** | What is counted. Values: `findings`, `reports`, `riskScore`, `uniqueFindings`, `evidenceCoverage`. |
| `widgets[].groupBy` | body | string or null | No | Required unless the chart is `kpi`. The rows of a `heatmap`. Values: `severity`, `agent`, `category`, `workspace`, `day`, `week`, `disposition`, `confidence`, `source`, `rule`, `findingType`, `null`. |
| `widgets[].columns` | body | string | No | Required for a `heatmap`, ignored for the others. Values: `severity`, `agent`, `category`, `workspace`, `day`, `week`, `disposition`, `confidence`, `source`, `rule`, `findingType`. |
| `widgets[].size` | body | integer | No | Width. Values: `1`, `2`, `4`. Default: `2`. |
| `widgets[].filters` | body | object | No | Which findings count. Other filters are dropped. |
| `widgets[].filters.severity` | body | string | No | For example `HIGH`. Limits: at most 300 characters. |
| `widgets[].filters.agent` | body | string | No | Agent id. Limits: at most 300 characters. |
| `widgets[].filters.category` | body | string | No | Agent category. Limits: at most 300 characters. |
| `widgets[].filters.workspace` | body | string | No | Workspace name. Limits: at most 300 characters. |
| `widgets[].filters.source` | body | string or array of string | No | One source id, or up to 10 of them. |
| `widgets[].filters.disposition` | body | string | No | For example `TRUE POSITIVE`. Limits: at most 300 characters. |
| `widgets[].filters.since` | body | string | No | Only findings from this date on. Limits: at most 300 characters. |

```json
{
  "name": "Example dashboard",
  "widgets": [
    {
      "chart": "bar",
      "metric": "findings",
      "groupBy": "severity"
    }
  ]
}
```

| Status | Answer |
| --- | --- |
| 201 | Status 201 with the saved dashboard: `id`, `name`, `widgets`, `createdAt` and `updatedAt`. |
| 400 | The name or a widget is invalid, or 50 custom dashboards exist. |
| 409 | `not_yet_available`: an organization is open. `organization_changed`: `organization` does not match what is open. |

### `PUT /api/dashboards/{id}`

Replaces the name and all widgets of one of your dashboards.

**Permission:** `review`.

Send the full widget list: widgets you leave out are removed.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | — |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |
| `name` | body | string | **Yes** | 1 to 80 characters. Limits: at most 80 characters. |
| `widgets` | body | array of object | **Yes** | Up to 24 widgets. `GET /api/metrics/schema` lists the metrics and dimensions. Widgets that you leave out are removed. Limits: at most 24 entries. |
| `widgets[].id` | body | string | No | Up to 40 letters, digits, `_` and `-`. Otherwise it is numbered: `w1`, `w2` and so on. |
| `widgets[].title` | body | string | No | Cut at 80 characters. Default `Widget 1` and so on. |
| `widgets[].chart` | body | string | **Yes** | How the numbers are shown. Values: `kpi`, `bar`, `hbar`, `line`, `donut`, `table`, `heatmap`. |
| `widgets[].metric` | body | string | **Yes** | What is counted. Values: `findings`, `reports`, `riskScore`, `uniqueFindings`, `evidenceCoverage`. |
| `widgets[].groupBy` | body | string or null | No | Required unless the chart is `kpi`. The rows of a `heatmap`. Values: `severity`, `agent`, `category`, `workspace`, `day`, `week`, `disposition`, `confidence`, `source`, `rule`, `findingType`, `null`. |
| `widgets[].columns` | body | string | No | Required for a `heatmap`, ignored for the others. Values: `severity`, `agent`, `category`, `workspace`, `day`, `week`, `disposition`, `confidence`, `source`, `rule`, `findingType`. |
| `widgets[].size` | body | integer | No | Width. Values: `1`, `2`, `4`. Default: `2`. |
| `widgets[].filters` | body | object | No | Which findings count. Other filters are dropped. |
| `widgets[].filters.severity` | body | string | No | For example `HIGH`. Limits: at most 300 characters. |
| `widgets[].filters.agent` | body | string | No | Agent id. Limits: at most 300 characters. |
| `widgets[].filters.category` | body | string | No | Agent category. Limits: at most 300 characters. |
| `widgets[].filters.workspace` | body | string | No | Workspace name. Limits: at most 300 characters. |
| `widgets[].filters.source` | body | string or array of string | No | One source id, or up to 10 of them. |
| `widgets[].filters.disposition` | body | string | No | For example `TRUE POSITIVE`. Limits: at most 300 characters. |
| `widgets[].filters.since` | body | string | No | Only findings from this date on. Limits: at most 300 characters. |

```json
{
  "name": "Example dashboard",
  "widgets": [
    {
      "chart": "bar",
      "metric": "findings",
      "groupBy": "severity"
    }
  ]
}
```

| Status | Answer |
| --- | --- |
| 200 | The saved dashboard. |
| 400 | The name or a widget is invalid, the id is unknown, or it is the read-only `default` dashboard. |
| 409 | `not_yet_available`: an organization is open. `organization_changed`: `organization` does not match what is open. |

### `DELETE /api/dashboards/{id}`

Deletes one of your dashboards.

**Permission:** `review`.

There is no confirmation and no undo.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | — |
| `organization` | query | string | No | Id of the organization you expect to be open, or `none`. When it is given and does not match, the answer is 409 `organization_changed`. |

| Status | Answer |
| --- | --- |
| 204 | Status 204 with no body. |
| 404 | The id is unknown or the built-in `default` dashboard. The answer has no body. |
| 409 | `not_yet_available`: an organization is open. `organization_changed`: `organization` does not match what is open. |

## Finding intelligence

### `GET /api/intelligence/overview`

Returns the evidence ledger of one workspace: current findings, scans, attack chains and trends.

**Permission:** `read`.

Call it to list finding ids and their review status.

With an organization open, its shared decisions are read first. When they cannot be read, the overview still comes and `decisions.unread` says why. Reports are not imported by this call; use the sync route for that.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | query | string | **Yes** | Id of an open workspace. |
| `branch` | query | string | No | Exact match, up to 500 characters. Limits: at most 500 characters. |
| `commit` | query | string | No | Exact match, up to 200 characters. Limits: at most 200 characters. |
| `contentDigest` | query | string | No | Exact match, up to 200 characters. Limits: at most 200 characters. |

| Status | Answer |
| --- | --- |
| 200 | `summary`, `repositories`, `findings` (the latest per branch), `revisionFindings`, `observations`, `composites`, `chainSummary`, `trends`, `riskModel` and `limitations`. With an organization open, also `decisions`. |
| 400 | A filter is too long. |
| 404 | The workspace is not found. |
| 409 | `organization_changed`: another organization was opened meanwhile. |

### `GET /api/intelligence/findings/{id}`

Returns one finding with its evidence, observations and review history.

**Permission:** `read`.

Read it before a review to get the evidence ids.

With an organization open, its shared decisions are read first. The current decision is the last entry of `reviewHistory`; `reportedDisposition` is only what the source said.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Finding id from the overview. |
| `sessionId` | query | string | **Yes** | Id of an open workspace. |

| Status | Answer |
| --- | --- |
| 200 | The finding: `id`, `title`, `severity`, `confidence`, `ruleId`, `source`, `provenance`, `evidence`, `recommendation`, `observations`, `reviewHistory` and more. |
| 404 | The finding or the workspace is not found, or the finding belongs to another workspace. |
| 409 | `organization_changed`: another organization was opened meanwhile. |

### `POST /api/intelligence/sync`

Adds the findings of all saved reports of a workspace to its evidence ledger.

**Permission:** `review`.

Safe to repeat: reports already added are counted as duplicates.

One report that cannot be read does not stop the others: check `errors` even when the status is 200.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |

```json
{
  "sessionId": "SESSION_ID"
}
```

| Status | Answer |
| --- | --- |
| 200 | `imported`, `duplicates`, `errors` (each `reportId` and `error`) and `overview`, the refreshed ledger overview. |
| 404 | The workspace is not found. |
| 409 | `organization_changed`: another organization was opened meanwhile. |

### `POST /api/intelligence/ingestions`

Adds findings from another tool to the evidence ledger of a workspace, tied to a branch and commit.

**Permission:** `review`.

Use it to feed scanner output from a script.

Evidence sent here counts as reported, never as verified. The repository always comes from the workspace, whatever the body says. The whole JSON body can be at most 7 MB.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `source` | body | string | **Yes** | Name of the tool, up to 200 characters. Limits: at most 200 characters. |
| `sourceId` | body | string | **Yes** | Your id for this scan or export, up to 200 characters. Limits: at most 200 characters. |
| `findings` | body | array of any | **Yes** | Up to 10,000, and may be empty. Each needs `title` and one of `ruleId`, `rule` or `id`. Limits: at most 10000 entries. |
| `findings[].title` | body | string | **Yes** | What is wrong. Limits: at most 1000 characters. |
| `findings[].ruleId` | body | string | No | Rule that found it. `rule` or `id` can be sent instead. Limits: at most 300 characters. |
| `findings[].rule` | body | string | No | Used when there is no `ruleId`. Limits: at most 300 characters. |
| `findings[].id` | body | string | No | Id of the finding in the source. Also the rule when there is no `ruleId` or `rule`. Limits: at most 300 characters. |
| `findings[].severity` | body | string | No | Severity. Lower case works too. Values: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNSPECIFIED`, `UNKNOWN`. Default: `UNSPECIFIED`. |
| `findings[].confidence` | body | string | No | Confidence that the source gives. Default: `UNSPECIFIED`. Limits: at most 100 characters. |
| `findings[].category` | body | string | No | Category that the source gives. Default: `analysis`. Limits: at most 100 characters. |
| `findings[].disposition` | body | string | No | What the source decided. It is stored as reported, not as a decision. Default: `OPEN`. Limits: at most 100 characters. |
| `findings[].fingerprint` | body | string | No | Your stable id for the same issue in later scans. Without it, rule, title and locations are compared. Limits: at most 1000 characters. |
| `findings[].recommendation` | body | string | No | Proposed fix. Limits: at most 12000 characters. |
| `findings[].remediation` | body | string | No | Used when there is no `recommendation`. Limits: at most 12000 characters. |
| `findings[].source` | body | string | No | Default: the `source` of the whole import. Limits: at most 200 characters. |
| `findings[].evidence` | body | array of object or string | No | Where it is. An item can also be a text such as `src/app.js:12`. Limits: at most 100 entries. |
| `findings[].evidence[].path` | body | string | No | File. Each item needs `path` or `reference`. Limits: at most 2000 characters. |
| `findings[].evidence[].line` | body | integer or null | No | Line number. Limits: at most 100000000. |
| `findings[].evidence[].reference` | body | string | No | Any other place, such as an address. Limits: at most 3000 characters. |
| `findings[].evidence[].quote` | body | string | No | The code or text. Limits: at most 12000 characters. |
| `findings[].evidence[].kind` | body | string | No | Kind of evidence. Default: `source`. Limits: at most 60 characters. |
| `findings[].path` | body | string | No | File, when there is no `evidence`. Limits: at most 2000 characters. |
| `findings[].line` | body | integer or null | No | Line number. Limits: at most 100000000. |
| `findings[].snippet` | body | string | No | Code at `path`, when there is no `evidence`. Limits: at most 12000 characters. |
| `branch` | body | string | No | Up to 500 characters. Stored as `unknown` when missing. Limits: at most 500 characters. |
| `commit` | body | string | No | Up to 200 characters. Stored as `unknown` when missing. Limits: at most 200 characters. |
| `contentDigest` | body | string | No | Up to 200 characters. Stored as `unknown` when missing. Attack chains need a known branch, commit and digest. Limits: at most 200 characters. |
| `observedAt` | body | string or number | No | Date string or milliseconds since 1970. Default now. |
| `coverage` | body | object | No | What the scan covered. |
| `coverage.status` | body | string | No | How complete the scan was. Values: `complete`, `partial`, `unknown`, `failed`. Default: `unknown`. |
| `coverage.scope` | body | string | No | What was scanned. Limits: at most 3000 characters. |
| `coverage.limitations` | body | array of string | No | What was not covered. The first 50 are kept. |

```json
{
  "sessionId": "SESSION_ID",
  "source": "example-scanner",
  "sourceId": "SCAN_ID",
  "findings": [
    {
      "title": "Example finding",
      "ruleId": "example-rule"
    }
  ]
}
```

| Status | Answer |
| --- | --- |
| 201 | Status 201 with `ingestion` and `duplicate`. `ingestion.findingIds` lists the ledger ids. Sending the same content again also gives 201, with `duplicate` true. |
| 400 | A field is invalid, the same source, revision and `sourceId` was already sent with different content, or the ledger is full (10,000 ingestions or 50,000 findings). |
| 404 | The workspace is not found. |

### `POST /api/intelligence/findings/{id}/reviews`

Records a decision about one finding, with the evidence it rests on.

**Permission:** `review`.

`REMEDIATED` needs new verified evidence of the kind `remediation`, cited in `basis`. Reversing a `FALSE POSITIVE` or `REMEDIATED` decision needs new verified evidence whose `refutes` names a basis id of that decision. With an organization open, the decision is recorded in its shared library for all members.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Finding id from the overview. |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `disposition` | body | string | **Yes** | `TRUE POSITIVE`, `FALSE POSITIVE` or `REMEDIATED`. Values: `TRUE POSITIVE`, `FALSE POSITIVE`, `REMEDIATED`. |
| `reason` | body | string | **Yes** | Up to 8000 characters. Limits: at most 8000 characters. |
| `newEvidence` | body | array of object or string | **Yes** | New evidence. Up to 100 items, and may be empty. An item can also be a text such as `src/app.js:12`. Limits: at most 100 entries. |
| `newEvidence[].path` | body | string | No | File. Each item needs `path` or `reference`. Limits: at most 2000 characters. |
| `newEvidence[].line` | body | integer or null | No | Line number. Limits: at most 100000000. |
| `newEvidence[].reference` | body | string | No | Any other place, such as an address. Limits: at most 3000 characters. |
| `newEvidence[].quote` | body | string | No | The code or text. Required when the item is verified. Limits: at most 12000 characters. |
| `newEvidence[].kind` | body | string | No | Free text. `remediation`, `impact` and `introduction` have a meaning for remediation, attack chains and the coaching preview. Default: `source`. Limits: at most 60 characters. |
| `newEvidence[].verification` | body | string | No | `verified` says that you checked it yourself. Values: `verified`, `reported`. Default: `reported`. |
| `newEvidence[].verificationMethod` | body | string | No | How you checked it. Required when the item is verified. Limits: at most 2000 characters. |
| `newEvidence[].refutes` | body | string | No | Id of the decision basis that this evidence refutes, when a closed decision is reversed. Limits: at most 100 characters. |
| `basis` | body | array of object | **Yes** | What the decision rests on: 1 to 30 claims, each with verified evidence. Limits: at most 30 entries. |
| `basis[].claim` | body | string | **Yes** | What the evidence shows. Limits: at most 4000 characters. |
| `basis[].evidenceIds` | body | array of string or integer | **Yes** | Ids of verified evidence, or zero-based positions in `newEvidence`. Limits: at most 100 entries. |
| `safeBehavior` | body | string | No | Required for `FALSE POSITIVE`. Up to 8000 characters. Limits: at most 8000 characters. |
| `at` | body | string or number | No | Time of the decision, default now. It must not be before the first observation or the previous decision. Not used with an organization open. |
| `from` | body | object | No | Only with an organization open: maps the finding id to the id of the newest decision you saw, or null for none. When the finding already has a decision, leaving it out is refused with 409 `changed_meanwhile`. |

```json
{
  "sessionId": "SESSION_ID",
  "disposition": "TRUE POSITIVE",
  "reason": "Example reason",
  "newEvidence": [
    {
      "path": "src/example.js",
      "line": 1,
      "quote": "QUOTED_CODE",
      "verification": "verified",
      "verificationMethod": "Read the source"
    }
  ],
  "basis": [
    {
      "claim": "Example claim",
      "evidenceIds": [
        0
      ]
    }
  ]
}
```

| Status | Answer |
| --- | --- |
| 200 | The finding with its updated `reviewHistory` and `evidence`. |
| 400 | A field is invalid, evidence is missing, unknown or unverified, or a closed decision is reversed without new verified evidence that refutes it. |
| 404 | The finding or the workspace is not found. |
| 409 | `not_shared`: the finding is not from a report. `not_delivered`: its report is not in the shared library yet. `changed_meanwhile`: there is a newer decision or version. `library_outdated`: the library cannot keep decisions. `paused`: GitHub does not confirm now that you are a member. `suspended`: the organization is suspended. `limit`: too many decisions were recorded. `organization_changed`: another organization was opened. All only with an organization open. |
| 503 | `needs_connection`: the open organization cannot be reached. `not_confirmed`: check whether the decision was recorded before you send it again. |

### `POST /api/intelligence/findings/resolve`

Marks up to 100 findings as remediated with one shared decision.

**Permission:** `review`.

If any finding fails the checks, none is changed.

Records a decision only; it does not close tickets or scanner findings. With an organization open, the decision is recorded in its shared library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `confirm` | body | boolean | **Yes** | Must be `true`, or nothing is recorded. |
| `findingIds` | body | array of string | **Yes** | 1 to 100 different finding ids of this workspace. Limits: at most 100 entries. |
| `review` | body | object | **Yes** | `reason`, `newEvidence` and `basis`, and optionally `safeBehavior`, `at` and `from`, as for a single review. It needs new verified evidence of the kind `remediation`, cited in `basis`. The disposition is always `REMEDIATED`. Cite new evidence by its position in `newEvidence`: an evidence id must exist on every finding. |
| `review.reason` | body | string | **Yes** | Why they are fixed. Limits: at most 8000 characters. |
| `review.newEvidence` | body | array of object or string | **Yes** | New evidence. Up to 100 items, and may be empty. An item can also be a text such as `src/app.js:12`. Limits: at most 100 entries. |
| `review.newEvidence[].path` | body | string | No | File. Each item needs `path` or `reference`. Limits: at most 2000 characters. |
| `review.newEvidence[].line` | body | integer or null | No | Line number. Limits: at most 100000000. |
| `review.newEvidence[].reference` | body | string | No | Any other place, such as an address. Limits: at most 3000 characters. |
| `review.newEvidence[].quote` | body | string | No | The code or text. Required when the item is verified. Limits: at most 12000 characters. |
| `review.newEvidence[].kind` | body | string | No | Free text. `remediation`, `impact` and `introduction` have a meaning for remediation, attack chains and the coaching preview. Default: `source`. Limits: at most 60 characters. |
| `review.newEvidence[].verification` | body | string | No | `verified` says that you checked it yourself. Values: `verified`, `reported`. Default: `reported`. |
| `review.newEvidence[].verificationMethod` | body | string | No | How you checked it. Required when the item is verified. Limits: at most 2000 characters. |
| `review.newEvidence[].refutes` | body | string | No | Id of the decision basis that this evidence refutes, when a closed decision is reversed. Limits: at most 100 characters. |
| `review.basis` | body | array of object | **Yes** | What the decision rests on: 1 to 30 claims, each with verified evidence. Limits: at most 30 entries. |
| `review.basis[].claim` | body | string | **Yes** | What the evidence shows. Limits: at most 4000 characters. |
| `review.basis[].evidenceIds` | body | array of string or integer | **Yes** | Ids of verified evidence, or zero-based positions in `newEvidence`. Limits: at most 100 entries. |
| `review.safeBehavior` | body | string | No | How the code behaves now. Limits: at most 8000 characters. |
| `review.at` | body | string or number | No | Time of the decision, default now. Not used with an organization open. |
| `review.from` | body | object | No | Only with an organization open: maps each finding id to the id of the newest decision you saw, or null for none. |

```json
{
  "sessionId": "SESSION_ID",
  "confirm": false,
  "findingIds": [
    "FINDING_ID"
  ],
  "review": {
    "reason": "Example reason",
    "newEvidence": [
      {
        "path": "src/example.js",
        "line": 1,
        "quote": "QUOTED_CODE",
        "verification": "verified",
        "verificationMethod": "Read the source",
        "kind": "remediation"
      }
    ],
    "basis": [
      {
        "claim": "Example claim",
        "evidenceIds": [
          0
        ]
      }
    ]
  }
}
```

| Status | Answer |
| --- | --- |
| 200 | `resolved`: an array of the updated findings. |
| 400 | `confirm` is not `true`, the number of ids is wrong, or the evidence is not sufficient. |
| 404 | The workspace or a finding is not found. |
| 409 | `not_shared`: the finding is not from a report. `not_delivered`: its report is not in the shared library yet. `changed_meanwhile`: there is a newer decision or version. `library_outdated`: the library cannot keep decisions. `paused`: GitHub does not confirm now that you are a member. `suspended`: the organization is suspended. `limit`: too many decisions were recorded. `organization_changed`: another organization was opened. All only with an organization open. |
| 503 | `needs_connection`: the open organization cannot be reached. `not_confirmed`: check whether the decision was recorded before you send it again. |

### `POST /api/intelligence/composites`

Saves an attack chain that links 2 to 30 reviewed findings of one revision to a final impact.

**Permission:** `review`.

With an organization open, its shared decisions are read first.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `title` | body | string | **Yes** | Up to 1000 characters. Limits: at most 1000 characters. |
| `contributors` | body | array of object | **Yes** | The 2 to 30 findings of the chain. At least one must be a `vulnerability`. Limits: at least 2 entries, at most 30 entries. |
| `contributors[].findingId` | body | string | **Yes** | Finding id. Each one once. |
| `contributors[].role` | body | string | **Yes** | A `vulnerability` needs a `TRUE POSITIVE` review, a `context` finding needs verified evidence. Values: `vulnerability`, `context`. |
| `contributors[].rationale` | body | string | **Yes** | What it adds to the chain. Limits: at most 4000 characters. |
| `links` | body | array of object | **Yes** | 1 to 100 links. They must have no cycle and lead to one final finding. Limits: at most 100 entries. |
| `links[].prerequisite` | body | string | **Yes** | Id of the finding that comes first. |
| `links[].effect` | body | string | **Yes** | Id of the finding that it makes possible. |
| `links[].rationale` | body | string | **Yes** | Why one leads to the other. Limits: at most 4000 characters. |
| `links[].evidenceIds` | body | array of string | **Yes** | Ids of verified evidence on either finding. Limits: at most 100 entries. |
| `impact` | body | object | **Yes** | The final impact of the chain. |
| `impact.severity` | body | string | **Yes** | Severity of the final impact. Values: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`. |
| `impact.description` | body | string | **Yes** | What an attacker reaches. Limits: at most 8000 characters. |
| `impact.evidenceIds` | body | array of string | **Yes** | Ids of verified evidence of the kind `impact` on the final finding. Limits: at most 100 entries. |
| `complexity` | body | object | **Yes** | How hard the whole attack is. |
| `complexity.level` | body | string | **Yes** | How hard the attack is. Values: `low`, `moderate`, `high`. |
| `complexity.rationale` | body | string | **Yes** | Why. Limits: at most 8000 characters. |
| `riskRationale` | body | string | **Yes** | Up to 8000 characters. Limits: at most 8000 characters. |
| `uncertainty` | body | array of string | **Yes** | Up to 30 open assumptions. Send an empty array when there are none. Limits: at most 30 entries. |
| `coverage` | body | string | **Yes** | What was and was not examined, up to 8000 characters. Limits: at most 8000 characters. |
| `at` | body | string or number | No | Creation time, default now. |

```json
{
  "sessionId": "SESSION_ID",
  "title": "Example chain",
  "contributors": [
    {
      "findingId": "FINDING_ID_1",
      "role": "vulnerability",
      "rationale": "Example rationale"
    },
    {
      "findingId": "FINDING_ID_2",
      "role": "context",
      "rationale": "Example rationale"
    }
  ],
  "links": [
    {
      "prerequisite": "FINDING_ID_1",
      "effect": "FINDING_ID_2",
      "rationale": "Example rationale",
      "evidenceIds": [
        "EVIDENCE_ID_1"
      ]
    }
  ],
  "impact": {
    "severity": "HIGH",
    "description": "Example impact",
    "evidenceIds": [
      "EVIDENCE_ID_2"
    ]
  },
  "complexity": {
    "level": "moderate",
    "rationale": "Example rationale"
  },
  "riskRationale": "Example rationale",
  "uncertainty": [],
  "coverage": "Example coverage"
}
```

| Status | Answer |
| --- | --- |
| 201 | Status 201 with the chain: `id`, `severity`, `riskAssessment`, `confidence`, `contributors`, `links`, `impact` and more. An identical chain is returned as it was first saved, also with 201. |
| 400 | A field is missing or invalid, a review or verified evidence is missing, a contributor is remediated, the links are not one chain, or the findings are not all from the same known branch, commit and content digest. |
| 404 | The workspace or a contributing finding is not found. |
| 409 | `organization_changed`: another organization was opened meanwhile. |
| 503 | `needs_connection`: the decisions of the open organization cannot be read. |

### `GET /api/intelligence/composites/{id}`

Returns one saved attack chain.

**Permission:** `read`.

Only the overview says whether a chain is still current, in `assessmentStatus`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Chain id, as returned when it was created or listed in the overview. |
| `sessionId` | query | string | **Yes** | Id of an open workspace. |

| Status | Answer |
| --- | --- |
| 200 | The chain: `id`, `title`, `severity`, `provenance`, `contributors`, `links`, `impact`, `complexity`, `riskAssessment`, `uncertainty`, `coverage`, `confidence` and `createdAt`. |
| 404 | The chain, the workspace or a contributing finding is not found, or the chain belongs to another workspace. |
| 409 | `organization_changed`: another organization was opened meanwhile. |
| 503 | `needs_connection`: the decisions of the open organization cannot be read. |

### `POST /api/intelligence/composites/{id}/servicenow-preview`

Builds the parent and related records that a chain would become in ServiceNow, so that you can check or reuse the text.

**Permission:** `review`.

Does not contact ServiceNow and creates nothing.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Chain id, as returned when it was created or listed in the overview. |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |

```json
{
  "sessionId": "SESSION_ID"
}
```

| Status | Answer |
| --- | --- |
| 200 | `mode` (`preview-only`), `liveWritesEnabled` (false), `destination`, `mappingStatus`, `parent`, `related`, `idempotencyPolicy` and `exportDigest`. |
| 400 | A decision on a contributing finding changed since the chain was saved. |
| 404 | The chain, the workspace or a contributing finding is not found. |
| 409 | `organization_changed`: another organization was opened meanwhile. |
| 503 | `needs_connection`: the decisions of the open organization cannot be read. |

### `POST /api/intelligence/developer-risk-preview`

Calculates a private coaching index from issues that a person has agreed to review.

**Permission:** `review`.

It is not a performance score.

Nothing is saved. Observations that do not qualify are left out and listed in `excluded`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sessionId` | body | string | **Yes** | Id of an open workspace. It can also be sent in the query. |
| `optIn` | body | boolean | No | Consent of the person. It must be `true` for a calculation; otherwise the answer has `optedIn` false and a null `score`. |
| `subject` | body | string | No | Required with `optIn`. A private label, up to 200 characters. Limits: at most 200 characters. |
| `observedChangeCount` | body | integer | No | Required with `optIn`. Whole number from 1 to 100,000. Below 5, or when no observation counts, the score is null. Limits: at most 100000. |
| `observations` | body | array of object | No | Required with `optIn`, up to 1000. Only findings decided as `TRUE POSITIVE` or `REMEDIATED` count. Limits: at most 1000 entries. |
| `observations[].findingId` | body | string | No | Finding id. |
| `observations[].introduced` | body | boolean | No | Must be `true` to count. |
| `observations[].introductionEvidenceIds` | body | array of string | No | Ids of verified evidence of the kind `introduction`. |
| `observations[].exposure` | body | string | No | Where the code can be reached. Values: `internet`, `internal`, `local`, `unknown`. |
| `observations[].exposureEvidenceIds` | body | array of string | No | Ids of verified evidence for the exposure. Needed unless it is `unknown`. |

```json
{
  "sessionId": "SESSION_ID",
  "optIn": false
}
```

| Status | Answer |
| --- | --- |
| 200 | `mode`, `optedIn` and `score`. With `optIn`, also `subject`, `confidence`, `includedIssues`, `excluded` (with reasons), `details`, `formula`, `improvementSteps` and `limitations`. |
| 400 | With `optIn`, a field is missing or invalid. |
| 404 | The workspace is not found. |
| 409 | `organization_changed`: another organization was opened meanwhile. |
| 503 | `needs_connection`: the decisions of the open organization cannot be read. |

## Report library

### `GET /api/library/reports`

Lists saved reports, newest first, with filters and paging.

**Permission:** `read`.

Answers from the team library or the open organization when there is one, otherwise from this computer. A `notice` field says when the answer is incomplete or comes from this computer instead. With an organization open, the answer adds `organization`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `q` | query | string | No | Text to find in the title, label, workspace or source, up to 200 characters. Limits: at most 200 characters. |
| `source` | query | string | No | `agent-review`, `scan-import`, `scanner-review`, `mcp-client-review`, `runtime-scan`, `security-scan` or `other`. Values: `agent-review`, `scan-import`, `scanner-review`, `mcp-client-review`, `runtime-scan`, `security-scan`, `other`. |
| `agent` | query | string | No | Agent id, for example `appsec-code-reviewer`. Limits: at most 80 characters. |
| `mine` | query | string | No | `1` or `true` for your own reports only; `0` or `false` for all. Default all. Values: `1`, `true`, `0`, `false`. |
| `offset` | query | integer | No | Whole number from 0 to 1,000,000. Default 0. Default: `0`. Limits: at most 1000000. |
| `limit` | query | integer | No | Whole number from 1 to 200. Default 50. Default: `50`. Limits: at most 200. |
| `here` | query | string | No | `1` lists what is saved on this computer instead of the team library. Only used when you are signed in to a team library and no organization is open. Values: `1`. |

| Status | Answer |
| --- | --- |
| 200 | `reports`, `total`, `offset`, `limit` and `unpublished`. Each report has `id`, `title`, `agentId`, `sourceKind`, `workspace`, `createdAt`, `findingCount`, `severityCounts`, `owner`, `mine`, `formats`, `mdUrl`, `pdfUrl`, `docxUrl`, `sessionId` and more. |
| 400 | A filter value is unknown, a filter is given twice, or the paging is out of range. |
| 403 | The team library refuses it: `not_member` or `forbidden`. |
| 409 | `organization_changed`: another organization was opened meanwhile. `paused`: GitHub does not confirm now that you are a member. |
| 503 | `library_unavailable`: the team library cannot answer. |

### `GET /api/library/findings`

Lists findings across all saved reports, most severe first.

**Permission:** `read`.

Use it to search for a rule or export open findings page by page.

Answers from the team library or the open organization when there is one, otherwise from this computer. A `notice` field says when the answer is incomplete or comes from this computer instead. With an organization open, the answer adds `organization`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `q` | query | string | No | Text to find in the finding id, title, rule, location or report title, up to 200 characters. Limits: at most 200 characters. |
| `severity` | query | string | No | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` or `UNSPECIFIED`. Values: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNSPECIFIED`. |
| `disposition` | query | string | No | A disposition such as `TRUE POSITIVE`. `NONE` finds findings without one; `UNVERIFIED` finds true positives marked unverified. Limits: at most 40 characters. |
| `source` | query | string | No | `agent-review`, `scan-import`, `scanner-review`, `mcp-client-review`, `runtime-scan`, `security-scan` or `other`. Values: `agent-review`, `scan-import`, `scanner-review`, `mcp-client-review`, `runtime-scan`, `security-scan`, `other`. |
| `report` | query | string | No | Only the findings of this report id. Limits: at most 128 characters. |
| `mine` | query | string | No | `1` or `true` for your own reports only; `0` or `false` for all. Default all. Values: `1`, `true`, `0`, `false`. |
| `offset` | query | integer | No | Whole number from 0 to 1,000,000. Default 0. Default: `0`. Limits: at most 1000000. |
| `limit` | query | integer | No | Whole number from 1 to 200. Default 50. Default: `50`. Limits: at most 200. |
| `here` | query | string | No | `1` lists what is saved on this computer instead of the team library. Only used when you are signed in to a team library and no organization is open. Values: `1`. |

| Status | Answer |
| --- | --- |
| 200 | `findings`, `total`, `offset` and `limit`. Each finding has `reportId`, `id`, `title`, `severity`, `confidence`, `disposition`, `unverified`, `rule`, `cwe`, `scanner`, `location`, `fingerprint` and `report`. |
| 400 | A filter value is unknown, a filter is given twice, or the paging is out of range. |
| 403 | The team library refuses it: `not_member` or `forbidden`. |
| 404 | With an organization open, the report named by `report` is not found. |
| 409 | `organization_changed`: another organization was opened meanwhile. `paused`: GitHub does not confirm now that you are a member. |
| 503 | `library_unavailable`: the team library cannot answer. |

### `GET /api/library/facets`

Returns the totals behind the library filters.

**Permission:** `read`.

It takes no filters itself.

Answers from the team library or the open organization when there is one, otherwise from this computer. A `notice` field says when the answer is incomplete or comes from this computer instead. With an organization open, the answer adds `organization`.

| Status | Answer |
| --- | --- |
| 200 | `reports`, `findings`, `mine` (`reports` and `findings`), `severity` and `disposition` (finding counts) and `source` (report counts). |
| 403 | The team library refuses it: `not_member` or `forbidden`. |
| 409 | `organization_changed`: another organization was opened meanwhile. `paused`: GitHub does not confirm now that you are a member. |
| 503 | `library_unavailable`: the team library cannot answer. |

### `GET /api/library/reports/{id}`

Returns one report with its full Markdown and its findings.

**Permission:** `read`.

Answers from the team library or the open organization when there is one, otherwise from this computer. A `notice` field says when the answer is incomplete or comes from this computer instead. With an organization open, the answer adds `organization`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Report id from the list. Limits: at most 128 characters. |

| Status | Answer |
| --- | --- |
| 200 | The fields of the report list plus `markdown`, `summary`, `findings` (with `body` and `evidence`), `conversionNote` and `quality`. |
| 403 | The team library refuses it: `not_member` or `forbidden`. |
| 404 | The report is unknown, or its Markdown file is gone. |
| 409 | `organization_changed`: another organization was opened meanwhile. `paused`: GitHub does not confirm now that you are a member. |
| 503 | `library_unavailable`: the team library cannot answer. |

### `DELETE /api/library/reports/{id}`

Deletes a report and its files from the library.

**Permission:** `review`.

With a team library or an organization open, deletes the report for everyone who shares it and also removes your copy on this computer; otherwise deletes it from this computer. There is no confirmation field.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Report id from the list. Limits: at most 128 characters. |
| `organization` | query | string | No | Id of the open organization, or `none` when none is open. Required when your sign-in supports organizations; otherwise it can be left out. |

| Status | Answer |
| --- | --- |
| 200 | `ok` true. When your sign-in supports organizations, also `organization`: the open one, or null. |
| 403 | Your role or ownership does not allow it: `library_delete_forbidden`, `forbidden` or `not_member`. |
| 404 | The report is not found. |
| 409 | `organization_changed`: `organization` is missing or does not match what is open. Nothing is deleted. `paused`: GitHub does not confirm now that you are a member. |
| 500 | The files could not be deleted from this computer. |
| 503 | `library_unavailable`: the team library cannot answer. |

### `GET /api/library/reports/{id}/{format}`

Downloads a report as a file.

**Permission:** `read`.

Check `formats` in the report list first: not every report has a PDF or Word file.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Report id from the list. Limits: at most 128 characters. |
| `format` | path | string | **Yes** | `md`, `pdf` or `docx`. Values: `md`, `pdf`, `docx`. |

| Status | Answer |
| --- | --- |
| 200 | An attachment: `text/markdown`, `application/pdf` or `application/vnd.openxmlformats-officedocument.wordprocessingml.document`. |
| 403 | The team library refuses it: `not_member` or `forbidden`. |
| 404 | The report or the format is unknown, or the report has no file in that format. |
| 409 | `organization_changed`: another organization was opened meanwhile. `paused`: GitHub does not confirm now that you are a member. |
| 503 | `library_unavailable`: the team library cannot answer. |

## Sidekick

These endpoints run the Threatlint Python package. When Python is not found, they answer 503.

### `GET /api/sidekick/orgs`

Lists the Azure DevOps organizations Sidekick can use.

**Permission:** `read`.

No token is used to answer.

The Sidekick routes need Python where ThreatLint runs. Without it they answer 503, and a job ends in the state `error`.

| Status | Answer |
| --- | --- |
| 200 | `organizations` (array of names) and `default`. |
| 400 | The Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `GET /api/sidekick/loadouts`

Lists the saved loadouts (named groups of repositories) and the powered loadouts, which rank repositories by open findings.

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | `loadouts`: an object of loadout name to an array of `repo`, `project` and `organization`. `powered`: an object by id with `label`, `query` and, once refreshed, `refreshedAt`, `entries`, `unresolved` and `considered`. |
| 400 | The Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `POST /api/sidekick/loadouts`

Creates a loadout, or replaces the one with the same name.

**Permission:** `review`.

Optionally renames an existing one.

Replaces the whole repository list: sending neither `entries` nor `text` saves an empty loadout.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `name` | body | string | **Yes** | 3 to 80 characters: letters, digits, spaces and `_ . @ + -`. Powered loadout ids are reserved. Limits: at least 3 characters, at most 80 characters. |
| `entries` | body | array of object | No | The repositories, each with `repo`, `project` and optional `organization`. Used instead of `text` when it is an array. |
| `entries[].repo` | body | string | No | Repository name. |
| `entries[].project` | body | string | No | Azure DevOps project. |
| `entries[].organization` | body | string | No | Azure DevOps organization. |
| `text` | body | string | No | One `repo, project, organization` per line; the organization is optional. Up to 200,000 characters; anything longer is cut off. |
| `organization` | body | string | No | For entries that name none. Azure DevOps organization, up to 50 letters, digits and hyphens. Default: the first configured one. Limits: at most 50 characters. |
| `renameFrom` | body | string | No | Current name of the loadout to rename. |

```json
{
  "name": "Example loadout",
  "entries": [
    {
      "repo": "REPOSITORY_NAME",
      "project": "PROJECT_NAME"
    }
  ]
}
```

| Status | Answer |
| --- | --- |
| 200 | `name`, `entries` (the count), `warnings` (skipped lines), `added` and `removed`. |
| 400 | The name or organization is invalid, or the name is reserved or already used, or the Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `GET /api/sidekick/runs`

Lists generated and imported portfolio reports (vReports), newest first.

**Permission:** `read`.

Out-of-range numbers are moved to the nearest limit, not refused.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `loadout` | query | string | No | Exact loadout name. Limits: at most 80 characters. |
| `limit` | query | integer | No | 1 to 200, default 20. Default: `20`. Limits: at most 200. |
| `offset` | query | integer | No | Default 0. Default: `0`. Limits: at most 1000000. |

| Status | Answer |
| --- | --- |
| 200 | `runs`: each has `id`, `created_at`, `loadout`, `organization`, `stale_days`, `duration_seconds`, `workbook` (a path on this computer), `imported`, `rows` (the repository count) and totals such as `total_vulns`, `total_critical` and `open_secrets`. |
| 400 | The Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `GET /api/sidekick/runs/{id}/rows`

Returns the per-repository numbers of one portfolio report.

**Permission:** `read`.

Out-of-range numbers are moved to the nearest limit, not refused.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Run id: 32 lowercase hexadecimal characters. |
| `project` | query | string | No | Exact project name. Limits: at most 200 characters. |
| `repository` | query | string | No | Part of the repository name. Limits: at most 200 characters. |
| `limit` | query | integer | No | 1 to 1000, default 100. Default: `100`. Limits: at most 1000. |
| `offset` | query | integer | No | Default 0. Default: `0`. Limits: at most 10000000. |

| Status | Answer |
| --- | --- |
| 200 | `rows`: each has `repository`, `project`, `organization`, `status`, `error_message`, `total_branches`, `stale_branches`, `open_secrets`, `total_critical`, `critical_over_60d`, `total_high`, `high_over_60d`, `total_vulns`, `total_over_60d`, `repo_manager` and `director`. An unknown id gives no rows. |
| 400 | The run id is malformed, or the Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `GET /api/sidekick/runs/{id}/workbook`

Downloads the Excel workbook of one portfolio report.

**Permission:** `read`.

Only the 200 newest runs are searched; an older run gives 404.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Run id: 32 lowercase hexadecimal characters. |

| Status | Answer |
| --- | --- |
| 200 | The `.xlsx` file as an attachment. |
| 400 | The run id is malformed. |
| 404 | The run or its file does not exist, or the run is not among the 200 newest. |
| 503 | Python is not found where ThreatLint runs. |

### `GET /api/sidekick/trends`

Compares the first and last report of a loadout in a period, with the biggest changes and the effect of repositories joining or leaving.

**Permission:** `read`.

When the repositories of the loadout changed, `headline` counts only those present in both reports.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `loadout` | query | string | **Yes** | 3 to 80 characters: letters, digits, spaces and `_ . @ + -`. Limits: at least 3 characters, at most 80 characters. |
| `months` | query | integer | No | 0 to 120, default 12. 0 means all history. Default: `12`. Limits: at most 120. |

| Status | Answer |
| --- | --- |
| 200 | `loadout`, `baseline`, `current`, `likeForLike`, `headline` (`before`, `after`, `delta`, `percent`, `posture`), `attribution`, `series`, `movers` (up to 15) and `scope`. |
| 400 | The loadout name is invalid, or the loadout has no reports yet, or the Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `GET /api/sidekick/actions`

Returns the history of Sidekick actions, or one action with every record it touched.

**Permission:** `read`.

Use it to find the action id for a reversal.

Out-of-range numbers are moved to the nearest limit, not refused.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | query | string | No | Action id: 32 lowercase hexadecimal characters. Returns that action only. |
| `limit` | query | integer | No | 1 to 1000, default 200. Default: `200`. Limits: at most 1000. |

| Status | Answer |
| --- | --- |
| 200 | Without `id`: `actions` (each with `id`, `created_at`, `kind`, `reason`, `subject`, `succeeded`, `failed`, `cancelled`, `reversed_by` and `reversible`) and `stats`. With `id`: `action` (null when unknown) and `targets`. |
| 400 | The action id is malformed, or the Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `GET /api/sidekick/owner`

Finds the manager and director responsible for a person or a repository.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

For a repository, it starts from the committer of its main branch, or else the most recent committer.

Contacts ServiceNow unless the answer is cached (14 days), and Azure DevOps when looking up a repository. Empty answers are cached too: use `refresh` to ask again.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `email` | query | string | No | Look up a person. When given, the repository fields are ignored. Limits: at most 200 characters. |
| `refresh` | query | string | No | Any non-empty value skips the cached answer. Only used with `email`. |
| `repository` | query | string | No | Required without `email`. Up to 200 letters, digits, spaces and `. _ -`. Limits: at most 200 characters. |
| `project` | query | string | No | Required without `email`. Same characters as `repository`. Limits: at most 200 characters. |
| `organization` | query | string | No | Azure DevOps organization, up to 50 letters, digits and hyphens. Default: the first configured one. Limits: at most 50 characters. |

| Status | Answer |
| --- | --- |
| 200 | `user`, `chain` (the management chain), `repoManager`, `director`, `committerEmail` and `cached`. An unknown person, or a person ServiceNow could not look up, gives a null `user` and an empty `chain`. |
| 400 | The input is invalid, the repository has no committer email, or ServiceNow or Azure DevOps is not connected. |
| 503 | Python is not found where ThreatLint runs. |

### `DELETE /api/sidekick/loadouts/{name}`

Deletes a loadout.

**Permission:** `review`.

Its past reports stay.

There is no confirmation and no undo.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `name` | path | string | **Yes** | 3 to 80 characters: letters, digits, spaces and `_ . @ + -`. Limits: at least 3 characters, at most 80 characters. |

| Status | Answer |
| --- | --- |
| 200 | `deleted`: true, or false when there was no such loadout. |
| 400 | The name is invalid, or the Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `DELETE /api/sidekick/runs/{id}`

Deletes one portfolio report and its workbook file.

**Permission:** `review`.

There is no confirmation and no undo.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Run id: 32 lowercase hexadecimal characters. |

| Status | Answer |
| --- | --- |
| 200 | `deleted`: true, or false when there was no such run. |
| 400 | The run id is malformed, or the Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `POST /api/sidekick/branches`

Lists the stale branches of one Azure DevOps repository, oldest first, and saves them as a workbook.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Contacts Azure DevOps, read-only. Each call writes a new workbook on this computer.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `repository` | body | string | **Yes** | Up to 200 letters, digits, spaces and `. _ -`. Limits: at most 200 characters. |
| `project` | body | string | **Yes** | Same characters as `repository`. Limits: at most 200 characters. |
| `organization` | body | string | No | Azure DevOps organization, up to 50 letters, digits and hyphens. Default: the first configured one. Limits: at most 50 characters. |
| `staleDays` | body | integer | No | Age of the last commit in days, 1 to 365, default 90. Default: `90`. Limits: at most 365. |

```json
{
  "repository": "REPOSITORY_NAME",
  "project": "PROJECT_NAME"
}
```

| Status | Answer |
| --- | --- |
| 200 | `total` and `stale` (branch counts), `rows` (each `branch`, `last_commit_date`, `last_committer`, `days_stale`) and `workbook` (a path on this computer). |
| 400 | The input is invalid, or the command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `POST /api/sidekick/import`

Files an existing vReport workbook under a loadout and date, so that it counts in trends.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

The whole JSON body can be at most 7 MB, so the file itself can be about 5 MB.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `content` | body | string | **Yes** | The `.xlsx` file, base64-encoded. It needs `repository` and `project` columns. |
| `loadout` | body | string | **Yes** | 3 to 80 characters: letters, digits, spaces and `_ . @ + -`. Limits: at least 3 characters, at most 80 characters. |
| `date` | body | string | No | YYYY-MM-DD. Default today. |

```json
{
  "content": "BASE64_OF_THE_XLSX_FILE",
  "loadout": "Example loadout"
}
```

| Status | Answer |
| --- | --- |
| 200 | `runId`, `rows` (the count) and `workbook` (a path on this computer). |
| 400 | The file is not a readable workbook, has no usable rows, the name or date is invalid, or the loadout already has a report on that date. |
| 503 | Python is not found where ThreatLint runs. |

### `POST /api/sidekick/owner-cache/clear`

Clears the cached ownership answers, so that the next lookups ask ServiceNow again.

**Permission:** `review`.

| Status | Answer |
| --- | --- |
| 200 | `cleared`: the number of entries removed. |
| 400 | The Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `POST /api/sidekick/actions/purge`

Deletes action history older than a number of days.

**Permission:** `review`.

There is no confirmation and no undo. A closure deleted from the history can no longer be reversed through ThreatLint. Out-of-range numbers are moved to the nearest limit, not refused.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `days` | body | integer | No | Deletes the history older than this many days, 1 to 3650. Default 90, so an empty body also deletes. Default: `90`. Limits: at most 3650. |
| `includeReversible` | body | boolean | No | `true` also deletes AVIT closures that can still be reversed. Default false. Default: `false`. |

```json
{
  "days": 3650,
  "includeReversible": false
}
```

| Status | Answer |
| --- | --- |
| 200 | `removed`: the number of actions deleted. |
| 400 | The Sidekick command fails; `error` says why. |
| 503 | Python is not found where ThreatLint runs. |

### `POST /api/sidekick/avit/search`

Searches ServiceNow AVITs by conditions.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Use it to check what a bulk closure would match.

Contacts ServiceNow, read-only.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `conditions` | body | array of object | No | Only the first 30 are used; the rest are dropped without an error. Leave it out to match every AVIT. |
| `conditions[].field` | body | string | **Yes** | AVIT field. Values: `active`, `state`, `number`, `u_repository`, `project_name`, `project_branch`, `vulnerability`, `u_security_finding_source`, `risk_rating`, `normalized_severity`. |
| `conditions[].operator` | body | string | **Yes** | How to compare. Values: `=`, `!=`, `LIKE`, `NOT LIKE`, `STARTSWITH`, `ENDSWITH`, `ISEMPTY`, `ISNOTEMPTY`. |
| `conditions[].value` | body | string | No | Not needed for `ISEMPTY` and `ISNOTEMPTY`. It must not contain `^` or a line break. |
| `conditions[].join` | body | string | No | How it is joined to the condition before it. Values: `AND`, `OR`. Default: `AND`. |
| `limit` | body | integer | No | 1 to 500, default 100. Default: `100`. Limits: at most 500. |
| `offset` | body | integer | No | Default 0. Default: `0`. Limits: at most 10000000. |

```json
{
  "conditions": [
    {
      "field": "state",
      "operator": "=",
      "value": "1"
    }
  ],
  "limit": 10
}
```

| Status | Answer |
| --- | --- |
| 200 | `rows` (each `sys_id`, `number`, `project_name`, `u_repository`, `project_branch`, `vulnerability`, `u_security_finding_source`, `risk_rating`, `state`, `active`) and `total`, which is null when ServiceNow gives no count. |
| 400 | A field or operator is unknown, a value is missing or invalid, or ServiceNow fails or is not connected. |
| 503 | Python is not found where ThreatLint runs. |

### `POST /api/sidekick/jobs`

Starts long-running Sidekick work and returns at once.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Poll `GET /api/sidekick/jobs/:id` for progress and the result.

`avit-close` and `avit-reverse` change AVITs in ServiceNow, and `triage` marks every open finding of the rule or secret type as a false positive in Semgrep. They start immediately: there is no confirm field. Only `avit-close` can be reversed, with `avit-reverse`, which makes the AVITs active again in state 1, whatever state they had before. `report` and `powered` read Azure DevOps and ServiceNow; `find` reads Azure DevOps.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `kind` | body | string | **Yes** | What to start. `avit-close`, `avit-reverse` and `triage` change records in ServiceNow or Semgrep at once: there is no confirm field. Values: `report`, `find`, `powered`, `avit-close`, `avit-reverse`, `triage`. |
| `organization` | body | string | No | The ThreatLint organization the work is for: its id, or `none`. Required when your sign-in supports organizations. |
| `loadout` | body | string | No | Required for `report`: the name of a loadout or powered loadout. Limits: at least 3 characters, at most 80 characters. |
| `staleDays` | body | integer | No | For `report`: 1 to 365, default 90. Default: `90`. Limits: at most 365. |
| `workers` | body | integer | No | For `report`: 1 to 32, default 10. For `triage`: 1 to 16, default 4. Limits: at most 32. |
| `onlyFailedFrom` | body | string | No | For `report`: a run id. Only its failed repositories are run again, and `loadout` is still required. The new report has no loadout name, so it does not count in trends. |
| `names` | body | array of string or string | No | For `find`: repository names to locate in Azure DevOps, or one text with a name per line. Only the first 5000 are used. |
| `id` | body | string | No | Required for `powered`: `secrets-top-20` or `vulnerabilities-top-20`. Values: `secrets-top-20`, `vulnerabilities-top-20`. |
| `reason` | body | string | No | Required for `avit-close` and `avit-reverse`. It is written to each AVIT. Cut at 1000 characters. |
| `records` | body | array of any | No | For `avit-close`: the AVITs to close, up to 5000; the rest are dropped without an error. Each has `sysId` (or `sys_id`), `number`, `state` and `active`, as a search returned them. When given, `conditions` is ignored. Give every record its `number`: without it, a running review set that holds any record of the ServiceNow instance blocks the closure. |
| `records[].sysId` | body | string | No | sys_id of the AVIT. `sys_id` works too. |
| `records[].sys_id` | body | string | No | Used when there is no `sysId`. |
| `records[].number` | body | string | No | AVIT number. Always send it, so that a running review set blocks only its own AVITs. |
| `records[].state` | body | string or integer | No | State now, kept in the history. |
| `records[].active` | body | string or boolean | No | Whether it is active now, kept in the history. |
| `conditions` | body | array of object | No | For `avit-close` without `records`: every AVIT that matches is closed. Only the first 30 are used; the rest are dropped without an error. With neither `records` nor `conditions` the job fails and closes nothing. |
| `conditions[].field` | body | string | **Yes** | AVIT field. Values: `active`, `state`, `number`, `u_repository`, `project_name`, `project_branch`, `vulnerability`, `u_security_finding_source`, `risk_rating`, `normalized_severity`. |
| `conditions[].operator` | body | string | **Yes** | How to compare. Values: `=`, `!=`, `LIKE`, `NOT LIKE`, `STARTSWITH`, `ENDSWITH`, `ISEMPTY`, `ISNOTEMPTY`. |
| `conditions[].value` | body | string | No | Not needed for `ISEMPTY` and `ISNOTEMPTY`. It must not contain `^` or a line break. |
| `conditions[].join` | body | string | No | How it is joined to the condition before it. Values: `AND`, `OR`. Default: `AND`. |
| `actionId` | body | string | No | Required for `avit-reverse`: the id of the closure to reverse. |
| `project` | body | string | No | Required for `triage`: the Semgrep project. Limits: at most 200 characters. |
| `mode` | body | string | No | For `triage`: `sast` or `secrets`. Anything else counts as `sast`. Values: `sast`, `secrets`. Default: `sast`. |
| `rule` | body | string | No | Required for `triage` in `sast` mode: the rule whose open findings are ignored. Limits: at most 300 characters. |
| `secretType` | body | string | No | Required for `triage` in `secrets` mode. Limits: at most 200 characters. |
| `note` | body | string | No | Required for `triage`: the note saved with each finding. Cut at 1000 characters. |

```json
{
  "kind": "find",
  "names": [
    "REPOSITORY_NAME"
  ],
  "organization": "none"
}
```

| Status | Answer |
| --- | --- |
| 200 | `jobId`. The work has only been started: failures, an unknown loadout for example, show up later in the job. |
| 400 | The kind is unknown, or a field that it needs is missing or invalid. |
| 409 | A job of the same kind is running. `record_in_review_set`: a running review set holds an AVIT that the job could change. `organization_changed`: `organization` is missing or does not match what is open. `paused`: GitHub does not confirm now that you are a member. `suspended`: the open organization is suspended. |

### `GET /api/sidekick/jobs/{id}`

Returns the state, progress and result of a Sidekick job.

**Permission:** `read`.

Poll it until `state` is `done`, `cancelled` or `error`.

Jobs are kept in memory: only the last 30, and none after a restart. `done` can still include failed records, so check the counts in `result`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | The `jobId` from starting the job. |

| Status | Answer |
| --- | --- |
| 200 | `id`, `kind`, `state` (`running`, `cancelling`, `done`, `cancelled` or `error`), `progress`, `log` (the last 20 lines), `result` and `error`. `result` depends on the kind: `report` gives `runId`, `workbook`, `rows` and `failed`; `find` gives `results` and `skipped`; `powered` gives `refreshedAt`, `entries`, `unresolved` and `considered`; `avit-close` gives `actionId`, `closed`, `failed` and `cancelled`; `avit-reverse` gives `actionId`, `reopened` and `failed`; `triage` gives `triaged`, `seeds` and `complete`. |
| 404 | The job is unknown or belongs to another organization. |

### `POST /api/sidekick/jobs/{id}/cancel`

Asks a running job to stop.

**Permission:** `review`.

Poll the job to see when it has ended.

Changes already made in ServiceNow or Semgrep stay. A cancelled `avit-close` or `triage` can end as `done` with partial counts, and `avit-reverse`, `find` and `powered` run to the end once started.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | The `jobId` from starting the job. |

| Status | Answer |
| --- | --- |
| 200 | `state`: `cancelling`, or the final state when the job had already ended. |
| 404 | The job is unknown or belongs to another organization. |

## Integrations

### `GET /api/management/connections`

Lists the saved tracker and source-control connections and the providers that can be connected.

**Permission:** `read`.

Call it first to find connection ids and the form fields of each provider.

Saved secrets are never returned. While an organization is open on the desktop, these are the connections of the organization, not your own, and the answer is read from the team library.

| Status | Answer |
| --- | --- |
| 200 | `connections` (each with `id`, `name`, `kind`, `provider`, `enabled`, `isDefault`, `hasToken`, `hasPassword`, `hasPrivateKey` and the provider fields) and `providers` (each with `id`, `label`, `kind`, `fields`, `secrets`). With an organization open the connections also have `hasClientSecret` and `hasApiKey`, and the answer has `organization` and `organizationModel`; each connection then has `revision`, `changedBy`, `changedAt` and `secrets`. |
| 403 | `not_member`: you have no access to the open organization any more. |
| 409 | `library_outdated`: the project of the open organization cannot keep connections yet. `organization_changed`: another organization was opened meanwhile. |
| 503 | `library_unavailable`: the team library cannot be reached. |

### `POST /api/management/connections`

Adds or edits a connection without testing it.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

Use POST /api/management/connections/connect to have it tested first.

Changes settings and needs the administrator role. While an organization is open an unknown field is refused, and a connection may be saved without its secret.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Desktop only: the id of the open organization. Required for a change while an organization is open; leave it out when none is open. A mismatch is refused. |
| `provider` | body | string | **Yes** | A provider id from `providers` in GET /api/management/connections. `servicenow`, `semgrep`, `sonarqube` and the model services exist only with an organization open. It cannot be changed on an existing connection. Values: `jira`, `azure-boards`, `github-issues`, `defectdojo`, `github`, `github-enterprise-cloud`, `github-enterprise-server`, `github-app`, `azure-devops`, `gitlab`, `bitbucket`, `bitbucket-server`, `servicenow`, `semgrep`, `sonarqube`, `claude`, `bedrock`, `foundry`, `openai`, `gemini`, `grok`. |
| `kind` | body | string | **Yes** | Must be the kind of the provider: `tracker` or `scm`. An open organization also has `scanner`, `model` and `records`. Values: `tracker`, `scm`, `scanner`, `model`, `records`. |
| `name` | body | string | **Yes** | 1 to 100 characters. Limits: at most 100 characters. |
| `id` | body | string | No | Id of the connection to edit. Leave it out to add one. |
| `enabled` | body | boolean | No | Default true; only false turns it off. Default: `true`. |
| `isDefault` | body | boolean | No | Default false. Makes it the default of its provider; ignored when `enabled` is false. Default: `false`. |
| `baseUrl` | body | string | No | HTTPS address of the server. Required for `jira`, `defectdojo`, `github-enterprise-server`, `bitbucket-server` and `sonarqube`; optional for `gitlab`, `github-app`, `github-enterprise-cloud`, `semgrep` and `claude`. Limits: at most 300 characters. |
| `organization` | body | string | No | Organization, owner, workspace or group name, not an address. Required for `azure-boards`, `azure-devops` and `bitbucket`; optional for `github`, the GitHub Enterprise providers and `gitlab`. Limits: at most 255 characters. |
| `project` | body | string | No | Project. Required for `jira` (the project key) and `azure-boards`. Limits: at most 200 characters. |
| `repository` | body | string | No | Required for `github-issues`: `owner/repository`. Limits: at most 200 characters. |
| `issueType` | body | string | No | Type of the tickets, such as `Task` or `Bug`. Required for `jira` and `azure-boards`. Limits: at most 200 characters. |
| `username` | body | string | No | Account email. Required for `jira`, and for `azure-devops` with `signIn` set to `entra-password`. Limits: at most 200 characters. |
| `closeTransitionId` | body | string | No | For `jira`: id of the transition that closes a false positive, 1 to 10 digits. Limits: at most 200 characters. |
| `triageQuery` | body | string | No | For `jira`: JQL that finds the security issues. Default: the whole project. Limits: at most 1000 characters. |
| `closeState` | body | string | No | For `azure-boards`: the closed state. Default: `Closed`. Limits: at most 200 characters. |
| `test` | body | string | No | Required for `defectdojo`: numeric id of the test that new findings go into. Limits: at most 200 characters. |
| `signIn` | body | string | No | For `azure-devops`: a personal access token, or a Microsoft Entra username and password. Values: `pat`, `entra-password`. Default: `pat`. |
| `tenantId` | body | string | No | For `azure-devops` with `entra-password`: directory id, a verified domain or `organizations`. Limits: at most 200 characters. |
| `clientId` | body | string | No | Application (client) id. Required for `azure-devops` with `entra-password`, and for `servicenow`. Limits: at most 200 characters. |
| `email` | body | string | No | For `bitbucket`: Atlassian account email. Send it with an API token, leave it out with an access token. Limits: at most 200 characters. |
| `appId` | body | string | No | Required for `github-app`: the App id. Limits: at most 64 characters. |
| `installationId` | body | string | No | Required for `github-app`: the installation id. Limits: at most 20 characters. |
| `instance` | body | string | No | Required for `servicenow`, only with an organization open: HTTPS address of the instance. Limits: at most 200 characters. |
| `isstTable` | body | string | No | For `servicenow`, only with an organization open: name of the ISST table. Limits: at most 80 characters. |
| `falsePositiveState` | body | string | No | For `servicenow`, only with an organization open: state number of a false positive. Limits: at most 7 characters. |
| `falsePositiveSubstate` | body | string | No | For `servicenow`, only with an organization open: substate number of a false positive. Limits: at most 7 characters. |
| `view` | body | string | No | For `servicenow`, only with an organization open: name of the view. Limits: at most 80 characters. |
| `taskClosedState` | body | string | No | For `servicenow`, only with an organization open: closed state number of catalog tasks. Limits: at most 7 characters. |
| `deployment` | body | string | No | For `semgrep`, only with an organization open: deployment slug. Limits: at most 100 characters. |
| `repositoryUrl` | body | string | No | For `sonarqube`, only with an organization open: HTTPS address of the source. Limits: at most 300 characters. |
| `region` | body | string | No | Required for `bedrock`, only with an organization open: AWS region. Limits: at most 200 characters. |
| `resource` | body | string | No | Required for `foundry`, only with an organization open: resource name. Limits: at most 200 characters. |
| `token` | body | string | No | API token, without spaces. For every provider except `github-app`, `azure-devops` with `entra-password`, `servicenow` and the model services. Needed for a new connection saved on this computer. When editing, leave it out to keep the saved one; a changed destination or account needs it again. Limits: at most 8192 characters. |
| `password` | body | string | No | For `azure-devops` with `entra-password`. Needed for a new connection saved on this computer. When editing, leave it out to keep the saved one; a changed destination or account needs it again. Limits: at most 1024 characters. |
| `privateKey` | body | string | No | For `github-app`: the content of the .pem file, an RSA key. Needed for a new connection saved on this computer. When editing, leave it out to keep the saved one; a changed destination or account needs it again. Limits: at most 16384 characters. |
| `clientSecret` | body | string | No | For `servicenow`, only with an organization open: OAuth client secret. |
| `apiKey` | body | string | No | For the model services, only with an organization open: API key. |
| `revision` | body | integer | No | Only while an organization is open: the `revision` of the connection being edited. Default 0, for a new one. Default: `0`. |
| `model` | body | string | No | For a model service: the ID of the model it runs. For `foundry`, the deployment name. Limits: at most 200 characters. |
| `effort` | body | string | No | For a model service: the effort level. The levels depend on the model; empty means the default. Values: ``, `low`, `medium`, `high`, `xhigh`, `max`. |
| `family` | body | string | No | For `foundry`: whether the deployment is a Claude model. Required with `model`. Values: ``, `claude`, `other`. |
| `useForOrganization` | body | boolean | No | For a model service: also makes its model the organization model. It needs `model` and a saved or typed `apiKey`. When only this step fails, the answer has the code `saved_not_chosen`. Default: `false`. |
| `organizationModelFrom` | body | integer or null | No | With `useForOrganization`: the `id` of the `organizationModel` you started from, or null when there was none. Default: `null`. |

```json
{
  "provider": "github",
  "kind": "scm",
  "name": "Example connection",
  "token": "YOUR_TOKEN",
  "enabled": false
}
```

| Status | Answer |
| --- | --- |
| 200 | `connection` (the saved one) and `connections` (all). While an organization is open, the same answer as GET /api/management/connections. |
| 400 | A field is missing or invalid, or a changed destination or account needs the secret again. |
| 403 | With an organization open, the team library refuses it: `forbidden` or `not_member`. |
| 404 | The connection to edit does not exist. |
| 409 | There are 100 connections already, the Azure DevOps organization is already connected, or a connection with ticket history would get another destination. With an organization open: `organization_changed`: `organization` does not name the open one. `secrets_unavailable`: the team library cannot store secrets. `changed_meanwhile`: someone else changed the connection first. `paused`: GitHub does not confirm now that you are a member. `suspended`: the organization is suspended. `library_outdated`: the team library cannot keep connections yet. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library cannot be reached. `not_sealed`: the secret could not be encrypted, and nothing was saved. |

### `POST /api/management/connections/connect`

Tests a connection with its provider and saves it only when the test succeeds.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

This is the usual way for a script to add a connection.

Contacts the provider, and AWS when a Parameter Store reference is used. A failed test saves nothing. While an organization is open it only saves, without a test, exactly as POST /api/management/connections does.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | Desktop only: the id of the open organization. Required for a change while an organization is open; leave it out when none is open. A mismatch is refused. |
| `provider` | body | string | **Yes** | A provider id from `providers` in GET /api/management/connections. `servicenow`, `semgrep`, `sonarqube` and the model services exist only with an organization open. It cannot be changed on an existing connection. Values: `jira`, `azure-boards`, `github-issues`, `defectdojo`, `github`, `github-enterprise-cloud`, `github-enterprise-server`, `github-app`, `azure-devops`, `gitlab`, `bitbucket`, `bitbucket-server`, `servicenow`, `semgrep`, `sonarqube`, `claude`, `bedrock`, `foundry`, `openai`, `gemini`, `grok`. |
| `kind` | body | string | **Yes** | Must be the kind of the provider: `tracker` or `scm`. An open organization also has `scanner`, `model` and `records`. Values: `tracker`, `scm`, `scanner`, `model`, `records`. |
| `name` | body | string | **Yes** | 1 to 100 characters. Limits: at most 100 characters. |
| `id` | body | string | No | Id of the connection to edit. Leave it out to add one. |
| `enabled` | body | boolean | No | Default true; only false turns it off. Default: `true`. |
| `isDefault` | body | boolean | No | Default false. Makes it the default of its provider; ignored when `enabled` is false. Default: `false`. |
| `baseUrl` | body | string | No | HTTPS address of the server. Required for `jira`, `defectdojo`, `github-enterprise-server`, `bitbucket-server` and `sonarqube`; optional for `gitlab`, `github-app`, `github-enterprise-cloud`, `semgrep` and `claude`. Limits: at most 300 characters. |
| `organization` | body | string | No | Organization, owner, workspace or group name, not an address. Required for `azure-boards`, `azure-devops` and `bitbucket`; optional for `github`, the GitHub Enterprise providers and `gitlab`. Limits: at most 255 characters. |
| `project` | body | string | No | Project. Required for `jira` (the project key) and `azure-boards`. Limits: at most 200 characters. |
| `repository` | body | string | No | Required for `github-issues`: `owner/repository`. Limits: at most 200 characters. |
| `issueType` | body | string | No | Type of the tickets, such as `Task` or `Bug`. Required for `jira` and `azure-boards`. Limits: at most 200 characters. |
| `username` | body | string | No | Account email. Required for `jira`, and for `azure-devops` with `signIn` set to `entra-password`. Limits: at most 200 characters. |
| `closeTransitionId` | body | string | No | For `jira`: id of the transition that closes a false positive, 1 to 10 digits. Limits: at most 200 characters. |
| `triageQuery` | body | string | No | For `jira`: JQL that finds the security issues. Default: the whole project. Limits: at most 1000 characters. |
| `closeState` | body | string | No | For `azure-boards`: the closed state. Default: `Closed`. Limits: at most 200 characters. |
| `test` | body | string | No | Required for `defectdojo`: numeric id of the test that new findings go into. Limits: at most 200 characters. |
| `signIn` | body | string | No | For `azure-devops`: a personal access token, or a Microsoft Entra username and password. Values: `pat`, `entra-password`. Default: `pat`. |
| `tenantId` | body | string | No | For `azure-devops` with `entra-password`: directory id, a verified domain or `organizations`. Limits: at most 200 characters. |
| `clientId` | body | string | No | Application (client) id. Required for `azure-devops` with `entra-password`, and for `servicenow`. Limits: at most 200 characters. |
| `email` | body | string | No | For `bitbucket`: Atlassian account email. Send it with an API token, leave it out with an access token. Limits: at most 200 characters. |
| `appId` | body | string | No | Required for `github-app`: the App id. Limits: at most 64 characters. |
| `installationId` | body | string | No | Required for `github-app`: the installation id. Limits: at most 20 characters. |
| `instance` | body | string | No | Required for `servicenow`, only with an organization open: HTTPS address of the instance. Limits: at most 200 characters. |
| `isstTable` | body | string | No | For `servicenow`, only with an organization open: name of the ISST table. Limits: at most 80 characters. |
| `falsePositiveState` | body | string | No | For `servicenow`, only with an organization open: state number of a false positive. Limits: at most 7 characters. |
| `falsePositiveSubstate` | body | string | No | For `servicenow`, only with an organization open: substate number of a false positive. Limits: at most 7 characters. |
| `view` | body | string | No | For `servicenow`, only with an organization open: name of the view. Limits: at most 80 characters. |
| `taskClosedState` | body | string | No | For `servicenow`, only with an organization open: closed state number of catalog tasks. Limits: at most 7 characters. |
| `deployment` | body | string | No | For `semgrep`, only with an organization open: deployment slug. Limits: at most 100 characters. |
| `repositoryUrl` | body | string | No | For `sonarqube`, only with an organization open: HTTPS address of the source. Limits: at most 300 characters. |
| `region` | body | string | No | Required for `bedrock`, only with an organization open: AWS region. Limits: at most 200 characters. |
| `resource` | body | string | No | Required for `foundry`, only with an organization open: resource name. Limits: at most 200 characters. |
| `token` | body | string | No | API token, without spaces. For every provider except `github-app`, `azure-devops` with `entra-password`, `servicenow` and the model services. Needed for a new connection saved on this computer. When editing, leave it out to keep the saved one; a changed destination or account needs it again. Limits: at most 8192 characters. |
| `password` | body | string | No | For `azure-devops` with `entra-password`. Needed for a new connection saved on this computer. When editing, leave it out to keep the saved one; a changed destination or account needs it again. Limits: at most 1024 characters. |
| `privateKey` | body | string | No | For `github-app`: the content of the .pem file, an RSA key. Needed for a new connection saved on this computer. When editing, leave it out to keep the saved one; a changed destination or account needs it again. Limits: at most 16384 characters. |
| `clientSecret` | body | string | No | For `servicenow`, only with an organization open: OAuth client secret. |
| `apiKey` | body | string | No | For the model services, only with an organization open: API key. |
| `tokenParameter` | body | object | No | Instead of `token`: the AWS Parameter Store entry that holds it, read with your AWS session. Refused on the hosted web app and while an organization is open. |
| `tokenParameter.parameter` | body | string | **Yes** | Parameter Store name or ARN. Limits: at most 2048 characters. |
| `tokenParameter.profile` | body | string | No | AWS profile. Limits: at most 128 characters. |
| `tokenParameter.region` | body | string | No | AWS region, such as `us-east-1`. |
| `passwordParameter` | body | object | No | Instead of `password`: the AWS Parameter Store entry that holds it, read with your AWS session. Refused on the hosted web app and while an organization is open. |
| `passwordParameter.parameter` | body | string | **Yes** | Parameter Store name or ARN. Limits: at most 2048 characters. |
| `passwordParameter.profile` | body | string | No | AWS profile. Limits: at most 128 characters. |
| `passwordParameter.region` | body | string | No | AWS region, such as `us-east-1`. |
| `privateKeyParameter` | body | object | No | Instead of `privateKey`: the AWS Parameter Store entry that holds it, read with your AWS session. Refused on the hosted web app and while an organization is open. |
| `privateKeyParameter.parameter` | body | string | **Yes** | Parameter Store name or ARN. Limits: at most 2048 characters. |
| `privateKeyParameter.profile` | body | string | No | AWS profile. Limits: at most 128 characters. |
| `privateKeyParameter.region` | body | string | No | AWS region, such as `us-east-1`. |
| `revision` | body | integer | No | Only while an organization is open: the `revision` of the connection being edited. Default 0, for a new one. Default: `0`. |
| `model` | body | string | No | For a model service: the ID of the model it runs. For `foundry`, the deployment name. Limits: at most 200 characters. |
| `effort` | body | string | No | For a model service: the effort level. The levels depend on the model; empty means the default. Values: ``, `low`, `medium`, `high`, `xhigh`, `max`. |
| `family` | body | string | No | For `foundry`: whether the deployment is a Claude model. Required with `model`. Values: ``, `claude`, `other`. |
| `useForOrganization` | body | boolean | No | For a model service: also makes its model the organization model. It needs `model` and a saved or typed `apiKey`. When only this step fails, the answer has the code `saved_not_chosen`. Default: `false`. |
| `organizationModelFrom` | body | integer or null | No | With `useForOrganization`: the `id` of the `organizationModel` you started from, or null when there was none. Default: `null`. |

```json
{
  "provider": "github",
  "kind": "scm",
  "name": "Example connection",
  "token": "YOUR_TOKEN",
  "enabled": false
}
```

| Status | Answer |
| --- | --- |
| 200 | `connection` (the saved one) and `connections` (all). While an organization is open, the same answer as GET /api/management/connections. |
| 400 | A field is missing or invalid, a changed destination or account needs the secret again, both a secret and its Parameter Store reference are sent, Microsoft Entra refuses the sign-in, or the server is on a private network that is not allowed. |
| 403 | The provider refuses the credential. With an organization open, the team library refuses it: `forbidden` or `not_member`. |
| 404 | The connection to edit does not exist. |
| 409 | There are 100 connections already, the Azure DevOps organization is already connected, or a connection with ticket history would get another destination. With an organization open: `organization_changed`: `organization` does not name the open one. `secrets_unavailable`: the team library cannot store secrets. `changed_meanwhile`: someone else changed the connection first. `paused`: GitHub does not confirm now that you are a member. `suspended`: the organization is suspended. `library_outdated`: the team library cannot keep connections yet. |
| 500 | GitHub refuses the App, or cannot be reached for it. |
| 502 | The provider fails or cannot be reached, or Parameter Store cannot be read. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library cannot be reached. `not_sealed`: the secret could not be encrypted, and nothing was saved. |

### `GET /api/management/connections/import/{source}`

Lists what the ThreatLint command line has saved that is not a connection yet, by name only.

**Permission:** `read`.

Always an empty list while an organization is open.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `source` | path | string | **Yes** | `ado` (Azure DevOps organizations) or `github-app`. Values: `ado`, `github-app`. |

| Status | Answer |
| --- | --- |
| 200 | `items`, a list of names. |
| 404 | The source is unknown, or this is the hosted web app. |
| 503 | The Azure DevOps settings of the command line cannot be read. |

### `POST /api/management/connections/import/{source}`

Tests and saves everything that the matching GET lists, as new connections.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

The command line keeps its own copy.

Contacts Azure DevOps or GitHub with the saved credential, and saves that credential, encrypted, with the connection.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `source` | path | string | **Yes** | `ado` or `github-app`. Values: `ado`, `github-app`. |

| Status | Answer |
| --- | --- |
| 200 | `imported` (names), `failed` (for `ado`, each with `organization` and `reason`) and `connections`. |
| 400 | The GitHub App key comes from an environment variable, or its file cannot be read. |
| 403 | GitHub refuses the App credential. |
| 404 | No GitHub App is saved, the source is unknown, or this is the hosted web app. |
| 409 | Everything is already connected, or there are 100 connections already. `not_available`: an organization is open. |
| 500 | GitHub refuses the App, or cannot be reached for it. |
| 502 | GitHub fails or cannot be reached. |
| 503 | The Azure DevOps settings of the command line cannot be read. |

### `POST /api/management/connections/{id}/default`

Makes an enabled connection the default of its provider.

**Permission:** `manageSettings`.

The earlier default of that provider is cleared.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |
| `organization` | query | string | No | Desktop only: the id of the open organization. Required for a change while an organization is open; leave it out when none is open. A mismatch is refused. |

| Status | Answer |
| --- | --- |
| 200 | `connection` and `connections`. While an organization is open, the same answer as GET /api/management/connections. |
| 403 | With an organization open, the team library refuses it: `forbidden` or `not_member`. |
| 404 | The connection does not exist. |
| 409 | The connection is turned off or is the ServiceNow source. With an organization open: `organization_changed`: `organization` does not name the open one. `paused`: GitHub does not confirm now that you are a member. `suspended`: the organization is suspended. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library cannot be reached. |

### `DELETE /api/management/connections/{id}`

Removes a connection.

**Permission:** `manageSettings`.

Its row is kept for the history, without its secrets.

Erases the saved secrets of the connection at once; there is no confirm field and no undo.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |
| `organization` | query | string | No | Desktop only: the id of the open organization. Required for a change while an organization is open; leave it out when none is open. A mismatch is refused. |

| Status | Answer |
| --- | --- |
| 200 | `ok` and `connections`. While an organization is open, the same answer as GET /api/management/connections. |
| 403 | With an organization open, the team library refuses it: `forbidden` or `not_member`. |
| 404 | The connection does not exist. |
| 409 | The connection has tracked findings or ticket operations: turn it off instead. `organization_changed`: `organization` does not name the open one. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library cannot be reached. |

### `POST /api/management/connections/{id}/test`

Checks with the provider that a saved connection still works.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

A turned-off connection saved on this computer can be tested too.

Contacts the provider with the saved secret. It changes nothing there.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |

| Status | Answer |
| --- | --- |
| 200 | `ok`: true. A failed test is an error answer. |
| 400 | The server is on a private network that is not allowed, the saved settings are not valid any more, or Microsoft Entra refuses the sign-in. |
| 403 | The provider refuses the credential. |
| 404 | The connection does not exist. |
| 409 | It is the ServiceNow source, which is checked in Settings. With an organization open, its secret cannot be used here: `not_usable`, `secrets_unavailable` or `unreadable`. |
| 500 | GitHub refuses the App, or cannot be reached for it. |
| 502 | The provider fails or cannot be reached. |
| 503 | `library_unavailable`: with an organization open, the team library cannot be reached, or GitHub refuses the App. |

### `POST /api/management/connections/{id}/activate`

Connects a saved source-control connection as a live source for this session, so that its repositories and branches can be listed and checked out.

**Permission:** `review`. Uses a saved connection, a sign-in or a key you send.

Contacts the provider. For a GitHub App or a Microsoft Entra sign-in it first gets a short-lived token. Activating the same connection again reuses the live source.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |

| Status | Answer |
| --- | --- |
| 200 | `ok` and `connection` (`id`, `provider`, `label`, `account`, `host`). Use this `connection.id` in the /api/scm routes; it is not the id of the saved connection. |
| 400 | It is not a source-control connection, or Microsoft Entra refuses the sign-in. |
| 404 | The connection does not exist. |
| 409 | The connection is turned off. With an organization open: `not_usable`, `secrets_unavailable`, `unreadable` or `organization_changed`. |
| 500 | The provider refuses the credential or cannot be reached. |
| 502 | Microsoft Entra cannot be reached. |
| 503 | `library_unavailable`: with an organization open, the team library cannot be reached, or the provider refuses the credential. |

### `GET /api/management/connections/{id}/history`

Lists who changed a connection of the open organization, and what they changed, newest first.

**Permission:** `read`.

Exists only on a desktop Workbench with a team library, while an organization is open. It reads from the team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the saved connection. |

| Status | Answer |
| --- | --- |
| 200 | `id`, `name` and `entries` (each with `at`, `by`, `text` and `changes`, a list of `label`, `from`, `to`). |
| 403 | `not_member`: you have no access to the open organization any more. |
| 404 | No organization is open, or the connection is not there. |
| 409 | `library_outdated`: the project of the open organization cannot keep connections yet. `organization_changed`: another organization was opened meanwhile. |
| 503 | `library_unavailable`: the team library cannot be reached. |

### `POST /api/management/connections/organization-model`

Chooses the connection whose model the open organization reviews with, or none.

**Permission:** `manageSettings`.

Changes the model for every member who did not choose their own. The connection must be a model service that is turned on, with a model and a saved API key. Exists only on a desktop Workbench with a team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | **Yes** | Id of the open organization. |
| `integration` | body | string or null | **Yes** | Id of the connection, or null to choose none. |
| `from` | body | integer or null | No | The `id` of the `organizationModel` you started from, so that a change by someone else is noticed. Null when there was none. Default: `null`. |

```json
{
  "integration": "6f1c2a52-6f0e-4b5e-9d0c-0d8f6b1f2a10",
  "from": null
}
```

| Status | Answer |
| --- | --- |
| 200 | The same answer as GET /api/management/connections: `organization`, `organizationModel`, `connections` and `providers`. |
| 400 | `invalid`: the connection is not a model service, is turned off, or has no model or API key. |
| 403 | `forbidden` or `not_member`: the team library refuses it. |
| 404 | `not_found`: the connection is no longer there. |
| 409 | `organization_changed`: `organization` does not name the open one. `changed_meanwhile`: someone else changed the choice first. `paused`: GitHub does not confirm now that you are a member. `suspended`: the organization is suspended. `library_outdated`: the team library cannot choose a model yet. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library cannot be reached. |

### `POST /api/management/connections/models`

Lists the models that a key of an organization can use.

**Permission:** `manageSettings`. Uses a saved connection, a sign-in or a key you send.

Asks the service with the key you send, or with the saved key of connection `id`. It never uses a key, address or region that is configured on the computer, and it saves nothing. A saved key is only used for the address it was saved for. Exists only on a desktop Workbench with a team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | **Yes** | Id of the open organization. |
| `provider` | body | string | **Yes** | The model service. Values: `claude`, `bedrock`, `foundry`, `openai`, `gemini`, `grok`. |
| `id` | body | string | No | Id of a saved connection. Its key is used when `apiKey` is empty. |
| `apiKey` | body | string | No | The API key. It is used for this request only. |
| `baseUrl` | body | string | No | For `claude`: gateway address. Limits: at most 300 characters. |
| `region` | body | string | No | For `bedrock`: AWS region. Required. Limits: at most 200 characters. |
| `resource` | body | string | No | For `foundry`: resource name. Required. Limits: at most 200 characters. |
| `family` | body | string | No | For `foundry`: whether the deployment is a Claude model. Values: ``, `claude`, `other`. |

```json
{
  "provider": "claude",
  "id": "6f1c2a52-6f0e-4b5e-9d0c-0d8f6b1f2a10"
}
```

| Status | Answer |
| --- | --- |
| 200 | `models` (at most 2000 objects with `id` and `name`) and `manual`. The key is never returned. |
| 400 | No key, a missing or invalid address, or an address other than the one the saved key is for. |
| 403 | `forbidden` or `not_member`: the team library refuses it. |
| 404 | `not_found`: the connection is no longer there. |
| 409 | `organization_changed`: `organization` does not name the open one. `paused`: GitHub does not confirm now that you are a member. `unreadable`: the saved key cannot be opened. `secrets_unavailable`: the team library has no credential service. |
| 502 | The service refused the key or could not be reached. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library cannot be reached. |

## Issue tracking

### `GET /api/management/issue-sources`

Lists the trackers that issues can be pulled from: each enabled tracker connection, and ServiceNow with the settings of the current profile.

**Permission:** `read`.

ServiceNow is always listed, with the id `servicenow-avit`; `available` says whether it is set up. Both lists are empty while an organization is open on the desktop.

| Status | Answer |
| --- | --- |
| 200 | `sources` (each with `id`, `provider`, `name`, `available`, and `error` when it cannot be used) and `providers`. |

### `GET /api/management/findings`

Lists every ticket that ThreatLint tracks, with its last known state.

**Permission:** `read`.

Answers what is stored; it does not ask the trackers. Both lists are empty while an organization is open on the desktop.

| Status | Answer |
| --- | --- |
| 200 | `findings` (each with `id`, `connectionId`, `provider`, `externalId`, `title`, `state`, `url`, `severity`, `disposition` and `updatedAt`, and `reportId` and `findingId` for a ticket made from a report) and `connections`. |

### `GET /api/management/audit`

Lists what was done with connections and tickets, newest first.

**Permission:** `read`.

The last 2,000 entries are kept.

The list is empty while an organization is open on the desktop.

| Status | Answer |
| --- | --- |
| 200 | `audit`, a list of entries with `id`, `timestamp`, `actor`, `action`, `target` and `outcome`. |

### `POST /api/management/findings/pull`

Reads one page of issues from each of several trackers and adds or updates them in the list of tracked tickets.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

Call it again with the returned cursors to read further pages.

Contacts each tracker, but changes nothing there. A failing source does not fail the call: read `error` of each source. The whole call is limited to 60 seconds. No other body field is accepted.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `sources` | body | array of object | **Yes** | 1 to 10 different sources to read one page from. Limits: at most 10 entries. |
| `sources[].connectionId` | body | string | **Yes** | An id from GET /api/management/issue-sources. Each source may be named once. |
| `sources[].cursor` | body | string or null | No | `nextCursor` of the previous answer, with the same `filters`. Leave it out for the first page. Limits: at most 4096 characters. |
| `sources[].filters` | body | object | No | Which issues to read. Filters that the source does not take are reported in its `error`. |
| `sources[].filters.state` | body | string | No | Which issues to read. For ServiceNow, the number that it uses for the state instead of these values. Values: `all`, `open`, `closed`. Default: `all`. |
| `sources[].filters.issueType` | body | string | No | Only for Jira and Azure Boards. Default: the issue type of the connection. Limits: at most 200 characters. |
| `sources[].filters.riskRating` | body | string | No | Risk rating, as the number ServiceNow uses for it. |
| `sources[].filters.substate` | body | string | No | Substate, as the number ServiceNow uses for it. |
| `sources[].filters.assignmentGroup` | body | string | No | sys_id of the assignment group. |
| `sources[].filters.source` | body | string | No | Finding source. Limits: at most 100 characters. |
| `sources[].filters.createdFrom` | body | string | No | First day of creation, as YYYY-MM-DD. |
| `sources[].filters.createdTo` | body | string | No | Last day of creation, on or after `createdFrom`, as YYYY-MM-DD. |
| `sources[].filters.scm` | body | string | No | Source code manager. Values: `github`, `ado`. |
| `sources[].filters.organization` | body | string | No | Organization in the source code manager. Limits: at most 200 characters. |
| `sources[].filters.project` | body | string | No | Azure DevOps project. Only with `scm` `ado`. Limits: at most 200 characters. |
| `sources[].filters.repository` | body | string | No | Repository. Limits: at most 200 characters. |
| `sources[].filters.branch` | body | string | No | Branch. Limits: at most 200 characters. |
| `sources[].filters.findingType` | body | string | No | Kind of finding. Values: `sast`, `sca`, `secrets`, `dast`. |

```json
{
  "sources": [
    {
      "connectionId": "CONNECTION_ID",
      "filters": {
        "state": "open"
      }
    }
  ]
}
```

| Status | Answer |
| --- | --- |
| 200 | `findings` (the tickets of these pages) and `sources` (each with `connectionId`, `imported`, `nextCursor`, and `error` when that source failed). `nextCursor` is null after the last page. |
| 400 | `sources` is not a list of 1 to 10 different sources, or the body has another field. |
| 409 | `not_available`: an organization is open on the desktop. |

### `POST /api/management/findings/import`

Reads specific tickets from one tracker and adds them to the list of tracked tickets.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

Contacts the tracker, but changes nothing there. It also settles an earlier ticket creation that could not be confirmed, when the ticket holds its ThreatLint reference.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connectionId` | body | string | **Yes** | An enabled tracker connection, not ServiceNow. |
| `ids` | body | array of string or integer or string | **Yes** | 1 to 100 ticket ids: a list, or one text separated by spaces or commas. The form depends on the tracker, for example `SEC-12`, `42` or `DOJO-123`. |

```json
{
  "connectionId": "CONNECTION_ID",
  "ids": [
    "42"
  ]
}
```

| Status | Answer |
| --- | --- |
| 200 | `findings` (the imported ones) and `errors` (each with `id` and `error`). |
| 400 | There are no ids or more than 100, an id does not fit the tracker, or the connection is not a tracker. Nothing is imported. |
| 404 | The connection is not found. |
| 409 | The connection is ServiceNow or is disabled, or `not_available`: an organization is open on the desktop. |

### `POST /api/management/findings/create`

Creates a ticket in a tracker from one finding of a saved report.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

Asking again for the same finding and connection answers the ticket made before.

Writes to the tracker, and sends the text of the finding there. There is no confirm field. After a 502, look in the tracker first and import the ticket if it is there.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connectionId` | body | string | **Yes** | An enabled tracker connection, not ServiceNow. |
| `reportId` | body | string | **Yes** | Id of a saved report, at most 100 characters. Limits: at most 100 characters. |
| `findingId` | body | string | **Yes** | Id of the finding in that report, such as `CR-001`. |

```json
{
  "connectionId": "CONNECTION_ID",
  "reportId": "REPORT_ID",
  "findingId": "CR-001"
}
```

| Status | Answer |
| --- | --- |
| 200 | `finding` (the tracked ticket), and `existing`: true when it had been created before. |
| 400 | The report id or finding id is malformed, the connection is not a tracker, or its server is on a private network that is not allowed here. |
| 403 | The tracker refused the credentials of the connection. No ticket was made. |
| 404 | The connection or the report is not found. |
| 409 | The connection is ServiceNow or is disabled, the finding id is not there exactly once in the report, an earlier creation could not be confirmed, 10,000 tickets are tracked already, or `not_available`: an organization is open on the desktop. |
| 429 | The tracker limits requests. No ticket was made; wait before you try again. |
| 502 | The tracker refused the request or did not answer. When the text says that the creation could not be confirmed, the ticket may exist: look in the tracker and import it. |

### `POST /api/management/findings/sync`

Reads the current state of tracked tickets again, up to 100 in one call.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

Contacts the trackers, but changes nothing there. ServiceNow records are skipped and counted in `skippedReadOnly`.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `connectionId` | body | string | No | Only the tickets of this tracker connection. Default: all trackers. |
| `cursor` | body | string | No | `nextCursor` of the previous answer. Leave it out to start. |

```json
{
  "connectionId": "CONNECTION_ID"
}
```

| Status | Answer |
| --- | --- |
| 200 | `findings`, `errors` (each with `id` and `error`), `nextCursor` (null when done), `total` and `skippedReadOnly`. |
| 400 | The cursor is not valid, or the connection is not a tracker. |
| 404 | The connection is not found. |
| 409 | The connection is ServiceNow, whose records are refreshed by a pull, or is disabled, or `not_available`: an organization is open on the desktop. |

### `POST /api/management/findings/{id}/close`

Closes a tracked ticket as a false positive, with a verified finding of a Finding Review report as the reason.

**Permission:** `manageFindings`. Uses a saved connection, a sign-in or a key you send.

Writes to the tracker: it closes the ticket and sends the text of the finding there as the reason.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the tracked ticket (`id` in GET /api/management/findings), not its number in the tracker. |
| `confirm` | body | boolean | **Yes** | Must be true: the ticket is closed in the tracker. |
| `reportId` | body | string | **Yes** | Id of the Finding Review report. Limits: at most 100 characters. |
| `findingId` | body | string | **Yes** | Id of the finding in that report, such as `FR-001`. |

```json
{
  "confirm": false,
  "reportId": "REPORT_ID",
  "findingId": "FR-001"
}
```

| Status | Answer |
| --- | --- |
| 200 | `finding` and `verified`: true, once the tracker shows the ticket as closed. |
| 400 | `confirm` is not true, the report id or finding id is malformed, or the server of the connection is on a private network that is not allowed here. |
| 403 | The tracker refused the credentials of the connection. |
| 404 | The ticket, its connection or the report is not found. |
| 409 | The finding is not a verified FALSE POSITIVE with evidence in a Finding Review report, or does not name exactly this ticket as its original finding (not asked when ThreatLint made the ticket from this same report and finding). Also: someone else closed the ticket already, the tracker did not confirm the closure, the connection is ServiceNow or is disabled, or `not_available`: an organization is open on the desktop. |
| 502 | The tracker refused the request or did not answer. Sync the ticket to see its state. |

## Team library

### `GET /api/shared-library`

Tells whether a team library is configured and who is signed in to it.

**Permission:** `read`.

Poll it to follow a sign-in.

Answered from memory; it never waits for the library. `configError` says why a configured library cannot be used.

| Status | Answer |
| --- | --- |
| 200 | `configured` and `state` (`off`, `signed_out`, `code_sent`, `signing_in`, `confirming`, `signed_in` or `not_member`), and when a library is configured `project`, `user`, `active`, `restricted`, `consent`, `lastSync` and `notice`. With a GitHub sign-in also `method`, `person`, `signIn`, `confirm`, `error` and `organization`. |

### `POST /api/shared-library/code`

Emails a sign-in code to a member of the library.

**Permission:** `read`.

First step of the email sign-in.

Contacts the team library, which sends an email.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `email` | body | string | **Yes** | Email address of the member. Limits: at most 320 characters. |

```json
{
  "email": "user@example.com"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. `state` is `code_sent`. |
| 400 | `invalid_email`, or `sign_in_refused` or another code of the sign-in service when it refuses the request. |
| 403 | `otp_disabled` or `signup_disabled`: the address has no account. `email_address_not_authorized`: the library may not send mail to that address. |
| 409 | `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with GitHub. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/verify`

Signs in with the emailed code.

**Permission:** `read`.

Second step of the email sign-in.

Contacts the team library and replaces any earlier sign-in on this computer.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `email` | body | string | **Yes** | The address the code was sent to. Limits: at most 320 characters. |
| `code` | body | string | **Yes** | 6 to 10 digits. |

```json
{
  "email": "user@example.com",
  "code": "000000"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 400 | `invalid_email`; `invalid_code`: not 6 to 10 digits; `otp_expired`: the code is wrong or too old; `sign_in_refused` or another code of the sign-in service. |
| 403 | `not_member`: the account does not belong to the library, although it is then signed in. |
| 409 | `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with GitHub. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 500 | `not_protected`: the sign-in could not be stored safely. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/sign-in`

Starts a GitHub sign-in to the team library.

**Permission:** `read`.

The person finishes it in a browser, then it has to be confirmed.

Opens a browser where the desktop app can. It replaces a sign-in that is in progress.

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. `signIn` has `expiresAt`, `opened` and `link`, a one-time link to open when no browser was opened. |
| 409 | `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `github_off`: the library does not offer GitHub. |

### `POST /api/shared-library/sign-in/open`

Opens the link of the running GitHub sign-in in the browser again, while it is unused.

**Permission:** `read`.

Does nothing when no unused link is there or the Workbench cannot open a browser.

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 409 | `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code. |

### `POST /api/shared-library/sign-in/cancel`

Cancels the GitHub sign-in in progress.

**Permission:** `read`.

A sign-in that is already being completed is not stopped.

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 409 | `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code. |

### `POST /api/shared-library/sign-in/confirm`

Answers the question whether to continue as the GitHub account that signed in.

**Permission:** `read`.

Call it when `state` is `confirming`.

With true it replaces any earlier sign-in on this computer. A person should give this answer: `confirm` in the status names the account.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `accept` | body | boolean | **Yes** | true stores the sign-in and replaces any earlier one; false ends it. |

```json
{
  "accept": false
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 400 | `invalid_confirmation`: `accept` is not a boolean. |
| 409 | `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `nothing_to_confirm`: no sign-in waits. |
| 500 | `not_protected`: the sign-in could not be stored safely. |

### `POST /api/shared-library/welcome`

Records that the welcome dialog was answered with "Continue without signing in".

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. `welcome` is false from then on. |
| 409 | `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code. |
| 500 | `not_saved`: the change could not be saved on this computer. |

### `POST /api/shared-library/consent`

Decides whether reports saved before the sign-in are shared with the team library too.

**Permission:** `read`.

After this answer reports are published to the team library. With true that includes the ones already on this computer.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `shareExisting` | body | boolean | **Yes** | true shares earlier reports as well; false shares only new ones. Either answer turns sharing on: new reports are published to the team library from then on. |

```json
{
  "shareExisting": false
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 400 | `invalid_consent`: `shareExisting` is not a boolean. |
| 409 | `shared_library_off`: no team library is configured; `not_signed_in`; `earlier_reports_not_yours`: true is refused, because someone else has used ThreatLint on this computer. |
| 500 | `not_saved`: the change could not be saved on this computer. |

### `POST /api/shared-library/sync`

Starts publishing reports that the team library does not have yet, without waiting for it to end.

**Permission:** `read`.

Contacts the team library and uploads reports in the background.

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. It shows the state at the start; read `lastSync` later for the result. |
| 409 | `shared_library_off`: no team library is configured. |

### `POST /api/shared-library/sign-out`

Signs out of the team library on this computer.

**Permission:** `read`.

A GitHub sign-in in progress ends too.

Ends the session at the team library when it can be reached; the sign-out on this computer works either way.

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 409 | `shared_library_off`: no team library is configured. |

### `POST /api/shared-library/dismiss`

Hides the banner that suggests signing in.

**Permission:** `read`.

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. `bannerDismissed` is true. |
| 409 | `shared_library_off`: no team library is configured. |
| 500 | `not_saved`: the change could not be saved on this computer. |

## Organizations

### `POST /api/shared-library/organizations/refresh`

Reads the list of your organizations again when the last answer is over 5 minutes old.

**Permission:** `read`.

Contacts the team library. A library that cannot be reached is not an error here.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `now` | body | boolean | No | true also asks when the answer is newer, at most every 15 seconds. Default: `false`. |
| `check` | body | boolean | No | true only confirms that you still have access to the open organization, at most every 50 seconds. `now` is ignored then. Default: `false`. |

```json
{
  "check": true
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. `organization.syncedAt` says when the library last answered; `organization.state` is `offline` when it did not. |
| 409 | `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |

### `POST /api/shared-library/organizations/create`

Creates an organization and opens it.

**Permission:** `read`.

You become its administrator.

Writes to the team library and changes which organization is open.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `name` | body | string | **Yes** | 1 to 80 characters, without control or invisible characters. Limits: at most 80 characters. |
| `request` | body | string | **Yes** | A UUID you make for this attempt. Send the same one when you try again, so that only one organization is made. |

```json
{
  "name": "Example organization",
  "request": "REQUEST_UUID"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 400 | `invalid_name`: the name is empty, too long or has a hidden character. `invalid_request`: `request` is not a UUID. |
| 409 | `limit`: a limit of the library is reached; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 500 | `not_saved`: the change could not be saved on this computer. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/organizations/accept`

Accepts an invitation to an organization and opens it.

**Permission:** `read`.

Writes to the team library and changes which organization is open.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the organization, as listed in `organization.list` of GET /api/shared-library. |

```json
{
  "organization": "org_EXAMPLE"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 400 | `invalid_organization`: this is not the id of an organization. |
| 403 | `not_member`: you have no access to this organization. |
| 409 | `invitation_ended`: the person who added you is no longer an administrator; `limit`: a limit of the library is reached; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 500 | `not_saved`: the change could not be saved on this computer. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/organizations/decline`

Declines an invitation to an organization.

**Permission:** `read`.

Writes to the team library. An invitation that has already ended counts as declined.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the organization, as listed in `organization.list` of GET /api/shared-library. |

```json
{
  "organization": "org_EXAMPLE"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 400 | `invalid_organization`: this is not the id of an organization. |
| 409 | `already_accepted`: you are a member already, so leave instead; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 500 | `not_saved`: the change could not be saved on this computer. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/organizations/open`

Switches the Workbench to one of your organizations.

**Permission:** `read`.

Work started from then on belongs to it.

Changes what every later request sees: reports, connections and settings are those of the organization.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the organization, as listed in `organization.list` of GET /api/shared-library. |

```json
{
  "organization": "org_EXAMPLE"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 400 | `invalid_organization`: this is not the id of an organization. |
| 403 | `not_member`: you have no access to this organization. |
| 409 | `not_accepted`: accept the invitation first; `limit`: a limit of the library is reached; `paused`: GitHub does not confirm now that you are a member; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 500 | `not_saved`: the change could not be saved on this computer. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/organizations/not-now`

Closes the open organization on this computer, so that you work on your own again.

**Permission:** `read`.

Works without a connection. You stay a member.

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 409 | `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 500 | `not_saved`: the change could not be saved on this computer. |

### `POST /api/shared-library/organizations/leave`

Leaves an organization.

**Permission:** `read`.

Ends your own access at once; there is no confirm field. An administrator has to add you again.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the organization, as listed in `organization.list` of GET /api/shared-library. |

```json
{
  "organization": "org_EXAMPLE"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 400 | `invalid_organization`: this is not the id of an organization. |
| 403 | `not_member`: you have no access to this organization. |
| 409 | `last_admin`: you are its only administrator; `paused`: GitHub does not confirm now that you are a member; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 500 | `not_saved`: the change could not be saved on this computer. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/organizations/delete`

Deletes the open organization for all its members.

**Permission:** `manageMembers`.

Only an administrator can.

Ends the access of every member. `name` is the confirmation.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `name` | body | string | **Yes** | The exact name of the organization, as confirmation. |

```json
{
  "organization": "org_EXAMPLE",
  "name": "ORGANIZATION_NAME"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same status as GET /api/shared-library. |
| 400 | `name_differs`: `name` is not the name of the organization. `invalid_organization`: this is not the id of an organization. |
| 403 | `forbidden`: you are not an administrator of it. `not_member`: you have no access to this organization. `not_lasting`: you are an administrator only through GitHub and cannot delete it. |
| 409 | `organization_changed`: another organization is open, or none; `paused`: GitHub does not confirm now that you are a member; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 500 | `not_saved`: the change could not be saved on this computer. |
| 503 | `library_unavailable`: the team library could not be reached. |

## Organization members

### `GET /api/shared-library/members`

Lists the people of the open organization.

**Permission:** `read`.

Every member may ask.

Reads from the team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | **Yes** | Id of the open organization. |

| Status | Answer |
| --- | --- |
| 200 | `organization`, `role` (yours) and `members` (each with `githubId`, `login`, `name`, `role`, `accepted`, `you`, `addedBy`, `addedAt`). An administrator also gets `invitations` (each with `id`, `login`, `role`, `expiresAt`). |
| 400 | `invalid_organization`: this is not the id of an organization. |
| 403 | `not_member`: you have no access to this organization. |
| 409 | `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/members/find`

Looks up which GitHub account has a username.

**Permission:** `manageMembers`.

Do this before adding someone.

Sends the username to the public GitHub API, without credentials. It changes nothing.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `login` | body | string | **Yes** | GitHub username, with or without a leading @. Not an email address. |

```json
{
  "organization": "org_EXAMPLE",
  "login": "GITHUB_USERNAME"
}
```

| Status | Answer |
| --- | --- |
| 200 | `result` (`found`, `unknown`, `not_a_person`, `limited` or `unreachable`), and `account` (`githubId`, `login`, `name`) when it is `found`. |
| 400 | `invalid_login` or `invalid_organization`. |
| 403 | `forbidden`: the team library says that you are not an administrator. `not_member`: you have no access to this organization. |
| 409 | `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/members/add`

Adds the GitHub account that the find step showed to the open organization.

**Permission:** `manageMembers`.

The person still has to accept.

Writes to the team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `login` | body | string | **Yes** | GitHub username, with or without a leading @. Not an email address. |
| `githubId` | body | string | **Yes** | The `githubId` that find answered for this username. |
| `role` | body | string | **Yes** | `administrator`, `analyst` or `viewer`. Values: `administrator`, `analyst`, `viewer`. |

```json
{
  "organization": "org_EXAMPLE",
  "login": "GITHUB_USERNAME",
  "githubId": "GITHUB_ID",
  "role": "viewer"
}
```

| Status | Answer |
| --- | --- |
| 200 | The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check. |
| 400 | `invalid_login`, `invalid_role` or `invalid_organization`. |
| 403 | `forbidden`: the team library says that you are not an administrator. `not_member`: you have no access to this organization. `not_lasting`: you are an administrator only through GitHub and cannot make someone an administrator. |
| 409 | `find_first`: find has not shown this account in the last 10 minutes; `already_member`; `limit`: a limit of the library is reached; `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/members/invite`

Invites whoever signs in with a GitHub username in the next 7 days.

**Permission:** `manageMembers`.

Writes to the team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `login` | body | string | **Yes** | GitHub username, with or without a leading @. Not an email address. |
| `role` | body | string | **Yes** | `administrator`, `analyst` or `viewer`. Values: `administrator`, `analyst`, `viewer`. |

```json
{
  "organization": "org_EXAMPLE",
  "login": "GITHUB_USERNAME",
  "role": "viewer"
}
```

| Status | Answer |
| --- | --- |
| 200 | The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check. |
| 400 | `invalid_login`, `invalid_role` or `invalid_organization`. |
| 403 | `forbidden`: the team library says that you are not an administrator. `not_member`: you have no access to this organization. `not_lasting`: you are an administrator only through GitHub and cannot make someone an administrator. |
| 409 | `limit`: a limit of the library is reached; `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/members/revoke`

Withdraws an invitation that nobody has accepted.

**Permission:** `manageMembers`.

Writes to the team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `invitation` | body | string | **Yes** | `id` of an entry of `invitations`, or the `invitation` of a member who has not accepted. |

```json
{
  "organization": "org_EXAMPLE",
  "invitation": "00000000-0000-4000-8000-000000000000"
}
```

| Status | Answer |
| --- | --- |
| 200 | The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check. |
| 400 | `invalid_invitation` or `invalid_organization`. |
| 403 | `forbidden`: the team library says that you are not an administrator. `not_member`: you have no access to this organization. |
| 404 | `not_found`: the invitation is no longer there. |
| 409 | `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/members/role`

Changes the role of a member.

**Permission:** `manageMembers`.

Writes to the team library. Open invitations and additions of an administrator who loses that role can end with it; `notice` says so. For a member named by `login` GitHub may be asked for the account.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `member` | body | any | **Yes** | The person: `{ githubId }` for someone whose number the list shows, or `{ login }` for someone who was added but has not accepted. Not both. |
| `member.githubId` | body | string | No | GitHub account number, as text. |
| `member.login` | body | string | No | GitHub username, without @. |
| `role` | body | string | **Yes** | `administrator`, `analyst` or `viewer`. Values: `administrator`, `analyst`, `viewer`. |

```json
{
  "organization": "org_EXAMPLE",
  "member": {
    "login": "GITHUB_USERNAME"
  },
  "role": "viewer"
}
```

| Status | Answer |
| --- | --- |
| 200 | The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check. |
| 400 | `invalid_member`, `invalid_role` or `invalid_organization`. |
| 403 | `forbidden`: the team library says that you are not an administrator. `not_member`: you have no access to this organization. `not_lasting`: you are an administrator only through GitHub and cannot make someone an administrator. |
| 404 | `not_found`: the member is no longer there. |
| 409 | `last_admin`: the organization would have no administrator; `account_not_confirmed`: it is not certain whose account the username is; `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/members/remove`

Removes a member from the open organization.

**Permission:** `manageMembers`.

Ends the access of that person at once; there is no confirm field. For a member named by `login` GitHub may be asked for the account.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `member` | body | any | **Yes** | The person: `{ githubId }` for someone whose number the list shows, or `{ login }` for someone who was added but has not accepted. Not both. |
| `member.githubId` | body | string | No | GitHub account number, as text. |
| `member.login` | body | string | No | GitHub username, without @. |

```json
{
  "organization": "org_EXAMPLE",
  "member": {
    "login": "GITHUB_USERNAME"
  }
}
```

| Status | Answer |
| --- | --- |
| 200 | The members as GET /api/shared-library/members answers them after the change, and `notice` when there is something to check. |
| 400 | `invalid_member` or `invalid_organization`. |
| 403 | `forbidden`: the team library says that you are not an administrator. `not_member`: you have no access to this organization. |
| 404 | `not_found`: the member is no longer there. |
| 409 | `use_leave`: this is you, so leave instead; `last_admin`: the organization would have no administrator; `account_not_confirmed`: it is not certain whose account the username is; `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `list_not_read`: the change was made and only the list could not be read again, so do not repeat it. `library_unavailable`: the team library could not be reached. |

### `GET /api/shared-library/github-access`

Tells which GitHub organization the open organization is connected to.

**Permission:** `read`.

Every member may ask.

Reads from the team library. When nothing is connected and you may connect, GitHub is asked for the Threatlint app.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | **Yes** | Id of the open organization. |

| Status | Answer |
| --- | --- |
| 200 | `organization`, `available`, `link` (null when nothing is connected), `mayChange` and `app`. |
| 400 | `invalid_organization`: this is not the id of an organization. |
| 403 | `not_member`: you have no access to this organization. |
| 409 | `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/github-access/connect`

Connects the open organization to a GitHub organization.

**Permission:** `manageMembers`.

You must be an owner of the GitHub organization, and the Threatlint app must be installed there. Every member of it then gets into the open organization without an invitation, with the role you choose.

Asks GitHub and writes to the team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `githubOrganization` | body | string | **Yes** | Name of the GitHub organization as it is in its address. |
| `role` | body | string | **Yes** | What its members get: `administrator`, `analyst` or `viewer`. Values: `administrator`, `analyst`, `viewer`. |

```json
{
  "organization": "org_EXAMPLE",
  "githubOrganization": "acme-corp",
  "role": "viewer"
}
```

| Status | Answer |
| --- | --- |
| 200 | The connection as GET /api/shared-library/github-access answers it after the change. |
| 400 | `invalid_github_organization`, `invalid_role` or `invalid_organization`. |
| 403 | `not_an_owner`: GitHub does not confirm that you are an owner, or the app is not installed there, is suspended or may not read the members. `forbidden`: the team library says that you are not an administrator. `not_lasting`: you are an administrator only through GitHub and cannot change this. `not_member`: you have no access to this organization. |
| 409 | `already_connected`: this organization is connected already; `connected_elsewhere`: the GitHub organization is connected to another one; `limit`: a limit of the library is reached; `suspended`: the open organization is suspended; `github_access_off`: the library has no access through GitHub; `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `github_unavailable`: GitHub could not be asked. `list_not_read`: the change was made and only the answer could not be read again, so do not repeat it. `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/github-access/role`

Changes the role of those who join through GitHub from now on.

**Permission:** `manageMembers`.

Members who are in already keep their role.

Writes to the team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |
| `role` | body | string | **Yes** | `administrator`, `analyst` or `viewer`. Values: `administrator`, `analyst`, `viewer`. |

```json
{
  "organization": "org_EXAMPLE",
  "role": "viewer"
}
```

| Status | Answer |
| --- | --- |
| 200 | The connection as GET /api/shared-library/github-access answers it after the change. |
| 400 | `invalid_role` or `invalid_organization`. |
| 403 | `forbidden`: the team library says that you are not an administrator. `not_lasting`: you are an administrator only through GitHub and cannot change this. `not_member`: you have no access to this organization. |
| 404 | `not_found`: nothing is connected any more. |
| 409 | `github_access_off`: the library has no access through GitHub; `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `list_not_read`: the change was made and only the answer could not be read again, so do not repeat it. `library_unavailable`: the team library could not be reached. |

### `POST /api/shared-library/github-access/disconnect`

Ends the connection to the GitHub organization.

**Permission:** `manageMembers`.

Everyone who is in only through it loses access at once; there is no confirm field. Members who were added or invited stay.

Writes to the team library.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | body | string | **Yes** | Id of the open organization. |

```json
{
  "organization": "org_EXAMPLE"
}
```

| Status | Answer |
| --- | --- |
| 200 | The connection as GET /api/shared-library/github-access answers it after the change. |
| 400 | `invalid_organization`: this is not the id of an organization. |
| 403 | `forbidden`: the team library says that you are not an administrator. `not_lasting`: you are an administrator only through GitHub and cannot change this. `not_member`: you have no access to this organization. |
| 404 | `not_found`: nothing is connected any more. |
| 409 | `github_access_off`: the library has no access through GitHub; `paused`: GitHub does not confirm now that you are a member; `organization_changed`: another organization is open, or none; `shared_library_off`: no team library is configured; `wrong_method`: the library signs in with an email code; `not_signed_in`; `no_organizations`: the library has none. |
| 429 | `rate_limited`: too many requests. Wait before you try again. |
| 503 | `list_not_read`: the change was made and only the answer could not be read again, so do not repeat it. `library_unavailable`: the team library could not be reached. |

## Organization decisions

### `GET /api/organization/changes`

Answers change numbers for the parts of the open organization.

**Permission:** `read`.

Poll it to reload only what has another number than before.

Reads from the team library and writes nothing.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | The id of the organization you expect to be open, or `none`. When given and different, the request is refused. |

| Status | Answer |
| --- | --- |
| 200 | `organization` (`id`, `name`) and `changes`, an object with one number for each part: `library`, `members`, `decisions`, `trackers`, `settings`, `team` and `work`. Both are null when no organization is open. |
| 403 | `not_member`: you have no access to this organization. |
| 409 | `organization_changed`: the organization you named is not the open one. `paused`: GitHub does not confirm now that you are a member. |
| 503 | `needs_connection`: the team library cannot be read now. |

### `GET /api/organization/decisions`

Lists the newest triage decision of every decided finding in the open organization.

**Permission:** `read`.

`available` is false, with a `notice`, when the team library cannot keep decisions yet.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `organization` | query | string | No | The id of the organization you expect to be open, or `none`. When given and different, the request is refused. |

| Status | Answer |
| --- | --- |
| 200 | `organization`, `available`, `change`, `current`, `at` and `findings` (each with `report`, `position`, `findingId`, `fingerprint`, `decision`, `disposition`, `by`, `at`). `current` is false when these are the last known ones. |
| 403 | `not_member`: you have no access to this organization. |
| 404 | No organization is open. |
| 409 | `organization_changed`: the organization you named is not the open one. `paused`: GitHub does not confirm now that you are a member. |
| 503 | `needs_connection`: the team library cannot be read now. |

### `GET /api/organization/decisions/{report}`

Answers all triage decisions about one report of the open organization, oldest first.

**Permission:** `read`.

A report without decisions answers with empty lists and `version` null.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `report` | path | string | **Yes** | Id of the report. |
| `organization` | query | string | No | The id of the organization you expect to be open, or `none`. When given and different, the request is refused. |

| Status | Answer |
| --- | --- |
| 200 | The same top fields as the list, and `report`, `version`, `findings` (each with `positions`, `findingId`, `fingerprint`, `decisions`) and `decisions` (each with `id`, `disposition`, `reason`, `safeBehavior`, `by`, `at`, `evidence`, `basis`). |
| 403 | `not_member`: you have no access to this organization. |
| 404 | No organization is open, or the report id is malformed. |
| 409 | `organization_changed`: the organization you named is not the open one. `paused`: GitHub does not confirm now that you are a member. |
| 503 | `needs_connection`: the team library cannot be read now. |

## Access

### `GET /api/access`

Tells which role you have and what it allows.

**Permission:** `read`.

Call it to find out whether a change would be refused.

On the desktop `members` is always empty and `manageMembers` always false: use GET /api/shared-library/members. On the hosted web app a company administrator gets the member list, checked with the sign-in provider.

| Status | Answer |
| --- | --- |
| 200 | `role`, `permissions` (`read`, `review`, `manageFindings`, `manageSettings`, `manageMembers`), `roles` and `members`. The desktop adds `explanation` (why you may only view, or null) and `local`: true. |
| 401 | Hosted web app only: nobody is signed in, or you are no longer a member of the company. |
| 503 | Hosted web app only: `organization_management_unavailable`: the sign-in provider cannot be asked now. |

## Hosted web app

These endpoints exist only in the web app.

### `GET /auth/config`

Answers the public sign-in settings of this deployment.

No sign-in is needed.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `company` | query | string | No | Short name (slug) of a company workspace, to get its details too. |

| Status | Answer |
| --- | --- |
| 200 | `provider`, `domain`, `clientId`, `audience`, `redirectUri`, `connections` and `enabledProviders`, and `company` when one was named. |
| 404 | The company workspace does not exist. |

### `GET /auth/session`

Tells who is signed in with the session cookie, and what they may do.

| Status | Answer |
| --- | --- |
| 200 | `user` (`id`, `email`, `displayName`, and `company` in a company workspace), `web`: true, `role` and `permissions`; also `explanation` for a viewer. |
| 401 | Nobody is signed in. |
| 503 | `organization_management_unavailable`: the sign-in provider cannot be asked now. |

### `POST /auth/session`

Exchanges an access token of the sign-in provider for a ThreatLint session.

The sign-in page does this after the browser sign-in.

Needs the header `Authorization`: `Bearer` and an access token of the sign-in provider with the `openid` scope, from an interactive GitHub, Apple or enterprise sign-in. Contacts the sign-in provider and ends the session the request came with.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Company` | header | string | No | Short name of the company workspace being opened. The token must be for its organization. |

| Status | Answer |
| --- | --- |
| 200 | `user`, `role` and `permissions`, and the session cookie `threatlint_session`. |
| 401 | The access token is missing or not valid, or the identity cannot be verified. |
| 403 | The sign-in type is not allowed, the token is a machine token or lacks the `openid` scope, or you do not belong to the organization. |
| 429 | Too many sign-ins: after 100 sign-in attempts from one address in 15 minutes, or while 4 sign-ins are already running. |
| 503 | `organization_management_unavailable`: the sign-in provider cannot be asked now. `database_unavailable`: the session could not be recorded. |

### `POST /auth/logout`

Ends the current session.

Clears the session cookie. It does not end the session at the sign-in provider.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Profile` | header | string | No | The `user.id` you expect to be signed in as. When it differs, the request is refused with 409. |

| Status | Answer |
| --- | --- |
| 200 | `ok`: true. When the database has not confirmed it yet, also `saved`: false and `warning`; the session is over all the same. |
| 409 | `profile_changed`: another person is signed in than `X-Threatlint-Profile` names. |
| 503 | `database_unavailable`: the sign-out could not be recorded, so you are still signed in. Try again. |

### `GET /auth/organizations`

Lists the company workspaces you belong to.

Contacts the sign-in provider.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Profile` | header | string | No | The `user.id` you expect to be signed in as. When it differs, the request is refused with 409. |

| Status | Answer |
| --- | --- |
| 200 | `organizations` (each with `slug`, `name`, `organizationId`), `managementAvailable` and `canCreate`. |
| 401 | Nobody is signed in. |
| 409 | `profile_changed`: another person is signed in than `X-Threatlint-Profile` names. |
| 503 | Organizations are not set up on this deployment, or `organization_management_unavailable`: the sign-in provider cannot be asked now. |

### `POST /auth/organizations`

Creates a company workspace with you as its administrator.

Only for someone who belongs to none.

Creates an organization at the sign-in provider. No other body field is accepted.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Profile` | header | string | No | The `user.id` you expect to be signed in as. When it differs, the request is refused with 409. |
| `name` | body | string | **Yes** | 1 to 120 characters, without control characters. Limits: at most 120 characters. |
| `idempotencyKey` | body | string | **Yes** | A UUID (version 4) for this attempt. Send the same one, with the same name, when you try again. |

```json
{
  "name": "Example organization",
  "idempotencyKey": "REQUEST_UUID"
}
```

| Status | Answer |
| --- | --- |
| 201 | 201 with `organization` (`slug`, `name`, `organizationId`). |
| 400 | The name or key is not valid, or the body has another field. |
| 401 | Nobody is signed in. |
| 403 | The key belongs to an organization that you have left since. |
| 409 | `profile_changed`; or you already belong to an organization, an earlier creation is unfinished, or the key was used with another name. |
| 429 | More than 100 such requests in 15 minutes. |
| 503 | `organization_management_unavailable` or `organization_operation_unavailable`: creation is not set up or not finished yet, or `database_unavailable`. Try again with the same key. |

### `POST /auth/invitations/accept`

Accepts an emailed invitation to a company workspace, with a personal session of the same account.

Needs the header `Authorization`: `Bearer` and an access token of the sign-in provider with the `openid` scope, from an interactive GitHub, Apple or enterprise sign-in. Contacts the sign-in provider and can make you a member. No other body field is accepted.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `X-Threatlint-Profile` | header | string | No | The `user.id` you expect to be signed in as. When it differs, the request is refused with 409. |
| `token` | body | string | **Yes** | The token from the invitation link. |

```json
{
  "token": "INVITATION_TOKEN"
}
```

| Status | Answer |
| --- | --- |
| 200 | `status` (`accepted`, `member` or `awaiting_approval`), and `company` for the first two. `awaiting_approval` means that an administrator has to approve the account. |
| 400 | The body is missing or has another field. |
| 401 | Nobody is signed in, or the identity cannot be verified. |
| 403 | The sign-in type is not allowed, or `invitation_sign_in_again`: the session is not the personal one of this account. |
| 409 | `profile_changed`: another person is signed in than `X-Threatlint-Profile` names. |
| 410 | The invitation is no longer valid, or the token is missing or malformed. |
| 429 | More than 100 such requests in 15 minutes, or too many sign-ins: after 100 sign-in attempts from one address in 15 minutes, or while 4 sign-ins are already running. |
| 503 | `organization_management_unavailable`, `invitation_store_unavailable` or `database_unavailable`: try again later. |

### `GET /api/access/invitations`

Lists the open email invitations of your company workspace.

| Status | Answer |
| --- | --- |
| 200 | `invitations`, each with `id`, `email`, `role`, `status` (`pending` or `awaiting_approval`), `createdAt`, `expiresAt`, `invitedBy`, and `claimedBy` while an account waits for approval. |
| 401 | Nobody is signed in, or you are no longer a member of the company. |
| 403 | You are not a company administrator. |
| 503 | `invitation_store_unavailable`: the invitations cannot be read now. `organization_management_unavailable`: the sign-in provider cannot be asked now. |

### `POST /api/access/invitations`

Emails someone an invitation to your company workspace.

The link works for 7 days.

Sends an email. No other body field is accepted.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `email` | body | string | **Yes** | Exact address, at most 254 characters. Limits: at most 254 characters. |
| `role` | body | string | No | `administrator`, `analyst` or `viewer`. Default `viewer`. Values: `administrator`, `analyst`, `viewer`. Default: `viewer`. |

```json
{
  "email": "EMAIL_ADDRESS",
  "role": "viewer"
}
```

| Status | Answer |
| --- | --- |
| 201 | 201 with `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`. |
| 400 | The address or role is not valid, or the body has another field. |
| 401 | Nobody is signed in, or you are no longer a member of the company. |
| 403 | You are not a company administrator. |
| 409 | This address already has an open invitation, or the company has 200 open ones. |
| 429 | The company sent 20 invitation emails in 24 hours, or you made 100 such requests in 15 minutes. |
| 503 | `invitation_email_unavailable`, `organization_management_unavailable`, `invitation_store_unavailable`, `invitation_capacity` or `database_unavailable`: no invitation was sent. |

### `POST /api/access/invitations/{id}/resend`

Emails a pending invitation again with a new link.

The earlier link stops working.

Sends an email. When it cannot be sent, the earlier link keeps working.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the invitation. |

| Status | Answer |
| --- | --- |
| 200 | `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`. |
| 401 | Nobody is signed in, or you are no longer a member of the company. |
| 403 | You are not a company administrator. |
| 404 | It is not an open invitation of your company. |
| 409 | An account already waits for approval: approve or decline it instead. |
| 429 | The company sent 20 invitation emails in 24 hours, or you made 100 such requests in 15 minutes. |
| 503 | `invitation_email_unavailable`, `organization_management_unavailable`, `invitation_store_unavailable` or `database_unavailable`: the email was not sent. |

### `DELETE /api/access/invitations/{id}`

Withdraws an open invitation, so that its link no longer works.

There is no confirm field.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the invitation. |

| Status | Answer |
| --- | --- |
| 200 | `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`. |
| 401 | Nobody is signed in, or you are no longer a member of the company. |
| 403 | You are not a company administrator. |
| 404 | It is not an open invitation of your company. |
| 429 | More than 100 such requests in 15 minutes. |
| 503 | `invitation_store_unavailable`, `organization_management_unavailable` or `database_unavailable`: the invitations cannot be read or saved now. |

### `POST /api/access/invitations/{id}/approve`

Approves the account that waits for an invitation and makes it a member with the invited role.

Gives the account access to the company workspace, through the sign-in provider. It also restores an account that was removed before.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the invitation. |
| `subject` | body | string | **Yes** | `claimedBy.subject` of the invitation, so that you decide about the account you were shown. |

```json
{
  "subject": "SUBJECT"
}
```

| Status | Answer |
| --- | --- |
| 200 | `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`. |
| 400 | `subject` is missing, or the body has another field. |
| 401 | Nobody is signed in, or you are no longer a member of the company. |
| 403 | You are not a company administrator. |
| 404 | It is not an open invitation of your company. |
| 409 | Nothing waits for approval, another account waits now, or the account is already a member or can no longer sign in. |
| 429 | More than 100 such requests in 15 minutes. |
| 503 | `invitation_store_unavailable`, `organization_management_unavailable` or `database_unavailable`: the invitations cannot be read or saved now. |

### `POST /api/access/invitations/{id}/decline`

Declines the account that waits for an invitation.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `id` | path | string | **Yes** | Id of the invitation. |
| `subject` | body | string | **Yes** | `claimedBy.subject` of the invitation, so that you decide about the account you were shown. |

```json
{
  "subject": "SUBJECT"
}
```

| Status | Answer |
| --- | --- |
| 200 | `invitation` with `id`, `email`, `role`, `status`, `createdAt`, `expiresAt` and `invitedBy`. |
| 400 | `subject` is missing, or the body has another field. |
| 401 | Nobody is signed in, or you are no longer a member of the company. |
| 403 | You are not a company administrator. |
| 404 | It is not an open invitation of your company. |
| 409 | Nothing waits for approval, or another account waits now. |
| 429 | More than 100 such requests in 15 minutes. |
| 503 | `invitation_store_unavailable`, `organization_management_unavailable` or `database_unavailable`: the invitations cannot be read or saved now. |

### `POST /api/access/members`

Changes the role of a current member of your company workspace, or restores one whose access is blocked.

Someone who becomes a viewer has their Workbench stopped, with the reviews it was running.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `subject` | body | string | No | `subject` of the member in GET /api/access. Give either this or `userId`. Limits: at most 1024 characters. |
| `userId` | body | string | No | `userId` of the member, a UUID. Give either this or `subject`. |
| `role` | body | string | **Yes** | `administrator`, `analyst` or `viewer`. Values: `administrator`, `analyst`, `viewer`. |

```json
{
  "subject": "github|SUBJECT",
  "role": "viewer"
}
```

| Status | Answer |
| --- | --- |
| 200 | The same answer as GET /api/access, after the change. |
| 400 | The member or role is not valid, both `subject` and `userId` were sent, or the body has another field. |
| 401 | Nobody is signed in, or you are no longer a member of the company. |
| 403 | You are not a company administrator. |
| 404 | The person is not a member: invite them instead. |
| 409 | The company would have no administrator. |
| 503 | `database_unavailable`: the change is in effect but not saved yet. `organization_management_unavailable`: the sign-in provider cannot be asked now. |

### `DELETE /api/access/members/{subject}`

Removes a member from your company workspace and ends their sessions.

Removes the membership at the sign-in provider and stops the running reviews of that person. There is no confirm field.

| Parameter | In | Type | Required | Notes |
| --- | --- | --- | --- | --- |
| `subject` | path | string | **Yes** | `subject` of the member in GET /api/access, URL-encoded. Limits: at most 1024 characters. |

| Status | Answer |
| --- | --- |
| 200 | The same answer as GET /api/access, after the change. When you remove yourself: `removed` and `signedOut`, both true, and `saved`: false with a `warning` when the database has not confirmed it yet. |
| 400 | The subject is malformed. |
| 401 | Nobody is signed in, or you are no longer a member of the company. |
| 403 | You are not a company administrator. |
| 404 | The person is not a member. |
| 409 | The company would have no administrator. |
| 503 | `database_unavailable`: the removal of someone else is in effect but not saved yet. `organization_management_unavailable`: the sign-in provider could not be asked, or did not confirm the removal. |

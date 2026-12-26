---
title: Choose a model provider
description: Connect a local model, API provider, or signed-in CLI for security reviews.
---

:::info At a glance
- **What it's for:** Connect the AI model that powers reviews, threat models and finding triage: Claude, OpenAI, Gemini, Bedrock, Copilot, Codex or a local model.
- **Who it's for:** Anyone moving beyond scans to AI reviews.
- **Before you start:** An account with one provider (an API key) or a signed-in Claude Code or Codex app, and permission to send code to it.
:::

Choose one provider for your first review. Sample reports and the built-in [security scanner](security-scanner.md) do not need a model.

## Before you start

You need access to the model you select and permission to send it the repository's source and supporting evidence. A hosted web profile needs its own server-side configuration; it cannot use your laptop's CLI login. See [Profiles](profiles.md).

## Configure the Workbench

**Settings → General** asks one question: **Which model runs your reviews?** The card marked **In use** is the answer.

### Use your own model {#use-your-own-model}

1. In **My own model**, choose **Set up my own** (or **Change**).
2. Choose how you want to connect: **My sign-in** (Claude Code, Codex or GitHub Copilot), **My API key**, or **On this computer** (LM Studio; **My model server** in the web app).
3. Choose the service, and enter its key if it asks for one. Leave the key empty to use one Threatlint already found.
4. Choose **Load models** and pick a model. If yours is not listed, enter its exact ID under **More options**; Bedrock and Foundry show that field at once. **Effort** is under **More options** too.
5. Read who pays and where your code goes, then choose **Use** with the model's name.

Nothing changes before you press that button, and **Cancel** keeps what you had. Then start a small review from the [Quickstart](learning.md).

**Load models** sends your key only to the service you chose. Starting a review or chat sends its prompts, supporting documents, and inspected source to that service. Your choices are saved with your profile. A typed key stays in memory for the session and is never saved: after a restart the card says **Needs your key**, and Threatlint does not switch to another model or key by itself.

### Use the organization's model {#use-the-organization-model}

While an [organization](shared-library.md#the-organization-model) is open, a card above yours shows the **Organization model** its administrator chose: the model, whose key it runs with, and where code is sent.

- **Use this model** on either card switches between the two. Your choice counts for that organization only, and your own setup is kept.
- If you never set up a model of your own, the organization's model is used.
- An administrator chooses it under **Settings → Integrations → Model services**; **Change in Integrations** goes there.
- If the organization's model cannot run, the card says why. Threatlint never uses your key in its place, nor the organization's key for your own model.

### Services {#services}

| Service in Settings | Connection |
| --- | --- |
| LM Studio (**On this computer**), or a compatible server | A loaded model supporting streamed tool calls; default server `http://localhost:1234/v1`. HTTP is accepted only for loopback; remote servers require HTTPS. The web version refuses a server on a private network unless its administrator sets `THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1`. |
| Anthropic | An Anthropic API key, such as `ANTHROPIC_API_KEY`. |
| Claude Code | Install [Claude Code](https://claude.com/claude-code) and run `claude` once to sign in. No API key is required. You can instead paste the token that `claude setup-token` prints into the **Claude Code token** field (under **More options** when you are already signed in); in the web version, which has no terminal for `claude` to sign in from, that token is how you sign Claude Code in. If you cannot see or use the latest models, [update the CLI](troubleshooting.md#the-latest-models-are-missing). |
| OpenAI | An OpenAI API key. A ChatGPT-account sign-in does not provide this API key. |
| Google Gemini | A Google AI Studio API key, such as `GEMINI_API_KEY` (or `GOOGLE_API_KEY`). Threatlint uses Gemini's OpenAI-compatible endpoint, `https://generativelanguage.googleapis.com/v1beta/openai`. **Load models** lists the Gemini chat models your key can use. |
| Codex | A signed-in Codex CLI: run `codex login` first, or press **Sign in to Codex** in the setup, which signs in with a one-time code at auth.openai.com. The web version has no terminal, so there **Sign in to Codex** is how you sign Codex in. Starting a sign-in signs out any earlier Codex login. Leaving the model blank uses Codex's built-in default. |
| GitHub Copilot | A supported GitHub token or `gh auth login`; available models and quotas depend on your account. With several `gh` accounts, Threatlint uses the active one (change it with `gh auth switch`). Models Copilot serves only through its Responses API (on paid plans, for example GPT-6 Sol and Grok) are listed and run through that API; Threatlint learns which ones from Copilot's model list. On Copilot Free, **Load models** lists the models the Free plan enables; one that needs premium requests fails once that quota is used up. |
| Amazon Bedrock, Claude models | A Bedrock API key, its region, and an exact Claude model or inference profile ID, which you type. For an ID or ARN that names neither Claude nor another vendor, Threatlint asks **Is it a Claude model?** |
| Amazon Bedrock, other models | The same Bedrock API key and region, for every other model Bedrock serves through its OpenAI-compatible endpoint, Bedrock Mantle: for example DeepSeek, Mistral, Qwen, Kimi, MiniMax, Gemma, gpt-oss and Grok. **Load models** lists them. Llama, Nova, Titan and Cohere models are not served by Mantle, so Threatlint can't run them. |
| Grok | An xAI API key, such as `XAI_API_KEY`. Threatlint uses xAI's OpenAI-compatible endpoint, `https://api.grok.com/v1`. **Load models** lists the Grok chat models your key can use. |
| Microsoft Foundry, other models | The name of your Microsoft Foundry (Azure AI Foundry) resource and its API key. Enter a deployment's name and answer **No** to **Is it a Claude model?** Any model Foundry serves through its OpenAI-compatible v1 API works, including GPT, Grok, DeepSeek, Llama and Mistral. |
| Microsoft Foundry, Claude models | The same resource and key, with the name of a Claude deployment, and **Yes** to **Is it a Claude model?** Threatlint calls the resource's Anthropic Messages endpoint. |
| Daybreak Blue, in the model list of OpenAI | Approved Daybreak access plus an API key, or the Workbench's eligible signed-in Codex CLI fallback (`codex login`, or **Sign in to Codex** in Settings). |
| Daybreak Blue, in the model list of Amazon Bedrock | Approved access to `openai.gpt-daybreak-blue-5.6-sol` in `us-east-2`, with a Bedrock API key. |

## Run from the CLI

For a local model, install [LM Studio](https://lmstudio.ai), load a suitable model, and start its local server:

```bash
curl -fsS http://localhost:1234/v1/models
threatlint run threat-model --provider lmstudio
```

The model listing should contain your loaded model. Use `--model MODEL_ID` or `--base-url URL` to override the defaults. Installed Claude Code `*-local` slash commands also accept `LMSTUDIO_BASE_URL` and `LMSTUDIO_MODEL`; run `threatlint install -y` before using them.

Examples for other providers:

```bash
threatlint run threat-model --provider claude-code
threatlint run threat-model --provider codex
threatlint run security-review --provider claude --base main --head HEAD
threatlint run threat-model --provider openai --output-dir ./reports
threatlint run threat-model --provider gemini --model gemini-3.8-flash
threatlint run threat-model --provider bedrock --bedrock-region us-east-1 --model YOUR_BEDROCK_MODEL_ID
threatlint run threat-model --provider bedrock-models --bedrock-region us-west-2 --model deepseek.v3.2
threatlint run threat-model --provider grok
threatlint run threat-model --provider foundry --foundry-resource my-foundry --model YOUR_DEPLOYMENT
threatlint run threat-model --provider foundry-claude --foundry-resource my-foundry --model YOUR_CLAUDE_DEPLOYMENT
```

The direct CLI's `claude`, `openai` and `gemini` providers read `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` and `GEMINI_API_KEY` (falling back to `GOOGLE_API_KEY`). `--provider grok` reads `XAI_API_KEY`. `--provider foundry` and `--provider foundry-claude` read `AZURE_FOUNDRY_API_KEY` (Claude also `ANTHROPIC_FOUNDRY_API_KEY`) and take the resource from `--foundry-resource`, `AZURE_FOUNDRY_RESOURCE` or `ANTHROPIC_FOUNDRY_RESOURCE`. `--provider gemini` defaults to `gemini-3.8-flash`; pass `--model` for another Gemini model, such as a Pro model, for deeper reviews. Gemini 3 models return a thought signature with each tool call; Threatlint sends it back with the call so multi-step source inspection keeps working. Supply secrets through your approved environment or secret store rather than command history. Although `--api-key` exists, it can expose a key in shell history or process arguments.

Native CLI providers use their own sign-in: Claude Code uses `claude`, Codex uses `codex login`, and `--provider copilot` requires the signed-in Copilot CLI. The Workbench can also run `codex login --device-auth` for you from **Settings → General** (**My sign-in**, **Codex**, **Sign in to Codex**): it shows only the auth.openai.com address and the one-time code Codex prints, confirms the result with `codex login status`, and never reads `auth.json`. A review and a sign-in in the same profile do not run at the same time. Threatlint restricts these review runs to source inspection. Claude Code settings and hooks are excluded; Codex uses an ephemeral read-only sandbox but still loads the target repository's `AGENTS.md`. Threatlint does not extract their OAuth credentials. Claude Code runs default to a one-hour limit (`THREATLINT_CLAUDE_CODE_TIMEOUT_S` for the CLI, `THREATLINT_CLAUDE_CODE_TIMEOUT_MS` for the Workbench). A run that produces no output for 15 minutes is treated as stalled and stopped early (`THREATLINT_CLAUDE_CODE_IDLE_S` / `THREATLINT_CLAUDE_CODE_IDLE_MS`); this usually means API rate limiting or overload. The stop message includes Claude Code's last error line, and an AVIT review that stalls or times out is retried once with a fresh run before it is reported as an error. Time the computer spends asleep does not count toward either limit, so waking a laptop does not end a run that was working. While an AVIT queue or headless run is active on macOS, Threatlint keeps the Mac from idle-sleeping with `caffeinate -i` (closing the lid can still sleep it); set `THREATLINT_KEEP_AWAKE=0` to turn that off.

## Credential lookup in the Workbench

A session key takes precedence over configured API credentials. Common fallback locations are:

- Anthropic: `ANTHROPIC_API_KEY`, then the `env` block in `~/.claude/settings.json`, then `ANTHROPIC_AUTH_TOKEN`. `ANTHROPIC_BASE_URL` can select a gateway.
- OpenAI: `OPENAI_API_KEY`, then an API key in `$CODEX_HOME/auth.json` or `~/.codex/auth.json`. A Codex OAuth sign-in is used only through its CLI provider.
- Copilot: `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN`, then `gh auth token`. The Workbench keeps the GitHub CLI token in memory for reviews and reads it again each time you press **Load models** for Copilot. After `gh auth switch`, `gh auth login` or `gh auth logout`, press **Load models** again so that later reviews use the account that is now active; a restart is not needed.
- Bedrock (both Bedrock providers): `AWS_BEARER_TOKEN_BEDROCK`, then `BEDROCK_API_KEY`, then those names in Claude settings.
- Grok: `XAI_API_KEY`.
- Microsoft Foundry: `AZURE_FOUNDRY_API_KEY`; for Claude deployments also `ANTHROPIC_FOUNDRY_API_KEY`, then both names in Claude settings. The resource is the one entered in Settings, then `AZURE_FOUNDRY_RESOURCE`, then `ANTHROPIC_FOUNDRY_RESOURCE`; for Claude deployments, then `ANTHROPIC_FOUNDRY_RESOURCE` in Claude settings.
- Claude Code: only a token entered in Settings (from `claude setup-token`). Without one, the Claude Code CLI uses its own sign-in, or `CLAUDE_CODE_OAUTH_TOKEN` if that is set where the Workbench runs. The token stays in memory for the session and is passed to the CLI as `CLAUDE_CODE_OAUTH_TOKEN`.
- Codex: only the Codex CLI's own login. In the web version, press **Sign in to Codex** in Settings; the login is saved by Codex in your profile volume, not in the browser.

On Windows, `~` means `%USERPROFILE%`.

## Amazon Bedrock

Use the region where the Bedrock key was created. Region lookup is: the selected region, `AWS_REGION`, `AWS_DEFAULT_REGION`, those settings in `~/.claude/settings.json`, then `us-east-1`.

For a Claude model, Threatlint uses the key directly with the regional [Messages API](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-messages-api.html). It does not substitute an Anthropic key, Claude Code subscription, IAM access key, or AWS SSO session. Model access is checked when a request runs; entering an ID does not establish access.

For every other model, Threatlint sends the same key to [Bedrock Mantle](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-chat-completions.html), `https://bedrock-mantle.<region>.api.aws`, through its OpenAI-compatible Chat Completions API. Mantle serves most models under `/v1`, and OpenAI, Gemma and xAI models under `/openai/v1`; Threatlint picks the path from the model ID. **Load models** lists the models Mantle offers in the region, leaving out Claude, whose ID you type. Mantle is not offered in the China regions, and model availability varies by region.

## Microsoft Foundry

Enter your resource's name (for `https://my-foundry.services.ai.azure.com`, that is `my-foundry`) and its API key, then the name of a deployment as the model. Threatlint builds the address from the name and never accepts a URL there. Foundry has no deployment list that works with only the resource key, so deployment names are entered by hand; find them in the Foundry portal.

- **Is it a Claude model? No** calls `https://<resource>.services.ai.azure.com/openai/v1/chat/completions`, for any model Foundry serves through its OpenAI-compatible API.
- **Is it a Claude model? Yes** calls `https://<resource>.services.ai.azure.com/anthropic/v1/messages`, with the key in `x-api-key`. A Claude deployment's default name is its model ID, such as `claude-opus-5-5`.

Sign-in with Microsoft Entra ID is not supported; use the resource's API key.

## Daybreak Blue

Access must already be approved for the account or API project. Installing Threatlint or enabling a checkbox does not grant it; see [OpenAI's Daybreak overview](https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access-for-cyber-overview).

For the native Codex CLI route:

```bash
threatlint run threat-model --provider codex --daybreak-blue
```

This enables Daybreak for the run and selects `gpt-6-sol` unless you set `--model`. See the [headless Codex guide](https://help.openai.com/en/articles/20001607-using-daybreak-in-codex-cli). The direct `--provider daybreak` API route requires its own OpenAI API key; it is separate from the native Codex login route.

## Models for code scanning

[Model-driven code scanning](code-scanning.md) works better with a model that engages fully with security analysis of real code: Claude with Anthropic's Cyber Verification Program (CVP), OpenAI's Daybreak, or an ablated local model served through LM Studio. See [Model access](code-scanning.md#model-access).

## Model defaults

The packaged Claude defaults for both security analysis and general assistance are `claude-opus-5-5`. Explicit Workbench or `--model` choices take precedence.

| Purpose | Environment variable | Local `org.json` key |
| --- | --- | --- |
| Security analysis | `THREATLINT_SCAN_MODEL` | `scanModel` |
| General assistance | `THREATLINT_GENERAL_MODEL` | `generalModel` |

The file is `~/.threatlint/org.json`. Environment values override file values. Other providers keep their own defaults; Bedrock requires an explicit model ID.

## Check the result

A successful review returns a report with inspected evidence. If authentication or model access fails, check the selected provider, region, model ID, and account access before retrying. For local models, confirm `/v1/models` is reachable.

You can attach design documents with `--design`:

```bash
threatlint run threat-model --provider claude-code --design docs/architecture/ payments.drawio api.json
```

See [Design inputs](workbench.md#design-inputs) for formats and limits. CLI PDF extraction requires `pdftotext`; install Poppler, for example with `brew install poppler`, or supply text instead.

**Next:** follow the [Quickstart](learning.md), then read your [Reports](reports.md).

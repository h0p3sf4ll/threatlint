---
title: "Microsoft Teams"
description: "Configure the Threatlint Teams bot and ask questions about connected security reports."
---

# Bring the security conversation to Teams

:::info At a glance
- **What it's for:** Ask a Microsoft Teams bot questions about your security reports.
- **Who it's for:** Teams that live in Microsoft Teams.
- **Before you start:** Permission to register a bot in your Microsoft 365 tenant.
:::

Use Teams when the team already has a finding and needs to discuss its evidence
or next action. Use the Workbench or CLI when the reviewer needs to inspect a repository.

**The distinction matters:** the bot reviews supplied evidence. It has no repository
inspection, browser, runtime-capture, login, or test-execution tools.

## Before you deploy

- Node.js 18+ for the bot package.
- An Azure Bot registration and an HTTPS endpoint reachable by Teams.
- An Anthropic API key, Azure Bot App ID, and App Password in your deployment's
  secret store.
- Permission from your Teams administrator to upload/install the app.

Deploy with the repository layout intact: the bot loads the agent registry module
`web/lib/agents.cjs`, which reads the agent definitions from `src/threatlint/data/`
(or from `THREATLINT_DATA_DIR` when it is set), and the model policy from `web/lib/`.
It reads the agent definitions once at start and refuses to start if they are
broken; restart it after editing an agent file. Copying only `teams-app/` is not a
complete deployment.

`THREATLINT_DATA_DIR` is an operator setting: whatever folder it names supplies
every prompt the bot sends, so set it only to a folder you control, and make sure
a Teams host does not inherit one meant for a Workbench. The bot reads
`agents/<name>.md` there for every name in that folder's `agent-skills.json`.

## Set up the bot

1. Create an Azure Bot registration. Set the messaging endpoint to
   `https://YOUR_HOST/api/messages`.
2. Configure `ANTHROPIC_API_KEY`, `BOT_APP_ID`, and `BOT_APP_PASSWORD` securely in
   the host environment. Do not put their values in the manifest or repository.
   The bot refuses to start when `BOT_APP_ID` or `BOT_APP_PASSWORD` is unset.
3. From the checkout:

   ```bash
   npm --prefix teams-app install
   npm --prefix teams-app start
   ```

   The service defaults to port `3978`; set `PORT` when needed. Your hosting setup
   must expose the HTTPS messaging endpoint.

4. In [manifest.json](../teams-app/manifest.json), replace `{{BOT_APP_ID}}`.
   Supply the referenced 192x192 color and 32x32 outline icons.
5. Zip the manifest and the two icons, then upload through Teams' app-management
   flow permitted by your administrator.
6. Send `@threatlint /help`. A command list is the first success check; it does not
   prove that a model request or repository review has run.

## Ask a question the bot can answer

Supply a small, redacted evidence set and the relevant question:

```text
@threatlint /fp-review
Review this supplied finding and code excerpt. Identify missing context,
give a disposition only where supported, and propose the next verification step.
```

The bot routes the 26 specialist commands and returns the report in the
conversation, splitting long responses in order. It does not create a Word file.
Missing source is a limitation, not permission to invent a code path.

`CLAUDE_MODEL` overrides the bot model. Otherwise it follows the
[scanning-model policy](setup.md#models).

## Accepted security exception

| Package | Advisory | Fixed in | Accepted until |
| --- | --- | --- | --- |
| `zod` 3, installed by `botbuilder` | GHSA-mrhx-c7xc-m3w5 (high) | 4.6.6 | 31 January 2027 |

The latest `botbuilder` release does not start with `zod` 4, so the bot cannot take the
fix. In a local test, messages with very large arrays did not reach the affected
code. On 24 December 2026 the project owner accepted the risk until the date above.

By then, move the bot to the Microsoft 365 Agents SDK (`@microsoft/agents-hosting`),
or update `botbuilder` if a release works with the fixed `zod`. If a message can reach
the affected code before that date, the exception ends at once.

## If it does not respond

| Check | What to verify |
| --- | --- |
| Routing | Azure Bot messaging endpoint matches `/api/messages` on the deployed host |
| Credentials | App ID/password and Anthropic key are configured in the host, not just locally |
| App package | Manifest App ID matches the Bot registration; icons exist in the uploaded ZIP |
| Data files | Agent definitions, the agent registry module `web/lib/agents.cjs` and the model-policy module are deployed with the bot |
| Diagnostics | Inspect host logs without copying secrets into chat or tickets |

**Next:** move a source-dependent question into the [Workbench](workbench.md)
or [CLI](setup.md) and attach the resulting redacted evidence to the conversation.

---
title: Manage connections and tickets
description: Pull issues from ServiceNow, Azure DevOps, Jira, and GitHub, then track their status alongside reviewed findings.
---

# Manage connections and tickets

:::info At a glance
- **What it's for:** Connect Jira, Azure Boards, GitHub Issues and source providers, pull tickets in, and track them next to reviewed findings.
- **Who it's for:** Teams whose findings live in a ticket tracker.
- **Before you start:** An access token for each system, with the permissions listed in the table.
:::

Use **Settings → Integrations** to save named source and tracker connections. You can keep multiple connections for different projects, repositories, or credentials and choose an enabled default for each kind. Company administrators manage these connections; analysts can use them to manage issues, and viewers can read the inbox.

On the web, company connections and tracked ticket records are shared within the company, subject to your role. Personal users have their own scope. Repository checkouts and review reports remain in each user's profile. Desktop connections use the local Workbench scope.

## Configure providers

1. Open **Settings → Integrations** and add a named connection.
2. Select the provider and enter its destination and credentials.
3. Set the enabled and default choices, then save the connection.
4. Choose **Test** on its saved card to check access. For a source connection, choose **Use in Connect source** to activate it for your profile.

| Provider | Required settings and access |
| --- | --- |
| Jira Cloud | `https://company.atlassian.net`, account email, project key, and API token. Browse access is needed to pull issues; creating or closing tickets needs the corresponding create, edit, comment, and transition permissions. Issue type is required: enter the exact issue type of the project, such as `Task`. |
| Azure Boards | Organization slug, project, and PAT with Work Items read to pull issues. Ticket creation or closure needs Work Items write. Work item type is required: enter the exact type of the project, such as `Bug`. Closed state defaults to `Closed`. |
| DefectDojo | HTTPS URL of your DefectDojo instance (an optional context path is kept), the numeric ID of the test that new findings are filed into, and an API v2 token. The token's user needs to read that test and to add, edit and comment on its findings. |
| GitHub Issues | `owner/repository` and token with repository metadata and Issues read to pull issues. Ticket creation or closure needs Issues write. |
| GitHub source | Token with Metadata and Contents read; optional organization filter. |
| Azure DevOps source | Organization slug and PAT with Code read. |

These connections support the listed cloud services and your own DefectDojo instance. A DefectDojo connection sends its token only to its saved HTTPS URL, and a URL with credentials, plain HTTP or another listed provider's host is refused. A DefectDojo instance on a private network is allowed in the desktop app and local installs. A hosted, multi-tenant Workbench blocks private addresses, so one user can't reach the host's internal network; requests then fail with "resolves to a private network address". An operator who runs a single-tenant hosted Workbench can set `THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1` to allow private instances. Loopback and link-local addresses are always refused, whether written in the URL or resolved from its name. Jira Data Center, GitHub Enterprise, and Azure DevOps Server or custom hosts are not supported here. For ServiceNow, use the [AVIT integration guide](avit-integration.md).

Connections saved before the type was required keep the type they were saved with (`Task` or `Bug`); edit the connection to change it.

For Jira false-positive closure, set a transition ID available from the ticket's current status that leads to a Done status category. Project defaults or automation must supply required custom fields and workflow validators. Unsupported workflows return a provider error rather than a confirmed closure.

When editing a connection, a blank token preserves the saved credential. Enter a replacement to rotate it. A connection with ticket history cannot change destination or be deleted while referenced. Disable it and add another named connection instead.

Deleting a connection is a soft delete: the Workbench keeps the record, marked with when and by whom it was deleted, and erases its token. A deleted connection no longer appears or counts toward the 100-connection limit, so you can add a connection with the same name again.

## Work with tickets

### Pull existing issues

1. Open **Issue management → Pull issues**.
2. Select one or more sources. Saved, enabled Jira, Azure Boards, GitHub Issues, and DefectDojo connections appear here. A DefectDojo source pulls the findings of its saved test. The ServiceNow AVIT source uses your existing [ServiceNow settings](avit-integration.md).
3. For Jira or Azure Boards, enter the exact issue or work item type used by that project. Custom types are supported; the saved connection provides the initial value. A pull override does not change the saved connection.
4. Choose the status to pull, then select **Pull issues**. For ServiceNow, use the AVIT filters to narrow the results.
5. Use **Load more** for a source with additional results.

You can pull from several providers or several projects at once. Each source reports its own result, so a failed connection does not prevent successful sources from being imported. GitHub pull requests are excluded.

Pulled issues appear in the issue inbox with their source, status, and native link. Pulling the same issue again updates its existing record. It does not create a duplicate, change the external issue, or remove previously tracked issues that are outside the current filters. Pulling does not run a model review or create a review report; use [Finding triage](workbench.md#triaging-a-scan-report) to investigate findings.

ServiceNow is a pull-only source here. It uses the saved instance and credentials without a second connection setup. Refresh its rows with **Pull issues**. The inbox cannot create, manually import, or close ServiceNow records; use the separate [AVIT review and closure workflow](avit-integration.md).

Company administrators and analysts can pull issues into their company's inbox. Viewers can read the inbox. Personal web profiles and the desktop app use their own connection and ticket scope; desktop use does not require a Threatlint login.

### Create or import a specific ticket

Use **Issue management** to create a ticket from a saved report finding, or create it directly from that finding. You can also import specific Jira, Azure Boards, GitHub, or DefectDojo (`DOJO-123`) ticket IDs. Imported records retain their provider scope and native ticket link.

Each new ticket carries the finding's severity. GitHub Issues gets the labels `threatlint` and `severity:<level>`, Jira the labels `threatlint` and `severity-<level>`, and Azure Boards the tags `ThreatLint; severity-<level>`, where the level is `critical`, `high`, `medium`, `low` or `info`. A finding without a severity gets only the ThreatLint label or tag. DefectDojo files the finding in the saved test with the matching severity (Critical, High, Medium, Low or Info; a finding without a severity is filed as Info), active and unverified, found by that test's type.

### Push several findings

In a report's findings, choose **Push findings…** to push several findings to one tracker. The dialog preselects your selected findings, or every finding when none is selected. Choose an enabled tracker that creates tickets, change the findings if needed, then select **Push findings**.

Findings are pushed one at a time, each through the same deduplicated creation as a single ticket. Each finding shows its result: created with its ticket ID, already pushed with the existing ticket, or failed with the reason. A finding already pushed to that tracker keeps its ticket and is not created again. If the tracker or your role refuses access, or the tracker rate-limits requests, pushing stops and the remaining findings are marked not pushed; fix the access, or wait for the rate limit to reset, and push them again. Pushing needs the same role as creating a ticket.

Use status sync to refresh Jira, Azure Boards, GitHub, and DefectDojo ticket records. A sync across all sources skips ServiceNow AVITs; pull them again instead. Check individual errors when an update is partial; a failed provider request does not erase existing records. Imports accept up to 100 IDs per request. Large status lists are paged.

### Recover an uncertain ticket creation

Threatlint deduplicates creation by connection, saved report, and finding. If a provider explicitly rejects a request, correct the connection or fields and retry.

If the request times out or confirmation fails, check the provider before creating another ticket:

1. Look for the ticket ID in the error, if one was returned.
2. Otherwise search the provider for `ThreatLint reference: <report-id>/<finding-id>`.
3. Import that ticket with its exact stored reference to reconcile the pending operation.

Threatlint blocks another create request while the first result is uncertain to avoid duplicate tickets.

## Close a false positive

Closure requires your confirmation and a saved **Finding Review** report from `appsec-findings-reviewer`. Its finding must be **FALSE POSITIVE**, verified, and include both **Evidence** and **Verified Safe Behavior**.

1. Select the tracked ticket and the saved review finding.
2. For an imported ticket or later review, ensure **Original finding** identifies the exact scoped ticket reference shown in Findings.
3. Inspect the evidence and confirm closure.
4. Check the confirmed provider status.

| Provider | Example exact reference |
| --- | --- |
| Jira Cloud | `https://company.atlassian.net/browse/SEC-123` |
| GitHub Issues | `owner/repository#123` or the full issue URL |
| Azure Boards | `organization/project#123` or the full work item URL |
| DefectDojo | `https://defectdojo.example.test/finding/123` |

Bare numeric IDs, bare Jira keys, and report-local IDs such as `F-001` do not establish identity across reports. The original report/finding pair is sufficient only for a ticket Threatlint created from it.

Threatlint posts the review as a comment or history note, requests closure (DefectDojo marks the finding false positive and inactive), and reads the ticket back before recording **FALSE POSITIVE**. If confirmation fails after an acknowledged closure, retry with the same review proof to check the result without repeating that mutation. An unacknowledged network failure stays uncertain.

A ticket closed externally is not automatically reclassified as a false positive. Sync it to see the provider status. ServiceNow uses its separate [AVIT closure and tuning workflow](avit-integration.md).

## Review findings and report progress

Configure the source **Finding triage** and **Metrics** use under **Settings → Scanning & triage** before using those views. Jira, Azure DevOps Boards and GitHub Issues keep their own triage connections there, with their tokens encrypted; deleting one erases its token and keeps the rest of the record until you save it again. Pulling issues does not automatically add them to Metrics or publish reports.

DefectDojo has one credential store. **Settings → DefectDojo** saves its URL and token as an encrypted connection named **DefectDojo (Settings)** in this list, and Finding triage, Metrics, scan-import posting and DefectDojo review sets all use it. Its URL passes the same address check as any DefectDojo connection, when you save a new URL or token and on every request. To pull or create issues with it, edit it here and add a test ID; until then it is not offered as an issue source, and creating, importing or testing tickets with it is refused. Once it has ticket history, clear it by disabling it here, not from Settings → DefectDojo. If an earlier version saved a DefectDojo token in plain text in `~/.threatlint/defectdojo.json`, and Settings → DefectDojo has never been saved, the Workbench moves it into this connection the first time it needs DefectDojo, then keeps the file only as a deleted record with the token erased. This happens once: after that, the Workbench never reads or changes the file again. A URL whose host is a loopback name such as `localhost` is not moved, as every DefectDojo request to it would be refused. The `threatlint dojo` commands a Workbench review runs get the URL and token from the Workbench. Running `threatlint dojo` yourself needs `THREATLINT_DOJO_URL` and `THREATLINT_DOJO_TOKEN`, a Parameter Store token, or `threatlint dojo login`. A later `threatlint dojo login` saves a token for the command line only.

- [Finding triage](workbench.md#triaging-a-scan-report) reviews ticket evidence or an uploaded scan report with the selected model and source context.
- [DefectDojo](integrations/defectdojo.md) and [SonarQube](integrations/sonarqube.md) have dedicated review and confirmed posting workflows.
- [Metrics](dashboards.md) reads configured tracker and findings sources for reporting.
- [Reports](reports.md) explains where review evidence is retained and how to export it.

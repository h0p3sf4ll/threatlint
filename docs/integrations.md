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

**Settings → Integrations** lists every integration by group (issue trackers, source control, vulnerability and ticket sources, findings management, scanning and code analysis), each row with its status and a **Connect** or **Manage** button. Use it to save named source and tracker connections. You can keep multiple connections for different projects, repositories, or credentials and choose an enabled default for each kind. Company administrators manage these connections; analysts can use them to manage issues, and viewers can read the inbox.

On the web, company connections and tracked ticket records are shared within the company, subject to your role. Personal users have their own scope. Repository checkouts and review reports remain in each user's profile. Desktop connections use the local Workbench scope.

## Configure providers

1. Open **Settings → Integrations** and choose **Connect** on the provider's row. A connected provider shows **Manage**, which lists its saved connections and offers **Connect another**.
2. Enter the connection's destination and token. The token can be typed or read from [AWS Parameter Store](aws-parameters.md).
3. Set the enabled and default choices, then choose **Connect**. Threatlint tests the connection first and saves it only if the test passes; a failure stays in the dialog and saves nothing.
4. Choose **Test** on a saved card to check access again. For a source connection, choose **Use in Connect source** to activate it for your profile.

| Provider | Required settings and access |
| --- | --- |
| Jira Cloud | `https://company.atlassian.net`, account email, project key, and API token. Browse access is needed to pull issues; creating or closing tickets needs the corresponding create, edit, comment, and transition permissions. Issue type defaults to `Task`. An optional **Security findings JQL** limits Finding triage and Metrics to the tickets it finds. |
| Azure Boards | Organization slug, project, and PAT with Work Items read to pull issues. Ticket creation or closure needs Work Items write. Work item type defaults to `Bug`; closed state defaults to `Closed`. |
| GitHub Issues | `owner/repository` and token with repository metadata and Issues read to pull issues. Ticket creation or closure needs Issues write. |
| GitHub source | Token with Metadata and Contents read; optional organization filter. |
| Azure DevOps source | Organization slug and PAT with Code read. |

These connections support the listed cloud services. Jira Data Center, GitHub Enterprise, and Azure DevOps Server or custom hosts are not supported here. For ServiceNow, use the [AVIT integration guide](avit-integration.md).

For Jira false-positive closure, set a transition ID available from the ticket's current status that leads to a Done status category. Project defaults or automation must supply required custom fields and workflow validators. Unsupported workflows return a provider error rather than a confirmed closure.

When editing a connection, a blank token preserves the saved credential. Enter a replacement to rotate it. A connection with ticket history cannot change destination or be deleted while referenced. Disable it and add another named connection instead.

## Work with tickets

### Pull existing issues

1. Open **Issue management → Pull issues**.
2. Select one or more sources. Saved, enabled Jira, Azure Boards, and GitHub Issues connections appear here. The ServiceNow AVIT source uses your existing [ServiceNow settings](avit-integration.md).
3. For Jira or Azure Boards, enter the exact issue or work item type used by that project. Custom types are supported; the saved connection provides the initial value. A pull override does not change the saved connection.
4. Choose the status to pull, then select **Pull issues**. For ServiceNow, use the AVIT filters to narrow the results.
5. Use **Load more** for a source with additional results.

You can pull from several providers or several projects at once. Each source reports its own result, so a failed connection does not prevent successful sources from being imported. GitHub pull requests are excluded.

Pulled issues appear in the issue inbox with their source, status, and native link. Pulling the same issue again updates its existing record. It does not create a duplicate, change the external issue, or remove previously tracked issues that are outside the current filters. Pulling does not run a model review or create a review report; use [Finding triage](workbench.md#triaging-a-scan-report) to investigate findings.

ServiceNow is a pull-only source here. It uses the saved instance and credentials without a second connection setup. Refresh its rows with **Pull issues**. The inbox cannot create, manually import, or close ServiceNow records; use the separate [AVIT review and closure workflow](avit-integration.md).

Company administrators and analysts can pull issues into their company's inbox. Viewers can read the inbox. Personal web profiles and the desktop app use their own connection and ticket scope; desktop use does not require a Threatlint login.

### Create or import a specific ticket

Use **Issue management** to create a ticket from a saved report finding, or create it directly from that finding. You can also import specific Jira, Azure Boards, or GitHub ticket IDs. Imported records retain their provider scope and native ticket link.

Use status sync to refresh Jira, Azure Boards, and GitHub ticket records. A sync across all sources skips ServiceNow AVITs; pull them again instead. Check individual errors when an update is partial; a failed provider request does not erase existing records. Imports accept up to 100 IDs per request. Large status lists are paged.

### Recover an uncertain ticket creation

Threatlint deduplicates creation by connection, saved report, and finding. If a provider explicitly rejects a request, correct the connection or fields and retry.

If the request times out or confirmation fails, check the provider before creating another ticket:

1. Look for the ticket ID in the error, if one was returned.
2. Otherwise search the provider for `ThreatLint reference: <report-id>/<finding-id>`.
3. Import that ticket with its exact stored reference to reconcile the pending operation.

Threatlint blocks another create request while the first result is uncertain to avoid duplicate tickets.

## Close a false positive

Closure requires your confirmation and a saved **Finding Review** report from `appsec-fp-reviewer`. Its finding must be **FALSE POSITIVE**, verified, and include both **Evidence** and **Verified Safe Behavior**.

1. Select the tracked ticket and the saved review finding.
2. For an imported ticket or later review, ensure **Original finding** identifies the exact scoped ticket reference shown in Findings.
3. Inspect the evidence and confirm closure.
4. Check the confirmed provider status.

| Provider | Example exact reference |
| --- | --- |
| Jira Cloud | `https://company.atlassian.net/browse/SEC-123` |
| GitHub Issues | `owner/repository#123` or the full issue URL |
| Azure Boards | `organization/project#123` or the full work item URL |

Bare numeric IDs, bare Jira keys, and report-local IDs such as `F-001` do not establish identity across reports. The original report/finding pair is sufficient only for a ticket Threatlint created from it.

Threatlint posts the review as a comment or history note, requests closure, and reads the ticket back before recording **FALSE POSITIVE**. If confirmation fails after an acknowledged closure, retry with the same review proof to check the result without repeating that mutation. An unacknowledged network failure stays uncertain.

A ticket closed externally is not automatically reclassified as a false positive. Sync it to see the provider status. ServiceNow uses its separate [AVIT closure and tuning workflow](avit-integration.md).

## Review findings and report progress

**Finding triage** and **Metrics** for GitHub Issues, Jira, and Azure Boards use the enabled default (else the first) connection of that provider listed here, in the hosted web app too; ServiceNow, DefectDojo, and SonarQube use their own rows under **Settings → Integrations**. Connect the relevant source on its row before using those views. For Jira, the connection's optional **Security findings JQL** chooses the tickets those views sync; without it they sync the whole project. Pulling issues does not automatically add them to Metrics or publish reports.

- [Finding triage](workbench.md#triaging-a-scan-report) reviews ticket evidence or an uploaded scan report with the selected model and source context.
- [DefectDojo](integrations/defectdojo.md) and [SonarQube](integrations/sonarqube.md) have dedicated review and confirmed posting workflows.
- [Metrics](dashboards.md) reads configured tracker and findings sources for reporting.
- [Reports](reports.md) explains where review evidence is retained and how to export it.

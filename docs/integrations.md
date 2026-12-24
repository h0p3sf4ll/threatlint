---
title: Manage connections and tickets
description: Connect GitHub, GitHub Enterprise, Azure DevOps, GitLab and Bitbucket, pull issues from ServiceNow, Azure Boards, Jira and GitHub, then track their status alongside reviewed findings.
---

# Manage connections and tickets

:::info At a glance
- **What it's for:** Connect Jira, Azure Boards, GitHub Issues and source-control providers (GitHub, GitHub Enterprise, GitHub Apps, Azure DevOps, GitLab and Bitbucket), pull tickets in, and track them next to reviewed findings.
- **Who it's for:** Teams whose findings live in a ticket tracker.
- **Before you start:** An access token (or, for Azure DevOps, a Microsoft Entra sign-in; for a GitHub App, its private key) for each system, with the permissions listed in the table.
:::

**Settings → Integrations** lists every integration by group (issue trackers: Azure Boards, Jira, GitHub Issues, DefectDojo and ServiceNow AVR; source control; scanning and code analysis), each row with its status and a **Connect** or **Manage** button. Use it to save named source and tracker connections. You can keep multiple connections for different organizations, projects, repositories, or credentials and choose an enabled default for each provider. Company administrators manage these connections; analysts can use them to manage issues, and viewers can read the inbox.

On the web, company connections and tracked ticket records are shared within the company, subject to your role. Personal users have their own scope. Repository checkouts and review reports remain in each user's profile. Desktop connections use the local Workbench scope.

## Configure providers

1. Open **Settings → Integrations** and choose **Connect** on the provider's row. A connected provider shows **Manage**, which lists its saved connections and offers **Add connection**.
2. Enter the connection's destination and its secret. On the **Bitbucket** row, first choose the **Hosting**: Bitbucket Cloud or Bitbucket Data Center. On the **Azure DevOps** row, choose the **Sign-in type**: a personal access token, or a username and password signed in through Microsoft Entra ID. Each secret can be typed or read from [AWS Parameter Store](aws-parameters.md); it is encrypted when saved and never shown again.
3. Set the enabled and default choices, then choose **Connect**. Threatlint tests the connection first and saves it only if the test passes; a failure stays in the dialog and saves nothing.
4. Choose **Test** on a saved card to check access again, and **Set default** to make an enabled connection the default for its provider. For a source connection, choose **Use in Connect source** to activate it for your profile.

| Provider | Required settings and access |
| --- | --- |
| Jira Cloud | `https://company.atlassian.net`, account email, project key, and API token. Browse access is needed to pull issues; creating or closing tickets needs the corresponding create, edit, comment, and transition permissions. Issue type is required: enter the exact issue type of the project, such as `Task`. An optional **Security findings JQL** limits Finding triage and Metrics to the tickets it finds. |
| Azure Boards | Organization slug, project, and PAT with Work Items read to pull issues. Ticket creation or closure needs Work Items write. Work item type is required: enter the exact type of the project, such as `Bug`. Closed state defaults to `Closed`. |
| DefectDojo | HTTPS URL of your DefectDojo instance (an optional context path is kept), the numeric ID of the test that new findings are filed into, and an API v2 token. The token's user needs to read that test and to add, edit and comment on its findings. |
| GitHub Issues | `owner/repository` and token with repository metadata and Issues read to pull issues. Ticket creation or closure needs Issues write. |
| GitHub | Personal or fine-grained access token with Metadata and Contents read; optional organization filter. |
| GitHub Enterprise Cloud | The same token for an enterprise on github.com, or enter the data residency address (`https://your-subdomain.ghe.com`); optional organization filter. |
| GitHub Enterprise Server | The server's `https://` address (its API at `/api/v3`) and a personal access token with the same access; optional organization filter. |
| GitHub App | App ID, installation ID, optional API URL for GitHub Enterprise, and the App's private key (`.pem`). Install the App with Metadata and Contents read; add Pull requests and Issues write only for PR comments and issues. Add one connection per App installation. See [GitHub App](github-app.md). |
| Azure DevOps | One connection per organization: the organization slug and a **Sign-in type**. **Personal access token**: a PAT with Code read (Code read & write for pull requests). **Username and password (Microsoft Entra ID)**: the account's username and password, the directory (tenant) ID, and the application (client) ID of a public client app registration in your tenant with Azure DevOps delegated access and public client flows allowed. Accounts that require multi-factor authentication or a federated sign-in, or that Conditional Access blocks, cannot use password sign-in; use a PAT for them. |
| GitLab | Leave **GitLab URL** empty for gitlab.com, or enter the `https://` address of a GitLab Self-Managed or Dedicated server; an optional group; a personal, group or project access token with `read_api` and `read_repository`. See [GitLab](gitlab.md). |
| Bitbucket | **Bitbucket Cloud**: the workspace and an API token with your Atlassian account email, or a workspace, project or repository access token without an email. **Bitbucket Data Center**: the server's `https://` address and an HTTP access token. See [Bitbucket](bitbucket.md). |

Jira Data Center and Azure DevOps Server are not supported here. For ServiceNow, use the [ServiceNow AVR (AVIT) guide](avit-integration.md).

A DefectDojo connection points at your own instance and sends its token only to its saved HTTPS URL; a URL with credentials, plain HTTP or another listed provider's host is refused. A DefectDojo instance on a private network is allowed in the desktop app and local installs. A hosted, multi-tenant Workbench blocks private addresses, so one user can't reach the host's internal network; requests then fail with "This server is on a private network". An operator who runs a single-tenant hosted Workbench can set `THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1` to allow private instances. Loopback and link-local addresses are always refused, whether written in the URL or resolved from its name; the same rule applies to GitHub Enterprise Server, GitLab Self-Managed and Bitbucket Data Center.

Connections saved before the type was required keep the type they were saved with (`Task` or `Bug`); edit the connection to change it.

For Jira false-positive closure, set a transition ID available from the ticket's current status that leads to a Done status category. Project defaults or automation must supply required custom fields and workflow validators. Unsupported workflows return a provider error rather than a confirmed closure.

When editing a connection, a blank secret preserves the saved credential. Enter a replacement to rotate it. Changing a connection's destination or sign-in identity needs the secret again. Saved secrets are encrypted at rest; see [Secrets at rest](workbench.md#secrets-at-rest). A connection with ticket history cannot change destination or be deleted while referenced. Disable it and add another named connection instead.

## Work with tickets

### Pull existing issues

1. Open **Issue management → Pull issues**.
2. Select one or more sources. Saved, enabled Jira, Azure Boards, GitHub Issues, and DefectDojo connections appear here. A DefectDojo source pulls the findings of its saved test. The ServiceNow AVR source uses your existing [ServiceNow settings](avit-integration.md).
3. For Jira or Azure Boards, enter the exact issue or work item type used by that project. Custom types are supported; the saved connection provides the initial value. A pull override does not change the saved connection.
4. Choose the status to pull, then select **Pull issues**. For ServiceNow, use the AVIT filters to narrow the results.
5. Use **Load more** for a source with additional results.

You can pull from several providers or several projects at once. Each source reports its own result, so a failed connection does not prevent successful sources from being imported. GitHub pull requests are excluded.

Pulled issues appear in the issue inbox with their source, status, and native link. Pulling the same issue again updates its existing record. It does not create a duplicate, change the external issue, or remove previously tracked issues that are outside the current filters. Pulling does not run a model review or create a review report; use [Finding triage](workbench.md#triaging-a-scan-report) to investigate findings.

ServiceNow is a pull-only source here. It uses the saved instance and credentials without a second connection setup. Refresh its rows with **Pull issues**. The inbox cannot create, manually import, or close ServiceNow records; use the separate [AVIT review and closure workflow](avit-integration.md).

Company administrators and analysts can pull issues into their company's inbox. Viewers can read the inbox. Personal web profiles and the desktop app use their own connection and ticket scope. The desktop app requires a [sign-in](profiles.md#sign-in-to-the-desktop-app); `npm start` does not.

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

**Finding triage** and **Metrics** for GitHub Issues, Jira, and Azure Boards use the enabled default (else the first) connection of that provider listed here, in the hosted web app too; ServiceNow, DefectDojo, and SonarQube use their own rows under **Settings → Integrations**. Connect the relevant source on its row before using those views. A DefectDojo tracker connection is added on the **DefectDojo findings** row and has its own token, separate from the **DefectDojo** row's Finding triage settings. For Jira, the connection's optional **Security findings JQL** chooses the tickets those views sync; without it they sync the whole project. Pulling issues does not automatically add them to Metrics or publish reports.

- [Finding triage](workbench.md#triaging-a-scan-report) reviews ticket evidence or an uploaded scan report with the selected model and source context.
- [DefectDojo](integrations/defectdojo.md) and [SonarQube](integrations/sonarqube.md) have dedicated review and confirmed posting workflows.
- [Metrics](dashboards.md) reads configured tracker and findings sources for reporting.
- [Reports](reports.md) explains where review evidence is retained and how to export it.

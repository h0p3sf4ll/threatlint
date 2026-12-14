---
title: Use the Workbench
description: Open source code, run scans and specialist reviews, and work with findings and reports.
---

# Use the Workbench

:::info At a glance
- **What it's for:** A tour of the Workbench: connecting code, scanning, running specialist reviews and working with findings.
- **Who it's for:** Everyone using the web or desktop app.
- **Before you start:** Threatlint open. A model provider only for AI reviews.
:::

The Workbench brings source code, security scans, specialist reviews, and findings into one place. Start with a small repository and one question. Follow the [Quickstart](learning.md) for a first scan.

<a name="requirements-and-first-launch"></a>

## Open the Workbench {#requirements-and-first-launch}

Use the [web app](https://app.threatlint.dev) or open your installed desktop app. Desktop works without a Threatlint account. On the web, check that the account menu shows the personal or company profile you intend to use.

A workspace is the source directory you want to inspect, together with its saved reports.

| Where you work | Source you can open |
| --- | --- |
| Desktop | A folder on your computer, or a repository checked out through a connected source account |
| Web app | A folder already available in your profile runtime, or a connected repository checked out there |

The web app cannot browse files on your laptop. See [Installation](setup.md) and [Profiles and saved settings](profiles.md).

<a name="source-code-managers"></a>

## Connect a repository {#source-code-managers}

For a folder, choose **Open repository**, select or enter the directory, and choose **Open workspace**. Desktop provides a native folder picker; the web app browses profile folders.

For GitHub, GitLab, Azure DevOps or Bitbucket, choose the repository and branch on the review page itself. You never leave it:

1. Prepare a review, for example **Design & threats → Threat model**, or open **Review code**. When nothing is selected yet, the **Repository & branch** picker is already open.
2. Under **Source**, pick a connected account. Accounts saved in **Settings → Integrations** (and logins saved with the `threatlint` CLI, such as `threatlint gitlab login`) are listed automatically.
3. Search for and choose the repository, then tick one or more branches. The default branch is preselected.
4. Choose **Check out and add**. Each branch is checked out at its latest commit and added to the review.
5. Check the repository, branch, and commit shown before starting a review.

To review more than one repository or branch, choose **Add repository or branch** and repeat; remove one with **×**. Up to 10 can be selected. The specialists run on each one in turn with the same context, and each gets its own report in its workspace. ServiceNow AVITs name their own repositories, so a review with AVITs uses one repository and branch.

**Recent workspaces** under **Source** reuses earlier checkouts at their pinned commits, and **Local folder…** opens a folder. The selection is shared by every review type, including **Security scan**, which scans the first selected repository, and it is remembered on your next visit. If no source account is connected, the picker links to **Settings → Integrations** to add one.

Connected checkouts are pinned to the verified commit. If the branch moves during checkout, select it again. Local folders use the current working tree, including uncommitted changes; avoid editing the source during a review.

Manage saved accounts under **Settings → Integrations**. If an account is listed as disconnected, use **Reconnect** and check its access. See [GitHub App setup](github-app.md) for installation-based access, and [GitLab](gitlab.md) or [Bitbucket](bitbucket.md) for their tokens and self-hosted servers.

Downloaded repositories use the normal temporary location unless an existing, writable optional repository store is configured. Unavailable optional storage falls back before the download starts. The selected path stays with the workspace and its saved sessions; changing storage settings does not move it. See [Repository storage](setup.md#where-scanned-repositories-are-cloned) for configuration and disconnected-disk behavior.

## Choose your experience

Use the **Experience** menu at the top of the Workbench:

- **Guided** keeps the main scan and review tasks visible.
- **Advanced** adds controls such as specialist workers, independent providers, and review budgets.

Changing the experience does not start a scan or apply a fix. The selection is saved for your active web profile or desktop installation. Advanced controls are optional; start with the defaults.

<a name="models-and-credentials"></a>

## Choose a model {#models-and-credentials}

The built-in baseline scan and sample findings report work without a model. Specialist reviews, model-based triage, and **Ask Threatlint** need a configured provider.

Open **Settings → Model provider**, choose the provider and model, and save the settings. Starting a review or chat sends prompts, supporting documents, and inspected source to that provider.

In the web app, model-server URLs and credential files are reached from the server runtime. A loopback URL there does not point to your laptop.

See [Model providers](model-providers.md) for provider setup and credential behavior.

## Scan source code

Open **Review code → Run scanners**, or choose **Scan my code** from the Guided starting path. Select the checks you want and start the scan.

The results show findings and engine coverage. Check which engines completed and which were unavailable or failed before interpreting an empty result.

When **Review suggested change** is available, inspect the proposed edit. **Apply this change & rescan** is a separate write action. Advanced automatic fixes also require an explicit opt-in. Run your application's tests after changing code.

See [Scan source code](security-scanner.md) for engine setup, supported fixes, and rescanning.

<a name="review-experience"></a>

## Run a specialist review {#review-experience}

1. Open **Review code** and choose a workflow, or use **Add a specialist**.
2. Confirm the selected workspace.
3. Enter a focused question in **Scope and additional context**.
4. Attach relevant findings or supporting documents.
5. Confirm the model, then choose **Run pipeline**.
6. Follow **Live activity**, then open the completed report in **Findings**.

**Attach findings** accepts one SARIF, JSON, Markdown, or text file (`.sarif`, `.json`, `.md`, `.txt`) up to 5 MiB as evidence for the selected specialists. This attachment path differs from **Finding triage → Scan report upload**, which parses the supported exports listed below and accepts up to 25 MB.

For example:

> Review the invoice-download route for access between customer accounts. Explain the enforced ownership check and propose a regression test.

Specialist analysis is read-only. Suggested fixes and tests remain proposals until a separately authorized workflow applies or runs them.

**Stop review** requests cancellation. Completed reports remain available. Check the final status before starting another review. For optional worker and provider controls, see [Review orchestration](review-orchestration.md).

<a name="model-a-system-from-source-and-design"></a>

### Create a threat model {#model-a-system-from-source-and-design}

Choose **Model a system**, select the source revision, and describe the system's users, important data, and security question. Add design material when it helps explain the intended behavior.

The report should distinguish implemented controls from design assumptions and identify disagreements between them. Follow the [threat-modeling guide](threat-modeling.md) for a complete walkthrough.

<a name="design-inputs"></a>

### Add supporting documents {#design-inputs}

Use **Add supporting docs** for architecture diagrams, API specifications, documents, or images. Wait for extraction to finish and inspect the listed files before running.

You can add up to 20 files, 25 MB in total, and 10 MB per file. Images are limited to eight files of up to 5 MB each. Extracted text also has context limits; review any truncation notice. Uploading a document does not establish that its claims are true.

<a name="triaging-a-scan-report"></a>

## Review scanner findings {#triaging-a-scan-report}

Open **Finding triage** and choose **Finding source**. The current source options are ServiceNow, Jira, Azure DevOps Boards, GitHub Issues, DefectDojo, SonarQube, and Scan report upload.

- **ServiceNow:** configure **Settings → Scanning & triage → ServiceNow AVIT triage** and finish the required setup shown on the form. Enter AVIT, SCTASK, or ISST numbers. Tasks and ISSTs expand to their AVITs; duplicates are reviewed once. See [ServiceNow AVITs](avit-integration.md).
- **DefectDojo or SonarQube:** configure the matching connection under **Settings → Scanning & triage**. Enter finding IDs, issue/hotspot keys, or a scoped filter. Each reference gets its own report in Findings; posting the result back is a separate confirmation. See [DefectDojo](integrations/defectdojo.md) and [SonarQube](integrations/sonarqube.md).
- **Jira, Azure DevOps Boards, or GitHub Issues:** configure that system's dedicated connection under **Settings → Scanning & triage**, enter ticket IDs, and choose **Triage tickets**. Optionally select the current workspace or supply a source link and branch. The tickets are imported into a consolidated Finding Review; a ticket's text alone is not proof of its scanner claim.
- **Scan report upload:** choose **Upload a scan report**, provide the scanner's complete export, and check the extracted findings. Select source at the scanned revision where available, and add sanitized supporting evidence for deployment-specific claims. See [Upload the report to ServiceNow](#scan-report-servicenow-upload).

Supported upload formats are **Invicti XML/JSON/PDF, MobSF JSON/PDF, DefectDojo JSON, SonarQube issues/hotspots JSON, Semgrep JSON, Trivy JSON, SARIF (including CodeSonar and Datadog SAIST), and the OWASP ABAP Code Scanner XLSX report**. **Auto-detect** can also extract identifiable findings from other scanner PDFs with selectable text. Upload one file up to 25 MB; image-only PDFs need OCR outside Threatlint. See [Supported uploaded reports](reports.md#supported-uploaded-reports) for exact shapes and limits. Architecture and design attachments under **Add supporting docs** remain context for a specialist review rather than a scanner import.

Model triage uses **Settings → Model provider**. **Import without review** makes no model request and saves unverified true positives with a not-triaged explanation. Inspect each disposition, evidence gap, and coverage note before deciding on an action. Do not treat an imported scanner verdict as independently verified.

<a name="scan-report-servicenow-upload"></a>

### Upload the report to ServiceNow {#scan-report-servicenow-upload}

The optional **ServiceNow record** field takes the AVIT, ISST, or SCTASK the scan belongs to (the scan-import API and MCP clients can also send a `finding-id=AVIT` mapping). When triage finishes, the saved report and its one-page summary are attached to that record automatically, using the profile's ServiceNow connection under **Settings → Scanning & triage → ServiceNow**. The automatic upload only attaches files: it never closes an AVIT, writes a work note, or changes another field. An upload attaches to at most 25 records. A larger mapping is not uploaded, and the result says how to post it instead: through `POST /api/scan-import/:id/servicenow` or the `post_import_review` MCP tool, which also apply each AVIT's verdict, or by downloading the report from the **Report library** and attaching it in ServiceNow.

The result shows the upload status: **Uploading**, **Uploaded to ISST…** with **Open record ↗** for each record, or **Not uploaded** with the reason. A failed upload names the record, the step that failed (for example the OAuth token, the record lookup, or the attachment), the HTTP status ServiceNow returned, and what to fix. The import itself stays complete. Fix the cause, then press **Retry upload**. When the report was attached but a later step was not (its one-page summary, or the verdict of a confirmed AVIT post), the status reads **Uploaded to ISST…, but …** with what failed, and links to the record. **Retry upload** is offered only when it repeats what failed: a failed upload to the import's own record, or a one-page summary missing there. Otherwise the result says how to post again. A failed **Post to ServiceNow…**, including an AVIT verdict that was not applied (a verdict is not applied when its summary could not be attached), is posted again from that dialog, which opens on the record whose post failed. A `finding-id=AVIT` mapping posted through the API or an MCP client is posted again the same way, because the dialog posts to one record. Import history shows each import's upload outcome. If the Workbench restarts during an upload, the upload is marked interrupted and can be retried; an interrupted post that a retry cannot repeat says how to post it again. In the web portal the server sends the requests, and the ServiceNow connection belongs to each member's own profile. Saving it in Settings needs the administrator role, and no one can save it for another member: a member without that role whose upload reads **ServiceNow is not connected** asks an administrator of their company for that role, or downloads the report from the **Report library** and attaches it in ServiceNow. The administrator of the Threatlint server sets the ISST table (`THREATLINT_SNOW_ISST_TABLE`) and custom instance domains (`THREATLINT_SNOW_ALLOWED_HOSTS`) on the web gateway, which passes valid values to the profile workers, and makes sure the profile workers can run Python for the one-page summary.

The triage page shows the counts and the upload; the findings and the report are on the **Findings** page. In the web portal, the page asks the shared **Report library** about the report when the import finishes, and again for up to about 40 seconds until the library has taken or refused it: if the library does not take the report (for example, because it has more findings than the library accepts), the result says the report was not added and why, and if the library keeps an earlier version but not the latest changes (for example, the new upload outcome), it says so. A refusal that comes later still shows in the **Report library**, which tells you which of your reports were not published and why. Choose **View findings →** to see this import's findings, or **Report library →** to read or download its report. **Post to ServiceNow…**, **DefectDojo…**, and **SonarQube…** remain confirmed actions for posting verdicts or attaching to another destination.

### Follow an asynchronous ServiceNow batch

**Parallel reviews** starts up to **three findings at once by default**; choose **1–8** to suit your provider, or **1** for sequential review. Each finding has its own activity and result, and a later finding can finish before an earlier one. Shared ServiceNow and scanner updates are applied one at a time.

Only one ServiceNow batch is active in that Workbench. Leaving the page, reloading, or briefly losing the connection does not stop it; reconnecting replays its progress. **Stop batch** cancels queued and cancellable active reviews, waits for updates already underway, and preserves completed outcomes. Normal Workbench shutdown also waits for started updates; unfinished reviews do not automatically resume after restart.

The automatic AVIT batch attaches PDF reports to ServiceNow and attempts to remove temporary local reports, workspace entries, and checkouts, including on failure. SCTASKs receive their AVIT reports; ISSTs receive true-positive reports and their state stays unchanged. When all findings are false positives, the ISST comment says the owner can close it and the SCAN request. Check each item's attachment, error history, and cleanup warnings: a local fallback in Findings is not guaranteed. The [report destination guide](reports.md#where-the-report-goes) explains the other workflows' retention.

### Pull an issue inbox

Use **Issue management → Pull issues** to gather saved issues from multiple named Jira, Azure Boards, and GitHub Issues connections under **Settings → Integrations**. ServiceNow uses its existing ServiceNow Settings and AVIT filters automatically. Select sources, choose the tracker status, and optionally override the Jira issue type or Azure work item type for this pull. Pull results show per-source errors and **Load more** when another page is available; repeated pulls update existing rows.

Pulling, importing ticket IDs, or refreshing this inbox does not call a model, generate a Findings report, or change upstream tickets. The dedicated ticket connections used by **Finding triage** and **Metrics** are separate from these named integrations. To review tickets with a model, use **Finding triage → Triage tickets** with that system's dedicated Settings connection. See [Integrations](integrations.md).

## Use findings and reports

The **Findings** page lists every finding from every saved report, across all workspaces, most severe first. Filter by search text, severity, disposition (including **Unverified true positive** and **No disposition**), and source, and choose **Load more findings** for the next page. Select a finding to open its report at that finding. The navigation count is the number of findings.

Below the findings, the **Report library** lists every saved report with its source, date, finding count, and ServiceNow upload status. Download **Markdown** or **PDF** (older reports offer **Word**) from each card, choose **Read report ↗** to open it, **View findings** to filter the table to that report, or **Delete…** to remove it. AVIT batch reviews are not listed: their reports stay in ServiceNow.

In the reader, inspect locations, evidence, proposed corrections, and verification steps. **One pager (PDF)** summarizes one structured finding on a single page, either the report's top finding or the selected finding. **Triage finding** prepares a review of that finding; it does not start the model automatically.

In the web app, a company's members see the same findings and reports. Each finding and report shows its owner, your own are marked **Yours**, and **Only mine** narrows both lists to them. Another member's report opens read-only from the shared library: asking about it, triage, tuning, tickets, ServiceNow attachments, and one pagers run in the owner's Workbench, so they are not offered. Its owner, an administrator, or an analyst can delete it. See [Shared findings and reports](web-app.md#shared-findings-and-reports).

Source-scanner engine results and scan history are separate from saved Findings reports. Runtime scans have their own **JSON, Markdown, and HTML** exports; their **Review evidence with specialists** action can start a report-producing specialist review. Metrics exports retained findings from selected report, runtime, and synced tracker sources as **CSV**. See [Reports and exports](reports.md) for the complete destination and format table.

**Resolve selected** records a decision with the evidence and attestation requested by the confirmation form. Tracker updates, scanner exceptions, and source changes have their own actions. See [Reports and exports](reports.md) and [Review findings](finding-intelligence.md).

Use **Metrics** for summaries and history. Missing or partial observations do not prove remediation. See [Metrics and dashboards](dashboards.md).

## Get help

Use **Ask Threatlint** for a focused question about the workspace or an existing report. It uses your selected model and read-only inspection tools.

Open **Learn & videos** or a control's **?** tooltip for in-app help. For connection, model, scan, or export problems, start with [Troubleshooting](troubleshooting.md).

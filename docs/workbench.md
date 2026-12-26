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

Use the [web app](https://app.threatlint.dev) or open your installed desktop app. Desktop opens on its login page: [sign in](profiles.md#sign-in-to-the-desktop-app) to continue. On the web, check that the account menu shows the personal or company profile you intend to use.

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

To review more than one repository or branch, choose **Add repository or branch** and repeat; remove one with **×**. Up to 10 can be selected. The specialists run on each one in turn with the same context, and each gets its own report in its workspace. Tickets from an issue tracker, ServiceNow AVITs included, name their own repositories, so a review with tickets uses one repository and branch.

**Recent workspaces** under **Source** reuses earlier checkouts at their pinned commits, and **Local folder…** opens a folder. The selection is shared by every review type, including **Security scan**, which scans the first selected repository, and it is remembered on your next visit. If no source account is connected, the picker links to **Settings → Integrations** to add one.

Connected checkouts are pinned to the verified commit. If the branch moves during checkout, select it again. Local folders use the current working tree, including uncommitted changes; avoid editing the source during a review.

Manage saved accounts under **Settings → Integrations**: its source-control group has rows for GitHub, GitHub Enterprise Cloud, GitHub Enterprise Server, GitHub App, Azure DevOps, GitLab and Bitbucket, each holding any number of connections with one default per provider. If an account is listed as disconnected, use **Reconnect** and check its access. See [Manage connections](integrations.md) for each row's fields, [GitHub App setup](github-app.md) for installation-based access, and [GitLab](gitlab.md) or [Bitbucket](bitbucket.md) for their tokens and self-hosted servers.

Downloaded repositories use the normal temporary location unless an existing, writable optional repository store is configured. Unavailable optional storage falls back before the download starts. The selected path stays with the workspace and its saved sessions; changing storage settings does not move it. See [Repository storage](setup.md#where-scanned-repositories-are-cloned) for configuration and disconnected-disk behavior.

## Choose your experience

Use the **Experience** menu at the top of the Workbench:

- **Guided** keeps the main scan and review tasks visible.
- **Advanced** adds controls such as specialist workers, independent providers, and review budgets.

Changing the experience does not start a scan or apply a fix. The selection is saved for your active web profile or desktop installation. Advanced controls are optional; start with the defaults.

<a name="models-and-credentials"></a>

## Choose a model {#models-and-credentials}

The built-in baseline scan and sample findings report work without a model. Specialist reviews, model-based triage, and **Ask Threatlint** need a model.

Open **Settings → General**. **Which model runs your reviews?** shows up to two cards, and the one marked **In use** runs them:

- **Organization model**, while an organization is open: the model its administrator chose. It runs with the organization's key.
- **My own model**: your own sign-in, API key, or a model on this computer. Choose **Set up my own** or **Change**.

Each card says whose key or sign-in is used and where your code is sent. Starting a review or chat sends prompts, supporting documents, and inspected source there.

In the web app, model-server URLs and credential files are reached from the server runtime. A loopback URL there does not point to your laptop.

See [Model providers](model-providers.md) for the setup of each service and credential behavior.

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
6. Follow **Live activity**. As each specialist finishes, **Reports from this run** lists its report with its own downloads; the reports also stay in **Findings**.

**Attach findings** accepts one SARIF, JSON, Markdown, or text file (`.sarif`, `.json`, `.md`, `.txt`) up to 5 MiB as evidence for the selected specialists. This attachment path differs from **Finding triage → Scan report upload**, which parses the supported exports listed below and accepts up to 25 MB.

For example:

> Review the invoice-download route for access between customer accounts. Explain the enforced ownership check and propose a regression test.

Specialist analysis is read-only. Suggested fixes and tests remain proposals until a separately authorized workflow applies or runs them.

**Stop review** requests cancellation. Completed reports remain available. Check the final status before starting another review. For optional worker and provider controls, see [Review orchestration](review-orchestration.md).

<a name="run-results"></a>

### Run several specialists and download each report {#run-results}

Add every specialist you want to the pipeline and choose **Run pipeline** once. Each specialist saves a separate report. **Reports from this run**, under **Live activity**, groups them by repository (a run over several repositories or branches gets one group each) and gives every report three downloads of its own:

- **Detailed PDF**: the full report. When PDF rendering fails, the entry says **PDF unavailable**; reports saved before PDF export offer **Detailed Word** instead.
- **One page**: the one-page summary in the Finding Review page layout. It covers the whole review for a Threat Model, an Architecture Review and each specialist security review (the auth, API, IaC, CI/CD, secrets, dependency, code, privacy, crypto, client, AI, business-logic, runtime, secure-codegen, \*-Shell and chain reviewers). Other reports (a Finding Review, security test plan, threat delta, compliance mapping, attack tree, red team or fix verification) get the page for their top finding. A Threat Model, Architecture Review or specialist review with no structured finding offers one only when it says it found nothing material (for a specialist, a stated CLEAN or NO CHAINS level); any other report needs a structured finding.
- **Markdown**: the report source, for diffs and review history.

A specialist that fails, is skipped, or is still running when the review is stopped or the connection drops is listed with the reason and no downloads. Deleting a listed report removes its downloads. The list lasts until the next run starts; every report stays in **Findings**.

<a name="model-a-system-from-source-and-design"></a>

### Create a threat model {#model-a-system-from-source-and-design}

Choose **Model a system**, select the source revision, and describe the system's users, important data, and security question. Add design material when it helps explain the intended behavior.

The report should distinguish implemented controls from design assumptions and identify disagreements between them. Follow the [threat-modeling guide](threat-modeling.md) for a complete walkthrough.

<a name="scan-for-vulnerabilities"></a>

### Scan for vulnerabilities {#scan-for-vulnerabilities}

Choose **Scan for vulnerabilities** to run the dependency auditor and then the vulnerability scanner. The dependency auditor finds vulnerable dependencies. The scanner looks for code flaws and secrets, reads the dependency audit as earlier evidence, chains findings into attack paths, and rates each one after the compensating controls it finds. The scanner waits for the audit only while the pipeline still holds exactly these two specialists; once you add, remove or reorder one, the pipeline runs as you arranged it.

<a name="runtime-scan-preset"></a>

### Review a runtime scan against source {#runtime-scan-preset}

Choose **Runtime scan** to run the runtime reviewer and the security test planner. Scan the app first in **Scan running app**, then choose **Review evidence with specialists**, which attaches the scan here. The reviewer judges what the scan saw against the selected source and any supporting documents. Add design documents, API specifications or code snippets under **Supporting documentation** to sharpen the review. Without attached evidence, the Workbench says where to get it.

<a name="custom-workflows"></a>

### Build a custom workflow {#custom-workflows}

Choose **Build a custom workflow** under **Start with a workflow**. Give the workflow a name of up to 80 characters, check one or more of the specialists, and review the repositories and branches it runs on: the dialog lists the current selection, and **Add repository or branch** adds another (up to 10). **Save workflow** stores it in your profile in this browser and loads it into the pipeline.

Each saved workflow appears as a card after the built-in workflows. Choose it to select its repositories and branches and load its specialists; if some of them are no longer available, the Workbench says how many and uses the rest. **Edit** selects the workflow and reopens the dialog. **Delete** asks first, then hides the workflow; its saved record is kept.

<a name="design-inputs"></a>

### Add supporting documents {#design-inputs}

Use **Add supporting docs** for architecture diagrams, API specifications, documents, or images. Wait for extraction to finish and inspect the listed files before running.

You can add up to 20 files, 25 MB in total, and 10 MB per file. Images are limited to eight files of up to 5 MB each. Extracted text also has context limits; review any truncation notice. A diagram or an Office file can hold up to 500,000 XML elements, nested up to 200 deep, in each part: roughly 40,000 formatted paragraphs in a Word document. Each part can also hold up to 2,000,000 attributes, 1,000 in one element, and 10,000 different element and attribute names. All files that you add together can hold up to 2,000,000 XML elements, all parts and draw.io pages included. A PDF can take up to 60 seconds and 512 MB of memory to read. The labels of a draw.io or Threat Dragon diagram can take up to 16,777,216 characters, counted again for each flow that names them. Files saved by Office or draw.io normally stay below these. Split a longer document or export it as text. Uploading a document does not establish that its claims are true.

<a name="triaging-a-scan-report"></a>

## Review scanner findings {#triaging-a-scan-report}

To triage tickets in a single specialist review instead, choose **Find signal in the noise** under **Review code**. **Issue tracker** is one list of the configured issue trackers, in this order: ServiceNow (AVITs), DefectDojo, Jira, Azure DevOps Boards and GitHub Issues. Each is listed only once its connection is saved in Settings: ServiceNow's instance, client ID and secret, DefectDojo's URL and API token under **Settings → DefectDojo** (an Issue management DefectDojo connection is separate and does not list it), or the tracker's token. With none configured, a note links to Settings in place of the list. Enter the chosen tracker's IDs (`AVIT0042599`, `DOJO-123` or `123`, `SEC-123`, `ADO-123` or `123`, `#42`) in place of a findings file; one review takes tickets from one tracker and covers one repository and branch. Each DefectDojo finding is fetched with its test and engagement (file, line, CWE, severity, branch). The list is read again when you leave Settings.

Open **Finding triage** and choose **Finding source**. The current source options are ServiceNow, Jira, Azure DevOps Boards, GitHub Issues, DefectDojo, SonarQube, and Scan report upload.

- **ServiceNow:** connect **Settings → Integrations → ServiceNow AVR** and finish the required setup shown on the form. Enter AVIT, SCTASK, or ISST numbers and choose **Start review set**. Tasks and ISSTs expand to their AVITs; duplicates are reviewed once. See [ServiceNow AVITs](avit-integration.md).
- **DefectDojo or SonarQube:** connect the matching row under **Settings → Integrations**. Enter finding IDs, issue/hotspot keys, or a scoped filter, and optionally a **Set name**; the review runs as a [review set](#run-review-sets-side-by-side). Each reference gets its own report in Findings; nothing is posted while the set runs, and posting a result back is a separate confirmation. See [DefectDojo](integrations/defectdojo.md) and [SonarQube](integrations/sonarqube.md).
- **Jira, Azure DevOps Boards, or GitHub Issues:** connect that system from its row under **Settings → Integrations**, enter ticket IDs, and choose **Triage tickets**. Optionally select the current workspace or supply a source link and branch. The tickets are imported into a consolidated Finding Review; a ticket's text alone is not proof of its scanner claim.
- **Scan report upload:** choose **Upload a scan report**, provide the scanner's complete export, and check the extracted findings. Select source at the scanned revision where available, and add sanitized supporting evidence for deployment-specific claims. See [Upload the report to ServiceNow](#scan-report-servicenow-upload).

Supported upload formats are **Invicti XML/JSON/PDF, MobSF JSON/PDF, DefectDojo JSON, SonarQube issues/hotspots JSON, Semgrep JSON, Trivy JSON, SARIF (including CodeSonar and Datadog SAIST), and the OWASP ABAP Code Scanner XLSX report**. **Auto-detect** can also extract identifiable findings from other scanner PDFs with selectable text. Upload one file up to 25 MB; image-only PDFs need OCR outside Threatlint. See [Supported uploaded reports](reports.md#supported-uploaded-reports) for exact shapes and limits. Architecture and design attachments under **Add supporting docs** remain context for a specialist review rather than a scanner import.

Model triage uses the model in use under **Settings → General**. **Import without review** makes no model request and saves unverified true positives with a not-triaged explanation. Inspect each disposition, evidence gap, and coverage note before deciding on an action. Do not treat an imported scanner verdict as independently verified.

<a name="scan-report-servicenow-upload"></a>

### Upload the report to ServiceNow {#scan-report-servicenow-upload}

The optional **ServiceNow record** field takes the AVIT, ISST, or SCTASK the scan belongs to (the scan-import API and MCP clients can also send a `finding-id=AVIT` mapping). When triage finishes, the saved report and its one-page summary are attached to that record automatically, using the profile's ServiceNow connection under **Settings → Integrations → ServiceNow AVR**. The automatic upload only attaches files: it never closes an AVIT, writes a work note, or changes another field. An upload attaches to at most 25 records. A larger mapping is not uploaded, and the result says how to post it instead: through `POST /api/scan-import/:id/servicenow` (a script that calls a local Workbench sends its launch secret; see [Export and API](dashboards.md#export-and-api)) or the `post_import_review` MCP tool, which also apply each AVIT's verdict, or by downloading the report from the **Report library** and attaching it in ServiceNow.

The result shows the upload status: **Uploading**, **Uploaded to ISST…** with **Open record ↗** for each record, or **Not uploaded** with the reason. A failed upload names the record, the step that failed (for example the OAuth token, the record lookup, or the attachment), the HTTP status ServiceNow returned, and what to fix. The import itself stays complete. Fix the cause, then press **Retry upload**. An import stopped before triage finishes uploads nothing. Once triage is done the import can no longer be stopped, and its upload runs to the end. A stop that arrives while the finished report is being saved still lets the import complete, but its report is not uploaded: the status reads **Not uploaded** and says so, and **Retry upload** attaches it. When the report was attached but a later step was not (its one-page summary, or the verdict of a confirmed AVIT post), the status reads **Uploaded to ISST…, but …** with what failed, and links to the record. **Retry upload** is offered only when it repeats what failed: a failed upload to the import's own record, or a one-page summary missing there. Otherwise the result says how to post again. A failed **Post to ServiceNow…**, including an AVIT verdict that was not applied (a verdict is not applied when its summary could not be attached), is posted again from that dialog, which opens on the record whose post failed. A `finding-id=AVIT` mapping posted through the API or an MCP client is posted again the same way, because the dialog posts to one record. Import history shows each import's upload outcome. If the Workbench restarts during an upload, the upload is marked interrupted and can be retried; an interrupted post that a retry cannot repeat says how to post it again. In the web portal the server sends the requests, and the ServiceNow connection belongs to each member's own profile. Saving it in Settings needs the administrator role, and no one can save it for another member: a member without that role whose upload reads **ServiceNow is not connected** asks an administrator of their company for that role, or downloads the report from the **Report library** and attaches it in ServiceNow. The administrator of the Threatlint server sets the ISST table (`THREATLINT_SNOW_ISST_TABLE`) and custom instance domains (`THREATLINT_SNOW_ALLOWED_HOSTS`) on the web gateway, which passes valid values to the profile workers, and makes sure the profile workers can run Python for the one-page summary.

The triage page shows the counts and the upload; the findings and the report are on the **Findings** page. In the web portal, the page asks the shared **Report library** about the report when the import finishes, and again for up to about 40 seconds until the library has taken or refused it: if the library does not take the report (for example, because it has more findings than the library accepts), the result says the report was not added and why, and if the library keeps an earlier version but not the latest changes (for example, the new upload outcome), it says so. A refusal that comes later still shows in the **Report library**, which tells you which of your reports were not published and why. Choose **View findings →** to see this import's findings, or **Report library →** to read or download its report. **Post to ServiceNow…**, **DefectDojo…**, and **SonarQube…** remain confirmed actions for posting verdicts or attaching to another destination.

### Run review sets side by side

Each ServiceNow list and each DefectDojo or SonarQube review you start, and each scan report or ticket triage you submit, is a **review set**. Sets of the same or different kinds run side by side, so you can start one while others are still running, including another review from the same tool. The **Review sets** list beside the form shows running and recently finished sets with their progress and status, running sets first.

To start another set, choose **+ New review set**, choose the finding source, enter its numbers, references, or filter, optionally add a **Set name**, and start it. The form stays available while sets run. Sets are numbered **Set 1**, **Set 2**, and so on across ServiceNow, DefectDojo, and SonarQube sets; a named set keeps its number in front, as in **Set 2 · Payments**. Line breaks and characters that show as nothing are removed from a name, and a name with nothing visible left is no name. Select a set in the list to follow its cards and activity; the others keep running. A report set shows a summary card that opens its full progress in the scan report view; two report sets of the same file say when each started. **Dismiss** removes a finished set from the list and **Clear finished** removes all of them; neither deletes a report or changes a ticket or finding. A ServiceNow, DefectDojo, or SonarQube set leaves the list on every open page, with its log and any **Post** its reviewed findings still offer, so **Clear finished** asks first; while the Workbench is not connected, such a set stays until you dismiss it again after it reconnects.

A DefectDojo or SonarQube set shows one card per finding, issue, or hotspot, with its stage and disposition, and **View findings →** once the report is saved, which shows that report's findings on the **Findings** page; read or download the report from its card in the [Report library](#use-findings-and-reports). A set writes nothing to DefectDojo or SonarQube while it runs: a reviewed true or false positive has its own **Post to DefectDojo…** or **Post to SonarQube…** action on its card, and nothing changes until you confirm that dialog. Once posted, the card shows what the tool did instead of the action. The Workbench records the post in the set, and in any other set showing the same result because it shared the finding, so every open page, a reload, and another browser show the finding as posted and do not offer to post it again; for a set the Workbench no longer has (after a restart, say), the page that posted it keeps its own record.

**Parallel reviews** sets how many of the new ServiceNow set's findings are reviewed at once: **three by default**, **1–8** to suit your provider, or **1** for sequential review; DefectDojo and SonarQube forms have the same choice as **Parallel reviewers** in **Advanced** experience. A running set keeps the value it started with. ServiceNow, DefectDojo, and SonarQube sets also share the Workbench's **review slots**: **8** findings in review at once on desktop, **4** in the web app, so a card can wait for a free slot. Each finding has its own activity and result, and a later finding can finish before an earlier one. ServiceNow, Semgrep, fix PR, and task updates are applied one at a time across all sets, together with the updates you make yourself elsewhere in the Workbench.

A Workbench runs up to **four** ServiceNow, DefectDojo, and SonarQube sets at once on desktop, **two** in the web app, counted together; another start is refused until one finishes or is stopped. Report sets do not count toward it; they wait in the scan-import queue. `THREATLINT_REVIEW_SETS` and `THREATLINT_REVIEW_SLOTS` change these limits; see [Review sets and shared limits](review-orchestration.md#review-sets-and-shared-limits).

Only one set works on a record at a time. The first set to claim an AVIT, SCTASK, or ISST reviews and updates it; any other set that names it shows that result, marked **Result from** that set. The ServiceNow form notes such an overlap when you start a set. If the first set stops before deciding an AVIT, or fails before updating it (for example because its model or AWS profile does not work), the next set takes it over with its own settings; an AVIT whose update had begun keeps that set's result. The card of a task or ISST the first set had not updated asks you to start that record again in a new set. A set you start after a record was decided reviews it again; sets that were already running keep the earlier result. A DefectDojo finding or SonarQube issue or hotspot already being reviewed in another set is reviewed once: this set's card waits, then shows that result and report, marked as reviewed in that set, and takes the review over if the other set stops or fails before deciding it. This covers one Workbench: separate web app users, and CLI or CI runs, are not coordinated with it or with each other.

Updates you make yourself wait for the sets too. Closing an AVIT as a false positive or attaching a review from Findings, Semgrep or SonarQube tuning from Findings, Sidekick AVIT closure, reversal and bulk triage, posting a scan report, and **Post to DefectDojo…** or **Post to SonarQube…** are refused while a running set holds a record they would change, with a message naming that set, such as *Set 3 is updating AVIT0000000123456; try again when it finishes.* Once that set has decided the record, try again. The automatic upload of an imported report to its ServiceNow record, and **Retry upload**, follow the same rule for each record: a record a set holds is not uploaded to, the upload status names the set, and **Retry upload** attaches the report once that set has decided the record. Sidekick's **Close all matching** and closure reversal can reach any AVIT, so they wait until no set holds an AVIT on the instance; **Close selected** checks only the AVITs you select. An update that goes ahead takes its turn with the sets' updates, one at a time, and a Sidekick job waiting for its turn says so. See [Writes outside review sets](review-orchestration.md#writes-outside-review-sets).

Leaving the page, reloading, or briefly losing the connection does not stop any set; reconnecting replays each set's progress. A set the page showed running that the Workbench no longer lists when it reconnects is marked **Interrupted** if the Workbench restarted meanwhile, or **Ended** if it finished while the page was away and was then dismissed or cleared: its outcome is no longer available there, so check ServiceNow or Findings for its results. **Stop** on a set's row or header cancels that set's queued and cancellable active reviews, waits for updates already underway, and preserves completed outcomes; other sets keep running. For a DefectDojo or SonarQube set, reports already saved stay in Findings and can still be posted. For a scan report or ticket set, **Stop** ends the import before triage finishes, shows it as **Stopped**, and posts nothing. Normal Workbench shutdown stops every set and also waits for started updates; unfinished reviews do not automatically resume after restart.

Each ServiceNow set attaches PDF reports to ServiceNow and attempts to remove temporary local reports, workspace entries, and checkouts, including on failure. SCTASKs receive their AVIT reports; ISSTs receive true-positive reports and their state stays unchanged. When all findings are false positives, the ISST comment says the owner can close it and the SCAN request. Check each item's attachment, error history, and cleanup warnings: no fallback report is saved in Findings.

When ServiceNow does not complete an AVIT's update (`avit resolve` exits 6, cannot start, reaches its time limit, is interrupted, or crashes), or the set is stopped before the update starts, a copy of the finished redacted report and its PDF is kept in the Workbench state directory (`pending-writebacks/`, private permissions) for up to 14 days, with the ServiceNow instance it was reviewed for. Nothing is kept when the update succeeds or `avit resolve` already confirmed it before failing, and the checkout is never kept. One review per AVIT and instance is kept: a newer review of the same AVIT on the same instance, in any set, replaces it when its update starts. Under **ServiceNow updates to retry**, above the review sets on the Finding triage page, retry or discard each kept review. A retry runs `avit resolve --unless-newer-report` again with the kept report and without a checkout (Semgrep steps for a false positive clone the AVIT branch themselves) and never opens a fix PR. It runs beside the review sets, one retry at a time, and takes its turn with the sets' updates. It is refused while a set is reviewing or updating that AVIT, with a message naming the set, and a set that names the AVIT during the retry waits and then shows the retry's result, marked **Result from the ServiceNow update retry of Set N**. Every open page shows the retry's progress, and the card of the set that kept the review shows its result. It is also refused when ServiceNow is now set to another instance or a newer Threatlint report is already on the AVIT. When an earlier error said ServiceNow may or may not have applied the update, the Workbench asks before this and every later retry, and refuses one that was not confirmed; check the AVIT first. A kept review is removed once its retry's update is on the AVIT, even if `avit resolve` then failed (one that cannot be removed then offers only Discard: discard it); otherwise it stays kept with its latest error until you discard it or it expires. A retry does not finalize a SCTASK or ISST from the same set again; re-run that task in a new set afterwards. See [ServiceNow updates to retry](avit-integration.md#servicenow-updates-to-retry). The [report destination guide](reports.md#where-the-report-goes) explains the other workflows' retention.

### Pull an issue inbox

Use **Issue management → Pull issues** to gather saved issues from multiple named Jira, Azure Boards, and GitHub Issues connections under **Settings → Integrations**. ServiceNow uses its existing ServiceNow Settings and AVIT filters automatically. Select sources, choose the tracker status, and optionally override the Jira issue type or Azure work item type for this pull. Pull results show per-source errors and **Load more** when another page is available; repeated pulls update existing rows.

Pulling, importing ticket IDs, or refreshing this inbox does not call a model, generate a Findings report, or change upstream tickets. The dedicated ticket connections used by **Finding triage** and **Metrics** are separate from these named integrations. To review tickets with a model, use **Finding triage → Triage tickets** with that system's dedicated Settings connection. See [Integrations](integrations.md).

#### Open pull requests from the inbox

When a source control connection is enabled under **Settings → Integrations**, each open ServiceNow AVIT in the inbox has **Open pull request** and a checkbox. Select several AVITs (or **Select all AVITs**) and choose **Open N pull requests** to open them together. After you confirm, the AVITs start one **Finding triage** review set with **Open PRs for proposed fixes** on, so pull requests are opened and assigned exactly as in any review set: a true positive with a validated fix gets a pull request against its reviewed branch, branch-policy reviewers and code owners are notified, and the developers who most recently changed the files are asked to review. The set's usual setup checks apply, and like every review set it also attaches each report to its AVIT and closes proven false positives. Jira, Azure Boards and GitHub Issues rows are not offered: a review set reviews AVITs, which carry the repository and branch a fix PR needs.

## Use findings and reports

The **Findings** page lists every finding from every saved report, across all workspaces, most severe first. Filter by search text, severity, disposition (including **Unverified true positive** and **No disposition**), and source, and choose **Load more findings** for the next page. Select a finding to open its report at that finding. **Times found** says in how many saved reports a finding is, and **Found again** marks one that another report has too; see [Times found](reports.md#times-found). The navigation count is the number of findings.

Below the findings, the **Report library** lists every saved report with its source, date, finding count, and ServiceNow upload status. Download **Markdown** or **PDF** (older reports offer **Word**) from each card, and, for a report with findings, its **One page** summary when it has one; choose **Read report ↗** to open it, **View findings** to filter the table to that report, or **Delete…** to remove it. ServiceNow AVIT review sets are not listed: their reports stay in ServiceNow. A run's own reports are also listed under [Reports from this run](#run-results) until the next run starts.

In the reader, inspect locations, evidence, proposed corrections, and verification steps. **One pager (PDF)** summarizes the report on a single page. A Threat Model or Architecture Review gets one page for the whole review, and its findings have no page of their own. A specialist security review also gets the whole review by default, and its **Findings** tab can still export one finding's page. A Finding Review gets its top finding or the selected finding. **Triage finding** prepares a review of that finding; it does not start the model automatically.

In the web app, a company's members see the same findings and reports. Each finding and report shows its owner, your own are marked **Yours**, and **Only mine** narrows both lists to them. Another member's report opens read-only from the shared library: asking about it, triage, tuning, tickets, ServiceNow attachments, and one pagers run in the owner's Workbench, so they are not offered. Its owner, an administrator, or an analyst can delete it. See [Shared findings and reports](web-app.md#shared-findings-and-reports).

Source-scanner engine results and scan history are separate from saved Findings reports. Runtime scans have their own **JSON, Markdown, and HTML** exports; their **Review evidence with specialists** action can start a report-producing specialist review. Metrics exports retained findings from selected report, runtime, and synced tracker sources as **CSV**. See [Reports and exports](reports.md) for the complete destination and format table.

**Resolve selected** records a decision with the evidence and attestation requested by the confirmation form. Tracker updates, scanner exceptions, and source changes have their own actions. See [Reports and exports](reports.md) and [Review findings](finding-intelligence.md).

Use **Metrics** for summaries and history. Missing or partial observations do not prove remediation. See [Metrics and dashboards](dashboards.md).

## Secrets at rest

Every secret Threatlint saves (tokens, the Azure DevOps password, GitHub App private keys and the ServiceNow client secret) is encrypted with AES-256-GCM before it is written. Each encrypted value is bound to the record and field it belongs to, so a value copied into another connection or file cannot be read. Names, URLs, usernames and email addresses stay readable, and the browser never receives a saved secret.

The key is a file named `secrets.key` in the same folder as the data it protects. It is created the first time a secret is saved and is readable only by you (on Windows, see [A data folder outside your Windows profile](#a-data-folder-outside-your-windows-profile)):

| What | Folder holding `secrets.key` |
| --- | --- |
| CLI settings and logins (ServiceNow, Semgrep, DefectDojo, SonarQube, Azure DevOps, GitLab, Bitbucket) | `THREATLINT_HOME`, by default `~/.threatlint` (`%USERPROFILE%\.threatlint` on Windows) |
| Desktop app connections in **Settings → Integrations** | The app's `workbench` data folder |
| Workbench started with `npm start` | `THREATLINT_STATE_DIR`, by default `~/.threatlint/workbench` |
| Hosted web app | Each organization's or personal scope's folder on the server; see [VPS deployment](web-vps-deployment.md#back-up-the-secrets-keys) |

**Back up `secrets.key` with the files beside it.** The key is never stored in the database or sent anywhere, so a backup of the data alone cannot be decrypted, and a lost key means signing in again to every integration. Keep the backup as private as the secrets themselves. The key protects copies, backups and database dumps; it does not protect against malware running as your user, which can read both files.

If the key is missing, Threatlint keeps the saved secrets unchanged and says: "The Threatlint secrets key (secrets.key) is missing; saved secrets were preserved. Restore the key or sign in again." Restore the key from your backup, or connect each integration again to replace its secret. A secret that cannot be decrypted (for example, a file copied from another computer) is left as saved, and its integration asks you to sign in again.

Secrets saved by an earlier version are encrypted the first time this version saves them. To encrypt every remaining one at once, run:

```bash
threatlint setup --seal-secrets          # add --json for a list of the files it changed
```

`threatlint setup` runs the same step first, and the Workbench runs it once in the background when it starts. The Workbench's saved connections move to the new key on first load; the old `integration-management.key` is kept as `integration-management.key.retired`. An earlier Threatlint version cannot read migrated files, so to roll back, restore the files and the old key together.

### A data folder outside your Windows profile

On Windows a file is as private as the folder it is in. Other accounts cannot open your user profile, where Threatlint keeps its data by default. When `THREATLINT_STATE_DIR` or `THREATLINT_HOME` names a folder elsewhere, such as `D:\threatlint`, every account on the computer can usually open it, and often change what is in it: your reports, sessions, and saved connections with their `secrets.key`.

- **Threatlint does not check or change the permissions of a data folder.** A folder that it makes gets those of the folder it is made in. To keep other accounts out, use a folder in your profile, or close the folder yourself.
- **`npm start` names each data folder outside your profile every time it starts**, also after you have closed it. The desktop app and the CLI do not. A data folder that is reached by a link counts as outside, also when the link is in your profile and wherever it leads, and when `%USERPROFILE%\.threatlint` itself is a link, no launch secret file is written for such a folder, and AI tools connected through stdio cannot reach the app.
- **The launch secret of `npm start`** is never written there. It is in `%USERPROFILE%\.threatlint\launch`, in a folder that `npm start` names. The secret for [AI tools connected through stdio](mcp.md#with-the-threatlint-app-running), which the desktop app has too, is in the same folder.

To close a folder that only Threatlint uses, stop Threatlint and run this in PowerShell with your folder's path. Make the folder first if it is not there yet. Never run the command on a whole drive or on a folder with other data in it:

```powershell
icacls "D:\threatlint" /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

Then only you, SYSTEM and Administrators can open it, except in these cases:

- **Somebody was given access to it by name.** Remove them under **Properties → Security**.
- **Another account owns it**, as **Properties → Security → Advanced** shows. That account can open it again at any time, so use a new folder that you make.
- **It lies in another folder outside your profile**, such as `D:\tools\threatlint`: other accounts may be able to rename `D:\tools` and put another folder there. Use a folder directly on the drive, or one in your profile.
- **The disk has no permissions**, such as a USB drive with FAT or exFAT. Use a folder in your profile.
- **It is on a network drive.** The server may know you by another account, so ask whoever manages the server to close it, or use a folder in your profile.

## Get help

Use **Ask Threatlint** for a focused question about the workspace or an existing report. It uses your selected model and read-only inspection tools.

Open **Learn & videos** or a control's **?** tooltip for in-app help. For connection, model, scan, or export problems, start with [Troubleshooting](troubleshooting.md).

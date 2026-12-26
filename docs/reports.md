---
title: Reports
description: Read a review, export the result, and share findings with the right evidence and validation status.
---

:::info At a glance
- **What it's for:** Read a review, download it as Markdown or PDF, and share the right level of detail.
- **Who it's for:** Anyone sharing results with developers, leaders or auditors.
- **Before you start:** A saved review in Findings.
:::

Use a report to decide what needs attention, inspect the supporting evidence, and agree on the next action. A file attachment does not establish that a proposed fix or test has been executed.

## Before you start

Finish a review or import a scan report. PDF export needs only Python 3 (no extra packages); viewing an existing report does not require a model request.

## Choose a finding source

Model reviews use the provider chosen under **Settings → Model provider**. Reading tickets, pulling an issue inbox, parsing an upload, and running the built-in source scanner do not by themselves establish a model-reviewed verdict.

| Source | Where to start | Connection or input |
| --- | --- | --- |
| Local source, GitHub, or Azure DevOps repository | **Review code** for a specialist review | Open a folder or connect the repository and branch through **Connect source**; use **Settings → Integrations** for saved source accounts |
| A findings file used as review context | **Review code → Attach findings** | One SARIF, JSON, Markdown, or text file, up to 5 MiB; run the selected specialist pipeline to produce a report |
| ServiceNow AVITs, SCTASKs, or ISSTs | **Finding triage → ServiceNow** | **Settings → Integrations → ServiceNow AVR**, plus the required setup shown on the review form; see [ServiceNow AVITs](avit-integration.md) |
| DefectDojo findings | **Finding triage → DefectDojo**, by finding ID or filter | **Settings → Integrations → DefectDojo**; see [DefectDojo](integrations/defectdojo.md) |
| SonarQube issues or security hotspots | **Finding triage → SonarQube**, by key or filter | **Settings → Integrations → SonarQube / SonarCloud**; see [SonarQube](integrations/sonarqube.md) |
| Jira, Azure DevOps Boards, or GitHub Issues tickets | Select the system under **Finding triage**, enter ticket IDs, and choose **Triage tickets** | Its tracker connection, opened from **Connect … in Settings → Integrations** on the triage form; optionally supply the matching workspace or source link |
| An exported scanner report | **Finding triage → Scan report upload** | One supported file from the table below; choose **Triage findings** or **Import without review** |
| An issue inbox from several systems | **Issue management → Pull issues** | Named Jira, Azure Boards, and GitHub Issues connections under **Settings → Integrations**; ServiceNow uses its existing ServiceNow Settings automatically |
| Baseline, Semgrep, or Trivy source-scan results | **Review code → Run scanners** | An open workspace and the selected installed engines; see [Scan source code](security-scanner.md) |
| A running application | **Scan running app** | The authorized target, scope, and scan authentication supplied on that page; see [Runtime scans](runtime-redteam.md) |

The dedicated ticket connections used by **Finding triage** and **Metrics** are separate from Issue management's multiple named integrations. Configuring one does not configure the other. Pulling or importing ticket IDs in **Issue management** updates its saved inbox; it does not run model triage or create a Findings report. Use **Finding triage → Triage tickets** for that review workflow. See [Integrations](integrations.md).

Architecture diagrams, API specifications, design documents, images, and code snippets added with **Add supporting docs** are review context. They are not separate scanner findings or automatically generated reports. See [Supporting documents](workbench.md#design-inputs).

**Attach findings** accepts `.sarif`, `.json`, `.md`, and `.txt` as evidence for a specialist pipeline. It is a separate 5 MiB attachment path, rather than the structured 25 MB scan-report import below. Markdown and text findings are supported as review context even though they are not formats in that import menu.

## Supported uploaded reports

Choose **Auto-detect** or the matching **Report format**. Detection reads the content, so renaming a file does not convert an unsupported export.

| Source | Supported file | Expected content |
| --- | --- | --- |
| Invicti / Netsparker | XML, JSON, or PDF | A full vulnerability export, including finding titles and evidence; JSON contains its vulnerability list |
| MobSF | JSON or PDF | A full mobile static-analysis report, with app identity and analysis sections |
| DefectDojo | JSON | API v2 findings `results` or a findings list, including finding IDs, severity, and scanner metadata |
| SonarQube | JSON | Issue-search `issues` and/or hotspot-search `hotspots`, with their keys and components |
| Semgrep | JSON | Scan output containing `version` and `results`, with rule IDs and source locations |
| Trivy | JSON | Scan output containing `SchemaVersion` and `Results`; vulnerability, misconfiguration, secret, and license findings are read |
| SARIF | JSON / `.sarif` | A SARIF document with `version`, `runs`, and result records; scanner identity and source locations are retained where supplied. Results the producer marked as suppressed are left out of the review |
| CodeSonar | SARIF | CodeSonar's SARIF export; recognized automatically. See [CodeSonar](integrations/codesonar.md) |
| Datadog SAIST | SARIF | SAIST's SARIF output; its AI validation is kept as the scanner's opinion. See [Datadog SAIST](integrations/datadog-saist.md) |
| OWASP ABAP Code Scanner | XLSX or SARIF | The scanner's `abap_security_scan_report.xlsx`, or SARIF from `threatlint abap`. See [OWASP ABAP Code Scanner](integrations/owasp-abap.md) |
| Other scanner PDFs | PDF through **Auto-detect** | Selectable text with identifiable individual finding titles and evidence; extraction depends on the report layout |

Upload one report at a time, up to **25 MB** (25 × 1024 × 1024 bytes). PDF extraction reads selectable text, up to 1,000 pages, 2,000,000 separately placed pieces of text and 8,388,608 extracted characters; it does not run OCR. PDFs are read one at a time, each for up to 60 seconds and with up to 512 MB of memory. An OWASP ABAP XLSX report can hold up to 50,000 rows with text (45,000 when all five columns are filled), 67,108,864 characters of text, and file paths of up to 4,096 characters without control characters. All its findings together can take up to 64 MB in the saved history (45,000 ordinary rows take about 46 MB); scan the folders of the export separately for more.

The findings of any report together can take up to 144 MB in the saved report, counted as JSON with 2 KB for what Threatlint writes about each, and its file locations. About 50,000 short SARIF results fit, or 17,000 that each repeat 6 KB of rule texts; split a larger report and import each part. A SARIF rule ID can have up to 1,000 characters, and a Trivy target or MobSF binary name up to 4,096. The list of imports is one file of at most about 512 MB: an import whose findings no longer fit fails with a message, and the other imports stay as they are. When its report is already saved, the import is finished, and a warning says that its findings are only in the report. Its verdicts can then no longer be posted to an AVIT, DefectDojo or SonarQube; the report can still be attached to an ISST or SCTASK. An upload or post to ServiceNow that the list has no room to record is refused, and nothing is sent. The saved history of workspaces and reports is also one file of at most about 512 MB: a report that no longer fits is not saved, and the reports already there stay as they are.

Image-only PDFs, application archives such as APK/IPA/ZIP (XLSX is read only for the OWASP ABAP report), and browser printouts of paginated MobSF results are not complete supported exports. Prefer the scanner's structured export when available, and check the extracted count and evidence.

The ticket workflow internally produces a Threatlint-normalized `threatlintFindings` JSON payload. This is a ticket/API payload, not support for arbitrary ticket JSON or an additional format choice in the upload menu.

An upload produces one consolidated **Finding Review**, with a result for each extracted finding. **Import without review** makes no model call and labels findings as unverified true positives, with a not-triaged explanation; it is not a confirmed vulnerability assessment. Model triage needs a provider and benefits from source at the scanned revision. The original uploaded file is not retained; the report contains bounded, redacted evidence, so keep the original export when you need a complete audit copy.

Each upload or ticket triage is a review set in **Finding triage**: you can start another while it runs, and ServiceNow, DefectDojo, and SonarQube sets can run beside it. **Stop** ends one import before triage finishes; it is shown as **Stopped**, and nothing is posted.

Connected DefectDojo and SonarQube reviews are review sets too, and use one model run per finding, with at most 64 model runs per set. Uploaded reports group up to 20 findings per model request and check the model-run budget too. Split large inputs when the budget is exceeded. These budgets do not impose a total-finding cap on ServiceNow AVIT review sets. See [Review orchestration](review-orchestration.md).

## View and export in the Workbench

1. Finish a review that saves to Findings, such as [scan-report triage](workbench.md#triaging-a-scan-report). ServiceNow AVIT review sets have the separate destination described below.
2. Open **Findings**. Select a finding in the findings table to open its report at that finding, or find the report in the **Report library** section and choose **Read report ↗** on its card.
3. Check the finding ID, inspected file/line, impact, proposed correction, and validation status.
4. Download **Markdown** or **PDF** from the report's library card or the reader. Reports saved before PDF export offer **Word** instead. Choose **One pager (PDF)** in the reader for a one-page summary: of the whole review for a Threat Model, an Architecture Review or a specialist security review, and of the top finding for a Finding Review. The report's **Findings** tab can export a specific finding, except in a Threat Model or Architecture Review, whose findings have no page of their own. **Report library** cards offer the same **↓ One page** download for a report with findings (a review that found nothing material has its page in the reader), and a run lists each specialist's reports under [Reports from this run](workbench.md#run-results).
5. Keep the original Markdown when you need a diffable review history.

For a Finding Review, and for any finding exported on its own, the one pager is a **single-finding summary**, not a conversion of the whole report. It is available when the report has a structured finding. It leads with the verdict and a specific bottom line: the confidence, severity, and file:line of the finding; what an attacker can do, taken from the report's impact; and the fix. A true positive shows the risk, the code reviewed, the proposed fix code (not applied) beside the steps to apply it, and acceptance criteria. A false positive shows why the finding is not exploitable and what any scanner change requires. Long content is shrunk and shortened so the summary always fits one US Letter page; the PDF report keeps the full evidence.

A Threat Model or an AppSec Architecture Review gets one page for the **whole review** in the same layout, including a review consolidated from several workers or an ensemble. It is available when the review has a structured finding or says it found no material findings or threats; the one-page download and the MCP `export_report` tool refuse a finding ID for these reports. Its verdict is the overall risk (threat model) or the architecture decision (APPROVED, APPROVED WITH CONDITIONS, or CHANGES REQUIRED). The page lists the top threats or design findings by severity, what to do first, when each is done, and the open questions. Both reports share the Finding Review structure: an executive summary with the risk, decision and priority actions; detailed findings with evidence, a proposed fix (for a THEORETICAL finding, the runtime evidence that would confirm or retire it) and acceptance criteria; and an engineering action plan.

A specialist security review (the auth, API, IaC, CI/CD, secrets, dependency, code, privacy, crypto, client, AI, business-logic, runtime, secure-codegen, \*-Shell and chain reviewers) gets the same whole-review page when no finding is named. Its masthead is the report's own title (for example **AUTH SECURITY REVIEW SUMMARY**); its verdict is the risk level stated under the report's `### … Risk Level` heading, or the highest CONFIRMED or PLAUSIBLE severity; it lists the top findings, what to do first from the remediation roadmap with each finding's mitigation (for a chain analysis, its Fix These First list and each chain's weakest link), when each is done, the merge recommendation of a code review, and the residual risk. A review that states a CLEAN or NO CHAINS level (under its risk-level heading or in its risk-level field) gets a LOW RISK page with no findings to list; a stray "clean" elsewhere in the report does not count. Other reports (a security test plan, whose items are test cases, a threat delta, compliance mapping, attack tree, red team or fix verification) get the single-finding page for their top finding.

<a name="times-found"></a>

### Times found {#times-found}

**Times found** in the findings table says how many saved reports have the finding: **1** when it is new, or **Found again · 3 times** when other reports have it too. A finding is the same one when its workspace, its rule (its title without a rule) and its file match; the line may have moved. A second match of the same rule in one file is a finding of its own.

The count goes up by one for each other report with the finding, whoever in your library saved it. Saving a new version of the same report does not count again, and deleting a report takes its findings back. Found again is only a count: every finding stays in the list and keeps its own decision. **Not counted** means that the organization's library needs an update, or, in the web app, that an earlier release saved the report after the library had counts. [Metrics](dashboards.md#build-your-own) has the same numbers.

<a name="report-library-downloads"></a>

### Report library downloads {#report-library-downloads}

The **Report library** lists every saved report from every workspace, newest first, with its source, date, finding count, and ServiceNow upload status. Search by title, source, or workspace, or filter by source. Each card downloads the report as **↓ Markdown**, **↓ PDF**, or, for older reports, **↓ Word**; the file is named after the report title. A format the report does not have is not offered, and a file that is no longer on disk answers with what to do instead. A card also offers **↓ One page**, the one-page summary described above, when the report has one and lists findings; for a review that found nothing material, open it in the reader and choose **One pager (PDF)**. ServiceNow AVIT review sets are not listed, because their reports stay in ServiceNow.

In the web app, the library is shared by the members of a company: each member can read and download every member's reports. Each card shows the owner and marks your own **Yours**; **Only mine** narrows the list. The files are the shared library's copies, so a colleague's report downloads even while their Workbench is stopped. A one pager is made in the owner's Workbench, so another member's card does not offer one. See [Shared findings and reports](web-app.md#shared-findings-and-reports).

The Markdown, PDF, and Word downloads are also available from the library API at `/api/library/reports/<id>/md`, `/pdf`, and `/docx`; `/api/library/reports` and `/api/library/findings` list reports and findings with the page's filters. A script that calls a local Workbench sends its launch secret with each request; see [Export and API](dashboards.md#export-and-api).

The report API also exposes its structured JSON view. Markdown, the PDF report, and the one-page PDF summary are the report reader's download formats (older reports may offer Word instead of PDF).

Wherever Threatlint attaches a Finding Review PDF report to a tracker record (AVIT, ISST, SCTASK, or DefectDojo finding), it attaches the one-page summary beside it as `[ONE PAGER SUMMARY] <report name>.pdf`. Threatlint renders the summary before any write; if it cannot, nothing is posted. A narrative-only review with no structured finding is attached without a summary. ServiceNow cannot overwrite an attachment, so before attaching to an AVIT, ISST, or SCTASK, Threatlint deletes that record's earlier Threatlint reports and summaries for the same AVIT or ticket and confirms they are gone; if it cannot, nothing new is posted. See [AVIT write-back](avit-integration.md#write-back).

To remove a saved report and its files, choose **Delete…** on its Report library card and confirm. Scan run history, downloaded copies, and tracker attachments remain. In the web app, deleting a shared report removes it, and its findings, for every member of the company; the owner, an administrator, or an analyst can delete it.

## What to expect

A useful report states the decision, scope, evidence, unresolved uncertainty, and next action. Findings should include a proposed fix and a regression assertion or acceptance check.

Finding reviews use the title **Finding Review** and either **TRUE POSITIVE** or **FALSE POSITIVE**. A false-positive decision needs evidence disproving the scanner claim. Without that proof, a conservative true positive keeps its actual confidence and evidence gaps; it does not claim a confirmed exploit. The `fp-review` command and filename remain compatible.

A proposed test is **NOT RUN** unless execution and its result are recorded. Read the coverage and limitations alongside the verdict.

## Where the report goes

| Workflow | Report or export destination |
| --- | --- |
| Workbench specialist review | Saved in **Findings** for its workspace, listed in its **Report library** and under **Reports from this run**; Markdown, a PDF report when rendering succeeds, and a one-page PDF (the whole review for a Threat Model, Architecture Review or specialist security review; the top finding for a Finding Review). In the web app it is also published to the company's shared library |
| Uploaded report or Jira / Azure Boards / GitHub ticket triage | A consolidated Finding Review in **Findings** and its **Report library**, under the selected workspace or **Scan imports**; Markdown and the PDF report when available. An uploaded report that names a ServiceNow record is also attached to it when triage finishes |
| DefectDojo / SonarQube connected review | A separate report per reference in the corresponding review workspace in **Findings**; posting back is a later confirmed action |
| ServiceNow AVIT review set | The PDF report is attached to the AVIT; SCTASKs receive their AVIT reports, and ISSTs receive true-positive reports. The set attempts to remove temporary local reports, workspace entries, and checkouts, including on failure; check any cleanup warnings. When ServiceNow does not complete the update, a copy of the redacted report and PDF is kept for up to 14 days until a retry updates ServiceNow or it is discarded |
| Issue management Pull / Import ticket IDs | Saved issue inbox rows with source links and status; no review report is generated |
| Built-in source scanner | Engine findings, coverage, scan history, and Repository risk evidence; it does not automatically generate a Markdown/PDF Findings report |
| Runtime scan | Separate observation exports in **JSON, Markdown, or HTML**; **Review evidence with specialists** can subsequently produce normal Findings reports |
| Metrics | A separate **CSV** export of retained findings from selected report, runtime, and synced tracker sources; the aggregate ServiceNow AVIT count panel is excluded |
| Sidekick vReports / trends | vReport workbooks are **XLSX**; the trends executive summary uses the browser print dialog for PDF. These are separate from Finding Review downloads; see [Sidekick](sidekick.md) |
| `threatlint run MODE` | PDF when rendering succeeds (`--pdf`), otherwise Markdown |
| Claude Code slash command | The command coordinates export after analysis |
| Native agent or chat | Client-dependent; chat text is not necessarily a saved file |
| CI or Teams | Configured artifacts or conversation output; see [CI templates](ci-templates.md) and [Teams](teams.md) |

For a ServiceNow review set, inspect each item's attachment and error history before relying on ServiceNow as the retained copy. The set attempts local cleanup even if attachment fails, so no fallback report is saved in Findings. When the update succeeds, nothing is kept locally. When ServiceNow does not complete the update (`avit resolve` exits 6, cannot start, reaches its time limit, is interrupted, or crashes), or the set is stopped before the update starts, a copy of the finished redacted report and its PDF is kept in the Workbench state directory (`pending-writebacks/`, private permissions) for up to 14 days, one per AVIT and ServiceNow instance; the checkout is never kept. Retry or discard it under **ServiceNow updates to retry** on the Finding triage page. It is removed when a retry's update is on the AVIT or you discard it; see [ServiceNow updates to retry](avit-integration.md#servicenow-updates-to-retry). This cleanup rule belongs to automatic AVIT review; an ordinary saved report later attached or posted through a confirmation dialog remains saved unless you delete it.

Each ServiceNow list runs as a **review set**, and several sets, DefectDojo and SonarQube reviews, uploads, and ticket triages can run side by side. A set reviews up to **three findings concurrently by default**, with **Parallel reviews** from **1–8**, within review slots that ServiceNow, DefectDojo, and SonarQube sets share. Each finding can finish independently; external updates from every set run one at a time. A record already in another running set is reviewed and updated once, and this set shows that result. **Stop** on a set cancels its queued and cancellable active work, waits for updates already started, and retains completed outcomes; other sets keep running. Reloading the page replays every running set. Normal Workbench shutdown also waits for started updates; unfinished reviews do not automatically resume after restart. See [ServiceNow review sets](avit-integration.md#workbench-finding-triage).

A DefectDojo or SonarQube set posts nothing while it runs: you post each reviewed finding separately, from its card in the set's view, and only after you confirm. DefectDojo posting attaches the PDF report and applies the confirmed note/status action. SonarQube stores no attachments: posting adds a summary/report-location comment and the supported issue or hotspot transition. An uploaded report can also be posted to ServiceNow, DefectDojo, or SonarQube after confirmation and exact destination mapping. When the upload names a ServiceNow record (an AVIT, ISST, or SCTASK number, or an AVIT mapping), the report and its one-page summary are attached to that record automatically once triage finishes, using the profile's saved ServiceNow connection; nothing else on the record changes, the import stays done if the upload fails, and the import shows the failed step so the upload can be retried (a failed **Post to ServiceNow…** is posted again from that dialog). When the report was attached but its one-page summary was not, the upload reads **Uploaded to …, but …** with what failed, and **Retry upload** attaches both again; on a confirmed AVIT post the verdict is then not applied either, and the post is made again the way it was made: from that dialog, or, for a `finding-id=AVIT` mapping, through the API or MCP client that posted it. A mapping to more than 25 AVITs is not uploaded automatically; it is posted through the API or an MCP client, which also applies each AVIT's verdict, or the report is attached by hand from the Report library. Closing or noting an AVIT, and DefectDojo or SonarQube posts, still happen only after confirmation.

Use `--output-dir DIR` for a direct CLI destination; otherwise it uses the repository root. Its basename is:

```text
<repo>-<branch>-<mode>-local-YYYY-MM-DD
```

The `-local-` suffix is a naming convention, even for cloud providers. It does not describe where prompts were processed.

Native command names vary. Examples include:

| Command | Typical basename |
| --- | --- |
| `/threat-model` | `<repo>-<branch>-threat-model-YYYY-MM-DD` |
| `/threat-model src/auth` | `<repo>-<branch>-threat-model-src-auth-YYYY-MM-DD` |
| `/security-review` | `<repo>-<branch>-security-review-YYYY-MM-DD` |
| `/security-review 42` | `<repo>-<branch>-security-review-pr42-YYYY-MM-DD` |
| `/fp-review` | `<repo>-<branch>-fp-review-YYYY-MM-DD` |

Repository names are lowercased; spaces and branch slashes become hyphens. The command confirms the actual saved path.

## Convert an existing report

From a Threatlint checkout, install the package and complete script bundle in the same Python environment:

```bash
python3 -m pip install -e .
threatlint install -y
python3 ~/.claude/scripts/md_to_pdf.py report.md report.pdf
```

On Windows, use your installation's `python` or `py -3` and the full script path:

```powershell
py -3 "$env:USERPROFILE\.claude\scripts\md_to_pdf.py" report.md report.pdf
```

The converter uses only the Python standard library and one typeface (Helvetica, regular and bold). It supports headings, tables, lists, emphasis, and fenced code. It does not execute tests or turn Mermaid source into a verified architecture.

### How the PDF is laid out

- **Page one is for decisions.** The report's facts sit in a compact grid, followed by finding counts by severity (and by true/false positive for Finding Reviews) and an index of every finding with its severity and file:line. The executive summary follows.
- **Each finding is a card for the developer fixing it.** A severity bar runs down the card. The verdict, severity, and confidence show as chips, and the evidence and fix follow. Code is full width, and diffs show removed lines in red and added lines in green.
- **Tables do not squeeze.** Columns are sized from their content. A table too wide to read as columns becomes one stacked record per row.
- **Noise is left out.** Horizontal rules, empty template tables, and empty sections are not drawn. Detailed tiers start on a new page, so the summary stands on its own.

## No PDF file

Check the interpreter and converter:

```bash
python3 --version
python3 ~/.claude/scripts/md_to_pdf.py
```

The second command prints usage and exits nonzero because no files were supplied; that is expected. If a script or sibling helper is missing, re-run the installer. If the library is missing, install Threatlint in that interpreter's environment. The direct CLI falls back to Markdown when conversion fails, so check its saved-path message.

## Validate Semgrep false-positive tuning

Eligible false-positive reviews include rule tuning. The automated findings-file workflow validates supported tuning before saving; blocked tuning is reported as incomplete. To validate an existing local report containing the full rule and true/false-positive fixtures:

```bash
threatlint semgrep tune-report --report review.md --repo /path/to/checkout --output-dir /path/to/tuned-rules
```

This uses Pro to validate the exact false-positive location and retained true-positive fixtures. Only validated replacements are saved, with a per-finding `tuning-manifest.json`; blocked proposals return an unsuccessful exit status. It does not upload findings or publish rules. Replace the listed original rule IDs rather than enabling both original and replacement.

Semgrep token lookup is environment, native settings (`SEMGREP_SETTINGS_FILE` or `~/.semgrep/settings.yml`), Threatlint saved login, then Parameter Store. A token alone does not establish Pro availability. Reports retain the input scan's recorded engine provenance. See [Semgrep policies](semgrep-policies.md).

## Share the report

1. Remove credentials, personal data, and customer identifiers that the audience should not receive.
2. Confirm that quoted source and architecture may be shared.
3. Keep scope, confidence, coverage, and validation status with the finding.
4. Assign an owner and a measurable acceptance check to each agreed action.

**Next:** use [fix verification](agents.md#appsec-verify-fix) to review remediation, then run the relevant tests in an authorized environment. Return to the [Quickstart](learning.md) for a complete review flow.

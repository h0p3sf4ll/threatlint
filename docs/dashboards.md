---
title: "Metrics and dashboards"
description: "Filter saved findings and tracker data, build dashboards, and export results."
---

# Metrics and dashboards

:::info At a glance
- **What it's for:** Filter saved findings and tracker tickets, build dashboards and export the results.
- **Who it's for:** Leads and program owners tracking progress.
- **Before you start:** Some saved findings; tracker connections are optional.
:::

Find the next investigation without rereading every report. **Metrics** groups saved findings,
current-session runtime observations, and synced defect-tracker findings by severity, workspace,
specialist, and time.
A workspace bar chart shows where reported HIGH findings cluster; inspect those reports before assigning work.

Metrics reads the current profile's saved workspace reports, finished runtime scans, and its own
detailed tracker snapshots. A raw scanner result, uploaded file, or **Issue management** inbox
record is not automatically a Metrics record. Save a review report or explicitly sync a supported
Metrics source when you need that evidence represented here. See [Reports and exports](reports.md).

With an organization open, Metrics counts the organization's reports instead, and not everything on this
page is available there yet. See [Metrics of an organization](shared-library.md#metrics-of-an-organization).

[Watch the walkthrough](../web/public/media/dashboards.mp4), or use **Learn & videos** in the app.

![Metrics dashboard](media/dashboards.png)

## First useful view

1. [Run a review](workbench.md#review-experience) so the Workbench has a saved report, or sync a connected tracker as described below.
2. Open **Metrics → Security posture** and choose one or more **Sources** and a **Time range**: all, 7, 30, or 90 days.
3. Inspect severity and workspace charts. Use hover/focus values or **Table** on supported charts.

**Expected result:** retained evidence counts, not a fresh scan. Build a release view below.

## Connect defect trackers

Open **Metrics → Connections** to see each supported tracker and its connection status.
Set up ServiceNow under **Settings → Integrations → ServiceNow AVR**. **All AVITs** uses ServiceNow's Aggregate
API to count the full AVIT population your account can read, with filters applied by ServiceNow.
This summary does not download individual records. It reflects the last completed refresh and
only shows dimensions your ServiceNow account permits. For per-finding charts and CSV, choose
an explicit list of AVIT numbers or a bounded ServiceNow filter and run the separate detailed
sync. The AVIT table can contain millions of records, so a full detailed download is not
supported. DefectDojo uses its **Settings → Integrations → DefectDojo** connection for a detailed sync.

GitHub Issues, Jira, and Azure DevOps Boards also have detailed Metrics adapters. Each uses the
default (else the first) enabled connection of its provider on the **Jira**, **GitHub Issues** or
**Azure Boards** row under **Settings → Integrations**; **Configure in Settings** on the tracker's
Metrics card opens that row:

| Metrics source | Credentials and scope |
| --- | --- |
| GitHub Issues | API token with Issues and Metadata read access; one `owner/repository`. Pull requests are excluded. |
| Jira | Jira Cloud account email and API token; the connection's optional **Security findings JQL**. Without one, a query saved by an older build in `tracker-jira.json` is used, else every issue of the connection's project, ordered by creation. |
| Azure DevOps Boards | PAT with Work Items read access; one organization and project. This sync reads the project's work items, rather than an Issue management connection's selected work-item type. |

These are the same connections that [Issue management](integrations.md) uses for its inbox, so
disabling or removing a provider's chosen connection also disconnects its Metrics adapter. Pulling
issues does not add them to Metrics or generate a review report. A `tracker-<id>.json` saved by an
older build is read only when the provider has no enabled connection; nothing writes one any more.
In the hosted web app, company members share their organization's connections: the gateway hands
the chosen connection to the member's profile before each Metrics or triage request. An
administrator is required to save integration credentials in a company profile; analysts can
refresh configured sources and viewers can read saved results.

The all-AVIT filters are:

- **Source code manager** — GitHub Enterprise or Azure DevOps. Choosing Azure DevOps reveals a
  **Project** field; GitHub Enterprise shows **Organization**, **Repository**, and **Branch**.
- **Organization**, **Project**, **Repository**, **Branch** — the AVIT's source-control context.
  These resolve to your instance's own AVIT columns through the form labels in `sys_documentation`
  (Organization Name, Project Name, Repository, Project Branch); if your instance does not expose a
  column for one of them, the summary says so instead of filtering on a guessed field. As you type
  (two characters, or on focus once a parent filter is set), each field offers a dropdown of matching
  values, most common first, computed server-side with a ServiceNow group-by query; no individual AVITs
  are downloaded. Suggestions cascade: repositories are limited to the chosen organization, branches to
  the chosen repository. They are best-effort and never block typing a value the list does not include.
- **Finding type** — Static (SAST), SCA, or Secret, matched against the Security Finding Source; or
  Dynamic (DAST), which matches AVITs whose source is Invicti. ServiceNow often hides Invicti AVITs
  from OAuth clients, so a DAST count covers only the Invicti records your account can read.
- **Risk rating** and **State** — plain-English dropdowns (Critical / High / Medium / Low / None,
  and Open / Resolved / Closed); you no longer type ServiceNow's numeric choice values.

Secondary fields — **Substate**, **Assignment group** sys_id, exact **Finding source**, and the
**Created** date range — are under a collapsible **More filters** section. Empty fields mean all
readable records. The **Stored false-positive state** count matches the configured Closed / False
Positive state and substate codes; ServiceNow business rules can clear the substate, so that
count can understate triaged false positives.

Refreshes are explicit and read-only; opening a dashboard does not query or update a tracker.
The page shows the last successful refresh and its scope. Choose an individual detailed source
to avoid combining the same issue from a report and its tracker record. Select **Sync now** for each
configured detailed source. The selected source combination and sanitized snapshots persist in the
profile's Workbench store, including across desktop ports and restarts. Failed or incomplete syncs
preserve the previous snapshot. GitHub and Jira pagination have 10,000-record safety bounds; Azure
DevOps refuses a project with more than 10,000 work items. Narrow an oversized scope before retrying.

## The built-in dashboard

*Security posture* is read-only; **Customize** creates an editable copy.

| Widget | How to interpret it |
| --- | --- |
| Open risk score | Sum of weights excluding FALSE POSITIVE, REMEDIATED, RESOLVED: CRITICAL 10, HIGH 6, MEDIUM 3, LOW 1, INFO 0, unspecified 1 |
| Findings | Parsed finding count; repeated reports can count the same issue again |
| Evidence coverage % | Findings with parsed evidence references; runtime observations count as evidenced. Not proof evidence is correct |
| Reports & scans | Distinct local reports and runtime scans; tracker records are findings, not reports |
| Findings by severity / over time | Severity distribution and report/scan dates—not verified remediation progress |
| Risk by specialist or tracker / Repository risk | Weighted open findings grouped by specialist, tracker, or workspace label |
| Times found by scanner rule / Findings by times found | How many reports a finding is in, at most for each rule, and how many findings were found once, twice and so on. [Which finding is the same one](reports.md#times-found) |
| Finding types | Groups secrets, SQL injection, XSS, and other types from recorded CWE, rule, or title; unknowns remain unclassified |
| Specialist / tracker × severity | Finding counts; darker cells mean more findings |

Workspace labels use repository basenames or runtime target URLs; identical basenames can
share a label. Scores prioritize reported evidence, not validated exploitability.

## Build your own

1. Choose **New dashboard**, **Duplicate**, or **Customize**. Name it, e.g. `API release review`.
2. **Add widget**; choose metric, grouping, chart, width, and optional severity filter.
3. For heatmaps choose **Columns** too. Reorder with ↑ / ↓, remove with ×.
4. **Save dashboard** and select it from the dashboard menu.

**Result:** a layout saved in the current profile's `dashboards.json` beside history. Desktop uses
the local operating-system profile; the hosted app uses that signed-in profile's server storage.

| Choice | Available values |
| --- | --- |
| Metric | `findings`, `riskScore`, `uniqueFindings` (fingerprint deduplication), `foundCount` (the most reports one finding is in), `foundAgain` (findings that are in more than one report), `evidenceCoverage`, `reports` |
| Group by | `severity`, `agent`, `category`, `workspace`, `day`, `week`, `disposition`, `confidence`, `source`, `rule`, `findingType`, `foundCount` |
| Chart | Stat tile, column, bar, line, donut, table, heatmap |
| Size | Small (¼ row), medium (½), full width |

Heatmaps always show **finding counts**. Severity colors are fixed; other entity colors stay stable.

### Recipes

| Question | Metric | Group by | Chart / filter |
| --- | --- | --- | --- |
| Where are HIGH findings? | findings | workspace | Bar; HIGH (add another widget for CRITICAL) |
| What did triage decide? | findings | disposition | Donut |
| How much weighted risk did each specialist report? | riskScore | agent | Bar |
| What was reported each week? | findings | week | Line |
| Which rule keeps coming back? | foundCount | rule | Bar |
| How many findings are known already? | foundAgain | none | Stat tile |
| Which workspace/severity combinations dominate? | findings | workspace | Heatmap; columns = severity |

## Export and API

**Export CSV** includes retained rows for the selected source—not the dashboard/time filter—with timestamp, source,
workspace, agent/category, ID, title, severity, confidence, disposition, and evidence flag.
Formula-like prefixes are escaped. Treat exports as sensitive.

For a local Workbench started with `npm start`, send this launch's secret
in the `X-Threatlint-Launch` header. `npm start` writes it to `launch-secret` in its data folder
(`$THREATLINT_STATE_DIR`, or `~/.threatlint/workbench`), readable only by you, with the port it
listens on in `launch-port` beside it, and removes both when it stops; each start makes a new
secret, so read the file again after a restart. On Windows, when the data folder is outside your
user profile or reached by a link, both files are in a folder of your profile that `npm start` names
(see [A data folder outside your Windows profile](workbench.md#a-data-folder-outside-your-windows-profile)).
Send the secret only to that port. The [HTTP API reference](http-api.md) lists every endpoint:

```bash
DIR=~/.threatlint/workbench
API="http://127.0.0.1:$(cat "$DIR/launch-port")/api"
workbench() { printf 'X-Threatlint-Launch: %s\n' "$(cat "$DIR/launch-secret")" | curl -s -H @- "$@"; }
workbench "$API/metrics/overview"
workbench "$API/metrics/schema"
workbench "$API/metrics/sources"
workbench "$API/trackers"
workbench "$API/metrics/query" -H 'Content-Type: application/json' \
  -d '{"metric":"riskScore","groupBy":"workspace","filters":{"severity":"HIGH","source":"report"}}'
```

The `workbench` function gives curl the secret through a pipe, so it does not show in the computer's list of running programs.

In PowerShell:

```powershell
$dir = "$HOME\.threatlint\workbench"
$api = "http://127.0.0.1:$(Get-Content -Raw "$dir\launch-port")/api"
$launch = @{ 'X-Threatlint-Launch' = Get-Content -Raw "$dir\launch-secret" }
Invoke-RestMethod "$api/metrics/overview" -Headers $launch
Invoke-RestMethod "$api/metrics/query" -Method Post -Headers $launch `
  -ContentType 'application/json' `
  -Body '{"metric":"riskScore","groupBy":"workspace","filters":{"severity":"HIGH","source":"report"}}'
```

Without the secret the Workbench answers `403` with `launch_secret_required`. The desktop app
keeps its secret in memory and gives it only to its own window, so scripts cannot call the
desktop's Workbench; use `npm start` for them.

Use **Refresh all AVITs** in Metrics, or `POST /api/trackers/servicenow-avit/aggregate`
with filter fields, to refresh the full-population summary. `GET` on the same path returns
the last summary. Use `POST /api/trackers/servicenow-avit/sync` with an explicit scope, or
`POST /api/trackers/defectdojo/sync`, for detailed findings. The detailed sync returns the
source, finding count, and sync time. `GET /api/metrics/export?source=servicenow-avit`
downloads only the scoped AVIT detail snapshot, not the full-population summary. All endpoints
use the current Workbench profile. Hosted requests require the existing authenticated session,
active profile, and role permissions; these loopback examples, with the launch secret, are for
local use.

Filters: `severity`, `agent` (ID), `category`, `workspace`, `source` (`report`, `runtime`,
`servicenow-avit`, `defectdojo`, `github`, `jira`, or `azure-devops`),
`disposition`, `since` (ISO date). The local API checks browser origins; keep the local server
on loopback. Use the authenticated gateway for a hosted deployment.

## Limits

Reports and synced tracker snapshots persist; the last 25 runtime scans disappear on restart.
The all-AVIT summary contains counts, not per-finding evidence, fingerprints, or export rows.
ServiceNow field permissions can leave some dimensions unavailable. Detailed tracker sync
requires read access and can fail if its scope, permissions, or pagination limits prevent a
complete import. A failed refresh leaves the last completed summary or detail snapshot intact.
`uniqueFindings` deduplicates
fingerprints, not verified vulnerabilities. `foundCount` counts all live reports, whatever time
range or filter is chosen; tracker records, AVIT reviews and runtime scans have no found count,
and an organization's findings have none until its library has migration 0007. Report volume, scope, or model changes can move charts
without code changes. Calculations run in the Workbench backend for the current profile; reviews
may send source to your selected model provider.

## Troubleshooting

| Symptom | Next action |
| --- | --- |
| Empty charts | Save a report, check the selected time range, then reopen Metrics |
| Counts seem duplicated | Compare report dates/IDs; use `uniqueFindings` where appropriate |
| Runtime counts disappeared | Restart clears session scans; export evidence before stopping |
| Cannot edit Security posture | Choose **Customize** to save a copy |
| CSV differs from visible chart | CSV exports all retained findings; apply filters in your analysis |

Next: [turn findings into an engineering handoff](reports.md).

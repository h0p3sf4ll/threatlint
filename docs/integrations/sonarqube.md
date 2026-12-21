---
title: "SonarQube and SonarCloud"
description: "Connect a SonarQube or SonarCloud project, review issues, post comments or status changes, and tune rules from false-positive evidence."
---

# SonarQube integration

:::info At a glance
- **What it's for:** Review SonarQube or SonarCloud issues against the code, post decisions back, and tune SonarQube rules from reviewed evidence.
- **Who it's for:** Teams that use SonarQube or SonarCloud.
- **Before you start:** A SonarQube URL and user token.
:::

**Integration type: scanning tool.** SonarQube and SonarCloud analyze code themselves and own the issues
they raise, so verdicts go through SonarQube's own issue workflow. Compare the
[DefectDojo findings-management integration](defectdojo.md) and the [integration types](README.md).

Decide whether an issue or hotspot needs action, then record the evidence where your team works.
Threatlint triages SonarQube/SonarCloud findings. Reviewing changes no server status; posting
requires separate confirmation.

## What you need

| Requirement | Action |
| --- | --- |
| HTTPS base URL | SonarQube origin/context path (`https://example.test/sonarqube`) or `https://sonarcloud.io` |
| User token | **My Account → Security** |
| Read permissions | **Browse** on the project |
| Posting permissions | **Administer Issues** / **Administer Security Hotspots**, as applicable |
| Source and model | SCM link or DevOps binding; GitHub/Azure DevOps access; [configured model](../model-providers.md) |
| Direct CLI triage | Semgrep CLI on PATH (`semgrep --version`); `run fp-review` checks that it is installed. This does not establish which engine produced the Sonar finding |

## CLI

Replace the sample URL/key with an authorized issue:

1. Validate/save credentials:

   ```bash
   threatlint sonar login --url https://sonarqube.example.test
   ```

2. Fetch one issue and check out its source:

   ```bash
   threatlint sonar fetch AYxExampleKey01 -o sonar.md
   threatlint sonar checkout SONAR-AYxExampleKey01 --dir ./sonar-review
   ```

3. Run triage from the checkout (LM Studio by default; change `--provider` as needed):

   ```bash
   (cd sonar-review && threatlint run fp-review --findings ../sonar.md --provider lmstudio)
   ```
4. Inspect the report before [posting](#resolve).

**Result:** an artifact and advisory report, no server updates. Without source mapping, supply
`--repo-url URL` / `--branch NAME`, or disclose an evidence-only review.

References are `SONAR-<issue-key>` and `SONAR-HOTSPOT-<hotspot-key>`. A bare key is tried as an
issue, then a hotspot. Preserve that full reference in the report's **Original finding** field.
Explicit lists have no limit.

```bash
threatlint sonar fetch --project web --branch develop --severity CRITICAL -o sonar.md
```

Search filters: required `--project`; `--branch` or `--pull-request`;
`--organization` for SonarCloud; repeatable `--type`, `--severity`, `--status`; `--limit`
(default: every matching finding, within a 10,000-result window for each issue or hotspot search). Types default to `VULNERABILITY` and `SECURITY_HOTSPOT`.
Issues default to `OPEN,CONFIRMED,REOPENED`; hotspots to `TO_REVIEW`.

File/line: `components[].path` (else suffix after `project:`), `line` / `textRange`.
Repository: SCM link → DevOps binding; `THREATLINT_SONAR_REPO_URL` overrides.
Verify reviewed branch/revision matches the scan.

## Credentials

CLI: `THREATLINT_SONAR_URL` / `THREATLINT_SONAR_TOKEN` → saved
`~/.threatlint/sonarqube.json` → Parameter Store token → unsaved interactive prompt.
`THREATLINT_HOME` relocates the saved file. Login calls `GET /api/authentication/validate`
before saving with POSIX mode `0600`; protect Windows ACLs too.

Parameter Store: `THREATLINT_SONAR_TOKEN_PARAMETER` or `sonarTokenParameter` in `~/.threatlint/org.json`,
using your AWS session (`--aws-profile`). Workbench shares the file; direct connections prefer
saved values over environment. Tokens use HTTP Basic with an empty password; redirects are refused.

Every request to SonarQube, from the Workbench or from the `threatlint` CLI (review sets and Post
verdict included), resolves the server's name first and connects only to the addresses it
checked, so a name repointed after the check cannot move the request. Loopback and link-local
addresses (the cloud metadata address among them) and the unspecified address are always
refused, whether written in the URL or resolved from its name. A SonarQube server on a private
network is allowed in the desktop app, local installs and the CLI on your own machine. A hosted,
multi-tenant Workbench blocks private addresses, so one user can't reach the host's internal
network; the request fails with "resolves to a private network address". An operator who runs a
single-tenant hosted Workbench can set `THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1` to allow private
servers. The Workbench hands its decision to every `threatlint dojo` and `threatlint sonar` child
as `THREATLINT_INTEGRATIONS_ALLOW_PRIVATE_HOSTS` (`1` allows private networks, any other value
refuses them); set it yourself to apply that rule to the CLI anywhere else. These requests go
straight to the server, never through an `HTTPS_PROXY`.

## Resolve

SonarQube stores **no attachments**. Publish the report for authorized reviewers and supply its URL:

```bash
threatlint sonar resolve SONAR-AYxExampleKey01 --report fp_review.md \
  --report-url https://reports.example.test/reviews/123
```

The CLI asks first; `--yes` authorizes writes without prompting. Without `--report-url`, comments
name a local file, not a shared report. `--pdf` names a file but does not upload it.

| Verdict | Issue | Security hotspot |
| --- | --- | --- |
| FALSE POSITIVE | Add summary comment, then `falsepositive` transition | Mark `REVIEWED` / `SAFE` with comment |
| Evidence-backed TRUE POSITIVE | Add comment, attempt `confirm` | Comment only |
| Conservative TRUE POSITIVE | Comment only; do not claim independent confirmation | Comment only |

Current reviews use **TRUE POSITIVE** or **FALSE POSITIVE**. Legacy `AMBIGUOUS`
reports become conservative, unverified true positives while retaining their confidence and evidence gaps.

Comments include ID, confidence, title, outcome, and report location. Unavailable Confirm (HTTP 400)
leaves the comment; other failures are reported. Writes are nontransactional: inspect server state before retrying.

For a status-neutral note, use
`threatlint sonar note SONAR-AYxExampleKey01 --message "Awaiting matching scan revision."`
(confirmation required).

## Workbench

1. Connect the URL and token in **Settings → Integrations → SonarQube / SonarCloud**.
2. Open **Finding triage**, select **SonarQube** as the finding source, enter keys or project/branch filters, optionally name the set, and run.
   The review is a [review set](../workbench.md#run-review-sets-side-by-side): it keeps running if you leave or reload the page,
   and other sets can run beside it. Inspect each report in **Findings**; the review itself posts nothing to SonarQube.
3. In the set's view, select **Post to SonarQube…**, supply an optional HTTPS report location, and confirm.
   The set records the post, so every page showing the set shows the finding as posted and does not offer it again.

**Triage a scan report** also accepts `/api/issues/search` and `/api/hotspots/search` JSON exports;
posting maps each imported result back to its issue/hotspot.
Direct Workbench reviews use one model run per finding, with up to **64** model runs per set.
Narrow a filter or split a longer list before reviewing. Reviews run concurrently, normally **3** at a time.
In **Advanced** experience, **Parallel review and budget** lets you choose **1–8** parallel reviewers
and a lower model-run budget. All ServiceNow, DefectDojo, and SonarQube sets share the Workbench's review
slots and set limit, and an issue or hotspot already being reviewed in another set is reviewed once; this set shows
that result. **Stop** on a set stops only that set. Reports remain in Findings after temporary checkouts are removed.
Company administrators configure the connection; administrators and analysts can review and post.
The desktop app keeps this connection in `~/.threatlint` on this computer, shared by everyone who uses this operating-system account.
See [Workbench import limits](../workbench.md#triaging-a-scan-report).

## Tune rules

Semgrep tuning publishes a narrower copy of a rule. SonarQube's rules are built into its analyzers, so
Threatlint tunes them with the two controls SonarQube provides:

| Action | What changes | When Threatlint proposes it |
| --- | --- | --- |
| `exclude` | An issue exclusion (`sonar.issue.ignore.multicriteria`) for one rule on one file pattern, on one project | The rule's false positives concentrate under one directory, such as `tests/fixtures/**` |
| `deactivate` | The rule is deactivated in the project's quality profile | A non-security rule whose false positives are spread across the project, with at least 10 false positives and a false-positive ratio of 90% or more |

The evidence is SonarQube's own resolution history, including the **False Positive** transitions that
`threatlint sonar resolve` writes after a review. False positives are compared with **Fixed** issues for the same
rule, so a rule that also finds real problems is not tuned away.

```bash
# 1. Read only: write the plan and a Markdown summary beside it
threatlint sonar tune plan --project web-app -o sonar-tuning-plan.json

# 2. Review sonar-tuning-plan.md, then apply with a named approver (asks first)
threatlint sonar tune apply --plan sonar-tuning-plan.json --approved-by "AppSec lead"

# 3. Undo exactly what apply changed
threatlint sonar tune rollback --applied sonar-tuning-plan.applied.json
```

Guardrails:

- `plan` never writes to SonarQube.
- `apply` runs a preflight first, and changes nothing if any check fails.
- Security rules (`VULNERABILITY`, `SECURITY_HOTSPOT`) are never deactivated. They are only excluded on the path where the false positives were found.
- Built-in profiles such as *Sonar way* are never edited. Copy the profile, assign the copy to the project, then plan again.
- Changing the default profile, or a profile used by more than one project, needs `--allow-shared`.
- Existing exclusions on the project are kept. `apply` records the previous exclusions and each rule's severity and parameters in `*.applied.json`, so `rollback` restores them exactly.
- Exclusions take effect at the next analysis.

Permissions: **Administer** on the project for exclusions, and **Administer Quality Profiles** (or profile edit
rights) for deactivation. Use `--min-false-positives` to require more evidence before a rule is proposed.

## API calls

Reads: `/api/issues/search`, `/api/hotspots/search`, `/api/hotspots/show`,
`/api/project_links/search`, `/api/alm_settings/get_binding`, `/api/authentication/validate`.
Writes: `/api/issues/add_comment`, `/api/issues/do_transition`,
`/api/hotspots/change_status`, `/api/hotspots/add_comment`.

Tuning reads `/api/rules/show`, `/api/qualityprofiles/search`, `/api/qualityprofiles/projects`,
and `/api/settings/values`. It writes `/api/settings/set` and `/api/settings/reset` for exclusions, and
`/api/qualityprofiles/deactivate_rule` and `/api/qualityprofiles/activate_rule` (rollback) for profiles.

## Limits

Available transitions depend on the server version and current issue state; newer servers
may omit Confirm. Check the reported transition result after posting. A successful comment
does not establish that the issue status changed.

## Troubleshooting

| Symptom | Next action |
| --- | --- |
| 401 / 403 | Check token, Browse access, and permission for the specific write |
| Empty project search | Check branch/PR, organization, type, and default status filters |
| No repository | Add an SCM link/binding, use `THREATLINT_SONAR_REPO_URL`, or pass `--repo-url` |
| Comment posted, no Confirm | Check the reported transition result and server version; do not infer closure |
| Full report inaccessible | Publish it securely and use `--report-url`; local filenames are not uploads |

Next: [check evidence, proposed fixes, and acceptance criteria](../reports.md) before changing status.

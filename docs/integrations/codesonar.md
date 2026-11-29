---
title: "CodeSonar"
description: "Import CodeSonar SARIF, triage its warnings with the rest of your scanners, and record reviewed false positives."
---

# CodeSonar integration

:::info At a glance
- **What it's for:** Import CodeSonar's SARIF export and review its warnings with your other scanners.
- **Who it's for:** Teams using CodeSonar for C, C++, Java or C#.
- **Before you start:** A SARIF export from CodeSonar.
:::

**Integration type: scanning tool (file import).** CodeSonar, from CodeSecure (formerly GrammaTech), is a deep
static analyzer for C, C++, Java, C# and binaries. Threatlint reads its SARIF export. It triages the warnings in the
same review queue as SonarQube, Semgrep, Trivy, Datadog SAIST and DefectDojo findings.

## What you need

| Requirement | Action |
| --- | --- |
| A SARIF export | Export the analysis as SARIF 2.1.0 from the CodeSonar hub or with its SARIF export tooling |
| The source | Connect the repository in the Workbench so reviewers can open the flagged code |
| A model | A [configured model provider](../model-providers.md) |

## Import

In the Workbench, open **Findings → Import scan report** and upload the `.sarif` file. **Auto-detect** recognizes
CodeSonar from the SARIF tool name. You can also choose **CodeSonar (SARIF)** or **SARIF** explicitly.

From the CLI, pass the file as evidence:

```bash
threatlint run fp-review --findings codesonar-analysis.sarif --provider claude
```

Threatlint keeps the following from each warning:

- the rule (warning class), message and help text
- the file and line, plus the scanner's fingerprint, so re-imports keep stable IDs
- the CWE taken from the rule's tags
- severity, from `security-severity` when it is present and from the SARIF level otherwise
- CodeSonar metadata such as rank, class, priority and state, shown as scanner metadata

Rank and state are CodeSonar's own signals. Reviewers still decide each warning from the source.

## Record a false positive

When a reviewed CodeSonar warning is a false positive, choose **Tune source scanner…** on the finding. Threatlint
prepares a 90-day exception record scoped to that rule, file and line, with the review that justified it, and
saves it with the report. Nothing changes in CodeSonar. Mark the matching warning **False Positive** in the
CodeSonar hub, where warning state persists across analyses.

## Limits

- Threatlint does not call the CodeSonar hub API. It reads exported SARIF only.
- A SARIF file without fingerprints gets sequence-based IDs, which can change between exports.

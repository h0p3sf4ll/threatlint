---
description: "Chain existing findings into higher-criticality attack chains: link findings whose capability satisfies another's precondition, verify every link in source, rate chain severity with an evidence-gated uplift, and name the weakest link that breaks each chain."
argument-hint: "Optional report, SARIF, or scanner-output paths (or a directory of prior reports); defaults to reports found in the repository"
model: claude-opus-5-5
---

Delegate to `appsec-chain-analyst`. Pass `$ARGUMENTS` as the findings sources and scope.

Load `threatlint-evidence-analysis`, `threatlint-actionable-reporting`, then `threatlint-finding-chaining`. Gather findings from the supplied paths (ThreatLint Markdown reports with `XX-NNN` IDs including *-Shell `TS` findings, SARIF, Semgrep/Trivy JSON, `threatlint detect-xshell` output, ticket exports), or locate prior reports in the repository when none are supplied. Normalize each finding into a precondition and a capability gained, link findings within one trust boundary, and verify every link in source and deployment configuration with `path:line` evidence.

Rate a chain above its most severe component only when every link is CONFIRMED or PLAUSIBLE with cited evidence; a THEORETICAL link keeps the component maximum. Never invent a finding to complete a chain. Never run exploits, contact live systems, or execute tests; regression tests are proposals **NOT RUN** and fixes are **NOT APPLIED**.

Return the complete FC-NNN chain analysis as text: chained risk level, chain table with component IDs and the criticality uplift, per-chain step tables with link evidence, weakest-link fixes with owners/effort, detections, unchained findings, and coverage gaps. Report persistence is host-owned; the delegated agent must not write files or export reports.

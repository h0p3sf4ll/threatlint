---
name: threat-model-report
description: "Generate a standardized, decision-ready AppSec threat model report for source code, a feature, service, architecture, or relevant configuration. Produces a three-tier report in the Finding Review layout: overall risk, decision and priority actions; a threat register with STRIDE/OWASP/CWE mapping and confidence levels; and an engineering action plan with attack chains and a remediation roadmap."
disable-model-invocation: true
argument-hint: "Source code, feature, service, repository area, or architecture to analyze"
---
Create a team-ready application security threat model report for the code, configuration, or architecture supplied in this chat. Treat the supplied target as the review scope and inspect directly relevant local context when needed. If no usable target is supplied, autonomously discover the repository, select an evidence-supported scope, and explain the selection before writing the report.

## Report Requirements

- Ground each material conclusion in inspected code or configuration. Label assumptions, exclusions, and unknowns explicitly.
- Assign each finding a confidence tier: CONFIRMED (directly exploitable as written), PLAUSIBLE (likely exploitable; one unverified condition separates it from confirmed), or THEORETICAL (possible but not confirmable from static analysis).
- Evaluate each attack surface against applicable attacker personas: External/Unauthenticated, Authenticated User, Privileged Insider, Supply-Chain, Infrastructure/Cloud.
- Apply STRIDE and OWASP Top 10 as complementary lenses. Prefer concrete end-to-end attacker paths over broad security checklists.
- Prioritize findings by combined impact and likelihood.
- Include IaC, CI/CD, and dependency configuration when it affects the security posture.
- Use repository-relative file paths and line numbers for all evidence.

## Required Report Structure

Use the same three tiers as a Threatlint Finding Review: a decision first, then the evidence, then the plan.
Begin with `# Threat Model: <Repo Name>` and **Date**, **Reviewed by**, **Scope**, **Revision**,
**Design inputs** and **Threats reviewed** fields. Be concise; leave out an optional section that has nothing to say.
Write each tier as a `## TIER N — NAME` heading and each label below in bold followed by a colon (`**Overall risk**: HIGH`), as the PDF and the one-page summary read them.

### TIER 1 — EXECUTIVE SUMMARY

- **Overall risk**: CRITICAL / HIGH / MEDIUM / LOW — the highest severity among CONFIRMED and PLAUSIBLE findings, or LOW when there are none
- **Risk and decision**: two to four sentences: what an attacker can reach, the highest-priority concern, and the decision the team must take; with no material threat, write "No material threats in the inspected scope."
- **Finding Summary**: table of severity counts broken down by CONFIRMED / PLAUSIBLE / THEORETICAL
- **Priority Actions**: table of CONFIRMED and PLAUSIBLE findings, Critical and High first: priority, finding ID, required action, business impact, suggested owner, effort, acceptance criterion

### TIER 2 — DETAILED FINDINGS

- **System Model**: short. **Scope and assumptions** with numbered assumptions [A-N]; **Crown jewels** on one line, each asset with its classification, business impact, primary threat vector, and whether its controls are commensurate; **Actors and entry points**; **Trust boundaries**; and a Mermaid data flow diagram. Discovery and scope selection, design inputs and drift, and regulatory exposure only when they apply
- **Threat Register**: each finding as `#### [TM-NNN] — Title` with these lines:
  - **Severity**, **Confidence**, **Location** (`path:line`), **Classification** (STRIDE; CWE; OWASP), **Persona**, **Owner**, **Effort**
  - **Finding and impact**, **Evidence**, **Attack path**, **Assessment and alternative interpretation**
  - For a CONFIRMED or PLAUSIBLE finding: **Proposed Fix** (PROPOSED — NOT APPLIED), **Regression Tests** (NOT RUN) and **Acceptance Criteria**. For a THEORETICAL finding, give the runtime evidence that would confirm or retire it instead of a fix

### TIER 3 — ENGINEERING ACTION PLAN

- **Control Bypass Analysis**: each defensive control, its location, the bypass path found, and feasibility
- **Chained Attack Scenarios**: foothold → escalation → impact across findings, rated above the components only when every link is CONFIRMED or PLAUSIBLE
- **Systemic Root Causes**, **Remediation Roadmap** and **Acceptance Matrix**
- **Limitations and Open Questions**: THEORETICAL findings, a Runtime Blindspot for each security decision deferred to runtime configuration, excluded areas with unknown risk, and the next concrete step
- **Suggested Focused Follow-Ups**: three to five ready-to-send prompts naming specific discovered components

When no material threat is found, write "No material threats in the inspected scope." Do not claim comprehensive coverage beyond the inspected evidence.

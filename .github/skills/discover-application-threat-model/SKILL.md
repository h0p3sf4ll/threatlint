---
name: discover-application-threat-model
description: "Autonomously discover an unfamiliar repository's application architecture, select an evidence-supported security scope, and produce a three-tier AppSec threat model in the Finding Review layout: overall risk, decision and priority actions; a threat register with STRIDE/OWASP/CWE mapping and confidence levels; and an engineering action plan with attack chains and a remediation roadmap."
disable-model-invocation: true
argument-hint: "Optional focus, risk area, or path; leave blank to discover the application"
---
Start an initial threat model without assuming the user knows the application or can name a target. Autonomously inspect the repository, select an evidence-supported scope, and produce a three-tier report.

## Discovery Instructions

1. Inventory top-level documentation, manifests, source roots, dependency files, deployment configuration, IaC, and CI/CD workflows.
2. Identify candidate application components, external entry points, identities, sensitive data, privileged operations, external services, and trust boundaries.
3. Rank candidate scopes by: (a) external exposure, (b) privilege level of the executing identity, (c) sensitivity of data touched, (d) blast radius if compromised. Select the highest-risk representative scope and state the rationale with evidence references.
4. Proceed immediately with the full threat model. Do not ask the user to identify a target before completing this initial discovery.

Clearly separate repository evidence, assumptions, unknowns, and items that need user or runtime confirmation. Do not claim the initial scope represents every component in a multi-application repository.

## Required Output

Produce a three-tier report directly in the response, in the same layout as a Threatlint Finding Review: a decision first, then the evidence, then the plan. Do not create, edit, or save workspace files.

Begin with `# Threat Model: <Repo Name>` and **Date**, **Reviewed by**, **Scope**, **Revision**, **Design inputs** and **Threats reviewed** fields. Write each tier as a `## TIER N — NAME` heading and each label below in bold followed by a colon (`**Overall risk**: HIGH`), as the PDF and the one-page summary read them. Be concise; leave out an optional section that has nothing to say.

### TIER 1 — EXECUTIVE SUMMARY

- **Overall risk**: CRITICAL / HIGH / MEDIUM / LOW — the highest severity among CONFIRMED and PLAUSIBLE findings, or LOW when there are none
- **Risk and decision**: two to four sentences: what an attacker can reach, the highest-priority concern, and the decision the team must take; with no material threat, write "No material threats in the inspected scope."
- **Finding Summary**: table of severity counts broken down by CONFIRMED / PLAUSIBLE / THEORETICAL
- **Priority Actions**: table of CONFIRMED and PLAUSIBLE findings, Critical and High first: priority, finding ID, required action, business impact, suggested owner, effort, acceptance criterion

### TIER 2 — DETAILED FINDINGS

- **System Model**: short. **Discovery and scope selection** (candidates ranked, why the selected scope ranked highest, excluded components); **Scope and assumptions** with numbered assumptions [A-N]; **Crown jewels** on one line, each asset with its classification, business impact, primary threat vector, and whether its controls are commensurate; **Actors and entry points**; **Trust boundaries**; and a Mermaid data flow diagram. Design inputs and drift, and regulatory exposure, only when they apply
- **Threat Register**: each finding as `#### [TM-NNN] — Title` with **Severity**, **Confidence**, **Location** (`path:line`), **Classification** (STRIDE; CWE; OWASP), **Persona**, **Owner**, **Effort**, then **Finding and impact**, **Evidence**, **Attack path** and **Assessment and alternative interpretation**
- For a CONFIRMED or PLAUSIBLE finding: **Proposed Fix** (PROPOSED — NOT APPLIED), **Regression Tests** (NOT RUN) and **Acceptance Criteria**. For a THEORETICAL finding, give the runtime evidence that would confirm or retire it instead of a fix

### TIER 3 — ENGINEERING ACTION PLAN

- **Control Bypass Analysis**: each defensive control, its location, the bypass path found, and feasibility
- **Chained Attack Scenarios**: foothold → escalation → impact across findings, rated above the components only when every link is CONFIRMED or PLAUSIBLE
- **Systemic Root Causes**, **Remediation Roadmap** and **Acceptance Matrix**
- **Limitations and Open Questions**: THEORETICAL findings, a Runtime Blindspot for each security decision deferred to runtime configuration, excluded areas with unknown risk, and the next concrete step
- **Suggested Focused Follow-Ups**, as described below

## Focused Follow-Ups

End the report with **Suggested Focused Follow-Ups**: three to five ready-to-send prompts, each:
- Naming an actual discovered component, path, workflow, integration, or trust boundary
- Asking one narrow security question rather than requesting another repository-wide review
- Prioritizing the highest-risk or least-certain areas from the discovery findings
- Including the relevant threat focus (authorization, secrets, tenant isolation, request validation, webhook verification, data exposure, CI/CD privileges, supply-chain risk)

Only suggest follow-ups supported by discovered evidence. If no application component can be identified, suggest the smallest set of repository or runtime details that would enable a focused review.

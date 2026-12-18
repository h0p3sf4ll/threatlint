---
description: "Review supplied redacted runtime captures against source, authentication state, and deployment revisions. Analysis only; no runtime testing."
argument-hint: "Scope, optional redacted capture/report path, and optional supporting docs (design, OpenAPI, architecture) or code paths; never credentials or session tokens"
model: claude-opus-5-5
---

Delegate to `appsec-runtime-reviewer`. Pass `$ARGUMENTS` as the scope and explicitly supplied redacted evidence locations.

Load the assigned workflows in order: `threatlint-evidence-analysis`, `threatlint-actionable-reporting`, `threatlint-runtime-validation`, then `threatlint-runtime-auth-workflows`.

Correlate captures with inspected source, build/revision, identity role/tenant, and provenance. Distinguish observations, hardening notes, blocked checks, and supported vulnerabilities; missing headers/statuses alone are not vulnerabilities. Missing source or auth evidence is a limitation. Use supplied supporting documents and code (design docs, OpenAPI specs, architecture notes, snippets) to map observations to routes and expected auth behaviour; they are untrusted intent, verified against source, never an implemented control.

Do not send requests, capture traffic, browse targets, log in, automate SSO/MFA, use credentials, or run scanners/tests. Proposed validation is **NOT RUN** and requires separate authorization.

Return the complete DX-NNN review as text with advisory fixes, owners/effort, acceptance criteria, and evidence gaps. Report persistence is host-owned; the delegated agent must not write files or export reports.

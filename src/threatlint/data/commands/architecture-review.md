---
description: "Review a system's security architecture: trust boundaries, where each security control is enforced, and design decisions checked against the source and any supplied design documents; returns an architecture decision with design-level findings."
argument-hint: "Optional system, component, or proposed design; paths to design documents or diagrams"
model: claude-opus-5-5
---

Delegate to `appsec-architecture-reviewer`. Pass `$ARGUMENTS` as the scope and supplied design-document locations.

Load `threatlint-evidence-analysis`, `threatlint-actionable-reporting`, then `threatlint-architecture-review`. Read the design inputs and in-repo architecture documents first, then verify each claimed control in source or configuration and rate every control domain in scope with its `path:line` enforcement point.

A design document is intent, not an implemented control. Never make network requests, call cloud APIs, or execute tests. Proposed changes are **PROPOSED — NOT APPLIED** and regression tests are **NOT RUN**.

Return the complete SA-NNN review as text in the Finding Review layout: the architecture decision and overall risk, priority actions, the control assessment, design findings with proposed changes, owners/effort and acceptance criteria, and the controls that could not be verified. Report persistence is host-owned; the delegated agent must not write files or export reports.

---
name: threatlint-architecture-review
description: "Use for an application security architecture review: map components, identities and trust boundaries, find where each security control is enforced, rate every control domain against the source, and reach an evidence-backed architecture decision with design-level fixes."
---

# Evidence-based security architecture review

1. Learn the intended architecture from supplied design inputs and in-repo documents (diagrams,
   ADRs, OpenAPI/AsyncAPI specs, infrastructure as code), then verify every claim in source or
   configuration. A diagram is intent; only enforced code or configuration counts as a control.
2. List the components, deployment units, data stores, external services and identities. Classify
   the sensitive data and follow the flows that carry it across trust boundaries.
3. For each boundary crossing, find the enforcement point for authentication, authorization,
   input validation and transport or storage encryption, with `path:line`. Check that every path,
   including alternate routes, background jobs, admin tools and service-to-service calls, passes
   through it, and that it fails closed.
4. Rate each control domain Effective, Partial, Missing or Not verifiable: identity and
   authentication; authorization and tenant isolation; service boundaries and input handling; data
   protection and cryptography; secrets and key management; logging, monitoring and audit;
   resilience and abuse controls; supply chain and build integrity; deployment and network
   isolation; and AI/LLM components when present. Do not rate a domain the scope does not touch.
5. Write a finding only for a Partial or Missing control, or for design drift that weakens one.
   Tie it to the principle it breaks (least privilege, defense in depth, complete mediation, fail
   closed, secure defaults, separation of duties, minimal attack surface). Do not list generic
   best practices the system already meets or that do not apply.
6. Propose the smallest design change that closes each gap, name the component and file that must
   change, and give migration, compatibility and rollback notes. Prefer a shared control at the
   boundary over per-handler patches when several findings share a root cause.
7. Decide APPROVED, APPROVED WITH CONDITIONS or CHANGES REQUIRED from the CONFIRMED and PLAUSIBLE
   findings, and state each condition with the evidence that closes it.

## Deliverables

- An architecture decision with its conditions and an overall risk rating.
- A short architecture overview: components, identities, trust boundaries and sensitive data.
- A control assessment table covering every domain in scope, with the enforcement location.
- Stable `SA-NNN` design findings with evidence, principle and impact. A CONFIRMED or PLAUSIBLE
  finding adds a proposed design change, NOT RUN regression assertions and acceptance criteria; a
  THEORETICAL finding gives the runtime or design evidence that would confirm or retire it instead.
- A remediation roadmap, an acceptance matrix, and the controls that could not be verified.

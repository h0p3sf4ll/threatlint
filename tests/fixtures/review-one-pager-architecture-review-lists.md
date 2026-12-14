# AppSec Architecture Review: acme-billing
**Date**: 2026-12-10
**Reviewed by**: appsec-architecture-reviewer
**Scope**: Billing platform: API, export worker and payment integration
**Revision**: main @ 9c1e7d2 (fictional)
**Design inputs**: docs/architecture/billing.md (fictional)
**Findings reviewed**: 3

---

## TIER 1 — EXECUTIVE SUMMARY

**Decision**: APPROVED WITH CONDITIONS

**Overall risk**: MEDIUM — the highest severity among CONFIRMED and PLAUSIBLE findings.

**Risk and decision**:

Tenant isolation is enforced in the API but not in the export worker, which trusts the tenant on the queue message. An attacker who can queue a message could export another tenant's invoices. Approve on the condition that SA-001 lands before exports are enabled for every tenant.

**Finding Summary**:

| Severity | Count | CONFIRMED | PLAUSIBLE | THEORETICAL |
|----------|-------|-----------|-----------|-------------|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 2 | 1 | 1 | 0 |
| Low | 1 | 0 | 0 | 1 |
| Informational | 0 | 0 | 0 | 0 |

**Priority Actions**: the design changes in priority order, Critical and High first.

| Priority | ID | Required change | Business impact | Suggested owner | Effort | Acceptance criterion |
|----------|----|-----------------|-----------------|-----------------|--------|----------------------|
| P1 | SA-001 | Sign queue messages and check the tenant again in the worker | Closes cross-tenant export through the queue | Billing team | Medium | A forged message is rejected |
| P2 | SA-002 | Move the payment key to the secrets manager | Removes a long-lived key from the task definition | Platform team | Small | No key in the task definition |

---

## TIER 2 — DETAILED FINDINGS

### Architecture Overview

Keep this short: it frames the findings that follow.

- **Scope and assumptions**: `billing/`, `jobs/` and `infra/`. [A-1] The queue is reachable only from the VPC.
- **Components and deployment**: the API and the export worker on ECS, Postgres, SQS and S3.
- **Trust boundaries and identities**: internet to API (session), API to SQS (task role), SQS to worker (none).
- **Sensitive data**: invoices (Confidential) in Postgres and S3.

**Control Assessment**:

| Control domain | Where enforced | Rating | Finding |
|----------------|----------------|--------|---------|
| Identity and authentication | `billing/app.py:30` | Effective | — |
| Authorization and tenant isolation | `jobs/export_worker.py:31` | Partial | SA-001 |
| Secrets and key management | `infra/task.tf:40` | Missing | SA-002 |
| Logging, monitoring and audit | runtime | Not verifiable | SA-003 |

### Design Findings

#### [SA-001] — Export worker trusts the tenant on the queue message

**Severity**: MEDIUM
**Confidence**: CONFIRMED
**Location**: `jobs/export_worker.py:31` — where the tenant should be checked again
**Control domain**: Authorization and tenant isolation
**Principle**: Complete mediation
**Owner**: Billing team (suggested)
**Effort**: Medium; message signing and a worker check

**Finding and impact**: The worker reads `tenant_id` from the SQS message and exports that tenant's invoices without checking who asked for them.

**Evidence**: `jobs/export_worker.py:31`: `tenant = msg["tenant_id"]`.

**Assessment and alternative interpretation**: The API checks the session, but any principal that can send to the queue bypasses it [A-1].

- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Sign each message in the API and verify the signature and the requester's tenant in the worker. Migration: accept unsigned messages for one release. Rollback: turn verification off by flag.
- **Regression Tests**: **NOT RUN**. A forged message is rejected; a signed message for the requester's tenant succeeds.
- **Acceptance Criteria**: The worker rejects a message whose signature or tenant does not match.

#### [SA-002] — Payment key is stored in the task definition

**Severity**: MEDIUM
**Confidence**: PLAUSIBLE
**Location**: `infra/task.tf:40`
**Control domain**: Secrets and key management
**Principle**: Least privilege
**Owner**: Platform team (suggested)
**Effort**: Small

**Finding and impact**: Anyone who can read task definitions can read the payment key.

**Evidence**: `infra/task.tf:40` passes the key as a plain environment variable.

**Assessment and alternative interpretation**: PLAUSIBLE: it depends on who can describe task definitions.

- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Reference the key from the secrets manager instead of the environment.
- **Regression Tests**: **NOT RUN**. The rendered task definition contains no key value.
- **Acceptance Criteria**: No key in the task definition.

#### [SA-003] — Exports leave no audit record

**Severity**: LOW
**Confidence**: THEORETICAL
**Location**: `jobs/export_worker.py:60`
**Control domain**: Logging, monitoring and audit
**Principle**: Defense in depth
**Owner**: Billing team (suggested)
**Effort**: Small

**Finding and impact**: An export may not be traceable to the user who asked for it.

**Evidence**: `jobs/export_worker.py:60` writes no audit record.

**Assessment and alternative interpretation**: Runtime evidence needed: whether bucket access logging is on.

---

## TIER 3 — ENGINEERING ACTION PLAN

**Decision Conditions**:

1. SA-001 lands before exports are enabled for every tenant. Evidence: the worker test that rejects a forged message.
2. SA-002 lands within 30 days. Evidence: the rendered task definition.

**Systemic Root Causes**: downstream components trust identity claims from upstream (SA-001).

**Remediation Roadmap**:

| Priority | ID | Change | Suggested owner | Effort | Dependency | Residual risk |
|----------|----|--------|-----------------|--------|------------|---------------|
| P1 | SA-001 | Signed queue messages | Billing team | Medium | Signing key | Low |
| P2 | SA-002 | Key from the secrets manager | Platform team | Small | None | Low |

**Acceptance Matrix**: SA-001: a forged message is rejected, NOT RUN. SA-002: no key in the task definition, NOT RUN.

**Limitations and Open Questions**:

- Logging, monitoring and audit is Not verifiable from the repository.
- Who can send to the queue is set by IAM policies outside the repository.
- The proposals were not applied.

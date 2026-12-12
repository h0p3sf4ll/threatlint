# AppSec Architecture Review: example-payments-api
**Date**: 2026-12-11
**Reviewed by**: appsec-architecture-reviewer
**Scope**: Payments API, webhook handler, and order store
**Revision**: main @ 4f2c9a1 (fictional)
**Design inputs**: payments.drawio; ADR-007 tenant isolation (fictional)
**Findings reviewed**: 3

---

## TIER 1 — EXECUTIVE SUMMARY

**Decision**: CHANGES REQUIRED

**Overall risk**: HIGH — one CONFIRMED high-severity design gap.

**Risk and decision**: Authorization is left to each handler, and the order handler does not check ownership, so any signed-in customer can read other customers' orders. ADR-007 promises tenant isolation at the data layer, but the code does not enforce it. Move ownership checks into one shared data-access layer (SA-001) before release; the other two changes can follow within the quarter.

**Finding Summary**:

| Severity | Count | CONFIRMED | PLAUSIBLE | THEORETICAL |
|----------|-------|-----------|-----------|-------------|
| Critical | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 |
| Medium | 2 | 1 | 1 | 0 |
| Low | 0 | 0 | 0 | 0 |
| Informational | 0 | 0 | 0 | 0 |

**Priority Actions**:

| Priority | ID | Required change | Business impact | Suggested owner | Effort | Acceptance criterion |
|----------|----|-----------------|-----------------|-----------------|--------|----------------------|
| P1 | SA-001 | Enforce ownership in one shared data-access layer | Stops cross-customer disclosure | Payments API team | Medium; new repository layer | Every order query is scoped to the caller's customer ID |
| P2 | SA-002 | Verify webhook signatures in every environment | Prevents forged payment confirmations | Payments API team | Small | Unsigned webhooks are rejected everywhere |
| P3 | SA-003 | Record authorization failures in the audit log | Makes enumeration attempts visible | Platform team | Small | Denied requests appear in the audit log with user and resource |

---

## TIER 2 — DETAILED FINDINGS

### Architecture Overview

- **Scope and assumptions**: `example/api/`, `example/config/`, and `infra/main.tf`. [A-1] The gateway authenticates every request.
- **Components and deployment**: one API service and one webhook worker on the same container platform, sharing a PostgreSQL order store.
- **Trust boundaries and identities**: internet → gateway (session check); payment provider → webhook (signature check); API → database (one shared service account).
- **Sensitive data**: billing addresses and order history (PII); payment state.
- **Design inputs and drift**: ADR-007 says tenant isolation is enforced at the data layer; no such layer exists in the code.

**Control Assessment**:

| Control domain | Where enforced | Rating | Finding |
|----------------|----------------|--------|---------|
| Identity and authentication | `example/api/app.py:22` | Effective | — |
| Authorization and tenant isolation | Per handler only | Missing | SA-001 |
| Service boundaries and input handling | `example/api/webhooks.py:18` | Partial | SA-002 |
| Logging, monitoring and audit | `example/api/app.py:40` | Partial | SA-003 |
| Secrets and key management | Environment variables | Not verifiable | — |

### Design Findings

#### [SA-001] — Authorization is per handler and the order handler omits it

**Severity**: HIGH
**Confidence**: CONFIRMED
**Location**: `example/api/orders.py:41`
**Control domain**: Authorization and tenant isolation
**Principle**: Complete mediation
**Owner**: Payments API team (suggested)
**Effort**: Medium; introduce a repository layer and migrate three handlers

**Finding and impact**: Each handler decides for itself whether the caller may see a record, and the order handler does not check. Any signed-in customer can read every other customer's orders and billing addresses.

**Evidence**: Fictional `example/api/orders.py:41` loads `Order` by ID with no customer filter; ADR-007 › Data layer claims isolation.

**Assessment and alternative interpretation**: The gateway authenticates but does not authorize resources. No middleware or model hook enforces ownership.

- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Add an `OrderRepository` whose every query takes the caller's customer ID, and route all order reads through it.
- **Regression Tests**: **NOT RUN**. Reading another customer's order returns 404 through every route.
- **Acceptance Criteria**: No handler queries `Order` directly; every repository query is scoped to the caller.

#### [SA-002] — Webhook signature verification can be switched off

**Severity**: MEDIUM
**Confidence**: PLAUSIBLE
**Location**: `example/api/webhooks.py:18`
**Control domain**: Service boundaries and input handling
**Principle**: Fail closed
**Owner**: Payments API team (suggested)
**Effort**: Small

**Finding and impact**: A configuration flag disables the signature check. If it is set in production, anyone can mark orders paid.

**Evidence**: Fictional `example/api/webhooks.py:18-20`.

**Assessment and alternative interpretation**: The flag defaults to off; whether production sets it is not visible.

- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Remove the flag; verify the signature unconditionally.
- **Regression Tests**: **NOT RUN**. An unsigned payload is rejected with the flag set or unset.
- **Acceptance Criteria**: No code path accepts an unsigned webhook.

#### [SA-003] — Authorization failures are not audited

**Severity**: MEDIUM
**Confidence**: CONFIRMED
**Location**: `example/api/app.py:40`
**Control domain**: Logging, monitoring and audit
**Principle**: Defense in depth
**Owner**: Platform team (suggested)
**Effort**: Small

**Finding and impact**: Denied requests are not logged, so enumeration of order IDs would go unnoticed.

**Evidence**: Fictional `example/api/app.py:40` logs only successful requests.

**Assessment and alternative interpretation**: Gateway access logs exist but carry no user or resource.

- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Log every 403 and 404 from an authorization check with user, resource and request ID.
- **Regression Tests**: **NOT RUN**. A denied request produces one audit entry.
- **Acceptance Criteria**: Denied requests appear in the audit log with user and resource.

---

## TIER 3 — ENGINEERING ACTION PLAN

**Decision Conditions**: SA-001 must land before release, with the cross-customer test passing. SA-002 and SA-003 must land within the quarter.

**Systemic Root Causes**: There is no shared authorization layer; each handler re-implements access checks.

**Remediation Roadmap**:

| Priority | ID | Change | Suggested owner | Effort | Dependency | Residual risk |
|----------|----|--------|-----------------|--------|------------|---------------|
| P1 | SA-001 | Shared data-access layer with ownership checks | Payments API team | Medium | None | Low |
| P2 | SA-002 | Unconditional webhook signature check | Payments API team | Small | None | None |
| P3 | SA-003 | Audit authorization failures | Platform team | Small | Logging pipeline | Low |

**Acceptance Matrix**: SA-001 — cross-customer read returns 404 — NOT RUN. SA-002 — unsigned webhook rejected — NOT RUN. SA-003 — denied request audited — NOT RUN.

**Limitations and Open Questions**: Secrets management could not be verified from the repository. Whether production sets the webhook flag is unknown. The proposals were not applied.

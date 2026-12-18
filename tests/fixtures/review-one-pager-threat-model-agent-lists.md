# Threat Model: acme-billing
**Date**: 2026-12-10
**Reviewed by**: appsec-threat-modeler
**Scope**: Full Repository Discovery
**Revision**: main @ 9c1e7d2 (fictional)
**Design inputs**: none
**Threats reviewed**: 3

---

## TIER 1 — EXECUTIVE SUMMARY

**Overall risk**: HIGH — the highest severity among CONFIRMED and PLAUSIBLE findings.

**Risk and decision**:

Any signed-in user can export another tenant's invoices because the export endpoint takes the tenant ID from the request body. The payment webhook accepts replayed events. Fix TM-001 before the next release and add replay protection within the sprint.

**Finding Summary**:

| Severity | Count | CONFIRMED | PLAUSIBLE | THEORETICAL |
|----------|-------|-----------|-----------|-------------|
| Critical | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 |
| Medium | 2 | 0 | 1 | 1 |
| Low | 0 | 0 | 0 | 0 |
| Informational | 0 | 0 | 0 | 0 |

**Priority Actions**: CONFIRMED and PLAUSIBLE findings in priority order, Critical and High first.

| Priority | ID | Required action | Business impact | Suggested owner | Effort | Acceptance criterion |
|----------|----|-----------------|-----------------|-----------------|--------|----------------------|
| P1 | TM-001 | Take the tenant from the session in the export endpoint | Stops cross-tenant invoice disclosure | Billing team | Small; Immediate | An export naming another tenant returns 403 |
| P2 | TM-002 | Reject replayed webhook events | Prevents duplicate credits | Payments team | Short-term | A replayed event changes no balance |

---

## TIER 2 — DETAILED FINDINGS

### System Model

Keep this short: it frames the threats that follow.

- **Scope and assumptions**: `billing/`, `webhooks/` and `infra/`. [A-1] The API is internet facing. [A-2] The export bucket policy is set outside the repository.
- **Crown jewels**:
  - Invoices with customer billing addresses (Confidential): their controls are weaker than the data warrants.
  - The credit ledger (Restricted).
- **Actors and entry points**: tenant users and the payment provider; `POST /exports`, `POST /webhooks/payment`.
- **Trust boundaries**: the session middleware; the webhook signature check.

**Data flow diagram**:

```mermaid
flowchart TD
    U[Tenant user] -->|HTTPS / Auth: ✓ / Authz: ✗| A[Billing API]
    P[Payment provider] -->|HTTPS / Signature: ✓| W[Webhook]
    A -->|S3 PutObject| B[(Export bucket)]
```

### Threat Register

#### [TM-001] — Invoice export trusts the tenant ID in the request body

**Severity**: HIGH
**Confidence**: CONFIRMED
**Location**: `billing/exports.py:57` — the export handler
**Classification**: Information Disclosure; CWE-639; OWASP A01:2021 Broken Access Control
**Persona**: Authenticated User
**Owner**: Billing team (suggested)
**Effort**: Small; Immediate

**Finding and impact**: The export endpoint queues a job with the `tenant_id` from the JSON body. Any signed-in user can export another tenant's invoices.

**Evidence**: `billing/exports.py:57`: `job = ExportJob(tenant_id=body["tenant_id"])`.

**Attack path**: The attacker needs any tenant account. 1. Sign in. 2. Send `POST /exports` with another tenant's ID. 3. Download the export.

**Assessment and alternative interpretation**: The session middleware authenticates the user, but nothing compares the tenant in the body with the session's. CONFIRMED.

- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Take the tenant from the session.

```diff
-job = ExportJob(tenant_id=body["tenant_id"])
+job = ExportJob(tenant_id=request.session.tenant_id)
```

- **Regression Tests**: **NOT RUN**. An export for the user's own tenant returns 202; another tenant's ID returns 403.
- **Acceptance Criteria**: An export naming another tenant returns 403 and queues nothing.

#### [TM-002] — Payment webhook accepts replayed events

**Severity**: MEDIUM
**Confidence**: PLAUSIBLE
**Location**: `webhooks/payment.py:22`
**Classification**: Tampering; CWE-294
**Persona**: External / Unauthenticated
**Owner**: Payments team (suggested)
**Effort**: Short-term

**Finding and impact**: A captured signed event can be sent again to credit an account twice.

**Evidence**: `webhooks/payment.py:22` verifies the signature with no timestamp tolerance.

**Attack path**: The attacker needs a captured event. 1. Send it again.

**Assessment and alternative interpretation**: PLAUSIBLE: CONFIRMED if nothing downstream deduplicates event IDs.

- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Reject events older than five minutes and store processed event IDs.
- **Regression Tests**: **NOT RUN**. A replayed event is ignored.
- **Acceptance Criteria**: A replayed event changes no balance.

#### [TM-003] — Export files may be publicly readable

**Severity**: MEDIUM
**Confidence**: THEORETICAL
**Location**: `infra/bucket.tf:14`
**Classification**: Information Disclosure; CWE-732
**Persona**: External / Unauthenticated
**Owner**: Platform team (suggested)
**Effort**: Short-term

**Finding and impact**: If the bucket policy allows public reads, every export leaks.

**Evidence**: `infra/bucket.tf:14` sets no public access block.

**Attack path**: Requires a public bucket policy at runtime [A-2].

**Assessment and alternative interpretation**: Runtime evidence needed: the effective bucket policy.

---

## TIER 3 — ENGINEERING ACTION PLAN

**Control Bypass Analysis**: every defensive control examined.

| Control | Location | Bypass path found | Feasibility |
|---------|----------|-------------------|-------------|
| Session middleware | `billing/app.py:30` | Authenticates but does not check the tenant | Feasible (TM-001) |
| Webhook signature | `webhooks/payment.py:18` | Replay of a captured event | Requires runtime confirmation (TM-002) |

**Chained Attack Scenarios**:

1. **Bulk invoice export** (HIGH): foothold [TM-001] → escalation [TM-003] → every tenant's invoices in a public bucket. Rated HIGH because TM-003 is THEORETICAL.

**Systemic Root Causes**: handlers trust identifiers from the request body (TM-001).

**Remediation Roadmap**:

| Priority | ID | Action | Suggested owner | Effort | Dependency | Residual risk |
|----------|----|--------|-----------------|--------|------------|---------------|
| P1 | TM-001 | Take the tenant from the session | Billing team | Small | None | Other handlers may share the pattern |
| P2 | TM-002 | Reject replayed events | Payments team | Short-term | None | Low |

**Acceptance Matrix**: TM-001: another tenant's export returns 403, NOT RUN. TM-002: a replayed event changes no balance, NOT RUN.

**Limitations and Open Questions**:

- TM-003 needs the effective bucket policy, which is outside the repository.
- **Runtime Blindspot**: the webhook tolerance is set by the deployment.
- The proposals were not applied.

**Suggested Focused Follow-Ups**:

1. "Review `jobs/export_worker.py` for other tenant IDs taken from the request."
2. "Check whether `webhooks/payment.py` deduplicates event IDs downstream."
3. "Audit `infra/bucket.tf` for public access on every bucket."

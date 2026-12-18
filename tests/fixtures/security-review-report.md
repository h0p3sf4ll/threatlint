# Auth Security Review: example-payments-api
**Date**: 2026-12-11
**Scope**: Authentication and authorization implementation
**Revision**: main @ 4f2c9a1 (fictional)
**Reviewed by**: appsec-auth-reviewer

---

## TIER 1 — EXECUTIVE SUMMARY

### Auth Risk Level

**HIGH**

Any signed-in customer can read another customer's orders because the order lookup never checks ownership, and refresh tokens never expire.

### Finding Summary

| Severity | Count | CONFIRMED | PLAUSIBLE | THEORETICAL |
|----------|-------|-----------|-----------|-------------|
| Critical | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 |
| Medium | 1 | 0 | 1 | 0 |
| Low | 1 | 0 | 0 | 1 |

### Top Issues

- AU-001 (HIGH, CONFIRMED): order lookup returns any customer's order by ID.

### Recommended Immediate Action

Scope the order lookup to the signed-in customer.

---

## TIER 2 — TECHNICAL REVIEW

### Auth Architecture

Session cookies issued by the API after an OIDC sign-in; refresh tokens in the same store (fictional).

### Findings

---

#### [AU-001] — Order lookup returns any customer's order by ID

**Severity**: HIGH
**Confidence**: CONFIRMED

| Field | Detail |
|-------|--------|
| Component | RBAC |
| CWE | CWE-639 Authorization Bypass Through User-Controlled Key |
| File | `example/api/orders.py:41` |
| Evidence | `order = Order.get(order_id)` with no owner filter |
| Mitigation | Filter the query by the session's customer ID |
| Effort | Immediate |

**Remediation Guidance**

1. Replace `Order.get(order_id)` with `Order.get(order_id, customer_id=session.customer_id)`.

**Validation**

Another customer's order ID returns 404.

---

#### [AU-002] — Refresh tokens never expire

**Severity**: MEDIUM
**Confidence**: PLAUSIBLE

| Field | Detail |
|-------|--------|
| Component | Session |
| File | `example/api/tokens.py:12` |
| Mitigation | Give refresh tokens a 30-day lifetime and rotate them on use |
| Effort | Short-term |

**Remediation Guidance**

1. Set `expires_at` when the refresh token is issued and reject expired tokens.

**Validation**

A refresh token older than 30 days is rejected.

---

#### [AU-003] — Sign-in errors may reveal whether an account exists

**Severity**: LOW
**Confidence**: THEORETICAL

| Field | Detail |
|-------|--------|
| Component | Enumeration |
| File | `example/api/login.py:57` |
| Mitigation | Return one message for unknown users and wrong passwords |
| Effort | Short-term |

**Remediation Guidance**

1. Return the same error text for both cases.

**Validation**

Both cases return the same message and status.

---

### Privilege Escalation Paths

A customer reaches other customers' orders through AU-001; no path to staff roles was found.

### Prioritized Remediation Roadmap

| Priority | ID | Title | Severity | Effort |
|----------|----|-------|----------|--------|
| P1 | AU-001 | Order lookup returns any customer's order by ID | HIGH | Immediate |
| P2 | AU-002 | Refresh tokens never expire | MEDIUM | Short-term |

### Residual Risk

AU-003 needs a runtime check of the sign-in responses. The identity provider's session settings were not reviewed.

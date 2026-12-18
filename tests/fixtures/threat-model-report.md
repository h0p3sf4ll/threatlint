# Threat Model: example-payments-api
**Date**: 2026-12-11
**Reviewed by**: appsec-threat-modeler
**Scope**: Payments API (`example/api/`) and its order store
**Revision**: main @ 4f2c9a1 (fictional)
**Design inputs**: payments.drawio (fictional)
**Threats reviewed**: 3

---

## TIER 1 — EXECUTIVE SUMMARY

**Overall risk**: HIGH — one CONFIRMED high-severity threat and one PLAUSIBLE medium-severity threat.

**Risk and decision**: An authenticated customer can read any other customer's orders, including billing addresses, because the order lookup trusts the order ID in the URL. A webhook that skips signature checks in staging could also mark orders paid if that setting reaches production. Fix TM-001 before the next release and confirm the webhook setting in production this week.

**Finding Summary**:

| Severity | Count | CONFIRMED | PLAUSIBLE | THEORETICAL |
|----------|-------|-----------|-----------|-------------|
| Critical | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 |
| Medium | 1 | 0 | 1 | 0 |
| Low | 1 | 0 | 0 | 1 |
| Informational | 0 | 0 | 0 | 0 |

**Priority Actions**:

| Priority | ID | Required action | Business impact | Suggested owner | Effort | Acceptance criterion |
|----------|----|-----------------|-----------------|-----------------|--------|----------------------|
| P1 | TM-001 | Scope the order lookup to the signed-in customer | Stops cross-customer disclosure of orders and billing addresses | Payments API team | Small; one query and tests | Another customer's order ID returns 404 |
| P2 | TM-002 | Remove the signature bypass flag from the webhook handler | Prevents forged payment confirmations | Payments API team | Small; config and handler change | Unsigned webhook is rejected in every environment |

---

## TIER 2 — DETAILED FINDINGS

### System Model

- **Scope and assumptions**: `example/api/orders.py`, `example/api/webhooks.py` and `example/config/settings.py`. The admin console is excluded. [A-1] The API is internet-facing behind the gateway shown in payments.drawio. [A-2] Production loads `settings.py` defaults unless an environment variable overrides them.
- **Crown jewels**: order history with billing addresses (PII); payment state that releases goods.
- **Actors and entry points**: anonymous visitors, signed-in customers, the payment provider's webhook; `GET /orders/<id>`, `POST /webhooks/payment`.
- **Trust boundaries**: the gateway's session check; the webhook signature check.

**Data flow diagram**:

```mermaid
flowchart TD
    C[Customer] -->|HTTPS / Auth: ✓ / Authz: ✗| A[Orders API]
    P[Payment provider] -->|HTTPS / Signature: conditional| W[Webhook handler]
    A -->|SQL| D[(Order store)]
    W -->|SQL| D
```

### Threat Register

#### [TM-001] — Order lookup returns any customer's order by ID

**Severity**: HIGH
**Confidence**: CONFIRMED
**Location**: `example/api/orders.py:41`
**Classification**: Information Disclosure; CWE-639; OWASP A01:2021 Broken Access Control
**Persona**: Authenticated User
**Owner**: Payments API team (suggested)
**Effort**: Small; one query change and two tests

**Finding and impact**: The handler loads an order by the ID in the URL and never checks that it belongs to the signed-in customer. An attacker with any customer account can read every other customer's orders, including billing addresses, by changing the ID.

**Evidence**: Fictional `example/api/orders.py:41-44`:

```python
order = db.query(Order).get(order_id)
if order is None:
    abort(404)
return order.to_json()
```

**Attack path**: The attacker needs a customer account. 1. Sign in. 2. Request `/orders/1001`. 3. Increment the ID and read each response.

**Assessment and alternative interpretation**: The gateway authenticates the session but does not authorize the resource, and no ownership check exists in the handler or the model. Order IDs are sequential, so enumeration is cheap.

- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Scope the query to the signed-in customer.

```diff
-order = db.query(Order).get(order_id)
+order = db.query(Order).filter_by(id=order_id, customer_id=current_user.id).first()
```

- **Regression Tests**: **NOT RUN**. A customer reading their own order gets 200; reading another customer's order gets 404; a non-numeric ID gets 404.
- **Acceptance Criteria**: Another customer's order ID returns 404 and the response body contains no order fields.

#### [TM-002] — Payment webhook skips signature checks when a debug flag is set

**Severity**: MEDIUM
**Confidence**: PLAUSIBLE
**Location**: `example/api/webhooks.py:18`
**Classification**: Spoofing; CWE-347; OWASP A08:2021 Software and Data Integrity Failures
**Persona**: External / Unauthenticated
**Owner**: Payments API team (suggested)
**Effort**: Small; remove the flag and add a test

**Finding and impact**: When `SKIP_WEBHOOK_SIGNATURE` is true, the handler accepts any payload. An attacker who can reach the endpoint can mark unpaid orders as paid and release goods.

**Evidence**: Fictional `example/api/webhooks.py:18-20` and `example/config/settings.py:9`.

**Attack path**: The flag must be true in production [A-2]. 1. Send `POST /webhooks/payment` with a forged `paid` event. 2. The order moves to paid.

**Assessment and alternative interpretation**: The flag defaults to false in `settings.py:9`, so this is PLAUSIBLE, not CONFIRMED. It becomes CONFIRMED if the production environment sets the variable.

- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Delete the flag and always verify the signature.
- **Regression Tests**: **NOT RUN**. An unsigned payload is rejected with 401 with the flag set or unset.
- **Acceptance Criteria**: No code path accepts an unsigned webhook in any environment.

#### [TM-003] — Order IDs are sequential and guessable

**Severity**: LOW
**Confidence**: THEORETICAL
**Location**: `example/api/models.py:12`
**Classification**: Information Disclosure; CWE-330
**Persona**: External / Unauthenticated
**Owner**: Payments API team (suggested)
**Effort**: Medium; migration to random identifiers

**Finding and impact**: Sequential IDs reveal order volume and make enumeration cheap if any other lookup lacks an ownership check.

**Evidence**: Fictional `example/api/models.py:12`.

**Attack path**: Requires another authorization gap such as TM-001.

**Assessment and alternative interpretation**: On its own this discloses only volume. Runtime evidence needed: whether any public page shows order IDs.

---

## TIER 3 — ENGINEERING ACTION PLAN

**Control Bypass Analysis**:

| Control | Location | Bypass path found | Feasibility |
|---------|----------|-------------------|-------------|
| Gateway session check | `example/api/app.py:22` | Authenticates but does not authorize resources | Feasible (TM-001) |
| Webhook signature | `example/api/webhooks.py:18` | Debug flag disables it | Requires runtime confirmation |

**Chained Attack Scenarios**: Foothold TM-003 (guessable IDs) → TM-001 (no ownership check) → bulk disclosure of every order. Rated HIGH, the same as TM-001, because TM-003 is THEORETICAL.

**Systemic Root Causes**: Handlers authorize by session only; there is no shared resource-ownership check.

**Remediation Roadmap**:

| Priority | ID | Action | Suggested owner | Effort | Dependency | Residual risk |
|----------|----|--------|-----------------|--------|------------|---------------|
| P1 | TM-001 | Scope order lookups to the customer | Payments API team | Small | None | Other handlers may share the pattern |
| P2 | TM-002 | Remove the signature bypass flag | Payments API team | Small | None | None once removed |
| P3 | TM-003 | Move to random order identifiers | Payments API team | Medium | Data migration | Low |

**Acceptance Matrix**: TM-001 — cross-customer request returns 404 — NOT RUN. TM-002 — unsigned webhook rejected — NOT RUN.

**Limitations and Open Questions**: Runtime Blindspot: whether production sets `SKIP_WEBHOOK_SIGNATURE`. The admin console was not reviewed. The proposals were not applied and no tests were run.

**Suggested Focused Follow-Ups**:

1. Do any other handlers in `example/api/` load records by ID without an ownership check?
2. Which environments set `SKIP_WEBHOOK_SIGNATURE`, and who can change it?

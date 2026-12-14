# Finding Review: Synthetic Ledger Service

**Status**: SYNTHETIC FIXTURE for one-pager characterisation tests
**Findings reviewed**: 1

## TIER 2 — DETAILED FINDINGS

#### [FR-001] — Invoice export builds a shell command from the file name

**Original finding**: AVIT000000000000001; synthetic.command-injection; Semgrep 1.99; ledger/export.py:12
**Disposition**: TRUE POSITIVE
**Severity**: HIGH
**Confidence**: CONFIRMED
**Owner**: Ledger engineering (suggested)
**Effort**: Small; one call site and focused regression tests

**Finding and impact**: The export handler passes a caller-supplied file name to a shell. An
authenticated user can append shell syntax and run commands as the service account → 顧客 data at risk.

**Evidence**: Synthetic `ledger/export.py:10-12`:

```python
name = request.args["name"]
command = f"zip /tmp/out.zip {name}"
subprocess.run(command, shell=True)
```

**Assessment and alternative interpretation**: No allowlist or quoting protects the name.

**Proposed fix patch**:

```diff
-subprocess.run(command, shell=True)
+subprocess.run(["zip", "/tmp/out.zip", name], check=True)
```

**Regression Tests**: A name containing a semicolon creates no extra process.

**Acceptance Criteria**: The archive command is an argument list for every input.

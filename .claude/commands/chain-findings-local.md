---
description: "Chain supplied findings into higher-criticality attack chains with an LM Studio snapshot model; evidence-gated uplift and weakest-link fixes; no network probes, exploits, or test execution."
argument-hint: "Optional scope or objective; the findings file (report, SARIF, or scanner JSON) is supplied with --findings"
---

The host invokes the installed snapshot runner from the repository root and chooses the report path:

```bash
python3 ~/.claude/scripts/appsec_api.py \
  --mode chain-findings \
  --provider lmstudio \
  --target '<scope>' \
  --findings "<prior-report-or-sarif-path>" \
  --output "<host-selected-report-path>.md"
```

`<scope>` is this command's argument, passed as data: put it inside single quotes with each single quote in it written as `'\''`, never inside double quotes, and write `''` when there is no argument. The argument is: $ARGUMENTS

Supply the findings to chain with `--findings` (a ThreatLint Markdown report, SARIF, or scanner JSON; maximum 5 MB, redact secrets). Combine several reports into one file first if needed. If LM Studio is unavailable, stop and report the prerequisite; do not install or start services.

The runner injects the canonical chain analyst and ordered skills. Analyze only supplied snapshot evidence; a link the snapshot cannot verify is UNVERIFIED and gets no criticality uplift. Disclose truncation and uninspected services. Do not contact live hosts, run exploits, or execute tests; proposed validation is **NOT RUN**.

Report persistence is host-owned. Return the FC-NNN report and saved Markdown path; the analysis agent must not modify source or export reports.

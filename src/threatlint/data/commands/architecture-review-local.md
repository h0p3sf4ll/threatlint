---
description: "Review a system's security architecture with an LM Studio snapshot model; architecture decision and design-level findings; no network calls, cloud APIs, or test execution."
argument-hint: "Optional system, component, or proposed design; a redacted design document is supplied with --findings"
---

The host invokes the installed snapshot runner from the repository root and chooses the report path:

```bash
python3 ~/.claude/scripts/appsec_api.py \
  --mode architecture-review \
  --provider lmstudio \
  --target '<scope>' \
  --output "<host-selected-report-path>.md"
```

`<scope>` is this command's argument, passed as data: put it inside single quotes with each single quote in it written as `'\''`, never inside double quotes, and write `''` when there is no argument. The argument is: $ARGUMENTS

For an explicitly supplied redacted UTF-8 Markdown or text design document, optionally add `--findings "<design-document-path>"` (maximum 5 MB). If LM Studio is unavailable, stop and report the prerequisite; do not install or start services.

The runner injects the canonical architecture reviewer and ordered skills. Analyze only supplied snapshot evidence; rate a control the snapshot cannot show as Not verifiable, and disclose truncation and uninspected components. Do not contact live systems or execute tests; proposed validation is **NOT RUN**.

Report persistence is host-owned. Return the SA-NNN report and saved Markdown path; the analysis agent must not modify source or export reports.

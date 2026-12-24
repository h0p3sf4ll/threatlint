---
title: "OWASP ABAP Code Scanner"
description: "Scan SAP ABAP code with the OWASP ABAP Code Scanner, review its findings in Threatlint, and tune its ruleset from reviewed evidence."
---

# OWASP ABAP Code Scanner

:::info At a glance
- **What it is:** the [OWASP ABAP Code Scanner](https://owasp.org/abap-code-scanner/) is a free, open-source scanner for SAP ABAP code. It finds injection, path traversal, hard-coded secrets, weak hashing and other issues in exported ABAP source, without connecting to SAP.
- **What Threatlint adds:** SARIF output (the scanner itself writes only Excel), stable IDs, redacted secrets, AI review of each finding, and ruleset tuning with approval and rollback.
- **You need:** Python 3.9+, a copy of the scanner, and your ABAP source exported to files.
:::

## Set up the scanner (once)

```bash
git clone https://github.com/OWASP/abap-code-scanner.git
cd abap-code-scanner
python3 -m pip install -r requirements.txt
```

The scanner's `config.yml` lists which checks run (`checks:`), which file types to read (`file_extensions:`) and folders to skip (`exclude_patterns:`).

## Scan and get SARIF

From the folder where you installed Threatlint:

```bash
threatlint abap scan ./abap-export --scanner ./abap-code-scanner -o abap.sarif
```

This runs the scanner, reads its `abap_security_scan_report.xlsx`, and writes `abap.sarif`. It prints how many findings need review and how many were suppressed by your tuning.

- Already have the Excel report? Convert it: `threatlint abap convert abap_security_scan_report.xlsx --source-root ./abap-export -o abap.sarif`
- Use your own scanner config with `-c config.yml`.
- If the scanner's Python packages are in a different Python, pass `--python /path/to/python`.

`exclude_patterns` from `config.yml` are always honoured. The scanner version we checked reads them but does not apply them, so Threatlint applies them as suppressions.

## Review the findings

- **Workbench:** open **Finding triage → Upload a scan report**, then upload `abap.sarif` or the original `.xlsx`. **Auto-detect** recognizes both.
- **CLI:** `threatlint run fp-review --findings abap.sarif --provider claude` (or any [model provider](../model-providers.md)).

The scanner matches patterns line by line, so many findings need a human-style look at where the data comes from. That is what the review does. Lines matched by the credential and taxpayer-ID checks have their literal values replaced with `[REDACTED]` before anything is shown or sent to a model.

## Tune the ruleset

Tuning uses reviewed false positives that have evidence. "Unverified" decisions never tune anything. There are three levels, narrowest first:

| Level | What it does | Guardrails |
| --- | --- | --- |
| **suppress** | Hides one reviewed line, even if it moves | Expires after 180 days by default |
| **scope** | Hides one check in a folder where its false positives cluster | Only when no true positive was found in that folder |
| **disable** | Removes a check from `config.yml` | Every reviewed finding was a false positive (at least 10); never for Critical checks; needs `--allow-disable` |

```bash
# 1. Plan from your scan and one or more FP-review reports (changes nothing)
threatlint abap tune plan --sarif abap.sarif --report abap-fp-review.md

# 2. Read abap-tuning-plan.md, then apply with the approver's name
threatlint abap tune apply --plan abap-tuning-plan.json --approved-by "Your Name" -c ./abap-code-scanner/config.yml

# 3. Undo exactly what was applied, if needed
threatlint abap tune rollback --applied abap-tuning-plan.applied.json
```

Suppressions live in `threatlint-abap-tuning.json` (change it with `--tuning`). The next `threatlint abap scan --tuning threatlint-abap-tuning.json` marks matching results as suppressed in the SARIF, with the reason, approver and expiry, so code-scanning tools and auditors can still see them.

In the Workbench, **Tune source scanner…** on a reviewed ABAP false positive downloads a ready-made entry for that tuning file.

## Troubleshooting

| You see | Do this |
| --- | --- |
| "is not an OWASP ABAP Code Scanner checkout" | Point `--scanner` at the folder that contains `main.py` and `checks/`. |
| "Install its requirements" | Run `pip install -r requirements.txt` in the scanner folder, using the same Python you pass with `--python`. |
| "… in the XLSX is too large" | A report can hold up to 400,000 rows, each part of the file up to 64 MB, and all cells together up to 128 MB of text. Text that many cells share counts for each of them. Scan the folders of the export separately. |
| "A file path in the report has more than 4096 characters" | Threatlint does not cut a path, because two files could then look the same. Check that the report is the scanner's own. A title is cut to 500 characters, as the matched line is. |
| A finding has no line number | A line number of more than nine digits is left out. |
| A finding shows as `CustomSomething` | It came from a custom check; Threatlint gives it a stable ID from its title. |
| Paths in the SARIF are absolute | Pass `--source-root` with the folder that was scanned. |

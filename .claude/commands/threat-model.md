---
description: "Run an application security threat model. Discovers the repo automatically when no target is given, or focuses on a specified component, path, service, or feature area."
argument-hint: "Optional: component, path, service name, or feature to analyze (leave blank to discover)"
model: claude-opus-5-5
---

Invoke the `appsec-threat-modeler` agent to produce a three-tier AppSec threat model in the Finding Review layout.

## Routing

- If `$ARGUMENTS` is empty or blank: use **discovery mode** — the agent will autonomously inventory the repository, rank candidate components by risk, select the highest-risk scope, and explain that choice before producing the full report.
- If `$ARGUMENTS` names a component, path, service, or feature area: use **focused mode** — pass that as the review target and instruct the agent to inspect the named scope directly. The agent should still read relevant context (callers, middleware, configuration) to build a complete system model.

## Instructions for the Agent

Tell the agent:

1. Produce the complete three-tier report required by the agent's Report Format: the document header (repo name, date, scope), then TIER 1 — EXECUTIVE SUMMARY, TIER 2 — DETAILED FINDINGS and TIER 3 — ENGINEERING ACTION PLAN.
2. Every material claim must be grounded in inspected code or configuration with a file:line reference. No generic checklist findings.
3. Every CONFIRMED or PLAUSIBLE finding must include a **Proposed Fix** (PROPOSED — NOT APPLIED) with codebase-specific before/after code, **Regression Tests** (NOT RUN) and **Acceptance Criteria**. A THEORETICAL finding gives the runtime evidence that would confirm or retire it instead of a fix.
4. End the report with **Suggested Focused Follow-Ups**: three to five ready-to-send prompts that name actual discovered components and ask narrow, high-value security questions about them.
5. Do not modify the workspace.

## Output: Save as PDF

Report persistence is host-owned; the delegated agent must not write files or export reports.

After the agent delivers its report, save the full report as a PDF:

1. **Determine the output directory.**
   - If `$ARGUMENTS` is an existing file path: use its parent directory.
   - If `$ARGUMENTS` is an existing directory path: use that directory.
   - Otherwise (component name, service name, or blank): use the current working directory.

2. **Choose a filename** — prefix with `<repo-name>-<branch>-` where `<repo-name>` is the lowercased basename of the repo root (spaces → hyphens) and `<branch>` is the current branch name (lowercased, `/` → `-`). Derive them with:
   ```
   REPO_NAME=$(basename "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" | tr '[:upper:]' '[:lower:]' | tr ' ' '-')
   BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null | tr '/' '-' | tr '[:upper:]' '[:lower:]')
   BRANCH=${BRANCH:-no-branch}
   ```
   - No target argument: `<repo-name>-<branch>-threat-model-YYYY-MM-DD.pdf`
   - Named target: `<repo-name>-<branch>-threat-model-<sanitized-target>-YYYY-MM-DD.pdf` (lowercase, spaces → hyphens, strip slashes)
   - Use today's date.

3. **Convert to PDF** by running these shell steps:
   ```
   # Write markdown to a temp file
   Write the full report text to /tmp/tm_report_<timestamp>.md

   # Convert using the helper script
   python3 ~/.claude/scripts/md_to_pdf.py /tmp/tm_report_<timestamp>.md <output-dir>/<filename>.pdf

   # Remove the temp file
   rm /tmp/tm_report_<timestamp>.md
   ```

4. **Confirm** the saved path to the user once the file is written.

---
description: "Adversarial scenario generation: produce realistic, detailed attack scenarios from multiple threat actor perspectives. Covers kill chain steps, MITRE ATT&CK techniques, detection gaps, and proof-of-concept descriptions. Saves a PDF report."
argument-hint: "Target component, service, or asset to red-team (leave blank for autonomous highest-risk selection)"
model: claude-opus-5-5
---

Delegate to the `appsec-red-team` agent. Pass `$ARGUMENTS` as the target component, service, or asset; when blank, the agent selects the highest-risk targets itself and explains the choice.

The agent will:
1. Build five distinct, evidence-grounded attack scenarios from different attacker profiles, each with a full kill chain mapped to MITRE ATT&CK technique IDs
2. Give each scenario its exploitation detail, indicators of compromise, defensive gaps, and mitigation
3. Propose purple-team test cases and detection rules; these are proposals **NOT RUN**

After the agent completes, save the report as a PDF. Report persistence is host-owned; the delegated agent must not write files or export reports.

## Output

Filename (prefix with `<repo-name>-<branch>-`):
- No argument: `<repo-name>-<branch>-red-team-YYYY-MM-DD.pdf`
- With target: `<repo-name>-<branch>-red-team-<sanitized-target>-YYYY-MM-DD.pdf`

Directory: current working directory

```bash
REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
REPO_NAME=$(basename "$REPO_ROOT" | tr '[:upper:]' '[:lower:]' | tr ' ' '-')
BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null | tr '/' '-' | tr '[:upper:]' '[:lower:]')
BRANCH=${BRANCH:-no-branch}
TIMESTAMP=$(date +%s)
```

Write the full report text to `/tmp/red_team_${TIMESTAMP}.md`. Then convert and clean up:
```bash
python3 ~/.claude/scripts/md_to_pdf.py /tmp/red_team_${TIMESTAMP}.md ./<filename>.pdf
rm /tmp/red_team_${TIMESTAMP}.md
```

Report the saved path. Do not modify any repository source files.

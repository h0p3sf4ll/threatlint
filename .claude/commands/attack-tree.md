---
description: "Build a formal attack tree for a named asset: maps all attack paths from root goal to leaf conditions, with AND/OR nodes, control effectiveness, and prioritized mitigations. Saves a PDF report."
argument-hint: "Asset to attack-tree: database, payment-service, admin-panel, auth-service, or any named component"
model: claude-opus-5-5
---

Delegate to the `appsec-attack-tree` agent. Pass `$ARGUMENTS` as the asset whose compromise is the root goal.

The agent will:
1. Decompose the root goal into AND/OR attack paths down to leaf conditions, each leaf with `file:line` evidence
2. Mark every defense on a path, enumerate its bypasses, and mark infeasible bypasses BLOCKED
3. Rank the leaf nodes and name the mitigations that cut the most paths

After the agent completes, save the report as a PDF. Report persistence is host-owned; the delegated agent must not write files or export reports.

## Output

Filename: `<repo-name>-<branch>-attack-tree-<sanitized-asset>-YYYY-MM-DD.pdf`
Directory: current working directory

```bash
REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
REPO_NAME=$(basename "$REPO_ROOT" | tr '[:upper:]' '[:lower:]' | tr ' ' '-')
BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null | tr '/' '-' | tr '[:upper:]' '[:lower:]')
BRANCH=${BRANCH:-no-branch}
TIMESTAMP=$(date +%s)
```

Write the full report text to `/tmp/attack_tree_${TIMESTAMP}.md`. Then convert and clean up:
```bash
python3 ~/.claude/scripts/md_to_pdf.py /tmp/attack_tree_${TIMESTAMP}.md ./<filename>.pdf
rm /tmp/attack_tree_${TIMESTAMP}.md
```

Report the saved path. Do not modify any repository source files.

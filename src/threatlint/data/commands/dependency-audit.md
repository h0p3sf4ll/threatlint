---
description: "Software supply chain audit: third-party dependency risk, unpinned versions, dependency confusion, typosquatting, lockfile integrity, and malicious install hooks. Saves a PDF report."
argument-hint: "Optional: specific manifest file or ecosystem to audit (default: all manifests)"
model: claude-opus-5-5
---

Delegate to the `appsec-dependency-auditor` agent. Pass any manifest path or ecosystem name as the scope.

The agent will:
1. Locate all package manifests and verify lockfile presence
2. Check version pinning, dependency confusion risk, typosquatting, install hooks, abandoned packages, and known CVE-affected version ranges
3. Produce a Dependency Inventory table
4. Report findings with package name, manifest location, attack vector, and specific remediation steps

After the agent completes, save the report as a PDF. Report persistence is host-owned; the delegated agent must not write files or export reports.

## Output

Determine the repository root and set a timestamp:
```bash
REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
REPO_NAME=$(basename "$REPO_ROOT" | tr '[:upper:]' '[:lower:]' | tr ' ' '-')
BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null | tr '/' '-' | tr '[:upper:]' '[:lower:]')
BRANCH=${BRANCH:-no-branch}
TIMESTAMP=$(date +%s)
```

Filename:
- No argument: `<repo-name>-<branch>-dependency-audit-YYYY-MM-DD.pdf`
- With path: `<repo-name>-<branch>-dependency-audit-<sanitized>-YYYY-MM-DD.pdf`

Write the full report text to `/tmp/dep_${TIMESTAMP}.md`. Then convert to PDF and remove the temp file:
```bash
python3 ~/.claude/scripts/md_to_pdf.py /tmp/dep_${TIMESTAMP}.md "${REPO_ROOT}/<filename>.pdf"
rm /tmp/dep_${TIMESTAMP}.md
```

Report the saved path. Do not modify any repository source files.

---
description: "OWASP API Security Top 10 (2023) review of REST, GraphQL, or gRPC APIs. Finds broken object-level auth, excessive data exposure, missing rate limits, function-level auth gaps, and more. Saves a PDF report."
argument-hint: "Optional: specific API path, router file, or service to review (default: all APIs discovered)"
model: claude-opus-5-5
---

Delegate to the `appsec-api-security-reviewer` agent. Pass any path or service name as the review scope.

The agent will:
1. Map all API endpoints from router and controller files
2. Review each endpoint against all 10 OWASP API Security categories
3. Produce an API Endpoint Inventory and OWASP API Top 10 Coverage Matrix
4. Report findings with endpoint, handler file location, exploit path, and framework-specific remediation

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
- No argument: `<repo-name>-<branch>-api-security-review-YYYY-MM-DD.pdf`
- With path: `<repo-name>-<branch>-api-security-review-<sanitized>-YYYY-MM-DD.pdf`

Write the full report text to `/tmp/api_${TIMESTAMP}.md`. Then convert to PDF and remove the temp file:
```bash
python3 ~/.claude/scripts/md_to_pdf.py /tmp/api_${TIMESTAMP}.md "${REPO_ROOT}/<filename>.pdf"
rm /tmp/api_${TIMESTAMP}.md
```

Report the saved path. Do not modify any repository source files.

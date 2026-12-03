---
description: "Security audit of all CI/CD pipeline configuration: GitHub Actions, Jenkins, GitLab CI, CircleCI. Finds script injection, unpinned actions, excessive permissions, and fork PR exposure. Saves a PDF report."
argument-hint: "Optional: specific workflow file or CI tool to focus on (default: all pipeline config)"
model: claude-opus-5-5
---

Delegate to the `appsec-cicd-auditor` agent. Pass any file path or tool name argument as the audit scope.

The agent will:
1. Locate all pipeline configuration files (.github/workflows/, Jenkinsfile, .gitlab-ci.yml, .circleci/, azure-pipelines.yml)
2. Check each workflow for script injection, pull_request_target misuse, unpinned actions, excessive permissions, secrets exposure to forks, and self-hosted runner risks
3. Produce a Secret Exposure Map and Action Provenance Audit table
4. Report findings with workflow file, trigger, attack path, and exact YAML fix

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
- No argument: `<repo-name>-<branch>-cicd-audit-YYYY-MM-DD.pdf`
- With path or tool: `<repo-name>-<branch>-cicd-audit-<sanitized>-YYYY-MM-DD.pdf`

Write the full report text to `/tmp/cicd_${TIMESTAMP}.md`. Then convert to PDF and remove the temp file:
```bash
python3 ~/.claude/scripts/md_to_pdf.py /tmp/cicd_${TIMESTAMP}.md "${REPO_ROOT}/<filename>.pdf"
rm /tmp/cicd_${TIMESTAMP}.md
```

Report the saved path. Do not modify any repository source files.

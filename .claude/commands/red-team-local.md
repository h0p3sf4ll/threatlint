---
description: "Red team adversarial scenario generation using a local LM Studio model. No API key required."
argument-hint: "Target component, service, or asset (leave blank for autonomous highest-risk selection)"
---

Generate adversarial attack scenarios using the local LM Studio model.

## Steps

### 1. Verify LM Studio is reachable
```bash
curl -s http://localhost:1234/v1/models
```
If empty or unreachable, stop and tell the user to start the LM Studio local server.

### 2. Run the analysis
```bash
TIMESTAMP=$(date +%s)
python3 ~/.claude/scripts/appsec_api.py \
  --mode red-team \
  --provider lmstudio \
  --target '<scope>' \
  --output /tmp/redteam_local_${TIMESTAMP}.md
```

`<scope>` is this command's argument, passed as data: put it inside single quotes with each single quote in it written as `'\''`, never inside double quotes, and write `''` when there is no argument. The argument is: $ARGUMENTS

### 3. Save output
Filename: `<repo-name>-<branch>-red-team-local-YYYY-MM-DD.pdf` (or with sanitized target)
Directory: current working directory

```bash
REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
REPO_NAME=$(basename "$REPO_ROOT" | tr '[:upper:]' '[:lower:]' | tr ' ' '-')
BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null | tr '/' '-' | tr '[:upper:]' '[:lower:]')
BRANCH=${BRANCH:-no-branch}
python3 ~/.claude/scripts/md_to_pdf.py /tmp/redteam_local_${TIMESTAMP}.md ./${REPO_NAME}-${BRANCH}-'<filename>'.pdf
rm /tmp/redteam_local_${TIMESTAMP}.md
```

`<filename>` is passed as data: put it inside single quotes with each single quote in it written as `'\''`, never inside double quotes.

If `md_to_pdf.py` is not installed, save as `.md` instead by omitting the conversion step.

Report the saved path. Do not modify any repository source files.

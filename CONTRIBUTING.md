# Contributing to ThreatLint

Serious application security should not depend on a multi-million-dollar budget. ThreatLint is MIT-licensed so every team can find the risk, explain the path, and ship the fix. Security developers keep it that way: we welcome contributors, and we want regular contributors to become core maintainers.

## Ways to help

- **Integrations, all of them.** ThreatLint started with Semgrep and ServiceNow because that is where the first need was; the goal is every tool a security team relies on. Today that includes GitHub, GitLab, Azure DevOps and Bitbucket (source control and work items), Jira and ServiceNow (tracking), Semgrep, Trivy, MobSF, SonarQube, CodeSonar, Datadog SAIST, the OWASP ABAP Code Scanner, DefectDojo, Invicti and any SARIF producer (findings), GitHub Actions, GitLab CI/CD, Azure Pipelines, Bitbucket Pipelines and Jenkins (CI), Claude, Bedrock, OpenAI, Google Gemini, Copilot, Codex and local LM Studio models (analysis), plus MCP and Microsoft Teams. Add the next scanner, tracker, source-control platform, CI system or model provider, or deepen an existing one. Integrations live in `web/lib` and `src/threatlint`.
- **Specialist agents and skills.** Turn your review expertise into an agent or skill any team can run. Agents live in `src/threatlint/data/agents` and skills in `src/threatlint/data/skills`; see [docs/agents.md](docs/agents.md) for what each one owns.
- **Detections and advisories.** Add vendor-verified advisories to the `*-Shell` catalog (`src/threatlint/detect_xshell`) and detection rules for the scanners ThreatLint supports. Cite the vendor source for every version range.
- **Workbench.** Improve the web and desktop Workbench (`web/`).
- **Docs, tests and evidence.** Write guides that help someone act, add tests, and keep every claim backed by evidence.

New here? Start with an issue labelled [good first issue](https://github.com/h0p3sf4ll/threatlint/labels/good%20first%20issue) or [help wanted](https://github.com/h0p3sf4ll/threatlint/labels/help%20wanted).

## Get set up

```bash
git clone https://github.com/h0p3sf4ll/threatlint.git
cd threatlint
git config core.hooksPath .githooks
python3 -m pip install -e '.[dev]'
npm --prefix web ci
```

Run the checks that match your change (details in [docs/development.md](docs/development.md)):

```bash
python3 -m pytest -q                # Python package and agents
npm --prefix web test               # Workbench
npm --prefix web run docs:mcp:check # MCP tool reference
```

Code is formatted by tools, and CI fails on a file they would change or on a new lint violation:

```bash
python3 -m ruff format . && python3 -m ruff check .   # Python
npm --prefix web run format && npm --prefix web run lint   # JavaScript
```

A commit that only reformats code is listed in `.git-blame-ignore-revs` and is proven to leave every file
the same program with `python3 scripts/format_proof.py --base <commit>` and
`node web/scripts/format-proof.cjs --base <commit>`.

## Pull requests

- Keep each pull request focused on one change, with tests for new behaviour.
- Update the docs your change affects. If you change an MCP tool, run `npm --prefix web run docs:mcp` and commit `docs/mcp-tools.md`.
- Never commit credentials, private reports, customer data or organization-specific settings. The repository hooks and CI check for organization references.
- Agents stay analysis-only and evidence-grounded: label assumptions and unknowns, and never claim a test ran when it did not.
- By contributing, you agree your work is licensed under the [MIT License](LICENSE).

## Report a vulnerability

Please do not open a public issue for a security problem in ThreatLint. Email [amelio@threatlint.dev](mailto:amelio@threatlint.dev) with the details and we will respond privately.

## Questions

Open an issue with the `question` label, or email [amelio@threatlint.dev](mailto:amelio@threatlint.dev).

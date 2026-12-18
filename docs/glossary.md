---
title: Glossary
description: Plain-language definitions of the security, scanning and AI terms used across the Threatlint docs.
---

# Glossary

Short, plain explanations of terms used in these docs. If a page uses a word you do not know, it is probably here.

## Security basics

**Vulnerability**: a weakness in software that an attacker could use, for example code that lets someone read other users' data.

**Finding**: one item a scanner or reviewer reports, such as "possible SQL injection in `search.py` line 42". A finding is a claim to check, not proof.

**True positive**: a finding that is a real problem.

**False positive (FP)**: a finding that looks like a problem but is not, for example a "hard-coded password" that is actually a test placeholder.

**Unverified**: Threatlint could not prove a finding either way, so it treats it as a possible problem and says what evidence is missing.

**Severity**: how bad a finding would be if real, usually Critical, High, Medium, Low or Info.

**CWE**: Common Weakness Enumeration, a public catalogue of weakness types. `CWE-89` is SQL injection. Findings often include a CWE so you can look it up.

**OWASP**: the Open Worldwide Application Security Project, a non-profit that publishes widely used security guidance (such as the OWASP Top 10) and open-source tools.

**Threat model**: a structured look at a system's design to find where it could be attacked, what an attacker could gain, and which protections are missing.

**Attack path / attack chain**: several findings that together let an attacker do something none of them allows alone.

**Remediation**: the fix for a finding.

## Scanning

**Scanner**: a tool that reads code (or a running application) and reports possible vulnerabilities automatically.

**SAST**: Static Application Security Testing. Scanners that read source code without running it. Semgrep, SonarQube, CodeSonar, Datadog SAIST, MobSF (mobsfscan) and the OWASP ABAP Code Scanner are SAST tools.

**SCA**: Software Composition Analysis. Checking the open-source libraries your project uses for known vulnerabilities. Trivy does this.

**DAST**: Dynamic Application Security Testing. Testing a running application from the outside, the way an attacker would. Invicti is a DAST tool.

**Secrets scanning**: looking for passwords, API keys and tokens written into code or configuration.

**IaC**: Infrastructure as Code, such as Terraform or Kubernetes files that describe servers and networks. Scanners can find risky settings in them.

**Deterministic**: gives the same answer every time for the same input. Scanners are deterministic, which makes them reliable and auditable, but also literal.

**Non-deterministic**: may phrase or reason differently each time. AI models are non-deterministic. Threatlint uses scanners for *what* was found and AI for *what it means*, and makes the AI cite the code it relied on. Threatlint can also scan code non-deterministically: [`threatlint code-scan`](code-scanning.md) has a model look for vulnerabilities that rules miss, and adds the findings whose quoted code checks out to your existing scanners' results.

**Rule / check**: one pattern a scanner looks for, such as "SQL built by joining strings". Each has an ID, such as `python.lang.security.audit.formatted-sql-query` or `CheckSQLInjection`.

**Ruleset / profile / policy**: the set of rules a scanner runs. SonarQube calls it a quality profile; Semgrep calls it a policy; MobSF reads a `.mobsf` file.

**Tuning**: adjusting a ruleset so it stops raising a proven false positive, for example by excluding a test folder or disabling a rule that never finds real problems in your code. Threatlint proposes tuning from reviewed evidence, shows it to you first, records who approved it, and can roll it back.

**Suppression / exception**: telling a scanner to hide one specific finding, usually with a reason and an expiry date.

**Coverage**: what a scan actually examined. "Partial coverage" means some scanners, files or checks did not run.

**Baseline**: Threatlint's built-in checks, which run with no extra tools installed.

**Engine**: one scanner inside Threatlint's security scanner (baseline, Semgrep, Trivy, MobSF).

**SARIF**: Static Analysis Results Interchange Format, a standard JSON file format many scanners use to export findings. If a tool can export SARIF, Threatlint can import it.

**Fingerprint**: a short code that identifies a finding even if its line number changes, so the same issue is not counted twice.

## Code and tools

**Repository (repo)**: a project's folder of code, usually stored in GitHub, GitLab, Azure DevOps or Bitbucket.

**Branch**: a separate line of work in a repository, such as `main` or `feature/login`.

**Commit**: a saved snapshot of the code at one moment, with an ID like `a1b2c3d`.

**Pull request (PR)**: a proposed set of changes waiting for review before it is merged.

**CI/CD**: Continuous Integration / Continuous Delivery. Automated pipelines (GitHub Actions, GitLab CI/CD, Azure Pipelines, Bitbucket Pipelines, Jenkins) that build and check code on every change.

**Terminal / command line / shell**: a window where you type commands instead of clicking. On macOS it is **Terminal**; on Windows, **PowerShell**.

**CLI**: Command-Line Interface, a program you use from the terminal. `threatlint` is Threatlint's CLI.

**Environment variable**: a named setting your terminal passes to programs, such as `GEMINI_API_KEY`. Set one for the current terminal with `export NAME=value` (macOS/Linux) or `$env:NAME="value"` (Windows PowerShell).

**Virtual environment (venv)**: a private folder of Python packages for one project, so installing Threatlint does not change anything else on your computer.

**MCP**: Model Context Protocol, a standard way for AI assistants such as Claude or Copilot to use tools. Threatlint can run as an MCP server.

## AI models

**Model / LLM**: the AI that reads code and writes reviews, such as Claude, GPT or Gemini.

**Model provider**: the company or app that runs the model: Anthropic, OpenAI, Google (Gemini), Amazon Bedrock, GitHub Copilot, Codex, or LM Studio on your own computer.

**API key**: a secret string that lets a program use your account with a provider. Treat it like a password.

**Agent / specialist**: an AI reviewer with a focused job, such as the authentication reviewer or the findings triage agent. Threatlint has 25.

**Token (AI)**: a unit of text a model reads or writes, roughly three quarters of a word. Providers usually bill by tokens.

**Token (access)**: a password-like string that lets Threatlint read a repository or post to a tool. Different from AI tokens.

## Threatlint terms

**Workbench**: Threatlint's main screen, in the web app or the desktop app.

**Workspace**: one opened repository in the Workbench.

**Finding Review / FP review**: a report in which the triage agent decides, for each finding, whether it is a true or false positive, with evidence.

**Report**: a saved review in **Findings**, downloadable as Markdown or PDF.

**One pager**: a one-page PDF summary of a single finding, or of a whole Threat Model, Architecture Review or specialist security review, for sharing with people who will not read the full report.

**AVIT**: a vulnerability record in ServiceNow that Threatlint can review and update.

**Profile**: your saved settings and history. The web app has personal and company profiles; the desktop app has its own.

**Organization sign-in**: the desktop app's optional sign-in with your web account. It opens your organization's members, roles and report library on the desktop; your settings and reports stay on your computer.

**\*-Shell**: Threatlint's name for families of remote-code-execution vulnerabilities such as Log4Shell (`*-4Shell`) and React2Shell or PHP2Shell (`*-2Shell`).

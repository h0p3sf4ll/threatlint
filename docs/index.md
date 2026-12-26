---
slug: /
title: Introduction
description: Get started with Threatlint and find guides for scanning, reviewing, and managing application security findings.
---

# Threatlint documentation

Threatlint brings all of your security scanners and their findings under one roof. It runs and imports scanners such as Semgrep, SonarQube, Trivy, MobSF, CodeSonar, Datadog SAIST and the OWASP ABAP Code Scanner. It then uses an AI model to read the code behind each finding, merge duplicates, and separate the real problems from the noise. You get a short list of findings that matter, each with evidence and a proposed fix. Nothing changes in your code or your tools without your approval.

Threatlint can also scan code non-deterministically. A model reads your source for flaws that rules do not describe, such as missing authorization or multi-step data flows, and Threatlint adds the findings it can verify against the code to your existing scanners' results. See [Scan code with a model](code-scanning.md).

Use the [web app](https://app.threatlint.dev) with a personal or company profile, or sign in to the desktop app with GitHub.

## New here? Start with one of these

| If you are… | Read |
| --- | --- |
| New to Threatlint or to security tools | [Start here (guided setup)](start-here.md): every step, with what success looks like |
| Comfortable with the basics and want a first run | [Quickstart](learning.md) |
| Installing on your own computer or in a terminal | [Install Threatlint](setup.md) |
| Unsure what a word means | [Glossary](glossary.md) |

Scans need no AI model. Add a [model provider](model-providers.md) when you want AI reviews, threat models and finding triage.

## Common tasks

| I want to… | Guide |
| --- | --- |
| Connect a repository and find my way around | [Use the Workbench](workbench.md) |
| Scan code and review suggested fixes | [Run a security scan](security-scanner.md) |
| Add model-driven findings to my existing scanners | [Scan code with a model](code-scanning.md) |
| Scan an Android or iOS app | [Scan mobile apps with MobSF](mobsf.md) |
| Check for Log4Shell, React2Shell and similar | [Scan for *-Shell exposures](detect-xshell.md) |
| Produce an SBOM or an AI bill of materials (AIBOM) | [Collect SBOMs and AIBOMs](bom.md) |
| Review results from another scanner | [Reports: supported uploads](reports.md#supported-uploaded-reports) |
| Stop a scanner raising the same false positive | [SonarQube](integrations/sonarqube.md#tune-rules), [Semgrep](semgrep-policies.md), [MobSF](mobsf.md#tune-the-ruleset), [OWASP ABAP](integrations/owasp-abap.md#tune-the-ruleset) |
| Review a design alongside its code | [Create a threat model](threat-modeling.md) |
| Record decisions and track risk | [Review findings](finding-intelligence.md) |
| Download or share a report | [Reports](reports.md) |
| Pull in or create tickets | [Manage connections and tickets](integrations.md) |
| Run checks on every pull request | [CI templates](ci-templates.md) |
| Use Threatlint from an AI assistant or script | [MCP and headless workflows](mcp.md) |
| Call the Workbench from your own program | [HTTP API reference](http-api.md) and [WebSocket actions](websocket.md) |
| Try an endpoint or an MCP tool in the browser | [API explorer](http-api.md#api-explorer) |

## Explore further

**Integrations** covers source providers, scanners, trackers and collaboration tools. **Automation** covers editors, CI and batch reviews. **Reference** covers specialists, the MCP tool list, the HTTP API, advanced scanners and self-hosting.

To find something, choose **Search docs** at the top of [this site](https://threatlint.dev/docs/) or press `/`. It searches every page, including tool names, settings and error codes.

If a step fails, start with [Troubleshooting](troubleshooting.md). Before treating an empty result as good news, check which scanners actually ran.

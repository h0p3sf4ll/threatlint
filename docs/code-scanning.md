---
title: Scan code with a model
description: Add non-deterministic, model-driven findings to the deterministic scanners you already run.
---

:::info At a glance
- **What it's for:** Have a model read your source, report vulnerabilities that rule-based scanners miss, and add those findings to the scanner results you already have.
- **Who it's for:** Teams that already run Semgrep, SonarQube, Trivy, MobSF or Threatlint's [security scanner](security-scanner.md) and want a second, different kind of coverage.
- **Before you start:** A configured [model provider](model-providers.md) and permission to send the repository's source to it.
:::

Threatlint can scan code non-deterministically. `threatlint code-scan` asks a model to read the repository with Threatlint's read-only inspection tools and report the vulnerabilities it finds. Threatlint checks each reported location against the source and adds the findings that hold up to your existing scanners' results, as JSON or SARIF.

It works better with a model that engages fully with security analysis of real code. Use Anthropic's Cyber Verification Program (CVP), OpenAI's Daybreak, or an ablated local model; see [Model access](#model-access).

## Deterministic and non-deterministic scanning

| | Deterministic scanners (baseline, Semgrep, Trivy, MobSF, SonarQube) | `threatlint code-scan` |
| --- | --- | --- |
| How it finds issues | Rules, patterns and vulnerability databases | A model reads the code and follows data across files |
| Same code, same result? | Yes | No: each run can report different findings, lines and severities |
| Strong at | Known patterns, known CVEs, secrets, repeatable policy gates | Missing authorization, business-logic flaws, multi-step data flows, flaws no rule describes |
| Weak at | Anything no rule describes | Repeatability and completeness: it can miss on the next run what it found on this one |
| Use as a gate | Yes, adopted deliberately | Warn first; treat its findings as review input |

The two kinds of scanning add to each other. Keep your deterministic scanners for repeatable coverage, and add model-driven scanning for what rules do not describe. Model-driven scanning does not replace them.

## Run a code scan

From the repository you want to scan:

```bash
threatlint code-scan --provider claude-code
threatlint code-scan src/api src/auth --provider claude --focus "authorization, SSRF"
threatlint code-scan --provider lmstudio --model YOUR_LOCAL_MODEL --passes 3
```

The provider flags are the same as for `threatlint run` (`--provider`, `--model`, `--api-key`, `--base-url`, `--bedrock-region`, `--foundry-resource` and `--daybreak-blue`); see [Choose a model provider](model-providers.md). Paths are relative to `--repo` (the current directory by default) and narrow the scan. Without paths the whole repository is scanned.

The model's progress streams to the terminal. The result is written to `threatlint-code-scan.json` in the current directory, or to the file you name with `--output`. Add `--sarif FILE` for SARIF 2.1.0 as well.

| Exit code | Meaning |
| --- | --- |
| `0` | At least one pass returned a usable result (the result's engine card says `completed` or `partial`) |
| `1` | No pass returned a usable result, an input was refused, or a model finding met `--fail-on` |

## Add the findings to your existing scanners

### Threatlint's security scanner

Merge a code scan into a [security scanner](security-scanner.md) result to see both kinds of findings, and their coverage, in one file:

```bash
threatlint security-scanner scan --repo . --engine semgrep --engine trivy > ../scan.json
threatlint code-scan --repo . --provider claude-code --merge ../scan.json --output ../combined.json
```

Write the scanner JSON outside the repository, so it is not part of the next snapshot.

The merged result keeps every deterministic finding and engine card, and adds an `ai-code-scan` card. Each model finding lists in `corroboratedBy` the other engines that reported the same CWE within three lines. The card's `novel` count is the number of model findings that no other engine reported. A merge refuses a scan of another commit. When the file contents differ, `contentMatch` is `false` and a coverage limitation says so. Merging again replaces the earlier code scan.

### SARIF consumers such as GitHub code scanning

```bash
threatlint code-scan --provider claude --sarif threatlint-ai.sarif --output threatlint-ai.json
```

Upload the SARIF with its own category, next to the SARIF your other tools produce:

```yaml
- run: threatlint code-scan --provider claude --sarif threatlint-ai.sarif --output threatlint-ai.json
  env:
    ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
- uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
  with:
    sarif_file: threatlint-ai.sarif
    category: threatlint-ai-code-scan
```

Each engine in the result becomes its own SARIF run. Model results carry `deterministic: false`, their pass agreement and the model's own confidence in their properties, plus a stable `threatlintFingerprint/v1`.

## Why results vary, and how to use that

Every pass is an independent model run over the same snapshot. `--passes N` runs up to five. Reports of the same flaw (same file and CWE, within three lines) become one finding, with `agreement` recording how many passes reported it, for example `{"passes": 2, "of": 3}`. More passes find more, and cost more.

Agreement helps you decide what to look at first. It is not proof: passes of one model can repeat one mistake.

`--fail-on` defaults to `none`. Leave it there until you know how a model behaves on your code. A gate that depends on a model run can pass one day and fail the next on unchanged code.

The engine card records the provider, the model and a `promptDigest`, so you can tell which configuration produced a result.

## What Threatlint checks

- **The file exists in the scan.** Each reported file must be in the bounded snapshot the security scanner also uses (supported text files up to 1 MB, at most 10,000 files and 100 MB) and inside the paths you asked for. Anything else is rejected as `outsideScope`.
- **The quoted code exists.** Each finding must quote code from its file. The finding moves to the quoted line nearest the line the model gave. A quote that is not in the file rejects the finding as `quoteNotFound`. Entries that are not findings are rejected as `invalid`.
- **Secrets stay redacted.** Snippets and text pass through the guard's secret patterns, and secret findings show no snippet.
- **Labels stay honest.** Every finding is `MODEL_REPORTED`, with `deterministic: false`. `modelConfidence` keeps the model's own `CONFIRMED`, `PLAUSIBLE` or `THEORETICAL` label.

Rejections are counted on the engine card, never listed as findings.

Threatlint does not check exploitability, runtime reachability or completeness. A quote match proves only that the code exists. No findings means the model reported nothing it could quote. It is not a security approval.

## Model access

Code scanning works better when the model engages fully with security analysis of real code. General-purpose models sometimes decline, hedge or stop early when they are asked to find vulnerabilities, and that refusal can look like a clean scan. Threatlint reports a pass with no findings block as failed, not clean, but it cannot recover findings that a model held back.

Results improve with one of these:

- **Anthropic's Cyber Verification Program (CVP).** Verified security organizations and researchers get Claude with reduced real-time cyber safeguards for defensive, dual-use work. See [real-time cyber safeguards on Claude](https://support.claude.com/articles/14604842-real-time-cyber-safeguards-on-claude) for the program and how to apply. Then scan with the approved account, for example `--provider claude` with its API key, or `--provider claude-code` signed in to it.
- **OpenAI's Daybreak.** With approved Daybreak Blue access, use `--provider daybreak`, `--provider daybreak-bedrock`, or `--provider codex --daybreak-blue`. See [Daybreak Blue](model-providers.md#daybreak-blue).
- **An ablated local model.** An open-weight model whose refusal behaviour has been ablated ("abliterated"), served by LM Studio or another OpenAI-compatible server: `--provider lmstudio --model YOUR_MODEL`. The source never leaves your machine. Ablation can reduce a model's accuracy and removes other safety behaviour along with refusals. Choose a capable base model, keep it local, and review its findings like any other.

Installing Threatlint or choosing a provider does not grant CVP or Daybreak access; each program approves its own applicants. Stay within each provider's usage policies. The code scanner is analysis-only: it asks for defensive findings and fixes, not exploits.

## Limits

- Results vary between runs, and one run is not complete coverage.
- Each pass is a full agentic review, so cost and time grow with repository size and the number of passes. Use paths and `--focus` to narrow a scan.
- The source and inspected evidence go to the provider you select. A local model keeps them on your machine.
- `code-scan` is a CLI command. The Workbench security scanner does not run it yet.

**Next:** [Run a security scan](security-scanner.md) for deterministic coverage, or [triage findings](finding-intelligence.md) once you have both.

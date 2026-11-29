---
title: "Datadog SAIST"
description: "Import Datadog's open-source AI-native SAST results and adjudicate them alongside rule-based scanners."
---

# Datadog SAIST integration

:::info At a glance
- **What it's for:** Import results from Datadog's open-source AI-native SAST and have them reviewed alongside rule-based scanners.
- **Who it's for:** Teams trying Datadog SAIST.
- **Before you start:** SAIST's SARIF output.
:::

**Integration type: scanning tool (file import).** [Datadog SAIST](https://github.com/DataDog/datadog-saist) is
Datadog's open-source, AI-native static analyzer. It uses a detection model and a validation model to reason about
data flow, and writes its results as SARIF. Threatlint imports those results into the same review queue as your
rule-based scanners.

## Run SAIST and import the results

```bash
./bin/datadog-saist --directory ./service --output saist.sarif \
  --detection-model <model> --validation-model <model>
```

Then upload `saist.sarif` in **Findings → Import scan report**. **Auto-detect** recognizes the file, or you can
choose **Datadog SAIST (SARIF)**. From the CLI:

```bash
threatlint run fp-review --findings saist.sarif --provider gemini
```

Threatlint keeps the rule, message, file and line, CWE, severity and any data-flow path SAIST reports. The data
flow is shown as `file:line → file:line` so reviewers can follow it.

## SAIST's AI opinion is evidence, not a verdict

SAIST already runs a validation model. Any confidence, verdict or validation value in its SARIF is kept as
**scanner metadata** and labelled as the scanner's opinion. The Threatlint reviewer decides each finding from the
source. When SAIST and your rule-based scanners report the same issue, the review consolidates them into one
finding.

## Record a false positive

Choose **Tune source scanner…** on a reviewed false positive. Threatlint prepares a 90-day exception record
scoped to that rule, file and line, and saves it with the report. Nothing changes in Datadog. Suppress the
matching finding in Datadog Code Security or in your SAIST configuration.

## Limits

- Threatlint reads SAIST's SARIF output. It does not run SAIST or call Datadog APIs.
- SAIST sends code to the models you configure for it. That is separate from the model Threatlint uses for review.

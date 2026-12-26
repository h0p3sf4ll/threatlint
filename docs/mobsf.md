---
title: Scan mobile apps with MobSF
description: Threatlint runs MobSF's source scanner automatically when a repository is an Android or iOS app, and lets you tune its ruleset from reviewed findings.
---

# Scan mobile apps with MobSF

:::info At a glance
- **What it is:** [MobSF](https://github.com/MobSF/mobsfscan)'s source scanner (`mobsfscan`) checks Android (Java, Kotlin) and iOS (Swift, Objective-C) code for mobile-specific problems: insecure storage, weak cryptography, unsafe WebViews, sensitive logging and more.
- **When it runs:** only when Threatlint detects that the repository is a mobile app. On other repositories its card says **not applicable** and why.
- **You need:** `pip install mobsfscan` on the machine that runs the scan (the desktop, or the web profile's runtime).
- **Safe by default:** it only reads code, and a `.mobsf` file inside the scanned repository is never trusted.
:::

## How Threatlint decides a repository is a mobile app

| Platform | Needs a project file | And source files |
| --- | --- | --- |
| Android | `AndroidManifest.xml`, or a Gradle build that applies `com.android.application` or `com.android.library` | `.java` or `.kt` |
| iOS | An Xcode project (`project.pbxproj`), `Info.plist` or `Podfile` | `.swift`, `.m` or `.mm` |

React Native, Flutter and Capacitor apps qualify through their `android/` and `ios/` folders. If only one half is present, for example a manifest with no Kotlin or Java code, the card explains what is missing.

## Install mobsfscan

```bash
python3 -m pip install mobsfscan
mobsfscan --version
```

On Windows use `py -3 -m pip install mobsfscan`. Restart Threatlint afterwards so it can find the new command.

## Run it

**Workbench:** open the app's repository, choose **Scan my code**, and keep **MobSF · Android and iOS apps** ticked (it is on by default). The MobSF card shows the platforms found, the scanner version, and how many reviewed exceptions were applied.

**CLI:**

```bash
threatlint security-scanner scan --repo /path/to/your-app --engine mobsf
```

**GitHub Actions:** the [Security scanner workflow](github-actions.md) installs mobsfscan and runs it only when the repository is a mobile app.

To review a full MobSF server report instead (for example from an APK analysis), upload its JSON or PDF in **Finding triage**. See [Reports](reports.md#supported-uploaded-reports).

## Tune the ruleset

MobSF's rules are written for many apps, so some will be noisy for yours. Threatlint offers three levels of tuning, narrowest first. Each needs a reviewed false positive with evidence; an "unverified" decision never tunes anything.

| Level | What it does | Where |
| --- | --- | --- |
| One finding | Skips one rule in one file while that file stays exactly as reviewed (90 days) | Workbench: **Tune source scanner…** on the reviewed finding |
| One test or sample folder | Skips a non-shipping folder (tests, samples, mocks, fixtures, generated code) for MobSF | `threatlint mobsf ruleset` |
| One rule everywhere | Turns a rule off when every reviewed finding of it was a false positive (at least 10). Never for high-severity rules | `threatlint mobsf ruleset` with `--allow-ignore-rule` |

Threatlint keeps its MobSF ruleset at `~/.threatlint/mobsf-ruleset.json` (or the path in `THREATLINT_MOBSF_RULESET`) and passes it to mobsfscan on every scan.

```bash
# 1. Scan and save the results
threatlint security-scanner scan --repo ./my-app --engine mobsf > scan.json

# 2. After an FP review of those findings, plan the tuning (changes nothing)
threatlint mobsf ruleset plan --scan scan.json --report my-app-fp-review.md

# 3. Read mobsf-ruleset-plan.md, then apply it with the approver's name
threatlint mobsf ruleset apply --plan mobsf-ruleset-plan.json --approved-by "Your Name"

# Undo it if needed
threatlint mobsf ruleset rollback --applied mobsf-ruleset-plan.applied.json

# See what mobsfscan will receive
threatlint mobsf ruleset show
```

Single false positives in shipping code are listed in the plan as **inline** items. A developer can add `// mobsf-ignore: RULE_ID` on that line; Threatlint never edits your source.

## Troubleshooting

| You see | Do this |
| --- | --- |
| MobSF card says **not applicable** | The repository is not detected as a mobile app. The card names what is missing. |
| MobSF card says **unavailable** | Install mobsfscan (above), then restart Threatlint. |
| MobSF card says **failed** | Run `mobsfscan --version` in a terminal. If that works, try the CLI scan to see the error. |
| A finding keeps coming back after **Tune source scanner** | The file changed since review, so the exception no longer applies. Review the new version. |

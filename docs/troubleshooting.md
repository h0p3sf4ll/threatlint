---
title: Troubleshooting
description: Resolve common repository, sign-in, model, scanner, and report problems.
---

# Troubleshooting

:::info At a glance
- **What it's for:** Fixes for the most common problems, organized by what you see.
- **Who it's for:** Anyone whose step did not work.
- **Before you start:** The exact error message, and which profile, repository and provider you selected.
:::

Start with the job's status and error message. Check which profile, repository, and provider were selected before retrying an action.

## I cannot select a repository

On the desktop, select a local folder containing the repository. On the web, connect a source provider and check out a repository into the hosted workspace; the browser cannot open a folder on your laptop.

For private repositories, confirm that the saved source connection has access to the intended organization and repository. See [Use the Workbench](workbench.md#source-code-managers).

## Company sign-in fails, or my settings look different

Confirm the intended organization, provider identity, and signed-in profile in the top bar. Your personal, company, and desktop profiles have separate settings. Company access requires an invitation from an administrator; a matching email domain does not enroll you automatically.

See [Profiles and saved settings](profiles.md). Do not create a second provider identity to recover settings from the first.

If you were invited but cannot open the organization:

- "This invitation is no longer valid" means the link was used, revoked or expired (after 7 days). Ask your administrator to send a new one.
- "An administrator of this organization needs to confirm this account" means the email of the account you signed in with is not the invited address, is missing, or is not verified, or the invitation is for the Administrator role. Ask an administrator to approve it under **Pending invitations**.
- If the invitation email did not arrive, check your spam folder, then ask the administrator to choose **Resend**.

If the desktop app cannot open your organization (**Settings → General → Organization**):

- "Organization sign-in is not available for this Threatlint yet" means the Threatlint it signs in to has no desktop sign-in configured, or its address (`THREATLINT_GATEWAY_URL`, or `gatewayUrl` in `org.json`) is not a valid `https://` origin. Local scans and reports keep working. Administrators: see [Desktop app sign-in](web-app.md#desktop-app-sign-in).
- "Your browser could not be opened" means the app could not start your default browser. Check that one is set, then try again.
- "This sign-in response is not the one Threatlint is waiting for" in the browser means the browser returned a sign-in that Threatlint did not start, such as one from an older tab. Return to Threatlint and sign in again.
- If the browser cannot connect to `127.0.0.1` after you sign in, that sign-in was cancelled, took more than 5 minutes, or a newer one replaced it. Sign in again from Threatlint.
- "That account isn’t a member of this organization" means the account you signed in with is not a member. Sign in with the account your administrator added, or accept your invitation on the web first.
- "Your organization sign-in has ended" or "could not be read on this computer" means the saved sign-in can no longer be renewed or decrypted. Sign in again.
- "Threatlint on the web could not be reached" means the app is offline or the gateway is down. The Report library shows the reports saved on this computer until it is back.

## A model review cannot start

Check the selected provider, model identifier, credentials, and any required region. Source-provider login and model-provider login can be separate steps. For a CLI-backed provider, confirm its executable is available to the app and its own authentication is complete.

You can still run supported source scans without a model. See [Model providers](model-providers.md).

## Semgrep is unavailable on the desktop

Install Semgrep using the supported setup, confirm `semgrep --version` works, then restart Threatlint so it receives the updated PATH. See [Semgrep on Windows desktop](security-scanner.md#semgrep-on-windows-desktop).

Semgrep Community Edition source scans do not require a Semgrep login. If one engine completes while the overall job is **partial**, inspect the coverage summary for unavailable or unsupported engines. Partial coverage does not mean every configured scanner ran.

## The desktop app will not open

The installers are not yet signed, so the first launch needs one confirmation. On macOS, open **System Settings → Privacy & Security** and choose **Open Anyway**; if macOS says the app is damaged, run `xattr -dr com.apple.quarantine /Applications/Threatlint.app`. On Windows, choose **More info → Run anyway**. On Linux, make the AppImage executable and install FUSE 2 if asked. Full steps are in [Install the desktop app](setup.md#install-the-desktop-app).

## I have never used a terminal

Use the web app or desktop app; neither needs one. If a guide asks you to run a command, the [guided setup](start-here.md#step-2c-install-the-command-line-cli) shows how to open a terminal and what each install step should print.

## `threatlint: command not found`

The virtual environment is not active in this terminal. Run `cd threatlint`, then `source .venv/bin/activate` (macOS/Linux) or `.\.venv\Scripts\Activate.ps1` (Windows), and try again. See [Install Threatlint](setup.md).

## The MobSF card says not applicable or unavailable

**Not applicable** means the repository is not detected as an Android or iOS app; the card says which file is missing. **Unavailable** means mobsfscan is not installed: run `python3 -m pip install mobsfscan`, then restart Threatlint. See [Scan mobile apps with MobSF](mobsf.md).

## The OWASP ABAP scan fails

Point `--scanner` at the folder that contains the scanner's `main.py`, and install its requirements into the Python you use (`--python`). See [OWASP ABAP Code Scanner](integrations/owasp-abap.md#troubleshooting).

## Gemini says the key is missing

Set `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) to a Google AI Studio key in the terminal or environment Threatlint starts from, or paste the key in **Settings → Model provider**. See [Model providers](model-providers.md).

## A scan returned no findings

Check the selected repository, revision, rules, file scope, and engine status. An empty or partial result is not proof that the code is secure. Read [Scan source code](security-scanner.md) and record any coverage limits with the report.

## A report has no PDF download

Some paths save Markdown first or require an explicit conversion step. Open the saved report and follow [Convert an existing report](reports.md#convert-an-existing-report). Keep the original report if conversion fails.

## A tracker update failed or has an uncertain result

Check the destination connection and provider status before retrying. If ticket creation is uncertain, look for its Threatlint reference in the provider and import the existing ticket. See [Manage connections and tickets](integrations.md#recover-an-uncertain-ticket-creation).

## Saved state cannot be read

Keep the original files and error message. Do not delete a profile to clear a read error. Ask your administrator to recover a trusted backup or investigate the state directory. For self-hosted deployments, use the [self-hosting reference](web-app.md).

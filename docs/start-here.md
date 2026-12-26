---
title: Start here (guided setup)
description: A step-by-step setup for anyone new to Threatlint or to security tools. No prior experience with terminals, scanners or AI models is needed.
---

# Start here: a guided setup

This guide takes you from nothing to your first security results, one step at a time. It assumes you have never used Threatlint, a security scanner or a terminal before. Each step says what you will see when it worked, and what to do when it did not.

:::tip What you will have at the end
A scan of one repository, a finding you can explain, and (optionally) an AI review of that finding. Plan for about 15 minutes with the web app, or 30 minutes for the desktop app.
:::

## What Threatlint does, in one minute

Security **scanners** read your code and flag patterns that are often vulnerabilities, such as a password written into the code. Scanners are fast and consistent, but they cannot tell whether a flagged line is actually dangerous in your application, so they raise many **false positives** (alerts that turn out not to be problems).

Threatlint brings the results from all your scanners into one place, then uses an AI model to read the code behind each finding and decide which ones are real. You get a short list of the findings that matter, each with its evidence and a proposed fix. Nothing in your code or your tools changes unless you approve it.

New words on this page are explained in the [glossary](glossary.md).

## Step 1: Choose how you will use Threatlint

| If you… | Use | You need to install |
| --- | --- | --- |
| Want the quickest start, or your company gave you a link | **Web app** | Nothing |
| Want to scan folders on your own computer | **Desktop app** | The Threatlint desktop app |
| Are comfortable typing commands, or want automation | **Command line (CLI)** | Python, then Threatlint |

If you are unsure, start with the web app. You can add the others later; they do the same reviews.

## Step 2a: Open the web app (no installation)

1. Go to [app.threatlint.dev](https://app.threatlint.dev), or the link your company gave you.
2. Choose **Log in** and sign in with one of the offered accounts (for example GitHub).
3. If you belong to a company workspace, pick it from the organization menu at the top. Otherwise you are in your personal workspace.

**It worked if** you see the Workbench home screen with **Review code** and **Findings**.

**If not:** a company sign-in only works after an administrator adds your account. Ask them to add the exact email you signed in with. See [Profiles](profiles.md).

Continue with [Step 3](#step-3-open-a-repository).

## Step 2b: Install the desktop app

The desktop app runs on macOS 13 or later, Windows 10 or later, and current Linux distributions (it is built with Electron, which supports all three).

1. Download the installer for your computer:
   - Mac with Apple Silicon (M1 or newer): [Threatlint-mac-arm64.dmg](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-mac-arm64.dmg)
   - Mac with Intel: [Threatlint-mac-x64.dmg](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-mac-x64.dmg)
   - Windows: [Threatlint-windows-x64-setup.exe](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-windows-x64-setup.exe)
   - Linux: [Threatlint-linux-x64.AppImage](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-linux-x64.AppImage) or, on Ubuntu and Debian, [Threatlint-linux-x64.deb](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-linux-x64.deb)

   Arm Windows and Arm Linux builds, and how to tell which Mac you have, are in [Install the desktop app](setup.md#install-the-desktop-app).
2. Install it: on a Mac, open the `.dmg` and drag Threatlint into **Applications**; on Windows, run the setup file; on Linux, see the [Linux steps](setup.md#2-install-it).
3. Open it. The app is not yet signed, so the first launch asks you to confirm:
   - **macOS:** if it says it cannot verify the app, open **System Settings → Privacy & Security** and choose **Open Anyway**.
   - **Windows:** on "Windows protected your PC", choose **More info → Run anyway**.
4. For PDF reports, install Python 3 from [python.org](https://www.python.org/downloads/) if you do not have it (on Windows, tick **Add python.exe to PATH**), then restart Threatlint.

The app opens on its login page: choose **Continue with GitHub**, sign in in your browser, and confirm the account in Threatlint.

**It worked if** the Workbench window opens with **Review code** on the left.

Continue with [Step 3](#step-3-open-a-repository).

## Step 2c: Install the command line (CLI)

You will type a few commands into a **terminal**, a window where you type instructions instead of clicking.

**Open a terminal:**
- **macOS:** press `Cmd` + `Space`, type `Terminal`, press `Enter`.
- **Windows:** press the `Windows` key, type `PowerShell`, press `Enter`.

**Check that Python is installed** by typing this and pressing `Enter`:

```bash
python3 --version
```

On Windows, type `py --version` instead. You need **Python 3.12 or later**. If you see "command not found" or an older version, install Python from [python.org/downloads](https://www.python.org/downloads/) (on Windows, tick **Add python.exe to PATH** in the installer), then close and reopen the terminal.

**Install Threatlint.** Copy each block, paste it into the terminal and press `Enter`. These commands download Threatlint and install it into its own folder, so nothing else on your computer changes.

macOS or Linux:

```bash
git clone https://github.com/Threatlint/threatlint.git
cd threatlint
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
threatlint --help
```

Windows PowerShell:

```powershell
git clone https://github.com/Threatlint/threatlint.git
cd threatlint
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
threatlint --help
```

**It worked if** the last command prints a list of Threatlint commands.

**If not:**
- `git: command not found`: install Git from [git-scm.com](https://git-scm.com/downloads), then reopen the terminal.
- On a Mac with an Intel processor, an error while pip builds `cryptography`: install Rust and OpenSSL first, as in [Install from this checkout](setup.md#install-from-this-checkout), and run the `pip install` line again.
- On Windows, "running scripts is disabled": run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, answer `Y`, and try again.
- Next time you open a terminal, run `cd threatlint` and then `source .venv/bin/activate` (macOS/Linux) or `.\.venv\Scripts\Activate.ps1` (Windows) before using `threatlint`.

The full reference, including the local browser Workbench, is in [Install Threatlint](setup.md).

## Step 3: Open a repository

A **repository** (or "repo") is a project's folder of code, usually stored in GitHub, GitLab, Azure DevOps or Bitbucket. Use a small one that you are allowed to scan.

- **Desktop:** in **Review code**, choose **Open repository** and pick the folder.
- **Web app:** add your GitHub, GitLab, Azure DevOps or Bitbucket account once in **Settings → Integrations**. Then, on the review page, pick the repository and one or more branches under **Repository & branch** and choose **Check out and add**. The web app cannot see folders on your laptop.
- **CLI:** no separate step. You name the folder in the next command.

**It worked if** the Workbench shows the repository name and its branch.

**If not:** for private repositories, the account or token you connected needs read access to that repository. See [Use the Workbench](workbench.md#source-code-managers), [GitLab](gitlab.md) and [Bitbucket](bitbucket.md).

## Step 4: Run your first scan (no AI needed)

1. Set **Experience** to **Guided** (top of the screen).
2. Choose **Scan my code**.
3. Leave the boxes as they are and leave **Automatic fixes** off.
4. Choose **Scan my code** again to start.

From the CLI instead:

```bash
threatlint security-scanner scan --repo /path/to/your/repository
```

Replace `/path/to/your/repository` with the folder's location. Tip: type the command up to `--repo `, then drag the folder from Finder or File Explorer into the terminal to fill in its path.

**It worked if** you see findings and a set of **engine cards**. Each card is one scanner and says whether it ran.

**What the cards mean:** `completed` means that scanner ran. `unavailable` means it is not installed, so its checks did not run (the built-in baseline still did). `not_applicable` means it does not apply here, for example the mobile scanner on a website. You can install more scanners later; see [Run a security scan](security-scanner.md).

:::caution Zero findings is not a clean bill of health
It only means none of the checks that ran found a match. Always look at which scanners ran.
:::

## Step 5: Read one finding

Open the finding with the highest severity. Every finding answers four questions:

1. **Where?** The file and line.
2. **What?** The kind of problem, for example "hard-coded password".
3. **Why does it matter?** What an attacker could do.
4. **What now?** A suggested fix. Applying it is always a separate button, and you see the exact change first.

**You are done with the essentials** if you can explain those four things for one finding. Everything after this is optional.

## Step 6 (optional): Add an AI model for reviews

An AI model reads the code behind each finding to decide whether it is real, and powers threat models and specialist reviews. Threatlint does not include a model, so you connect one you already have.

**Easiest options:**

| Option | Good when | Where to get access |
| --- | --- | --- |
| Claude Code or Codex | You already use one of these apps | Sign in to that app once; no key to paste |
| Anthropic (Claude), OpenAI or Google Gemini | You have, or can create, an API account | Create an **API key** in that provider's console |
| LM Studio | Code must not leave your computer | Install LM Studio and load a model |

An **API key** is a long secret string that lets Threatlint use your model account. Treat it like a password: never paste it into code, chat or tickets.

**Connect it:**

1. Open **Settings → General**. If your organization has chosen a model, it is there with **In use**, and you are done.
2. Otherwise choose **Set up my own**, then **My sign-in**, **My API key** or **On this computer**.
3. Choose the service, and paste the API key if it asks for one.
4. Choose **Load models** and pick a model (Codex needs no choice), then choose **Use** with the model's name.

Setting it up does not send any code. Starting a review sends the relevant code and evidence to the service the card names, so only use providers your organization allows. Details for each provider are in [Choose a model provider](model-providers.md).

**Try a review:** in **Review code**, choose **Add a specialist**, pick a reviewer, type a question such as "Is the password check in the login flow safe?", and choose **Run pipeline**. The result is saved in **Findings**.

## Step 7 (optional): Bring in your other scanners

If your team already runs scanners, Threatlint can review their results alongside its own:

1. Export a report from the scanner (most offer JSON, SARIF or PDF).
2. Open **Finding triage → Upload a scan report** and choose the file.
3. Review the extracted findings.

Supported tools include Semgrep, SonarQube, Trivy, CodeSonar, Datadog SAIST, MobSF, the OWASP ABAP Code Scanner, Invicti, DefectDojo and any tool that writes SARIF. See [Reports](reports.md#supported-uploaded-reports).

## Safety, in plain words

- Scans only read code. They do not run your application or install its packages.
- A suggested fix, a ticket, a comment on another tool, or a scanner tuning change always needs your confirmation.
- Tuning a scanner (telling it to stop raising a false positive) is recorded with who approved it, and can be undone.
- When Threatlint is unsure, it says so instead of guessing. A finding marked "unverified" has not been proven either way.

## Where to go next

- [Quickstart](learning.md): the same first run, in more depth.
- [Glossary](glossary.md): every term in plain language.
- [Use the Workbench](workbench.md): the full tour.
- [Troubleshooting](troubleshooting.md): common problems and fixes.

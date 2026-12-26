---
title: Install Threatlint
description: Choose the web app, desktop Workbench, or CLI and prepare your first review.
---

:::info At a glance
- **What it's for:** Install Threatlint as the desktop app, the command line, or a local browser Workbench, and add it to Claude Code, Copilot or Codex.
- **Who it's for:** People who want to work on their own computer or automate reviews.
- **Before you start:** Git and Python 3.12+ for the CLI; Node.js 22.23.4+ for the local Workbench. New to terminals? Follow the [guided setup](start-here.md) instead.
:::

New to terminals or Python? The [guided setup](start-here.md) walks through every step and says what success looks like at each one. This page is the complete reference.

Use the interface that fits your work. You can inspect a sample report or run the built-in security scanner before configuring a model provider.

## Before you start

| Interface | What you need |
| --- | --- |
| Hosted web app | A permitted sign-in account; organization membership for a company profile |
| Desktop app | macOS 13+, Windows 10+ or a current Linux distribution; [download it below](#install-the-desktop-app). A GitHub account to sign in with. Python 3 only for PDF export |
| CLI from source | Git and Python 3.12 or later |
| Workbench from source | Node.js 22.23.4 or later and npm; Python 3.12 or later for CLI workflows and PDF export |

The desktop app [requires a sign-in](profiles.md#sign-in-to-the-desktop-app). The Workbench you run from source with `npm start` does not. Model-provider and integration credentials are needed only for the services you choose.

## Open the web app

1. Open [app.threatlint.dev](https://app.threatlint.dev), or the company link supplied by your administrator.
2. Sign in with an available provider.
3. Open a repository accessible to your web profile, or choose **See a sample findings report**.

Your web profile saves its own settings and history. It cannot browse your laptop's folders or reuse your desktop CLI logins. See [Profiles](profiles.md).

## Install the desktop app

The desktop app is an [Electron](https://www.electronjs.org/) app, so it runs on every platform Electron supports: **macOS Ventura (13) or later** on Apple Silicon or Intel, **Windows 10 or later** on x64 or Arm, and current releases of major **Linux** distributions (Ubuntu, Debian, Fedora and others) on x64 or Arm. It uses the same code as the web app, asks you to sign in when it opens, and can open folders on your computer.

### 1. Download the installer for your computer

| Your computer | Download |
| --- | --- |
| Mac with Apple Silicon (M1, M2, M3, M4…) | [Threatlint-mac-arm64.dmg](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-mac-arm64.dmg) |
| Mac with an Intel processor | [Threatlint-mac-x64.dmg](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-mac-x64.dmg) |
| Windows (most PCs) | [Threatlint-windows-x64-setup.exe](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-windows-x64-setup.exe) |
| Windows on Arm (for example Surface Pro X, Copilot+ PCs with Snapdragon) | [Threatlint-windows-arm64-setup.exe](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-windows-arm64-setup.exe) |
| Linux, any distribution (x64) | [Threatlint-linux-x64.AppImage](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-linux-x64.AppImage) |
| Ubuntu or Debian (x64) | [Threatlint-linux-x64.deb](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-linux-x64.deb) |
| Linux on Arm (arm64) | [AppImage](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-linux-arm64.AppImage) or [.deb](https://github.com/Threatlint/threatlint/releases/download/desktop-latest/Threatlint-linux-arm64.deb) |

All files, plus `SHA256SUMS.txt` for checking a download, are on the [latest desktop release](https://github.com/Threatlint/threatlint/releases/tag/desktop-latest). A new build is published automatically whenever the app changes.

**Not sure which one you need?**
- **Mac:** Apple menu → **About This Mac**. "Chip: Apple M…" means Apple Silicon; "Processor: Intel" means Intel.
- **Windows:** **Settings → System → About**, then **System type**. "x64-based processor" means the x64 installer; "ARM-based processor" means Arm.
- **Linux:** run `uname -m` in a terminal. `x86_64` means x64; `aarch64` means arm64.

### 2. Install it

The installers are not yet signed with an Apple or Microsoft certificate, so your computer asks you to confirm the first time. This is a one-time step.

**macOS**
1. Open the `.dmg` and drag **Threatlint** into **Applications**.
2. Open Threatlint from Applications. If macOS says it cannot verify the app, choose **Done**, then open **System Settings → Privacy & Security**, scroll to Security, and choose **Open Anyway** next to Threatlint. Confirm with your password.
3. If macOS instead says the app "is damaged", that is the download quarantine flag, not damage. Run this once in Terminal, then open the app again:

   ```bash
   xattr -dr com.apple.quarantine /Applications/Threatlint.app
   ```

**Windows**
1. Run the downloaded `setup.exe`.
2. If you see "Windows protected your PC", choose **More info**, then **Run anyway**.
3. Follow the installer. Threatlint appears in the Start menu.

**Linux (AppImage, any distribution)**
1. Make the file executable and run it:

   ```bash
   chmod +x Threatlint-linux-x64.AppImage
   ./Threatlint-linux-x64.AppImage
   ```

2. If it reports a missing `libfuse.so.2`, install FUSE 2: `sudo apt install libfuse2t64` on Ubuntu 24.04 or later, `sudo apt install libfuse2` on older Ubuntu and Debian, or `sudo dnf install fuse-libs` on Fedora.

**Ubuntu or Debian (.deb)**

```bash
sudo apt install ./Threatlint-linux-x64.deb
```

Then open **Threatlint** from your applications menu.

### Updates

Threatlint checks the [latest desktop release](https://github.com/Threatlint/threatlint/releases/tag/desktop-latest) each time it starts. When a newer build is published, it downloads the file for your computer, checks it against the release's SHA-256 checksums, installs it beside the current copy and restarts. Nothing else is needed: no Git, Node.js or npm.

- **AppImage** replaces itself the same way.
- **Ubuntu or Debian (.deb):** update through the package manager. Download the new `.deb` and run `sudo apt install ./Threatlint-linux-x64.deb`.
- **Offline, or behind a proxy that blocks GitHub:** the installed version starts and the check runs again next time. To use an internal mirror of the release files, set `THREATLINT_UPDATE_URL` to its `https://` address.
- **Installed where your account cannot write** (for example Program Files for all users, or Applications without administrator rights): the update cannot be installed and the current version keeps running. Reinstall from the download link.
- **Turn updates off** with `THREATLINT_SKIP_UPDATE=1`. Developers who want the newest source instead of the published release can set `THREATLINT_UPDATE_FROM_SOURCE=1` (needs Git and Node.js).

If you installed the `.deb`, or a company-built copy, on or after 18 December, install the latest download again: those copies do not update themselves.

### 3. Sign in

Threatlint opens on its login page. Choose **Continue with GitHub**, sign in in your browser, and confirm the account in Threatlint. See [Sign in to the desktop app](profiles.md#sign-in-to-the-desktop-app).

If your team keeps its keys in AWS, then choose **Sign in** on the banner about your company. Paste the setup code from your administrator if asked, and approve the sign-in in your browser. Each connect sub-card in **Settings → Integrations** can then read its secret from AWS Parameter Store. You do not need the AWS CLI. See [Company sign-in](aws-parameters.md#company-sign-in-easiest).

### 4. Install Python 3 for PDF reports (optional)

The app itself needs nothing else, but PDF report export and a few command-line-backed features (ServiceNow AVIT reviews, *-Shell fleet scans) use Python 3 on your computer.

- **macOS:** run `python3 --version` in Terminal. If macOS offers to install the command line developer tools, accept, or install Python from [python.org](https://www.python.org/downloads/).
- **Windows:** install Python from [python.org](https://www.python.org/downloads/) and tick **Add python.exe to PATH**.
- **Linux:** Python 3 is usually installed already (`python3 --version`).

Restart Threatlint after installing Python. To use a specific interpreter, set `THREATLINT_PYTHON` to its path.

**It worked if** the Workbench opens, after you sign in, with **Review code** on the left. Continue with the [Quickstart](learning.md). To remove the app, delete it from Applications (macOS), use **Settings → Apps** (Windows), or delete the AppImage or run `sudo apt remove threatlint-web` (Linux).

## Install from this checkout

```bash
git clone https://github.com/Threatlint/threatlint.git
cd threatlint
```

Install in a virtual environment so you do not need to modify a managed system Python. On macOS or Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
threatlint --help
```

On Windows PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m threatlint --help
$env:THREATLINT_PYTHON = (Resolve-Path '.venv\Scripts\python.exe').Path
```

On a Mac with an Intel processor, pip has to build one dependency, [cryptography](https://cryptography.io/en/latest/installation/#building-cryptography-on-macos): its releases from version 49 on have no ready-made package for Intel Macs, and Threatlint requires version 50 or later because older ones have a known vulnerability. Install a Rust toolchain and OpenSSL first, as that page describes. The desktop app installs without this.

Use the same environment for later commands. If it is not activated, replace `threatlint` with the environment's Python followed by `-m threatlint`. The Windows setting above also selects that interpreter for local Workbench CLI workflows and PDF export.

For the local browser Workbench:

```bash
npm --prefix web ci
npm --prefix web start
```

Open the link `npm start` prints (`Threatlint Workbench: http://127.0.0.1:3000/#launch=…`). Each link works once, within 10 minutes: press Enter in that terminal for a new one, or choose **Copy launch link** in an open Workbench tab to open another tab. Download links in a Workbench tab carry this launch's secret, so a copied download link works on this computer until `npm start` stops; share the downloaded file, not the link. Scripts read the launch secret instead; see [Export and API](dashboards.md#export-and-api). To launch the desktop interface from the same checkout instead:

```bash
npm --prefix web run desktop
```

The desktop interface requires a sign-in, and a checkout carries no team library to sign in to: [set one up](shared-library.md#connect-threatlint-to-the-library) first, or use `npm --prefix web start`, which works without a sign-in.

Desktop chooses an available local port and starts its backend. Most people should use the [prebuilt desktop app](#install-the-desktop-app) instead of building it.

## Choose your workspace

Run client installers from the repository you want to review:

| Client | Command and first action |
| --- | --- |
| Claude Code | `threatlint install --local -y`; restart the client, then try `/security-review` or `/threat-model src/auth` |
| GitHub Copilot | `threatlint install --copilot --local -y`; reload a trusted VS Code workspace and choose an AppSec agent |
| Codex | `threatlint install --codex --local -y`; start a new chat and request `$appsec-threat-modeler` |

Omit `--local` for a user-level install. Copilot's user-level discovery depends on the client. Its installer copies agents and skills, not the checkout's optional prompt files. Re-run the installer rather than copying individual helper scripts. Remove a Codex installation with `threatlint uninstall --codex --local -y` from the same repository.

These installers add instructions, agents and hooks. To let your AI tool open workspaces, run scans and read reports itself, also add the [Threatlint MCP server](mcp.md#install-and-connect-over-stdio), which needs a source checkout.

For a terminal review with a running local model:

```bash
threatlint run threat-model --provider lmstudio
threatlint run security-review --base HEAD~1 --head HEAD
threatlint run fp-review --findings ./results.sarif
```

Use `--model MODEL_ID`, `--base-url URL`, or `--output-dir ./reports` when needed. See [Model providers](model-providers.md) for local and cloud setup.

## Cloud providers

Choose your model under **Settings → General** before starting a model review. Choose a service approved for the source and evidence you will send. Native Claude Code, Codex, and Copilot CLI workflows use their own sign-ins; API providers use their configured keys. Follow [Model providers](model-providers.md).

## Models

Choose an available model in Settings or pass `--model`. The [model guide](model-providers.md#model-defaults) explains defaults and the `THREATLINT_SCAN_MODEL` / `THREATLINT_GENERAL_MODEL` overrides. Installing Threatlint does not grant model access.

### Where scanned repositories are cloned

Repository storage is optional. By default, automatic checkouts use the normal temporary location. To use another disk for Workbench downloads, AVIT reviews, or runtime working copies, mount the disk and create the destination folder first. Set `THREATLINT_REPO_STORE`, or the `repoStore` key in your local `~/.threatlint/org.json`:

```json
{"repoStore": "/path/to/mounted-drive/repositories"}
```

Replace the example with an existing folder on your machine. The environment setting takes precedence. Threatlint checks that it can write there before downloading; a missing, disconnected, read-only, or otherwise unwritable destination falls back to the normal temporary location. It does not create a missing optional storage path.

On macOS and Linux, paths beneath `/Volumes`, `/mnt`, `/media`, or `/run/media` must have an active mounted volume at or below that parent; a leftover unmounted folder is not enough. Ordinary custom folders are also supported. For a custom mount location, confirm that its disk is mounted before starting.

Each checkout gets a separate directory. That actual path is retained for later reads and saved Workbench sessions; changing the setting does not relocate an existing workspace. Disconnecting a disk during active work can still cause an I/O error. Reconnect it before reopening a workspace stored there.

Temporary review copies are normally removed afterward. Cleanup errors are reported without changing a completed review's result. Automatic AVIT cleanup removes only checkouts marked as created by Threatlint; existing unmarked user repositories are preserved. Use `--keep-checkout` in workflows that support it to retain a managed copy. Keep this machine-specific setting outside the repository. In the web app, it refers to storage available inside your server profile, not a disk attached to your laptop.

## Check the result

You should be able to open the Workbench or run `threatlint --help`. A sample report is labelled synthetic; it is not a scan of your code. A real review should name inspected evidence and distinguish completed checks from proposed tests.

For a missing command, use the installation interpreter. For missing native commands, restart the client after installation. For missing credentials, run `threatlint setup --check` and follow [AWS Parameter Store](aws-parameters.md) or the relevant integration guide. For missing exports, see [No PDF file](reports.md#no-pdf-file).

## Next steps

- Follow the [Quickstart](learning.md) for a small first review.
- Use the [Workbench](workbench.md) or run a [security scan](security-scanner.md).
- Read and share your [Reports](reports.md).

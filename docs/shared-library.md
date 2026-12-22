---
title: Share reports with your team
description: Sign Threatlint Desktop in to a team library in Supabase so every member sees each other's findings and reports.
---

:::info At a glance
- **What it's for:** Share the findings and reports your Workbench saves with everyone in your team, and see theirs, without hosting a Threatlint server.
- **Who it's for:** Small teams that use Threatlint Desktop or run the Workbench locally with `npm start`.
- **Before you start:** The library owner sets up a Supabase project (see `deploy/supabase/README.md` in the repository), adds you as a member and gives you its URL and publishable key. A library signs in with an email code, or with GitHub once the owner turns that on.
:::

Signing in is optional. Not signed in, Threatlint works exactly as before: every report stays on your computer. Signed in, the **Findings** page and the **Report library** list every member's reports and findings, each marked with its owner, and your Workbench publishes your new reports to the team library in the background.

The Workbench's local server does all the talking to Supabase. The page never sees a sign-in token, and nothing is sent until you sign in and choose what to share.

## Connect Threatlint to the library

The library owner gives you two values. Neither is a secret: they name the project and let Threatlint ask it for a sign-in code.

Put them in `~/.threatlint/org.json`:

```json
{
  "supabaseUrl": "https://abcdefghijklmnopqrst.supabase.co",
  "supabasePublishableKey": "sb_publishable_example"
}
```

You can set the environment variables `THREATLINT_SUPABASE_URL` and `THREATLINT_SUPABASE_PUBLISHABLE_KEY` instead, or the owner can ship the values with a company installer or `org bootstrap`. Restart Threatlint after you change them.

Threatlint refuses a secret key (`sb_secret_…`, or a `service_role` key) and a URL that is not a Supabase project address such as `https://abcdefghijklmnopqrst.supabase.co` (an administrator can allow other hosts with `THREATLINT_SUPABASE_ALLOWED_HOSTS`). **Settings → General → Team library** says what is wrong. A setup link cannot change the project.

### Email code or GitHub

A third value, `supabaseSignIn`, says how members sign in: `email` (the default) or `github`. Without it, Threatlint signs in with an email code, exactly as before GitHub sign-in existed.

- **Threatlint Desktop** downloaded from the release page carries the team library's project, with `supabaseSignIn` set to `github`, once the library owner turns GitHub sign-in on. Until then it carries no project, and nothing changes.
- **`npm start`** and other runs from a source checkout never read the desktop app's bundled settings. To sign in with GitHub there, set `THREATLINT_SUPABASE_SIGN_IN=github`, or add `"supabaseSignIn": "github"` to `~/.threatlint/org.json` beside the URL and key.
- A company installer's `org.json`, and `org bootstrap` (the organization parameter's `supabaseSignIn` key, beside `supabaseUrl` and `supabasePublishableKey`), can carry it too. Threatlint refuses any other value.
- A value of your own wins over the bundled one. A member who wants to keep the email code sets `"supabaseSignIn": "email"` in `~/.threatlint/org.json`. That works only while the library still offers email sign-in.

## Sign in with an email code

1. Open Threatlint. A banner offers **Sign in to share findings and reports with your team**, and names the Supabase project your reports would be stored in. You can also go to **Settings → General → Team library**.
2. Enter the work email address the library owner added and choose **Send code**.
3. Enter the code from the email (6 to 10 digits) and choose **Sign in**. Each code works once and expires after a few minutes. If a mail link scanner used it first, request a new one.
4. Answer the question about your existing reports (below). Threatlint reloads, and your name appears at the top right.

If the email says you have no account, or Threatlint says you are not a member yet, ask the library owner to add you, then sign out and sign in again.

If Settings says **Checking your membership of the library…**, the library did not answer right after you signed in. Threatlint checks again for a minute and then goes on to the question about your existing reports. If it still has not confirmed your membership, it keeps checking in the background: open **Settings → General → Team library** again in a few minutes. Until you answer the question, nothing is shared, and a banner offers **Choose reports** to finish signing in.

### Continue without signing in

Choose **Continue without signing in** on the banner or in Settings. The banner does not come back, and Threatlint keeps every report on this computer. You can sign in from Settings at any time.

## Sign in with GitHub

When the library signs in with GitHub, Threatlint never asks for a sign-in at start. The first time it opens with that project, a **Welcome to Threatlint** dialog offers two choices:

- **Sign in with GitHub** to use your organization's shared reports;
- **Continue without signing in**: your reports stay on this computer. The dialog does not come back for this project. Escape only closes it for now: it comes back the next time Threatlint opens.

The dialog names the Supabase project shared reports are stored in. Later, **Sign in** at the top right, or **Sign in with GitHub** in **Settings → General → Team library**, starts a sign-in whenever you want.

1. Choose **Sign in with GitHub**. Threatlint opens GitHub in your browser and says **Finish signing in with GitHub in your browser…**. The sign-in expires in 5 minutes; **Cancel** ends it.
   - If the desktop app could not open your browser, it shows the sign-in link in a field, already selected: press ⌘C (Mac) or Ctrl+C to copy it, and open it in your browser.
   - If your browser opens but has not loaded the sign-in 10 seconds later (a browser that was not running can start without it), the desktop app says **Your browser has not opened the sign-in yet.** Choose **Open it again**. If Threatlint cannot open your browser at all, it shows the link to copy instead. If two tabs open, one says the sign-in link was already opened: finish signing in in the other tab.
   - With `npm start`, choose **Open GitHub sign-in**, or **Copy sign-in link** to open it in another browser. The link works once.
2. Sign in at GitHub and approve the app if GitHub asks (once you have approved it, GitHub usually goes straight back). The browser page then tells you to return to Threatlint; you can close that tab.
3. Threatlint asks **Continue as @octocat?** and names the GitHub account it signed in as: its name, `@login` and GitHub account number. Choose **Continue** only if it is your account; it takes a click only once the question has been there for a second, so a click meant for something else never chooses it. **Not me** ends that sign-in, and nothing is saved. Nothing is stored before you answer, and an unanswered question ends after 2 minutes.
4. What happens next depends on the library:
   - **A library of members** asks the question about your existing reports, starting with **Signed in as @octocat.** If your GitHub account is not a member yet, Settings says so: ask the library owner to add you. Supabase links your GitHub account to your membership when the verified primary email address of your GitHub account is the one the owner added.
   - **A library of organizations** (migration 0004): Settings says **Shared organization libraries arrive in a later update. Your reports stay on this computer.** This release signs you in, but shares nothing yet.

Signed in, the top right shows `@octocat` and **Sign out**; hover over it for the name, the GitHub account number and the project.

When something goes wrong (GitHub cancelled, the sign-in expired, the library does not offer GitHub sign-in yet), the dialog says why and offers **Try again** and **Continue without signing in**.

If it says **GitHub has not verified your email address, so a confirmation email was sent to it**, open the link in that email once, then go back to Threatlint, whatever page the link opens, and choose **Try again**. If the link says it is invalid or expired, a mail scanner may have opened it first: try again in Threatlint anyway. This can happen with a GitHub account your company manages (its username ends in an underscore and a short code, such as `mona-cat_octo`). If the dialog says no confirmation email was sent, or that the library cannot send one, verify the address at GitHub, or ask the library owner if you cannot.

Only open a sign-in link that Threatlint showed you. A sign-in link someone sends you could sign their program in as you (see [Limits](#limits)).

## Your existing reports

The first time you sign in to a library, with either method, Threatlint asks whether to share the reports you already have:

- **Share only new reports** (the default) publishes only reports you save from now on.
- **Also share all N** (your existing reports; **Also share the existing report** when there is one) publishes your earlier reports too, from every workspace.

When this computer holds no reports yet, there is nothing to choose: Settings says that every report you save from now on is shared, and **Continue** finishes signing in.

While you are signed in, **Findings** and the **Report library** list the team library only. With **Share only new reports**, the reports you saved before you signed in are not shared, so they are not listed there; both sections say how many. To see them, sign out, or share them too: **Settings → General → Team library** says how many are not shared and offers **Share them too**, which publishes them at the next sync.

Threatlint asks again if you sign in to a different project, or as a different person.

### Reports saved while you were signed out

Each time you sign in again, whether with an email code or GitHub, Threatlint shares only what you save from then on, and what you had already chosen to share. Reports saved while nobody was signed in are never published automatically, even if you chose **Also share all** before; to share them, use **Share them too** in Settings. That includes a start of Threatlint that could not read your saved sign-in (Settings then says "The saved sign-in could not be read on this computer; sign in again."): what was saved then waits for **Share them too**, also when a later start can read your sign-in again. On a computer where someone else has signed in to the library, those reports, and every report saved while someone else was signed in, stay on this computer (below).

The same goes for your own reports that were saved while you were signed in but not shared yet when you signed out, for example because you were offline: after you sign in again they are shared only with **Share them too**, and never on a computer where someone else has signed in.

On a computer where someone else has signed in to the team library under the same operating-system account, Threatlint never shares the reports already on it:

- The question about your existing reports offers only **Share only new reports**, and says: "Reports already on this computer were saved before you signed in here and stay on this computer."
- **Share them too** is not offered. If the computer becomes shared while Settings still offers it, choosing it says: "Reports saved on this computer before you signed in stay on this computer, because someone else has used Threatlint here."

This stays so for that computer's operating-system account. It also applies when the desktop app moved the folder of a Threatlint sign-in from 18 December back into place ([Profiles and saved settings](profiles.md)), unless that sign-in was yours on GitHub.

A new sign-in narrows what is shared next, never what was already shared, so later versions of a report you already shared keep publishing, even when someone else changed it on this computer while you were signed out.

Members who sign in with an email code see this too. Before it, a share-all answer stayed in force across sign-outs and other people's sign-ins on the same computer.

## What members see

- **Findings** and the **Report library** list every member's reports and findings. Each shows its owner, and yours are marked **Yours**. **Only mine** narrows either list to your own.
- Anyone can read and download every report as Markdown, PDF or Word.
- Asking about a report, triage, tuning, tickets, ServiceNow attachments and one-page summaries work only on your own reports saved on this computer. A report you saved on another computer is marked **Saved from another computer**: you can read and download it here, and act on it in the Workbench that saved it.
- Reports of the ServiceNow AVIT review are never shared.
- When the library did not take one of your reports (too large, over a limit), the Report library lists it with the reason.

**Settings → General → Team library** shows who you are signed in as, the project, the last sync, and how many of your reports are not in the library or not up to date there. **Sync now** starts a sync at once; otherwise Threatlint syncs every minute and shortly after each new report.

## Delete a report

You can delete only your own reports. **Delete…** in the Report library removes the report from the library for every member, and it is never published again from any of your computers.

Deleting a report or a workspace from your Workbench does not remove its shared copy. Delete it in the Report library as well, while you are signed in.

Signed out, **Delete…** in the Report library removes only this computer's copy, and its confirmation says so. A copy you shared stays in the team library, where every member can still read it, until you sign in and delete it in the Report library.

## When the library cannot be reached

Offline, or while Supabase is down, the Findings page and the Report library show the reports saved on this computer and say so. Deleting waits until the library is back. Reports saved meanwhile are published at the next sync, as long as you stay signed in until then (see [Reports saved while you were signed out](#reports-saved-while-you-were-signed-out)).

If the library ends your sign-in (the owner removed and re-added you, or your sign-in was revoked), Threatlint signs you out. Both sections then show the reports saved on this computer and say that you were signed out. Sign in again in **Settings → General → Team library**.

## Sign out

Choose **Sign out** at the top right or in **Settings → General → Team library**. Threatlint reloads in local mode. Your reports stay in the library; your sign-in is removed from this computer. Signing out also ends a GitHub sign-in that is still in progress.

## Limits

- **Programs running as you can use the sign-in.** The Workbench's local server accepts requests from this computer only, and only with the secret made at each launch: the desktop app gives it only to its own window, and `npm start` to the tabs opened from its launch link and to the `launch-secret` file in its data folder, which only you can read. A program running under your account can still read that file, or the saved sign-in, and so read or publish to the library as you while you are signed in. Sign out on a shared computer.
- **A sign-in lasts until you sign out.** Supabase refresh tokens do not expire on their own. Threatlint Desktop stores yours with the operating system's protected storage where it is available, and otherwise in a file readable only by you (`shared-library.json` in the app's data folder), encrypted with the `secrets.key` beside it (see [Secrets at rest](workbench.md#secrets-at-rest)). The library owner can cut access at once by removing your membership.
- **Deleted reports can remain in backups.** Deleting removes a report from the library, but copies may stay in the Supabase project's backups for as long as the project keeps them.
- **Everything shared goes to the named project.** Settings, the sign-in banner and the welcome dialog name the Supabase project your reports are stored in, and Settings and the banner say that deleted reports may remain in its backups. Check it before you sign in.
- **A GitHub sign-in can be caught by another program on this computer.** Supabase sends a finished sign-in to any loopback address (`127.0.0.1`, `127.0.0.2`, `[::1]` and others) a sign-in link names, not only to Threatlint, and even to another scheme with such a host (`threatlint://127.0.0.1/…`), which your browser hands to the operating system. A program run by any user of this computer can listen there, and a crafted sign-in link that you open, or a GitHub sign-in link that someone else started, can deliver your sign-in to it. Once you have approved the app, GitHub usually finishes such a link without showing a page. Threatlint opens only its own one-time link, and asks **Continue as @login?** before it keeps any sign-in, so another person's GitHub account is never signed in here without your answer. It cannot stop a link someone sends you: never open a sign-in link Threatlint did not show you. A sign-in caught this way lasts until it is signed out at the project, unless the library owner limits how long sign-ins last ([Turn it on](../deploy/supabase/README.md#turn-it-on), step 3).
- **Switching a library to GitHub removes a saved email sign-in first.** At the first start with GitHub sign-in, Threatlint deletes the email sign-in saved on this computer, then asks the project to end it. If Threatlint quits before the project answers, that sign-in stays valid at the project until the owner removes it, although nothing on this computer holds it any more.
- **An older Threatlint does not know a GitHub sign-in.** If you install a Threatlint from before GitHub sign-in by hand, on a computer where someone signed in with GitHub, it ignores that sign-in. When a newer Threatlint takes the sign-in up again, it shares according to the answer that person gave before, which can include reports saved with the older build. Released updates only move forward, so this needs a hand-installed older build.

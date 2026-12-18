---
title: Share reports with your team
description: Sign Threatlint Desktop in to a team library in Supabase so every member sees each other's findings and reports.
---

:::info At a glance
- **What it's for:** Share the findings and reports your Workbench saves with everyone in your team, and see theirs, without hosting a Threatlint server.
- **Who it's for:** Small teams that use Threatlint Desktop or run the Workbench locally with `npm start`.
- **Before you start:** The library owner sets up a Supabase project (see `deploy/supabase/README.md` in the repository), adds you as a member and gives you its URL and publishable key.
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

## Sign in

1. Open Threatlint. A banner offers **Sign in to share findings and reports with your team**, and names the Supabase project your reports would be stored in. You can also go to **Settings → General → Team library**.
2. Enter the work email address the library owner added and choose **Send code**.
3. Enter the code from the email (6 to 10 digits) and choose **Sign in**. Each code works once and expires after a few minutes. If a mail link scanner used it first, request a new one.
4. Answer the question about your existing reports (below). Threatlint reloads, and your name appears at the top right.

If the email says you have no account, or Threatlint says you are not a member yet, ask the library owner to add you, then sign out and sign in again.

If Settings says **Checking your membership of the library…**, the library did not answer right after you signed in. Threatlint checks again for a minute and then goes on to the question about your existing reports. If it still has not confirmed your membership, it keeps checking in the background: open **Settings → General → Team library** again in a few minutes. Until you answer the question, nothing is shared, and a banner offers **Choose reports** to finish signing in.

### Continue without signing in

Choose **Continue without signing in** on the banner or in Settings. The banner does not come back, and Threatlint keeps every report on this computer. You can sign in from Settings at any time.

### Your existing reports

The first time you sign in to a library, Threatlint asks whether to share the reports you already have:

- **Share only new reports** (the default) publishes only reports you save from now on.
- **Also share all N** (your existing reports; **Also share the existing report** when there is one) publishes your earlier reports too, from every workspace.

When this computer holds no reports yet, there is nothing to choose: Settings says that every report you save from now on is shared, and **Continue** finishes signing in.

While you are signed in, **Findings** and the **Report library** list the team library only. With **Share only new reports**, the reports you saved before you signed in are not shared, so they are not listed there; both sections say how many. To see them, sign out, or share them too: **Settings → General → Team library** says how many are not shared and offers **Share them too**, which publishes them at the next sync.

Threatlint asks again if you sign in to a different project, or as a different person.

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

Offline, or while Supabase is down, the Findings page and the Report library show the reports saved on this computer and say so. Deleting waits until the library is back. Reports saved meanwhile are published at the next sync.

If the library ends your sign-in (the owner removed and re-added you, or your sign-in was revoked), Threatlint signs you out. Both sections then show the reports saved on this computer and say that you were signed out. Sign in again in **Settings → General → Team library**.

## Sign out

Choose **Sign out** at the top right or in **Settings → General → Team library**. Threatlint reloads in local mode. Your reports stay in the library; your sign-in is removed from this computer.

## Team library and organization sign-in

The team library is separate from [organization sign-in](profiles.md#open-your-organization-in-the-desktop-app), which signs the desktop app in with your Threatlint web account. They have different member lists and different sign-ins: being a member of one does not make you a member of the other.

You can be signed in to both. While the desktop app is signed in to an organization, the top bar shows that account, and **Findings** and the **Report library** list the organization's library instead of the team library. Your Workbench keeps publishing your reports to the team library in the background. Sign out of the organization to see the team library again; the team library sign-in is unchanged.

## Limits

- **Any program on your computer can use the sign-in.** The Workbench's local server accepts requests from this computer only, but it has no per-launch secret yet, so another local program could ask it to read or publish to the library as you while you are signed in. Sign out on a shared computer.
- **A sign-in lasts until you sign out.** Supabase refresh tokens do not expire on their own. Threatlint Desktop stores yours with the operating system's protected storage where it is available, and otherwise in a file readable only by you (`shared-library.json` in the app's data folder). The library owner can cut access at once by removing your membership.
- **Deleted reports can remain in backups.** Deleting removes a report from the library, but copies may stay in the Supabase project's backups for as long as the project keeps them.
- **Everything shared goes to the named project.** Settings and the sign-in banner name the Supabase project your reports are stored in, and say that deleted reports may remain in its backups. Check it before you sign in.

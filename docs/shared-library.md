---
title: Share reports with your team
description: Sign Threatlint Desktop in to a team library in Supabase so every member sees each other's findings and reports.
---

:::info At a glance
- **What it's for:** Share the findings and reports your Workbench saves with everyone in your team, and see theirs, without hosting a Threatlint server.
- **Who it's for:** Small teams that use Threatlint Desktop or run the Workbench locally with `npm start`.
- **Before you start:** The library owner sets up a Supabase project (see `deploy/supabase/README.md` in the repository), adds you as a member and gives you its URL and publishable key. A library signs in with an email code, or with GitHub once the owner turns that on.
:::

Threatlint Desktop requires this sign-in: it opens on its login page and starts no work before you are signed in. With `npm start`, signing in is optional: not signed in, every report stays on your computer. Signed in, the **Findings** page and the **Report library** list every member's reports and findings, each marked with its owner, and your Workbench publishes your new reports to the team library in the background.

The Workbench's local server does all the talking to Supabase. The page never sees a sign-in token, and nothing is sent until you sign in.

## Connect Threatlint to the library

The library owner gives you two values. Neither is a secret: they name the project and let Threatlint ask it for a sign-in code.

Put them in `~/.threatlint/org.json`:

```json
{
  "supabaseUrl": "https://abcdefghijklmnopqrst.supabase.co",
  "supabasePublishableKey": "sb_publishable_example"
}
```

You can set the environment variables `THREATLINT_SUPABASE_URL` and `THREATLINT_SUPABASE_PUBLISHABLE_KEY` instead, or the owner can ship the values with a company installer or `org bootstrap`. Quit Threatlint and open it again after you change them.

Threatlint refuses a secret key (`sb_secret_…`, or a `service_role` key) and a URL that is not a Supabase project address such as `https://abcdefghijklmnopqrst.supabase.co` (an administrator can allow other hosts with `THREATLINT_SUPABASE_ALLOWED_HOSTS`). The desktop app's login page and **Settings → General → Team library** say what is wrong. A setup link cannot change the project.

### Email code or GitHub

A third value, `supabaseSignIn`, says how members sign in: `email` (the default) or `github`. Without it, Threatlint signs in with an email code, exactly as before GitHub sign-in existed.

- **Threatlint Desktop** downloaded from the release page carries the team library's project, with `supabaseSignIn` set to `github`. A copy without a project says on its login page that it cannot sign in, and what to do.
- **`npm start`** and other runs from a source checkout never read the desktop app's bundled settings. To sign in with GitHub there, set `THREATLINT_SUPABASE_SIGN_IN=github`, or add `"supabaseSignIn": "github"` to `~/.threatlint/org.json` beside the URL and key.
- A company installer's `org.json`, and `org bootstrap` (the organization parameter's `supabaseSignIn` key, beside `supabaseUrl` and `supabasePublishableKey`), can carry it too. Threatlint refuses any other value.
- A value of your own wins over the bundled one. The bundled key and sign-in method go with the bundled project only: if you set the URL of another project, set its key too, and `supabaseSignIn` unless it uses the email code. A member who wants to keep the email code sets `"supabaseSignIn": "email"` in `~/.threatlint/org.json`. That works only while the library still offers email sign-in.

## Sign in with an email code

1. Open Threatlint. The desktop app asks for your email address on its login page. With `npm start`, a banner offers **Sign in to share findings and reports with your team**, and names the Supabase project your reports would be stored in. You can also go to **Settings → General → Team library**.
2. Enter the work email address the library owner added and choose **Send code**.
3. Enter the code from the email (6 to 10 digits) and choose **Sign in**. Each code works once and expires after a few minutes. If a mail link scanner used it first, request a new one.
4. Answer the question about your existing reports (below). Threatlint reloads, and your name appears at the top right.

If the email says you have no account, or Threatlint says you are not a member yet, ask the library owner to add you. The desktop app then goes on by itself within about ten minutes, or at its next start; its login page also offers **Use another account**. With `npm start`, sign out and sign in again.

If Settings says **Checking your membership of the library…**, the library did not answer right after you signed in. Threatlint checks again for a minute and then goes on to the question about your existing reports. If it still has not confirmed your membership, it keeps checking in the background: open **Settings → General → Team library** again in a few minutes. Until you answer the question, nothing is shared, and a banner offers **Choose reports** to finish signing in.

### Continue without signing in

This is for `npm start` only; the desktop app requires a sign-in.

Choose **Continue without signing in** on the banner or in Settings. The banner does not come back, and Threatlint keeps every report on this computer. You can sign in from Settings at any time.

## Sign in with GitHub

**Threatlint Desktop** opens on its login page at every start while nobody is signed in. Choose **Continue with GitHub**; there is no way past the page without a sign-in.

With **`npm start`**, a **Welcome to Threatlint** dialog offers **Sign in with GitHub** and **Continue without signing in** the first time Threatlint opens with that project. Once you choose **Continue without signing in**, it does not come back for this project. Escape only closes it for now: it comes back the next time Threatlint opens.

Both name the Supabase project shared reports are stored in. With `npm start`, **Sign in** at the top right, or **Sign in with GitHub** in **Settings → General → Team library**, starts a sign-in later whenever you want.

1. Choose **Continue with GitHub** (**Sign in with GitHub** with `npm start`). Threatlint opens GitHub in your browser and says **Finish signing in with GitHub in your browser…**. The sign-in expires in 5 minutes; **Cancel** ends it.
   - If the desktop app could not open your browser, it shows the sign-in link in a field, already selected: press ⌘C (Mac) or Ctrl+C to copy it, and open it in your browser.
   - If your browser opens but has not loaded the sign-in 10 seconds later (a browser that was not running can start without it), the desktop app says **Your browser has not opened the sign-in yet.** Choose **Open it again**. If Threatlint cannot open your browser at all, it shows the link to copy instead. If two tabs open, one says the sign-in link was already opened: finish signing in in the other tab.
   - With `npm start`, choose **Open GitHub sign-in**, or **Copy sign-in link** to open it in another browser. The link works once.
2. Sign in at GitHub and approve the app if GitHub asks (once you have approved it, GitHub usually goes straight back). The browser page then tells you to return to Threatlint; you can close that tab.
3. Threatlint asks **Continue as @octocat?** and names the GitHub account it signed in as: its name, `@login` and GitHub account number. Choose **Continue** only if it is your account; it takes a click only once the question has been there for a second, so a click meant for something else never chooses it. **Not me** ends that sign-in, and nothing is saved. Nothing is stored before you answer, and an unanswered question ends after 2 minutes.
4. What happens next depends on the library:
   - **A library of members** asks the question about your existing reports, starting with **Signed in as @octocat.** If your GitHub account is not a member yet, Threatlint says so, on the desktop app's login page or in Settings: ask the library owner to add you. Supabase links your GitHub account to your membership when the verified primary email address of your GitHub account is the one the owner added.
   - **A library of organizations** (migration 0004): you choose, join or create an organization. The results of the work you start while it is open go to it. See [Organizations](#organizations).

Signed in, the top right shows `@octocat` and **Sign out**; hover over it for the name, the GitHub account number and the project.

When something goes wrong (GitHub cancelled, the sign-in expired, the library does not offer GitHub sign-in yet), the dialog says why and offers **Try again** and, with `npm start`, **Continue without signing in**. **Close** in the desktop app goes back to the login page.

If it says **GitHub has not verified your email address, so a confirmation email was sent to it**, open the link in that email once, then go back to Threatlint, whatever page the link opens, and choose **Try again**. If the link says it is invalid or expired, a mail scanner may have opened it first: try again in Threatlint anyway. This can happen with a GitHub account your company manages (its username ends in an underscore and a short code, such as `mona-cat_octo`). If the dialog says no confirmation email was sent, or that the library cannot send one, verify the address at GitHub, or ask the library owner if you cannot.

Only open a sign-in link that Threatlint showed you. A sign-in link someone sends you could sign their program in as you (see [Limits](#limits)).

## Your existing reports

The first time you sign in to a library, with either method, Threatlint asks whether to share the reports you already have:

- **Share only new reports** (the default) publishes only reports you save from now on.
- **Also share all N** (your existing reports; **Also share the existing report** when there is one) publishes your earlier reports too, from every workspace.

When this computer holds no reports yet, there is nothing to choose: Settings says that every report you save from now on is shared, and **Continue** finishes signing in.

While you are signed in, **Findings** and the **Report library** list the team library only. With **Share only new reports**, the reports you saved before you signed in are not shared, so they are not listed there; both sections say how many. You can:

- **See them:** choose **On this computer** above either list. It then shows every report saved on this computer, shared or not, and shares nothing.
- **Share them too:** **Settings → General → Team library** says how many are not shared and offers **Share them too**, which publishes them at the next sync.

In a library of [organizations](#organizations), choose **Work without an organization** in the menu at the top right to see the reports you saved outside an organization.

Threatlint asks again if you sign in to a different project, or as a different person.

### Reports saved while you were signed out

Work runs without a sign-in only with `npm start`, or when it was still running as you signed out.

Each time you sign in again, whether with an email code or GitHub, Threatlint shares only what you save from then on, and what you had already chosen to share. Reports saved while nobody was signed in are never published automatically, even if you chose **Also share all** before; to share them, use **Share them too** in Settings. That includes a start of Threatlint that could not read your saved sign-in (Settings then says "The saved sign-in could not be read on this computer; sign in again."): what was saved then waits for **Share them too**, also when a later start can read your sign-in again. On a computer where someone else has signed in to the library, those reports, and every report saved while someone else was signed in, stay on this computer (below).

The same goes for your own reports that were saved while you were signed in but not shared yet when you signed out, for example because you were offline: after you sign in again they are shared only with **Share them too**, and never on a computer where someone else has signed in.

On a computer where someone else has signed in to the team library under the same operating-system account, Threatlint never shares the reports already on it:

- The question about your existing reports offers only **Share only new reports**, and says: "Reports already on this computer were saved before you signed in here and stay on this computer."
- **Share them too** is not offered. If the computer becomes shared while Settings still offers it, choosing it says: "Reports saved on this computer before you signed in stay on this computer, because someone else has used Threatlint here."

This stays so for that computer's operating-system account. It also applies when the desktop app moved the folder of a Threatlint sign-in from 18 December back into place ([Profiles and saved settings](profiles.md)), unless that sign-in was yours on GitHub.

A new sign-in narrows what is shared next, never what was already shared, so later versions of a report you already shared keep publishing, even when someone else changed it on this computer while you were signed out.

Members who sign in with an email code see this too. Before it, a share-all answer stayed in force across sign-outs and other people's sign-ins on the same computer.

## What members see

- **Findings** and the **Report library** list every member's reports and findings. Each shows its owner, and yours are marked **Yours**. **Only mine** narrows either list to your own, and **On this computer** shows what is saved here instead.
- Anyone can read and download every report as Markdown, PDF or Word.
- Asking about a report, triage, tuning, tickets, ServiceNow attachments and one-page summaries work only on your own reports saved on this computer. A report you saved on another computer is marked **Saved from another computer**: you can read and download it here, and act on it in the Workbench that saved it. In an organization you can also [work on other people's reports](#work-on-another-members-report).
- Reports of the ServiceNow AVIT review are never shared.
- When the library did not take one of your reports (too large, over a limit), the Report library lists it with the reason.

**Settings → General → Team library** shows who you are signed in as, the project, the last sync, and how many of your reports are not in the library or not up to date there. **Sync now** starts a sync at once; otherwise Threatlint syncs every minute and shortly after each new report.

## Delete a report

You can delete only your own reports. **Delete…** in the Report library removes the report from the library for every member, and it is never published again from any of your computers.

Deleting a report or a workspace from your Workbench does not remove its shared copy. Delete it in the Report library as well, while you are signed in.

With `npm start`, signed out, **Delete…** in the Report library removes only this computer's copy, and its confirmation says so. A copy you shared stays in the team library, where every member can still read it, until you sign in and delete it in the Report library.

## When the library cannot be reached

Offline, or while Supabase is down, the Findings page and the Report library show the reports saved on this computer and say so. Deleting waits until the library is back. Reports saved meanwhile are published at the next sync, as long as you stay signed in until then (see [Reports saved while you were signed out](#reports-saved-while-you-were-signed-out)).

If the library ends your sign-in (the owner removed and re-added you, or your sign-in was revoked), Threatlint signs you out. The desktop app returns to its login page within a minute; work that runs goes on behind it. With `npm start`, both sections then show the reports saved on this computer and say that you were signed out. Sign in again in **Settings → General → Team library**.

## Organizations

A library that has organizations (the library owner applied migration 0004) keeps each organization's reports apart. You sign in with GitHub, and one organization at a time is open on your computer. **Findings** and the **Report library** then show that organization's reports.

This section applies only to such a library. A library of members, with an email code or GitHub, works as the rest of this page says.

### Where results go

While an organization is open, what you start is its work, and everyone in it sees the results. Nothing asks whether to share, and there is no setting for it. The places where you start work say so, and so does **Live activity** while a review runs: **Results go to Acme. Everyone in Acme sees them.** Beside each start button, **Work without an organization** closes the organization: what you start then is your own and stays on this computer. The page loads again for it, so what you entered in the form is lost; Threatlint asks first.

A report belongs to the organization that was open when its work **started** (a review, a scan import, an import of tickets, a *-Shell fleet review):

- If you open another organization, choose **Work without an organization** or sign out while the work runs, its report still goes to the organization it was started in, and only there.
- A window that still shows another organization than the one open now starts nothing: it says that the open organization has changed. Load the page again. When a window finds the change by itself, it loads again and says which organization is open now. Both keep the text you had typed in the forms that start work; choose files and other options again.
- Work you start with no organization open is your own, even if you open one before the work ends. Threatlint never uploads it, and neither does it upload reports you made before you joined an organization. To give an organization such a result, open it and run the review again.
- A report is delivered only by the GitHub account that started its work. Someone else who signs in to Threatlint on this computer does not see it in the **Report library** or **Findings**, and does not deliver it.

### What each role can do

- **Administrators** do everything. Those who joined [through a GitHub organization](#members-of-a-github-organization) have three limits.
- **Analysts** start work, decide findings, and see and delete every report. They can read the configuration, but not change it.
- **Viewers** see and download everything, and start, change and delete nothing. They can still switch organizations, leave, sign out and change their own preferences. Cards and forms for starting work are not shown to them, and one line at the top of the page says why.

The role applies in Threatlint Desktop as in the browser, while the organization is open. It also applies to an AI tool that connects to the running Workbench over [`POST /api/mcp`](mcp.md#the-open-organization): a viewer's tool can read, and starts and changes nothing. With none open, everything you do is your own work, and you may do all of it. If you become a viewer or are removed while work runs for the organization, that work stops. An update of a ticket or scanner finding that has begun still finishes; the next one does not start.

### See and change the members

**Settings → Roles & access** lists the members of the open organization: each person's name, GitHub username and role, who added them and when, and who has not accepted yet. Every member sees it. Administrators also see the open invitations with the day they expire, and change who is in:

1. Under **Add a member**, enter a GitHub username, choose the role, and choose **Find**. Threatlint asks GitHub who that is and shows the name and the account number.
2. Check that it is the right person, then choose **Add @octocat**. Only that account can join, also if its username changes later.
3. If GitHub does not show the account or does not answer, choose **Invite @octocat** instead. Whoever signs in with that username within 7 days can join. A company's managed account may only be possible this way.
4. Tell the person to sign in to Threatlint with GitHub. Threatlint sends no email. They join when they accept.

**Save role** changes a role, **Remove access** removes someone, and **Revoke** takes an invitation back. What a removed person made for the organization stays there. What an administrator had added or invited, and nobody has accepted, ends when they are removed or get another role; the page then says who that was. An organization keeps at least one administrator. To leave yourself, use **Leave** in the organization's menu.

### Members of a GitHub organization

An organization can be connected to one GitHub organization. Its members then get in without an invitation. This works in the desktop app and with `npm start`, once the library owner has set it up ([Members of a GitHub organization](../deploy/supabase/README.md#members-of-a-github-organization-migration-0008)). Until then nothing of it shows.

**If you are a member of the GitHub organization**, sign in to Threatlint with GitHub. The organization is in your list, and there is nothing to accept. If someone has already invited you, you answer that invitation instead.

- Threatlint knows you by the number of your GitHub account. Outside collaborators, billing managers and people whose GitHub invitation is still open do not get in this way.
- If you leave the GitHub organization, you lose the access again. That usually takes minutes, and at most about an hour, or up to 24 hours while GitHub does not answer. An administrator can remove you at once.
- If you leave the organization in Threatlint, or an administrator removes you, you stay out, also as a member of the GitHub organization, until someone there adds or invites you.
- An organization may be missing from your list because GitHub could not be asked. Threatlint then says so and offers **Try again**.
- GitHub may confirm you, and you still do not get in: the organization has no free place, the team library takes in no more new people today, or there is an open invitation for your username, which you find by signing in with GitHub again. Threatlint says which it is, but not which organization. Administrators are not told, so ask one of them when there is no free place.

**To connect one**, you have to be an administrator who was added or invited, or who created the organization, and an owner of the GitHub organization. Under **Settings → Roles & access → GitHub organization**:

1. Choose **Install … on GitHub** and install the Threatlint app in the GitHub organization. The app can read who its members are, and nothing else.
2. Enter the name of the GitHub organization as it is in its address, such as `acme-corp`.
3. Choose the role its members get. **Administrator** is chosen at first: every member of the GitHub organization then becomes an administrator, who can change members, connections and settings and delete reports. Choose analyst or viewer if that is too much.
4. Choose **Connect**. The members get in when they use Threatlint next.

The block then says which GitHub organization it is, who connected it and when. A new role there counts for those who join from then on; to change someone's role, use the list of members. A role you set there stays, also if the person leaves the GitHub organization and comes back.

**Administrators who joined through GitHub** can do everything but three things: delete the organization, change the connection to GitHub, and make someone a permanent administrator. For the last one, the choice is off when they add someone or change the role of a member who did not join through GitHub. So an organization always keeps an administrator who does not depend on GitHub.

**The list of members** says **Joined through GitHub** for these people. To keep someone also without GitHub, add their username under **Add a member**: they are a permanent member at once, with the role you choose.

**Access ends** for everyone who is in only through GitHub when you choose **Disconnect**, or when an owner of the GitHub organization uninstalls or suspends the app there. Members who were added or invited stay. **Settings → Integrations** then lists under **Tokens to replace** what the computers of those people received.

**Paused** means that GitHub has not confirmed a membership for an hour, or for 24 hours while GitHub was asked and did not answer. Nobody is removed. The person has no access until GitHub confirms it, and administrators see it in the list. For the person, the organization stays open: Threatlint says that GitHub could not confirm the membership and offers **Try again**, nothing new can be started there, work that runs goes on, and reports wait on this computer.

If the block says that GitHub does not let Threatlint read the members, the GitHub organization may have an IP allow list. Its members cannot get in this way then: invite them instead.

A GitHub organization can be connected to one organization at a time. If yours is connected to another one, an owner can end that by uninstalling the app on GitHub and installing it again.

The web app has the list of members for its own organizations, with email invitations and without a connection to GitHub: see [Organization access controls](web-app.md#organization-access-controls).

### Shared triage decisions

When the library has migration 0006, a decision about a finding (**TRUE POSITIVE**, **FALSE POSITIVE** or **REMEDIATED**) is the organization's. **Findings**, the report reader and **Evidence & paths** show every member the latest one, who made it and when. Open **Decided** on a finding in the reader to see all of them, with their reasons and evidence.

- **Administrators and analysts** decide, on the evidence page, as before. The same rules hold: a false positive needs verified safe behaviour, a closed finding is reopened only with new evidence against what closed it, and a remediation needs verified evidence.
- **If somebody else decided after you opened the finding**, nothing is saved, and Threatlint says who it was. Look at their decision, then decide again.
- **A decision is about one finding of one report.** The same weakness in another report, or in a new review, is decided on its own. If a report is published again and a finding in it says something else, that finding is undecided again.
- **The pages follow** what others decide within about a minute while you see them.
- **Only findings of the organization's reports** can be decided while it is open, once the report is delivered. A finding of a scan or an import that is on this computer only cannot.
- **Offline**, the pages show the last decisions that Threatlint read, with their time, or say that the decisions could not be read. Nothing can be decided.
- **Decisions you made on this computer** without an organization stay here. They are never uploaded, and do not show while an organization is open. The same is true of decisions that an earlier version kept on this computer under an organization: they are no longer shown.

Reasons and quoted evidence are stored like the reports, so every member can read them. Do not put secrets in them.

### Work on another member's report

Administrators and analysts choose **Work on this report** in the report reader. Threatlint makes a working copy on this computer: you can then ask about the report, triage and decide its findings, tune a scanner, attach a Finding Review to ServiceNow, and download one-page summaries.

- **The copy is not your report.** It is not in your lists, and is never published. A Finding Review you make from it is a new report of yours, whose source names the report it was made from.
- **It is the version you opened.** If the report is published again, the reader says **There is a newer version of this report**, and **Work on the newest version** opens that one. What you made from the older one stays.
- **The source code is not on this computer.** Reviews and scans that read code say so: open the repository here for them. A Finding Review works from what the report says.
- **Tickets** still cannot be made or changed while an organization is open: Threatlint only reads its trackers, for triage and reviews.
- **It shows only to you, in that organization.** If you lose access, it is no longer shown. Like all other work, its files stay on this computer's disk (see [Limits of organizations](#limits-of-organizations)).

Reports of the ServiceNow AVIT review are never shared, so there is nothing to work on.

### Connections of an organization {#connections-and-settings-of-an-organization}

When the library has migration 0005, **Settings → Integrations** shows the connections of the open organization. Every member sees the same.

- **Administrators** add, change and remove connections, choose the default of each provider, and choose the [organization model](#the-organization-model). If somebody else changed a connection or that choice after you opened it, Threatlint saves nothing and says who changed it.
- **Analysts and viewers** see the same page, read-only: each connection's address and fields, who changed it and when, and its **History**.
- **A token, password or key** is never shown to anyone. The page says who saved it and when. If the address or account it belongs to changes, it must be entered again.
- **A tracker, source or model connection that somebody adds, or that goes to another address**, is announced to every other member the next time they open Threatlint, with the address and the name of the person who did it.
- **Your own connections**, saved on this computer, stay for work without an organization. They are not listed while an organization is open.

Threatlint uses the saved connections for source control, Jira, Azure Boards and GitHub Issues for every administrator and analyst while the organization is open: in **Connect source**, in reviews that read repositories or tickets, and in **Triage tickets**. Nobody enters the token again. If the organization has no such connection, Threatlint says so and does not use your own. Administrators can **Test** a connection. A connection shows **Saved** or **No token**. What is not used yet is under [Limits of organizations](#limits-of-organizations).

- **Tokens are encrypted by the library's credential service**, which the library owner sets up ([Saved tokens](../deploy/supabase/README.md#saved-tokens-the-credential-service)). Until then, a connection can be saved without its token.
- **When you use a connection, your computer receives its token**, also when **Connect source** connects the organization's sources as it opens. Threatlint does not show it or write it to disk, and keeps it in memory for as long as the source is connected, but somebody who controls the computer could read it.
- **When someone leaves or is made a viewer**, administrators see **Tokens to replace** on the same page, and under **Roles & access** right after the change: the tokens that person's computer received. Create a new one at the service and revoke the old one there, then save the new one here. An entry goes away when a new one is saved or the connection is removed, even if the old one still works at the service: removing a connection here does not revoke its token.

**Company AWS sign-in**, under **On this computer**, is not part of the organization's configuration.

### The organization model {#the-organization-model}

An administrator can choose one model for the whole organization. Members then start reviews without a key of their own. The library needs [migration 0009](../deploy/supabase/README.md#the-organizations-model-migration-0009).

**To choose it (administrators):**

1. Open **Settings → Integrations** and go to **Model services**.
2. Choose **Connect** on the service: Anthropic, OpenAI, Google Gemini, xAI Grok, Amazon Bedrock or Microsoft Foundry.
3. Enter the API key, choose **Load models**, and pick a model. Every model the key can use is allowed. For Microsoft Foundry, and for Claude on Amazon Bedrock, type its name.
4. Leave **Use as the organization model** ticked, and save.

To choose another connection later, press **Use for the organization** on it. The line above the services names the current **Organization model**. If you remove or turn off its connection, or take away its model, the organization has no model until you choose another; Threatlint asks first.

**What members see:** **Settings → General** shows the organization's model, whose key it runs with and where code is sent. Each person can [use their own model instead](model-providers.md#use-the-organization-model). Viewers see it too, but cannot start reviews.

- **The computer of whoever starts a review receives the key**, as with every other connection: the library records it, and Threatlint does not show it or write it to disk. It is asked for again for each run. Limit and watch the key at its service, since all its use is paid there.
- **Reviews, independent reviews (as the main model), chat, triage, scanner sets, imports and \*-Shell reviews** can run with it. Closing Semgrep findings as false positives works only with an Anthropic key without a gateway address.
- **The CLI and Threatlint's MCP tools** do not use it; they keep their own provider.
- **If the service refuses the key or the model**, the page says so, and nothing runs with another key.

### Switch organizations

Choose another organization in the menu at the top right. The page loads again with its reports. If a review runs in the window, it loads again when the review ends.

### Reports that wait to be delivered

Threatlint delivers each report in the background, also to an organization that is not open. A report that cannot be delivered yet waits on this computer. The menu then says, for example, **2 reports are waiting to be delivered…**; choose it to see for which organization and why, or look in **Settings → General → Team library**:

- the organization cannot be reached: they go out once it can be;
- GitHub could not confirm that you are still a member: they go out once it does;
- the organization is suspended, or its library or your own limit is full: they go out when that ends;
- you are a viewer now, or no longer in the organization: they go out only if you may write there again.

With the organization open, the **Report library** and **Findings** also say so. If you sign out before a report is delivered, it goes out after you sign in again with the same GitHub account.

### No organization open

After **Work without an organization** or **Not now**, or signed out with `npm start`, both sections show your own reports on this computer: those of work you started with no organization open. Reports made for an organization are not among them.

### Metrics of an organization

With an organization open, **Metrics** counts every report in its library, whoever made it, and every member sees the same numbers. Its workspaces are the repositories named in the reports. Your own work and other organizations are not in the numbers, and a report that still waits to be delivered is counted once it has arrived.

- The page looks for changes every minute while you see it, and when you return to it. It reads the numbers again only when the library has changed.
- When newer numbers cannot be read, the last complete ones stay, with their time. Without any, the page says why. It never shows a part of the numbers.
- **Export CSV** downloads the findings of the organization, whose name is in the file name.
- The numbers use the organization's latest decisions. Without migration 0006 they use what each report says.
- [Times found](reports.md#times-found) counts the reports of every member. Without migration 0007 it says **Not counted**, and the metrics for it are empty.
- Findings synced from defect trackers, runtime scans, repository risk over time and dashboards of your own are marked as not yet available. What you have of these stays on this computer, and is there with no organization open.

The numbers are kept in memory only. Threatlint drops them when you open another organization, sign out, or lose access.

### Delete from an organization

**Delete…** removes a report for everyone in the organization, and the copy on this computer if you made it here. It is never delivered again. A report that still waits is only removed from this computer. While that very report is being delivered, the delete waits for that and then removes it; the delivery of other reports does not hold it up.

### Offline, suspended, or no longer a member

- **Offline:** Threatlint says that the organization cannot be reached, and shows only your reports that wait on this computer to be delivered to it. Other people's reports are not kept on your computer, so an empty list does not mean that the organization has none.
- **Suspended:** the library owner can suspend an organization. Its reports can still be read. Work that runs for it stops, nothing new can be started there, and finished reports wait on this computer until that ends.
- **Paused:** GitHub could not confirm that you are still a member: see [Members of a GitHub organization](#members-of-a-github-organization).
- **No longer a member:** Threatlint says **You no longer have access to Acme. What you made for it stays there.** If you leave or are removed, you can no longer see or delete its reports.

### Limits of organizations

- A report that someone has downloaded cannot be recalled.
- An AI tool connected over [stdio](mcp.md#with-the-threatlint-app-running) works in the open organization only while Threatlint runs. While it is closed with an organization open, the tool's calls are refused.
- A changed role, or a suspension, shows within about a minute while a Threatlint window is visible. Otherwise it shows at the next sync, at most 10 minutes later, or when the library refuses something.
- Workspaces, conversations, scans, imports, review sets and findings on this computer show only to the person, and in the organization, they were made for. Anyone who uses the same operating-system account can still read the files on its disk: use separate accounts for people who share a computer.
- Sidekick results, dashboards, saved tracker lists and tuning notes on this computer are not yet kept apart by organization.
- The last 25 runtime scans and the last 12 finished review sets are counted for the whole computer: newer ones of another organization push out older ones.
- Attack paths and the evidence of scans stay on this computer: other members do not see them.
- The disposition filter of **Findings** uses what the reports say, not the shared decisions.
- If the library does not have migration 0006, the pages say that it cannot keep shared decisions yet, and nothing can be decided while an organization is open.
- **Metrics** of an organization does not count tracker findings or runtime scans yet, and dashboards of your own cannot be made there yet.
- If the library does not have migration 0009, no organization model can be chosen, and each person uses a model of their own. The pages say so.
- Scanners still use the keys and sign-ins of this computer, also while an organization is open, and so does a model of your own. Repositories do not: a review set reads them with the organization's connections only, and fails for a repository that none of them covers. The organization's saved connections for DefectDojo, SonarQube, Semgrep and ServiceNow are not used yet. A connection to a model service is used only as the organization model.
- **History** is on the card of a connection, so the page does not show the history of one that was removed.
- If the library does not have migration 0005, **Integrations** says so while an organization is open, and shows no connections.
- **Findings** shows no tickets of an organization yet. **Issue management** and the ticket forms say so: neither the organization's trackers nor your own can be used there.
- A source that is connected stays connected for up to 30 seconds after an administrator changes, turns off or removes its connection.
- Two people or organizations on one computer that review the same DefectDojo or SonarQube finding at the same time each get their own review of it, one after the other.
- Reports of an organization you created and then deleted keep counting toward your own limits. Only the library owner can make room for them.
- Two Workbenches that use the same storage folder at the same time each remember the open organization. The one that saves last wins.

## Sign out

Choose **Sign out** at the top right or in **Settings → General → Team library**. The desktop app returns to its login page; `npm start` loads the page again in local mode. Your reports stay in the library; your sign-in is removed from this computer. Signing out also ends a GitHub sign-in that is still in progress.

## Limits

- **Programs running as you can use the sign-in.** The Workbench's local server accepts requests from this computer only, and only with the secret made at each launch: the desktop app gives it only to its own window, and `npm start` to the tabs opened from its launch link and to the `launch-secret` file in its data folder, which only you can read (on Windows, for a data folder outside your user profile or reached by a link, the file is in [a folder of your profile](workbench.md#a-data-folder-outside-your-windows-profile)). Both also keep an `mcp-secret` file in the same place while they run, which lets an AI tool connected through stdio use [Threatlint's MCP tools](mcp.md#with-the-threatlint-app-running) and nothing else. A program running under your account can still read these files, or the saved sign-in, and so read or publish to the library as you while you are signed in. Sign out on a shared computer.
- **A sign-in lasts until you sign out.** Supabase refresh tokens do not expire on their own. Threatlint Desktop stores yours with the operating system's protected storage where it is available and unlocked, and otherwise in a file readable only by you (`shared-library.json` in the app's data folder), encrypted with the `secrets.key` beside it (see [Secrets at rest](workbench.md#secrets-at-rest)). The library owner can cut access at once by removing your membership.
- **Deleted reports can remain in backups.** Deleting removes a report from the library, but copies may stay in the Supabase project's backups for as long as the project keeps them.
- **Everything shared goes to the named project.** Settings, the sign-in banner, the login page and the welcome dialog name the Supabase project your reports are stored in, and Settings and the banner say that deleted reports may remain in its backups. Check it before you sign in.
- **A GitHub sign-in can be caught by another program on this computer.** Supabase sends a finished sign-in to any loopback address (`127.0.0.1`, `127.0.0.2`, `[::1]` and others) a sign-in link names, not only to Threatlint, and even to another scheme with such a host (`threatlint://127.0.0.1/…`), which your browser hands to the operating system. A program run by any user of this computer can listen there, and a crafted sign-in link that you open, or a GitHub sign-in link that someone else started, can deliver your sign-in to it. Once you have approved the app, GitHub usually finishes such a link without showing a page. Threatlint opens only its own one-time link, and asks **Continue as @login?** before it keeps any sign-in, so another person's GitHub account is never signed in here without your answer. It cannot stop a link someone sends you: never open a sign-in link Threatlint did not show you. A sign-in caught this way lasts until it is signed out at the project, unless the library owner limits how long sign-ins last ([Turn it on](../deploy/supabase/README.md#turn-it-on), step 3).
- **Switching a library to GitHub removes a saved email sign-in first.** At the first start with GitHub sign-in, Threatlint deletes the email sign-in saved on this computer, then asks the project to end it. If Threatlint quits before the project answers, that sign-in stays valid at the project until the owner removes it, although nothing on this computer holds it any more.
- **An older Threatlint does not know a GitHub sign-in.** If you install a Threatlint from before GitHub sign-in by hand, on a computer where someone signed in with GitHub, it ignores that sign-in. When a newer Threatlint takes the sign-in up again, it shares according to the answer that person gave before, which can include reports saved with the older build. Released updates only move forward, so this needs a hand-installed older build.

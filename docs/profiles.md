---
title: Profiles and saved settings
description: Sign in to a personal or company workspace and understand where Threatlint saves your settings.
---

# Profiles and saved settings

:::info At a glance
- **What it's for:** How sign-in works and which settings are saved where: personal, company and desktop profiles.
- **Who it's for:** Web app users, and administrators who manage company members.
- **Before you start:** A sign-in for the web app or the desktop app: both open on a login page. The Workbench you run with `npm start` works without one.
:::

The web app saves your work to a signed-in profile. The desktop app asks you to sign in as well, and keeps one set of settings and reports for each operating-system user on your computer.

## Sign in to the web app

1. Open [app.threatlint.dev](https://app.threatlint.dev).
2. Choose an available sign-in provider, or use your organization's SSO connection.
3. Complete sign-in with that provider and return to Threatlint.
4. Check the signed-in profile in the top bar before opening a repository or changing settings.

Threatlint does not offer local username-and-password accounts. Your identity provider manages your password and any verification steps. Only configured providers appear on the sign-in screen.

To end your Threatlint session, choose **Sign out** in the top bar. Logging out does not delete saved settings or reports. Your identity provider may keep its own session, so signing in again can reuse that provider account.

## Sign in to the desktop app

Threatlint Desktop requires a sign-in. It opens on its login page whenever nobody is signed in, and starts no work before that:

- **Continue with GitHub** signs in to your [team library](shared-library.md). GitHub opens in your browser, and back in Threatlint you confirm the account (**Continue as @login?**) before anything is saved.
- For a library that signs in with an email code, the page asks for your work email address and then for the code.

You stay signed in the next time the app opens, also when you are offline.

**Sign out** at the top right returns to the login page. It also comes back when the library ends your sign-in. Work that runs goes on behind it, and what you typed is still there when you sign in again with the same account.

If your account is not a member of the library, the page says so. Ask the library owner to add you, or choose **Use another account**.

### If the app says that it cannot sign in

**This copy of Threatlint cannot sign in** means that the app does not know which team library to use:

- If you downloaded the app, install the [latest desktop release](https://github.com/Threatlint/threatlint/releases/tag/desktop-latest).
- If your administrator gave you settings for Threatlint, put `supabaseUrl`, `supabasePublishableKey` and `supabaseSignIn` in `~/.threatlint/org.json`, then quit Threatlint and open it again ([Connect Threatlint to the library](shared-library.md#connect-threatlint-to-the-library)). When the page also names a setting that is not valid, correct that one.

A run from a source checkout (`npm --prefix web run desktop`) has no library until you set one the same way.

### Use Threatlint without a sign-in

The Workbench that you start with `npm start` needs no Threatlint account: choose **Continue without signing in** if it offers a sign-in. See [Install Threatlint](setup.md#install-from-this-checkout).

### Who shares this computer

Everyone who uses the same operating-system account on a computer shares its settings, reports and saved connections, so give each person their own operating-system account if their work must stay apart.

Connecting a private repository, using a model service, or updating a remote tracker may require credentials for that service, besides your Threatlint sign-in.

### What signing in changes

Signing in or out never moves or copies your work: the Workbench keeps one set of reports and settings for the operating-system account, signed in or not. Reports saved while nobody was signed in are shared only when you choose to. On a computer where someone else has signed in to the library under the same operating-system account, the reports already there when you sign in stay on it. [Share reports with your team](shared-library.md) explains what is shared and when.

### Reports from the previous sign-in

From 18 December until this release, the desktop app asked for a Threatlint sign-in and kept each signed-in account's reports in a folder of its own. The first time the new release starts, it moves them back:

- If one account signed in on the computer and nothing was saved outside it since, that account's folder becomes the desktop app's folder again. The folder from before the sign-in is kept beside it as `workbench-before-sign-in-<date>`.
- Otherwise every account's folder stays where it is, under `accounts/<id>/workbench`, and Threatlint says so once, with **Show folder** to open it. Your team library sign-in is cleared when it may have been used from one of those folders: sign in again on the login page.

If another program holds one of the files at that start, so the folders cannot be moved yet, Threatlint says where the reports are and tries again the next time it starts.

Nothing is deleted. The folders are in the desktop app's data folder: `~/Library/Application Support/threatlint-web` on macOS, `%APPDATA%\threatlint-web` on Windows and `~/.config/threatlint-web` on Linux. To use a kept folder instead:

1. Quit Threatlint.
2. Rename `workbench` in that folder to another name, so you keep it.
3. Rename the folder you want (for example `accounts/<id>/workbench`) to `workbench`, and move it next to the other one if it is in `accounts`.
4. Open Threatlint. Its reports open from their new place.

A run from a source checkout (`npm run desktop`) uses the same data folder as the installed app, so it moves the folders back in the same way the first time it finds them.

If you ran the desktop app from a source checkout between 18 December and this release, `threatlint://` setup links may still open that checkout. On macOS and Windows, the next run from the checkout lets go of them. Then open the installed app once, and it takes them back. On Linux, open the installed app once, or run `xdg-mime default <the installed app's .desktop file> x-scheme-handler/threatlint`.

## Choose an organization

Sign in with your provider first. Threatlint checks the organizations your exact sign-in identity belongs to:

- One organization opens automatically.
- Several organizations appear in a workspace chooser.
- With no organization membership, you can create an organization or continue with your personal workspace.

You do not need to enter an organization slug. An existing company entry link still opens that organization's sign-in flow. Use **Workspaces** in the top bar to switch between your organization and personal profiles.

An administrator must add the identity you use. An email address at the company domain does not enroll you automatically, and accounts from different providers are not linked by email. If you were added through GitHub, use that GitHub identity to sign in.

If membership discovery is unavailable, retry or continue personally. An unavailable directory is not treated as an empty membership list.

## Create an organization

If you do not belong to an organization, enter its display name and choose **Create organization** after sign-in. Threatlint creates the workspace, makes you its first administrator, and takes you through organization sign-in. The workspace address is generated for you.

Organization creation does not enable automatic membership. Invite each teammate deliberately. If you were invited to an existing organization, open the link in the invitation email instead of creating one.

## Manage members and access

Organization administrators can open **Settings → Roles & access** to see every member, including people who have not opened the Workbench yet.

1. To add a teammate, enter their email address under **Invite a member**, choose a role (Viewer by default), then choose **Send invitation**. They do not need to have signed in before.
2. They get an email from support@threatlint.dev with a link that works once and lasts 7 days. They open it and sign in with GitHub, Apple or your single sign-on.
3. If the account they sign in with has a verified email that matches the invitation, they join right away. Otherwise, and for every Administrator invitation, the invitation appears under **Pending invitations** with the account that used it. Choose **Approve** to add that account, or **Decline**.
4. Use **Resend** to send a new link (the old one stops working), or **Revoke** to cancel an invitation.
5. To change an existing member's role, choose the role on their row and select **Save role**.
6. To revoke membership, select **Remove access** and confirm.

Approve only an account you recognize: it gets the invited role in this organization. To bring back a person whose access was removed, invite them again: when they use the removed account, the invitation waits for approval and says the account was removed before. Approving it restores their access.

| Role | Access |
| --- | --- |
| Administrator | Manage members, shared integrations and settings; run reviews and manage findings |
| Analyst | Run reviews, choose personal models, and manage findings and tickets |
| Viewer | Read findings and reports |

Role changes apply to subsequent requests. Removal, or a change to Viewer, also stops reviews, imports, and jobs running in that person's company Workbench. Removal ends organization sessions without deleting the person's personal profile. At least one administrator must remain. A failed identity-provider removal can leave the member listed with access blocked; **Restore access** is a separate, deliberate action.

## Understand what is separate

| Scope | What to expect |
| --- | --- |
| Personal web profile | Your saved preferences, model settings, checkouts, and reports |
| Company web profile | Your own preferences, model settings, checkouts, and reports within that company |
| Company integrations | Connections and tracked ticket records can be shared within the company, subject to your role |
| Desktop | Settings and reports in the current operating-system user's local profile |

Personal and company profiles remain separate even when you use the same sign-in identity. Different provider identities can also be separate accounts. Settings do not automatically copy between profiles, providers, or the desktop app.

## Save and check your settings

1. Confirm the intended personal or company profile in the top bar.
2. Open **Settings**, make the change, and save it using that section's controls.
3. Reopen the section to check the saved value. The **Guided** or **Advanced** experience choice also persists for that profile.

If a preference appears to be missing, check the profile before changing it again. For model credentials and provider-specific behavior, see [Model providers](model-providers.md).

Nonsecret model preferences persist, with your choice between the organization's model and your own for each organization. Model API keys entered for a review stay in browser-session memory; they are not saved as ordinary preferences. Integration credentials persist only when explicitly saved through their settings forms.

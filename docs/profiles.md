---
title: Profiles and saved settings
description: Sign in to a personal or company workspace and understand where Threatlint saves your settings.
---

# Profiles and saved settings

:::info At a glance
- **What it's for:** How sign-in works and which settings are saved where: personal, company and desktop profiles.
- **Who it's for:** Web app users, and administrators who manage company members.
- **Before you start:** A sign-in for the web app. The desktop app needs no account; signing it in to your organization is optional.
:::

The web app saves your work to a signed-in profile. The desktop app uses your local operating-system user profile and works without a Threatlint login. You can also sign the desktop app in with your web account to open your organization's members, roles and report library; see [Open your organization in the desktop app](#open-your-organization-in-the-desktop-app).

## Sign in to the web app

1. Open [app.threatlint.dev](https://app.threatlint.dev).
2. Choose an available sign-in provider, or use your organization's SSO connection.
3. Complete sign-in with that provider and return to Threatlint.
4. Check the signed-in profile in the top bar before opening a repository or changing settings.

Threatlint does not offer local username-and-password accounts. Your identity provider manages your password and any verification steps. Only configured providers appear on the sign-in screen.

To end your Threatlint session, choose **Sign out** in the top bar. Logging out does not delete saved settings or reports. Your identity provider may keep its own session, so signing in again can reuse that provider account.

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
| Desktop | Settings and reports in the current operating-system user's local profile. Signed in to an organization, the Report library and **Roles & access** show that organization's |

Personal and company profiles remain separate even when you use the same sign-in identity. Different provider identities can also be separate accounts. Settings do not automatically copy between profiles, providers, or the desktop app.

## Save and check your settings

1. Confirm the intended personal or company profile in the top bar.
2. Open **Settings**, make the change, and save it using that section's controls.
3. Reopen the section to check the saved value. The **Guided** or **Advanced** experience choice also persists for that profile.

If a preference appears to be missing, check the profile before changing it again. For model credentials and provider-specific behavior, see [Model providers](model-providers.md).

Nonsecret model preferences persist. Model API keys entered for a review stay in browser-session memory; they are not saved as ordinary preferences. Integration credentials persist only when explicitly saved through their settings forms.

## Work on the desktop without login

Open the installed desktop app and select a local repository. You can run local source scans without a Threatlint account or model provider. Connecting a private repository, using a model service, or updating a remote tracker may require credentials for that service.

See [Install Threatlint](setup.md) and [Scan source code](security-scanner.md) for desktop setup.

## Open your organization in the desktop app

Signing the desktop app in is optional. It uses the same account and the same organizations as the web app.

1. Open **Settings → General → Organization**. If it says organization sign-in is not available, the Threatlint you sign in to does not offer it yet; everything else keeps working.
2. Choose one of the sign-in methods offered, such as **Continue with GitHub** or **Continue with SSO**. Your default browser opens the same sign-in page as the web app. If you are already signed in there, it may not ask again.
3. Finish signing in, then return to Threatlint. The browser page says **Return to Threatlint to continue**. Sign-in waits for up to 5 minutes; **Cancel sign-in** stops it sooner.
4. If your account belongs to exactly one organization, it opens on its own. If it belongs to several, choose **Choose organization** and pick one. With none, you stay signed in to your personal account. Threatlint reloads, and the top bar shows the organization and your name.

Signed in to an organization:

- **Settings → Roles & access** lists the organization's members. Administrators manage them as on the web.
- **Findings** and the **Report library** list the organization's reports, the same as on the web. If Threatlint on the web cannot be reached, they show the reports saved on this computer and say so.
- Reviews and scans still run on this computer, and their reports are saved here. The desktop app does not publish them to the organization's library yet.
- Your role is the one you have in the organization. Threatlint on the web checks it on every request.

To switch, choose **Workspaces** in the top bar. To accept an invitation, open the invitation link in your browser and sign in on the web first, then choose the organization in the desktop app. If the organization refuses the account you signed in with, Threatlint signs you out and says **That account isn’t a member of this organization**, as the web login page does; sign in with the account the administrator added.

**Sign out** in the top bar, or in **Settings → General → Organization**, ends the desktop app's sign-in. It does not sign you out of the web app or of your identity provider in the browser. Threatlint reloads in local mode, and your reports stay on this computer.

The desktop app keeps its sign-in in `organization-sign-in.json` in its data folder, protected with the operating system's secure storage where it is available. Otherwise Settings says the sign-in is kept in a file only your account can read. The page never sees a sign-in token. The sign-in renews itself in the background; when it cannot, Settings says **Your organization sign-in has ended. Sign in again to continue.** If an administrator removes you from the organization, the desktop app's access ends too.

The desktop app signs in to [app.threatlint.dev](https://app.threatlint.dev) unless your administrator points it at your company's own deployment (see [Desktop app sign-in](web-app.md#desktop-app-sign-in)). As with the [team library](shared-library.md#limits), any program on your computer can ask the Workbench's local server to act as you while you are signed in. Sign out on a shared computer.

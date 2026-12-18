---
title: Profiles and saved settings
description: Sign in to a personal or company workspace and understand where Threatlint saves your settings.
---

# Profiles and saved settings

:::info At a glance
- **What it's for:** How sign-in works and which settings are saved where: personal, company and desktop profiles.
- **Who it's for:** Web app users, and administrators who manage company members.
- **Before you start:** A sign-in for the web app. The desktop app uses the same sign-in.
:::

The web app saves your work to a signed-in profile. The desktop app asks for the same Threatlint sign-in and keeps each signed-in account's work in its own folder on your computer.

## Sign in to the web app

1. Open [app.threatlint.dev](https://app.threatlint.dev).
2. Choose an available sign-in provider, or use your organization's SSO connection.
3. Complete sign-in with that provider and return to Threatlint.
4. Check the signed-in profile in the top bar before opening a repository or changing settings.

Threatlint does not offer local username-and-password accounts. Your identity provider manages your password and any verification steps. Only configured providers appear on the sign-in screen.

To end your Threatlint session, choose **Sign out** in the top bar. Logging out does not delete saved settings or reports. Your identity provider may keep its own session, so signing in again can reuse that provider account.

## Sign in to the desktop app

1. Open Threatlint Desktop.
2. Choose a sign-in option: the same ones the web app offers. Anonymous workspaces are a web-only option.
3. Your browser opens. Complete sign-in there, then return to Threatlint.
4. Check your name in the top bar before opening a repository or changing settings.

When your computer's keychain is available, Threatlint keeps the sign-in sealed there, so the next launch opens without asking. Without a keychain, every launch asks you to sign in. To switch accounts, choose **Sign out** in the top bar or **File → Sign Out**: Threatlint forgets the kept sign-in, ends the session in your browser and starts again at the sign-in. Each account's settings and reports stay in that account's own folder; signing out does not delete them.

If you used the desktop app before it asked for a sign-in, the first account to sign in on that computer starts with a copy of those settings and reports. The original folder is left as it was, and later accounts start empty.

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
| Desktop | Settings and reports in the signed-in account's own folder on this computer |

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

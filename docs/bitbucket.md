---
title: "Bitbucket Cloud and Data Center"
description: "Connect Bitbucket workspaces and servers to browse and review repositories, scan for *-Shell exposures, and open proposed-fix pull requests."
---

# Bitbucket Cloud and Data Center

:::info At a glance
- **What it's for:** Connect Bitbucket Cloud or Data Center to browse, review and scan repositories and open proposed-fix pull requests.
- **Who it's for:** Teams whose code is in Bitbucket.
- **Before you start:** A Bitbucket API or access token with repository read access (write access only for pull requests).
:::

Threatlint works with Bitbucket Cloud (bitbucket.org) and self-hosted Bitbucket Data Center the same way it works with GitHub and Azure DevOps. You can:

- browse and check out repositories for a review
- scan every repository and branch for \*-Shell exposures
- check out the repository a ServiceNow AVIT names
- open a proposed-fix pull request after a confirmed true positive

To run agents in Bitbucket Pipelines or Jenkins, see [Reusable CI templates](ci-templates.md#bitbucket-pipelines).

## Tokens

| Edition | Token | Read access | Also needed for fix PRs |
| --- | --- | --- | --- |
| Bitbucket Cloud | **API token with scopes** (Atlassian account settings → Security), used with your Atlassian account email | `read:repository:bitbucket` | `write:repository:bitbucket`, `write:pullrequest:bitbucket` |
| Bitbucket Cloud | **Workspace, project or repository access token**, used without an email | Repositories: Read | Repositories: Write, Pull requests: Write |
| Bitbucket Data Center | **HTTP access token** (Manage account → HTTP access tokens, or a project/repository token) | Repository read | Repository write |

Bitbucket Cloud app passwords stopped working in July 2026 and aren't supported. Threatlint sends a Cloud API token with your email over Basic authentication. It sends access tokens and Data Center tokens as Bearer tokens, both for API calls and for Git over HTTPS. A token never appears in a URL, a log, or a response.

## Connect in the Workbench

1. In **Review code**, choose **Connect source**, then **Add new source**.
2. Choose **Bitbucket Cloud** or **Bitbucket Data Center**.
   - **Cloud:** enter the workspace ID (the part after `bitbucket.org/`). Enter your Atlassian account email if the token is an API token; leave it empty for an access token.
   - **Data Center:** enter the server's `https://` address, including any context path such as `https://git.example.com/bitbucket`.
3. Paste the token and choose **Connect source**.

Session connections live in memory only. To connect automatically after a restart, save a connection in **Settings → Integrations** or save the token with the CLI below. The Workbench then connects every saved workspace and server whenever it lists sources. A saved source that can't connect stays in the list, marked with the reason.

### Save a connection in Settings → Integrations

Choose **Connect** (or **Add connection**) on the **Bitbucket** row, then choose the **Hosting**: **Bitbucket Cloud** asks for the workspace, an optional Atlassian account email and the token; **Bitbucket Data Center** asks for the server's `https://` address and an HTTP access token. Threatlint tests the connection before it saves it and encrypts the token. Add one connection per workspace or server, and use **Set default** on a card to choose the default for its hosting. **Use in Connect source** on a card activates it for your profile.

### Private Data Center servers

A Data Center server on a private network is allowed in the desktop app and local installs. A hosted, multi-tenant Workbench blocks private, loopback and link-local addresses, so one user can't reach the host's internal network. The connection fails with "resolves to a private network address". An operator who runs a single-tenant hosted Workbench can set `THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1` to allow private servers. Loopback and link-local addresses are always refused.

## Save credentials (CLI)

```bash
# Bitbucket Cloud, API token (prompts for the token without echoing it)
threatlint bitbucket login --workspace acme --email you@example.com

# Bitbucket Cloud, workspace or repository access token
threatlint bitbucket login --workspace acme

# Bitbucket Data Center
threatlint bitbucket login --base-url https://git.example.com/bitbucket

threatlint bitbucket status          # saved workspaces and servers; never prints a token
threatlint bitbucket logout --workspace acme
```

Each token is validated before it's saved, and one token is kept per workspace or server. Tokens go to the OS credential store when `keyring` is installed, otherwise to `bitbucket.json` in `THREATLINT_HOME` (default `~/.threatlint`), which only you can read ([on Windows](workbench.md#a-data-folder-outside-your-windows-profile), in your user profile or a folder that you close), with the token encrypted (see [Secrets at rest](workbench.md#secrets-at-rest)). In CI, `THREATLINT_BITBUCKET_TOKEN` (with `THREATLINT_BITBUCKET_EMAIL` for a Cloud API token) takes precedence for the one target it belongs to: the Data Center server `THREATLINT_BITBUCKET_URL` names, or Bitbucket Cloud when `THREATLINT_BITBUCKET_URL` isn't set. It is never sent to a server that an AVIT names, because AVIT text is untrusted, and every other workspace or server uses its saved token. To use the environment token with your own Data Center server, set `THREATLINT_BITBUCKET_URL` to that server's base URL. When the token is withheld, the error names the variable and the `threatlint bitbucket login` command. For Bitbucket Cloud the command names the workspace; for Data Center it carries the server's URL only when you configured that server, and a placeholder otherwise. The error also names the repository the AVIT gave, so check that it is yours before you save a token for it, and set `THREATLINT_BITBUCKET_URL` only to a server you control.

## \*-Shell scans

Choose Bitbucket sources on the **\*-Shell exposure** page like any other source. Name selected repositories as `workspace/repository` (Cloud) or `PROJECT/repository` (Data Center). The collector lists each branch's files through the Bitbucket API and downloads only manifests, lockfiles and runtime pins; nothing is cloned. From the CLI, `threatlint detect-xshell fleet --all --connection bitbucket` uses the saved tokens.

## ServiceNow AVITs

Set the AVIT's **SCM Tool** to one of:

| SCM Tool | Fields | Repository |
| --- | --- | --- |
| `Bitbucket` or `Bitbucket Cloud` | Organization Name = workspace, Repository = slug | `https://bitbucket.org/{workspace}/{repository}` |
| `Bitbucket Data Center`, `Bitbucket Server` or `Stash` | Project Name = project key, Repository = slug; Organization Name may hold the server URL | `{server}/scm/{project}/{repository}.git` |

When the Organization Name doesn't hold a server URL, Threatlint uses `THREATLINT_BITBUCKET_URL` or the single Data Center server saved with `threatlint bitbucket login --base-url`.

## Proposed-fix pull requests

After a confirmed true positive, Threatlint opens a Bitbucket fix PR the same way it does for GitHub and Azure DevOps:

1. It rebuilds the validated fix in a temporary object store and commits it deterministically, so the same proposal always produces the same commit.
2. It pushes only that commit to a `threatlint/<avit>-<fingerprint>` branch. Your checkout and its refs are never changed.
3. It opens one published pull request against the reviewed branch. The developers who most recently changed those files are asked to review it when their commits are linked to a Bitbucket user.

If Bitbucket rejects a reviewer, for example the token's own user, the PR is still opened and that person is listed as unresolved. Existing branches and PRs are reused, never overwritten. Nothing is approved or merged.

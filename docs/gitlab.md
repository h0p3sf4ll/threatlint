---
title: "GitLab"
description: "Connect GitLab.com or a self-managed GitLab instance to browse and review projects, scan for *-Shell exposures, open proposed-fix merge requests, and run agents in GitLab CI/CD."
---

# GitLab

:::info At a glance
- **What it's for:** Connect GitLab.com or your own GitLab instance to browse, review and scan projects, and open proposed-fix merge requests.
- **Who it's for:** Teams whose code is in GitLab.
- **Before you start:** A GitLab access token with `read_api` and `read_repository` (`api` and `write_repository` only for merge requests).
:::

Threatlint works with GitLab.com, GitLab Self-Managed and GitLab Dedicated the same way it works with GitHub, Azure DevOps and Bitbucket. You can:

- browse and check out projects for a review
- scan every project and branch for \*-Shell exposures
- check out the project a ServiceNow AVIT names
- open a proposed-fix merge request after a confirmed true positive

To run agents in GitLab CI/CD, see [Reusable CI templates](ci-templates.md#gitlab-cicd).

## Tokens

Use a **personal**, **group** or **project access token** (User settings → Access tokens, or the group's or project's Settings → Access tokens). Group and project tokens are the better fit for a team: they belong to a bot user and stop working when the group or project is removed.

| Use | Scopes | Role for a group or project token |
| --- | --- | --- |
| Browse, review and \*-Shell scans | `read_api`, `read_repository` | Reporter |
| Proposed-fix merge requests | `api`, `write_repository` | Developer |
| Merge request comments in CI | `api` | Reporter |

Threatlint sends the token as a Bearer token for API calls and as the `oauth2` password for Git over HTTPS. A token never appears in a URL, a log, or a response.

## Connect in the Workbench

1. In **Review code**, choose **Connect source**, then **Add new source**.
2. Choose **GitLab**.
   - **GitLab.com:** leave **Instance URL** empty.
   - **Self-managed or Dedicated:** enter the instance's `https://` address, including any port or relative URL root such as `https://git.example.com/gitlab`.
   - **Group (optional):** enter a group path such as `acme` or `acme/platform` to list only that group's projects, including its subgroups. Leave it empty to list every project the token is a member of.
3. Paste the token and choose **Connect source**.

Projects are named by their full path, so nested groups work: `acme/platform/payments-api`.

Session connections live in memory only. To connect automatically after a restart, save a connection in **Settings → Integrations** or save the token with the CLI below. The Workbench then connects every saved instance whenever it lists sources. A saved instance that can't connect stays in the list, marked with the reason.

### Save a connection in Settings → Integrations

Choose **Connect** (or **Add connection**) on the **GitLab** row. Leave **GitLab URL** empty for GitLab.com, or enter the `https://` address of your Self-Managed or Dedicated instance; enter an optional group, then the token. Threatlint tests the connection before it saves it and encrypts the token. Add one connection per instance or group, and use **Set default** on a card to choose the default. **Use in Connect source** on a card activates it for your profile.

### Private self-managed instances

An instance on a private network is allowed in the desktop app and local installs. A hosted, multi-tenant Workbench blocks private, loopback and link-local addresses, so one user can't reach the host's internal network. The connection fails with "resolves to a private network address". An operator who runs a single-tenant hosted Workbench can set `THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1` to allow private instances. Loopback and link-local addresses are always refused.

## Save credentials (CLI)

```bash
# GitLab.com (prompts for the token without echoing it)
threatlint gitlab login

# Self-managed or Dedicated
threatlint gitlab login --base-url https://git.example.com/gitlab

threatlint gitlab status          # saved instances; never prints a token
threatlint gitlab logout --base-url https://git.example.com/gitlab
```

Each token is validated before it's saved, and one token is kept per instance. Tokens go to the OS credential store when `keyring` is installed, otherwise to `gitlab.json` in `THREATLINT_HOME` (default `~/.threatlint`), which only you can read ([on Windows](workbench.md#a-data-folder-outside-your-windows-profile), in your user profile or a folder that you close), with the token encrypted (see [Secrets at rest](workbench.md#secrets-at-rest)). In CI, `THREATLINT_GITLAB_TOKEN` takes precedence for the instance named by `THREATLINT_GITLAB_URL` (GitLab.com when unset); it is never sent to another instance. `threatlint gitlab logout` without `--base-url` removes every saved instance.

## \*-Shell scans

Choose GitLab sources on the **\*-Shell exposure** page like any other source. Name selected projects by their full path, such as `acme/platform/payments-api`. The collector lists each branch's files through the GitLab API and downloads only manifests, lockfiles and runtime pins; nothing is cloned. From the CLI, `threatlint detect-xshell fleet --all --connection gitlab` uses the saved tokens.

## ServiceNow AVITs

Set the AVIT's **SCM Tool** to one of:

| SCM Tool | Instance |
| --- | --- |
| `GitLab.com` (or `GitLab SaaS`, `GitLab Cloud`) | Always `https://gitlab.com`. |
| `GitLab Self-Managed` or `GitLab Dedicated` (also `GitLab Server`, `GitLab Enterprise`, `GitLab EE`, `GitLab On-Premises`) | The `https://` URL in Organization Name, else `THREATLINT_GITLAB_URL`, else the one self-managed instance saved with `threatlint gitlab login --base-url`. |
| `GitLab` | The `https://` URL in Organization Name, else `THREATLINT_GITLAB_URL`, else the only saved instance, else `https://gitlab.com`. |

Put the group path (`acme` or `acme/platform`) in **Organization Name** and the project path in **Repository**; Repository may also hold the full path. When Organization Name holds the instance URL, put the group path in **Project Name**. Threatlint checks out `{instance}/{group}/{project}.git` with a credential scoped to that instance. The token needs `read_repository`.

## Proposed-fix merge requests

After a confirmed true positive, Threatlint opens a GitLab fix merge request the same way it opens pull requests for GitHub, Azure DevOps and Bitbucket:

1. It rebuilds the validated fix in a temporary object store and commits it deterministically, so the same proposal always produces the same commit.
2. It pushes only that commit to a `threatlint/<avit>-<fingerprint>` branch. Your checkout and its refs are never changed.
3. It opens one merge request against the reviewed branch, set to delete the source branch when merged. The developers who most recently changed those files are asked to review it when Threatlint can match their commits to a project member, by public email or an exact name. GitLab Free keeps one reviewer.

If GitLab rejects a reviewer, the merge request is still opened and that person is listed as unresolved. An open merge request for the same branch is reused, never overwritten. Nothing is approved or merged.

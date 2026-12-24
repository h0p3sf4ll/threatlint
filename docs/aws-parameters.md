---
title: Read secrets from AWS Parameter Store
description: Name an AWS Parameter Store parameter as the source of an integration secret instead of typing the secret into a form.
---

:::info At a glance
- **What it's for:** Connect an integration with a secret kept in AWS Parameter Store instead of typing it into a form.
- **Who it's for:** Teams that keep secrets in AWS.
- **Before you start:** An AWS account and a signed-in AWS CLI profile that can read the parameters.
:::

Each secret in a connect sub-card of **Settings → Integrations** can come from AWS Parameter Store. Threatlint reads the parameter you name on your machine, tests the integration with its value, and saves that value the way a typed secret for the integration is saved; the reference itself is not kept. After you rotate the parameter, connect the integration again so Threatlint saves the new value; this includes an Azure DevOps PAT saved on the **Azure DevOps** row. Only the CLI's Azure DevOps service account keeps a reference and reads its current value each time. The browser never receives the decrypted value. Teams can also use the CLI setup wizard to import shared configuration.

## Company sign-in (easiest)

If your administrator gave you a **setup code**, or your installer already includes your company's settings, you need no AWS CLI, Python or profile.

1. Open Threatlint Desktop and [sign in to the app](profiles.md#sign-in-to-the-desktop-app). A banner then offers **Sign in**; you can also use **Settings → Integrations → Company AWS sign-in**.
2. If asked, paste the setup code under **Company AWS sign-in** and choose **Save setup code**, or click the `threatlint://setup?c=…` link your administrator sent. Threatlint shows the sign-in portal and asks you to confirm before it saves anything. This is needed once.
3. Choose **Sign in with your company**. A private window of your default browser (Incognito, InPrivate, Private Window) opens the company sign-in page; approve it, including MFA. If no private window can open, Threatlint shows a link to paste into one. It never uses a normal window.
4. Return to Threatlint. In a connect sub-card, choose **AWS Parameter Store** as the secret's source and name the parameter: Threatlint reads it with your company session when you choose **Connect**. A reference that names an AWS CLI profile of its own is read with that profile instead.

The app talks to AWS IAM Identity Center and Parameter Store directly. The sign-in token and role credentials stay in memory only, and nothing is written to `~/.aws`. Nothing is loaded at sign-in: a parameter is read only when a connect form names it. If your sign-in has several AWS accounts or roles, the setup code must name the one to use.

### For administrators

Give people one of these. Neither contains a secret.

- **A setup link or code.** Base64url-encode this JSON. Share `threatlint://setup?c=<result>` as a link, or the bare result as a code that users paste once. The installed app registers the `threatlint://` scheme with the operating system:

  ```json
  {
    "awsStartUrl": "https://your-team.awsapps.com/start",
    "awsSsoRegion": "us-east-1",
    "awsAccountId": "123456789012",
    "awsRole": "ThreatlintReadOnly",
    "awsRegion": "us-west-2",
    "awsParameterPrefix": "/your-team/threatlint"
  }
  ```

  Threatlint no longer loads every key at sign-in, so `awsParameterPrefix` and a `"parameters"` list are accepted and saved but not read: tell people the parameter names to enter in each connect sub-card, for example `/your-team/threatlint/THREATLINT_DOJO_TOKEN`.

- **A company installer.** Put the same JSON in `web/build-assets/org.json` before running `npm --prefix web run desktop:dist`. It is packaged as `resources/org.json`, and users see **Sign in** on the company banner once they have [signed in to the app](profiles.md#sign-in-to-the-desktop-app), with nothing to paste. The desktop app requires that sign-in, so add the team library's project (`supabaseUrl`, `supabasePublishableKey` and `supabaseSignIn`, see [Connect Threatlint to the library](shared-library.md#connect-threatlint-to-the-library)) to the same file: without it, nobody can sign in to that copy. A copy built with this file does not update itself, because the public release would replace your settings: build and hand out a new installer for each version. Settings in a user's own `~/.threatlint/org.json` take precedence.

Grant the role `ssm:GetParameters` on the prefix and `kms:Decrypt` for SecureStrings.

## Before you start (AWS CLI path)

This section and the ones below describe the manual AWS CLI path, which still works for people who already use AWS profiles.

You need:

- [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), verified with `aws --version` in a new terminal.
- An AWS IAM Identity Center sign-in or another authorized AWS CLI session, started with `aws sso login` before you connect.
- The profile, parameter region, and exact parameter names or SSM ARNs supplied by your administrator.
- `ssm:GetParameters` and the relevant `kms:Decrypt` permission for encrypted values.

Threatlint reads named parameters with decryption. It does not enumerate or guess secrets across an AWS account. Store credential values as `SecureString` where appropriate.

Parameter Store is available in the desktop app and the local Workbench. Hosted web workspaces have no AWS session on their server, so they offer only typed secrets. See [Profiles](profiles.md) for the difference between local and hosted configuration.

## Use a parameter as a secret source

1. Open **Settings → Integrations** and choose **Connect** (or **Manage**) on the integration's row.
2. Beside the secret field, change the source from **Enter the secret** to **AWS Parameter Store**.
3. Enter the **Parameter name or SSM ARN**. **AWS CLI profile** and **Region** are optional; without them Threatlint uses your organization's configured profile and region.
4. Choose **Connect**. Threatlint reads the parameter, tests the integration with it, and saves the connection only if the test passes. A failure shows under the form and saves nothing.

The secret source is offered for the ServiceNow client secret, the Semgrep token, the DefectDojo and SonarQube tokens, the token of each Jira, Azure Boards, GitHub Issues, GitHub, GitHub Enterprise, Azure DevOps, GitLab and Bitbucket connection, the password of an Azure DevOps connection that signs in with a username and password, and the private key of a GitHub App connection. The CLI's Azure DevOps service account always reads its PAT from Parameter Store. A hosted workspace does not offer Parameter Store.

The flow uses AWS CLI [device-code authorization](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html). Chrome uses Incognito and Edge uses InPrivate. Safari uses **New Private Window** and may need macOS Automation and Accessibility permission. If that fails, choose Chrome/Edge or copy the offered link into a [Safari Private Window](https://support.apple.com/guide/mac-help/browse-the-web-mchlgtd_web01/mac). Threatlint does not fall back to a normal browser window.

## Reuse an AWS session

Threatlint reads a Parameter Store reference with your current AWS CLI session when you connect the integration that names it. If the session has expired, sign in again and connect once more; the sign-in saves nothing, and AWS CLI manages its SSO cache. Threatlint no longer loads values when the app starts and no longer uses `~/.threatlint/aws-parameters.json`; an existing file is ignored.

The decrypted value is tested and saved the way a typed secret for that integration is. It is not returned to the UI, put in the runner's environment, saved to browser storage, or included in reports. If the parameter is missing or inaccessible, nothing is saved and the form shows a fixed message without AWS output: check the profile, region, parameter name, and SSM/KMS permissions, then retry. Hosted web profiles cannot read Parameter Store; enter the secret instead.

## Import shared settings with the CLI

An administrator can publish one JSON parameter containing connection settings and references to other parameters. Replace these examples with your team's values; keep secrets out of this JSON:

```json
{
  "snowInstance": "https://your-instance.service-now.com",
  "snowClientIdParameter": "/your-team/servicenow/client-id",
  "snowClientSecretParameter": "/your-team/servicenow/client-secret",
  "semgrepTokenParameter": "/your-team/semgrep/token",
  "semgrepDeployment": "your-deployment",
  "awsProfile": "appsec",
  "adoOrganizations": ["your-organization"],
  "adoPatParameter": "/your-team/ado/pat"
}
```

1. Open an interactive terminal in the Python environment where Threatlint is installed.
2. Run setup with the shared parameter, profile, and region:

   ```bash
   threatlint setup --org-parameter /your-team/threatlint/setup --aws-profile appsec --aws-region us-west-2
   ```

3. Complete AWS sign-in and the integration checks.
4. Check the resulting configuration without further prompts:

   ```bash
   threatlint setup --check
   ```

Setup imports shared metadata, then retrieves and validates the configured ServiceNow, Azure DevOps, and Semgrep credentials. ServiceNow and Semgrep settings are saved for the CLI and Workbench. Azure DevOps keeps the parameter reference and validates the PAT for each selected organization without saving a local PAT copy.

`THREATLINT_ORG_PARAMETER` can supply the shared parameter name. Setup remembers the name and region in `~/.threatlint/org.json`; the setup region defaults to `us-west-2`. Environment settings take precedence over local settings, and imported metadata fills missing local fields. Remove a local override to accept that field from shared settings on the next setup.

AWS sign-in or shared-settings failures stop setup before integration prompts. A configured lookup failure does not fall back to asking you to copy secrets. Manual setup remains available when no references are configured. `threatlint setup --check` does not import settings or save credentials.

## Configure the Azure DevOps service account

In the Workbench, add one connection per organization on the **Settings → Integrations → Azure DevOps** row and choose its **Sign-in type**. Its PAT or password can come from Parameter Store as above: the value is read once when you connect and saved encrypted, so connect again after rotating it.

The standalone CLI keeps a service-account reference instead. Run:

```bash
threatlint ado service-account --parameter /your-team/ado/pat --organization your-organization --aws-profile appsec --region us-west-2
threatlint ado status
```

Repeat `--organization` for additional organizations. Access is validated before reference metadata is saved. While `adoPatParameter` is configured, runtime operations read its current value and do not fall back to personal environment or saved PATs. Lookup failures stop the operation. Allowed organizations come from `adoOrganizations`.

The AWS profile is selected by explicit `--aws-profile`, then `awsProfile` / `THREATLINT_AWS_PROFILE`, then the AWS default credential chain. Proposed-fix branches and pull requests require the service account's **Code: Read & write** scope and repository permissions. Existing personal PATs remain stored but are not used while this shared reference is configured.

## Check the result

A connected integration's row in **Settings → Integrations** says **Connected**; the secret is never displayed. CLI setup reports each integration's status. These checks establish credential access, not permission to send source to a model or to modify a tracker.

**Next:** configure [Model providers](model-providers.md), [ServiceNow AVIT reviews](avit-integration.md), or your [GitHub App](github-app.md).

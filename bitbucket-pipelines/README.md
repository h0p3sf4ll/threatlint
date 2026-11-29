# Threatlint for Bitbucket Pipelines

Run a Threatlint agent on every pull request in Bitbucket Cloud, starting in **warn** mode.

- [`bitbucket-pipelines.example.yml`](bitbucket-pipelines.example.yml): copy the step into your `bitbucket-pipelines.yml`, pin `THREATLINT_REF` to a reviewed commit, and add `ANTHROPIC_API_KEY` as a Secured variable.
- [`threatlint-shared-pipelines.yml`](threatlint-shared-pipelines.yml): for Bitbucket Cloud Premium, import one shared pipeline across a workspace from a mirror of Threatlint.

Both run [`../ci/threatlint-run.sh`](../ci/threatlint-run.sh). See [Reusable CI templates](../docs/ci-templates.md#bitbucket-pipelines) for variables, PR comments and gating.

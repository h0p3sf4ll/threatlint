# Threatlint for GitLab CI/CD

Run a Threatlint agent on every merge request in GitLab 17.0 or later, starting in **warn** mode.

- [`threatlint.gitlab-ci.yml`](threatlint.gitlab-ci.yml): an includable template with `spec: inputs`. Include it with `include: remote:` pinned to a reviewed commit, or copy it into your project and use `include: local:`.
- [`gitlab-ci.example.yml`](gitlab-ci.example.yml): a `.gitlab-ci.yml` to copy. Replace `<reviewed-commit-sha>` (twice, with the same SHA) and add `ANTHROPIC_API_KEY` as a Masked CI/CD variable.

The job runs [`../ci/threatlint-run.sh`](../ci/threatlint-run.sh), keeps the report and SARIF as artifacts, and publishes a Code Quality report, so findings show in the merge-request widget on every GitLab tier. See [Reusable CI templates](../docs/ci-templates.md#gitlab-cicd) for inputs, variables, MR notes and gating.

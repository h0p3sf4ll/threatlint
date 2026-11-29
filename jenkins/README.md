# Threatlint for Jenkins

- **Shared library:** register this repository as a Global Pipeline Library named `threatlint`, pinned to a reviewed commit, then call `threatlint(agent: 'appsec-code-reviewer', ref: '<sha>')`. See [`../vars/threatlint.groovy`](../vars/threatlint.groovy).
- **No library:** copy [`Jenkinsfile.example`](Jenkinsfile.example).

Both run [`../ci/threatlint-run.sh`](../ci/threatlint-run.sh) with a Secret text credential (`anthropic-api-key` by default). Warn mode marks the build UNSTABLE; fail mode fails it. See [Reusable CI templates](../docs/ci-templates.md#jenkins).

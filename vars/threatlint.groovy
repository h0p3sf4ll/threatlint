// threatlint/vars/threatlint.groovy — Jenkins shared library step.
//
// Register this repository as a Global Pipeline Library named "threatlint" pinned to a reviewed commit, then:
//
//   @Library('threatlint@<reviewed-commit-sha>') _
//   pipeline {
//     agent { label 'linux' }        // needs git, bash, python3 and Node.js (for the Claude provider)
//     stages {
//       stage('Threatlint') {
//         steps { threatlint(agent: 'appsec-code-reviewer', failOnSeverity: 'high', gateMode: 'warn') }
//       }
//     }
//   }
//
// The step fetches Threatlint at `ref` into .threatlint, runs ci/threatlint-run.sh against the workspace,
// archives the Markdown report and SARIF, and gates: fail mode fails the build, warn mode marks it UNSTABLE.
// Agents are analysis-only and never commit or push.

def call(Map config = [:]) {
  def agent = config.get('agent', 'appsec-code-reviewer')
  def provider = config.get('provider', 'claude')
  def failOn = config.get('failOnSeverity', 'high')
  def gateMode = config.get('gateMode', 'warn')
  def credentialsId = config.get('credentialsId', provider == 'claude' ? 'anthropic-api-key' : provider == 'openai' ? 'openai-api-key' : 'github-models-token')
  def secretVariable = provider == 'claude' ? 'ANTHROPIC_API_KEY' : provider == 'openai' ? 'OPENAI_API_KEY' : 'GH_TOKEN'
  def ref = config.get('ref', env.THREATLINT_REF ?: '')
  def url = config.get('url', 'https://github.com/Threatlint/threatlint.git')
  if (!(agent ==~ /^appsec-[a-z0-9-]{2,60}$/)) { error("threatlint: invalid agent ${agent}") }
  if (!(ref ==~ /^[0-9a-f]{40}$/)) { error('threatlint: set ref (or THREATLINT_REF) to a reviewed 40-character commit SHA') }
  if (!(url ==~ /^https:\/\/[^\s@]+$/)) { error('threatlint: url must be an https:// Git URL without credentials') }

  def status = 0
  withEnv(["TL_URL=${url}", "TL_REF=${ref}", "TL_AGENT=${agent}", "TL_PROVIDER=${provider}", "TL_FAIL_ON=${failOn}",
           "TL_GATE_MODE=${gateMode}", "TL_WARN_EXIT=3", "TL_ROOT=.threatlint", "TL_OUTPUT_DIR=threatlint-reports",
           "TL_MODEL=${config.get('model', '')}", "TL_TARGET=${config.get('target', '')}", "TL_FINDINGS=${config.get('findingsFile', '')}",
           "TL_SARIF=${config.get('uploadSarif', true)}", "TL_BASE_BRANCH=${config.get('baseBranch', env.CHANGE_TARGET ?: '')}"]) {
    // Values reach the shell only through the environment, never by string interpolation into the script.
    sh(label: 'Threatlint: fetch pinned release', script: '''
      set -eu
      rm -rf .threatlint threatlint-reports && git init -q .threatlint
      git -C .threatlint fetch -q --depth 1 "$TL_URL" "$TL_REF" && git -C .threatlint checkout -q FETCH_HEAD
    ''')
    withCredentials([string(credentialsId: credentialsId, variable: secretVariable)]) {
      status = sh(label: "Threatlint: ${agent}", script: 'bash "$TL_ROOT/ci/threatlint-run.sh"', returnStatus: true)
    }
  }
  archiveArtifacts(artifacts: 'threatlint-reports/**', allowEmptyArchive: true, fingerprint: false)
  if (status == 3) {
    unstable("Threatlint ${agent}: findings at or above ${failOn}, or no readable report (warn mode)")
  } else if (status != 0) {
    error("Threatlint ${agent} failed the gate or could not run (exit ${status})")
  }
  return status
}

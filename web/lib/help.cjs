'use strict';

/**
 * Developer help content shared by the browser and desktop workbench.
 * TOOLTIPS: keyed by the data-tip attribute in index.html.
 * HELP_TOPICS: short, task-oriented guides shown in the Learn view.
 * VIDEOS: bundled narrated walkthroughs in web/public/media, with previews in
 *   docs/media. See docs/narration.md for Descript exports and the video builder.
 */

const TOOLTIPS = {
  'open-repo':
    'Pick a local folder or a checkout from Connect source. Agents only read it; nothing is modified.',
  pipeline:
    'Auto mode overlaps independent source reviews within a bounded limit. Synthesis roles wait for earlier evidence. Sequential mode passes all prior reports in order. Advanced mode adds scoped workers and independent provider challenge.',
  playbooks:
    'Curated agent combinations for common developer tasks. Click one to load it into your pipeline, or build a custom workflow of your own specialists and repositories, saved to your profile.',
  scope:
    'Optional. Narrow the review: a path (src/api), a diff range (main...HEAD), or a question (“is the upload route safe?”).',
  attach:
    'Attach SARIF or Semgrep JSON, or enter tickets from a configured issue tracker (ServiceNow AVITs, DefectDojo, Jira, Azure DevOps Boards, GitHub Issues), so the triage agent can separate true positives from noise.',
  provider:
    'Choose LM Studio for fully local analysis, or Claude / OpenAI. Keys stay in memory only.',
  'start-run': 'Starts the pipeline. You can stop at any time; completed reports are kept.',
  severity:
    'CRITICAL/HIGH should block a merge. MEDIUM needs a ticket. LOW/INFO are hardening suggestions.',
  confidence:
    'CONFIRMED = traced in source. PLAUSIBLE = likely but a link is unverified. THEORETICAL = needs runtime proof.',
  'scm-token':
    'Use a fine-grained read-only token. GitHub: Contents + Metadata read. Azure DevOps: Code (Read). GitLab: read_api + read_repository. Bitbucket: repository read.',
  'scm-checkout': 'Creates a shallow, hook-free temporary checkout and opens it as a workspace.',
  'runtime-target':
    'Only scan environments you own or are explicitly allowed to test. Staging, not production.',
  'runtime-paths': 'Exact paths to request with GET. No crawling and no destructive payloads.',
  'runtime-auth':
    'Every common workflow is supported: tokens, Basic, API keys, cookies, OAuth, form login, mTLS, and manual SSO/MFA sign-in.',
  'runtime-roles':
    'Add lower-privilege roles to compare responses path-by-path and spot broken access control.',
  'runtime-chain':
    'Each column is a step in the chain: who you are → what you asked → what came back → what it reveals → what it could enable.',
  'metrics-kpi':
    'Open risk score = Σ severity weight for findings not marked false positive or remediated (CRITICAL 10, HIGH 6, MEDIUM 3, LOW 1).',
  'dashboard-builder':
    'Add widgets, pick a metric, a dimension, and a chart. Dashboards are saved locally.',
  'chat-context':
    'What the conversation is about. Threatlint can still read the whole repository to answer.',
  'fpreview-input':
    'Paste AVIT, SCTASK, and ISST numbers in any mix, separated by commas, spaces, semicolons, or new lines. Each SCTASK expands to the AVITs in its description; each ISST expands to the AVITs on its exact repository and branch; duplicates are reviewed once. A single list takes up to 15,000 unique numbers. Each list starts its own review set, and you can start another while sets run; a set keeps going if you leave the page and is shown again in Review sets when you return.',
  'evidence-coverage':
    'Share of findings that cite a file:line location. Higher means easier to fix.',
};

const HELP_TOPICS = [
  {
    id: 'security-scanner',
    title: 'Scan, understand, fix and measure',
    minutes: 3,
    steps: [
      'Choose Guided mode, open a repository, and select Security scanner under Test. No model is needed for the local baseline.',
      'Start the scan. Installed Semgrep and Trivy can extend coverage; unavailable engines stay visible. Dependency hygiene alone is not a CVE scan.',
      'Read the highest-severity finding: its impact, source location, vulnerable code and suggested fix. A pattern match still needs context.',
      'For a supported change, choose Review suggested change, inspect the before/after lines, then Apply this change & rescan. This edits your workspace.',
      'The first fix policy handles an exact Python DEBUG=True assignment only. Other recommendations remain advisory. Run your application tests before committing.',
      'Open Repository risk and Metrics. Historical observations remain visible; a missing finding in a partial scan does not prove remediation.',
    ],
  },
  {
    id: 'parallel-provider-review',
    title: 'Use more workers and independent providers deliberately',
    minutes: 3,
    steps: [
      'Switch to Advanced mode and add the source-review specialists you need. Choose one to four workers beside each eligible role.',
      'Workers divide primary source files. They may read supporting context; this is an assignment boundary, not a file-access sandbox. Synthesis roles stay together.',
      'Set the maximum simultaneous calls and the total model-run budget. More calls can reduce latency for large independent scopes, but increase token cost and rate-limit pressure.',
      'Enable independent provider review, choose a distinct second or third provider, and explicitly consent to share context with each. Credentials stay in the current request/session memory.',
      'Independent assessments are followed by one challenge round. The host checks literal source quotes and produces one report with deduplicated candidates and visible disagreements.',
      'Agreement is not proof. Missing or malformed participant output fails the role; conflicting claims remain unresolved and cannot automatically close a finding.',
    ],
  },
  {
    id: 'risk-chains',
    title: 'Understand when small weaknesses combine',
    minutes: 4,
    steps: [
      'Open Repository risk and filter to one branch and revision. Refresh evidence imports saved reports and retains their original provenance.',
      'Review each candidate using source evidence. Verified means that you explicitly attest to a quote and verification method; the form does not execute an exploit.',
      'In Advanced mode, build a path showing how one finding supplies the prerequisite for the next. Record the final asset impact, difficulty and uncertainty.',
      'Three medium findings do not automatically become critical. A critical composite requires evidence for a critical final impact; individual ratings remain intact.',
      'A contextual false positive can help explain a path without becoming a standalone vulnerability. Reopening it requires new evidence refuting its original dismissal basis.',
      'Preview the ServiceNow parent and child work notes. This integration is a stub and does not send anything. Private developer coaching is also an opt-in preview, not an employee ranking.',
    ],
  },
  {
    id: 'first-review',
    title: 'Run your first review in 60 seconds',
    minutes: 1,
    steps: [
      'Open a repository (top-right) or check one out from Connect source.',
      'Pick the “Pull request review” playbook, or add agents from the Agent library.',
      'Open Settings, General, and see which model runs your reviews: use your organization’s, or set up your own.',
      'Press Start review and watch the activity stream.',
      'Open Findings → Read report. Fix CRITICAL/HIGH first; each finding includes a proposed patch and a regression test.',
      'Press “Ask how to fix this” on any finding to get a code change for your repository and a test.',
    ],
    video: 'first-review',
  },
  {
    id: 'ask',
    title: 'Ask Threatlint about your code',
    minutes: 1,
    steps: [
      'Open Ask Threatlint, or press “Ask about this report” / “Ask how to fix this” in a report.',
      'Ask in plain language: “Why is CR-002 high?”, “Where else do we build SQL from input?”, “Write the test.”',
      'Threatlint reads your repository with read-only tools and answers with file:line references, a fix, and a test.',
      'Follow up in the same conversation; it remembers the thread. Conversations are saved locally per workspace.',
      'On pull requests, comment `/threatlint <question>` to ask the same assistant from GitHub or Azure DevOps.',
    ],
    video: 'ask',
  },
  {
    id: 'connect-source',
    title: 'Connect GitHub or Azure DevOps',
    minutes: 2,
    steps: [
      'Create a read-only token: GitHub fine-grained PAT (Contents: read, Metadata: read) or Azure DevOps PAT (Code: Read).',
      'Go to Connect source, choose the provider, paste the token, and press Connect. Tokens live only in runner memory.',
      'Search for a repository, choose a branch, and press Check out & open workspace.',
      'The checkout opens as a normal workspace with its provider, branch, and commit recorded.',
    ],
    video: 'connect-source',
  },
  {
    id: 'runtime-scan',
    title: 'Scan a running app with authentication',
    minutes: 3,
    steps: [
      'Go to Scan running app. Enter your staging URL and the exact paths to check.',
      'Describe your authorization and tick the consent box. Loopback/private targets need the extra opt-in.',
      'Choose an authentication workflow. For SSO/MFA use Manual browser sign-in: a real browser opens, you sign in, then press Finish.',
      'Optionally add lower-privilege roles and anonymous comparison to detect broken access control.',
      'Start the scan. The attack chain fills in live: identity → request → response/control → finding → impact hypothesis.',
      'Press “Ask about this scan” to discuss results, or send the evidence to the Runtime review agent to correlate it with source code.',
    ],
    video: 'runtime-scan',
  },
  {
    id: 'ide',
    title: 'Secure-by-default AI coding in your IDE',
    minutes: 2,
    steps: [
      'Run `threatlint ide install` in your repository.',
      'Copilot, Cursor, Windsurf, and Claude Code now receive secure-coding rules for every generation.',
      'Claude Code runs `threatlint guard` after each edit and rewrites insecure code automatically.',
      'Install the VS Code extension from ide/vscode for inline diagnostics on save.',
      'Before you push, run the Secure codegen agent on your diff.',
    ],
    video: 'ide',
  },
  {
    id: 'dashboards',
    title: 'Build a metrics dashboard',
    minutes: 2,
    steps: [
      'Open Metrics. The built-in Security posture dashboard summarizes every saved report and runtime scan.',
      'Press Duplicate to customize, or New dashboard to start empty.',
      'Add widget → choose a metric (findings, risk score, evidence coverage…), a dimension (severity, agent, workspace, day…), and a chart.',
      'Use filters (e.g. severity = HIGH, since 2026-01-01) to focus a widget.',
      'Save. Export CSV to take the raw findings into your own BI tool.',
    ],
    video: 'dashboards',
  },
  {
    id: 'ci',
    title: 'Gate pull requests in CI',
    minutes: 2,
    steps: [
      'GitHub: call the reusable workflow `.github/workflows/threatlint-reusable.yml` from your repository.',
      'Azure DevOps: reference `azure-pipelines/templates/threatlint-job.yml` through a repository resource.',
      'Choose agents, a provider, and a severity threshold. By default findings warn (the build stays green); set gate-mode: fail to block merges.',
      'Findings are uploaded as SARIF and posted to the PR. Reply `/threatlint <question>` on the PR to converse with the configured model.',
    ],
    video: 'ci',
  },
  {
    id: 'fp-review',
    title: 'Triage findings from AVITs, SCTASKs, ISSTs, DefectDojo, and SonarQube',
    minutes: 2,
    steps: [
      'Open Test → Finding triage and finish the required setup it lists (ServiceNow, Azure DevOps PAT, Semgrep token).',
      'Paste AVIT, SCTASK, and ISST numbers in any mix, separated by commas, spaces, semicolons, or new lines, optionally name the set, and choose Start review set. Use + New review set to start another while sets run; each appears in Review sets beside the form.',
      'Running sets share the Workbench review slots and apply service updates one at a time. A record already being reviewed in another set is reviewed once, and the other set shows that result. Stop a set from its row or its header; the others keep going.',
      'Each SCTASK is expanded into the AVITs in its description; each ISST is expanded into the AVITs on its exact repository and branch; an AVIT named twice is reviewed once, and a record that cannot be read is reported without stopping the rest.',
      'False positives are closed on the AVIT (with the Semgrep rule tuned); true-positive reports are attached to the AVIT and, when the AVIT came from an ISST, to the ISST too. Threatlint never closes an ISST — true positives are left open for remediation.',
      'The progress bar counts every AVIT that reached a final state (closed, noted, blocked, error, skipped); warnings such as Rule not tuned or Fix PR not prepared count with their ServiceNow outcome. Spinners mark what is still in progress.',
      "Select a set to see its cards: every card keeps a timestamped history, and the activity log lists every event in the set. Each set's history stays for this browser session after a reload; Dismiss removes a finished set from the list.",
      'To review DefectDojo findings or SonarQube issues, choose that source in + New review set, enter references or a filter, optionally name the set, and choose Start review set. Each review is its own set in Review sets, beside the ServiceNow ones: it counts towards the same set limit and review slots, keeps going if you leave the page, and Stop and Dismiss work as for any set. Nothing is posted to the tool during the review; select the set and use Post on a reviewed finding to confirm each write.',
    ],
  },
];

const VIDEOS = [
  {
    id: 'overview',
    title: 'Threatlint overview',
    file: 'overview.mp4',
    poster: 'overview.png',
    topic: null,
  },
  {
    id: 'first-review',
    title: 'Your first review',
    file: 'first-review.mp4',
    poster: 'first-review.png',
    topic: 'first-review',
  },
  {
    id: 'ask',
    title: 'Ask Threatlint how to fix it',
    file: 'ask.mp4',
    poster: 'ask.png',
    topic: 'ask',
  },
  {
    id: 'connect-source',
    title: 'Connect a source code manager',
    file: 'connect-source.mp4',
    poster: 'connect-source.png',
    topic: 'connect-source',
  },
  {
    id: 'runtime-scan',
    title: 'Authenticated runtime scan and attack chain (Preview)',
    file: 'runtime-scan.mp4',
    poster: 'runtime-scan.png',
    topic: 'runtime-scan',
  },
  {
    id: 'dashboards',
    title: 'Metrics and custom dashboards',
    file: 'dashboards.mp4',
    poster: 'dashboards.png',
    topic: 'dashboards',
  },
  {
    id: 'ide',
    title: 'Secure-by-default code in the IDE',
    file: 'ide.mp4',
    poster: 'ide.png',
    topic: 'ide',
  },
];

module.exports = { TOOLTIPS, HELP_TOPICS, VIDEOS };

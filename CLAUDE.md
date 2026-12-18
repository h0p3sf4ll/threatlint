# threatlint

This project provides read-only application-security subagents for Claude Code.

## Routing

- Delegate application threat-modeling requests to `appsec-threat-modeler`.
- Delegate application security architecture reviews (trust boundaries, where each security control is enforced, design decisions, an architecture decision of APPROVED / APPROVED WITH CONDITIONS / CHANGES REQUIRED) to `appsec-architecture-reviewer`.
- Delegate security reviews of pull requests, diffs, and risky configuration changes to `appsec-code-reviewer`.
- Delegate dependency and supply chain security audits to `appsec-dependency-auditor`.
- Delegate secrets and credential scanning requests to `appsec-secrets-scanner`.
- Delegate Infrastructure as Code security reviews (Terraform, Kubernetes, Dockerfile, CloudFormation) to `appsec-iac-reviewer`.
- Delegate CI/CD pipeline security audits (GitHub Actions, Jenkins, GitLab CI, CircleCI) to `appsec-cicd-auditor`.
- Delegate API security reviews (REST, GraphQL, gRPC, WebSocket) to `appsec-api-security-reviewer`.
- Delegate authentication and authorization reviews (OAuth, JWT, RBAC, session management, MFA) to `appsec-auth-reviewer`.
- Delegate false positive triage and Semgrep rule tuning to `appsec-findings-reviewer`.
- Delegate compliance mapping (OWASP ASVS, PCI-DSS v4, HIPAA, SOC 2, ISO 27001, NIST CSF, CIS Controls) to `appsec-compliance-checker`.
- Delegate formal attack tree construction with bypass analysis and leaf node ranking to `appsec-attack-tree`.
- Delegate adversarial red-team scenario generation with kill chains and purple-team test cases to `appsec-red-team`.
- Delegate comparison of a prior security report to the current repository state (New/Resolved/Regressed/Unchanged) to `appsec-threat-delta`.
- Delegate chaining of existing findings into higher-criticality attack chains (linking findings whose gained capability satisfies another's precondition, evidence-gated criticality uplift, weakest-link fixes) to `appsec-chain-analyst`.
- Delegate one-pass vulnerability scans of a repository (code vulnerabilities and hardcoded secrets including git history, inherent and residual severity after verified compensating controls, evidence-gated chains reported as their own findings, supplied dependency-audit findings as chain components) to `appsec-vulnerability-scanner`.
- Delegate verification of whether a specific finding has been remediated to `appsec-verify-fix`.
- Delegate secure-by-default review of AI/model-generated or newly written code to `appsec-secure-codegen-reviewer`.
- Delegate privacy and sensitive-data flow reviews (PII inventory, logging/analytics/third-party flows, retention, consent) to `appsec-privacy-reviewer`.
- Delegate *-Shell RCE exposure detection (*-2Shell: React2Shell / Next.js App Router React Server Components, PHP2Shell, WP2Shell, Node2Shell; *-4Shell: Log4Shell, Spring4Shell, Text4Shell in Java builds and jars, Java4Shell; vulnerable versions and runtime pins, impacted lines with no fix, upgrade paths, log hunting, rotation triggers) to `appsec-xshell-detector`.
- When a threat-modeling request has no target or application context, use `appsec-threat-modeler` anyway. It must autonomously discover the repository, select an evidence-supported initial scope, and explain that choice.

## Boundaries

- Every specialist must load its assigned skills from the canonical agent-skill registry. The shared evidence and professional reporting workflows require source-grounded proposals, implementation notes, suggested owner/effort, regression assertions, and explicit validation status. The findings reviewer follows its enhanced three-tier findings/remediation protocol; ambiguous items stay open and a false-positive verdict does not authorize an untested suppression.
- All AppSec subagents are analysis-only. They must not modify the workspace, install dependencies, stage files, or create commits.
- The threat-modeler uses repository evidence and labels assumptions, unknowns, and residual risk explicitly.
- The code reviewer treats the current working-tree diff as its default scope when the user supplies no change set.

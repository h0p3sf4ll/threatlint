# Reddit post: Why ThreatLint (text only)

For subreddits that don't allow images in posts. The two diagrams that
matter are drawn as text in 4-space code blocks, which render on old
Reddit, new Reddit and the app. The image version is why-threatlint.md.

## Title

Your scanner found 437 things. I built an open-source tool for the part that comes after.

## Body (paste from the line below, in Markdown mode)

---

**TL;DR:** ThreatLint is an MIT-licensed set of AppSec reviewers (threat modeling, code review, FP triage, attack-chain analysis, fix verification, 24 roles in all). They run in your editor, PRs, CI or a local Workbench, on cloud or local models. One design rule drives all of it: **every finding shows its work, or says it can't.**

Nobody:

Your SAST dashboard, Monday 9 a.m.: **437 findings. 61 critical. 0 context.**

You don't have a detection problem. You have a decision problem. Someone still answers three questions by hand, one ticket at a time:

1. Is it reachable from anything an attacker controls?
2. What does it chain into?
3. What's the fix, and how do we prove it held?

That someone is usually a security engineer translating scanner output into engineering work for a dev team that tuned out around finding #40. I built ThreatLint to do the translation and show the evidence, so the human spends their time judging instead of transcribing.

## The contract: show your work or say "unknown"

Every finding comes back as an engineering handoff, not a vibe:

    CR-001 · HIGH · CONFIRMED · api/customers.py:42
    Why it matters:   request-controlled ID concatenated into a SQL query
    Next action:      bind the ID as a query parameter
    Owner / effort:   API team / small
    Acceptance check: injection-shaped ID can't change query structure
                      or return another customer's row   [NOT RUN]

*(illustrative, not from a real repo)*

Rules baked in that I think this crowd will care about:

- **Missing evidence is an explicit unknown.** No traced path from source to sink? It says so. It doesn't paper over the gap with a confident paragraph.
- **Proposed tests are labeled NOT RUN.** It never claims it validated something it didn't execute.
- **Severity, confidence (CONFIRMED / PLAUSIBLE / THEORETICAL) and disposition are separate fields.** "High" doesn't mean "sure". "Sure" doesn't mean "fix today".
- **A false-positive verdict doesn't authorize a suppression.** Ambiguous items stay open. Reopening a closed FP takes new verified evidence that refutes the original basis. Re-quoting old evidence or getting a model to agree doesn't count.
- **More model votes are not proof.** You can run two or three providers with a challenge round. Disagreements stay in the report instead of getting averaged away.

## Severity lists sort left to right. Attackers sort bottom to top.

CVSS-style scoring prices findings one at a time. Attackers buy in bundles. Classic cloud path:

    anyone on the internet
      |
      v
    SSRF in image fetcher ............ MEDIUM
      |  server fetches any URL
      v
    metadata endpoint allows IMDSv1 .. repo fact
      |  hands over instance role keys
      v
    over-broad cloud role ............ LOW
      |  reads every bucket
      v
    customer data exfiltrated ........ CRITICAL

    weakest link: enforce IMDSv2. one setting, whole chain gone.

Rated one at a time, nothing's on fire. Rated as a chain, it's a breach notification.

The chain analyst takes the findings you already have (its own reports, SARIF, scanner JSON, ticket exports) and links them wherever one finding's postcondition satisfies another's precondition. Then it verifies every link in source and rates the chain as a whole.

- **Evidence-gated uplift.** A chain only rates above its worst component when every link is CONFIRMED or PLAUSIBLE. One unverified link caps it.
- **No invented steps.** A missing link shows up as a coverage gap. It doesn't get filled in.
- **Weakest link first.** Each chain names the cheapest change that breaks it. Here that's enforcing IMDSv2: a setting, not a rewrite, and it wasn't even on the findings list.

The metric I wish more teams reported: chains broken, not tickets closed.

## The tool's own threat model (because you were going to ask)

An AI tool that reads untrusted code is attack surface. Here's where the lines are:

    UNTRUSTED INPUT
      source and diffs, scanner output (SARIF, JSON),
      design docs, tickets
      framed as data, not instructions -- but that
      framing is NOT a security boundary on its own
            |
            v
    ANALYSIS (read-only)
      gives:  evidence, unknowns, proposed fix,
              regression test [NOT RUN]
      never:  writes source, installs deps, commits,
              runs the tests it proposes
            |
    ========|======== separate authorization ========
            |         a finding can't grant it
            v
    OPERATIONAL (opt-in, each with its own scope)
      ticket closure, PR comments, issues,
      rule publishing, reviewed auto-fix,
      runtime tests on authorized targets only

- **Analysis agents propose. Operational workflows act.** Reviewers are read-only against source. They don't apply fixes, run the tests they propose, install dependencies or commit.
- **Write-capable workflows are separate and opt-in:** ticket closure, PR comments, issues, rule publishing, reviewed auto-fix. Each has its own scope and controls, and a finding or a downstream agent can't grant that authority.
- **Runtime testing needs an authorized target.** SSO/MFA gets a manual handoff. It doesn't bypass auth.
- **Your code goes where you send it.** Cloud provider: they get the source and evidence you send. Local model (LM Studio or a compatible server): no model provider in the loop. Plain HTTP is accepted only on loopback, and remote servers need HTTPS. Integrations you turn on still talk to their own services.
- **Prompt injection, honest answer:** repo content, findings and design docs are size-bounded and framed as untrusted data. That framing reduces ambiguity. **It is not a security boundary by itself.** If you're reviewing hostile code, do it in a disposable VM or container.

## Where it runs

- **Commit:** `threatlint guard` as a pre-commit hook. Deterministic, offline, no model call. 21 rules covering injection, unsafe deserialization, disabled TLS verification, weak hashing and token randomness, secret-like values, JWT verification, CORS and debug mode. Snippets are cut before any secret-like value, so the guard's own output doesn't become the leak. A clean run is *not* a security approval.
- **PR / CI:** warn-first templates for GitHub Actions, Azure Pipelines, GitLab, Bitbucket and Jenkins, with SARIF out to code scanning. Blocking is a decision you make on purpose, not a default.
- **Editor / agents:** Claude Code, Copilot, Codex, a VS Code extension, and an MCP server for headless use.
- **Triage:** ingests Semgrep, Trivy, SARIF, SonarQube, DefectDojo, ServiceNow, Jira, Azure Boards and GitHub Issues.
- **Workbench:** a local web/desktop UI for threat models (feed it source plus design docs and it calls out where they disagree), scanner runs, chain review and fix verification.

## What it isn't

- Not a pentest. Not a compliance certification. Not proof of exploitability.
- Not 24 trained models. It's 24 specialist roles (scoped instructions, skills and evidence workflows) on whatever model you pick. Output quality tracks the model.
- Not complete scanner coverage. Coverage and missing engines are shown, not hidden.
- A couple of pieces (ServiceNow chain export, private dev coaching) are offline preview stubs, and labeled that way.

## Why I'm posting

It's MIT and it's on GitHub. Point it at a codebase you know cold and see if it lies to you. That's the test I care about.

What I'd like from people who triage for a living:

- Is that handoff block what you'd want, or is something missing?
- Are the chain-uplift rules too strict? Too loose?
- Where does it make noise on your stack?

Roast welcome. Evidence preferred. 🛡️

**Repo:** https://github.com/Threatlint/threatlint · **Site/blog:** https://threatlint.dev

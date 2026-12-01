# Contributing to ThreatLint

Serious application security should not depend on a multi-million-dollar budget. ThreatLint is MIT-licensed so every team can find the risk, explain the path, and ship the fix. Security developers keep it that way: we welcome contributors, and we want regular contributors to become core maintainers.

## Ways to help

- **Integrations, all of them.** ThreatLint started with Semgrep and ServiceNow because that is where the first need was; the goal is every tool a security team relies on. Today that includes GitHub, GitLab, Azure DevOps and Bitbucket (source control and work items), Jira and ServiceNow (tracking), Semgrep, Trivy, MobSF, SonarQube, CodeSonar, Datadog SAIST, the OWASP ABAP Code Scanner, DefectDojo, Invicti and any SARIF producer (findings), GitHub Actions, GitLab CI/CD, Azure Pipelines, Bitbucket Pipelines and Jenkins (CI), Claude, Bedrock, OpenAI, Google Gemini, Copilot, Codex and local LM Studio models (analysis), plus MCP and Microsoft Teams. Add the next scanner, tracker, source-control platform, CI system or model provider, or deepen an existing one. Integrations live in `web/lib` and `src/threatlint`.
- **Specialist agents and skills.** Turn your review expertise into an agent or skill any team can run. Agents live in `src/threatlint/data/agents` and skills in `src/threatlint/data/skills`; see [docs/agents.md](docs/agents.md) for what each one owns.
- **Detections and advisories.** Add vendor-verified advisories to the `*-Shell` catalog (`src/threatlint/detect_xshell`) and detection rules for the scanners ThreatLint supports. Cite the vendor source for every version range.
- **Workbench.** Improve the web and desktop Workbench (`web/`).
- **Docs, tests and evidence.** Write guides that help someone act, add tests, and keep every claim backed by evidence.

New here? Start with an issue labelled [good first issue](https://github.com/h0p3sf4ll/threatlint/labels/good%20first%20issue) or [help wanted](https://github.com/h0p3sf4ll/threatlint/labels/help%20wanted).

## Get set up

```bash
git clone https://github.com/h0p3sf4ll/threatlint.git
cd threatlint
git config core.hooksPath .githooks
python3 -m pip install -e '.[dev]'
npm --prefix web ci
```

Run the checks that match your change (details in [docs/development.md](docs/development.md)):

```bash
python3 -m pytest -q                # Python package and agents
npm --prefix web test               # Workbench
npm --prefix web run docs:mcp:check # MCP tool reference
```

The Workbench tests run under a guard that refuses any connection or lookup off this machine, and the npm scripts load it for you; to run one test file under it, preload it yourself: `node --require ./web/tests/helpers/no-network.cjs --test web/tests/<name>.test.cjs`.

Code is formatted by tools, and CI fails on a file they would change or on a new lint violation:

```bash
python3 -m ruff format . && python3 -m ruff check .   # Python
npm --prefix web run format && npm --prefix web run lint   # JavaScript
```

A commit that only reformats code is listed in `.git-blame-ignore-revs` and is proven to leave every file
the same program with `python3 scripts/format_proof.py --base <commit>` and
`node web/scripts/format-proof.cjs --base <commit>`.

## Add a source or model provider

The source and model provider lists are copied on purpose into the Python package, the Workbench and its MCP tools. [`src/threatlint/data/integrations.json`](src/threatlint/data/integrations.json) is the reference copy. Two drift tests compare the copies they name with it and name each one that disagrees: `web/tests/integration-catalog-drift.test.cjs` covers the Workbench provider lists and maps it names, the `#scm-provider` options, the Settings provider radios and the MCP provider enums, and `tests/test_integration_catalog.py` covers the Python provider lists it names and the fix-pull-request gates. They cover lists, not dispatch.

1. Add the provider to `integrations.json` first: its id, labels, origins, token permissions and the `xshellFleet` and `fixPullRequests` flags.
2. Run `node --test web/tests/integration-catalog-drift.test.cjs` and `python3 -m pytest -q tests/test_integration_catalog.py`, then update each literal they name.
3. Search `src/threatlint` and `web/` for an existing provider id such as `bitbucket-server` (`git grep -n bitbucket-server -- src/threatlint web`) and review every branch it appears in. In Python, a source provider's checkout dispatch lives in one adapter, `src/threatlint/scm/<provider>.py`, listed in `src/threatlint/scm/registry.py`: its SCM Tool aliases, target builder, credential, Git header host, auth-failure text, login hint and withheld hint (why an environment token is withheld from a target and how to give that target a token, without repeating the token or a URL taken from the target; only the Bitbucket adapters fill it, every other adapter keeps the empty default), and, for a self-hosted adapter whose login hint may not name the server, its `server_placeholder` (the `<placeholder>` that hint then ends with, so the unconfigured-server note follows it). The credential catches the adapter's own login errors (the `ScmSpec` field docstrings in `src/threatlint/scm/spec.py` say which errors the callers translate). `tests/test_scm_conformance.py` fails until the adapter has a fixture there and passes it, including isolation from every other adapter's credentials, and an scm id no adapter owns gets no credential. The fixture's `env_names` lists every environment variable the adapter reads, so the suite clears them for every scenario. The login hint must name a login command registered in `_COMMANDS` in `src/threatlint/cli.py` (`test_given_the_login_hint_when_read_then_it_names_a_registered_threatlint_command`), so a provider needs its own `threatlint <name> login`. When its `fixPullRequests` flag is true, add the provider to the three fix-PR gates (the `target.get("scm")` tuples in `avit_evidence.py`, `avit_headless.py` and `avit_pr.py`) and its publisher to `_PUBLISHERS` in `avit_pr.py`; with the flag false it stays out of all four and its fix PRs are skipped. For *-Shell scans, add its client to `_CLIENTS` and `_DEFAULT_API` in `detect_xshell/fleet.py`; both refuse an unknown provider. The repository URL parsers in `dast.py`, `isst.py` and `integrations/common.py` recognise providers from URLs on their own, and `tests/test_scm_registry.py` checks that they name only registered adapters (or dast's generic `git`). In Python, a model provider is one row in `REGISTRY` in `src/threatlint/model_providers.py`: its label, transport, endpoint path, default model and headless flag, and for a keyed API row its key variables and fixed https base URL; every row also needs an entry in `_RESOLVERS` in `run_context.py`, in registry order, which points a keyed API row at `_resolve_api_key` (or at a resolver that checks more and then calls it, as daybreak's does) and gives any other row its own resolver. A new wire protocol needs a branch in `cli._run_model`, and a headless provider a branch in `avit_headless._run_review_model` and its name in the `--resolve-avits` refusal. `tests/test_model_provider_conformance.py` fails until its reviewed `EXPECTED` table names the variables the new key may come from and the one host that may receive it, its `HOST_OWNER` table and the expected owners in the key-tracing scenario name that host's owner, the frozen `run` help names the provider (the `--provider` help string in `cli.py`; update `tests/fixtures/cli-contract.json` with it), and the row sends only its own key to that host end to end. `tests/test_model_providers_invariants.py` also needs the provider's row in `DISPATCH` and its key variables in `KEY_ENVS`. An unknown provider name fails closed, and the registry is the literal gate: `integrations.json` never drives dispatch. In the Workbench, a source provider is one adapter, `web/lib/scm-providers/<provider>.cjs` (the contract, and what the core owns, is written above the `ADAPTERS` table in `web/lib/scm.cjs`), one line in that table, and a setup in `web/tests/helpers/scm-fixture.cjs` with its recorded transcript in `web/tests/fixtures/js-source-control/scm-transcripts.json` and its collector fields in `scm-collector-credentials.json`: `web/tests/scm-adapter-conformance.test.cjs` and `scm-adapter-contract.test.cjs` fail until those exist and pass, and a provider with no adapter fails closed. In the Workbench, a model provider is one frozen descriptor in `web/lib/model-providers.cjs` (its protocol, session key field, origin, efforts, missing-key message and headers) and, when it needs one, its model rule in `MODEL_RULES` beside it; `providerRequest` (through `web/lib/model-route.cjs`), the `PROTOCOL_RUNNERS` table in `web/lib/pipeline.cjs`, model discovery, model preferences, `EFFORT_LEVELS`, the MCP provider enums and `credentialSources` follow the registry. `web/tests/model-provider-conformance.test.cjs` fails until its reviewed `EXPECTED` table has a row naming the new provider's key field, protocol, owning host and efforts, and a key field or host shared with another provider must be added to its literal allowlists. An unknown provider fails closed, and a route whose protocol is in `HTTP_PROTOCOLS` and resolves no base URL is refused: a fixed origin must be an https URL, a `credential` origin takes the base URL the credential resolver returns, and LM Studio a validated model-server URL (http only on loopback). These stay manual: the credential and listing branches in `web/lib/model-catalog.cjs` (a `credential` origin needs a `configuredKey` branch that returns the base URL), a new wire protocol's adapter, its `PROTOCOL_RUNNERS` entry and, when that adapter sends HTTP itself, its name in `HTTP_PROTOCOLS` in `web/lib/model-providers.cjs`, the per-provider maps in `web/public/app.js` and the Settings radio and key input in `web/public/index.html` (drift-tested), a new key field in `MODEL_FIELDS` and the key redactor in `web/lib/two-shell-fleet.cjs`, and regenerating `docs/mcp-tools.md` (`npm --prefix web run docs:mcp`). A saved CLI login also needs an entry under its CLI command in `SAVED_TOKEN_COMMANDS` and a label in `SAVED_TOKEN_NAMES` in `web/lib/routes/sources.cjs` (a command or provider without an entry is skipped, and `source-control-saved-token-invariants.test.cjs` fails until the two agree), and *-Shell scans a rule in `FLEET_NAMING` in `web/lib/two-shell-fleet.cjs`. Managed sources (`web/lib/saved-sources.cjs`, the worker route in `web/server.js` and `web/lib/management-gateway.cjs`) forward only provider, token and organization, so a provider that needs a base URL must not be offered there until its own connect input is routed. The drift tests cover lists, not dispatch: `SAVED_TOKEN_NAMES` in `web/lib/routes/sources.cjs` is checked only as a subset, the ensemble provider selects in `web/public/index.html` (a chosen subset) are not compared, and the Python gate collector only recognises fix-pull-request gates written `target.get("scm")` in `avit_evidence.py`, `avit_headless.py` and `avit_pr.py`.
4. Keep every gate a literal. Several send an unknown provider to a default client, tool or model runner, so reading them from data could send a credential to the wrong host. A frozen registry in code, such as `web/lib/model-providers.cjs`, is a literal gate, and so are the lists derived from it; `integrations.json` is never read at run time.
5. Labels are per surface: Bitbucket is "Bitbucket Cloud" in the source form, "Bitbucket" in saved-source rows and the *-Shell page, and "Bitbucket DC" in *-Shell results.
6. Some messages name every provider in prose and are pinned by tests: `SCM_INVALID_PROVIDER` in `web/lib/scm-providers/shared.cjs`, the *-Shell source refusal in `web/lib/two-shell-fleet.cjs`, the SCM Tool refusal in `src/threatlint/servicenow_checkout.py` (pinned in `tests/test_scm_dispatch_invariants.py`), the fix-PR skip reason in `src/threatlint/avit_pr.py` (pinned in `tests/test_avit_pr.py`) and the source-fix skip reason in `src/threatlint/avit_evidence.py` (pinned in `tests/test_avit_evidence.py`). The pins compare with today's sentence, so no test notices a new provider missing from one. Changing one changes what users see, so say so in the commit and update its test.

## Add an issue tracker

Issue management (saved connections, create, close, import, sync and pull) is Workbench only. `web/lib/issue-trackers.cjs` is the facade; each tracker is one adapter.

1. Write `web/lib/trackers/<id>.cjs`. The contract is written above the `ADAPTERS` table in `web/lib/trackers/registry.cjs`. Its `hosts` policy is a literal: a tracker with a new credential host gets its own family. `checkStored` runs the save-time scope and host rules again, because saved rows are not validated when the store loads them. `normalize` clips ticket text with `text()`, and ticket text stays untrusted evidence.
2. Add one literal line to `ADAPTERS`, after the existing ones. Its order is the published `PROVIDERS` order.
3. Add each of the adapter's `scopeFields` to `DESTINATION_FIELDS`, `CURSOR_SCOPE_FIELDS` and (when its rows hold a saved token) `TOKEN_BINDING_FIELDS` in `web/lib/integration-management.cjs`. `web/tests/tracker-registry.test.cjs` fails until they are listed there. Appending to `CURSOR_SCOPE_FIELDS` changes every pull cursor's scope hash, so outstanding cursors restart: that is a `[behaviour]` commit. `TOKEN_BINDING_FIELDS` is bound into each saved token: append only a field no saved row carries yet, never remove or reorder one, or saved tokens stop decrypting.
4. Add a fixture to `TICKET_FIXTURES`, `PULL_ONLY_FIXTURES` or `PROBE_FIXTURES` in `web/tests/tracker-adapter-conformance.test.cjs`. The suite fails until the fixture exists and passes, including the check that no credential reaches another family's hosts. A provider with no adapter fails closed.
5. The browser keeps its own copy in `web/public/management.js` (`fallbackProviders` and the provider switches). Triage and Metrics trackers are a separate, frozen surface: `web/lib/ticket-ingestion.cjs` (`LABELS`; `fetchItems` refuses any other id), its `tracker-<id>.json` files and the MCP `triage_tickets` enum.

## Add a scanner engine

This covers the opt-in engines of `threatlint security-scanner --engine` (Semgrep, Trivy and MobSF today). Report importers (SARIF, XLSX, the OWASP ABAP Code Scanner and the other formats), MobSF ruleset tuning, the Semgrep platform probes and DAST check kinds are separate code, outside this registry.

1. Write the adapter in `src/threatlint/security_scanner/engines.py`, or in a sibling module as `mobile.py` is for MobSF. `run(root, profile)` starts the engine through `engines._run` in the snapshot directory and returns its result with `.provenance` set. It builds its own `tool_env()` copy and adds only the credentials it names in `credential_env`. `tool_env()` copies the whole process environment, so a credential the user exported (such as `SEMGREP_APP_TOKEN`) still reaches every engine. `normalize(payload, root, files)` returns `(findings, excepted)` and never keeps a path outside the snapshot. The snapshot copy, status texts, failure handling and cancellation stay in `external_scans`: an adapter never catches `ScannerCancelled` or reports stderr.
2. Add one `EngineSpec` entry to `ENGINES`. Its order is the status order. Two fields have no default and are yours to decide: `version_key`, the key that holds the engine's version in its JSON (a wrong key records the version as `unrecorded`, and no test can know the real one), and `reports_errors`, whether an `errors` entry in that JSON means incomplete coverage (the scan is then `partial`, not `completed`). `engine_spec` refuses any other name, and `scan_repository` and the `--engine` choices follow the registry. The gate message in `scan.py` is a literal: add the engine to it, and to `tests/fixtures/cli-contract.json`.
3. Add a row to `ENGINE_FIXTURES` in `tests/test_scanner_engine_conformance.py`, and the id to `IDS` in the same file (the reviewed pin of ids and order). The scenarios are parametrized over `engines.ENGINE_IDS`, so the suite fails until the row exists and the adapter's own `run` and `normalize` pass it. `tests/test_scanner_engine_status_pins.py` and `tests/test_scanner_engine_run_pins.py` (whose `GATE` literal `tests/test_scanner_engine_drift.py` imports) pin today's engine set: a new engine adds a status row to every scan and changes the gate text. Update each case they name, in a `[behaviour]` commit.
4. `tests/test_scanner_engine_drift.py` names each Workbench copy of the engine ids to update: `web/lib/security-scanner.cjs`, the MCP enum in `web/lib/mcp-workflows.cjs`, `web/public/security-platform.js` and the checkboxes in `web/public/index.html`.

## Add a scan report format

This covers report import in the Workbench (`web/lib/scan-import.cjs`); there is no Python copy.

1. Add one frozen record to `SCAN_SOURCES` in `web/lib/scan-sources.cjs`. Its order is the order the hint refusal lists. `label` and `writeBack` are routing data; the other fields are copied verbatim into reports and prompts, or choose their wording, and the goldens pin them (the field list is written above the table). `label` is saved as `report.source.scanner` and is the fallback scanner origin that `web/lib/routes/triage.cjs` and `web/public/app.js` match to choose a false-positive tuning path and the SonarQube credential, so it must not match another scanner's tuning pattern: SonarQube's, Semgrep's, or an exact scanner name. `writeBack` stays `null` unless the source is that findings tool's own export; it is a literal, never computed.
2. Write the parser and add its `'<id>:<format>'` line to `PARSERS`, the only list of supported pairs. A vendor SARIF producer instead gets a driver-name branch in `sarifSource` and `sarifChoice: true`.
3. Add the detection branch in `detect()` (or in `readReport` for PDF and XLSX) at the right place: the order is load-bearing (DefectDojo before Semgrep, MobSF before SonarQube) and pinned in `web/tests/scan-source-routing.test.cjs`, with the hint matrix you extend there.
4. Add a synthetic upload to `PAIRS` in `web/tests/helpers/scan-source-fixtures.cjs` and its golden, recorded with `observe()`, to `web/tests/fixtures/scan-import/source-goldens.json`. Raise the pair count that `web/tests/scan-source-golden.test.cjs` asserts. `web/tests/scan-source-catalog.test.cjs` fails until the record, its parser and its fixture agree, and until the id is added to its `IDS` list in catalog order.
5. When the record is `selectable`, add its option to `#scanimport-source` in `web/public/index.html` (drift-tested). The browser keeps its own copies, drift-tested but not derived: the label table and job monograms in `web/public/scan-import.js` (today's gaps are pinned; correcting a label is a `[behaviour]` commit) and the write-back map in `web/public/scanners.js`. Scanner tuning for a new origin is separate work in `web/lib/routes/triage.cjs` and `web/public/app.js`.
6. Add the format to the supported-format lists users read: the upload sentence in `docs/workbench.md` and the table under Supported uploaded reports in `docs/reports.md`.

## Pull requests

- Keep each pull request focused on one change, with tests for new behaviour.
- Write characters a reviewer cannot see (zero-width and no-break spaces, byte order marks, bidirectional controls) as escapes, or build them in code. `tests/test_source_hygiene.py` fails on a literal one in any tracked file.
- Update the docs your change affects. If you change an MCP tool, run `npm --prefix web run docs:mcp` and commit `docs/mcp-tools.md`.
- Never commit credentials, private reports, customer data or organization-specific settings. The repository hooks and CI check for organization references.
- Agents stay analysis-only and evidence-grounded: label assumptions and unknowns, and never claim a test ran when it did not.
- By contributing, you agree your work is licensed under the [MIT License](LICENSE).

## Report a vulnerability

Please do not open a public issue for a security problem in ThreatLint. Email [amelio@threatlint.dev](mailto:amelio@threatlint.dev) with the details and we will respond privately.

## Questions

Open an issue with the `question` label, or email [amelio@threatlint.dev](mailto:amelio@threatlint.dev).

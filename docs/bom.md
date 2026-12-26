---
title: Collect SBOMs and AIBOMs (bom)
description: Collect a software bill of materials (CycloneDX 1.6 or SPDX 2.3) and an AI bill of materials (CycloneDX 1.6 ML-BOM) from a checkout, and store them in any folder on disk.
---

:::info At a glance
- **What it's for:** An inventory of what a repository ships: its packages (SBOM) and its AI components (AIBOM), each with the file and line it came from.
- **Who it's for:** Teams that hand a bill of materials to customers, auditors or a vulnerability platform, and teams that need to know which models, AI services and MCP servers their code uses.
- **Before you start:** A local checkout. No model, credential, network access or installed package manager is needed.
:::

`threatlint bom` reads a checkout and writes standard documents:

- **SBOM**: every package its lockfiles and manifests name, as CycloneDX 1.6 JSON, SPDX 2.3 JSON, or both.
- **AIBOM**: the AI libraries, models, datasets, AI services, MCP servers and agent instruction files in the code, as CycloneDX 1.6 JSON using its machine-learning component types.

Documents go into any folder or file you name, or into a default folder you save once.

## Quick start

```bash
threatlint bom sbom                                   # CycloneDX SBOM of the current directory
threatlint bom aibom --path ../payments               # AIBOM of another checkout
threatlint bom collect --path . --output-dir ~/boms   # both documents into ~/boms
```

Each command prints the path of every document it wrote on standard output (one per line, so a script can
capture it) and a one-line summary per document on standard error:

```text
/Users/me/boms/payments-main-sbom-2026-12-11T193012Z.cdx.json
bom: SBOM (CycloneDX 1.6): 412 components from 3 dependency files -> /Users/me/boms/payments-main-sbom-2026-12-11T193012Z.cdx.json
```

| Command | Writes |
| --- | --- |
| `threatlint bom sbom` | One SBOM. `--format cyclonedx` (default), `spdx`, or `both` for one file of each. |
| `threatlint bom aibom` | One AIBOM (CycloneDX). |
| `threatlint bom collect` | The SBOM (`--sbom-format`, default `cyclonedx`) and the AIBOM, into one folder. |
| `threatlint bom store` | Nothing: shows, sets (`--set DIR`) or clears (`--clear`) the default folder. |

Options shared by the collecting commands:

| Option | Meaning |
| --- | --- |
| `--path DIR` | Folder to collect from (default: the current directory). |
| `--name NAME` | Name of the described application (default: the folder's name). Useful for one service in a monorepo. |
| `--exclude-dev` | Leave out development and test dependencies. |
| `--max-hash-mb MB` | AIBOM only: hash model files up to this size (default 512). Larger files are listed without a hash. |

## Store documents anywhere on disk

The first of these that applies decides where a document goes:

| Order | Setting | Result |
| --- | --- | --- |
| 1 | `--output FILE` | Exactly that file, replaced if it exists. `--output -` writes to standard output. One document only. |
| 2 | `--output-dir DIR` | A named file in `DIR`. |
| 3 | `THREATLINT_BOM_DIR` environment variable | A named file in that folder. |
| 4 | The folder saved with `threatlint bom store --set DIR` | A named file in that folder. |
| 5 | Nothing set | A named file in the current directory. |

Any path works: absolute, relative, `~/…`, or with environment variables (`$HOME/boms`, `%USERPROFILE%\boms`),
on a local disk, a mounted network share or a synced folder. A missing folder is created. A path that is a file
where a folder is needed, or a folder that cannot be written, stops the command with exit code 1 before
anything is collected.

Save a default folder once, and every later collection goes there:

```bash
threatlint bom store --set ~/security/boms   # creates the folder and remembers it
threatlint bom store                         # prints the folder in use and why
threatlint bom store --clear                 # back to the current directory
```

The saved folder is kept in `~/.threatlint/bom.json` (`%USERPROFILE%\.threatlint\bom.json` on Windows, or
under `THREATLINT_HOME` when that is set). `THREATLINT_BOM_DIR` overrides it for one shell or CI job.

**File names** follow `<repository>-<branch>-<sbom|aibom>-<UTC time>.<cdx|spdx>.json`, for example
`payments-main-aibom-2026-12-11T193012Z.cdx.json`. The branch and commit are read from `.git` files; git
itself is never started. A named file **never replaces another**: if the name is taken, the new document gets a
`-2`, `-3`, … suffix. Each document is written to a temporary file in the destination folder and then moved into
place, so a reader never sees half a document. Documents get the permissions a normally created file gets
(your umask); the saved-folder setting is readable only by you (on Windows, see
[A data folder outside your Windows profile](workbench.md#a-data-folder-outside-your-windows-profile)).

## What the SBOM contains

The SBOM lists each package once, with its name, version, [package URL](https://github.com/package-url/purl-spec),
the hashes and licenses the lockfile records, and **every file and line it was found at** (CycloneDX
`evidence.occurrences`; in SPDX, the package `comment`).

| Ecosystem | Lockfiles (resolved versions) | Manifests (used when no lockfile sits beside them) |
| --- | --- | --- |
| npm, Yarn, pnpm, Bun | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (classic and Berry), `pnpm-lock.yaml` (v5–v9), `bun.lock` | `package.json` |
| Python | `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `requirements*.txt` | `pyproject.toml` (PEP 621, PEP 735 groups, Poetry) |
| Go | `go.mod` | |
| Rust | `Cargo.lock` | `Cargo.toml` |
| Java | `gradle.lockfile` | `pom.xml`, `build.gradle`, `build.gradle.kts` |
| Ruby | `Gemfile.lock` | `Gemfile` |
| PHP | `composer.lock` | `composer.json` |
| .NET | `packages.lock.json` | `*.csproj`, `*.fsproj`, `*.vbproj`, `packages.config` |
| Swift | `Package.resolved` | |
| Dart and Flutter | `pubspec.lock` | |

How versions are chosen:

- A **lockfile** gives the resolved version. A manifest in the same folder is then skipped and listed as
  skipped in the document's coverage.
- A **manifest** gives an exact version when it pins one, otherwise the declared range
  (`threatlint:declared-range`) and no version. When a lockfile elsewhere in the checkout resolves the same
  package, the range-only entry is dropped and its location is added to the resolved package's evidence.
- A requirement that points at a URL, path or git reference is recorded as `<reference>`: such strings can hold
  a credential, so they never reach the document.
- **Development dependencies** are kept and marked: CycloneDX `scope: excluded`; SPDX `DEV_DEPENDENCY_OF`.
  `--exclude-dev` leaves them out.

The CycloneDX metadata lists every dependency file found, with its status (`read`, `skipped` or `error`) and
package count, so an empty or partial SBOM says why.

## What the AIBOM contains

| Kind | CycloneDX type | Found from |
| --- | --- | --- |
| AI libraries | `library`, or `framework` for ML frameworks | SBOM components a built-in catalog names: model SDKs (Anthropic, OpenAI, Google, Amazon Bedrock, Mistral, Cohere, …), LLM orchestration (LangChain, LlamaIndex, Semantic Kernel, Vercel AI SDK, Spring AI, …), ML frameworks, inference runtimes, vector stores, guardrails and MCP SDKs, across npm, PyPI, Maven, Go, Cargo, NuGet, RubyGems and Composer. |
| Hosted models | `machine-learning-model` | A whole string literal or model setting (`model: gemini-2.5-pro`) naming a known model family: Claude, GPT and o-series, Gemini and Gemma, Mistral, Command, Llama, DeepSeek, Qwen, Nova and Titan, Grok, Phi. Provider-prefixed IDs (Bedrock `us.anthropic.…`, `openai/gpt-4o`, `models/gemini-…`) count. |
| Hugging Face models | `machine-learning-model` with a `pkg:huggingface` purl | Repositories named where code loads them: `from_pretrained`, `pipeline(model=…)`, `SentenceTransformer`, `CrossEncoder`, `hf_hub_download`, `snapshot_download`, transformers.js `pipeline`, and `huggingface.co/<org>/<model>` links. |
| Model files | `machine-learning-model`, with SHA-256 | Weights on disk: `.safetensors`, `.gguf`, `.ggml`, `.onnx`, `.tflite`, `.mlmodel`, `.h5`, `.keras`, `.pt`, `.pth`, `.ckpt`, `.pkl`, `.joblib`, `.mar`, `.nemo`, `saved_model.pb`, `*model*.bin`. |
| Datasets | `data` (dataset) | Hugging Face datasets named in `load_dataset(…)`. Builders that read local files (`json`, `csv`, `parquet`, …) are not datasets. |
| AI services | `services` | Hosts of AI APIs in code or configuration: Anthropic, OpenAI, Azure OpenAI and AI Foundry, Gemini, Vertex AI, Bedrock, Mistral, Cohere, Groq, Together, DeepSeek, xAI, OpenRouter, Perplexity, Fireworks, Replicate, Hugging Face Inference, and local Ollama and LM Studio. |
| MCP servers | `services` in the `mcp` group | `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.amazonq/mcp.json`, `claude_desktop_config.json`, `cline_mcp_settings.json`, `mcp_config.json`. |
| Agent instructions | `data` (configuration), with SHA-256 | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, Copilot instruction and prompt files, `.cursor/rules`, `.claude/agents`, `.claude/commands`, `.claude/skills/**/SKILL.md`, `.claude/settings.json`, `*.prompt.md`, `*.prompty`. |

Properties worth reviewing:

| Property | Means |
| --- | --- |
| `threatlint:unsafe-deserialization` | The model file is a pickle-based format (`.pt`, `.pth`, `.ckpt`, `.pkl`, `.joblib`, `.mar`, `.nemo`, `pytorch_model*.bin`): loading it can run code. Prefer safetensors or GGUF. |
| `threatlint:mcp-package-pinned` | Whether the package or image an MCP launcher (`npx`, `uvx`, `docker run`, …) starts names a fixed version. `false` means each start can fetch new code. |
| `threatlint:mcp-env-names` | The names of the environment variables handed to an MCP server: what it can reach. |
| `threatlint:test-only` | Every place the model, dataset or service was found is a test or fixture file. |
| `x-trust-boundary` | The AI service or MCP server is reached over the network (not on localhost). |
| `threatlint:model-source` | `hosted`, `huggingface` or `local-file`. |

**What is never recorded.** For MCP servers the document keeps the server name, transport, command name, the
package or image name and a URL reduced to scheme, host, port and path. Environment values, headers, other
arguments and URL credentials or query strings can hold secrets: they are never read into the document.
`.env` files are never read (`.env.example`, `.env.sample` and `.env.template` are). Agent instruction files
are hashed, never quoted.

**Limits.** Model, dataset and service detection is lexical: a model named in a test, an example or a
disabled code path is listed like one the application calls (`threatlint:test-only` marks the clearest cases).
Treat the AIBOM as evidence to review, not proof of use. A model chosen at run time from a variable, a database or
a remote setting is not visible in the code.

## Use it in CI

Run it as a step and keep the folder as a build artifact. With `SOURCE_DATE_EPOCH` set (most reproducible build
setups set it), the document timestamps and file names use that time.

```bash
python3 -m pip install "git+https://github.com/Threatlint/threatlint.git@<reviewed-commit-sha>"
threatlint bom collect --path . --sbom-format both --output-dir "$RUNNER_TEMP/boms"
```

## How it reads a checkout

- Nothing is installed, built or run, git is not started and no package registry is contacted. Lockfiles and
  manifests are read as text (JSON and TOML with the Python standard library, the rest with line patterns), so a
  hostile `pom.xml` cannot expand XML entities.
- Symbolic links are not followed, so collection cannot leave the checkout. `node_modules`, virtual
  environments, `.git` and build caches are skipped: their contents are what the lockfiles describe.
- Text files over 2 MB are not scanned for AI references, dependency files over 40 MB are reported as errors,
  and a walk stops after 200,000 files with a warning and a `threatlint:walk-truncated` property.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every requested document was written. |
| `1` | Nothing was collected or written: the reason is on standard error (a missing folder, an unwritable destination, `--output` with two documents). |
| `2` | The command line could not be parsed. |

## Not covered yet

- **The dependency graph.** Components are listed flat; which package pulls in which is not recorded. Direct
  dependencies are marked (`threatlint:direct`) where the lockfile says.
- **Built artifacts.** Container images, jars, wheels and binaries are not unpacked. Use an image scanner for
  those and keep both documents.
- **Vulnerabilities.** A BOM is an inventory. Load the SBOM into a vulnerability platform (Dependency-Track,
  Trivy `trivy sbom`, OSV-Scanner) to match it against advisories.

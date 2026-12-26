# Make the next change easier to understand

Every push to `main` runs **Main release notes**, publishing a GitHub prerelease named
`main-<commit>` with commit links and the push comparison. Rerunning the workflow updates
that release's notes. These notes describe source changes; desktop builds and website
deployments report their own completion separately.

A readable module is a smaller decision: you can see what it owns, test that
behavior, and change it without learning an unrelated workflow.
This guide is the map for contributors, not a second product manual.

## Run the checks that match your change

From the checkout:

```bash
python3 -m pip install -e '.[dev]'
python3 -m pytest -q
```

Without an editable installation, use `PYTHONPATH=src python3 -m pytest -q`.
For focused work, select the affected test files before running the full suite.

One test proves a fixture repair with the real Semgrep CLI. It is skipped unless
you ask for it with `THREATLINT_TEST_REAL_SEMGREP=1` and Semgrep is installed, so
a plain run of the suite never starts Semgrep.

For Workbench changes:

```bash
npm --prefix web ci
npm --prefix web test
```

The npm scripts preload two guards: the network guard
(`web/tests/helpers/no-network.cjs`), which refuses any connection or lookup
off this machine, and the child-process guard below. To run one test file,
preload both yourself, from the repository root:

```bash
node --require ./web/tests/helpers/no-network.cjs --require ./web/tests/helpers/no-child-process.cjs --test web/tests/<name>.test.cjs
```

Every Workbench test script preloads the child-process guard
(`web/tests/helpers/no-child-process.cjs`), which follows every node process
the run starts. It is accident prevention, not a sandbox: it stops what a
test, the code under test, a library or your own configuration would start or
signal by mistake or by default, and it does not try to defeat a test written
to get around it. A test may start node and git. git may run only the
subcommands the suite uses, listed in `GIT_SUBCOMMANDS` in
`web/tests/helpers/git-policy.cjs`; a test that needs another adds it there in
the same commit, with the rule for any option of it that starts a program.
The same table says which subcommands write: a git that changes a repository
(its working tree, index, refs, configuration or objects) may act only on one
inside the run's temporary folder and outside your checkout, judged from its
working folder, `-C`, `--git-dir`, `--work-tree` and a `GIT_DIR` or
`GIT_WORK_TREE` the call sets (in its env or in front of git in a shell
string); when only a git directory is named, the working folder counts as the
work tree, as it does for git. In a shell string, a write whose place the
shell would expand (`$NAME`, a leading `~`, a glob, `%NAME%` in cmd) or whose
`GIT_DIR` or `GIT_WORK_TREE` is set by a command of its own is refused whatever
it holds, because the guard expands nothing; write the literal path instead.
So a test that loses its `cwd` cannot reset or commit your work; a
`core.worktree` in a repository's own configuration is not read. A git that
only reads may read any repository.
git runs with no system or global configuration, no hooks, editor, pager,
commit signing or signature display, without a `GIT_DIR`, `GIT_WORK_TREE` or
other repository variable inherited from a git hook, and is refused when an
option, a configuration key or an environment variable would make it start
another program; a program named in a repository's own configuration file that
a test writes by hand is beyond the guard. This applies to the code under
test's own git as well, so a guarded run differs from an unguarded one. A
shell started so that it runs your own start-up files first (a login or
interactive shell such as `bash -lc`, `zsh` without `-f`, `cmd /c` without
`/d`, `bash` with `BASH_ENV` set) is refused whatever its script. It may send a
signal only to a process it started that is still running, to itself, or
signal 0 as a probe. It never starts `taskkill` or any other tree kill, and it
never starts semgrep, docker, gh, aws, az, claude, codex, copilot, trivy,
wmic, kill, pkill, killall, PowerShell or pwsh. Anything else a test needs it
declares with `permit()`: `usePython()` in `web/tests/helpers/test-python.cjs`
allows Python to run only the bundled `md_to_pdf.py` and the `one-pager`
command, and a made-up executable in the test's own temporary folder is
permitted by its absolute path. A call that names such a file by its bare
name is allowed only when the file is what Node would start: on Windows the
guard looks in the call's working folder first only while the test process
lacks `NoDefaultCurrentDirectoryInExePath`, as libuv does, then in `PATH`.
Fake the process seam for everything else. A
refused start or signal fails the run, even when the code under test catches
the error. The guard cannot see what a non-node child starts: what git,
Python or a browser starts in turn is invisible to it. It has three parts: the
preload intercepts and records every start and signal, `shell-words.cjs` reads
a call into the programs it would run, and `git-policy.cjs` decides what git
may do and the environment it starts with (`test-git.cjs` takes the same
neutral environment from it).

Desktop and browser smoke checks are separate:

```bash
npm --prefix web run test:desktop
npm --prefix web run test:browser
```

Those checks have their own runtime/browser prerequisites; passing unit tests
does not imply they ran. Word-dependent Workbench unit tests inject a converter:
they do not require shell wrappers or a PDF toolchain on the test host. The actual
Python converter has separate tests. Build the Python distribution with:

```bash
python3 -m build --wheel
```

Use temporary directories and synthetic clients in tests. Do not validate a
refactor against live queues, credentials, or customer data.

### Keep the tests lean

Every change, and every new feature, keeps the suites lean:

- Before you add a test, search for one that already asserts the behaviour.
  Extend it with a new case or table row instead of adding a near-copy.
- Two tests with the same body and different data become one test:
  `pytest.mark.parametrize` in Python, a table with a `for` loop around `it()`
  in `web/tests`.
- A helper that a second test file needs moves to one shared place:
  `tests/helpers/<topic>.py` (imported as `from helpers.<topic> import name`)
  or `web/tests/helpers/<topic>.cjs`. Do not copy it.
- Test a mechanism once, where it is implemented. Callers check only their
  wiring to it, not the whole matrix again.
- Do not wait on real time. Inject the timer or the clock instead of sleeping,
  and use a small limit instead of hundreds of real requests or files. Start
  one process, server or repository per test file or table, not one per case,
  when that proves the same thing.
- A test whose comment cites an owner decision or a pinned defect stays unless
  another test asserts the same thing more strongly. When you remove a test
  because another covers it, move any assertion only it makes into the test
  you keep.

## Python source design

Split by responsibility—not by an arbitrary line-count target.

- Use plain functions for parsing/rendering and dataclasses for state.
- Keep provider-specific behavior together.
- Pass explicit collaborators at I/O boundaries.
- Preserve public imports, serialized formats, and tested integration seams.
- Prefer a direct unit test over a forwarding layer added only to shrink a file.

| Boundary                                                                                  | Where it lives                                                    |
| ----------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| CLI composition                                                                           | `src/threatlint/cli.py`                                           |
| Read-only inspection tools                                                                | `agent_tools.py`                                                  |
| Model transport/tool-use loop                                                             | `agent_runner.py`                                                 |
| Mode, provider, and prompt configuration                                                  | `run_context.py`                                                  |
| Model provider rows (labels, key variables, hosts, protocols)                             | `model_providers.py`                                              |
| Source-control adapters (SCM Tool aliases, targets, credentials, Git header hosts, hints) | `scm/` (listed in `scm/registry.py`)                              |
| Scanner engine registry (`security-scanner --engine`)                                     | `ENGINES` in `security_scanner/engines.py`                        |
| Model-driven code scan (prompt, quote checks, pass agreement, merge, SARIF)               | `code_scan.py` (the provider is resolved in `cli._cmd_code_scan`) |
| Report naming/export                                                                      | `report_output.py`                                                |
| Bundle installation/removal                                                               | `installation.py`                                                 |
| Terminal presentation                                                                     | `terminal.py`                                                     |
| Guard models/rules/scanning/output/CLI                                                    | `guard/`                                                          |
| Queue models/storage/lifecycle/execution/CLI                                              | `avit_orchestrator/`                                              |

Paths after the first row are relative to `src/threatlint/`.

Integration boundaries are similarly explicit:

- `servicenow_{credentials,checkout,records,markdown,table,report_names,cli}.py`.
- `semgrep_{engine,policies,unified,rule_text,cli}.py`.
- `avit_{report,repositories,semgrep,review_state,redaction,cli}.py` and `sctask_{text,cli}.py`.
- `dast_{probe,requests,passive,evidence,records,cli}.py`.
- `runtime_{models,config,compose,discovery}.py`.
- `github_app_{config,payloads,cli}.py`, `ado_payloads.py`, `aws_profiles.py`.

Sidekick keeps clients, storage, operations, reports, and workbook handling
separate. Integrations are grouped by type under `integrations/`
(`findings_management/`, `scanning/`, `secret_validation/`); each type has its
own base class and never imports another type. Shared plumbing lives in
`integrations/common.py`, the review commands in `integrations/verbs.py`, and
verdict syntax in `integrations/verdicts.py`. Community integrations register
through the `threatlint.integrations` entry point; see
[Writing an integration](integrations/authoring.md).

The bundled Python scripts have sibling helpers. Keep matching files in
`src/threatlint/data/scripts/` and `.github/scripts/` synchronized.
Test a copied standalone bundle—not only imports from the checkout.
Installation and uninstall own those shipped files while preserving custom scripts.

Small cohesive modules such as `models.py`, `skills.py`, `ide.py`, and
`setup_wizard.py` need no artificial extra layers.

## Layers and the architecture tests

Tests read the import graph, so a cycle or a cross-layer import fails with
the rule, the edge as `file:line`, and the allowlist entry to change.

`web/tests/architecture.test.cjs` parses `web/lib/**`, `server.js`,
`web-server.cjs`, `profile-worker.cjs` and `desktop/*.cjs` with acorn. Every
`require()` and `import()` is an edge: eager when it runs while the module
loads, lazy when it sits inside a function (a default parameter included).
A JSON require is data, not an edge. The test reads files, not git.

| Workbench layer | Files (relative to `web/`)                                                                                                                                        | May require                                                                     |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| Entry           | everything outside `lib/`: `server.js`, `web-server.cjs`, `profile-worker.cjs`, `desktop/*.cjs`                                                                   | anything                                                                        |
| Transport       | `lib/routes/**`, `lib/gateway/**`, `lib/mcp.cjs`, `lib/mcp-*.cjs`, `lib/http.cjs`, `lib/socket.cjs`, `lib/management-gateway.cjs`                                 | domain modules, Express, ws, zod, the MCP SDK, Auth0                            |
| Domain          | every other file under `lib/`, including new ones                                                                                                                 | domain modules and other packages, but no transport package and no route module |
| Kernel leaf     | `lib/atomic-file.cjs`, `lib/child-lifecycle.cjs`, `lib/concurrency.cjs`, `lib/http.cjs`, `lib/program-search.cjs`, `lib/prompt-cache.cjs`, `lib/regular-file.cjs` | Node built-ins only                                                             |

Strict rules, with no exceptions:

- The graph of eager edges has no cycle.
- Kernel leaves require only Node built-ins.
- Every `require()` and `import()` names a string literal, and every
  relative require names a scanned file, extension included.
- Domain modules never require `express`, `ws`, `zod`,
  `@modelcontextprotocol/*` or `@auth0/*`.
- No module under `lib/` requires a module outside `lib/` (an entry file or
  `desktop/*.cjs`). JSON data such as `../package.json` is not an edge.

Ratcheted rules, each with an allowlist in the test:

- The cycles counted with lazy edges must equal `ALLOWED_CYCLES`. Today
  there is one: `servicenow.cjs` and the six family modules that load on
  first use and read its constants back (the allowlisted exception to the
  split rule below).
- Only entry files and `lib/management-gateway.cjs` require route modules.
  `ALLOWED_ROUTE_EDGES` lists the two lazy requires in
  `lib/mcp-workflows.cjs` that reuse the design-input and scan-import parsers.

`tests/test_architecture.py` parses every module under `src/threatlint`
(except `data/`, the shipped scripts) with `ast`, without importing
threatlint. Importing `a.b.c` also runs `a.b`, so implicit parent packages
are edges; an edge to the module's own ancestor package is skipped. An
import inside a function is lazy, and one under `if TYPE_CHECKING:` is no
edge. The test reads files as UTF-8, not git.

| Python layer | Modules (relative to `src/threatlint/`)                                                                                 | May import                                                                                                                                                                                                                                                                                                  |
| ------------ | ----------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CLI          | `cli.py`, `__main__.py`, and every `cli.py` or `*_cli.py`, except the model runners `codex_cli.py` and `copilot_cli.py` | anything; only `__main__.py` imports `threatlint.cli`                                                                                                                                                                                                                                                       |
| Domain       | every other module, including new ones                                                                                  | domain and kernel modules and the standard library, but no CLI module; an optional third-party package only lazily and only when listed in `OPTIONAL_THIRD_PARTY`                                                                                                                                           |
| Kernel leaf  | `kernel/*`, `tls.py`                                                                                                    | nothing from threatlint, not even lazily; the standard library, and an optional third-party package only lazily and only when listed in `OPTIONAL_THIRD_PARTY` (`kernel/secret_store` loads `keyring`), or a runtime dependency listed in `RUNTIME_DEPENDENCIES` (`kernel/secret_box` loads `cryptography`) |

Strict rules, with no exceptions:

- The graph of eager imports has no cycle.
- Kernel leaves import nothing from threatlint, not even lazily.
- No computed import: no call to `importlib.import_module`,
  `importlib.__import__`, the builtin `__import__`,
  `importlib.util.spec_from_file_location` or `module_from_spec`,
  `pkgutil.resolve_name` or `runpy`, no `exec_module` or `load_module` call
  on a loader, no `getattr` on `importlib`, `builtins`, `__builtins__` or
  `runpy`, and no subscript on their namespace (`vars(builtins)[...]`,
  `importlib.__dict__[...]`, `__builtins__[...]`); `sys.modules["m"]`
  with a written-out key counts as the module `m`. Importing
  `importlib.metadata` is not one. The rule is a syntactic guard against
  hidden imports, not a sandbox: it reads names as written, so code built to
  evade it can still load a module (a known gap: a namespace lookup spelled
  with `.get(...)` instead of a subscript), and review remains the defence
  against that. The one sanctioned dynamic loader is the
  integrations entry-point loading in `integrations/__init__.py`
  (`_plugins` calls `.load()` on the `threatlint.integrations` entry
  points, once); no other function reaches entry points. That means
  importing `importlib.metadata` in any form (`from importlib import
metadata` included), its `importlib_metadata` backport or
  `pkg_resources`, naming anything reached through them, or naming
  `entry_points`.
- No third-party module loads at import. The standard library is
  `sys.stdlib_module_names`, so platform modules such as `winreg` count.

Ratcheted rules, each with an allowlist in the test:

- The cycles counted with lazy edges must equal `ALLOWED_CYCLES`, each a
  sorted list with a one-line reason. Today there are five: 62 modules held
  together by `cli` loading each command lazily and by `dast`, AVIT, ISST
  and ServiceNow calling back into `cli` and the CLI facades; and four small
  ones (GitLab login and adapter; org config and Parameter Store; scanner
  scan and fixes; Semgrep CLI, platform and review).
- `ALLOWED_CLI_IMPORTERS`: only `__main__` imports `threatlint.cli`, except
  `dast`, whose `step_review` runs the model through `cli`'s seams.
- `ALLOWED_FACADES`: no module outside the CLI layer imports a CLI module,
  except eight facades that re-export commands: `avit_resolve`, `dast`,
  `github_app`, `sctask`, `semgrep_platform`, `servicenow`, and the packages
  `guard` and `avit_orchestrator`, which re-export their own `.cli`.
- `OPTIONAL_THIRD_PARTY`: a third-party import is lazy and listed (PyYAML
  in `abap_scanner`, `keyring` in `kernel/secret_store`).
- `RUNTIME_DEPENDENCIES`: the packages `pyproject.toml` installs, each
  imported lazily where it is used and listed. Today there is one:
  `cryptography` in `kernel/secret_box`, which seals saved secrets and loads
  only when a secret is read or written. The package names must equal
  `[project].dependencies`.

A new Python module is domain by default. A kernel leaf lives under
`kernel/`; a module named `cli` or `*_cli` that is no CLI module is added to
`NOT_CLI`, which fails when an entry names no module.

The allowlists only shrink:

- Every entry states its reason. Adding one is a design change, and its
  commit says why.
- An entry whose cycle shrank or whose edge is gone fails as stale. The
  failure prints the whole replacement block; paste it so the gain is kept.
- A module produced by a verbatim split or rename of a member replaces that
  member in the same commit.
- A split's pieces import their siblings, not the facade they came from.
  The Workbench `servicenow.cjs` family is today's allowlisted exception
  (the one cycle in `ALLOWED_CYCLES` above): its pieces read the facade's
  constants back. Moving those constants into a sibling module removes it.
- A new module is domain by default. A new transport module or kernel leaf
  is added to `layerOf` or `KERNEL_LEAVES` in the commit that creates it,
  because the test cannot tell a file's role from its name.

## Start programs from PATH only

On Windows, a program started by its bare name (`git`, `py`) is looked for
in a working folder before `PATH`: Node looks in the child's working folder,
and Python's `subprocess` in the Python process's own current folder. A
reviewed repository that holds `git.exe` would have it run with the user's
rights. Setting `NoDefaultCurrentDirectoryInExePath` makes Windows search
`PATH` only; macOS and Linux need nothing.

- Every Node entry point requires `web/lib/program-search.cjs` as its first
  statement, which sets the variable on Windows. A new entry point (a file
  run with `node`, a bot, a script under `web/scripts`, `web/examples` or
  `.github/scripts`) is added to `ENTRY_POINTS` in
  `web/tests/program-search.test.cjs`, which fails when one is missing, does
  not start with that line, or is not listed.
- An environment written from nothing or from an allow-list for a child goes
  through `withProgramSearch(env)`, so the child's own children keep the
  rule.
- On every system, loading `web/lib/program-search.cjs` also keeps only the
  absolute entries of `PYTHONPATH` in the process environment, and removes it
  when none is left. On Windows an entry is absolute only with a drive
  letter, a colon and a separator (`C:\py`) or as a share (`\\host\share`):
  a rooted entry without a drive (`\py`) names a folder on the drive of the
  reader's working folder, and a drive-relative one (`C:py`) that drive's
  own folder. Python makes an empty or relative entry absolute against
  the working folder of the program that reads it, so a program the
  Workbench starts by name (`semgrep`, `aws`, a user's own tool) that is a
  Python console script would import from that folder. The Workbench's own
  Python children still find the package: `web/lib/python-cli.cjs` puts its
  absolute folder first. Nothing else may set `PYTHONPATH`:
  `web/tests/inherited-pythonpath.test.cjs` holds the closed list of sources
  that name it and fails on a new one, on a write to it, and on a child
  value that is not `childPythonPath` or `absolutePythonPath`.
- Python: `src/threatlint/__init__.py` sets the variable at the package's
  first import, and every standalone script that imports `subprocess`
  (under `.github/scripts`, `src/threatlint/data/scripts`, `scripts`,
  `.claude/scripts` and `ci`) carries the same three lines after its
  imports; `tests/test_program_search.py` lists them and fails on a new
  script without them. An allow-list environment goes through
  `threatlint.kernel.program_search.with_program_search(env)`.
- Python, every system: `src/threatlint/__init__.py` also rewrites
  `PYTHONPATH` in `os.environ` at the first import through
  `threatlint.kernel.python_path.child_pythonpath`: no empty entry, no entry
  naming the command line's own working folder, other relative entries made
  absolute against it (so `PYTHONPATH=src` in a checkout keeps working). On
  Windows a rooted entry without a drive (`\py`) counts as relative too: it
  becomes `\py` on the command line's own drive, where the command line
  itself read it, whatever drive a child works on.
  Every child that inherits or copies `os.environ` gets that value. The
  process itself has already read the variable, so a command line started
  inside a repository with an empty or relative entry has imported from it
  before this runs; the rewrite protects children whose working folder is
  another one. Relative entries are made absolute against the folder the
  process is in at that first import, so a host that uses the package as a
  library imports `threatlint` before it changes folder.
  `tls.child_pythonpath` (applied by `tls.tool_env`) is an identical copy of
  the rule: kernel leaves import only the standard library and `tls` is one
  of them, so neither can import the other, and the package cannot import
  `tls` at its first import without loading `ssl`.
  `test_given_the_kernel_copy_of_child_pythonpath_when_its_syntax_tree_is_compared_with_tls_then_they_are_identical`
  in `tests/test_inherited_pythonpath.py` fails when the two differ in any
  way, docstring included. The same test file holds the closed list of
  Python sources that use the `PYTHONPATH` key and fails on a new one.
- Python looks a program up with `find_program(name, shutil.which)` from
  the same module, never `shutil.which(name)` directly: `shutil.which`
  still answers with a file in the current folder through an empty `PATH`
  entry (a trailing `;`). The test fails on a direct call.
- The VS Code extension shares its host with other extensions, so it sets
  no variable: `ide/vscode/program.js` turns a configured bare name into the
  full path Node would find on `PATH` alone, never in the workspace folder,
  searching only folders with a drive letter or shares (Node starts a
  program found under `\tools` on the drive of the workspace folder); a
  configured path with a folder is used as it is. Every program it starts
  gets its own environment from `childOptions` in the same module (a copy
  with `NoDefaultCurrentDirectoryInExePath` on Windows, of the `env` the
  start passes when it passes one), so that program's own
  children follow the rule too. On every system that copy also keeps only the
  absolute entries of `PYTHONPATH`, the Workbench's rule, which
  `web/tests/inherited-pythonpath.test.cjs` compares with the extension's
  copy. The same test reads every source of the extension and fails on a
  process start that does not pass `childOptions(...)` and on a source that
  loads `child_process` and is not in its closed list. A terminal or a task
  started through the VS Code API counts as such a start even when it
  passes `childOptions(...)`: VS Code merges the environment it is given
  into its own, so it takes the user's `PYTHONPATH` as it is, and it is
  allowed only as a named exception with its reason
  (`VSCODE_START_EXCEPTIONS`).

`PATH` keeps only its absolute entries, by the rule of `PYTHONPATH` above.
A relative or empty entry (`.`, `rel\bin`, a leading, doubled or trailing
separator, or a misspelt `%VARIABLE%` folder that never expands) names a
folder below whatever folder its reader works in, the reviewed repository for
the review tools, so a repository that holds `rel\bin\git.exe` would have it
run as soon as a tool starts `git` while such an entry comes first. The
Workbench's programs look a bare name up in the child's `PATH` (libuv joins a
relative entry to the child's working folder), and so do their own children
(a decompressor `file -z` starts, git's helpers). Loading
`web/lib/program-search.cjs` keeps only the absolute entries of `PATH` in the
process environment, in any case on Windows; a value whose entries are all
absolute stays as it is. When none is left, `PATH` is removed on macOS and
Linux and is the System32 folder on Windows (below). Loading is not the last
word: two places set the process's `PATH` again afterwards, and keep only its
absolute entries by the same rule (`keepAbsolutePath`, `absolutePath`):
`extendPath` in `web/lib/system-env.cjs` (the login shell's `PATH`, the
inherited one and the usual install folders) and the desktop's
`adoptUserPath` in `web/desktop/user-path.cjs` (the user's `PATH` from the
login shell or the registry, where a `%VARIABLE%` folder that never expands
stays as written). A login shell's `PATH` can start with `node_modules/.bin`
or `.`. On Windows a
double quote at either end of an entry is set aside before the check, since
libuv reads the entry without it, and an entry that opens a double quote
without closing it is dropped, since libuv would read the entries after it as
part of it. libuv reads a single quote at either end of an entry as a quote
too: an entry that starts with one is never kept, which drops a working
single-quoted absolute entry (`'C:\tools'`) as well, and one that only ends
with one keeps the drive or share it starts with. So no kept entry starts
with a single quote, one that starts with a double quote closes it at its
end, and libuv reads no kept entry as a relative one. The value is split at
every `;`, inside quotes too
(`tests/fixtures/path-entries.json` holds the values the rule is checked
against). Never left empty: an empty `PATH` is one empty entry, the working
folder, for a POSIX reader (libuv on macOS and Linux, an MSYS2 program on
Windows). On macOS and Linux it is removed, and each reader takes its own
default folders. On Windows it is never removed: for a child whose
environment has no `PATH`, libuv searches the Workbench's own `PATH`, joins a
relative entry of it to the child's working folder and hands that `PATH` to
the child, and code may have set the Workbench's `PATH` again since loading
the module. So on Windows a `PATH` of which nothing is kept, or a missing one,
is the System32 folder: in the Workbench System32 below `SystemRoot`, else
below `windir` (each only when written with a drive letter and a separator),
else `C:\Windows\System32` (`windowsSystemFolder`), and in the command line
the folder `GetSystemDirectoryW` answers. A `SystemRoot` or `windir` that
holds a `;`, `"` or `'` is passed over too, because libuv reads those in
`PATH` as a separator or a quote and the folder must stay one absolute entry.
The review tools (`web/lib/tools.cjs`,
`web/lib/git-shadow.cjs`) clean `PATH` again in every environment they write
for a child (`keepAbsolutePath`), in case something changed it since, and so
do the Claude Code and Codex adapters in the environment of the CLI each
starts in the reviewed repository (`childEnv` in `web/lib/claude-code.cjs`
and `web/lib/codex.cjs`), which on Windows also holds
`NoDefaultCurrentDirectoryInExePath` whatever environment the caller gives. A
program no absolute entry holds is not found, and the reply is libuv's own
(`spawn git ENOENT`). An absolute entry that names a folder inside the
reviewed repository is still searched.

The command line follows the same rule: `src/threatlint/__init__.py` keeps
only the absolute entries of `PATH` in `os.environ` at the package's first
import (`threatlint.kernel.program_search.keep_absolute_path`, checked
against the same table), and the review tools (`agent_tools.py`,
`git_shadow.py`) clean it again in every environment they write for a child.
Python's `subprocess` searches the child's `PATH` on macOS and Linux and this
process's on Windows, where CreateProcess also looks in the folder of
`python.exe` first, so the command line resolves the program itself: every
program the review tools start by its bare name (the Bash and Grep tools,
the reader of the user's line endings, the git builder's git and icacls)
starts by the full name `executable_for` finds in absolute folders only, and
keeps its bare name as its first word. On Windows that is System32, the
16-bit System folder, the Windows folder, then the absolute `PATH` entries,
each for exactly `<name>.exe` (never `PATHEXT`), so System32's `find.exe`
stays the Bash tool's `find`; CreateProcess reads an entry in quotes with the
quotes, so such an entry is no folder there. On macOS and Linux it is the
first executable regular file named `<name>` in the absolute entries of the
child's `PATH` (`/bin:/usr/bin` when it has none). A program no such folder
holds does not start, and the reply is the one starting it by its bare name
gives (`[WinError 2] The system cannot find the file specified`,
`[Errno 2] No such file or directory: 'grep'`). `find_program` answers no
file below a relative or empty entry either.

## The git environment of the review tools

A reviewed folder can bring its own `.git` (a downloaded or unpacked folder),
and git runs programs and reads files that it names. Every git the review
tools start reads a git directory the tool chose (the tool's own git
directory, below) and gets `GIT_NO_LAZY_FETCH=1` and `GIT_ALLOW_PROTOCOL=none`:
git never fetches a missing object from a promisor remote, whose upload-pack
program the repository names, and no protocol is allowed if anything else
tries (each stops a lazy fetch alone; git older than 2.45 knows only
`GIT_ALLOW_PROTOCOL`). The tool's own git directory names no remote, so the
two variables are a constant second layer under it. It also gets two settings
through `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<i>` and `GIT_CONFIG_VALUE_<i>`:
`core.excludesFile` and `core.attributesFile`, both empty (no file), the two
rows of the interim table the tool's own git directory does not replace
(below). The argument list each git starts with, which the Workbench echoes
when a command fails, is main's.

- Where it lives: `gitEnvironment` in `web/lib/tools.cjs` (the Bash tool's
  git and the Grep tool's `git grep --no-index`) and `_git_environment` in
  `src/threatlint/agent_tools.py` (the Bash tool's git; the command line's
  Grep tool starts `grep`). Programs that are not git keep their
  environment.
- The configuration git reads: both runtimes' Bash tools start git with
  `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL` naming the null device, so
  a driver the user's own configuration defines (Git for Windows'
  `filter.lfs`, a text-conversion driver) never runs for a file the reviewed
  folder's `.gitattributes` assigns to it. So the command line's git, like
  the Workbench's, no longer takes the user's global ignore file
  (`core.excludesFile`), `core.quotePath`, `log.date` or Git for Windows'
  `filter.lfs`, and a repository the user trusts only through a global
  `safe.directory` gets git's `detected dubious ownership` error until the
  tool names the git directory itself (`GIT_DIR`), since git checks
  ownership only when it searches for the repository. On Windows the
  command line reads `core.autocrlf` and `core.eol` once per process from
  the user's own system and global configuration and keeps only their
  closed values (`true`,
  `false`, `input`; `lf`, `crlf`, `native`). That git gets `GIT_DIR` naming an
  empty folder of the tool's own, so it reads no repository's configuration.
  The values reach the tool's git in the configuration of the tool's own git
  directory, before the repository's own values, so a checkout made with the
  installer's `core.autocrlf=true` does not show every text file as modified,
  and a repository's own value still wins (`_user_line_endings` in
  `src/threatlint/agent_tools.py`). The Workbench does not read them.
- The temporary folder: on Windows the command line's Bash tool gives every
  program it starts the user's own `TEMP` and `TMP`, each only when it names
  a folder by drive letter or share (the `PYTHONPATH` rule of
  `src/threatlint/kernel/python_path.py`). Without them Git for Windows makes
  its temporary files, such as blob contents for a text-conversion driver
  and signature payloads, in `/tmp` on the drive of its working folder,
  which may not exist (GitHub's Windows runner) or may belong to another
  local user. The Workbench gets `TEMP` from Node, which adds it on Windows
  to an environment that lacks it; on Linux and macOS both runtimes leave
  git and `sort` to take `/tmp`.
- The interim table is gone but for two rows. Before the tool's own git
  directory, every git
  the tools started got 17 settings through `GIT_CONFIG_COUNT`,
  `GIT_CONFIG_KEY_<i>` and `GIT_CONFIG_VALUE_<i>`: no hook
  (`core.hooksPath`), no signature program (`gpg.program`,
  `gpg.openpgp.program`, `gpg.x509.program`, `gpg.ssh.program`), git's own
  output defaults (`log.showSignature`, `format.pretty`, `log.diffMerges`),
  no child git in a submodule (`diff.submodule`, `status.submoduleSummary`,
  `submodule.recurse`), no outside file (`diff.orderFile`, `mailmap.file`,
  `core.excludesFile`, `core.attributesFile`), no folder shaped like a git
  directory (`safe.bareRepository`) and on Windows no variable taken from a
  child git (`core.unsetenvvars`). git now reads no configuration and no hook
  of the repository's own `.git` (and a folder without `.git` starts git
  with `GIT_DIR=.git`, so git takes no folder as a repository by searching),
  so each row only repeated git's defaults, and they were removed group by
  group, with every vector of `tests/test_inspection_git_isolation.py`
  proven still closed without them. Two rows stay: `core.excludesFile` and
  `core.attributesFile`, empty. With either key unset git reads the user's
  own ignore or attributes file under `HOME` (`~/.config/git/ignore` and
  `attributes`, or under `$XDG_CONFIG_HOME`) for every repository, and the
  Workbench's Grep tool reads the attributes file outside one, which the
  tool's own git directory does not prevent: an ignore file hid untracked
  files from `git status` and `git ls-files`, `git check-ignore -v` printed
  that outside file's path and matching line to the model, and an
  attributes file made text files binary (`Binary files ... differ`, and
  the Grep tool's `-I` skipped them). The user-file rows of
  `tests/test_inspection_git_isolation.py` and
  `web/tests/agent-tools-git-isolation-wiring.test.cjs` prove each, with a
  scratch `HOME`, plain git reading the file and the tool's git not.
- Options the model passes outrank any configuration, so the validators
  refuse the ones that would undo the isolation: `--submodule` in every
  value and `--recurse-submodules` by every abbreviation, `--help`,
  `git rev-parse --show-superproject-working-tree` and `--absolute-git-dir`,
  and signature requests (decision 2: `--show-signature` by any word that
  starts `--show-sig`, a `--pretty=` or `--format=` value with a `%G`
  placeholder, and for git log, show, shortlog and rev-list a `%G`
  placeholder in any word, as in `git shortlog --group=format:%G?`), each
  with the existing option sentence. The per-program
  option tables, when they land, take these refusals over by name. Both
  validators judge the files `git blame` opens (`--contents`,
  `--ignore-revs-file` and `-S`, attached with `=`, attached to `-S` or as
  the next word) for containment as a path operand is judged, so
  `git blame --ignore-revs-file=<outside file> HEAD -- a.txt` is refused in
  both runtimes.

## The tool's own git directory

The full git isolation gives git a git directory of the tool's own instead
of the reviewed folder's `.git`. For a folder that holds a `.git`, the
builder (`src/threatlint/git_shadow.py`, mirrored by `web/lib/git-shadow.cjs`)
writes a small folder under a temporary base of its own, outside every
reviewed folder: one alternates line to the repository's object store,
checked copies of its refs, index and a few plain files, and a configuration
of the tool's own that keeps only an allow-list of the repository's keys with
closed values. git then starts with `GIT_DIR` naming that folder and
`GIT_WORK_TREE` naming the reviewed folder, and the argument list does not
change. So git reads no configuration, hook, attribute driver, merge driver,
`info/grafts`, rebase state or link of the repository's own `.git`.

- What the builder copies, each only as a regular file (never through a
  link) and bounded: `HEAD`; the refs, as one `packed-refs` file (the packed
  refs overlaid by the loose ones, only names that pass git's ref-name rules)
  and the symbolic refs as loose files, or a reftable repository's tables;
  the index and its split-index files, keeping their times; `ORIG_HEAD`,
  `FETCH_HEAD`, `MERGE_HEAD`, `CHERRY_PICK_HEAD` and `REVERT_HEAD`;
  `shallow`; `info/exclude`; and the last 256 KiB of `logs/HEAD`. The
  objects are not copied: one alternates line names the repository's own
  store. Nothing else of `.git` reaches the copy: no configuration file, no
  hook, no `info/grafts`, no rebase or bisect state, no other reflog. Both
  builders read refs, `HEAD`, `packed-refs` and gitfiles by one text rule:
  strict UTF-8 that keeps a byte-order mark, only space, tab, line feed and
  carriage return trimmed, and one trailing carriage return removed from a
  `packed-refs` line (the corpus holds byte rows for each).
- The allow-list: the builder's own strict reader (never git's parser, no
  includes) takes from `config` and, with the `worktreeConfig` extension,
  `config.worktree` only `core.filemode`, `core.symlinks`, `core.ignorecase`,
  `core.precomposeunicode`, `core.sparseCheckout`, `core.sparseCheckoutCone`,
  `core.longpaths` (Git for Windows: without it a work-tree path of 260
  characters or more is `Filename too long` and `git status` calls a modified
  tree clean), `core.autocrlf` and `core.eol`, each only as one of its closed
  values,
  `core.repositoryFormatVersion` and the extensions it knows
  (`objectFormat`, `refStorage`, `worktreeConfig`, `partialClone`,
  `preciousObjects`; any other extension or a format version above 1 is not
  served), and the tracking keys `remote.<name>.fetch`,
  `branch.<name>.remote` and `branch.<name>.merge` in fixed forms. The
  configuration the builder writes holds these, a signature program that
  cannot exist, `core.multiPackIndex=false` and `core.commitGraph=false`
  (below) and nothing else. `tests/fixtures/git-shadow-corpus.json`
  lists the allow-list (`allowList`), and both suites fail when a builder's
  list differs from it or a key has no reader row. A new key needs closed
  values (a word list, never a path, a program or free text), a corpus row
  and the owner's eye before it merges: a key the reader takes is a key the
  reviewed repository controls.
- The invariants, in both suites (`tests/test_agent_tools_git_invariants.py`,
  `web/tests/agent-tools-git-invariants.test.cjs`): every git a tool starts
  carries a `GIT_DIR` the tool set (the generation, `.git` for a folder
  without one, the Grep tool's empty folder) with the environment of the one
  builder (`_git_environment`, `gitEnvironment`: the two network variables
  and only the two configuration pairs above), and the places in the tools'
  sources that start a program are a closed list with reasons. Starting git
  anywhere else, or without that builder, fails them.

- Wired: the Bash tools of the command line (`_git_shadow_for` in
  `src/threatlint/agent_tools.py`) and of the Workbench (`gitShadowFor` in
  `web/lib/tools.cjs`). It replaced the interim table of settings (above).
  The Workbench's Grep tool starts its `git grep --no-index` with `GIT_DIR`
  naming an empty folder of the tool's own (made once per process in the
  builder's base) and `GIT_WORK_TREE` naming the folder, so it reads no
  repository's configuration and answers in every folder shape. The folder
  is checked at every search (a plain, empty folder) and made again when it
  is not; when the builder cannot make its base (no temporary folder, one
  it cannot write, or on Windows no private parent), the Grep tool answers with the Bash tool's outside
  refusal, never the error's own text.
- Windows (decision 7): git walks through a junction when it lists or
  searches untracked files, so in a folder that holds a link to a folder
  outside it (a junction or a directory symbolic link anywhere in the work
  tree, `.git` skipped; walked once per folder in a process, so a link made
  later is not seen) `git status`, `git ls-files` and `git grep` get the
  outside refusal; every other subcommand runs. Git for Windows does not walk
  a directory symbolic link, but Node cannot tell one from a junction without
  following it, so both count. Linux and macOS git does not follow a
  symlinked folder there, and nothing is refused.
- A folder the builder cannot serve (a `.git` link, a `.git` file other than
  an honest linked worktree's, a link at `HEAD`, the index, `packed-refs`,
  `refs` or the object store's folders, alternates that name a store, judged
  as git reads them: git trims no line, so every line that is not exactly
  empty and does not start with `#` names one, a line of a space, a tab or
  U+00A0 included; an unknown format) gets the outside refusal
  (`Error: Access outside the selected repository is denied` in the command
  line, `Tool error: Command path is outside the repository` in the
  Workbench) and no git starts; so does a folder whose git directory the
  builder cannot write, and a repository that holds the builder's own
  temporary folder.
- The index's names: at each build the builder lists its copy of the index
  once with `git ls-files -s -z` (git started for the generation alone, with
  closed input, a 30-second limit and a 256 MiB cap on its answer) and does
  not serve a folder whose index names a path that is empty or absolute,
  has an empty, `.` or `..` part, has a part git reads as a name of `.git`
  (`.git` in any letter case, `git~1`, `.git` followed by dots, spaces or a
  stream name, or `.git` with a character macOS ignores inside), on Windows
  holds a backslash, a colon or a device word, or lies below a folder link (a
  junction or symbolic link) that leads outside the folder, nor one whose
  index git cannot list or names a path that is not UTF-8 (in both tools on
  every system: a name decoded with loss could not be looked up): such a name
  would make `git diff` or `git grep` read a file outside the folder.
- Submodules: when the listing shows submodule entries (mode `160000`), the
  builder marks them skip-worktree in its copy of the index with one
  `git update-index --skip-worktree -z --stdin` (again for the generation
  alone, so the write reaches only the copy, which keeps the source index's
  times), then lists the copy again with `git ls-files -t -s -z` and does not
  serve the folder unless every submodule entry shows `S`: git prints
  `Ignoring path` for a name it refuses to mark and still succeeds. git then
  opens no submodule to compare its work tree, whatever
  `.gitmodules` or an option such as `--ignore-submodules=none` says: no
  child git runs the submodule's own filters. `git status` no longer lists a
  submodule's new commits or modified content, `git diff` of the work tree
  prints no `Subproject commit` lines, `git describe --dirty` adds no
  `-dirty` for a submodule alone, and `git ls-files -v` prints `S` for a
  submodule entry; committed pointer changes still show in `git log -p`,
  `git show` and a diff of two revisions.
- The object store: at each build one walk of the repository's `objects`
  folder that follows nothing; a link or junction anywhere in it (a fan-out
  folder, `info`, `pack`, a pack, index or loose object file) or anything
  that is neither a plain folder nor a regular file means the folder is not
  served, since git would read another store's objects through it. A link
  made after a build is not seen until the next one. Of the files git opens
  in the store, two name another path: a multi-pack-index (and its
  incremental chain and bitmap) lists pack names that git joins to
  `<store>/pack/` with any `..` kept, and a commit-graph chain line is
  joined to `graph-<line>.graph` with any `..` kept (git 2.50.1 opens the
  file such a line names). The tool's configuration sets
  `core.multiPackIndex=false` and `core.commitGraph=false`, so git reads
  neither (an honest repository's packs are still read through their own
  indexes, and its history through its objects: a full `git log -- <path>`
  over a long history is slower without the graph's Bloom filters). The
  rest name no path: pack `.rev`, `.bitmap`, `.keep` and `.promisor` files
  follow their pack's name, and `objects/info/packs` is read only by the
  dumb HTTP transport; `info/grafts`,
  `shallow` and the reflogs are read from the tool's own git directory,
  where only `shallow` and `logs/HEAD` are copied, holding object ids.
- A folder without a `.git` of its own starts git with `GIT_DIR=.git` (the
  working folder is the reviewed folder), so git searches neither the parent
  folders nor the folder itself as a bare repository: every command that
  needs a repository answers `fatal: not a git repository: '.git'` (before,
  `fatal: not a git repository (or any of the parent directories): .git`),
  and `git diff <file> <file>` still compares two files. So a review of one
  folder of a larger repository (a monorepo's package) gets no git history,
  blame or status through the tools: the enclosing repository is outside the
  selected folder. Select the repository's root to review with git.
- Where the folder lives: a base folder of the builder's own, made at the
  first git call and removed at exit. The builder checks that its base is
  writable and that each reviewed folder and the base lie outside each
  other, compared by their real paths (every link resolved, and on Windows
  a short 8.3 name written long, so two spellings of one folder are one
  folder). On Linux and macOS the base is made with `mkdtemp` in the
  system's temporary folder, `0700`, and the sticky bit of `/tmp` keeps
  other users from renaming it; in the hosted Workbench's docker workers
  (Linux) that is the profile's own temporary folder (the profile worker
  sets `TMPDIR`, `TEMP` and `TMP` to it before anything starts), where the
  clones also live, each in a folder of its own. A process-mode profile
  worker (`THREATLINT_PROFILE_MODE=process`, loopback development) on
  Windows follows the Windows rule below instead.
- On Windows the base is made only in a private parent (the owner's answer
  of 2026-12-05, "Yes, private folder"): a folder that no account but the
  user, SYSTEM and Administrators can write or delete entries in. A folder
  is private when it is a plain folder (not a link or a junction) whose
  access list, read without following a link, gives nobody else a right to
  add a file or a folder, delete an entry or the folder, write its
  attributes or extended attributes, or change its list or owner (an entry
  only children inherit counts too; OWNER RIGHTS and CREATOR OWNER count as
  the user; deny entries are ignored; a list that cannot be read is not
  private), and the same holds for each folder above it up to the profile
  folder or the drive root, whichever comes first. The candidates, in
  order: the temporary folder (TEMP) if it is private; otherwise
  `<profile>\.threatlint\git-shadow`, made once and checked at each
  builder's first use: the profile folder and `.threatlint` (made plain
  when it is missing, so it takes the profile folder's entries) must be
  private, and the folder itself must carry the owner-only access list
  the base gets (made so by Python's own `mkdir` with mode `0o700` from
  3.12.4, otherwise, or when it was left with another list, by the two
  `icacls` calls below). If neither is private, or the user's SID cannot be
  read, every git tool gives the outside refusal. The command line reads
  each list and its own SID through ctypes
  (`src/threatlint/kernel/file_owner.py`). Node has no call for either: the
  Workbench reads its SID with `whoami /user /fo csv /nh`, started by its
  absolute path under `SystemRoot`, and each list with `icacls <folder>
/save <private folder>\access-list-<random> /L`; a list saved into a
  folder another account may write could be rewritten before it is read,
  so the Workbench makes and checks the private folder on every Windows
  machine, TEMP private or not, and reads TEMP's list into it. On the
  machine where this was measured TEMP lets a sandbox group and a machine
  account write it and delete its entries, and `LOCALAPPDATA` gives an
  AppContainer capability full control, so nothing under it is private;
  the profile folder gives other SIDs at most traverse, so both runtimes
  use `C:\Users\<user>\.threatlint\git-shadow` there. A private folder
  made by an elevated run belongs to Administrators, so a later run that
  is not elevated cannot use it and gets the outside refusal until that
  folder is removed (argued, not measured). A process-mode profile worker
  of the hosted Workbench (`THREATLINT_PROFILE_MODE=process`, loopback
  development, which runs on Windows too) gets `USERPROFILE` set to its
  profile folder and `TEMP` to that folder's `tmp`, so on Windows it
  follows this rule with the profile folder as the end of the walk: the
  folders above it are not read, and when the profile folder is not
  private every git tool of that worker gives the outside refusal (before
  this rule they worked). The profile folder inherits the list of the
  folder that holds it (by default `web/.web-state` in the checkout), so a
  checkout under a folder others may write (one under a drive's root,
  which inherits Authenticated Users' Modify, or one under a TEMP like
  this machine's) refuses the git tools in such workers.
- In that parent the base gets an owner-only access list before anything
  is written in it (no inherited entry; SYSTEM, Administrators and the
  folder's owner): Python's own `tempfile.mkdtemp` makes it so from 3.12.4,
  an older Python and the Workbench run `icacls` by its bare name through
  the program-search rule, twice: `icacls <base> /reset` removes every
  explicit entry first (`/inheritance:r` removes only inherited ones,
  `/grant:r` replaces only the SIDs it names, and GitHub's Windows runner
  gives a new folder explicit copies of its parent's entries, one of which
  would stay), then the grant. Every `icacls` call ends with `/L`, so it
  acts on the entry the path names: `icacls` follows a symbolic link to a
  folder without it (it never follows a junction). The list is then read
  back, not trusted from `mkdtemp` or `icacls`'s exit codes: the command
  line reads the base's owner SID (one of the process token's) and its
  access list as SDDL through ctypes, the Workbench reads the access list
  with `icacls <base> /save <base>\access-list` (it reads no owner); the
  list must be protected and hold exactly SYSTEM, Administrators and OWNER
  RIGHTS with full control, and on Linux and macOS the base must be the
  effective user's with no right for group or other. The base's identity
  is taken from the path `mkdtemp` returned, before anything follows a
  link; it is used only when it is still that folder and still empty, and
  before every build and every hand-out it must still be that folder (the
  same file number, not a link), or the tools give the outside refusal; it
  is never rebuilt into a replacement. Because no other account may
  rename, add or delete entries in a private parent, the timing guards of
  parts 4, 6 and 7 are gone: the file `held` each builder kept open in its
  base, the Workbench's exclusive-lock pin of the folder before its grant,
  and the proofs that the held file lay in the base (the Workbench's
  native real path, the command line's read of the file's handle). A base
  that is refused is removed recursively; nobody else can write it or turn
  it into a junction, so the removal follows no link another account
  planted (`fs.rmSync` and the command line's `remove_tree` remove a link
  they meet as a link).
  Both builders record every folder and file of a generation from the bytes
  they wrote (never read back), check before any git starts that the disk
  holds exactly those, and check again after git has listed the index
  (only git's own rewrite of the index for submodule entries may differ);
  a generation that differs is never handed out. Before each later hand-out
  (each git start) they compare the record again: a generation changed
  since its build (a configuration, `info/attributes` or a hooks folder
  added by another local account that can write there) is removed and
  built anew, and git never reads it. The Workbench hashes each file in
  chunks of 1 MiB.
- Every spelling of the tool's folder in git's answer (the Workbench's
  `Command failed` text included) is written `.git`, as git writes a
  repository's own: `git rev-parse --git-common-dir` prints `.git`,
  `--git-path info/exclude` prints `.git/info/exclude`, and the Workbench's
  `git check-ignore -v` prints `.git/info/exclude:<line>:`. The spellings
  replaced are the folder as `GIT_DIR` names it (the Workbench builds its
  base from the native real path, the spelling git prints), with either
  separator, relative to the reviewed folder (`git rev-parse
--shared-index-path`; git takes its working folder's final path, so the
  Workbench also spells it from the folder's native real path, since
  `fs.realpathSync` keeps an 8.3 short name such as GitHub's Windows runner's
  `C:\Users\RUNNER~1`), C-quoted as git quotes a path with a non-ASCII byte,
  and in the command line as it reads git's bytes of it as UTF-8, a byte
  that is not UTF-8 as U+FFFD; on Windows in any letter case.
  `git rev-parse --path-format`, which prints git's own canonical or
  relative spelling, is refused in both validators with the option
  sentence.
- The command line's Bash and Grep tools read every program's output as
  UTF-8 whatever the locale, a byte that is not UTF-8 read as the
  replacement character U+FFFD (`_tool_bash`, `_tool_grep`), as the
  Workbench's `execFile` reads it and Read reads a file; text mode still
  reads CRLF and a lone CR as a line feed, and the 8,000-character cut
  counts the characters read. The spelling the item above names for the
  command line's reading of git's bytes (`_as_read`) is now this reading of
  the bytes git is given for the folder (`os.fsencode`): the folder's own
  name, except a POSIX name holding a byte that is not UTF-8, which reads
  with U+FFFD as the reply holds it. The tool's own git directory is never
  below such a name: its builder writes a configuration that names it as
  UTF-8 (`git_shadow.config_text`), so below a temporary folder whose name
  is not UTF-8 (a POSIX byte such as 0x81, a lone surrogate on Windows)
  nothing is built and every git command gets the outside refusal, as on
  main. Before, the tools read in the locale's
  encoding: on Windows, under cp1252, a byte it leaves undefined (0x81,
  0x8D, 0x8F, 0x90, 0x9D: A-acute, most Cyrillic and Japanese text) failed
  the thread that reads the output, the output was lost and a TypeError
  aborted the whole inspection batch; elsewhere a byte that is not UTF-8
  raised UnicodeDecodeError in Bash and answered `Error: 'utf-8' codec
  can't decode ...` in Grep. On Windows the letters of a cp1252 file now
  read as U+FFFD, as Read reads them. `tests/test_review_tools_utf8.py`
  holds the rows.
- The command line's `run` command confines its review tools (Read, Grep,
  Glob, Bash) to exactly the folder it is started in, chosen without git and
  without searching the folders above it (`_review_root` in
  `src/threatlint/cli.py`); started in a subfolder of a repository, the root
  is that subfolder (the report is written there too unless `--output-dir`
  names a folder, and its file name starts with the subfolder's name, for
  example `src-main-...` instead of `repo-main-...`; with `--findings`, the
  Semgrep tuning step reads each false-positive location relative to the
  subfolder and refuses one outside it), and git through the tools finds no repository there
  (see the item on a folder without a `.git` of its own). A `.git` above
  the folder never widens the root, whoever owns it, and a repository's
  `core.worktree`, `GIT_DIR`, `GIT_WORK_TREE` and `GIT_CEILING_DIRECTORIES`
  never move it; a user at a repository's top level gets the folder
  `git rev-parse --show-toplevel` named before, spelled as git spelled it
  (the real path, with forward slashes on Windows).
- Approved by the owner on 2026-12-04: (a) the root rule of the item above;
  (b) on Windows the builder's base stays in the temporary folder with an
  owner-only access list (replaced on 2026-12-05 by the private parent
  above: the temporary folder only when it is private); (c) the tool's
  configuration sets `core.commitGraph=false`; (d) every generation's files
  are hashed and compared with the record before every git start.
- What changes for an honest repository: whatever its own configuration
  shaped is gone (filter and text-conversion drivers do not run, pretty
  aliases, `log.date`, `core.quotePath`, a repository-set ignore file), a
  damaged `.git/config` no longer makes every command fail, reflogs other
  than `HEAD`'s and rebase or bisect state are not copied, and a repository
  trusted through `safe.directory` no longer needs it, since git checks
  ownership only when it searches for the repository.

## Rooted words in the review tools on Windows

The Bash tools of both runtimes read a path word on Windows the way a Win32
program does, so a word with one leading slash or backslash and no drive
(`/c/x`, `\x`) lands on the reviewed root's drive, and inside the root when
the root is a drive's or a share's root; a program built on the MSYS2
runtime (Git for Windows' `cat`, `grep`, `sort` and the rest) opens a
slash-leading word through its mount table instead (`/c/x` is `C:\x`,
`/tmp` the user's temporary folder, `/` the Git installation). The check and
the program must read a word the same way, so such a word is never taken as
a path inside the root, at any root: it gets the refusal an outside path
gets, and an agent writes the relative path or the path with its drive
letter. For the same reason a path word for a program other than git may not
climb above the drive or share root with `..` (`../c/x` at `D:\`): Win32
stops such a `..` at that root, while an MSYS2 program climbs past it to the
Git installation and the other drives. A drive-relative word (a drive letter
and a colon with no separator after it: `D:x`, `D:../x`) is read from a
per-drive working folder, and the checks, a Win32 program and an MSYS2
program do not read it alike, so for a program other than git it is refused
at every root, a search pattern spelled so included: an agent writes the path
relative to the root or with a separator after the colon (`D:/x`), and such a
pattern with a bracket (`'[a]:b'`). A word with a drive, a colon and a
separator is judged as any other path word.

On Windows the find the review tools start is System32's `find.exe` (always
in the command line; in the Workbench when System32 is the first `PATH`
folder that holds a `find.exe`, as on a usual install). It opens every word
after its search string as a file and expands `*` and `?` in the last part of
a word itself, through links and junctions too, while the checks judge such a
word as a name that does not exist: `find secret 'jx\*'`, with `jx` a
junction to a folder outside, printed the matching lines of every file there.
So on Windows both runtimes refuse every find word that holds `*` or `?`,
before any path check and with the sentence a find word with a double quote
gets (the option sentence of each runtime); `find . -name '*.py'` is refused
there too, and the Glob tool lists files by pattern. On Linux and macOS find
expands nothing, and these words keep their verdicts.

On every system the Workbench refuses `file -m` and `--magic-file` (and
Apple's `-M`) in every spelling, a short cluster and an abbreviation
included: they read a colon-separated list of magic files and folders, which
can name any file (`file -m x:..` loads every file of the root's parent
folder, and on Linux and macOS no check judges a word without a slash), and a
folder in the list loads every file in it through links. It refuses `-z`,
`-Z` and every abbreviation of `--uncompress-noreport` (`--uncompress`
included) too, which start decompressor programs found through `PATH`. The
reply is the option sentence, given before any path check, so on Windows
`file -m x:.. src/a.txt` gets it where it got the outside sentence. An `m`,
`z` or `C` that is the value of `-e`, `-F` or `-P` is no option
(`file -Fm src/a.txt` runs), but the rule reads every word, after `--` too,
so `file -- -m src/a.txt` is refused although `-m` is a file name there. The
command line runs no `file`.

BSD find (macOS) reads its leading options with `getopt("EHLPXdf:sx")`, so
an `L` in a cluster such as `-sL`, `-xL` or `-Ls` follows every link as `-L`
does, and `-f` takes the rest of the word as a start point
(`find -sf../outside`; `find -false` searches a folder named `alse`). On every
system both runtimes read the leading words of a find command (from the first
word after `find` while each starts with `-`, up to a `--` or the first word
that does not) and refuse one that matches `^-[EHLPXdsx]*[Lf]`: the command
line with the option sentence, before any path check; the Workbench with the
sentence `-L` gets (link following, after the path checks) for a match that
ends in `L`, and with the option sentence, before them, for one that ends in
`f`. GNU find reads none of these words as an option, so on Linux the rule
costs `-false` and `-fstype` written first without a start point
(`find . -false` runs).

The Workbench refuses rg's `-z` (alone or in a short cluster before a letter
that takes a value) and `--search-zip`, which start a decompressor for each
compressed file, found through `PATH`, and `--debug` and `--trace`, which
print the paths of ignore files above the root, each also with `=value` (rg
takes no abbreviation). The reply is the option sentence, before any path
check, and the rule reads every word, so `rg -e -z src`, whose `-z` is the
pattern, is refused too. rg 13 (clap 2, the rg Ubuntu 22.04 and Debian 12
install) drops every leading `=` of an attached value, rg 14 and later one
`=` of a short value and none of a long one, so the value of rg's `--file=`
and `--ignore-file=` is judged as written, with one leading `=` removed and
with every leading `=` removed, and an outside path in any of them gets the
outside sentence (`rg --file==../x`); the tails of a short cluster hold those
forms already (`rg -f==../x`). The command line runs no `rg`.

In a tail command, before a `--`, both runtimes refuse every word that starts
with one `-` or with `+` and holds an `f` or `F` (`-2f`, `-nf`, `-fn 2`,
`+2f`) and every abbreviation of `--follow`, with or without `=value`, with
the sentence `tail -f` gets: each makes tail wait for the file to grow until
the tool's time limit. The command line refuses, with the option sentence,
the forms of ls and find that look up what a link leads to and print it,
which for a link out of the folder tells the kind of a name outside it and
whether it is there, with no word naming that path (measured with GNU ls 8.32
and GNU find 4.10 of Git for Windows): ls in its long format (`-l`, `-g`, `-n`,
`-o` in a cluster, `--numeric-uid-gid`, `--format=long` or `verbose`,
`--full-time`) together
with an indicator of kind (`-F`, `--classify`, `--file-type`,
`--indicator-style=file-type` or `classify`), which ends a link's line in
`/` when it leads to a folder; `ls --hyperlink`, which prints the resolved
path of every link, with the host's name; `ls --group-directories-first`,
which lists a link to a folder first; and find's `-xtype`, `-printf` with
`%Y`, `-readable`, `-writable` and `-executable`. Long options count under
any abbreviation and before a `--`. What a link itself holds runs as
before: `ls -l` (the link's own text), `ls -F` (an `@`), `ls -lp`,
`ls -l --color`, `ls -lH`, and find's `-type l`, `-lname`, `-ls`, `%y` and
`%l`. None of the 933 and 374 everyday commands of the reviews is refused
by this; `ls -lF` and `ls -laF` are the everyday forms it costs. The Bash
tool of the Workbench refuses `ls` in the long format together with an
indicator style that marks kinds (`-F`, `--classify`, `--file-type`,
`--indicator-style=file-type` or `classify`), `ls --hyperlink`, and find's
`-xtype`, `-readable`, `-writable` and a `%Y` in a `-printf` format: each
tells the kind, the existence or the full path of what a link points at,
though no word names the link (`lsMarksLinkTargets`, `findAsksLinkTargets`;
find's `-executable` it refuses with every word that starts with `-exec`).
The two rules are not the same. The Workbench runs `ls --hyperlink=never`
and `=auto`, which write no address, where the command line refuses
`--hyperlink` with any value; it counts a letter of the long format or an
`F` anywhere in a short cluster, so `ls -lF -C`, which is no long format to
ls, is refused by both; and on Windows the command line's `find` is
System32's, so its find refusals matter on Linux and macOS, while the
Workbench starts Git for Windows' find there. Both refuse
`ls --group-directories-first` under any abbreviation (ls takes it down to
`--g`): GNU ls 8.32 lists with the folders every link that leads to a folder
now, whatever the link's own type (a file-typed link to a folder is listed
there; a folder-typed link or a junction to a missing name is not), so the
order tells the kind of a name outside the folder. The Workbench refuses it
after a `--` too, where the command line reads a file name. The Workbench
refuses `uniq` with any word after its
first operand, which Apple's uniq takes as OUTPUT and creates or truncates
(`uniq src/a.js -c` would write a file named `-c` in the root on macOS); the
command line runs no `uniq`. Both runtimes refuse a word that starts with
`--libxo` in every program, after `--` too, with the option sentence of each:
Apple's `wc` hands its words to libxo, which takes `--libxo` from any word
and loads encoder plug-ins by name, and whether another allowed program links
libxo (`ls`, for one) has not been measured. The Workbench checks it in
`parseReadCommand`, which every program's words pass
(`ls --libxo=json src`, `head -- --libxo src/a.js`, `git grep -e --libxo`).

On every system a word that starts with `-` is tested for being a path by the
test every other word gets, and one that is a path gets the same checks,
after `--` (where it is an operand the program opens) and before it. In the
command line that test is: it holds a slash, is `.` or `..`, or names
something that exists, a link included (`cat -- -lnk`); on Windows existence
is asked of the form Win32 reads, so `-x\..\..\x` is judged when the file it
names exists, and where it does not an MSYS2 program, which reads such a word
as Win32 does, finds nothing either. The command line judges the whole word
only: the value attached to an option (`grep --file=../x`, `grep -e../x`) is
not judged on its own and waits for the per-program option tables, except
the files `git blame --contents`, `--ignore-revs-file` and `-S` open, which
it judges as path operands wherever they are written. The
Workbench also judges every attached value and every tail of a short option
cluster, after `--` too, so it refuses some words the command line runs
(`cat -- -x/app.py`, a file under a folder named `-x`);
`tests/fixtures/bash-word-runtime-differences.json` lists each such row and
its reason. git reads a rooted or climbing word the Win32 way, so it keeps
its verdicts. A git word that starts with `-` and holds a separator (`/`, and
on Windows `\`) is judged in the command line as a whole relative path, for
every subcommand, as the Workbench judges it (read the Win32 way, its links
walked, refused outside the folder): `git blame` reads the work-tree copy of
a path operand that `HEAD` holds, and the system follows a link in a leading
folder of it, so `git blame -- -d/secret.txt` with `-d` a link to a folder
outside printed that outside file. A dash-leading git word without a
separator (an option, or `git log -- -lnk`, whose last part git reads as a
link) is not judged as a path, and the command line judges no other option of
git. On Windows the share walk still walks such a word, in both runtimes, so
`git log -- -lnk` with `-lnk` a link out of the folder is refused there at
the folder's edge (the command line with its outside refusal, the Workbench
with its refusal of a link that escapes). A
git word that does not start with `-` is judged as every other word (it holds
a slash, is `.` or `..`, or names something that exists), so one with
backslashes and no slash that names nothing (`git log -- 'src\..\..\x'`) is
not judged, in either runtime;
`tests/test_agent_tools_rooted_words.py` measures each
program on Windows, and both suites run a corpus through each validator with
the root given as text (`tests/test_agent_tools_dash_words.py` runs the
command line's Linux and macOS path on every system).

On every system both runtimes also judge the part of a git word that git
reads as a path after a colon, as a path word of its own
(`gitColonPathParts` and `verifyGitColonParts` in `web/lib/tools.cjs`,
`_git_colon_path_parts` and `_check_git_colon_parts` in
`src/threatlint/agent_tools.py`). When a word such as `HEAD:<path>`,
`:<path>`, `:0:<path>` or a pathspec with magic (`:!<path>`, `:^<path>`,
`:/<path>`, `:(top)<path>`) names neither a revision nor a file, git's
diagnosis looks the part up on disk and prints whether it is there
(`exists on disk, but not in 'HEAD'`), so `git show HEAD:/x/y` told whether
`/x/y` exists anywhere. The words are those after the subcommand that do not
start with `-`, every word after a standalone `--`, and the value of `-L` for
`git log` and `git show`, which git reads as `<range>:<path>`: attached
(`-L1,2:<path>`, `-L:<funcname>:<path>`) or the next word whatever its first
character (`-L '-1,2:<path>'`), also after `-q` in one cluster (`-qL`). That
next word is still read as a word of its own: an option that takes the next
word takes a bare `-L` as its value too
(`git log --decorate-refs -L -L '-1,2:<path>'` gives the first `-L` to
`--decorate-refs`), so an `-L` there is read as `-L` and its own next word is
judged, and a `--` there ends the options. Its colons count toward the bound
below, once for a next word that does not start with `-`. `git grep -L` takes
no value and `git blame -L` names no path, so neither is judged. Their parts
are: after
long magic (`:(top)`), the path after the closing parenthesis; after short
magic, both the rest after the first two characters (what git looks up) and
the rest after the run of magic characters and one optional colon (the
pathspec); after a stage (`:0:`), the rest; after a lone leading colon, the
rest; in any other word, the part after each colon. A word that starts with a
colon, but not with `:(`, also gives what git's own reading of short magic
leaves: the rest after the colon, a run of magic characters that may be
empty, and one optional colon, so `::<path>` gives `<path>`, the pathspec git
reads there (git resolves each folder of an absolute one and answers
`Invalid path ... No such file or directory` when one is missing, which
`git ls-files ::/x/y/z` told). Every word that starts with a colon also gives
the part after each later colon (`git log -L :<funcname>:<path>` names the
path after the second one; the command line judges the value of `-L` and of
`-qL` by this rule first, then refuses every word that starts with `-L` or
with `-q` before `L` as an unsafe option).
Each part is judged once, however many words give it, and words that hold
more than 64 colons in all are refused with the outside refusal before any
part is built: each part costs a walk of the file system, a word of
thousands of colons took seconds, and no honest git command measured held
more than 4 (`GIT_COLON_LIMIT`, `_GIT_COLON_LIMIT`). Each part gets the rules
a path word of a program other than git gets, whether or not it looks like a
path or exists: it is refused outside the folder, its links walked, and on
Windows a share, namespace, device or drive-relative part is refused on its
text before anything looks a part up, as are a rooted part and one that
climbs above the drive or share root. Every part is judged on its text first,
outside the folder included (`_colon_part_inside_on_text` in the command
line), and the first part refused there ends the check before anything looks
any part up, so `git show HEAD:Z:/x/y` no longer looks up `Z:\x`; only then
are the parts' links walked. The Workbench does all this before it walks the
links of any whole word, so a drive path outside the folder given to git
(`git log -- Z:/x/y`) is refused before anything outside the folder is
looked up. The command line does the same. The
whole word is judged as before. A
refused part gets the refusal an outside path gets (in the Workbench, the
link refusal when a link on its way leads outside, unless another part of the
command is refused on its text). Honest words keep running
(`HEAD:src/a.txt`, `:0:src/a.txt`, `::src/a.txt`, `':/fix bug'`,
`'HEAD@{2026-01-01 10:00}'`, `--format=%h:%s`, `--grep=http://x`,
`-e 'a:b'`). The interim cost, until git's own words get a table: a word of
its own that holds a colon before a rooted or outside path is refused
whatever git makes of it, a search pattern included
(`git grep 'https://x.com'`, `git grep -e 'https://x.com/a'`,
`git grep -n 'http://'`, `git log --grep 'http://x'`; the value attached to
an option, `--grep=http://x`, is not judged). On Windows a rooted part right
after a colon that follows a letter is judged as the drive path that letter,
colon and part spell, since git reads a rooted path on the drive of its
working folder, the root: an absolute path inside the root runs
(`git log -- C:/repo/src/a.txt`, `git show HEAD:C:/repo/src/a.txt`),
`HEAD:/x` is judged as `D:/x`, and on Linux and macOS, where `C:/x` is a
relative path, the part stays `/x`. git's working folder is the root's final
path, so the Workbench, whose root keeps a drive letter that `subst` maps to
a folder elsewhere, reads a part so only when the root is on the drive of its
final path (`fs.realpathSync.native`, asked once a command and only where a
part would be read so, for one lookup); otherwise, and when the final path
cannot be had, the part is judged as written, rooted, and refused. The
command line's root is its final path already. On
Windows a part that reads as a drive-relative path (a letter and a colon with
no separator after them) or as a device name is refused on its text too, so a
search pattern that holds one after a colon is refused there and runs on
Linux and macOS: `git grep 'root:x:0:0'`, `git grep -n 'nobody:x:'`,
`git grep 'a:b:c'`, `git grep 'li:a:hover'`, `git grep -n 'ns::a::b'`,
`git grep -n 'std::a::b'`, `git log --grep 'fix:a:b'` (the value as a word
of its own), `git grep 'id:con'` and `git grep 'type:aux.x'`. git can read
each such word as `<revision>:<path>`, and a branch can be named `root`, so
the rule stays. A pattern given to `-e` as a word of its own is judged as
well (`git grep -e 'root:x:0:0'` is refused on Windows too); the -e form
that still runs attaches it: `git grep -e'root:x:0:0'`.

On every system the path checks of one command (the whole words, the attached
values and tails, the colon parts, their link walks, existence checks and
realpath) count their work against a budget of the command's own, never
shared with another command (`PATH_LOOKUP_LIMIT` in `web/lib/tools.cjs`,
`_PATH_LOOKUP_LIMIT` in `src/threatlint/agent_tools.py`). An lstat, a stat,
an existence check and a readlink each count one lookup, and realpath one for
every name it walks. A stat, an existence check or a realpath that follows a
link also looks up every name of the link's target, so those names count one
lookup each too, before the call: on Linux and macOS by a walk of the checks'
own that looks each name up with lstat and reads each link with readlink, as
realpath and the system follow them (`followLinks` and `countRealpath`,
`_follow_links`), and on Windows by the share walk, which walks every link on
the way before any such call, and in the command line by its walk of a word
as written (below), where every step counts one, a `..` and a name it does
not look up included. A walk that follows more than 40 links on Linux
and macOS (Linux's own limit; macOS stops at 32), or more than 32 on Windows,
is refused with the outside refusal (the Workbench's share walk answers with
its refusal of a link that escapes, as before). Python's resolve() on Windows
asks the system for the final path (`GetFinalPathNameByHandleW`) through the
links the share walk has counted, so it counts as before. The root's own
realpath, which the checks keep for the command, counts one each time it is
asked again. Text counts too: every
1,024 characters of a word, a value or a part that a check reads, and of a
path it looks up, count one more, since reading every tail of a long option
cluster cost seconds before any lookup. A command whose checks would pass
4,096 is refused with the outside refusal before the lookup that would pass
it, so no check is cut short and no command runs unchecked. Each counted walk
makes the lookups it counts, and the call it counts for makes at most as many
again, so the checks of one command make at most 8,192 lookups; the names of
a call's own path count by its text, as before. In both runtimes the
command's count depends only on its text and on what lies in the folder, so
no padding can be tuned against it to tell from the refusal that answers (its
budget's or a link's) what lies outside it: no counted walk looks up a name
outside the folder. The root and the folders above it on its own path are
passed without a lookup and count one each, as before; the first name a walk
meets that is none of these and not in the folder is its first outside name.
A walk that reaches it after following a link in the folder (the link's
target, or a `..` after it, leads out) refuses the word there, before any
call follows the link, whatever lies beyond (the Workbench with its refusal
of a link that escapes, the command line with its outside refusal): `cat jx`,
where jx is a link to a missing folder outside, and a word that leaves
through a link and comes back (`cat jx/../repo/src/a.txt`) are refused too. A
walk that reaches it on the word's own text counts that step and stops, and
the checks on the text decide the word. A word that leaves the folder on its
text and comes back through another name (`cat ../x/../repo/src/a.js` and
`git log -- ../x/../repo/src/a.js` in a folder named `repo`) is refused by
both runtimes on every system, the Workbench with its refusal of a link that
escapes and the command line with its outside refusal: both walk the names
as written, and x may be a link. `cat ../repo/src/a.js`, which comes back
through the folder's own name, runs in both. Written with backslashes
(`cat '..\x\..\repo\src\a.js'`), the word is such a path on Windows
alone, refused there by both; on Linux and macOS a backslash is a name
character, so it is one plain file name in the folder, names nothing outside
it, and runs. On Windows the command line reads every word in the readings
below, since the programs do not open a word alike. Win32 applies every `..`
on the text before anything is opened: git, the Windows `find.exe`, and
every program for a word that holds a backslash or a drive open that path
(`_windows_reading`). Git for Windows' cat, head, tail, wc, cut, grep and ls
are built on the MSYS2 runtime, which follows a link first and applies the
`..` where it leads for a relative word written with `/`: `cat
L/../marker.txt`, with L a link out of the folder, printed a file outside it
while the text names one in the folder (measured with the real programs).
Which build of a program a machine has, the checks do not know, so every
word, attached value, git colon part and git blame file value of every
program must stay in the folder in both readings: the command line also
walks the names as written from the folder (`_windows_walk_as_written`, as
the Workbench's `linkReachesShare` and `openedPath` walk a word), at the
folder's edge as above. A `..` after a link that stays in the folder (`cat
in/../src/a.js`) is judged where the link leads and on the text, and runs.
The walk as written runs for a word that holds a `..` name, and for one that
passes a link whose own target holds one: the system applies a `..` in a
link's target on the text, and an MSYS2 program follows the target name by
name, so a link to `a\b\c\shallow\..\marker.txt`, with shallow a link to
the folder itself, is a file in the folder to the system and one in the
folder above to `cat` (the Workbench's share walk reads such a target in
both readings too, `shareWalk`, below). Any
other word is walked once, as before, with the same count. The values judged
in both readings are the ones the checks take for words a program may open:
a word that starts with no `-`; the value of `--name=value`, for every
program and name; every tail of a word with one `-`, from its third
character; each part of a git word between colons; and the value of git
blame's `--contents` and `--ignore-revs-file`, attached or the next word. A
value attached to an option is refused in the reading as written when its
text ends in the folder and the names as written lead out of it
(`grep --file=../x/../repo/src/a.js`, with x a link or not, as the same text
is refused as a word). A value that stays outside the folder on its text
(`grep --file=../other/pat.txt`) is not judged as a path yet and still
runs, and on Linux and macOS no attached value is walked as written. Both
are left for the option tables of the next release: the checks do not know
yet which options take a file. The names themselves have a third
reading on Windows. A program built on the MSYS2 runtime opens a name
through the NT interface, where the characters `" * : < > ? |` and the codes
1 to 31 are written as the private-use characters U+F000 plus the code, and
where a dot or a space at the end of a name is kept: `cat CC:x/up/marker.txt`
opens the folder whose name is `CC`, U+F03A, `x`, and `cat td./L/marker.txt`
the folder `td.`, while Win32, and with it every lookup of the checks, reads
`CC:x` as a name it rejects, or cuts it at the colon, and `td.` as `td`
(measured with Git for Windows' cat, head, tail, cut, grep and ls, for every
one of those characters, in every position of a word, written with `/` or
backslashes, relative or on a drive; such names are made by an MSYS2
program, by WSL, or come with an archive or a clone). So a word, attached
value, colon part and blame value whose names differ in that reading is
walked once more, with each name written as that program opens it
(`_windows_judged_as_opened`, `_msys_name`), from the folder and, when it
holds a `..`, with the `..` applied on the text too (a word with such a
name is opened name by name even when it is written with backslashes or on
a drive: `cat 'ZZ:x\..\src\a.txt'` stops at the missing name, where
`cat 'nope\..\src\a.txt'` prints the file); a link out of the
folder on the way refuses the word, and a word without `/` that passes a
name that exists there is a path. A name with a dot or space at its end
cannot be looked up by its own name through Win32, so the walk lists its
folder instead (`_windows_lists`, one lookup and one more for every 64 names
listed), and a word that goes through such a name that the folder lists is
refused whatever the name is, and so is one whose folder cannot be listed.
A word that holds such a name, one made of dots and spaces only too (`...`,
`. `), is always walked in this reading. Win32 trims a name before the last
of one dot only, so `ks `, `kd2..` and `...` are written alike in both
readings, while a lookup that ends in one is trimmed: followed by `/`, `/.`
or `/..` alone the name was looked at by no lookup, and with a link under
it `ls 'kn/ks /'`, `ls kn/.../..` and `cat kn/.../../out/marker.txt` listed
and read outside the folder until such a word was walked so
(`_windows_same_names`).
The Grep tool gives its grep the resolved path of its argument, which keeps
a name Win32 could not look up as written, so the tool walks the names of
that path below the folder in the same reading before it starts grep
(`_windows_grep_leaves`). Read and Glob open a path with Win32 calls, which
reach no mapped name and no last name with a dot or space at its end. They
do go through a name before the last that ends in a space or in two or more
dots, which Win32 leaves as it is, while the lookup that ends in that name
is trimmed, so no walk saw a link under it: Glob `kn/.../*` listed the
folder outside. The walk of Read, Grep and Glob asks such a name of its
folder's listing and refuses the path when it is there
(`_windows_kept_before_last`; outside the folder, where nothing is listed,
always), and Glob's own walk leaves every name with a dot or space at its
end out of what it lists. Such a program opens another
thing than Win32 in more ways, each measured with Git for Windows' programs
and judged by the command line as well. A last name that is not there is
tried as `<name>.exe` and then as `<name>.lnk`: `cat Fe` opens `Fe.exe` and
`cat a.txt` opens `a.txt.exe` (`.exe` is added to any last name that does not
end in `.exe` or `.lnk`, `.lnk` to any but never after an added `.exe`
(`Fu..exe.lnk` is not opened for `Fu.`), and a `.lnk` name is opened only
when it is a symbolic link made as a link to a file; never for a
folder under that name, and `.exe` only for the last name, of a word or of a
link's target). The name is taken as it is written, a dot or space at its end kept,
in any case: `cat Fd.` opens `Fd..exe`, `cat Fv.` opens `Fv..lnk`,
`cat 'Fw '` opens `Fw .lnk` and `cat Fx..` opens `Fx...exe`. A last name
with a dot or space at its end that its folder does not list is a name that
is not there, and is tried so. So where a walk ends at a last name that is not there, the two names
are asked there with one lstat each (`_windows_tried_names`) and each one
that is there is walked as a word of its own, for a word, an attached value,
a colon part, a blame value and the Grep tool's path: a link out of the
folder under either name refuses the word, whichever the program would take.
The command line asks the two names for a last name only (and `name.lnk`
for one more name, a first name outside the folder that ends in a dot or a
space, below), and that is not all such a program opens. On Windows an MSYS2 program that is given a
missing name also opens that name with `.lnk` when it is a symbolic link
made as a file link: for the last name after `name.exe`, and for any other
name of the path when the link leads to a folder. The Workbench judges every
missing name of a walk with these names too, in the folder and for the first
name outside it. So with `Xfl.lnk`, `sub/Mfl.lnk` or `Xm..lnk` such a link to
a folder outside, `src/Up.lnk` one to `..`, or `Xo.lnk` one beside the
folder, `cat Xfl/marker.txt`, `ls Xfl/`, `ls Xfl/..`, `cat sub/Mfl/marker.txt`,
`cat Xm./marker.txt`, `cat src/Up/../marker.txt`,
`cat 'src\..\..\Xo\marker.txt'`, `cat '..\Xo\marker.txt'` and the Grep
tool with `Xfl/marker.txt` print or list what lies outside the folder in the
command line, and are refused by the Workbench. That read outside the folder
is open in the command line. It is as open where the name before the last
stands in a link's target (`cat K2` with `K2 -> Xfl\marker.txt`), in an
attached value (`grep -n --file=Xfl/marker.txt src/a.txt`) and in the Grep
tool's path (Grep with the path `K2`). (Python's `os.symlink` makes a folder link when
its target is a folder, which no such program opens so; the link is made
with `mklink` without `/D`, or by Node with the type `file`.)
More reads outside the folder are open on Windows, each older than this
release and on main too. In both runtimes: an MSYS2 program that reads a
symbolic link's target turns some private-use characters of U+F000 to
U+F0FF in it back into what they stand for (U+F02E into `.`, U+F03A into
`:`, the other characters a Windows name cannot hold likewise, U+F080 to
U+F0FF into raw bytes; U+F02F and U+F05C stay as they are) and drops a lone surrogate at the end of a name, while Win32, Python and
Node read the same target as an ordinary name in the folder that is not
there, so the checks let the program start: with `Tq` a link whose target
is `<U+F02E><U+F02E>\marker.txt`, `cat Tq` prints the file above the
folder, and with a target `C<U+F03A>\...` (`cat Ta`) a file at any path. A
clone made with symbolic links on delivers such a link. In both runtimes
too: `ls -R` follows a link it meets beside a folder whose listed name holds
such a character, since the listing gives it that name turned back and with
the kind of a folder: with a folder `pu/<U+F0C3><U+F0A9>` beside a link
`pu/<U+00E9>` out of the folder, `ls -R pu` lists the folder outside, and no
word names the link. In the command line alone: the Grep tool hands grep the
path Python resolved, so with `Tsg -> G<U+D800>`, a target that ends in a
lone surrogate, Grep with the path `Tsg` searches what the link
`G<U+27B3>` leads to, which is how grep reads that name. And the command
line's Read, Grep and Glob follow a link whose target passes a folder with
one dot at its end: Win32 takes that dot off a name of a path it is given,
but not off a name in a link's target, so the walk asks the trimmed name,
finds nothing and looks no further, and `resolve()` then follows the link
out of the folder: with `kd.` a folder, `kd.\L` a junction out of the
folder and `Tk2 -> kd.\L\back\a.txt`, `Read Tk2` prints the file when
`back` out there is a junction, or a folder link with an absolute target,
into the folder; otherwise it is refused, or for a name that is not there or
a link with a relative target answers the system's error with the full path,
after lookups outside. All four are open.
A reparse point that stands for another place and that Python cannot read as
a link is followed by such a program and is a plain file to `os.lstat`: a WSL
symbolic link (tag 0xA000001D, what a checkout made from WSL leaves for every
link) and an app execution alias (0x8000001B). Every walk, those of Read,
Grep and Glob too, takes a name whose tag is a name surrogate other than a
symbolic link's or a junction's, or an app execution alias, for a link that
leaves the folder (`_windows_unread_link`), so a word through one is refused,
one that leads into the folder too, and Glob leaves it out. The Workbench
asks the tried names in another place and decides the unread link by another
sign. A program built on the MSYS2 runtime opens `name.exe` when the last
name of a word does not exist: the name as it writes it (`Fx.txt` opens
`Fx.txt.exe`, `Fd.` opens `Fd..exe`), in any case, only for a file or a link
to one, never for a name that ends in `.exe` or `.lnk`, and also for the last
name of a link's target; and `name.lnk` as above, for a name that ends in
`.exe` or `.lnk` too (`Z.exe` opens `Z.exe.lnk`). The Workbench's share walk
(`shareWalk`, `triedNames`) therefore looks at a missing name with `.lnk`,
and at a missing last name with `.exe` before it, with one counted `lstat`
each of a name in the folder, and walks a link there as the name's own, the
rest of the path after it. The walk
is wider than the programs, each time a refusal of a command that
would fail: a junction or folder link named `E.exe` or `El.lnk` refuses
`ls E` and `ls El`, `cat Fe/`
is refused because Win32 reads it as `Fe`, the name is asked in the
Win32 reading too (`cat 'Fe.'` is refused for a link `Fe.exe`), and a link
`name.lnk` refuses the word where the program would stop at `name.exe`
before it. Read and Grep of the Workbench start no such program and ask no
tried name. The command
line asks both tried names for a last name with a dot or space at its end
too: with `Fd..exe`, `Fs .exe`, `Fv..lnk` or `Fw .lnk` a link out of the
folder, `cat Fd.`, `cat 'Fs '`, `cat Fv.`, `cat 'Fw '`, a word through a
link whose target is `Fd.` and the Grep tool with such a path are refused
(until the eighth review's fix they printed the file outside: no tried name
was asked for such a name). For the unread link the Workbench has no
tag to read: a name whose `lstat` fails with EACCES or EPERM is a reparse
point the system opens for no Win32 program (a symbolic link made from the
Linux subsystem, tag 0xA000001D, is the one Git for Windows' programs
follow). Node cannot read where it leads, so the Workbench's share walk
takes it for a link that leaves the folder, one that stays inside included
(`notOpenedBySystem`). Read and Grep refuse such a name, since `realpath`
fails and their walk takes it so too; Grep on a folder and Glob skip it
because a folder lists every reparse point as a link. An app execution alias
answers Node as a link whose target `readlink` gives, so the Workbench
judges it by where it leads and runs a word through one that leads into the
folder, where the command line refuses every one. A tag that holds
a file's own contents (a cloud file, a deduplicated or compressed file) is
the same for every program and stays a plain name. A Windows shortcut with
the read-only attribute and a link file with the system attribute, which
such a program can follow as links too, are no reparse points and are not
judged, in either runtime, now also for a name before the last: git stores
neither attribute, so a clone cannot deliver one. A
link's target is read name by name in the names such a program opens too:
when it holds a `..`, a mapped character or a name with a dot or space at
its end (`_windows_target_unlike`), the word is walked as written and as
opened, the target's names mapped and none trimmed in the second walk, so a
word through `T -> CC:x\up\marker.txt` is refused; a drive-relative target
is refused unwalked. A lone surrogate in a word (the model's JSON escape
`\ud800`) is kept by Win32 and read as another, ordinary character by such
a program (U+D800 as U+27B3), which then opens another name: a word of Bash
and a path of the Grep tool that hold any surrogate are refused with the
outside refusal. Read and Glob find nothing under that other name and are
unchanged there, but they judge the path the system will really open: where
the system cannot follow a link (a target written with `/`, or one with a
name that has a dot or space at its end and is not there), Python's realpath
reads the target itself and joins it on the text, so `F1 -> L/marker.txt`
resolved to `L\marker.txt` in the folder and the open then followed the link
`L` out of it. Read, Grep and Glob now resolve the answer again until it no
longer changes, each answer inside the folder (`_windows_settled`), and Glob
leaves out a match that does not settle there. A search word keeps running:
`grep 'li:hover' src/a.css`, `grep -n 'x*' src/a.css`,
`grep 'foo/.*bar' src` and `grep 'done.' src` name nothing that exists in
that reading. (A pattern that starts with a letter and a colon, `a:hover`,
is a drive-relative word and refused as before, and so is one that is a
device name with an extension, `con.execute`: neither is new.) On Windows
the Workbench's Bash checks judge every word, attached value and git colon
part in each reading it has: as Win32 reads it, and, where that is another
path, as a program built on the MSYS2 runtime opens it (each of
`" * : < > ? |` and U+0001 to U+001F written as U+F000 plus its code, a
trailing dot or space kept, no stream; `windowsReadings`, `msysReading` in
`web/lib/windows-paths.cjs`). A word without `/` is a path when the name
either reading opens exists. In that reading a drive counts only with a
separator after its colon, so `a:z` is one name there. The two runtimes
differ on a name with a dot or space at its end: Node's own calls look a name
up exactly as it is written, so the Workbench lists no folder, walks the kept
name with the walks it has and judges the word by where it leads, where the
command line refuses every word that goes through such a name that exists.
So `cat td./f.txt`, with `td.` a plain folder in the folder, runs in the
Workbench and is refused by the command line. A link's target is walked in
both readings as well (`shareWalk`): when the target holds a `..` or a
character MSYS2 maps, its names are followed one by one from the link's
folder (from its own drive root when the target is absolute), every step
counted, and a walk that meets a name outside the folder or ends above it
refuses the word with the Workbench's refusal of a link that escapes. Nothing
outside the folder is looked up. The command line reads a target in both
readings as well (above), so a word through a link whose target is written
with a mapped character (`T -> CC:x\up\marker.txt`) is refused by both. The
Workbench's Read and Grep tools open what
`realpath` resolved with Node's own calls (Grep hands those files to
`git grep --no-index`, and git reads a path the Win32 way), Glob lists the
folder itself and matches its pattern on the text, and none of the three
starts an MSYS2 program on the word, so they need no second reading; the
command line's Grep tool starts grep, hence its walk above. The Workbench's
Read and Grep walk a path without a budget. That walk lists no folder
outside the repository (a device name met there refuses the path) and, once
it has followed a link that lies in the repository, refuses at the first
name outside it. A path written outside the repository on its own text is
still resolved, since it may be the repository under another spelling. The
command line's Read, Grep and Glob walk a path the same way
(`_windows_link_reaches_share`): a link of the folder to a link outside it
that leads back into the folder (`Read Lb/a.txt` with `Lb -> ..\out\back`)
was read by the command line, whose answer so told whether the name outside
is such a link, and is refused now, with nothing looked up beyond the first
link. That holds on Windows only. On Linux and macOS the command line's
Read, Grep and Glob still resolve a path through a link that leaves the
folder and keep it when the answer lies in the folder (`Read Lb/a.txt` with
`Lb -> ../out/back` prints the file when `back` is a link into the folder),
with lookups outside the folder; read from the code, not run on this
machine. That is open. One such answer remains, in both runtimes: a path that is written
outside the repository and leads back into it through a link out there
(`Read ../out/back/a.txt`) is read, and is refused when `back` is anything
else, so that answer tells whether the name outside is a link into the
repository. Two kinds of
path no lookup can see. A lookup whose last name is a reserved device name
(`CON`, `NUL`, `COM1`, with an extension or not) opens the device whatever
folder it is in, so no walk and no resolve makes one: at such a name the
walks list the folder the name would be in instead (`_windows_holds_device`,
one lookup and one more for every 64 names; a folder inside the folder that
the walk has reached), refuse the word when a device name is listed there,
and with none listed stop looking and judge the rest on the text, as at a
name that is not there; resolve is given the names before it only
(`_windows_resolved`), and a link whose target holds one is refused. No Win32
program can make such a name, so an honest folder lists none and
`cat src/con/x` runs as before, for one listing. The command line's Glob
hands its pattern to a walk that asks a name without a wildcard with a
lookup and lists below the names it finds, so it refuses a pattern with a
device name among its names on its text (`con/*`, `*/nul/x.txt`,
`src\con\*`; one that ends in such a name was refused already), and its
walk leaves a device name out of what it lists. And where long paths are
off, the Windows default, Win32 answers
"path not found" for every path of 260 characters or more, while an MSYS2
program opens such a path and follows a link in it: a lookup of a path that
long that fails is taken as not seen (`_windows_unseen`), and the word is
refused with the outside refusal, unless the answer is "file not found" (the
folder above was looked at, so long paths work), a name Win32 rejects, or a
last name longer than the 255 characters a file system holds. Where long
paths are on, nothing changes; where they are off, a word that makes a path
of 260 characters or more is refused, a file that deep and a search word of
that length included. The Workbench shares the first rule and differs on the
second. No Workbench walk looks up a path that ends in a reserved device name
either, and its share walk lists the folder the name would be in as the
command line does (`holdsDeviceName`, one lookup): with no device name listed
it ends there as at a missing name; with one listed the path is refused, with
the refusal of a link that escapes. A link's target is read by the same rule
in the Workbench (a target whose last name is a device name is refused on its
text), where the command line refuses every target that holds one. The
Workbench's Read and
Grep tools refuse a path with a device name anywhere below the folder on its
text. On Windows Glob and Grep pass by a name in the folder that is a
reserved device name (`inventory`): a folder named so would be listed by a
path that ends in that name, and a file named so would be asked for its size
and handed to git. The Workbench's Glob looks up no name of its pattern, so
it answers no matches for `con/*` or `**/nul`, where the command line refuses
such a pattern on its text. Paths longer than 260 characters need nothing special in the
Workbench: Node opens them itself, and a link at the end of one is refused
like any other; the command line's rule for a lookup it could not see has no
twin there. The Workbench's Grep tool answers no matches for a file below a
folder deeper than 260 characters: its git runs without `core.longpaths`. On Windows no check looks up a name beyond the first
name outside the folder either, before the program starts. A word that
holds `/` is a path whatever exists, and is refused on its text. A word
without `/` that leaves the folder on its own text (`src\..\..\outside\x`, or
a pattern that starts with a backslash, `\bfoo`, read on the folder's drive)
is a path only when its first outside name exists, asked with one lstat,
which follows no link and counts one lookup and that name's text whatever it
answers (any error but a missing name counts as there, and so does a device
name, which is not asked); a path is then
refused on its text with the outside refusal, and a word that is no path
runs. The command line asks that name in the names an MSYS2 program opens as
well (`_windows_outside_as_opened`): where a mapped character makes it another
name (`cat '..\qq:x\f'` opens the folder `qq`, U+F03A, `x`), and, where it is
the word's last name, as `<name>.exe` and `<name>.lnk`, which such a program
tries (`cat '..\Fo'` opens `..\Fo.exe`): at most three more lstats, of names
in that one folder, all asked whatever each answers, and nothing below them
is looked up. A first outside name with a dot or space at its end cannot be
asked so, since Win32 trims it, and such a word was refused unasked: with
it every search word whose first name on the folder's drive ends so
(`grep -rn '\bimport ' src`, `grep '\w.' x`, `grep '\bword. ' x`), 132 of
the 933 everyday commands of the eighth review. The name is asked of a
listing instead (`_windows_outside_lists`): the one folder that would hold
it, which lies on the folder's own path (the drive's root for a word that
starts with a backslash), is listed once for a command, up to 4,096 names
(about 3 ms), and the word is a path only when the listing holds the name
as such a program would open it, in any case: the name itself, the name
with `.lnk` wherever it stands in the word (`cat '..\Xq.\marker.txt'` goes
through a link `Xq..lnk` to a folder; on main, and between the eighth
review's fix and the ninth's, that word ran and printed the file outside), or, where
it is the word's last name, the name with `.exe`. Nothing in
that folder is looked up, and each ask counts one lookup and the folder's
text whatever the folder holds. A folder that holds more names or cannot
be listed refuses the word, and so does such a name on another drive than
the folder's, where nothing is listed. So `cat '..\ss.'` is refused where
`ss.` is there, and the search words run. What the listing can tell that
the one lstat could not: whether a name with a dot or space at its end is
in that folder, and, by a refusal, that the folder holds more than 4,096
names. The Workbench asks other names there. Its word without `/` that
leaves the folder on its own text is asked for its first outside name in
each reading and, where that name is missing, for the names an MSYS2
program tries for it (`triedNames`): with `.lnk` wherever the name stands in
the word (`cat 'src\..\..\Xo\marker.txt'` goes through a link `Xo.lnk`), and
before that with `.exe` where it is the word's last name
(`cat 'src\..\..\om'` opens `om.exe`). Each tried name counts one lookup
whether or not it is asked, and anything under one counts as there, a plain
file `name.lnk` too, which no program opens. For a first outside name
without a dot or space at its end, the command line asks `.exe` and
`.lnk` only where that name is the word's last, which leaves
the read through `Xo.lnk` above open (a word that starts with `..\`
the Workbench refuses on its shape). The Workbench asks a first outside name
with a dot or space at its end with its own lookup, which keeps the name as
written, and lists no folder outside, so the search words above run there. So `cat 'src\..\..\outside\*'` and `grep '\Program Files\Foo'` are
refused where `outside` and `\Program Files` exist, and `grep '\bfoo\b'`,
`grep '\d+'` and `sort -t '\0'` run, as before. The folder a tool call
receives may be spelled through a link above it (the temporary folder on
macOS is in `/var`, a link to `/private/var`; a folder opened through a
junction) or by an 8.3 short name, while the checks compare paths with its
realpath. So each call takes the folder's spellings from the folder alone,
never from a word: the folder as received, made absolute and normal but not
resolved (on Linux and macOS only when it holds no `.` or `..` name, since
there a `..` applies after the links before it, so `/x/link/../repo` can name
another folder than `/x/repo`); its realpath; and in the Workbench on Windows
its final path (`fs.realpathSync.native`, which the command line's
`os.path.realpath` gives already). The command line takes one more, for a
link's target only: the folder it runs in, when that folder names the tool's
folder itself. `threatlint run` gives the tools a repository's realpath
(`_review_root` in `src/threatlint/cli.py`), so the folder as the user named
it is none of the spellings above, and a user who works in a folder opened
through a junction has junctions in it, made by npm or pnpm, whose targets
are spelled through that name. On Windows it is the process's working
folder, `os.getcwd()`, which keeps the name as it was set, its links
unresolved, only for a program started from PowerShell or cmd.exe: started
from Git Bash, the MSYS2 runtime hands the program the folder's real path,
and the name is in the shell's `PWD`, as a drive path written with `/`. So
the command line takes `PWD` too: alone on Linux and macOS, where the
process's own folder is the physical path, and on Windows as a second
candidate after the process's folder. A `PWD` counts only when it is absolute
and holds no `.` or `..` name, and on Windows only as a drive path that names
no device, so a share or namespace path in it is never looked up. A candidate
counts only when its realpath is the folder's, and it comes from the process
alone, never from a word; a word's own absolute path is not read through it.
A link target that a counted walk reads
and that is, by its text, one of them, or starts with one followed by a
separator, is read as the realpath followed by the rest of the target, and
the walk goes on from there, counting as before; in the Workbench the
realpath of a link, which can come back spelled with the final path, is read
so too. The text is compared as the root check compares a path (in any case
on Windows), as readlink gives it (a `\\?\` before a drive path dropped), and
never made normal first: a target whose rest holds `..`, a spelling followed
by more letters (`repox`), a spelling written with a `..` in it and a target
through another folder behind the same link are judged as before. On
Windows the Workbench's tools compare a path with the reviewed folder without
regard to case for the letters A to Z only (`inside`, `lettersFolded`). A
word that spells another letter of the folder's own path in the other case is
refused. JavaScript's and Python's own lower-casing fold more than a volume
does (U+212A, the Kelvin sign, to `k`), so a folder `to<U+212A>` beside a
reviewed folder `tok` passed for the folder itself. The command line still
compares so in its Read, Grep and Glob tools (pathlib's `is_relative_to`):
there `Read ../to<U+212A>/marker.txt` prints that file, Grep searches the
folder and Glob lists it, where the command line's Bash checks and every tool
of the Workbench refuse. That read outside the folder is open in the command
line; the folder beside must exist already, a repository cannot make it. The
spellings look up the folder only and do not depend on the command, so they
stay out of its count; the command line resolves each working-folder
candidate at most once for a command, only for a target spelled through it
by its text, and outside the count too. The honest commands of the
review corpus count at most 260 in the Workbench (259.0 measured) and 285 in
the command line on Windows, where a `find` with twenty options asks the
tried names for each, two in each runtime
(1,972 commands, both roots;
at most 145 in the Workbench's Linux code and 100 in the command line's POSIX
reading). Before the budget one command kept the checks busy for
over a minute (`cat -n` before a 7,800-character chain of `src/../`, or 64
colons before `a/../a/...`); each is now decided in under 0.2 s. Before the
names of link targets counted, 140 words through a link to a folder 2,000
names deep cost 283,360 file-system calls (41 s) in the Workbench's Linux
code run on Windows and 282,660 (26 s) in Python's realpath; the Workbench
and the command line now refuse them after at most 1,580 calls, in under
0.7 s. The checks also look up a word or a colon part given twice once, and
the Workbench walks a path with lstat from the folder it has resolved. The
cost to an honest
command, measured on Windows: each file a command names costs about 15 to 27
lookups, most of them the realpath of the root's own names, so a command that
names more than about 200 files (the Workbench) or 260 (the command line) in
a root whose path has 8 names, or 150 and 180 in one of 15 names, is refused;
and an option with an attached value longer than about 1,100 characters
(`grep -e<pattern>`, whose every tail the Workbench reads) is refused by the
Workbench, and one longer than about 775 by the command line on Windows.
There the command line's walk of a word as written adds, in a root of 15
names, about 4 lookups to a file named with a `..` (27 where it cost 23),
about 21 to one named through a link and a `..`, and about 23 to one named
through a relative link whose target holds a `..`; a file named without a
`..`, through links whose targets hold none, costs what it did. The reading
of an MSYS2 program adds nothing to a word whose names are the same in it
and whose last name is there, about 2 lookups to one whose last name is not
there (the two names such a program tries for it: a search word, a file that
is missing, and every tail of an option with an attached value), another
lookup to a search word that holds one of the mapped characters, 2
to 3 to a word with a mapped character and a `/` or a name that ends in a
dot or space, and 16 once for the first such word of a command (the root is
asked again); a name that ends in a dot or space in a folder of 20,000 names
costs about 315 lookups, so a command may name 12 of them. The longest attached
pattern the command line takes on Windows is about 775 characters (about
1,330 before the tried names were asked for each of its tails), about 640
when it ends in a mapped character, and about 570 when it ends in a dot or
space (about 830 before such a name was tried too); a grep may name about 455 search
words with `-e`, where it could name about 915. A word through a reserved
device name costs one listing of its folder more.
The same pattern given as a word of its own (`grep -e <pattern>`) costs a few
lookups. On Linux and macOS the walks add about 1 to 2 lookups a file in the
Workbench and 2 to 3 in the command line: in a root of 16 names a command may
name 165 files instead of 173 (the Workbench) and 202 instead of 213 (the
command line), and in one of 22 names 129 instead of 137 and 151 instead of
162; and the Workbench there refuses an attached value longer than about
1,075 characters, as on Windows, where it took about 1,550 before (the
command line there takes 7,989, as before).

When Python raises where the command line's tools look a path up, the error
is read as the answer that refuses no less, and no error ends the run.
Python 3.12's `Path.exists` re-raises every error but `ENOENT`, `ENOTDIR`,
`EBADF` and `ELOOP` (and on Windows the winerrors 21, 123 and 1921), where
3.13's answers `False`: a name too long (`ENAMETOOLONG`: a word of 256
characters, or a `grep` pattern of 300 without a slash) or a folder that
cannot be read (`PermissionError`) ended the whole inspection run. The Bash
tool's existence check (`_exists`) reads such an error as "exists", so the
word is judged as a path, never taken as missing: a name inside the folder
runs, as before (the program then reports it), and a link to a folder outside
gets the outside refusal, as when the check answers. Python 3.12's
`resolve()` raises `RuntimeError` for a link loop or a chain of more than 40
links (`ELOOP`; on Windows also `ERROR_CANT_RESOLVE_FILENAME`) and
`RecursionError` for a chain of about 1,000 links, which its recursive
realpath walks one call deep a link; and on Windows realpath raises an
`OSError` for an error it does not expect. Read, Grep, Glob and the Bash
checks caught neither of the first two, and Glob and the Bash checks no
`OSError`, so each ended the run (Read and Grep gave the `OSError`'s own
text). Every resolve() of the tools (`_resolved`) now reads such an error as
the outside refusal, and Glob leaves out a match whose resolve() raises one,
as it leaves out a match outside the folder. Python 3.13 raises none of these
there: its `exists()` answers `False`, and its `resolve()` gives a loop's own
path, which the program then fails to open. Glob's walk of `**` (`glob.glob`)
recurses once a folder, so on any Python a chain of about 1,000 folders
raised `RecursionError` there (1,100 did, with 3.13 on Windows), which ended
the run too; Glob now answers it with the outside refusal. That walk asks of
every name a folder lists whether it is a folder, which follows a link, and
lists below it: below a link that leaves the folder as well, and for a link
to a share the question alone would have been a lookup there. The command
line gives the walk listings without a link that leaves the folder
(`_glob_keeps`; the standard library's walk, its functions made again over
a filtered listing and lookup, and the process's own glob left as it is), so
Glob lists nothing below such a link and prints no path through one. A link
to a folder above the repository no longer sends the walk round: Glob `**`
in a folder with one such link took 19.6 s and 256 listings, and takes 3
listings now. A link to a folder of the repository itself is still walked,
round until the path is too long (12.1 s before and 5.7 s now for one such
link), which is left for the next release. On Linux and macOS
a program's arguments are bytes made from each word as the system's file
names are (`os.fsencode`), and a word holding a lone surrogate (the model's
JSON escape `\ud800`) cannot be made so: Python 3.12's `Path.exists` answered
`False` for it, so the Bash tool's checks took it for no path, and starting
the program raised `UnicodeEncodeError`, which ended the run (Grep, Read and
Glob answered it there with an error of their own or no match). The Bash tool
now refuses such a word with the outside refusal before any program starts.
On Windows a program's command line holds it, but the programs do not read
it alike (an MSYS2 program opens another name for it, above), so there the
Bash tool refuses a word that holds any surrogate too, and the Grep tool a
path that holds one; Read and Glob answer as before. A word with an
embedded NUL ended no run and still does not: the Bash tool refuses it as
shell syntax, and Grep, Read and Glob answer with an error of their own or no
match. Read has no time limit, and opening a FIFO for reading waits until a
program opens it for writing, so a FIFO in the folder kept Read waiting for
ever; Read now opens a file without waiting where the system can
(`O_NONBLOCK`, on Linux and macOS), so such a FIFO reads as empty. On Windows
the Bash tool decides whether a word without `/` that leaves the folder on
its own text is a path by whether its first name outside the folder exists,
asked with one lstat: any error but not found counts as exists, and Windows'
`ERROR_INVALID_NAME` (123: a wildcard or a name too long in that name), which
Node reads as `ENOENT`, counts as not found, so both runtimes read it alike.

## Find the right source

The new platform boundaries are documented in [Security platform](security-platform.md).
Scanner code separates snapshotting, baseline checks, external adapters, normalization,
fix policy and CLI transport. The Workbench evidence ledger separates normalization/storage,
causal graph decisions and offline previews. Keep edits out of model transport and keep
unverified scanner/model assertions distinct from explicit reviewer attestations.

Run the end-to-end platform check with a supported Chromium installation:

```bash
THREATLINT_BROWSER_EXECUTABLE=/absolute/path/to/chromium node web/tests/security-platform-browser-smoke.cjs
```

`THREATLINT_TEST_PYTHON` optionally selects a Python interpreter. The check uses the actual
Python baseline and fix service against a disposable Git repository; it calls no provider.
Set `THREATLINT_SCREENSHOTS=docs/media` to refresh the documented screenshots. Inspect the
pixels before committing. [Validation evidence](platform-validation.md) distinguishes unit,
browser, live-provider and native-desktop coverage.

| Area                               | Source                                                            |
| ---------------------------------- | ----------------------------------------------------------------- |
| Python CLI and integrations        | [src/threatlint/](../src/threatlint/)                             |
| Canonical agents, skills, commands | [package data](../src/threatlint/data/)                           |
| Desktop/browser server and UI      | [web/](../web/)                                                   |
| VS Code extension                  | [ide/vscode/](../ide/vscode/)                                     |
| Teams bot                          | [teams-app/](../teams-app/)                                       |
| GitHub/Azure integrations          | [.github/](../.github/) · [azure-pipelines/](../azure-pipelines/) |

Edit agent customizations deliberately: update their canonical definitions and
skill registration together, then regenerate the client mirrors with
`python3 scripts/agent_mirrors.py` (CONTRIBUTING.md, "Change an agent, command,
skill stub or packaged script"). The
[agent guide](agents.md) explains the user-facing contracts.

## Workbench front-end events

The scripts in `web/public` talk to each other through `threatlint:*`
CustomEvents on `document`. [ui-events.json](../web/tests/ui-events.json)
lists each event: who dispatches it, who listens, the shape of its detail,
the fields it marks sensitive or untrusted, and the tests that pin it. Its
`checked` and `proseOnly` lists say which fields
`web/tests/ui-events-catalogue.test.cjs` enforces.

- A commit that adds, moves or removes a dispatch or listen site edits the
  entry in the same commit. The test's failure names the file and line or the
  entry, and what to change.
- These events are not a security control. Any script on the page can
  dispatch them, so a listener must not trust its detail. The checks that
  exist today are listed under `listenerChecks`, and the server enforces
  roles, permissions and workspaces.

## The front-end kernel

`web/public/ui-kernel.js` loads right after `/vendor/purify.js` and exposes
one frozen namespace, `window.ThreatlintKernel`, with no state: `el` (text
only through `textContent`), the four-argument `button`, `toast` (sends the
`threatlint:toast` detail exactly as passed), and the only Markdown sink,
with two named entry points: `renderReportMarkdown` keeps in-page `#` links,
`renderChatMarkdown` removes them. Each is bound to a frozen policy record
that carries its name, so anything that caches rendered output keys on it.
It also holds the only rules for which value may become the target of a
link that leaves the page: `checkedHttpsUrl` (https, no username or
password) and `checkedPlainHttpsUrl` (also no query or fragment). Each
returns the parser's normalized href or `''`, and builds nothing.

- A link to a value from outside (a finding, a ticket, organisation
  configuration, a status) takes its `href` from one of those two checks. A
  rule with one user stays in the script that owns it (the ServiceNow record
  and fix pull request links in `fpreview-run.js`). Markdown keeps a link
  written `https://` only when `checkedHttpsUrl` accepts it too, and keeps
  no media element and no `background` attribute, which request their URLs
  at load; `web/tests/ui-kernel.test.cjs` lists every URL-bearing attribute
  that still survives the sanitizer and what it can do.
- DOMPurify gets an allow-list: Markdown keeps only the elements and
  attributes the kernel's `MARKDOWN_TAGS` and `MARKDOWN_ATTRIBUTES` name,
  with no `USE_PROFILES` (a profile would override the lists) and
  `ALLOW_ARIA_ATTR` and `ALLOW_DATA_ATTR` false (DOMPurify checks both
  before the lists and defaults them to true). A name a DOMPurify upgrade
  adds is refused until it is listed. `body` stays on the list although no
  fragment keeps one: it is DOMPurify's walk root, and a root that is not
  allowed sends every call through the branch that deep-clones its children.
- A collapsible section (`details` and `summary`) is kept and always shown
  open: the kernel's last pass sets `open` on every `details`, whatever the
  text wrote (`open` itself is not on the list, and no element keeps a
  `name`), so text cannot fold a finding away on screen, in print or in a
  screenshot. The reader can still fold one with the browser's own marker.
  No rule or script of the application reaches a Markdown `details` or
  `summary` (`ui-markdown-attributes.test.cjs` pins it: the bare `summary`
  rule in `controls.css` carries `:where(:not(.markdown *))`), and only a
  link and a section's summary take focus.
- Markdown keeps no `class` except the `language-<word>` marked writes on
  the code element of a fenced block, so untrusted text cannot borrow a
  stylesheet class (`hidden`, a fixed position, the look of a button). These
  do the same without a class and are not on the lists either: the `hidden`,
  `popover`, `popovertarget`, `popovertargetaction`, `open`, `color`,
  `bgcolor`, `role`, `inert` and `tabindex` attributes, and the `dialog`,
  `textarea`, `select`, `datalist`, `option`, `optgroup`, `rp`, `canvas`,
  `meter`, `progress`, `template`, `marquee`, `font`, `small`, `nobr`,
  `ruby`, `rt` and `big` elements. A removed element's text stays, in its
  line, except a template's, an audio's and a video's, which DOMPurify drops
  with them and the browser never showed. So raw `<small>` in a model answer
  or report reads at the size of the text around it, and a ruby annotation
  reads inline after its base text. Raw `<sup>` and `<sub>` are kept:
  `2<sup>128</sup>` reads as two to the power 128, raised, and
  `H<sub>2</sub>O` as a formula, at `max(0.83em, 8px)`; one inside another
  is drawn at its parent's size and place (`vertical-align: baseline`), so a
  nested run neither shrinks nor climbs (copied text still reads 2128). Raw
  `<big>` reads at the size of its line too: the browser draws it larger
  than its parent, so a nested run blew a sentence up to the browser's
  largest size (60 nested `big` elements drew text 10,000px high, in an
  article 148,500px tall). The `size`, `height`, `width` and `border`
  attributes are left off too: the browser takes them as pixels, so one kept
  attribute pushed everything after it out of reach (measured in Chromium,
  `<hr size="33554431">` put the next paragraph 33,554,385px further down,
  as `height` on a table, row or cell did; `<table border="1000000">` put it
  2,000,106px down and made the page 2,000,038px wide;
  `<hr width="33554431">` made the page 33,554,432px wide). marked writes
  none of them, and the `align` it writes on table cells stays. Every other
  element and attribute on the lists that marked never writes is listed,
  with why it may stay, in `KEPT_UNWRITTEN_TAGS` and `KEPT_ATTRIBUTES`. No
  `data-*` attribute is kept (`ALLOW_DATA_ATTR: false`), since page scripts
  select by `[data-view]`, `[data-go-view]` and `[data-tip]`. Nesting cannot
  shrink text out of sight: a `code` inside a `code` keeps its parent's
  size, and `.markdown code`, `h5`, `h6`, `sup` and `sub` keep their ratio
  with an 8px floor, under every size honest Markdown has (the test works
  the sizes out from `styles.css` with the CSS reader). No element keeps a
  `name` (on `details` it makes an exclusive group, where opening one
  section closes the others), and every `id` starts `user-content-`
  (DOMPurify's `SANITIZE_NAMED_PROPS`), so none takes an id the page's
  scripts look up, and nothing names a page element by its id: `for` and
  `headers` are not on the list and `aria-*` is not allowed
  (`ALLOW_ARIA_ATTR: false`). The prefix also means an in-report `#` link to
  an id written in raw HTML no longer resolves: `<a href="#fix">` points at
  `fix`, while the element is now `user-content-fix`.
  `web/tests/ui-markdown-attributes.test.cjs` builds its table from the
  stylesheets, so a new rule joins it.
- Untrusted Markdown nests no deeper than 32 elements below its container
  (`MARKDOWN_DEPTH` in the kernel). Chromium crashes the whole tab somewhere
  between about 160 and 200 nested block elements, with or without the
  stylesheets: `> ` written 200 times and one word (411 bytes) crashes it
  while 150 levels render, a list nested 100 levels crashes (50 render), and
  raw `div` nested 200 deep crashes (100 render); inline nesting (`span`,
  `em`) 500 deep does not. (The 8px floor above closed a second crash: 30
  nested `h6` and `b` drew text about 0.0001px high, which also crashed the
  tab.) Right after the sanitised write, before the class and link passes
  and before anything reads layout, an iterative walk (the HTML parser
  builds up to 512 levels) replaces the children of every element 32 levels
  down that still has element children with that element's text: the words
  stay, in order, and a link or a class below that level goes with its
  element. Honest reports nest lists and quotes a handful of levels (the
  deepest tracked Markdown in the repository nests 7). The limit counts
  elements, and the browser lays some elements out as more than one box (a
  `details`, whose content has a box of its own), so the layout the limit
  lets through is deeper than 32: the rendering proof nests `details`
  elements to the limit itself and requires the page to render them, open.
- Markdown keeps no landmark (`header`, `footer`, `main`, `nav`, `aside`,
  `search`, `section`): each would carry the page's own structure to
  assistive technology, as `role` would, and `nav` and `main` meet the bare
  rules of `styles.css`. Nor the form group (`fieldset`, `legend`, `label`,
  `output`), which outside a form renders nothing of its own but a
  fieldset's frame. Nor `area` and `map` (they work only through an `img`
  usemap), nor `bdo`, whose one use is a bidi override that draws a path or
  a finding id backwards; `dir`, which an honest right-to-left report needs,
  stays (`dir="rtl"` becomes `dir="auto"`, below). Their text
  stays. No attribute stays that acts only on an element Markdown does not
  keep (`alt`, `src`, the form, media and script attributes) or only in a
  shadow tree or an editable element, nor `download`, which on the report's
  in-page `#` link saves the Workbench's own page under a file name the text
  chooses: 33 attributes remain, the 5 marked writes on an element that
  stays (`align`, `class`, `href`, `start`, `title`) and 28 reviewed in
  `KEPT_ATTRIBUTES` (`type` among them: marked writes it only on its
  task-list box, so on raw `ol`, `ul` and `li` it is reviewed like any
  other; and `wrap`, which acts on a `textarea` and also on a kept `pre`,
  whose long line it wraps inside the card instead of scrolling). The elements a reader would see go (`ins`, `u`, `s`, `mark`,
  `abbr`, `dl`, `caption` and the like) stay until the owner decides.
- Every bidi control character, the twelve code points with the Unicode
  property `Bidi_Control` (U+061C, U+200E, U+200F, U+202A to U+202E and
  U+2066 to U+2069), the Syriac abbreviation mark U+070F (a format
  character of class AL that Chromium draws 0.3 px wide while it swaps
  `1 - 2` around it) and the Arabic number mark above U+0605 (a format
  character of class AN that Chromium draws 0 px wide while, on both sides of
  `a -> b`, it draws `a >- b`), is shown as a visible marker, such as
  `<U+202E>` or `<U+061C>` (upper case, at least four digits), in the text
  and the titles of rendered Markdown and in the plain-text fallback. They
  are invisible
  and set the direction text is drawn in: an override draws a path written
  reversed as `src/app.js`, and, measured in Chromium on 2026-12-03, a
  right-to-left mark (U+200F or U+061C) on both sides of a slash inside an
  embedding, an isolate, a `dir` element or a `bdi` draws `app.js/src` as
  `src/app.js`, and one on both sides of `1 - 2` draws `2 - 1`. Dropping
  `bdo` did not close that, since the characters pass marked and DOMPurify
  as a numeric reference or raw, even inside code. The left-to-right ones
  cannot reorder Latin text on the left-to-right page; they are marked so
  that the set is one closed Unicode property. Honest right-to-left text
  that uses a mark shows its marker too. The kernel names the property, so
  its source holds no invisible character.
- `dir="rtl"`, in any letter case, becomes `dir="auto"`; every other value
  stays as written. Measured in Chromium, `rtl` alone drew `1 - 2` as
  `2 - 1`, `2.17.0 - 2.17.1` as `2.17.1 - 2.17.0` and `../../etc/passwd` as
  `etc/passwd/../..`, with no visible sign. With `auto` an element is right
  to left only when its first strong character is, as an honest Hebrew or
  Arabic passage's is; one that starts with a Latin token (a path, a finding
  id) is now laid out left to right, its list markers on the left and its
  table columns from left to right (`DIR_VALUE_ROWS`, `DIRECTION_ROWS` and
  `HONEST_RTL_KEPT` in `ui-markdown-attributes.test.cjs`).
- What remains is visible. The characters of right-to-left scripts that
  honest Hebrew and Arabic text uses are neither marked nor removed: the
  letters, the punctuation that looks like ASCII punctuation (U+05F3,
  U+05F4, U+05BE, U+05C0, U+05C3, U+06D4, U+07F4, U+07F5, U+0640) and the
  format characters of class AN that Chromium draws visibly (U+0600 to
  U+0604, U+06DD, U+0890, U+0891, U+08E2). A visible character of a
  right-to-left script, a letter or one of these marks, still reorders the
  numbers and words next to it, as it does in every browser: anywhere
  earlier in the same paragraph, and anywhere in a `dir="auto"` element, a
  `bdi` or a `dir="rtl"` element (now `auto`) whose earlier content has no
  Latin letter, its last character included; also a letter scrolled out of
  view in a code block or a table, or a single letter in an earlier block
  of a `dir` element. Geresh on both sides of `1 - 2` draws `2 - 1`; one of
  those format characters on both sides of `a -> b` draws `a >- b`; a
  fenced block holding Hebrew alef, 300 spaces and `1 - 2` draws `2 - 1` at
  its left with the letter scrolled out of the box; in a `dir` element
  whose first block is an `h6` holding only yod (which looks like an
  apostrophe), a later paragraph `1 - 2` is drawn `2 - 1`; and a `dir`
  element, a `bdi` or a `dir` table whose numbers come first and whose last
  character is a geresh draws `1 - 2` as `2 - 1` (the table its columns
  from right to left). Between two
  of these characters or letters, a character that has a mirror image
  (`> < ( ) [ ]`) is drawn as its mirror image, as in every right-to-left
  run: measured by its glyph in Chromium on 2026-12-03, `score X>X 7` with
  U+0600 for each X reads `score X<X 7`, `(` reads `)` and `[` reads `]`.
  The rendering proof's `residue-*` rows record each reordering
  (`DRAWN_ORDER`); its drawn order does not see a mirrored glyph, since the
  character keeps its place.
- Markdown that cannot be rendered is shown as plain text. When marked,
  DOMPurify or one of the kernel's own passes throws (`> ` written 6000
  times makes marked throw `RangeError: Maximum call stack size exceeded`),
  the container's text becomes the source text (with each bidi control
  character shown as its marker), exactly as when marked or DOMPurify is
  missing, so no half-written markup or markup of an earlier render is left.
  One `console.warn` carries a fixed sentence, never the text or the error's
  message, and the entry point returns normally.
- Every place a script sets `href`, `src`, `poster`, `srcset`, `formAction`
  or `ping`, opens a window or moves `location` is listed in `URL_SINKS` in
  `web/tests/ui-kernel-architecture.test.cjs` for its file, with why its
  URL is safe. A new sink is reported at its own file and line, and a step
  that moves a sink to another file moves its entry.

- A script binds what it uses once, as the first statement of its own
  function: `const { el } = window.ThreatlintKernel;`. A factory that takes
  its page as a first parameter named `env` and is the function the file
  hands its IIFE (app.js's `createWorkbench`, `model-settings.js`, the `workbench-*.js` modules)
  binds `env.window.ThreatlintKernel` instead, as its first statement. In app.js that happens only after the profile
  resolves: `boot()` awaits `ThreatlintProfile.ready`, checks that the kernel
  and the shell's modules loaded (the one place the kernel's name is written
  as a string), and only then calls `createWorkbench`. Never the bare
  name, never a local called `fetch`, and its tag comes after the kernel's.
  Its tests load it with `loadWithKernel` from `web/tests/helpers/dom.cjs`.
- There is no kernel `fetch`. Every request calls
  `(window.ThreatlintProfile?.fetch || fetch)` when it is made; the scripts
  that capture the profile at load are listed by name.
- What stays local, on purpose: each script's API wrapper and its error
  policy, buttons with other signatures, management.js's `toast` (it sends
  `error: false`), the `node(tag, text, className)` builders, and
  everything login.html loads, which has no kernel.
- `web/tests/ui-kernel-architecture.test.cjs` enforces all of this with
  acorn, and only `ui-kernel.js` may hand the browser markup to parse
  (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `setHTML`,
  `setHTMLUnsafe`, `parseHTMLUnsafe`, `createContextualFragment`,
  `parseFromString`, `srcdoc` or `document.write`, also through a string
  key or `Object.assign`), or name `DOMPurify`, `marked` or `DOMParser`.

## The Sources and Runtime scripts

The Sources and Runtime pages load five scripts in this order, just before
`/review-source.js`:

- `operations-shared.js`: what both pages share, each defined only here:
  the status line, `InputError` and `localError`, the `api` transport with
  its `SOURCE_ERRORS` catalogue, and `idOf`, `text` and `redactText`.
- `sources-page.js`: the Sources page. It also assigns
  `window.ThreatlintSources` when it loads, for the pages that activate
  saved sources themselves.
- `runtime-request.js`: turns the Runtime form into a checked request body
  (an auth type is added here: `AUTH`, `OAUTH_FIELDS`, `PRESERVED_SPACE`,
  `AUTH_BUILDERS`).
- `runtime-scan.js`: the Runtime page: scan state, polling, the manual
  browser session, rendering and the handoffs.
- `operations.js` (its URL is frozen): the composition root. It reads each
  module's namespace once, at start-up, and owns only what touches both
  pages: the view observer, resize, `pagehide` and `pageshow`. When a module
  is missing it starts nothing: one console error names `poller-pager.js`
  or `operations-shared.js` when that is what did not load (the modules that
  read it define nothing), or else each module whose namespace is missing,
  and both views show one fixed sentence in place of their content. That
  console error is operations.js's only one, not the page's: every script
  that reads the missing file as it loads throws its own load error first
  (`sources-page.js`, `runtime-scan.js`, `scan-import.js` and `two-shell.js`
  read `poller-pager.js`; `fpreview-run.js`, `scanner-run.js`, three
  Operations modules and most feature scripts read the kernel). A new
  module goes between `/app.js` and `/operations.js` in index.html and in
  the `loaded` table of `operations.js`; the architecture test compares the
  two.

Each module says in its header what it reads and exposes.
`web/tests/ui-operations-architecture.test.cjs` holds them to that: one
frozen namespace per owner, read only as `window.<Name>`, the Sources page
reading nothing of the Runtime page, and every reader loading after what it
reads. The fake-DOM suites load the five with `loadOperations` from
`web/tests/helpers/operations-scripts.cjs`.

## The Workbench shell and its modules

`web/public/app.js` is the shell. `boot(env)` waits for the profile, checks
that the kernel and the shell's modules loaded, and calls
`createWorkbench(env).start()`; `createWorkbench` binds the kernel as its
first statement, so the kernel is bound after the profile resolves.
In the page `env` is the global object; where `module` is defined (the Node
tests only) app.js exports `{ createWorkbench, boot }` and starts nothing.
`createWorkbench` takes `document`, `window`, `WebSocket`, `location`,
`history`, `setTimeout` and `clearTimeout` from `env`, and reads
`env.localStorage` only where it is used. `fetch` stays global (a request
names it at the call, after the profile's own transport), and so do
`CustomEvent`, `Option`, `URL`, `Blob`, `TextEncoder` and `console`.

The shell keeps `state`, the views, the pipeline, presets, agents and skills,
workspaces, `startRun`, the runner socket and `handleEvent`, the Finding
triage form's start (`startAvitBatch`, beside `handleEvent`, which routes
every review-set message to workbench-review-sets.js), and the listeners for
other views' events. Six slices live in their own scripts, which index.html
loads in group 4, immediately before `/app.js`:

| Module                              | Owns                                                                                                                                                                                                                                                                                                        | Receives from the shell                                                                                                                                                                                                                     | Gives back                                                                                                                         |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `model-settings.js`                 | Settings > General (the organization's model and the person's own, with its setup), the model preferences and session keys, and what every request says of its model                                                                                                                                        | `$`, `state`, `profile`, `desktop`, `request`, `toast`, `preferencesStorage`, `updateRunControls`, `showSettingsSection`                                                                                                                    | `runSettings`, `displayModel`, `cannotStart`, `cachePreferences`, `showModelSettings`, `wireModelSettings` and the other names app.js lists |
| `workbench-integration-settings.js` | The ServiceNow, Semgrep, Azure DevOps and GitHub App forms of the Integrations connect sub-card, and their `threatlint:integration-status` and `threatlint:integration-connected` events                                                                                                                    | `$`, `state`, `request`, `toast`, `button`, `cachePreferences`                                                                                                                                                                              | the form loaders, `loadSavedServiceNow`, `servicenowReady`, `wireIntegrationSettings`                                              |
| `workbench-false-positives.js`      | Scanner tuning and the false-positive action dialog                                                                                                                                                                                                                                                         | `$`, `state`, `request`, `toast`, `repoName`, `servicenowReady`                                                                                                                                                                             | `tuneSourceScanner`, `openFalsePositiveActions`, `wireFalsePositiveActions`                                                        |
| `workbench-reports.js`              | The Findings page (findings across all reports, the Report library), the reader and its findings and handoffs, and the run view's list of this run's reports                                                                                                                                                | `$`, `state`, `profile`, `button`, `toast`, `request`, `agentById`, `showView`, `openSession`, `refreshSessions`, `setAttachment`, `choosePipeline`, `publishContext`, `FINDINGS_REVIEWER`, `tuneSourceScanner`, `openFalsePositiveActions` | `refreshReports`, `refreshLibrary`, `openReportUrl`, `openRequestedReport`, `showFindings`, `wireReportReader`, `renderRunResults` |
| `workbench-review-sets.js`          | Finding triage's review sets: the list and its rows (ServiceNow, DefectDojo, SonarQube and report sets), the selection and the pane, each ServiceNow set's run view (`fpreview-run.js`) and each DefectDojo or SonarQube set's (`scanner-run.js`) with their stored logs, the nav count and the status line | `$`, `state`, `profile`, `request`, `toast`, `showView`                                                                                                                                                                                     | `beginReviewSet`, `handleReviewSetEvent`, `restoreReviewSets`, `wireReviewSets`                                                    |
| `workbench-custom-workflows.js`     | The custom-workflow builder card and dialog, and the saved workflows' cards (profile storage key `threatlint.custom-workflows.v1`; delete is soft)                                                                                                                                                          | `$`, `state`, `button`, `toast`, `preferencesStorage`, `choosePipeline`, `setTargets`, `renderPresets`, `MAX_TARGETS`                                                                                                                       | `customWorkflowCards`, `wireCustomWorkflows`                                                                                       |

- A module is one IIFE in app.js's own shape:
  `(createX => { window.ThreatlintWorkbenchX = Object.freeze({ createX }); })(function createX(env, shell) { ... })`.
  The factory binds the kernel from `env.window.ThreatlintKernel`, takes
  page capabilities from `env` and everything else from `shell`, holds no
  state of its own and never writes to `window`. The exceptions to the
  state rule are `workbench-review-sets.js`, whose sets, rows and selection
  live in its closure because no other code reads them, and `model-settings.js`,
  which keeps the organization's model and the open setup the same way. app.js creates each
  module once, after its last constant, listing the shell names in the call.
- The only global a module names is `window`, once, for its registration,
  plus `CustomEvent`, `URL` and `Blob`. The ESLint override for
  `web/public/workbench-*.js` and `model-settings.js` turns every other browser global off, so
  `no-undef` proves each dependency list, and
  `web/tests/ui-workbench-architecture.test.cjs` checks the shape, the
  namespace, the free names and the load order.
- boot() looks up `ui-kernel.js` and every entry of app.js's `MODULES`
  (namespace, factory, file) before it creates anything. If one did not load,
  or a module's namespace lacks its factory, boot stops with one visible
  failure ("Workbench could not initialize: <file> did not load") and one
  console error with the same sentence, before anything is requested. For a
  missing shell module that is the page's only error. For a missing kernel it
  is only the shell's: `fpreview-run.js`, `scanner-run.js` and the feature
  scripts that read the kernel as they load throw their own errors too. A new
  module needs its `MODULES` entry:
  `web/tests/ui-workbench-architecture.test.cjs` compares that list with the
  modules index.html loads, in both directions.
- The fake-DOM suites load the shell through
  `web/tests/helpers/shell-loader.cjs`, in index.html's order;
  `web/tests/ui-workbench-modules.test.cjs` specifies each factory on its
  own, and `web/tests/ui-workbench-seam.test.cjs` the seam.
- Code moves between app.js and a module verbatim, by declaration name, and
  keeps its indentation; prove it by comparing syntax trees with
  `compareSources` from `web/scripts/format-proof.cjs`, and run the
  rendering proof (its local-findings pages draw the report library, the
  reader, the false-positive dialog and the triage checklist).

## Polling and paging

`web/public/poller-pager.js` loads in group 3, after the kernel, and
exposes one frozen namespace, `window.ThreatlintPollerPager`, with two
factories that order requests and touch nothing else (no DOM, `fetch`,
events or storage); each caller keeps its requests, rendering, intervals
and messages.

- `createPoller({ request, onResult, onError, onSettle })` sends one
  request at a time and schedules the next only after an answer:
  `onResult` and `onError` return the delay before the next request, or
  `null` to stop, and an answer that arrives after `stop()` or another
  `start()` reaches no callback.
- `createPager()` lets the latest list load win: `load(append, fetchPage)`
  resolves `{ page, payload }`, or `{ stale: true }` once a later load,
  `invalidate()` or `reset()` has superseded it, and the page moves only
  when the caller `commit`s one.
- Its users are `runtime-scan.js` (the scan), `sources-page.js`
  (repositories and branches), `scan-import.js` (the followed job) and
  `two-shell.js` (repositories and the scan job). Follow a job or page a
  list through it, not through a private `setTimeout` loop.
- A test loads it with `loadWithKernel('poller-pager.js', context)` before
  the scripts that read it (`loadOperations` expects it already loaded).
  `web/tests/poller-pager.test.cjs` specifies both factories.

## The Management page and its parts

index.html loads eight parts just before `/management.js`:
`management-access.js` (the role and the page gating),
`management-members.js` (the members and invitations of both apps, with one
small adapter each for the web app and the open organization of a team library),
`management-organization.js` (what the Integrations page adds while an
organization is open: who changed what, a connection's history),
`management-github-access.js` (the GitHub organization that the open
organization is connected to, on Roles & access),
`management-models.js` (the organization's model: its line, tag and button, and
the model part of the connection dialog),
`management-connections.js` (the saved connections and the connection
dialog), `management-integrations.js` (the grouped Integrations rows, the
connect sub-card and the Secret source controls), `management-tickets.js`
(the ticket and import dialogs) and `management-pull-requests.js` (Open pull
request on Issue inbox AVITs and its selection bar). Each assigns one factory
on `window.ThreatlintManagement` (`createAccessPanel`,
`createMembersPanel`, `createOrganizationPanel`,
`createGithubAccessPanel`, `createModelPanel`, `createConnections`,
`createIntegrations`, `createTicketDialogs`, `createPullRequests`) and names
no browser global but
`window` (the ESLint override for `web/public/management-*.js`):
`management.js` passes it, by name, every page global and helper it uses.

- `management.js` registers `createManagement(env, parts)`. Its page entry
  reads and freezes `window.ThreatlintManagement` before its first await,
  so no later script can change the parts, and creates the page once,
  after the profile is ready. Without a name in its list of required parts,
  or when a factory throws while the page is built, it creates and sends
  nothing: one console error says why, and the Management view shows
  "Management did not start: reload the page to try again." in place of its
  content.
- `env` holds `document`, `window`, `location`, `confirm`, `FormData`,
  `CustomEvent`, `setTimeout` and `clearTimeout`, and the kernel's `el` (as
  `node`) and `checkedHttpsUrl`, which the page entry binds. `fetch` stays
  global: requests go through `profile?.fetch || fetch`, with the profile
  read once after it is ready (listed in `CAPTURED_TRANSPORTS` in
  `web/tests/ui-kernel-architecture.test.cjs`).
- A new part takes four changes: its file, its tag before `/management.js`
  in index.html (the script order is pinned in
  `web/tests/ui-markup-styles-invariants.test.cjs`), its factory's name in
  the page entry's list of required parts, and its `parts.createX({ ... })`
  call in `createManagement`. `web/tests/management-factories.test.cjs`
  specifies the factories and the page entry, and compares the required
  names with the factories of the parts index.html loads.
- Tests load the page with `loadManagementPage` from
  `web/tests/helpers/management.cjs`, which runs only the scripts index.html
  tags, so a test cannot pass on a file the page would not load.

## Add a view

A view is a `section` of index.html that the sidebar, or a control with
`data-go-view`, shows through app.js's `showView`.

1. Markup: a `<section class="view" id="view-<name>" aria-labelledby="...">`
   with `hidden` in the main area (only `view-workbench` starts shown), and,
   when the sidebar opens it, a
   `<button class="nav-item" data-view="<name>" aria-controls="view-<name>">`
   whose icon is a `<span class="nav-icon" aria-hidden="true">`. Re-read
   index.html just before you edit it and change only your own lines.
2. The shell: an entry for `<name>` in the `titles` map of `showView` in
   app.js (the top bar's title). `showView` dispatches
   `threatlint:view` with `{ view: name }` on each showing.
3. Script: a feature script goes in group 5 of index.html, after the shell
   and the helpers it uses, as a classic deferred script with no inline
   code; it binds the kernel first and renders when `threatlint:view`
   names its view. A new file is also shipped by the desktop build and the
   web image (`public/**/*` in `web/package.json`) and must appear in the
   script-order pin of `web/tests/ui-markup-styles-invariants.test.cjs`.
4. Events: every `threatlint:*` event it dispatches or listens to is an
   entry in `web/tests/ui-events.json` (see Workbench front-end events).
5. Tests: `web/tests/ui-markup-styles-invariants.test.cjs` fails until the
   titles map matches the sections, every `data-view` and `data-go-view`
   target has a section, each nav icon is `aria-hidden` and each nav button
   controls its view. Specify the script's behaviour in a fake-DOM suite
   with `web/tests/helpers/dom.cjs`.
6. The proof page: the rendering proof renders every `view-<name>` section
   index.html declares (`viewsOf` in
   `web/tests/helpers/render-proof/pages.cjs`); give the requests the view
   makes at load a frozen answer in `fixtures.cjs` beside it, and run
   `render:proof --allow-assets "+/<script>.js"` (see below).

## Prove a front-end change

`web/public` has two proofs. Neither starts the Workbench, the gateway, the
desktop app or a browser smoke script, so run them freely. Never run those on
your machine to check a change: at page load they start the real Semgrep CLI.

- **Behaviour**: the fake-DOM suites (`web/tests/helpers/dom.cjs` and the
  `web/tests/ui-*-invariants.test.cjs` files) run in `npm --prefix web test`.
  They see what the scripts do, but no CSP, cascade, layout or pixels.
- **Rendering**: `npm --prefix web run render:proof -- --base <commit>` (or
  `--base-dir <folder>` holding an old `web/public`) renders both revisions in
  headless Chromium from routed static files and frozen fixtures. For each
  page and width it compares the scripts and stylesheets, the requests, the
  socket messages, the DOM after load, the visible text, the computed styles and
  boxes of a fixed list of elements, and a full-page screenshot. A second pass
  then lays out what the page hides (closed `details` and dialogs, `hidden`
  attributes and classes, anything else not displayed) and compares the DOM and
  the visible text again. In both passes whitespace counts only where the
  browser renders it. When `index.html` or `login.html` differ, it also
  compares the two files as trees: the same elements, attributes, text and
  comments, with whitespace allowed to differ only at a block boundary, never
  in an inline run or inside `option`, `output`, `pre`, `textarea` or `title`.
  It lists every element holding whitespace that had no box even in the second
  pass. It reports every difference of a section and page (the first 20, and
  how many more), and the tree comparison pairs children, so an added comment
  or element is one difference and the rest of its parent is still compared.
  It also fails, naming the page, when the head shows an uncaught error in the
  page, a script or stylesheet that did not load, a console error, any CSP
  violation, any request that leaves the page's origin, an element that runs or
  embeds content (script, frame, object, embed) the page's own HTML does not
  declare, an `on*` handler or `javascript:` URL, a URL on fixture markup that
  is neither https nor an in-page fragment, a class, an id or name not prefixed
  `user-content-`, or a `hidden`, `popover`, `open` (but on a `details`),
  `color`, `bgcolor`, `size`, `height`, `width` or `border` attribute left on a
  fixture row or on any element inside it (the fixtures mark each row with the
  id `proof-row-<row>`, which the sanitiser renames
  `user-content-proof-row-<row>`, and the proof finds the rows by that id), a
  `details` there without `open`, any element of a `tag-*` row (a forbidden
  element), a `small`, `ruby`, `rt` or `big` element on or inside a row, a
  `sup` or `sub` inside another that is not at its parent's baseline or an
  outermost one that is not raised or lowered, text in a `size-*` row whose
  element computes a font size under 8px, an element of a row more than 32
  levels below its `.markdown` article (the kernel's nesting limit; the
  `depth-*` rows nest 60 `div` and 40 `blockquote` elements, and 31 `details`
  elements that with their row reach the limit exactly and stay whole; no row
  nests deeper than 61, so the self-test still finishes when a mutation removes
  the limit), a `depth-*` row whose text lost the sentence its `title` repeats,
  a `bidi-*`, `direction-*` or `honest-rtl-*` row whose text or a `title`
  in it still holds a bidi control character or another character the kernel
  marks (the rows write them as a reference, raw, in a code span and in a
  title), one such row or a `residue-*` row drawn in another order than
  `DRAWN_ORDER` in `fixtures.cjs` records, or, when not recorded,
  one whose characters outside right-to-left words (Latin letters, ASCII
  digits, neutrals, a marker) are drawn from left to right in another order
  than written, or that holds a right-to-left word at all (`capture.drawnOrder`
  locates every character with a one-character `Range`; in the right-to-left
  blocks only letters and digits (`\p{L}`, `\p{N}`) make a word, each run of
  them in one text node one word, so joined Arabic letters never decide the
  order; every other character of those blocks, punctuation, a format
  character or a combining mark, counts in neither order, since whether a
  font draws it differs between platforms. Comparing only that is meant to
  give the same verdict on Linux as on Windows, a design goal not yet checked
  on the CI's ubuntu runner. It reads them at 1280 px and wider, where every
  row fits its line, since where a line breaks depends on the fonts), any
  element or attribute
  left in a `sweep-*` row that the kernel's
  lists (as `KERNEL_SANITIZE_CONFIG` writes them out) do not name (the rows
  hold every tag and attribute DOMPurify knows, plus `aria-*`, `data-*`, event
  handlers and `style`, so the allow-list is proven against the real
  DOMPurify), a payload that ran, or an animation still running. The baseline
  is never guessed: without `--base` or `--base-dir`, or when git cannot read
  the commit (a shallow CI checkout), it stops with exit 2. `--list` prints its
  48 pages, `--widths all` uses one width per stylesheet breakpoint band, and
  `--out <folder>` keeps the report and the screenshots that differ.
  `--head <commit>` reads the head from git exactly as `--base` is read, so `--base <parent> --head <commit>` proves a commit against its parent, whatever uncommitted work the checkout holds.
- `npm --prefix web run render:check` needs no baseline: it runs the proof's
  self-test, then renders every page twice (without the second pass). Because
  it compares the head with itself, a failure the same on both sides is caught
  only by the checks above (a page error, a missing script, a console error);
  the self-test proves each of them. The CI
  smoke job runs it. CI never runs `render:proof` against a base, because an
  intended change to a page would fail it.

Which proof a change needs:

| Change                                                              | Proof                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| JavaScript reformatted                                              | `npm --prefix web run format:proof`                                                                                                                                                                                                                                                                                                                                                                                                        |
| CSS or HTML reformatted, or Prettier upgraded                       | `render:proof --base <commit>` must report `SAME`, and the commit names any element not laid out; for a stylesheet, also the static half below (the same rules as the base)                                                                                                                                                                                                                                                                |
| A script split or moved                                             | the fake-DOM suites, then `render:proof --allow-assets "+/new.js"` (in Git Bash, prefix the command with `MSYS_NO_PATHCONV=1`, or the `+/path` value is rewritten to a Windows path and refused)                                                                                                                                                                                                                                           |
| A stylesheet rule removed, or a value replaced by a custom property | both halves: the static half below (no producer for a removed selector, or the tokens expanding back to the base), and `render:proof --base <commit>` reporting `SAME`, for a token with some page rendering each changed rule's state; a custom property added to or dropped from the sheets is named with `--allow-custom-properties "+--new,---old"`, because custom properties inherit and so appear in every element's computed style |
| A `[behaviour]` commit                                              | quote the differences `render:proof` reports (every one, up to 20 per section and page)                                                                                                                                                                                                                                                                                                                                                    |

`render:proof` alone proves only the states it renders. It compares the
computed styles of its listed elements on its pages, so a rule whose only user
is a state no page reaches (a click, a live run event, a mode no fixture sets)
can be deleted or rewritten and the proof still reports `SAME`. A stylesheet
change therefore also has a static half, run with the CSS reader
(`web/tests/helpers/css-reader.cjs`) against the base revision's sheets
(`git show <commit>:web/public/<sheet>.css`) and covering every rule, rendered
or not. For `index.html` and `login.html` the proof's tree comparison of the
whole file is already that static half.

- **Reformat**: `parseCss` of each of the four sheets gives the base's rules in
  the same order, each with the same at-rule context, selector and
  declarations. The reader already reads Prettier's spacing, attribute quotes
  and leading zeros as the same.
- **Rule removed**: no producer. Search `index.html`, `login.html` and
  `web/public/*.js` for each class or id the removed selector names: class
  attributes and markup templates, `classList` calls, `className` strings, and
  helpers that build a class name from a prefix at run time (a
  `'tone-' + kind` would produce every `tone-*` class). The commit names each
  hit and says why it is not a producer. A selector pinned as public surface
  stays even when nothing uses it.
- **Value replaced by a custom property**: `expandTokens(newSheets, names)`,
  with `names` the tokens the commit adds, equals `expandTokens(baseSheets, [])`
  rule for rule apart from the new declarations on `:root` (and on
  `.login-page`, where `login.css` defines a token again: a rule under that
  scope takes its value, and a rule only partly under it throws). Only
  colours that are the same on purpose become one token.
- **Rendered state**: for a token, some page must render the state of each
  rule that changed: check `--list` and the styles entries in
  `web/tests/helpers/render-proof/pages.cjs`. (A selector nothing produces has
  no state to render: for a removal the producer search is the proof, and
  `render:proof` shows the rest of its rule and the rules around it
  unchanged.) When no page renders a token's rule, first add the
  state to the `local tone specimens` page (`TONE_SPECIMENS`, whose coverage
  scenario in `web/tests/render-proof.test.cjs` checks each rule holding a tone
  or inset colour is captured), in its own commit, or leave the rule alone and
  list it in the commit.

Adding a deferred script can reorder asynchronous work on the page, and the
proof reports that as a DOM difference. Headless Chromium sometimes rasters
the same page two ways. When a screenshot is the only difference, the proof
renders that page again, up to four times on each side. It is set aside as
raster noise, and listed, only when both sides once produced the identical
image.

What the rendering proof cannot see: the Electron preload's real IPC (it uses
an inert stand-in), the Auth0 redirect and silent sign-in, the gateway's worker
proxy, live events from a run, and any state that needs a click other than the
one skill detail it opens. One page, `local tone specimens`, adds the proof's own
markup for tone and surface states no fixture reaches (an error toast, run
stages, chips, management cards), so their computed styles are compared; it
proves what the stylesheets give those selectors, not that a script builds
them. `marked`, DOMPurify and the Auth0 SDK come from this
checkout for both revisions, so a dependency bump does not show.

For a state reached only by a click, the tree comparison checks whitespace at
block boundaries of the page as written. It does not see what a script inserts
later: inline content appended after whitespace at the edge of a container
renders that whitespace as a space. `web/tests/render-proof-script-inserts.test.cjs`
covers that case. It finds every insertion the page's scripts make into a static
element (`helpers/render-proof/script-inserts.cjs`, without a browser), lists each
container whose edge holds whitespace next to inline content where a script
inserts, says why each is safe, and fails on a new one until its reason is
recorded. It follows lookups by id, selector, `document.body` and `head`, but
not elements that reach a script as a parameter or an event target.

The child-process guard (`web/tests/helpers/no-child-process.cjs`) limits the
run to git while it reads a `--base` commit (`rev-parse`, `ls-tree`,
`cat-file`) and then to the browser executable, and the report lists every
process it started. Given an explicit browser path, Playwright starts nothing
else on Windows, macOS or Linux; its host check (`winldd`, `ldd`, `ldconfig`)
does not run. The guard never allows a tree kill: `taskkill` is refused and
named, because `/T` ends every process whose recorded parent id matches, and a
stale id can end an unrelated program. The proof closes the browser through
Playwright, and if that close has not finished within 15 seconds (on Windows a
failed graceful close waits for the refused tree kill forever), if the browser
process is still open afterwards, or when node exits, it calls `kill()` on
that exact child process, which ends that one
process through its handle. A browser ended that way is named in the report
and the run exits 1. `--budget` (default 600 seconds) is checked before each
render, and a watchdog ends the run 120 seconds past it whatever the page or
the browser is doing (a page script that loops forever, a browser that never
answers at start); Ctrl+C, SIGTERM and SIGHUP end it the same way. Either
ends the browser through its own handle, names the page it was on and exits

1. One `render:check` takes two to three minutes on a Windows
   laptop, and a `render:proof` at the default widths about six minutes; both
   start only `chrome-headless-shell`.

`index.html`, `login.html` and the stylesheets are shared files. Re-read the
file from disk immediately before you edit it, change only your own lines,
and commit at once.

## Validate workflow contracts and scheduling

The [execution contracts](../src/threatlint/data/agent-contracts.json) define each specialist's
inputs, outputs, boundaries, and `source`/`upstream` evidence mode. Keep them aligned with the
canonical agents, skill registry, prompt assembly, installed-client exports, and the agent UI.
A new specialist must not silently inherit an arbitrary scheduling dependency.

Read [Execution controls](architecture.md#execution-controls) before changing concurrency.
Test independent overlap, deterministic ancestor context, cycles and bad limits, failed
prerequisites, queued/active cancellation, bounded admission, and stable tool-call identity.
Use fake providers and temporary repositories so tests do not spend real quotas or mutate
external findings. Preserve serialized write-capable workflows unless their authorization and
idempotency contracts are explicitly redesigned.

For documentation/media changes, validate relative links and SVG XML, render each changed
figure, and inspect its pixels. Use the [current-UI capture procedure](media/README.md) for
screenshots. Passing DOM tests is not a successful browser capture.

## Two branches and their rules

[CONTRIBUTING.md](../CONTRIBUTING.md#branches) says how `dev` and `main` are used. GitHub enforces it:

| Rule | `main` | `dev` |
| --- | --- | --- |
| Change it only with a pull request, merged with a merge commit | Yes | Yes |
| Never rewrite or delete it | Yes | Yes |
| **Security gate** and **Semgrep source scan** pass | Yes | Yes |
| **Only dev merges into main** passes | Yes | No |
| The code owner in `.github/CODEOWNERS` approves, again after each new commit | Yes | No |

Nobody can go around these rules, administrators included. `scripts/protect_repository.py` sets them, and
running it again brings a repository up to date:

```bash
python3 scripts/protect_repository.py Threatlint/threatlint --check "Security gate" --check "Semgrep source scan"
```

- **A workflow opens the pull request into `main`**, because GitHub lets nobody approve a pull request
  of their own. For that, **Settings → Actions → General → Allow GitHub Actions to create and approve
  pull requests** is on, for the organization and for the repository. An approval by a workflow does
  not count, because it is not the code owner's. That holds only while `CODEOWNERS` on `main` is valid,
  so the script stops when it is not.
- GitHub shows **Approve workflows to run** on that pull request. The required checks have already run
  on the same commit when it reached `dev`, so this is optional.
- Dependabot proposes version updates for `dev`. It opens security updates for `main` only, where they
  cannot be merged: push the update to a branch and open a pull request into `dev`.
- GitHub sells rules for a whole organization with a paid plan only, so each repository gets its own. On
  the free plan, a private repository cannot have them.

- These checks run the workflow files of the change itself. Before you approve a pull request into
  `main`, read what it changes in `.github/` and in `scripts/protect_repository.py`.

## Get past the security gate

The **Security gate** check fails for a pull request into `main` or `dev` and for a push to them while a
critical, high or medium code scanning or Dependabot alert is open, while GitHub lists such an
advisory for a package, or while the gate cannot tell, and no desktop release is built then. The
**Semgrep source scan** check fails on any finding. The gate's summary counts the alerts and links
to each one. The run is public, so the rule and the place are only on GitHub's alert page, which
needs write access. Do not copy them into a pull request, an issue or a commit message while the
alert is open.

Fix the cause and push. For a vulnerable package, run `npm audit` in `web` and in `docs-site` and
update it. For an action, write its exact version next to the commit, as in `# v4.3.0`: the gate
looks it up in GitHub's advisory database. If the alert is wrong, ask the owner: only with the
owner's yes is it dismissed on GitHub, with the reason. A comment that silences the scanner is not a
fix. When the Anthropic key is set, Claude Code proposes a fix as a draft pull request, which is
public; read it like any other change, then approve its checks. An alert of GitHub's AI Scan can
stay open after a correct fix: start an AI Scan on `main`, or close it with the owner's yes.
[The security gate](github-actions.md#the-security-gate-of-the-threatlint-repository) says what is
not covered, how to turn the fixing on, and how to fix a sensitive finding privately.

The rules are in `.github/scripts/security_gate.py`, tested with made-up answers in
`tests/test_security_gate.py`; the workflow's own promises are in
`tests/test_ci_github_workflows_invariants.py`.

## Write docs that help someone act

Start with the reader's problem and desired outcome. Show one concrete next step,
what success looks like, and the limits that could change the decision.
Put long reference tables behind a focused guide, not before the first useful action.

Editorial influences: Simon Sinek's _Start With Why_ for purpose before features,
and Chip and Dan Heath's _Made to Stick_ for simple, concrete, credible, memorable
explanations. Use original examples and prose; neither book endorses this project.
Do not trade accuracy for a better-sounding promise.

## Media and Git LFS

The current [attributes file](../.gitattributes) normalizes line endings; it does
not enable LFS. Media is presently stored in ordinary Git.

Before adding many new binary recordings, choose normal Git, Git LFS, or external
release assets. [The LFS example](../.gitattributes.lfs-example) lists suggested
patterns; **merge** those patterns into `.gitattributes` rather than replacing
its existing rules. Contributors/builders need Git LFS and checked-out objects
if LFS is adopted. Review host quotas and archive behavior at that time.
Do not rewrite existing history or force-push as a routine documentation update.

To prepare the narrated demos for a human female narrator:

```bash
npm --prefix web run videos:scripts -- --output-dir /tmp/threatlint-narration
```

Follow the [recording and listening workflow](narration.md), then import the
approved WAV takes with `--narration-dir`. Rendering requires Playwright Chromium
and ffmpeg/ffprobe; there is no synthetic speech fallback. Use `--output-dir` for
a draft before replacing published media. Keep visuals fixture-based and free
of private data.

## Keep organization details out of commits

Use environment variables or `~/.threatlint/org.json` for organization-specific
settings. Enable the repository's hooks once per clone:

```bash
git config core.hooksPath .githooks
scripts/check-org-references.sh tree
```

The pre-commit/commit-message checks and organization-reference CI check are
additional safeguards, not permission to commit private reports or credentials.

**Before sharing a change:** run the focused tests, inspect the diff, update the
relevant guide, and state what validation actually ran.

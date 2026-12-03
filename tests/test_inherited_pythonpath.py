"""Feature: a program the command line starts gets no PYTHONPATH entry that names a working folder.

Python makes every PYTHONPATH entry absolute against the working folder of the process that reads
it, so an empty entry (a leading, doubled or trailing separator, as setx leaves them) or a relative
one such as "." names that folder. Many programs the command line starts are Python console
scripts (Semgrep, the AWS CLI v1, checkov, a user's own tool), and some run in another folder than
the command line's own: a reviewed repository (guard's git, the agent tools), a checkout in a
temporary folder. tls.tool_env cleans the value for the tools started through it; a start that
inherits os.environ or copies it does not go through tool_env.

Each scenario runs a fresh interpreter (sys.executable) in a folder of its own standing in for the
command line's working folder, imports the package, replaces subprocess.run with a recorder
(nothing real starts) and starts guard's git in a second folder standing in for a repository. It
reports the PYTHONPATH that start gives its child: its own env, or the inherited os.environ.
"""

import ast
import json
import ntpath
import os
import posixpath
import subprocess
import sys
import types
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

# Runs in the fresh interpreter: argv[1] is the repository folder.
_PROBE = """
import json, os, subprocess, sys
import threatlint.guard.cli as guard
starts = []
def record(argv, **options):
    env = options.get("env")
    starts.append({"program": argv[0], "cwd": options.get("cwd"),
                   "pythonpath": (os.environ if env is None else env).get("PYTHONPATH")})
    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
subprocess.run = record
guard._git(["status"], cwd=sys.argv[1])
print(json.dumps({"loaded": os.environ.get("PYTHONPATH"), "starts": starts}))
"""


def _command_line(tmp_path, pythonpath, *, cwd=None):
    """Runs the probe with PYTHONPATH set to pythonpath (removed when None); returns its report."""
    cli = cwd or tmp_path / "cli"
    repo = tmp_path / "repo"
    for folder in (cli, repo):
        folder.mkdir(exist_ok=True)
    env = {name: value for name, value in os.environ.items() if name.upper() != "PYTHONPATH"}
    if pythonpath is not None:
        env["PYTHONPATH"] = pythonpath
    result = subprocess.run(
        [sys.executable, "-c", _PROBE, str(repo)],
        cwd=cli,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.strip().splitlines()[-1])
    assert [start["program"] for start in report["starts"]] == ["git"]
    assert report["starts"][0]["cwd"] == str(repo)
    return report


def test_given_a_pythonpath_with_an_empty_entry_the_package_folder_and_dot_when_guard_starts_git_in_a_repository_then_the_child_gets_the_package_folder_only(
    tmp_path,
):
    report = _command_line(tmp_path, os.pathsep.join(["", str(SRC), "."]))
    assert report["loaded"] == str(SRC)
    assert report["starts"][0]["pythonpath"] == str(SRC)


def test_given_a_relative_entry_other_than_the_working_folder_when_guard_starts_git_in_a_repository_then_the_child_gets_it_absolute_against_the_command_line_folder(
    tmp_path,
):
    report = _command_line(tmp_path, os.pathsep.join([str(SRC), "lib"]))
    expected = os.pathsep.join([str(SRC), str(tmp_path / "cli" / "lib")])
    assert report["starts"][0]["pythonpath"] == expected


def test_given_a_checkout_run_with_the_relative_pythonpath_src_when_a_child_imports_threatlint_from_another_folder_then_it_comes_from_the_checkout(
    tmp_path,
):
    report = _command_line(tmp_path, "src", cwd=SRC.parent)
    assert report["starts"][0]["pythonpath"] == str(SRC)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    result = subprocess.run(
        [sys.executable, "-c", "import threatlint; print(threatlint.__file__)"],
        cwd=elsewhere,
        env={**os.environ, "PYTHONPATH": report["starts"][0]["pythonpath"]},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.strip()).resolve() == (SRC / "threatlint" / "__init__.py").resolve()


def _function_tree(path: Path, name: str) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(found) == 1, f"{name} in {path}"
    return ast.dump(found[0], include_attributes=False)


def test_given_the_kernel_copy_of_child_pythonpath_when_its_syntax_tree_is_compared_with_tls_then_they_are_identical():
    # Kernel leaves cannot import each other (tests/test_architecture.py), so the rule has two copies.
    assert _function_tree(SRC / "threatlint" / "kernel" / "python_path.py", "child_pythonpath") == (
        _function_tree(SRC / "threatlint" / "tls.py", "child_pythonpath")
    )


def test_given_the_kernel_module_when_its_imports_are_read_then_it_imports_only_os():
    tree = ast.parse((SRC / "threatlint" / "kernel" / "python_path.py").read_text(encoding="utf-8"))
    imported = sorted(
        alias.name if isinstance(node, ast.Import) else node.module or ""
        for node in tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    )
    # Not even __future__: it is a module of its own, about 1 ms at the package's first import.
    assert imported == ["os"]


def _both_copies():
    from threatlint import tls
    from threatlint.kernel import python_path

    return (python_path, tls)


def _fake_os(flavour, cwd, isabs=None):
    """An os module of the given flavour ("nt" or "posix") working in cwd, so the rule's decisions on
    each system can be read on any system; abspath joins onto cwd as the real one does."""
    module = ntpath if flavour == "nt" else posixpath
    path = types.SimpleNamespace(
        isabs=isabs or module.isabs,
        splitdrive=module.splitdrive,
        normcase=module.normcase,
        abspath=lambda entry: module.normpath(module.join(cwd, entry)),
    )
    return types.SimpleNamespace(
        name=flavour, pathsep=module.pathsep, getcwd=lambda: cwd, path=path
    )


def _rule_on(monkeypatch, fake, value):
    """The value each copy of the rule gives with fake as its os module."""
    results = []
    for module in _both_copies():
        with monkeypatch.context() as patch:
            patch.setattr(module, "os", fake)
            results.append(module.child_pythonpath(value))
    return results


# macOS and Linux: entry, then what the rule gives with the command line working in /cli.
_POSIX_ROWS = (
    ("", ""),
    (".", ""),
    ("src", "/cli/src"),
    ("../lib", "/lib"),
    ("/opt/py", "/opt/py"),
    ("//srv/py", "//srv/py"),
    ("/cli", "/cli"),
    ("\\py", "/cli/\\py"),
)


def test_given_each_posix_entry_when_both_copies_of_the_rule_apply_then_they_give_the_pinned_value(
    monkeypatch,
):
    fake = _fake_os("posix", "/cli")
    for entry, expected in _POSIX_ROWS:
        assert _rule_on(monkeypatch, fake, entry) == [expected, expected], entry


# Windows, with the command line working in R:\cli: entries whose reading every Python agrees on.
_NT_ROWS = (
    ("", ""),
    (".", ""),
    ("src", "R:\\cli\\src"),
    ("C:\\py", "C:\\py"),
    ("C:/py", "C:/py"),
    ("\\\\srv\\py", "\\\\srv\\py"),
    ("//srv/py", "//srv/py"),
    ("R:lib", "R:\\cli\\lib"),
)


def test_given_each_windows_entry_when_both_copies_of_the_rule_apply_then_they_give_the_pinned_value(
    monkeypatch,
):
    fake = _fake_os("nt", "R:\\cli")
    for entry, expected in _NT_ROWS:
        assert _rule_on(monkeypatch, fake, entry) == [expected, expected], entry


def _isabs_before_3_13(entry):
    """ntpath.isabs as Python 3.12 has it: a rooted entry without a drive counts as absolute."""
    head = entry[:3].replace("/", "\\")
    return head.startswith("\\") or head[1:3] == ":\\"


# Windows, rooted entries without a drive: entry, the command line's folder, what the rule gives.
# Python reads such an entry against the drive of the reading process's working folder, so the
# rule treats it as relative: absolute on the command line's own drive (where the command line
# itself read it), or left out when that names the command line's own folder.
_NT_ROOTED_ROWS = (
    ("\\py", "R:\\cli", "R:\\py"),
    ("/py", "R:\\cli", "R:\\py"),
    ("\\", "R:\\cli", "R:\\"),
    ("\\cli", "R:\\cli", ""),
    ("\\", "R:\\", ""),
    ("/", "R:\\", ""),
    (";".join(["\\py", "C:\\py", "", "R:lib"]), "R:\\cli", "R:\\py;C:\\py;R:\\cli\\lib"),
)


@pytest.mark.parametrize("isabs", [ntpath.isabs, _isabs_before_3_13], ids=["this", "3.12"])
def test_given_a_windows_entry_rooted_without_a_drive_when_both_copies_of_the_rule_apply_then_it_is_made_absolute_on_the_command_line_drive_or_left_out(
    monkeypatch, isabs
):
    for entry, cwd, expected in _NT_ROOTED_ROWS:
        fake = _fake_os("nt", cwd, isabs)
        assert _rule_on(monkeypatch, fake, entry) == [expected, expected], (entry, cwd)


def _fake_os_without_folder(flavour):
    """An os module of the given flavour whose working folder cannot be read (it was deleted):
    getcwd raises, and so does abspath of a relative entry, as posixpath.abspath does. It counts
    the getcwd calls."""
    module = ntpath if flavour == "nt" else posixpath
    calls = []

    def getcwd():
        calls.append("getcwd")
        raise FileNotFoundError(2, "No such file or directory")

    def abspath(entry):
        if module.isabs(entry) and (flavour != "nt" or module.splitdrive(entry)[0]):
            return module.normpath(entry)
        return module.normpath(module.join(getcwd(), entry))

    path = types.SimpleNamespace(
        isabs=module.isabs, splitdrive=module.splitdrive, normcase=module.normcase, abspath=abspath
    )
    fake = types.SimpleNamespace(name=flavour, pathsep=module.pathsep, getcwd=getcwd, path=path)
    return fake, calls


# flavour, PYTHONPATH, what each copy gives, and whether the working folder is read at all: only
# when a relative entry (a rooted one without a drive counts on Windows) is met.
_NO_FOLDER_ROWS = (
    ("posix", "/opt/py:/srv/py", "/opt/py:/srv/py", False),
    ("posix", "/opt/py::/srv/py:", "/opt/py:/srv/py", False),
    ("posix", "/opt/py:src::.:../lib:/srv/py", "/opt/py:/srv/py", True),
    ("posix", "src", "", True),
    ("nt", "C:\\py;\\\\srv\\py", "C:\\py;\\\\srv\\py", False),
    ("nt", "C:\\py;src;;\\py;R:lib;\\\\srv\\py", "C:\\py;\\\\srv\\py", True),
)


@pytest.mark.parametrize(("flavour", "value", "expected", "reads_folder"), _NO_FOLDER_ROWS)
def test_given_a_working_folder_that_cannot_be_read_when_both_copies_of_the_rule_apply_then_the_relative_entries_are_left_out_and_the_absolute_ones_kept(
    monkeypatch, flavour, value, expected, reads_folder
):
    fake, calls = _fake_os_without_folder(flavour)
    assert _rule_on(monkeypatch, fake, value) == [expected, expected]
    assert bool(calls) == reads_folder


def test_given_pythonpath_set_and_a_working_folder_that_cannot_be_read_when_threatlint_is_imported_then_the_import_succeeds_with_the_absolute_entries_kept(
    tmp_path,
):
    # A fresh interpreter whose os.getcwd raises, as it does once the folder was deleted (Linux and
    # macOS; Windows cannot delete a folder in use), imports the package with a PYTHONPATH that
    # holds an absolute, a relative and an empty entry.
    probe = (
        "import json, os\n"
        "def gone():\n"
        "    raise FileNotFoundError(2, 'No such file or directory')\n"
        "os.getcwd = gone\n"
        "import threatlint\n"
        "print(json.dumps(os.environ['PYTHONPATH']))\n"
    )
    env = {name: value for name, value in os.environ.items() if name.upper() != "PYTHONPATH"}
    env["PYTHONPATH"] = os.pathsep.join([str(SRC), "lib", ""])
    result = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.strip().splitlines()[-1]) == str(SRC)


@pytest.mark.skipif(os.name != "nt", reason="Windows only: a rooted entry needs a drive there")
def test_given_windows_and_a_rooted_entry_when_tool_env_cleans_pythonpath_then_the_child_gets_it_on_this_process_drive():
    drive = os.path.splitdrive(os.getcwd())[0]
    entry = "\\made-up-threatlint-python-folder"
    for module in _both_copies():
        assert module.child_pythonpath(entry) == drive + entry


def test_given_a_pythonpath_of_absolute_folders_only_when_guard_starts_git_in_a_repository_then_the_child_gets_it_unchanged(
    tmp_path,
):
    value = os.pathsep.join([str(SRC), str(tmp_path / "made-up-python-folder")])
    report = _command_line(tmp_path, value)
    assert report["loaded"] == value
    assert report["starts"][0]["pythonpath"] == value


ROOT = SRC.parent
# The closed list of Python sources that use the PYTHONPATH key, each with its reason. The rule stands
# in the package __init__, which every module of the package imports first, so a start site needs
# nothing of its own; what could undo it is code that sets the variable later or gives a child a value
# of its own. A source that uses the key and is not listed fails here until it is reviewed.
# It sees the key as a string, as bytes (os.environb[b"PYTHONPATH"], which macOS and Linux have) and
# as a keyword (dict(os.environ, PYTHONPATH=x), env.update(PYTHONPATH=x)).
# In the listed package sources the key may stand only in three forms ("PYTHONPATH" in env, a read
# env["PYTHONPATH"], and env["PYTHONPATH"] = child_pythonpath(...)); any other use fails, and so
# does the bytes key in any form (child_pythonpath takes and gives a str). The callee is read by
# name, so in those sources the rule's names may be bound only by an import of the rule from
# threatlint.tls or threatlint.kernel.python_path, or by a module-level def identical to the kernel
# copy; any other binding of the name fails.
# What this static read cannot see: an environment read from a file or a caller's argument that
# carries a PYTHONPATH key, a computed key ("PYTHON" + "PATH"), keywords spread from a mapping
# (**options), os.putenv, a name changed from outside the module (builtins, setattr on the
# module), and a child a third-party package starts.
# The standalone scripts (.github/scripts, src/threatlint/data/scripts, scripts) import the package
# only inside their functions, so a child they start before that import inherits the value as it is:
# in CI the workflows set an absolute PYTHONPATH, and scripts/bench.py and scripts/format_proof.py are
# developer tools whose children run in the script's own working folder.
USES_PYTHONPATH = {
    "src/threatlint/__init__.py": "the rule: rewrites os.environ at the package's first import",
    "src/threatlint/tls.py": "tool_env applies the same rule to its copy",
    "src/threatlint/agent_batch.py": "the batch child applies the same rule to its copy",
    "scripts/bench.py": "developer benchmark: the checkout's absolute src first for its children",
}
SCANNED = ("src/threatlint", ".github/scripts", "scripts", ".claude/scripts", "ci")


def _python_sources():
    for folder in SCANNED:
        base = ROOT / folder
        if base.is_dir():
            yield from sorted(base.rglob("*.py"))


def _is_key(node, *, text=True):
    """Whether node is the PYTHONPATH key as bytes, or (when text) as a string."""
    if not isinstance(node, ast.Constant):
        return False
    if isinstance(node.value, bytes):
        return node.value == b"PYTHONPATH"
    return text and node.value == "PYTHONPATH"


def _uses_key(tree):
    # The key as a string ("PYTHONPATH" in env, env["PYTHONPATH"], {"PYTHONPATH": ...}), as bytes
    # (os.environb[b"PYTHONPATH"]) or as a keyword (dict(os.environ, PYTHONPATH=x),
    # os.environ.update(PYTHONPATH=x)).
    return any(
        _is_key(node) or (isinstance(node, ast.keyword) and node.arg == "PYTHONPATH")
        for node in ast.walk(tree)
    )


_RULE_NAMES = frozenset({"child_pythonpath", "_child_pythonpath"})
# The modules the package may import the rule from, as (module, level) of a from-import.
_RULE_MODULES = frozenset(
    {
        ("threatlint.tls", 0),
        ("tls", 1),
        ("threatlint.kernel.python_path", 0),
        ("kernel.python_path", 1),
    }
)


def _rule_bindings(tree, parents):
    """(names bound to the rule, lines that bind a rule name otherwise). A rule name is bound to
    the rule by a from-import of child_pythonpath from one of _RULE_MODULES, or by a module-level
    def whose syntax tree is the kernel copy's; any other binding of the name (an assignment, a
    def or class, an argument, an import from elsewhere, global, del, except or match) is wrong."""
    kernel = _function_tree(SRC / "threatlint" / "kernel" / "python_path.py", "child_pythonpath")
    bound, wrong = set(), []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                name = alias.asname or alias.name
                if name not in _RULE_NAMES:
                    continue
                if alias.name == "child_pythonpath" and (node.module, node.level) in _RULE_MODULES:
                    bound.add(name)
                else:
                    wrong.append(node.lineno)
        elif isinstance(node, ast.Import):
            if any((alias.asname or alias.name) in _RULE_NAMES for alias in node.names):
                wrong.append(node.lineno)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name not in _RULE_NAMES:
                continue
            if (
                isinstance(parents.get(node), ast.Module)
                and ast.dump(node, include_attributes=False) == kernel
            ):
                bound.add(node.name)
            else:
                wrong.append(node.lineno)
        elif _names_rule_otherwise(node):
            wrong.append(node.lineno)
    return bound, wrong


def _names_rule_otherwise(node):
    """Whether node binds a rule name other than by a def, a class or an import."""
    if isinstance(node, ast.Name):
        return not isinstance(node.ctx, ast.Load) and node.id in _RULE_NAMES
    if isinstance(node, ast.arg):
        return node.arg in _RULE_NAMES
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return bool(_RULE_NAMES & set(node.names))
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return node.name in _RULE_NAMES
    if isinstance(node, ast.MatchMapping):
        return node.rest in _RULE_NAMES
    return False


def _is_rule(value, rule_names):
    callee = getattr(value, "func", None)
    return isinstance(value, ast.Call) and getattr(callee, "id", None) in rule_names


def _allowed_key_use(constant, parents, rule_names):
    """True when the "PYTHONPATH" string stands in one of the three allowed forms: the left side of
    an 'in' test ("PYTHONPATH" in env), a read (env["PYTHONPATH"]), or the target of a plain
    assignment whose value is the rule applied (env["PYTHONPATH"] = child_pythonpath(...)), the
    callee being a name bound to the rule (_rule_bindings)."""
    parent = parents.get(constant)
    if isinstance(parent, ast.Compare):
        return parent.left is constant and [type(op) for op in parent.ops] == [ast.In]
    if not isinstance(parent, ast.Subscript) or parent.slice is not constant:
        return False
    if isinstance(parent.ctx, ast.Load):
        return True
    statement = parents.get(parent)
    return (
        isinstance(parent.ctx, ast.Store)
        and isinstance(statement, ast.Assign)
        and any(target is parent for target in statement.targets)
        and _is_rule(statement.value, rule_names)
    )


def _wrong_pythonpath_uses(source):
    """Lines that use the key in any form but the three allowed ones: a PYTHONPATH= keyword, a
    dict literal, setdefault, update, __setitem__, an augmented, annotated or unpacking
    assignment, a value other than the rule, the key bound to a name, the bytes key, each fails;
    and lines that bind the rule's name to anything but the rule."""
    tree = ast.parse(source)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    rule_names, wrong = _rule_bindings(tree, parents)
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "PYTHONPATH":
            wrong.append(node.value.lineno)
        elif _is_key(node, text=False) or (
            _is_key(node) and not _allowed_key_use(node, parents, rule_names)
        ):
            wrong.append(node.lineno)
    return sorted(wrong)


def test_given_every_python_source_when_its_syntax_tree_is_read_then_only_the_listed_ones_use_the_pythonpath_key():
    using = sorted(
        path.relative_to(ROOT).as_posix()
        for path in _python_sources()
        if _uses_key(ast.parse(path.read_text(encoding="utf-8")))
    )
    assert using == sorted(USES_PYTHONPATH)


# Sources a new start site could be written as, each on its first line; each must be seen by the
# closed list and, inside the package, fail: the package check is an allow-list of three forms.
_OTHER_FORMS = (
    "env = dict(os.environ, PYTHONPATH=value)\n",
    "os.environ.update(PYTHONPATH=value)\n",
    "subprocess.run(argv, env=dict(os.environ, PYTHONPATH=os.environ.get('X', '')))\n",
    "env = {**os.environ, 'PYTHONPATH': value}\n",
    "env['PYTHONPATH'] = value\n",
    "env['PYTHONPATH'] += os.pathsep + '.'\n",
    "env.setdefault('PYTHONPATH', value)\n",
    "env.update([('PYTHONPATH', value)])\n",
    "env.__setitem__('PYTHONPATH', value)\n",
    "env['PYTHONPATH']: str = value\n",
    "env['PYTHONPATH'], other = value, 1\n",
    "env['PYTHONPATH'] = child_pythonpath(value) + os.pathsep + '.'\n",
    "KEY = 'PYTHONPATH'\n",
    "os.environ.get('PYTHONPATH')\n",
    # Even with the rule as the value: only a subscript assignment may give the key a value.
    "env = dict(os.environ, PYTHONPATH=child_pythonpath(value))\n",
    "env = {**os.environ, 'PYTHONPATH': child_pythonpath(value)}\n",
    "env.setdefault('PYTHONPATH', child_pythonpath(value))\n",
    # The bytes key, which os.environb takes on macOS and Linux, in any form.
    "os.environb[b'PYTHONPATH'] = b'.'\n",
    "env = {**os.environb, b'PYTHONPATH': b':'}\n",
    "from .tls import child_pythonpath; os.environb[b'PYTHONPATH'] = child_pythonpath(value)\n",
)


def test_given_a_new_source_that_uses_pythonpath_in_any_form_when_its_syntax_tree_is_read_then_the_closed_list_sees_it():
    for source in _OTHER_FORMS:
        assert _uses_key(ast.parse(source)), source


def test_given_a_pythonpath_use_outside_the_three_allowed_forms_when_the_package_check_reads_it_then_it_fails():
    for source in _OTHER_FORMS:
        assert _wrong_pythonpath_uses(source) == [1], source


def test_given_only_the_three_allowed_forms_when_the_package_check_reads_them_then_it_passes():
    for source in (
        "from threatlint.tls import child_pythonpath\n"
        "if 'PYTHONPATH' in env:\n    env['PYTHONPATH'] = child_pythonpath(env['PYTHONPATH'])\n",
        "from threatlint.kernel.python_path import child_pythonpath as _child_pythonpath\n"
        "if 'PYTHONPATH' in os.environ:\n"
        "    os.environ['PYTHONPATH'] = _child_pythonpath(os.environ['PYTHONPATH'])\n",
        "seen = env['PYTHONPATH']\n",
        # agent_batch's form, and one assignment that gives two environments the rule's value.
        "from .tls import child_pythonpath as _child_pythonpath\n"
        "if 'PYTHONPATH' in environment:\n"
        "    environment['PYTHONPATH'] = _child_pythonpath(environment['PYTHONPATH'])\n",
        "from threatlint.tls import child_pythonpath\n"
        "env['PYTHONPATH'] = other['PYTHONPATH'] = child_pythonpath(value)\n",
    ):
        assert _wrong_pythonpath_uses(source) == [], source


def test_given_the_rule_defined_as_the_kernel_copy_when_the_package_check_reads_it_then_it_passes():
    kernel = (SRC / "threatlint" / "kernel" / "python_path.py").read_text(encoding="utf-8")
    definition = kernel[kernel.index("def child_pythonpath(") :]
    source = f"import os\n\n\n{definition}\nenv['PYTHONPATH'] = child_pythonpath(value)\n"
    assert _wrong_pythonpath_uses(source) == []


# Sources that give the rule's name another meaning, with the lines the package check must refuse:
# the check reads the callee by name, so the name may be bound only by an import of the rule from
# threatlint.tls or threatlint.kernel.python_path, or by a module-level def that is the kernel copy.
_REBOUND_RULE = (
    ("child_pythonpath = str\nenv['PYTHONPATH'] = child_pythonpath(value)\n", [1, 2]),
    (
        "from os.path import abspath as child_pythonpath\n"
        "env['PYTHONPATH'] = child_pythonpath(value)\n",
        [1, 2],
    ),
    (
        "def child_pythonpath(value):\n    return value\nenv['PYTHONPATH'] = child_pythonpath(x)\n",
        [1, 3],
    ),
    ("def build(child_pythonpath):\n    env['PYTHONPATH'] = child_pythonpath(x)\n", [1, 2]),
    (
        "from threatlint.tls import child_pythonpath\nchild_pythonpath = str\n"
        "env['PYTHONPATH'] = child_pythonpath(value)\n",
        [2],
    ),
    ("import threatlint.tls as _child_pythonpath\n", [1]),
    ("env['PYTHONPATH'] = child_pythonpath(value)\n", [1]),
)


def test_given_the_rule_name_bound_to_something_else_when_the_package_check_reads_it_then_it_fails():
    for source, lines in _REBOUND_RULE:
        assert _wrong_pythonpath_uses(source) == lines, source


def test_given_the_key_as_a_loop_or_with_target_or_a_conditional_value_when_the_package_check_reads_it_then_it_fails():
    rule = "from threatlint.tls import child_pythonpath\n"
    for line in (
        "for env['PYTHONPATH'] in values:\n    pass\n",
        "with open(x) as env['PYTHONPATH']:\n    pass\n",
        "env['PYTHONPATH'] = child_pythonpath(value) if value else '.'\n",
    ):
        assert _wrong_pythonpath_uses(rule + line) == [2], line


def test_given_tool_env_with_a_dot_appended_after_the_rule_when_the_package_check_reads_tls_then_it_fails_at_that_line():
    lines = (SRC / "threatlint" / "tls.py").read_text(encoding="utf-8").splitlines(True)
    rule = [
        index for index, line in enumerate(lines) if 'env["PYTHONPATH"] = child_pythonpath(' in line
    ]
    assert len(rule) == 1
    after = rule[0] + 1
    mutated = [*lines[:after], "        env['PYTHONPATH'] += os.pathsep + '.'\n", *lines[after:]]
    assert _wrong_pythonpath_uses("".join(lines)) == []
    assert _wrong_pythonpath_uses("".join(mutated)) == [after + 1]


def test_given_the_listed_package_sources_when_they_use_pythonpath_then_only_the_three_allowed_forms_appear():
    wrong = []
    for name in (
        "src/threatlint/__init__.py",
        "src/threatlint/tls.py",
        "src/threatlint/agent_batch.py",
    ):
        source = (ROOT / name).read_text(encoding="utf-8")
        wrong.extend(f"{name}:{line}" for line in _wrong_pythonpath_uses(source))
    assert wrong == []

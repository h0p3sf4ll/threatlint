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
import os
import subprocess
import sys
from pathlib import Path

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
# It sees the key as a string and as a keyword (dict(os.environ, PYTHONPATH=x), env.update(PYTHONPATH=x)).
# What this static read cannot see: an environment read from a file or a caller's argument that
# carries a PYTHONPATH key, a computed key, keywords spread from a mapping (**options), os.putenv,
# and a child a third-party package starts.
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


def _uses_key(tree):
    # The key as a string ("PYTHONPATH" in env, env["PYTHONPATH"], {"PYTHONPATH": ...}) or as a
    # keyword (dict(os.environ, PYTHONPATH=x), os.environ.update(PYTHONPATH=x)).
    return any(
        (isinstance(node, ast.Constant) and node.value == "PYTHONPATH")
        or (isinstance(node, ast.keyword) and node.arg == "PYTHONPATH")
        for node in ast.walk(tree)
    )


def _is_rule(value):
    callee = getattr(value, "func", None)
    return isinstance(value, ast.Call) and getattr(callee, "id", None) in {
        "child_pythonpath",
        "_child_pythonpath",
    }


def _values_set_for_pythonpath(tree):
    """(line, value) for each place that gives the key a value: env["PYTHONPATH"] = value, a
    PYTHONPATH=value keyword (dict(...), env.update(...), a call's own keyword) and a
    {"PYTHONPATH": value} literal."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.slice, ast.Constant)
                    and target.slice.value == "PYTHONPATH"
                ):
                    yield node.lineno, node.value
        elif isinstance(node, ast.keyword) and node.arg == "PYTHONPATH":
            yield node.value.lineno, node.value
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value == "PYTHONPATH":
                    yield key.lineno, value


def _wrong_pythonpath_values(source):
    return [
        line for line, value in _values_set_for_pythonpath(ast.parse(source)) if not _is_rule(value)
    ]


def test_given_every_python_source_when_its_syntax_tree_is_read_then_only_the_listed_ones_use_the_pythonpath_key():
    using = sorted(
        path.relative_to(ROOT).as_posix()
        for path in _python_sources()
        if _uses_key(ast.parse(path.read_text(encoding="utf-8")))
    )
    assert using == sorted(USES_PYTHONPATH)


# Sources a new start site could be written as; each must be seen by the closed list and, inside the
# package, fail unless the value is the rule applied.
_KEYWORD_FORMS = (
    "env = dict(os.environ, PYTHONPATH=value)\n",
    "os.environ.update(PYTHONPATH=value)\n",
    "subprocess.run(argv, env=dict(os.environ, PYTHONPATH=os.environ.get('X', '')))\n",
)


def test_given_a_new_source_that_sets_pythonpath_as_a_keyword_when_its_syntax_tree_is_read_then_the_closed_list_sees_it():
    for source in _KEYWORD_FORMS:
        assert _uses_key(ast.parse(source)), source


def test_given_a_pythonpath_keyword_or_literal_whose_value_is_not_the_rule_when_the_package_check_reads_it_then_it_fails():
    for source in (*_KEYWORD_FORMS, "env = {**os.environ, 'PYTHONPATH': value}\n"):
        assert _wrong_pythonpath_values(source) == [1], source


def test_given_a_pythonpath_keyword_or_literal_whose_value_is_the_rule_when_the_package_check_reads_it_then_it_passes():
    for source in (
        "env = dict(os.environ, PYTHONPATH=child_pythonpath(value))\n",
        "os.environ.update(PYTHONPATH=_child_pythonpath(value))\n",
        "env = {**os.environ, 'PYTHONPATH': child_pythonpath(value)}\n",
        "env['PYTHONPATH'] = child_pythonpath(env['PYTHONPATH'])\n",
    ):
        assert _wrong_pythonpath_values(source) == [], source


def test_given_the_listed_package_sources_when_they_assign_pythonpath_then_the_value_is_the_rule_applied():
    wrong = []
    for name in (
        "src/threatlint/__init__.py",
        "src/threatlint/tls.py",
        "src/threatlint/agent_batch.py",
    ):
        source = (ROOT / name).read_text(encoding="utf-8")
        wrong.extend(f"{name}:{line}" for line in _wrong_pythonpath_values(source))
    assert wrong == []

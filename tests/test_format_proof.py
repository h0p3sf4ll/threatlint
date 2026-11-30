"""Feature: a formatting commit is proven to leave every Python file the same program.

scripts/format_proof.py compares each reformatted file with its text at a git revision. Layout
may change (indentation, wrapping, quotes, trailing commas, parentheses, blank lines, docstring
indentation, the space after "#"), but the syntax tree, the docstring words and the comments,
which carry pragmas such as noqa and threatlint-ignore, may not.
"""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "format_proof.py"
GIT = shutil.which("git")

needs_git = pytest.mark.skipif(GIT is None, reason="git is not installed")


@pytest.fixture(scope="module")
def proof():
    spec = importlib.util.spec_from_file_location("threatlint_format_proof", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop(spec.name, None)


SAME_PROGRAM = [
    pytest.param(
        "x = call(first,\n         second)\n",
        "x = call(first,\n    second)\n",
        id="continuation-indentation",
    ),
    pytest.param(
        "result = function_name(argument_one, argument_two)\n",
        "result = function_name(\n    argument_one, argument_two\n)\n",
        id="wrapping",
    ),
    pytest.param("x = 'text'\n", 'x = "text"\n', id="quote-style"),
    pytest.param("x = [1, 2]\n", "x = [\n    1,\n    2,\n]\n", id="trailing-comma"),
    pytest.param(
        "if (ready):\n    go()\n",
        "if ready:\n    go()\n",
        id="redundant-parentheses",
    ),
    pytest.param(
        "import os\ndef f():\n    pass\n",
        "import os\n\n\ndef f():\n    pass\n",
        id="blank-lines",
    ),
    pytest.param("a = 1; b = 2\n", "a = 1\nb = 2\n", id="semicolon-split"),
    pytest.param(
        'def f():\n    """Summary.\n\n      Detail line.\n      """\n',
        'def f():\n    """Summary.\n\n    Detail line.\n    """\n',
        id="re-indented-docstring",
    ),
    pytest.param(
        "class A:\n  '''Summary.'''\n",
        'class A:\n    """Summary."""\n',
        id="docstring-quotes-and-indentation",
    ),
    pytest.param(
        "x = 1  #noqa: E501\n",
        "x = 1  # noqa: E501\n",
        id="comment-gains-space-after-hash",
    ),
    pytest.param(
        "x = 1    # trailing   \n",
        "x = 1  # trailing\n",
        id="comment-trailing-spaces",
    ),
    pytest.param(
        "#!/usr/bin/env python3\nx = 1\n",
        "#!/usr/bin/env python3\nx = 1\n",
        id="shebang-kept",
    ),
    pytest.param(
        "x = call(first,  #noqa: E1\n         second)\n",
        "x = call(first,  # noqa: E1\n    second)\n",
        id="pragma-stays-on-its-code",
    ),
    pytest.param(
        "import os  # noqa: F401\ndef f():\n    pass\n",
        "import os  # noqa: F401\n\n\ndef f():\n    pass\n",
        id="pragma-kept-while-blank-lines-are-added",
    ),
    pytest.param(
        "run('a')  # threatlint-ignore: TL-X reason\nrun('b')\n",
        'run("a")  # threatlint-ignore: TL-X reason\nrun("b")\n',
        id="threatlint-ignore-kept-with-its-line-below",
    ),
    pytest.param(
        "# type: ignore\nimport os\n",
        "# type: ignore\n\nimport os\n",
        id="file-level-type-ignore-kept-before-code",
    ),
    pytest.param(
        "x = 1\n#: attribute documentation\ny = 2\n",
        "x = 1\n#: attribute documentation\ny = 2\n",
        id="sphinx-comment-kept",
    ),
]

DIFFERENT_PROGRAM = [
    pytest.param("x = a + b\n", "x = a - b\n", id="operator-changed"),
    pytest.param("x = 1\n", "x = 2\n", id="literal-changed"),
    pytest.param("a()\nb()\n", "a()\n", id="statement-removed"),
    pytest.param("a()\nb()\n", "b()\na()\n", id="statements-swapped"),
    pytest.param("value = 1\n", "valve = 1\n", id="name-renamed"),
    pytest.param(
        "def f(x=1):\n    return x\n",
        "def f(x=2):\n    return x\n",
        id="default-argument-changed",
    ),
    pytest.param(
        "@cache\ndef f():\n    pass\n",
        "def f():\n    pass\n",
        id="decorator-removed",
    ),
    pytest.param(
        'x = f"hello {name}"\n',
        'x = f"hullo {name}"\n',
        id="f-string-text-changed",
    ),
    pytest.param("x is None\n", "x == None\n", id="is-against-equals"),
    pytest.param(
        "async def f():\n    await g()\n",
        "async def f():\n    g()\n",
        id="await-removed",
    ),
    pytest.param(
        'def f():\n    """Return one."""\n',
        'def f():\n    """Return two."""\n',
        id="docstring-words-changed",
    ),
    pytest.param("x = 1  # keep\n", "x = 1\n", id="comment-removed"),
    pytest.param(
        "import os  # noqa: F401\n",
        "import os  # noqa: F811\n",
        id="noqa-changed",
    ),
    pytest.param(
        "run(command)  # threatlint-ignore: command-injection\n",
        "run(command)  # threatlint-ignore: path-traversal\n",
        id="threatlint-ignore-changed",
    ),
    pytest.param(
        "try:\n    f()\nexcept ValueError:\n    pass\n",
        "try:\n    f()\nexcept TypeError:\n    pass\n",
        id="exception-type-changed",
    ),
    pytest.param('x = r"\\n"\n', 'x = "\\n"\n', id="raw-string-prefix"),
    pytest.param("x = (1,)\n", "x = (1)\n", id="tuple-against-parenthesised-value"),
    pytest.param("f(a=1)\n", "f(b=1)\n", id="keyword-argument-changed"),
    pytest.param(
        "def go(x, y):\n"
        "    result = subprocess.run(eval(x), shell=True, check=False, cwd=y)"
        "  # threatlint-ignore: TL-PY-EVAL constant fixture table\n"
        "    return result\n",
        "def go(x, y):\n"
        "    result = subprocess.run(\n"
        "        eval(x), shell=True, check=False, cwd=y\n"
        "    )  # threatlint-ignore: TL-PY-EVAL constant fixture table\n"
        "    return result\n",
        id="threatlint-ignore-split-from-its-call",
    ),
    pytest.param(
        "with urllib.request.urlopen(request, timeout=t) as response:  # noqa: S310 - fixed\n"
        "    pass\n",
        "with urllib.request.urlopen(\n"
        "    request, timeout=t\n"
        ") as response:  # noqa: S310 - fixed\n"
        "    pass\n",
        id="noqa-left-behind-by-wrapping",
    ),
    pytest.param(
        "import os  # noqa: F401\nimport re\n",
        "import os\nimport re  # noqa: F401\n",
        id="noqa-moved-to-the-next-statement",
    ),
    pytest.param(
        'x = (\n    """a\nb"""  # noqa: E501\n)\n',
        'x = (\n    """a\nb"""\n)  # noqa: E501\n',
        id="noqa-moved-off-a-multi-line-string-end",
    ),
    pytest.param(
        "call(a,\n     b)  # noqa: E1\n",
        "call(a, b)  # noqa: E1\n",
        id="noqa-widened-by-joining-lines",
    ),
    pytest.param(
        "# type: ignore\nimport os\n",
        "import os\n# type: ignore\n",
        id="type-ignore-moved-below-the-first-import",
    ),
    pytest.param(
        "# fmt: off\nx = [1,2]\n# fmt: on\ny = 3\n",
        "# fmt: off\nx = [1,2]\ny = 3\n# fmt: on\n",
        id="fmt-off-range-changed",
    ),
    pytest.param(
        "run(a)  # threatlint-ignore: TL-X reason\n\nrun(b)\n",
        "run(a)  # threatlint-ignore: TL-X reason\nrun(b)\n",
        id="threatlint-ignore-gains-a-line-below",
    ),
    pytest.param(
        "# threatlint-ignore-file: TL-PY-EVAL rule table\nx = 1\n",
        "\n" * 10 + "# threatlint-ignore-file: TL-PY-EVAL rule table\nx = 1\n",
        id="file-suppression-pushed-past-line-10",
    ),
    pytest.param(
        "run(x)  # threatlint-ignore: TL-PY-EVAL fixture\n",
        "run(x)  # threatlint-ignore: tl-py-eval fixture\n",
        id="pragma-rule-case-changed",
    ),
    pytest.param(
        "a = 1  # first\nb = 2  # second\n",
        "a = 1  # second\nb = 2  # first\n",
        id="comments-swapped",
    ),
    pytest.param(
        "#!/usr/bin/env python3\nimport sys\n",
        "# !/usr/bin/env python3\nimport sys\n",
        id="shebang-broken",
    ),
    pytest.param(
        "#!/usr/bin/env python3\nimport sys\n",
        "\n#!/usr/bin/env python3\nimport sys\n",
        id="shebang-moved-to-line-2",
    ),
    pytest.param("x = 1\n#!keep\n", "x = 1\n# !keep\n", id="hash-bang-comment-spaced"),
    pytest.param(
        "# -*- coding: utf-8 -*-\nx = 1\n",
        "\n\n# -*- coding: utf-8 -*-\nx = 1\n",
        id="coding-cookie-moved-past-line-2",
    ),
    pytest.param(
        '"""Post SARIF findings.\n"""\nimport argparse\n',
        '"""\nPost SARIF findings.\n"""\nimport argparse\n',
        id="docstring-gains-a-leading-newline",
    ),
    pytest.param(
        '""" Title."""\n',
        '"""Title."""\n',
        id="docstring-first-line-indentation",
    ),
    pytest.param(
        '"""Title.\n\n"""\n',
        '"""Title.\n"""\n',
        id="docstring-trailing-blank-line-removed",
    ),
    pytest.param(
        'def f():\n    """A.\n\tB."""\n',
        'def f():\n    """A.\n        B."""\n',
        id="docstring-tab-expanded",
    ),
    pytest.param(
        'x = """a\n    b"""\n',
        'x = """a\n  b"""\n',
        id="string-indentation-changed",
    ),
]

NEWER_GRAMMAR = [
    pytest.param(
        "with open(a) as f, open(b) as g:\n    pass\n",
        "with (\n    open(a) as f,\n    open(b) as g,\n):\n    pass\n",
        id="parenthesised-with-items",
    ),
    pytest.param(
        "x = f'{d[\"k\"]}'\n",
        'x = f"{d["k"]}"\n',
        id="f-string-nested-same-quotes",
    ),
    pytest.param(
        'x = f"{a + b}"\n',
        'x = f"{\n    a + b\n}"\n',
        id="f-string-multi-line-replacement-field",
    ),
]


@pytest.mark.parametrize("old, new", SAME_PROGRAM)
def test_given_a_layout_only_change_when_compared_then_it_is_proven(proof, old, new):
    problem = proof.compare_sources(old.encode(), new.encode())

    assert problem is None


@pytest.mark.parametrize("old, new", DIFFERENT_PROGRAM)
def test_given_a_change_of_meaning_when_compared_then_it_fails(proof, old, new):
    problem = proof.compare_sources(old.encode(), new.encode())

    assert problem is not None
    assert "line" in problem


def test_given_a_lost_comment_when_compared_then_the_failure_names_the_comment(proof):
    old = b"x = 1  # type: ignore\ny = 2\n"
    new = b"x = 1\ny = 2\n"

    problem = proof.compare_sources(old, new)

    assert problem == "line 1 (base): comment '# type: ignore' is missing"


def test_given_a_changed_literal_when_compared_then_the_failure_names_both_lines(proof):
    old = b"a = 1\n\nb = 'x'\n"
    new = b"a = 1\nb = 'y'\n"

    problem = proof.compare_sources(old, new)

    assert problem.startswith("line 3 (base) / line 2 (working tree): 'x' became 'y'")


def test_given_text_that_no_longer_parses_when_compared_then_it_fails(proof):
    problem = proof.compare_sources(b"x = 1\n", b"x = (\n")

    assert problem.startswith("no longer parses")


def test_given_a_pragma_left_behind_when_compared_then_the_failure_names_both_lines(proof):
    old = b"f(aaa, bbb)  # noqa: S310\n"
    new = b"f(\n    aaa, bbb\n)  # noqa: S310\n"

    problem = proof.compare_sources(old, new)

    assert problem.startswith("line 1 (base) / line 3 (working tree): pragma '# noqa: S310'")


def test_given_a_broken_shebang_when_compared_then_the_failure_names_line_1(proof):
    problem = proof.compare_sources(b"#!/bin/python3\nx = 1\n", b"# !/bin/python3\nx = 1\n")

    assert problem == "line 1: shebang '#!/bin/python3' became '# !/bin/python3'"


@pytest.mark.parametrize("old, new", NEWER_GRAMMAR)
def test_given_a_py38_target_when_newer_grammar_appears_then_it_fails(proof, old, new):
    problem = proof.compare_sources(old.encode(), new.encode(), target=(3, 8))

    assert problem is not None
    assert "target" in problem


@pytest.mark.parametrize("old, new", NEWER_GRAMMAR)
def test_given_a_py312_target_when_newer_grammar_appears_then_it_is_proven(proof, old, new):
    problem = proof.compare_sources(old.encode(), new.encode(), target=(3, 12))

    assert problem is None


def test_given_a_re_indented_docstring_when_examined_then_a_python_312_note_names_it(proof):
    old = b'def f():\n    """Summary.\n\n      Detail.\n      """\n'
    new = b'def f():\n    """Summary.\n\n    Detail.\n    """\n'

    problem, notes = proof.examine_sources(old, new)

    assert problem is None
    assert notes == ["line 2: the docstring's raw text differs, so __doc__ differs on Python 3.12"]


def test_given_an_unchanged_docstring_when_examined_then_there_is_no_note(proof):
    source = b'def f():\n    """Summary."""\n'

    problem, notes = proof.examine_sources(source, source)

    assert (problem, notes) == (None, [])


def _git(repo, *args):
    identity = ["-c", "user.name=format-proof", "-c", "user.email=format-proof@example.invalid"]
    command = [GIT, "-C", str(repo), *identity, *args]
    subprocess.run(command, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.py").write_bytes(b"x = call(first,  #noqa: E1\n         second)\n")
    (tmp_path / "pkg" / "b.py").write_bytes(b"value = {'k': 1}\n")
    (tmp_path / "notes.txt").write_bytes(b"not python\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "base")
    return tmp_path


@needs_git
def test_given_reformatted_files_when_proven_then_the_command_succeeds(proof, repo, monkeypatch):
    (repo / "pkg" / "a.py").write_bytes(b"x = call(first,  # noqa: E1\n    second)\n")
    (repo / "pkg" / "b.py").write_bytes(b'value = {"k": 1}\n')
    (repo / "notes.txt").write_bytes(b"changed but not python\n")
    monkeypatch.chdir(repo)

    status = proof.main(["--base", "HEAD"])

    assert status == 0


@needs_git
def test_given_a_changed_program_when_proven_then_the_command_names_the_file(
    proof, repo, monkeypatch, capsys
):
    (repo / "pkg" / "a.py").write_bytes(b"x = call(first,  # noqa: E1\n    second)\n")
    (repo / "pkg" / "b.py").write_bytes(b'value = {"k": 2}\n')
    monkeypatch.chdir(repo)

    status = proof.main(["--base", "HEAD"])

    output = capsys.readouterr().out
    assert status == 1
    assert "FAIL pkg/b.py: line 1 (base) / line 1 (working tree): 1 became 2" in output
    assert "pkg/a.py" not in output
    assert "1 of 2 changed Python files proven the same program" in output


@needs_git
def test_given_paths_when_proven_then_only_those_paths_are_checked(proof, repo, monkeypatch):
    (repo / "pkg" / "a.py").write_bytes(b"x = call(first,  # noqa: E1\n    second)\n")
    (repo / "pkg" / "b.py").write_bytes(b'value = {"k": 2}\n')
    monkeypatch.chdir(repo)

    status = proof.main(["--base", "HEAD", "pkg/a.py"])

    assert status == 0


@needs_git
def test_given_a_deleted_file_when_proven_then_it_fails(proof, repo):
    (repo / "pkg" / "b.py").unlink()

    results = proof.prove(repo, "HEAD")

    assert [(result.path, result.problem) for result in results] == [
        ("pkg/b.py", "the file was deleted"),
    ]


@needs_git
def test_given_a_lost_executable_bit_when_proven_then_it_fails(proof, repo):
    _git(repo, "update-index", "--chmod=+x", "pkg/b.py")
    _git(repo, "commit", "-q", "-m", "executable")
    os.chmod(repo / "pkg" / "b.py", 0o644)
    _git(repo, "update-index", "--chmod=-x", "pkg/b.py")
    (repo / "pkg" / "b.py").write_bytes(b'value = {"k": 1}\n')

    results = proof.prove(repo, "HEAD")

    assert [(result.path, result.problem) for result in results] == [
        ("pkg/b.py", "the file mode 100755 became 100644"),
    ]


@needs_git
def test_given_a_py38_file_in_pyproject_when_it_gains_new_grammar_then_it_fails(proof, repo):
    targets = '[tool.ruff.per-file-target-version]\n"pkg/a.py" = "py38"\n'
    (repo / "pyproject.toml").write_text(targets, encoding="utf-8")
    (repo / "pkg" / "a.py").write_bytes(b"with open(a) as f, open(b) as g:\n    pass\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "py38 target")
    reformatted = b"with (\n    open(a) as f,\n    open(b) as g,\n):\n    pass\n"
    (repo / "pkg" / "a.py").write_bytes(reformatted)

    results = proof.prove(repo, "HEAD")

    assert len(results) == 1
    assert results[0].problem.startswith("line 1 (working tree): parenthesised with-items")
    assert "the file's ruff target is py38" in results[0].problem


@needs_git
def test_given_a_re_indented_docstring_when_proven_then_the_command_prints_a_note(
    proof, repo, monkeypatch, capsys
):
    (repo / "pkg" / "b.py").write_bytes(b'def f():\n    """A.\n\n      B.\n      """\n')
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "docstring")
    (repo / "pkg" / "b.py").write_bytes(b'def f():\n    """A.\n\n    B.\n    """\n')
    monkeypatch.chdir(repo)

    status = proof.main(["--base", "HEAD"])

    output = capsys.readouterr().out
    assert status == 0
    assert "NOTE pkg/b.py: line 2: the docstring's raw text differs" in output


@needs_git
def test_given_an_unknown_revision_when_proven_then_the_command_cannot_run(
    proof, repo, monkeypatch
):
    monkeypatch.chdir(repo)

    status = proof.main(["--base", "no-such-revision"])

    assert status == 2


@needs_git
def test_given_the_command_line_when_a_file_breaks_then_it_exits_non_zero(repo):
    (repo / "pkg" / "b.py").write_bytes(b"value = {\n")

    completed = subprocess.run(
        [sys.executable, str(SCRIPT), "--base", "HEAD"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 1
    assert "FAIL pkg/b.py: no longer parses" in completed.stdout


@needs_git
def test_given_a_console_without_unicode_when_a_comment_differs_then_it_is_still_named(repo):
    arrow = "\N{RIGHTWARDS ARROW}".encode()
    (repo / "pkg" / "b.py").write_bytes(b"value = {'k': 1}  # a " + arrow + b" b\n")
    environment = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}

    completed = subprocess.run(
        [sys.executable, str(SCRIPT), "--base", "HEAD"],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="cp1252",
        env=environment,
        check=False,
    )

    assert completed.returncode == 1
    assert "FAIL pkg/b.py: line 1 (working tree): comment '# a \\u2192 b'" in completed.stdout
    assert "Traceback" not in completed.stderr

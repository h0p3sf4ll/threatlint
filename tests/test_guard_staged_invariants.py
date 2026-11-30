"""Feature: guard --staged scans the files that are being committed.

`threatlint guard --staged` takes the names `git diff --cached --name-only` prints and scans them. Git stores a
symbolic link as the link itself, not as the file it points to, so these scenarios pin which staged names are read
when one of them is a link or sits behind a linked folder. Each runs in a throwaway repository with no global or
system git configuration.
"""

import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from threatlint import guard

AWS_LINE = "AWS_KEY=" + "AKIA" + "IOSFODNN7EXAMPLE" + "\n"
EVAL_LINE = "result = eval(user_input)\n"


def _write(path, text=EVAL_LINE):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _git(*args):
    subprocess.run(["git", "-c", "core.symlinks=true", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """An empty repository at tmp_path/repo, made the working folder, beside a stand-in home at tmp_path/home."""
    for name in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    work = tmp_path / "repo"
    work.mkdir()
    monkeypatch.chdir(work)
    _git("init", "-q")
    (tmp_path / "home").mkdir()
    return work


def _guard(capsys, **overrides):
    options = {
        "hook": False,
        "list_rules": False,
        "paths": [],
        "staged": True,
        "format": "json",
        "output": None,
        "fail_on": "none",
    }
    options.update(overrides)
    code = guard.cmd_guard(SimpleNamespace(**options))
    findings = json.loads(capsys.readouterr().out)["findings"]
    return code, [(finding["path"], finding["rule_id"]) for finding in findings]


def test_given_a_staged_file_with_a_finding_when_guarded_then_it_is_reported(repo, capsys):
    _write(repo / "app.py")
    _git("add", "app.py")

    assert _guard(capsys) == (0, [("app.py", "TL-PY-EVAL")])


def test_given_a_staged_symlink_to_a_file_inside_the_repository_when_guarded_then_it_is_read_under_the_link(
    repo, capsys, symlink
):
    _write(repo / "real" / "app.py")
    symlink(repo / "app.py", repo / "real" / "app.py")
    _git("add", "app.py")

    assert _guard(capsys) == (0, [("app.py", "TL-PY-EVAL")])


def test_given_a_staged_symlink_to_a_file_outside_the_repository_when_guarded_then_its_target_is_read(
    repo, capsys, symlink
):
    home_file = _write(repo.parent / "home" / "credentials.env", AWS_LINE)
    symlink(repo / "config.env", home_file)
    _git("add", "config.env")

    assert _guard(capsys) == (0, [("config.env", "TL-SECRET-AWS")])


def test_given_a_staged_symlink_to_a_folder_outside_the_repository_when_guarded_then_the_folder_is_walked(
    repo, capsys, symlink
):
    _write(repo.parent / "home" / "notes" / "keys.env", AWS_LINE)
    symlink(repo / "notes", repo.parent / "home" / "notes", target_is_directory=True)
    _git("add", "notes")

    assert _guard(capsys) == (0, [(os.path.join("notes", "keys.env"), "TL-SECRET-AWS")])


def test_given_a_staged_file_whose_folder_became_a_link_outside_when_guarded_then_the_linked_file_is_read(
    repo, capsys, symlink
):
    _write(repo / "conf" / "app.env", "x=1\n")
    _git("add", "conf/app.env")
    (repo / "conf" / "app.env").unlink()
    (repo / "conf").rmdir()
    _write(repo.parent / "home" / "app.env", AWS_LINE)
    symlink(repo / "conf", repo.parent / "home", target_is_directory=True)

    assert _guard(capsys) == (0, [(os.path.join("conf", "app.env"), "TL-SECRET-AWS")])


def test_given_a_symlink_to_a_file_outside_named_on_the_command_line_when_guarded_then_its_target_is_read(
    repo, capsys, symlink
):
    home_file = _write(repo.parent / "home" / "credentials.env", AWS_LINE)
    symlink(repo / "config.env", home_file)

    assert _guard(capsys, staged=False, paths=["config.env"]) == (
        0,
        [("config.env", "TL-SECRET-AWS")],
    )

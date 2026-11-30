"""Feature: AVIT checkouts validate every repository value and clean up only what they own.

Characterization pins for servicenow_checkout: branch and field validation, clone argument order,
Items API destinations, ownership-marked cleanup and the Windows long-path prefix. Git is faked.
"""

import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from threatlint import servicenow_checkout as checkout


class _Refused(RuntimeError):
    pass


def _target(**context):
    base = {
        "scm_tool": "ADO",
        "organization": "contoso",
        "project": "Platform",
        "repository": "api",
    }
    return checkout.repository_target({**base, **context}, error_type=_Refused)


@pytest.mark.parametrize(
    "branch",
    [
        "--upload-pack=touch",
        "-b",
        "a..b",
        "a//b",
        "a@{1}",
        "release.lock",
        "a b",
        "a:b",
        "a~1",
        "a^",
        "a?",
        "a*",
        "a[b",
        "a\\b",
        "a\x07b",
        "a\x7fb",
        "ends/",
        "ends.",
        "x" * 251,
    ],
)
def test_given_a_branch_outside_check_ref_format_when_targeting_then_it_is_refused(branch):
    with pytest.raises(_Refused, match="not a valid branch name"):
        _target(branch=branch)


def test_given_a_full_ref_when_targeting_then_only_the_branch_name_is_kept():
    assert _target(branch="refs/heads/release/2026.11")["branch"] == "release/2026.11"


@pytest.mark.parametrize(
    "context",
    [
        {"organization": "-oProxyCommand=x"},
        {"organization": "contoso/x"},
        {"project": "Plat#form"},
        {"repository": "api%2F..%2F"},
        {"repository": "a" * 65},
        {"scm_tool": "GitHub", "organization": "-acme", "repository": "web"},
        {"scm_tool": "GitHub", "organization": "acme", "repository": ".hidden"},
        {"scm_tool": "Bitbucket", "organization": "-acme", "repository": "store"},
        {"scm_tool": "Bitbucket", "organization": "acme", "repository": "store/../x"},
        {"scm_tool": "stash", "organization": "https://bb.corp.example", "project": "OPS/x"},
        {
            "scm_tool": "stash",
            "organization": "https://bb.corp.example",
            "project": "OPS",
            "repository": "tools/../x",
        },
    ],
)
def test_given_an_unsafe_avit_field_when_targeting_then_no_clone_url_is_built(context):
    with pytest.raises(_Refused, match="needs a valid"):
        _target(**context)


@pytest.fixture
def fake_git(monkeypatch):
    commands = []
    monkeypatch.setattr(checkout.shutil, "which", lambda name: "synthetic-git")
    monkeypatch.setattr(checkout.sys, "platform", "linux")

    def run(command, **kwargs):
        commands.append(list(command))
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(checkout.subprocess, "run", run)
    return commands


def test_given_an_avit_target_when_cloning_then_the_url_and_directory_follow_a_double_dash(
    tmp_path, fake_git
):
    target = _target(branch="feature/x")
    directory = str(tmp_path / "copy")
    checkout.checkout_repository(
        target,
        directory,
        auth_env=lambda scm, organization: {},
        sparse_clone=lambda *a: pytest.fail("no fallback"),
        folder_download=lambda *a: pytest.fail("no fallback"),
        timeout=5,
        error_type=_Refused,
    )
    [command] = fake_git
    assert command == [
        "synthetic-git",
        "clone",
        "--depth",
        "50",
        "--single-branch",
        "--no-tags",
        "--branch",
        "feature/x",
        "--",
        target["clone_url"],
        directory,
    ]


def test_given_a_sparse_fallback_when_cloning_then_the_url_and_directory_follow_a_double_dash(
    tmp_path, fake_git
):
    target = _target(branch="main")
    directory = str(tmp_path / "copy")
    checkout.sparse_clone("synthetic-git", target, directory, "src/app.py", {}, error_type=_Refused)
    assert fake_git[0][-3:] == ["--", target["clone_url"], directory]
    assert fake_git[0][fake_git[0].index("--branch") + 1] == "main"
    assert fake_git[1][-1] == "/src/"


@pytest.mark.parametrize("platform,prefix", [("linux", ["git"]), ("darwin", ["git"])])
def test_given_a_posix_host_when_git_is_invoked_then_no_long_path_option_is_added(
    monkeypatch, platform, prefix
):
    monkeypatch.setattr(checkout.sys, "platform", platform)
    assert checkout.git_prefix("git") == prefix


def test_given_windows_when_git_is_invoked_then_long_paths_are_enabled(monkeypatch):
    monkeypatch.setattr(checkout.sys, "platform", "win32")
    assert checkout.git_prefix("git") == ["git", "-c", "core.longpaths=true"]


@pytest.mark.parametrize(
    "source_path",
    ["/../outside", "/src/../../outside", "/src//a.py", "/src/./a.py", "/src/a\x00.py", "/"],
)
def test_given_a_posix_host_when_an_items_path_escapes_then_it_is_refused(
    monkeypatch, tmp_path, source_path
):
    monkeypatch.setattr(checkout.sys, "platform", "linux")
    with pytest.raises(ValueError, match="^The source provider returned an invalid file path$"):
        checkout.source_destination(str(tmp_path), source_path)


@pytest.mark.skipif(os.name == "nt", reason="Windows path APIs rewrite NUL to a device path")
def test_given_a_posix_host_when_an_items_path_names_a_windows_device_then_it_is_kept(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(checkout.sys, "platform", "linux")
    destination = checkout.source_destination(str(tmp_path), "/src/NUL")
    assert destination == os.path.join(os.path.abspath(str(tmp_path)), "src", "NUL")


def _owned(tmp_path):
    root = tmp_path / "copy"
    (root / ".git").mkdir(parents=True)
    (root / "source.py").write_text("synthetic", encoding="utf-8")
    assert checkout.mark_checkout(str(root)) is True
    return root


def _marker(root):
    return root / ".git" / "threatlint-checkout-owner.json"


def test_given_a_marker_for_another_path_when_cleaning_up_then_the_checkout_is_kept(tmp_path):
    root = tmp_path / "copy"
    (root / ".git").mkdir(parents=True)
    (root / "source.py").write_text("synthetic", encoding="utf-8")
    forged = {"schemaVersion": 1, "path": os.path.realpath(str(tmp_path / "elsewhere"))}
    _marker(root).write_text(json.dumps(forged), encoding="utf-8")
    assert checkout.remove_owned_checkout(str(root)) is False
    assert (root / "source.py").is_file()


def test_given_a_marker_with_extra_claims_when_cleaning_up_then_the_checkout_is_kept(tmp_path):
    root = _owned(tmp_path)
    claim = json.loads(_marker(root).read_text(encoding="utf-8"))
    _marker(root).write_text(json.dumps({**claim, "owner": "someone"}), encoding="utf-8")
    assert checkout.remove_owned_checkout(str(root)) is False
    assert (root / "source.py").is_file()


def test_given_an_existing_marker_when_marking_again_then_it_is_never_overwritten(tmp_path):
    root = _owned(tmp_path)
    before = _marker(root).read_bytes()
    with pytest.raises(FileExistsError):
        checkout.mark_checkout(str(root))
    assert _marker(root).read_bytes() == before


def test_given_a_symlinked_checkout_when_cleaning_up_then_the_link_target_is_kept(
    tmp_path, symlink
):
    real = _owned(tmp_path)
    link = tmp_path / "link"
    symlink(link, real, target_is_directory=True)
    assert checkout.remove_owned_checkout(str(link)) is False
    assert (real / "source.py").is_file()


def test_given_a_symlinked_marker_when_cleaning_up_then_the_checkout_is_kept(tmp_path, symlink):
    root = _owned(tmp_path)
    claim = tmp_path / "claim.json"
    claim.write_bytes(_marker(root).read_bytes())
    _marker(root).unlink()
    symlink(_marker(root), claim)
    assert checkout.remove_owned_checkout(str(root)) is False
    assert (root / "source.py").is_file()


def test_given_a_symlinked_git_directory_when_marking_then_no_marker_is_written(tmp_path, symlink):
    elsewhere = tmp_path / "elsewhere-git"
    elsewhere.mkdir()
    root = tmp_path / "copy"
    root.mkdir()
    symlink(root / ".git", elsewhere, target_is_directory=True)
    assert checkout.mark_checkout(str(root)) is False
    assert list(elsewhere.iterdir()) == []


def test_given_a_genuine_marker_when_cleaning_up_then_the_checkout_is_removed(tmp_path):
    root = _owned(tmp_path)
    assert checkout.remove_owned_checkout(str(root)) is True
    assert not root.exists()


def test_given_git_reports_failure_when_cloning_then_the_checkout_is_not_marked(
    tmp_path, monkeypatch
):
    directory = tmp_path / "copy"
    monkeypatch.setattr(checkout.shutil, "which", lambda name: "synthetic-git")

    def failed_clone(command, **kwargs):
        (directory / ".git").mkdir(parents=True)
        return subprocess.CompletedProcess(command, 128, "", "fatal: repository not found")

    monkeypatch.setattr(checkout.subprocess, "run", failed_clone)
    with pytest.raises(_Refused):
        checkout.checkout_repository(
            _target(branch="main"),
            str(directory),
            auth_env=lambda scm, organization: {},
            sparse_clone=lambda *a: pytest.fail("no fallback"),
            folder_download=lambda *a: pytest.fail("no fallback"),
            timeout=5,
            error_type=_Refused,
        )
    assert not _marker(directory).exists()

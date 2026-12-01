"""Feature: guard --staged scans the files that are being committed.

`threatlint guard --staged` takes the names `git diff --cached --name-only` prints and scans them. Git stores a
symbolic link as the link itself, not as the file it points to, and an embedded repository as one commit id, so these
scenarios pin which staged names are read when one of them is a link, a folder or sits behind a linked folder. A
file git staged through a path that leads outside the repository (a Windows junction, or a folder since replaced by a
link) is scanned from its staged content, never from the outside file. Git also prints every name in UTF-8 and from
the repository root, whatever the locale and wherever the command runs.
Each scenario runs in a throwaway repository with no global or system git configuration.
"""

import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from threatlint import guard
from threatlint.guard import cli, scanning

AWS_LINE = "AWS_KEY=" + "AKIA" + "IOSFODNN7EXAMPLE" + "\n"
EVAL_LINE = "result = eval(user_input)\n"
IDENTITY = ("-c", "user.name=Guard Test", "-c", "user.email=guard@example.invalid")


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


def _guard_and_warnings(capsys, **overrides):
    """The exit code, each finding's path and rule, and what the command wrote to standard error."""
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
    captured = capsys.readouterr()
    findings = json.loads(captured.out)["findings"]
    return code, [(finding["path"], finding["rule_id"]) for finding in findings], captured.err


def _guard(capsys, **overrides):
    code, findings, _warnings = _guard_and_warnings(capsys, **overrides)
    return code, findings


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


def test_given_a_staged_symlink_to_a_file_outside_the_repository_when_guarded_then_it_is_not_read(
    repo, capsys, symlink
):
    home_file = _write(repo.parent / "home" / "credentials.env", AWS_LINE)
    symlink(repo / "config.env", home_file)
    _write(repo / "app.py")
    _git("add", "config.env", "app.py")

    assert _guard(capsys) == (0, [("app.py", "TL-PY-EVAL")])


def test_given_a_staged_symlink_to_a_folder_outside_the_repository_when_guarded_then_it_is_not_walked(
    repo, capsys, symlink
):
    _write(repo.parent / "home" / "notes" / "keys.env", AWS_LINE)
    symlink(repo / "notes", repo.parent / "home" / "notes", target_is_directory=True)
    _write(repo / "app.py")
    _git("add", "notes", "app.py")

    assert _guard(capsys) == (0, [("app.py", "TL-PY-EVAL")])


def test_given_a_staged_symlink_to_a_folder_inside_the_repository_when_guarded_then_it_is_not_walked(
    repo, capsys, symlink
):
    _write(repo / "private" / "keys.env", AWS_LINE)
    symlink(repo / "shortcut", repo / "private", target_is_directory=True)
    _write(repo / "app.py")
    _git("add", "shortcut", "app.py")

    assert _guard(capsys) == (0, [("app.py", "TL-PY-EVAL")])


def _embedded_repository(folder):
    """A repository of its own inside the working tree, with one committed file that holds a secret."""
    _write(folder / "keys.env", AWS_LINE)
    _git("init", "-q", str(folder))
    _git("-C", str(folder), "add", "keys.env")
    _git("-C", str(folder), *IDENTITY, "commit", "-q", "-m", "inner")


def test_given_a_staged_repository_inside_the_repository_when_guarded_then_its_files_are_not_walked(
    repo, capsys
):
    _embedded_repository(repo / "vendored")
    _write(repo / "app.py")
    _git("-c", "advice.addEmbeddedRepo=false", "add", "vendored", "app.py")

    assert _guard(capsys) == (0, [("app.py", "TL-PY-EVAL")])


def test_given_every_staged_name_is_a_folder_when_guarded_then_nothing_is_scanned_in_its_place(
    repo, capsys
):
    _embedded_repository(repo / "vendored")
    _write(repo / "unstaged.py")
    _git("-c", "advice.addEmbeddedRepo=false", "add", "vendored")

    assert _guard(capsys) == (0, [])


def test_given_a_staged_file_whose_folder_became_a_link_outside_when_guarded_then_it_is_not_read(
    repo, capsys, symlink
):
    _write(repo / "conf" / "app.env", "x=1\n")
    _write(repo / "app.py")
    _git("add", "conf/app.env", "app.py")
    (repo / "conf" / "app.env").unlink()
    (repo / "conf").rmdir()
    _write(repo.parent / "home" / "app.env", AWS_LINE)
    symlink(repo / "conf", repo.parent / "home", target_is_directory=True)

    assert _guard(capsys) == (0, [("app.py", "TL-PY-EVAL")])


def _swap_for_link(folder, target, symlink):
    """Replace a folder of staged files in the working tree with a link to ``target``; the index keeps the files."""
    for child in folder.iterdir():
        child.unlink()
    folder.rmdir()
    target.mkdir(parents=True, exist_ok=True)
    symlink(folder, target, target_is_directory=True)


def test_given_a_staged_secret_whose_folder_became_a_link_outside_when_guarded_then_the_staged_content_is_scanned(
    repo, capsys, symlink
):
    _write(repo / "conf" / "app.env", AWS_LINE)
    _git("add", "conf/app.env")
    _write(repo.parent / "home" / "app.env", "x=1\n")
    _swap_for_link(repo / "conf", repo.parent / "home", symlink)

    assert _guard(capsys) == (0, [(os.path.join("conf", "app.env"), "TL-SECRET-AWS")])


def test_given_a_staged_entry_larger_than_the_limit_behind_a_link_outside_when_guarded_then_it_is_skipped(
    repo, capsys, symlink, monkeypatch
):
    _write(repo / "conf" / "large.env", AWS_LINE * 4)
    _write(repo / "conf" / "small.env", AWS_LINE)
    _git("add", "conf/large.env", "conf/small.env")
    _swap_for_link(repo / "conf", repo.parent / "home", symlink)
    monkeypatch.setattr(scanning, "MAX_FILE_BYTES", 2 * len(AWS_LINE) + 2)

    assert _guard(capsys) == (0, [(os.path.join("conf", "small.env"), "TL-SECRET-AWS")])


def test_given_a_staged_secret_whose_path_now_leads_to_a_folder_outside_when_guarded_then_the_staged_content_is_scanned(
    repo, capsys, symlink
):
    _write(repo / "conf" / "app.env", AWS_LINE)
    _git("add", "conf/app.env")
    (repo.parent / "home" / "app.env").mkdir(parents=True)
    _swap_for_link(repo / "conf", repo.parent / "home", symlink)

    assert _guard(capsys) == (0, [(os.path.join("conf", "app.env"), "TL-SECRET-AWS")])


def test_given_git_cannot_read_a_staged_entry_behind_a_link_outside_when_guarded_then_the_unread_path_is_named(
    repo, capsys, symlink, monkeypatch
):
    _write(repo / "conf" / "app.env", AWS_LINE)
    _write(repo / "app.py")
    _git("add", "conf/app.env", "app.py")
    _swap_for_link(repo / "conf", repo.parent / "home", symlink)
    real_git = cli._git

    def failing_size(arguments, cwd):
        if arguments[:2] == ["cat-file", "-s"]:
            raise subprocess.CalledProcessError(128, ["git", *arguments])
        return real_git(arguments, cwd)

    monkeypatch.setattr(cli, "_git", failing_size)

    assert _guard_and_warnings(capsys) == (
        0,
        [("app.py", "TL-PY-EVAL")],
        "threatlint guard: could not read the staged content of "
        + os.path.join("conf", "app.env")
        + "; it was not scanned\n",
    )


def test_given_a_path_holding_control_characters_when_shown_in_a_message_then_each_is_replaced():
    name = "conf/a" + chr(27) + "[2J" + chr(10) + "b" + chr(0x9B) + ".env"

    assert cli._printable(name) == "conf/a?[2J?b?.env"


def test_given_a_staged_secret_deleted_from_the_working_tree_when_guarded_then_the_staged_content_is_scanned(
    repo, capsys
):
    _write(repo / "app.env", AWS_LINE)
    _git("add", "app.env")
    (repo / "app.env").unlink()

    assert _guard(capsys) == (0, [("app.env", "TL-SECRET-AWS")])


def test_given_a_staged_secret_whose_path_is_now_a_folder_when_guarded_then_the_staged_content_is_scanned(
    repo, capsys
):
    _write(repo / "app.env", AWS_LINE)
    _git("add", "app.env")
    (repo / "app.env").unlink()
    (repo / "app.env").mkdir()

    assert _guard(capsys) == (0, [("app.env", "TL-SECRET-AWS")])


def _junction(link, target):
    """A Windows directory junction, which Git for Windows treats as an ordinary folder."""
    import _winapi

    _winapi.CreateJunction(str(target), str(link))


@pytest.mark.skipif(os.name != "nt", reason="junctions exist only on Windows")
def test_given_a_file_staged_through_a_junction_outside_when_guarded_then_its_staged_content_is_reported(
    repo, capsys
):
    _write(repo.parent / "home" / "app.py")
    _junction(repo / "junc", repo.parent / "home")
    _git("add", "junc/app.py")

    assert _guard(capsys) == (0, [(os.path.join("junc", "app.py"), "TL-PY-EVAL")])


def test_given_a_staged_file_in_a_subfolder_when_guarded_from_the_repository_root_then_it_is_reported(
    repo, capsys
):
    _write(repo / "pkg" / "deep" / "mod.py")
    _git("add", "pkg/deep/mod.py")

    assert _guard(capsys) == (0, [(os.path.join("pkg", "deep", "mod.py"), "TL-PY-EVAL")])


def test_given_staged_files_when_guarded_from_a_subfolder_then_the_staged_files_are_the_ones_read(
    repo, capsys, monkeypatch
):
    _write(repo / "app.py")
    _write(repo / "pkg" / "mod.py")
    # Not staged: it only shares the name of the staged file at the root.
    _write(repo / "pkg" / "app.py", AWS_LINE)
    _git("add", "app.py", "pkg/mod.py")
    monkeypatch.chdir(repo / "pkg")

    code, findings = _guard(capsys)

    assert code == 0
    assert [(os.path.realpath(path), rule) for path, rule in findings] == [
        (os.path.realpath(repo / "app.py"), "TL-PY-EVAL"),
        (os.path.realpath(repo / "pkg" / "mod.py"), "TL-PY-EVAL"),
    ]


def test_given_diff_relative_set_when_guarded_from_a_subfolder_then_the_staged_files_are_the_ones_read(
    repo, capsys, monkeypatch
):
    _git("config", "diff.relative", "true")
    _write(repo / "app.py")
    _write(repo / "pkg" / "mod.py")
    _git("add", "app.py", "pkg/mod.py")
    # Not staged: each shares a name that git would print relative to pkg.
    _write(repo / "pkg" / "app.py", AWS_LINE)
    _write(repo / "mod.py")
    monkeypatch.chdir(repo / "pkg")

    code, findings = _guard(capsys)

    assert code == 0
    assert [(os.path.realpath(path), rule) for path, rule in findings] == [
        (os.path.realpath(repo / "app.py"), "TL-PY-EVAL"),
        (os.path.realpath(repo / "pkg" / "mod.py"), "TL-PY-EVAL"),
    ]


OTHER_STYLE_TOP = "/no/such/style/path"


def _git_answers(monkeypatch, top, up):
    """Replace the guard's git call with fixed answers for the top level and the way up; return what was asked."""
    asked = []

    def answer(arguments, cwd):
        asked.append(arguments)
        replies = {"--show-toplevel": top, "--show-cdup": up}
        assert arguments[:1] == ["rev-parse"] and arguments[-1] in replies, arguments
        return replies[arguments[-1]] + "\n"

    monkeypatch.setattr(cli, "_git", answer)
    return asked


def test_given_a_top_level_that_is_not_a_folder_here_and_a_way_up_when_the_root_is_found_then_it_is_the_way_up(
    tmp_path, monkeypatch
):
    (tmp_path / "work" / "sub").mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "work" / "sub")
    _git_answers(monkeypatch, OTHER_STYLE_TOP, "../")

    assert cli._repository_root() == os.path.dirname(os.getcwd())


def test_given_a_top_level_that_is_not_a_folder_here_and_no_way_up_when_the_root_is_found_then_it_is_the_working_folder(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    _git_answers(monkeypatch, OTHER_STYLE_TOP, "")

    assert cli._repository_root() == os.getcwd()


@pytest.mark.skipif(
    os.name != "nt", reason="only Windows completes a partial path from the current drive or folder"
)
@pytest.mark.parametrize("form", ["without-a-drive", "drive-relative"])
def test_given_a_top_level_that_is_not_a_complete_path_yet_names_a_folder_when_the_root_is_found_then_it_is_not_trusted(
    form, tmp_path, monkeypatch
):
    work = tmp_path / "work" / "sub"
    (work / "decoy").mkdir(parents=True)
    monkeypatch.chdir(work)
    drive, rest = os.path.splitdrive((work / "decoy").as_posix())
    _git_answers(monkeypatch, rest if form == "without-a-drive" else drive + "decoy", "../")

    assert cli._repository_root() == os.path.dirname(os.getcwd())


def test_given_a_usable_top_level_when_the_root_is_found_then_it_is_returned_as_printed(
    tmp_path, monkeypatch
):
    (tmp_path / "sub").mkdir()
    monkeypatch.chdir(tmp_path / "sub")
    asked = _git_answers(monkeypatch, tmp_path.as_posix(), "../")

    assert cli._repository_root() == tmp_path.as_posix()
    assert asked == [["rev-parse", "--show-toplevel"]]


def test_given_git_prints_a_top_level_in_another_path_style_when_guarded_then_the_staged_finding_is_reported(
    repo, capsys, monkeypatch
):
    real_git = cli._git

    def other_style(arguments, cwd):
        printed = real_git(arguments, cwd)
        return OTHER_STYLE_TOP + "\n" if arguments[-1:] == ["--show-toplevel"] else printed

    monkeypatch.setattr(cli, "_git", other_style)
    _write(repo / "pkg" / "mod.py")
    _git("add", "pkg/mod.py")

    assert _guard(capsys) == (0, [(os.path.join("pkg", "mod.py"), "TL-PY-EVAL")])

    monkeypatch.chdir(repo / "pkg")
    code, findings = _guard(capsys)

    assert code == 0
    assert [(os.path.realpath(path), rule) for path, rule in findings] == [
        (os.path.realpath(repo / "pkg" / "mod.py"), "TL-PY-EVAL")
    ]


def test_given_staged_names_outside_ascii_when_guarded_then_each_is_read(repo, capsys):
    accented = "cl\N{LATIN SMALL LETTER E WITH ACUTE}.env"
    capital = "\N{LATIN CAPITAL LETTER A WITH ACUTE}pp.py"
    _write(repo / accented, AWS_LINE)
    _write(repo / capital)
    _git("add", accented, capital)

    assert _guard(capsys) == (0, [(accented, "TL-SECRET-AWS"), (capital, "TL-PY-EVAL")])


def test_given_names_bounded_by_a_root_when_listed_then_only_names_whose_real_location_is_inside_come_out(
    tmp_path, symlink
):
    root = tmp_path / "repo"
    _write(root / "plain.py")
    _write(root / "real" / "target.py")
    outside = _write(tmp_path / "home" / "target.py")
    symlink(root / "inside.py", root / "real" / "target.py")
    symlink(root / "away.py", outside)
    symlink(root / "dangling.py", tmp_path / "home" / "missing.py")
    names = [str(root / name) for name in ("plain.py", "inside.py", "away.py", "dangling.py")]

    assert list(guard.iter_files(names, root=str(root))) == [root / "plain.py", root / "inside.py"]
    assert [finding.path for finding in guard.scan_paths(names, root=str(root))] == [
        str(root / "plain.py"),
        str(root / "inside.py"),
    ]


def test_given_relative_names_behind_a_linked_folder_when_bounded_by_the_working_folder_then_they_are_skipped(
    tmp_path, symlink, monkeypatch
):
    root = tmp_path / "repo"
    _write(root / "src" / "app.py")
    _write(tmp_path / "home" / "app.py")
    symlink(root / "linked", tmp_path / "home", target_is_directory=True)
    monkeypatch.chdir(root)
    names = [os.path.join("src", "app.py"), os.path.join("linked", "app.py"), "linked"]

    assert [str(path) for path in guard.iter_files(names, root=".")] == [
        os.path.join("src", "app.py")
    ]


def test_given_a_symlink_to_a_file_outside_named_on_the_command_line_when_guarded_then_its_target_is_read(
    repo, capsys, symlink
):
    home_file = _write(repo.parent / "home" / "credentials.env", AWS_LINE)
    symlink(repo / "config.env", home_file)

    assert _guard(capsys, staged=False, paths=["config.env"]) == (
        0,
        [("config.env", "TL-SECRET-AWS")],
    )


def test_given_a_committed_link_replaced_by_a_staged_file_when_guarded_then_the_file_is_read(
    repo, capsys, symlink
):
    _write(repo / "real.txt", "x=1\n")
    symlink(repo / "app.env", repo / "real.txt")
    _git("add", "app.env", "real.txt")
    _git(*IDENTITY, "commit", "-q", "-m", "a link")
    (repo / "app.env").unlink()
    _write(repo / "app.env", AWS_LINE)
    _write(repo / "other.py", "x = 1\n")
    _git("add", "app.env", "other.py")

    assert _guard(capsys) == (0, [("app.env", "TL-SECRET-AWS")])

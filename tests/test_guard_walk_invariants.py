"""Feature: the guard's directory walk keeps its order, its skipped folders and its path strings.

Characterisation pins for threatlint.guard.iter_files over a directory: which files come out, in which order and
spelled how. The oracle below is the walk as it was written before any optimisation (every entry under the root,
sorted as Paths, then filtered), so a faster walk must give exactly the same list on every operating system.
"""

import os
import random
import sys
from pathlib import Path

import pytest

from threatlint import guard
from threatlint.guard import scanning

EVAL_LINE = "result = eval(user_input)\n"


def _rglob_oracle(root):
    """The original walk: sorted rglob, no skipped ancestor below the root, a regular file, a scannable name."""
    root = Path(root)
    return [
        path
        for path in sorted(root.rglob("*"))
        if not any(part in scanning.SKIP_DIRS for part in path.relative_to(root).parts[:-1])
        and path.is_file()
        and scanning._scannable(path)
    ]


def _write(path, text=EVAL_LINE):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _relative(root, paths):
    return [Path(path).relative_to(root).as_posix() for path in paths]


def _walked(root):
    return list(guard.iter_files([str(root)]))


def test_given_files_and_folders_sharing_a_prefix_when_walked_then_paths_sort_part_by_part(
    tmp_path,
):
    for name in ("a.py", "a-b.py", "a/z.py", "b/c.py"):
        _write(tmp_path / name)

    assert _relative(tmp_path, _walked(tmp_path)) == ["a/z.py", "a-b.py", "a.py", "b/c.py"]


def test_given_names_differing_in_case_when_walked_then_only_windows_folds_case_when_sorting(
    tmp_path,
):
    _write(tmp_path / "B.py")
    _write(tmp_path / "a.py")

    expected = ["a.py", "B.py"] if os.name == "nt" else ["B.py", "a.py"]
    assert _relative(tmp_path, _walked(tmp_path)) == expected


def test_given_skipped_folder_names_at_any_depth_when_walked_then_only_exact_names_are_skipped(
    tmp_path,
):
    for name in ("src/node_modules/x.js", "a/b/.git/hook.py", "Build/m.py", "build.py", "keep.py"):
        _write(tmp_path / name)

    assert _relative(tmp_path, _walked(tmp_path)) == ["Build/m.py", "build.py", "keep.py"]


def test_given_a_scan_root_named_like_a_skipped_folder_when_walked_then_its_files_are_yielded(
    tmp_path,
):
    root = tmp_path / "node_modules"
    _write(root / "x.js")
    _write(root / "deep" / "y.py")

    assert _relative(root, _walked(root)) == ["deep/y.py", "x.js"]


def test_given_hidden_folders_and_files_when_walked_then_they_are_yielded(tmp_path):
    _write(tmp_path / ".github" / "workflows" / "ci.yml", "on: push\n")
    _write(tmp_path / ".env", "API_KEY=x\n")

    assert _relative(tmp_path, _walked(tmp_path)) == [".env", ".github/workflows/ci.yml"]


def test_given_a_relative_dot_root_when_walked_then_paths_carry_no_dot_prefix(
    tmp_path, monkeypatch
):
    _write(tmp_path / "pkg" / "mod.py")
    _write(tmp_path / "top.py")
    monkeypatch.chdir(tmp_path)

    found = [str(path) for path in guard.iter_files(["."])]

    assert found == [os.path.join("pkg", "mod.py"), "top.py"]


def test_given_a_root_with_a_trailing_separator_when_walked_then_the_path_strings_are_unchanged(
    tmp_path,
):
    _write(tmp_path / "pkg" / "mod.py")

    plain = [str(path) for path in guard.iter_files([str(tmp_path)])]
    trailing = [str(path) for path in guard.iter_files([str(tmp_path) + os.sep])]

    assert trailing == plain == [str(tmp_path / "pkg" / "mod.py")]


def test_given_a_root_spelled_with_forward_slashes_when_walked_then_paths_keep_the_root_spelling(
    tmp_path,
):
    _write(tmp_path / "pkg" / "mod.py")
    raw = tmp_path.as_posix()

    found = list(guard.iter_files([raw]))

    assert found == _rglob_oracle(raw)
    assert [str(path) for path in found] == [str(Path(raw) / "pkg" / "mod.py")]


@pytest.mark.skipif(os.name != "nt", reason="only Windows folds the case of an existing folder")
def test_given_a_root_spelled_in_another_case_when_walked_then_paths_keep_the_callers_spelling(
    tmp_path,
):
    _write(tmp_path / "web" / "pkg" / "mod.py")
    raw = str(tmp_path / "WEB")

    found = list(guard.iter_files([raw]))

    assert found == _rglob_oracle(raw)
    assert [str(path) for path in found] == [os.path.join(raw, "pkg", "mod.py")]


def test_given_a_folder_and_a_file_inside_it_when_both_are_listed_then_each_input_is_walked_in_turn(
    tmp_path,
):
    _write(tmp_path / "a.py")
    _write(tmp_path / "b.py")

    found = list(guard.iter_files([str(tmp_path), str(tmp_path / "a.py")]))

    assert _relative(tmp_path, found) == ["a.py", "b.py", "a.py"]


def test_given_names_differing_only_in_case_when_the_filesystem_keeps_both_then_both_are_yielded(
    tmp_path,
):
    _write(tmp_path / "a.py")
    _write(tmp_path / "A.py")
    if len(os.listdir(tmp_path)) < 2:
        pytest.skip("this filesystem folds case, so the two names are one file")

    found = _walked(tmp_path)

    assert found == _rglob_oracle(tmp_path)
    assert sorted(_relative(tmp_path, found)) == ["A.py", "a.py"]


_ALPHABET = "aAbBzZ-._09"
_SUFFIXES = (".py", ".PY", ".js", ".md", ".bin", ".png", "", ".env", ".Yml")


def _seed_tree(root, *, seed=1729, count=200):
    """A reproducible tree of mixed-case names with '-', '.', '_' and digits, and skipped folders at depths 0-3."""
    rng = random.Random(seed)
    folders = [root]
    taken = set()
    made = 0
    while made < count:
        parent = rng.choice(folders)
        depth = len(parent.relative_to(root).parts)
        roll = rng.random()
        if roll < 0.05 and depth <= 3:
            name, folder = rng.choice(sorted(scanning.SKIP_DIRS)), True
        elif roll < 0.35 and depth <= 3:
            name, folder = "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(1, 4))), True
        else:
            stem = "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(1, 4)))
            name, folder = stem + rng.choice(_SUFFIXES), False
        # Windows drops trailing dots and spaces, and case-insensitive filesystems merge case-only twins.
        key = (parent / name).relative_to(root).as_posix().casefold()
        if name.strip(".") == "" or name.endswith(".") or key in taken:
            continue
        taken.add(key)
        made += 1
        if folder:
            (parent / name).mkdir()
            folders.append(parent / name)
        else:
            _write(parent / name, "x = 1\n")


def test_given_a_seeded_mixed_tree_when_walked_then_the_result_equals_the_original_walk(tmp_path):
    _seed_tree(tmp_path)

    found = _walked(tmp_path)
    everything = [path for path in tmp_path.rglob("*") if path.is_file()]

    assert found == _rglob_oracle(tmp_path)
    assert 0 < len(found) < len(everything)
    assert any(
        set(path.relative_to(tmp_path).parts[:-1]) & scanning.SKIP_DIRS for path in everything
    )


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="only Linux allows the path length"
)
def test_given_two_hundred_nested_folders_when_walked_then_the_deepest_file_is_yielded(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    for _ in range(200):
        os.mkdir("d")
        os.chdir("d")
    Path("deep.py").write_text(EVAL_LINE, encoding="utf-8")
    deepest = tmp_path.joinpath(*["d"] * 200, "deep.py")
    os.chdir(tmp_path)

    found = _walked(tmp_path)

    assert found == _rglob_oracle(tmp_path) == [deepest]


def _junction(link, target):
    """A Windows directory junction, which the walk treats as a folder rather than a link."""
    import _winapi

    _winapi.CreateJunction(str(target), str(link))


_WINDOWS_ONLY = pytest.mark.skipif(os.name != "nt", reason="junctions exist only on Windows")
_POSIX_NOT_ROOT = pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0,
    reason="needs POSIX permission bits and a user that they bind",
)


def test_given_a_directory_symlink_inside_the_root_when_walked_then_nothing_beneath_it_is_yielded(
    tmp_path, symlink
):
    outside = tmp_path / "outside"
    _write(outside / "secret.py")
    root = tmp_path / "root"
    _write(root / "keep.py")
    symlink(root / "linked", outside, target_is_directory=True)

    assert _relative(root, _walked(root)) == ["keep.py"]


def test_given_a_directory_symlink_named_like_a_skipped_folder_when_walked_then_it_is_not_entered(
    tmp_path, symlink
):
    outside = tmp_path / "outside"
    _write(outside / "lib.py")
    root = tmp_path / "root"
    _write(root / "keep.py")
    symlink(root / "vendor", outside, target_is_directory=True)

    assert _relative(root, _walked(root)) == ["keep.py"]


def test_given_links_to_a_folder_and_to_nothing_with_source_names_when_walked_then_neither_is_yielded(
    tmp_path, symlink
):
    folder = tmp_path / "folder"
    _write(folder / "inner.txt")
    root = tmp_path / "root"
    _write(root / "keep.py")
    symlink(root / "lib.py", folder, target_is_directory=True)
    symlink(root / "dangling.py", tmp_path / "missing.py")

    assert _relative(root, _walked(root)) == ["keep.py"]


# Defect, pinned as it is today: a file symlink is followed to its target, even one outside the scan root, and
# that target's findings (with their non-secret snippets) are reported under the link's path.
def test_given_a_file_symlink_to_a_file_outside_the_root_when_scanned_then_its_target_is_reported(
    tmp_path, symlink
):
    outside = _write(tmp_path / "outside" / "target.py")
    root = tmp_path / "root"
    root.mkdir()
    symlink(root / "mod.py", outside)

    findings = guard.scan_paths([str(root)])

    assert [(finding.rule_id, finding.path) for finding in findings] == [
        ("TL-PY-EVAL", str(root / "mod.py"))
    ]


def test_given_a_root_that_is_a_directory_symlink_when_walked_then_files_keep_the_link_path(
    tmp_path, symlink
):
    target = tmp_path / "target"
    _write(target / "pkg" / "a.py")
    link = tmp_path / "link"
    symlink(link, target, target_is_directory=True)

    assert [str(path) for path in _walked(link)] == [str(link / "pkg" / "a.py")]


# Defect, pinned as it is today: a Windows junction is entered like a folder, so its target's files are scanned
# even when the target lies outside the scan root. The target here is a sibling folder, never an ancestor.
@_WINDOWS_ONLY
def test_given_a_junction_to_a_sibling_folder_when_walked_then_its_files_are_yielded_under_it(
    tmp_path,
):
    outside = tmp_path / "outside"
    _write(outside / "x.py")
    root = tmp_path / "root"
    _write(root / "keep.py")
    _junction(root / "joined", outside)

    found = _walked(root)

    assert found == _rglob_oracle(root)
    assert _relative(root, found) == ["joined/x.py", "keep.py"]


@_WINDOWS_ONLY
def test_given_a_junction_named_like_a_skipped_folder_when_walked_then_nothing_beneath_it_is_yielded(
    tmp_path,
):
    outside = tmp_path / "outside"
    _write(outside / "lib.py")
    root = tmp_path / "root"
    _write(root / "keep.py")
    _junction(root / "vendor", outside)

    assert _relative(root, _walked(root)) == ["keep.py"]


def test_given_scannable_and_other_files_when_walked_then_every_file_is_checked_as_a_file_first(
    tmp_path, monkeypatch
):
    _write(tmp_path / "a.py")
    _write(tmp_path / "image.bin")
    _write(tmp_path / "node_modules" / "skipped.png")
    checked = []
    original = Path.is_file

    def recording(self, *args, **kwargs):
        checked.append(self.name)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "is_file", recording)

    assert _relative(tmp_path, _walked(tmp_path)) == ["a.py"]
    assert {"a.py", "image.bin"} <= set(checked)
    assert "skipped.png" not in checked


@_POSIX_NOT_ROOT
def test_given_an_unreadable_folder_when_walked_then_the_walk_finishes_without_it(tmp_path):
    _write(tmp_path / "locked" / "a.py")
    _write(tmp_path / "ok.py")
    (tmp_path / "locked").chmod(0o000)
    try:
        assert _relative(tmp_path, _walked(tmp_path)) == ["ok.py"]
    finally:
        (tmp_path / "locked").chmod(0o755)


# A folder that can be listed but not entered (r--) gives names that cannot be stat-ed. On Python 3.12,
# Path.is_file() re-raises that PermissionError, and it is asked before the name is checked, so even an
# unscannable child stops the walk; from 3.13 it answers False and the child is left out.
@_POSIX_NOT_ROOT
@pytest.mark.parametrize("child", ["a.py", "image.png"])
def test_given_a_listable_but_untraversable_folder_when_walked_then_the_outcome_follows_python(
    tmp_path, child
):
    _write(tmp_path / "locked" / child)
    _write(tmp_path / "ok.py")
    (tmp_path / "locked").chmod(0o444)
    try:
        if sys.version_info < (3, 13):
            with pytest.raises(PermissionError):
                _walked(tmp_path)
        else:
            assert _relative(tmp_path, _walked(tmp_path)) == ["ok.py"]
    finally:
        (tmp_path / "locked").chmod(0o755)


@_POSIX_NOT_ROOT
def test_given_an_untraversable_folder_inside_a_skipped_folder_when_walked_then_it_is_ignored(
    tmp_path,
):
    _write(tmp_path / "node_modules" / "locked" / "a.py")
    _write(tmp_path / "ok.py")
    (tmp_path / "node_modules" / "locked").chmod(0o444)
    try:
        assert _relative(tmp_path, _walked(tmp_path)) == ["ok.py"]
    finally:
        (tmp_path / "node_modules" / "locked").chmod(0o755)


# Specification: the walk prunes skipped folders instead of listing them and filtering afterwards. An audit hook
# records every folder os.scandir opens. A hook cannot be removed, so it is installed once and stays inert
# unless a test owns the recording list.
_SCANDIR_LOG = {"opened": None}
_HOOK_INSTALLED = []


def _record_scandir(event, args):
    opened = _SCANDIR_LOG["opened"]
    if opened is None or event != "os.scandir" or not args:
        return
    target = args[0]
    if isinstance(target, (str, os.PathLike)) and isinstance(os.fspath(target), str):
        opened.append(os.path.normcase(os.path.abspath(os.fspath(target))))


@pytest.fixture
def scandirs():
    if not _HOOK_INSTALLED:
        sys.addaudithook(_record_scandir)
        _HOOK_INSTALLED.append(True)
    opened = []
    _SCANDIR_LOG["opened"] = opened
    try:
        yield opened
    finally:
        _SCANDIR_LOG["opened"] = None


def _opened_under(opened, folder):
    folder = os.path.normcase(os.path.abspath(os.fspath(folder)))
    return [path for path in opened if path == folder or path.startswith(folder + os.sep)]


def _pruning_tree(root):
    _write(root / "node_modules" / "deep" / "x.js")
    _write(root / "a" / ".git" / "objects" / "y.py")
    _write(root / "src" / "app.py")


@pytest.mark.xfail(strict=True, reason="rglob walks skipped folders today")
def test_given_skipped_folders_when_walked_then_they_are_never_opened(tmp_path, scandirs):
    _pruning_tree(tmp_path)

    found = _walked(tmp_path)

    assert _opened_under(scandirs, tmp_path / "src")
    assert _opened_under(scandirs, tmp_path / "node_modules") == []
    assert _opened_under(scandirs, tmp_path / "a" / ".git") == []
    assert _relative(tmp_path, found) == ["src/app.py"]


def test_given_the_pruning_tree_when_walked_then_the_result_equals_the_original_walk(tmp_path):
    _pruning_tree(tmp_path)

    assert _walked(tmp_path) == _rglob_oracle(tmp_path)


@pytest.mark.xfail(strict=True, reason="rglob walks skipped folders today")
def test_given_a_skipped_folder_nested_in_a_scanned_one_when_walked_then_only_it_is_not_opened(
    tmp_path, scandirs
):
    _write(tmp_path / "a" / "keep.py")
    _write(tmp_path / "a" / "vendor" / "v.py")

    found = _walked(tmp_path)

    assert _opened_under(scandirs, tmp_path / "a")
    assert _opened_under(scandirs, tmp_path / "a" / "vendor") == []
    assert _relative(tmp_path, found) == ["a/keep.py"]


def test_given_a_directory_symlink_with_an_ordinary_name_when_walked_then_it_is_never_opened(
    tmp_path, symlink, scandirs
):
    outside = tmp_path / "outside"
    _write(outside / "secret.py")
    root = tmp_path / "root"
    _write(root / "keep.py")
    symlink(root / "linked", outside, target_is_directory=True)

    found = _walked(root)

    assert _opened_under(scandirs, root)
    assert _opened_under(scandirs, root / "linked") == []
    assert _opened_under(scandirs, outside) == []
    assert _relative(root, found) == ["keep.py"]

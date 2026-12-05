"""Feature: the git directory the review tools build for a reviewed folder.

The builder (src/threatlint/git_shadow.py, mirrored by web/lib/git-shadow.cjs) classifies a folder by
lstat alone, reads its configuration with a strict reader of its own, and writes a generation: one
configuration text, one packed-refs file, checked copies of the index and a few plain files, and
one alternates line naming the repository's object store. The rows that need no git are driven by
tests/fixtures/git-shadow-corpus.json, which the Workbench suite reads too; the rows with real git
build scratch repositories in the test's own temporary folder and compare what git answers through
a generation with what it answers in the repository.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from threatlint import git_shadow

CORPUS = json.loads(
    (Path(__file__).parent / "fixtures" / "git-shadow-corpus.json").read_text(encoding="utf-8")
)
WINDOWS = os.name == "nt"
SHA1 = "a" * 40


def NO_ENTRIES(generation: str) -> bytes:
    """The listing of an index without entries: the hand-made repositories hold a made-up
    index git cannot read, and these rows start no program."""
    return b""


OLD = 1_000_000_000
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


# --- the corpus both runtimes read -----------------------------------------------------------


@pytest.mark.parametrize("case", CORPUS["reader"], ids=lambda case: case["id"])
def test_given_a_configuration_text_when_the_strict_reader_reads_it_then_settings_and_text_are_the_corpus(
    case,
):
    settings = git_shadow.read_settings(case["config"], case["worktree"])
    assert settings == case["settings"]
    user = tuple(tuple(pair) for pair in case["user"])
    assert git_shadow.config_text(settings, CORPUS["generation"], user) == case["text"]


@pytest.mark.parametrize("case", CORPUS["refnames"], ids=lambda case: repr(case["name"]))
def test_given_a_ref_name_when_it_is_checked_then_gits_rules_decide(case):
    expected = case.get("windows", case["ok"]) if WINDOWS else case["ok"]
    assert git_shadow.refname_ok(case["name"]) is expected


@pytest.mark.parametrize("case", CORPUS["refs"], ids=lambda case: case["id"])
def test_given_packed_and_loose_refs_when_the_builder_packs_them_then_the_file_is_the_corpus(case):
    packed = None if case["packed"] is None else case["packed"].encode()
    if "packedHex" in case:
        packed = bytes.fromhex(case["packedHex"])
    loose = {name: text.encode() for name, text in case["loose"].items()}
    loose.update({name: bytes.fromhex(data) for name, data in case.get("looseHex", {}).items()})
    text, symbolic = git_shadow.packed_refs(packed, loose, case["objectFormat"])
    assert text.decode() == case["packedRefs"]
    assert {name: data.decode() for name, data in symbolic.items()} == case["symbolic"]


@pytest.mark.parametrize("case", CORPUS["indexNames"], ids=lambda case: repr(case["name"]))
def test_given_an_index_name_when_the_index_is_copied_then_the_corpus_decides_whether_it_is_refused(
    case,
):
    expected = case.get("windows", case["refused"]) if WINDOWS else case["refused"]
    assert git_shadow.index_name_refused(case["name"]) is expected


@pytest.mark.parametrize("case", CORPUS["markedListings"], ids=lambda case: case["id"])
def test_given_the_copy_listed_again_after_marking_when_it_is_read_then_the_corpus_decides_whether_every_submodule_is_skipped(
    case,
):
    listing = case["listing"].encode()
    assert git_shadow.submodules_skipped(listing, case["count"]) is case["skipped"]


@pytest.mark.parametrize("windows", [True, False], ids=["windows-rules", "posix-rules"])
@pytest.mark.parametrize("case", CORPUS["listings"], ids=lambda case: case["id"])
def test_given_a_listing_of_the_corpus_when_it_is_parsed_then_the_entries_are_the_corpus_on_every_system(
    case, windows, monkeypatch
):
    """One rule on every system: the module's Windows switch changes nothing here."""
    monkeypatch.setattr(git_shadow, "_WINDOWS", windows)
    entries = git_shadow.parse_listing(bytes.fromhex(case["hex"]))
    expected = case["entries"]
    assert entries == (None if expected is None else [tuple(entry) for entry in expected])


def test_given_git_ls_files_output_when_it_is_parsed_then_each_entry_gives_its_mode_and_name():
    data = (
        b"100644 " + b"a" * 40 + b" 0\ta.txt\0"
        b"160000 " + b"b" * 40 + b" 0\tsub\0"
        b"100755 " + b"c" * 40 + b" 0\tdir/with\ttab\0"
    )
    assert git_shadow.parse_listing(data) == [
        ("100644", "a.txt"),
        ("160000", "sub"),
        ("100755", "dir/with\ttab"),
    ]
    assert git_shadow.parse_listing(b"not a record\0") is None
    assert git_shadow.parse_listing(b"") == []


@pytest.mark.parametrize(
    "case", CORPUS["heads"], ids=lambda case: repr(case.get("text", case.get("hex")))
)
def test_given_heads_text_when_it_is_checked_then_only_a_ref_or_an_object_id_is_served(case):
    data = bytes.fromhex(case["hex"]) if "hex" in case else case["text"].encode()
    assert git_shadow.head_ok(data, case["objectFormat"], case["reftable"]) is case["ok"]


# --- the allow-list ---------------------------------------------------------------------------


def allow_list_problems(core_order, extensions) -> list[str]:
    """What is wrong between the builder's allow-list and the corpus: a list that is not the
    corpus's allowList, or a key no reader row takes (a new key needs a row, closed values and the
    owner's eye: docs/development.md)."""
    listed, rows = CORPUS["allowList"], CORPUS["reader"]
    problems = []
    if list(core_order) != listed["core"]:
        problems.append(f"core keys {list(core_order)} are not the corpus's {listed['core']}")
    if list(extensions) != listed["extensions"]:
        problems.append(
            f"extensions {list(extensions)} are not the corpus's {listed['extensions']}"
        )
    taken = {key for row in rows for key in row["settings"]["core"]}
    problems += [f"no reader row takes core.{key}" for key in core_order if key not in taken]
    known = {key for row in rows for key in row["settings"]["format"]["extensions"]}
    problems += [f"no reader row takes extensions.{key}" for key in extensions if key not in known]
    tracking = {
        *("remote.<name>.fetch" for row in rows if row["settings"]["remote"]),
        *(
            f"branch.<name>.{key}"
            for row in rows
            for branch in row["settings"]["branch"].values()
            for key in branch
        ),
    }
    problems += [f"no reader row takes {key}" for key in listed["tracking"] if key not in tracking]
    return problems


def test_given_the_allow_list_when_compared_with_the_corpus_then_every_key_is_listed_and_taken_by_a_row():
    assert allow_list_problems(git_shadow.CORE_ORDER, git_shadow.KNOWN_EXTENSIONS) == []


def test_given_a_key_added_to_the_allow_list_without_a_corpus_row_when_compared_then_it_is_reported():
    problems = allow_list_problems(
        (*git_shadow.CORE_ORDER, "fsmonitor"), git_shadow.KNOWN_EXTENSIONS
    )
    assert any("fsmonitor" in problem for problem in problems), problems
    problems = allow_list_problems(git_shadow.CORE_ORDER, (*git_shadow.KNOWN_EXTENSIONS, "newext"))
    assert any("newext" in problem for problem in problems), problems


def make_link(link: Path, target: Path, kind: str) -> None:
    if kind == "dir" and WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
        return
    try:
        link.symlink_to(target, target_is_directory=kind == "dir")
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symbolic links are unavailable on this system ({error.__class__.__name__})")


def build_shape(base: Path, shape: dict) -> Path:
    """The corpus tree under base; the reviewed folder is base/repo, or base/<the shape's root>."""
    root = base / shape.get("root", "repo")
    root.mkdir(parents=True)

    def place(text: str) -> str:
        return text.replace("{root}", root.as_posix()).replace("{base}", base.as_posix())

    for name, text in shape["files"].items():
        path = Path(os.path.normpath(root / name))
        if name.endswith("/"):
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(place(text).encode())
    for where, target, kind in shape["links"]:
        link = Path(os.path.normpath(root / where))
        link.parent.mkdir(parents=True, exist_ok=True)
        target_path = Path(place(target))
        if kind == "dir":
            target_path.mkdir(parents=True, exist_ok=True)
        make_link(link, target_path, kind)
    if "deep" in shape:
        deep = shape["deep"]
        folder = root / deep["under"]
        try:
            for _ in range(deep["levels"]):
                folder = folder / deep["part"]
                folder.mkdir()
            for name, text in deep["files"].items():
                (folder / name).write_bytes(text.encode())
        except OSError as error:
            remove_deep(root)
            pytest.skip(f"this system cannot make so long a path ({error.__class__.__name__})")
    return root


def remove_deep(folder: Path) -> None:
    """Everything under folder removed deepest first, one folder at a time (no recursion: a folder
    chain deeper than a recursion limit), links removed as links."""
    folders, pending = [], [folder]
    while pending:
        current = pending.pop()
        folders.append(current)
        for entry in os.scandir(current):
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode) and not git_shadow.is_link(info):
                pending.append(Path(entry.path))
            elif WINDOWS and stat.S_ISDIR(info.st_mode):
                os.rmdir(entry.path)
            else:
                os.unlink(entry.path)
    for current in reversed(folders):
        os.rmdir(current)


@pytest.mark.parametrize("shape", CORPUS["shapes"], ids=lambda shape: shape["id"])
def test_given_a_folder_shape_when_it_is_classified_then_kind_and_reason_are_the_corpus(
    tmp_path, shape
):
    root = build_shape(tmp_path, shape)
    try:
        found = git_shadow.classify(os.path.realpath(root))
        assert (found.kind, found.reason) == (shape["kind"], shape["reason"])
        if shape.get("built"):
            (tmp_path / "base").mkdir()
            builder = git_shadow.ShadowBuilder(base=str(tmp_path / "base"), list_index=NO_ENTRIES)
            try:
                assert builder.shadow_for(os.path.realpath(root)) is not None
            finally:
                builder.close()
                assert not (tmp_path / "base").exists() or not any((tmp_path / "base").iterdir())
    finally:
        if "deep" in shape:
            remove_deep(root)


def test_given_an_admin_folder_inside_the_root_whose_commondir_leads_outside_when_classified_then_it_is_not_served(
    tmp_path,
):
    # The one layout git's own rule leaves open: a reviewed folder named worktrees inside another
    # repository's git folder, whose forged admin folder sits directly in it.
    common = tmp_path / "store" / ".git"
    for name, text in {
        "HEAD": "ref: refs/heads/main\n",
        "refs/heads/main": SHA1 + "\n",
        "worktrees/.git": "gitdir: wt\n",
        "worktrees/wt/gitdir": "../.git\n",
        "worktrees/wt/HEAD": "ref: refs/heads/main\n",
        "worktrees/wt/commondir": "../..\n",
    }.items():
        (common / name).parent.mkdir(parents=True, exist_ok=True)
        (common / name).write_bytes(text.encode())
    (common / "objects").mkdir()
    found = git_shadow.classify(os.path.realpath(common / "worktrees"))
    assert (found.kind, found.reason) == ("not-served", "gitfile-not-linked-worktree")


def test_given_a_root_path_with_a_control_character_when_classified_then_it_is_not_served():
    found = git_shadow.classify(os.path.join(os.sep, "x" + chr(10) + "y"))
    assert (found.kind, found.reason) == ("not-served", "control-character")


def test_given_a_file_swapped_for_another_between_lstat_and_open_when_it_is_read_then_it_is_dropped(
    tmp_path, monkeypatch
):
    # lstat answers for another regular file of the same size, as after a swap between the calls.
    seen = tmp_path / "seen"
    seen.write_bytes(b"seen-text\n")
    opened = tmp_path / "opened"
    opened.write_bytes(b"read-text\n")
    real = git_shadow.lstat_or_none
    monkeypatch.setattr(
        git_shadow,
        "lstat_or_none",
        lambda path: real(str(seen)) if path == str(opened) else real(path),
    )
    assert git_shadow.read_plain(str(opened), 1024) is None
    assert git_shadow.read_plain(str(seen), 1024) == b"seen-text\n"


@pytest.mark.skipif(WINDOWS, reason="O_NOFOLLOW is a flag of Linux and macOS")
def test_given_a_link_that_lstat_reported_as_its_target_when_it_is_read_then_the_open_does_not_follow_it(
    tmp_path, monkeypatch
):
    target = tmp_path / "target"
    target.write_bytes(b"outside\n")
    link = tmp_path / "link"
    link.symlink_to(target)
    monkeypatch.setattr(git_shadow, "lstat_or_none", os.stat)
    assert git_shadow.read_plain(str(link), 1024) is None


# --- generations, without git ----------------------------------------------------------------


def hand_made_repository(base: Path) -> Path:
    """A repository written by hand: what git init and one commit leave, minus the objects."""
    root = base / "repo"
    files = {
        ".git/HEAD": "ref: refs/heads/main\n",
        ".git/config": "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n"
        '[remote "origin"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
        "[core]\n\tpager = tlmark\n",
        ".git/refs/heads/main": SHA1 + "\n",
        ".git/refs/tags/v1": "b" * 40 + "\n",
        ".git/packed-refs": f"# pack-refs with: peeled \n{'c' * 40} refs/heads/old\n",
        ".git/index": "DIRC-made-up-index",
        ".git/info/exclude": "*.log\n",
        ".git/shallow": "d" * 40 + "\n",
        ".git/ORIG_HEAD": SHA1 + "\n",
        ".git/hooks/post-index-change": "#!/bin/sh\n",
        ".git/logs/HEAD": "".join(
            f"{'0' * 40} {SHA1} A <a@b> 1 +0000\tline {n}\n" for n in range(9000)
        ),
        "a.txt": "alpha\n",
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
    (root / ".git" / "objects" / "info").mkdir(parents=True)
    (root / ".git" / "objects" / "pack").mkdir()
    return Path(os.path.realpath(root))


@pytest.fixture
def builder(tmp_path):
    made = git_shadow.ShadowBuilder(
        base=str(tmp_path / "shadow-parent-holder"), list_index=NO_ENTRIES
    )
    (tmp_path / "shadow-parent-holder").mkdir()
    yield made
    made.close()


def test_given_a_served_folder_when_a_generation_is_built_then_it_holds_the_checked_copies_and_nothing_else(
    tmp_path, builder
):
    root = hand_made_repository(tmp_path)
    shadow = builder.shadow_for(str(root))
    generation = Path(shadow.generation)
    assert shadow.git_dir == shadow.generation.replace("\\", "/") and "\\" not in shadow.git_dir
    assert shadow.env == {"GIT_DIR": shadow.git_dir, "GIT_WORK_TREE": str(root)}
    assert not git_shadow._inside(shadow.generation, str(root))
    names = sorted(
        path.relative_to(generation).as_posix() for path in generation.rglob("*") if path.is_file()
    )
    assert names == [
        "HEAD",
        "ORIG_HEAD",
        "config",
        "index",
        "info/exclude",
        "logs/HEAD",
        "objects/info/alternates",
        "packed-refs",
        "shallow",
    ]
    config = (generation / "config").read_text(encoding="utf-8")
    assert f'program = "{shadow.git_dir}/no-signature-program"' in config
    assert "pager" not in config and "filemode = false" in config
    assert '[remote "origin"]' in config
    alternates = (generation / "objects" / "info" / "alternates").read_bytes()
    assert alternates == ((root / ".git" / "objects").as_posix() + "\n").encode()
    assert (generation / "packed-refs").read_text(encoding="utf-8") == (
        f"# pack-refs with: sorted \n{SHA1} refs/heads/main\n{'c' * 40} refs/heads/old\n"
        f"{'b' * 40} refs/tags/v1\n"
    )
    source, copy = os.stat(root / ".git" / "index"), os.stat(generation / "index")
    assert copy.st_mtime_ns == source.st_mtime_ns
    tail = (generation / "logs" / "HEAD").read_bytes()
    assert 0 < len(tail) <= git_shadow.LOG_TAIL and tail.endswith(b"line 8999\n")
    assert tail.startswith(b"0" * 40)


@pytest.mark.parametrize("name", ["info/exclude", "shallow", "ORIG_HEAD", "logs/HEAD"])
def test_given_an_optional_file_that_is_a_link_when_a_generation_is_built_then_it_is_absent(
    tmp_path, builder, name
):
    root = hand_made_repository(tmp_path)
    outside = tmp_path / "outside-file"
    outside.write_text("OUTSIDE-TOKEN\n", encoding="utf-8")
    (root / ".git" / name).unlink()
    make_link(root / ".git" / name, outside, "file")
    generation = Path(builder.shadow_for(str(root)).generation)
    assert not (generation / name).exists()
    assert all(
        b"OUTSIDE-TOKEN" not in path.read_bytes()
        for path in generation.rglob("*")
        if path.is_file()
    )


@pytest.mark.parametrize("folder, name", [("logs", "HEAD"), ("info", "exclude")])
def test_given_the_folder_of_an_optional_file_as_a_link_when_a_generation_is_built_then_the_file_is_absent(
    tmp_path, builder, folder, name
):
    root = hand_made_repository(tmp_path)
    outside = tmp_path / "outside-folder"
    outside.mkdir()
    (outside / name).write_text("OUTSIDE-TOKEN\n", encoding="utf-8")
    shutil.rmtree(root / ".git" / folder)
    make_link(root / ".git" / folder, outside, "dir")
    generation = Path(builder.shadow_for(str(root)).generation)
    assert not (generation / folder / name).exists()
    assert all(
        b"OUTSIDE-TOKEN" not in path.read_bytes()
        for path in generation.rglob("*")
        if path.is_file()
    )


def test_given_a_link_inside_refs_when_a_generation_is_built_then_the_folder_is_not_served(
    tmp_path, builder
):
    root = hand_made_repository(tmp_path)
    outside = tmp_path / "outside-ref"
    outside.write_text(SHA1 + "\n", encoding="utf-8")
    make_link(root / ".git" / "refs" / "heads" / "linked", outside, "file")
    with pytest.raises(git_shadow.NotServed) as refused:
        builder.shadow_for(str(root))
    assert refused.value.reason == "refs"


def test_given_a_folder_link_inside_refs_when_a_generation_is_built_then_the_folder_is_not_served(
    tmp_path, builder
):
    root = hand_made_repository(tmp_path)
    (tmp_path / "outside-refs").mkdir()
    (tmp_path / "outside-refs" / "x").write_text(SHA1 + "\n", encoding="utf-8")
    make_link(root / ".git" / "refs" / "heads" / "linked", tmp_path / "outside-refs", "dir")
    with pytest.raises(git_shadow.NotServed) as refused:
        builder.shadow_for(str(root))
    assert refused.value.reason == "refs"


@pytest.mark.parametrize(
    ("where", "kind"),
    [
        ("objects/ab", "dir"),
        ("objects/pack/pack-1.pack", "file"),
        ("objects/ab/cdef", "file"),
        ("objects/info/commit-graphs", "dir"),
    ],
)
def test_given_a_link_anywhere_in_the_object_store_when_a_generation_is_built_then_the_folder_is_not_served(
    tmp_path, builder, where, kind
):
    root = hand_made_repository(tmp_path)
    sibling = tmp_path / "sibling-store"
    (sibling / "ab").mkdir(parents=True)
    (sibling / "blob").write_bytes(b"sibling object\n")
    place = root / ".git" / where
    place.parent.mkdir(parents=True, exist_ok=True)
    make_link(place, sibling / "ab" if kind == "dir" else sibling / "blob", kind)
    with pytest.raises(git_shadow.NotServed) as refused:
        builder.shadow_for(str(root))
    assert refused.value.reason == "objects"


def test_given_an_index_name_that_starts_with_a_byte_order_mark_below_a_link_leading_outside_when_a_generation_is_built_then_it_is_not_served(
    tmp_path,
):
    """The name keeps its U+FEFF in both runtimes, so the folder looked at is the link itself."""
    root = hand_made_repository(tmp_path)
    folder = chr(0xFEFF) + "l"
    (tmp_path / "outside-folder").mkdir()
    (tmp_path / "outside-folder" / "secret.txt").write_text("secret\n", encoding="utf-8")
    make_link(root / folder, tmp_path / "outside-folder", "dir")
    listing = b"100644 " + b"a" * 40 + b" 0\t" + f"{folder}/secret.txt".encode() + b"\0"
    (tmp_path / "shadow-parent").mkdir()
    made = git_shadow.ShadowBuilder(
        base=str(tmp_path / "shadow-parent"), list_index=lambda generation: listing
    )
    try:
        with pytest.raises(git_shadow.NotServed) as refused:
            made.shadow_for(str(root))
    finally:
        made.close()
    assert refused.value.reason == "index-link"


def test_given_plain_folders_and_files_in_the_object_store_when_a_generation_is_built_then_it_is_served(
    tmp_path, builder
):
    root = hand_made_repository(tmp_path)
    (root / ".git" / "objects" / "ab").mkdir()
    (root / ".git" / "objects" / "ab" / "cdef").write_bytes(b"x")
    (root / ".git" / "objects" / "pack" / "pack-1.pack").write_bytes(b"PACK")
    assert builder.shadow_for(str(root)) is not None


def test_given_a_folder_without_git_data_or_not_served_when_asked_then_none_or_the_reason(
    tmp_path, builder
):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert builder.shadow_for(os.path.realpath(plain)) is None
    root = hand_made_repository(tmp_path)
    (root / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 2\n", "utf-8")
    with pytest.raises(git_shadow.NotServed) as refused:
        builder.shadow_for(str(root))
    assert refused.value.reason == "format-version"


def test_given_a_base_inside_the_reviewed_folder_when_asked_then_it_is_not_served(tmp_path):
    root = hand_made_repository(tmp_path)
    inside = git_shadow.ShadowBuilder(base=str(root), list_index=NO_ENTRIES)
    try:
        with pytest.raises(git_shadow.NotServed) as refused:
            inside.shadow_for(str(root))
        assert refused.value.reason == "shadow-inside-root"
    finally:
        inside.close()


def test_given_a_base_in_a_sibling_folder_whose_name_starts_with_the_reviewed_folder_name_when_asked_then_it_is_served(
    tmp_path,
):
    root = hand_made_repository(tmp_path)
    beside_parent = tmp_path / "repo-shadow"
    beside_parent.mkdir()
    beside = git_shadow.ShadowBuilder(base=str(beside_parent), list_index=NO_ENTRIES)
    try:
        made = beside.shadow_for(str(root))
        assert os.path.normcase(made.generation).startswith(
            os.path.normcase(os.path.realpath(beside_parent)) + os.sep
        )
    finally:
        beside.close()


def test_given_a_reviewed_folder_spelled_through_a_link_to_a_folder_outside_the_base_when_asked_then_it_is_served(
    tmp_path, builder
):
    root = hand_made_repository(tmp_path)
    alias = tmp_path / "alias"
    make_link(alias, root, "dir")
    made = builder.shadow_for(str(alias))
    assert made is not None
    assert made.work_tree == str(alias)


# A link gives one folder a second spelling, as an 8.3 short name does on a volume that makes them;
# the command line passes os.path.realpath of the root, but the builder does not rely on it.
def test_given_a_reviewed_folder_spelled_through_a_link_that_holds_the_base_when_asked_then_it_is_not_served(
    tmp_path,
):
    root = hand_made_repository(tmp_path / "real")
    alias = tmp_path / "alias"
    make_link(alias, root, "dir")
    inside = git_shadow.ShadowBuilder(base=str(root), list_index=NO_ENTRIES)
    try:
        with pytest.raises(git_shadow.NotServed) as refused:
            inside.shadow_for(str(alias))
        assert refused.value.reason == "shadow-inside-root"
    finally:
        inside.close()


def test_given_a_reviewed_folder_inside_the_base_spelled_through_a_link_when_asked_then_it_is_not_served(
    tmp_path, builder
):
    base = Path(builder.base)
    hand_made_repository(base)
    alias = tmp_path / "alias"
    make_link(alias, base, "dir")
    with pytest.raises(git_shadow.NotServed) as refused:
        builder.shadow_for(str(alias / "repo"))
    assert refused.value.reason == "shadow-inside-root"


def test_given_a_folder_without_git_data_that_holds_the_base_when_asked_then_it_has_no_git_data(
    tmp_path,
):
    # A drive's root or a home folder holds the temporary folder: with no .git no generation is
    # used, so where the base lies does not matter.
    root = tmp_path / "plain"
    (root / "tmp").mkdir(parents=True)
    inside = git_shadow.ShadowBuilder(base=str(root / "tmp"), list_index=NO_ENTRIES)
    try:
        assert inside.shadow_for(os.path.realpath(root)) is None
    finally:
        inside.close()


def age(root: Path) -> None:
    """Every folder and file of the repository gets an old time, so a change shows."""
    for path in [root, *root.rglob("*")]:
        os.utime(path, (OLD, OLD))


def replace_file(path: Path, text: str) -> None:
    """Write a file the way git writes a ref: a lock file renamed over it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(path.name + ".lock")
    lock.write_text(text, encoding="utf-8")
    os.replace(lock, path)


CHANGES = {
    "commit": lambda root: (
        replace_file(root / ".git" / "refs" / "heads" / "main", "e" * 40 + "\n"),
        replace_file(root / ".git" / "index", "DIRC-another-index"),
    ),
    "new-branch": lambda root: replace_file(
        root / ".git" / "refs" / "heads" / "topic", SHA1 + "\n"
    ),
    "update-ref-in-a-new-folder": lambda root: replace_file(
        root / ".git" / "refs" / "notes" / "commits", SHA1 + "\n"
    ),
    "delete": lambda root: (root / ".git" / "refs" / "tags" / "v1").unlink(),
    "pack-refs": lambda root: (
        replace_file(root / ".git" / "packed-refs", f"{SHA1} refs/heads/main\n"),
        (root / ".git" / "refs" / "heads" / "main").unlink(),
    ),
    "checkout": lambda root: replace_file(root / ".git" / "HEAD", "ref: refs/heads/old\n"),
}


@pytest.mark.parametrize("change", list(CHANGES))
def test_given_a_repository_change_when_the_fingerprint_is_taken_again_then_it_differs(
    tmp_path, change
):
    root = hand_made_repository(tmp_path)
    age(root)
    before = git_shadow.fingerprint(git_shadow.classify(str(root)))
    assert git_shadow.fingerprint(git_shadow.classify(str(root))) == before
    CHANGES[change](root)
    assert git_shadow.fingerprint(git_shadow.classify(str(root))) != before


def test_given_an_unchanged_repository_when_asked_again_then_the_generation_is_reused_and_a_change_makes_a_new_one(
    tmp_path, builder
):
    root = hand_made_repository(tmp_path)
    age(root)
    first = builder.shadow_for(str(root))
    assert builder.shadow_for(str(root)) == first
    made = [first.generation]
    for number in range(4):
        age(root)
        replace_file(root / ".git" / "refs" / "heads" / f"b{number}", SHA1 + "\n")
        made.append(builder.shadow_for(str(root)).generation)
    assert len(set(made)) == 5
    kept = [path for path in made if os.path.isdir(path)]
    assert kept == made[-git_shadow.KEPT_GENERATIONS :]


def append_bytes(path: Path, data: bytes) -> None:
    with path.open("ab") as handle:
        handle.write(data)


TAMPERS = {
    "config-appended": lambda generation: append_bytes(
        Path(generation, "config"), b"[pretty]\n\tmine = format:TAMPERED-%h\n"
    ),
    "same-size-head": lambda generation: Path(generation, "HEAD").write_bytes(
        Path(generation, "HEAD").read_bytes().replace(b"main", b"evil")
    ),
    "attributes-added": lambda generation: Path(generation, "info", "attributes").write_text(
        "* diff=tampered\n"
    ),
    "hooks-folder-added": lambda generation: Path(generation, "hooks").mkdir(),
    "config-worktree-added": lambda generation: Path(generation, "config.worktree").write_text(
        "[core]\n\tbare = true\n"
    ),
    "file-removed": lambda generation: Path(generation, "packed-refs").unlink(),
}


@pytest.mark.parametrize("tamper", list(TAMPERS))
def test_given_a_generation_changed_after_its_build_when_asked_again_then_it_is_built_again_as_it_was(
    tmp_path, builder, tamper
):
    """Each file the builder wrote is recorded with its size and hash and verified before the
    generation is handed out again (before each git start): another local principal that could
    write there changes nothing git reads."""
    root = hand_made_repository(tmp_path)
    first = builder.shadow_for(str(root))
    files = {
        path.relative_to(first.generation).as_posix(): path.read_bytes()
        for path in Path(first.generation).rglob("*")
        if path.is_file()
    }
    TAMPERS[tamper](first.generation)
    again = builder.shadow_for(str(root))
    rebuilt = {
        path.relative_to(again.generation).as_posix(): path.read_bytes()
        for path in Path(again.generation).rglob("*")
        if path.is_file()
    }
    assert rebuilt == files
    assert not Path(again.generation, "hooks").exists()


def test_given_a_file_of_the_generation_changed_while_git_lists_its_index_when_the_build_ends_then_it_is_never_handed_out(
    tmp_path,
):
    """The record is taken before any git starts, from the bytes the builder wrote; git reads the
    generation's configuration while it lists the index, so a change in that time is refused."""
    root = hand_made_repository(tmp_path)
    (tmp_path / "parent").mkdir()

    def tampering(generation: str) -> bytes:
        append_bytes(Path(generation, "config"), b"[core]\n\tfsmonitor = tlmark-fsmonitor\n")
        return b""

    made = git_shadow.ShadowBuilder(base=str(tmp_path / "parent"), list_index=tampering)
    try:
        with pytest.raises(git_shadow.NotServed):
            made.shadow_for(str(root))
        assert [entry.name for entry in Path(made.base).iterdir()] == [git_shadow.HELD_NAME]
    finally:
        made.close()


def test_given_a_file_changed_between_the_builders_write_and_its_record_when_the_build_ends_then_it_is_never_handed_out(
    tmp_path, builder, monkeypatch
):
    root = hand_made_repository(tmp_path)
    real = git_shadow.build_generation

    def build_then_tamper(root, classification, generation, user=()):
        real(root, classification, generation, user)
        append_bytes(Path(generation, "config"), b"[core]\n\tfsmonitor = tlmark-fsmonitor\n")

    monkeypatch.setattr(git_shadow, "build_generation", build_then_tamper)
    with pytest.raises(git_shadow.NotServed):
        builder.shadow_for(str(root))
    monkeypatch.setattr(git_shadow, "build_generation", real)
    config = Path(builder.shadow_for(str(root)).generation, "config").read_text("utf-8")
    assert "fsmonitor" not in config


@pytest.mark.parametrize(
    ("before", "after", "marked", "same"),
    [
        ({"index": [1, "a"]}, {"index": [1, "a"]}, False, True),
        ({"index": [1, "a"]}, {"index": [2, "b"]}, False, False),
        ({"index": [1, "a"]}, {"index": [2, "b"]}, True, True),
        ({"index": [1, "a"]}, {"index": [2, "b"], "sharedindex.c": [3, "c"]}, True, True),
        (
            {"index": [1, "a"], "config": [1, "x"]},
            {"index": [2, "b"], "config": [2, "y"]},
            True,
            False,
        ),
        ({"index": [1, "a"]}, {"index": [1, "a"], "info/attributes": [1, "z"]}, True, False),
        ({"index": [1, "a"]}, {}, True, False),
    ],
)
def test_given_a_record_before_git_and_one_after_when_compared_then_only_gits_own_index_writes_are_allowed(
    before, after, marked, same
):
    built = {"folders": ["info"], "files": before}
    assert git_shadow.unchanged_by_git(built, {"folders": ["info"], "files": after}, marked) is same
    assert not git_shadow.unchanged_by_git(built, {"folders": ["hooks"], "files": before}, marked)


def protected_builder(tmp_path: Path, protect) -> git_shadow.ShadowBuilder:
    (tmp_path / "protected-parent").mkdir(exist_ok=True)
    return git_shadow.ShadowBuilder(
        base=str(tmp_path / "protected-parent"),
        list_index=NO_ENTRIES,
        protect_folder=protect,
        mkdtemp_owner_only=False,
    )


def test_given_a_python_whose_mkdtemp_is_not_owner_only_when_the_base_is_made_then_it_gets_the_owner_only_list_once_before_anything_is_written(
    tmp_path,
):
    root = hand_made_repository(tmp_path)
    seen = []
    made = protected_builder(tmp_path, lambda base: seen.append((base, os.listdir(base))))
    try:
        first = made.shadow_for(str(root))
        made.shadow_for(str(root))
        # The grant is given mkdtemp's spelling of the folder (an 8.3 name where TEMP is spelled
        # so, as on GitHub's Windows runner); made.base is its real path.
        assert [(os.path.realpath(base), names) for base, names in seen] == [(made.base, [])]
        assert git_shadow._inside(first.generation, made.base)
    finally:
        made.close()


def _fail(base):
    raise subprocess.CalledProcessError(1, ["icacls"])


def _plant(base):
    Path(base, "config").write_text("x", encoding="utf-8")


def _swap(base):
    os.rename(base, base + "-moved")
    os.mkdir(base)


@pytest.mark.parametrize("protect", [_fail, _plant, _swap], ids=["fails", "planted", "swapped"])
def test_given_the_grant_failing_or_the_base_changed_before_it_when_the_base_is_made_then_no_generation_is_built_and_the_base_is_removed(
    tmp_path, protect
):
    root = hand_made_repository(tmp_path)
    made = protected_builder(tmp_path, protect)
    try:
        with pytest.raises((git_shadow.NotServed, subprocess.CalledProcessError)):
            made.shadow_for(str(root))
        left = [n for n in os.listdir(tmp_path / "protected-parent") if not n.endswith("-moved")]
        assert left == []
    finally:
        made.close()


def link_folder(link: Path, target: Path) -> None:
    """A link to a folder: a junction on Windows (no privilege needed), a symlink elsewhere."""
    if WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.mark.parametrize("owner_only", [True, False], ids=["owner-only", "granted"])
def test_given_the_folder_mkdtemp_made_swapped_for_a_link_before_the_builder_looked_when_the_base_is_made_then_it_is_refused_and_nothing_is_written_through_it(
    tmp_path, monkeypatch, owner_only
):
    """The identity of the base is taken from the path mkdtemp returned, before anything follows a
    link: a junction put in its place (to a folder another account owns) is refused."""
    root = hand_made_repository(tmp_path)
    (tmp_path / "parent").mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "keep.txt").write_text("kept", encoding="ascii")

    def swapped(prefix=None, dir=None):
        made = Path(dir, f"{prefix}swapped")
        link_folder(made, elsewhere)
        return str(made)

    monkeypatch.setattr(tempfile, "mkdtemp", swapped)
    made = git_shadow.ShadowBuilder(
        base=str(tmp_path / "parent"),
        list_index=NO_ENTRIES,
        protect_folder=lambda base: None,
        mkdtemp_owner_only=owner_only,
    )
    try:
        with pytest.raises(git_shadow.NotServed):
            made.shadow_for(str(root))
        assert [entry.name for entry in elsewhere.iterdir()] == ["keep.txt"]
    finally:
        made.close()


def test_given_the_base_replaced_by_another_folder_after_a_build_when_asked_again_then_the_outside_refusal_answers_and_nothing_is_built_there(
    tmp_path, builder, monkeypatch
):
    """Before every hand-out and every build the base must still be the folder made at the first
    use (its file number, not a link): a folder put in its place is refused, never built into."""
    root = hand_made_repository(tmp_path)
    builder.shadow_for(str(root))
    base = builder.base
    other = tmp_path / "another-folder"
    other.mkdir()
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        if os.path.normcase(os.fspath(path)) == os.path.normcase(base):
            return real_lstat(other)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(git_shadow.NotServed):
        builder.shadow_for(str(root))
    age(root)
    replace_file(root / ".git" / "refs" / "heads" / "changed", SHA1 + "\n")
    with pytest.raises(git_shadow.NotServed):
        builder.shadow_for(str(root))
    assert list(other.iterdir()) == []


@pytest.mark.skipif(WINDOWS, reason="on Windows the builder holds a file in the base, so no rename")
def test_given_the_base_renamed_and_a_folder_made_in_its_place_when_asked_again_then_the_outside_refusal_answers_and_the_new_folder_stays_empty(
    tmp_path, builder
):
    root = hand_made_repository(tmp_path)
    builder.shadow_for(str(root))
    base = builder._base
    os.rename(base, base + "-moved")
    os.mkdir(base)
    try:
        with pytest.raises(git_shadow.NotServed):
            builder.shadow_for(str(root))
        assert os.listdir(base) == []
    finally:
        os.rmdir(base)
        os.rename(base + "-moved", base)


@pytest.mark.skipif(
    not WINDOWS, reason="Windows refuses to rename a folder that holds an open file"
)
def test_given_a_builder_that_made_its_base_when_the_base_or_the_folder_above_it_is_renamed_then_windows_refuses_until_the_builder_closes(
    tmp_path, builder
):
    """The builder holds a file open in its base for its life, so the base cannot be moved away and
    replaced by an account that may rename entries of TEMP, nor TEMP itself."""
    root = hand_made_repository(tmp_path)
    builder.shadow_for(str(root))
    base = builder.base
    parent = os.path.dirname(base)
    for folder in (base, parent):
        with pytest.raises(PermissionError):
            os.rename(folder, folder + "-moved")
    assert builder.shadow_for(str(root)) is not None
    builder.close()
    assert not os.path.exists(base)
    os.rename(parent, parent + "-moved")
    os.rename(parent + "-moved", parent)


def test_given_a_base_folder_another_principal_may_use_when_the_base_is_made_then_it_is_refused_and_removed(
    tmp_path, monkeypatch
):
    """The base is read back after its making, never trusted from mkdtemp or the grant: here
    mkdtemp's stand-in makes a plain folder (on Windows one that inherits its parent's entries, on
    Linux and macOS one the umask leaves open to others) and the grant does nothing."""
    root = hand_made_repository(tmp_path)
    (tmp_path / "parent").mkdir()

    def plain(prefix=None, dir=None):
        made = os.path.join(dir, f"{prefix}plain")
        os.mkdir(made)
        if not WINDOWS:
            os.chmod(made, 0o755)
        return made

    monkeypatch.setattr(tempfile, "mkdtemp", plain)
    made = protected_builder(tmp_path, lambda base: None)
    try:
        with pytest.raises(git_shadow.NotServed):
            made.shadow_for(str(root))
        assert os.listdir(tmp_path / "parent") == []
    finally:
        made.close()


@pytest.mark.skipif(not WINDOWS, reason="an access list of Windows")
def test_given_an_entry_another_account_left_on_the_folder_before_the_grant_when_the_base_is_made_then_the_grant_removes_it_and_it_serves(
    tmp_path, monkeypatch
):
    """icacls /grant:r replaces only the entries it names, so an explicit entry for another account
    survives it alone; the grant's /reset removes every explicit entry first, and the read-back
    then sees exactly the owner-only list."""
    root = hand_made_repository(tmp_path)
    monkeypatch.setattr(
        tempfile, "mkdtemp", lambda prefix=None, dir=None: _plain_folder(dir, f"{prefix}left")
    )

    def left_then_granted(base: str) -> None:
        _icacls(base, "/grant", "*S-1-1-0:(OI)(CI)M")
        git_shadow.protect_folder(base)

    made = protected_builder(tmp_path, left_then_granted)
    try:
        first = made.shadow_for(str(root))
        assert git_shadow._inside(first.generation, made.base)
        assert "WD)" not in saved_access_list(made.base)
    finally:
        made.close()


@pytest.mark.skipif(not WINDOWS, reason="an access list of Windows")
def test_given_an_entry_for_another_account_added_after_the_grant_when_the_base_is_made_then_the_read_back_refuses_it(
    tmp_path, monkeypatch
):
    """The grant's exit codes prove nothing: the access list icacls leaves is read back, and a
    fourth entry is refused."""
    root = hand_made_repository(tmp_path)
    monkeypatch.setattr(
        tempfile, "mkdtemp", lambda prefix=None, dir=None: _plain_folder(dir, f"{prefix}added")
    )

    def granted_then_added(base: str) -> None:
        git_shadow.protect_folder(base)
        _icacls(base, "/grant", "*S-1-1-0:(OI)(CI)M")

    made = protected_builder(tmp_path, granted_then_added)
    try:
        with pytest.raises(git_shadow.NotServed):
            made.shadow_for(str(root))
        assert os.listdir(tmp_path / "protected-parent") == []
    finally:
        made.close()


def _plain_folder(parent: str, name: str) -> str:
    made = os.path.join(parent, name)
    os.mkdir(made)
    return made


def _icacls(*args: str) -> None:
    subprocess.run(["icacls", *args], check=True, stdin=subprocess.DEVNULL, capture_output=True)


def saved_access_list(folder: str) -> str:
    """A folder's own access list as SDDL, saved by icacls into folder/access-list, then removed."""
    saved = os.path.join(folder, "access-list")
    try:
        _icacls(folder, "/save", saved)
        text = Path(saved).read_bytes().decode("utf-16-le").replace(chr(0xFEFF), "")
        return text.splitlines()[1]
    finally:
        if os.path.exists(saved):
            os.remove(saved)


@pytest.mark.skipif(not WINDOWS, reason="an access list of Windows")
def test_given_a_base_whose_entries_are_explicit_copies_of_its_parents_as_on_githubs_windows_runner_when_the_base_is_made_with_the_real_grant_then_it_serves(
    tmp_path, monkeypatch
):
    """GitHub's Windows runner gives every folder made in its TEMP explicit copies of its parent's
    entries, none marked inherited, which icacls /inheritance:r keeps and /grant:r replaces only for
    the three SIDs it names (CI run 47473613699); the grant's /reset removes them first. Here the
    parent passes Authenticated Users down and the stand-in for mkdtemp turns the inherited entries
    into explicit copies (icacls /inheritance:d); the builder's own grant and read-back are real (a
    Python older than 3.12.4)."""
    root = hand_made_repository(tmp_path)
    parent = tmp_path / "protected-parent"
    parent.mkdir()
    _icacls(str(parent), "/grant", "*S-1-5-11:(OI)(CI)RX")

    def explicit(prefix=None, dir=None):
        made = _plain_folder(dir, f"{prefix}explicit")
        _icacls(made, "/inheritance:d")
        before = saved_access_list(made)
        assert "(A;OICI;0x1200a9;;;AU)" in before, before
        return made

    monkeypatch.setattr(tempfile, "mkdtemp", explicit)
    made = protected_builder(tmp_path, git_shadow.protect_folder)
    try:
        first = made.shadow_for(str(root))
        assert git_shadow._inside(first.generation, made.base)
        assert ";AU)" not in saved_access_list(made.base)
    finally:
        made.close()


def _explicit_foreign_entry(sddl: str) -> bool:
    """Whether an SDDL access list holds an entry not marked inherited for a SID other than the
    three of the owner-only list."""
    for entry in re.findall(r"\(([^()]*)\)", sddl):
        parts = entry.split(";")
        if "ID" not in parts[1] and parts[5] not in ("SY", "BA", "OW"):
            return True
    return False


def _folder_link(link: str, target: Path, kind: str) -> None:
    """A link at link to the folder target: a junction, or a symbolic link to a folder."""
    if kind == "junction":
        import _winapi

        _winapi.CreateJunction(str(target), link)
    else:
        os.symlink(target, link, target_is_directory=True)


@pytest.mark.skipif(not WINDOWS, reason="an access list of Windows")
@pytest.mark.parametrize("kind", ["junction", "symbolic-link"])
def test_given_the_folder_mkdtemp_made_swapped_for_a_link_to_another_protected_folder_before_the_real_grant_when_the_base_is_made_then_that_folders_access_list_is_unchanged_and_the_base_is_refused(
    tmp_path, kind
):
    """Another account that TEMP lets rename entries could swap the folder mkdtemp made for a link
    to a protected folder of this user's (another builder's base) while icacls starts. Each icacls
    call of the real grant (a Python older than 3.12.4) must then act on the link, never on the
    folder it leads to (a /reset there would open that folder to its parent's entries). icacls never
    follows a junction (measured). The other folder holds explicit entries the grant keeps and a
    /reset would remove."""
    root = hand_made_repository(tmp_path)
    other = tmp_path / "other-base"
    other.mkdir()
    try:
        _folder_link(str(tmp_path / "link-probe"), other, kind)
    except OSError:
        pytest.skip("this account may not make a symbolic link")
    # pytest's own temporary folder may already be owner-only: Guests may read the other folder.
    _icacls(str(other), "/inheritance:d")
    _icacls(str(other), *git_shadow.OWNER_ONLY_GRANT, "/L")
    _icacls(str(other), "/grant", "*S-1-5-32-546:(OI)(CI)R", "/L")
    before = saved_access_list(str(other))
    assert _explicit_foreign_entry(before), before

    def swapped_then_granted(base: str) -> None:
        os.rmdir(base)
        _folder_link(base, other, kind)
        git_shadow.protect_folder(base)

    made = protected_builder(tmp_path, swapped_then_granted)
    try:
        with pytest.raises(git_shadow.NotServed):
            made.shadow_for(str(root))
        assert saved_access_list(str(other)) == before
        assert os.listdir(other) == []
        assert os.listdir(tmp_path / "protected-parent") == []
    finally:
        made.close()


def test_given_the_base_being_made_when_its_access_list_is_read_back_then_the_builder_already_holds_its_file_in_it(
    tmp_path,
):
    """The read-back must read the folder mkdtemp made: before the builder holds its file there,
    another account that may rename entries of TEMP could put another folder in its place for the
    read alone and the folder mkdtemp made back afterwards (same file number). On Windows no
    folder that holds an open file can be renamed."""
    root = hand_made_repository(tmp_path)
    seen = []

    def read_back(base: str) -> bool:
        seen.append(os.listdir(base))
        if WINDOWS:
            with pytest.raises(PermissionError):
                os.rename(base, base + "-moved")
        return True

    (tmp_path / "protected-parent").mkdir()
    made = git_shadow.ShadowBuilder(
        base=str(tmp_path / "protected-parent"),
        list_index=NO_ENTRIES,
        protect_folder=lambda base: None,
        mkdtemp_owner_only=False,
        owner_only=read_back,
    )
    try:
        made.shadow_for(str(root))
        assert seen == [[git_shadow.HELD_NAME]]
    finally:
        made.close()


@pytest.mark.skipif(not WINDOWS, reason="a junction and the final path of a handle are Windows's")
@pytest.mark.parametrize("owner_only_mkdtemp", [True, False], ids=["mkdtemp", "icacls"])
def test_given_windows_and_another_account_that_sends_the_held_files_open_into_its_own_folder_when_the_base_is_made_then_it_is_refused_and_nothing_of_the_builders_is_left(
    tmp_path, monkeypatch, owner_only_mkdtemp
):
    """Another account that may delete entries of TEMP could rename the folder mkdtemp made away
    for the held file's open alone, put a junction to a folder of its own in its place and put the
    folder back; before Python 3.12.4 one that opened the empty folder for its attributes before
    the grant could turn it into a junction instead (the review of 4ac737b). Either way the held
    file lies in that account's folder and the base stays empty and unpinned. The stand-in opens
    the held file where the junction would have sent it; the folder mkdtemp made and its read-back
    are real."""
    root = hand_made_repository(tmp_path)
    theirs = tmp_path / "their-folder"
    theirs.mkdir()
    real_open = open

    def through_their_junction(file, *args, **kwargs):
        if os.path.basename(os.fspath(file)) == git_shadow.HELD_NAME:
            return real_open(theirs / git_shadow.HELD_NAME, *args, **kwargs)
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(git_shadow, "open", through_their_junction, raising=False)
    (tmp_path / "protected-parent").mkdir()
    made = git_shadow.ShadowBuilder(
        base=str(tmp_path / "protected-parent"),
        list_index=NO_ENTRIES,
        mkdtemp_owner_only=owner_only_mkdtemp,
    )
    try:
        with pytest.raises(git_shadow.NotServed) as refused:
            made.shadow_for(str(root))
        assert refused.value.reason == "base"
        assert os.listdir(theirs) == [git_shadow.HELD_NAME]
        assert os.listdir(tmp_path / "protected-parent") == []
    finally:
        made.close()


def test_given_a_python_whose_mkdtemp_is_owner_only_when_the_base_is_made_then_no_list_is_set(
    tmp_path,
):
    root = hand_made_repository(tmp_path)
    (tmp_path / "parent").mkdir()
    made = git_shadow.ShadowBuilder(
        base=str(tmp_path / "parent"),
        list_index=NO_ENTRIES,
        protect_folder=lambda base: pytest.fail("protected"),
        mkdtemp_owner_only=True,
    )
    try:
        assert made.shadow_for(str(root)) is not None
    finally:
        made.close()


def access_entries(folder: str) -> list[str]:
    """The entries of a folder's access list as icacls prints them (read only), one per line."""
    shown = subprocess.run(
        ["icacls", folder], capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL
    ).stdout
    return [line.strip().rsplit(" ", 1)[-1] for line in shown.splitlines() if ":(" in line]


@pytest.mark.skipif(not WINDOWS, reason="an access list of Windows")
def test_given_a_folder_that_inherits_its_parents_list_when_the_grant_is_given_then_only_three_entries_are_left_none_inherited(
    tmp_path,
):
    folder = tmp_path / "plain-folder"
    folder.mkdir()
    git_shadow.protect_folder(str(folder))
    entries = access_entries(str(folder))
    assert len(entries) == 3, entries
    assert not any("(I)" in entry for entry in entries), entries
    # Python's own mkdtemp gives the same list from 3.12.4 on, which the builder relies on there.
    if sys.version_info >= (3, 12, 4):
        made = tempfile.mkdtemp(dir=tmp_path)
        assert sorted(access_entries(made)) == sorted(entries)


def test_given_the_workbench_builder_when_its_grant_is_read_then_it_is_the_command_lines_word_for_word():
    source = (Path(__file__).parents[1] / "web" / "lib" / "git-shadow.cjs").read_text("utf-8")
    block = re.search(r"const OWNER_ONLY_GRANT = \[(.*?)\];", source, re.DOTALL)
    assert block is not None
    assert tuple(re.findall(r"'([^']*)'", block.group(1))) == git_shadow.OWNER_ONLY_GRANT


def test_given_the_workbench_builder_when_the_closing_word_of_its_icacls_calls_is_read_then_it_is_the_command_lines():
    source = (Path(__file__).parents[1] / "web" / "lib" / "git-shadow.cjs").read_text("utf-8")
    assert re.findall(r"^const ON_THE_ENTRY = '([^']*)';$", source, re.MULTILINE) == [
        git_shadow.ON_THE_ENTRY
    ]
    assert git_shadow.ON_THE_ENTRY == "/L"


def test_given_the_workbench_builder_when_its_owner_only_entries_are_read_then_they_are_the_command_lines_word_for_word():
    from threatlint.kernel import file_owner

    source = (Path(__file__).parents[1] / "web" / "lib" / "git-shadow.cjs").read_text("utf-8")
    block = re.search(r"const OWNER_ONLY_ACES = \[(.*?)\];", source, re.DOTALL)
    assert block is not None
    assert tuple(re.findall(r"'([^']*)'", block.group(1))) == file_owner.OWNER_ONLY_ACES


def test_given_an_unchanged_generation_when_asked_again_then_it_is_handed_out_without_a_build(
    tmp_path, builder, monkeypatch
):
    root = hand_made_repository(tmp_path)
    first = builder.shadow_for(str(root))
    monkeypatch.setattr(git_shadow, "build_generation", lambda *a, **k: pytest.fail("built"))
    assert builder.shadow_for(str(root)) == first


def test_given_four_calls_at_once_for_one_root_when_they_ask_then_one_generation_is_built(
    tmp_path, builder, monkeypatch
):
    root = hand_made_repository(tmp_path)
    builds = []
    real = git_shadow.build_generation

    def counting(*args, **kwargs):
        builds.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(git_shadow, "build_generation", counting)
    answers = []
    threads = [
        threading.Thread(target=lambda: answers.append(builder.shadow_for(str(root))))
        for _ in range(4)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(builds) == 1 and len(set(answers)) == 1


def test_given_a_build_that_fails_when_asked_again_then_no_half_built_generation_is_used(
    tmp_path, builder, monkeypatch
):
    root = hand_made_repository(tmp_path)

    def failing(root, classification, generation, user=()):
        Path(generation, "HEAD").write_text("half\n", encoding="utf-8")
        raise git_shadow.NotServed("index")

    monkeypatch.setattr(git_shadow, "build_generation", failing)
    with pytest.raises(git_shadow.NotServed):
        builder.shadow_for(str(root))
    assert [entry.name for entry in Path(builder.base).iterdir()] == [git_shadow.HELD_NAME]


def test_given_a_builder_when_it_closes_then_its_base_is_removed(tmp_path):
    root = hand_made_repository(tmp_path)
    made = git_shadow.ShadowBuilder(list_index=NO_ENTRIES)
    shadow = made.shadow_for(str(root))
    base = made.base
    assert Path(shadow.generation).is_relative_to(base)
    made.close()
    assert not os.path.exists(base)


@pytest.mark.skipif(
    WINDOWS, reason="on Windows the base is made only in a private parent (rows below)"
)
def test_given_no_parent_named_when_the_base_is_made_then_it_lies_directly_in_the_temporary_folder():
    """Where a builder that is given no parent makes its base: in the temporary folder, made 0700
    by mkdtemp on Linux and macOS (the sticky bit of /tmp keeps other users from renaming it)."""
    made = git_shadow.ShadowBuilder(list_index=NO_ENTRIES)
    try:
        base = made.base
        assert os.path.normcase(os.path.dirname(base)) == os.path.normcase(
            os.path.realpath(tempfile.gettempdir())
        )
        assert os.path.basename(base).startswith("threatlint-git-shadow-")
        if not WINDOWS:
            assert stat.S_IMODE(os.lstat(base).st_mode) == 0o700
    finally:
        made.close()


# --- the private parent of the base on Windows (the owner's decision of 2026-12-05) ------------

FAKE_USER = "S-1-5-21-1000-2000-3000-1001"
OWNER_ONLY_SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
# TEMP as measured on this machine: a sandbox group may write it and delete its entries.
OPEN_SDDL = (
    "D:PAI(A;OICI;0x1301ff;;;S-1-5-21-1000-2000-3000-1004)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    f"(A;OICI;FA;;;{FAKE_USER})"
)


def places_builder(temp: Path, home: Path, open_to_others=(), *, user=FAKE_USER, **options):
    """A builder that takes the Windows rules with temp and home as its places, whose read of an
    access list answers OPEN_SDDL for each folder of open_to_others and OWNER_ONLY_SDDL for every
    other, and the folders it read."""
    opened = {os.path.normcase(os.path.abspath(each)) for each in open_to_others}
    reads: list[str] = []

    def read_dacl(path: str) -> str:
        reads.append(os.path.normcase(path))
        return OPEN_SDDL if os.path.normcase(path) in opened else OWNER_ONLY_SDDL

    options.setdefault("list_index", NO_ENTRIES)
    made = git_shadow.ShadowBuilder(
        windows=True,
        places=lambda: (str(temp), str(home)),
        read_dacl=read_dacl,
        user_sid=lambda: user,
        **options,
    )
    return made, reads


def profile_with_temp(tmp_path: Path, *parts: str) -> tuple[Path, Path]:
    """A made-up profile folder and a temporary folder at parts below it."""
    home = tmp_path / "profile"
    temp = home.joinpath(*parts) if parts else home / "Temp"
    temp.mkdir(parents=True)
    return home, temp


def private_folder_of(home: Path) -> Path:
    return home.joinpath(*git_shadow.PRIVATE_FOLDER)


def same_folder(left: str | Path, right: str | Path) -> bool:
    return os.path.normcase(os.path.realpath(left)) == os.path.normcase(os.path.realpath(right))


def test_given_windows_and_a_private_temporary_folder_when_the_base_is_made_then_it_lies_there_and_no_private_folder_is_made(
    tmp_path,
):
    home, temp = profile_with_temp(tmp_path, "AppData", "Local", "Temp")
    made, reads = places_builder(temp, home)
    try:
        assert same_folder(os.path.dirname(made.base), temp)
        assert not (home / ".threatlint").exists()
        # Every folder from the temporary folder up to the profile folder, and none above it.
        walked = [temp, temp.parent, temp.parent.parent, home]
        assert reads == [os.path.normcase(os.path.abspath(each)) for each in walked]
    finally:
        made.close()


@pytest.mark.parametrize(
    "open_folder", ["temp", "local", "profile-parent-only"], ids=lambda name: name
)
def test_given_windows_and_a_folder_another_account_may_write_on_the_temporary_folders_way_up_when_the_base_is_made_then_only_one_up_to_the_profile_folder_moves_it(
    tmp_path, open_folder
):
    home, temp = profile_with_temp(tmp_path, "AppData", "Local", "Temp")
    named = {"temp": temp, "local": temp.parent, "profile-parent-only": tmp_path}[open_folder]
    made, _reads = places_builder(temp, home, open_to_others=(named,))
    try:
        parent = os.path.dirname(made.base)
        if open_folder == "profile-parent-only":
            # The walk stops at the profile folder: a folder above it does not count.
            assert same_folder(parent, temp)
        else:
            assert same_folder(parent, private_folder_of(home))
            assert git_shadow.file_owner.owner_only_folder(str(private_folder_of(home)))
    finally:
        made.close()


@pytest.mark.parametrize("root_open", [False, True], ids=["root-private", "root-open"])
def test_given_windows_and_a_temporary_folder_outside_the_profile_folder_when_the_base_is_made_then_every_folder_up_to_the_drive_root_counts(
    tmp_path, root_open
):
    home = tmp_path / "profile"
    home.mkdir()
    temp = tmp_path / "elsewhere" / "Temp"
    temp.mkdir(parents=True)
    anchor = Path(os.path.abspath(tmp_path)).anchor
    made, reads = places_builder(temp, home, open_to_others=(anchor,) if root_open else ())
    try:
        expected = private_folder_of(home) if root_open else temp
        assert same_folder(os.path.dirname(made.base), expected)
        assert os.path.normcase(os.path.abspath(anchor)) in reads
    finally:
        made.close()


@pytest.mark.parametrize("open_folder", ["profile", "threatlint"], ids=lambda name: name)
def test_given_windows_and_neither_the_temporary_folder_nor_the_private_folder_private_when_the_base_is_made_then_it_is_refused_and_no_base_is_made(
    tmp_path, open_folder
):
    home, temp = profile_with_temp(tmp_path)
    top = home / ".threatlint"
    if open_folder == "threatlint":
        top.mkdir()
    named = home if open_folder == "profile" else top
    made, _reads = places_builder(temp, home, open_to_others=(temp, named))
    try:
        with pytest.raises(git_shadow.NotServed) as refused:
            made.base
        assert refused.value.reason == "base"
        assert not private_folder_of(home).exists()
        assert list(temp.iterdir()) == []
        if open_folder == "profile":
            assert not top.exists()
    finally:
        made.close()


def test_given_windows_and_a_temporary_folder_that_is_a_link_when_the_base_is_made_then_it_lies_in_the_private_folder(
    tmp_path,
):
    home, real_temp = profile_with_temp(tmp_path, "real-temp")
    temp = home / "Temp"
    make_link(temp, real_temp, "dir")
    made, _reads = places_builder(temp, home)
    try:
        assert same_folder(os.path.dirname(made.base), private_folder_of(home))
        assert list(real_temp.iterdir()) == []
    finally:
        made.close()


def test_given_windows_and_the_private_folder_as_a_link_when_the_base_is_made_then_it_is_refused_and_nothing_is_written_through_it(
    tmp_path,
):
    home, temp = profile_with_temp(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (home / ".threatlint").mkdir()
    make_link(private_folder_of(home), elsewhere, "dir")
    made, _reads = places_builder(temp, home, open_to_others=(temp,))
    try:
        with pytest.raises(git_shadow.NotServed):
            made.base
        assert list(elsewhere.iterdir()) == []
    finally:
        made.close()


def test_given_windows_and_the_private_folder_left_with_another_access_list_when_the_base_is_made_then_it_gets_the_owner_only_list_again_before_use(
    tmp_path,
):
    home, temp = profile_with_temp(tmp_path)
    private_folder_of(home).mkdir(parents=True)
    granted: list[str] = []
    answers = iter([False])

    def owner_only(path: str) -> bool:
        return next(answers, True) if same_folder(path, private_folder_of(home)) else True

    made, _reads = places_builder(
        temp,
        home,
        open_to_others=(temp,),
        protect_folder=granted.append,
        mkdtemp_owner_only=True,
        owner_only=owner_only,
    )
    try:
        assert same_folder(os.path.dirname(made.base), private_folder_of(home))
        assert [os.path.normcase(each) for each in granted] == [
            os.path.normcase(str(private_folder_of(home)))
        ]
    finally:
        made.close()


def test_given_windows_and_a_private_folder_that_cannot_be_made_owner_only_when_the_base_is_made_then_it_is_refused(
    tmp_path,
):
    home, temp = profile_with_temp(tmp_path)
    made, _reads = places_builder(
        temp,
        home,
        open_to_others=(temp,),
        protect_folder=lambda folder: None,
        mkdtemp_owner_only=True,
        owner_only=lambda path: False,
    )
    try:
        with pytest.raises(git_shadow.NotServed):
            made.base
        assert list(private_folder_of(home).iterdir()) == []
    finally:
        made.close()


def test_given_windows_and_no_user_sid_when_the_base_is_made_then_it_is_refused(tmp_path):
    home, temp = profile_with_temp(tmp_path)
    made, reads = places_builder(temp, home, user=None)
    try:
        with pytest.raises(git_shadow.NotServed):
            made.base
        assert reads == []
        assert list(temp.iterdir()) == []
    finally:
        made.close()


def test_given_linux_or_macos_rules_when_the_base_is_made_then_no_place_or_access_list_is_read_and_it_lies_in_the_temporary_folder(
    tmp_path,
):
    """Linux and macOS (and the hosted Workbench) are unchanged: mkdtemp makes the base 0700 in
    the temporary folder, whose sticky bit keeps other users from renaming it."""
    made = git_shadow.ShadowBuilder(
        list_index=NO_ENTRIES,
        windows=False,
        places=lambda: pytest.fail("places read"),
        read_dacl=lambda path: pytest.fail("access list read"),
        user_sid=lambda: pytest.fail("user read"),
    )
    try:
        assert os.path.normcase(os.path.dirname(made.base)) == os.path.normcase(
            os.path.realpath(tempfile.gettempdir())
        )
    finally:
        made.close()


@pytest.mark.skipif(not WINDOWS, reason="access lists of Windows")
@pytest.mark.parametrize("temp_open", [False, True], ids=["temp-private", "temp-open"])
def test_given_windows_and_the_real_access_lists_when_the_base_is_made_then_it_lies_in_the_temporary_folder_only_while_that_is_private(
    tmp_path, temp_open
):
    """The real reader (file_owner.access_list, without following a link) and the real user SID;
    the profile folder and the temporary folder are made owner-only by mkdtemp (Python 3.12.4 and
    later), and the open temporary folder lets Users write it, as a sandbox group may on a
    developer's machine."""
    if sys.version_info < (3, 12, 4):
        pytest.skip("mkdtemp gives no owner-only list before Python 3.12.4")
    home = Path(tempfile.mkdtemp(dir=tmp_path))
    temp = Path(tempfile.mkdtemp(dir=home))
    if temp_open:
        _icacls(str(temp), "/grant", "*S-1-5-32-545:(OI)(CI)M")
    made = git_shadow.ShadowBuilder(list_index=NO_ENTRIES, places=lambda: (str(temp), str(home)))
    try:
        expected = private_folder_of(home) if temp_open else temp
        assert same_folder(os.path.dirname(made.base), expected)
        assert (home / ".threatlint").exists() is temp_open
        if temp_open:
            assert git_shadow.file_owner.owner_only_folder(str(private_folder_of(home)))
    finally:
        made.close()


def test_given_the_users_line_endings_when_a_generation_is_built_then_they_come_before_the_repositorys(
    tmp_path,
):
    root = hand_made_repository(tmp_path)
    made = git_shadow.ShadowBuilder(user=(("core.autocrlf", "true"),), list_index=NO_ENTRIES)
    try:
        config = Path(made.shadow_for(str(root)).generation, "config").read_text("utf-8")
    finally:
        made.close()
    assert config.index("autocrlf = true") < config.index("filemode = false")


# --- real git through a generation -----------------------------------------------------------


class Git:
    """git in the scratch folder: no system or global configuration, a private HOME."""

    def __init__(self, folder: Path):
        (folder / "home").mkdir()
        (folder / "empty-global").write_text("", encoding="utf-8")
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(folder / "home"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(folder / "empty-global"),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_AUTHOR_NAME": "Scratch Author",
            "GIT_AUTHOR_EMAIL": "author@scratch.invalid",
            "GIT_COMMITTER_NAME": "Scratch Author",
            "GIT_COMMITTER_EMAIL": "author@scratch.invalid",
            "LANG": "C",
        }
        for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
            if WINDOWS and key in os.environ:
                self.env[key] = os.environ[key]

    def __call__(self, cwd: Path, *args: str, extra: dict | None = None, check=True) -> str:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd,
            env={**self.env, **(extra or {})},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
            check=False,
        )
        if check:
            assert result.returncode == 0, result.stderr.decode(errors="replace")
        return (result.stdout + result.stderr).decode("utf-8", "replace")

    def version(self) -> tuple[int, int]:
        text = subprocess.run(["git", "--version"], capture_output=True, text=True).stdout
        numbers = next(part for part in text.split() if part[:1].isdigit()).split(".")
        return int(numbers[0]), int(numbers[1])


def commits(git: Git, root: Path, count: int = 3) -> None:
    for number in range(count):
        (root / f"f{number}.txt").write_text(f"line {number}\n", encoding="utf-8")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", f"commit {number}")


def repository(git: Git, base: Path, *init: str) -> Path:
    root = base / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main", *init)
    git(root, "config", "core.autocrlf", "false")
    commits(git, root)
    git(root, "tag", "-a", "v1", "-m", "an annotated tag")
    git(root, "tag", "light")
    git(root, "branch", "side")
    return Path(os.path.realpath(root))


FOR_EACH_REF = "--format=%(refname) %(objectname) %(objecttype) %(symref) %(*objectname)"


def same_refs(git: Git, root: Path, shadow: git_shadow.Shadow) -> None:
    for args in (["for-each-ref", FOR_EACH_REF], ["rev-parse", "HEAD"], ["log", "--oneline"]):
        assert git(root, *args, extra=shadow.env) == git(root, *args), args


SHAPES = {
    "loose": lambda git, root: None,
    "packed": lambda git, root: git(root, "pack-refs", "--all"),
    "mixed": lambda git, root: (
        git(root, "pack-refs", "--all"),
        git(root, "branch", "after-pack"),
        git(root, "update-ref", "refs/heads/side", "HEAD~1"),
        git(root, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/main"),
    ),
    "shallow": lambda git, root: (
        root.joinpath(".git", "shallow").write_text(
            git(root, "rev-parse", "HEAD~1").strip() + "\n", encoding="utf-8"
        )
    ),
    # The tool's git reads no multi-pack-index (core.multiPackIndex=false): an honest repository's
    # packs answer through their own indexes.
    "repacked-with-a-multi-pack-index": lambda git, root: (
        git(root, "repack", "-a", "-d", "-q"),
        git(root, "multi-pack-index", "write"),
    ),
    # Nor a commit-graph (core.commitGraph=false): the history answers through the objects.
    "with-a-split-commit-graph": lambda git, root: git(
        root, "commit-graph", "write", "--reachable", "--split", "--changed-paths"
    ),
}


@needs_git
@pytest.mark.parametrize("shape", list(SHAPES))
def test_given_a_repository_shape_when_git_reads_it_through_a_generation_then_every_ref_answers_the_same(
    tmp_path, builder, shape
):
    git = Git(tmp_path)
    root = repository(git, tmp_path)
    SHAPES[shape](git, root)
    same_refs(git, root, builder.shadow_for(str(root)))


@needs_git
@pytest.mark.parametrize(
    ("init", "since"),
    [(("--object-format=sha256",), (2, 29)), (("--ref-format=reftable",), (2, 45))],
    ids=["sha256", "reftable"],
)
def test_given_a_sha256_or_reftable_repository_when_git_reads_it_through_a_generation_then_every_ref_answers_the_same(
    tmp_path, builder, init, since
):
    git = Git(tmp_path)
    if git.version() < since:
        pytest.skip(f"needs git {since[0]}.{since[1]} or later")
    root = repository(git, tmp_path, *init)
    same_refs(git, root, builder.shadow_for(str(root)))


@needs_git
def test_given_a_linked_worktree_when_git_reads_it_through_a_generation_then_it_answers_as_the_worktree(
    tmp_path, builder
):
    git = Git(tmp_path)
    main = repository(git, tmp_path)
    git(main, "worktree", "add", "-q", "-b", "topic", str(tmp_path / "wt"))
    worktree = Path(os.path.realpath(tmp_path / "wt"))
    found = git_shadow.classify(str(worktree))
    assert found.kind == "served" and found.linked
    shadow = builder.shadow_for(str(worktree))
    same_refs(git, worktree, shadow)
    assert git(worktree, "status", extra=shadow.env) == git(worktree, "status")
    # A per-worktree ref (refs/bisect) lives in the admin folder, the main checkout's in its own.
    git(main, "update-ref", "refs/bisect/bad", "HEAD~2")
    git(worktree, "update-ref", "refs/bisect/bad", "HEAD~1")
    same_refs(git, worktree, builder.shadow_for(str(worktree)))


@needs_git
def test_given_a_same_size_change_in_the_second_of_the_index_write_when_status_runs_through_a_generation_then_it_shows(
    tmp_path, builder
):
    git = Git(tmp_path)
    root = repository(git, tmp_path)
    stamp = 1_700_000_000
    os.utime(root / "f0.txt", (stamp, stamp))
    git(root, "update-index", "--refresh")
    os.utime(root / ".git" / "index", (stamp, stamp))
    (root / "f0.txt").write_text("LINE 0\n", encoding="utf-8")
    os.utime(root / "f0.txt", (stamp, stamp))
    shadow = builder.shadow_for(str(root))
    assert git(root, "status", "--porcelain", extra=shadow.env) == " M f0.txt\n"
    assert git(root, "status", "--porcelain") == " M f0.txt\n"


@needs_git
def test_given_a_detached_head_when_status_runs_through_a_generation_then_it_says_so(
    tmp_path, builder
):
    git = Git(tmp_path)
    root = repository(git, tmp_path)
    git(root, "checkout", "-q", "--detach", "HEAD~1")
    short = git(root, "rev-parse", "--short", "HEAD").strip()
    output = git(root, "status", extra=builder.shadow_for(str(root)).env)
    assert output.startswith(f"HEAD detached at {short}\n")


@needs_git
def test_given_a_sparse_checkout_when_status_runs_through_a_generation_then_it_prints_the_sparse_line(
    tmp_path, builder
):
    git = Git(tmp_path)
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    for folder in ("kept", "dropped"):
        (root / folder).mkdir()
        (root / folder / "x.txt").write_text(f"{folder}\n", encoding="utf-8")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "two folders")
    git(root, "sparse-checkout", "set", "kept")
    root = Path(os.path.realpath(root))
    plain = git(root, "status")
    assert "You are in a sparse checkout with 50% of tracked files present." in plain
    assert git(root, "status", extra=builder.shadow_for(str(root)).env) == plain


@needs_git
def test_given_a_repository_that_names_programs_when_git_reads_it_through_a_generation_then_none_starts(
    tmp_path, builder
):
    git = Git(tmp_path)
    root = repository(git, tmp_path)
    marker = (tmp_path / "markers" / "fired").as_posix()
    script = tmp_path / "bin" / "tlmark"
    script.parent.mkdir()
    (tmp_path / "markers").mkdir()
    script.write_text(f'#!/bin/sh\necho "$0" >> "{marker}"\n', encoding="utf-8", newline="\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    (root / ".git" / "hooks" / "post-index-change").write_text(
        f'#!/bin/sh\necho hook >> "{marker}"\n', encoding="utf-8", newline="\n"
    )
    (root / ".gitattributes").write_text("*.txt diff=tl filter=tl\n", encoding="utf-8")
    with (root / ".git" / "config").open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(
            f'[diff "tl"]\n\ttextconv = {script.as_posix()}\n[filter "tl"]\n'
            f"\tclean = {script.as_posix()}\n[core]\n\tfsmonitor = {script.as_posix()}\n"
        )
    os.utime(root / "f0.txt", (2_000_000_000, 2_000_000_000))
    shadow = builder.shadow_for(str(root))
    for args in (["status"], ["diff"], ["log", "-p", "-1"], ["blame", "f0.txt"]):
        git(root, *args, extra={**shadow.env, "GIT_OPTIONAL_LOCKS": "1"}, check=False)
    assert not (tmp_path / "markers" / "fired").exists()


def with_submodule_entry(git: Git, tmp_path: Path, name: str) -> Path:
    """A repository whose index holds a submodule entry named name, recorded with
    core.protectNTFS off, as a hand-made index could hold a name git's verify_path rejects."""
    root = repository(git, tmp_path)
    pointer = git(root, "rev-parse", "HEAD").strip()
    git(
        root,
        "-c",
        "core.protectNTFS=false",
        "update-index",
        "--add",
        "--cacheinfo",
        f"160000,{pointer},{name}",
    )
    return root


@needs_git
@pytest.mark.parametrize("name", ["git~1", "GIT~1", "a/git~1"])
def test_given_a_submodule_entry_named_like_dot_git_when_a_generation_is_built_then_the_folder_is_not_served(
    tmp_path, name
):
    root = with_submodule_entry(Git(tmp_path), tmp_path, name)
    made = git_shadow.ShadowBuilder(base=str(tmp_path))
    try:
        with pytest.raises(git_shadow.NotServed) as refused:
            made.shadow_for(str(root))
    finally:
        made.close()
    assert refused.value.reason == "index-name"


@needs_git
def test_given_a_submodule_entry_git_leaves_unmarked_when_a_generation_is_built_then_the_folder_is_not_served(
    tmp_path, monkeypatch
):
    """With the name rule out of the way, git update-index --skip-worktree prints 'Ignoring path'
    for git~1 and exits 0: the copy listed again shows the entry unmarked."""
    monkeypatch.setattr(git_shadow, "_names_git_folder", lambda part: False, raising=False)
    root = with_submodule_entry(Git(tmp_path), tmp_path, "git~1")
    made = git_shadow.ShadowBuilder(base=str(tmp_path))
    try:
        with pytest.raises(git_shadow.NotServed) as refused:
            made.shadow_for(str(root))
    finally:
        made.close()
    assert refused.value.reason == "index-submodules"


@needs_git
def test_given_an_honest_submodule_entry_when_a_generation_is_built_then_the_copy_marks_it_skip_worktree(
    tmp_path,
):
    git = Git(tmp_path)
    root = with_submodule_entry(git, tmp_path, "sub")
    made = git_shadow.ShadowBuilder(base=str(tmp_path))
    try:
        shadow = made.shadow_for(str(root))
        listed = git(root, "ls-files", "-t", "sub", extra=shadow.env)
    finally:
        made.close()
    assert listed == "S sub\n"


# --- folder links in the work tree (decision 7) ----------------------------------------------


def folder_with_links(base: Path, *links: tuple[str, str]) -> Path:
    """A real folder root (with a file and a sub-folder) beside a folder outside; each link is
    (where in root, what it names: 'outside', 'inside', 'missing', 'file' or another link's
    place in root)."""
    root = base / "root"
    (root / "src" / "deep").mkdir(parents=True)
    (root / "src" / "a.txt").write_text("a\n", encoding="utf-8")
    (base / "outside").mkdir()
    targets = {
        "outside": base / "outside",
        "inside": root / "src",
        "missing": base / "missing",
        "file": root / "src" / "a.txt",
    }
    for place, target in links:
        (root / place).parent.mkdir(parents=True, exist_ok=True)
        named = targets.get(target, root / target)
        # A junction needs its target when it is made: the folder goes once the link exists.
        if target == "missing":
            named.mkdir()
        make_link(root / place, named, "file" if target == "file" else "dir")
        if target == "missing":
            named.rmdir()
    return Path(os.path.realpath(root))


@pytest.mark.parametrize(
    ("links", "leads_outside"),
    [
        ((), False),
        ((("linked", "outside"),), True),
        ((("src/deep/linked", "outside"),), True),
        ((("linked", "inside"),), False),
        ((("linked", "missing"),), False),
        ((("first", "outside"), ("second", "first")), True),
        ((("second", "inside"), ("third", "second")), False),
        (((".git/linked", "outside"),), False),
        ((("src/.git/linked", "outside"),), False),
    ],
    ids=[
        "no-link",
        "junction-outside",
        "deep-junction-outside",
        "junction-inside",
        "junction-to-nothing",
        "chain-leading-outside",
        "chain-staying-inside",
        "link-in-dot-git",
        "link-in-a-nested-dot-git",
    ],
)
def test_given_folder_links_when_the_work_tree_is_walked_then_only_one_leading_outside_counts(
    tmp_path, links, leads_outside
):
    root = folder_with_links(tmp_path, *links)
    assert git_shadow.outside_folder_link(str(root)) is leads_outside


def test_given_a_link_to_a_file_outside_when_the_work_tree_is_walked_then_it_does_not_count(
    tmp_path,
):
    """git lists a link to a file as one entry and reads no file through it."""
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside.txt").write_text("x\n", encoding="utf-8")
    make_link(root / "linked.txt", tmp_path / "outside.txt", "file")
    assert git_shadow.outside_folder_link(os.path.realpath(root)) is False


def test_given_a_folder_walked_once_when_a_link_is_added_then_the_builder_keeps_its_answer(
    tmp_path,
):
    """The plan's residual: a link made after the first walk of a root is not seen in that
    process."""
    root = folder_with_links(tmp_path)
    made = git_shadow.ShadowBuilder(base=str(tmp_path))
    try:
        assert made.links_outside(str(root)) is False
        make_link(root / "linked", tmp_path / "outside", "dir")
        assert git_shadow.outside_folder_link(str(root)) is True
        assert made.links_outside(str(root)) is False
    finally:
        made.close()

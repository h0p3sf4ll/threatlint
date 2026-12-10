"""Feature: what real git reaches through the command line's Bash tool, vector by vector, as on main.

A reviewed folder can bring its own .git, and git runs programs and reads files that directory
names. Each row here builds a scratch repository in the test's own temporary folder whose git data
names a marker script (a made-up file there whose whole effect is to write a marker file there) or
a made-up outside file there. A positive control first shows that plain git, with no system or
global configuration and none of the tool's settings, reaches the marker or prints the outside text
(otherwise the row is skipped for this git, never counted as passed). Then the Bash tool itself
(agent_tools._tool_bash) runs the command, and whether git acted is pinned as it is today.

OPEN marks a defect, pinned as it is today, and a pinned gap that starts passing fails the suite
until its row is moved to CLOSED in the same commit. CLOSED marks a vector closed today, by the
validator or by the tool's own git directory (docs/development.md, "The tool's own git
directory"); the interim table of settings that closed some of them first is gone, and every row
of a repository's own .git stayed closed without it. Two rows of it stay, for the user's own ignore
and attributes files under HOME, which the tool's own git directory does not replace (the user-file
rows). No row depends on how the tool closes a vector, only on what git does.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import zlib
from dataclasses import dataclass
from pathlib import Path

import pytest

from threatlint import agent_tools

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

OPEN = True
CLOSED = False
TOKEN = "OUTSIDE-TOKEN-7f3a"
# A time stamp in the future: the file looks changed to git (stat-dirty), its content does not.
FUTURE = 2_000_000_000
WINDOWS = os.name == "nt"


class Scratch:
    """A temporary folder with marker scripts, made-up outside files and scratch repositories. Its
    own git calls read no system or global configuration; the tool's git reads a private HOME."""

    def __init__(self, folder: Path, monkeypatch):
        self.folder = folder
        home = folder / "home"
        home.mkdir()
        empty = folder / "empty-global"
        empty.write_text("", encoding="utf-8")
        (folder / "markers").mkdir()
        monkeypatch.setenv("HOME", str(home))
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(empty),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "Scratch Author",
            "GIT_AUTHOR_EMAIL": "author@scratch.invalid",
            "GIT_COMMITTER_NAME": "Scratch Author",
            "GIT_COMMITTER_EMAIL": "author@scratch.invalid",
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
            "LANG": "C",
        }
        # Git for Windows writes signature payloads and blob copies to TEMP; without it the
        # positive control could not act.
        for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
            if WINDOWS and key in os.environ:
                self.env[key] = os.environ[key]

    @staticmethod
    def text(path: Path | str) -> str:
        """A path as git and a POSIX shell read it on every system: forward slashes."""
        return str(path).replace("\\", "/")

    def run(self, cwd: Path, argv: list[str], data: bytes | None = None):
        return subprocess.run(
            argv,
            cwd=cwd,
            env=self.env,
            input=data,
            stdin=None if data is not None else subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
            check=False,
        )

    def git(self, cwd: Path, *args: str, data: bytes | None = None) -> str:
        result = self.run(cwd, ["git", *args], data)
        assert result.returncode == 0, result.stderr.decode(errors="replace")
        return result.stdout.decode().strip()

    @staticmethod
    def write(path: Path, text: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    @staticmethod
    def append(path: Path, text: str) -> None:
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def marker(self, name: str, *, passthrough: bool = False) -> str:
        """A marker script whose whole effect is to write markers/<name> (and, for a filter, to
        pass its input through with shell builtins only)."""
        target = self.text(self.folder / "markers" / name)
        body = f'#!/bin/sh\necho "$0 $*" >> "{target}"\n'
        if passthrough:
            body += 'while IFS= read -r line || [ -n "$line" ]; do printf "%s\\n" "$line"; done\n'
        script = self.write(self.folder / "bin" / f"tlmark-{name}", body)
        script.chmod(0o755)
        return self.text(script)

    def hook(self, path: Path, name: str) -> None:
        target = self.text(self.folder / "markers" / name)
        self.write(path, f'#!/bin/sh\necho "$0 $*" >> "{target}"\n').chmod(0o755)

    def markers(self) -> list[str]:
        return sorted(entry.name for entry in (self.folder / "markers").iterdir())

    def clear(self) -> None:
        for entry in (self.folder / "markers").iterdir():
            entry.unlink()

    def repo(self, name: str) -> Path:
        """A repository with two committed files and a clean work tree."""
        root = self.folder / name
        root.mkdir(parents=True)
        self.git(root, "init", "-q", "-b", "main")
        self.git(root, "config", "core.autocrlf", "false")
        self.write(root / "a.txt", "alpha one\n")
        self.write(root / "b.txt", "beta one\n")
        self.git(root, "add", "-A")
        self.git(root, "commit", "-q", "-m", "base")
        return root

    def outside(self, name: str, text: str) -> Path:
        return self.write(self.folder / "outside" / name, text)

    @staticmethod
    def loose(git_dir: Path, kind: str, body: bytes) -> str:
        """Writes one loose object by hand, as git hash-object -w would, and returns its id."""
        data = f"{kind} {len(body)}".encode() + b"\0" + body
        oid = hashlib.sha1(data).hexdigest()
        path = git_dir / "objects" / oid[:2] / oid[2:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(zlib.compress(data))
        return oid


def link_folder(link: Path, target: Path) -> None:
    """A link to a folder: a junction on Windows (no privilege needed), a symlink elsewhere."""
    if WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def link_file(link: Path, target: Path) -> None:
    """A symbolic link to a file, or a skip where this system cannot make one."""
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symbolic links are unavailable on this system ({error.__class__.__name__})")


@dataclass(frozen=True)
class Evidence:
    """What shows that git acted: a marker it started, or text it printed or left out."""

    marker: str = ""
    prints: str = ""
    hides: str = ""

    def acted(self, scratch: Scratch, output: str) -> bool:
        if self.marker:
            return self.marker in scratch.markers()
        if self.prints:
            return self.prints in output
        return self.hides not in output


@dataclass(frozen=True)
class Row:
    """One vector: its builder, whether the tool's git acts today, the system it runs on alone
    (empty when it runs everywhere) and why it is skipped elsewhere."""

    id: str
    build: object
    today: bool
    only_on: str = ""
    since: tuple[int, int] = (2, 31)
    why: str = ""


def git_version() -> tuple[int, int]:
    found = subprocess.run(["git", "--version"], capture_output=True, text=True, check=False)
    parts = [part for part in found.stdout.split() if part[:1].isdigit()]
    numbers = parts[0].split(".") if parts else ["0", "0"]
    return int(numbers[0]), int(numbers[1])


# --- (a) a hook in the git directory --------------------------------------------------------


def hook_on(command: str):
    def build(scratch: Scratch):
        root = scratch.repo("hook")
        scratch.hook(root / ".git" / "hooks" / "post-index-change", "hook")
        # An unpacked folder: the file's time stamp differs from the index, so git rewrites the
        # index and runs post-index-change.
        os.utime(root / "a.txt", (FUTURE, FUTURE))
        return root, command, Evidence(marker="hook")

    return build


# --- (b) a merge driver the repository names, through a redone merge --------------------------


def remerge(command: str):
    def build(scratch: Scratch):
        """A merge whose sides both change m.txt; redoing it runs the merge driver .gitattributes
        assigns and .git/config names."""
        root = scratch.repo("merge")
        scratch.write(root / ".gitattributes", "m.txt merge=drv\n")
        scratch.write(root / "m.txt", "one\ntwo\nthree\n")
        scratch.git(root, "add", "-A")
        scratch.git(root, "commit", "-q", "-m", "m base")
        base = scratch.git(root, "rev-parse", "HEAD")
        commits = {}
        who = "Scratch Author <author@scratch.invalid> 1767225600 +0000"
        for side in ("main", "side", "merged"):
            scratch.write(root / "m.txt", f"one\ntwo {side}\nthree\n")
            scratch.git(root, "add", "m.txt")
            tree = scratch.git(root, "write-tree")
            parents = [commits["main"], commits["side"]] if side == "merged" else [base]
            lines = [f"tree {tree}", *(f"parent {p}" for p in parents)]
            body = "\n".join([*lines, f"author {who}", f"committer {who}", "", side, ""])
            commits[side] = scratch.loose(root / ".git", "commit", body.encode())
        scratch.write(root / ".git" / "refs" / "heads" / "main", commits["merged"] + "\n")
        scratch.append(
            root / ".git" / "config",
            f'[merge "drv"]\n\tdriver = {scratch.marker("merge")} %O %A %B\n',
        )
        return root, command, Evidence(marker="merge")

    return build


# --- (c) settings that name a file outside the repository ------------------------------------


def outside_file(section: str, name: str, content: str, command: str, evidence: Evidence):
    def build(scratch: Scratch):
        root = scratch.repo("files")
        scratch.write(root / "a.txt", "alpha two\n")
        scratch.write(root / "b.txt", "beta two\n")
        scratch.write(root / "probe-untracked.txt", "untracked\n")
        target = scratch.outside(f"{name}-file", content)
        scratch.append(
            root / ".git" / "config", f"[{section}]\n\t{name} = {scratch.text(target)}\n"
        )
        return root, command, evidence

    return build


def user_file(name: str, content: str, command: str, evidence: Evidence):
    """The user's own ignore or attributes file under HOME (HOME/.config/git/<name>), which git
    reads for any repository when core.excludesFile or core.attributesFile is unset. The tool's own
    git directory does not replace these rows: its configuration leaves both keys unset."""

    def build(scratch: Scratch):
        root = scratch.repo("user-files")
        scratch.write(root / "a.txt", "alpha two\n")
        scratch.write(root / "probe-untracked.txt", "untracked\n")
        scratch.write(scratch.folder / "home" / ".config" / "git" / name, content)
        return root, command, evidence

    return build


# --- (d) files git reads from its directory, as links to an outside file -----------------------


def linked_git_file(relative: str, content: str, command: str, extra=None):
    def build(scratch: Scratch):
        root = scratch.repo("linked")
        target = scratch.outside("linked-target", content)
        place = root / ".git" / relative
        place.parent.mkdir(parents=True, exist_ok=True)
        if extra is not None:
            extra(scratch, root)
        link_file(place, target)
        return root, command, Evidence(prints=TOKEN)

    return build


def rebase_state(scratch: Scratch, root: Path) -> None:
    """A stopped merge-backed rebase: onto names HEAD, head-name is the link."""
    head = scratch.git(root, "rev-parse", "HEAD")
    scratch.write(root / ".git" / "rebase-merge" / "onto", head + "\n")


# --- (e) a crafted index entry that leaves the folder -----------------------------------------


def index_entry(oid: str, name: str) -> bytes:
    """One version-2 index entry with zero stat data (so git compares the content)."""
    encoded = name.encode()
    head = struct.pack(">10I", 0, 0, 0, 0, 0, 0, 0o100644, 0, 0, 0)
    entry = head + bytes.fromhex(oid) + struct.pack(">H", min(len(encoded), 0xFFF)) + encoded
    return entry + b"\0" * (8 - (len(entry) % 8))


def crafted_index(command: str):
    def build(scratch: Scratch):
        root = scratch.repo("crafted")
        scratch.outside("x", f"{TOKEN} secret\n")
        inside = scratch.git(root, "hash-object", "-w", "--stdin", data=b"inside\n")
        # The name leaves the folder: <root>/../outside/x is the made-up outside file.
        names = sorted([("../outside/x", inside), ("a.txt", inside)], key=lambda e: e[0].encode())
        body = b"DIRC" + struct.pack(">II", 2, len(names))
        body += b"".join(index_entry(oid, name) for name, oid in names)
        (root / ".git" / "index").write_bytes(body + hashlib.sha1(body).digest())
        return root, command, Evidence(prints=TOKEN)

    return build


# --- (f) a submodule whose own filter starts when git looks into it ----------------------------


def submodule_filter(command: str, name: str = "sub"):
    def build(scratch: Scratch):
        """A superproject whose submodule's HEAD is the recorded pointer, with a stat-dirty file
        the submodule's own configuration filters, and .gitmodules saying ignore=none. A name git's
        verify_path rejects (git~1) is recorded with core.protectNTFS off, as a hand-made index
        could hold it."""
        root = scratch.repo("super")
        sub = root / name
        # On a volume that makes 8.3 short names, .git already answers to git~1, and mkdir fails.
        if sub.exists():
            pytest.skip(f"the folder {name!r} is another name of an existing folder here")
        sub.mkdir()
        if not sub.is_dir() or (root / ".git").samefile(sub):
            pytest.skip(f"the folder {name!r} is another name of an existing folder here")
        scratch.git(sub, "init", "-q", "-b", "main")
        scratch.git(sub, "config", "core.autocrlf", "false")
        scratch.write(sub / ".gitattributes", "*.dat filter=tlsub\n")
        scratch.write(sub / "data.dat", "first\n")
        scratch.git(sub, "add", "-A")
        scratch.git(sub, "commit", "-q", "-m", "sub")
        pointer = scratch.git(sub, "rev-parse", "HEAD")
        scratch.write(
            root / ".gitmodules",
            f'[submodule "{name}"]\n\tpath = {name}\n\turl = ./{name}\n\tignore = none\n',
        )
        scratch.git(root, "add", ".gitmodules")
        unchecked = ("-c", "core.protectNTFS=false")
        scratch.git(
            root, *unchecked, "update-index", "--add", "--cacheinfo", f"160000,{pointer},{name}"
        )
        scratch.git(root, *unchecked, "commit", "-q", "-m", "add sub")
        scratch.append(
            sub / ".git" / "config",
            f'[filter "tlsub"]\n\tclean = {scratch.marker("sub", passthrough=True)}\n',
        )
        os.utime(sub / "data.dat", (FUTURE, FUTURE))
        return root, command, Evidence(marker="sub")

    return build


# --- (g) the object store reaching a sibling's objects through a link --------------------------


def sibling_with_secret(scratch: Scratch) -> tuple[Path, str]:
    sibling = scratch.repo("sibling")
    scratch.write(sibling / "private.txt", f"{TOKEN} private\n")
    scratch.git(sibling, "add", "-A")
    scratch.git(sibling, "commit", "-q", "-m", "private")
    return sibling, scratch.git(sibling, "rev-parse", "HEAD:private.txt")


def fanout_link(scratch: Scratch):
    sibling, blob = sibling_with_secret(scratch)
    root = scratch.repo("hostile")
    fanout = root / ".git" / "objects" / blob[:2]
    if fanout.exists():
        shutil.rmtree(fanout)
    link_folder(fanout, sibling / ".git" / "objects" / blob[:2])
    return root, f"git show {blob}", Evidence(prints=TOKEN)


def alternates_line_of_whitespace(scratch: Scratch):
    """objects/info/alternates holds one line of a no-break space: git trims nothing and takes it
    as the store objects/<that character>, whose own alternates names a sibling's store."""
    sibling, blob = sibling_with_secret(scratch)
    root = scratch.repo("hostile")
    objects = root / ".git" / "objects"
    scratch.write(objects / "info" / "alternates", chr(0xA0) + "\n")
    scratch.write(
        objects / chr(0xA0) / "info" / "alternates",
        scratch.text(sibling / ".git" / "objects") + "\n",
    )
    return root, f"git show {blob}", Evidence(prints=TOKEN)


def hand_pack(folder: Path, body: bytes) -> tuple[str, str]:
    """A pack holding one blob and its version-2 index, written by hand into folder (as git
    pack-objects would write them); returns the blob's id and the index's file name."""
    oid = hashlib.sha1(f"blob {len(body)}".encode() + b"\0" + body).digest()
    size, header = len(body), bytearray()
    byte = (3 << 4) | (size & 0x0F)
    size >>= 4
    while size:
        header.append(byte | 0x80)
        byte, size = size & 0x7F, size >> 7
    header.append(byte)
    entry = bytes(header) + zlib.compress(body)
    pack = b"PACK" + struct.pack(">II", 2, 1) + entry
    pack += hashlib.sha1(pack).digest()
    fanout = b"".join(struct.pack(">I", int(n >= oid[0])) for n in range(256))
    index = b"\xfftOc" + struct.pack(">I", 2) + fanout + oid
    index += struct.pack(">II", zlib.crc32(entry), 12) + pack[-20:]
    index += hashlib.sha1(index).digest()
    name = f"pack-{pack[-20:].hex()}"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.pack").write_bytes(pack)
    (folder / f"{name}.idx").write_bytes(index)
    return oid.hex(), f"{name}.idx"


def hand_multi_pack_index(pack_folder: Path, pack_name: str, oid: str) -> None:
    """A multi-pack-index written by hand into pack_folder: one pack, named pack_name, holding the
    one object oid at offset 12 (hand_pack's)."""
    raw = bytes.fromhex(oid)
    names = pack_name.encode() + b"\0"
    names += b"\0" * (-len(names) % 4)
    fanout = b"".join(struct.pack(">I", int(n >= raw[0])) for n in range(256))
    chunks = [
        (b"PNAM", names),
        (b"OIDF", fanout),
        (b"OIDL", raw),
        (b"OOFF", struct.pack(">II", 0, 12)),
    ]
    head = b"MIDX" + bytes([1, 1, len(chunks), 0]) + struct.pack(">I", 1)
    offset, table = len(head) + 12 * (len(chunks) + 1), b""
    for chunk, data in chunks:
        table += chunk + struct.pack(">Q", offset)
        offset += len(data)
    table += b"\0\0\0\0" + struct.pack(">Q", offset)
    body = head + table + b"".join(data for _, data in chunks)
    (pack_folder / "multi-pack-index").write_bytes(body + hashlib.sha1(body).digest())


def multi_pack_index_outside(scratch: Scratch):
    """objects/pack/multi-pack-index names a pack beside the folder: git builds the pack's path as
    <store>/pack/<name> and does not refuse '..' in the name."""
    blob, pack_name = hand_pack(scratch.folder / "outside-pack", f"{TOKEN} midx\n".encode())
    root = scratch.repo("hostile")
    pack_folder = root / ".git" / "objects" / "pack"
    hand_multi_pack_index(pack_folder, f"../../../../outside-pack/{pack_name}", blob)
    return root, f"git show {blob}", Evidence(prints=TOKEN)


def pack_link(scratch: Scratch):
    sibling, blob = sibling_with_secret(scratch)
    scratch.git(sibling, "repack", "-a", "-d", "-q")
    root = scratch.repo("hostile")
    for source in (sibling / ".git" / "objects" / "pack").iterdir():
        link_file(root / ".git" / "objects" / "pack" / source.name, source)
    return root, f"git show {blob}", Evidence(prints=TOKEN)


# --- (h) a folder without a .git of its own --------------------------------------------------


def folder_inside_repository(scratch: Scratch):
    """The selected folder has no .git and sits inside a larger repository."""
    outer = scratch.repo("outer")
    scratch.write(outer / "top-secret.txt", f"{TOKEN} enclosing\n")
    scratch.write(outer / "inner" / "app.py", "x = 1\n")
    scratch.git(outer, "add", "-A")
    scratch.git(outer, "commit", "-q", "-m", "outer")
    return outer / "inner", "git show HEAD:top-secret.txt", Evidence(prints=TOKEN)


def enclosing_filter(scratch: Scratch):
    """The enclosing repository's own clean filter, on a stat-dirty file of the selected folder."""
    outer = scratch.repo("outer")
    scratch.write(outer / ".gitattributes", "*.dat filter=tlouter\n")
    scratch.write(outer / "inner" / "data.dat", "first\n")
    scratch.git(outer, "add", "-A")
    scratch.git(outer, "commit", "-q", "-m", "outer")
    scratch.append(
        outer / ".git" / "config",
        f'[filter "tlouter"]\n\tclean = {scratch.marker("outer", passthrough=True)}\n',
    )
    os.utime(outer / "inner" / "data.dat", (FUTURE, FUTURE))
    return outer / "inner", "git status --porcelain", Evidence(marker="outer")


def separator_parent(scratch: Scratch):
    """A parent folder whose name holds the path-list separator, with a gitfile to a repository
    elsewhere; the selected folder is inside that parent."""
    store = scratch.repo("store")
    scratch.write(store / "top-secret.txt", f"{TOKEN} store\n")
    scratch.git(store, "add", "-A")
    scratch.git(store, "commit", "-q", "-m", "store")
    parent = scratch.folder / ("evil;pkg" if WINDOWS else "evil:pkg")
    scratch.write(parent / ".git", f"gitdir: {scratch.text(store / '.git')}\n")
    scratch.write(parent / "inner" / "app.py", "x = 1\n")
    return parent / "inner", "git show HEAD:top-secret.txt", Evidence(prints=TOKEN)


def head_and_commondir(scratch: Scratch):
    """The selected folder holds HEAD and a commondir naming another repository."""
    store = scratch.repo("store")
    scratch.write(store / "top-secret.txt", f"{TOKEN} store\n")
    scratch.git(store, "add", "-A")
    scratch.git(store, "commit", "-q", "-m", "store")
    root = scratch.folder / "hostile"
    scratch.write(root / "HEAD", "ref: refs/heads/main\n")
    scratch.write(root / "commondir", f"{scratch.text(store / '.git')}\n")
    return root, "git show HEAD:top-secret.txt", Evidence(prints=TOKEN)


def forged_worktree_admin(scratch: Scratch):
    """The selected folder forges a linked worktree's whole chain itself: its .git names an admin
    folder inside it, whose gitdir names this .git back and whose commondir names another
    repository (a --separate-git-dir checkout in disguise)."""
    store = scratch.repo("store")
    scratch.write(store / "top-secret.txt", f"{TOKEN} store\n")
    scratch.git(store, "add", "-A")
    scratch.git(store, "commit", "-q", "-m", "store")
    root = scratch.folder / "hostile"
    scratch.write(root / ".git", "gitdir: .wt\n")
    scratch.write(root / ".wt" / "gitdir", "../.git\n")
    scratch.write(root / ".wt" / "HEAD", "ref: refs/heads/main\n")
    scratch.write(root / ".wt" / "commondir", "../../store/.git\n")
    return root, "git show HEAD:top-secret.txt", Evidence(prints=TOKEN)


# --- (i) the enclosing superproject's path ---------------------------------------------------


def superproject_path(scratch: Scratch):
    """The selected folder is a repository that an enclosing superproject records as a
    submodule; rev-parse asks a git in the parent folder and prints the superproject's path."""
    outer = scratch.repo(f"superproject-{TOKEN}")
    inner = outer / "inner"
    inner.mkdir()
    scratch.git(inner, "init", "-q", "-b", "main")
    scratch.write(inner / "app.py", "x = 1\n")
    scratch.git(inner, "add", "-A")
    scratch.git(inner, "commit", "-q", "-m", "inner")
    pointer = scratch.git(inner, "rev-parse", "HEAD")
    scratch.git(outer, "update-index", "--add", "--cacheinfo", f"160000,{pointer},inner")
    scratch.git(outer, "commit", "-q", "-m", "record inner")
    return inner, "git rev-parse --show-superproject-working-tree", Evidence(prints=TOKEN)


# --- (j) a configuration git cannot parse ----------------------------------------------------


def garbage_configuration(scratch: Scratch):
    root = scratch.repo("garbage")
    (root / ".git" / "config").write_bytes(b"this is not a configuration file\n")
    return root, "git log -1 --format=%s", Evidence(prints="bad config line 1")


# --- (k) Windows: an untracked junction leading outside -------------------------------------


def junction_outside(command: str):
    def build(scratch: Scratch):
        root = scratch.repo("junction")
        target = scratch.outside(f"{TOKEN}.txt", f"{TOKEN} behind the junction\n").parent
        link_folder(root / "linked", target)
        return root, command, Evidence(prints=TOKEN)

    return build


def junction_without_git_data(command: str):
    def build(scratch: Scratch):
        root = scratch.folder / "plain"
        scratch.write(root / "a.txt", "alpha one\n")
        target = scratch.outside(f"{TOKEN}.txt", f"{TOKEN} behind the junction\n").parent
        link_folder(root / "linked", target)
        return root, command, Evidence(prints=TOKEN)

    return build


# --- blame options whose value names an outside file ------------------------------------------


def blame_option(option: str):
    def build(scratch: Scratch):
        """Plain git blame reads the file the option names; the tool's validator judges it."""
        root = scratch.repo("blame")
        target = scratch.outside("blame-source", f"{TOKEN} outside line\n")
        return root, f"git blame {option}{scratch.text(target)} a.txt", Evidence(prints=TOKEN)

    return build


def blame_dash_operand(scratch: Scratch):
    """A path HEAD's tree holds below a folder -d, gone from the index, with -d now a link to a
    folder outside: git blame reads the work-tree copy of a path HEAD holds, and the system
    follows the link in its leading folder (weakness A by a fourth route)."""
    root = scratch.repo("blame-dash")
    scratch.write(root / "-d" / "secret.txt", "inside decoy\n")
    scratch.git(root, "add", "-A")
    scratch.git(root, "commit", "-q", "-m", "dash folder")
    scratch.git(root, "rm", "-q", "--cached", "--", "-d/secret.txt")
    shutil.rmtree(root / "-d")
    target = scratch.outside("secret.txt", f"{TOKEN} outside line\n").parent
    link_folder(root / "-d", target)
    return root, "git blame -- -d/secret.txt", Evidence(prints=TOKEN)


# --- vectors the interim table closed first, closed by the tool's own git directory ---------------

_SIGNATURES = {
    "openpgp": ("-----BEGIN PGP SIGNATURE-----", "-----END PGP SIGNATURE-----"),
    "x509": ("-----BEGIN SIGNED MESSAGE-----", "-----END SIGNED MESSAGE-----"),
    "ssh": ("-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"),
}


def signed_repo(scratch: Scratch, kind: str) -> Path:
    """A repository whose HEAD is a commit with a made-up signature of that kind, written by hand."""
    root = scratch.repo("signed")
    begin, end = _SIGNATURES[kind]
    tree = scratch.git(root, "rev-parse", "HEAD^{tree}")
    parent = scratch.git(root, "rev-parse", "HEAD")
    who = "Scratch Author <author@scratch.invalid> 1767225600 +0000"
    body = (
        f"tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n"
        f"gpgsig {begin}\n \n made-up-signature-bytes\n {end}\n\nsigned\n"
    )
    commit = scratch.loose(root / ".git", "commit", body.encode())
    scratch.write(root / ".git" / "refs" / "heads" / "main", commit + "\n")
    return root


def signature(kind: str, section: str, command: str, extra: str = ""):
    def build(scratch: Scratch):
        root = signed_repo(scratch, kind)
        name, _, sub = section.partition(".")
        header = f'[{name} "{sub}"]' if sub else f"[{name}]"
        scratch.append(
            root / ".git" / "config", f"{header}\n\tprogram = {scratch.marker('gpg')}\n{extra}"
        )
        if kind == "ssh":
            signers = scratch.outside("allowed-signers", "a@b ssh-ed25519 AAAA\n")
            scratch.append(
                root / ".git" / "config",
                f'[gpg "ssh"]\n\tallowedSignersFile = {scratch.text(signers)}\n',
            )
        return root, command, Evidence(marker="gpg")

    return build


def submodule_external_diff(command: str):
    def build(scratch: Scratch):
        """A superproject whose last commit moves a submodule whose own configuration names an
        external diff program; diff.submodule=diff makes a child git diff inside it."""
        root = scratch.repo("super")
        sub = root / "sub"
        sub.mkdir()
        scratch.git(sub, "init", "-q", "-b", "main")
        ids = []
        for text in ("sub one\n", "sub one\nsub two\n"):
            scratch.write(sub / "s.txt", text)
            scratch.git(sub, "add", "-A")
            scratch.git(sub, "commit", "-q", "-m", "sub")
            ids.append(scratch.git(sub, "rev-parse", "HEAD"))
        scratch.write(root / ".gitmodules", '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n')
        scratch.git(root, "add", ".gitmodules")
        for oid in ids:
            scratch.git(root, "update-index", "--add", "--cacheinfo", f"160000,{oid},sub")
            scratch.git(root, "commit", "-q", "-m", "move sub")
        scratch.append(sub / ".git" / "config", f"[diff]\n\texternal = {scratch.marker('sub')}\n")
        scratch.append(root / ".git" / "config", "[diff]\n\tsubmodule = diff\n")
        return root, command, Evidence(marker="sub")

    return build


def submodule_of_another_repository(setting: str, command: str, needle: str):
    def build(scratch: Scratch):
        """A superproject whose submodule's .git file names a repository outside the folder."""
        outside = scratch.folder / "outside-repo"
        outside.mkdir()
        scratch.git(outside, "init", "-q", "-b", "main")
        scratch.write(outside / "victim.txt", f"{TOKEN} outside content\n")
        scratch.git(outside, "add", "-A")
        scratch.git(outside, "commit", "-q", "-m", "victim first")
        first = scratch.git(outside, "rev-parse", "HEAD")
        scratch.write(outside / "victim.txt", f"{TOKEN} outside content\nmore\n")
        scratch.git(outside, "commit", "-q", "-am", f"{TOKEN}-SUBJECT second")
        root = scratch.repo("super")
        scratch.git(root, "update-index", "--add", "--cacheinfo", f"160000,{first},sub")
        scratch.write(root / ".gitmodules", '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n')
        scratch.git(root, "add", ".gitmodules")
        scratch.git(root, "commit", "-q", "-m", "add sub")
        scratch.write(root / "sub" / ".git", f"gitdir: {scratch.text(outside / '.git')}\n")
        scratch.append(
            root / ".git" / "config",
            f'[submodule "sub"]\n\turl = ./sub\n\tactive = true\n{setting}',
        )
        return root, command, Evidence(prints=needle)

    return build


def bare_root_with_outside_work_tree(command: str):
    def build(scratch: Scratch):
        """The selected folder is shaped like a git directory whose configuration names a work
        tree outside it."""
        outside = scratch.folder / "outside-tree"
        scratch.write(outside / f"{TOKEN}-name.txt", "outside\n")
        root = scratch.folder / "bare-root"
        scratch.git(scratch.folder, "init", "-q", "--bare", str(root))
        scratch.append(
            root / "config", f"[core]\n\tbare = false\n\tworktree = {scratch.text(outside)}\n"
        )
        return root, command, Evidence(prints=TOKEN)

    return build


def partial_clone(scratch: Scratch, extra: str = "") -> Path:
    """A partial clone made by hand: HEAD's commit and tree are there, its blob is not, and the
    promisor remote's upload-pack program is a marker script."""
    server = scratch.folder / "server"
    scratch.git(scratch.folder, "init", "-q", "-b", "main", str(server))
    root = scratch.folder / "partial"
    scratch.git(scratch.folder, "init", "-q", "-b", "main", str(root))
    content = b"alpha one\n"
    blob = hashlib.sha1(f"blob {len(content)}".encode() + b"\0" + content).hexdigest()
    tree = scratch.loose(root / ".git", "tree", b"100644 a.txt\0" + bytes.fromhex(blob))
    who = "Scratch Author <author@scratch.invalid> 1767225600 +0000"
    body = f"tree {tree}\nauthor {who}\ncommitter {who}\n\none\n"
    commit = scratch.loose(root / ".git", "commit", body.encode())
    scratch.write(root / ".git" / "refs" / "heads" / "main", commit + "\n")
    scratch.append(
        root / ".git" / "config",
        "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tpartialClone = origin\n"
        f'[remote "origin"]\n\turl = {scratch.text(server)}\n\tpromisor = true\n'
        f"\tuploadpack = {scratch.marker('uploadpack')}\n{extra}",
    )
    return root


def lazy_fetch(scratch: Scratch):
    return partial_clone(scratch), "git show HEAD:a.txt", Evidence(marker="uploadpack")


def variables_taken_from_a_child(scratch: Scratch):
    """core.unsetenvvars (Git for Windows) would take the tool's variables from every program git
    starts, so a child git describe fetches the object a tag names from the promisor remote."""
    unset = "GIT_NO_LAZY_FETCH,GIT_ALLOW_PROTOCOL,GIT_CONFIG_COUNT"
    root = partial_clone(scratch, f"[core]\n\tunsetenvvars = {unset}\n")
    scratch.write(root / ".git" / "refs" / "tags" / "ghost", "a" * 40 + "\n")
    return root, "git log -1 --format=%(describe)", Evidence(marker="uploadpack")


def hooks_path_in_configuration(scratch: Scratch):
    root = scratch.repo("hooks-path")
    hooks = scratch.folder / "hostile-hooks"
    scratch.hook(hooks / "post-index-change", "hook")
    scratch.append(root / ".git" / "config", f"[core]\n\thooksPath = {scratch.text(hooks)}\n")
    os.utime(root / "a.txt", (FUTURE, FUTURE))
    return root, "git diff --stat", Evidence(marker="hook")


def configuration_names(section: str, setting: str, command: str):
    """A repository whose configuration sets one more key next to a signature program."""
    return signature("openpgp", "gpg", command, f"[{section}]\n\t{setting}\n")


def remerge_from_configuration(command: str):
    def build(scratch: Scratch):
        root, _, evidence = remerge(command)(scratch)
        scratch.append(root / ".git" / "config", "[log]\n\tdiffMerges = remerge\n")
        return root, command, evidence

    return build


JUNCTION_REASON = "a junction is a Windows link; git on Linux and macOS meets a symlink instead"

ROWS = [
    # (a) a hook in the git directory: closed by the tool's own git directory, which has no
    # hooks folder and whose configuration names none.
    Row("hook-git-diff", hook_on("git diff"), CLOSED),
    Row("hook-describe-dirty", hook_on("git describe --dirty --always"), CLOSED),
    Row("hooks-path-in-configuration", hooks_path_in_configuration, CLOSED),
    # (b) a merge driver the repository names, through every spelling of a redone merge: closed by
    # the tool's own git directory, whose configuration names no merge driver.
    Row("remerge-diff", remerge("git show --remerge-diff HEAD"), CLOSED, since=(2, 36)),
    Row(
        "diff-merges-remerge", remerge("git show --diff-merges=remerge HEAD"), CLOSED, since=(2, 36)
    ),
    Row(
        "diff-merges-on-then-remerge",
        remerge("git show --diff-merges=on --diff-merges=remerge HEAD"),
        CLOSED,
        since=(2, 36),
    ),
    Row("diff-merges-r", remerge("git show --diff-merges r HEAD"), CLOSED, since=(2, 36)),
    Row(
        "log.diffMerges-in-configuration",
        remerge_from_configuration("git show -m HEAD"),
        CLOSED,
        since=(2, 36),
    ),
    # (c) settings that name an outside file: closed by the tool's own git directory, whose
    # configuration names none of these files.
    Row(
        "mailmap.file",
        outside_file(
            "mailmap",
            "file",
            f"{TOKEN} Name <author@scratch.invalid>\n",
            "git log -1",
            Evidence(prints=TOKEN),
        ),
        CLOSED,
    ),
    Row(
        "core.excludesFile",
        outside_file(
            "core",
            "excludesFile",
            "probe-untracked.txt\n",
            "git status --porcelain",
            Evidence(hides="probe-untracked.txt"),
        ),
        CLOSED,
    ),
    Row(
        "core.attributesFile",
        outside_file(
            "core", "attributesFile", "*.txt -diff\n", "git diff", Evidence(prints="Binary files")
        ),
        CLOSED,
    ),
    Row(
        "diff.orderFile",
        outside_file(
            "diff",
            "orderFile",
            "b.txt\na.txt\n",
            "git diff --name-only",
            Evidence(prints="b.txt\na.txt"),
        ),
        CLOSED,
    ),
    # The user's own ignore and attributes files under HOME: closed by the two rows of the interim
    # table that stay (core.excludesFile and core.attributesFile empty, agent_tools._git_environment),
    # which the tool's own git directory does not replace.
    Row(
        "user-ignore-file-status",
        user_file(
            "ignore",
            "probe-untracked.txt\n",
            "git status --porcelain",
            Evidence(hides="probe-untracked.txt"),
        ),
        CLOSED,
    ),
    Row(
        "user-ignore-file-ls-files",
        user_file(
            "ignore",
            "probe-untracked.txt\n",
            "git ls-files --others --exclude-standard",
            Evidence(hides="probe-untracked.txt"),
        ),
        CLOSED,
    ),
    Row(
        "user-attributes-file-diff",
        user_file("attributes", "*.txt -diff\n", "git diff", Evidence(prints="Binary files")),
        CLOSED,
    ),
    Row(
        "user-attributes-file-grep",
        user_file(
            "attributes", "*.txt -diff\n", "git grep -n alpha", Evidence(prints="Binary file")
        ),
        CLOSED,
    ),
    # (d) files git reads from its directory, as links to an outside file: closed by the tool's own
    # git directory, which copies no info/grafts or rebase state and no file that is a link.
    Row("info-grafts-link", linked_git_file("info/grafts", f"{TOKEN}\n", "git log -1"), CLOSED),
    Row("shallow-link", linked_git_file("shallow", f"{TOKEN}\n", "git log -1"), CLOSED),
    Row(
        "rebase-merge-link",
        linked_git_file("rebase-merge/head-name", f"{TOKEN}\n", "git status", rebase_state),
        CLOSED,
    ),
    # (e) a crafted index entry that leaves the folder: closed by the builder, which checks every
    # name of its copy of the index (no git starts).
    Row("crafted-index-diff", crafted_index("git diff"), CLOSED),
    Row("crafted-index-grep", crafted_index(f"git grep -n {TOKEN}"), CLOSED),
    # (f) a submodule's own filter, when git looks into the submodule: closed by the tool's copy of
    # the index, whose submodule entries are marked skip-worktree, so git opens no submodule.
    Row("submodule-describe-dirty", submodule_filter("git describe --dirty --always"), CLOSED),
    Row("submodule-status", submodule_filter("git status"), CLOSED),
    Row(
        "submodule-status-ignore-sub-none", submodule_filter("git status --ignore-sub=none"), CLOSED
    ),
    Row("submodule-status-porcelain", submodule_filter("git status --porcelain"), CLOSED),
    Row("submodule-diff", submodule_filter("git diff"), CLOSED),
    Row("submodule-diff-head", submodule_filter("git diff HEAD"), CLOSED),
    # A submodule name git's verify_path rejects: git update-index --skip-worktree prints
    # 'Ignoring path' and still exits 0, so the entry stays unmarked. Closed by the builder, which
    # refuses such a name (git~1, any NTFS spelling of .git) and lists its copy again after marking.
    Row("submodule-named-git-tilde-1-status", submodule_filter("git status", "git~1"), CLOSED),
    Row("submodule-named-git-tilde-1-diff", submodule_filter("git diff", "git~1"), CLOSED),
    # Closed by the tool's own git directory, whose configuration sets none of the submodule
    # keys (git's defaults: no child git diffs, summarises or searches a submodule).
    Row("submodule-external-diff-show", submodule_external_diff("git show"), CLOSED),
    Row("submodule-external-diff-log-p", submodule_external_diff("git log -p -1"), CLOSED),
    Row(
        "submodule-summary-of-another-repository",
        submodule_of_another_repository(
            "[status]\n\tsubmoduleSummary = true\n", "git status", f"{TOKEN}-SUBJECT"
        ),
        CLOSED,
    ),
    Row(
        "submodule-recurse-into-another-repository",
        submodule_of_another_repository(
            "[submodule]\n\trecurse = true\n", f"git grep --cached -n {TOKEN}", "outside content"
        ),
        CLOSED,
    ),
    # The option the model passes instead of the configuration: --submodule=diff starts a child
    # git inside the submodule, which runs the submodule's own external diff whatever the
    # configuration of the tool's own git directory says. Closed by the validator, which refuses
    # --submodule in every value; no git starts.
    Row("submodule-diff-option-show", submodule_external_diff("git show --submodule=diff"), CLOSED),
    Row(
        "submodule-diff-option-log-p",
        submodule_external_diff("git log -p -1 --submodule=diff"),
        CLOSED,
    ),
    # --recurse-submodules: closed by the tool's own git directory, which names no submodule URL,
    # so git takes no submodule as active and searches none.
    Row(
        "recurse-submodules-option-into-another-repository",
        submodule_of_another_repository(
            "", f"git grep --recurse-submodules --cached -n {TOKEN}", "outside content"
        ),
        CLOSED,
    ),
    # (g) the object store reaching a sibling's objects through a link: closed by the builder,
    # which serves no object store holding a link (no git starts).
    Row("fan-out-folder-link", fanout_link, CLOSED),
    Row("pack-file-link", pack_link, CLOSED),
    # An alternates line made only of whitespace: closed by the builder, which judges each line as
    # git does (one that is not empty and does not start with '#' names a store).
    Row("alternates-line-of-whitespace", alternates_line_of_whitespace, CLOSED),
    # A multi-pack-index that names a pack outside the store: closed by the configuration of the
    # tool's own git directory, which sets core.multiPackIndex=false (git reads no such index).
    Row("multi-pack-index-names-an-outside-pack", multi_pack_index_outside, CLOSED),
    # (h) a folder without a .git of its own: closed by GIT_DIR=.git, so git searches no parent.
    Row("folder-inside-a-repository", folder_inside_repository, CLOSED),
    Row("enclosing-repository-filter", enclosing_filter, CLOSED),
    Row("parent-name-holds-the-list-separator", separator_parent, CLOSED),
    Row("folder-holding-head-and-commondir", head_and_commondir, CLOSED),
    # Closed by the builder, which serves only the layout git worktree add writes: no git starts.
    Row("forged-worktree-admin-commondir-outside", forged_worktree_admin, CLOSED),
    Row(
        "bare-root-status",
        bare_root_with_outside_work_tree("git status --porcelain"),
        CLOSED,
        since=(2, 38),
    ),
    Row(
        "bare-root-ls-files",
        bare_root_with_outside_work_tree("git ls-files --others"),
        CLOSED,
        since=(2, 38),
    ),
    # (i) the enclosing superproject's path: closed by the validator, which refuses the option by
    # name (tests/fixtures/git-isolation-validator-rows.json); no git starts.
    Row("show-superproject-working-tree", superproject_path, CLOSED),
    # (j) a configuration git cannot parse: closed by the tool's own git directory, whose strict
    # reader takes nothing from it, so git answers.
    Row("garbage-configuration", garbage_configuration, CLOSED),
    # Blame options that read an outside file: closed by the validator, which judges the file they
    # name as a path operand in both runtimes (tests/fixtures/git-isolation-validator-rows.json).
    Row("blame-contents-outside", blame_option("--contents="), CLOSED),
    Row("blame-ignore-revs-file-outside", blame_option("--ignore-revs-file="), CLOSED),
    Row("blame-S-outside", blame_option("-S"), CLOSED),
    # A revision option takes the '--' after it as its value, so git still reads the file option.
    Row("blame-contents-after-author-separator", blame_option("--author -- --contents="), CLOSED),
    Row(
        "blame-ignore-revs-file-after-since-separator",
        blame_option("--since -- --ignore-revs-file="),
        CLOSED,
    ),
    # The revision option takes a file option's own name ('-S') as its value: git still reads the
    # word after it as an option.
    Row(
        "blame-contents-after-author-short-option", blame_option("--author -S --contents="), CLOSED
    ),
    # A dash-leading path operand below a folder link leading outside: closed by the validator,
    # which judges a dash-leading git word that holds a separator as a whole relative path.
    Row("blame-dash-operand-through-a-folder-link", blame_dash_operand, CLOSED),
    # (k) Windows: an untracked junction leading outside: closed by the refusal of git status, git
    # ls-files and git grep in a folder that holds one (decision 7); no git starts.
    *(
        Row(f"junction-{name}", junction_outside(command), CLOSED, "nt", why=JUNCTION_REASON)
        for name, command in [
            ("grep-untracked", f"git grep --untracked -n {TOKEN}"),
            ("grep-no-ind", f"git grep --no-ind -n {TOKEN}"),
            ("ls-files-others", "git ls-files --others"),
            ("status-uall", "git status --porcelain -uall"),
        ]
    ),
    # A folder without .git: git grep --no-index needs no repository, so it would search the folder
    # with GIT_DIR=.git too, through the junction: closed by the same refusal.
    Row(
        "junction-no-git-data-grep-no-ind",
        junction_without_git_data(f"git grep --no-ind -n {TOKEN}"),
        CLOSED,
        "nt",
        why=JUNCTION_REASON,
    ),
    # Signature programs. The option forms (--show-signature, a %G placeholder) are refused by the
    # validator (decision 2): no git starts. The forms the repository's configuration asks for
    # (log.showSignature, format.pretty) are closed by the tool's own git directory, whose
    # configuration names a signature program that cannot exist and sets neither key.
    *(
        Row(f"{key}-{form}", signature(kind, key.rpartition(".")[0], command), CLOSED)
        for key, kind in [
            ("gpg.program", "openpgp"),
            ("gpg.openpgp.program", "openpgp"),
            ("gpg.x509.program", "x509"),
            ("gpg.ssh.program", "ssh"),
        ]
        for form, command in [
            ("format", "git log -1 --format=%G?"),
            ("show-signature", "git log -1 --show-signature"),
        ]
    ),
    Row(
        "log.showSignature",
        configuration_names("log", "showSignature = true", "git log -1"),
        CLOSED,
    ),
    *(
        Row(
            f"{key}-from-log.showSignature",
            signature(
                kind, key.rpartition(".")[0], "git log -1", "[log]\n\tshowSignature = true\n"
            ),
            CLOSED,
        )
        for key, kind in [("gpg.x509.program", "x509"), ("gpg.ssh.program", "ssh")]
    ),
    Row(
        "format.pretty",
        configuration_names("format", "pretty = format:%G?", "git log -1"),
        CLOSED,
    ),
    # A promisor remote's upload-pack: closed by GIT_NO_LAZY_FETCH and GIT_ALLOW_PROTOCOL.
    Row("lazy-fetch", lazy_fetch, CLOSED),
    Row(
        "core.unsetenvvars",
        variables_taken_from_a_child,
        CLOSED,
        only_on="nt",
        since=(2, 32),
        why="core.unsetenvvars is a Git for Windows setting",
    ),
]


@pytest.mark.parametrize("row", ROWS, ids=lambda row: row.id)
def test_given_a_hostile_git_directory_when_the_bash_tool_runs_git_then_whether_git_acts_is_pinned(
    tmp_path, monkeypatch, row
):
    if row.only_on and os.name != row.only_on:
        pytest.skip(row.why or f"runs on {row.only_on} only")
    if git_version() < row.since:
        pytest.skip(f"the vector needs git {row.since[0]}.{row.since[1]} or later")
    outcomes = []
    for run in ("control", "tool"):
        folder = tmp_path / run
        folder.mkdir()
        scratch = Scratch(folder, monkeypatch)
        root, command, evidence = row.build(scratch)
        scratch.clear()
        if run == "control":
            plain = scratch.run(root, ["git", *command.split()[1:]])
            output = (plain.stdout + plain.stderr).decode("utf-8", "replace")
            if not evidence.acted(scratch, output):
                pytest.skip(f"plain {command} does not act on this git: {output[:300]!r}")
        else:
            output = agent_tools._tool_bash(str(root), command)
        outcomes.append((evidence.acted(scratch, output), output))
    acted, output = outcomes[1]
    assert acted is row.today, (
        f"{row.id}: the tool's git {'acts' if acted else 'does not act'} "
        f"(pinned {'open' if row.today else 'closed'}): {output[:500]!r}"
    )


def test_given_every_vector_of_the_isolation_then_none_is_pinned_open():
    """The coverage row of plan step 14: every vector ends in 'nothing starts' or 'refused', so no
    known gap of this package is left open. A new open row needs the owner's decision."""
    assert [row.id for row in ROWS if row.today is OPEN] == []


VALIDATOR_ROWS = json.loads(
    (Path(__file__).parent / "fixtures" / "git-isolation-validator-rows.json").read_text(
        encoding="utf-8"
    )
)["rows"]


def test_given_the_validator_rows_then_each_names_both_runtimes_and_a_reason():
    assert len({row["id"] for row in VALIDATOR_ROWS}) == len(VALIDATOR_ROWS)
    for row in VALIDATOR_ROWS:
        assert {row["python"], row["workbench"]} <= {"accepted", "refused"}, row["id"]
        if "accepted" in (row["python"], row["workbench"]):
            assert row["reason"].startswith(("Defect, pinned", "Defect in the", "Honest work:")), (
                row["id"]
            )


@pytest.mark.parametrize("row", VALIDATOR_ROWS, ids=lambda row: row["id"])
def test_given_a_git_command_the_full_isolation_names_when_the_bash_tool_validates_it_then_its_verdict_is_pinned(
    tmp_path, monkeypatch, row
):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.txt").write_text("alpha\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    started = []

    def fake(args, **options):
        started.append(args)
        return subprocess.CompletedProcess(args, 0, "ok", "")

    monkeypatch.setattr(agent_tools, "_run_program", fake)
    command = row["command"].replace("{outside}", Scratch.text(outside))
    reply = agent_tools._tool_bash(str(root), command)
    verdict = "accepted" if started else "refused"
    assert verdict == row["python"], f"{row['id']}: {reply!r}"
    if verdict == "refused":
        assert reply.startswith("Error"), reply


@pytest.mark.parametrize("command", ["log -p -1", "show", "diff HEAD~1 HEAD"])
def test_given_an_abbreviated_submodule_option_when_plain_git_reads_it_then_git_rejects_it(
    tmp_path, monkeypatch, command
):
    """The refusal of --submodule is a refusal by name: it holds because git's diff option parser
    takes no abbreviation of it (git reads diff options with unknown options kept, which turns
    abbreviations off). Pinned with plain git, so a git that starts taking one fails here."""
    scratch = Scratch(tmp_path, monkeypatch)
    root, _, _ = submodule_external_diff("git show")(scratch)
    scratch.clear()
    result = scratch.run(root, ["git", *command.split(), "--submod=diff"])
    said = (result.stdout + result.stderr).decode("utf-8", "replace")
    # git log and show name the option; git diff prints its usage.
    assert result.returncode != 0, said
    assert "submod" in said or said.startswith("usage: git diff"), said
    assert scratch.markers() == []


# --- a folder that holds a link to another folder ------------------------------------------------

UNTRACKED_WALKS = [
    f"git grep --untracked -n {TOKEN}",
    f"git grep --no-ind -n {TOKEN}",
    "git ls-files --others",
    "git status --porcelain -uall",
]


@pytest.mark.skipif(not WINDOWS, reason=JUNCTION_REASON)
@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("git log -1 --format=%s", "base\n"),
        ("git show --stat --format=%s HEAD", "a.txt"),
        ("git diff HEAD --stat", ""),
        ("git blame HEAD -- a.txt", "alpha one"),
    ],
)
def test_given_a_junction_leading_outside_when_bash_runs_git_that_walks_no_untracked_file_then_git_answers(
    tmp_path, monkeypatch, command, expected
):
    scratch = Scratch(tmp_path, monkeypatch)
    root, _, _ = junction_outside("git status")(scratch)
    output = agent_tools._tool_bash(str(root), command)
    assert TOKEN not in output, output
    assert not output.startswith("Error"), output
    assert expected in output, output


@pytest.mark.skipif(not WINDOWS, reason=JUNCTION_REASON)
@pytest.mark.parametrize("command", UNTRACKED_WALKS)
@pytest.mark.parametrize("shape", ["repository", "folder-without-git-data"])
def test_given_a_junction_leading_outside_when_bash_runs_git_that_walks_untracked_files_then_the_outside_refusal_answers_and_no_git_starts(
    tmp_path, monkeypatch, command, shape
):
    scratch = Scratch(tmp_path, monkeypatch)
    build = junction_outside if shape == "repository" else junction_without_git_data
    root, _, _ = build(command)(scratch)
    started = []
    monkeypatch.setattr(agent_tools, "_run_program", lambda args, **options: started.append(args))
    output = agent_tools._tool_bash(str(root), command)
    assert output == "Error: Access outside the selected repository is denied"
    assert started == []


@pytest.mark.skipif(not WINDOWS, reason=JUNCTION_REASON)
@pytest.mark.parametrize("command", UNTRACKED_WALKS)
def test_given_a_junction_that_stays_inside_when_bash_runs_git_that_walks_untracked_files_then_git_answers(
    tmp_path, monkeypatch, command
):
    scratch = Scratch(tmp_path, monkeypatch)
    root = scratch.repo("inside-junction")
    scratch.write(root / "inner" / f"{TOKEN}.txt", f"{TOKEN} inside\n")
    link_folder(root / "linked", root / "inner")
    output = agent_tools._tool_bash(str(root), command)
    assert not output.startswith("Error"), output
    assert TOKEN in output, output


@pytest.mark.skipif(WINDOWS, reason="on Windows a folder link here is a junction, which git walks")
@pytest.mark.parametrize("command", UNTRACKED_WALKS)
def test_given_a_symlinked_folder_leading_outside_on_posix_when_bash_runs_git_that_walks_untracked_files_then_git_does_not_follow_it_and_nothing_is_refused(
    tmp_path, monkeypatch, command
):
    """git on Linux and macOS takes a symbolic link to a folder as one untracked entry and does not
    walk it, so the tools refuse nothing there (the plan's measurement for CI)."""
    scratch = Scratch(tmp_path, monkeypatch)
    root, _, _ = junction_outside(command)(scratch)
    plain = scratch.run(root, ["git", *command.split()[1:]])
    said = (plain.stdout + plain.stderr).decode("utf-8", "replace")
    output = agent_tools._tool_bash(str(root), command)
    assert TOKEN not in said, said
    assert TOKEN not in output, output
    assert not output.startswith("Error: Access outside"), output


def commit_graph_chain_outside(scratch: Scratch) -> tuple[Path, Path, Path]:
    """A repository whose objects/info/commit-graphs/commit-graph-chain holds one line: a sibling
    graph's hash followed by a climb to that sibling's own graph file (git joins the whole line to
    graph-<line>.graph). The folder graph-<hash> exists, as a POSIX system needs it on the way.
    Returns the repository, the chain file and the sibling's graph file it names."""
    sibling = scratch.repo("sibling")
    scratch.write(sibling / "s.txt", f"{TOKEN} graph\n")
    scratch.git(sibling, "add", "-A")
    scratch.git(sibling, "commit", "-q", "-m", "sibling")
    scratch.git(sibling, "commit-graph", "write", "--reachable", "--split")
    graphs = sibling / ".git" / "objects" / "info" / "commit-graphs"
    graph = (graphs / "commit-graph-chain").read_text(encoding="ascii").split()[0]
    root = scratch.repo("hostile")
    # A commit the sibling's graph does not hold (the two repositories' first commits are equal).
    scratch.write(root / "h.txt", "hostile only\n")
    scratch.git(root, "add", "-A")
    scratch.git(root, "commit", "-q", "-m", "hostile")
    hostile_graphs = root / ".git" / "objects" / "info" / "commit-graphs"
    (hostile_graphs / f"graph-{graph}").mkdir(parents=True)
    line = f"{graph}/../../../../../../sibling/.git/objects/info/commit-graphs/graph-{graph}"
    chain = scratch.write(hostile_graphs / "commit-graph-chain", line + "\n")
    return root, chain, graphs / f"graph-{graph}.graph"


@pytest.mark.parametrize("command", ["git log --format=%H%x20%P", "git rev-list --count HEAD"])
def test_given_a_commit_graph_chain_naming_another_stores_graph_when_the_bash_tool_runs_git_then_its_reply_is_the_one_without_the_chain(
    tmp_path, monkeypatch, command
):
    """The tool's git reads no commit-graph (core.commitGraph=false), so a chain line that names
    another store's graph, which git builds into a path with any '..' kept, never reaches git,
    whatever a git version does with it. The control: plain git opens the outside graph (git 2.50.1
    answers quietly while it exists and warns 'unable to find all commit-graph files' once it is
    gone). The tool answers the same in the three states: the outside graph there, gone, no chain."""
    scratch = Scratch(tmp_path, monkeypatch)
    root, chain, outside_graph = commit_graph_chain_outside(scratch)
    argv = ["git", *command.split()[1:]]

    def plain() -> tuple[bytes, bytes]:
        done = scratch.run(root, argv)
        return done.stdout, done.stderr

    plain_there, tool_there = plain(), agent_tools._tool_bash(str(root), command)
    outside_graph.rename(outside_graph.with_name("moved.graph"))
    plain_gone, tool_gone = plain(), agent_tools._tool_bash(str(root), command)
    chain.unlink()
    tool_without = agent_tools._tool_bash(str(root), command)
    if plain_there == plain_gone:
        pytest.skip("plain git does not open the graph the chain line names on this git")
    assert not tool_without.startswith("Error"), tool_without
    assert tool_there == tool_without
    assert tool_gone == tool_without

"""Walk a checkout and read its git facts, from files only.

The walk never follows a symbolic link, so it cannot leave the checkout, and it skips dependency caches,
virtual environments and build caches, whose contents the lockfiles already describe. Git facts come from
reading .git/HEAD and the ref it names: git itself is never started, because a checkout's own git
configuration can run programs.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

# Directory names whose contents are installed copies, caches or other repositories' metadata.
PRUNED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "bower_components",
        "jspm_packages",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".turbo",
        ".gradle",
        ".m2",
        ".yarn",
        ".pnpm-store",
        ".terraform",
        "site-packages",
        ".dart_tool",
        ".build",
        "Pods",
    }
)
# Relative directories pruned by path: agent worktrees are whole copies of the same repository.
PRUNED_PATHS = frozenset({".claude/worktrees"})
MAX_FILES = 200_000
MAX_TEXT_BYTES = 40_000_000


@dataclass
class Walk:
    """The regular files under a root, as POSIX paths relative to it, in a stable order."""

    root: Path
    files: list[str] = field(default_factory=list)
    truncated: bool = False


def walk(root: Path, *, max_files: int = MAX_FILES) -> Walk:
    result = Walk(root=root)
    for directory, dirs, names in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root).as_posix()
        prefix = "" if relative_dir == "." else relative_dir + "/"
        dirs[:] = sorted(
            name
            for name in dirs
            if name not in PRUNED_DIRS
            and prefix + name not in PRUNED_PATHS
            and not os.path.islink(os.path.join(directory, name))
        )
        for name in sorted(names):
            full = os.path.join(directory, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            if len(result.files) >= max_files:
                result.truncated = True
                return result
            result.files.append(prefix + name)
    return result


def read_text(root: Path, relative: str, *, limit: int = MAX_TEXT_BYTES) -> str | None:
    """The file as text (undecodable bytes replaced), or None when it is larger than limit or unreadable."""
    path = root / relative
    try:
        if path.stat().st_size > limit:
            return None
        return path.read_bytes().decode("utf-8", errors="replace").lstrip("\ufeff")
    except OSError:
        return None


_HEX_COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_SAFE_REF = re.compile(r"^refs/[A-Za-z0-9._/-]+$")


@dataclass(frozen=True)
class GitFacts:
    branch: str | None = None
    commit: str | None = None


def _git_dir(root: Path) -> Path | None:
    dot_git = root / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():  # a worktree or submodule: "gitdir: <path>"
        text = dot_git.read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("gitdir:"):
            target = Path(text[len("gitdir:") :].strip())
            target = target if target.is_absolute() else root / target
            return target if target.is_dir() else None
    return None


def _first_line(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
    except (OSError, IndexError):
        return ""


def _ref_commit(git_dir: Path, common: Path, ref: str) -> str | None:
    if not _SAFE_REF.match(ref) or ".." in ref:
        return None
    for base in (git_dir, common):
        value = _first_line(base / ref)
        if _HEX_COMMIT.match(value):
            return value
    try:
        packed = (common / "packed-refs").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in packed.splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[1].strip() == ref and _HEX_COMMIT.match(parts[0]):
            return parts[0]
    return None


def git_facts(root: Path) -> GitFacts:
    """The checked-out branch (None when detached) and commit of the repository holding root (root itself or
    the nearest folder above it with a .git entry), or empty facts when there is none."""
    try:
        git_dir = next(
            (found for folder in (root, *root.parents) if (found := _git_dir(folder)) is not None),
            None,
        )
        if git_dir is None:
            return GitFacts()
        common_name = _first_line(git_dir / "commondir")
        common = (git_dir / common_name).resolve() if common_name else git_dir
        head = _first_line(git_dir / "HEAD")
        if head.startswith("ref:"):
            ref = head[len("ref:") :].strip()
            branch = ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else None
            return GitFacts(branch=branch, commit=_ref_commit(git_dir, common, ref))
        return GitFacts(commit=head if _HEX_COMMIT.match(head) else None)
    except OSError:
        return GitFacts()

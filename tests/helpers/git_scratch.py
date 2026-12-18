"""Scratch repositories and marker scripts for the tests of what real git reaches through the
inspection tools, plus the small file, link and start-recording helpers those tests share."""

from __future__ import annotations

import hashlib
import os
import subprocess
import zlib
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from threatlint import agent_tools

WINDOWS = os.name == "nt"


def write(path: Path, data: str | bytes) -> Path:
    """Writes text (LF, UTF-8) or bytes, making the parent folders first."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8", newline="\n")
    return path


def link_folder(link: Path, target: Path) -> None:
    """A link to a folder: a junction on Windows (no privilege needed), a symlink elsewhere."""
    if WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def environments_started(monkeypatch) -> list[dict[str, str]]:
    """The environment of every program the tools start from now on, through the _run_program
    seam; nothing starts, and each program answers "ok"."""
    environments = []

    def run(args, **options):
        environments.append(options["env"])
        return SimpleNamespace(stdout="ok", stderr="", returncode=0)

    monkeypatch.setattr(agent_tools, "_run_program", run)
    return environments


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
        # The Bash tool passes HOME on: a home of its own, so no developer setting is read.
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
        return write(path, text)

    @staticmethod
    def append(path: Path, text: str) -> None:
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def marker_at(self, path: Path, name: str, *, passthrough: bool = False) -> str:
        """A marker script at path whose whole effect is to write markers/<name> (and, for a
        filter, to pass its input through with shell builtins only)."""
        target = self.text(self.folder / "markers" / name)
        body = f'#!/bin/sh\necho "$0 $*" >> "{target}"\n'
        if passthrough:
            body += 'while IFS= read -r line || [ -n "$line" ]; do printf "%s\\n" "$line"; done\n'
        self.write(path, body).chmod(0o755)
        return self.text(path)

    def marker(self, name: str, *, passthrough: bool = False) -> str:
        return self.marker_at(self.folder / "bin" / f"tlmark-{name}", name, passthrough=passthrough)

    def hook(self, path: Path, name: str) -> None:
        self.marker_at(path, name)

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


@dataclass(frozen=True)
class Evidence:
    """What shows that git acted: a marker it started, text it printed, or text it left out."""

    marker: str = ""
    prints: str = ""
    hides: str = ""

    def acted(self, scratch: Scratch, output: str) -> bool:
        if self.marker:
            return self.marker in scratch.markers()
        if self.prints:
            return self.prints in output
        return self.hides not in output

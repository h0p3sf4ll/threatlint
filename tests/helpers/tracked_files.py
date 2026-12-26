"""The names of the files git tracks, for tests that check the whole repository."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def tracked_files(root: Path = ROOT, run=subprocess.run) -> list[str]:
    """The tracked file names. Skips only outside a git checkout (a source distribution); in a
    checkout, a git that fails or cannot start fails the test with its message."""
    if not (root / ".git").exists():
        pytest.skip("the tracked files can only be listed in a git checkout")
    try:
        listing = run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    except subprocess.CalledProcessError as exc:
        message = (exc.stderr or b"").decode("utf-8", "replace").strip()
        pytest.fail(f"git ls-files failed in a git checkout: {message or exc}")
    except OSError as exc:
        pytest.fail(f"git ls-files could not start in a git checkout: {exc}")
    return [name.decode("utf-8", "surrogateescape") for name in listing.split(b"\0") if name]

"""A fake os module view for owner-only file writes."""

from __future__ import annotations

import os
import stat
from pathlib import Path

# How secret_store.write_private_json opens its temporary file.
PRIVATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL


class OsView:
    """The os module as a module under test sees it, with a chosen os.name and recorded writes."""

    def __init__(self, name):
        self.name = name
        self.opened = []
        self.chmods = []
        self.replaced = []

    def __getattr__(self, attribute):
        return getattr(os, attribute)

    def open(self, path, flags, mode=0o777):
        self.opened.append((Path(path), flags, mode))
        return os.open(path, flags, mode)

    def chmod(self, path, mode):
        self.chmods.append((Path(path), mode))

    def replace(self, source, target):
        self.replaced.append((Path(source), Path(target)))
        os.replace(source, target)


def assert_private_replace(view: OsView, path: Path, chmods: int) -> None:
    """view saw one owner-only write of path: an exclusive 0600 temporary file beside it, chmodded on
    POSIX only, then moved over path, and nothing left behind."""
    [(temporary, flags, mode)] = view.opened
    assert temporary.parent == path.parent and temporary.name.startswith(f"{path.name}.")
    assert temporary.name.endswith(".tmp") and not temporary.exists()
    assert (flags, mode) == (PRIVATE_FLAGS, 0o600)
    assert view.chmods == [(temporary, stat.S_IRUSR | stat.S_IWUSR)] * chmods
    assert view.replaced == [(temporary, path)]

"""A fake os module view for owner-only file writes."""

from __future__ import annotations

import os
from pathlib import Path


class OsView:
    """The os module as a module under test sees it, with a chosen os.name and recorded writes."""

    def __init__(self, name):
        self.name = name
        self.opened = []
        self.chmods = []

    def __getattr__(self, attribute):
        return getattr(os, attribute)

    def open(self, path, flags, mode=0o777):
        self.opened.append((Path(path), flags, mode))
        return os.open(path, flags, mode)

    def chmod(self, path, mode):
        self.chmods.append((Path(path), mode))

"""Load a standalone script (one that is not an importable package module) as a module."""

from __future__ import annotations

import importlib.util


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

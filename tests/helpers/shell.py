"""Finding a usable bash, reading a YAML block scalar as shell, and a python3 shim for it."""

import os
import shutil
import sys
import textwrap
from pathlib import Path


def find_bash():
    found = shutil.which("bash")
    if not found:
        return None
    # On Windows the System32 / WindowsApps bash is the WSL launcher, not a shell for this checkout.
    lowered = found.lower()
    if os.name == "nt" and ("system32" in lowered or "windowsapps" in lowered):
        return None
    return found


def literal_block(path, marker, key):
    """The dedented YAML block scalar of the first `key` line after the `marker` line."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == marker)
    header = next(i for i in range(start, len(lines)) if lines[i].strip().lstrip("- ") == key)
    indent = len(lines[header]) - len(lines[header].lstrip(" -"))
    body = []
    for line in lines[header + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body)) + "\n"


def python3_shim(tmp_path):
    """A python3 first on PATH that runs this interpreter, under Git Bash on Windows too."""
    shims = tmp_path / "bin"
    shims.mkdir(exist_ok=True)
    shim = shims / "python3"
    executable = Path(sys.executable).as_posix()
    shim.write_text(f'#!/bin/sh\nexec "{executable}" "$@"\n', encoding="utf-8", newline="\n")
    shim.chmod(0o755)
    return shims

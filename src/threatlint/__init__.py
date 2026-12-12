"""threatlint — application security agents for Claude Code."""

import os

from threatlint.kernel.program_search import keep_absolute_path as _keep_absolute_path
from threatlint.kernel.python_path import child_pythonpath as _child_pythonpath

# Windows: start programs from PATH only, never from the current folder (docs/development.md).
if os.name == "nt":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")

# Every system: a program this process starts gets no PYTHONPATH entry that names a working folder
# (docs/development.md). This process has already read the value; only what its children inherit
# changes.
if "PYTHONPATH" in os.environ:
    os.environ["PYTHONPATH"] = _child_pythonpath(os.environ["PYTHONPATH"])

# Every system: PATH keeps only its absolute entries. When none is left it is removed on macOS and
# Linux and is the System32 folder on Windows, also when there is no PATH (docs/development.md). A
# relative or empty entry names a folder below the reader's working folder, so a program started by
# its bare name, or one of its own children, could run a file a reviewed repository holds there.
_keep_absolute_path(os.environ)

__version__ = "1.0.0"
__description__ = "Application security agents for Claude Code"

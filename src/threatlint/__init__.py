"""threatlint — application security agents for Claude Code."""

import os

# Windows: start programs from PATH only, never from the current folder (docs/development.md).
if os.name == "nt":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")

__version__ = "1.0.0"
__description__ = "Application security agents for Claude Code"

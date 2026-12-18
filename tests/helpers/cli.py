"""Drive threatlint.cli in process: the top-level command names of a parser, and main() with an argv."""

from __future__ import annotations

import argparse
import sys

import pytest


def top_level(parser) -> list[str]:
    subparsers = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return list(subparsers.choices)


def main(cli, monkeypatch, argv) -> int:
    monkeypatch.setattr(sys, "argv", ["threatlint", *argv])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code

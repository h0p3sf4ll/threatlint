"""No function may bind sys.stdout or sys.stderr as a default argument.

A default is evaluated once, at import. When the stream is later replaced (pytest's capture, an IDE or desktop host,
a CLI wrapper), the function keeps writing to the stale stream, which may already be closed. Default to None and
resolve the stream when the function is called.
"""

import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "threatlint"


def _stream_defaults(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            for default in [
                *node.args.defaults,
                *[item for item in node.args.kw_defaults if item is not None],
            ]:
                if (
                    isinstance(default, ast.Attribute)
                    and default.attr in ("stdout", "stderr")
                    and isinstance(default.value, ast.Name)
                    and default.value.id == "sys"
                ):
                    yield getattr(node, "name", "<lambda>"), default.lineno


def test_no_function_defaults_to_an_import_time_stream():
    found = []
    for path in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found += [
            f"{path.relative_to(PACKAGE).as_posix()}:{line} {name}"
            for name, line in _stream_defaults(tree)
        ]
    assert found == [], "Default to None and use sys.stdout/sys.stderr at call time: " + ", ".join(
        found
    )

"""Feature: the Python import graph of src/threatlint keeps its layers.

The graph is read statically: every module under src/threatlint (except data/, which holds shipped
scripts that run on their own) is parsed with ast, and every import becomes an edge. Importing
a.b.c also runs the packages a.b and a, so those implicit parent edges count too. An edge to the
module's own ancestor package is skipped: Python has already imported it. An edge is eager when
it runs while the module loads (module level, a class body, a module-level try or if) and lazy
when it sits inside a function. An import under "if TYPE_CHECKING:" never runs and is no edge.

Nothing here imports threatlint to build the graph, and the rules read files as UTF-8 with
pathlib, never git, so they pass on Windows, macOS and Linux and in an export without .git.

Computed imports are calls to importlib.import_module, importlib.__import__, the builtin
__import__ and runpy; they hide an edge from every rule here, so none is allowed. Importing
importlib.metadata is not one. The one sanctioned dynamic loader is the integrations entry-point
loading in threatlint.integrations._plugins, which calls .load() on the "threatlint.integrations"
entry points to load community plugins; a test pins that no other function does so.
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
PACKAGE = "threatlint"


# --------------------------------------------------------------------------- pure functions


@dataclass(frozen=True, slots=True)
class Edge:
    line: int
    eager: bool


@dataclass(frozen=True, slots=True)
class Graph:
    """Each module's edges, keyed by target, and the file each module was read from."""

    edges: dict[str, dict[str, Edge]]
    paths: dict[str, str]

    def where(self, source: str, target: str) -> str:
        edge = self.edges[source][target]
        kind = "eager" if edge.eager else "lazy"
        return f"{self.paths[source]}:{edge.line} {source} -> {target} ({kind})"


@dataclass(frozen=True, slots=True)
class Allowed:
    """An allowlisted cycle: a one-line reason and its modules, sorted."""

    reason: str
    modules: Sequence[str]


def module_name(path: PurePosixPath) -> tuple[str, bool]:
    """The dotted name of a source file relative to src/, and whether it is a package."""
    parts = list(path.with_suffix("").parts)
    if parts[-1] == "__init__":
        return ".".join(parts[:-1]), True
    return ".".join(parts), False


def _parents(name: str) -> list[str]:
    parts = name.split(".")
    return [".".join(parts[:index]) for index in range(1, len(parts))]


def _is_type_checking(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _imports(tree: ast.AST) -> Iterable[tuple[ast.Import | ast.ImportFrom, bool, str]]:
    """Every import that can run, with whether it runs at load time and the enclosing function."""
    stack: list[tuple[ast.AST, bool, str]] = [(tree, True, "")]
    while stack:
        node, eager, function = stack.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node, eager, function
            continue
        if isinstance(node, ast.If) and _is_type_checking(node.test):
            children: list[ast.AST] = list(node.orelse)
        else:
            children = list(ast.iter_child_nodes(node))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            eager = False
            function = getattr(node, "name", "<lambda>") if not function else function
        stack.extend((child, eager, function) for child in reversed(children))


def _resolve(node: ast.ImportFrom, name: str, is_package: bool) -> str:
    if not node.level:
        return node.module or ""
    parts = (name if is_package else name.rpartition(".")[0]).split(".")
    base = parts[: len(parts) - (node.level - 1)]
    return ".".join([*base, node.module] if node.module else base)


def import_edges(
    name: str, is_package: bool, tree: ast.AST, known: Iterable[str]
) -> dict[str, Edge]:
    """The modules of `known` that `name` imports, with the first line and whether any is eager."""
    known = set(known)
    skip = {name, *_parents(name)}
    edges: dict[str, Edge] = {}

    def add(target: str, line: int, eager: bool) -> None:
        for each in (target, *_parents(target)):
            if each not in known or each in skip:
                continue
            current = edges.get(each)
            if current is None or (eager and not current.eager):
                edges[each] = Edge(line, eager)

    for node, eager, _function in _imports(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                add(alias.name, node.lineno, eager)
            continue
        base = _resolve(node, name, is_package)
        add(base, node.lineno, eager)
        for alias in node.names:
            if f"{base}.{alias.name}" in known:
                add(f"{base}.{alias.name}", node.lineno, eager)
    return edges


def build_graph(sources: Mapping[str, str]) -> Graph:
    """The import graph of sources keyed by their path relative to src/, in POSIX form."""
    names = {path: module_name(PurePosixPath(path)) for path in sources}
    known = {name for name, _package in names.values()}
    edges, paths = {}, {}
    for path, text in sources.items():
        name, is_package = names[path]
        edges[name] = import_edges(name, is_package, ast.parse(text, path), known)
        paths[name] = f"src/{path}"
    return Graph(edges, paths)


def strongly_connected(
    edges: Mapping[str, Mapping[str, Edge]], *, eager_only: bool
) -> list[frozenset[str]]:
    """The cycles of the graph: its strongly connected sets of two or more modules (iterative
    Tarjan), sorted by their smallest member."""
    successors = {
        source: sorted(
            target
            for target, edge in targets.items()
            if target in edges and (edge.eager or not eager_only)
        )
        for source, targets in edges.items()
    }
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    found: list[frozenset[str]] = []
    for root in sorted(successors):
        if root in index:
            continue
        work = [(root, 0)]
        while work:
            node, position = work.pop()
            if position == 0:
                index[node] = low[node] = len(index)
                stack.append(node)
                on_stack.add(node)
            children = successors[node]
            if position < len(children):
                work.append((node, position + 1))
                child = children[position]
                if child not in index:
                    work.append((child, 0))
                elif child in on_stack:
                    low[node] = min(low[node], index[child])
                continue
            if low[node] == index[node]:
                members = set()
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    members.add(member)
                    if member == node:
                        break
                if len(members) > 1:
                    found.append(frozenset(members))
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
    return sorted(found, key=min)


def render_cycles(entries: Sequence[Allowed]) -> str:
    """The ALLOWED_CYCLES block for entries, formatted as ruff formats it."""
    lines = ["ALLOWED_CYCLES: tuple[Allowed, ...] = ("]
    for entry in entries:
        lines += ["    Allowed(", f"        {entry.reason!r},", "        ["]
        lines += [f'            "{module}",' for module in sorted(entry.modules)]
        lines += ["        ],", "    ),"]
    return "\n".join([*lines, ")"])


@dataclass(frozen=True)
class CycleDrift:
    """How the cycles found differ from the allowlist.

    new: cycles that touch no allowed entry; grown: (cycle, the modules no entry it touches
    holds); stale: entries that no longer equal a cycle found (the cycle shrank, split or went).
    """

    new: list[frozenset[str]] = field(default_factory=list)
    grown: list[tuple[frozenset[str], frozenset[str]]] = field(default_factory=list)
    stale: list[Allowed] = field(default_factory=list)
    replacement: list[Allowed] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.new or self.grown or self.stale)

    def message(self, graph: Graph | None = None) -> str:
        lines = []
        for cycle in self.new:
            lines.append(f"New import cycle of {len(cycle)} modules: {', '.join(sorted(cycle))}")
            lines += _cycle_edges(graph, cycle, cycle)
        for cycle, extra in self.grown:
            lines.append(
                f"An allowed import cycle grew to {len(cycle)} modules; "
                f"it now takes in {', '.join(sorted(extra)) or 'another allowed cycle'}"
            )
            lines += _cycle_edges(graph, cycle, extra)
        for entry in self.stale:
            lines.append(
                f"Stale allowed cycle ({entry.reason}): it shrank or is gone, so keep the gain"
            )
        lines += [
            "Break a new or grown cycle. When a cycle shrank, or a member was split or renamed "
            "verbatim, replace ALLOWED_CYCLES in tests/test_architecture.py with:",
            render_cycles(self.replacement),
        ]
        return "\n".join(lines)


def _cycle_edges(graph: Graph | None, cycle: frozenset[str], touching: Iterable[str]) -> list[str]:
    if graph is None:
        return []
    touching = set(touching)
    return [
        f"  {graph.where(source, target)}"
        for source in sorted(cycle)
        for target in sorted(graph.edges.get(source, {}))
        if target in cycle and (source in touching or target in touching)
    ]


def cycle_drift(found: Sequence[frozenset[str]], allowed: Sequence[Allowed]) -> CycleDrift:
    """Every cycle found must equal an allowed entry; anything else is drift."""
    drift = CycleDrift()
    matched: set[int] = set()
    for cycle in found:
        touching = [n for n, entry in enumerate(allowed) if cycle & set(entry.modules)]
        reasons = [allowed[n].reason for n in touching]
        drift.replacement.append(
            Allowed("; ".join(reasons) or "TODO: say why this cycle is allowed", sorted(cycle))
        )
        exact = [n for n in touching if set(allowed[n].modules) == cycle]
        if exact:
            matched.update(exact)
        elif not touching:
            drift.new.append(cycle)
        elif any(cycle <= set(allowed[n].modules) for n in touching):
            continue
        else:
            held = set().union(*(set(allowed[n].modules) for n in touching))
            drift.grown.append((cycle, frozenset(cycle - held)))
            matched.update(touching)
    drift.stale.extend(entry for n, entry in enumerate(allowed) if n not in matched)
    return drift


@dataclass(frozen=True)
class EdgeDrift:
    """Edges a rule forbids that no entry allows (new), and entries no longer needed (stale)."""

    rule: str
    new: list[tuple[str, str]]
    stale: list[tuple[str, str]]
    replacement: dict[tuple[str, str], str]

    def __bool__(self) -> bool:
        return bool(self.new or self.stale)

    def message(self, graph: Graph | None = None, name: str = "the allowlist") -> str:
        lines = [f"Rule: {self.rule}"]
        lines += [
            f"  forbidden: {graph.where(*pair) if graph else ' -> '.join(pair)}"
            for pair in self.new
        ]
        lines += [f"  stale entry: {' -> '.join(pair)}" for pair in self.stale]
        lines.append(f"Remove a forbidden edge; when an entry is stale, replace {name} with:")
        lines.append(f"{name} = {{")
        lines += [
            f"    ({source!r}, {target!r}): {reason!r},"
            for (source, target), reason in sorted(self.replacement.items())
        ]
        lines.append("}")
        return "\n".join(lines)


def edge_drift(
    found: Iterable[tuple[str, str]], allowed: Mapping[tuple[str, str], str], rule: str
) -> EdgeDrift:
    found = set(found)
    return EdgeDrift(
        rule,
        sorted(found - set(allowed)),
        sorted(set(allowed) - found),
        {pair: reason for pair, reason in allowed.items() if pair in found},
    )


COMPUTED = frozenset(
    {
        "importlib.import_module",
        "importlib.__import__",
        "__import__",
        "builtins.__import__",
        "runpy.run_module",
        "runpy.run_path",
    }
)


def _aliases(tree: ast.AST) -> dict[str, str]:
    """Local names bound by imports anywhere in the tree, mapped to their dotted origin."""
    bound: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.partition(".")[0]
                bound[local] = alias.name if alias.asname else local
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                bound[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return bound


def _dotted(node: ast.expr, bound: Mapping[str, str]) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([bound.get(node.id, node.id), *reversed(parts)])


def computed_imports(tree: ast.AST) -> list[tuple[int, str]]:
    """Each call that imports or runs a module named at run time, with its line."""
    bound = _aliases(tree)
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    named = [(node.lineno, _dotted(node.func, bound)) for node in calls]
    return sorted(
        (line, name) for line, name in named if name in COMPUTED or name.startswith("runpy.")
    )


def third_party_imports(
    tree: ast.AST, stdlib: Iterable[str] = sys.stdlib_module_names
) -> list[tuple[int, str, bool]]:
    """Each import of a top-level module that is neither the standard library nor threatlint,
    with its line and whether it runs at load time."""
    allowed = {*stdlib, PACKAGE, "__future__"}
    found = []
    for node, eager, _function in _imports(tree):
        if isinstance(node, ast.ImportFrom):
            names = [] if node.level else [node.module or ""]
        else:
            names = [alias.name for alias in node.names]
        for name in names:
            top = name.partition(".")[0]
            if top not in allowed:
                found.append((node.lineno, top, eager))
    return sorted(found)


def dynamic_loaders(tree: ast.AST) -> list[tuple[int, str]]:
    """Each function that imports entry points (importlib.metadata or pkg_resources), by name."""
    found = []
    for node, _eager, function in _imports(tree):
        module = node.module if isinstance(node, ast.ImportFrom) else None
        names = [module] if module else [alias.name for alias in node.names]
        if any(name and name.startswith(("importlib.metadata", "pkg_resources")) for name in names):
            found.append((node.lineno, function or "<module>"))
    return found


NOT_CLI = frozenset({"threatlint.codex_cli", "threatlint.copilot_cli"})


def is_cli(name: str) -> bool:
    """CLI layer: threatlint.cli, __main__ and every cli or *_cli module, except the two model
    runners whose names end in _cli."""
    last = name.rpartition(".")[2]
    return name not in NOT_CLI and (last in {"cli", "__main__"} or last.endswith("_cli"))


# --------------------------------------------------------------------------- specs


def _graph(**files: str) -> Graph:
    return build_graph({path.replace("__", "/") + ".py": text for path, text in files.items()})


def _edges(name: str, text: str, known: Iterable[str], *, package: bool = False):
    return import_edges(name, package, ast.parse(text), known)


def test_given_a_file_path_when_named_then_packages_and_modules_are_dotted():
    assert module_name(PurePosixPath("threatlint/scm/__init__.py")) == ("threatlint.scm", True)
    assert module_name(PurePosixPath("threatlint/scm/gitlab.py")) == (
        "threatlint.scm.gitlab",
        False,
    )


def test_given_a_relative_import_of_a_sibling_when_edges_are_read_then_the_edge_is_eager_with_its_line():
    known = {"threatlint", "threatlint.scm", "threatlint.scm.registry", "threatlint.scm.gitlab"}
    edges = _edges("threatlint.scm.registry", '"""Doc."""\nfrom . import gitlab\n', known)
    assert edges == {"threatlint.scm.gitlab": Edge(2, True)}


def test_given_an_import_of_the_own_ancestor_package_when_edges_are_read_then_no_edge_is_recorded():
    known = {"threatlint", "threatlint.guard", "threatlint.guard.cli"}
    assert _edges("threatlint.guard.cli", "from threatlint import __version__\n", known) == {}
    assert _edges("threatlint.guard.cli", "from threatlint.guard import RULES\n", known) == {}


def test_given_a_dotted_import_when_edges_are_read_then_the_implicit_parent_package_is_an_edge():
    known = {"threatlint", "threatlint.x", "threatlint.guard", "threatlint.guard.cli"}
    edges = _edges("threatlint.x", "import threatlint.guard.cli\n", known)
    assert edges == {"threatlint.guard.cli": Edge(1, True), "threatlint.guard": Edge(1, True)}


def test_given_imports_in_a_def_a_try_and_type_checking_when_edges_are_read_then_lazy_eager_and_absent():
    known = {"threatlint", "threatlint.x", "threatlint.a", "threatlint.b", "threatlint.c"}
    text = (
        "from typing import TYPE_CHECKING\n"
        "def run():\n    from threatlint import a\n"
        "try:\n    import threatlint.b\nexcept ImportError:\n    pass\n"
        "if TYPE_CHECKING:\n    from threatlint import c\n"
    )
    assert _edges("threatlint.x", text, known) == {
        "threatlint.a": Edge(3, False),
        "threatlint.b": Edge(5, True),
    }


def test_given_the_else_branch_of_type_checking_and_a_class_body_when_edges_are_read_then_both_are_eager():
    known = {"threatlint", "threatlint.x", "threatlint.a", "threatlint.b"}
    text = (
        "import typing\nif typing.TYPE_CHECKING:\n    pass\nelse:\n    import threatlint.a\n"
        "class C:\n    from threatlint import b\n"
    )
    assert _edges("threatlint.x", text, known) == {
        "threatlint.a": Edge(5, True),
        "threatlint.b": Edge(7, True),
    }


def test_given_a_lazy_and_an_eager_import_of_one_module_when_edges_are_read_then_the_edge_is_eager():
    known = {"threatlint", "threatlint.x", "threatlint.a"}
    text = "def f():\n    import threatlint.a\nimport threatlint.a\n"
    assert _edges("threatlint.x", text, known) == {"threatlint.a": Edge(3, True)}


def test_given_a_package_relative_import_when_edges_are_read_then_it_resolves_from_the_package():
    known = {"threatlint", "threatlint.guard", "threatlint.guard.cli", "threatlint.guard.models"}
    edges = _edges(
        "threatlint.guard",
        "from .cli import run\nfrom ..guard import models\n",
        known,
        package=True,
    )
    assert edges == {
        "threatlint.guard.cli": Edge(1, True),
        "threatlint.guard.models": Edge(2, True),
    }


def test_given_an_import_outside_the_package_when_edges_are_read_then_it_is_no_edge():
    known = {"threatlint", "threatlint.x"}
    assert _edges("threatlint.x", "import json\nimport yaml\nfrom os import path\n", known) == {}


def test_given_a_imports_b_eagerly_and_b_imports_a_lazily_when_cycles_are_computed_then_only_all_edges_cycle():
    graph = _graph(
        threatlint____init__="",
        threatlint__a="import threatlint.b\n",
        threatlint__b="def f():\n    import threatlint.a\n",
    )
    assert strongly_connected(graph.edges, eager_only=False) == [
        frozenset({"threatlint.a", "threatlint.b"})
    ]
    assert strongly_connected(graph.edges, eager_only=True) == []


def test_given_two_cycles_joined_by_a_one_way_edge_when_cycles_are_computed_then_they_stay_apart():
    edges = {
        "a": {"b": Edge(1, True)},
        "b": {"a": Edge(1, True), "c": Edge(2, True)},
        "c": {"d": Edge(1, True)},
        "d": {"c": Edge(1, True), "e": Edge(1, True)},
        "e": {},
    }
    assert strongly_connected(edges, eager_only=True) == [
        frozenset({"a", "b"}),
        frozenset({"c", "d"}),
    ]


def test_given_a_long_ring_whose_back_edge_reaches_the_root_when_cycles_are_computed_then_one_cycle():
    names = [f"m{n:03}" for n in range(400)]
    edges = {name: {names[(n + 1) % 400]: Edge(1, True)} for n, name in enumerate(names)}
    edges["m200"]["m100"] = Edge(2, True)
    assert strongly_connected(edges, eager_only=True) == [frozenset(names)]


def test_given_found_equal_to_allowed_when_drift_is_computed_then_there_is_none():
    allowed = [Allowed("why", ["a", "b"])]
    assert not cycle_drift([frozenset({"a", "b"})], allowed)


def test_given_an_allowed_cycle_that_shrank_when_drift_is_computed_then_it_is_stale_and_the_block_is_printed():
    drift = cycle_drift([frozenset({"a", "b"})], [Allowed("why", ["a", "b", "c"])])
    assert drift.stale == [Allowed("why", ["a", "b", "c"])]
    assert not drift.new and not drift.grown
    assert render_cycles([Allowed("why", ["a", "b"])]) in drift.message()
    assert '            "a",\n            "b",\n        ],' in drift.message()


def test_given_an_allowed_cycle_that_is_gone_when_drift_is_computed_then_the_block_is_empty():
    drift = cycle_drift([], [Allowed("why", ["a", "b"])])
    assert drift.stale == [Allowed("why", ["a", "b"])]
    assert drift.message().endswith("ALLOWED_CYCLES: tuple[Allowed, ...] = (\n)")


def test_given_an_allowed_cycle_that_grew_when_drift_is_computed_then_the_new_member_and_its_edges_are_named():
    graph = _graph(
        threatlint____init__="",
        threatlint__a="import threatlint.b\n",
        threatlint__b="import threatlint.d\n",
        threatlint__d="\ndef f():\n    import threatlint.a\n",
    )
    found = strongly_connected(graph.edges, eager_only=False)
    drift = cycle_drift(found, [Allowed("why", ["threatlint.a", "threatlint.b"])])
    assert drift.grown == [(found[0], frozenset({"threatlint.d"}))]
    message = drift.message(graph)
    assert "it now takes in threatlint.d" in message
    assert "src/threatlint/d.py:3 threatlint.d -> threatlint.a (lazy)" in message
    assert "src/threatlint/b.py:1 threatlint.b -> threatlint.d (eager)" in message
    assert '"threatlint.d",' in message


def test_given_no_allowed_cycle_when_a_cycle_is_found_then_it_is_new_with_a_reason_to_fill_in():
    drift = cycle_drift([frozenset({"x", "y"})], [])
    assert drift.new == [frozenset({"x", "y"})]
    assert "TODO: say why this cycle is allowed" in drift.message()


def test_given_a_rendered_block_when_it_is_executed_then_it_rebuilds_the_entries():
    entries = [Allowed("one reason", ["b", "a"]), Allowed("other", ["c", "d"])]
    scope = {"Allowed": Allowed}
    exec(render_cycles(entries), scope)  # noqa: S102 - our own rendering, to prove it pastes
    assert scope["ALLOWED_CYCLES"] == (
        Allowed("one reason", ["a", "b"]),
        Allowed("other", ["c", "d"]),
    )


def test_given_an_allowed_edge_and_a_new_one_when_drift_is_computed_then_new_and_stale_are_split():
    drift = edge_drift({("a", "b"), ("c", "d")}, {("a", "b"): "why"}, "rule")
    assert drift.new == [("c", "d")] and drift.stale == []
    drift = edge_drift(set(), {("a", "b"): "why"}, "rule")
    assert drift.stale == [("a", "b")] and drift.replacement == {}
    assert "ALLOWED = {\n}" in drift.message(name="ALLOWED")


@pytest.mark.parametrize(
    "text",
    [
        "import importlib\nimportlib.import_module(name)\n",
        "from importlib import import_module as load\nload(name)\n",
        "import importlib as il\nil.__import__(name)\n",
        "__import__(name)\n",
        "import builtins\nbuiltins.__import__(name)\n",
        "import runpy\nrunpy.run_path(path)\n",
        "from runpy import run_module\nrun_module(name)\n",
    ],
)
def test_given_a_computed_import_call_when_read_then_it_is_reported_with_its_line(text):
    assert [line for line, _name in computed_imports(ast.parse(text))] == [text.count("\n")]


def test_given_an_import_of_importlib_metadata_when_read_then_it_is_no_computed_import():
    text = "from importlib.metadata import entry_points\nimport importlib.util\nentry_points()\n"
    assert computed_imports(ast.parse(text)) == []


def test_given_import_yaml_at_module_level_when_read_then_it_is_an_eager_third_party_import():
    assert third_party_imports(ast.parse("import json\nimport yaml\n")) == [(2, "yaml", True)]


def test_given_import_yaml_inside_a_def_when_read_then_it_is_lazy():
    assert third_party_imports(ast.parse("def f():\n    import yaml\n")) == [(2, "yaml", False)]


@pytest.mark.parametrize("module", ["winreg", "msvcrt", "fcntl", "termios"])
def test_given_a_platform_stdlib_module_at_module_level_when_read_then_it_is_not_third_party(
    module,
):
    assert third_party_imports(ast.parse(f"import {module}\nfrom threatlint import cli\n")) == []


def test_given_relative_and_future_imports_when_read_then_they_are_not_third_party():
    text = "from __future__ import annotations\nfrom . import models\nfrom .cli import run\n"
    assert third_party_imports(ast.parse(text)) == []


def test_given_entry_points_imported_in_a_function_when_read_then_the_function_is_named():
    text = "def _plugins():\n    from importlib.metadata import entry_points\nimport json\n"
    assert dynamic_loaders(ast.parse(text)) == [(2, "_plugins")]


def test_given_the_model_runner_names_when_classified_then_they_are_not_cli_modules():
    assert not is_cli("threatlint.codex_cli") and not is_cli("threatlint.copilot_cli")
    for name in (
        "threatlint.cli",
        "threatlint.__main__",
        "threatlint.guard.cli",
        "threatlint.dast_cli",
    ):
        assert is_cli(name)
    assert not is_cli("threatlint.sidekick.clients") and not is_cli("threatlint.dast")

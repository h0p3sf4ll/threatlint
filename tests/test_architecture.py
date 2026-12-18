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
__import__ (also as builtins.__import__ or __builtins__.__import__),
importlib.util.spec_from_file_location and module_from_spec, pkgutil.resolve_name and runpy, a
call of exec_module or load_module on a loader, getattr on importlib, builtins, __builtins__ or
runpy, and a subscript on their namespace (vars(builtins)[...],
importlib.__dict__[...], __builtins__[...]); sys.modules["m"] with a written-out key counts as
the module m. They hide an edge from every rule here, so none is allowed. Importing
importlib.metadata is not one.
The rule is a syntactic guard against hidden imports, not a sandbox: it reads names as written,
so code built to evade it (eval, a loader reached through a variable, a namespace lookup spelled
with .get(...) instead of a subscript, which the rule is known not to see) can still load a module,
and review stays the defence against that. The one sanctioned dynamic loader is the integrations
entry-point loading in threatlint.integrations._plugins, which calls .load() on the
"threatlint.integrations" entry points to load community plugins. A test pins that no other
function reaches entry points: none imports importlib.metadata (in any form, "from importlib
import metadata" included), its importlib_metadata backport or pkg_resources, names anything
resolved through those imports, or names entry_points; and that _plugins calls .load() once.
"""

from __future__ import annotations

import ast
import json
import re
import sys
import tomllib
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
        lines += ["    Allowed(", f"        {json.dumps(entry.reason)},", "        ["]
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

    def message(
        self,
        graph: Graph | None = None,
        name: str = "the allowlist",
        locations: Mapping[tuple[str, str], str] | None = None,
    ) -> str:
        """The failure text. Each forbidden edge is named as file:line, from the graph or, for an
        edge the graph does not hold (an import of a third-party module), from locations."""
        lines = [f"Rule: {self.rule}"]
        for pair in self.new:
            if graph:
                lines.append(f"  forbidden: {graph.where(*pair)}")
            else:
                where = f"{locations[pair]} " if locations and pair in locations else ""
                lines.append(f"  forbidden: {where}{' -> '.join(pair)}")
        lines += [f"  stale entry: {' -> '.join(pair)}" for pair in self.stale]
        lines.append(f"Remove a forbidden edge; when an entry is stale, replace {name} with:")
        lines.append(f"{name}: dict[tuple[str, str], str] = {{")
        lines += [
            f"    ({json.dumps(source)}, {json.dumps(target)}): {json.dumps(reason)},"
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
        "importlib.util.spec_from_file_location",
        "importlib.util.module_from_spec",
        "__import__",
        "builtins.__import__",
        "__builtins__.__import__",
        "pkgutil.resolve_name",
    }
)
# Every function of these modules runs a module named at run time, so any call into them counts.
RUNNER_MODULES = ("runpy",)
# getattr on these modules, or one under them, reaches a loader by a name read at run time; so does a
# subscript on their namespace (vars(m)[...], m.__dict__[...]). __builtins__ is the builtins module or its dict.
LOADER_MODULES = ("importlib", "builtins", "runpy", "__builtins__")
# A loader method that runs the module its loader was handed or finds.
LOADER_METHODS = ("exec_module", "load_module")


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
    """The dotted origin of a name or attribute chain, read through import aliases; a chain that
    starts at sys.modules["m"] (a written-out key) starts at the module m."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        base = bound.get(node.id, node.id)
    elif (
        isinstance(node, ast.Subscript)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
        and _dotted(node.value, bound) == "sys.modules"
    ):
        base = node.slice.value
    else:
        return ""
    return ".".join([base, *reversed(parts)])


def _is_loader_module(name: str) -> bool:
    return any(name == m or name.startswith(f"{m}.") for m in LOADER_MODULES)


def _computed(node: ast.Call, bound: Mapping[str, str]) -> str:
    """The name to report when this call imports or runs a module named at run time, else ""."""
    name = _dotted(node.func, bound)
    if name in COMPUTED or any(name.startswith(f"{m}.") for m in RUNNER_MODULES):
        return name
    if isinstance(node.func, ast.Attribute) and node.func.attr in LOADER_METHODS:
        return name or node.func.attr  # A loader runs a module it was handed or found.
    if name in ("getattr", "builtins.getattr") and node.args:
        target = _dotted(node.args[0], bound)
        if _is_loader_module(target):
            return f"getattr({target})"
    return ""


def _namespace_lookup(node: ast.Subscript, bound: Mapping[str, str]) -> str:
    """The name to report when this subscript reads a loader module's namespace, else ""."""
    value = node.value
    if (
        isinstance(value, ast.Call)
        and _dotted(value.func, bound) in ("vars", "builtins.vars")
        and value.args
    ):
        target = _dotted(value.args[0], bound)
        label = f"vars({target})"
    elif isinstance(value, ast.Attribute) and value.attr == "__dict__":
        target = _dotted(value.value, bound)
        label = f"{target}.__dict__"
    elif isinstance(value, ast.Name) and value.id == "__builtins__":
        target = label = "__builtins__"
    else:
        return ""
    return f"{label}[...]" if _is_loader_module(target) else ""


def computed_imports(tree: ast.AST) -> list[tuple[int, str]]:
    """Each call or lookup that imports or runs a module named at run time, with its line: a call
    named in COMPUTED or into a module in RUNNER_MODULES, a call of a method in LOADER_METHODS,
    getattr on a module in LOADER_MODULES, or a subscript on such a module's namespace (vars(m),
    m.__dict__, or __builtins__ itself). sys.modules["m"] with a written-out key counts as m."""
    bound = _aliases(tree)
    named = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            named.append((node.lineno, _computed(node, bound)))
        elif isinstance(node, ast.Subscript):
            named.append((node.lineno, _namespace_lookup(node, bound)))
    return sorted((line, name) for line, name in named if name)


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


def optional_imports(trees: Mapping[str, tuple[str, ast.AST]]) -> dict[tuple[str, str], str]:
    """Each lazy third-party import as (module, top-level package), with its first file:line."""
    found: dict[tuple[str, str], str] = {}
    for name, (path, tree) in trees.items():
        for line, top, eager in third_party_imports(tree):
            if not eager:
                found.setdefault((name, top), f"{path}:{line}")
    return found


ENTRY_POINT_MODULES = ("importlib.metadata", "importlib_metadata", "pkg_resources")


def _reads_entry_points(name: str) -> bool:
    return name.rpartition(".")[2] == "entry_points" or any(
        name == module or name.startswith(f"{module}.") for module in ENTRY_POINT_MODULES
    )


def _with_function(tree: ast.AST) -> Iterable[tuple[ast.AST, str]]:
    """Every node with the outermost function that holds it ("" at module level)."""
    stack: list[tuple[ast.AST, str]] = [(tree, "")]
    while stack:
        node, function = stack.pop()
        yield node, function
        if not function and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            function = getattr(node, "name", "<lambda>")
        stack.extend((child, function) for child in reversed(list(ast.iter_child_nodes(node))))


def dynamic_loaders(tree: ast.AST) -> list[tuple[int, str]]:
    """Each line that reaches entry points, with the outermost function that holds it.

    A line reaches them when it imports importlib.metadata (also as "from importlib import
    metadata"), its importlib_metadata backport or pkg_resources, or names anything that
    resolves through an import to one of them, or any name or attribute called entry_points.
    """
    bound = _aliases(tree)
    found: set[tuple[int, str]] = set()
    for node, function in _with_function(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = "" if node.level else node.module or ""
            names = [module, *(f"{module}.{alias.name}" for alias in node.names)] if module else []
        elif isinstance(node, ast.Attribute):
            names = [_dotted(node, bound), node.attr]
        elif isinstance(node, ast.Name):
            names = [_dotted(node, bound)]
        else:
            continue
        if any(_reads_entry_points(name) for name in names):
            found.add((node.lineno, function or "<module>"))
    return sorted(found)


NOT_CLI = frozenset({"threatlint.codex_cli", "threatlint.copilot_cli"})


def is_cli(name: str) -> bool:
    """CLI layer: threatlint.cli, __main__ and every cli or *_cli module, except the two model
    runners whose names end in _cli."""
    last = name.rpartition(".")[2]
    return name not in NOT_CLI and (last in {"cli", "__main__"} or last.endswith("_cli"))


KERNEL_PACKAGE = "threatlint.kernel"
KERNEL_LEAVES_OUTSIDE_PACKAGE = frozenset({"threatlint.tls"})


def is_kernel(name: str) -> bool:
    """Kernel leaf: threatlint.tls, the threatlint.kernel package and every module under it, by exact
    name, so a sibling such as threatlint.tls_pins or threatlint.kernels is not one."""
    return (
        name in KERNEL_LEAVES_OUTSIDE_PACKAGE
        or name == KERNEL_PACKAGE
        or name.startswith(f"{KERNEL_PACKAGE}.")
    )


# --------------------------------------------------------------------------- specs


def _graph(files: Mapping[str, str]) -> Graph:
    """The graph of synthetic files keyed by their real POSIX path under src/."""
    return build_graph(dict(files))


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
        {
            "threatlint/__init__.py": "",
            "threatlint/a.py": "import threatlint.b\n",
            "threatlint/b.py": "def f():\n    import threatlint.a\n",
        }
    )
    assert set(graph.edges) == {"threatlint", "threatlint.a", "threatlint.b"}
    assert graph.paths["threatlint"] == "src/threatlint/__init__.py"
    assert graph.edges["threatlint.a"] == {"threatlint.b": Edge(1, True)}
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
        {
            "threatlint/__init__.py": "",
            "threatlint/a.py": "import threatlint.b\n",
            "threatlint/b.py": "import threatlint.d\n",
            "threatlint/d.py": "\ndef f():\n    import threatlint.a\n",
        }
    )
    assert "threatlint" in graph.edges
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
    assert "ALLOWED: dict[tuple[str, str], str] = {\n}" in drift.message(name="ALLOWED")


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
        "from runpy import _run_module_as_main as main\nmain(name)\n",
    ],
)
def test_given_a_computed_import_call_when_read_then_it_is_reported_with_its_line(text):
    assert [line for line, _name in computed_imports(ast.parse(text))] == [text.count("\n")]


@pytest.mark.parametrize(
    ("text", "name"),
    [
        (
            "import importlib.util\nimportlib.util.spec_from_file_location(name, path)\n",
            "importlib.util.spec_from_file_location",
        ),
        (
            "from importlib.util import module_from_spec\nmodule_from_spec(spec)\n",
            "importlib.util.module_from_spec",
        ),
        (
            "def load(spec, module):\n    spec.loader.exec_module(module)\n",
            "spec.loader.exec_module",
        ),
        ("make_spec(path).loader.exec_module(module)\n", "exec_module"),
        ("import pkgutil\npkgutil.resolve_name(name)\n", "pkgutil.resolve_name"),
        ("import importlib\ngetattr(importlib, 'import_module')(name)\n", "getattr(importlib)"),
        (
            "from importlib import util\ngetattr(util, 'module_from_spec')(spec)\n",
            "getattr(importlib.util)",
        ),
        ("import builtins\ngetattr(builtins, '__import__')(name)\n", "getattr(builtins)"),
        ("import runpy as r\ngetattr(r, name)(path)\n", "getattr(runpy)"),
        (
            "from importlib.machinery import SourceFileLoader\n"
            "SourceFileLoader(name, path).load_module()\n",
            "load_module",
        ),
        ("import zipimport\nzipimport.zipimporter(path).load_module(name)\n", "load_module"),
        ("getattr(__builtins__, '__import__')(name)\n", "getattr(__builtins__)"),
        ("__builtins__.__import__(name)\n", "__builtins__.__import__"),
        ("__builtins__['__import__'](name)\n", "__builtins__[...]"),
        ("import builtins\nvars(builtins)['__import__'](name)\n", "vars(builtins)[...]"),
        (
            "import importlib\nimportlib.__dict__['import_module'](name)\n",
            "importlib.__dict__[...]",
        ),
        (
            "import sys\ngetattr(sys.modules['importlib'], 'import_module')(name)\n",
            "getattr(importlib)",
        ),
        (
            "from sys import modules\nmodules['importlib'].import_module(name)\n",
            "importlib.import_module",
        ),
    ],
    ids=[
        "spec_from_file_location",
        "module_from_spec",
        "exec_module on a loader",
        "exec_module on a computed loader",
        "pkgutil.resolve_name",
        "getattr on importlib",
        "getattr on importlib.util",
        "getattr on builtins",
        "getattr on runpy",
        "load_module on a source loader",
        "load_module on a zipimporter",
        "getattr on __builtins__",
        "__import__ through __builtins__",
        "subscript on __builtins__",
        "subscript on vars of builtins",
        "subscript on importlib.__dict__",
        "getattr on sys.modules of importlib",
        "a call through sys.modules of importlib",
    ],
)
def test_given_another_way_to_load_a_module_by_name_when_read_then_it_is_a_computed_import(
    text, name
):
    assert computed_imports(ast.parse(text)) == [(text.count("\n"), name)]


@pytest.mark.parametrize(
    "text",
    [
        "getattr(settings, 'importlib')\n",
        "import json\ngetattr(json, 'loads')(text)\n",
        "import importlib.util\nimportlib.util.cache_from_source(path)\n",
        "loader.exec_module_later(module)\n",
        "loader.load_module_later(module)\n",
        "vars(settings)['importlib']\n",
        "import json\njson.__dict__['loads'](text)\n",
        "def f(self):\n    return {key: value for key, value in self.__dict__.items()}\n",
        "import sys\nsys.modules['json'].loads(text)\n",
        "import sys\ngetattr(sys.modules[name], 'run')()\n",
    ],
)
def test_given_a_getattr_or_loader_call_that_loads_nothing_when_read_then_it_is_no_computed_import(
    text,
):
    assert computed_imports(ast.parse(text)) == []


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


def test_given_lazy_third_party_imports_when_collected_then_each_keeps_its_first_file_and_line():
    trees = {
        "threatlint.x": (
            "src/threatlint/x.py",
            ast.parse(
                "import yaml\ndef f():\n    import requests\ndef g():\n    import requests\n"
            ),
        ),
        "threatlint.y": (
            "src/threatlint/y.py",
            ast.parse("def f():\n    from yaml import safe_load\n"),
        ),
    }
    assert optional_imports(trees) == {
        ("threatlint.x", "requests"): "src/threatlint/x.py:3",
        ("threatlint.y", "yaml"): "src/threatlint/y.py:2",
    }


def test_given_an_unlisted_optional_import_when_the_failure_is_printed_then_it_names_file_and_line():
    found = {("threatlint.x", "requests"): "src/threatlint/x.py:3"}
    drift = edge_drift(found, {}, "a third-party module is optional and loads on first use")
    message = drift.message(name="OPTIONAL_THIRD_PARTY", locations=found)
    assert "\n  forbidden: src/threatlint/x.py:3 threatlint.x -> requests\n" in message


def test_given_relative_and_future_imports_when_read_then_they_are_not_third_party():
    text = "from __future__ import annotations\nfrom . import models\nfrom .cli import run\n"
    assert third_party_imports(ast.parse(text)) == []


def test_given_entry_points_imported_in_a_function_when_read_then_the_function_is_named():
    text = "def _plugins():\n    from importlib.metadata import entry_points\nimport json\n"
    assert dynamic_loaders(ast.parse(text)) == [(2, "_plugins")]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "from importlib import metadata\ndef f():\n    return metadata.entry_points()\n",
            [(1, "<module>"), (3, "f")],
        ),
        (
            "from importlib import metadata as md\ndef f(v):\n"
            '    return md.EntryPoint("n", v, "g").load()\n',
            [(1, "<module>"), (3, "f")],
        ),
        (
            "import importlib\ndef f():\n    return importlib.metadata.entry_points()\n",
            [(3, "f")],
        ),
        ("import importlib_metadata\n", [(1, "<module>")]),
        ("def f():\n    from importlib_metadata import entry_points\n", [(2, "f")]),
        ("def f():\n    import pkg_resources\n", [(2, "f")]),
        ("def f(dist):\n    return dist.entry_points\n", [(2, "f")]),
    ],
)
def test_given_another_way_to_reach_entry_points_when_read_then_each_place_is_reported(
    text, expected
):
    assert dynamic_loaders(ast.parse(text)) == expected


def test_given_importlib_util_and_an_unrelated_metadata_name_when_read_then_no_loader_is_reported():
    text = "import importlib.util\nmetadata = {}\ndef f(m):\n    return m.metadata\n"
    assert dynamic_loaders(ast.parse(text)) == []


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


@pytest.mark.parametrize(
    "name",
    ["threatlint.tls", "threatlint.kernel", "threatlint.kernel.transport", "threatlint.kernel.a.b"],
)
def test_given_tls_the_kernel_package_and_its_modules_when_classified_then_each_is_a_kernel_leaf(
    name,
):
    assert is_kernel(name)


@pytest.mark.parametrize(
    "name",
    ["threatlint.tls_pins", "threatlint.tls.x", "threatlint.kernels", "threatlint.kernel_pins"],
)
def test_given_a_name_that_only_starts_like_the_kernel_when_classified_then_it_is_no_kernel_leaf(
    name,
):
    assert not is_kernel(name)


# --------------------------------------------------------------------------- the rules over src/threatlint
#
# The allowlists below only shrink. An entry that is no longer needed fails as stale and the
# failure prints the whole replacement block to paste. A module produced by a verbatim split or
# rename of a member replaces it in the same commit. See docs/development.md, "Layers and the
# architecture tests".

ALLOWED_CYCLES: tuple[Allowed, ...] = (
    Allowed(
        "cli loads each command lazily, and dast, avit, isst and servicenow call back into cli and the CLI facades",
        [
            "threatlint.abap_scanner",
            "threatlint.agent_batch",
            "threatlint.assurance.cli",
            "threatlint.assurance.dast",
            "threatlint.assurance.pipeline",
            "threatlint.avit_bitbucket_pr",
            "threatlint.avit_cli",
            "threatlint.avit_evidence",
            "threatlint.avit_github_pr",
            "threatlint.avit_gitlab_mr",
            "threatlint.avit_headless",
            "threatlint.avit_pr",
            "threatlint.avit_repositories",
            "threatlint.avit_resolve",
            "threatlint.avit_semgrep",
            "threatlint.avit_semgrep_triage",
            "threatlint.avit_tuning",
            "threatlint.aws_login",
            "threatlint.cli",
            "threatlint.dast",
            "threatlint.dast_cli",
            "threatlint.dast_probe",
            "threatlint.dast_records",
            "threatlint.detect_xshell.cli",
            "threatlint.detect_xshell.fleet",
            "threatlint.github_app",
            "threatlint.github_app_cli",
            "threatlint.github_repository",
            "threatlint.integrations",
            "threatlint.integrations.cli",
            "threatlint.integrations.common",
            "threatlint.integrations.findings_management",
            "threatlint.integrations.findings_management.base",
            "threatlint.integrations.findings_management.defectdojo",
            "threatlint.integrations.scanning",
            "threatlint.integrations.scanning.base",
            "threatlint.integrations.scanning.sonarqube",
            "threatlint.integrations.scanning.sonarqube_tuning",
            "threatlint.integrations.verbs",
            "threatlint.isst",
            "threatlint.isst_cli",
            "threatlint.mobsf_ruleset",
            "threatlint.redteam.assessment",
            "threatlint.redteam.cli",
            "threatlint.redteam.credentials",
            "threatlint.redteam.engine",
            "threatlint.run_context",
            "threatlint.runtime_env",
            "threatlint.scm.azure_devops",
            "threatlint.scm.github",
            "threatlint.scm.registry",
            "threatlint.sctask",
            "threatlint.sctask_cli",
            "threatlint.servicenow",
            "threatlint.servicenow_checkout",
            "threatlint.servicenow_cli",
            "threatlint.setup_wizard",
            "threatlint.sidekick.cli",
            "threatlint.sidekick.clients",
            "threatlint.sidekick.ops",
            "threatlint.sidekick.report_import",
            "threatlint.sidekick.reports",
        ],
    ),
    Allowed(
        "the GitLab adapter and gitlab login read each other's helpers on first use",
        [
            "threatlint.gitlab_login",
            "threatlint.scm.gitlab",
        ],
    ),
    Allowed(
        "org config reads Parameter Store, which reads the org config's AWS region on first use",
        [
            "threatlint.org_config",
            "threatlint.parameter_store",
        ],
    ),
    Allowed(
        "scan reads the fix rules and apply_fix rescans, each on first use",
        [
            "threatlint.security_scanner.fixes",
            "threatlint.security_scanner.scan",
        ],
    ),
    Allowed(
        "semgrep_platform re-exports semgrep_cli, which loads semgrep_review, which reads the platform",
        [
            "threatlint.semgrep_cli",
            "threatlint.semgrep_platform",
            "threatlint.semgrep_review",
        ],
    ),
)

ALLOWED_CLI_IMPORTERS: dict[tuple[str, str], str] = {
    ("threatlint.dast", "threatlint.cli"): (
        "dast.step_review runs the model through cli._run_agent, the seam tests patch "
        "(follow-up: a model-run service)"
    ),
}

ALLOWED_FACADES: dict[tuple[str, str], str] = {
    ("threatlint.avit_orchestrator", "threatlint.avit_orchestrator.cli"): (
        "the package re-exports its own CLI for backward-compatible imports"
    ),
    ("threatlint.avit_resolve", "threatlint.avit_cli"): (
        "facade: avit_resolve re-exports the AVIT commands tests patch"
    ),
    ("threatlint.dast", "threatlint.dast_cli"): "facade: dast re-exports its commands",
    ("threatlint.github_app", "threatlint.github_app_cli"): (
        "facade: github_app.cmd_github is github_app_cli.cmd_github (tests/test_auth_payloads.py)"
    ),
    ("threatlint.guard", "threatlint.guard.cli"): (
        "the package re-exports its own CLI; public imports stay under threatlint.guard"
    ),
    ("threatlint.sctask", "threatlint.sctask_cli"): "facade: sctask re-exports its commands",
    ("threatlint.semgrep_platform", "threatlint.semgrep_cli"): (
        "facade: semgrep_platform re-exports its commands"
    ),
    ("threatlint.servicenow", "threatlint.servicenow_cli"): (
        "facade: servicenow re-exports its commands"
    ),
}

OPTIONAL_THIRD_PARTY: dict[tuple[str, str], str] = {
    ("threatlint.abap_scanner", "yaml"): "optional: reads a YAML ruleset when PyYAML is installed",
    ("threatlint.kernel.secret_store", "keyring"): "optional: the OS keyring when it is installed",
}

# The one runtime dependency pyproject.toml installs; it too loads lazily, on first use.
RUNTIME_DEPENDENCIES: dict[tuple[str, str], str] = {
    ("threatlint.kernel.secret_box", "cryptography"): (
        "required: AES-256-GCM for secrets at rest; imported only when a secret is read or written"
    ),
}
RUNTIME_PACKAGES = frozenset(top for _module, top in RUNTIME_DEPENDENCIES)

ENTRY_POINT_LOADER = ("threatlint.integrations", "_plugins")


@pytest.fixture(scope="module")
def sources() -> dict[str, str]:
    """Every module under src/threatlint except data/, keyed by its POSIX path under src/."""
    found = {}
    for path in sorted((SRC / PACKAGE).rglob("*.py")):
        relative = path.relative_to(SRC).as_posix()
        if not relative.startswith(f"{PACKAGE}/data/"):
            found[relative] = path.read_text(encoding="utf-8")
    return found


@pytest.fixture(scope="module")
def graph(sources) -> Graph:
    return build_graph(sources)


@pytest.fixture(scope="module")
def trees(sources) -> dict[str, tuple[str, ast.AST]]:
    """Each module by name: its path and its syntax tree."""
    return {
        module_name(PurePosixPath(path))[0]: (f"src/{path}", ast.parse(text, path))
        for path, text in sources.items()
    }


def test_given_src_threatlint_when_it_is_read_then_the_whole_package_is_in_the_graph(graph):
    assert len(graph.edges) > 150
    assert {"threatlint.cli", "threatlint.__main__", "threatlint.kernel.transport"} <= set(
        graph.edges
    )
    assert not any(name.startswith("threatlint.data") for name in graph.edges)


def test_given_the_eager_edges_when_cycles_are_computed_then_there_is_none(graph):
    cycles = strongly_connected(graph.edges, eager_only=True)
    lines = []
    for cycle in cycles:
        lines.append(f"Eager import cycle: {', '.join(sorted(cycle))}")
        lines += [line for line in _cycle_edges(graph, cycle, cycle) if line.endswith("(eager)")]
    assert not cycles, "\n".join(
        [*lines, "Make one of these imports lazy, or move what both modules need."]
    )


def test_given_every_edge_when_cycles_are_computed_then_each_is_an_allowed_cycle(graph):
    drift = cycle_drift(strongly_connected(graph.edges, eager_only=False), ALLOWED_CYCLES)
    assert not drift, drift.message(graph)


def test_given_the_kernel_and_tls_when_their_imports_are_read_then_nothing_from_threatlint_loads(
    graph,
):
    kernel = [name for name in graph.edges if is_kernel(name)]
    assert {"threatlint.tls", "threatlint.kernel.transport"} <= set(kernel)
    found = [graph.where(name, target) for name in kernel for target in graph.edges[name]]
    assert not found, "Kernel modules import only the standard library:\n" + "\n".join(found)


def test_given_every_module_when_calls_are_read_then_none_imports_a_module_named_at_run_time(
    trees,
):
    found = [
        f"{path}:{line} {call}"
        for path, tree in trees.values()
        for line, call in computed_imports(tree)
    ]
    assert not found, "A computed import hides an edge from these rules:\n" + "\n".join(found)


def test_given_every_module_when_entry_points_are_read_then_only_the_integrations_loader_reads_them(
    trees,
):
    found = {
        (name, function)
        for name, (_path, tree) in trees.items()
        for _l, function in dynamic_loaders(tree)
    }
    assert found == {ENTRY_POINT_LOADER}
    _path, tree = trees[ENTRY_POINT_LOADER[0]]
    loader = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == ENTRY_POINT_LOADER[1]
    )
    loads = [
        node
        for node in ast.walk(loader)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "load"
    ]
    assert len(loads) == 1, "the integrations loader calls .load() on each entry point once"


def test_given_every_module_when_imports_are_read_then_no_third_party_module_loads_at_import(
    trees,
):
    found = [
        f"{path}:{line} import {top}"
        for path, tree in trees.values()
        for line, top, eager in third_party_imports(tree)
        if eager
    ]
    assert not found, "No third-party module loads at import; import it where it is used:\n" + (
        "\n".join(found)
    )


@pytest.mark.parametrize(
    ("name", "runtime", "rule"),
    [
        (
            "OPTIONAL_THIRD_PARTY",
            False,
            "a third-party module is optional and loads on first use",
        ),
        (
            "RUNTIME_DEPENDENCIES",
            True,
            "a runtime dependency is imported only where it is used, on first use",
        ),
    ],
)
def test_given_every_module_when_imports_are_read_then_each_lazy_third_party_import_is_listed(
    trees, name, runtime, rule
):
    found = {
        pair: where
        for pair, where in optional_imports(trees).items()
        if (pair[1] in RUNTIME_PACKAGES) is runtime
    }
    drift = edge_drift(found, globals()[name], rule)
    assert not drift, drift.message(name=name, locations=found)


def test_given_pyproject_when_its_dependencies_are_read_then_they_are_the_runtime_dependencies():
    pyproject = tomllib.loads((SRC.parent / "pyproject.toml").read_text(encoding="utf-8"))
    # Each distribution here installs a top-level module of the same name.
    names = {
        re.match(r"[A-Za-z0-9._-]+", requirement).group(0).lower()
        for requirement in pyproject["project"]["dependencies"]
    }
    assert names == RUNTIME_PACKAGES, (
        "pyproject.toml [project].dependencies and RUNTIME_DEPENDENCIES must name the same packages"
    )


def test_given_every_edge_when_read_then_only_main_imports_threatlint_cli(graph):
    found = {
        (source, target)
        for source, targets in graph.edges.items()
        for target in targets
        if target == "threatlint.cli" and source != "threatlint.__main__"
    }
    drift = edge_drift(
        found, ALLOWED_CLI_IMPORTERS, "only threatlint.__main__ imports threatlint.cli"
    )
    assert not drift, drift.message(graph, "ALLOWED_CLI_IMPORTERS")


def test_given_every_edge_when_read_then_no_domain_module_imports_a_cli_module(graph):
    found = {
        (source, target)
        for source, targets in graph.edges.items()
        for target in targets
        if is_cli(target) and not is_cli(source) and target != "threatlint.cli"
    }
    drift = edge_drift(
        found, ALLOWED_FACADES, "a module outside the CLI layer imports no CLI module"
    )
    assert not drift, drift.message(graph, "ALLOWED_FACADES")


def test_given_the_cli_exemptions_when_checked_then_each_names_an_existing_module(graph):
    assert NOT_CLI <= set(graph.edges), "a renamed model runner leaves a stale NOT_CLI entry"


def test_given_every_allowlist_when_read_then_each_entry_states_its_reason():
    reasons = [entry.reason for entry in ALLOWED_CYCLES]
    for table in (
        ALLOWED_CLI_IMPORTERS,
        ALLOWED_FACADES,
        OPTIONAL_THIRD_PARTY,
        RUNTIME_DEPENDENCIES,
    ):
        reasons += list(table.values())
    assert all(reason.strip() and not reason.startswith("TODO") for reason in reasons)
    assert all(list(entry.modules) == sorted(entry.modules) for entry in ALLOWED_CYCLES)

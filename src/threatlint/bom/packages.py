"""Package components from lockfiles and manifests, one parser per file format.

Each parser takes a file's text and its repository-relative path and returns Package records with the line
each was read from. Parsers read text only: JSON and TOML with the standard library, XML, YAML and the rest with
line patterns (no XML parser, so a hostile pom.xml cannot expand entities). Nothing is installed, resolved from
a registry or executed.

A lockfile lists resolved versions. A manifest lists what a project asks for, often as a range: a range is kept
as the component's declared range, with no version. A manifest is not read when a lockfile of the same
ecosystem sits in the same directory, and a range-only component is dropped when the same package was resolved
elsewhere, after its evidence moves to the resolved component.
"""

from __future__ import annotations

import base64
import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from posixpath import basename, dirname
from urllib.parse import quote, urlsplit

from .source import read_text


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str  # "" when the file gives only a range, or no version
    file: str
    line: int
    development: bool = False
    direct: bool | None = None  # None when the file does not say
    spec: str = ""  # the declared range when version is ""
    hashes: tuple[tuple[str, str], ...] = ()  # (CycloneDX algorithm, lowercase hex)
    licenses: tuple[str, ...] = ()


# ─── shared helpers ─────────────────────────────────────────────────────────


class _Lines:
    """1-based lines of successive needles in one text, in one forward pass (lockfiles list in file order)."""

    def __init__(self, text: str):
        self.text, self.index, self.line = text, 0, 1

    def find(self, needle: str) -> int:
        at = self.text.find(needle, self.index)
        if at < 0:
            earlier = self.text.find(needle)
            return self.text.count("\n", 0, earlier) + 1 if earlier >= 0 else self.line
        self.line += self.text.count("\n", self.index, at)
        self.index = at + max(len(needle), 1)
        return self.line


def _line_of_name(text: str, name: str) -> int:
    match = re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])", text, re.I)
    return text.count("\n", 0, match.start()) + 1 if match else 1


_SRI_ALGORITHMS = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}


def _sri(value) -> tuple[tuple[str, str], ...]:
    """Subresource-integrity strings ("sha512-<base64>") as (algorithm, hex) pairs."""
    found = []
    for token in str(value or "").split():
        algorithm, _, digest = token.partition("-")
        name = _SRI_ALGORITHMS.get(algorithm.lower())
        if name and digest:
            try:
                found.append((name, base64.b64decode(digest, validate=True).hex()))
            except ValueError:
                continue
    return tuple(found)


def _b64_hash(algorithm: str, value) -> tuple[tuple[str, str], ...]:
    try:
        return ((algorithm, base64.b64decode(str(value), validate=True).hex()),) if value else ()
    except ValueError:
        return ()


_HEX = re.compile(r"^[0-9a-fA-F]+$")


def _hex_hash(algorithm: str, value, length: int) -> tuple[tuple[str, str], ...]:
    text = str(value or "").removeprefix("sha256:")
    return ((algorithm, text.lower()),) if len(text) == length and _HEX.match(text) else ()


def _licenses(value) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    if isinstance(value, dict):
        return _licenses(value.get("type") or value.get("name"))
    if isinstance(value, list):
        return tuple(name for item in value for name in _licenses(item))
    return ()


def _safe_spec(spec: str) -> str:
    """A declared range, or a placeholder for a URL, path or git reference (which can carry a credential)."""
    spec = str(spec or "").strip()
    if re.search(r"://|^(?:git|github:|gitlab:|bitbucket:|file:|link:|portal:|\.|/|~/)|@", spec):
        return "<reference>"
    return spec[:100]


_EXACT_SEMVER = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?)$")


def _exact_semver(spec: str) -> str:
    match = _EXACT_SEMVER.match(str(spec or "").strip())
    return match.group(1) if match else ""


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ─── npm, Yarn, pnpm, Bun ───────────────────────────────────────────────────


def _npm_direct_names(root: dict) -> set[str]:
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        if isinstance(root.get(key), dict):
            names.update(root[key])
    return names


def parse_npm_lock(text: str, file: str) -> list[Package]:
    data = json.loads(text)
    lines = _Lines(text)
    found: list[Package] = []
    packages = data.get("packages") if isinstance(data, dict) else None
    if isinstance(packages, dict) and packages:  # lockfileVersion 2 and 3
        root = packages.get("") if isinstance(packages.get(""), dict) else {}
        direct = _npm_direct_names(root)
        for key, meta in packages.items():
            if not isinstance(meta, dict) or "node_modules/" not in key or meta.get("link"):
                continue
            name = str(meta.get("name") or key.rsplit("node_modules/", 1)[1])
            version = str(meta.get("version") or "")
            if not version:
                continue
            found.append(
                Package(
                    "npm",
                    name,
                    version,
                    file,
                    lines.find(json.dumps(key, ensure_ascii=False)),
                    development=bool(meta.get("dev")),
                    direct=(key == f"node_modules/{name}" and name in direct) if direct else None,
                    hashes=_sri(meta.get("integrity")),
                    licenses=_licenses(meta.get("license")),
                )
            )
        return found

    def walk(dependencies, top: bool):  # lockfileVersion 1
        for name, meta in (dependencies or {}).items():
            if not isinstance(meta, dict):
                continue
            line = lines.find(json.dumps(name, ensure_ascii=False) + ":")
            version = str(meta.get("version") or "")
            if version and not re.match(r"^(?:file:|link:|git)", version):
                found.append(
                    Package(
                        "npm",
                        name,
                        version,
                        file,
                        line,
                        development=bool(meta.get("dev")),
                        direct=None if top else False,
                        hashes=_sri(meta.get("integrity")),
                    )
                )
            walk(meta.get("dependencies"), False)

    walk(data.get("dependencies") if isinstance(data, dict) else None, True)
    return found


def _npm_name(spec: str) -> str:
    spec = spec.strip().strip('"').strip("'")
    at = spec.find("@", 1)
    return spec[:at] if at > 0 else spec


_YARN_VERSION = re.compile(r'^  version:?\s+"?([^"\s]+)"?\s*$')
_YARN_INTEGRITY = re.compile(r'^  integrity:?\s+"?([^"\s]+)"?\s*$')
_LOCAL_PROTOCOLS = ("@workspace:", "@link:", "@portal:", "@file:")


def parse_yarn_lock(text: str, file: str) -> list[Package]:
    """Yarn classic (v1) and Berry: one header line of specs, then an indented block with the version."""
    found: list[Package] = []
    names: list[str] = []
    header, version, integrity, local = 0, "", "", False

    def flush():
        if names and version and not local:
            found.extend(
                Package("npm", name, version, file, header, hashes=_sri(integrity))
                for name in names
            )

    for number, line in enumerate(text.splitlines(), 1):
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            flush()
            head = line.rstrip()[:-1]
            specs = [spec.strip().strip('"') for spec in head.split(",")]
            names = [] if head.strip('"') == "__metadata" or line.startswith("#") else specs
            local = any(marker in spec for spec in specs for marker in _LOCAL_PROTOCOLS)
            names = list(dict.fromkeys(_npm_name(spec) for spec in names))
            header, version, integrity = number, "", ""
            continue
        if names:
            if match := _YARN_VERSION.match(line):
                version = match.group(1)
            elif match := _YARN_INTEGRITY.match(line):
                integrity = match.group(1)
    flush()
    return found


# pnpm v5 "/next/15.1.0:", v6-8 "/next@15.1.0(react@19.0.0):", v9 "next@15.1.0:" (quoted when scoped).
_PNPM_KEY = re.compile(
    r"""^ {2}['"]?/?((?:@[^/@\s'"]+/)?[^/@\s'"(]+)[@/](\d+\.\d+\.\d+[^:('"\s_]*)"""
)
_PNPM_INTEGRITY = re.compile(r"integrity:\s*([\w+/=-]+)")


def parse_pnpm_lock(text: str, file: str) -> list[Package]:
    found: dict[tuple[str, str], Package] = {}
    section, entry = "", None  # entry: [name, version, line, integrity, dev]

    def flush():
        if entry:
            key = (entry[0], entry[1])
            if key not in found:
                found[key] = Package(
                    "npm", entry[0], entry[1], file, entry[2], entry[4], hashes=_sri(entry[3])
                )

    for number, line in enumerate(text.splitlines(), 1):
        if line and not line[0].isspace():
            flush()
            section, entry = line.split(":", 1)[0].strip(), None
            continue
        if section not in ("packages", "snapshots"):
            continue
        if line.startswith("  ") and not line.startswith("   "):
            flush()
            match = _PNPM_KEY.match(line)
            entry = [match.group(1), match.group(2), number, "", False] if match else None
        elif entry and line.startswith("    "):
            if match := _PNPM_INTEGRITY.search(line):
                entry[3] = match.group(1)
            if re.match(r"^\s+dev:\s*true\s*$", line):
                entry[4] = True
    flush()
    return list(found.values())


_BUN_ENTRY = re.compile(r'^\s*"[^"]+":\s*\[\s*"((?:@[^"/@]+/)?[^"@/]+)@([^"]+)"')
_BUN_INTEGRITY = re.compile(r'"(sha(?:1|256|384|512)-[A-Za-z0-9+/=]+)"')


def parse_bun_lock(text: str, file: str) -> list[Package]:
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        match = _BUN_ENTRY.match(line)
        if match and re.match(r"^\d", match.group(2)):
            integrity = _BUN_INTEGRITY.search(line)
            found.append(
                Package(
                    "npm",
                    match.group(1),
                    match.group(2),
                    file,
                    number,
                    hashes=_sri(integrity.group(1)) if integrity else (),
                )
            )
    return found


_NPM_FIELDS = (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True))


def parse_package_json(text: str, file: str) -> list[Package]:
    data = json.loads(text)
    if not isinstance(data, dict):
        return []
    lines = _Lines(text)
    found = []
    for field_name, development in _NPM_FIELDS:
        section = data.get(field_name)
        if not isinstance(section, dict):
            continue
        lines.find(json.dumps(field_name))
        for name, spec in section.items():
            if not isinstance(spec, str) or spec.startswith(("workspace:", "file:", "link:")):
                continue
            line = lines.find(json.dumps(name, ensure_ascii=False))
            if spec.startswith("npm:"):  # an alias: "my-next": "npm:next@15.1.0"
                name, spec = _npm_name(spec[4:]), spec[4:][len(_npm_name(spec[4:])) + 1 :]
            version = _exact_semver(spec)
            found.append(
                Package(
                    "npm",
                    name,
                    version,
                    file,
                    line,
                    development=development,
                    direct=True,
                    spec="" if version else _safe_spec(spec),
                )
            )
    return found


# ─── Python ─────────────────────────────────────────────────────────────────

_PEP508 = re.compile(
    r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*([^;]*)"
)
_PIN = re.compile(r"^===?\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)$")


def _pep508(requirement: str) -> tuple[str, str, str] | None:
    """(name, version, declared range) of one PEP 508 requirement; version only for an exact pin."""
    match = _PEP508.match(requirement)
    if not match:
        return None
    spec = match.group(2).strip().strip("()").strip()
    if spec.startswith("@"):
        return match.group(1), "", "<reference>"
    pin = _PIN.match(spec)
    return (match.group(1), pin.group(1), "") if pin else (match.group(1), "", _safe_spec(spec))


_DEV_NAME = re.compile(
    r"(?:^|[-_.])(?:dev|develop|development|test|tests|testing|lint|docs)(?:[-_.]|$)"
)


def _dev_requirements(file: str) -> bool:
    stem = basename(file).rsplit(".", 1)[0]
    parent = basename(dirname(file))
    return bool(_DEV_NAME.search(stem.lower())) or (
        parent == "requirements" and bool(_DEV_NAME.search("-" + stem.lower()))
    )


def parse_requirements(text: str, file: str) -> list[Package]:
    found: list[Package] = []
    development = _dev_requirements(file)
    logical, start = "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not logical:
            start = number
        if raw.rstrip().endswith("\\"):
            logical += raw.rstrip()[:-1] + " "
            continue
        entry, logical = (logical + raw), ""
        entry = re.split(r"(?:^|\s)#", entry, maxsplit=1)[0].strip()
        if not entry or entry.startswith(("-", "git+", "http:", "https:", "file:", ".", "/")):
            continue
        hashes = tuple(
            ("SHA-256", digest.lower())
            for digest in re.findall(r"--hash=sha256:([0-9a-fA-F]{64})", entry)
        )[:1]
        parsed = _pep508(re.split(r"\s--?[a-z]", entry, maxsplit=1)[0])
        if parsed:
            name, version, spec = parsed
            found.append(
                Package(
                    "pypi",
                    name,
                    version,
                    file,
                    start,
                    development=development,
                    direct=True,
                    spec=spec,
                    hashes=hashes if version else (),
                )
            )
    return found


def _toml_packages(text: str) -> list[dict]:
    packages = tomllib.loads(text).get("package")
    return (
        [item for item in packages if isinstance(item, dict)] if isinstance(packages, list) else []
    )


def parse_poetry_lock(text: str, file: str) -> list[Package]:
    lines = _Lines(text)
    found = []
    for item in _toml_packages(text):
        name, version = str(item.get("name") or ""), str(item.get("version") or "")
        source = item.get("source") if isinstance(item.get("source"), dict) else {}
        line = lines.find(f'name = "{name}"')
        if not name or not version or source.get("type") in ("directory", "file"):
            continue
        groups = item.get("groups") if isinstance(item.get("groups"), list) else None
        development = item.get("category") == "dev" or (groups is not None and "main" not in groups)
        found.append(Package("pypi", name, version, file, line, development=development))
    return found


def parse_uv_lock(text: str, file: str) -> list[Package]:
    lines = _Lines(text)
    found = []
    for item in _toml_packages(text):
        name, version = str(item.get("name") or ""), str(item.get("version") or "")
        source = item.get("source") if isinstance(item.get("source"), dict) else {}
        line = lines.find(f'name = "{name}"')
        if not name or not version or set(source) & {"editable", "virtual", "directory", "path"}:
            continue
        found.append(Package("pypi", name, version, file, line))
    return found


def parse_pdm_lock(text: str, file: str) -> list[Package]:
    lines = _Lines(text)
    found = []
    for item in _toml_packages(text):
        name, version = str(item.get("name") or ""), str(item.get("version") or "")
        line = lines.find(f'name = "{name}"')
        if not name or not version:
            continue
        groups = item.get("groups") if isinstance(item.get("groups"), list) else None
        development = groups is not None and "default" not in groups
        found.append(Package("pypi", name, version, file, line, development=development))
    return found


def parse_pipfile_lock(text: str, file: str) -> list[Package]:
    data = json.loads(text)
    lines = _Lines(text)
    found = []
    for section, development in (("default", False), ("develop", True)):
        entries = data.get(section) if isinstance(data, dict) else None
        if not isinstance(entries, dict):
            continue
        lines.find(json.dumps(section) + ":")
        for name, meta in entries.items():
            line = lines.find(json.dumps(name, ensure_ascii=False) + ":")
            version = str(meta.get("version") or "") if isinstance(meta, dict) else ""
            if version.startswith("=="):
                found.append(
                    Package("pypi", name, version[2:], file, line, development=development)
                )
    return found


def _poetry_spec(value) -> tuple[str, str]:
    """(version, declared range) of a Poetry constraint: a bare version is an exact pin in Poetry."""
    if isinstance(value, dict):
        if "version" not in value:
            return "", "<reference>"
        value = value["version"]
    spec = str(value).strip()
    pin = _PIN.match(spec) or re.match(r"^(\d[A-Za-z0-9.+!_-]*)$", spec)
    return (pin.group(1), "") if pin else ("", _safe_spec(spec))


def parse_pyproject(text: str, file: str) -> list[Package]:
    data = tomllib.loads(text)
    found: list[Package] = []

    def add_requirement(requirement, development):
        parsed = _pep508(requirement) if isinstance(requirement, str) else None
        if parsed:
            name, version, spec = parsed
            found.append(
                Package(
                    "pypi", name, version, file, _line_of_name(text, name), development, True, spec
                )
            )

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    for requirement in project.get("dependencies") or []:
        add_requirement(requirement, False)
    for group in (project.get("optional-dependencies") or {}).values():
        for requirement in group if isinstance(group, list) else []:
            add_requirement(requirement, False)
    for group in (data.get("dependency-groups") or {}).values():  # PEP 735
        for requirement in group if isinstance(group, list) else []:
            add_requirement(requirement, True)

    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [(poetry.get("dependencies"), False), (poetry.get("dev-dependencies"), True)]
    for group_name, group in (poetry.get("group") or {}).items():
        if isinstance(group, dict):
            tables.append((group.get("dependencies"), group_name != "main"))
    for table, development in tables:
        for name, value in (table or {}).items() if isinstance(table, dict) else ():
            if name.lower() == "python":
                continue
            version, spec = _poetry_spec(value)
            found.append(
                Package(
                    "pypi", name, version, file, _line_of_name(text, name), development, True, spec
                )
            )
    return found


# ─── Go, Rust ───────────────────────────────────────────────────────────────

_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([^\s()]+)\s+(v[^\s]+)(.*)$")


def parse_go_mod(text: str, file: str) -> list[Package]:
    found, in_block = [], False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped.startswith(")"):
            in_block = False
            continue
        if in_block or stripped.startswith("require "):
            match = _GO_REQUIRE.match(stripped)
            if match:
                found.append(
                    Package(
                        "golang",
                        match.group(1),
                        match.group(2),
                        file,
                        number,
                        direct="// indirect" not in match.group(3),
                    )
                )
    return found


def parse_cargo_lock(text: str, file: str) -> list[Package]:
    lines = _Lines(text)
    found = []
    for item in _toml_packages(text):
        name, version = str(item.get("name") or ""), str(item.get("version") or "")
        line = lines.find(f'name = "{name}"')
        if name and version and item.get("source"):  # no source: a workspace member or local path
            found.append(
                Package(
                    "cargo",
                    name,
                    version,
                    file,
                    line,
                    hashes=_hex_hash("SHA-256", item.get("checksum"), 64),
                )
            )
    return found


def parse_cargo_toml(text: str, file: str) -> list[Package]:
    data = tomllib.loads(text)
    tables = [
        (data.get("dependencies"), False),
        (data.get("build-dependencies"), False),
        (data.get("dev-dependencies"), True),
        ((data.get("workspace") or {}).get("dependencies"), False),
    ]
    for target in (data.get("target") or {}).values():
        if isinstance(target, dict):
            tables += [(target.get("dependencies"), False), (target.get("dev-dependencies"), True)]
    found = []
    for table, development in tables:
        for name, value in table.items() if isinstance(table, dict) else ():
            if isinstance(value, dict):
                if "version" not in value:
                    continue  # a path or git dependency
                name, value = str(value.get("package") or name), value["version"]
            spec = str(value)
            version = spec[1:].strip() if spec.startswith("=") else ""
            found.append(
                Package(
                    "cargo",
                    name,
                    version,
                    file,
                    _line_of_name(text, name),
                    development,
                    True,
                    "" if version else _safe_spec(spec),
                )
            )
    return found


# ─── Java (Maven, Gradle) ───────────────────────────────────────────────────


def _blank(match: re.Match) -> str:
    """The matched text replaced by its newlines, so the lines after it keep their numbers."""
    return "\n" * match.group(0).count("\n")


def _xml_tag(block: str, name: str) -> str:
    match = re.search(rf"<{name}>\s*([^<]*?)\s*</{name}>", block)
    return match.group(1) if match else ""


def parse_pom(text: str, file: str) -> list[Package]:
    clean = re.sub(r"<!--.*?-->", _blank, text, flags=re.S)
    props: dict[str, str] = {}
    for section in re.findall(r"<properties>(.*?)</properties>", clean, re.S):
        props.update((k, v.strip()) for k, v in re.findall(r"<([\w.-]+)>([^<]*)</\1>", section))
    head = re.sub(
        r"<(parent|dependencies|dependencyManagement|build|profiles)>.*?</\1>",
        "",
        clean,
        flags=re.S,
    )
    for key in ("version", "groupId"):
        if _xml_tag(head, key):
            props.setdefault(f"project.{key}", _xml_tag(head, key))
    body = re.sub(r"<(dependencyManagement|build|reporting)>.*?</\1>", _blank, clean, flags=re.S)

    def resolve(value: str) -> str:
        for _ in range(4):
            found = re.fullmatch(r"\$\{([\w.-]+)\}", value.strip())
            if not found or found.group(1) not in props:
                break
            value = props[found.group(1)]
        return value.strip()

    found = []
    for match in re.finditer(r"<dependency>(.*?)</dependency>", body, re.S):
        block = match.group(1)
        group, artifact = _xml_tag(block, "groupId"), _xml_tag(block, "artifactId")
        if not group or not artifact or "${" in group + artifact:
            continue
        raw = resolve(_xml_tag(block, "version"))
        exact = bool(raw) and "${" not in raw and not any(ch in raw for ch in "[](),")
        found.append(
            Package(
                "maven",
                f"{group}:{artifact}",
                raw if exact else "",
                file,
                body.count("\n", 0, match.start()) + 1,
                development=_xml_tag(block, "scope") == "test",
                direct=True,
                spec="" if exact else (_safe_spec(raw) if raw else "<managed>"),
            )
        )
    return found


_GRADLE_COORD = re.compile(
    r"""(?m)^\s*(\w+)\s*\(?\s*(?:(?:enforced)?[Pp]latform\s*\(\s*)?["']([\w.-]+):([\w.-]+)(?::([^"'@:\s]+))?(?:@\w+)?["']"""
)
_GRADLE_MAP = re.compile(
    r"""(?m)^\s*(\w+)\s*\(?\s*group\s*[:=]\s*["']([\w.-]+)["']\s*,\s*name\s*[:=]\s*["']([\w.-]+)["']\s*,\s*version\s*[:=]\s*["']([^"']+)["']"""
)
_GRADLE_VAR = re.compile(
    r"""(?:^|[\s{;])(?:def\s+|val\s+|var\s+|set\(\s*["'])?([A-Za-z_][\w.]*)["']?\s*[=,]\s*["']([\w.+-]+)["']""",
    re.M,
)
_GRADLE_CONFIGURATIONS = re.compile(
    r"^(?:implementation|api|compile|compileOnly|runtimeOnly|runtime|annotationProcessor|kapt|ksp|classpath"
    r"|testImplementation|testCompile|testCompileOnly|testRuntimeOnly|testRuntime|androidTestImplementation"
    r"|debugImplementation|releaseImplementation|developmentOnly|testFixturesImplementation)$"
)


def parse_gradle(text: str, file: str) -> list[Package]:
    clean = re.sub(r"/\*.*?\*/", _blank, text, flags=re.S)
    clean = re.sub(r"(?m)//.*$", "", clean)
    variables: dict[str, str] = {}
    for name, value in _GRADLE_VAR.findall(clean):
        variables[name] = value
        variables.setdefault(name.rsplit(".", 1)[-1], value)
    found = []
    for pattern in (_GRADLE_COORD, _GRADLE_MAP):
        for match in pattern.finditer(clean):
            configuration, group, artifact, version = match.groups()
            if not _GRADLE_CONFIGURATIONS.match(configuration):
                continue
            version = version or ""
            if version.startswith("$"):
                version = variables.get(version.lstrip("$").strip("{}"), "")
            exact = bool(version) and not any(ch in version for ch in "[](),+$")
            found.append(
                Package(
                    "maven",
                    f"{group}:{artifact}",
                    version if exact else "",
                    file,
                    clean.count("\n", 0, match.start()) + 1,
                    development=configuration.startswith(("test", "androidTest", "classpath")),
                    direct=True,
                    spec="" if exact else (_safe_spec(version) if version else "<managed>"),
                )
            )
    return found


def parse_gradle_lock(text: str, file: str) -> list[Package]:
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(r"^([\w.-]+):([\w.-]+):([^=\s]+)=(.*)$", line.strip())
        if match:
            configurations = [c for c in match.group(4).split(",") if c]
            development = bool(configurations) and all(
                c.startswith(("test", "androidTest")) for c in configurations
            )
            found.append(
                Package(
                    "maven",
                    f"{match.group(1)}:{match.group(2)}",
                    match.group(3),
                    file,
                    number,
                    development=development,
                )
            )
    return found


# ─── Ruby, PHP, .NET, Swift, Dart ───────────────────────────────────────────


def parse_gemfile_lock(text: str, file: str) -> list[Package]:
    lines = text.splitlines()
    direct: set[str] = set()
    section = ""
    for line in lines:
        if line and not line[0].isspace():
            section = line.strip()
        elif section == "DEPENDENCIES" and (match := re.match(r"^  ([A-Za-z0-9_.-]+)", line)):
            direct.add(match.group(1))
    found, section = [], ""
    for number, line in enumerate(lines, 1):
        if line and not line[0].isspace():
            section = line.strip()
            continue
        if section in ("GEM", "GIT") and (
            match := re.match(r"^ {4}([A-Za-z0-9_.-]+) \(([^)\s]+)\)$", line)
        ):
            found.append(
                Package(
                    "gem",
                    match.group(1),
                    match.group(2),
                    file,
                    number,
                    direct=match.group(1) in direct if direct else None,
                )
            )
    return found


def parse_gemfile(text: str, file: str) -> list[Package]:
    found, groups = [], []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.split("#", 1)[0].strip()
        if re.match(r"^group\b.*\bdo\b", stripped):
            groups.append(bool(re.search(r":(?:development|test)\b", stripped)))
            continue
        if stripped == "end" and groups:
            groups.pop()
            continue
        match = re.match(r"""^gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?""", stripped)
        if match:
            spec = (match.group(2) or "").strip()
            pin = re.match(r"^=?\s*(\d[\w.]*)$", spec)
            development = any(groups) or bool(
                re.search(r"group:\s*\[?\s*:(?:development|test)", stripped)
            )
            found.append(
                Package(
                    "gem",
                    match.group(1),
                    pin.group(1) if pin else "",
                    file,
                    number,
                    development=development,
                    direct=True,
                    spec="" if pin else _safe_spec(spec),
                )
            )
    return found


def parse_composer_lock(text: str, file: str) -> list[Package]:
    data = json.loads(text)
    lines = _Lines(text)
    found = []
    for section, development in (("packages", False), ("packages-dev", True)):
        for item in data.get(section) or [] if isinstance(data, dict) else []:
            if not isinstance(item, dict) or not item.get("name") or not item.get("version"):
                continue
            name = str(item["name"])
            dist = item.get("dist") if isinstance(item.get("dist"), dict) else {}
            found.append(
                Package(
                    "composer",
                    name,
                    str(item["version"]),
                    file,
                    lines.find(json.dumps(name)),
                    development=development,
                    hashes=_hex_hash("SHA-1", dist.get("shasum"), 40),
                    licenses=_licenses(item.get("license")),
                )
            )
    return found


_COMPOSER_PLATFORM = re.compile(
    r"^(?:php|hhvm|composer(?:-plugin|-runtime)?-api|ext-.+|lib-.+)$", re.I
)


def parse_composer_json(text: str, file: str) -> list[Package]:
    data = json.loads(text)
    lines = _Lines(text)
    found = []
    for section, development in (("require", False), ("require-dev", True)):
        entries = data.get(section) if isinstance(data, dict) else None
        if not isinstance(entries, dict):
            continue
        lines.find(json.dumps(section))
        for name, spec in entries.items():
            line = lines.find(json.dumps(name))
            if _COMPOSER_PLATFORM.match(name) or "/" not in name:
                continue
            version = _exact_semver(str(spec))
            found.append(
                Package(
                    "composer",
                    name,
                    version,
                    file,
                    line,
                    development=development,
                    direct=True,
                    spec="" if version else _safe_spec(str(spec)),
                )
            )
    return found


def parse_nuget_lock(text: str, file: str) -> list[Package]:
    data = json.loads(text)
    lines = _Lines(text)
    found = []
    frameworks = data.get("dependencies") if isinstance(data, dict) else None
    for framework in (frameworks or {}).values() if isinstance(frameworks, dict) else ():
        for name, meta in framework.items() if isinstance(framework, dict) else ():
            line = lines.find(json.dumps(name, ensure_ascii=False) + ":")
            if (
                not isinstance(meta, dict)
                or meta.get("type") == "Project"
                or not meta.get("resolved")
            ):
                continue
            found.append(
                Package(
                    "nuget",
                    name,
                    str(meta["resolved"]),
                    file,
                    line,
                    direct=meta.get("type") == "Direct",
                    hashes=_b64_hash("SHA-512", meta.get("contentHash")),
                )
            )
    return found


def _xml_attribute(attributes: str, name: str) -> str:
    match = re.search(rf'\b{name}\s*=\s*"([^"]*)"', attributes, re.I)
    return match.group(1).strip() if match else ""


def parse_msbuild_project(text: str, file: str) -> list[Package]:
    """PackageReference items of a .csproj, .fsproj or .vbproj, and the entries of packages.config."""
    clean = re.sub(r"<!--.*?-->", _blank, text, flags=re.S)
    found = []
    pattern = r"<(PackageReference|package)\b([^>]*?)(/>|>(.*?)</\1>)"
    for match in re.finditer(pattern, clean, re.S):
        attributes = match.group(2)
        name = _xml_attribute(attributes, "Include") or _xml_attribute(attributes, "id")
        if not name:
            continue
        version = _xml_attribute(attributes, "Version") or _xml_tag(match.group(4) or "", "Version")
        exact = bool(version) and not any(ch in version for ch in "[](),*$")
        found.append(
            Package(
                "nuget",
                name,
                version if exact else "",
                file,
                clean.count("\n", 0, match.start()) + 1,
                development=_xml_attribute(attributes, "developmentDependency").lower() == "true",
                direct=True,
                spec="" if exact else (_safe_spec(version) if version else "<managed>"),
            )
        )
    return found


def _repository_path(location: str) -> str:
    """host/owner/repo of a repository URL, without credentials, query or .git; "" when it is none."""
    if location.startswith("git@") and ":" in location:  # git@github.com:apple/swift-nio.git
        host, _, path = location[4:].partition(":")
    else:
        parts = urlsplit(location)
        host, path = parts.hostname or "", parts.path
    path = path.strip("/").removesuffix(".git")
    return f"{host}/{path}" if host and path.count("/") >= 1 else ""


def parse_package_resolved(text: str, file: str) -> list[Package]:
    data = json.loads(text)
    pins = data.get("pins") or (data.get("object") or {}).get("pins") or []
    lines = _Lines(text)
    found = []
    for pin in pins if isinstance(pins, list) else []:
        if not isinstance(pin, dict):
            continue
        location = str(pin.get("location") or pin.get("repositoryURL") or "")
        identity = str(pin.get("identity") or pin.get("package") or "")
        name = _repository_path(location) or identity
        state = pin.get("state") if isinstance(pin.get("state"), dict) else {}
        line = lines.find(json.dumps(identity)) if identity else 1
        if name:
            version = str(state.get("version") or "")
            found.append(
                Package("swift", name, version, file, line, spec="" if version else "<revision>")
            )
    return found


def parse_pubspec_lock(text: str, file: str) -> list[Package]:
    found, section, entry = [], "", None

    def flush():
        if entry and entry["version"] and entry["source"] not in ("path", "sdk"):
            found.append(
                Package(
                    "pub",
                    entry["name"],
                    entry["version"],
                    file,
                    entry["line"],
                    development=entry["dependency"] == "direct dev",
                    direct=entry["dependency"].startswith("direct"),
                    hashes=_hex_hash("SHA-256", entry["sha256"], 64),
                )
            )

    for number, line in enumerate(text.splitlines(), 1):
        if line and not line[0].isspace():
            flush()
            section, entry = line.split(":", 1)[0].strip(), None
            continue
        if section != "packages":
            continue
        if match := re.match(r"^  ([\w-]+):\s*$", line):
            flush()
            entry = {"name": match.group(1), "line": number, "version": "", "source": ""}
            entry.update(dependency="", sha256="")
        elif entry and (
            match := re.match(r'^ {4,6}(version|source|dependency|sha256):\s*"?([^"]*)"?\s*$', line)
        ):
            entry[match.group(1)] = match.group(2).strip()
    flush()
    return found


# ─── the format table ───────────────────────────────────────────────────────


@dataclass(frozen=True)
class Format:
    name: str
    ecosystem: str
    lock: bool
    parse: Callable[[str, str], list[Package]]


_BY_NAME: dict[str, Format] = {
    format_.name: format_
    for format_ in (
        Format("package-lock.json", "npm", True, parse_npm_lock),
        Format("npm-shrinkwrap.json", "npm", True, parse_npm_lock),
        Format("yarn.lock", "npm", True, parse_yarn_lock),
        Format("pnpm-lock.yaml", "npm", True, parse_pnpm_lock),
        Format("bun.lock", "npm", True, parse_bun_lock),
        Format("package.json", "npm", False, parse_package_json),
        Format("poetry.lock", "pypi", True, parse_poetry_lock),
        Format("uv.lock", "pypi", True, parse_uv_lock),
        Format("pdm.lock", "pypi", True, parse_pdm_lock),
        Format("Pipfile.lock", "pypi", True, parse_pipfile_lock),
        Format("pyproject.toml", "pypi", False, parse_pyproject),
        Format("go.mod", "golang", True, parse_go_mod),
        Format("Cargo.lock", "cargo", True, parse_cargo_lock),
        Format("Cargo.toml", "cargo", False, parse_cargo_toml),
        Format("pom.xml", "maven", False, parse_pom),
        Format("build.gradle", "maven", False, parse_gradle),
        Format("build.gradle.kts", "maven", False, parse_gradle),
        Format("gradle.lockfile", "maven", True, parse_gradle_lock),
        Format("Gemfile.lock", "gem", True, parse_gemfile_lock),
        Format("Gemfile", "gem", False, parse_gemfile),
        Format("composer.lock", "composer", True, parse_composer_lock),
        Format("composer.json", "composer", False, parse_composer_json),
        Format("packages.lock.json", "nuget", True, parse_nuget_lock),
        Format("packages.config", "nuget", False, parse_msbuild_project),
        Format("Package.resolved", "swift", True, parse_package_resolved),
        Format("pubspec.lock", "pub", True, parse_pubspec_lock),
    )
}
_REQUIREMENTS = Format("requirements.txt", "pypi", True, parse_requirements)
_MSBUILD = Format("*.csproj", "nuget", False, parse_msbuild_project)
FORMAT_NAMES = (*_BY_NAME, "requirements*.txt", "*.csproj / *.fsproj / *.vbproj")


def format_for(path: str) -> Format | None:
    name = basename(path)
    if name in _BY_NAME:
        return _BY_NAME[name]
    if re.fullmatch(r"(?:[\w.-]*[-_.])?requirements(?:[-_.][\w.-]*)?\.txt", name, re.I) or (
        basename(dirname(path)) == "requirements" and name.endswith(".txt")
    ):
        return _REQUIREMENTS
    if name.endswith((".csproj", ".fsproj", ".vbproj")):
        return _MSBUILD
    return None


# ─── collection and merging ─────────────────────────────────────────────────

_PURL_TYPES = {
    "npm": "npm",
    "pypi": "pypi",
    "golang": "golang",
    "cargo": "cargo",
    "maven": "maven",
    "gem": "gem",
    "composer": "composer",
    "nuget": "nuget",
    "swift": "swift",
    "pub": "pub",
}


def _q(segment: str) -> str:
    return quote(segment, safe=".-_~")


def normalized_name(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return pep503(name)
    if ecosystem in ("nuget", "composer", "pub"):
        return name.lower()
    return name


def purl(ecosystem: str, name: str, version: str) -> str:
    if ecosystem == "maven":
        group, _, artifact = name.partition(":")
        path = f"{_q(group)}/{_q(artifact)}"
    elif ecosystem in ("golang", "swift", "composer") or (
        ecosystem == "npm" and name.startswith("@")
    ):
        path = "/".join(_q(part) for part in name.split("/"))
    else:
        path = _q(pep503(name) if ecosystem == "pypi" else name)
    return f"pkg:{_PURL_TYPES[ecosystem]}/{path}" + (f"@{_q(version)}" if version else "")


@dataclass
class Component:
    """One package as the BOM lists it: every file and line it was found at, merged."""

    ecosystem: str
    name: str
    version: str
    development: bool
    direct: bool | None
    specs: list[str] = field(default_factory=list)
    hashes: list[tuple[str, str]] = field(default_factory=list)
    licenses: list[str] = field(default_factory=list)
    occurrences: list[tuple[str, int]] = field(default_factory=list)

    @property
    def purl(self) -> str:
        return purl(self.ecosystem, self.name, self.version)

    @property
    def key(self) -> tuple[str, str, str]:
        return self.ecosystem, normalized_name(self.ecosystem, self.name), self.version


def _add_unique(target: list, values) -> None:
    for value in values:
        if value not in target:
            target.append(value)


def merge(packages: list[Package]) -> list[Component]:
    merged: dict[tuple[str, str, str], Component] = {}
    for package in packages:
        key = (package.ecosystem, normalized_name(package.ecosystem, package.name), package.version)
        component = merged.get(key)
        if component is None:
            component = merged[key] = Component(
                package.ecosystem,
                package.name,
                package.version,
                package.development,
                package.direct,
            )
        else:
            component.development = component.development and package.development
            if package.direct is not None:
                component.direct = bool(component.direct) or package.direct
        _add_unique(component.specs, [package.spec] if package.spec else [])
        _add_unique(component.hashes, package.hashes)
        _add_unique(component.licenses, package.licenses)
        _add_unique(component.occurrences, [(package.file, package.line)])
    resolved = {
        (c.ecosystem, normalized_name(c.ecosystem, c.name)): c for c in merged.values() if c.version
    }
    kept = []
    for component in merged.values():
        twin = resolved.get(component.key[:2]) if not component.version else None
        if twin is not None:  # a declared range for a package a lockfile resolved
            _add_unique(twin.occurrences, component.occurrences)
            twin.development = twin.development and component.development
            continue
        kept.append(component)
    return sorted(
        kept, key=lambda c: (c.ecosystem, normalized_name(c.ecosystem, c.name), c.version)
    )


@dataclass
class SourceFile:
    """One lockfile or manifest the collector found, and what came of reading it."""

    file: str
    format: str
    ecosystem: str
    lock: bool
    packages: int = 0
    status: str = "read"  # read | skipped | error
    detail: str = ""


def collect(root: Path, files: list[str]) -> tuple[list[Component], list[SourceFile]]:
    candidates = [(file, fmt) for file in files if (fmt := format_for(file)) is not None]
    locked = {(fmt.ecosystem, dirname(file)) for file, fmt in candidates if fmt.lock}
    packages: list[Package] = []
    sources: list[SourceFile] = []
    for file, fmt in candidates:
        source = SourceFile(file, fmt.name, fmt.ecosystem, fmt.lock)
        sources.append(source)
        if not fmt.lock and (fmt.ecosystem, dirname(file)) in locked:
            source.status, source.detail = (
                "skipped",
                "a lockfile in the same directory lists resolved versions",
            )
            continue
        text = read_text(root, file)
        if text is None:
            source.status, source.detail = "error", "unreadable or larger than the size limit"
            continue
        try:
            found = fmt.parse(text, file)
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as exc:
            source.status, source.detail = "error", f"could not be parsed ({type(exc).__name__})"
            continue
        source.packages = len(found)
        packages.extend(found)
    return merge(packages), sources

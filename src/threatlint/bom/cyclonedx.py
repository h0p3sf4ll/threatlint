"""CycloneDX 1.6 JSON documents: the SBOM and the AIBOM (CycloneDX's ML-BOM component types).

Every component keeps the files and lines it was found at as evidence occurrences. Services, which have no
evidence field in CycloneDX, carry them as threatlint:occurrence properties.
"""

from __future__ import annotations

import datetime
import re
import uuid

from .ai import FRAMEWORK, AiAsset, AiInventory, test_only
from .meta import TOOL_NAME, TOOL_VERSION, Subject, iso
from .packages import Component, SourceFile

SPEC_VERSION = "1.6"
SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"
ROOT_REF = "root"
MAX_OCCURRENCES = 50
_SPDX_EXPRESSION = re.compile(
    r"^\(?[A-Za-z0-9.+-]+\)?(?:\s+(?:AND|OR|WITH)\s+\(?[A-Za-z0-9.+-]+\)?)*$"
)


def _property(name: str, value) -> dict:
    return {"name": name, "value": str(value)}


def _occurrences(occurrences: list[tuple[str, int]]) -> tuple[list[dict], list[dict]]:
    """(evidence occurrences, properties): at most MAX_OCCURRENCES, with a count of the rest."""
    shown = [{"location": file, "line": line} for file, line in occurrences[:MAX_OCCURRENCES]]
    hidden = len(occurrences) - len(shown)
    return shown, [_property("threatlint:occurrences-omitted", hidden)] if hidden > 0 else []


def _licenses(licenses: list[str]) -> list[dict]:
    if len(licenses) == 1 and _SPDX_EXPRESSION.match(licenses[0]):
        return [{"expression": licenses[0]}]
    return [{"license": {"name": name}} for name in licenses]


def _hashes(hashes) -> list[dict]:
    return [{"alg": algorithm, "content": content} for algorithm, content in hashes]


def _metadata(subject: Subject, moment: datetime.datetime, kind: str, extra: list[dict]) -> dict:
    root = {"type": "application", "bom-ref": ROOT_REF, "name": subject.name}
    if subject.version:
        root["version"] = subject.version
    properties = [_property("threatlint:bom-kind", kind)]
    if subject.branch:
        properties.append(_property("threatlint:git-branch", subject.branch))
    if subject.commit:
        properties.append(_property("threatlint:git-commit", subject.commit))
    return {
        "timestamp": iso(moment),
        "lifecycles": [{"phase": "pre-build"}],
        "tools": {
            "components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]
        },
        "component": root,
        "properties": properties + extra,
    }


def _envelope(metadata: dict) -> dict:
    return {
        "$schema": SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
    }


class _Refs:
    """Unique bom-ref values: a repeated reference gets a numbered suffix."""

    def __init__(self):
        self.seen: set[str] = {ROOT_REF}

    def __call__(self, wanted: str) -> str:
        ref, number = wanted, 2
        while ref in self.seen:
            ref, number = f"{wanted}#{number}", number + 1
        self.seen.add(ref)
        return ref


def _package_component(component: Component, refs: _Refs, kind: str = "library") -> dict:
    data: dict = {"type": kind, "bom-ref": refs(component.purl)}
    if component.ecosystem == "maven":
        group, _, artifact = component.name.partition(":")
        data["group"], data["name"] = group, artifact
    else:
        data["name"] = component.name
    if component.version:
        data["version"] = component.version
    if component.development:
        data["scope"] = "excluded"
    data["purl"] = component.purl
    if component.hashes:
        data["hashes"] = _hashes(component.hashes)
    if component.licenses:
        data["licenses"] = _licenses(component.licenses)
    shown, omitted = _occurrences(component.occurrences)
    data["evidence"] = {"occurrences": shown}
    properties = [_property("threatlint:ecosystem", component.ecosystem)]
    if component.direct is not None:
        properties.append(_property("threatlint:direct", str(component.direct).lower()))
    properties += [_property("threatlint:declared-range", spec) for spec in component.specs]
    data["properties"] = properties + omitted
    return data


def _coverage(sources: list[SourceFile], truncated: bool) -> list[dict]:
    properties = [
        _property(
            "threatlint:source-file",
            f"{s.file} ({s.format}): {s.status}, {s.packages} packages"
            + (f"; {s.detail}" if s.detail else ""),
        )
        for s in sources
    ]
    properties.append(_property("threatlint:dependency-graph", "not recorded"))
    if truncated:
        properties.append(_property("threatlint:walk-truncated", "true"))
    return properties


def sbom(
    subject: Subject,
    components: list[Component],
    sources: list[SourceFile],
    moment: datetime.datetime,
    *,
    truncated: bool = False,
) -> dict:
    document = _envelope(_metadata(subject, moment, "sbom", _coverage(sources, truncated)))
    refs = _Refs()
    document["components"] = [_package_component(component, refs) for component in components]
    return document


# ─── AIBOM ──────────────────────────────────────────────────────────────────


def _huggingface_purl(identifier: str) -> str:
    return "pkg:huggingface/" + "/".join(part for part in identifier.split("/") if part)


def _asset_component(asset: AiAsset, refs: _Refs) -> dict:
    if asset.kind == "model":
        data: dict = {"type": "machine-learning-model"}
        data["bom-ref"] = refs(f"model:{asset.source}:{asset.name}")
        data["name"] = asset.name
        if asset.source == "huggingface":
            data["purl"] = _huggingface_purl(asset.name)
            data["externalReferences"] = [
                {"type": "distribution", "url": f"https://huggingface.co/{asset.name}"}
            ]
    elif asset.kind == "dataset":
        data = {"type": "data", "bom-ref": refs(f"dataset:{asset.name}"), "name": asset.name}
        data["data"] = [{"type": "dataset", "name": asset.name}]
        data["externalReferences"] = [
            {"type": "distribution", "url": f"https://huggingface.co/datasets/{asset.name}"}
        ]
    else:  # agent-instructions
        data = {
            "type": "data",
            "bom-ref": refs(f"agent-instructions:{asset.name}"),
            "name": asset.name,
        }
        data["data"] = [{"type": "configuration", "name": asset.name}]
    if asset.provider:
        data["supplier"] = {"name": asset.provider}
    if asset.hashes:
        data["hashes"] = _hashes(asset.hashes)
    shown, omitted = _occurrences(asset.occurrences)
    data["evidence"] = {"occurrences": shown}
    properties = [_property("threatlint:ai-kind", asset.kind)]
    if asset.source:
        properties.append(
            _property(
                "threatlint:model-source" if asset.kind == "model" else "threatlint:ai-source",
                asset.source,
            )
        )
    properties += [_property(name, value) for name, value in sorted(asset.properties.items())]
    if asset.kind != "agent-instructions" and test_only(asset.occurrences):
        properties.append(_property("threatlint:test-only", "true"))
    data["properties"] = properties + omitted
    return data


def _local(endpoint: str) -> bool:
    return bool(re.match(r"^https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::|/|$)", endpoint))


def _service(asset: AiAsset, refs: _Refs) -> dict:
    prefix = "mcp" if asset.kind == "mcp-server" else "service"
    data: dict = {"bom-ref": refs(f"{prefix}:{asset.identity or asset.name}")}
    if asset.provider:
        data["provider"] = {"name": asset.provider}
    if asset.kind == "mcp-server":
        data["group"] = "mcp"
    data["name"] = asset.name
    if asset.endpoints:
        data["endpoints"] = list(asset.endpoints)
        data["x-trust-boundary"] = not all(_local(endpoint) for endpoint in asset.endpoints)
    properties = [_property("threatlint:ai-kind", asset.kind)]
    properties += [_property(name, value) for name, value in sorted(asset.properties.items())]
    if test_only(asset.occurrences):
        properties.append(_property("threatlint:test-only", "true"))
    properties += [
        _property("threatlint:occurrence", f"{file}:{line}")
        for file, line in asset.occurrences[:MAX_OCCURRENCES]
    ]
    hidden = len(asset.occurrences) - MAX_OCCURRENCES
    if hidden > 0:
        properties.append(_property("threatlint:occurrences-omitted", hidden))
    data["properties"] = properties
    return data


def aibom(
    subject: Subject,
    inventory: AiInventory,
    moment: datetime.datetime,
    *,
    truncated: bool = False,
) -> dict:
    extra = [_property("threatlint:files-scanned", inventory.files_scanned)]
    extra += [_property("threatlint:unhashed-model-file", path) for path in inventory.unhashed]
    extra += [
        _property("threatlint:source-error", f"{path}: {detail}")
        for path, detail in inventory.errors
    ]
    if truncated:
        extra.append(_property("threatlint:walk-truncated", "true"))
    document = _envelope(_metadata(subject, moment, "aibom", extra))
    refs = _Refs()
    components = []
    for component, category, provider in inventory.libraries:
        data = _package_component(
            component, refs, "framework" if category == FRAMEWORK else "library"
        )
        data["properties"] = [
            _property("threatlint:ai-kind", "library"),
            _property("threatlint:ai-category", category),
            _property("threatlint:ai-provider", provider),
        ] + data["properties"]
        components.append(data)
    services = []
    for asset in inventory.assets:
        if asset.kind in ("service", "mcp-server"):
            services.append(_service(asset, refs))
        else:
            components.append(_asset_component(asset, refs))
    document["components"] = components
    if services:
        document["services"] = services
    used = [
        c["bom-ref"] for c in components if c["type"] != "data" or c["data"][0]["type"] == "dataset"
    ]
    used += [s["bom-ref"] for s in services]
    document["dependencies"] = [{"ref": ROOT_REF, "dependsOn": used}]
    return document

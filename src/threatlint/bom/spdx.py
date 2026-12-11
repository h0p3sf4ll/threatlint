"""SPDX 2.3 JSON documents for the SBOM.

The checkout is the described package; each component is a package it DEPENDS_ON, or, for a development
dependency, a package that is a DEV_DEPENDENCY_OF it. A declared license is written only when every identifier
in it is on the short list of SPDX identifiers below, so the document validates; anything else is
NOASSERTION, with the text the lockfile gave kept in licenseComments.
"""

from __future__ import annotations

import datetime
import re
import uuid

from .meta import TOOL_NAME, TOOL_VERSION, Subject, iso
from .packages import Component

SPDX_VERSION = "SPDX-2.3"
NAMESPACE_BASE = "https://threatlint.dev/spdxdocs"
_KNOWN_LICENSES = frozenset(
    """0BSD AFL-3.0 AGPL-3.0 AGPL-3.0-only AGPL-3.0-or-later Apache-1.1 Apache-2.0 Artistic-2.0 BlueOak-1.0.0
    BSD-1-Clause BSD-2-Clause BSD-3-Clause BSD-3-Clause-Clear BSL-1.0 CC-BY-3.0 CC-BY-4.0 CC-BY-SA-4.0 CC0-1.0
    CDDL-1.0 CDDL-1.1 EPL-1.0 EPL-2.0 EUPL-1.2 GPL-2.0 GPL-2.0-only GPL-2.0-or-later GPL-3.0 GPL-3.0-only
    GPL-3.0-or-later ISC LGPL-2.0-only LGPL-2.1 LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0 LGPL-3.0-only
    LGPL-3.0-or-later MIT MIT-0 MPL-1.1 MPL-2.0 MS-PL NCSA OFL-1.1 PostgreSQL PSF-2.0 Python-2.0 Ruby
    Unicode-DFS-2016 Unicode-3.0 Unlicense UPL-1.0 W3C WTFPL Zlib Classpath-exception-2.0 LLVM-exception""".split()
)
_ALGORITHMS = {"SHA-1": "SHA1", "SHA-256": "SHA256", "SHA-384": "SHA384", "SHA-512": "SHA512"}


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]+", "-", text).strip("-") or "checkout"


def license_expression(licenses: list[str]) -> str | None:
    """One SPDX expression for the component's licenses, or None when any identifier is not a known one."""
    if not licenses:
        return None
    parts = []
    for text in licenses:
        tokens = re.findall(r"[A-Za-z0-9.+-]+", text.replace("(", " ").replace(")", " "))
        identifiers = [t for t in tokens if t not in ("AND", "OR", "WITH")]
        if not identifiers or any(t.removesuffix("+") not in _KNOWN_LICENSES for t in identifiers):
            return None
        parts.append(text.strip())
    return parts[0] if len(parts) == 1 else " AND ".join(f"({part})" for part in parts)


def _comment(component: Component) -> str:
    found = "; ".join(f"{file}:{line}" for file, line in component.occurrences[:20])
    hidden = len(component.occurrences) - 20
    text = f"Found at {found}" + (f" and {hidden} more" if hidden > 0 else "")
    if component.specs:
        text += f". Declared range: {', '.join(component.specs)}"
    return text


def sbom(subject: Subject, components: list[Component], moment: datetime.datetime) -> dict:
    root_id = "SPDXRef-Root"
    root = {
        "SPDXID": root_id,
        "name": subject.name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "primaryPackagePurpose": "APPLICATION",
    }
    if subject.version:
        root["versionInfo"] = subject.version
    packages = [root]
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root_id,
        }
    ]
    for index, component in enumerate(components, 1):
        spdx_id = f"SPDXRef-Package-{index}"
        package = {"SPDXID": spdx_id, "name": component.name}
        if component.version:
            package["versionInfo"] = component.version
        package["downloadLocation"] = "NOASSERTION"
        package["filesAnalyzed"] = False
        checksums = [
            {"algorithm": _ALGORITHMS[algorithm], "checksumValue": content}
            for algorithm, content in component.hashes
            if algorithm in _ALGORITHMS
        ]
        if checksums:
            package["checksums"] = checksums
        package["licenseConcluded"] = "NOASSERTION"
        package["licenseDeclared"] = license_expression(component.licenses) or "NOASSERTION"
        if component.licenses and package["licenseDeclared"] == "NOASSERTION":
            package["licenseComments"] = "Declared as: " + "; ".join(component.licenses)
        package["copyrightText"] = "NOASSERTION"
        package["externalRefs"] = [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": component.purl,
            }
        ]
        package["primaryPackagePurpose"] = "LIBRARY"
        package["comment"] = _comment(component)
        packages.append(package)
        if component.development:
            relationships.append(
                {
                    "spdxElementId": spdx_id,
                    "relationshipType": "DEV_DEPENDENCY_OF",
                    "relatedSpdxElement": root_id,
                }
            )
        else:
            relationships.append(
                {
                    "spdxElementId": root_id,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": spdx_id,
                }
            )
    return {
        "spdxVersion": SPDX_VERSION,
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{subject.name}-sbom",
        "documentNamespace": f"{NAMESPACE_BASE}/{_slug(subject.name)}-{uuid.uuid4()}",
        "creationInfo": {
            "created": iso(moment),
            "creators": [f"Tool: {TOOL_NAME}-{TOOL_VERSION}"],
            "comment": "Collected from lockfiles and manifests without running a package manager; "
            "the dependency graph is not recorded beyond the checkout's own relationship to each package.",
        },
        "packages": packages,
        "relationships": relationships,
    }

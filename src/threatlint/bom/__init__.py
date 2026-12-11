"""`threatlint bom`: collect a software bill of materials (SBOM) and an AI bill of materials (AIBOM).

The collectors only read files. They never run a package manager, a build, git or anything the repository
contains, and they never contact a registry: every component comes from a lockfile, manifest, source line or
file on disk, and each one keeps the file and line it was read from as evidence.

- ``source``: walk a checkout and read its git facts from files.
- ``packages``: package components from lockfiles and manifests, one parser per format.
- ``ai``: AI components (SDKs and frameworks, models, datasets, AI services, MCP servers, agent instructions).
- ``cyclonedx`` / ``spdx``: the documents (CycloneDX 1.6 JSON for both BOMs, SPDX 2.3 JSON for the SBOM).
- ``store``: where documents are written, and the saved default location.
"""

"""Every public AWS IP range the services of a region use: `threatlint aws ip-ranges`.

AWS publishes the public address ranges of all its services in one document,
https://ip-ranges.amazonaws.com/ip-ranges.json. A range there is both where an AWS service answers
(a destination of egress from your network) and where AWS-originated traffic comes from (a source of
ingress, such as Route 53 health checks or EC2 Instance Connect). AWS does not split the two, so neither
does this command: the ranges it lists are the ingress and egress allowlist for the region.

The region defaults to the organization's (org_config.aws_region(): THREATLINT_AWS_REGION, then
awsRegion in ~/.threatlint/org.json, then us-west-2). AWS lists a prefix once per service that uses it
(AMAZON covers them all); the output lists each prefix once with every service that uses it.
Collapsing merges adjacent and nested prefixes into the fewest CIDRs, for firewall rules.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from threatlint import tls

URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GLOBAL = "GLOBAL"
FORMATS = ("text", "json", "csv")
# The published document is about 3 MB; refuse anything far larger rather than buffer it.
MAX_BYTES = 32 * 1024 * 1024
_TIMEOUT = 60
# Region, service, and border group names. Anything else could carry terminal or spreadsheet control text.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class IpRangesError(RuntimeError):
    """A user-actionable failure reading or selecting the AWS IP ranges."""


@dataclass
class Range:
    """One prefix with every region, network border group, and service AWS lists for it."""

    network: Network
    regions: set[str] = field(default_factory=set)
    border_groups: set[str] = field(default_factory=set)
    services: set[str] = field(default_factory=set)

    def merge(self, other: Range) -> None:
        self.regions |= other.regions
        self.border_groups |= other.border_groups
        self.services |= other.services

    def as_dict(self) -> dict:
        return {
            "prefix": str(self.network),
            "ipVersion": self.network.version,
            "regions": sorted(self.regions),
            "networkBorderGroups": sorted(self.border_groups),
            "services": sorted(self.services),
        }


@dataclass
class Document:
    sync_token: str
    create_date: str
    ranges: list[tuple[Network, str, str, str]]  # (prefix, region, service, network border group)

    def regions(self) -> set[str]:
        return {region for _, region, _, _ in self.ranges}

    def services(self) -> set[str]:
        return {service for _, _, service, _ in self.ranges}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The ranges come from AWS's fixed host only; a redirect elsewhere is a failure, not a new source."""

    def redirect_request(self, *_args, **_kwargs):
        return None


def _opener():
    return urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=tls.ssl_context())
    )


def fetch(opener=None, timeout: float = _TIMEOUT) -> bytes:
    """Download the published document from AWS's fixed HTTPS URL, bounded in size."""
    request = urllib.request.Request(
        URL, headers={"Accept": "application/json", "User-Agent": "threatlint"}
    )
    try:
        with (opener or _opener()).open(request, timeout=timeout) as response:
            body = response.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise IpRangesError(
            f"AWS answered HTTP {exc.code} for {URL}. Retry later, or pass --input with a saved copy."
        ) from exc
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise IpRangesError(
            f"Cannot download {URL}: {reason}. Check the network connection or proxy, "
            "or pass --input with a saved copy."
        ) from exc
    if len(body) > MAX_BYTES:
        raise IpRangesError(
            f"The AWS IP ranges document exceeds {MAX_BYTES // (1024 * 1024)} MB; refusing to read it."
        )
    return body


def read_file(path: Path) -> bytes:
    """A saved copy of ip-ranges.json, for offline or reproducible runs."""
    try:
        with path.open("rb") as handle:
            body = handle.read(MAX_BYTES + 1)
    except OSError as exc:
        raise IpRangesError(f"Cannot read {path}: {exc.strerror or exc}.") from exc
    if len(body) > MAX_BYTES:
        raise IpRangesError(
            f"{path} exceeds {MAX_BYTES // (1024 * 1024)} MB; it is not an AWS IP ranges document."
        )
    return body


def _name(entry: dict, key: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise IpRangesError(
            f"The AWS IP ranges document has an invalid {key}: {str(value)[:40]!r}."
        )
    return value


def parse(raw: bytes | str) -> Document:
    """Validate the document's shape and every prefix before any of it is used."""
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise IpRangesError("The AWS IP ranges document is not valid JSON.") from exc
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("prefixes"), list)
        or not isinstance(payload.get("ipv6_prefixes"), list)
    ):
        raise IpRangesError(
            "The AWS IP ranges document lacks its prefixes and ipv6_prefixes lists."
        )
    ranges = []
    for key, prefix_key, version in (
        ("prefixes", "ip_prefix", 4),
        ("ipv6_prefixes", "ipv6_prefix", 6),
    ):
        for entry in payload[key]:
            if not isinstance(entry, dict) or not isinstance(entry.get(prefix_key), str):
                raise IpRangesError(f"An entry in {key} has no {prefix_key}.")
            try:
                network = ipaddress.ip_network(entry[prefix_key], strict=True)
            except ValueError as exc:
                raise IpRangesError(
                    f"The AWS IP ranges document has an invalid {prefix_key}: {entry[prefix_key][:50]!r}."
                ) from exc
            if network.version != version:
                raise IpRangesError(
                    f"{entry[prefix_key]} is not an IPv{version} prefix but is listed in {key}."
                )
            ranges.append(
                (
                    network,
                    _name(entry, "region"),
                    _name(entry, "service"),
                    _name(entry, "network_border_group"),
                )
            )

    def stamp(key: str) -> str:
        value = payload.get(key)
        return value if isinstance(value, str) and _NAME.fullmatch(value) else ""

    return Document(stamp("syncToken"), stamp("createDate"), ranges)


def select(
    document: Document,
    regions: list[str],
    services: list[str] | None = None,
    ip_version: int | None = None,
) -> list[Range]:
    """Each prefix of the regions once, keeping it when any of its services is requested (all when none are)."""
    unknown = sorted(set(regions) - document.regions())
    if unknown:
        raise IpRangesError(
            f"AWS publishes no IP ranges for {', '.join(unknown)}. Check the region name."
        )
    wanted = {service.upper() for service in services or ()}
    unknown = sorted(wanted - document.services())
    if unknown:
        raise IpRangesError(
            f"AWS publishes no IP ranges for service {', '.join(unknown)}. "
            f"Known services: {', '.join(sorted(document.services()))}."
        )
    merged: dict[Network, Range] = {}
    for network, region, service, border_group in document.ranges:
        if region in regions and (ip_version is None or network.version == ip_version):
            merged.setdefault(network, Range(network)).merge(
                Range(network, {region}, {border_group}, {service})
            )
    chosen = [item for item in merged.values() if not wanted or item.services & wanted]
    return sorted(chosen, key=lambda item: (item.network.version, item.network))


def collapse(ranges: list[Range]) -> list[Range]:
    """The fewest CIDRs covering the ranges, each carrying the metadata of every prefix inside it."""
    result = []
    for version in (4, 6):
        members = [
            item for item in ranges if item.network.version == version
        ]  # Already sorted by network.
        index = 0
        for network in ipaddress.collapse_addresses(item.network for item in members):
            combined = Range(network)
            # Collapsed networks are disjoint and sorted, so each member falls in the current one or a later one.
            while index < len(members) and members[index].network.subnet_of(network):
                combined.merge(members[index])
                index += 1
            result.append(combined)
    return result


def render(
    ranges: list[Range],
    fmt: str,
    document: Document,
    source: str,
    regions: list[str],
    services: list[str] | None,
    ip_version: int | None,
    collapsed: bool,
) -> str:
    if fmt == "text":
        return "".join(f"{item.network}\n" for item in ranges)
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(["prefix", "ip_version", "regions", "network_border_groups", "services"])
        for item in ranges:
            writer.writerow(
                [
                    str(item.network),
                    item.network.version,
                    " ".join(sorted(item.regions)),
                    " ".join(sorted(item.border_groups)),
                    " ".join(sorted(item.services)),
                ]
            )
        return buffer.getvalue()
    return (
        json.dumps(
            {
                "source": source,
                "syncToken": document.sync_token,
                "createDate": document.create_date,
                "regions": regions,
                "services": sorted({service.upper() for service in services})
                if services
                else "all",
                "ipVersion": ip_version or "all",
                "collapsed": collapsed,
                "counts": {
                    "ipv4": sum(item.network.version == 4 for item in ranges),
                    "ipv6": sum(item.network.version == 6 for item in ranges),
                },
                "prefixes": [item.as_dict() for item in ranges],
            },
            indent=2,
        )
        + "\n"
    )


# ── CLI ───────────────────────────────────────────────────────────────────────


def add_ip_ranges_parser(actions) -> None:
    p = actions.add_parser(
        "ip-ranges",
        help="List every public AWS IP range (ingress and egress) the services of a region use",
        description="List the public IP ranges AWS publishes for every service in a region. Each range is both "
        "a destination of egress to AWS and a source of AWS-originated ingress.",
    )
    p.add_argument(
        "--region",
        action="append",
        metavar="REGION",
        help="AWS region, repeatable (default: THREATLINT_AWS_REGION, then awsRegion in ~/.threatlint/org.json, then us-west-2)",
    )
    p.add_argument(
        "--include-global",
        action="store_true",
        help="Also include GLOBAL ranges (CloudFront edge, Route 53, Global Accelerator) that serve every region",
    )
    p.add_argument(
        "--service",
        action="append",
        metavar="SERVICE",
        help="Only ranges a service uses, for example EC2 or S3; repeatable (default: all services)",
    )
    p.add_argument(
        "--ip-version",
        choices=("4", "6", "all"),
        default="all",
        help="Address family (default: all)",
    )
    p.add_argument(
        "--collapse",
        action="store_true",
        help="Merge adjacent and nested prefixes into the fewest CIDRs, for firewall rules",
    )
    p.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="text: one CIDR per line (default); json; csv",
    )
    p.add_argument(
        "--input",
        metavar="FILE",
        type=Path,
        help=f"Read a saved copy of ip-ranges.json instead of downloading {URL}",
    )
    p.add_argument(
        "-o", "--output", metavar="FILE", type=Path, help="Write to FILE instead of standard output"
    )


def _regions(requested: list[str] | None, include_global: bool) -> list[str]:
    from threatlint.org_config import aws_region  # noqa: PLC0415 - org settings load only when this command runs
    from threatlint.parameter_store import ParameterStoreError, validate_region  # noqa: PLC0415

    regions = list(dict.fromkeys(region.strip().lower() for region in requested or [aws_region()]))
    if GLOBAL.lower() in regions:
        raise IpRangesError(
            "GLOBAL is not a region; pass --include-global to add the GLOBAL ranges."
        )
    try:
        for region in regions:
            validate_region(region)
    except ParameterStoreError as exc:
        raise IpRangesError(str(exc)) from exc
    return regions + [GLOBAL] if include_global and GLOBAL not in regions else regions


def cmd_ip_ranges(args: argparse.Namespace, opener=None) -> int:
    try:
        regions = _regions(args.region, args.include_global)
        source = str(args.input) if args.input else URL
        document = parse(read_file(args.input) if args.input else fetch(opener))
        ip_version = None if args.ip_version == "all" else int(args.ip_version)
        ranges = select(document, regions, args.service, ip_version)
        if args.collapse:
            ranges = collapse(ranges)
        output = render(
            ranges, args.format, document, source, regions, args.service, ip_version, args.collapse
        )
        if args.output:
            try:
                args.output.write_text(output, encoding="utf-8")
            except OSError as exc:
                raise IpRangesError(f"Cannot write {args.output}: {exc.strerror or exc}.") from exc
        else:
            try:
                sys.stdout.write(output)
                sys.stdout.flush()
            except BrokenPipeError:
                # The reader (head, grep -m) stopped early. That is not a failure; keep Python from reporting it at exit.
                os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except IpRangesError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    ipv4 = sum(item.network.version == 4 for item in ranges)
    scope = ", ".join(regions)
    if args.service:
        scope += f" ({', '.join(sorted({service.upper() for service in args.service}))})"
    summary = (
        f"{ipv4} IPv4 and {len(ranges) - ipv4} IPv6 {'collapsed ' if args.collapse else ''}ranges for {scope}; "
        f"AWS ip-ranges.json createDate {document.create_date or 'unknown'}"
    )
    if args.output:
        summary += f"; written to {args.output}"
    print(summary, file=sys.stderr)
    return 0

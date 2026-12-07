"""What one AWS account actually uses, read-only: its own public IPs and the AWS services it runs.

`threatlint aws ip-ranges --mine` narrows AWS's published ranges to the account behind the selected
profile (--aws-profile, then THREATLINT_AWS_PROFILE / awsProfile in org.json, then the AWS CLI default
credential chain):

  resources  The public IPv4 and IPv6 addresses on the account's network interfaces, and its Elastic IPs,
             in each region: NAT gateways (egress), load balancers (ingress), EC2 instances, ECS tasks and
             public RDS instances (ingress and egress), and Elastic IPs not yet associated.
  services   The services with their own published ranges that the account is found using, each found
             by one read-only list call. A call the profile may not make leaves that service "unknown",
             never "not in use". CloudFront, Route 53 health checks, and Global Accelerator reach your
             resources from AWS's worldwide edge, so their ranges come from every region of the partition.

Every AWS call is a Describe, List, or Get through the AWS CLI; nothing in the account is changed.
Services with no published ranges of their own (Lambda, SQS, SNS, STS, ...) answer from the shared
AMAZON pool, which no account lookup can narrow.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from threatlint import tls
from threatlint.kernel.program_search import find_program

_TIMEOUT = 120
_WORKERS = 8
# Name tags are account data shown to the user; keep them short and printable.
_UNPRINTABLE = re.compile(r"[^\x20-\x7e]")
_NAT_ID = re.compile(r"nat-[0-9a-f]+")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Runner = Callable[[list[str]], dict]


class AccountError(RuntimeError):
    """A failure that stops the account lookup, such as a missing or expired sign-in."""


class CallFailed(RuntimeError):
    """One AWS CLI call failed; `reason` is safe to show and never contains AWS output."""

    def __init__(self, reason: str, *, signed_out: bool = False, not_enabled: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.signed_out = signed_out
        self.not_enabled = not_enabled


@dataclass(frozen=True)
class Address:
    """A public address (or delegated IPv6 prefix) the account holds."""

    network: Network
    kind: str
    direction: str
    resource: str
    name: str
    region: str

    def label(self) -> str:
        named = f" '{self.name}'" if self.name else ""
        return f"{self.resource}{named} ({self.kind}, {self.direction})"

    def as_dict(self) -> dict:
        return {
            "address": str(self.network),
            "ipVersion": self.network.version,
            "kind": self.kind,
            "direction": self.direction,
            "resource": self.resource,
            "name": self.name,
            "region": self.region,
        }


@dataclass(frozen=True)
class Probe:
    """One read-only call whose non-empty answer shows the account uses `services`."""

    services: tuple[str, ...]
    command: tuple[str, ...]  # AWS CLI arguments; "{region}" is replaced
    path: tuple[str, ...]  # keys to the list in the JSON answer
    edge: bool = False  # Reaches you from AWS's worldwide edge; checked once, in a fixed region.
    edge_region: str = "us-east-1"

    def describe(self) -> str:
        return " ".join(self.command[:2])


PROBES = (
    Probe(
        ("S3",),
        ("s3api", "list-buckets", "--bucket-region", "{region}", "--max-items", "1"),
        ("Buckets",),
    ),
    Probe(("DYNAMODB",), ("dynamodb", "list-tables", "--max-items", "1"), ("TableNames",)),
    Probe(("API_GATEWAY",), ("apigateway", "get-rest-apis", "--max-items", "1"), ("items",)),
    Probe(("API_GATEWAY",), ("apigatewayv2", "get-apis", "--max-items", "1"), ("Items",)),
    Probe(("EFS",), ("efs", "describe-file-systems", "--max-items", "1"), ("FileSystems",)),
    Probe(("CODEBUILD",), ("codebuild", "list-projects", "--max-items", "1"), ("projects",)),
    Probe(
        ("KINESIS_VIDEO_STREAMS",),
        ("kinesisvideo", "list-streams", "--max-items", "1"),
        ("StreamInfoList",),
    ),
    Probe(
        ("ROUTE53_RESOLVER",),
        ("route53resolver", "list-resolver-endpoints", "--max-items", "1"),
        ("ResolverEndpoints",),
    ),
    Probe(
        ("CLOUDFRONT", "CLOUDFRONT_ORIGIN_FACING"),
        ("cloudfront", "list-distributions", "--max-items", "1"),
        ("DistributionList", "Items"),
        edge=True,
    ),
    Probe(
        ("ROUTE53_HEALTHCHECKS",),
        ("route53", "list-health-checks", "--max-items", "1"),
        ("HealthChecks",),
        edge=True,
    ),
    Probe(
        ("GLOBALACCELERATOR",),
        ("globalaccelerator", "list-accelerators", "--max-items", "1"),
        ("Accelerators",),
        edge=True,
        edge_region="us-west-2",  # The Global Accelerator API is served from us-west-2 only.
    ),
)
EDGE_SERVICES = frozenset(service for probe in PROBES if probe.edge for service in probe.services)


@dataclass
class Discovery:
    account: str
    arn: str
    profile: str | None
    regions: list[str]
    addresses: list[Address] = field(default_factory=list)
    in_use: dict[str, list[str]] = field(default_factory=dict)  # service -> evidence
    unknown: dict[str, list[str]] = field(default_factory=dict)  # service -> reasons
    checked: set[str] = field(default_factory=set)

    def not_in_use(self) -> list[str]:
        return sorted(self.checked - set(self.in_use) - set(self.unknown))

    def as_dict(self) -> dict:
        return {
            "account": self.account,
            "arn": self.arn,
            "profile": self.profile,
            "regions": self.regions,
            "servicesInUse": {
                service: evidence for service, evidence in sorted(self.in_use.items())
            },
            "servicesUnknown": {
                service: reasons for service, reasons in sorted(self.unknown.items())
            },
            "servicesNotInUse": self.not_in_use(),
            "resources": [address.as_dict() for address in self.addresses],
        }


def classify(stderr: str) -> CallFailed:
    """A safe reason for a failed call; AWS output itself is never shown."""
    text = (stderr or "").lower()
    if any(
        phrase in text
        for phrase in (
            "token has expired",
            "expiredtoken",
            "sso session",
            "unable to locate credentials",
            "config profile (",
            "unauthorizedssotoken",
            "error loading sso token",
        )
    ):
        return CallFailed("AWS sign-in is missing or expired", signed_out=True)
    if any(
        phrase in text for phrase in ("optinrequired", "subscriptionrequired", "not subscribed")
    ):
        return CallFailed("service not enabled for this account", not_enabled=True)
    if any(
        phrase in text
        for phrase in (
            "accessdenied",
            "unauthorizedoperation",
            "not authorized",
            "authorizationerror",
        )
    ):
        return CallFailed("no permission to check")
    if "invalid choice" in text or "unknown options" in text:
        return CallFailed("this AWS CLI version lacks the command; update AWS CLI v2")
    if any(
        phrase in text
        for phrase in ("could not connect", "connect timeout", "endpointconnectionerror")
    ):
        return CallFailed("AWS endpoint unreachable")
    return CallFailed("the AWS call failed")


def aws_runner(profile: str | None) -> Runner:
    """Run read-only AWS CLI calls with the selected profile and the OS certificate store."""
    aws = find_program("aws", shutil.which)
    if not aws:
        raise AccountError(
            "AWS CLI v2 was not found on PATH. Install it, reopen your terminal, and verify `aws --version`."
        )

    def run(args: list[str]) -> dict:
        command = [aws, *args, "--output", "json", "--no-cli-pager"]
        if profile:
            command += ["--profile", profile]
        try:
            result = subprocess.run(
                command,
                shell=False,
                capture_output=True,
                text=True,
                timeout=_TIMEOUT,
                check=False,
                env=tls.tool_env(),
            )
        except subprocess.TimeoutExpired:
            raise CallFailed("the AWS call timed out") from None
        except (OSError, subprocess.SubprocessError):
            raise CallFailed("the AWS CLI could not run") from None
        if result.returncode:
            raise classify(result.stderr)
        try:
            answer = json.loads(result.stdout or "{}")
        except ValueError:
            raise CallFailed("the AWS CLI returned unexpected output") from None
        if not isinstance(answer, dict):
            raise CallFailed("the AWS CLI returned unexpected output")
        return answer

    return run


def _name(tags: object) -> str:
    if not isinstance(tags, list):
        return ""
    for tag in tags:
        if isinstance(tag, dict) and tag.get("Key") == "Name" and isinstance(tag.get("Value"), str):
            return _UNPRINTABLE.sub("", tag["Value"])[:64]
    return ""


def _interface_kind(interface: dict) -> tuple[str, str, str]:
    """(kind, direction, resource) for a network interface, from what AWS records about it."""
    eni = str(interface.get("NetworkInterfaceId") or "eni-unknown")
    kind = str(interface.get("InterfaceType") or "")
    description = str(interface.get("Description") or "")
    instance = (interface.get("Attachment") or {}).get("InstanceId")
    if kind == "nat_gateway" or description.startswith("Interface for NAT Gateway"):
        match = _NAT_ID.search(description)
        return "NAT gateway", "egress", match.group(0) if match else eni
    if description.startswith("ELB app/"):
        return "Application Load Balancer", "ingress", description[4:].split("/")[1] or eni
    if description.startswith("ELB net/") or kind == "network_load_balancer":
        parts = description[4:].split("/")
        return "Network Load Balancer", "ingress", parts[1] if len(parts) > 1 else eni
    if description.startswith("ELB "):
        return "Classic Load Balancer", "ingress", description[4:] or eni
    if description == "RDSNetworkInterface":
        return "RDS instance", "ingress and egress", eni
    if description.startswith("arn:aws:ecs:"):
        return "ECS task", "ingress and egress", description.rsplit("/", 1)[-1] or eni
    if instance:
        return "EC2 instance", "ingress and egress", str(instance)
    return f"network interface ({kind or 'interface'})", "ingress and egress", eni


def interface_addresses(answer: dict, region: str) -> list[Address]:
    """Public IPv4, IPv6, and delegated IPv6 prefixes on the region's network interfaces."""
    addresses = []
    for interface in answer.get("NetworkInterfaces") or []:
        if not isinstance(interface, dict):
            continue
        kind, direction, resource = _interface_kind(interface)
        name = _name(interface.get("TagSet"))
        values = []
        for private in interface.get("PrivateIpAddresses") or []:
            public = ((private or {}).get("Association") or {}).get("PublicIp")
            values.append(public)
        values.append((interface.get("Association") or {}).get("PublicIp"))
        values += [(item or {}).get("Ipv6Address") for item in interface.get("Ipv6Addresses") or []]
        values += [(item or {}).get("Ipv6Prefix") for item in interface.get("Ipv6Prefixes") or []]
        for value in dict.fromkeys(value for value in values if isinstance(value, str)):
            try:
                network = ipaddress.ip_network(value, strict=True)
            except ValueError:
                continue
            if network.is_global:
                addresses.append(Address(network, kind, direction, resource, name, region))
    return addresses


def elastic_ips(answer: dict, region: str, known: set[Network]) -> list[Address]:
    """Elastic IPs not already found on an interface: those not yet associated with anything."""
    addresses = []
    for item in answer.get("Addresses") or []:
        if not isinstance(item, dict) or not isinstance(item.get("PublicIp"), str):
            continue
        try:
            network = ipaddress.ip_network(item["PublicIp"])
        except ValueError:
            continue
        if network in known:
            continue
        associated = (
            item.get("AssociationId") or item.get("NetworkInterfaceId") or item.get("InstanceId")
        )
        addresses.append(
            Address(
                network,
                "Elastic IP" if associated else "Elastic IP, unassociated",
                "ingress and egress" if associated else "not in use",
                str(item.get("AllocationId") or item["PublicIp"]),
                _name(item.get("Tags")),
                region,
            )
        )
    return addresses


def _items(answer: dict, path: tuple[str, ...]) -> list:
    value: object = answer
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, list) else []


def partition(region: str) -> str:
    if region.startswith("cn-"):
        return "aws-cn"
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    if region.startswith("eusc-"):
        return "aws-eusc"
    if region.startswith("us-iso"):
        return "aws-iso"
    return "aws"


def discover(
    regions: list[str],
    profile: str | None,
    run: Runner | None = None,
    *,
    resources: bool = True,
    services: bool = True,
) -> Discovery:
    """Look up the account's public addresses and the services it uses in the regions."""
    run = run or aws_runner(profile)
    try:
        identity = run(["sts", "get-caller-identity"])
    except CallFailed as exc:
        login = f" --profile {profile}" if profile else ""
        if exc.signed_out:
            raise AccountError(
                f"AWS sign-in is missing or expired. Run `threatlint aws login{login}` "
                "(or `aws sso login`) and retry, or choose another --aws-profile."
            ) from None
        raise AccountError(f"Cannot identify the AWS account: {exc.reason}.") from None
    found = Discovery(
        str(identity.get("Account", "")), str(identity.get("Arn", "")), profile, regions
    )

    calls: list[tuple[str, str, Probe | None, list[str]]] = []  # (kind, region, probe, args)
    for region in regions:
        if resources or services:
            calls.append(
                ("eni", region, None, ["ec2", "describe-network-interfaces", "--region", region])
            )
        if resources:
            calls.append(("eip", region, None, ["ec2", "describe-addresses", "--region", region]))
        if services:
            for probe in PROBES:
                if not probe.edge:
                    args = [part.replace("{region}", region) for part in probe.command]
                    calls.append(("probe", region, probe, [*args, "--region", region]))
    if services and any(partition(region) == "aws" for region in regions):
        for probe in PROBES:
            if probe.edge:
                calls.append(
                    (
                        "probe",
                        probe.edge_region,
                        probe,
                        [*probe.command, "--region", probe.edge_region],
                    )
                )

    def attempt(call):
        try:
            return call, run(call[3]), None
        except CallFailed as exc:
            return call, None, exc

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        results = list(pool.map(attempt, calls))

    signed_out = next((error for _, _, error in results if error and error.signed_out), None)
    if signed_out:
        login = f" --profile {profile}" if profile else ""
        raise AccountError(
            f"AWS sign-in expired during the lookup. Run `threatlint aws login{login}` and retry."
        )

    def unknown(service: str, reason: str) -> None:
        found.unknown.setdefault(service, [])
        if reason not in found.unknown[service]:
            found.unknown[service].append(reason)

    eni_by_region: dict[str, dict] = {}
    for (kind, region, probe, args), answer, error in results:
        if kind == "eni":
            found.checked.add("EC2")
            if error:
                if not error.not_enabled:
                    unknown("EC2", f"{error.reason} (ec2 describe-network-interfaces in {region})")
                    if resources:
                        raise AccountError(
                            f"Cannot list network interfaces in {region}: {error.reason}. "
                            "The profile needs ec2:DescribeNetworkInterfaces and ec2:DescribeAddresses."
                        )
                continue
            eni_by_region[region] = answer
            if answer.get("NetworkInterfaces"):
                found.in_use.setdefault("EC2", []).append(f"network interfaces in {region}")
        elif kind == "probe":
            for service in probe.services:
                found.checked.add(service)
                where = "" if probe.edge else f" in {region}"
                if error and not error.not_enabled:
                    unknown(service, f"{error.reason} ({probe.describe()}{where})")
                elif answer is not None and _items(answer, probe.path):
                    found.in_use.setdefault(service, []).append(f"{probe.describe()}{where}")
    # A service found in use by one call is in use, whatever another call could not check.
    for service in list(found.unknown):
        if service in found.in_use:
            del found.unknown[service]

    if resources:
        for region in regions:
            found.addresses += interface_addresses(eni_by_region.get(region, {}), region)
        known = {address.network for address in found.addresses}
        for (kind, region, _probe, _args), answer, error in results:
            if kind == "eip":
                if error:
                    raise AccountError(f"Cannot list Elastic IPs in {region}: {error.reason}.")
                found.addresses += elastic_ips(answer, region, known)
        found.addresses.sort(
            key=lambda address: (address.network.version, address.network, address.resource)
        )
    return found

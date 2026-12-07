"""threatlint aws ip-ranges: region default, de-duplication, filters, collapsing, output, and download bounds."""

import csv
import io
import ipaddress
import json
import types
import urllib.error

import pytest

from threatlint import aws_account_ips as acct
from threatlint import aws_ip_ranges as ipr
from threatlint import cli

DOCUMENT = {
    "syncToken": "1796638025",
    "createDate": "2026-12-07-10-07-05",
    "prefixes": [
        {
            "ip_prefix": "3.5.76.0/23",
            "region": "us-west-2",
            "service": "AMAZON",
            "network_border_group": "us-west-2",
        },
        {
            "ip_prefix": "3.5.76.0/23",
            "region": "us-west-2",
            "service": "S3",
            "network_border_group": "us-west-2",
        },
        {
            "ip_prefix": "3.5.78.0/23",
            "region": "us-west-2",
            "service": "AMAZON",
            "network_border_group": "us-west-2",
        },
        {
            "ip_prefix": "15.177.0.0/18",
            "region": "us-west-2",
            "service": "ROUTE53_HEALTHCHECKS",
            "network_border_group": "us-west-2",
        },
        {
            "ip_prefix": "15.177.0.0/20",
            "region": "us-west-2",
            "service": "AMAZON",
            "network_border_group": "us-west-2",
        },
        {
            "ip_prefix": "18.237.140.160/29",
            "region": "us-west-2",
            "service": "EC2_INSTANCE_CONNECT",
            "network_border_group": "us-west-2",
        },
        {
            "ip_prefix": "15.181.112.0/22",
            "region": "us-west-2",
            "service": "EC2",
            "network_border_group": "us-west-2-lax-1",
        },
        {
            "ip_prefix": "52.95.0.0/20",
            "region": "us-east-1",
            "service": "AMAZON",
            "network_border_group": "us-east-1",
        },
        {
            "ip_prefix": "13.32.0.0/15",
            "region": "GLOBAL",
            "service": "CLOUDFRONT",
            "network_border_group": "GLOBAL",
        },
    ],
    "ipv6_prefixes": [
        {
            "ipv6_prefix": "2600:1f14::/35",
            "region": "us-west-2",
            "service": "EC2",
            "network_border_group": "us-west-2",
        },
        {
            "ipv6_prefix": "2600:1f14::/35",
            "region": "us-west-2",
            "service": "AMAZON",
            "network_border_group": "us-west-2",
        },
        {
            "ipv6_prefix": "2600:1f18::/33",
            "region": "us-east-1",
            "service": "AMAZON",
            "network_border_group": "us-east-1",
        },
    ],
}


@pytest.fixture
def document():
    return ipr.parse(json.dumps(DOCUMENT))


@pytest.fixture
def saved(tmp_path):
    path = tmp_path / "ip-ranges.json"
    path.write_text(json.dumps(DOCUMENT), encoding="utf-8")
    return path


def _run(argv, capsys):
    args = cli.build_parser().parse_args(["aws", "ip-ranges", *argv])
    code = cli._cmd_aws(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _prefixes(ranges):
    return [str(item.network) for item in ranges]


def test_every_service_of_the_region_once_per_prefix(document):
    ranges = ipr.select(document, ["us-west-2"])
    assert _prefixes(ranges) == [
        "3.5.76.0/23",
        "3.5.78.0/23",
        "15.177.0.0/18",
        "15.177.0.0/20",
        "15.181.112.0/22",
        "18.237.140.160/29",
        "2600:1f14::/35",
    ]
    first = ranges[0]
    assert first.services == {"AMAZON", "S3"} and first.regions == {"us-west-2"}
    assert next(
        item for item in ranges if str(item.network) == "15.181.112.0/22"
    ).border_groups == {"us-west-2-lax-1"}


def test_global_ranges_only_when_requested(document):
    assert "13.32.0.0/15" not in _prefixes(ipr.select(document, ["us-west-2"]))
    assert "13.32.0.0/15" in _prefixes(ipr.select(document, ["us-west-2", ipr.GLOBAL]))


def test_service_and_family_filters(document):
    ranges = ipr.select(document, ["us-west-2"], services=["ec2"])
    assert _prefixes(ranges) == ["15.181.112.0/22", "2600:1f14::/35"]
    assert ranges[1].services == {
        "AMAZON",
        "EC2",
    }  # A matched prefix still names every service that uses it.
    assert _prefixes(ipr.select(document, ["us-west-2"], ip_version=6)) == ["2600:1f14::/35"]


def test_unknown_region_or_service_is_an_error_not_an_empty_list(document):
    with pytest.raises(ipr.IpRangesError, match="no IP ranges for us-west-9"):
        ipr.select(document, ["us-west-9"])
    with pytest.raises(ipr.IpRangesError, match="service EC3. Known services: AMAZON, CLOUDFRONT"):
        ipr.select(document, ["us-west-2"], services=["EC3"])


def test_collapse_merges_adjacent_and_nested_prefixes_keeping_metadata(document):
    collapsed = ipr.collapse(ipr.select(document, ["us-west-2"]))
    assert _prefixes(collapsed) == [
        "3.5.76.0/22",
        "15.177.0.0/18",
        "15.181.112.0/22",
        "18.237.140.160/29",
        "2600:1f14::/35",
    ]
    assert collapsed[0].services == {"AMAZON", "S3"}
    assert collapsed[1].services == {"AMAZON", "ROUTE53_HEALTHCHECKS"}


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda d: d.pop("ipv6_prefixes"), "lacks its prefixes"),
        (
            lambda d: d["prefixes"].append(
                {
                    "ip_prefix": "3.5.76.1/23",
                    "region": "us-west-2",
                    "service": "S3",
                    "network_border_group": "us-west-2",
                }
            ),
            "invalid ip_prefix",
        ),
        (
            lambda d: d["prefixes"].append(
                {
                    "ip_prefix": "2600::/32",
                    "region": "us-west-2",
                    "service": "S3",
                    "network_border_group": "us-west-2",
                }
            ),
            "not an IPv4 prefix",
        ),
        (
            lambda d: d["prefixes"].append(
                {
                    "ip_prefix": "3.5.80.0/23",
                    "region": "us-west-2",
                    "service": "=HYPERLINK(1)",
                    "network_border_group": "us-west-2",
                }
            ),
            "invalid service",
        ),
        (lambda d: d["ipv6_prefixes"].append({"region": "us-west-2"}), "has no ipv6_prefix"),
    ],
)
def test_malformed_documents_are_rejected(mutate, message):
    payload = json.loads(json.dumps(DOCUMENT))
    mutate(payload)
    with pytest.raises(ipr.IpRangesError, match=message):
        ipr.parse(json.dumps(payload))


def test_default_region_is_the_organization_region(saved, capsys, monkeypatch):
    monkeypatch.delenv("THREATLINT_AWS_REGION", raising=False)
    code, out, err = _run(["--input", str(saved)], capsys)
    assert code == 0 and "15.177.0.0/18\n" in out and "52.95.0.0/20" not in out
    assert (
        "6 IPv4 and 1 IPv6 ranges for us-west-2" in err and "createDate 2026-12-07-10-07-05" in err
    )
    monkeypatch.setenv("THREATLINT_AWS_REGION", "us-east-1")
    code, out, _ = _run(["--input", str(saved)], capsys)
    assert code == 0 and out == "52.95.0.0/20\n2600:1f18::/33\n"


def test_json_output_with_collapse_and_global(saved, capsys):
    code, out, _ = _run(
        [
            "--input",
            str(saved),
            "--region",
            "us-west-2",
            "--include-global",
            "--collapse",
            "--format",
            "json",
        ],
        capsys,
    )
    payload = json.loads(out)
    assert (
        code == 0 and payload["regions"] == ["us-west-2", "GLOBAL"] and payload["collapsed"] is True
    )
    assert payload["counts"] == {"ipv4": 5, "ipv6": 1} and payload["services"] == "all"
    assert payload["prefixes"][0] == {
        "prefix": "3.5.76.0/22",
        "ipVersion": 4,
        "regions": ["us-west-2"],
        "networkBorderGroups": ["us-west-2"],
        "services": ["AMAZON", "S3"],
        "resources": [],
    }
    assert "mine" not in payload
    assert any(
        item["prefix"] == "13.32.0.0/15" and item["regions"] == ["GLOBAL"]
        for item in payload["prefixes"]
    )


def test_csv_output_to_a_file(saved, tmp_path, capsys):
    target = tmp_path / "out.csv"
    code, out, err = _run(
        ["--input", str(saved), "--service", "S3", "--format", "csv", "-o", str(target)], capsys
    )
    assert code == 0 and out == "" and f"written to {target}" in err and "(S3)" in err
    assert target.read_text(encoding="utf-8") == (
        "prefix,ip_version,regions,network_border_groups,services,resources\n"
        "3.5.76.0/23,4,us-west-2,us-west-2,AMAZON S3,\n"
    )


@pytest.mark.parametrize(
    "region, message", [("GLOBAL", "--include-global"), ("not a region", "Invalid AWS region")]
)
def test_invalid_regions_fail_before_any_download(region, message, capsys, monkeypatch):
    monkeypatch.setattr(
        ipr, "fetch", lambda *_: pytest.fail("downloaded despite an invalid region")
    )
    code, out, err = _run(["--region", region], capsys)
    assert code == 1 and out == "" and message in err


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class _Opener:
    def __init__(self, body=b"", error=None):
        self.body, self.error, self.requests = body, error, []

    def open(self, request, timeout):
        self.requests.append((request.full_url, timeout))
        if self.error:
            raise self.error
        return _Response(self.body)


def test_download_uses_the_fixed_aws_url(capsys):
    opener = _Opener(json.dumps(DOCUMENT).encode())
    args = cli.build_parser().parse_args(
        ["aws", "ip-ranges", "--region", "us-east-1", "--ip-version", "4"]
    )
    assert ipr.cmd_ip_ranges(args, opener=opener) == 0
    assert opener.requests == [("https://ip-ranges.amazonaws.com/ip-ranges.json", 60)]
    assert capsys.readouterr().out == "52.95.0.0/20\n"


def test_download_failures_are_actionable(monkeypatch):
    with pytest.raises(ipr.IpRangesError, match="HTTP 302"):
        ipr.fetch(_Opener(error=urllib.error.HTTPError(ipr.URL, 302, "Found", {}, None)))
    with pytest.raises(ipr.IpRangesError, match="Cannot download .*timed out.*--input"):
        ipr.fetch(_Opener(error=urllib.error.URLError("timed out")))
    monkeypatch.setattr(ipr, "MAX_BYTES", 10)
    with pytest.raises(ipr.IpRangesError, match="exceeds"):
        ipr.fetch(_Opener(b"x" * 11))


def test_redirects_are_refused():
    handler = ipr._NoRedirect()
    assert (
        handler.redirect_request(None, None, 302, "Found", {}, "https://example.com/ip-ranges.json")
        is None
    )


def test_aws_help_lists_ip_ranges(capsys):
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["aws", "--help"])
    assert "ip-ranges" in capsys.readouterr().out


# ── --mine: the account's own addresses and the services it uses ────────────────────────────────

INTERFACES = {
    "NetworkInterfaces": [
        {
            "NetworkInterfaceId": "eni-nat",
            "InterfaceType": "nat_gateway",
            "Description": "Interface for NAT Gateway nat-0abc123",
            "Association": {"PublicIp": "15.181.112.10"},
            "PrivateIpAddresses": [{"Association": {"PublicIp": "15.181.112.10"}}],
        },
        {
            "NetworkInterfaceId": "eni-alb",
            "InterfaceType": "interface",
            "Description": "ELB app/shop-alb/50dc6c495c0c9188",
            "Association": {"PublicIp": "52.10.0.5"},
        },
        {
            "NetworkInterfaceId": "eni-web",
            "InterfaceType": "interface",
            "Description": "",
            "Attachment": {"InstanceId": "i-0web"},
            "Association": {"PublicIp": "54.200.1.2"},
            "Ipv6Addresses": [{"Ipv6Address": "2600:1f14::10"}],
            "TagSet": [{"Key": "Name", "Value": "web-1\x1b[31m"}],
        },
        {
            "NetworkInterfaceId": "eni-fn",
            "InterfaceType": "lambda",
            "Description": "AWS Lambda VPC ENI-fn",
            "PrivateIpAddresses": [{"PrivateIpAddress": "10.0.1.5"}],
        },
    ]
}
ADDRESSES = {
    "Addresses": [
        {
            "PublicIp": "15.181.112.10",
            "AllocationId": "eipalloc-nat",
            "AssociationId": "eipassoc-1",
        },
        {
            "PublicIp": "44.230.0.9",
            "AllocationId": "eipalloc-spare",
            "Tags": [{"Key": "Name", "Value": "spare"}],
        },
    ]
}
ACCOUNT = {
    ("sts", "get-caller-identity"): {
        "Account": "111122223333",
        "Arn": "arn:aws:sts::111122223333:assumed-role/ReadOnly/me",
    },
    ("ec2", "describe-network-interfaces"): INTERFACES,
    ("ec2", "describe-addresses"): ADDRESSES,
    ("s3api", "list-buckets"): {"Buckets": [{"Name": "shop-assets"}]},
    ("apigateway", "get-rest-apis"): acct.CallFailed("no permission to check"),
    ("apigatewayv2", "get-apis"): {"Items": [{"ApiId": "abc"}]},
    ("cloudfront", "list-distributions"): {"DistributionList": {"Items": [{"Id": "E1"}]}},
    ("route53", "list-health-checks"): acct.CallFailed("no permission to check"),
}


def _account(answers=None, calls=None):
    answers = {**ACCOUNT, **(answers or {})}

    def run(args):
        if calls is not None:
            calls.append(args)
        value = answers.get(tuple(args[:2]), {})
        if isinstance(value, Exception):
            raise value
        return value

    return run


def _mine(argv, capsys, run=None, saved=None):
    args = cli.build_parser().parse_args(["aws", "ip-ranges", "--input", str(saved), *argv])
    code = ipr.cmd_ip_ranges(args, run=run or _account())
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_mine_lists_my_addresses_and_the_ranges_of_services_i_use(saved, capsys, monkeypatch):
    monkeypatch.setenv("THREATLINT_AWS_PROFILE", "appsec")
    code, out, err = _mine(["--mine"], capsys, saved=saved)
    assert code == 0
    assert (
        out.splitlines()
        == [
            "3.5.76.0/23",  # S3: a bucket in the region
            "13.32.0.0/15",  # CloudFront: distributions exist, so its edge (GLOBAL) ranges reach the origins
            "15.181.112.0/22",  # EC2: the account has network interfaces
            "15.181.112.10/32",  # the NAT gateway's Elastic IP
            "44.230.0.9/32",  # an unassociated Elastic IP
            "52.10.0.5/32",  # the load balancer
            "54.200.1.2/32",  # the instance
            "2600:1f14::/35",
            "2600:1f14::10/128",
        ]
    )
    # Not used, or not determined: only AMAZON, the health checkers, EC2 Instance Connect, other regions.
    assert "3.5.78.0/23" not in out and "15.177.0.0/18" not in out and "52.95.0.0/20" not in out
    assert "Account 111122223333 (profile appsec), us-west-2:" in err
    assert "5 public addresses on your resources" in err
    assert (
        "services in use with their own AWS ranges: API_GATEWAY, CLOUDFRONT, CLOUDFRONT_ORIGIN_FACING, EC2, S3"
        in err
    )
    assert (
        "not determined: ROUTE53_HEALTHCHECKS (no permission to check (route53 list-health-checks))"
        in err
    )
    assert "add --service AMAZON to include it" in err


def test_mine_json_labels_every_resource_and_service(saved, capsys):
    code, out, _ = _mine(["--mine", "--format", "json"], capsys, saved=saved)
    payload = json.loads(out)
    mine = payload["mine"]
    assert code == 0 and mine["account"] == "111122223333" and mine["regions"] == ["us-west-2"]
    assert mine["servicesInUse"]["API_GATEWAY"] == ["apigatewayv2 get-apis in us-west-2"]
    assert (
        "API_GATEWAY" not in mine["servicesUnknown"]
    )  # One call found it; the denied one does not matter.
    assert "DYNAMODB" in mine["servicesNotInUse"]
    assert [
        (item["address"], item["kind"], item["direction"], item["resource"], item["name"])
        for item in mine["resources"]
    ] == [
        ("15.181.112.10/32", "NAT gateway", "egress", "nat-0abc123", ""),
        ("44.230.0.9/32", "Elastic IP, unassociated", "not in use", "eipalloc-spare", "spare"),
        ("52.10.0.5/32", "Application Load Balancer", "ingress", "shop-alb", ""),
        ("54.200.1.2/32", "EC2 instance", "ingress and egress", "i-0web", "web-1[31m"),
        ("2600:1f14::10/128", "EC2 instance", "ingress and egress", "i-0web", "web-1[31m"),
    ]
    nat = next(item for item in payload["prefixes"] if item["prefix"] == "15.181.112.10/32")
    assert nat["resources"] == ["nat-0abc123 (NAT gateway, egress)"] and nat["services"] == []


def test_mine_collapse_keeps_which_resource_sits_in_each_range(saved, capsys):
    code, out, _ = _mine(["--mine", "--collapse", "--format", "csv"], capsys, saved=saved)
    rows = {row["prefix"]: row for row in csv.DictReader(io.StringIO(out))}
    assert code == 0 and "15.181.112.10/32" not in rows
    assert rows["15.181.112.0/22"]["services"] == "EC2"
    assert rows["15.181.112.0/22"]["resources"] == "nat-0abc123 (NAT gateway, egress)"


def test_mine_resources_only_makes_no_service_calls(saved, capsys):
    calls = []
    code, out, err = _mine(["--mine", "resources"], capsys, run=_account(calls=calls), saved=saved)
    assert code == 0 and out.splitlines()[0] == "15.181.112.10/32" and "3.5.76.0/23" not in out
    assert {tuple(args[:2]) for args in calls} == {
        ("sts", "get-caller-identity"),
        ("ec2", "describe-network-interfaces"),
        ("ec2", "describe-addresses"),
    }
    assert "services in use" not in err


def test_mine_services_with_an_added_service(saved, capsys):
    code, out, _ = _mine(
        ["--mine", "services", "--service", "ec2_instance_connect"], capsys, saved=saved
    )
    assert code == 0 and "18.237.140.160/29" in out and "54.200.1.2/32" not in out


@pytest.mark.parametrize(
    "argv, message",
    [
        (["--mine", "resources", "--service", "S3"], "does not apply to --mine resources"),
        (["--aws-profile", "appsec"], "--aws-profile is used with --mine only"),
        (["--mine", "--aws-profile", "bad profile"], "Invalid AWS profile name"),
    ],
)
def test_mine_option_errors(argv, message, saved, capsys):
    code, out, err = _mine(argv, capsys, run=lambda args: pytest.fail("called AWS"), saved=saved)
    assert code == 1 and out == "" and message in err


def test_mine_signed_out_says_how_to_sign_in(saved, capsys):
    run = _account({("sts", "get-caller-identity"): acct.CallFailed("x", signed_out=True)})
    code, _, err = _mine(["--mine", "--aws-profile", "appsec"], capsys, run=run, saved=saved)
    assert code == 1 and "Run `threatlint aws login --profile appsec`" in err


def test_mine_needs_to_list_network_interfaces_for_resources(saved, capsys):
    run = _account(
        {("ec2", "describe-network-interfaces"): acct.CallFailed("no permission to check")}
    )
    code, _, err = _mine(["--mine"], capsys, run=run, saved=saved)
    assert code == 1 and "ec2:DescribeNetworkInterfaces" in err
    code, out, err = _mine(["--mine", "services"], capsys, run=run, saved=saved)
    assert code == 0 and "not determined: EC2" in err and "15.181.112.0/22" not in out


@pytest.mark.parametrize(
    "stderr, reason, signed_out",
    [
        (
            "Error when retrieving token from sso: Token has expired and refresh failed",
            "sign-in",
            True,
        ),
        ("The config profile (nope) could not be found", "sign-in", True),
        (
            "An error occurred (AccessDeniedException) when calling ListTables: User arn:aws:iam::1:x",
            "no permission",
            False,
        ),
        (
            "An error occurred (UnauthorizedOperation) when calling DescribeAddresses",
            "no permission",
            False,
        ),
        (
            "aws: error: argument operation: Invalid choice, valid choices are:",
            "update AWS CLI",
            False,
        ),
        ("Could not connect to the endpoint URL: https://efs.x", "unreachable", False),
        ("something else entirely 111122223333", "the AWS call failed", False),
    ],
)
def test_aws_errors_are_classified_without_echoing_aws_output(stderr, reason, signed_out):
    failure = acct.classify(stderr)
    assert reason in failure.reason and failure.signed_out is signed_out
    assert "arn:" not in failure.reason and "111122223333" not in failure.reason


def test_runner_uses_the_profile_json_output_and_no_pager(monkeypatch):
    seen = []

    def fake_run(command, **kwargs):
        seen.append((command, kwargs["shell"], kwargs["timeout"], kwargs["env"]))
        return types.SimpleNamespace(returncode=0, stdout='{"Account": "1"}', stderr="")

    monkeypatch.setattr(acct.shutil, "which", lambda name: "/usr/bin/aws")
    monkeypatch.setattr(acct.tls, "tool_env", lambda: {"PATH": "/usr/bin"})
    monkeypatch.setattr(acct.subprocess, "run", fake_run)
    assert acct.aws_runner("appsec")(["sts", "get-caller-identity"]) == {"Account": "1"}
    assert seen == [
        (
            [
                "/usr/bin/aws",
                "sts",
                "get-caller-identity",
                "--output",
                "json",
                "--no-cli-pager",
                "--profile",
                "appsec",
            ],
            False,
            120,
            {"PATH": "/usr/bin"},
        )
    ]
    monkeypatch.setattr(acct.shutil, "which", lambda name: None)
    with pytest.raises(acct.AccountError, match="AWS CLI v2 was not found"):
        acct.aws_runner(None)


def test_edge_ranges_stay_in_the_partition():
    network = ipaddress.ip_network
    document = ipr.Document(
        "1",
        "now",
        [
            (network("13.32.0.0/15"), "GLOBAL", "CLOUDFRONT", "GLOBAL"),
            (network("15.177.0.0/18"), "us-east-1", "ROUTE53_HEALTHCHECKS", "us-east-1"),
            (network("52.80.0.0/16"), "cn-north-1", "ROUTE53_HEALTHCHECKS", "cn-north-1"),
            (network("52.61.0.0/16"), "us-gov-west-1", "ROUTE53_HEALTHCHECKS", "us-gov-west-1"),
        ],
    )
    assert ipr.edge_regions(document, ["us-west-2"]) == ["GLOBAL", "us-east-1"]
    assert ipr.edge_regions(document, ["cn-northwest-1"]) == ["cn-north-1"]
    assert ipr.edge_regions(document, ["us-gov-east-1"]) == ["us-gov-west-1"]

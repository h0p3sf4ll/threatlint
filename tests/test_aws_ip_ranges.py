"""threatlint aws ip-ranges: region default, de-duplication, filters, collapsing, output, and download bounds."""

import io
import json
import urllib.error

import pytest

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
    }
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
        "prefix,ip_version,regions,network_border_groups,services\n"
        "3.5.76.0/23,4,us-west-2,us-west-2,AMAZON S3\n"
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

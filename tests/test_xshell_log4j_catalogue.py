"""Feature: the *-Shell skill, the detector role, the deterministic detector and the Workbench agree.

The skill `threatlint-xshell-detection` holds the *-2Shell and *-4Shell catalogue a model reads,
the role `appsec-xshell-detector` repeats the recommended Log4j versions, `threatlint.detect_xshell`
holds the ranges the detector reports from, and the Workbench's fleet review and MCP tool name the
same families. Nothing else ties them together, so these scenarios read the canonical files and
the detector's catalogue and fail when one of them drifts.
"""

import re
from pathlib import Path

from threatlint.detect_xshell import advisories, scanner

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "src" / "threatlint" / "data"
SKILL = DATA / "skills" / "threatlint-xshell-detection" / "SKILL.md"
ROLE = DATA / "agents" / "appsec-xshell-detector.md"
VERSION = re.compile(r"\d+(?:\.\d+)+")

# Rows of the skill's table whose first fixed versions the detector does not hold yet. Each entry
# is a known disagreement, not an approval; closing it means deleting the entry.
KNOWN_DISAGREEMENTS = {
    # Sign-off item CON-08 (on hold): the detector's log4j-followups ranges still end at 2.3.1,
    # 2.12.3 and 2.17.0, while the skill gives 2.3.2, 2.12.4 and 2.17.1 for CVE-2021-44832.
    "CVE-2021-44832",
}


def flat(path):
    return " ".join(path.read_text(encoding="utf-8").split())


def skill_targets():
    match = re.search(
        r"Recommended Log4j targets: (\S+) or later on Java 8\+, (\S+) on Java 7, (\S+) on Java 6 ",
        flat(SKILL),
    )
    assert match, "the skill's recommended Log4j targets sentence is missing"
    return match.groups()


def role_targets():
    match = re.search(
        r"\(for Log4j: (\S+)\+ on Java 8, (\S+) on Java 7, (\S+) on Java 6\)", flat(ROLE)
    )
    assert match, "the role's Log4j upgrade sentence is missing"
    return match.groups()


def catalogue_rows():
    text = SKILL.read_text(encoding="utf-8")
    section = text.split("## Verified advisory catalog: *-4Shell (Java)", 1)[1].split("\n## ", 1)[0]
    rows = {}
    for line in section.splitlines():
        if not line.startswith("| CVE-"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        cve = re.match(r"CVE-\d{4}-\d+", cells[0]).group(0)
        rows[cve] = set(VERSION.findall(cells[3]))
    return rows


def detector_fixed(cve):
    return {
        line.fixed
        for item in advisories.ADVISORIES
        if cve in item.cves
        for line in item.lines
        if line.fixed and not line.eol
    }


def test_given_the_role_and_the_skill_when_their_log4j_targets_are_read_then_they_are_the_same():
    assert role_targets() == skill_targets()


def test_given_the_log4j_advisories_when_their_advice_is_read_then_it_names_the_skill_targets():
    java8, java7, java6 = skill_targets()
    advice = (
        f"Upgrade log4j-core to {java8} or later (Java 8+), {java7} (Java 7) or {java6} (Java 6)"
    )
    log4j = [item for item in advisories.ADVISORIES if advisories.LOG4J_CORE in item.packages]
    assert [item.key for item in log4j] == [
        "log4shell-rce",
        "log4j-context-lookup-rce",
        "log4j-followups",
    ]
    assert all(item.remediation.startswith(advice) for item in log4j)


def test_given_the_4shell_catalogue_when_each_cve_row_is_read_then_it_has_the_detector_fixes():
    rows = catalogue_rows()
    # One row per CVE: the four Log4j records are split since CON-06.
    assert sorted(rows) == [
        "CVE-2021-44228",
        "CVE-2021-44832",
        "CVE-2021-45046",
        "CVE-2021-45105",
        "CVE-2022-22965",
        "CVE-2022-42889",
        "CVE-2026-114938",
    ]
    drift = {
        cve: (sorted(versions), sorted(detector_fixed(cve)))
        for cve, versions in rows.items()
        if cve not in KNOWN_DISAGREEMENTS and versions != detector_fixed(cve)
    }
    assert drift == {}


def test_given_a_listed_disagreement_when_checked_then_skill_and_detector_still_differ():
    rows = catalogue_rows()
    for cve in KNOWN_DISAGREEMENTS:
        assert cve in rows and rows[cve] != detector_fixed(cve), f"{cve}: delete its entry"


def test_given_a_vulnerable_log4j_core_when_scanned_then_its_finding_cites_page_and_cve_record(
    tmp_path,
):
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>"
        "<version>2.14.1</version>"
        "</dependency></dependencies></project>\n",
        encoding="utf-8",
    )
    result = scanner.scan_path(str(tmp_path))
    log4j = [f for f in result.findings if f["package"] == advisories.LOG4J_CORE]
    assert len(log4j) == 1 and "CVE-2021-44832" in log4j[0]["cves"]
    assert log4j[0]["sources"] == [
        "https://logging.apache.org/security.html",
        "https://cveawg.mitre.org/api/cve/CVE-2021-44832",
    ]


def catalogue_text():
    """The skill's three verified catalogue sections, the text before its procedure."""
    return SKILL.read_text(encoding="utf-8").split("\n## Procedure", 1)[0]


def test_given_the_skill_and_the_detector_when_their_cves_are_listed_then_they_are_the_same():
    skill = set(re.findall(r"CVE-\d{4}-\d+", catalogue_text()))
    detector = {cve for item in advisories.ADVISORIES for cve in item.cves}
    assert skill == detector
    assert len(detector) == 20


# The *-Shell nicknames every surface names: the skill and the role a model reads, the detector's
# advisory titles, and the Workbench's fleet review prompt, MCP tool description and page.
FAMILIES = {
    "React2Shell",
    "PHP2Shell",
    "WP2Shell",
    "Node2Shell",
    "Log4Shell",
    "Spring4Shell",
    "Text4Shell",
    "Java4Shell",
}
NICKNAME = re.compile(r"\b[A-Za-z0-9]+[24]Shell\b")
FAMILY_SURFACES = (
    SKILL,
    ROLE,
    ROOT / "web" / "lib" / "two-shell-fleet.cjs",
    ROOT / "web" / "lib" / "mcp-two-shell.cjs",
    ROOT / "web" / "public" / "index.html",
)


def test_given_each_surface_when_its_shell_nicknames_are_listed_then_they_are_the_same_families():
    for path in FAMILY_SURFACES:
        found = set(NICKNAME.findall(path.read_text(encoding="utf-8")))
        assert found == FAMILIES, path.relative_to(ROOT).as_posix()
    titles = {name for item in advisories.ADVISORIES for name in NICKNAME.findall(item.title)}
    assert titles == FAMILIES


# Each *-2Shell row of the skill (by the start of its first cell) and the detector advisories it
# describes.
TWO_SHELL_ROWS = {
    "CVE-2025-55182 React2Shell": ("react2shell-rce",),
    "CVE-2025-55184, CVE-2025-67779": ("react-rsc-followups",),
    "CVE-2025-66478 Next.js App Router RCE": ("next-react2shell",),
    "Next.js RSC DoS and source-exposure follow-ups": ("next-rsc-followups",),
    "RedwoodSDK before the fix": ("rwsdk-react2shell",),
    "CVE-2026-109618, CVE-2026-109619 PHP2Shell": ("php2shell-rce",),
    "CVE-2026-115560 PHP session serializer": ("php-session-serializer-rce",),
    "CVE-2026-63030 WP2Shell": ("wp2shell-rce",),
    "CVE-2026-60137 WP2Shell chain half": ("wordpress-wp-query-sqli",),
    "CVE-2026-111497 Node2Shell": ("node2shell-brotli", "node2shell-brotli-python"),
    "CVE-2026-126187 RSC Flight": ("react-rsc-typed-array-rce", "next-rsc-typed-array-rce"),
}
# A fixed version as one token: 15.6.0-canary.58 never matches 15.6.0-canary.5, 2.3.1 never 2.3.10.
FIXED_TOKEN = re.compile(r"(?<![\w.-])\d+(?:\.\d+)+(?:-[A-Za-z]+\d*(?:\.\d+)*)?(?![\w-])")
# Today's differences between a row's "First fixed" cell and its advisories' fixed lines. Each is
# a known difference, not an approval; closing one means deleting its entry.
DETECTOR_ONLY = {
    # The skill names the two Next.js canaries of CVE-2025-66478 but not these follow-up canaries.
    "Next.js RSC DoS and source-exposure follow-ups": {"15.6.0-canary.61", "16.1.0-canary.19"},
    # The skill spells the WordPress pre-release 7.1-beta2.
    "CVE-2026-63030 WP2Shell": {"7.1.0-beta2"},
}
SKILL_ONLY = {
    # "14.3 canaries move to the latest 14.x stable": the detector line has no fix.
    "CVE-2025-66478 Next.js App Router RCE": {"14.3"},
    # "8.1 and older: no fix": end-of-life lines in the detector.
    "CVE-2026-109618, CVE-2026-109619 PHP2Shell": {"8.1"},
    # 8.6.0 is the first release of its line; the detector has no 8.6 line.
    "CVE-2026-115560 PHP session serializer": {"8.1", "8.6.0"},
    "CVE-2026-63030 WP2Shell": {"7.1-beta2"},
    # brotlicffi's first fixed release; the detector shares the brotli lines (1.2.1) for both.
    "CVE-2026-111497 Node2Shell": {"1.2.1.0"},
}


def two_shell_rows():
    rows = {}
    for heading in (
        "## Verified advisory catalog: *-2Shell (JavaScript)",
        "## Verified 2026 additions: *-2Shell",
    ):
        section = catalogue_text().split(heading, 1)[1].split("\n## ", 1)[0]
        for line in section.splitlines():
            if not line.startswith("| ") or line.startswith(("| Advisory |", "| --- |")):
                continue
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            (label,) = [name for name in TWO_SHELL_ROWS if cells[0].startswith(name)]
            rows[label] = set(FIXED_TOKEN.findall(cells[3]))
    return rows


def test_given_the_2shell_rows_when_compared_with_the_detector_then_only_the_known_differences_remain():
    keys = [key for keys in TWO_SHELL_ROWS.values() for key in keys]
    two_shell = [item.key for item in advisories.ADVISORIES if item.family == "2Shell"]
    assert sorted(keys) == sorted(two_shell)
    rows = two_shell_rows()
    assert sorted(rows) == sorted(TWO_SHELL_ROWS)
    by_key = {item.key: item for item in advisories.ADVISORIES}
    detector_only, skill_only = {}, {}
    for label, versions in rows.items():
        fixed = {
            line.fixed
            for key in TWO_SHELL_ROWS[label]
            for line in by_key[key].lines
            if line.fixed and not line.eol
        }
        if fixed - versions:
            detector_only[label] = fixed - versions
        if versions - fixed:
            skill_only[label] = versions - fixed
    assert detector_only == DETECTOR_ONLY
    assert skill_only == SKILL_ONLY


def _log4j_findings(tmp_path, version):
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>"
        f"<version>{version}</version>"
        "</dependency></dependencies></project>\n",
        encoding="utf-8",
    )
    result = scanner.scan_path(str(tmp_path))
    return [
        (finding["advisory"], finding["related"], finding["cves"], finding["fixedIn"])
        for finding in result.findings
        if finding["package"] == advisories.LOG4J_CORE
    ]


def test_given_log4j_core_around_the_followup_fixes_when_scanned_then_the_advisory_keys_are_today_s(
    tmp_path,
):
    # The detector's JSON names the advisory and the related ones by key; splitting
    # log4j-followups (sign-off item CON-08, on hold) would change these values.
    assert _log4j_findings(tmp_path, "2.14.1") == [
        (
            "log4shell-rce",
            ["log4j-context-lookup-rce", "log4j-followups"],
            ["CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105", "CVE-2021-44832"],
            "2.17.0",
        )
    ]
    assert _log4j_findings(tmp_path, "2.16.0") == [
        ("log4j-followups", [], ["CVE-2021-45105", "CVE-2021-44832"], "2.17.0")
    ]
    assert _log4j_findings(tmp_path, "2.17.0") == []
    assert _log4j_findings(tmp_path, "2.17.1") == []

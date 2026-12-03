"""Feature: the *-Shell skill, the detector role and the deterministic detector agree on Log4j.

The skill `threatlint-xshell-detection` holds the *-4Shell catalogue a model reads, the role
`appsec-xshell-detector` repeats the recommended Log4j versions, and `threatlint.detect_xshell`
holds the ranges the detector reports from. Nothing else ties them together, so these scenarios
read the canonical files and the detector's catalogue and fail when one of them drifts.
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

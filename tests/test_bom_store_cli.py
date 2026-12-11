"""Feature: `threatlint bom` stores documents in any folder or file the user names, or in a saved default.

The destination rules (--output, --output-dir, THREATLINT_BOM_DIR, the saved folder, the current directory),
the never-overwrite naming, the `bom store` command, git facts read from files, and the SBOM documents
themselves are checked through the CLI, the way a user runs them. THREATLINT_HOME is private to each test
(tests/conftest.py), so the saved folder never touches the developer's own settings.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest

from threatlint.bom import cyclonedx, packages, source, spdx, store
from threatlint.bom.cli import cmd_bom
from threatlint.bom.meta import Subject, created_at

NPM_LOCK = json.dumps(
    {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"react": "^19"}},
            "node_modules/react": {"version": "19.0.1", "license": "MIT"},
            "node_modules/jest": {
                "version": "29.7.0",
                "dev": True,
                "license": "SEE LICENSE IN LICENSE",
            },
        },
    },
    indent=2,
)


@pytest.fixture
def checkout(tmp_path) -> Path:
    root = tmp_path / "My App"
    (root / ".git" / "refs" / "heads" / "feature").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/feature/bom\n", encoding="utf-8")
    (root / ".git" / "refs" / "heads" / "feature" / "bom").write_text(
        "a" * 40 + "\n", encoding="utf-8"
    )
    (root / "package-lock.json").write_text(NPM_LOCK, encoding="utf-8")
    (root / "src").mkdir()
    (root / "src" / "ai.py").write_text('MODEL = "claude-sonnet-4-5"\n', encoding="utf-8")
    return root


def run(*argv: str) -> int:
    from threatlint import cli

    return cmd_bom(cli.build_parser().parse_args(["bom", *argv]))


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    monkeypatch.delenv(store.ENV_DIRECTORY, raising=False)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1765400000")  # 2025-12-10T20:53:20Z


# ─── destinations ───────────────────────────────────────────────────────────


def test_given_an_output_dir_anywhere_on_disk_when_collected_then_it_is_created_and_holds_named_documents(
    checkout, tmp_path, capsys
):
    target = tmp_path / "deep" / "new" / "folder"
    assert (
        run(
            "collect", "--path", str(checkout), "--sbom-format", "both", "--output-dir", str(target)
        )
        == 0
    )
    names = sorted(path.name for path in target.iterdir())
    assert names == [
        "my-app-feature-bom-aibom-2025-12-10T205320Z.cdx.json",
        "my-app-feature-bom-sbom-2025-12-10T205320Z.cdx.json",
        "my-app-feature-bom-sbom-2025-12-10T205320Z.spdx.json",
    ]
    out = capsys.readouterr()
    assert (
        sorted(Path(line).name for line in out.out.splitlines()) == names
    )  # paths on stdout, for scripts
    assert "SBOM (SPDX 2.3): 2 components from 1 dependency file" in out.err
    assert "AIBOM (CycloneDX 1.6): 0 AI libraries, 1 model" in out.err


def test_given_a_name_already_taken_when_collected_again_then_the_earlier_document_is_kept(
    checkout, tmp_path
):
    target = tmp_path / "boms"
    assert run("sbom", "--path", str(checkout), "--output-dir", str(target)) == 0
    first = next(target.iterdir())
    before = first.read_text(encoding="utf-8")
    assert run("sbom", "--path", str(checkout), "--output-dir", str(target)) == 0
    names = {path.name for path in target.iterdir()}
    assert names == {first.name, first.name.replace(".cdx.json", "-2.cdx.json")}
    assert first.read_text(encoding="utf-8") == before
    assert not [path for path in target.iterdir() if path.name.startswith(".threatlint-")]


def test_given_an_exact_output_file_when_collected_then_that_file_is_written_and_replaced_next_time(
    checkout, tmp_path
):
    target = tmp_path / "reports" / "sbom.spdx.json"
    target.parent.mkdir()
    target.write_text("old", encoding="utf-8")
    assert run("sbom", "--path", str(checkout), "--format", "spdx", "--output", str(target)) == 0
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["spdxVersion"] == "SPDX-2.3"
    assert sorted(path.name for path in target.parent.iterdir()) == ["sbom.spdx.json"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_given_a_umask_when_a_document_is_written_then_it_gets_the_mode_open_would_give(
    checkout, tmp_path
):
    old = os.umask(0o022)
    try:
        assert run("sbom", "--path", str(checkout), "--output", str(tmp_path / "a.json")) == 0
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "a.json").stat().st_mode) == 0o644


def test_given_output_dash_when_collected_then_the_document_goes_to_standard_output(
    checkout, capsys
):
    assert run("sbom", "--path", str(checkout), "--output", "-") == 0
    out = capsys.readouterr()
    assert json.loads(out.out)["bomFormat"] == "CycloneDX"
    assert "SBOM (CycloneDX 1.6): 2 components" in out.err


@pytest.mark.parametrize(
    "argv,message",
    [
        (["sbom", "--format", "both", "--output", "x.json"], "--format both writes two documents"),
        (["sbom", "--path", "does-not-exist"], "is not a folder"),
        (["aibom", "--max-hash-mb", "-1"], "--max-hash-mb cannot be negative"),
    ],
)
def test_given_a_request_that_cannot_be_met_when_run_then_it_exits_1_with_a_reason(
    argv, message, tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    assert run(*argv) == 1
    err = capsys.readouterr().err
    assert message in err and "Traceback" not in err


def test_given_an_output_that_is_a_folder_or_under_a_file_when_run_then_it_is_refused(
    checkout, tmp_path, capsys
):
    (tmp_path / "file").write_text("x", encoding="utf-8")
    assert run("sbom", "--path", str(checkout), "--output", str(tmp_path)) == 1
    assert "use --output-dir" in capsys.readouterr().err
    assert run("sbom", "--path", str(checkout), "--output-dir", str(tmp_path / "file")) == 1
    assert "is not a folder" in capsys.readouterr().err


def test_given_each_setting_when_resolved_then_the_first_that_applies_wins(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert store.resolve().origin == "current directory"
    saved = store.save_directory(str(tmp_path / "saved"))
    assert store.resolve() == store.Destination(saved, None, "saved")
    monkeypatch.setenv(store.ENV_DIRECTORY, str(tmp_path / "env"))
    assert store.resolve().origin == store.ENV_DIRECTORY
    assert (
        store.resolve(output_dir=str(tmp_path / "flag")).directory == (tmp_path / "flag").resolve()
    )
    assert store.resolve(output=str(tmp_path / "f.json")).file == (tmp_path / "f.json").resolve()
    assert store.resolve(output="-").stdout


def test_given_a_home_relative_or_variable_path_when_resolved_then_it_is_expanded(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("BOM_ROOT", str(tmp_path / "var"))
    assert store.resolve(output_dir="~/boms").directory == (tmp_path / "boms").resolve()
    assert store.resolve(output_dir="$BOM_ROOT/x").directory == (tmp_path / "var" / "x").resolve()


# ─── bom store ──────────────────────────────────────────────────────────────


def test_given_bom_store_when_set_shown_and_cleared_then_collections_follow_the_saved_folder(
    checkout, tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "Security BOMs"
    assert run("store", "--set", str(folder)) == 0
    assert folder.is_dir()
    assert capsys.readouterr().out.strip() == str(folder.resolve())
    config = Path(os.environ["THREATLINT_HOME"]) / "bom.json"
    assert json.loads(config.read_text(encoding="utf-8")) == {"directory": str(folder.resolve())}

    assert run("store") == 0
    shown = capsys.readouterr()
    assert shown.out.strip() == str(folder.resolve()) and "saved in" in shown.err

    assert run("aibom", "--path", str(checkout)) == 0
    assert [path.suffix for path in folder.iterdir()] == [".json"]

    monkeypatch.setenv(store.ENV_DIRECTORY, str(tmp_path / "env"))
    assert run("store", "--set", str(folder)) == 0
    assert "takes precedence" in capsys.readouterr().err
    monkeypatch.delenv(store.ENV_DIRECTORY)

    assert run("store", "--clear") == 0
    assert not config.exists()
    assert run("store") == 0
    assert capsys.readouterr().out.strip().endswith(str(tmp_path.resolve()))


# ─── git facts, from files ──────────────────────────────────────────────────


def test_given_git_metadata_shapes_when_read_then_branch_and_commit_come_from_files(tmp_path):
    packed = tmp_path / "packed"
    (packed / ".git").mkdir(parents=True)
    (packed / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (packed / ".git" / "packed-refs").write_text(
        "# pack-refs with: peeled\n" + "b" * 40 + " refs/heads/main\n", encoding="utf-8"
    )
    assert source.git_facts(packed) == source.GitFacts("main", "b" * 40)

    detached = tmp_path / "detached"
    (detached / ".git").mkdir(parents=True)
    (detached / ".git" / "HEAD").write_text("c" * 40 + "\n", encoding="utf-8")
    assert source.git_facts(detached) == source.GitFacts(None, "c" * 40)

    common = tmp_path / "main-repo" / ".git"
    worktree_git = common / "worktrees" / "wt"
    worktree_git.mkdir(parents=True)
    (worktree_git / "HEAD").write_text("ref: refs/heads/topic\n", encoding="utf-8")
    (worktree_git / "commondir").write_text("../..\n", encoding="utf-8")
    (common / "refs" / "heads").mkdir(parents=True)
    (common / "refs" / "heads" / "topic").write_text("d" * 40 + "\n", encoding="utf-8")
    worktree = tmp_path / "wt"
    worktree.mkdir()
    (worktree / ".git").write_text(f"gitdir: {worktree_git}\n", encoding="utf-8")
    assert source.git_facts(worktree) == source.GitFacts("topic", "d" * 40)

    service = packed / "services" / "payments"
    service.mkdir(parents=True)
    assert source.git_facts(service) == source.GitFacts(
        "main", "b" * 40
    )  # a folder inside a checkout

    hostile = tmp_path / "hostile"
    (hostile / ".git").mkdir(parents=True)
    (hostile / ".git" / "HEAD").write_text(
        "ref: refs/heads/../../../../etc/passwd\n", encoding="utf-8"
    )
    assert source.git_facts(hostile).commit is None
    assert source.git_facts(tmp_path / "missing") == source.GitFacts()


# ─── documents ──────────────────────────────────────────────────────────────


def _components(checkout: Path):
    return packages.collect(checkout, source.walk(checkout).files)


def test_given_a_checkout_when_its_cyclonedx_sbom_is_built_then_it_carries_evidence_scope_and_subject(
    checkout,
):
    components, sources = _components(checkout)
    subject = Subject("My App", "feature/bom", "a" * 40)
    document = cyclonedx.sbom(subject, components, sources, created_at())
    assert document["$schema"] == cyclonedx.SCHEMA and document["specVersion"] == "1.6"
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", document["serialNumber"])
    assert document["metadata"]["timestamp"] == "2025-12-10T20:53:20Z"
    assert document["metadata"]["component"] == {
        "type": "application",
        "bom-ref": "root",
        "name": "My App",
        "version": "a" * 12,
    }
    react, jest = sorted(document["components"], key=lambda c: c["name"], reverse=True)
    assert react["purl"] == "pkg:npm/react@19.0.1" and "scope" not in react
    assert react["licenses"] == [{"expression": "MIT"}]
    assert react["evidence"]["occurrences"] == [{"location": "package-lock.json", "line": 9}]
    assert jest["scope"] == "excluded"
    assert jest["licenses"] == [{"license": {"name": "SEE LICENSE IN LICENSE"}}]
    properties = {
        p["value"]
        for p in document["metadata"]["properties"]
        if p["name"] == "threatlint:source-file"
    }
    assert properties == {"package-lock.json (package-lock.json): read, 2 packages"}


def test_given_a_checkout_when_its_spdx_sbom_is_built_then_relationships_and_licenses_validate(
    checkout,
):
    components, _ = _components(checkout)
    first = spdx.sbom(Subject("My App"), components, created_at())
    second = spdx.sbom(Subject("My App"), components, created_at())
    assert first["documentNamespace"] != second["documentNamespace"]
    assert first["documentNamespace"].startswith("https://threatlint.dev/spdxdocs/My-App-")
    packages_by_name = {package["name"]: package for package in first["packages"]}
    assert packages_by_name["react"]["licenseDeclared"] == "MIT"
    assert packages_by_name["jest"]["licenseDeclared"] == "NOASSERTION"
    assert packages_by_name["jest"]["licenseComments"] == "Declared as: SEE LICENSE IN LICENSE"
    ids = {package["SPDXID"] for package in first["packages"]} | {"SPDXRef-DOCUMENT"}
    assert all(re.fullmatch(r"SPDXRef-[A-Za-z0-9.-]+", spdx_id) for spdx_id in ids)
    kinds = {
        (r["relationshipType"], r["spdxElementId"] == "SPDXRef-Root")
        for r in first["relationships"]
    }
    assert kinds == {("DESCRIBES", False), ("DEPENDS_ON", True), ("DEV_DEPENDENCY_OF", False)}
    for relationship in first["relationships"]:
        assert {relationship["spdxElementId"], relationship["relatedSpdxElement"]} <= ids


@pytest.mark.parametrize(
    "licenses,expected",
    [
        (["MIT"], "MIT"),
        (["(MIT OR Apache-2.0)"], "(MIT OR Apache-2.0)"),
        (["Apache-2.0 WITH LLVM-exception"], "Apache-2.0 WITH LLVM-exception"),
        (["MIT", "ISC"], "(MIT) AND (ISC)"),
        (["GPL-2.0+"], "GPL-2.0+"),
        (["Custom"], None),
        ([], None),
    ],
)
def test_given_declared_licenses_when_converted_then_only_known_spdx_identifiers_are_kept(
    licenses, expected
):
    assert spdx.license_expression(licenses) == expected


def test_given_dev_dependencies_excluded_when_collected_then_neither_document_lists_them(
    checkout, tmp_path
):
    assert (
        run(
            "collect", "--path", str(checkout), "--exclude-dev", "--output-dir", str(tmp_path / "o")
        )
        == 0
    )
    for path in (tmp_path / "o").iterdir():
        assert "jest" not in path.read_text(encoding="utf-8")


def test_given_documents_stored_inside_the_checkout_when_collected_again_then_they_are_not_read_as_evidence(
    checkout, monkeypatch
):
    monkeypatch.chdir(
        checkout
    )  # the default destination: the current directory, inside the checkout
    assert run("collect", "--sbom-format", "both") == 0
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1765400100")
    assert run("aibom") == 0
    latest = max(checkout.glob("*-aibom-*.cdx.json"), key=lambda path: path.name)
    model = next(c for c in json.loads(latest.read_text(encoding="utf-8"))["components"])
    assert model["evidence"]["occurrences"] == [{"location": "src/ai.py", "line": 1}]

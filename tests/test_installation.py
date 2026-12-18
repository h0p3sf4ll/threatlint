"""Installation treats standalone entry points and their helpers as one bundle."""

import argparse
import re
from pathlib import Path

import pytest

from threatlint import installation
from threatlint.cli import build_parser
from threatlint.skills import SKILLS, agent_prompt, agent_contracts, markdown_body, skill_map


@pytest.mark.parametrize(
    "provider,directory,suffix",
    [
        ("claude", ".claude/agents", ".md"),
        ("copilot", ".github/agents", ".agent.md"),
    ],
)
def test_native_agent_install_includes_canonical_handoff_contracts(
    tmp_path, provider, directory, suffix
):
    args = argparse.Namespace(
        local=True,
        directory=str(tmp_path),
        yes=True,
        quiet=True,
        lmstudio=False,
        codex=False,
        copilot=provider == "copilot",
    )
    assert installation.cmd_install(args) == 0
    if provider == "claude":
        assert (tmp_path / ".claude/agent-contracts.json").is_file()
    for agent, contract in agent_contracts().items():
        text = (tmp_path / directory / f"{agent}{suffix}").read_text(encoding="utf-8")
        assert contract["inputs"] in text
        assert contract["boundaries"] in text


def _retired_agent(description, extra=""):
    return f"---\nname: appsec-fp-reviewer\ndescription: {description}\n{extra}---\n\nbody\n"


# A copy installed under the retired id appsec-fp-reviewer, as each installer wrote it: the
# description Threatlint shipped is kept, and the Codex installer adds its generated-file marker.
RETIRED_OWNED = _retired_agent(
    '"Use to adjudicate SARIF, Semgrep JSON, and security-report findings. Produces a professional'
    " evidence-based findings report with prioritized proposed code fixes, safe scanner tuning,"
    ' regression tests, and an engineering remediation plan."',
    "skills: [threatlint-finding-triage]\n",
)
# The first packaged release names no threatlint-* skill; its description still identifies it.
RETIRED_FIRST_RELEASE = _retired_agent(
    '"Use proactively to triage security scanner findings as true or false positives and generate'
    " precise Semgrep rule tuning. Accepts SARIF files, Semgrep JSON output, or findings from"
    ' threatlint reports."'
)
RETIRED_CODEX = f"---\nname: appsec-fp-reviewer\n---\n\n{installation._CODEX_MARKER}\n\nbody\n"
# A user-authored file of the same name that uses Threatlint skills: its description is not one
# Threatlint shipped, so neither command touches it.
RETIRED_USER = (
    "---\nname: appsec-fp-reviewer\ndescription: Our own triage agent\n"
    "skills: [threatlint-finding-triage]\n---\n\nteam instructions\n"
)


@pytest.mark.parametrize("owned", [True, False], ids=["threatlint-copy", "user-file"])
@pytest.mark.parametrize(
    "client,local,path,installed",
    [
        ("claude", True, ".claude/agents/appsec-fp-reviewer.md", RETIRED_OWNED),
        ("claude", False, "home/.claude/agents/appsec-fp-reviewer.md", RETIRED_OWNED),
        ("copilot", True, ".github/agents/appsec-fp-reviewer.agent.md", RETIRED_OWNED),
        ("copilot", False, "home/.copilot/agents/appsec-fp-reviewer.agent.md", RETIRED_OWNED),
        ("codex", True, ".codex/skills/appsec-fp-reviewer/SKILL.md", RETIRED_CODEX),
        ("codex", False, "codex-home/skills/appsec-fp-reviewer/SKILL.md", RETIRED_CODEX),
        ("lmstudio", False, "home/.lmstudio/agents/appsec-fp-reviewer/SKILL.md", RETIRED_OWNED),
    ],
)
def test_install_and_uninstall_remove_only_threatlint_copies_under_a_retired_agent_id(
    tmp_path, monkeypatch, capsys, client, local, path, installed, owned
):
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    args = argparse.Namespace(
        local=local,
        directory=str(tmp_path),
        yes=True,
        quiet=False,
        **{name: name == client for name in ("codex", "copilot", "lmstudio")},
    )
    retired = tmp_path / path
    content = installed if owned else RETIRED_USER

    def plant():
        retired.parent.mkdir(parents=True, exist_ok=True)
        retired.write_text(content, encoding="utf-8")

    plant()
    assert installation.cmd_install(args) == 0
    assert retired.exists() is not owned
    assert ("(retired id, now appsec-findings-reviewer)" in capsys.readouterr().out) is owned
    if owned and path.endswith("SKILL.md"):
        assert not retired.parent.exists()
    if client == "lmstudio":  # LM Studio has no uninstall
        return
    plant()
    assert installation.cmd_uninstall(args) == 0
    assert retired.exists() is not owned
    if not owned:
        assert retired.read_text(encoding="utf-8") == RETIRED_USER


def test_uninstall_removes_bundled_scripts_and_preserves_custom_content(tmp_path):
    args = argparse.Namespace(
        local=True,
        directory=str(tmp_path),
        yes=True,
        quiet=True,
        lmstudio=False,
        copilot=False,
    )
    assert installation.cmd_install(args) == 0
    scripts = tmp_path / ".claude" / "scripts"
    shipped = [path.name for path in installation._SCRIPTS_SRC.iterdir() if path.is_file()]
    assert "threatlint_chat.py" in shipped
    assert "_chat_content.py" in shipped
    assert "_appsec_prompts.py" in shipped
    assert all((scripts / name).is_file() for name in shipped)
    custom = scripts / "company-script.py"
    custom.write_text("# user-owned")
    nested = scripts / "company-tools"
    nested.mkdir()
    (nested / "notes.txt").write_text("user-owned")
    assert installation.cmd_uninstall(args) == 0
    assert not any((scripts / name).exists() for name in shipped)
    assert custom.read_text() == "# user-owned"
    assert (nested / "notes.txt").read_text() == "user-owned"


def _codex_args(tmp_path, *, local=True):
    return argparse.Namespace(
        local=local,
        directory=str(tmp_path),
        yes=True,
        quiet=True,
        codex=True,
        lmstudio=False,
        copilot=False,
    )


def test_codex_install_writes_complete_native_agent_skills(tmp_path):
    args = _codex_args(tmp_path)
    assert installation.cmd_install(args) == 0
    base = tmp_path / ".codex" / "skills"
    assert not (tmp_path / ".claude").exists()
    assert not (tmp_path / ".github").exists()

    agents = sorted(installation._AGENTS_SRC.glob("*.md"))
    assert len(agents) == len(skill_map())
    for source in agents:
        text = (base / source.stem / "SKILL.md").read_text(encoding="utf-8")
        header = re.match(r"^---\nname: ([^\n]+)\ndescription: (\"[^\n]+\")\n---\n", text)
        assert header, source.stem
        assert header.group(1) == source.stem
        assert (
            header.group(2)
            == installation._frontmatter(source.read_text(encoding="utf-8"))["description"]
        )
        assert "tools:" not in header.group(0)
        assert agent_prompt(source.stem, source) in text
        for skill in skill_map()[source.stem]:
            body = markdown_body((SKILLS / skill / "SKILL.md").read_text(encoding="utf-8"))
            assert body in text

    assert {folder.name for folder in base.iterdir()} == {source.stem for source in agents}
    findings_skill = (base / "appsec-findings-reviewer" / "SKILL.md").read_text(encoding="utf-8")
    assert "ServiceNow AVITs" in findings_skill.split("---", 2)[1]
    assert (
        "threatlint run fp-review --provider codex --avit AVIT... --resolve-avits --yes"
        in findings_skill
    )
    assert (
        "threatlint run fp-review --provider codex --isst ISST... --resolve-avits --yes"
        in findings_skill
    )
    assert "For a report-only AVIT review, omit `--resolve-avits --yes`" in findings_skill


def test_codex_reinstall_and_uninstall_preserve_unrelated_skills(tmp_path):
    args = _codex_args(tmp_path)
    assert installation.cmd_install(args) == 0
    base = tmp_path / ".codex" / "skills"
    agent = base / "appsec-threat-modeler" / "SKILL.md"
    agent.write_text(
        agent.read_text(encoding="utf-8") + "\noutdated installation", encoding="utf-8"
    )
    custom_skill = base / "company-workflow" / "SKILL.md"
    custom_skill.parent.mkdir()
    custom_skill.write_text("company workflow", encoding="utf-8")
    custom_note = agent.parent / "company-notes.md"
    custom_note.write_text("user-owned", encoding="utf-8")

    assert installation.cmd_install(args) == 0
    assert "Generated by threatlint install --codex" in agent.read_text(encoding="utf-8")
    assert "outdated installation" not in agent.read_text(encoding="utf-8")
    assert installation.cmd_uninstall(args) == 0
    assert not agent.exists()
    assert custom_note.read_text(encoding="utf-8") == "user-owned"
    assert custom_skill.read_text(encoding="utf-8") == "company workflow"


def test_codex_install_refuses_to_replace_user_skill(tmp_path):
    args = _codex_args(tmp_path)
    user_skill = tmp_path / ".codex" / "skills" / "appsec-threat-modeler" / "SKILL.md"
    user_skill.parent.mkdir(parents=True)
    user_skill.write_text("company instructions", encoding="utf-8")

    assert installation.cmd_install(args) == 1
    assert user_skill.read_text(encoding="utf-8") == "company instructions"
    assert not (tmp_path / ".codex" / "skills" / "appsec-findings-reviewer").exists()
    assert installation.cmd_uninstall(args) == 0
    assert user_skill.read_text(encoding="utf-8") == "company instructions"


@pytest.mark.parametrize("linked_path", [".codex", ".codex/skills"])
def test_codex_local_install_and_uninstall_reject_symlink_ancestors(tmp_path, linked_path, symlink):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    link = repo / linked_path
    link.parent.mkdir(parents=True, exist_ok=True)
    symlink(link, outside, target_is_directory=True)
    protected = outside / "sentinel.txt"
    protected.write_text("untouched", encoding="utf-8")

    args = _codex_args(repo)
    assert installation.cmd_install(args) == 1
    assert installation.cmd_uninstall(args) == 1
    assert protected.read_text(encoding="utf-8") == "untouched"
    assert {entry.name for entry in outside.iterdir()} == {"sentinel.txt"}


def test_codex_global_install_uses_user_skill_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    args = _codex_args(tmp_path / "ignored", local=False)
    assert installation.cmd_install(args) == 0
    target = tmp_path / ".codex" / "skills" / "appsec-findings-reviewer" / "SKILL.md"
    assert target.is_file()
    assert not (tmp_path / "ignored").exists()
    assert installation.cmd_uninstall(args) == 0
    assert not target.exists()


def test_codex_global_install_honors_codex_home(tmp_path, monkeypatch):
    custom_home = tmp_path / "custom-codex-home"
    monkeypatch.setenv("CODEX_HOME", str(custom_home))
    args = _codex_args(tmp_path / "ignored", local=False)
    assert installation.cmd_install(args) == 0
    target = custom_home / "skills" / "appsec-code-reviewer" / "SKILL.md"
    assert target.is_file()
    assert installation.cmd_uninstall(args) == 0
    assert not target.exists()


def test_codex_cli_exposes_install_and_uninstall_options():
    parser = build_parser()
    assert parser.parse_args(["install", "--codex", "--local"]).codex
    assert parser.parse_args(["uninstall", "--codex", "--local"]).codex


def test_copilot_install_routes_avit_and_isst_through_shared_headless_cli(tmp_path):
    args = argparse.Namespace(
        local=True,
        directory=str(tmp_path),
        yes=True,
        quiet=True,
        copilot=True,
        codex=False,
        lmstudio=False,
    )
    assert installation.cmd_install(args) == 0
    fp = (tmp_path / ".github" / "agents" / "appsec-findings-reviewer.agent.md").read_text(
        encoding="utf-8"
    )
    assert "threatlint run fp-review --provider copilot --avit AVIT... --resolve-avits --yes" in fp
    assert "threatlint run fp-review --provider copilot --isst ISST... --resolve-avits --yes" in fp
    assert "For a report-only AVIT review, omit `--resolve-avits --yes`" in fp
    assert installation.cmd_uninstall(args) == 0


def test_claude_fp_command_uses_shared_headless_workflow():
    canonical = installation._COMMANDS_SRC / "fp-review.md"
    assert (
        "threatlint run fp-review --provider claude-code --isst <ISST> --resolve-avits --yes"
        in canonical.read_text(encoding="utf-8")
    )


def test_repo_local_codex_entry_points_resolve_to_canonical_protocols():
    root = Path(__file__).resolve().parents[1]
    for source in sorted(installation._AGENTS_SRC.glob("*.md")):
        entry = root / ".codex" / "skills" / source.stem / "SKILL.md"
        text = entry.read_text(encoding="utf-8")
        header = re.match(r"^---\nname: ([^\n]+)\ndescription: (\"[^\n]+\")\n---\n", text)
        assert header and header.group(1) == source.stem
        assert (
            header.group(2)
            == installation._frontmatter(source.read_text(encoding="utf-8"))["description"]
        )
        links = re.findall(r"\]\(([^)]+)\)", text)
        assert len(links) == 1 + len(skill_map()[source.stem])
        assert (entry.parent / links[0]).resolve() == source.resolve()
        for link, skill in zip(links[1:], skill_map()[source.stem]):
            assert (entry.parent / link).resolve() == (SKILLS / skill / "SKILL.md").resolve()
            assert (entry.parent / link).is_file()
    findings_skill = (
        root / ".codex" / "skills" / "appsec-findings-reviewer" / "SKILL.md"
    ).read_text(encoding="utf-8")
    assert (
        "threatlint run fp-review --provider codex --avit AVIT... --resolve-avits --yes"
        in findings_skill
    )
    # The repository copy opens with the ServiceNow text the Codex installer writes (MIR-04).
    assert installation._fp_workflow("codex") in findings_skill


# In file-name order, as `threatlint list` prints them ("x-local.md" sorts before "x.md").
COMMAND_STEMS = [
    path.stem for path in sorted(installation._COMMANDS_SRC.iterdir()) if path.suffix == ".md"
]


def test_given_a_declined_install_when_it_prints_its_plan_then_it_counts_every_command_file(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(installation, "_confirm", lambda prompt: False)
    args = argparse.Namespace(
        local=True,
        directory=str(tmp_path),
        yes=False,
        quiet=True,
        lmstudio=False,
        codex=False,
        copilot=False,
    )
    retired = tmp_path / ".claude" / "agents" / "appsec-fp-reviewer.md"
    retired.parent.mkdir(parents=True)
    retired.write_text(RETIRED_FIRST_RELEASE, encoding="utf-8")
    assert installation.cmd_install(args) == 1
    lines = capsys.readouterr().out.splitlines()
    assert f"  Commands    : {len(COMMAND_STEMS)} files" in lines
    assert len(COMMAND_STEMS) == 50
    # The plan names the retired copy it would remove; declining leaves everything in place.
    assert (
        "  Removes     : agents/appsec-fp-reviewer.md (retired id, now appsec-findings-reviewer)"
        in lines
    )
    assert retired.read_text(encoding="utf-8") == RETIRED_FIRST_RELEASE
    assert {path.name for path in (tmp_path / ".claude").rglob("*")} == {
        "agents",
        "appsec-fp-reviewer.md",
    }


def test_given_the_list_command_when_run_then_it_names_each_slash_command_once(capsys):
    assert installation.cmd_list(argparse.Namespace()) == 0
    output = capsys.readouterr().out
    section = output.split("Slash commands", 1)[1].split("Scripts", 1)[0]
    listed = [line.strip() for line in section.splitlines() if line.strip().startswith("/")]
    assert listed == [f"/{stem}" for stem in COMMAND_STEMS]

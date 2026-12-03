"""Feature: every Python prompt surface is pinned by a readable golden, byte for byte.

scripts/prompt_surfaces.py renders what each Python surface hands a model and compresses it into a
skeleton golden under tests/fixtures/prompts/py.*/: canonical agent and skill text becomes a marker
<<tl:KIND:ARG>>, and everything that makes up the composition stays literal. For every case the
golden must equal the compressed render, and the expanded golden must equal the render, so a bug in
the compression cannot hide a change.

A golden never changes to make a test pass. When a prompt changes on purpose (with the owner's
sign-off), regenerate the goldens and review the diff:

    THREATLINT_UPDATE_PROMPT_GOLDENS=1 PYTHONPATH=src py -3 scripts/prompt_surfaces.py --write-goldens
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "prompt_surfaces.py"
DATA = ROOT / "src" / "threatlint" / "data"
AGENT = "appsec-auth-reviewer"
SKILL = "threatlint-auth-security"
# The same skeleton is expanded by web/tests/prompt-goldens.test.cjs: both kernels share one grammar.
SAMPLE = (
    "<<tl:agent-body:appsec-auth-reviewer>>\n\n## Required Skill Workflows\n\n"
    "### Required skill: threatlint-auth-security\n\n<<tl:skill-body:threatlint-auth-security>>\n\n"
    "## Report Writing\n\n<<tl:report-style>>\n\nInputs: <<tl:contract-inputs:appsec-auth-reviewer>>\n"
    "<<tl:repeat:digits.5>>"
)


@pytest.fixture(scope="module")
def kernel():
    spec = importlib.util.spec_from_file_location("threatlint_prompt_surfaces", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop(spec.name, None)


def _body(path: Path) -> str:
    """The Markdown body as the spec defines it, computed here without the kernel."""
    raw = path.read_text(encoding="utf-8")
    return raw.split("\n---\n", 1)[1].strip() if raw.startswith("---\n") else raw.strip()


def _sample_expansion() -> str:
    import json

    contracts = json.loads((DATA / "agent-contracts.json").read_text(encoding="utf-8"))
    return (
        _body(DATA / "agents" / f"{AGENT}.md")
        + "\n\n## Required Skill Workflows\n\n### Required skill: threatlint-auth-security\n\n"
        + _body(DATA / "skills" / SKILL / "SKILL.md")
        + "\n\n## Report Writing\n\n"
        + contracts["reportStyle"].strip()
        + "\n\nInputs: "
        + contracts["agents"][AGENT]["inputs"]
        + "\n"
        + "0123456789" * 5
    )


def _sample_surface(kernel, allowed=None, inputs=None):
    return kernel.Surface(
        name="py.sample",
        allowed=frozenset(allowed or kernel.KINDS),
        cases=lambda: ("one",),
        render=lambda case: kernel.Rendered(_sample_expansion(), inputs or {}),
        agent_of=lambda case: AGENT,
    )


def test_given_an_agent_body_marker_when_expanded_then_it_becomes_the_markdown_body_and_nothing_else_changes(
    kernel,
):
    values = kernel.canonical_values(AGENT)

    expanded = kernel.expand(f"before\n<<tl:agent-body:{AGENT}>>\nafter", values)

    assert expanded == f"before\n{_body(DATA / 'agents' / f'{AGENT}.md')}\nafter"


def test_given_the_shared_sample_skeleton_when_expanded_then_it_equals_the_text_built_from_the_sources(
    kernel,
):
    assert kernel.expand(SAMPLE, kernel.canonical_values(AGENT)) == _sample_expansion()


def test_given_a_composed_text_when_compressed_then_each_canonical_text_is_a_marker_and_expanding_returns_the_bytes(
    kernel,
):
    values = kernel.canonical_values(AGENT, frozenset(kernel.SHARED_KINDS))
    text = _sample_expansion()

    golden = kernel.compress(text, values, repeat=True)

    assert golden == SAMPLE
    assert kernel.expand(golden, values) == text


@pytest.mark.parametrize(
    "marker",
    [
        "<<tl:no-such-kind:appsec-auth-reviewer>>",
        "<<tl:agent-body:appsec-no-such-agent>>",
        "<<tl:skill-body:threatlint-no-such-skill>>",
        "<<tl:skill-body:threatlint-cryptography>>",  # a real skill, but not this agent's
        "<<tl:repeat:letters.4>>",
        "<<tl:agent-body",
    ],
)
def test_given_an_unknown_or_malformed_marker_when_expanded_then_it_fails_naming_the_marker(
    kernel, marker
):
    with pytest.raises(KeyError) as raised:
        kernel.expand(f"text {marker} text", kernel.canonical_values(AGENT))

    assert marker[:20] in str(raised.value)


def test_given_a_kind_outside_the_surface_list_when_expanded_then_it_fails_closed(kernel):
    values = kernel.canonical_values(AGENT)

    with pytest.raises(KeyError, match="not allowed"):
        kernel.expand(f"<<tl:agent-prompt:{AGENT}>>", values, frozenset({"agent-body"}))


def test_given_an_unknown_surface_or_case_when_rendered_then_it_raises_key_error_and_writes_nothing(
    kernel, monkeypatch, tmp_path
):
    calls = []
    sample = _sample_surface(kernel)
    monkeypatch.setitem(
        kernel.SURFACES,
        "py.sample",
        kernel.Surface(**{**sample.__dict__, "render": lambda case: calls.append(case)}),
    )
    monkeypatch.setattr(kernel, "GOLDENS", tmp_path)

    with pytest.raises(KeyError):
        kernel.render("py.nope", "x")
    with pytest.raises(KeyError):
        kernel.render("py.sample", "x")

    assert calls == []
    assert list(tmp_path.iterdir()) == []


def test_given_text_that_already_holds_a_marker_when_compressed_then_it_refuses(kernel):
    with pytest.raises(ValueError, match="already contains"):
        kernel.compress("an agent wrote <<tl:agent-body:x>> here", {})


def test_given_a_case_of_another_agent_when_its_values_are_built_then_only_its_own_skills_have_markers(
    kernel,
):
    values = kernel.canonical_values(AGENT)
    skills = {marker for marker in values if marker.startswith("<<tl:skill-body:")}

    assert skills == {
        "<<tl:skill-body:threatlint-evidence-analysis>>",
        "<<tl:skill-body:threatlint-actionable-reporting>>",
        "<<tl:skill-body:threatlint-auth-security>>",
    }


def test_given_a_long_filler_run_when_compressed_then_it_becomes_one_repeat_marker_and_a_partial_unit_stays(
    kernel,
):
    text = "[" + "0123456789" * 480 + "0123]"

    golden = kernel.compress(text, {}, repeat=True)

    assert golden == "[<<tl:repeat:digits.480>>0123]"
    assert kernel.expand(golden, {}) == text


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("C:\\Users\\someone\\repo", True),
        ("at d:/work/repo", True),
        ("/home/someone/repo", True),
        ("/Users/someone/repo", True),
        ("/private/var/folders/x", True),
        ("C:\\\\Users\\\\x (JSON-escaped)", True),
        ('"question:\\n" and "label:\\t"', False),
        ("https://example.test/path", False),
    ],
)
def test_given_text_when_scanned_for_machine_paths_then_only_real_paths_are_flagged(
    kernel, text, found
):
    assert bool(kernel.machine_paths(text)) is found


def test_given_no_update_variable_when_goldens_are_written_then_it_refuses_and_writes_nothing(
    kernel, tmp_path
):
    with pytest.raises(PermissionError):
        kernel.write_goldens({}, tmp_path)
    with pytest.raises(PermissionError):
        kernel.write_goldens({"THREATLINT_UPDATE_GOLDEN": "1"}, tmp_path)

    assert list(tmp_path.iterdir()) == []


def test_given_the_command_line_when_it_lists_or_prints_then_it_exits_zero_and_unknown_names_exit_two(
    kernel, monkeypatch, capsys
):
    monkeypatch.setitem(kernel.SURFACES, "py.sample", _sample_surface(kernel))
    out = io.StringIO()

    assert kernel.main(["--list"], out) == 0
    assert "py.sample: one" in out.getvalue()
    full, short = io.StringIO(), io.StringIO()
    assert kernel.main(["py.sample", "one"], full) == 0
    assert kernel.main(["--skeleton", "py.sample", "one"], short) == 0
    assert full.getvalue() == _sample_expansion()
    assert short.getvalue().startswith(f"<<tl:agent-body:{AGENT}>>")
    assert kernel.main(["py.nope", "one"], io.StringIO()) == 2
    assert "Known surfaces:" in capsys.readouterr().err
    assert kernel.main(["--write-goldens"], io.StringIO()) == 2


def test_given_the_shared_values_when_hashed_then_every_agent_and_skill_marker_is_covered(kernel):
    hashes = kernel.shared_marker_hashes()
    sample = kernel.canonical_values(AGENT, frozenset(kernel.SHARED_KINDS))

    assert all(len(digest) == 64 for digest in hashes.values())
    for marker, value in sample.items():
        assert hashes[marker] == hashlib.sha256(value.encode("utf-8")).hexdigest()
    assert len([m for m in hashes if m.startswith("<<tl:agent-body:")]) == 24

"""Feature: each model provider resolves its own credential and reaches its own runner and host.

Characterization tests for `threatlint run --provider`, the DAST review and the headless FP review, written
before the model-provider registry replaces the per-provider branches in run_context and cli. Every key is a
synthetic sentinel, the home folder is private, the signed-in CLIs and LM Studio are faked, and every runner is
a recorder: no network, no model call.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import types
from pathlib import Path

import pytest

from threatlint import (
    avit_headless,
    bedrock,
    claude_code,
    cli,
    codex_cli,
    copilot_cli,
    dast,
    design_inputs,
    models,
    responses_api,
    run_context,
)

KEY_ENVS = (
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "XAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AWS_BEARER_TOKEN_BEDROCK",
    "BEDROCK_API_KEY",
    "AZURE_FOUNDRY_API_KEY",
    "ANTHROPIC_FOUNDRY_API_KEY",
)
SENTINEL = {name: f"{name.lower()}-sentinel" for name in KEY_ENVS}
LMSTUDIO_URL = "http://127.0.0.1:9/v1"
OPENAI_URL = "https://api.openai.com/v1"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
GROK_URL = "https://api.grok.com/v1"
ANTHROPIC_URL = "https://api.anthropic.com/v1"
BEDROCK_URL = "https://bedrock-runtime.us-east-1.amazonaws.com/anthropic/v1/messages"
MANTLE_URL = "https://bedrock-mantle.us-east-2.api.aws/openai/v1"
MANTLE_MODELS_URL = "https://bedrock-mantle.us-east-1.api.aws/v1"
FOUNDRY_RESOURCE = "synthetic-foundry"
FOUNDRY_OPENAI_URL = "https://synthetic-foundry.services.ai.azure.com/openai/v1"
FOUNDRY_ANTHROPIC_URL = "https://synthetic-foundry.services.ai.azure.com/anthropic/v1"
BEDROCK_MODEL = "anthropic.claude-synthetic-v1"
# The rows with no default model: each run names one (a Bedrock model ID or a Foundry deployment).
RUN_MODELS = {
    "bedrock": BEDROCK_MODEL,
    "bedrock-models": "mistral.synthetic-model-v1:0",
    "foundry-claude": "synthetic-claude-deployment",
    "foundry": "synthetic-deployment",
}
FOUNDRY_ROWS = ("foundry-claude", "foundry")
CLI_RUNNERS = ("claude-code", "codex", "copilot")
BEDROCK_MISSING = (
    "ERROR: Bedrock API key required. Pass --api-key, set AWS_BEARER_TOKEN_BEDROCK or BEDROCK_API_KEY, "
    "or set one of those names in ~/.claude/settings.json env."
)
RESOLVE_AVITS_REFUSAL = "ERROR: --resolve-avits requires `run fp-review` with --provider claude, claude-code, codex, or copilot."


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    """No key, region or model policy from the developer's environment; a private home; faked logins."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for name in (
        *KEY_ENVS,
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AZURE_FOUNDRY_RESOURCE",
        "ANTHROPIC_FOUNDRY_RESOURCE",
        "THREATLINT_SCAN_MODEL",
        "THREATLINT_GENERAL_MODEL",
        "_THREATLINT_BATCH_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(claude_code, "login_status", lambda *a: claude_code.LoginStatus(True, True))
    monkeypatch.setattr(codex_cli, "login_status", lambda *a: codex_cli.LoginStatus(True, True))
    monkeypatch.setattr(copilot_cli, "login_status", lambda *a: copilot_cli.LoginStatus(True))
    monkeypatch.setattr(cli, "_lmstudio_models", lambda url: ["local-model"])
    return home


@pytest.fixture
def runners(monkeypatch, tmp_path):
    """Every model runner cmd_run can reach, replaced by a recorder; the report is not written."""
    calls = []

    def recorder(kind):
        def run(*args, **kwargs):
            calls.append((kind, args, kwargs))
            return "# Report\n"

        return run

    monkeypatch.setattr(cli, "_run_agent", recorder("chat"))
    monkeypatch.setattr(cli, "_run_claude_api", recorder("messages"))
    monkeypatch.setattr(cli, "_run_responses_agent", recorder("responses"))
    monkeypatch.setattr(claude_code, "run_agent", recorder("claude-code"))
    monkeypatch.setattr(codex_cli, "run_agent", recorder("codex"))
    monkeypatch.setattr(copilot_cli, "run_agent", recorder("copilot"))
    monkeypatch.setattr(cli, "_review_root", lambda *a: str(tmp_path))
    monkeypatch.setattr(cli, "_save_report", lambda *a: tmp_path / "report.md")
    return calls


def _set_keys(monkeypatch, names=KEY_ENVS):
    for name in names:
        monkeypatch.setenv(name, SENTINEL[name])


def _args(provider, **values):
    defaults = {
        "provider": provider,
        "api_key": "",
        "model": RUN_MODELS.get(provider, ""),
        "base_url": LMSTUDIO_URL,
        "bedrock_region": "",
        "foundry_resource": FOUNDRY_RESOURCE if provider in FOUNDRY_ROWS else "",
        "daybreak_blue": False,
    }
    return argparse.Namespace(**{**defaults, **values})


def _run_argv(provider, tmp_path, *extra):
    argv = ["run", "secrets-scan", "--provider", provider, "--output-dir", str(tmp_path)]
    if provider == "lmstudio":
        argv += ["--base-url", LMSTUDIO_URL]
    if provider in RUN_MODELS:
        argv += ["--model", RUN_MODELS[provider]]
    if provider in FOUNDRY_ROWS:
        argv += ["--foundry-resource", FOUNDRY_RESOURCE]
    return cli.build_parser().parse_args([*argv, *extra])


# provider -> (runner, endpoint, model, api_key, extra runner keywords, header label). The endpoint is None
# for the signed-in CLI runners, which take (system prompt, message, repository, model) and no key.
DISPATCH = {
    "lmstudio": ("chat", LMSTUDIO_URL, "", "", {}, f"LM Studio ({LMSTUDIO_URL})"),
    "openai": ("chat", OPENAI_URL, "gpt-5.6", SENTINEL["OPENAI_API_KEY"], {}, "OpenAI"),
    "gemini": (
        "chat",
        GEMINI_URL,
        "gemini-3.8-flash",
        SENTINEL["GEMINI_API_KEY"],
        {},
        "Google Gemini",
    ),
    "grok": ("chat", GROK_URL, "grok-4.7", SENTINEL["XAI_API_KEY"], {}, "xAI Grok"),
    "claude": (
        "messages",
        f"{ANTHROPIC_URL}/messages",
        models.SCAN_MODEL,
        SENTINEL["ANTHROPIC_API_KEY"],
        {},
        "Anthropic (Claude)",
    ),
    "claude-code": ("claude-code", None, models.SCAN_MODEL, "", {}, "Claude Code (your login)"),
    "codex": ("codex", None, "", "", {"daybreak_blue": False}, "Codex (your login)"),
    "copilot": ("copilot", None, "", "", {}, "GitHub Copilot CLI (your login)"),
    "bedrock": (
        "messages",
        BEDROCK_URL,
        BEDROCK_MODEL,
        SENTINEL["AWS_BEARER_TOKEN_BEDROCK"],
        {},
        "Amazon Bedrock (Claude API key)",
    ),
    "bedrock-models": (
        "chat",
        MANTLE_MODELS_URL,
        RUN_MODELS["bedrock-models"],
        SENTINEL["AWS_BEARER_TOKEN_BEDROCK"],
        {},
        "Amazon Bedrock (other models, Bedrock API key)",
    ),
    "foundry-claude": (
        "messages",
        f"{FOUNDRY_ANTHROPIC_URL}/messages",
        RUN_MODELS["foundry-claude"],
        SENTINEL["AZURE_FOUNDRY_API_KEY"],
        {},
        "Claude in Microsoft Foundry (API key)",
    ),
    "foundry": (
        "chat",
        FOUNDRY_OPENAI_URL,
        RUN_MODELS["foundry"],
        SENTINEL["AZURE_FOUNDRY_API_KEY"],
        {},
        "Microsoft Foundry (API key)",
    ),
    "daybreak": (
        "responses",
        f"{OPENAI_URL}/responses",
        "gpt-6-sol",
        SENTINEL["OPENAI_API_KEY"],
        {"access_program": "daybreak_blue"},
        "Daybreak Blue (OpenAI API)",
    ),
    "daybreak-bedrock": (
        "responses",
        f"{MANTLE_URL}/responses",
        bedrock.DAYBREAK_BLUE_MODEL,
        SENTINEL["AWS_BEARER_TOKEN_BEDROCK"],
        {},
        "Daybreak Blue (Amazon Bedrock API key)",
    ),
}


def test_given_the_pinned_dispatch_table_when_compared_then_it_covers_every_run_provider():
    assert list(DISPATCH) == list(run_context._RUN_PROVIDERS)


@pytest.mark.parametrize("provider", list(DISPATCH))
def test_given_every_key_env_set_when_cmd_run_dispatches_a_provider_then_only_its_runner_gets_its_endpoint_model_key_and_images(
    provider, runners, monkeypatch, tmp_path, capsys
):
    _set_keys(monkeypatch)
    image = design_inputs.Image("diagram.png", "image/png", "AAAA")
    monkeypatch.setattr(design_inputs, "load", lambda paths: design_inputs.Bundle(images=[image]))
    flags = []
    monkeypatch.setattr(
        design_inputs,
        "context",
        lambda bundle, *, images_as_files=False: flags.append(images_as_files) or "",
    )
    assert cli.cmd_run(_run_argv(provider, tmp_path, "--design", "diagram.png")) == 0
    kind, endpoint, model, api_key, extra, label = DISPATCH[provider]
    assert [call[0] for call in runners] == [kind]
    _, positional, kwargs = runners[0]
    if endpoint is None:
        assert positional[2:] == (str(tmp_path), model)
        assert kwargs == {"images": [image], **extra}
    else:
        assert positional[:2] == (endpoint, model)
        assert positional[4] == str(tmp_path)
        assert kwargs == {"api_key": api_key, "images": [image], **extra}
    assert flags == [kind in CLI_RUNNERS]
    assert f"  Provider  : {label}\n" in capsys.readouterr().out


def test_given_codex_with_daybreak_blue_and_no_model_when_cmd_run_dispatches_then_the_runner_gets_the_daybreak_model_and_flag(
    runners, monkeypatch, tmp_path
):
    _set_keys(monkeypatch)
    assert cli.cmd_run(_run_argv("codex", tmp_path, "--daybreak-blue")) == 0
    assert [call[0] for call in runners] == ["codex"]
    _, positional, kwargs = runners[0]
    assert positional[2:] == (str(tmp_path), "gpt-6-sol")
    assert kwargs == {"images": [], "daybreak_blue": True}


# provider -> the environment variables its key may come from, and its missing-key refusal.
OWN_KEYS = {
    "openai": (
        ("OPENAI_API_KEY",),
        "ERROR: OpenAI API key required. Pass --api-key or set OPENAI_API_KEY.",
    ),
    "gemini": (
        ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        "ERROR: Google Gemini API key required. Pass --api-key or set GEMINI_API_KEY.",
    ),
    "grok": (
        ("XAI_API_KEY",),
        "ERROR: xAI Grok API key required. Pass --api-key or set XAI_API_KEY.",
    ),
    "claude": (
        ("ANTHROPIC_API_KEY",),
        "ERROR: Anthropic (Claude) API key required. Pass --api-key or set ANTHROPIC_API_KEY.",
    ),
    "daybreak": (
        ("OPENAI_API_KEY",),
        "ERROR: Daybreak Blue (OpenAI API) API key required. Pass --api-key or set OPENAI_API_KEY.",
    ),
    "bedrock": (bedrock.KEY_ENV_NAMES, BEDROCK_MISSING),
    "bedrock-models": (bedrock.KEY_ENV_NAMES, BEDROCK_MISSING),
    "foundry-claude": (
        ("AZURE_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_API_KEY"),
        "ERROR: Microsoft Foundry API key required. Pass --api-key or set AZURE_FOUNDRY_API_KEY "
        "or ANTHROPIC_FOUNDRY_API_KEY.",
    ),
    "foundry": (
        ("AZURE_FOUNDRY_API_KEY",),
        "ERROR: Microsoft Foundry API key required. Pass --api-key or set AZURE_FOUNDRY_API_KEY.",
    ),
    "daybreak-bedrock": (bedrock.KEY_ENV_NAMES, BEDROCK_MISSING),
}


@pytest.mark.parametrize("provider", list(OWN_KEYS))
def test_given_only_other_providers_keys_when_cmd_run_resolves_a_keyed_provider_then_it_refuses_and_no_runner_runs(
    provider, runners, monkeypatch, tmp_path, capsys
):
    own, refusal = OWN_KEYS[provider]
    _set_keys(monkeypatch, [name for name in KEY_ENVS if name not in own])
    assert cli.cmd_run(_run_argv(provider, tmp_path)) == 1
    assert runners == []
    output = capsys.readouterr().out
    assert refusal in output
    assert not any(value in output for value in SENTINEL.values())


# provider -> (base_url, api_key) that _resolve_provider returns with every key env set to its sentinel.
RESOLVED = {
    "lmstudio": (LMSTUDIO_URL, ""),
    "openai": (OPENAI_URL, SENTINEL["OPENAI_API_KEY"]),
    "gemini": (GEMINI_URL, SENTINEL["GEMINI_API_KEY"]),
    "grok": (GROK_URL, SENTINEL["XAI_API_KEY"]),
    "claude": (ANTHROPIC_URL, SENTINEL["ANTHROPIC_API_KEY"]),
    "claude-code": ("", ""),
    "codex": ("", ""),
    "copilot": ("", ""),
    "bedrock": (BEDROCK_URL, SENTINEL["AWS_BEARER_TOKEN_BEDROCK"]),
    "bedrock-models": (MANTLE_MODELS_URL, SENTINEL["AWS_BEARER_TOKEN_BEDROCK"]),
    "foundry-claude": (FOUNDRY_ANTHROPIC_URL, SENTINEL["AZURE_FOUNDRY_API_KEY"]),
    "foundry": (FOUNDRY_OPENAI_URL, SENTINEL["AZURE_FOUNDRY_API_KEY"]),
    "daybreak": (OPENAI_URL, SENTINEL["OPENAI_API_KEY"]),
    "daybreak-bedrock": (MANTLE_URL, SENTINEL["AWS_BEARER_TOKEN_BEDROCK"]),
}


@pytest.mark.parametrize("provider", list(RESOLVED))
def test_given_every_key_env_set_when_a_provider_resolves_then_it_takes_its_own_key_and_origin(
    provider, monkeypatch
):
    _set_keys(monkeypatch)
    resolved = run_context._resolve_provider(_args(provider), list_models=lambda url: ["m"])
    assert resolved == (provider, *RESOLVED[provider])


def test_given_a_bedrock_token_only_in_the_claude_settings_when_providers_resolve_then_only_the_bedrock_rows_use_it(
    isolated, monkeypatch, capsys
):
    (isolated / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "env": {
                    "AWS_BEARER_TOKEN_BEDROCK": "settings-bedrock-token",
                    "ANTHROPIC_API_KEY": "settings-anthropic-key",
                    "OPENAI_API_KEY": "settings-openai-key",
                }
            }
        ),
        encoding="utf-8",
    )
    assert run_context._resolve_provider(_args("bedrock"))[2] == "settings-bedrock-token"
    assert run_context._resolve_provider(_args("bedrock-models"))[2] == "settings-bedrock-token"
    assert run_context._resolve_provider(_args("daybreak-bedrock"))[2] == "settings-bedrock-token"
    for provider in ("claude", "openai", "gemini", "grok", "daybreak", "foundry", "foundry-claude"):
        assert run_context._resolve_provider(_args(provider)) is None
    assert "settings-" not in capsys.readouterr().out


def test_given_only_the_openai_key_when_openai_and_daybreak_resolve_then_both_send_it_to_the_openai_origin(
    monkeypatch,
):
    _set_keys(monkeypatch, ["OPENAI_API_KEY"])
    for provider in ("openai", "daybreak"):
        assert run_context._resolve_provider(_args(provider)) == (
            provider,
            OPENAI_URL,
            SENTINEL["OPENAI_API_KEY"],
        )
    assert run_context._resolve_provider(_args("gemini")) is None
    assert run_context._resolve_provider(_args("claude")) is None


def test_given_only_the_google_key_when_providers_resolve_then_it_is_a_fallback_for_gemini_alone(
    monkeypatch,
):
    _set_keys(monkeypatch, ["GOOGLE_API_KEY"])
    assert run_context._resolve_provider(_args("gemini")) == (
        "gemini",
        GEMINI_URL,
        SENTINEL["GOOGLE_API_KEY"],
    )
    for provider in (
        "openai",
        "grok",
        "claude",
        "daybreak",
        "bedrock",
        "bedrock-models",
        "foundry-claude",
        "foundry",
        "daybreak-bedrock",
    ):
        assert run_context._resolve_provider(_args(provider)) is None


def test_given_an_aws_region_in_the_environment_when_daybreak_bedrock_resolves_then_it_stays_on_us_east_2(
    monkeypatch, capsys
):
    _set_keys(monkeypatch, ["AWS_BEARER_TOKEN_BEDROCK"])
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-2")
    assert run_context._resolve_provider(_args("daybreak-bedrock"))[1] == MANTLE_URL
    assert run_context._resolve_provider(_args("bedrock"))[1] == (
        "https://bedrock-runtime.eu-west-1.amazonaws.com/anthropic/v1/messages"
    )
    capsys.readouterr()
    assert (
        run_context._resolve_provider(_args("daybreak-bedrock", bedrock_region="us-west-2")) is None
    )
    assert "ERROR: Daybreak Blue on Bedrock is currently available in us-east-2 only." in (
        capsys.readouterr().out
    )


def test_given_an_explicit_key_with_surrounding_space_when_resolved_then_api_rows_keep_it_and_bedrock_rows_strip_it(
    monkeypatch,
):
    for provider in ("openai", "gemini", "grok", "claude", "daybreak"):
        assert run_context._resolve_provider(_args(provider, api_key="  sk-explicit  "))[2] == (
            "  sk-explicit  "
        )
    for provider in ("bedrock", "bedrock-models", "foundry-claude", "foundry", "daybreak-bedrock"):
        assert run_context._resolve_provider(_args(provider, api_key="  sk-explicit  "))[2] == (
            "sk-explicit"
        )


_ABSENT = object()


@pytest.mark.parametrize("provider", [_ABSENT, None, ""], ids=["absent", "none", "empty"])
def test_given_no_provider_when_resolved_then_it_is_lm_studio_at_the_base_url(provider):
    args = _args("lmstudio", base_url=f"{LMSTUDIO_URL}/", api_key="local-key")
    if provider is _ABSENT:
        del args.provider
    else:
        args.provider = provider
    probed = []
    resolved = run_context._resolve_provider(
        args, list_models=lambda url: probed.append(url) or ["m"]
    )
    assert resolved == ("lmstudio", LMSTUDIO_URL, "local-key")
    assert probed == [LMSTUDIO_URL]


def test_given_an_unknown_provider_and_daybreak_blue_when_resolved_then_the_daybreak_blue_error_comes_first(
    capsys,
):
    args = _args("opneai", daybreak_blue=True, api_key="sk-synthetic")
    assert (
        run_context._resolve_provider(args, list_models=lambda url: pytest.fail("probed")) is None
    )
    assert capsys.readouterr().out == (
        "ERROR: --daybreak-blue is only supported with --provider codex.\n"
    )


@pytest.mark.parametrize("provider", ["opneai", "OpenAI", " openai", "lmstudio2", "default"])
def test_given_an_unknown_provider_when_resolved_then_it_fails_closed_before_any_key_or_url_is_used(
    provider, monkeypatch, capsys
):
    _set_keys(monkeypatch)
    args = _args(provider, api_key="sk-synthetic", base_url="https://evil.example/v1")
    assert (
        run_context._resolve_provider(args, list_models=lambda url: pytest.fail("probed")) is None
    )
    assert capsys.readouterr().out == "ERROR: Unknown model provider.\n"


def test_given_an_unknown_provider_from_a_programmatic_caller_when_cmd_run_or_dast_runs_then_no_runner_runs(
    runners, monkeypatch, tmp_path, capsys
):
    _set_keys(monkeypatch)
    args = _run_argv("openai", tmp_path, "--api-key", "sk-synthetic")
    args.provider = "opneai"
    assert cli.cmd_run(args) == 1
    review = types.SimpleNamespace(
        review_provider="opneai", api_key="sk-synthetic", base_url=LMSTUDIO_URL, model=None
    )
    monkeypatch.setattr(dast, "review_request", lambda state: "Synthetic DAST evidence")
    state = {"work": str(tmp_path), "checkout": str(tmp_path), "avit": "AVIT-SYNTHETIC"}
    with pytest.raises(dast.ResolveError, match="^The review model provider is not available$"):
        dast.step_review(review, state)
    assert runners == []
    assert "sk-synthetic" not in capsys.readouterr().out


def test_given_a_resolver_double_naming_no_registered_provider_when_cmd_run_dispatches_then_it_prints_the_error_and_returns_1(
    runners, monkeypatch, tmp_path, capsys
):
    # The real resolver never returns such a name; a double does. cmd_run fails closed with the fixed message.
    monkeypatch.setattr(
        cli, "_resolve_provider", lambda args: ("opneai", OPENAI_URL, "sk-synthetic")
    )
    assert cli.cmd_run(_run_argv("openai", tmp_path)) == 1
    assert runners == []
    out = capsys.readouterr().out
    assert out.endswith("ERROR: Unknown model provider.\n")
    assert "sk-synthetic" not in out and "opneai" not in out


# A resolved base URL of None (only a resolver double gives one) reaches a row with no endpoint path as it is,
# and is formatted into the endpoint of a row with one ('None/messages').
NONE_BASE_ENDPOINTS = {
    "lmstudio": None,
    "openai": None,
    "gemini": None,
    "grok": None,
    "bedrock": None,
    "bedrock-models": None,
    "foundry": None,
    "claude": "None/messages",
    "foundry-claude": "None/messages",
    "daybreak": "None/responses",
    "daybreak-bedrock": "None/responses",
}


@pytest.mark.parametrize("provider", list(NONE_BASE_ENDPOINTS))
def test_given_a_resolved_base_url_of_none_when_cmd_run_dispatches_then_a_row_with_no_path_gets_none_as_it_is(
    provider, runners, monkeypatch, tmp_path
):
    monkeypatch.setattr(cli, "_resolve_provider", lambda args: (provider, None, "sk-synthetic"))
    assert cli.cmd_run(_run_argv(provider, tmp_path)) == 0
    assert len(runners) == 1
    assert runners[0][1][0] == NONE_BASE_ENDPOINTS[provider]


def test_given_claude_code_and_an_explicit_key_when_resolved_then_the_key_is_dropped(capsys):
    assert run_context._resolve_provider(_args("claude-code", api_key="sk-synthetic")) == (
        "claude-code",
        "",
        "",
    )
    assert "sk-synthetic" not in capsys.readouterr().out


DEFAULT_MODELS = {
    "lmstudio": "",
    "openai": "gpt-5.6",
    "gemini": "gemini-3.8-flash",
    "grok": "grok-4.7",
    "claude": models.SCAN_MODEL,
    "claude-code": models.SCAN_MODEL,
    "codex": "",
    "copilot": "",
    "bedrock": "",
    "bedrock-models": "",
    "foundry-claude": "",
    "foundry": "",
    "daybreak": "gpt-6-sol",
    "daybreak-bedrock": "openai.gpt-daybreak-blue-5.6-sol",
}


@pytest.mark.parametrize("provider", list(DEFAULT_MODELS))
def test_given_a_provider_when_its_run_model_is_chosen_then_the_default_is_pinned_and_an_explicit_model_wins(
    provider, monkeypatch
):
    assert run_context._default_run_model(provider) == DEFAULT_MODELS[provider]
    assert run_context._default_run_model(provider, None) == DEFAULT_MODELS[provider]
    assert run_context._default_run_model(provider, "explicit-model") == "explicit-model"
    monkeypatch.setenv("THREATLINT_SCAN_MODEL", "policy-model")
    expected = "policy-model" if provider in ("claude", "claude-code") else DEFAULT_MODELS[provider]
    assert run_context._default_run_model(provider) == expected


def test_given_an_unknown_provider_when_the_model_and_header_are_chosen_then_it_has_no_model_and_the_lm_studio_label(
    capsys,
):
    assert run_context._default_run_model("opneai") == ""
    run_context._print_run_header("secrets-scan", "opneai", "https://x.example/v1", "", "")
    assert "  Provider  : LM Studio (https://x.example/v1)\n" in capsys.readouterr().out


@pytest.mark.parametrize("provider", ["opneai", None, "openai", "lmstudio"])
def test_given_resolve_avits_with_a_non_headless_provider_when_cmd_run_starts_then_the_literal_refusal_returns_1(
    provider, runners, capsys
):
    args = cli.build_parser().parse_args(["run", "fp-review", "--resolve-avits", "--yes"])
    args.provider = provider
    assert cli.cmd_run(args) == 1
    assert runners == []
    assert RESOLVE_AVITS_REFUSAL in capsys.readouterr().out


def test_given_resolve_avits_with_another_mode_and_no_provider_attribute_when_cmd_run_starts_then_the_mode_refuses_first(
    runners, capsys
):
    # A programmatic Namespace argparse cannot build: the mode is checked before the provider is read.
    args = cli.build_parser().parse_args(["run", "secrets-scan", "--resolve-avits", "--yes"])
    del args.provider
    assert cli.cmd_run(args) == 1
    assert runners == []
    assert capsys.readouterr().out == f"{RESOLVE_AVITS_REFUSAL}\n"


@pytest.mark.parametrize(
    "provider",
    [
        "lmstudio",
        "openai",
        "gemini",
        "grok",
        "bedrock",
        "bedrock-models",
        "foundry-claude",
        "foundry",
        "daybreak",
        "daybreak-bedrock",
        "opneai",
    ],
)
def test_given_a_non_headless_provider_when_the_headless_review_model_runs_then_it_is_refused(
    provider, runners, tmp_path
):
    with pytest.raises(
        avit_headless.ResolveError,
        match=f"^{re.escape(provider)} is not a supported headless FP review provider$",
    ):
        avit_headless._run_review_model(
            provider,
            "system",
            "prompt",
            tmp_path,
            "model",
            types.SimpleNamespace(),
            OPENAI_URL,
            "k",
        )
    assert runners == []


@pytest.mark.parametrize(
    ("provider", "kind", "endpoint", "model", "api_key"),
    [
        ("lmstudio", "chat", LMSTUDIO_URL, "", ""),
        ("openai", "chat", OPENAI_URL, "gpt-5.6", SENTINEL["OPENAI_API_KEY"]),
        (
            "claude",
            "messages",
            f"{ANTHROPIC_URL}/messages",
            models.SCAN_MODEL,
            SENTINEL["ANTHROPIC_API_KEY"],
        ),
    ],
)
def test_given_a_dast_review_provider_when_step_review_runs_then_its_runner_gets_only_the_api_key_keyword(
    provider, kind, endpoint, model, api_key, runners, monkeypatch, tmp_path
):
    _set_keys(monkeypatch)
    monkeypatch.setattr(dast, "review_request", lambda state: "Synthetic DAST evidence")
    monkeypatch.setattr(dast, "save_state", lambda state: None)
    state = {"work": str(tmp_path), "checkout": str(tmp_path), "avit": "AVIT-SYNTHETIC"}
    args = types.SimpleNamespace(
        review_provider=provider, api_key="", base_url=LMSTUDIO_URL, model=None
    )
    assert dast.step_review(args, state)["report"] == str(tmp_path / dast.REPORT_FILE)
    assert [call[0] for call in runners] == [kind]
    _, positional, kwargs = runners[0]
    assert positional[:2] == (endpoint, model)
    assert positional[4] == str(tmp_path)
    assert kwargs == {"api_key": api_key}


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def test_given_an_https_responses_endpoint_on_another_host_when_run_then_it_is_accepted(tmp_path):
    # Pinned as it is today: run_agent checks only https:// and the /responses suffix. Restricting it to the
    # OpenAI and Bedrock Mantle hosts is an open owner decision.
    seen = []

    def opener(request, timeout):
        seen.append(request.full_url)
        body = {
            "status": "completed",
            "output": [{"type": "message", "content": [{"type": "output_text", "text": "# R"}]}],
        }
        return _Response(json.dumps(body).encode())

    output = responses_api.run_agent(
        "https://other.example/v1/responses",
        "model",
        "system",
        "user",
        str(tmp_path),
        api_key="synthetic",
        opener=opener,
        progress=lambda text: None,
    )
    assert output == "# R"
    assert seen == ["https://other.example/v1/responses"]

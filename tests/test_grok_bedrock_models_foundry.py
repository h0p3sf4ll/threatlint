"""Feature: grok, bedrock-models, foundry and foundry-claude each send their own key to their one host.

URL building (Bedrock Mantle's /v1 or /openai/v1 by model, the Foundry resource's host), region and resource
validation, key precedence, the model refusals, the required --model, and the Messages runner's endpoint
allowlist. Every key is a synthetic sentinel, the home is private and every request reaches a scripted fake
opener (tests/conftest.py blocks the network as well): nothing leaves the process.
"""

from __future__ import annotations

import argparse
import io
import json
from urllib.parse import urlsplit

import pytest

from threatlint import agent_batch, bedrock, claude_api, cli, foundry, model_providers, run_context
from threatlint.kernel import transport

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
RESOURCE = "my-foundry"


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    """No key, region, resource or model policy from the developer's environment; a private home."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setattr(bedrock.Path, "home", staticmethod(lambda: home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for name in (
        *KEY_ENVS,
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        *foundry.RESOURCE_ENV_NAMES,
        "THREATLINT_SCAN_MODEL",
        "THREATLINT_GENERAL_MODEL",
        "_THREATLINT_BATCH_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    return home


def _set_keys(monkeypatch, names=KEY_ENVS):
    for name in names:
        monkeypatch.setenv(name, SENTINEL[name])


def _args(provider, **values):
    defaults = {
        "provider": provider,
        "api_key": "",
        "model": "",
        "base_url": "http://127.0.0.1:9/v1",
        "bedrock_region": "",
        "foundry_resource": "",
        "daybreak_blue": False,
    }
    return argparse.Namespace(**{**defaults, **values})


def _resolve(provider, **values):
    return run_context._resolve_provider(_args(provider, **values), list_models=lambda url: [])


# ── The wire: the real runners with a scripted fake opener ───────────────────


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _reply(path: str) -> bytes:
    if path.endswith("/chat/completions"):
        chunk = {"choices": [{"delta": {"content": "# Report"}, "finish_reason": "stop"}]}
        return f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n".encode()
    if path.endswith("/messages"):
        events = [
            {"type": "message_start", "message": {"type": "message", "role": "assistant"}},
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            },
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": "# Report"},
            },
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
            {"type": "message_stop"},
        ]
        return "".join(
            f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events
        ).encode()
    raise AssertionError(f"unexpected model endpoint {path}")


@pytest.fixture
def wire(monkeypatch, tmp_path):
    """Per request: (full URL, lower-cased headers, JSON body)."""
    sent = []

    class Opener:
        def open(self, request, timeout=None):
            headers = {name.lower(): value for name, value in request.header_items()}
            sent.append((request.full_url, headers, json.loads(request.data)))
            return _Response(_reply(urlsplit(request.full_url).path))

    monkeypatch.setattr(transport, "no_redirect_opener", lambda *a, **k: Opener())
    monkeypatch.setattr(cli, "_review_root", lambda *a: str(tmp_path))
    monkeypatch.setattr(cli, "_save_report", lambda *a: tmp_path / "report.md")
    return sent


def _cmd_run(provider, tmp_path, *extra):
    argv = ["run", "secrets-scan", "--provider", provider, "--output-dir", str(tmp_path), *extra]
    return cli.cmd_run(cli.build_parser().parse_args(argv))


# ── grok ─────────────────────────────────────────────────────────────────────


def test_given_the_grok_row_when_read_then_it_is_a_keyed_chat_row_on_api_grok_com():
    spec = model_providers.get("grok")
    assert (spec.label, spec.protocol, spec.api_base_url, spec.endpoint_path) == (
        "xAI Grok",
        "chat",
        "https://api.grok.com/v1",
        "",
    )
    assert spec.key_envs == ("XAI_API_KEY",)
    assert (spec.default_model, spec.default_model_source, spec.headless) == (
        "grok-4.7",
        "row",
        False,
    )
    assert run_context._RESOLVERS["grok"] is run_context._resolve_api_key
    assert run_context._default_run_model("grok") == "grok-4.7"
    assert run_context._default_run_model("grok", "grok-4.7-fast") == "grok-4.7-fast"


def test_given_grok_keys_when_resolved_then_an_explicit_key_wins_and_only_xai_api_key_is_read(
    monkeypatch, capsys
):
    _set_keys(monkeypatch)
    assert _resolve("grok") == ("grok", "https://api.grok.com/v1", SENTINEL["XAI_API_KEY"])
    assert _resolve("grok", api_key="explicit-xai") == (
        "grok",
        "https://api.grok.com/v1",
        "explicit-xai",
    )
    monkeypatch.delenv("XAI_API_KEY")
    assert _resolve("grok") is None
    output = capsys.readouterr().out
    assert "ERROR: xAI Grok API key required. Pass --api-key or set XAI_API_KEY." in output
    assert not any(value in output for value in SENTINEL.values())


def test_given_grok_when_run_end_to_end_then_its_key_reaches_api_grok_com_with_no_reasoning_effort(
    wire, monkeypatch, tmp_path
):
    _set_keys(monkeypatch)
    assert _cmd_run("grok", tmp_path) == 0
    assert [url for url, _, _ in wire] == ["https://api.grok.com/v1/chat/completions"]
    _, headers, body = wire[0]
    assert headers["authorization"] == f"Bearer {SENTINEL['XAI_API_KEY']}"
    assert body["model"] == "grok-4.7"
    # As on the openai row, no reasoning effort is sent unless one is asked for (the CLI has no such flag).
    assert not {"reasoning_effort", "reasoning"} & set(body)


# ── bedrock-models: Bedrock Mantle, OpenAI-compatible ────────────────────────


@pytest.mark.parametrize(
    ("model", "path"),
    [
        ("mistral.mistral-large-3-675b-instruct", "/v1"),
        ("deepseek.v3.2", "/v1"),
        ("qwen.qwen3-coder-480b-a35b-v1:0", "/v1"),
        ("meta.llama4-maverick-17b-instruct-v1:0", "/v1"),
        ("google.gemini-synthetic", "/v1"),
        ("openai.gpt-oss-120b-1:0", "/openai/v1"),
        ("google.gemma-3-27b-it", "/openai/v1"),
        ("xai.grok-4.7", "/openai/v1"),
        ("us.openai.gpt-oss-120b-1:0", "/openai/v1"),
        ("eu.google.gemma-3-27b-it", "/openai/v1"),
        ("apac.xai.grok-4.7", "/openai/v1"),
        ("global.openai.gpt-oss-20b-1:0", "/openai/v1"),
        ("jp.openai.gpt-oss-20b-1:0", "/openai/v1"),
        ("au.xai.grok-4.7", "/openai/v1"),
        ("us-gov.openai.gpt-oss-20b-1:0", "/openai/v1"),
        ("us.mistral.pixtral-large-2502-v1:0", "/v1"),
        ("  openai.gpt-oss-120b-1:0  ", "/openai/v1"),
        # Not a cross-region prefix, and not a vendor prefix: the default path.
        ("zz.openai.gpt-oss-120b-1:0", "/v1"),
        ("openai-compatible.synthetic", "/v1"),
        ("xaiprefix.synthetic", "/v1"),
    ],
)
def test_given_a_model_when_the_mantle_url_is_built_then_its_family_picks_v1_or_openai_v1(
    model, path
):
    assert bedrock.mantle_endpoint("us-east-1", model) == (
        f"https://bedrock-mantle.us-east-1.api.aws{path}"
    )


@pytest.mark.parametrize("region", ["eu-west-1", "ap-southeast-2", "us-gov-west-1", "us-west-2"])
def test_given_a_valid_region_when_the_mantle_url_is_built_then_only_the_region_enters_the_host(
    region,
):
    assert bedrock.mantle_endpoint(region, "mistral.synthetic") == (
        f"https://bedrock-mantle.{region}.api.aws/v1"
    )


@pytest.mark.parametrize(
    "region",
    [
        "us-east-1/evil",
        "https://evil",
        "us-east-1.attacker.invalid",
        "us-east-1@evil",
        "us-east-1?target=x",
        "us-east-1:443",
        "US-EAST-1",
        "us-east-1\nX-Test: bad",
        "",
    ],
)
def test_given_an_invalid_region_when_the_mantle_url_is_built_then_it_is_refused(region):
    with pytest.raises(ValueError, match="^Invalid Bedrock region. Use an AWS region such as"):
        bedrock.mantle_endpoint(region, "mistral.synthetic")


@pytest.mark.parametrize("region", ["cn-north-1", "cn-northwest-1"])
def test_given_a_china_region_when_the_mantle_url_is_built_then_it_is_refused(region):
    with pytest.raises(ValueError, match="not available in the China regions"):
        bedrock.mantle_endpoint(region, "mistral.synthetic")


@pytest.mark.parametrize(
    ("model", "family"),
    [
        ("us.anthropic.claude-x", "anthropic.claude-x"),
        ("us-gov.anthropic.claude-x", "anthropic.claude-x"),
        ("global.openai.gpt-oss", "openai.gpt-oss"),
        ("  eu.mistral.x  ", "mistral.x"),
        ("mistral.x", "mistral.x"),
        ("zz.mistral.x", "zz.mistral.x"),
        ("arn:aws:bedrock:us-east-1:000000000000:application-inference-profile/synthetic", None),
    ],
)
def test_given_a_model_id_when_its_family_is_read_then_only_a_cross_region_prefix_is_removed(
    model, family
):
    assert bedrock.model_family(model) == (model if family is None else family)


@pytest.mark.parametrize("model", ["", "   "])
def test_given_bedrock_models_without_a_model_when_resolved_then_it_refuses(
    model, monkeypatch, capsys
):
    _set_keys(monkeypatch)
    assert run_context._default_run_model("bedrock-models") == ""
    assert _resolve("bedrock-models", model=model) is None
    output = capsys.readouterr().out
    assert (
        "ERROR: --provider bedrock-models requires --model with the exact Bedrock model" in output
    )
    assert not any(value in output for value in SENTINEL.values())


@pytest.mark.parametrize(
    "model",
    [
        "anthropic.claude-synthetic-v1",
        "us.anthropic.claude-synthetic-v1",
        "global.anthropic.claude-synthetic-v1",
        "apac.anthropic.claude-synthetic-v1",
        "us-gov.anthropic.claude-synthetic-v1",
    ],
)
def test_given_a_claude_model_when_bedrock_models_resolves_then_it_points_to_provider_bedrock(
    model, monkeypatch, capsys
):
    _set_keys(monkeypatch)
    assert _resolve("bedrock-models", model=model) is None
    output = capsys.readouterr().out
    assert "ERROR: Use --provider bedrock for Claude models on Bedrock" in output
    assert not any(value in output for value in SENTINEL.values())


@pytest.mark.parametrize(
    "model",
    [bedrock.DAYBREAK_BLUE_MODEL, f"us.{bedrock.DAYBREAK_BLUE_MODEL}", "openai.gpt-daybreak"],
)
def test_given_the_daybreak_model_when_bedrock_models_resolves_then_it_points_to_daybreak_bedrock(
    model, monkeypatch, capsys
):
    _set_keys(monkeypatch)
    assert _resolve("bedrock-models", model=model) is None
    assert "ERROR: Use --provider daybreak-bedrock" in capsys.readouterr().out


def test_given_bedrock_keys_when_bedrock_models_resolves_then_it_follows_the_bedrock_precedence(
    isolated, monkeypatch, capsys
):
    model = "mistral.synthetic"
    url = "https://bedrock-mantle.us-east-1.api.aws/v1"
    (isolated / ".claude" / "settings.json").write_text(
        json.dumps({"env": {"AWS_BEARER_TOKEN_BEDROCK": "settings-bedrock-token"}}),
        encoding="utf-8",
    )
    assert _resolve("bedrock-models", model=model) == (
        "bedrock-models",
        url,
        "settings-bedrock-token",
    )
    monkeypatch.setenv("BEDROCK_API_KEY", SENTINEL["BEDROCK_API_KEY"])
    assert _resolve("bedrock-models", model=model)[2] == SENTINEL["BEDROCK_API_KEY"]
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", SENTINEL["AWS_BEARER_TOKEN_BEDROCK"])
    assert _resolve("bedrock-models", model=model)[2] == SENTINEL["AWS_BEARER_TOKEN_BEDROCK"]
    assert _resolve("bedrock-models", model=model, api_key="  explicit  ")[2] == "explicit"


def test_given_only_other_providers_keys_when_bedrock_models_resolves_then_it_refuses(
    monkeypatch, capsys
):
    _set_keys(monkeypatch, [name for name in KEY_ENVS if name not in bedrock.KEY_ENV_NAMES])
    assert _resolve("bedrock-models", model="mistral.synthetic") is None
    output = capsys.readouterr().out
    assert "ERROR: Bedrock API key required." in output
    assert not any(value in output for value in SENTINEL.values())


def test_given_regions_when_bedrock_models_resolves_then_it_follows_the_bedrock_region_precedence(
    monkeypatch,
):
    _set_keys(monkeypatch, ["AWS_BEARER_TOKEN_BEDROCK"])

    def host(**values):
        return urlsplit(_resolve("bedrock-models", model="mistral.synthetic", **values)[1]).hostname

    assert host() == "bedrock-mantle.us-east-1.api.aws"
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-2")
    assert host() == "bedrock-mantle.eu-west-2.api.aws"
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    assert host() == "bedrock-mantle.eu-west-1.api.aws"
    assert host(bedrock_region="ap-south-1") == "bedrock-mantle.ap-south-1.api.aws"


@pytest.mark.parametrize(
    ("values", "environment", "message"),
    [
        ({"bedrock_region": "us-east-1.attacker.invalid"}, {}, "Invalid Bedrock region"),
        ({"bedrock_region": "cn-north-1"}, {}, "not available in the China regions"),
        ({}, {"AWS_REGION": "cn-northwest-1"}, "not available in the China regions"),
    ],
)
def test_given_a_bad_or_china_region_when_bedrock_models_resolves_then_it_refuses_without_echoing_the_key(
    values, environment, message, monkeypatch, capsys
):
    _set_keys(monkeypatch, ["AWS_BEARER_TOKEN_BEDROCK"])
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    assert _resolve("bedrock-models", model="mistral.synthetic", **values) is None
    output = capsys.readouterr().out
    assert message in output
    assert SENTINEL["AWS_BEARER_TOKEN_BEDROCK"] not in output


@pytest.mark.parametrize(
    ("model", "url"),
    [
        (
            "us.openai.gpt-oss-120b-1:0",
            "https://bedrock-mantle.us-west-2.api.aws/openai/v1/chat/completions",
        ),
        ("mistral.synthetic-v1:0", "https://bedrock-mantle.us-west-2.api.aws/v1/chat/completions"),
    ],
)
def test_given_bedrock_models_when_run_end_to_end_then_the_bedrock_key_reaches_mantle_as_a_bearer_token(
    model, url, wire, monkeypatch, tmp_path
):
    _set_keys(monkeypatch)
    argv = ("--model", model, "--bedrock-region", "us-west-2")
    assert _cmd_run("bedrock-models", tmp_path, *argv) == 0
    assert [sent_url for sent_url, _, _ in wire] == [url]
    _, headers, body = wire[0]
    assert headers["authorization"] == f"Bearer {SENTINEL['AWS_BEARER_TOKEN_BEDROCK']}"
    assert "x-api-key" not in headers
    assert body["model"] == model


@pytest.mark.parametrize("model", ["openai.gpt-oss-120b-1:0", "us.openai.gpt-oss-20b-1:0"])
def test_given_an_openai_model_when_the_claude_bedrock_row_resolves_then_it_points_to_bedrock_models(
    model, monkeypatch, capsys
):
    _set_keys(monkeypatch)
    assert _resolve("bedrock", model=model) is None
    assert "ERROR: Use --provider bedrock-models for OpenAI models on Bedrock" in (
        capsys.readouterr().out
    )


def test_given_the_daybreak_model_with_a_prefix_when_the_claude_bedrock_row_resolves_then_it_points_to_daybreak_bedrock(
    monkeypatch, capsys
):
    _set_keys(monkeypatch)
    assert _resolve("bedrock", model=f"us.{bedrock.DAYBREAK_BLUE_MODEL}") is None
    assert "ERROR: Use --provider daybreak-bedrock" in capsys.readouterr().out


# ── Microsoft Foundry: resource, key, URLs ───────────────────────────────────


@pytest.mark.parametrize(
    ("resource", "host_label"),
    [
        ("my-foundry", "my-foundry"),
        ("ab", "ab"),
        ("A1", "a1"),
        ("My-Foundry-01", "my-foundry-01"),
        ("a--b", "a--b"),
        ("a" * 64, "a" * 64),
        ("0" * 2, "00"),
    ],
)
def test_given_a_valid_resource_when_named_then_it_is_lowercased_into_the_fixed_host(
    resource, host_label
):
    assert foundry.resource_name(resource) == host_label
    assert foundry.openai_base_url(resource) == (
        f"https://{host_label}.services.ai.azure.com/openai/v1"
    )
    assert foundry.anthropic_base_url(resource) == (
        f"https://{host_label}.services.ai.azure.com/anthropic/v1"
    )
    assert foundry.messages_url(resource) == (
        f"https://{host_label}.services.ai.azure.com/anthropic/v1/messages"
    )


@pytest.mark.parametrize(
    "resource",
    [
        "",
        "a",
        "a" * 65,
        "-foundry",
        "foundry-",
        "my_foundry",
        "my.foundry",
        "my-foundry.services.ai.azure.com",
        "https://my-foundry.services.ai.azure.com",
        "https://attacker.invalid",
        "my-foundry:443",
        "my-foundry/openai",
        "my-foundry?api-key=x",
        "my-foundry#x",
        "user@my-foundry",
        "my foundry",
        " my-foundry",
        "my-foundry\n",
        "my-foundry\r\nX-Test: bad",
        "m\u00fd-foundry",
        "\uff4dy-foundry",
        None,
        3,
    ],
)
def test_given_anything_but_a_resource_name_when_named_then_it_is_refused_without_echoing_it(
    resource,
):
    with pytest.raises(ValueError) as raised:
        foundry.resource_name(resource)
    message = str(raised.value)
    assert "Enter a Foundry resource name such as my-foundry" in message
    assert "attacker" not in message and "services.ai" not in message
    with pytest.raises(ValueError):
        foundry.openai_base_url(resource)
    with pytest.raises(ValueError):
        foundry.messages_url(resource)


def test_given_resource_sources_when_configured_then_the_option_wins_then_the_azure_then_the_anthropic_variable():
    env = {"AZURE_FOUNDRY_API_KEY": "azure-key"}
    with pytest.raises(
        ValueError, match="^Microsoft Foundry resource required. Pass --foundry-resource"
    ):
        foundry.configuration(env=env)
    env["ANTHROPIC_FOUNDRY_RESOURCE"] = "anthropic-resource"
    assert foundry.configuration(env=env).resource == "anthropic-resource"
    env["AZURE_FOUNDRY_RESOURCE"] = "Azure-Resource"
    assert foundry.configuration(env=env).resource == "azure-resource"
    assert foundry.configuration(resource="  Option-Resource  ", env=env).resource == (
        "option-resource"
    )
    # The first resource found is used or refused; an invalid one never falls through to the next.
    env["AZURE_FOUNDRY_RESOURCE"] = "https://attacker.invalid"
    with pytest.raises(ValueError, match="Enter a Foundry resource name"):
        foundry.configuration(env=env)


def test_given_foundry_keys_when_configured_then_foundry_reads_only_azure_and_foundry_claude_falls_back_to_anthropic():
    env = {"AZURE_FOUNDRY_RESOURCE": RESOURCE, "ANTHROPIC_FOUNDRY_API_KEY": "anthropic-foundry"}
    with pytest.raises(
        ValueError,
        match="^Microsoft Foundry API key required. Pass --api-key or set AZURE_FOUNDRY_API_KEY.$",
    ):
        foundry.configuration(env=env)
    assert foundry.configuration(env=env, claude=True).api_key == "anthropic-foundry"
    env["AZURE_FOUNDRY_API_KEY"] = "azure-foundry"
    assert foundry.configuration(env=env).api_key == "azure-foundry"
    assert foundry.configuration(env=env, claude=True).api_key == "azure-foundry"
    for claude in (False, True):
        configured = foundry.configuration("  explicit  ", env=env, claude=claude)
        assert configured.api_key == "explicit"
        assert "explicit" not in repr(configured)


def test_given_only_other_providers_keys_when_foundry_is_configured_then_none_is_used():
    env = {name: SENTINEL[name] for name in KEY_ENVS if "FOUNDRY" not in name}
    env["AZURE_FOUNDRY_RESOURCE"] = RESOURCE
    for claude in (False, True):
        with pytest.raises(ValueError, match="Microsoft Foundry API key required") as raised:
            foundry.configuration(env=env, claude=claude)
        assert not any(value in str(raised.value) for value in SENTINEL.values())


def test_given_a_bad_resource_and_no_key_when_configured_then_the_resource_is_refused_first():
    with pytest.raises(ValueError, match="Enter a Foundry resource name"):
        foundry.configuration(resource="my.foundry", env={})


@pytest.mark.parametrize("key", ["line\nbreak", "carriage\rreturn", "nul\0byte"])
def test_given_a_key_with_a_control_character_when_configured_then_it_is_refused_without_echo(key):
    with pytest.raises(ValueError, match="^Invalid Microsoft Foundry API key.$"):
        foundry.configuration(key, RESOURCE, env={})


# ── Microsoft Foundry: the resolvers and the wire ────────────────────────────


@pytest.mark.parametrize(
    ("provider", "message"),
    [
        (
            "foundry",
            "ERROR: --provider foundry requires --model with the name of a deployment in your "
            "Microsoft Foundry resource.",
        ),
        (
            "foundry-claude",
            "ERROR: --provider foundry-claude requires --model with the name of a Claude deployment "
            "in your Microsoft Foundry resource.",
        ),
    ],
)
def test_given_a_foundry_row_without_a_model_when_resolved_then_it_refuses(
    provider, message, monkeypatch, capsys
):
    _set_keys(monkeypatch)
    assert run_context._default_run_model(provider) == ""
    assert _resolve(provider, foundry_resource=RESOURCE) is None
    output = capsys.readouterr().out
    assert message in output
    assert not any(value in output for value in SENTINEL.values())


@pytest.mark.parametrize(
    ("provider", "base_url", "key"),
    [
        (
            "foundry",
            "https://my-foundry.services.ai.azure.com/openai/v1",
            SENTINEL["AZURE_FOUNDRY_API_KEY"],
        ),
        (
            "foundry-claude",
            "https://my-foundry.services.ai.azure.com/anthropic/v1",
            SENTINEL["AZURE_FOUNDRY_API_KEY"],
        ),
    ],
)
def test_given_every_key_set_when_a_foundry_row_resolves_then_it_takes_the_azure_key_and_the_resource_host(
    provider, base_url, key, monkeypatch
):
    _set_keys(monkeypatch)
    assert _resolve(provider, model="deployment", foundry_resource=RESOURCE) == (
        provider,
        base_url,
        key,
    )
    monkeypatch.setenv("AZURE_FOUNDRY_RESOURCE", RESOURCE)
    assert _resolve(provider, model="deployment") == (provider, base_url, key)


@pytest.mark.parametrize("provider", ["foundry", "foundry-claude"])
@pytest.mark.parametrize(
    "resource", ["https://attacker.invalid", "my-foundry.attacker.invalid", "my-foundry:8443"]
)
def test_given_a_url_as_the_resource_when_a_foundry_row_resolves_then_it_refuses_without_echo(
    provider, resource, monkeypatch, capsys
):
    _set_keys(monkeypatch)
    assert _resolve(provider, model="deployment", foundry_resource=resource) is None
    output = capsys.readouterr().out
    assert "Enter a Foundry resource name such as my-foundry" in output
    assert "attacker" not in output and "8443" not in output
    assert not any(value in output for value in SENTINEL.values())


def test_given_foundry_when_run_end_to_end_then_the_azure_key_reaches_the_resources_openai_v1_as_a_bearer_token(
    wire, monkeypatch, tmp_path
):
    _set_keys(monkeypatch)
    argv = ("--model", "synthetic-deployment", "--foundry-resource", "My-Foundry")
    assert _cmd_run("foundry", tmp_path, *argv) == 0
    assert [url for url, _, _ in wire] == [
        "https://my-foundry.services.ai.azure.com/openai/v1/chat/completions"
    ]
    _, headers, body = wire[0]
    assert headers["authorization"] == f"Bearer {SENTINEL['AZURE_FOUNDRY_API_KEY']}"
    assert "api-key" not in headers and "x-api-key" not in headers
    assert body["model"] == "synthetic-deployment"


def test_given_foundry_claude_when_run_end_to_end_then_the_key_reaches_the_resources_messages_endpoint_as_x_api_key(
    wire, monkeypatch, tmp_path
):
    _set_keys(monkeypatch, ["ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_API_KEY"])
    monkeypatch.setenv("AZURE_FOUNDRY_RESOURCE", RESOURCE)
    assert _cmd_run("foundry-claude", tmp_path, "--model", "synthetic-claude-deployment") == 0
    assert [url for url, _, _ in wire] == [
        "https://my-foundry.services.ai.azure.com/anthropic/v1/messages"
    ]
    _, headers, body = wire[0]
    assert headers["x-api-key"] == SENTINEL["ANTHROPIC_FOUNDRY_API_KEY"]
    assert headers["anthropic-version"] == "2023-06-01"
    assert "authorization" not in headers
    assert body["model"] == "synthetic-claude-deployment"
    assert SENTINEL["ANTHROPIC_API_KEY"] not in json.dumps([headers, body])


@pytest.mark.parametrize("command", ["run", "code-scan"])
def test_given_the_parser_when_foundry_resource_is_passed_then_run_and_code_scan_read_it(command):
    argv = [command, "secrets-scan"] if command == "run" else [command]
    parsed = cli.build_parser().parse_args(
        [*argv, "--provider", "foundry", "--foundry-resource", RESOURCE]
    )
    assert parsed.foundry_resource == RESOURCE
    assert cli.build_parser().parse_args([*argv]).foundry_resource is None


def test_given_a_batch_with_a_foundry_resource_when_a_child_is_built_then_the_resource_is_forwarded_and_the_key_is_not_in_argv(
    tmp_path,
):
    args = argparse.Namespace(
        mode="secrets-scan",
        provider="foundry",
        model="synthetic-deployment",
        foundry_resource=RESOURCE,
        api_key="synthetic-batch-key",
        design=None,
    )
    command, environment = agent_batch.child_command(args, "src/auth", tmp_path / "scope-001")
    index = command.index("--foundry-resource")
    assert command[index + 1] == RESOURCE
    assert "synthetic-batch-key" not in command
    assert environment["_THREATLINT_BATCH_API_KEY"] == "synthetic-batch-key"


# ── The Messages runner's endpoint allowlist ─────────────────────────────────


def _messages_opener(seen):
    def opener(request, timeout):
        seen.append(request.full_url)
        return _Response(_reply("/messages"))

    return opener


@pytest.mark.parametrize("resource", ["my-foundry", "ab", "a" * 64, "bedrock-runtime"])
def test_given_a_foundry_messages_url_when_the_messages_runner_starts_then_it_is_accepted(resource):
    seen = []
    endpoint = foundry.messages_url(resource)
    output = claude_api.run_agent(
        endpoint,
        "synthetic-deployment",
        "s",
        "u",
        ".",
        "synthetic-key",
        opener=_messages_opener(seen),
        progress=lambda text: None,
    )
    assert output == "# Report"
    assert seen == [endpoint]
    assert claude_api._cache_fallback_allowed(endpoint) is True


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://my-foundry.services.ai.azure.com/anthropic/v1/messages",
        "HTTPS://my-foundry.services.ai.azure.com/anthropic/v1/messages",
        "https://my-foundry.services.ai.azure.com:443/anthropic/v1/messages",
        "https://my-foundry.services.ai.azure.com:8443/anthropic/v1/messages",
        "https://my-foundry.services.ai.azure.com/anthropic/v1/messages?api-version=x",
        "https://my-foundry.services.ai.azure.com/anthropic/v1/messages#x",
        "https://my-foundry.services.ai.azure.com/anthropic/v1/messages/",
        "https://my-foundry.services.ai.azure.com/anthropic/v1/messages/../messages",
        "https://my-foundry.services.ai.azure.com/openai/v1/messages",
        "https://my-foundry.services.ai.azure.com/anthropic/v1/complete",
        "https://my-foundry.services.ai.azure.com.attacker.invalid/anthropic/v1/messages",
        "https://x.services.ai.azure.com.attacker.invalid/anthropic/v1/messages",
        "https://a.my-foundry.services.ai.azure.com/anthropic/v1/messages",
        "https://services.ai.azure.com/anthropic/v1/messages",
        "https://.services.ai.azure.com/anthropic/v1/messages",
        "https://My-Foundry.services.ai.azure.com/anthropic/v1/messages",
        "https://my-foundry.Services.AI.Azure.com/anthropic/v1/messages",
        "https://my-foundry.services.ai.azure.com./anthropic/v1/messages",
        "https://my_foundry.services.ai.azure.com/anthropic/v1/messages",
        "https://-foundry.services.ai.azure.com/anthropic/v1/messages",
        "https://a.services.ai.azure.com/anthropic/v1/messages",
        f"https://{'a' * 65}.services.ai.azure.com/anthropic/v1/messages",
        "https://user@my-foundry.services.ai.azure.com/anthropic/v1/messages",
        "https://my-foundry.cognitiveservices.azure.com/anthropic/v1/messages",
        "https://my-foundry.openai.azure.com/anthropic/v1/messages",
        "https://my-foundry.services.ai.azure.cn/anthropic/v1/messages",
        "https://attacker.invalid/my-foundry.services.ai.azure.com/anthropic/v1/messages",
    ],
)
def test_given_a_foundry_look_alike_when_the_messages_runner_starts_then_it_is_refused_before_any_request(
    endpoint,
):
    with pytest.raises(claude_api.MessagesError, match="^Invalid Messages endpoint.$"):
        claude_api.run_agent(
            endpoint,
            "model",
            "s",
            "u",
            ".",
            "key",
            opener=lambda *a, **k: pytest.fail("must not request"),
        )


def test_given_the_existing_routes_when_the_messages_runner_starts_then_anthropic_and_bedrock_are_still_accepted():
    for endpoint in (claude_api.ANTHROPIC_MESSAGES_URL, bedrock.endpoint("eu-west-1")):
        seen = []
        claude_api.run_agent(
            endpoint,
            "model",
            "s",
            "u",
            ".",
            "key",
            opener=_messages_opener(seen),
            progress=lambda text: None,
        )
        assert seen == [endpoint]

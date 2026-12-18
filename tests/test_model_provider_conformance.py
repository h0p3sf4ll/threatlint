"""Feature: every model provider row sends its own key to its own host, and nothing else gets a row.

One conformance suite over threatlint.model_providers.REGISTRY. EXPECTED below is a reviewed literal: for each
provider, the environment variables its key may come from and the one host that may receive it. Its keys must
equal the registry's, so a new row fails here until someone writes down where its key may go, and a row that
pairs one provider's key with another provider's host fails. The end-to-end scenarios drive `threatlint run`
through the real resolvers and runners with a scripted fake opener, so the chat protocol (which has no
host pin of its own, because LM Studio may live anywhere) is checked too. Keys are synthetic sentinels, the
home is private and the signed-in CLIs are faked: no network, no model call.
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import io
import json
import os
import re
import subprocess
import sys
import types
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from threatlint import (
    agent_runner,
    avit_headless,
    bedrock,
    claude_code,
    cli,
    codex_cli,
    copilot_cli,
    foundry,
    models,
    run_context,
)
from threatlint import model_providers
from threatlint.kernel import transport

ROOT = Path(__file__).resolve().parents[1]
LMSTUDIO_URL = "http://127.0.0.1:9/v1"
BEDROCK_MODEL = "anthropic.claude-synthetic-v1"
BEDROCK_KEYS = ("AWS_BEARER_TOKEN_BEDROCK", "BEDROCK_API_KEY")
FOUNDRY_RESOURCE = "synthetic-foundry"
FOUNDRY_HOST = f"{FOUNDRY_RESOURCE}.services.ai.azure.com"
# The rows with no default model: each run names one (a Bedrock model ID or a Foundry deployment).
RUN_MODELS = {
    "bedrock": BEDROCK_MODEL,
    "bedrock-models": "mistral.synthetic-model-v1:0",
    "foundry-claude": "synthetic-claude-deployment",
    "foundry": "synthetic-deployment",
}

# provider -> (environment variables its key may come from, in precedence order; the one host that may
# receive it, None when the provider sends no key over HTTP). lmstudio reads no key variable; its host is
# whatever --base-url names, here LMSTUDIO_URL. The Foundry rows' host is the --foundry-resource the run names.
EXPECTED = {
    "lmstudio": ((), "127.0.0.1"),
    "openai": (("OPENAI_API_KEY",), "api.openai.com"),
    "gemini": (("GEMINI_API_KEY", "GOOGLE_API_KEY"), "generativelanguage.googleapis.com"),
    "grok": (("XAI_API_KEY",), "api.grok.com"),
    "claude": (("ANTHROPIC_API_KEY",), "api.anthropic.com"),
    "claude-code": ((), None),
    "codex": ((), None),
    "copilot": ((), None),
    "bedrock": (BEDROCK_KEYS, "bedrock-runtime.us-east-1.amazonaws.com"),
    "bedrock-models": (BEDROCK_KEYS, "bedrock-mantle.us-east-1.api.aws"),
    "foundry-claude": (("AZURE_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_API_KEY"), FOUNDRY_HOST),
    "foundry": (("AZURE_FOUNDRY_API_KEY",), FOUNDRY_HOST),
    "daybreak": (("OPENAI_API_KEY",), "api.openai.com"),
    "daybreak-bedrock": (BEDROCK_KEYS, "bedrock-mantle.us-east-2.api.aws"),
}
KEY_ENVS = sorted({name for envs, _ in EXPECTED.values() for name in envs})
SENTINEL = {name: f"{name.lower()}-sentinel" for name in KEY_ENVS}


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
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
    monkeypatch.setattr(claude_code, "login_status", lambda *a: claude_code.LoginStatus(True, True))
    monkeypatch.setattr(codex_cli, "login_status", lambda *a: codex_cli.LoginStatus(True, True))
    monkeypatch.setattr(copilot_cli, "login_status", lambda *a: copilot_cli.LoginStatus(True))
    monkeypatch.setattr(cli, "_lmstudio_models", lambda url: ["local-model"])
    monkeypatch.setattr(agent_runner, "_lmstudio_models", lambda url: ["local-model"])
    return home


# ── The registry ─────────────────────────────────────────────────────────────


def test_given_the_reviewed_expectation_table_when_compared_then_its_keys_are_the_registry_in_order():
    assert list(EXPECTED) == list(model_providers.REGISTRY)
    assert list(model_providers.REGISTRY) == list(run_context._RUN_PROVIDERS)


# host -> the provider that runs it. A Bedrock API key serves both the Messages runtime and Mantle on AWS; a
# Foundry key serves both the OpenAI-compatible and the Anthropic APIs of one Microsoft Foundry resource.
HOST_OWNER = {
    "api.openai.com": "OpenAI",
    "generativelanguage.googleapis.com": "Google",
    "api.grok.com": "xAI",
    "api.anthropic.com": "Anthropic",
    "bedrock-runtime.us-east-1.amazonaws.com": "AWS",
    "bedrock-mantle.us-east-1.api.aws": "AWS",
    "bedrock-mantle.us-east-2.api.aws": "AWS",
    FOUNDRY_HOST: "Microsoft",
}


def test_given_the_expectation_table_when_each_key_variable_is_traced_then_it_reaches_one_owners_hosts():
    owners: dict[str, set] = {}
    for envs, host in EXPECTED.values():
        for name in envs:
            owners.setdefault(name, set()).add(HOST_OWNER[host])
    assert owners == {
        "OPENAI_API_KEY": {"OpenAI"},
        "GEMINI_API_KEY": {"Google"},
        "GOOGLE_API_KEY": {"Google"},
        "XAI_API_KEY": {"xAI"},
        "ANTHROPIC_API_KEY": {"Anthropic"},
        "AWS_BEARER_TOKEN_BEDROCK": {"AWS"},
        "BEDROCK_API_KEY": {"AWS"},
        "AZURE_FOUNDRY_API_KEY": {"Microsoft"},
        "ANTHROPIC_FOUNDRY_API_KEY": {"Microsoft"},
    }


@pytest.mark.parametrize("name", list(EXPECTED))
def test_given_a_row_when_compared_with_the_expectation_table_then_its_key_variables_and_host_agree(
    name,
):
    spec = model_providers.get(name)
    envs, host = EXPECTED[name]
    if spec.api_base_url is not None:
        assert spec.key_envs == envs
        assert spec.api_base_url.startswith("https://")
        assert urlsplit(spec.api_base_url).hostname == host
    elif name in ("bedrock", "bedrock-models", "daybreak-bedrock"):
        # bedrock.configuration owns these rows' key variables; the row declares none of its own.
        assert spec.key_envs == ()
        assert envs == bedrock.KEY_ENV_NAMES
    elif name in ("foundry", "foundry-claude"):
        # foundry.configuration owns these rows' key variables; the row declares none of its own.
        assert spec.key_envs == ()
        assert envs == (
            foundry.CLAUDE_KEY_ENV_NAMES if name == "foundry-claude" else foundry.KEY_ENV_NAMES
        )
    else:
        assert spec.key_envs == envs == ()


@pytest.mark.parametrize("name", ["opneai", "OpenAI", " openai", "", None, 3, "default"])
def test_given_a_name_no_row_owns_when_looked_up_then_nothing_is_returned_and_get_raises(name):
    assert model_providers.find(name) is None
    with pytest.raises(model_providers.UnknownModelProvider) as raised:
        model_providers.get(name)
    # A fixed message, as on the user-facing path: nothing the caller typed is echoed.
    assert str(raised.value) == "Unknown model provider."
    assert isinstance(raised.value, LookupError)


def test_given_a_long_unknown_name_when_get_raises_then_no_part_of_it_is_echoed():
    with pytest.raises(model_providers.UnknownModelProvider) as raised:
        model_providers.get("sk-synthetic-typed-by-mistake-" + "x" * 200)
    assert str(raised.value) == "Unknown model provider."


def test_given_the_registry_when_a_row_is_added_replaced_or_changed_then_it_refuses():
    with pytest.raises(TypeError):
        model_providers.REGISTRY["opneai"] = model_providers.REGISTRY["openai"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        model_providers.REGISTRY["openai"].api_base_url = "https://evil.example/v1"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"name": "openai"}, "Duplicate model provider: openai"),
        ({"protocol": "smtp"}, "Unknown protocol for synthetic: smtp"),
        ({"default_model_source": "guess"}, "Unknown default model source for synthetic: guess"),
        ({"key_envs": ("SYNTHETIC_KEY",)}, "synthetic: key_envs and api_base_url go together"),
        ({"api_base_url": "http://plain.example/v1"}, "synthetic: api_base_url must be https"),
    ],
)
def test_given_a_malformed_row_when_the_registry_is_built_then_it_raises_naming_the_row(
    change, message
):
    row = model_providers.ModelProvider(
        name="synthetic",
        label="Synthetic",
        protocol="chat",
        api_base_url="https://synthetic.example/v1",
        key_envs=("SYNTHETIC_KEY",),
    )
    if "key_envs" in change:
        row = dataclasses.replace(row, api_base_url=None)
    with pytest.raises(ValueError, match=f"^{re.escape(message)}$"):
        model_providers._index(
            [*model_providers.REGISTRY.values(), dataclasses.replace(row, **change)]
        )


def test_given_the_registry_when_its_protocols_are_collected_then_they_are_exactly_the_closed_set():
    assert {spec.protocol for spec in model_providers.REGISTRY.values()} == set(
        model_providers.PROTOCOLS
    )


def test_given_the_resolver_table_when_compared_then_it_has_one_resolver_per_row_and_keyed_rows_only_reach_the_key_resolver():
    assert list(run_context._RESOLVERS) == list(model_providers.REGISTRY)
    keyed = {name for name, spec in model_providers.REGISTRY.items() if spec.api_base_url}
    shared = {
        name
        for name, resolver in run_context._RESOLVERS.items()
        if resolver is run_context._resolve_api_key
    }
    assert shared <= keyed
    assert keyed - shared == {"daybreak"}
    assert run_context._RESOLVERS["daybreak"] is run_context._resolve_daybreak


def test_given_the_resolver_table_when_an_entry_is_assigned_then_type_error_is_raised():
    with pytest.raises(TypeError):
        run_context._RESOLVERS["openai"] = run_context._resolve_lmstudio
    with pytest.raises(TypeError):
        run_context._RESOLVERS["perforce"] = run_context._resolve_api_key
    assert run_context._RESOLVERS["openai"] is run_context._resolve_api_key


# Blocks that can catch the KeyError of a missing resolver and fall through to a default.
GUARDS = (ast.Try, ast.TryStar, ast.With, ast.AsyncWith)


def _resolver_table_reads(source: str) -> list[str]:
    """How run_context reads _RESOLVERS: 'call' for a plain `_RESOLVERS[name](...)` in a function with no try,
    try/except* or with block (`with contextlib.suppress(KeyError):` turns a missing resolver into whatever follows
    as surely as a try does), otherwise the unparsed expression around the read (a .get, an `in` test, a copy)."""
    tree = ast.parse(source)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}

    def enclosing(node, kind):
        while node in parents and not isinstance(node, kind):
            node = parents[node]
        return node if isinstance(node, kind) else None

    reads = []
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Name)
            and node.id == "_RESOLVERS"
            and isinstance(node.ctx, ast.Load)
        ):
            continue
        parent = parents[node]
        called = (
            isinstance(parent, ast.Subscript)
            and parent.value is node
            and isinstance(parents[parent], ast.Call)
            and parents[parent].func is parent
        )
        function = enclosing(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        guarded = function is not None and any(isinstance(n, GUARDS) for n in ast.walk(function))
        reads.append("call" if called and not guarded else ast.unparse(parents[parent]))
    return reads


def test_given_the_run_context_source_when_scanned_then_the_resolver_table_is_never_read_with_a_default():
    source = (ROOT / "src" / "threatlint" / "run_context.py").read_text(encoding="utf-8")
    # One read, `_RESOLVERS[spec.name](...)` after the registry lookup: no .get, no membership fallback such as
    # `_RESOLVERS[x] if x in _RESOLVERS else _resolve_lmstudio`, and no try, try/except* or with block that turns
    # a KeyError into a default. Any with block anywhere in the function that reads the table counts as such a
    # guard, on purpose: the gate cannot tell contextlib.suppress(KeyError) from a harmless context manager.
    assert _resolver_table_reads(source) == ["call"]


def _holder(source: str) -> str:
    """The name of the one function in run_context.py that reads _RESOLVERS."""
    tree = ast.parse(source)
    return next(
        function.name
        for function in ast.walk(tree)
        if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(isinstance(n, ast.Name) and n.id == "_RESOLVERS" for n in ast.walk(function))
    )


def _calls_to(name: str, source: str) -> tuple[int, list[str]]:
    """(how many calls name `name`, the unparsed ones a try, try/except* or with block wraps).

    A call counts as `name(...)` or `module.name(...)`. Unlike the read itself, a caller is refused only when the
    call sits inside a guard block of its own function: cmd_run holds unrelated try blocks around other work."""
    tree = ast.parse(source)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    total, wrapped = 0, []
    for node in ast.walk(tree):
        func = node.func if isinstance(node, ast.Call) else None
        if not (
            (isinstance(func, ast.Name) and func.id == name)
            or (isinstance(func, ast.Attribute) and func.attr == name)
        ):
            continue
        total += 1
        ancestor = parents.get(node)
        while ancestor is not None and not isinstance(
            ancestor, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        ):
            if isinstance(ancestor, GUARDS):
                wrapped.append(ast.unparse(node))
                break
            ancestor = parents.get(ancestor)
    return total, wrapped


def test_given_every_module_that_calls_the_resolver_read_when_scanned_then_no_caller_wraps_it_in_a_guard():
    # A fallback in a caller (`try: return _resolve_provider(...) except KeyError: return _resolve_lmstudio(...)`)
    # turns a missing resolver into a default as surely as one beside the read. Every module under
    # src/threatlint that calls the holder is scanned, found here rather than listed, so a new caller is covered.
    package = ROOT / "src" / "threatlint"
    holder = _holder((package / "run_context.py").read_text(encoding="utf-8"))
    assert holder == "_resolve_provider"
    calls, wrapped = 0, {}
    for path in sorted(package.rglob("*.py")):
        total, guarded = _calls_to(holder, path.read_text(encoding="utf-8"))
        calls += total
        if guarded:
            wrapped[path.relative_to(package).as_posix()] = guarded
    assert wrapped == {}
    # cli's wrapper calls run_context's; cmd_run and dast.step_review call the wrapper
    assert calls >= 3


@pytest.fixture
def recorded_runners(monkeypatch):
    calls = []
    for owner, attribute, kind in (
        (cli, "_run_agent", "chat"),
        (cli, "_run_claude_api", "messages"),
        (cli, "_run_responses_agent", "responses"),
        (claude_code, "run_agent", "claude-code"),
        (codex_cli, "run_agent", "codex"),
        (copilot_cli, "run_agent", "copilot"),
    ):
        monkeypatch.setattr(
            owner, attribute, lambda *a, _kind=kind, **k: calls.append((_kind, a, k)) or "# R"
        )
    return calls


@pytest.mark.parametrize("protocol_name", model_providers.PROTOCOLS)
def test_given_a_row_of_each_protocol_when_run_model_dispatches_then_only_that_protocols_runner_runs(
    protocol_name, recorded_runners
):
    spec = model_providers.ModelProvider(
        "synthetic", "Synthetic", protocol_name, endpoint_path="/path"
    )
    cli._run_model(spec, "https://synthetic.example/v1", "m", "s", "u", "/repo", "k", ())
    assert [call[0] for call in recorded_runners] == [protocol_name]
    kind, positional, kwargs = recorded_runners[0]
    if kind in model_providers.CLI_PROTOCOLS:
        assert "api_key" not in kwargs
    else:
        assert positional[0] == "https://synthetic.example/v1/path"
        assert kwargs["api_key"] == "k"
        assert "access_program" not in kwargs


def test_given_a_row_whose_protocol_has_no_branch_when_run_model_dispatches_then_it_raises_and_no_runner_runs(
    recorded_runners,
):
    spec = model_providers.ModelProvider("synthetic", "Synthetic", "smtp")
    with pytest.raises(RuntimeError, match="^No runner for model protocol 'smtp'.$"):
        cli._run_model(spec, "https://synthetic.example/v1", "m", "s", "u", "/repo", "k", ())
    assert recorded_runners == []


@pytest.mark.parametrize("name", list(EXPECTED))
def test_given_a_row_when_its_label_and_images_flag_are_read_then_only_lmstudio_lacks_a_label(name):
    spec = model_providers.get(name)
    assert (spec.label is None) == (name == "lmstudio")
    assert spec.label is None or spec.label.strip() == spec.label != ""
    assert spec.images_as_files is (spec.protocol in ("claude-code", "codex", "copilot"))


def test_given_a_fresh_interpreter_when_the_registry_is_imported_then_no_runner_bedrock_or_catalog_loads():
    code = (
        "import sys; before = set(sys.modules); import threatlint.model_providers; "
        "print(sorted(m for m in set(sys.modules) - before"
        " if m.split('.')[0] in ('threatlint', 'json') or m.startswith('importlib.resources')))"
    )
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True
    )
    assert result.stdout.strip() == str(
        [
            "threatlint",
            "threatlint.kernel",
            "threatlint.kernel.program_search",
            "threatlint.kernel.python_path",
            "threatlint.model_providers",
        ]
    )


def test_given_a_row_whose_default_model_source_has_no_branch_when_the_run_model_is_chosen_then_it_raises(
    monkeypatch,
):
    # Like cli._run_model for an unknown protocol: no default branch. The registry refuses such a row at import,
    # so only a synthetic row reaches it; an explicit --model still wins before the source is read.
    spec = model_providers.ModelProvider(
        "synthetic", "Synthetic", "chat", default_model="row-model", default_model_source="weather"
    )
    monkeypatch.setattr(model_providers, "find", lambda name: spec if name == "synthetic" else None)
    with pytest.raises(RuntimeError, match="^Unknown default model source for synthetic: weather$"):
        run_context._default_run_model("synthetic")
    assert run_context._default_run_model("synthetic", "explicit") == "explicit"


def test_given_the_default_model_constants_when_read_through_cli_and_run_context_then_each_is_one_object():
    assert cli._OPENAI_DEFAULT_MODEL is run_context._OPENAI_DEFAULT_MODEL
    assert run_context._OPENAI_DEFAULT_MODEL is model_providers.get("openai").default_model
    assert run_context._default_run_model("daybreak-bedrock") == bedrock.DAYBREAK_BLUE_MODEL
    assert (
        run_context._default_run_model("daybreak") == model_providers.get("daybreak").default_model
    )


# ── Frozen help and refusal text that a new row must also edit ───────────────


def _run_help(flag: str) -> str:
    parser = cli.build_parser()
    commands = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return next(a.help for a in commands.choices["run"]._actions if flag in a.option_strings)


@pytest.mark.parametrize("name", list(EXPECTED))
def test_given_a_row_when_the_frozen_run_help_is_read_then_it_names_the_provider_its_key_and_its_default(
    name,
):
    spec = model_providers.get(name)
    assert re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", _run_help("--provider")), (
        f"{name}: name the provider in the help string of `run --provider` in src/threatlint/cli.py "
        "(and in tests/fixtures/cli-contract.json)"
    )
    if spec.key_envs:
        assert spec.key_envs[0] in _run_help("--api-key")
    elif EXPECTED[name][0]:
        # A row whose module owns its key variables: every one of them is named.
        assert all(variable in _run_help("--api-key") for variable in EXPECTED[name][0])
    if spec.default_model:
        assert f"{spec.default_model} for {name}" in _run_help("--model")
    if spec.default_model_source == "scan-policy":
        assert models.SCAN_MODEL in _run_help("--model")


def test_given_the_headless_rows_when_compared_then_they_are_the_resolve_avits_message_and_the_headless_runner_set(
    monkeypatch, tmp_path
):
    headless = [name for name, spec in model_providers.REGISTRY.items() if spec.headless]
    source = (ROOT / "src" / "threatlint" / "cli.py").read_text(encoding="utf-8")
    named = re.findall(r"`run fp-review` with --provider ([a-z, -]+)\.", source)
    assert len(named) == 1
    assert re.split(r", or |, ", named[0]) == headless
    for module in (claude_code, codex_cli, copilot_cli):
        monkeypatch.setattr(module, "run_agent", lambda *a, **k: "# Report\n")
    monkeypatch.setattr(
        sys.modules["threatlint.claude_api"], "run_agent", lambda *a, **k: "# Report\n"
    )
    accepted = []
    for name in model_providers.REGISTRY:
        try:
            avit_headless._run_review_model(
                name, "s", "p", tmp_path, "m", types.SimpleNamespace(), "https://x", "k"
            )
        except avit_headless.ResolveError:
            continue
        accepted.append(name)
    assert accepted == headless


@pytest.mark.parametrize("name", list(EXPECTED))
def test_given_resolve_avits_when_cmd_run_gates_a_row_then_only_headless_rows_pass(
    name, monkeypatch, capsys
):
    reached = []
    monkeypatch.setattr(cli, "_resolve_provider", lambda args: reached.append(args.provider))
    args = cli.build_parser().parse_args(
        ["run", "fp-review", "--resolve-avits", "--yes", "--provider", name]
    )
    assert cli.cmd_run(args) == 1
    refused = "--resolve-avits requires `run fp-review`" in capsys.readouterr().out
    assert refused is not model_providers.get(name).headless
    assert reached == ([] if refused else [name])


def test_given_the_dast_review_choices_when_compared_then_each_is_a_chat_or_messages_row():
    source = (ROOT / "src" / "threatlint" / "dast_cli.py").read_text(encoding="utf-8")
    found = re.findall(r'"--review-provider",\s*choices=\[([^\]]*)\]', source)
    assert len(found) == 1
    choices = re.findall(r'"([^"]+)"', found[0])
    assert choices == ["lmstudio", "openai", "claude"]
    for name in choices:
        assert model_providers.get(name).protocol in ("chat", "messages")


# ── End to end: each key reaches only its own host ──────────────────────────


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _messages_stream() -> bytes:
    events = [
        {"type": "message_start", "message": {"type": "message", "role": "assistant"}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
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


def _scripted_reply(url: str) -> bytes:
    """One complete final answer in the wire format the endpoint's protocol expects (url: its path)."""
    if url.endswith("/chat/completions"):
        chunk = {"choices": [{"delta": {"content": "# Report"}, "finish_reason": "stop"}]}
        return f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n".encode()
    if url.endswith("/messages"):
        return _messages_stream()
    if url.endswith("/responses"):
        output = [{"type": "message", "content": [{"type": "output_text", "text": "# Report"}]}]
        return json.dumps({"status": "completed", "output": output}).encode()
    raise AssertionError(f"unexpected model endpoint {url}")


@pytest.fixture
def wire(monkeypatch, tmp_path):
    """The real runners with a scripted fake opener. Per request: (host, key, everything sent), where
    everything sent is the full URL with its query string, the body and every header value, as text."""
    sent = []

    class Opener:
        def open(self, request, timeout=None):
            headers = {name.lower(): value for name, value in request.header_items()}
            key = headers.get("authorization", "").removeprefix("Bearer ") or headers.get(
                "x-api-key", ""
            )
            body = request.data or b""
            body = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
            everything = (request.full_url, body, *map(str, headers.values()))
            sent.append((urlsplit(request.full_url).hostname, key, everything))
            return _Response(_scripted_reply(urlsplit(request.full_url).path))

    monkeypatch.setattr(transport, "no_redirect_opener", lambda *a, **k: Opener())
    for module in (claude_code, codex_cli, copilot_cli):
        monkeypatch.setattr(
            module,
            "run_agent",
            lambda *a, **k: (
                sent.append((None, k.get("api_key", ""), tuple(map(str, (*a, *k.values())))))
                or "# R"
            ),
        )
    monkeypatch.setattr(cli, "_review_root", lambda *a: str(tmp_path))
    monkeypatch.setattr(cli, "_save_report", lambda *a: tmp_path / "report.md")
    return sent


def _cmd_run(name, tmp_path):
    argv = ["run", "secrets-scan", "--provider", name, "--output-dir", str(tmp_path)]
    argv += ["--base-url", LMSTUDIO_URL] if name == "lmstudio" else []
    argv += ["--model", RUN_MODELS[name]] if name in RUN_MODELS else []
    argv += (
        ["--foundry-resource", FOUNDRY_RESOURCE] if name in ("foundry", "foundry-claude") else []
    )
    return cli.cmd_run(cli.build_parser().parse_args(argv))


@pytest.mark.parametrize("name", list(EXPECTED))
def test_given_every_key_variable_set_when_a_row_runs_end_to_end_then_only_its_own_key_reaches_only_its_host(
    name, wire, monkeypatch, tmp_path
):
    for variable, value in SENTINEL.items():
        monkeypatch.setenv(variable, value)
    envs, host = EXPECTED[name]
    assert _cmd_run(name, tmp_path) == 0
    assert wire, "no model request was made"
    own = SENTINEL[envs[0]] if envs else ""
    others = set(SENTINEL.values()) - {own}
    for request_host, key, everything in wire:
        assert request_host == host
        assert key == own
        # No other provider's key anywhere: not in the query string, the body or inside a longer header.
        leaked = sorted(other for other in others if any(other in text for text in everything))
        assert leaked == []


@pytest.mark.parametrize("name", [name for name, (envs, _) in EXPECTED.items() if envs])
def test_given_only_other_rows_key_variables_when_a_keyed_row_runs_then_it_refuses_and_sends_nothing(
    name, wire, monkeypatch, tmp_path, capsys
):
    for variable, value in SENTINEL.items():
        if variable not in EXPECTED[name][0]:
            monkeypatch.setenv(variable, value)
    assert _cmd_run(name, tmp_path) == 1
    assert wire == []
    assert "API key required" in capsys.readouterr().out

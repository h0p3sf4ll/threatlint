"""Analysis modes, provider/model selection, and user-message assembly."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Callable

from . import model_providers, models as _models
from .agent_tools import _TOOL_TIMEOUT_S
from .agent_runner import _lmstudio_models
from .installation import _AGENTS_SRC, _CLAUDE_DIR
from .servicenow import ServiceNowError, collect_avits, requested_avits
from .skills import findings_context, findings_text
from .terminal import _bold, _red
from threatlint.kernel.program_search import find_program


_MODE_TO_AGENT: dict[str, str] = {
    "threat-model": "appsec-threat-modeler",
    "threat-model-deep": "appsec-threat-modeler",
    "security-review": "appsec-code-reviewer",
    "secrets-scan": "appsec-secrets-scanner",
    "iac-review": "appsec-iac-reviewer",
    "cicd-audit": "appsec-cicd-auditor",
    "dependency-audit": "appsec-dependency-auditor",
    "api-security": "appsec-api-security-reviewer",
    "auth-review": "appsec-auth-reviewer",
    "fp-review": "appsec-findings-reviewer",
    "compliance-check": "appsec-compliance-checker",
    "attack-tree": "appsec-attack-tree",
    "red-team": "appsec-red-team",
    "threat-delta": "appsec-threat-delta",
    "verify-fix": "appsec-verify-fix",
    "runtime-review": "appsec-runtime-reviewer",
    "business-logic-review": "appsec-business-logic-reviewer",
    "client-security-review": "appsec-client-security-reviewer",
    "crypto-review": "appsec-crypto-reviewer",
    "ai-security-review": "appsec-ai-security-reviewer",
    "security-test-plan": "appsec-security-test-planner",
    "secure-codegen-review": "appsec-secure-codegen-reviewer",
    "privacy-review": "appsec-privacy-reviewer",
    "detect-xshell": "appsec-xshell-detector",
    "chain-findings": "appsec-chain-analyst",
    "architecture-review": "appsec-architecture-reviewer",
    "vulnerability-scan": "appsec-vulnerability-scanner",
}


_OPENAI_DEFAULT_MODEL = model_providers.OPENAI_DEFAULT_MODEL


# The model-provider gate: the registry's names in --provider order. An unknown name fails closed.
_RUN_PROVIDERS = tuple(model_providers.REGISTRY)


def _default_run_model(provider: str, explicit: str | None = "") -> str:
    """Model for an analysis run: an explicit --model wins; Claude follows the scanning policy (threatlint.models)."""
    if explicit:
        return explicit
    spec = model_providers.find(provider)
    if spec is None:
        return ""
    if spec.default_model_source == "scan-policy":
        return _models.scan_model()
    if spec.default_model_source == "bedrock":
        from .bedrock import DAYBREAK_BLUE_MODEL  # noqa: PLC0415

        return DAYBREAK_BLUE_MODEL
    if spec.default_model_source == "row":
        return spec.default_model
    # No default source, as cli._run_model has no default protocol (the registry refuses such a row at import).
    raise RuntimeError(f"Unknown default model source for {spec.name}: {spec.default_model_source}")


def _resolve_agent_file(mode: str) -> tuple[str, Path] | None:
    """Bundled agent definition for ``mode``, falling back to a global Claude install."""
    agent_name = _MODE_TO_AGENT.get(mode)
    if not agent_name:
        return None
    for candidate in (
        _AGENTS_SRC / f"{agent_name}.md",
        Path.home() / _CLAUDE_DIR / "agents" / f"{agent_name}.md",
    ):
        if candidate.exists():
            return agent_name, candidate
    return None


_SEMGREP_AGENTS = frozenset({"appsec-findings-reviewer"})


_SEMGREP_INSTALL = (
    "Install Semgrep CLI before running this review, then retry:\n"
    "  python3 -m pip install semgrep     (or: brew install semgrep)\n"
    "  semgrep --version"
)


def _semgrep_version() -> str | None:
    """Installed Semgrep version, or None when the CLI is unavailable."""
    executable = find_program("semgrep", shutil.which)
    if not executable:
        return None
    try:
        # Fixed arguments and no shell: no external input is interpreted as a command.
        result = subprocess.run(
            ["semgrep", "--version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=_TOOL_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (
        result.stdout.strip().splitlines()[0]
        if result.returncode == 0 and result.stdout.strip()
        else None
    )


def _build_run_message(
    args: argparse.Namespace, repo_root: str, avits: tuple[str, str] | None = None
) -> str:
    """Assemble the user message; raises OSError/ValueError when a findings file is unusable."""
    mode = args.mode
    message = f"The repository to analyze is located at: {repo_root}\n"
    if getattr(args, "findings", None):
        message += findings_context(args.findings)
    if avits:
        message += findings_text(*avits)
        message += (
            "\nTriage every AVIT above as one finding in a single cohesive report, keeping each AVIT number"
            " as the original finding ID. Locate the flagged code in this repository from the AVIT fields.\n"
        )
    if getattr(args, "semgrep_version", None):
        message += (
            f"\nInstalled Semgrep CLI version: {args.semgrep_version}. "
            "Use Semgrep Pro (--pro) for new scans and rule validation; never silently fall back to OSS. "
            "CLI installation does not establish the engine used by an imported scan. "
            "Report the original scan engine only from its execution evidence or artifact metadata; "
            "when unavailable, say engine not recorded. For local scans use `semgrep scan`, "
            "--metrics=off --disable-version-check --no-secrets-validation; do not upload findings.\n"
        )
    if getattr(args, "target", ""):
        message += f"\nFocus area / target: {args.target}\n"
    if getattr(args, "deep", False) or mode == "threat-model-deep":
        message += "\nPerform a thorough, deep-dive analysis.\n"
    if mode == "security-review" and getattr(args, "base", None):
        message += f"\nReview commit range: {args.base}..{getattr(args, 'head', None) or 'HEAD'}\n"
    return (
        message
        + "\nBegin your full analysis now and produce the complete report as specified in your instructions."
    )


_ListModels = Callable[[str], list[str]] | None
_Resolved = tuple[str, str, str] | None
# (args, the provider's registry row, the --api-key value or "", the LM Studio model lister) -> (provider,
# base_url, api_key), or None after printing why the provider is unusable.
_Resolver = Callable[
    [argparse.Namespace, model_providers.ModelProvider, str, _ListModels], _Resolved
]


def _resolve_api_key(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    """A keyed API row: an explicit key, else the row's key variables in order, sent to its api_base_url."""
    api_key = api_key or next(
        (value for name in spec.key_envs if (value := os.environ.get(name, ""))), ""
    )
    if not api_key:
        print(
            _red(f"ERROR: {spec.label} API key required. Pass --api-key or set {spec.key_envs[0]}.")
        )
        return None
    return spec.name, spec.api_base_url, api_key


def _resolve_daybreak(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    if (
        _default_run_model(spec.name, getattr(args, "model", ""))
        != model_providers.DAYBREAK_OPENAI_MODEL
    ):
        print(
            _red(
                "ERROR: Daybreak Blue via OpenAI currently uses gpt-6-sol. "
                "Choose --model gpt-6-sol or omit --model."
            )
        )
        return None
    return _resolve_api_key(args, spec, api_key, list_models)


def _resolve_daybreak_bedrock(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    from . import bedrock  # noqa: PLC0415

    model = _default_run_model(spec.name, getattr(args, "model", ""))
    if model != bedrock.DAYBREAK_BLUE_MODEL:
        print(
            _red(f"ERROR: Daybreak Blue on Bedrock requires model {bedrock.DAYBREAK_BLUE_MODEL}.")
        )
        return None
    region = (getattr(args, "bedrock_region", "") or bedrock.DAYBREAK_BLUE_REGION).strip()
    try:
        selected = bedrock.configuration(api_key, region)
        base_url = bedrock.daybreak_blue_endpoint(selected.region)
    except ValueError as exc:
        print(_red(f"ERROR: {exc}"))
        return None
    return spec.name, base_url, selected.api_key


def _resolve_bedrock(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    from . import bedrock  # noqa: PLC0415

    if not (getattr(args, "model", "") or "").strip():
        print(
            _red(
                "ERROR: Bedrock requires --model with the exact Bedrock model or inference profile ID. "
                "Choose one available to your AWS account and region."
            )
        )
        return None
    family = bedrock.model_family(getattr(args, "model", "") or "")
    if family.startswith(bedrock.DAYBREAK_FAMILY):
        print(
            _red(
                "ERROR: Use --provider daybreak-bedrock for the Daybreak Blue OpenAI model; "
                "--provider bedrock uses the Claude Messages API."
            )
        )
        return None
    if family.startswith("openai."):
        print(
            _red(
                "ERROR: Use --provider bedrock-models for OpenAI models on Bedrock; "
                "--provider bedrock uses the Claude Messages API."
            )
        )
        return None
    try:
        selected = bedrock.configuration(api_key, getattr(args, "bedrock_region", "") or "")
    except ValueError as exc:
        print(_red(f"ERROR: {exc}"))
        return None
    return spec.name, selected.messages_url, selected.api_key


def _resolve_bedrock_models(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    """Bedrock's other models: the bedrock row's key and region, sent to Bedrock Mantle's OpenAI-compatible API."""
    from . import bedrock  # noqa: PLC0415

    model = (getattr(args, "model", "") or "").strip()
    if not model:
        print(
            _red(
                "ERROR: --provider bedrock-models requires --model with the exact Bedrock model or inference "
                "profile ID. Choose one available to your AWS account and region."
            )
        )
        return None
    family = bedrock.model_family(model)
    if family.startswith("anthropic."):
        print(
            _red(
                "ERROR: Use --provider bedrock for Claude models on Bedrock; "
                "--provider bedrock-models serves Bedrock's other models."
            )
        )
        return None
    if family.startswith(bedrock.DAYBREAK_FAMILY):
        print(_red("ERROR: Use --provider daybreak-bedrock for the Daybreak Blue OpenAI model."))
        return None
    try:
        selected = bedrock.configuration(api_key, getattr(args, "bedrock_region", "") or "")
        base_url = bedrock.mantle_endpoint(selected.region, model)
    except ValueError as exc:
        print(_red(f"ERROR: {exc}"))
        return None
    return spec.name, base_url, selected.api_key


def _foundry_configuration(args: argparse.Namespace, api_key: str, *, claude: bool):
    """The Foundry resource and key for a run, or None after printing why (a deployment name is required)."""
    from . import foundry  # noqa: PLC0415

    if not (getattr(args, "model", "") or "").strip():
        kind = "a Claude deployment" if claude else "a deployment"
        print(
            _red(
                f"ERROR: --provider {'foundry-claude' if claude else 'foundry'} requires --model with the name "
                f"of {kind} in your Microsoft Foundry resource."
            )
        )
        return None
    try:
        return foundry.configuration(
            api_key, getattr(args, "foundry_resource", "") or "", claude=claude
        )
    except ValueError as exc:
        print(_red(f"ERROR: {exc}"))
        return None


def _resolve_foundry(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    """Any model deployed in a Microsoft Foundry resource, through its OpenAI-compatible v1 API."""
    selected = _foundry_configuration(args, api_key, claude=False)
    if selected is None:
        return None
    return spec.name, selected.openai_base_url, selected.api_key


def _resolve_foundry_claude(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    """Claude deployed in a Microsoft Foundry resource, through its Anthropic Messages API."""
    selected = _foundry_configuration(args, api_key, claude=True)
    if selected is None:
        return None
    return spec.name, selected.anthropic_base_url, selected.api_key


def _resolve_claude_code(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    """Uses the signed-in Claude Code; an explicit --api-key is not used."""
    from . import claude_code  # noqa: PLC0415

    status = claude_code.login_status()
    if not status.installed:
        print(
            _red(
                "ERROR: Claude Code is not installed. Install it, run `claude` once to sign in, then retry."
            )
        )
        return None
    if not status.logged_in:
        print(
            _red(
                "ERROR: Claude Code is not signed in. Run `claude` in a terminal and sign in, then retry."
            )
        )
        return None
    return spec.name, "", ""


def _resolve_codex(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    from . import codex_cli  # noqa: PLC0415

    if api_key:
        print(_red("ERROR: --provider codex uses your Codex login and does not accept --api-key."))
        return None
    status = codex_cli.login_status()
    if not status.installed:
        print(_red("ERROR: Codex CLI is not installed. Install Codex and sign in, then retry."))
        return None
    if not status.logged_in:
        print(
            _red(
                "ERROR: Codex is not signed in. Run `codex login` or open Codex and sign in, then retry."
            )
        )
        return None
    return spec.name, "", ""


def _resolve_copilot(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    from . import copilot_cli  # noqa: PLC0415

    if api_key:
        print(
            _red(
                "ERROR: --provider copilot uses the Copilot CLI login and does not accept --api-key."
            )
        )
        return None
    if not copilot_cli.login_status().installed:
        print(
            _red(
                "ERROR: Copilot CLI is not installed. Install it and run `copilot login`, then retry."
            )
        )
        return None
    return spec.name, "", ""


def _resolve_lmstudio(
    args: argparse.Namespace,
    spec: model_providers.ModelProvider,
    api_key: str,
    list_models: _ListModels,
) -> _Resolved:
    base_url = args.base_url.rstrip("/")
    if not (list_models or _lmstudio_models)(base_url):
        print(_red("ERROR: LM Studio (Bionic) is not running or no model is loaded."))
        print("Open LM Studio, load a model, and start the local server")
        print("(Developer › Local Server › Start Server), then retry.")
        return None
    return spec.name, base_url, api_key


# One resolver per registry row, keyed by name (tests/test_model_provider_conformance.py checks the keys).
# Read only with _RESOLVERS[name] after the registry lookup: there is no default resolver.
_RESOLVERS: Mapping[str, _Resolver] = MappingProxyType(
    {
        "lmstudio": _resolve_lmstudio,
        "openai": _resolve_api_key,
        "gemini": _resolve_api_key,
        "grok": _resolve_api_key,
        "claude": _resolve_api_key,
        "claude-code": _resolve_claude_code,
        "codex": _resolve_codex,
        "copilot": _resolve_copilot,
        "bedrock": _resolve_bedrock,
        "bedrock-models": _resolve_bedrock_models,
        "foundry-claude": _resolve_foundry_claude,
        "foundry": _resolve_foundry,
        "daybreak": _resolve_daybreak,
        "daybreak-bedrock": _resolve_daybreak_bedrock,
    }
)


def _resolve_provider(
    args: argparse.Namespace,
    *,
    list_models: Callable[[str], list[str]] | None = None,
) -> tuple[str, str, str] | None:
    """(provider, base_url, api_key), or None after printing why the provider is unusable."""
    provider = getattr(args, "provider", "lmstudio") or "lmstudio"
    api_key = getattr(args, "api_key", "") or ""
    if getattr(args, "daybreak_blue", False) and provider != "codex":
        print(_red("ERROR: --daybreak-blue is only supported with --provider codex."))
        return None
    spec = model_providers.find(provider)
    if spec is None:
        # Fail closed: an unknown or misspelled name never falls through to LM Studio with the caller's key.
        print(_red("ERROR: Unknown model provider."))
        return None
    return _RESOLVERS[spec.name](args, spec, api_key, list_models)


def _print_run_header(mode: str, provider: str, base_url: str, model: str, target: str) -> None:
    print(_bold(f"\nthreatlint run {mode}"))
    spec = model_providers.find(provider)
    label = spec.label if spec is not None else None
    print(f"  Provider  : {label or f'LM Studio ({base_url})'}")
    if model:
        print(f"  Model     : {model}")
    if target:
        print(f"  Target    : {target}")
    print()


def _load_requested_avits(args: argparse.Namespace, mode: str) -> tuple[str, str] | None:
    """ServiceNow AVITs requested for an FP review, as (label, content); None when none were requested."""
    numbers = requested_avits(args)
    if not numbers:
        return None
    if mode != "fp-review":
        raise ServiceNowError(
            "--avit and --avit-file are only supported with `threatlint run fp-review`"
        )
    return collect_avits(args, numbers)

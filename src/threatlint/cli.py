"""CLI composition: register commands and coordinate an analysis run."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from threatlint import __version__
from threatlint import models as _models
from threatlint.servicenow import (
    ServiceNowError,
    add_avit_arguments,
    add_avit_parser as add_avit_parser,
    cmd_avit as cmd_avit,
)
from threatlint.skills import agent_prompt

from . import model_providers, run_context
from .agent_runner import (
    _StreamTurn as _StreamTurn,
    _lmstudio_models as _lmstudio_models,
    _run_agent as _run_agent,
    _stream_turn as _stream_turn,
)
from .agent_tools import (
    _tool_bash as _tool_bash,
    _tool_glob as _tool_glob,
    _tool_grep as _tool_grep,
    _tool_read as _tool_read,
    _validate_bash as _validate_bash,
)
from .claude_api import run_agent as _run_claude_api
from .responses_api import run_agent as _run_responses_agent
from .installation import (
    cmd_install as cmd_install,
    cmd_list as cmd_list,
    cmd_uninstall as cmd_uninstall,
)
from .report_output import _report_basename, _save_report
from .run_context import (
    _MODE_TO_AGENT,
    _OPENAI_DEFAULT_MODEL as _OPENAI_DEFAULT_MODEL,
    _RUN_PROVIDERS,
    _SEMGREP_AGENTS,
    _SEMGREP_INSTALL,
    _build_run_message,
    _default_run_model as _default_run_model,
    _load_requested_avits as _load_requested_avits,
    _print_run_header,
    _resolve_agent_file,
    _semgrep_version,
)
from .terminal import _green, _red


def _resolve_provider(args: argparse.Namespace) -> tuple[str, str, str] | None:
    return run_context._resolve_provider(args, list_models=_lmstudio_models)


def _run_model(
    spec: model_providers.ModelProvider,
    base_url: str | None,
    model: str,
    system_prompt: str,
    user_msg: str,
    repo_root: str,
    api_key: str,
    images,
    *,
    daybreak_blue: bool = False,
) -> str:
    """Run the row's protocol. Runners are looked up by name at call time, so test patches apply; the CLI
    runners are imported lazily. For a row with no endpoint path the resolved base URL is passed as it is, None
    included; otherwise the endpoint is the base URL followed by the path. Only a resolver double returns None."""
    endpoint = f"{base_url}{spec.endpoint_path}" if spec.endpoint_path else base_url
    if spec.protocol == "chat":
        return _run_agent(
            endpoint, model, system_prompt, user_msg, repo_root, api_key=api_key, images=images
        )
    if spec.protocol == "messages":
        return _run_claude_api(
            endpoint, model, system_prompt, user_msg, repo_root, api_key=api_key, images=images
        )
    if spec.protocol == "responses":
        return _run_responses_agent(
            endpoint,
            model,
            system_prompt,
            user_msg,
            repo_root,
            api_key=api_key,
            images=images,
            **({"access_program": spec.access_program} if spec.access_program else {}),
        )
    if spec.protocol == "claude-code":
        from threatlint.claude_code import run_agent as run_claude_code  # noqa: PLC0415

        return run_claude_code(system_prompt, user_msg, repo_root, model, images=images)
    if spec.protocol == "codex":
        from threatlint.codex_cli import run_agent as run_codex  # noqa: PLC0415

        return run_codex(
            system_prompt, user_msg, repo_root, model, images=images, daybreak_blue=daybreak_blue
        )
    if spec.protocol == "copilot":
        from threatlint.copilot_cli import run_agent as run_copilot  # noqa: PLC0415

        return run_copilot(system_prompt, user_msg, repo_root, model, images=images)
    # No default protocol: a row this function does not know reaches no runner.
    raise RuntimeError(f"No runner for model protocol {spec.protocol!r}.")


def _run_flag_error(args: argparse.Namespace) -> str | None:
    """The first refusal for a conflicting set of `run` flags, without its ERROR prefix, or None to go on.

    The checks run in a fixed order and the first that applies wins. A flag absent from args takes the parser's
    default; mode and provider are read only for --resolve-avits. It only reads: printing the refusal and the exit
    code stay with cmd_run, after the batch key and --targets-file are handled.
    """
    if getattr(args, "workers", 1) != 1 or getattr(args, "max_model_runs", 24) != 24:
        return "--workers and --max-model-runs require --targets-file."
    if getattr(args, "resolve_avits", False):
        # The mode first, then the registry's headless rows; an unknown or absent provider is not headless.
        row = model_providers.find(args.provider) if args.mode == "fp-review" else None
        if row is None or not row.headless:
            return "--resolve-avits requires `run fp-review` with --provider claude, claude-code, codex, or copilot."
        if not getattr(args, "yes", False):
            return "--resolve-avits requires --yes for headless ServiceNow and Semgrep updates."
        if getattr(args, "isst", None) and (
            getattr(args, "avit", None) or getattr(args, "avit_file", None)
        ):
            return "--isst discovers associated AVITs; omit --avit and --avit-file."
        if (
            getattr(args, "findings", None)
            or getattr(args, "design", None)
            or getattr(args, "output_dir", None)
        ):
            return "--resolve-avits uses ServiceNow AVITs and temporary reports; omit --findings, --design, and --output-dir."
    elif getattr(args, "isst", None):
        return "--isst requires --resolve-avits --yes."
    elif getattr(args, "yes", False):
        return "--yes is only used with --resolve-avits on this command."
    elif getattr(args, "semgrep_deployment", None) or getattr(args, "semgrep_rule_hash_id", None):
        return "--semgrep-deployment and --semgrep-rule-hash-id require --resolve-avits."
    return None


def _review_root() -> str:
    """The folder the review tools (Read, Grep, Glob, Bash) are confined to: exactly the folder
    the user runs threatlint run in, chosen without git and without any search upwards (the
    owner's decision of 2026-12-04). Never git's own answer: git rev-parse --show-toplevel reads
    the reviewed repository's configuration, whose core.worktree chose any folder (an enclosing
    folder, a sibling repository), and a .git above the folder never widens it, whoever owns it.

    Spelled as before: a folder that holds a .git entry (a repository's top level) by its real
    path, with forward slashes on Windows, as git rev-parse --show-toplevel wrote it; any other
    folder as Path.cwd() spells it, as when git found no repository there."""
    here = Path.cwd()
    if not os.path.lexists(os.path.join(here, ".git")):
        return str(here)
    folder = os.path.realpath(here)
    return folder.replace(os.sep, "/") if os.name == "nt" else folder


def cmd_run(args: argparse.Namespace) -> int:
    """Run an AppSec analysis via a local or cloud LLM."""
    inherited_key = os.environ.pop("_THREATLINT_BATCH_API_KEY", "")
    if inherited_key and not getattr(args, "api_key", None):
        args.api_key = inherited_key
    if getattr(args, "targets_file", None):
        from .agent_batch import run_batch

        try:
            return run_batch(args)
        except (OSError, ValueError) as exc:
            print(_red(f"ERROR: {exc}"))
            return 1
    mode = args.mode
    flag_error = _run_flag_error(args)
    if flag_error is not None:
        print(_red(f"ERROR: {flag_error}"))
        return 1
    resolved_provider = _resolve_provider(args)
    if resolved_provider is None:
        return 1
    provider, base_url, api_key = resolved_provider

    resolved = _resolve_agent_file(mode)
    if resolved is None:
        print(_red(f"ERROR: Agent file not found for mode '{mode}'."))
        print("Run `threatlint install` to install the agent files.")
        return 1
    agent_name, agent_file = resolved
    system_prompt = agent_prompt(agent_name, agent_file)

    if agent_name in _SEMGREP_AGENTS:
        args.semgrep_version = _semgrep_version()
        if not args.semgrep_version and not getattr(args, "resolve_avits", False):
            print(_red("ERROR: Semgrep CLI is not installed."))
            print(_SEMGREP_INSTALL)
            return 1

    if getattr(args, "resolve_avits", False):
        from .avit_headless import run as run_avit_headless  # noqa: PLC0415

        model = _default_run_model(provider, getattr(args, "model", ""))
        if getattr(args, "daybreak_blue", False) and not model:
            model = model_providers.DAYBREAK_OPENAI_MODEL
        return run_avit_headless(
            args,
            system_prompt,
            model,
            args.semgrep_version or "",
            provider=provider,
            base_url=base_url,
            api_key=api_key,
        )

    repo_root = _review_root()
    try:
        avits = _load_requested_avits(args, mode)
        user_msg = _build_run_message(args, repo_root, avits)
        if mode == "fp-review" and getattr(args, "findings", None):
            from .semgrep_review import rule_context

            user_msg += rule_context(Path(args.findings))
    except ServiceNowError as exc:
        print(_red(f"ERROR: {exc}"))
        return 1
    except (OSError, ValueError) as exc:
        print(_red(f"ERROR: Cannot load findings: {exc}"))
        return 1

    try:
        from threatlint import design_inputs  # noqa: PLC0415

        design = (
            design_inputs.load(args.design)
            if getattr(args, "design", None)
            else design_inputs.Bundle()
        )
    except (design_inputs.DesignInputError, OSError) as exc:
        print(_red(f"ERROR: Cannot load design inputs: {exc}"))
        return 1
    spec = model_providers.find(provider)
    if spec is None:
        # The real resolvers return registered names only; anything else reaches no runner.
        print(_red("ERROR: Unknown model provider."))
        return 1
    user_msg += design_inputs.context(design, images_as_files=spec.images_as_files)

    model = _default_run_model(provider, getattr(args, "model", ""))
    if provider == "codex" and getattr(args, "daybreak_blue", False) and not model:
        model = model_providers.DAYBREAK_OPENAI_MODEL
    _print_run_header(mode, provider, base_url, model, getattr(args, "target", "") or "")
    for document in design.documents:
        print(
            f"  Design    : {document.name} ({document.kind}{f', {document.truncated:,} characters truncated' if document.truncated else ''})"
        )
    for image in design.images:
        print(f"  Design    : {image.name} (image)")

    try:
        output = _run_model(
            spec,
            base_url,
            model,
            system_prompt,
            user_msg,
            repo_root,
            api_key,
            design.images,
            daybreak_blue=getattr(args, "daybreak_blue", False),
        )
    except RuntimeError as exc:
        print(_red(f"\nERROR: {exc}"))
        return 1
    if not output.strip():
        print(_red("\nERROR: Agent produced no output."))
        return 1
    print()

    destination = Path(getattr(args, "output_dir", None) or repo_root)
    basename = _report_basename(repo_root, mode)
    tuning_complete = True
    if mode == "fp-review" and getattr(args, "findings", None):
        from .finding_review import normalize_report
        from .semgrep_review import finish_review

        output = normalize_report(output)
        output, tuning_complete = finish_review(
            output, Path(repo_root), destination / f"{basename}-semgrep-tuning"
        )
    saved = _save_report(output, destination, basename, mode)
    print(_green(f"✓ Report saved to {saved}"))
    if not tuning_complete:
        print(_red("Semgrep rule tuning is incomplete; see the report's execution results."))
    return 0 if tuning_complete else 1


# ── Main ──────────────────────────────────────────────────────────────────────


def _add_install_parser(sub) -> None:
    """`threatlint install`."""
    p_install = sub.add_parser(
        "install", help="Install agents and workflows for Claude Code, Codex, Copilot, or LM Studio"
    )
    p_install.add_argument(
        "--local",
        action="store_true",
        help="Install into the target repository instead of the user directory",
    )
    p_install.add_argument(
        "--directory",
        metavar="DIR",
        help="Target repo directory when using --local (default: current directory)",
    )
    p_install_client = p_install.add_mutually_exclusive_group()
    p_install_client.add_argument(
        "--lmstudio",
        action="store_true",
        help="Install agents to ~/.lmstudio/agents/ for use in Bionic / LM Studio",
    )
    p_install_client.add_argument(
        "--copilot",
        action="store_true",
        help="Install Copilot agents and skills (.github/ with --local; ~/.copilot/ otherwise)",
    )
    p_install_client.add_argument(
        "--codex",
        action="store_true",
        help="Install Codex agent skills (.codex/skills/ with --local; ~/.codex/skills/ otherwise)",
    )
    p_install.add_argument("-y", "--yes", action="store_true", help="Skip confirmation prompt")
    p_install.add_argument(
        "-q", "--quiet", action="store_true", help="Suppress file-by-file output"
    )


def _add_model_arguments(parser) -> None:
    """The model-provider flags `run` and `code-scan` share, in this order: --model, --provider, --daybreak-blue,
    --api-key, --bedrock-region, --foundry-resource and --base-url (run_context._resolve_provider reads them)."""
    parser.add_argument(
        "--model",
        metavar="MODEL",
        help="Model ID (default: auto-detect for lmstudio; gpt-5.6 for openai; gemini-3.8-flash for gemini; "
        f"grok-4.7 for grok; {_models.SCAN_MODEL} for claude, or THREATLINT_SCAN_MODEL; "
        "exact Bedrock ID, required, for bedrock and bedrock-models; deployment name, required, for foundry and "
        "foundry-claude; gpt-6-sol for daybreak; fixed Bedrock Daybreak Blue ID for daybreak-bedrock)",
    )
    parser.add_argument(
        "--provider",
        metavar="PROVIDER",
        default="lmstudio",
        choices=list(_RUN_PROVIDERS),
        help="LLM provider: lmstudio (default), openai, gemini (Google AI Studio key), grok (xAI API key), claude, claude-code, codex, copilot (signed-in CLI), bedrock (Claude), "
        "bedrock-models (Bedrock's other models), foundry-claude (Claude in Microsoft Foundry), "
        "foundry (other Microsoft Foundry models), daybreak (OpenAI API), or daybreak-bedrock (Amazon Bedrock)",
    )
    parser.add_argument(
        "--daybreak-blue",
        action="store_true",
        help="Enable approved Daybreak Blue access for --provider codex (uses gpt-6-sol unless --model is set)",
    )
    parser.add_argument(
        "--api-key",
        metavar="KEY",
        dest="api_key",
        help="API key for the provider (or set OPENAI_API_KEY / GEMINI_API_KEY / XAI_API_KEY / ANTHROPIC_API_KEY / AWS_BEARER_TOKEN_BEDROCK / BEDROCK_API_KEY / "
        "AZURE_FOUNDRY_API_KEY; foundry-claude also reads ANTHROPIC_FOUNDRY_API_KEY)",
    )
    parser.add_argument(
        "--bedrock-region",
        metavar="REGION",
        help="Bedrock AWS region (default: AWS_REGION / AWS_DEFAULT_REGION, then ~/.claude/settings.json env, then us-east-1)",
    )
    parser.add_argument(
        "--foundry-resource",
        metavar="RESOURCE",
        help="Microsoft Foundry resource name for foundry and foundry-claude, such as my-foundry "
        "(default: AZURE_FOUNDRY_RESOURCE, then ANTHROPIC_FOUNDRY_RESOURCE)",
    )
    parser.add_argument(
        "--base-url",
        metavar="URL",
        default="http://localhost:1234/v1",
        help="LM Studio API base URL (default: http://localhost:1234/v1)",
    )


def _add_run_parser(sub) -> None:
    """`threatlint run MODE`."""
    _MODES = list(_MODE_TO_AGENT)
    p_run = sub.add_parser(
        "run", help="Run an AppSec analysis with a local model or selected cloud provider"
    )
    p_run.add_argument(
        "mode", choices=_MODES, metavar="MODE", help=f"Analysis type: {{{', '.join(_MODES)}}}"
    )
    p_run.add_argument(
        "--target",
        metavar="TARGET",
        help="Component, path, or service name to analyze (default: auto-discover)",
    )
    p_run.add_argument(
        "--targets-file",
        metavar="JSON",
        help="JSON array of independent source scopes; each receives its own complete report",
    )
    p_run.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Parallel same-role reviews with --targets-file (1–8, default 1)",
    )
    p_run.add_argument(
        "--max-model-runs",
        type=int,
        default=24,
        help="Maximum scope reviews admitted by --targets-file (1–64, default 24)",
    )
    p_run.add_argument(
        "--design",
        metavar="PATH",
        nargs="+",
        action="extend",
        help="Design inputs for the threat model: diagrams (draw.io, Mermaid, PlantUML, Visio, SVG, Threat Dragon, "
        "Threat Modeling Tool), design docs (PDF, Word, PowerPoint, Markdown), OpenAPI specs, images, or folders of them",
    )
    p_run.add_argument(
        "--findings",
        metavar="PATH",
        help="SARIF, Semgrep JSON, Markdown, or text findings artifact (maximum 5 MB)",
    )
    p_run.add_argument(
        "--deep", action="store_true", help="Aggressive deep-dive mode (threat-model only)"
    )
    p_run.add_argument("--base", metavar="SHA", help="Base commit SHA (security-review only)")
    p_run.add_argument("--head", metavar="SHA", help="Head commit SHA (security-review only)")
    _add_model_arguments(p_run)
    p_run.add_argument(
        "--output-dir",
        metavar="DIR",
        help="Directory for the output report (default: repository root)",
    )
    p_run.add_argument(
        "--resolve-avits",
        action="store_true",
        help="Review --avit/--isst findings, attach reports, apply verdicts, and open eligible fix PRs (requires --yes)",
    )
    p_run.add_argument(
        "--no-fix-pr",
        action="store_true",
        help="Skip pull requests for proposed fixes during --resolve-avits",
    )
    p_run.add_argument(
        "--isst",
        metavar="ISST",
        action="append",
        default=[],
        help="ServiceNow ISST record whose repository and branch identify associated AVITs (repeatable; with --resolve-avits)",
    )
    p_run.add_argument(
        "--yes",
        action="store_true",
        help="Apply --resolve-avits without prompting after each verified verdict",
    )
    p_run.add_argument(
        "--semgrep-deployment",
        metavar="SLUG",
        help="Semgrep deployment slug or ID when the token can access several (with --resolve-avits)",
    )
    p_run.add_argument(
        "--semgrep-rule-hash-id",
        metavar="HASH",
        help="Authoritative Secrets ruleHashId for Semgrep correlation (with --resolve-avits)",
    )
    add_avit_arguments(p_run)


def _add_one_pager_parser(sub) -> None:
    """`threatlint one-pager REPORT OUT`."""
    p_one = sub.add_parser(
        "one-pager",
        help="Write the one-page PDF summary of a Finding Review, Threat Model, Architecture Review "
        "or specialist security review",
    )
    p_one.add_argument(
        "report",
        help="Finding Review, Threat Model, Architecture Review or specialist review Markdown report",
    )
    p_one.add_argument("out", help="PDF to write")
    p_one.add_argument("--avit", default="", help="Summarize the finding that names this AVIT")
    choice = p_one.add_mutually_exclusive_group()
    choice.add_argument(
        "--finding", default="", help="Summarize this finding ID (for example FR-001)"
    )
    # The kinds review_one_pager.KINDS names (tests/test_review_one_pager.py keeps them equal).
    choice.add_argument(
        "--review",
        choices=("threat-model", "architecture-review", "security-review"),
        default="",
        help="Summarize the whole report as this kind of review, whatever its header says",
    )


def _add_list_parser(sub) -> None:
    """`threatlint list`."""
    sub.add_parser("list", help="List bundled agents and commands")


def _add_uninstall_parser(sub) -> None:
    """`threatlint uninstall`."""
    p_un = sub.add_parser("uninstall", help="Remove installed agents and commands")
    p_un.add_argument("--local", action="store_true", help="Target the repository install")
    p_un.add_argument("--directory", metavar="DIR", help="Target repo directory when using --local")
    p_un_client = p_un.add_mutually_exclusive_group()
    p_un_client.add_argument(
        "--copilot", action="store_true", help="Remove owned Copilot agents and skills"
    )
    p_un_client.add_argument(
        "--codex", action="store_true", help="Remove owned Codex agent skills and workflows"
    )
    p_un.add_argument("-y", "--yes", action="store_true", help="Skip confirmation prompt")
    p_un.add_argument("-q", "--quiet", action="store_true", help="Suppress file-by-file output")


def _add_guard_parser(sub) -> None:
    from threatlint.guard import add_guard_parser  # noqa: PLC0415

    add_guard_parser(sub)


def _add_ide_parser(sub) -> None:
    from threatlint.ide import add_ide_parser  # noqa: PLC0415

    add_ide_parser(sub)


def _add_orchestrator_parser(sub) -> None:
    from threatlint.avit_orchestrator import add_orchestrator_parser  # noqa: PLC0415

    add_orchestrator_parser(sub)


def _add_aws_parser(sub) -> None:
    from threatlint.aws_login import add_aws_parser  # noqa: PLC0415

    add_aws_parser(sub)


def _add_ado_parser(sub) -> None:
    from threatlint.ado_login import add_ado_parser  # noqa: PLC0415

    add_ado_parser(sub)


def _add_bitbucket_parser(sub) -> None:
    from threatlint.bitbucket_login import add_bitbucket_parser  # noqa: PLC0415

    add_bitbucket_parser(sub)


def _add_gitlab_parser(sub) -> None:
    from threatlint.gitlab_login import add_gitlab_parser  # noqa: PLC0415

    add_gitlab_parser(sub)


def _add_github_parser(sub) -> None:
    from threatlint.github_app import add_github_parser  # noqa: PLC0415

    add_github_parser(sub)


def _add_semgrep_parser(sub) -> None:
    from threatlint.semgrep_platform import add_semgrep_parser  # noqa: PLC0415

    add_semgrep_parser(sub)


def _add_abap_parser(sub) -> None:
    from threatlint.abap_scanner import add_abap_parser  # noqa: PLC0415

    add_abap_parser(sub)


def _add_mobsf_parser(sub) -> None:
    from threatlint.mobsf_ruleset import add_mobsf_parser  # noqa: PLC0415

    add_mobsf_parser(sub)


def _add_setup_parser(sub) -> None:
    from threatlint.setup_wizard import add_setup_parser  # noqa: PLC0415

    add_setup_parser(sub)


def _add_sctask_parser(sub) -> None:
    from threatlint.sctask import add_sctask_parser  # noqa: PLC0415

    add_sctask_parser(sub)


def _add_isst_parser(sub) -> None:
    from threatlint.isst_cli import add_isst_parser  # noqa: PLC0415

    add_isst_parser(sub)


def _add_sidekick_parser(sub) -> None:
    from threatlint.sidekick.cli import add_sidekick_parser  # noqa: PLC0415

    add_sidekick_parser(sub)


def _add_integration_parsers(sub) -> None:
    from threatlint.integrations.cli import add_parsers  # noqa: PLC0415

    add_parsers(sub, reserved=_RESERVED)


def _add_redteam_parser(sub) -> None:
    from threatlint.redteam.cli import add_redteam_parser  # noqa: PLC0415

    add_redteam_parser(sub)


def _add_assure_parser(sub) -> None:
    from threatlint.assurance.cli import add_assure_parser  # noqa: PLC0415

    add_assure_parser(sub)


def _add_security_scanner_parser(sub) -> None:
    from threatlint.security_scanner.cli import add_security_scanner_parser  # noqa: PLC0415

    add_security_scanner_parser(sub)


def _add_code_scan_parser(sub) -> None:
    from threatlint.code_scan import add_code_scan_parser  # noqa: PLC0415

    add_code_scan_parser(sub, model_arguments=_add_model_arguments)


def _add_detect_xshell_parser(sub) -> None:
    from threatlint.detect_xshell.cli import add_detect_xshell_parser  # noqa: PLC0415

    add_detect_xshell_parser(sub)


def _add_bom_parser(sub) -> None:
    from threatlint.bom.cli import add_bom_parser  # noqa: PLC0415

    add_bom_parser(sub)


@dataclass(frozen=True)
class _Command:
    """One row of the command table.

    names: the top-level commands the row adds, each as (name, *aliases).
    register / handler: names of functions in this module, looked up when called, so patches on cli apply and
    no string is ever imported. handler is None where the parser's own integration_handler default dispatches.
    fast: whether a command line naming it builds only this row's parsers, with stubs for the rest (see _in_full).
    """

    names: tuple[tuple[str, ...], ...]
    register: str
    handler: str | None = None
    fast: bool = True


# In registration order, which is the order of the top-level usage line and help.
_COMMANDS: tuple[_Command, ...] = (
    _Command((("install",),), "_add_install_parser", "cmd_install"),
    _Command((("run",),), "_add_run_parser", "cmd_run"),
    _Command((("one-pager",),), "_add_one_pager_parser", "_cmd_one_pager"),
    _Command((("list",),), "_add_list_parser", "cmd_list"),
    _Command((("uninstall",),), "_add_uninstall_parser", "cmd_uninstall"),
    _Command((("guard",),), "_add_guard_parser", "_cmd_guard"),
    _Command((("ide",),), "_add_ide_parser", "_cmd_ide"),
    _Command((("avit",),), "add_avit_parser", "cmd_avit"),
    _Command((("orchestrator",),), "_add_orchestrator_parser", "_cmd_orchestrator"),
    _Command((("aws",),), "_add_aws_parser", "_cmd_aws"),
    _Command((("ado",),), "_add_ado_parser", "_cmd_ado"),
    _Command((("bitbucket",),), "_add_bitbucket_parser", "_cmd_bitbucket"),
    _Command((("gitlab",),), "_add_gitlab_parser", "_cmd_gitlab"),
    _Command((("github",),), "_add_github_parser", "_cmd_github"),
    _Command((("semgrep",),), "_add_semgrep_parser", "_cmd_semgrep"),
    _Command((("abap",),), "_add_abap_parser"),
    _Command((("mobsf",),), "_add_mobsf_parser"),
    _Command((("setup",),), "_add_setup_parser", "_cmd_setup"),
    _Command((("sctask",),), "_add_sctask_parser", "_cmd_sctask"),
    _Command((("isst",),), "_add_isst_parser", "_cmd_isst"),
    _Command((("sidekick",),), "_add_sidekick_parser", "_cmd_sidekick"),
    # The integration registry: built-in dojo and sonar, installed plugins, and `integrations`.
    # Its commands come from plugin discovery, so naming one always builds the full parser.
    _Command((("dojo",), ("sonar",), ("integrations",)), "_add_integration_parsers", fast=False),
    _Command((("redteam",),), "_add_redteam_parser", "_cmd_redteam"),
    _Command((("assure",),), "_add_assure_parser", "_cmd_assure"),
    _Command((("security-scanner",),), "_add_security_scanner_parser"),
    _Command((("code-scan",),), "_add_code_scan_parser", "_cmd_code_scan"),
    _Command((("detect-xshell", "detect-2shell", "detect-4shell"),), "_add_detect_xshell_parser"),
    _Command((("bom",),), "_add_bom_parser"),
)
# The top-level help line of each fast row, keyed by its first name: a literal copy of the help= its
# registration function passes, so top-level help lists these commands without importing their modules.
# A changed help line is edited in the registrar, here and in tests/fixtures/cli-contract.json.
# Two tests hold the three copies together: test_cli_command_table (the registrar against this dict)
# and test_cli_contract (the parser against cli-contract.json).
_TOP_LEVEL_HELP: dict[str, str] = {
    "install": "Install agents and workflows for Claude Code, Codex, Copilot, or LM Studio",
    "run": "Run an AppSec analysis with a local model or selected cloud provider",
    "one-pager": "Write the one-page PDF summary of a Finding Review, Threat Model, Architecture Review "
    "or specialist security review",
    "list": "List bundled agents and commands",
    "uninstall": "Remove installed agents and commands",
    "guard": "Fast local secure-coding checks for IDE, AI-assistant hooks, and pre-commit",
    "ide": "Install secure-by-default AI coding instructions and guard hooks",
    "avit": "Fetch ServiceNow application vulnerable items (AVITs) for FP review",
    "orchestrator": "AVIT orchestrator: manage queue and batch processing",
    "aws": "Sign in to AWS IAM Identity Center for Parameter Store access",
    "ado": "Set up an Azure DevOps PAT for cloning AVIT repositories",
    "bitbucket": "Set up Bitbucket Cloud or Data Center credentials",
    "gitlab": "Set up GitLab.com or GitLab Self-Managed/Dedicated credentials",
    "github": "Set up GitHub App authentication for clones, PR comments, issues, and API calls",
    "semgrep": "Set up the Semgrep AppSec Platform API token",
    "abap": "OWASP ABAP Code Scanner: run, convert to SARIF, and tune its ruleset",
    "mobsf": "MobSF (mobsfscan) ruleset used by the security scanner for mobile apps",
    "setup": "One-time setup: AWS SSO, ServiceNow, Azure DevOps PAT, Semgrep token, and (optional) GitHub App",
    "sctask": "Review the AVITs named in a ServiceNow catalog task (SCTASK) and close it",
    "isst": "Review the AVITs associated with a ServiceNow ISST and summarize the outcome on it",
    "sidekick": "Portfolio reporting and bulk operations (vReports, loadouts, trends, ownership, AVIT closure, bulk triage)",
    "redteam": "Runtime red-team assessment of an app built from its repo in an isolated ephemeral environment",
    "assure": "Gated assurance run: SAST then DAST/MAST with fail-fast disqualification",
    "security-scanner": "Scan SAST, dependency hygiene, secrets, and infrastructure",
    "code-scan": "Scan code with a model: non-deterministic findings that add to your existing scanners",
    "detect-xshell": "Find *-2Shell (React2Shell, Next.js) and *-4Shell (Log4Shell, Spring4Shell, Text4Shell) exposure in one repo or across every connected SCM",
    "bom": "Collect a software (SBOM) or AI (AIBOM) bill of materials and store it anywhere on disk",
}
# Built-in names a plugin may never claim, whether registered before or after the integration commands.
# dojo and sonar are the registry's own built-in commands, so they are not reserved against it.
_RESERVED = frozenset(
    name for command in _COMMANDS for names in command.names for name in names
) - {"dojo", "sonar"}
# Built-in commands whose command line builds only their own parser (and never discovers plugins).
_FAST = frozenset(
    name for command in _COMMANDS if command.fast for names in command.names for name in names
)
# Top-level help flags: only exact spellings (an abbreviation such as --he keeps the full parser).
_HELP_FLAGS = frozenset({"-h", "--help"})
_HANDLERS = {
    name: command.handler
    for command in _COMMANDS
    if command.handler
    for names in command.names
    for name in names
}


def _in_full(command: _Command, argv: Sequence[str]) -> bool:
    """Whether this command line builds the row in full rather than as a stub.

    A built-in fast command builds only the row naming it. Top-level help (-h or --help first, which
    argparse acts on before any later token) lists fast rows from their literal help lines and builds only
    the integration registry in full, so plugin commands and their skip warnings still show. Anything else
    builds every row. argv[0] is only ever a key into a fixed set: this never imports, looks up or calls
    anything named by argv.
    """
    first = argv[0] if argv else None
    if first in _FAST:
        return any(first in names for names in command.names)
    if first in _HELP_FLAGS:
        return not command.fast
    return True


def _build(argv: Sequence[str] | None) -> argparse.ArgumentParser:
    """The top-level parser: every row in full when argv is None, otherwise the rows _in_full chooses.

    Stubs carry just their names, aliases and literal top-level help line, so the top-level usage line, and
    the errors that print it, stay the same; installed plugin commands appear only when the registry row is
    built in full.
    """
    parser = argparse.ArgumentParser(
        prog="threatlint",
        description="Manage threatlint AppSec agents and security workflows",
    )
    parser.add_argument("--version", action="version", version=f"threatlint {__version__}")

    sub = parser.add_subparsers(dest="command")
    for command in _COMMANDS:
        if argv is None or _in_full(command, argv):
            globals()[command.register](sub)
        else:
            for name, *aliases in command.names:
                # help= adds a line to the listing even when empty, so it is passed only when there is one.
                listed = {"help": _TOP_LEVEL_HELP[name]} if name in _TOP_LEVEL_HELP else {}
                sub.add_parser(name, aliases=aliases, **listed)
    return parser


def build_parser() -> argparse.ArgumentParser:
    return _build(None)


def _parser_for(argv: Sequence[str]) -> argparse.ArgumentParser:
    """The parser for this command line: the rows _in_full chooses in full, the rest as stubs."""
    return _build(argv)


def _cmd_guard(args: argparse.Namespace) -> int:
    from threatlint.guard import cmd_guard  # noqa: PLC0415

    return cmd_guard(args)


def _cmd_ide(args: argparse.Namespace) -> int:
    from threatlint.ide import cmd_ide  # noqa: PLC0415

    return cmd_ide(args)


def _cmd_semgrep(args: argparse.Namespace) -> int:
    from threatlint.semgrep_platform import cmd_semgrep

    return cmd_semgrep(args)


def _cmd_setup(args: argparse.Namespace) -> int:
    from threatlint.setup_wizard import cmd_setup

    return cmd_setup(args)


def _cmd_sidekick(args: argparse.Namespace) -> int:
    from threatlint.sidekick.cli import cmd_sidekick

    return cmd_sidekick(args)


def _cmd_one_pager(args: argparse.Namespace) -> int:
    from threatlint.review_one_pager import main as one_pager  # noqa: PLC0415

    argv = [args.report, args.out, "--avit", args.avit]
    # Only the options given: argparse counts an empty --finding as given beside --review.
    for flag, value in (("--finding", args.finding), ("--review", args.review)):
        if value:
            argv += [flag, value]
    return one_pager(argv)


def _cmd_sctask(args: argparse.Namespace) -> int:
    from threatlint.sctask import cmd_sctask

    return cmd_sctask(args)


def _cmd_isst(args: argparse.Namespace) -> int:
    from threatlint.isst_cli import cmd_isst

    return cmd_isst(args)


def _cmd_assure(args: argparse.Namespace) -> int:
    from threatlint.assurance.cli import cmd_assure

    return cmd_assure(args)


def _cmd_ado(args: argparse.Namespace) -> int:
    from threatlint.ado_login import cmd_ado

    return cmd_ado(args)


def _cmd_bitbucket(args: argparse.Namespace) -> int:
    from threatlint.bitbucket_login import cmd_bitbucket

    return cmd_bitbucket(args)


def _cmd_gitlab(args: argparse.Namespace) -> int:
    from threatlint.gitlab_login import cmd_gitlab

    return cmd_gitlab(args)


def _cmd_github(args: argparse.Namespace) -> int:
    from threatlint.github_app import cmd_github

    return cmd_github(args)


def _cmd_aws(args: argparse.Namespace) -> int:
    from threatlint.aws_login import cmd_aws

    return cmd_aws(args)


def _cmd_redteam(args: argparse.Namespace) -> int:
    from threatlint.redteam.cli import cmd_redteam

    return cmd_redteam(args)


def _cmd_code_scan(args: argparse.Namespace) -> int:
    from threatlint.code_scan import cmd_code_scan

    def connect():
        """The provider and model chosen as `run` chooses them: (run_pass, provenance), or None after printing why
        the provider is unusable. _resolve_provider and _run_model are looked up at call time, so patches apply."""
        resolved = _resolve_provider(args)
        if resolved is None:
            return None
        provider, base_url, api_key = resolved
        spec = model_providers.find(provider)
        if spec is None:
            print(_red("ERROR: Unknown model provider."))
            return None
        model = _default_run_model(provider, getattr(args, "model", ""))
        daybreak_blue = getattr(args, "daybreak_blue", False)
        if provider == "codex" and daybreak_blue and not model:
            model = model_providers.DAYBREAK_OPENAI_MODEL
        repo_root = str(Path(args.repo).resolve())

        def run_pass(system_prompt: str, message: str) -> str:
            return _run_model(
                spec,
                base_url,
                model,
                system_prompt,
                message,
                repo_root,
                api_key,
                (),
                daybreak_blue=daybreak_blue,
            )

        label = spec.label or f"LM Studio ({base_url})"
        return run_pass, {"provider": label, "model": model or "provider default"}

    return cmd_code_scan(args, connect)


def _cmd_orchestrator(args: argparse.Namespace) -> int:
    from threatlint.avit_orchestrator import cmd_orchestrator

    return cmd_orchestrator(args)


def _handler_for(command: str | None):
    """The table's handler for a top-level command, looked up now so patches on cli apply; None when the
    parser's integration_handler default (or nothing) dispatches it."""
    name = _HANDLERS.get(command or "")
    return globals()[name] if name else None


def main() -> None:
    # Windows consoles on legacy code pages cannot encode ✓ / →; substitute rather than crash.
    # Pipes (the Workbench, CI) read UTF-8, so write UTF-8 to them rather than the ANSI code page.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            if stream.isatty():
                reconfigure(errors="replace")
            else:
                reconfigure(encoding="utf-8", errors="replace")

    # The Workbench's source-control connections leave the environment before anything can start a
    # child process (scm/handoff.py); stdlib only, so --help stays light.
    from threatlint.scm import handoff  # noqa: PLC0415

    handoff.take()
    argv = sys.argv[1:]
    parser = _parser_for(argv)
    args = parser.parse_args(argv)
    if getattr(args, "aws_profile", None):
        # Each CLI invocation is its own process; nested clone/Sidekick credential
        # lookups must use the same selected profile as ServiceNow and Semgrep.
        os.environ["THREATLINT_AWS_PROFILE"] = args.aws_profile
    # Integration commands (built-in and plugin) register their own handler.
    handler = _handler_for(args.command) or getattr(args, "integration_handler", None)
    if handler is None:
        parser.print_help()
        sys.exit(0)
    sys.exit(handler(args))


if __name__ == "__main__":
    main()

"""The closed list of model providers `threatlint run --provider` accepts, in --provider order.

Data only: this module imports no runner, no bedrock and no catalog JSON, so it costs one module at start-up.
It is the in-source literal gate CONTRIBUTING.md asks for; src/threatlint/data/integrations.json is a reference
copy that never drives dispatch. An unknown or misspelled name finds nothing and is never routed to a default
row, because a row decides which key is read and which host receives it. tests/test_model_provider_conformance.py
proves every row against a reviewed table of the key variables and the one host each provider may use.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

OPENAI_BASE_URL = "https://api.openai.com/v1"
OPENAI_DEFAULT_MODEL = "gpt-5.6"
# Gemini through its OpenAI-compatible Chat Completions endpoint (Google AI Studio API key).
GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
GEMINI_DEFAULT_MODEL = "gemini-3.8-flash"
# xAI's API host: its documentation moved from docs.x.ai to docs.grok.com, whose examples name api.grok.com.
GROK_BASE_URL = "https://api.grok.com/v1"
GROK_DEFAULT_MODEL = "grok-4.7"
ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
DAYBREAK_OPENAI_MODEL = "gpt-6-sol"

PROTOCOLS = ("chat", "messages", "responses", "claude-code", "codex", "copilot")
"""The wire protocols cli._run_model knows: OpenAI-compatible chat, Anthropic Messages, OpenAI Responses, and
the three signed-in CLIs. A new protocol needs a branch there; there is no default. (HTTP plumbing is
threatlint.kernel.transport, an unrelated module.)"""
CLI_PROTOCOLS = ("claude-code", "codex", "copilot")
DEFAULT_MODEL_SOURCES = ("row", "scan-policy", "bedrock")
"""Where a run's model comes from when --model is not given: the row's default_model (possibly empty), the
Claude scanning policy (threatlint.models.scan_model), or bedrock.DAYBREAK_BLUE_MODEL, looked up at call time
because this module does not import bedrock."""


class UnknownModelProvider(LookupError):
    """A provider name that no row owns."""


@dataclass(frozen=True, slots=True)
class ModelProvider:
    """One model provider as `threatlint run` sees it."""

    name: str
    """The --provider value, as in src/threatlint/data/integrations.json modelProviders."""
    label: str | None
    """The run header's provider line and the missing-key message; None only for lmstudio, whose header shows
    "LM Studio (<base URL>)"."""
    protocol: str
    """One of PROTOCOLS."""
    api_base_url: str | None = None
    """Set only on the rows the shared keyed resolver serves: the fixed https origin their key is sent to.
    None for lmstudio (--base-url), bedrock, bedrock-models and daybreak-bedrock (bedrock builds a regional URL),
    foundry and foundry-claude (foundry builds the resource's URL) and the CLIs. Callers build the endpoint from
    the resolved base URL, never from this field."""
    endpoint_path: str = ""
    """Appended to the resolved base URL to make the runner's endpoint ("" when it is already complete)."""
    key_envs: tuple[str, ...] = ()
    """Environment variables the shared keyed resolver reads, in precedence order; the first is named in the
    missing-key message. Empty for every row without api_base_url: bedrock.configuration and
    foundry.configuration own theirs."""
    default_model: str = ""
    default_model_source: str = "row"
    """One of DEFAULT_MODEL_SOURCES."""
    access_program: str = ""
    """Sent to the Responses runner when set."""
    headless: bool = False
    """Offered for `run fp-review --resolve-avits`."""

    @property
    def images_as_files(self) -> bool:
        """Design images are handed over as files (the CLI runners) rather than inline in the request."""
        return self.protocol in CLI_PROTOCOLS


def _index(rows: Iterable[ModelProvider]) -> Mapping[str, ModelProvider]:
    """name -> row, read-only; raises ValueError naming a malformed or duplicate row."""
    by_name: dict[str, ModelProvider] = {}
    for row in rows:
        if row.name in by_name:
            raise ValueError(f"Duplicate model provider: {row.name}")
        if row.protocol not in PROTOCOLS:
            raise ValueError(f"Unknown protocol for {row.name}: {row.protocol}")
        if row.default_model_source not in DEFAULT_MODEL_SOURCES:
            raise ValueError(
                f"Unknown default model source for {row.name}: {row.default_model_source}"
            )
        if bool(row.key_envs) != (row.api_base_url is not None):
            raise ValueError(f"{row.name}: key_envs and api_base_url go together")
        if row.api_base_url is not None and not row.api_base_url.startswith("https://"):
            raise ValueError(f"{row.name}: api_base_url must be https")
        by_name[row.name] = row
    return MappingProxyType(by_name)


REGISTRY = _index(
    (
        ModelProvider("lmstudio", None, "chat"),
        ModelProvider(
            "openai",
            "OpenAI",
            "chat",
            api_base_url=OPENAI_BASE_URL,
            key_envs=("OPENAI_API_KEY",),
            default_model=OPENAI_DEFAULT_MODEL,
        ),
        ModelProvider(
            "gemini",
            "Google Gemini",
            "chat",
            api_base_url=GEMINI_BASE_URL,
            key_envs=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
            default_model=GEMINI_DEFAULT_MODEL,
        ),
        ModelProvider(
            "grok",
            "xAI Grok",
            "chat",
            api_base_url=GROK_BASE_URL,
            key_envs=("XAI_API_KEY",),
            default_model=GROK_DEFAULT_MODEL,
        ),
        ModelProvider(
            "claude",
            "Anthropic (Claude)",
            "messages",
            api_base_url=ANTHROPIC_BASE_URL,
            endpoint_path="/messages",
            key_envs=("ANTHROPIC_API_KEY",),
            default_model_source="scan-policy",
            headless=True,
        ),
        ModelProvider(
            "claude-code",
            "Claude Code (your login)",
            "claude-code",
            default_model_source="scan-policy",
            headless=True,
        ),
        ModelProvider("codex", "Codex (your login)", "codex", headless=True),
        ModelProvider("copilot", "GitHub Copilot CLI (your login)", "copilot", headless=True),
        ModelProvider("bedrock", "Amazon Bedrock (Claude API key)", "messages"),
        # Bedrock's other models through Bedrock Mantle's OpenAI-compatible Chat Completions; --model is required.
        ModelProvider("bedrock-models", "Amazon Bedrock (other models, Bedrock API key)", "chat"),
        # Claude deployed in a Microsoft Foundry resource; --model is the deployment name and is required.
        ModelProvider(
            "foundry-claude",
            "Claude in Microsoft Foundry (API key)",
            "messages",
            endpoint_path="/messages",
        ),
        # Any model deployed in a Microsoft Foundry resource, through its OpenAI-compatible v1 Chat Completions.
        ModelProvider("foundry", "Microsoft Foundry (API key)", "chat"),
        ModelProvider(
            "daybreak",
            "Daybreak Blue (OpenAI API)",
            "responses",
            api_base_url=OPENAI_BASE_URL,
            endpoint_path="/responses",
            key_envs=("OPENAI_API_KEY",),
            default_model=DAYBREAK_OPENAI_MODEL,
            access_program="daybreak_blue",
        ),
        ModelProvider(
            "daybreak-bedrock",
            "Daybreak Blue (Amazon Bedrock API key)",
            "responses",
            endpoint_path="/responses",
            default_model_source="bedrock",
        ),
    )
)


def find(name: object) -> ModelProvider | None:
    """The row for a provider name, or None for anything else (no case folding, no trimming)."""
    return REGISTRY.get(name) if isinstance(name, str) else None


def get(name: object) -> ModelProvider:
    """The row for a provider name; raises UnknownModelProvider with a fixed message that never echoes the name."""
    row = find(name)
    if row is None:
        raise UnknownModelProvider("Unknown model provider.")
    return row

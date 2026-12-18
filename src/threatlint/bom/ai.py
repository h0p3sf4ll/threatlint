"""AI components of a checkout: what an AI bill of materials (AIBOM) lists.

Six kinds, each with the file and line it was found at:

- AI libraries: SBOM components that a closed catalog names as model SDKs, ML frameworks, LLM orchestration,
  inference runtimes, vector stores, guardrails or MCP SDKs.
- Models: hosted model identifiers written as a whole string literal or a model setting (claude-sonnet-4-5,
  gpt-4o, gemini-2.5-pro, ...), Hugging Face repositories named where code loads them (from_pretrained,
  pipeline, SentenceTransformer, hf_hub_download), and model weight files on disk, hashed.
- Datasets: Hugging Face datasets named in load_dataset calls.
- AI services: the hosted AI APIs whose host names appear in code or configuration.
- MCP servers: entries of MCP client configuration files. Only the server name, transport, command name,
  package and a URL without credentials or query are kept: environment values, headers and other arguments can
  hold secrets and are never read into the document (only environment variable names are).
- Agent instructions: files that instruct AI coding agents (AGENTS.md, CLAUDE.md, .cursorrules, Copilot
  instructions, Claude agents and commands, prompt files), hashed, never quoted.

Matching is lexical, so it is evidence to review rather than proof of use: a model named in a test or comment
is listed like one the application calls. .env files are never read; .env.example and its siblings are.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from posixpath import basename
from urllib.parse import urlsplit

from .packages import Component, pep503
from .source import read_text

MAX_SOURCE_BYTES = 2_000_000
DEFAULT_MAX_HASH_BYTES = 512 * 1024 * 1024

# ─── AI libraries ───────────────────────────────────────────────────────────
# (ecosystem, name or "prefix*", category, provider or project). Names are compared after the ecosystem's
# normalization (PEP 503 for PyPI, lowercase for NuGet).

MODEL_SDK = "model-provider-sdk"
FRAMEWORK = "ml-framework"
ORCHESTRATION = "llm-orchestration"
RUNTIME = "inference-runtime"
VECTOR_STORE = "vector-store"
MCP = "mcp-sdk"
GUARDRAILS = "guardrails"
DATA_TOOLING = "ml-data"
MLOPS = "mlops"

_CATALOG: tuple[tuple[str, str, str, str], ...] = (
    # PyPI
    ("pypi", "anthropic", MODEL_SDK, "Anthropic"),
    ("pypi", "claude-agent-sdk", ORCHESTRATION, "Anthropic"),
    ("pypi", "openai", MODEL_SDK, "OpenAI"),
    ("pypi", "openai-agents", ORCHESTRATION, "OpenAI"),
    ("pypi", "google-generativeai", MODEL_SDK, "Google"),
    ("pypi", "google-genai", MODEL_SDK, "Google"),
    ("pypi", "google-cloud-aiplatform", MODEL_SDK, "Google Vertex AI"),
    ("pypi", "cohere", MODEL_SDK, "Cohere"),
    ("pypi", "mistralai", MODEL_SDK, "Mistral AI"),
    ("pypi", "groq", MODEL_SDK, "Groq"),
    ("pypi", "together", MODEL_SDK, "Together AI"),
    ("pypi", "replicate", MODEL_SDK, "Replicate"),
    ("pypi", "ollama", MODEL_SDK, "Ollama"),
    ("pypi", "huggingface-hub", MODEL_SDK, "Hugging Face"),
    ("pypi", "litellm", ORCHESTRATION, "LiteLLM"),
    ("pypi", "langchain", ORCHESTRATION, "LangChain"),
    ("pypi", "langchain-*", ORCHESTRATION, "LangChain"),
    ("pypi", "langgraph", ORCHESTRATION, "LangChain"),
    ("pypi", "llama-index", ORCHESTRATION, "LlamaIndex"),
    ("pypi", "llama-index-*", ORCHESTRATION, "LlamaIndex"),
    ("pypi", "haystack-ai", ORCHESTRATION, "deepset Haystack"),
    ("pypi", "farm-haystack", ORCHESTRATION, "deepset Haystack"),
    ("pypi", "semantic-kernel", ORCHESTRATION, "Microsoft Semantic Kernel"),
    ("pypi", "dspy", ORCHESTRATION, "DSPy"),
    ("pypi", "dspy-ai", ORCHESTRATION, "DSPy"),
    ("pypi", "instructor", ORCHESTRATION, "Instructor"),
    ("pypi", "guidance", ORCHESTRATION, "Guidance"),
    ("pypi", "crewai", ORCHESTRATION, "CrewAI"),
    ("pypi", "autogen-agentchat", ORCHESTRATION, "Microsoft AutoGen"),
    ("pypi", "pyautogen", ORCHESTRATION, "Microsoft AutoGen"),
    ("pypi", "smolagents", ORCHESTRATION, "Hugging Face"),
    ("pypi", "pydantic-ai", ORCHESTRATION, "Pydantic AI"),
    ("pypi", "transformers", FRAMEWORK, "Hugging Face"),
    ("pypi", "diffusers", FRAMEWORK, "Hugging Face"),
    ("pypi", "sentence-transformers", FRAMEWORK, "Sentence Transformers"),
    ("pypi", "peft", FRAMEWORK, "Hugging Face"),
    ("pypi", "trl", FRAMEWORK, "Hugging Face"),
    ("pypi", "accelerate", FRAMEWORK, "Hugging Face"),
    ("pypi", "tokenizers", FRAMEWORK, "Hugging Face"),
    ("pypi", "safetensors", FRAMEWORK, "Hugging Face"),
    ("pypi", "torch", FRAMEWORK, "PyTorch"),
    ("pypi", "torchvision", FRAMEWORK, "PyTorch"),
    ("pypi", "torchaudio", FRAMEWORK, "PyTorch"),
    ("pypi", "tensorflow", FRAMEWORK, "TensorFlow"),
    ("pypi", "tensorflow-*", FRAMEWORK, "TensorFlow"),
    ("pypi", "keras", FRAMEWORK, "Keras"),
    ("pypi", "jax", FRAMEWORK, "JAX"),
    ("pypi", "flax", FRAMEWORK, "JAX"),
    ("pypi", "scikit-learn", FRAMEWORK, "scikit-learn"),
    ("pypi", "xgboost", FRAMEWORK, "XGBoost"),
    ("pypi", "lightgbm", FRAMEWORK, "LightGBM"),
    ("pypi", "catboost", FRAMEWORK, "CatBoost"),
    ("pypi", "spacy", FRAMEWORK, "spaCy"),
    ("pypi", "tiktoken", FRAMEWORK, "OpenAI"),
    ("pypi", "onnx", RUNTIME, "ONNX"),
    ("pypi", "onnxruntime", RUNTIME, "ONNX Runtime"),
    ("pypi", "onnxruntime-*", RUNTIME, "ONNX Runtime"),
    ("pypi", "vllm", RUNTIME, "vLLM"),
    ("pypi", "llama-cpp-python", RUNTIME, "llama.cpp"),
    ("pypi", "ctransformers", RUNTIME, "ctransformers"),
    ("pypi", "openvino", RUNTIME, "OpenVINO"),
    ("pypi", "tensorrt", RUNTIME, "NVIDIA TensorRT"),
    ("pypi", "mlx", RUNTIME, "Apple MLX"),
    ("pypi", "mlx-lm", RUNTIME, "Apple MLX"),
    ("pypi", "datasets", DATA_TOOLING, "Hugging Face"),
    ("pypi", "mlflow", MLOPS, "MLflow"),
    ("pypi", "wandb", MLOPS, "Weights & Biases"),
    ("pypi", "chromadb", VECTOR_STORE, "Chroma"),
    ("pypi", "pinecone", VECTOR_STORE, "Pinecone"),
    ("pypi", "pinecone-client", VECTOR_STORE, "Pinecone"),
    ("pypi", "weaviate-client", VECTOR_STORE, "Weaviate"),
    ("pypi", "qdrant-client", VECTOR_STORE, "Qdrant"),
    ("pypi", "pymilvus", VECTOR_STORE, "Milvus"),
    ("pypi", "lancedb", VECTOR_STORE, "LanceDB"),
    ("pypi", "faiss-cpu", VECTOR_STORE, "FAISS"),
    ("pypi", "faiss-gpu", VECTOR_STORE, "FAISS"),
    ("pypi", "pgvector", VECTOR_STORE, "pgvector"),
    ("pypi", "mcp", MCP, "Model Context Protocol"),
    ("pypi", "fastmcp", MCP, "FastMCP"),
    ("pypi", "nemoguardrails", GUARDRAILS, "NVIDIA NeMo Guardrails"),
    ("pypi", "guardrails-ai", GUARDRAILS, "Guardrails AI"),
    ("pypi", "llm-guard", GUARDRAILS, "LLM Guard"),
    # npm
    ("npm", "@anthropic-ai/sdk", MODEL_SDK, "Anthropic"),
    ("npm", "@anthropic-ai/bedrock-sdk", MODEL_SDK, "Anthropic"),
    ("npm", "@anthropic-ai/vertex-sdk", MODEL_SDK, "Anthropic"),
    ("npm", "@anthropic-ai/claude-agent-sdk", ORCHESTRATION, "Anthropic"),
    ("npm", "openai", MODEL_SDK, "OpenAI"),
    ("npm", "@openai/agents", ORCHESTRATION, "OpenAI"),
    ("npm", "@azure/openai", MODEL_SDK, "Azure OpenAI"),
    ("npm", "@google/generative-ai", MODEL_SDK, "Google"),
    ("npm", "@google/genai", MODEL_SDK, "Google"),
    ("npm", "@google-cloud/vertexai", MODEL_SDK, "Google Vertex AI"),
    ("npm", "@aws-sdk/client-bedrock-runtime", MODEL_SDK, "Amazon Bedrock"),
    ("npm", "@aws-sdk/client-bedrock-agent-runtime", MODEL_SDK, "Amazon Bedrock"),
    ("npm", "@aws-sdk/client-bedrock", MODEL_SDK, "Amazon Bedrock"),
    ("npm", "@aws-sdk/client-sagemaker-runtime", MODEL_SDK, "Amazon SageMaker"),
    ("npm", "cohere-ai", MODEL_SDK, "Cohere"),
    ("npm", "@mistralai/mistralai", MODEL_SDK, "Mistral AI"),
    ("npm", "groq-sdk", MODEL_SDK, "Groq"),
    ("npm", "replicate", MODEL_SDK, "Replicate"),
    ("npm", "ollama", MODEL_SDK, "Ollama"),
    ("npm", "@huggingface/inference", MODEL_SDK, "Hugging Face"),
    ("npm", "ai", ORCHESTRATION, "Vercel AI SDK"),
    ("npm", "@ai-sdk/*", ORCHESTRATION, "Vercel AI SDK"),
    ("npm", "langchain", ORCHESTRATION, "LangChain"),
    ("npm", "@langchain/*", ORCHESTRATION, "LangChain"),
    ("npm", "llamaindex", ORCHESTRATION, "LlamaIndex"),
    ("npm", "@huggingface/transformers", FRAMEWORK, "Hugging Face"),
    ("npm", "@xenova/transformers", FRAMEWORK, "Hugging Face"),
    ("npm", "@tensorflow/*", FRAMEWORK, "TensorFlow"),
    ("npm", "tiktoken", FRAMEWORK, "OpenAI"),
    ("npm", "js-tiktoken", FRAMEWORK, "OpenAI"),
    ("npm", "onnxruntime-node", RUNTIME, "ONNX Runtime"),
    ("npm", "onnxruntime-web", RUNTIME, "ONNX Runtime"),
    ("npm", "@modelcontextprotocol/*", MCP, "Model Context Protocol"),
    ("npm", "@pinecone-database/pinecone", VECTOR_STORE, "Pinecone"),
    ("npm", "chromadb", VECTOR_STORE, "Chroma"),
    ("npm", "@qdrant/js-client-rest", VECTOR_STORE, "Qdrant"),
    ("npm", "weaviate-client", VECTOR_STORE, "Weaviate"),
    # Maven
    ("maven", "com.anthropic:anthropic-java*", MODEL_SDK, "Anthropic"),
    ("maven", "com.openai:openai-java*", MODEL_SDK, "OpenAI"),
    ("maven", "com.azure:azure-ai-openai", MODEL_SDK, "Azure OpenAI"),
    ("maven", "com.google.cloud:google-cloud-vertexai", MODEL_SDK, "Google Vertex AI"),
    ("maven", "software.amazon.awssdk:bedrockruntime", MODEL_SDK, "Amazon Bedrock"),
    ("maven", "dev.langchain4j:*", ORCHESTRATION, "LangChain4j"),
    ("maven", "org.springframework.ai:*", ORCHESTRATION, "Spring AI"),
    ("maven", "ai.djl:*", FRAMEWORK, "Deep Java Library"),
    ("maven", "org.tensorflow:*", FRAMEWORK, "TensorFlow"),
    ("maven", "com.microsoft.onnxruntime:*", RUNTIME, "ONNX Runtime"),
    ("maven", "io.modelcontextprotocol.sdk:*", MCP, "Model Context Protocol"),
    # Go
    ("golang", "github.com/anthropics/anthropic-sdk-go", MODEL_SDK, "Anthropic"),
    ("golang", "github.com/openai/openai-go*", MODEL_SDK, "OpenAI"),
    ("golang", "github.com/sashabaranov/go-openai", MODEL_SDK, "OpenAI"),
    ("golang", "google.golang.org/genai", MODEL_SDK, "Google"),
    ("golang", "github.com/google/generative-ai-go", MODEL_SDK, "Google"),
    ("golang", "github.com/aws/aws-sdk-go-v2/service/bedrockruntime", MODEL_SDK, "Amazon Bedrock"),
    ("golang", "github.com/ollama/ollama", MODEL_SDK, "Ollama"),
    ("golang", "github.com/tmc/langchaingo", ORCHESTRATION, "LangChainGo"),
    ("golang", "github.com/mark3labs/mcp-go", MCP, "mcp-go"),
    ("golang", "github.com/modelcontextprotocol/go-sdk", MCP, "Model Context Protocol"),
    # Rust
    ("cargo", "async-openai", MODEL_SDK, "OpenAI"),
    ("cargo", "ollama-rs", MODEL_SDK, "Ollama"),
    ("cargo", "candle-core", FRAMEWORK, "Hugging Face Candle"),
    ("cargo", "candle-transformers", FRAMEWORK, "Hugging Face Candle"),
    ("cargo", "tch", FRAMEWORK, "PyTorch"),
    ("cargo", "burn", FRAMEWORK, "Burn"),
    ("cargo", "ort", RUNTIME, "ONNX Runtime"),
    ("cargo", "rmcp", MCP, "Model Context Protocol"),
    # NuGet
    ("nuget", "openai", MODEL_SDK, "OpenAI"),
    ("nuget", "azure.ai.openai", MODEL_SDK, "Azure OpenAI"),
    ("nuget", "anthropic", MODEL_SDK, "Anthropic"),
    ("nuget", "microsoft.semantickernel*", ORCHESTRATION, "Microsoft Semantic Kernel"),
    ("nuget", "microsoft.extensions.ai*", ORCHESTRATION, "Microsoft.Extensions.AI"),
    ("nuget", "microsoft.ml*", FRAMEWORK, "ML.NET"),
    ("nuget", "llamasharp*", RUNTIME, "LLamaSharp"),
    ("nuget", "modelcontextprotocol*", MCP, "Model Context Protocol"),
    # RubyGems, Composer
    ("gem", "anthropic", MODEL_SDK, "Anthropic"),
    ("gem", "ruby-openai", MODEL_SDK, "OpenAI"),
    ("gem", "openai", MODEL_SDK, "OpenAI"),
    ("gem", "langchainrb", ORCHESTRATION, "LangChain.rb"),
    ("gem", "ruby_llm", ORCHESTRATION, "RubyLLM"),
    ("composer", "openai-php/client", MODEL_SDK, "OpenAI"),
    ("composer", "theodo-group/llphant", ORCHESTRATION, "LLPhant"),
)


def _catalog_key(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return pep503(name)
    return name.lower() if ecosystem in ("nuget", "composer") else name


def ai_library(component: Component) -> tuple[str, str] | None:
    """(category, provider) when the catalog names this package, else None."""
    key = _catalog_key(component.ecosystem, component.name)
    for ecosystem, pattern, category, provider in _CATALOG:
        if ecosystem != component.ecosystem:
            continue
        if pattern.endswith("*") and key.startswith(pattern[:-1]) or key == pattern:
            return category, provider
    return None


# ─── findings ───────────────────────────────────────────────────────────────


@dataclass
class AiAsset:
    """One AI model, dataset, service, MCP server or agent instruction file, and where it was found."""

    kind: str  # model | dataset | service | mcp-server | agent-instructions
    name: str
    provider: str = ""
    source: str = ""  # hosted | huggingface | local-file | config
    occurrences: list[tuple[str, int]] = field(default_factory=list)
    properties: dict[str, str] = field(default_factory=dict)
    hashes: list[tuple[str, str]] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    identity: str = ""  # distinguishes same-named assets, such as one MCP server name in two files

    @property
    def key(self) -> tuple[str, str, str]:
        name = self.name.lower() if self.source == "hosted" else self.name
        return self.kind, self.source, self.identity or name


class _Assets:
    def __init__(self):
        self.items: dict[tuple[str, str, str], AiAsset] = {}

    def add(self, asset: AiAsset, file: str, line: int) -> AiAsset:
        existing = self.items.setdefault(asset.key, asset)
        if (file, line) not in existing.occurrences:
            existing.occurrences.append((file, line))
        for endpoint in asset.endpoints:
            if endpoint not in existing.endpoints:
                existing.endpoints.append(endpoint)
        return existing


# ─── hosted model identifiers ───────────────────────────────────────────────
# Matched against a whole string literal or a model setting's value, never a substring of prose.

_MODEL_FAMILIES: tuple[tuple[str, re.Pattern], ...] = tuple(
    (provider, re.compile(pattern, re.I))
    for provider, pattern in (
        (
            "Anthropic",
            r"(?:(?:[a-z]{2}|global|apac)\.)?(?:anthropic\.)?claude-(?:opus|sonnet|haiku|instant|fable|\d)[\w.:@-]*",
        ),
        (
            "OpenAI",
            r"gpt-(?:\d(?:\.\d+)?|4o|oss)[\w.:-]*|chatgpt-4o[\w.-]*|o[1345](?:-(?:mini|pro|preview|deep-research)[\w.-]*|-\d{4}-\d\d-\d\d)?",
        ),
        (
            "OpenAI",
            r"text-embedding-(?:3-small|3-large|ada-002)|dall-e-[23]|gpt-image-[\w.-]+|whisper-1|tts-1(?:-hd)?|(?:omni|text)-moderation-[\w.-]+|codex-mini[\w.-]*",
        ),
        (
            "Google",
            r"(?:models/)?(?:gemini-[\w.-]+|text-embedding-00\d|(?:text|chat)-bison[\w@.-]*|gemma[-\d][\w.:-]*)",
        ),
        (
            "Mistral AI",
            r"(?:open-)?(?:mistral|mixtral|codestral|ministral|pixtral|magistral|devstral)[-:][\w.:-]+",
        ),
        (
            "Cohere",
            r"command-(?:r|a|light|nightly)[\w.-]*|embed-(?:english|multilingual)-[\w.-]+|rerank-[\w.-]+",
        ),
        ("Meta", r"(?:(?:[a-z]{2}\.)?meta\.)?(?:llama-?\d[\w.:-]*|codellama[\w.:-]*)"),
        ("DeepSeek", r"deepseek-[\w.:-]+"),
        ("Alibaba Qwen", r"qwen(?:\d[\w.:-]*|-[\w.:-]+)"),
        ("Amazon", r"(?:(?:[a-z]{2}|global|apac)\.)?amazon\.(?:titan|nova)-[\w.:-]+"),
        ("xAI", r"grok-[\w.-]+"),
        ("Microsoft", r"phi-?\d[\w.:-]*"),
    )
)
_ORG_PREFIX = re.compile(r"^(?:[\w.-]+/)?(.+)$")
_FILE_NAME = re.compile(
    r"\.(?:md|mdx|txt|json|ya?ml|toml|py|js|ts|html?|png|jpe?g|gif|svg|csv|log|pdf)$", re.I
)


def hosted_model_provider(value: str) -> str | None:
    """The provider whose model family names this whole value (an optional "org/" prefix allowed)."""
    value = value.strip()
    if not 2 <= len(value) <= 120 or " " in value or _FILE_NAME.search(value):
        return None
    candidates = (value, _ORG_PREFIX.match(value).group(1))
    for provider, pattern in _MODEL_FAMILIES:
        if any(pattern.fullmatch(candidate) for candidate in candidates):
            return provider
    return None


_STRING_LITERAL = re.compile(r"""(["'`])([^"'`\n\\]{2,120})\1""")
_MODEL_SETTING = re.compile(
    r"""(?i)\b(?:model|model[_-]?id|model[_-]?name|deployment(?:[_-]name)?|llm|engine)\w*["']?\s*[:=]\s*["']?([\w./:@-]{2,120})"""
)

# ─── Hugging Face references ────────────────────────────────────────────────

_HF_SITE_PAGES = (
    "datasets|spaces|docs|api|blog|settings|models|organizations|collections|papers|learn|tasks|posts|join"
    "|login|pricing|new|new-dataset|new-space|enterprise|chat|inference-endpoints|changelog|support"
)
_HF_MODEL_CALLS = (
    re.compile(
        r"""\.from_pretrained\(\s*(?:pretrained_model_name_or_path\s*=\s*)?["']([^"'\s]+)["']"""
    ),
    re.compile(
        r"""\b(?:SentenceTransformer|CrossEncoder)\(\s*(?:model_name_or_path\s*=\s*)?["']([^"'\s]+)["']"""
    ),
    re.compile(
        r"""\b(?:hf_hub_download|snapshot_download)\([^)]*?\brepo_id\s*=\s*["']([^"'\s]+)["']"""
    ),
    re.compile(r"""\bpipeline\([^)]*?\bmodel\s*=\s*["']([^"'\s]+)["']"""),
    re.compile(r"""\bpipeline\(\s*["'][\w-]+["']\s*,\s*["']([^"'\s]+)["']"""),  # transformers.js
    re.compile(rf"""huggingface\.co/((?!(?:{_HF_SITE_PAGES})/)[\w.-]+/[\w.-]+)"""),
)
_HF_DATASET_CALLS = (
    re.compile(r"""\bload_dataset\(\s*(?:path\s*=\s*)?["']([^"'\s]+)["']"""),
    re.compile(r"""huggingface\.co/datasets/([\w.-]+/[\w.-]+)"""),
)
_HF_ID = re.compile(r"^(?:[A-Za-z0-9][\w.-]{0,95}/)?[A-Za-z0-9][\w.-]{0,95}$")
# load_dataset builders that read local files, not a Hub dataset.
_LOCAL_DATASET_BUILDERS = frozenset(
    {
        "json",
        "csv",
        "parquet",
        "text",
        "arrow",
        "pandas",
        "sql",
        "imagefolder",
        "audiofolder",
        "webdataset",
    }
)

# ─── hosted AI services ─────────────────────────────────────────────────────

_SERVICES: tuple[tuple[str, str, re.Pattern], ...] = tuple(
    (name, provider, re.compile(pattern, re.I))
    for name, provider, pattern in (
        ("Anthropic API", "Anthropic", r"\bapi\.anthropic\.com\b"),
        ("OpenAI API", "OpenAI", r"\bapi\.openai\.com\b"),
        ("Azure OpenAI", "Microsoft", r"\b[\w-]+\.openai\.azure\.com\b"),
        ("Azure AI Foundry", "Microsoft", r"\b[\w-]+\.services\.ai\.azure\.com\b"),
        ("Google Gemini API", "Google", r"\bgenerativelanguage\.googleapis\.com\b"),
        ("Google Vertex AI", "Google", r"\b(?:[\w-]+-)?aiplatform\.googleapis\.com\b"),
        (
            "Amazon Bedrock",
            "Amazon",
            r"\bbedrock-(?:agent-)?runtime\.[\w-]+\.amazonaws\.com\b|[\"']bedrock-(?:agent-)?runtime[\"']|\bBedrockRuntimeClient\b",
        ),
        ("Mistral AI API", "Mistral AI", r"\bapi\.mistral\.ai\b"),
        ("Cohere API", "Cohere", r"\bapi\.cohere\.(?:ai|com)\b"),
        ("Groq API", "Groq", r"\bapi\.groq\.com\b"),
        ("Together AI API", "Together AI", r"\bapi\.together\.(?:xyz|ai)\b"),
        ("DeepSeek API", "DeepSeek", r"\bapi\.deepseek\.com\b"),
        ("xAI API", "xAI", r"\bapi\.x\.ai\b"),
        ("OpenRouter", "OpenRouter", r"\bopenrouter\.ai/api\b"),
        ("Perplexity API", "Perplexity", r"\bapi\.perplexity\.ai\b"),
        ("Fireworks AI API", "Fireworks AI", r"\bapi\.fireworks\.ai\b"),
        ("Replicate API", "Replicate", r"\bapi\.replicate\.com\b"),
        (
            "Hugging Face Inference",
            "Hugging Face",
            r"\b(?:api-inference|router)\.huggingface\.co\b",
        ),
        ("Ollama (local)", "Ollama", r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0):11434\b"),
        ("LM Studio (local)", "LM Studio", r"\b(?:localhost|127\.0\.0\.1):1234/v1\b"),
    )
)

# ─── files ──────────────────────────────────────────────────────────────────

_SOURCE_SUFFIXES = frozenset(
    ".py .ipynb .js .mjs .cjs .jsx .ts .mts .cts .tsx .java .kt .kts .scala .groovy .go .rs .rb .php .cs .fs "
    ".vb .swift .dart .r .jl .lua .ex .exs .sh .ps1 .yaml .yml .json .jsonc .toml .ini .cfg .conf .properties "
    ".tf .hcl .xml .gradle".split()
)
_EXAMPLE_ENV = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.dist", "example.env"}
)
_SKIPPED_SOURCES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "composer.lock",
        "packages.lock.json",
        "Package.resolved",
        "poetry.lock",
        "uv.lock",
        "Cargo.lock",
    }
)

# suffix -> (format, deserializing it can run code)
_MODEL_FILES: dict[str, tuple[str, bool]] = {
    ".safetensors": ("safetensors", False),
    ".gguf": ("gguf", False),
    ".ggml": ("ggml", False),
    ".onnx": ("onnx", False),
    ".tflite": ("tflite", False),
    ".mlmodel": ("coreml", False),
    ".h5": ("keras-hdf5", False),
    ".hdf5": ("keras-hdf5", False),
    ".keras": ("keras", False),
    ".llamafile": ("llamafile", False),
    ".pt": ("pytorch", True),
    ".pth": ("pytorch", True),
    ".ckpt": ("checkpoint", True),
    ".pkl": ("pickle", True),
    ".pickle": ("pickle", True),
    ".joblib": ("joblib", True),
    ".mar": ("torchserve-archive", True),
    ".nemo": ("nemo", True),
}

_AGENT_FILES = frozenset(
    {
        "AGENTS.md",
        "CLAUDE.md",
        "CLAUDE.local.md",
        "GEMINI.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".github/copilot-instructions.md",
        ".claude/settings.json",
    }
)
_AGENT_PATTERNS = (
    re.compile(r"(?:^|/)\.cursor/rules/[^/]+\.mdc?$"),
    re.compile(r"(?:^|/)\.github/(?:instructions|prompts|chatmodes)/[^/]+\.md$"),
    re.compile(r"(?:^|/)\.claude/(?:agents|commands)/.+\.md$"),
    re.compile(r"(?:^|/)\.claude/skills/.+/SKILL\.md$"),
    re.compile(r"(?:^|/)\.(?:codex|gemini|windsurf|clinerules)/.+\.md$"),
    re.compile(r"\.prompt(?:y|\.md)$"),
)

_MCP_FILES = frozenset(
    {
        ".mcp.json",
        "mcp.json",
        "mcp_config.json",
        "claude_desktop_config.json",
        "cline_mcp_settings.json",
    }
)
_MCP_PATHS = frozenset(
    {".gemini/settings.json", ".cursor/mcp.json", ".vscode/mcp.json", ".amazonq/mcp.json"}
)


def _is_agent_file(path: str) -> bool:
    return (
        path in _AGENT_FILES
        or basename(path)
        in _AGENT_FILES
        - {
            ".github/copilot-instructions.md",
            ".claude/settings.json",
        }
        or any(p.search(path) for p in _AGENT_PATTERNS)
    )


def _is_mcp_config(path: str) -> bool:
    return basename(path) in _MCP_FILES or any(
        path == p or path.endswith("/" + p) for p in _MCP_PATHS
    )


# Bills of materials, this command's own included: re-reading one would list its contents as new evidence.
_BOM_DOCUMENT = re.compile(
    r"(?:\.cdx|\.spdx|(?:^|[-_.])(?:sbom|aibom|bom))(?:[-_.][\w.-]*)?\.json$", re.I
)


def _is_source(path: str) -> bool:
    name = basename(path)
    if name in _SKIPPED_SOURCES or name.endswith((".min.js", ".map")) or _BOM_DOCUMENT.search(name):
        return False
    if name.startswith(".env"):
        return name in _EXAMPLE_ENV
    if name in _EXAMPLE_ENV or name in ("Dockerfile", "Jenkinsfile", "Makefile"):
        return True
    suffix = ("." + name.rsplit(".", 1)[1].lower()) if "." in name else ""
    return suffix in _SOURCE_SUFFIXES


def _model_file(path: str) -> tuple[str, bool] | None:
    name = basename(path).lower()
    if name.endswith(".bin") and "model" in name:
        if name.startswith("pytorch_model"):
            return "pytorch", True
        return ("ggml", False) if name.startswith("ggml") else ("binary", False)
    if name == "saved_model.pb":
        return "tensorflow-savedmodel", False
    suffix = "." + name.rsplit(".", 1)[1] if "." in name else ""
    return _MODEL_FILES.get(suffix)


def _sha256(path: Path, limit: int) -> str | None:
    try:
        if path.stat().st_size > limit:
            return None
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _clean_url(value: str) -> str:
    """scheme://host[:port]/path, with no user, password, query or fragment."""
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https", "ws", "wss") or not parts.hostname:
        return ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{parts.hostname}{port}{parts.path}"


# ─── MCP server configuration ───────────────────────────────────────────────

_LAUNCHERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "pnpm", "yarn", "deno", "docker", "podman"}
_SUBCOMMANDS = {"dlx", "run", "exec", "x"}
_VALUE_FLAGS = {
    "-e",
    "--env",
    "-v",
    "--volume",
    "-p",
    "--publish",
    "--name",
    "--network",
    "--env-file",
    "-w",
    "--workdir",
    "--entrypoint",
    "-u",
    "--user",
    "--mount",
    "--from",
    "--with",
    "--python",
    "-p",
    "--package",
}
_PACKAGE_TOKEN = re.compile(r"^[@\w][\w@./:+~=-]{0,199}$")


def _mcp_package(command: str, args: list) -> str:
    """The package or image a launcher (npx, uvx, docker run, ...) starts, or "" when there is none."""
    if basename(command).lower().removesuffix(".exe").removesuffix(".cmd") not in _LAUNCHERS:
        return ""
    skip = False
    for arg in args:
        if not isinstance(arg, str):
            return ""
        if skip:
            skip = False
            continue
        if arg in _SUBCOMMANDS:
            continue
        if arg.startswith("-"):
            skip = arg in _VALUE_FLAGS
            continue
        # The first positional is the package or image; anything credential-shaped is not reported.
        # "name==1.2" is a PyPI pin; any other "=" is an assignment, which can hold a secret.
        assignment = "=" in arg.replace("==", "", 1)
        return arg if _PACKAGE_TOKEN.match(arg) and not assignment and "://" not in arg else ""
    return ""


def _version_pinned(package: str) -> bool:
    if package.count("@") >= (2 if package.startswith("@") else 1):
        return bool(re.search(r"@\d[\w.+-]*$", package))
    if "==" in package:
        return True
    return bool(re.search(r":[\w.-]*\d[\w.-]*$|@sha256:[0-9a-f]{64}$", package))


def _mcp_servers(path: str, text: str, assets: _Assets) -> None:
    data = json.loads(text)
    if not isinstance(data, dict):
        return
    servers = data.get("mcpServers")
    if not isinstance(servers, dict) and path.endswith(".vscode/mcp.json"):
        servers = data.get("servers")
    if not isinstance(servers, dict):
        return
    for name, config in servers.items():
        if not isinstance(config, dict):
            continue
        properties: dict[str, str] = {}
        endpoints: list[str] = []
        url = _clean_url(
            str(config.get("url") or config.get("serverUrl") or config.get("httpUrl") or "")
        )
        command = str(config.get("command") or "")
        if url:
            endpoints.append(url)
            properties["threatlint:mcp-transport"] = str(config.get("type") or "http")
        elif command:
            properties["threatlint:mcp-transport"] = "stdio"
            properties["threatlint:mcp-command"] = basename(command.replace("\\", "/"))
            args = config.get("args") if isinstance(config.get("args"), list) else []
            package = _mcp_package(command, args)
            if package:
                properties["threatlint:mcp-package"] = package
                properties["threatlint:mcp-package-pinned"] = str(_version_pinned(package)).lower()
        env = config.get("env") if isinstance(config.get("env"), dict) else {}
        if env:
            properties["threatlint:mcp-env-names"] = ",".join(sorted(str(key) for key in env))
        if config.get("disabled") is True:
            properties["threatlint:mcp-disabled"] = "true"
        asset = AiAsset(
            "mcp-server",
            str(name),
            source="config",
            properties=properties,
            endpoints=endpoints,
            identity=f"{path}#{name}",
        )
        assets.add(asset, path, _line_of_key(text, str(name)))


def _line_of_key(text: str, key: str) -> int:
    index = text.find(json.dumps(key, ensure_ascii=False) + ":")
    if index < 0:
        index = text.find(json.dumps(key, ensure_ascii=False))
    return text.count("\n", 0, index) + 1 if index >= 0 else 1


# ─── scanning ───────────────────────────────────────────────────────────────


def _scan_source(path: str, text: str, assets: _Assets) -> None:
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:  # minified or generated: too long to be evidence a reviewer can read
            continue
        claimed: set[str] = set()
        for pattern in _HF_DATASET_CALLS:
            for match in pattern.finditer(line):
                value = match.group(1)
                if _HF_ID.match(value) and value.lower() not in _LOCAL_DATASET_BUILDERS:
                    assets.add(
                        AiAsset("dataset", value, "Hugging Face", "huggingface"), path, number
                    )
                    claimed.add(value)
        for pattern in _HF_MODEL_CALLS:
            for match in pattern.finditer(line):
                value = match.group(1).rstrip(".")
                if value in claimed or not _HF_ID.match(value):
                    continue
                provider = hosted_model_provider(value) or "Hugging Face"
                assets.add(AiAsset("model", value, provider, "huggingface"), path, number)
                claimed.add(value)
        values = [m.group(2) for m in _STRING_LITERAL.finditer(line)]
        values += [m.group(1) for m in _MODEL_SETTING.finditer(line)]
        for value in dict.fromkeys(values):
            if value in claimed:
                continue
            provider = hosted_model_provider(value)
            if provider:
                assets.add(AiAsset("model", value, provider, "hosted"), path, number)
        for name, provider, pattern in _SERVICES:
            match = pattern.search(line)
            if match:
                host = match.group(0).strip("\"'")
                if host.startswith(("localhost", "127.0.0.1", "0.0.0.0")):
                    endpoint = f"http://{host}"
                else:
                    endpoint = f"https://{host}" if "." in host else ""
                asset = AiAsset(
                    "service", name, provider, "hosted", endpoints=[endpoint] if endpoint else []
                )
                assets.add(asset, path, number)


_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|specs|fixtures?|testdata|e2e)/|(?:^|/)test_[^/]*$|_test\.\w+$"
    r"|\.(?:test|spec)\.\w+$"
)


def test_only(occurrences: list[tuple[str, int]]) -> bool:
    """Whether every place an asset was found is a test or fixture file."""
    return bool(occurrences) and all(_TEST_PATH.search(file) for file, _ in occurrences)


@dataclass
class AiInventory:
    libraries: list[tuple[Component, str, str]]  # (component, category, provider)
    assets: list[AiAsset]
    files_scanned: int = 0
    unhashed: list[str] = field(default_factory=list)  # model files over the hash limit
    errors: list[tuple[str, str]] = field(default_factory=list)


def collect(
    root: Path,
    files: list[str],
    components: list[Component],
    *,
    max_hash_bytes: int = DEFAULT_MAX_HASH_BYTES,
) -> AiInventory:
    libraries = [(c, *match) for c in components if (match := ai_library(c))]
    assets = _Assets()
    inventory = AiInventory(libraries=libraries, assets=[])
    for path in files:
        if _is_mcp_config(path):
            text = read_text(root, path, limit=MAX_SOURCE_BYTES)
            try:
                if text is not None:
                    _mcp_servers(path, text, assets)
            except ValueError as exc:
                inventory.errors.append(
                    (path, f"MCP configuration could not be parsed ({type(exc).__name__})")
                )
        if _is_agent_file(path):
            digest = _sha256(root / path, MAX_SOURCE_BYTES)
            asset = AiAsset(
                "agent-instructions",
                path,
                source="config",
                hashes=[("SHA-256", digest)] if digest else [],
            )
            assets.add(asset, path, 1)
            continue
        model = _model_file(path)
        if model:
            fmt, executes = model
            asset = AiAsset("model", path, source="local-file")
            asset.properties["threatlint:model-format"] = fmt
            if executes:
                asset.properties["threatlint:unsafe-deserialization"] = "true"
            try:
                asset.properties["threatlint:size-bytes"] = str((root / path).stat().st_size)
            except OSError:
                pass
            digest = _sha256(root / path, max_hash_bytes)
            if digest:
                asset.hashes.append(("SHA-256", digest))
            else:
                inventory.unhashed.append(path)
            assets.add(asset, path, 1)
            continue
        if _is_source(path):
            text = read_text(root, path, limit=MAX_SOURCE_BYTES)
            if text is not None:
                inventory.files_scanned += 1
                _scan_source(path, text, assets)
    inventory.assets = sorted(
        assets.items.values(), key=lambda a: (a.kind, a.source, a.name.lower(), a.name)
    )
    for asset in inventory.assets:
        asset.occurrences.sort()
    return inventory

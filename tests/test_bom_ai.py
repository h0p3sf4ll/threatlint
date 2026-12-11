"""Feature: `threatlint bom aibom` lists the AI components of a checkout, with evidence and without secrets.

Synthetic checkouts hold the AI libraries, model references, model files, datasets, AI service hosts, MCP
configuration and agent instruction files the AIBOM lists, next to look-alikes it must not list. MCP
configuration carries planted secret values: none may reach the document.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from threatlint.bom import ai, cyclonedx, packages
from threatlint.bom.meta import Subject, created_at
from threatlint.bom.source import walk

SECRET = "sk-ant-planted-secret-0123456789"


def _write(root: Path, files: dict[str, str | bytes]) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")


def _inventory(root: Path, **options) -> ai.AiInventory:
    files = walk(root).files
    components, _ = packages.collect(root, files)
    return ai.collect(root, files, components, **options)


def _assets(inventory: ai.AiInventory, kind: str) -> dict[str, ai.AiAsset]:
    return {asset.name: asset for asset in inventory.assets if asset.kind == kind}


@pytest.mark.parametrize(
    "value,provider",
    [
        ("claude-sonnet-4-5", "Anthropic"),
        ("claude-3-5-haiku-20241022", "Anthropic"),
        ("us.anthropic.claude-sonnet-4-20250514-v1:0", "Anthropic"),
        ("gpt-4o-mini", "OpenAI"),
        ("o3-mini", "OpenAI"),
        ("text-embedding-3-small", "OpenAI"),
        ("gemini-2.5-pro", "Google"),
        ("models/gemini-1.5-flash", "Google"),
        ("mistral-large-latest", "Mistral AI"),
        ("command-r-plus", "Cohere"),
        ("llama3.1:8b", "Meta"),
        ("meta-llama/Llama-3.1-8B-Instruct", "Meta"),
        ("deepseek-r1:14b", "DeepSeek"),
        ("amazon.nova-pro-v1:0", "Amazon"),
        ("grok-4", "xAI"),
        ("phi4", "Microsoft"),
        ("qwen2.5-coder:7b", "Alibaba Qwen"),
    ],
)
def test_given_a_hosted_model_identifier_when_classified_then_its_provider_is_named(
    value, provider
):
    assert ai.hosted_model_provider(value) == provider


@pytest.mark.parametrize(
    "value",
    [
        "mistral",
        "llama",
        "command",
        "gpt",
        "use claude-sonnet-4-5 here",
        "docs/gpt-4o.md",
        "gemini",
        "o2",
        "x",
    ],
)
def test_given_prose_a_provider_name_or_a_file_name_when_classified_then_it_is_no_model(value):
    assert ai.hosted_model_provider(value) is None


def test_given_a_checkout_using_ai_when_collected_then_every_kind_of_ai_component_is_found_with_its_line(
    tmp_path,
):
    weights = b"\x00safetensors-weights"
    _write(
        tmp_path,
        {
            "requirements.txt": "anthropic==0.40.0\ntransformers==4.44.0\nrequests==2.31.0\n",
            "app/chat.py": (
                "import anthropic\n"
                "client = anthropic.Anthropic()\n"
                'reply = client.messages.create(model="claude-sonnet-4-5", max_tokens=10)\n'
                'tok = AutoTokenizer.from_pretrained("bert-base-uncased")\n'
                'emb = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2")\n'
                'data = load_dataset("squad")\n'
                'local = load_dataset("json", data_files="x.json")\n'
                'BASE = "https://api.openai.com/v1"\n'
                "# mentions claude-sonnet-4-5 in prose, which is not a literal\n"
            ),
            "config/settings.yaml": "llm:\n  model: gemini-2.5-pro\n  base_url: http://localhost:11434\n",
            "models/classifier.safetensors": weights,
            "models/legacy.pkl": b"\x80\x04pickle",
            "AGENTS.md": "# Agents\nBe careful.\n",
            ".cursor/rules/security.mdc": "rule\n",
            ".env": f"MODEL=gpt-4o\nANTHROPIC_API_KEY={SECRET}\n",
        },
    )
    inventory = _inventory(tmp_path)

    libraries = {
        component.name: (category, provider)
        for component, category, provider in inventory.libraries
    }
    assert libraries == {
        "anthropic": (ai.MODEL_SDK, "Anthropic"),
        "transformers": (ai.FRAMEWORK, "Hugging Face"),
    }
    models = _assets(inventory, "model")
    assert models["claude-sonnet-4-5"].occurrences == [("app/chat.py", 3)]
    assert models["claude-sonnet-4-5"].source == "hosted"
    assert models["gemini-2.5-pro"].occurrences == [("config/settings.yaml", 2)]
    assert models["bert-base-uncased"].source == "huggingface"
    assert models["sentence-transformers/all-MiniLM-L6-v2"].source == "huggingface"
    assert "gpt-4o" not in models  # only seen in .env, which is never read
    classifier = models["models/classifier.safetensors"]
    assert classifier.hashes == [("SHA-256", hashlib.sha256(weights).hexdigest())]
    assert classifier.properties["threatlint:model-format"] == "safetensors"
    assert "threatlint:unsafe-deserialization" not in classifier.properties
    assert models["models/legacy.pkl"].properties["threatlint:unsafe-deserialization"] == "true"
    assert set(_assets(inventory, "dataset")) == {"squad"}
    services = _assets(inventory, "service")
    assert services["OpenAI API"].endpoints == ["https://api.openai.com"]
    assert services["Ollama (local)"].endpoints == ["http://localhost:11434"]
    assert set(_assets(inventory, "agent-instructions")) == {
        "AGENTS.md",
        ".cursor/rules/security.mdc",
    }


def test_given_mcp_configuration_with_secrets_when_collected_then_only_names_packages_and_clean_urls_are_kept(
    tmp_path,
):
    config = {
        "mcpServers": {
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github", "--token", SECRET],
                "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": SECRET},
            },
            "pinned": {"command": "uvx", "args": ["mcp-server-fetch==2025.1.17"]},
            "docker": {
                "command": "docker",
                "args": ["run", "-i", "--rm", "-e", f"KEY={SECRET}", "ghcr.io/org/mcp:1.2.0"],
            },
            "remote": {
                "type": "http",
                "url": f"https://user:{SECRET}@mcp.example.com/v1/mcp?key={SECRET}",
                "headers": {"Authorization": SECRET},
            },
            "script": {"command": "/usr/local/bin/my-server", "args": [f"--api-key={SECRET}"]},
        }
    }
    _write(
        tmp_path,
        {
            ".mcp.json": json.dumps(config, indent=2),
            ".vscode/mcp.json": json.dumps(
                {"servers": {"vs": {"command": "npx", "args": ["some-mcp"]}}}
            ),
        },
    )
    inventory = _inventory(tmp_path)
    servers = {asset.name: asset for asset in inventory.assets if asset.kind == "mcp-server"}
    assert set(servers) == {"github", "pinned", "docker", "remote", "script", "vs"}
    github = servers["github"].properties
    assert github["threatlint:mcp-package"] == "@modelcontextprotocol/server-github"
    assert github["threatlint:mcp-package-pinned"] == "false"
    assert github["threatlint:mcp-env-names"] == "GITHUB_PERSONAL_ACCESS_TOKEN"
    assert servers["pinned"].properties["threatlint:mcp-package-pinned"] == "true"
    assert servers["docker"].properties["threatlint:mcp-package"] == "ghcr.io/org/mcp:1.2.0"
    assert servers["remote"].endpoints == ["https://mcp.example.com/v1/mcp"]
    assert "threatlint:mcp-package" not in servers["script"].properties
    assert servers["github"].occurrences == [(".mcp.json", 3)]

    document = cyclonedx.aibom(Subject("app"), inventory, created_at())
    assert SECRET not in json.dumps(document)


def test_given_a_model_file_over_the_hash_limit_when_collected_then_it_is_listed_unhashed(tmp_path):
    _write(tmp_path, {"model.gguf": b"x" * 2048})
    inventory = _inventory(tmp_path, max_hash_bytes=1024)
    model = _assets(inventory, "model")["model.gguf"]
    assert model.hashes == [] and inventory.unhashed == ["model.gguf"]
    assert model.properties["threatlint:size-bytes"] == "2048"


def test_given_ai_assets_only_in_tests_when_the_aibom_is_built_then_they_are_marked_test_only(
    tmp_path,
):
    _write(
        tmp_path,
        {
            "tests/test_client.py": 'MODEL = "gpt-4o"\n',
            "src/app.ts": 'const model = "claude-opus-4-1";\nconst other = "gpt-4o";\n',
            "web/chat.test.js": 'const m = "gemini-2.5-flash";\n',
        },
    )
    document = cyclonedx.aibom(Subject("app"), _inventory(tmp_path), created_at())
    test_only = {
        component["name"]
        for component in document["components"]
        if {"name": "threatlint:test-only", "value": "true"} in component["properties"]
    }
    assert test_only == {"gemini-2.5-flash"}


def test_given_an_aibom_when_built_then_it_is_cyclonedx_1_6_with_ml_types_services_and_resolvable_refs(
    tmp_path,
):
    _write(
        tmp_path,
        {
            "package-lock.json": json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {},
                        "node_modules/@anthropic-ai/sdk": {"version": "0.30.0"},
                        "node_modules/@tensorflow/tfjs": {"version": "4.0.0"},
                    },
                },
                indent=2,
            ),
            "src/index.js": 'const MODEL = "claude-haiku-4-5";\nfetch("https://api.anthropic.com/v1/messages");\nload_dataset("imdb")\n',
            "CLAUDE.md": "notes\n",
            ".mcp.json": json.dumps(
                {
                    "mcpServers": {
                        "fs": {
                            "command": "npx",
                            "args": ["@modelcontextprotocol/server-filesystem@2025.1.1"],
                        }
                    }
                }
            ),
        },
    )
    document = cyclonedx.aibom(Subject("app", "main", "f" * 40), _inventory(tmp_path), created_at())
    assert (document["bomFormat"], document["specVersion"]) == ("CycloneDX", "1.6")
    assert document["serialNumber"].startswith("urn:uuid:")
    types = {component["name"]: component["type"] for component in document["components"]}
    assert types == {
        "@anthropic-ai/sdk": "library",
        "@tensorflow/tfjs": "framework",
        "claude-haiku-4-5": "machine-learning-model",
        "imdb": "data",
        "CLAUDE.md": "data",
    }
    services = {service["name"]: service for service in document["services"]}
    assert services["Anthropic API"]["x-trust-boundary"] is True
    assert services["fs"]["group"] == "mcp"
    refs = [c["bom-ref"] for c in document["components"]] + [
        s["bom-ref"] for s in document["services"]
    ]
    assert len(refs) == len(set(refs))
    (root,) = document["dependencies"]
    assert root["ref"] == document["metadata"]["component"]["bom-ref"]
    assert (
        set(root["dependsOn"]) <= set(refs)
        and "agent-instructions:CLAUDE.md" not in root["dependsOn"]
    )
    model = next(c for c in document["components"] if c["name"] == "claude-haiku-4-5")
    assert model["evidence"]["occurrences"] == [{"location": "src/index.js", "line": 1}]
    assert model["supplier"] == {"name": "Anthropic"}


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symbolic links are not available")
def test_given_a_symlink_out_of_the_checkout_when_collected_then_it_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    _write(outside, {"secret.py": 'MODEL = "claude-opus-4-1"\n', "model.safetensors": b"w"})
    checkout = tmp_path / "checkout"
    _write(checkout, {"app.py": "print('hi')\n"})
    try:
        os.symlink(outside, checkout / "linked", target_is_directory=True)
        os.symlink(outside / "model.safetensors", checkout / "model.safetensors")
    except OSError:
        pytest.skip("symbolic links cannot be created here")
    inventory = _inventory(checkout)
    assert inventory.assets == []

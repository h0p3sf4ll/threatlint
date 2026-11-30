"""Google Gemini as a run provider: key resolution, endpoint, default model, and thought signatures on tool calls."""

import argparse
import json

from threatlint import agent_runner, run_context


def _args(**values):
    return argparse.Namespace(
        provider="gemini", api_key="", model="", base_url="http://localhost:1234/v1", **values
    )


def test_gemini_uses_the_openai_compatible_endpoint_and_gemini_key(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "gem-key")
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    assert run_context._resolve_provider(_args()) == (
        "gemini",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "gem-key",
    )
    assert run_context._default_run_model("gemini") == "gemini-3.8-flash"
    assert run_context._default_run_model("gemini", "gemini-4-argon") == "gemini-4-argon"


def test_gemini_falls_back_to_google_api_key_and_explains_a_missing_key(monkeypatch, capsys):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("GOOGLE_API_KEY", "google-key")
    assert run_context._resolve_provider(_args())[2] == "google-key"
    monkeypatch.delenv("GOOGLE_API_KEY")
    assert run_context._resolve_provider(_args()) is None
    assert "GEMINI_API_KEY" in capsys.readouterr().out


def test_thought_signatures_are_returned_with_the_tool_call():
    turn = agent_runner._StreamTurn()
    signature = {"google": {"thought_signature": "sig-abc"}}
    turn.feed_line(
        "data: "
        + json.dumps(
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "c1",
                                    "extra_content": signature,
                                    "function": {"name": "read_file", "arguments": '{"path":'},
                                }
                            ]
                        }
                    }
                ]
            }
        )
    )
    turn.feed_line(
        "data: "
        + json.dumps(
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [{"index": 0, "function": {"arguments": '"a.py"}'}}]
                        },
                        "finish_reason": "tool_calls",
                    }
                ]
            }
        )
    )
    call = turn.assistant_message()["tool_calls"][0]
    assert call["extra_content"] == signature and call["function"]["arguments"] == '{"path":"a.py"}'


def test_calls_without_a_signature_stay_plain_openai_shape():
    turn = agent_runner._StreamTurn()
    turn.feed_line(
        "data: "
        + json.dumps(
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "c1",
                                    "function": {"name": "x", "arguments": "{}"},
                                }
                            ]
                        }
                    }
                ]
            }
        )
    )
    assert "extra_content" not in turn.assistant_message()["tool_calls"][0]


def test_pr_chat_offers_gemini_and_redacts_google_keys():
    import importlib.util
    import pathlib
    import sys

    scripts = pathlib.Path(run_context.__file__).parent / "data" / "scripts"
    sys.path.insert(0, str(scripts))
    try:
        spec = importlib.util.spec_from_file_location("_chat_policy_t", scripts / "_chat_policy.py")
        policy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(policy)
    finally:
        sys.path.remove(str(scripts))
    assert policy.PROVIDERS["gemini"]["key"] == "GEMINI_API_KEY"
    key = "AIza" + "A" * 35
    assert not any(
        pattern.search("x")
        for pattern, _ in policy.SECRET_PATTERNS
        if pattern.pattern.startswith(r"\bAIza")
    )
    assert any(pattern.search(key) for pattern, _ in policy.SECRET_PATTERNS)

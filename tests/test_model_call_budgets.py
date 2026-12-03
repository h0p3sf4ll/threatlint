"""Feature: the Python CLI sends each model protocol the budgets recorded beside the Workbench's.

The expected values are the cli block of tests/fixtures/model-call-budgets.json, the file that
web/tests/model-call-budgets.test.cjs reads for the Workbench, so the two runtimes stand side by
side. Every transport is a fake opener and every inspection tool a fake: nothing reaches a network,
a model or the repository, and no module constant is patched.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from threatlint import agent_runner, claude_api, responses_api

ROOT = Path(__file__).resolve().parents[1]
BUDGETS = json.loads((ROOT / "tests" / "fixtures" / "model-call-budgets.json").read_text("utf-8"))
CLI = BUDGETS["cli"]
EFFORT_KEYS = {"output_config", "thinking", "reasoning", "reasoning_effort"}


class _Body(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class _Lines:
    """A streamed answer, yielded in small pieces as a socket would."""

    def __init__(self, data: bytes):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def __iter__(self):
        return (self.data[n : n + 11] for n in range(0, len(self.data), 11))


def _messages_turn(tool: bool) -> bytes:
    block = (
        {"type": "tool_use", "id": "call_1", "name": "Read", "input": {}}
        if tool
        else {"type": "text", "text": ""}
    )
    delta = (
        {"type": "input_json_delta", "partial_json": '{"file_path": "a.txt"}'}
        if tool
        else {"type": "text_delta", "text": "Report."}
    )
    events = [
        {"type": "message_start", "message": {"type": "message", "role": "assistant"}},
        {"type": "content_block_start", "index": 0, "content_block": block},
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use" if tool else "end_turn"}},
        {"type": "message_stop"},
    ]
    return "".join(
        "event: " + event["type"] + "\ndata: " + json.dumps(event) + "\n\n" for event in events
    ).encode()


def _chat_turn(tool: bool) -> bytes:
    delta = (
        {"tool_calls": [{"index": 0, "id": "read_1", "function": {"name": "Read"}}]}
        if tool
        else {"content": "Report."}
    )
    if tool:
        delta["tool_calls"][0]["function"]["arguments"] = '{"file_path": "a.txt"}'
    frame = {"choices": [{"delta": delta, "finish_reason": "tool_calls" if tool else "stop"}]}
    return f"data: {json.dumps(frame)}\n\ndata: [DONE]\n\n".encode()


def _responses_turn(tool: bool) -> bytes:
    item = (
        {
            "type": "function_call",
            "id": "fc_1",
            "call_id": "call_1",
            "name": "Read",
            "arguments": '{"file_path": "a.txt"}',
        }
        if tool
        else {
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": "Report."}],
        }
    )
    return json.dumps({"status": "completed", "output": [item]}).encode()


def _run_messages(tmp_path, tool):
    bodies = []

    def opener(request, timeout):
        bodies.append(request.data)
        return _Lines(_messages_turn(tool))

    def run():
        return claude_api.run_agent(
            claude_api.ANTHROPIC_MESSAGES_URL,
            "synthetic-model",
            "system",
            "user",
            str(tmp_path),
            "synthetic-key",
            opener=opener,
            progress=lambda text: None,
        )

    return run, bodies


def _run_responses(tmp_path, tool, access_program=""):
    bodies = []

    def opener(request, timeout):
        bodies.append(request.data)
        return _Body(_responses_turn(tool))

    def run():
        return responses_api.run_agent(
            "https://api.openai.example/v1/responses",
            "synthetic-model",
            "system",
            "user",
            str(tmp_path),
            api_key="synthetic-key",
            access_program=access_program,
            opener=opener,
            progress=lambda text: None,
        )

    return run, bodies


def _run_chat(tmp_path, tool, monkeypatch):
    bodies = []

    def opener(request, timeout):
        bodies.append(request.data)
        return _Lines(_chat_turn(tool))

    monkeypatch.setattr(agent_runner, "_open", opener)

    def run():
        return agent_runner._run_agent(
            "https://api.openai.example/v1", "synthetic-model", "system", "user", str(tmp_path)
        )

    return run, bodies


@pytest.fixture
def fake_tools(monkeypatch):
    """Every inspection answers at once; the loops still see one tool result per call."""
    for module in (claude_api, responses_api, agent_runner):
        monkeypatch.setattr(module, "_execute_tool", lambda root, name, args: "1\tfixture")


def _runner(protocol, tmp_path, tool, monkeypatch):
    if protocol == "messages":
        return _run_messages(tmp_path, tool)
    if protocol == "responses":
        return _run_responses(tmp_path, tool)
    return _run_chat(tmp_path, tool, monkeypatch)


@pytest.mark.parametrize("protocol", sorted(CLI))
def test_given_a_protocol_when_its_first_request_is_sent_then_the_body_has_the_recorded_keys_and_cap(
    protocol, tmp_path, monkeypatch, capsys
):
    run, bodies = _runner(protocol, tmp_path, False, monkeypatch)
    assert run() == "Report."
    assert len(bodies) == 1
    body = json.loads(bodies[0])
    expected = CLI[protocol]
    assert list(body) == expected["bodyKeys"]
    assert body[expected["outputField"]] == expected["outputTokens"]
    assert EFFORT_KEYS.isdisjoint(body)
    assert expected["effortKeys"] == []


def test_given_the_responses_protocol_when_a_request_is_sent_then_its_bytes_keep_the_recorded_order(
    tmp_path,
):
    run, bodies = _run_responses(tmp_path, False)
    run()
    expected = {
        "model": "synthetic-model",
        "instructions": "system",
        "input": [{"role": "user", "content": "user"}],
        "tools": responses_api._tools(),
        "max_output_tokens": CLI["responses"]["outputTokens"],
        "store": False,
    }
    assert list(expected) == CLI["responses"]["bodyKeys"]
    assert bodies[0] == json.dumps(expected).encode("utf-8")


def test_given_the_daybreak_access_program_when_a_responses_request_is_sent_then_it_is_the_last_key(
    tmp_path,
):
    run, bodies = _run_responses(tmp_path, False, access_program="daybreak_blue")
    run()
    body = json.loads(bodies[0])
    assert list(body) == [*CLI["responses"]["bodyKeys"], "access_programs"]
    assert body["access_programs"] == {"cyber": "daybreak_blue"}
    assert body["max_output_tokens"] == 16000


@pytest.mark.parametrize("protocol", sorted(CLI))
def test_given_a_model_that_always_calls_a_tool_when_a_loop_runs_then_it_stops_after_the_recorded_turns(
    protocol, tmp_path, monkeypatch, fake_tools, capsys
):
    run, bodies = _runner(protocol, tmp_path, True, monkeypatch)
    errors = (claude_api.MessagesError, responses_api.ResponsesError, RuntimeError)
    with pytest.raises(errors, match="iteration limit|Inspection budget reached"):
        run()
    assert len(bodies) == CLI[protocol]["defaultTurns"] == 80
    assert CLI[protocol]["continuations"] == 0

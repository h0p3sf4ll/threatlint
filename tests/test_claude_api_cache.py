"""Feature: Claude Messages requests keep a stable, cacheable prefix across a tool loop.

Every transport is a fake opener and every repository is a synthetic temporary directory:
nothing reaches a network or a model.
"""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from threatlint import bedrock, claude_api
from threatlint.agent_tools import _TOOLS

BEDROCK_URL = bedrock.endpoint("us-east-1")
ENDPOINTS = [claude_api.ANTHROPIC_MESSAGES_URL, BEDROCK_URL]
HTTP_400_MESSAGE = (
    "Model request failed (HTTP 400). Check the API key, model access, and provider region."
)


def _sse(*events):
    return "".join(
        "event: " + event["type"] + "\ndata: " + json.dumps(event) + "\n\n" for event in events
    ).encode()


def _turn(text="", *reads):
    """One streamed assistant turn: optional text, then one Read call per path (ids read_1...)."""
    events = [{"type": "message_start", "message": {"type": "message", "content": []}}]
    blocks = []
    if text:
        blocks.append({"type": "text", "text": text})
    blocks += [
        {"type": "tool_use", "id": f"read_{n}", "name": "Read", "input": {"file_path": path}}
        for n, path in enumerate(reads, 1)
    ]
    for index, block in enumerate(blocks):
        events.append({"type": "content_block_start", "index": index, "content_block": block})
        events.append({"type": "content_block_stop", "index": index})
    reason = "tool_use" if reads else "end_turn"
    return _sse(
        *events,
        {"type": "message_delta", "delta": {"stop_reason": reason}},
        {"type": "message_stop"},
    )


class _Response:
    def __init__(self, data):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def __iter__(self):
        return iter([self.data])


def _http_error(status):
    return urllib.error.HTTPError(
        "https://upstream.invalid/", status, "synthetic", {}, io.BytesIO(b"private-upstream-body")
    )


class _Script:
    """A fake opener that answers each request with the next scripted stream or HTTP error."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return _Response(answer)

    @property
    def bodies(self):
        return [json.loads(request.data) for request in self.requests]


def _run(endpoint, script, repo=".", system="synthetic system prompt", user="synthetic request"):
    return claude_api.run_agent(
        endpoint,
        "synthetic-model",
        system,
        user,
        str(repo),
        "synthetic-key",
        opener=script,
        progress=lambda text: None,
    )


def _strip(value):
    """The value with every cache_control key removed, at any depth."""
    if isinstance(value, dict):
        return {key: _strip(item) for key, item in value.items() if key != "cache_control"}
    if isinstance(value, list):
        return [_strip(item) for item in value]
    return value


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("source evidence\n", encoding="utf-8")
    (repo / "notes.txt").write_text("more evidence\n", encoding="utf-8")
    (repo / "empty.txt").write_text("", encoding="utf-8")
    return repo


def _native_tools():
    return [
        {
            "name": tool["function"]["name"],
            "description": tool["function"]["description"],
            "input_schema": tool["function"]["parameters"],
        }
        for tool in _TOOLS
    ]


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_given_a_three_turn_tool_loop_when_requests_are_sent_then_system_tools_and_prefix_are_stable(
    endpoint, tmp_path
):
    script = _Script(_turn("Look.", "app.py"), _turn("", "notes.txt"), _turn("Report."))
    assert _run(endpoint, script, _repo(tmp_path)) == "Report."
    bodies = script.bodies
    assert len(bodies) == 3
    assert len({json.dumps(body["system"]) for body in bodies}) == 1
    assert all(body["tools"] == bodies[0]["tools"] for body in bodies)
    for earlier, later in zip(bodies, bodies[1:]):
        before, after = _strip(earlier["messages"]), _strip(later["messages"])
        assert after[: len(before)] == before and len(after) == len(before) + 2


def test_given_the_direct_anthropic_url_when_the_first_request_answers_400_then_one_request_fails():
    script = _Script(_http_error(400), _turn("Report."))
    with pytest.raises(claude_api.MessagesError) as error:
        _run(claude_api.ANTHROPIC_MESSAGES_URL, script)
    assert str(error.value) == HTTP_400_MESSAGE
    assert len(script.requests) == 1


def test_given_the_bedrock_endpoint_when_the_first_request_answers_400_then_one_request_fails():
    script = _Script(_http_error(400), _turn("Report."))
    with pytest.raises(claude_api.MessagesError) as error:
        _run(BEDROCK_URL, script)
    assert str(error.value) == HTTP_400_MESSAGE and "private-upstream-body" not in str(error.value)
    assert len(script.requests) == 1


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_given_a_400_on_the_second_turn_after_a_tool_ran_when_run_then_nothing_is_repeated(
    endpoint, tmp_path, monkeypatch
):
    executed = []
    real_execute = claude_api._execute_tool
    monkeypatch.setattr(
        claude_api,
        "_execute_tool",
        lambda root, name, args: executed.append(name) or real_execute(root, name, args),
    )
    script = _Script(_turn("Look.", "app.py"), _http_error(400), _turn("Report."))
    with pytest.raises(claude_api.MessagesError) as error:
        _run(endpoint, script, _repo(tmp_path))
    assert str(error.value) == HTTP_400_MESSAGE
    assert len(script.requests) == 2 and executed == ["Read"]


def test_given_a_direct_run_when_the_first_request_is_sent_then_its_body_bytes_keep_their_key_order():
    script = _Script(_turn("Report."))
    _run(claude_api.ANTHROPIC_MESSAGES_URL, script)
    expected = {
        "model": "synthetic-model",
        "system": "synthetic system prompt",
        "messages": [{"role": "user", "content": [{"type": "text", "text": "synthetic request"}]}],
        "tools": _native_tools(),
        "max_tokens": 16000,
        "stream": True,
    }
    assert script.requests[0].data == json.dumps(expected).encode("utf-8")


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_given_an_empty_file_and_a_read_past_the_end_when_read_then_the_tool_results_are_empty(
    endpoint, tmp_path
):
    repo = _repo(tmp_path)
    assert claude_api._execute_tool(str(repo), "Read", {"file_path": "empty.txt"}) == ""
    assert claude_api._execute_tool(str(repo), "Read", {"file_path": "app.py", "offset": 5}) == ""
    script = _Script(_turn("", "app.py", "empty.txt"), _turn("Report."))
    _run(endpoint, script, repo)
    assert _strip(script.bodies[1]["messages"][-1]) == {
        "role": "user",
        "content": [
            {"type": "tool_result", "tool_use_id": "read_1", "content": "1\tsource evidence\n"},
            {"type": "tool_result", "tool_use_id": "read_2", "content": ""},
        ],
    }

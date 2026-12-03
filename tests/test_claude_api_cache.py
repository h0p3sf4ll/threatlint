"""Feature: Claude Messages requests keep a stable, cacheable prefix across a tool loop.

Every transport is a fake opener and every repository is a synthetic temporary directory:
nothing reaches a network or a model.
"""

from __future__ import annotations

import copy
import io
import json
import subprocess
import urllib.error

import pytest

from threatlint import agent_tools, bedrock, claude_api
from threatlint.agent_tools import _TOOLS

BEDROCK_URL = bedrock.endpoint("us-east-1")
ENDPOINTS = [claude_api.ANTHROPIC_MESSAGES_URL, BEDROCK_URL]
HTTP_400_MESSAGE = (
    "Model request failed (HTTP 400). Check the API key, model access, and provider region."
)
HTTP_422_MESSAGE = (
    "Model request failed (HTTP 422). Check the API key, model access, and provider region."
)
REJECTION_MESSAGES = {400: HTTP_400_MESSAGE, 422: HTTP_422_MESSAGE}
EPHEMERAL = {"type": "ephemeral"}
IMAGE = {
    "type": "image",
    "source": {"type": "base64", "media_type": "image/png", "data": "c3ludA=="},
}
SYSTEM_PROMPT = "Synthetic agent instructions.\r\nRéport ✅  " * 40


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


def _markers(value):
    """Every cache_control value in a request part, at any depth."""
    if isinstance(value, dict):
        found = [value["cache_control"]] if "cache_control" in value else []
        return found + [
            m for key, item in value.items() if key != "cache_control" for m in _markers(item)
        ]
    if isinstance(value, list):
        return [m for item in value for m in _markers(item)]
    return []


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


def test_given_the_bedrock_endpoint_when_the_first_request_answers_400_twice_then_one_retry_fails():
    script = _Script(_http_error(400), _http_error(400), _turn("Report."))
    with pytest.raises(claude_api.MessagesError) as error:
        _run(BEDROCK_URL, script)
    assert str(error.value) == HTTP_400_MESSAGE and "private-upstream-body" not in str(error.value)
    assert len(script.requests) == 2
    assert "cache_control" in script.bodies[0]["system"][0]
    assert b"cache_control" not in script.requests[1].data


@pytest.mark.parametrize("status", [400, 422])
@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_given_a_400_or_422_on_the_second_turn_after_a_tool_ran_when_run_then_nothing_is_repeated(
    endpoint, status, tmp_path, monkeypatch
):
    executed = []
    real_execute = claude_api._execute_tool
    monkeypatch.setattr(
        claude_api,
        "_execute_tool",
        lambda root, name, args: executed.append(name) or real_execute(root, name, args),
    )
    script = _Script(_turn("Look.", "app.py"), _http_error(status), _turn("Report."))
    with pytest.raises(claude_api.MessagesError) as error:
        _run(endpoint, script, _repo(tmp_path))
    assert str(error.value) == REJECTION_MESSAGES[status]
    assert len(script.requests) == 2 and executed == ["Read"]


def test_given_a_direct_run_when_the_first_request_is_sent_then_its_body_bytes_keep_their_key_order():
    script = _Script(_turn("Report."))
    _run(claude_api.ANTHROPIC_MESSAGES_URL, script)
    marker = {"type": "ephemeral"}
    expected = {
        "model": "synthetic-model",
        "system": [{"type": "text", "text": "synthetic system prompt", "cache_control": marker}],
        "messages": [
            {
                "role": "user",
                "content": [{"type": "text", "text": "synthetic request", "cache_control": marker}],
            }
        ],
        "tools": _native_tools(),
        "max_tokens": 64000,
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


def test_given_system_text_with_crlf_unicode_and_trailing_spaces_when_cached_then_one_marked_block_keeps_it():
    text = "Line one\r\nRéport ✅ \u00ad \nend  "
    blocks = claude_api._cached_system(text)
    assert blocks == [{"type": "text", "text": text, "cache_control": EPHEMERAL}]
    assert blocks[0]["text"].encode("utf-8") == text.encode("utf-8")


def test_given_an_empty_system_prompt_when_cached_then_it_stays_exactly_as_it_is():
    assert claude_api._cached_system("") == ""


def test_given_history_ending_in_tool_results_when_marked_then_only_a_copy_of_the_last_block_changes():
    first = {"role": "user", "content": [{"type": "text", "text": "request"}]}
    reply = {
        "role": "assistant",
        "content": [{"type": "thinking", "thinking": "t", "signature": "s"}],
    }
    r1 = {"type": "tool_result", "tool_use_id": "a", "content": "one"}
    r2 = {"type": "tool_result", "tool_use_id": "b", "content": "two"}
    history = [first, reply, {"role": "user", "content": [r1, r2]}]
    snapshot = copy.deepcopy(history)
    marked = claude_api._cached_messages(history)
    assert history == snapshot and marked is not history
    assert marked[0] is first and marked[1] is reply and marked[2]["content"][0] is r1
    assert marked[2]["content"][1] == {**r2, "cache_control": EPHEMERAL}
    assert _markers(marked) == [EPHEMERAL]


def test_given_string_user_messages_when_marked_then_each_is_one_text_block_and_only_the_newest_is_marked():
    history = [
        {"role": "user", "content": "first request"},
        {"role": "assistant", "content": "an answer"},
        {"role": "user", "content": ""},
        {"role": "assistant", "content": [{"type": "text", "text": "more"}]},
        {"role": "user", "content": "Continue..."},
    ]
    snapshot = copy.deepcopy(history)
    marked = claude_api._cached_messages(history)
    assert history == snapshot
    assert marked == [
        {"role": "user", "content": [{"type": "text", "text": "first request"}]},
        {"role": "assistant", "content": "an answer"},
        {"role": "user", "content": ""},
        history[3],
        {
            "role": "user",
            "content": [{"type": "text", "text": "Continue...", "cache_control": EPHEMERAL}],
        },
    ]


def test_given_a_user_message_with_a_non_empty_string_when_made_a_text_block_then_a_copy_holds_it():
    message = {"role": "user", "content": "first request\r\n  ", "extra": 1}
    snapshot = copy.deepcopy(message)
    block = claude_api._as_text_block_message(message)
    assert message == snapshot and block is not message
    assert block == {
        "role": "user",
        "content": [{"type": "text", "text": "first request\r\n  "}],
        "extra": 1,
    }


@pytest.mark.parametrize(
    "message",
    [
        {"role": "user", "content": ""},
        {"role": "user"},
        {"role": "user", "content": [{"type": "text", "text": "request"}]},
        {"role": "assistant", "content": "an answer"},
    ],
)
def test_given_a_message_that_is_not_a_non_empty_user_string_when_made_a_text_block_then_it_is_returned(
    message,
):
    assert claude_api._as_text_block_message(message) is message


def test_given_messages_that_need_no_text_block_when_marked_then_each_is_the_same_object():
    assistant_string = {"role": "assistant", "content": "an answer"}
    empty_user = {"role": "user", "content": ""}
    user_blocks = {"role": "user", "content": [{"type": "text", "text": "request"}]}
    no_content = {"role": "user"}
    history = [user_blocks, assistant_string, empty_user, no_content, assistant_string]
    marked = claude_api._cached_messages(history)
    assert marked is not history
    assert all(after is before for after, before in zip(marked, history, strict=True))


@pytest.mark.parametrize(
    ("content", "index"),
    [
        ([{"type": "text", "text": "a"}, IMAGE], 1),
        ([{"type": "text", "text": "a"}, {"type": "text", "text": ""}], 0),
        ([{"type": "text", "text": "   "}, {"type": "text", "text": ""}], 0),
        (
            [
                {"type": "tool_result", "tool_use_id": "a", "content": "evidence"},
                {"type": "tool_result", "tool_use_id": "b", "content": ""},
                {"type": "tool_result", "tool_use_id": "c"},
                {
                    "type": "tool_result",
                    "tool_use_id": "d",
                    "content": [{"type": "text", "text": ""}],
                },
                {
                    "type": "tool_result",
                    "tool_use_id": "e",
                    "content": [{"type": "tool_result", "content": [{"type": "text", "text": ""}]}],
                },
            ],
            0,
        ),
        (
            [
                {"type": "tool_result", "tool_use_id": "a", "content": ""},
                {
                    "type": "tool_result",
                    "tool_use_id": "b",
                    "content": [{"type": "text", "text": ""}, IMAGE],
                },
            ],
            1,
        ),
    ],
)
def test_given_trailing_empty_blocks_when_marked_then_the_marker_sits_on_the_last_non_empty_block(
    content, index
):
    history = [{"role": "user", "content": content}]
    snapshot = copy.deepcopy(history)
    marked = claude_api._cached_messages(history)
    assert history == snapshot
    assert marked[0]["content"][index] == {**content[index], "cache_control": EPHEMERAL}
    assert _markers(marked) == [EPHEMERAL]


@pytest.mark.parametrize(
    "last",
    [
        {"role": "user", "content": ""},
        {"role": "user", "content": []},
        {
            "role": "user",
            "content": [{"type": "text", "text": ""}, {"type": "tool_result", "content": ""}],
        },
        {"role": "assistant", "content": [{"type": "text", "text": "answer"}]},
    ],
)
def test_given_a_newest_message_without_a_markable_block_when_marked_then_no_marker_is_added(last):
    history = [{"role": "user", "content": [{"type": "text", "text": "request"}]}, last]
    marked = claude_api._cached_messages(history)
    assert marked == history and _markers(marked) == []


def test_given_a_history_marked_on_turn_n_when_it_grows_and_is_marked_again_then_markers_never_accumulate():
    history = [{"role": "user", "content": [{"type": "text", "text": "request"}]}]
    first = claude_api._cached_messages(history)
    history.append(
        {
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "a", "name": "Read", "input": {}}],
        }
    )
    history.append(
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": "x"}]}
    )
    second = claude_api._cached_messages(history)
    assert (
        _markers(history) == []
        and _markers(first) == [EPHEMERAL]
        and _markers(second) == [EPHEMERAL]
    )
    assert second[2]["content"][0]["cache_control"] is not first[0]["content"][0]["cache_control"]
    assert _strip(second[: len(first)]) == _strip(first)


def test_given_the_uncached_form_when_a_body_is_built_then_it_serializes_like_the_inline_body_did():
    messages = [{"role": "user", "content": [{"type": "text", "text": "synthetic request"}]}]
    body = claude_api._request_body(
        "synthetic-model", "synthetic system prompt", messages, _native_tools(), cache=False
    )
    expected = {
        "model": "synthetic-model",
        "system": "synthetic system prompt",
        "messages": messages,
        "tools": _native_tools(),
        "max_tokens": 64000,
        "stream": True,
    }
    assert json.dumps(body).encode("utf-8") == json.dumps(expected).encode("utf-8")


def test_given_the_cached_form_when_a_body_is_built_then_system_and_newest_block_carry_the_two_markers():
    messages = [
        {"role": "user", "content": [{"type": "text", "text": "request"}, IMAGE]},
    ]
    snapshot = copy.deepcopy(messages)
    tools = _native_tools()
    body = claude_api._request_body("synthetic-model", "system text", messages, tools, cache=True)
    assert list(body) == ["model", "system", "messages", "tools", "max_tokens", "stream"]
    assert body["system"] == [{"type": "text", "text": "system text", "cache_control": EPHEMERAL}]
    assert body["messages"][0]["content"][1] == {**IMAGE, "cache_control": EPHEMERAL}
    assert body["tools"] == tools and _markers(body["tools"]) == []
    assert _markers(body) == [EPHEMERAL, EPHEMERAL] and messages == snapshot


def test_given_an_endpoint_when_the_cache_fallback_is_asked_then_only_bedrock_may_retry_uncached():
    assert claude_api._cache_fallback_allowed(BEDROCK_URL) is True
    assert claude_api._cache_fallback_allowed(bedrock.endpoint("eu-west-1")) is True
    assert claude_api._cache_fallback_allowed(claude_api.ANTHROPIC_MESSAGES_URL) is False


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_given_a_scripted_multi_turn_loop_when_run_then_each_request_carries_a_cacheable_prefix(
    endpoint, tmp_path
):
    script = _Script(
        _turn("Look.", "app.py"),
        _turn("", "notes.txt"),
        _turn("Both.", "app.py", "notes.txt"),
        _turn("Report."),
    )
    assert _run(endpoint, script, _repo(tmp_path), system=SYSTEM_PROMPT) == "Report."
    bodies = script.bodies
    assert len(bodies) == 4
    system = [{"type": "text", "text": SYSTEM_PROMPT, "cache_control": EPHEMERAL}]
    assert all(body["system"] == system for body in bodies)
    assert len({json.dumps(body["system"]).encode() for body in bodies}) == 1
    for body in bodies:
        assert _markers(body) == [EPHEMERAL, EPHEMERAL]
        assert body["messages"][-1]["content"][-1]["cache_control"] == EPHEMERAL
        assert _markers(body["tools"]) == [] and _markers(body["messages"][:-1]) == []
    for earlier, later in zip(bodies, bodies[1:]):
        before = _strip(earlier["messages"])
        assert _strip(later["messages"])[: len(before)] == before


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_given_empty_tool_results_when_sent_then_no_marker_sits_on_an_empty_block(
    endpoint, tmp_path
):
    script = _Script(_turn("", "app.py", "empty.txt"), _turn("", "empty.txt"), _turn("Report."))
    _run(endpoint, script, _repo(tmp_path))
    second, third = script.bodies[1], script.bodies[2]
    assert second["messages"][-1]["content"] == [
        {
            "type": "tool_result",
            "tool_use_id": "read_1",
            "content": "1\tsource evidence\n",
            "cache_control": EPHEMERAL,
        },
        {"type": "tool_result", "tool_use_id": "read_2", "content": ""},
    ]
    assert third["messages"][-1]["content"] == [
        {"type": "tool_result", "tool_use_id": "read_1", "content": ""}
    ]
    assert _markers(third) == [EPHEMERAL] and third["system"][0]["cache_control"] == EPHEMERAL


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_given_an_empty_system_prompt_when_requests_are_sent_then_it_stays_an_empty_string(
    endpoint,
):
    script = _Script(_turn("Report."))
    _run(endpoint, script, system="")
    body = script.bodies[0]
    assert body["system"] == "" and _markers(body) == [EPHEMERAL]


def test_given_bedrock_rejects_the_first_cached_request_when_run_then_one_uncached_retry_carries_the_run(
    tmp_path, monkeypatch
):
    executed = []
    real_execute = claude_api._execute_tool
    monkeypatch.setattr(
        claude_api,
        "_execute_tool",
        lambda root, name, args: executed.append(name) or real_execute(root, name, args),
    )
    script = _Script(_http_error(400), _turn("Look.", "app.py"), _turn("Report."))
    assert _run(BEDROCK_URL, script, _repo(tmp_path)) == "Report."
    assert len(script.requests) == 3 and executed == ["Read"]
    assert _markers(script.bodies[0]) == [EPHEMERAL, EPHEMERAL]
    uncached = {
        "model": "synthetic-model",
        "system": "synthetic system prompt",
        "messages": [{"role": "user", "content": [{"type": "text", "text": "synthetic request"}]}],
        "tools": _native_tools(),
        "max_tokens": 64000,
        "stream": True,
    }
    assert script.requests[1].data == json.dumps(uncached).encode("utf-8")
    assert all(b"cache_control" not in request.data for request in script.requests[1:])
    assert all(request.full_url == BEDROCK_URL for request in script.requests)
    headers = [dict(request.header_items()) for request in script.requests]
    assert headers[0] == headers[1] == headers[2]


def test_given_bedrock_answers_422_to_the_first_cached_request_when_run_then_one_uncached_retry_carries_the_run():
    script = _Script(_http_error(422), _turn("Report."))
    assert _run(BEDROCK_URL, script) == "Report."
    assert len(script.requests) == 2
    assert _markers(script.bodies[0]) == [EPHEMERAL, EPHEMERAL]
    assert b"cache_control" not in script.requests[1].data
    assert script.bodies[1]["system"] == "synthetic system prompt"


def test_given_the_bedrock_endpoint_when_the_first_request_answers_422_twice_then_one_retry_fails():
    script = _Script(_http_error(422), _http_error(422), _turn("Report."))
    with pytest.raises(claude_api.MessagesError) as error:
        _run(BEDROCK_URL, script)
    assert str(error.value) == HTTP_422_MESSAGE and "private-upstream-body" not in str(error.value)
    assert len(script.requests) == 2
    assert b"cache_control" not in script.requests[1].data


def test_given_the_direct_anthropic_url_when_the_first_request_answers_422_then_one_request_fails():
    script = _Script(_http_error(422), _turn("Report."))
    with pytest.raises(claude_api.MessagesError) as error:
        _run(claude_api.ANTHROPIC_MESSAGES_URL, script)
    assert str(error.value) == HTTP_422_MESSAGE
    assert len(script.requests) == 1


@pytest.mark.parametrize("status", [401, 403, 404, 413, 429, 500])
def test_given_bedrock_answers_another_status_when_the_first_request_fails_then_nothing_is_retried(
    status,
):
    script = _Script(_http_error(status), _turn("Report."))
    with pytest.raises(claude_api.MessagesError) as error:
        _run(BEDROCK_URL, script)
    assert str(error.value) == (
        f"Model request failed (HTTP {status}). "
        "Check the API key, model access, and provider region."
    )
    assert len(script.requests) == 1 and "private-upstream-body" not in str(error.value)


def test_given_a_bedrock_run_fell_back_when_the_next_run_starts_then_it_is_cached_again():
    first = _Script(_http_error(400), _turn("Report."))
    second = _Script(_turn("Report."))
    assert _run(BEDROCK_URL, first) == _run(BEDROCK_URL, second) == "Report."
    assert _markers(second.bodies[0]) == [EPHEMERAL, EPHEMERAL]


def test_given_a_bedrock_retry_that_fails_on_the_network_when_run_then_the_network_message_is_shown():
    script = _Script(_http_error(400), OSError("synthetic-key private-upstream-body"))
    with pytest.raises(claude_api.MessagesError) as error:
        _run(BEDROCK_URL, script)
    assert str(error.value) == (
        "Model request failed. Check network connectivity and provider configuration."
    )
    assert len(script.requests) == 2


def _chain(error):
    """Every exception linked to error by __cause__ or __context__, error first."""
    found = []
    while error is not None and error not in found:
        found.append(error)
        error = error.__cause__ or error.__context__
    return found


@pytest.mark.parametrize(
    "second",
    [
        pytest.param(_http_error(422), id="http-422"),
        pytest.param(OSError("synthetic network failure"), id="network"),
    ],
)
def test_given_a_bedrock_retry_that_fails_when_run_then_the_first_rejection_is_not_in_its_exception_chain(
    second,
):
    # The first rejection is the only HTTP 400 in the run, so its status marks it wherever it hides.
    script = _Script(_http_error(400), second)
    with pytest.raises(claude_api.MessagesError) as error:
        _run(BEDROCK_URL, script)
    assert len(script.requests) == 2
    # _chain follows __cause__ and __context__ even where "from None" keeps them out of a traceback.
    statuses = [
        getattr(item, "status", getattr(item, "code", None)) for item in _chain(error.value)
    ]
    assert 400 not in statuses


def _tool_turn(*calls):
    """One streamed assistant turn that calls each (name, input) given, with ids call_1..."""
    events = [{"type": "message_start", "message": {"type": "message", "content": []}}]
    for index, (name, arguments) in enumerate(calls):
        block = {"type": "tool_use", "id": f"call_{index + 1}", "name": name, "input": arguments}
        events.append({"type": "content_block_start", "index": index, "content_block": block})
        events.append({"type": "content_block_stop", "index": index})
    return _sse(
        *events,
        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}},
        {"type": "message_stop"},
    )


@pytest.fixture
def silent_subprocess(monkeypatch):
    """agent_tools.subprocess.run answers like a command that printed nothing; the program names
    are kept. On Windows the tools pass one command line with every argument in double quotes."""
    commands = []

    def run(command, **kwargs):
        program = command.split(" ", 1)[0].strip('"') if isinstance(command, str) else command[0]
        commands.append(program)
        return subprocess.CompletedProcess(command, 1 if program == "grep" else 0, "", "")

    monkeypatch.setattr(agent_tools.subprocess, "run", run)
    return commands


def test_given_a_silent_command_and_a_search_without_matches_when_run_then_the_tool_results_are_empty(
    tmp_path, silent_subprocess
):
    repo = _repo(tmp_path)
    assert claude_api._execute_tool(str(repo), "Bash", {"command": "ls"}) == ""
    assert claude_api._execute_tool(str(repo), "Grep", {"pattern": "absent", "path": "."}) == ""
    assert silent_subprocess == ["ls", "grep"]


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_given_empty_bash_and_grep_results_when_sent_then_neither_carries_a_cache_marker(
    endpoint, tmp_path, silent_subprocess
):
    script = _Script(
        _tool_turn(("Bash", {"command": "ls"}), ("Grep", {"pattern": "absent"})), _turn("Report.")
    )
    assert _run(endpoint, script, _repo(tmp_path)) == "Report."
    second = script.bodies[1]
    assert second["messages"][-1]["content"] == [
        {"type": "tool_result", "tool_use_id": "call_1", "content": ""},
        {"type": "tool_result", "tool_use_id": "call_2", "content": ""},
    ]
    assert _markers(second) == [EPHEMERAL] and second["system"][0]["cache_control"] == EPHEMERAL

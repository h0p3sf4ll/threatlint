"""Feature: the Claude Messages reader bounds one streamed answer by time and by size.

The clock is a fake that the synthetic stream moves forward, so nothing waits in real time, and
every transport is a fake opener: nothing reaches a network or a model.
"""

from __future__ import annotations

import json
import types

import pytest

from threatlint import claude_api

LIMIT_MESSAGE = "Model stream exceeded the response limit."


def _sse(*events):
    return "".join(
        "event: " + event["type"] + "\ndata: " + json.dumps(event) + "\n\n" for event in events
    ).encode()


def _report_events(text="Report."):
    return [
        {"type": "message_start", "message": {"type": "message", "role": "assistant"}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
        {"type": "message_stop"},
    ]


class _Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now


class _SlowStream:
    """A stream whose last chunk arrives `elapsed` seconds after the first one, on the fake clock."""

    def __init__(self, clock, elapsed):
        self.clock = clock
        self.elapsed = elapsed
        self.chunks = [_sse(event) for event in _report_events()]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def __iter__(self):
        for index, chunk in enumerate(self.chunks):
            if index == len(self.chunks) - 1:
                self.clock.now = float(self.elapsed)
            yield chunk


def _run(monkeypatch, elapsed):
    """Run one turn whose stream is still arriving after `elapsed` seconds; return the result and
    the socket timeout the opener was given."""
    clock = _Clock()
    monkeypatch.setattr(claude_api, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    timeouts = []

    def opener(request, timeout):
        timeouts.append(timeout)
        return _SlowStream(clock, elapsed)

    try:
        result = claude_api.run_agent(
            claude_api.ANTHROPIC_MESSAGES_URL,
            "model",
            "s",
            "u",
            ".",
            "key",
            opener=opener,
            progress=lambda text: None,
        )
    except claude_api.MessagesError as error:
        result = f"ERROR: {error}"
    return result, timeouts


def test_given_a_stream_still_arriving_after_599_seconds_when_read_then_the_report_is_kept(
    monkeypatch,
):
    assert _run(monkeypatch, 599) == ("Report.", [600])


def test_given_a_stream_still_arriving_after_601_seconds_when_read_then_the_report_is_kept(
    monkeypatch,
):
    assert _run(monkeypatch, 601) == ("Report.", [600])


def test_given_a_stream_still_arriving_after_3599_seconds_when_read_then_the_report_is_kept(
    monkeypatch,
):
    assert _run(monkeypatch, 3599) == ("Report.", [600])


def test_given_a_stream_still_arriving_after_3601_seconds_when_read_then_it_is_refused(
    monkeypatch,
):
    assert _run(monkeypatch, 3601) == (f"ERROR: {LIMIT_MESSAGE}", [600])


def test_given_a_stream_larger_than_the_byte_cap_when_read_then_it_is_refused_with_the_same_text(
    monkeypatch,
):
    monkeypatch.setattr(claude_api, "_MAX_STREAM_BYTES", 20)
    assert _run(monkeypatch, 0) == (f"ERROR: {LIMIT_MESSAGE}", [600])


MIB = 1024 * 1024


def _ignored_lines(total):
    """SSE comment lines, which the reader skips, adding up to `total` bytes in 1 MiB pieces."""
    pieces = []
    while total:
        size = min(MIB, total)
        pieces.append(b":" + b"x" * (size - 2) + b"\n")
        total -= size
    return pieces


def test_given_exactly_32_mib_of_stream_when_read_then_nothing_is_refused():
    assert list(claude_api._events(_ignored_lines(32 * MIB))) == []


def test_given_one_byte_more_than_32_mib_when_read_then_it_is_refused_with_the_limit_text():
    with pytest.raises(claude_api.MessagesError) as refused:
        list(claude_api._events([*_ignored_lines(32 * MIB), b"\n"]))
    assert str(refused.value) == LIMIT_MESSAGE

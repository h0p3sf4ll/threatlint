"""A synthetic server-sent-events body for the streamed model answers the fakes return."""

import json


def sse(*events):
    """The bytes of a stream that carries each event as an `event:` line and a JSON `data:` line."""
    return "".join(
        "event: " + event["type"] + "\ndata: " + json.dumps(event) + "\n\n" for event in events
    ).encode()

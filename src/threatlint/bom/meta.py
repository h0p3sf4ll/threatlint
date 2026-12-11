"""What both document formats say about the collection itself: the subject, the time and the tool."""

from __future__ import annotations

import datetime
import os
import re
from dataclasses import dataclass

from threatlint import __version__

TOOL_NAME = "threatlint"
TOOL_VERSION = __version__


@dataclass(frozen=True)
class Subject:
    """The checkout a BOM describes."""

    name: str
    branch: str | None = None
    commit: str | None = None

    @property
    def version(self) -> str | None:
        return self.commit[:12] if self.commit else None


def created_at() -> datetime.datetime:
    """Now in UTC, or SOURCE_DATE_EPOCH when it is set, so a build can reproduce its documents."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if re.fullmatch(r"\d{1,12}", epoch):
        return datetime.datetime.fromtimestamp(int(epoch), tz=datetime.UTC)
    return datetime.datetime.now(datetime.UTC).replace(microsecond=0)


def iso(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

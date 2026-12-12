"""Feature: Read does not wait on a FIFO in the folder.

_tool_read opened whatever the path names, and opening a FIFO for reading waits until a program
opens it for writing: a FIFO in the reviewed folder kept the Read tool waiting for ever, as Read has
no time limit (Bash and Grep end their programs after _TOOL_TIMEOUT_S). Read now opens a file
without waiting where the system can (os.O_NONBLOCK, on Linux and macOS): a FIFO that no program
writes to reads as empty, and a regular file reads as before. The Workbench checks isFile() first.
"""

import os
import threading

import pytest

from threatlint import agent_tools


@pytest.fixture
def root(tmp_path):
    folder = tmp_path.resolve() / "repo"
    (folder / "src").mkdir(parents=True)
    (folder / "src" / "a.txt").write_text("alpha\nbeta\n", encoding="ascii")
    return folder


def test_given_a_file_in_the_folder_when_read_then_it_is_opened_without_waiting_where_the_system_can_and_reads_as_before(
    root, monkeypatch
):
    # Windows has no O_NONBLOCK: there a bit of the test's own stands for it, taken off before the
    # real call, so the row reads the call Linux and macOS make.
    flag = getattr(os, "O_NONBLOCK", None)
    stand_in = flag is None
    if stand_in:
        flag = 1 << 29
        monkeypatch.setattr(os, "O_NONBLOCK", flag, raising=False)
    opened: list[tuple[str, int]] = []
    real_open = os.open

    def recorded(path, flags, *args, **kwargs):
        opened.append((os.path.normcase(os.fspath(path)), flags))
        return real_open(path, flags & ~flag if stand_in else flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", recorded)
    assert agent_tools._tool_read(str(root), "src/a.txt") == "1\talpha\n2\tbeta\n"
    target = os.path.normcase(str(root / "src" / "a.txt"))
    assert [flags & flag for path, flags in opened if path == target] == [flag], opened


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Windows makes no FIFO in a folder")
def test_given_a_fifo_in_the_folder_that_no_program_writes_to_when_read_then_read_answers_at_once_with_nothing(
    root,
):
    fifo = root / "pipe"
    os.mkfifo(fifo)
    replies: list[str] = []
    reader = threading.Thread(
        target=lambda: replies.append(agent_tools._tool_read(str(root), "pipe")), daemon=True
    )
    reader.start()
    reader.join(timeout=10)
    waited = reader.is_alive()
    if waited:
        # Read waits for a writer: one is opened and closed, so that its open returns and the
        # thread ends.
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        reader.join(timeout=10)
    assert not waited
    assert replies == [""]

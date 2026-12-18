"""Feature: threatlint.kernel.secret_store writes owner-only JSON and finds an optional keyring.

Specification for the two pieces every credential store shares: write_private_json, which writes an
exclusive 0600 temporary file beside the target (chmodded on POSIX against the umask), fsyncs it and
moves it into place, so an interrupted write leaves the old file whole, writing text with the
platform's newline; and optional_keyring, which honours the store's own kill
switch and treats any keyring failure as "no keyring". Fake os views and fake keyrings only.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from helpers.fake_os import OsView, assert_private_replace

from threatlint.kernel import secret_store

SRC = Path(__file__).resolve().parents[1] / "src"


@pytest.mark.parametrize(("name", "chmods"), [("posix", 1), ("nt", 0)])
def test_given_an_os_when_json_is_written_then_an_owner_only_temporary_file_replaces_it(
    monkeypatch, tmp_path, name, chmods
):
    view = OsView(name)
    monkeypatch.setattr(secret_store, "os", view)
    path = tmp_path / "store.json"
    secret_store.write_private_json(path, {"a": 1})
    assert_private_replace(view, path, chmods)
    assert path.read_bytes() == b'{"a": 1}'


def test_given_missing_parents_when_json_is_written_then_they_are_created(tmp_path):
    path = tmp_path / "a" / "b" / "store.json"
    secret_store.write_private_json(path, {})
    assert path.read_bytes() == b"{}"


def test_given_a_payload_when_written_compactly_then_the_bytes_equal_json_dump_in_key_order(
    tmp_path,
):
    payload = {"z": "last-first", "a": ["x", {"k": None}], "m": "ü"}
    path = tmp_path / "store.json"
    secret_store.write_private_json(path, payload)
    assert path.read_bytes() == json.dumps(payload).encode("utf-8")
    assert payload == {"z": "last-first", "a": ["x", {"k": None}], "m": "ü"}


def test_given_an_indent_when_written_then_lines_end_with_the_platform_newline_and_no_final_one(
    tmp_path,
):
    path = tmp_path / "store.json"
    secret_store.write_private_json(path, {"a": 1, "b": 2}, indent=2)
    expected = '{\n  "a": 1,\n  "b": 2\n}'.replace("\n", os.linesep)
    assert path.read_bytes() == expected.encode("utf-8")


def test_given_a_longer_existing_file_when_written_then_it_is_replaced_whole(tmp_path):
    path = tmp_path / "store.json"
    path.write_bytes(b'{"old": "' + b"x" * 200 + b'"}')
    secret_store.write_private_json(path, {"new": 1})
    assert path.read_bytes() == b'{"new": 1}'


def test_given_a_write_that_fails_midway_when_json_is_written_then_the_old_file_is_whole(tmp_path):
    """A writer stopped mid-write (here json.dump raising after part of the text) leaves the old file and
    no temporary file."""
    path = tmp_path / "store.json"
    path.write_bytes(b'{"pats": "kept"}')
    with pytest.raises(TypeError):
        secret_store.write_private_json(path, {"a": "written first", "b": object()})
    assert path.read_bytes() == b'{"pats": "kept"}'
    assert [item.name for item in tmp_path.iterdir()] == ["store.json"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes do not exist on Windows")
def test_given_a_world_readable_file_when_written_then_it_becomes_owner_only(tmp_path):
    path = tmp_path / "store.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o644)
    secret_store.write_private_json(path, {})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


class FakeKeyring:
    def __init__(self, error: Exception | None = None):
        self.error = error
        self.probes = 0

    def get_keyring(self):
        self.probes += 1
        if self.error:
            raise self.error
        return self


SWITCH = "THREATLINT_SYNTHETIC_KILL_SWITCH"


def test_given_the_kill_switch_is_one_when_asked_then_no_keyring_and_no_probe(monkeypatch):
    keyring = FakeKeyring()
    monkeypatch.setitem(sys.modules, "keyring", keyring)
    monkeypatch.setenv(SWITCH, "1")
    assert secret_store.optional_keyring(SWITCH) is None
    assert keyring.probes == 0


@pytest.mark.parametrize("value", [None, "", "0", "true", "yes"])
def test_given_the_kill_switch_is_not_exactly_one_when_asked_then_a_working_keyring_is_returned(
    monkeypatch, value
):
    keyring = FakeKeyring()
    monkeypatch.setitem(sys.modules, "keyring", keyring)
    if value is None:
        monkeypatch.delenv(SWITCH, raising=False)
    else:
        monkeypatch.setenv(SWITCH, value)
    assert secret_store.optional_keyring(SWITCH) is keyring
    assert keyring.probes == 1


def test_given_the_switch_changes_between_calls_when_asked_then_each_call_reads_it(monkeypatch):
    keyring = FakeKeyring()
    monkeypatch.setitem(sys.modules, "keyring", keyring)
    monkeypatch.setenv(SWITCH, "1")
    assert secret_store.optional_keyring(SWITCH) is None
    monkeypatch.delenv(SWITCH)
    assert secret_store.optional_keyring(SWITCH) is keyring


def test_given_keyring_cannot_be_imported_when_asked_then_none(monkeypatch):
    monkeypatch.delenv(SWITCH, raising=False)
    monkeypatch.setitem(sys.modules, "keyring", None)
    assert secret_store.optional_keyring(SWITCH) is None


@pytest.mark.parametrize("error", [RuntimeError("no backend"), OSError("locked"), ValueError("x")])
def test_given_the_backend_probe_raises_when_asked_then_none(monkeypatch, error):
    monkeypatch.delenv(SWITCH, raising=False)
    monkeypatch.setitem(sys.modules, "keyring", FakeKeyring(error))
    assert secret_store.optional_keyring(SWITCH) is None


def test_given_a_fresh_interpreter_when_secret_store_is_imported_then_no_keyring_or_threatlint_module_loads(
    tmp_path,
):
    code = (
        "import sys, threatlint.kernel.secret_store\n"
        "print(sorted(m for m in sys.modules if m.startswith(('threatlint', 'keyring'))))\n"
    )
    env = {**os.environ, "PYTHONPATH": str(SRC), "THREATLINT_HOME": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert result.stdout.strip() == str(
        [
            "threatlint",
            "threatlint.kernel",
            "threatlint.kernel.program_search",
            "threatlint.kernel.python_path",
            "threatlint.kernel.secret_store",
        ]
    )

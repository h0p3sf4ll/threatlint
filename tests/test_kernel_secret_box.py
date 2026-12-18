"""Feature: threatlint.kernel.secret_box seals saved secrets exactly as the Workbench does.

Specification for the envelope, binding and key file shared with web/lib/secret-box.cjs: every vector
in tests/fixtures/secret-box-vectors.json opens and binds to the same bytes, every refused row fails
with the one fixed message, secrets.key is created once (exclusive, O_BINARY, 0600, hard-link
published) and never replaced while sealed data exists, records keep the sealed sibling field, and
cryptography loads only when a sealed value is read or a secret is written. Temporary directories and
fake os views only.
"""

from __future__ import annotations

import errno
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from helpers.fake_os import OsView

from threatlint.kernel import secret_box

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURE = json.loads((ROOT / "tests" / "fixtures" / "secret-box-vectors.json").read_text("utf-8"))
KEY = bytes.fromhex(FIXTURE["keyHex"])
FIRST = FIXTURE["vectors"][0]


@pytest.fixture
def keyed(tmp_path) -> Path:
    """A directory holding the fixture key as secrets.key."""
    (tmp_path / "secrets.key").write_bytes(KEY)
    return tmp_path


def _aad(row) -> bytes:
    return row["aad"].encode("utf-8")


def test_given_the_fixture_when_the_constants_and_derived_keys_are_read_then_they_equal_it():
    assert secret_box.PREFIX == FIXTURE["prefix"]
    assert list(secret_box.SEALED_FILES) == FIXTURE["sealedFiles"]
    messages = FIXTURE["messages"]
    assert (secret_box.UNDECRYPTABLE, secret_box.MISSING_KEY, secret_box.INVALID_KEY) == (
        messages["undecryptable"],
        messages["missingKey"],
        messages["invalidKey"],
    )
    assert secret_box._hkdf(KEY, FIXTURE["hkdfInfo"]).hex() == FIXTURE["encKeyHex"]
    assert secret_box._hkdf(KEY, FIXTURE["cursorInfo"]).hex() == FIXTURE["cursorKeyHex"]


@pytest.mark.parametrize("row", FIXTURE["vectors"], ids=lambda row: row["name"])
def test_given_a_vector_when_bound_opened_and_sealed_again_then_bytes_and_plaintext_match(
    keyed, row
):
    aad = secret_box.binding(row["store"], row["record"], row["field"], row["context"])
    assert aad == _aad(row)
    assert secret_box.open_sealed(keyed, row["envelope"], aad) == row["plaintext"]
    fresh = secret_box.seal(keyed, row["plaintext"], aad)
    assert fresh != row["envelope"]
    assert secret_box.open_sealed(keyed, fresh, aad) == row["plaintext"]


@pytest.mark.parametrize("row", FIXTURE["refused"], ids=lambda row: row["name"])
def test_given_a_refused_envelope_when_opened_then_the_fixed_message_holds_no_value_or_aad(
    keyed, row
):
    with pytest.raises(secret_box.SecretBoxError) as raised:
        secret_box.open_sealed(keyed, row["envelope"], _aad(row))
    assert str(raised.value) == secret_box.UNDECRYPTABLE
    assert FIRST["plaintext"] not in str(raised.value) and row["aad"] not in str(raised.value)


@pytest.mark.parametrize("row", FIXTURE["bindingRefused"], ids=lambda row: row["name"])
def test_given_a_part_that_is_not_well_formed_text_when_bound_then_binding_refuses_it(row):
    with pytest.raises(ValueError):
        secret_box.binding(row["store"], row["record"], row["field"], row["context"])


def test_given_a_context_value_of_none_when_bound_then_the_pair_is_left_out_and_empty_is_kept():
    assert secret_box.binding(
        "gitlab", "k", "token", [("provider", "gitlab"), ("username", None), ("group", "")]
    ) == secret_box.binding("gitlab", "k", "token", [("provider", "gitlab"), ("group", "")])


class KeyOs(OsView):
    """The os module with a chosen random source, recording opens and chmods."""

    def __init__(self, name, key):
        super().__init__(name)
        self.key = key

    def urandom(self, size):
        return self.key if size == secret_box.KEY_BYTES else os.urandom(size)


@pytest.mark.parametrize(("name", "chmods"), [("posix", 1), ("nt", 0)])
def test_given_an_empty_directory_when_a_key_is_created_then_it_is_exclusive_binary_owner_only_and_linked(
    monkeypatch, tmp_path, name, chmods
):
    # 0x0A and 0x0D survive only a binary write: text mode on Windows would rewrite them.
    key = bytes([0x0A, 0x0D] * 16)
    view = KeyOs(name, key)
    monkeypatch.setattr(secret_box, "os", view)
    directory = tmp_path / "home"
    assert secret_box.load_key(directory, create=True) == key
    assert sorted(path.name for path in directory.iterdir()) == ["secrets.key"]
    assert (directory / "secrets.key").read_bytes() == key
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    [(temporary, opened_flags, mode)] = view.opened
    assert temporary.name.startswith("secrets.key.") and temporary.name.endswith(".tmp")
    assert (opened_flags, mode) == (flags, 0o600)
    assert len(view.chmods) == chmods
    assert all(mode == stat.S_IRUSR | stat.S_IWUSR for _path, mode in view.chmods)


@pytest.mark.parametrize(
    ("name", "error"),
    [
        ("posix", "EPERM"),
        ("posix", "EEXIST"),
        # CPython maps ERROR_INVALID_FUNCTION (FAT, exFAT) and ERROR_NOT_SUPPORTED (link-less shares) to EINVAL.
        ("nt", "EINVAL"),
        ("nt", "EEXIST"),
    ],
)
def test_given_the_hard_link_fails_when_a_key_is_created_then_it_falls_back_or_reads_the_winner(
    monkeypatch, tmp_path, name, error
):
    winner = bytes([7]) * 32

    class NoLink(OsView):
        def link(self, source, target):
            if error == "EEXIST":
                Path(target).write_bytes(winner)
                raise FileExistsError(target)
            raise OSError(getattr(errno, error), "no hard links")

    monkeypatch.setattr(secret_box, "os", NoLink(name))
    key = secret_box.load_key(tmp_path, create=True)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["secrets.key"]
    assert len(key) == 32 and (key == winner) is (error == "EEXIST")


def test_given_a_posix_link_fault_that_is_not_a_missing_feature_when_a_key_is_created_then_it_is_raised(
    monkeypatch, tmp_path
):
    class BadLink(OsView):
        def link(self, source, target):
            raise OSError(errno.EINVAL, "invalid argument")

    monkeypatch.setattr(secret_box, "os", BadLink("posix"))
    with pytest.raises(OSError, match="invalid argument"):
        secret_box.load_key(tmp_path, create=True)
    assert list(tmp_path.iterdir()) == []


def test_given_an_existing_key_when_two_seals_run_then_it_is_reused(keyed):
    envelope = secret_box.seal(keyed, "v", b"a")
    assert secret_box.open_sealed(keyed, envelope, b"a") == "v"
    assert (keyed / "secrets.key").read_bytes() == KEY


@pytest.mark.parametrize("size", [16, 33])
def test_given_a_key_of_the_wrong_length_when_used_then_it_is_refused_and_kept(tmp_path, size):
    (tmp_path / "secrets.key").write_bytes(b"\x01" * size)
    with pytest.raises(secret_box.SecretBoxError, match=secret_box.INVALID_KEY):
        secret_box.seal(tmp_path, "v", b"a")
    assert (tmp_path / "secrets.key").read_bytes() == b"\x01" * size


def test_given_an_empty_key_file_when_read_then_it_is_read_once_more_after_a_pause(
    monkeypatch, tmp_path
):
    path = tmp_path / "secrets.key"
    path.write_bytes(b"")
    pauses = []
    monkeypatch.setattr(
        secret_box.time, "sleep", lambda s: (pauses.append(s), path.write_bytes(KEY))
    )
    assert secret_box.load_key(tmp_path, create=False) == KEY
    assert pauses == [0.05]


@pytest.mark.parametrize(
    ("file", "create"), [("ado.json", True), ("tracker-jira.json", True), (None, False)]
)
def test_given_no_key_when_sealing_with_sealed_data_or_opening_then_the_missing_key_message_and_no_key(
    tmp_path, file, create
):
    if file:
        (tmp_path / file).write_text(json.dumps({"encryptedPat": FIRST["envelope"]}), "utf-8")
    with pytest.raises(secret_box.SecretBoxError, match=r"secrets\.key\) is missing"):
        if create:
            secret_box.seal(tmp_path, "v", b"a")
        else:
            secret_box.open_sealed(tmp_path, FIRST["envelope"], _aad(FIRST))
    assert not (tmp_path / "secrets.key").exists()


def test_given_a_sealed_value_in_an_unlisted_file_when_sealing_then_a_key_is_created(tmp_path):
    (tmp_path / "notes.json").write_text(json.dumps({"x": FIRST["envelope"]}), "utf-8")
    secret_box.seal(tmp_path, "v", b"a")
    assert len((tmp_path / "secrets.key").read_bytes()) == 32


def test_given_threatlint_home_when_a_record_is_sealed_and_read_then_it_uses_that_directory(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    options = {"store": "semgrep", "context": [("deployment", "your-org")]}
    record = {"deployment": "your-org", "token": "tok", "storage": "file"}
    sealed = secret_box.seal_into(record, "token", "tok", **options)
    assert list(sealed) == ["deployment", "storage", "encryptedToken"]
    assert secret_box.is_sealed(sealed["encryptedToken"]) and "token" in record
    assert secret_box.read_secret(sealed, "token", **options) == "tok"
    assert secret_box.home() == tmp_path and (tmp_path / "secrets.key").is_file()
    assert secret_box.sealed_field("clientSecret") == "encryptedClientSecret"


@pytest.mark.parametrize(
    ("field", "record"),
    [("password", {"encryptedPassword": FIRST["envelope"]}), ("token", {"encryptedToken": 7})],
)
def test_given_an_envelope_in_another_field_or_not_a_str_when_read_then_the_fixed_message(
    keyed, field, record
):
    with pytest.raises(secret_box.SecretBoxError, match=secret_box.UNDECRYPTABLE):
        secret_box.read_secret(record, field, store="servicenow", directory=keyed)


@pytest.mark.parametrize(
    "secret", ["", "x" * 32769, "a\ud800", 7], ids=["empty", "oversized", "surrogate", "int"]
)
def test_given_an_empty_oversized_or_ill_formed_secret_when_sealed_then_it_is_refused(
    keyed, secret
):
    with pytest.raises(ValueError):
        secret_box.seal(keyed, secret, b"a")


def test_given_cryptography_is_missing_when_a_secret_is_sealed_then_the_reinstall_message(
    monkeypatch, keyed
):
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.kdf.hkdf", None)
    with pytest.raises(secret_box.SecretBoxError, match="Reinstall Threatlint"):
        secret_box.seal(keyed, "v", b"a")


def test_given_a_fresh_interpreter_when_threatlint_loads_and_plaintext_is_read_then_cryptography_does_not_load(
    tmp_path,
):
    code = (
        "import sys, threatlint\n"
        "from threatlint.kernel import secret_box\n"
        "assert secret_box.read_secret({'token': 'p'}, 'token', store='semgrep') == 'p'\n"
        "assert secret_box.read_secret({}, 'token', store='semgrep') == ''\n"
        "print(sorted(m for m in sys.modules if m.startswith('cryptography')))\n"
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
    assert result.stdout.strip() == "[]"
    assert not (tmp_path / "secrets.key").exists()

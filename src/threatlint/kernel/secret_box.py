"""Secrets at rest: the envelope, binding and key file the Workbench shares (web/lib/secret-box.cjs).

A sealed value is "tlsec1:" + standard padded base64 of iv[12] + tag[16] + ciphertext, AES-256-GCM
under HKDF-SHA256(secrets.key, salt b"", info "threatlint-secret-v1", 32 bytes). Its associated data
is the UTF-8 of the compact JSON array ["threatlint-secret-v1", store, record, field, [name, value]...]
(binding), so a value moved to another store, record or field, or one whose bound destination was
edited on disk, fails closed. A context pair is bound only when its value is not None; every part must
be a str without a lone surrogate. tests/fixtures/secret-box-vectors.json pins the bytes for both
runtimes.

Records keep a sealed value in the sibling field encrypted<Field> and drop the plaintext field on the
same write (seal_into). read_secret tries the sealed field, then a legacy plaintext str, then "", and
never writes. Every failure to open raises SecretBoxError with one fixed message that holds neither
the value nor the associated data.

secrets.key (32 raw bytes) lives in the directory whose files it guards: $THREATLINT_HOME or
~/.threatlint (home()). Readers never create it. seal creates it only when no SEALED_FILES file there
holds a sealed value, so a lost key is reported and never replaced: 32 random bytes go to an exclusive
"secrets.key.<random>.tmp" opened with O_BINARY (Windows would otherwise turn 0x0A into 0x0D 0x0A),
mode 0600, fsynced, then published with a hard link; a racing creator either wins or reads the
winner's key. A volume without hard links falls back to an exclusive create of secrets.key, and a
reader that finds it still empty waits 50 ms and reads it once more. On Windows that is any link
failure but an existing key: CPython reports FAT, exFAT and link-less shares as EINVAL
(ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED), which POSIX volumes use for other faults.

The one third-party package, cryptography, is imported only inside _aesgcm and _hkdf, so importing
this module, reading legacy plaintext and the keyring paths never load it; a missing package raises
SecretBoxError with a reinstall sentence.
"""

from __future__ import annotations

import base64
import binascii
import errno
import json
import os
import re
import stat
import time
from collections.abc import Sequence
from pathlib import Path

PREFIX = "tlsec1:"
KEY_FILE = "secrets.key"
KEY_BYTES = 32
SECRET_INFO = "threatlint-secret-v1"
CURSOR_INFO = "threatlint-cursor-v1"
MAX_SECRET = 32768
# The $THREATLINT_HOME files a sealed value may live in. Literal: secret-box.cjs and the fixture repeat it.
SEALED_FILES = (
    "servicenow.json",
    "semgrep.json",
    "defectdojo.json",
    "sonarqube.json",
    "ado.json",
    "gitlab.json",
    "bitbucket.json",
    "tracker-github.json",
    "tracker-jira.json",
    "tracker-azure-devops.json",
)
UNDECRYPTABLE = (
    "A saved secret could not be decrypted; it was left as saved. Sign in again to replace it."
)
MISSING_KEY = (
    "The Threatlint secrets key (secrets.key) is missing; saved secrets were preserved. "
    "Restore the key or sign in again."
)
INVALID_KEY = "The Threatlint secrets key is invalid; saved secrets were preserved."
NO_CRYPTOGRAPHY = (
    "Saved secrets need the 'cryptography' package. "
    "Reinstall Threatlint: python -m pip install --upgrade threatlint"
)
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
# The errors with which a POSIX volume says it cannot make a hard link (Windows: see the module docs).
_NO_LINK = {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS, errno.EXDEV}


class SecretBoxError(RuntimeError):
    """A saved secret could not be opened or sealed; the message is one of the fixed sentences."""


def home() -> Path:
    """$THREATLINT_HOME, else ~/.threatlint, read on every call."""
    return Path(os.environ.get("THREATLINT_HOME") or Path.home() / ".threatlint")


def sealed_field(name: str) -> str:
    """'token' -> 'encryptedToken'."""
    return f"encrypted{name[:1].upper()}{name[1:]}"


def is_sealed(value: object) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def _part(value: object) -> str:
    if isinstance(value, str):
        try:
            value.encode("utf-8")
            return value
        except UnicodeEncodeError:
            pass
    raise ValueError("Each part of a secret binding must be text without lone surrogates.")


def binding(store: str, record: str, field: str, context: Sequence[Sequence[object]] = ()) -> bytes:
    """The associated data; a context pair whose value is None is left out."""
    pairs = [[_part(name), _part(value)] for name, value in context if value is not None]
    parts = [SECRET_INFO, _part(store), _part(record), _part(field), *pairs]
    return json.dumps(parts, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _aesgcm(key: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415
    except ImportError as error:
        raise SecretBoxError(NO_CRYPTOGRAPHY) from error
    return AESGCM(key)


def _hkdf(key: bytes, info: str) -> bytes:
    try:
        from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: PLC0415
    except ImportError as error:
        raise SecretBoxError(NO_CRYPTOGRAPHY) from error
    return HKDF(
        algorithm=hashes.SHA256(), length=KEY_BYTES, salt=b"", info=info.encode("utf-8")
    ).derive(key)


def has_sealed_data(directory: Path) -> bool:
    """Whether any SEALED_FILES file in directory holds a sealed value (a substring scan)."""
    marker = f'"{PREFIX}'
    for name in SEALED_FILES:
        try:
            if marker in (directory / name).read_text(encoding="utf-8", errors="replace"):
                return True
        except OSError:
            continue
    return False


def _read_key(path: Path) -> bytes:
    key = path.read_bytes()
    if not key:
        # A creator on the no-hard-link path has made the file but not written it yet.
        time.sleep(0.05)
        key = path.read_bytes()
    if len(key) != KEY_BYTES:
        raise SecretBoxError(INVALID_KEY)
    return key


def _write_exclusive(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, stat.S_IRUSR | stat.S_IWUSR)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    if os.name != "nt":
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def _create_key(directory: Path, path: Path) -> None:
    temporary = directory / f"{KEY_FILE}.{os.urandom(16).hex()}.tmp"
    _write_exclusive(temporary, os.urandom(KEY_BYTES))
    try:
        os.link(temporary, path)
    except FileExistsError:
        pass
    except OSError as error:
        if os.name != "nt" and error.errno not in _NO_LINK:
            raise
        try:
            _write_exclusive(path, temporary.read_bytes())
        except FileExistsError:
            pass
    finally:
        temporary.unlink(missing_ok=True)


def load_key(directory: Path, *, create: bool) -> bytes:
    """The directory's raw key. Created only when create is set and no sealed data is there."""
    path = Path(directory) / KEY_FILE
    try:
        return _read_key(path)
    except FileNotFoundError:
        pass
    if not create or has_sealed_data(Path(directory)):
        raise SecretBoxError(MISSING_KEY)
    Path(directory).mkdir(mode=0o700, parents=True, exist_ok=True)
    _create_key(Path(directory), path)
    return _read_key(path)


def seal(directory: Path, plaintext: str, aad: bytes) -> str:
    """The envelope of plaintext; creates the directory's key when that is allowed."""
    if not isinstance(plaintext, str) or not 0 < len(plaintext) <= MAX_SECRET:
        raise ValueError(f"A secret to save must be text of 1 to {MAX_SECRET} characters.")
    try:
        data = plaintext.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(
            f"A secret to save must be text of 1 to {MAX_SECRET} characters."
        ) from None
    key = _hkdf(load_key(directory, create=True), SECRET_INFO)
    iv = os.urandom(12)
    sealed = _aesgcm(key).encrypt(iv, data, aad)
    return PREFIX + base64.b64encode(iv + sealed[-16:] + sealed[:-16]).decode("ascii")


def open_sealed(directory: Path, envelope: str, aad: bytes) -> str:
    """The plaintext of envelope; never creates a key."""
    if not is_sealed(envelope):
        raise SecretBoxError(UNDECRYPTABLE)
    encoded = envelope[len(PREFIX) :]
    if not _BASE64.fullmatch(encoded) or len(encoded) % 4:
        raise SecretBoxError(UNDECRYPTABLE)
    try:
        data = base64.b64decode(encoded, validate=True)
    except binascii.Error:
        raise SecretBoxError(UNDECRYPTABLE) from None
    if len(data) < 29:
        raise SecretBoxError(UNDECRYPTABLE)
    key = _hkdf(load_key(directory, create=False), SECRET_INFO)
    aead = _aesgcm(key)
    try:
        return aead.decrypt(data[:12], data[28:] + data[12:28], aad).decode("utf-8")
    except Exception:  # noqa: BLE001 - every failure is the one fixed sentence
        raise SecretBoxError(UNDECRYPTABLE) from None


def read_secret(
    record: dict,
    field: str,
    *,
    store: str,
    record_key: str = "",
    context: Sequence[Sequence[object]] = (),
    directory: Path | None = None,
) -> str:
    """The opened encrypted<Field> when present, else a legacy plaintext str, else ""."""
    sealed = record.get(sealed_field(field))
    if sealed is not None:
        if not isinstance(sealed, str):
            raise SecretBoxError(UNDECRYPTABLE)
        aad = binding(store, record_key, field, context)
        return open_sealed(directory or home(), sealed, aad)
    plain = record.get(field)
    return plain if isinstance(plain, str) else ""


def seal_into(
    record: dict,
    field: str,
    secret: str,
    *,
    store: str,
    record_key: str = "",
    context: Sequence[Sequence[object]] = (),
    directory: Path | None = None,
) -> dict:
    """A copy of record with encrypted<Field> set to the sealed secret and field removed."""
    aad = binding(store, record_key, field, context)
    envelope = seal(directory or home(), secret, aad)
    copy = {name: value for name, value in record.items() if name != field}
    copy[sealed_field(field)] = envelope
    return copy

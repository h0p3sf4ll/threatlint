"""Who owns a file system entry, read without following a link and without starting a program.

owner_only_folder checks the git builder's base after its making. On Linux and macOS the owner is
lstat's st_uid, compared with the effective user id, and neither group nor other may have any
right. On Windows it is the owner SID of the entry itself (opened with FILE_FLAG_OPEN_REPARSE_POINT,
so a junction or a symbolic link is read as the link), compared with the process token's user SID
and its default owner SID (the Administrators group for an elevated process, which owns what that
process creates), and the access list must be exactly the three entries Python's mkdtemp gives a
folder since 3.12.4 (protected, full control for SYSTEM, Administrators and OWNER RIGHTS, inherited
by children), read back as SDDL instead of trusting icacls's exit code. Every error answers False:
an entry that cannot be read is nobody's. The Workbench reads the same access list with icacls
/save (web/lib/git-shadow.cjs). open_file_folder names the folder that holds an open file, read
from its handle on Windows, so the builder can prove its held file lies in its base.

private_dacl judges whether a folder's access list lets nobody but the user, SYSTEM and
Administrators write it (the parent of the base on Windows must be private); access_list reads a
folder's list as SDDL without following a link, and user_sid the process token's user SID.
"""

from __future__ import annotations

import os
import re
import stat

_WINDOWS = os.name == "nt"
# The entries of the owner-only access list, as SDDL, in sorted order; the Workbench's
# OWNER_ONLY_ACES is the same.
OWNER_ONLY_ACES = ("(A;OICI;FA;;;BA)", "(A;OICI;FA;;;OW)", "(A;OICI;FA;;;SY)")
_DACL = re.compile(r"D:([A-Z]*)((?:\([^()]*\))+)")
_ACE = re.compile(r"\([^()]*\)")


def owner_only_dacl(sddl: str) -> bool:
    """Whether an access list written as SDDL (D:P(...)...) is protected (no inherited entry) and
    holds exactly the owner-only entries, in any order."""
    match = _DACL.fullmatch(sddl.strip())
    if match is None or "P" not in match.group(1):
        return False
    return tuple(sorted(_ACE.findall(match.group(2)))) == OWNER_ONLY_ACES


# The access list of a folder written as SDDL by icacls /save or by
# ConvertSecurityDescriptorToStringSecurityDescriptorW: D:, its flags, its entries, and perhaps a
# system list (S:...) after them. The Workbench's PRIVATE_DACL is the same.
_PRIVATE_DACL = re.compile(
    r"D:((?:P|AI|AR|NO_ACCESS_CONTROL)*)((?:\([^()]*\))*)(?:S:.*)?", re.DOTALL
)
# The rights a folder's access list may give nobody but the user, SYSTEM and Administrators: add
# a file (0x2) or a folder (0x4), write extended attributes (0x10), delete an entry (0x40), write
# attributes (0x100, which also turns an empty folder into a junction), delete (0x10000), change
# the list (0x40000) or the owner (0x80000), and the generic all (0x10000000) and write
# (0x40000000) rights.
WRITE_RIGHTS = (
    0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
)
# Each right SDDL writes as two letters (the directory-service letters name the same bits of a
# file's mask: DC 0x2 is add-file, LC 0x4 add-folder, DT 0x40 delete-child, CR 0x100
# write-attributes).
SDDL_RIGHTS = {
    "GA": 0x10000000,
    "GR": 0x80000000,
    "GW": 0x40000000,
    "GX": 0x20000000,
    "RC": 0x20000,
    "SD": 0x10000,
    "WD": 0x40000,
    "WO": 0x80000,
    "CC": 0x1,
    "DC": 0x2,
    "LC": 0x4,
    "SW": 0x8,
    "RP": 0x10,
    "WP": 0x20,
    "DT": 0x40,
    "LO": 0x80,
    "CR": 0x100,
    "FA": 0x1F01FF,
    "FR": 0x120089,
    "FW": 0x120116,
    "FX": 0x1200A0,
    "KA": 0xF003F,
    "KR": 0x20019,
    "KW": 0x20006,
    "KX": 0x20019,
}
# SYSTEM, Administrators, OWNER RIGHTS and CREATOR OWNER, by their SDDL names and as numbers.
ALLOWED_SIDS = frozenset(("SY", "BA", "OW", "CO", "S-1-5-18", "S-1-5-32-544", "S-1-3-4", "S-1-3-0"))
_ALLOW_TYPES = ("A", "OA", "XA", "ZA")
_DENY_TYPES = ("D", "OD", "XD")


def _sddl_mask(rights: str) -> int | None:
    """The access mask an SDDL entry's rights field names, None when it cannot be read."""
    if re.fullmatch(r"0[xX][0-9A-Fa-f]{1,8}", rights):
        return int(rights, 16)
    if not rights or len(rights) % 2:
        return None
    mask = 0
    for start in range(0, len(rights), 2):
        bits = SDDL_RIGHTS.get(rights[start : start + 2])
        if bits is None:
            return None
        mask |= bits
    return mask


def private_dacl(sddl: str, user: str) -> bool:
    """Whether a folder's access list, written as SDDL, gives a right of WRITE_RIGHTS to nobody
    but user (the process's own SID), SYSTEM, Administrators, OWNER RIGHTS and CREATOR OWNER
    (and LA, the built-in Administrator account, when that account is the user). Every allow
    entry counts, the ones only children inherit too; deny entries are ignored. A list that
    cannot be read, no list at all (everyone may do everything), an entry of another type or a
    right that cannot be read is not private. The owner is not read: the list alone decides."""
    match = _PRIVATE_DACL.fullmatch(sddl.strip())
    if match is None or "NO_ACCESS_CONTROL" in match.group(1) or not user:
        return False
    allowed = {*ALLOWED_SIDS, user.upper()}
    if user.endswith("-500"):
        allowed.add("LA")
    for entry in _ACE.findall(match.group(2)):
        fields = entry[1:-1].split(";")
        if len(fields) not in (6, 7):
            return False
        kind, _flags, rights, _object, _inherited, sid = fields[:6]
        if kind in _DENY_TYPES:
            continue
        if kind not in _ALLOW_TYPES:
            return False
        if sid.upper() in allowed:
            continue
        mask = _sddl_mask(rights)
        if mask is None or mask & WRITE_RIGHTS:
            return False
    return True


def owner_only_folder(path: str) -> bool:
    """Whether the folder at path (a link is not followed) is the current user's own and no other
    principal may use it: on Windows its owner is one of the process's SIDs and its access list is
    exactly the owner-only one; on Linux and macOS its owner is the effective user and neither group
    nor other has any right."""
    if not _WINDOWS:
        try:
            info = os.lstat(path)
        except OSError:
            return False
        return (
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) & 0o077 == 0
        )
    try:
        owner, dacl = _windows_security(path, with_dacl=True)
    except OSError:
        return False
    return owner is not None and owner in _windows_process_sids() and owner_only_dacl(dacl or "")


def _windows_api():
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.LPVOID),
    ]
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    return ctypes, wintypes, kernel32, advapi32


_READ_CONTROL = 0x00020000
_SHARE_ALL = 0x7
_OPEN_EXISTING = 3
_BACKUP_SEMANTICS = 0x02000000
_OPEN_REPARSE_POINT = 0x00200000
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x1
_DACL_SECURITY_INFORMATION = 0x4
_SDDL_REVISION_1 = 1
_TOKEN_QUERY = 0x8
_TOKEN_USER = 1
_TOKEN_OWNER = 4


def _sid_text(api, sid) -> str | None:
    ctypes, wintypes, kernel32, advapi32 = api
    text = wintypes.LPWSTR()
    if not sid or not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        return None
    try:
        return text.value
    finally:
        kernel32.LocalFree(ctypes.cast(text, wintypes.HLOCAL))


def _windows_security(path: str, *, with_dacl: bool) -> tuple[str | None, str | None]:
    """The owner SID of the entry at path as text and, with with_dacl, its access list as SDDL
    (D:...), read from one handle that does not follow a link."""
    api = _windows_api()
    ctypes, wintypes, kernel32, advapi32 = api
    handle = kernel32.CreateFileW(
        path,
        _READ_CONTROL,
        _SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _BACKUP_SEMANTICS | _OPEN_REPARSE_POINT,
        None,
    )
    if handle in (None, wintypes.HANDLE(-1).value):
        raise OSError(ctypes.get_last_error(), "cannot open", path)
    try:
        owner, descriptor = wintypes.LPVOID(), wintypes.LPVOID()
        wanted = _OWNER_SECURITY_INFORMATION | (_DACL_SECURITY_INFORMATION if with_dacl else 0)
        failed = advapi32.GetSecurityInfo(
            handle,
            _SE_FILE_OBJECT,
            wanted,
            ctypes.byref(owner),
            None,
            None,
            None,
            ctypes.byref(descriptor),
        )
        if failed:
            raise OSError(failed, "cannot read the owner", path)
        try:
            dacl = None
            if with_dacl:
                text = wintypes.LPWSTR()
                if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor.value,
                    _SDDL_REVISION_1,
                    _DACL_SECURITY_INFORMATION,
                    ctypes.byref(text),
                    None,
                ):
                    raise OSError(ctypes.get_last_error(), "cannot write the access list", path)
                try:
                    dacl = text.value
                finally:
                    kernel32.LocalFree(ctypes.cast(text, wintypes.HLOCAL))
            return _sid_text(api, owner.value), dacl
        finally:
            kernel32.LocalFree(descriptor.value)
    finally:
        kernel32.CloseHandle(handle)


def open_file_folder(file) -> str | None:
    """On Windows the folder that holds the open file object file, read from its handle
    (GetFinalPathNameByHandleW: long names, every link resolved, without the \\\\?\\ prefix, as
    os.path.realpath writes a folder), so a link or a folder swapped in after the open cannot
    change the answer; None on Linux and macOS (no such call) or when it cannot be read. The git
    builder compares it with its base's real path: a file opened through a link put in the base's
    place for the open lies in the link's target."""
    if not _WINDOWS:
        return None
    import msvcrt

    ctypes, wintypes, kernel32, _advapi32 = _windows_api()
    final = kernel32.GetFinalPathNameByHandleW
    final.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    final.restype = wintypes.DWORD
    try:
        handle = msvcrt.get_osfhandle(file.fileno())
    except (OSError, ValueError):
        return None
    size = 512
    while True:
        buffer = ctypes.create_unicode_buffer(size)
        length = final(handle, buffer, size, 0)
        if length == 0:
            return None
        if length < size:
            break
        size = length + 1
    path = buffer.value
    unc, local = "\\\\?\\UNC\\", "\\\\?\\"
    if path.startswith(unc):
        path = "\\\\" + path[len(unc) :]
    elif path.startswith(local):
        path = path[len(local) :]
    return os.path.dirname(path)


def access_list(path: str) -> str | None:
    """On Windows the access list of the entry at path as SDDL (D:...), read from a handle that
    does not follow a link (a junction or a symbolic link is read as the link); None on Linux and
    macOS or when it cannot be read."""
    if not _WINDOWS:
        return None
    try:
        return _windows_security(path, with_dacl=True)[1]
    except OSError:
        return None


def user_sid() -> str | None:
    """On Windows the process token's user SID as text (whether the process is elevated or not);
    None on Linux and macOS or when it cannot be read."""
    if not _WINDOWS:
        return None
    try:
        return _windows_token_sids((_TOKEN_USER,))[0] or None
    except (OSError, IndexError):
        return None


def _windows_process_sids() -> frozenset[str]:
    """The process token's user SID and default owner SID, as text."""
    return frozenset(sid for sid in _windows_token_sids((_TOKEN_USER, _TOKEN_OWNER)) if sid)


def _windows_token_sids(kinds: tuple[int, ...]) -> list[str | None]:
    """The SIDs of the process token's TOKEN_USER or TOKEN_OWNER information, in the order of
    kinds, as text (None where one cannot be written)."""
    api = _windows_api()
    ctypes, wintypes, kernel32, advapi32 = api
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
    ):
        raise OSError(ctypes.get_last_error(), "cannot open the process token")
    try:
        found = []
        for kind in kinds:
            needed = wintypes.DWORD()
            advapi32.GetTokenInformation(token, kind, None, 0, ctypes.byref(needed))
            buffer = ctypes.create_string_buffer(max(needed.value, 1))
            if not advapi32.GetTokenInformation(token, kind, buffer, needed, ctypes.byref(needed)):
                raise OSError(ctypes.get_last_error(), "cannot read the process token")
            # TOKEN_USER and TOKEN_OWNER both start with the SID pointer.
            sid = ctypes.cast(buffer, ctypes.POINTER(wintypes.LPVOID))[0]
            found.append(_sid_text(api, sid))
        return found
    finally:
        kernel32.CloseHandle(token)

"""Who owns a file system entry, read without following a link and without starting a program.

The review tools trust a folder only when the current user owns it: the command line's review root
takes a folder above the working folder only when its .git entry is the user's own (git's
safe.directory rule, CVE-2022-24765: any account may create C:\\.git or /tmp/.git). On Linux and
macOS the owner is lstat's st_uid, compared with the effective user id. On Windows it is the owner
SID of the entry itself (opened with FILE_FLAG_OPEN_REPARSE_POINT, so a junction or a symbolic link
is read as the link), compared with the process token's user SID and its default owner SID (the
Administrators group for an elevated process, which owns what that process creates). Every error
answers False: an entry that cannot be read is nobody's.
"""

from __future__ import annotations

import os

_WINDOWS = os.name == "nt"


def owned_by_current_user(path: str) -> bool:
    """Whether the entry at path itself (a link is not followed) is owned by the current user."""
    if not _WINDOWS:
        try:
            return os.lstat(path).st_uid == os.geteuid()
        except OSError:
            return False
    try:
        owner = _windows_owner_sid(path)
    except OSError:
        return False
    return owner is not None and owner in _windows_process_sids()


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


def _windows_owner_sid(path: str) -> str | None:
    """The owner SID of the entry at path, as text (S-1-5-...), a link read as the link."""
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
        failed = advapi32.GetSecurityInfo(
            handle,
            _SE_FILE_OBJECT,
            _OWNER_SECURITY_INFORMATION,
            ctypes.byref(owner),
            None,
            None,
            None,
            ctypes.byref(descriptor),
        )
        if failed:
            raise OSError(failed, "cannot read the owner", path)
        try:
            return _sid_text(api, owner.value)
        finally:
            kernel32.LocalFree(descriptor.value)
    finally:
        kernel32.CloseHandle(handle)


def _windows_process_sids() -> frozenset[str]:
    """The process token's user SID and default owner SID, as text."""
    api = _windows_api()
    ctypes, wintypes, kernel32, advapi32 = api
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
    ):
        raise OSError(ctypes.get_last_error(), "cannot open the process token")
    try:
        found = set()
        for kind in (_TOKEN_USER, _TOKEN_OWNER):
            needed = wintypes.DWORD()
            advapi32.GetTokenInformation(token, kind, None, 0, ctypes.byref(needed))
            buffer = ctypes.create_string_buffer(max(needed.value, 1))
            if not advapi32.GetTokenInformation(token, kind, buffer, needed, ctypes.byref(needed)):
                raise OSError(ctypes.get_last_error(), "cannot read the process token")
            # TOKEN_USER and TOKEN_OWNER both start with the SID pointer.
            sid = ctypes.cast(buffer, ctypes.POINTER(wintypes.LPVOID))[0]
            text = _sid_text(api, sid)
            if text:
                found.add(text)
        return frozenset(found)
    finally:
        kernel32.CloseHandle(token)

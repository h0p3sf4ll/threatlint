"""Feature: the owner of a file system entry, read without following a link or starting a program.

threatlint.kernel.file_owner.owned_by_current_user answers whether the current user owns an entry
itself: lstat's st_uid against the effective user id on Linux and macOS, the entry's owner SID
against the process token's user and default owner on Windows. An entry that cannot be read is
nobody's. Only entries the test makes in its own temporary folder are read.
"""

from __future__ import annotations

import os
import sys

import pytest

from threatlint.kernel import file_owner

WINDOWS = os.name == "nt"


def test_given_a_folder_and_a_file_the_test_made_when_their_owner_is_read_then_they_are_the_current_users(
    tmp_path,
):
    (tmp_path / ".git").mkdir()
    (tmp_path / "file.txt").write_text("x\n", encoding="ascii")
    assert file_owner.owned_by_current_user(str(tmp_path / ".git"))
    assert file_owner.owned_by_current_user(str(tmp_path / "file.txt"))


def test_given_a_path_that_names_nothing_when_its_owner_is_read_then_it_is_nobodys(tmp_path):
    assert not file_owner.owned_by_current_user(str(tmp_path / "nothing"))
    assert not file_owner.owned_by_current_user(str(tmp_path / "nothing" / ".git"))


@pytest.mark.skipif(WINDOWS, reason="the owner on Windows is a SID, not a user id")
def test_given_an_entry_whose_owner_id_is_not_the_effective_user_id_when_its_owner_is_read_then_it_is_not_the_current_users(
    tmp_path, monkeypatch
):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(os, "geteuid", lambda: os.lstat(tmp_path / ".git").st_uid + 1)
    assert not file_owner.owned_by_current_user(str(tmp_path / ".git"))


@pytest.mark.skipif(not WINDOWS, reason="a junction and owner SIDs are Windows's")
def test_given_a_junction_the_test_made_when_its_owner_is_read_then_the_junction_itself_is_read(
    tmp_path,
):
    import _winapi

    target = tmp_path / "target"
    target.mkdir()
    _winapi.CreateJunction(str(target), str(tmp_path / ".git"))
    assert file_owner.owned_by_current_user(str(tmp_path / ".git"))
    # The SID read is the entry's own owner, the same as the process token's user or owner.
    owner = file_owner._windows_owner_sid(str(tmp_path / ".git"))
    assert owner and owner.startswith("S-1-")
    assert owner in file_owner._windows_process_sids()


@pytest.mark.skipif(not WINDOWS, reason="owner SIDs are Windows's")
def test_given_an_owner_sid_other_than_the_process_sids_when_the_owner_is_compared_then_it_is_not_the_current_users(
    tmp_path, monkeypatch
):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(file_owner, "_windows_owner_sid", lambda path: "S-1-5-21-1-2-3-1001")
    assert not file_owner.owned_by_current_user(str(tmp_path / ".git"))


@pytest.mark.parametrize(
    ("sddl", "owner_only"),
    [
        ("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", True),
        ("D:PAI(A;OICI;FA;;;OW)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", True),
        # Not protected: the parent's entries flow in.
        ("D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", False),
        ("D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;OW)", False),
        # An entry another account left, a missing one, a weaker one, a deny entry.
        ("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)(A;OICI;0x1301bf;;;WD)", False),
        ("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", False),
        ("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;OW)", False),
        ("D:P(D;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", False),
        ("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", False),
        ("D:NO_ACCESS_CONTROL", False),
        ("", False),
    ],
)
def test_given_an_access_list_as_sddl_when_judged_then_only_the_protected_owner_only_list_passes(
    sddl, owner_only
):
    assert file_owner.owner_only_dacl(sddl) is owner_only


def test_given_a_folder_mkdtemp_made_and_a_plain_folder_open_to_others_when_judged_then_only_the_first_is_owner_only(
    tmp_path,
):
    import tempfile

    made = tempfile.mkdtemp(dir=tmp_path)
    plain = tmp_path / "plain"
    plain.mkdir()
    if not WINDOWS:
        plain.chmod(0o755)
    # Python's mkdtemp gives the owner-only list on Windows from 3.12.4 (CVE-2024-4030).
    if WINDOWS and sys.version_info < (3, 12, 4):
        pytest.skip("mkdtemp gives no owner-only list before Python 3.12.4")
    assert file_owner.owner_only_folder(made)
    assert not file_owner.owner_only_folder(str(plain))
    assert not file_owner.owner_only_folder(str(tmp_path / "nothing"))

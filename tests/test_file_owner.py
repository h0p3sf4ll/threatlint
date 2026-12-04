"""Feature: the owner of a file system entry, read without following a link or starting a program.

threatlint.kernel.file_owner.owned_by_current_user answers whether the current user owns an entry
itself: lstat's st_uid against the effective user id on Linux and macOS, the entry's owner SID
against the process token's user and default owner on Windows. An entry that cannot be read is
nobody's. Only entries the test makes in its own temporary folder are read.
"""

from __future__ import annotations

import os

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

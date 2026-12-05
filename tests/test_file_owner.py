"""Feature: the owner and access list of the git builder's base, read without following a link
or starting a program.

threatlint.kernel.file_owner.owner_only_folder answers whether a folder is the current user's
own and nobody else's: on Windows an owner SID among the process token's and a protected access
list of exactly SYSTEM, Administrators and OWNER RIGHTS (owner_only_dacl judges the SDDL); on
Linux and macOS the effective user's, with no right for group or other. private_dacl judges
whether an access list lets nobody but the user, SYSTEM and Administrators write a folder, by the
corpus tests/fixtures/private-parent-acl.json the Workbench suite reads too. Only entries the test
makes in its own temporary folder are read.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from threatlint.kernel import file_owner

WINDOWS = os.name == "nt"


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


@pytest.mark.skipif(not WINDOWS, reason="owner SIDs and access lists as SDDL are Windows's")
def test_given_an_owner_only_access_list_whose_owner_sid_is_not_the_processs_when_judged_then_the_folder_is_not_owner_only(
    tmp_path, monkeypatch
):
    (tmp_path / "base").mkdir()
    owner_only = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
    monkeypatch.setattr(
        file_owner,
        "_windows_security",
        lambda path, *, with_dacl: ("S-1-5-21-1-2-3-1001", owner_only),
    )
    assert "S-1-5-21-1-2-3-1001" not in file_owner._windows_process_sids()
    assert not file_owner.owner_only_folder(str(tmp_path / "base"))
    # The same list under one of the process's own SIDs passes: only the owner differs.
    own = sorted(file_owner._windows_process_sids())[0]
    monkeypatch.setattr(
        file_owner, "_windows_security", lambda path, *, with_dacl: (own, owner_only)
    )
    assert file_owner.owner_only_folder(str(tmp_path / "base"))


@pytest.mark.skipif(WINDOWS, reason="the owner on Windows is a SID, not a user id")
def test_given_a_0o700_folder_whose_owner_id_is_not_the_effective_user_id_when_judged_then_it_is_not_owner_only(
    tmp_path, monkeypatch
):
    import tempfile

    made = tempfile.mkdtemp(dir=tmp_path)
    os.chmod(made, 0o700)
    assert file_owner.owner_only_folder(made)
    monkeypatch.setattr(os, "geteuid", lambda: os.lstat(made).st_uid + 1)
    assert not file_owner.owner_only_folder(made)


@pytest.mark.skipif(not WINDOWS, reason="a junction and access lists as SDDL are Windows's")
def test_given_a_junction_to_an_owner_only_folder_when_judged_then_the_junction_itself_is_read(
    tmp_path,
):
    import _winapi
    import tempfile

    if sys.version_info < (3, 12, 4):
        pytest.skip("mkdtemp gives no owner-only list before Python 3.12.4")
    target = tempfile.mkdtemp(dir=tmp_path)
    link = tmp_path / "link"
    _winapi.CreateJunction(target, str(link))
    assert file_owner.owner_only_folder(target)
    # The junction's own access list is inherited from its parent, not the owner-only one, so
    # reading the link (FILE_FLAG_OPEN_REPARSE_POINT) and not its target answers False.
    owner, dacl = file_owner._windows_security(str(link), with_dacl=True)
    assert owner in file_owner._windows_process_sids()
    assert not file_owner.owner_only_dacl(dacl or "")
    assert not file_owner.owner_only_folder(str(link))


@pytest.mark.skipif(not WINDOWS, reason="a junction and the final path of a handle are Windows's")
def test_given_files_opened_in_a_plain_folder_and_through_a_junction_when_their_folder_is_read_from_the_handle_then_it_is_the_folder_that_holds_each(
    tmp_path,
):
    import _winapi

    plain = tmp_path / "plain"
    target = tmp_path / "target"
    plain.mkdir()
    target.mkdir()
    link = tmp_path / "link"
    _winapi.CreateJunction(str(target), str(link))
    with open(plain / "held", "xb") as direct, open(link / "held", "xb") as through:
        assert file_owner.open_file_folder(direct) == os.path.realpath(plain)
        # Opened through the junction, the file lies in the junction's target.
        assert file_owner.open_file_folder(through) == os.path.realpath(target)
        assert os.path.normcase(file_owner.open_file_folder(through)) != os.path.normcase(str(link))


@pytest.mark.skipif(WINDOWS, reason="Linux and macOS have no call that names a handle's folder")
def test_given_linux_or_macos_when_an_open_files_folder_is_asked_then_there_is_no_answer(tmp_path):
    with open(tmp_path / "held", "xb") as held:
        assert file_owner.open_file_folder(held) is None


PRIVATE_PARENT = json.loads(
    (Path(__file__).parent / "fixtures" / "private-parent-acl.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", PRIVATE_PARENT["cases"], ids=lambda case: case["id"])
def test_given_an_access_list_of_the_shared_corpus_when_judged_then_it_is_private_only_when_nobody_else_may_write_it(
    case,
):
    user = case.get("user", PRIVATE_PARENT["user"])
    assert file_owner.private_dacl(case["sddl"], user) is case["private"]


@pytest.mark.skipif(not WINDOWS, reason="access lists and token SIDs of Windows")
def test_given_a_folder_mkdtemp_made_and_a_junction_to_it_when_their_access_lists_are_read_then_each_is_its_own(
    tmp_path,
):
    import _winapi
    import tempfile

    if sys.version_info < (3, 12, 4):
        pytest.skip("mkdtemp gives no owner-only list before Python 3.12.4")
    target = tempfile.mkdtemp(dir=tmp_path)
    link = tmp_path / "link"
    _winapi.CreateJunction(target, str(link))
    assert file_owner.owner_only_dacl(file_owner.access_list(target) or "")
    assert not file_owner.owner_only_dacl(file_owner.access_list(str(link)) or "")
    assert file_owner.access_list(str(tmp_path / "nothing")) is None


@pytest.mark.skipif(not WINDOWS, reason="access lists and token SIDs of Windows")
def test_given_windows_when_the_user_sid_is_read_then_it_is_the_process_tokens_user():
    user = file_owner.user_sid()
    assert user is not None and user.startswith("S-1-")
    assert user in file_owner._windows_process_sids()


@pytest.mark.skipif(WINDOWS, reason="Linux and macOS have no access list or user SID to read")
def test_given_linux_or_macos_when_an_access_list_or_the_user_sid_is_asked_then_there_is_none(
    tmp_path,
):
    assert file_owner.access_list(str(tmp_path)) is None
    assert file_owner.user_sid() is None

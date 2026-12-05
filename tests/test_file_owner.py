"""Feature: the owner and access list of the git builder's base, read without following a link
or starting a program.

threatlint.kernel.file_owner.owner_only_folder answers whether a folder is the current user's
own and nobody else's: on Windows an owner SID among the process token's and a protected access
list of exactly SYSTEM, Administrators and OWNER RIGHTS (owner_only_dacl judges the SDDL); on
Linux and macOS the effective user's, with no right for group or other. Only entries the test
makes in its own temporary folder are read.
"""

from __future__ import annotations

import os
import sys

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

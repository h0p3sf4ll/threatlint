"""The PYTHONPATH a child process gets: no entry that names a working folder.

child_pythonpath here is a copy of threatlint.tls.child_pythonpath, which tool_env applies. Kernel
leaves import only the standard library (tests/test_architecture.py), so neither can import the
other, and the package cannot import tls at its first import without loading ssl. This module
imports only os. tests/test_inherited_pythonpath.py fails when the two functions differ in any way,
docstring included: change both together.
"""

import os


def child_pythonpath(value: str) -> str:
    """The PYTHONPATH of a child process, without the entries that name a working folder.

    Python makes every entry absolute against the child's working folder at start-up, so an empty
    entry (a leading, doubled or trailing separator) or a relative one names a folder there: for a
    batch child the folder it inherits, usually the reviewed repository, and for a tool started by
    tool_env (a scanner engine, which runs in the scanned repository) that repository. -P cannot
    leave it out. An empty entry and a relative entry that resolves to this process's own working
    folder are left out; any other relative entry, such as src in a checkout, is made absolute
    against this process's working folder at the time of the call, and an absolute entry is kept
    as it is, in order. That is the folder this process read the value against only while it has
    not changed folder since it started: the package applies the rule at its first import, so a
    host that uses it as a library imports threatlint before it changes folder.
    On Windows an entry is absolute only with a drive letter and a separator or as a share: a
    rooted entry without a drive, such as /py, names a folder on the drive of the reader's
    working folder (os.path.isabs before Python 3.13 calls it absolute), so it counts as relative.
    The working folder is read only when a relative entry is met; when it cannot be read (it was
    deleted after this process started), the relative entries are left out and the absolute ones
    kept, so a value of absolute entries never depends on it.
    An empty result is read by Python as unset.
    """
    here = None
    kept = []
    for entry in value.split(os.pathsep):
        if not entry:
            continue
        if not os.path.isabs(entry) or (os.name == "nt" and not os.path.splitdrive(entry)[0]):
            try:
                here = os.path.normcase(os.getcwd()) if here is None else here
                entry = os.path.abspath(entry)
            except OSError:
                continue
            if os.path.normcase(entry) == here:
                continue
        kept.append(entry)
    return os.pathsep.join(kept)

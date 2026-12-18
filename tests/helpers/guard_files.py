"""Files and Windows junctions for the guard's staged-file and folder-walk tests."""

EVAL_LINE = "result = eval(user_input)\n"


def write(path, text=EVAL_LINE):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def junction(link, target):
    """A Windows directory junction: Git for Windows treats it as an ordinary folder, and the
    guard's walk as a folder rather than a link."""
    import _winapi

    _winapi.CreateJunction(str(target), str(link))

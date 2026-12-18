"""Reading GitHub workflow text without a YAML parser, and running a step's shell against fakes.

The test job installs pytest only, so the workflow tests read the YAML as text: these helpers
find a key at an exact column, a job, its steps and their mappings. The shell helpers write a
step's script to a file and run it with bash, with fake programs first on PATH.
"""

import html
import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
BASH = shutil.which("bash")


def read(name):
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def indent(line):
    return len(line) - len(line.lstrip(" "))


def block_under(lines, start, column):
    block = []
    for line in lines[start + 1 :]:
        if line.strip() and indent(line) <= column:
            break
        block.append(line)
    return block


def value(text, name, column):
    """`name:` at exactly `column`: its inline scalar, or its nested block dedented."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        match = re.match(rf"^ {{{column}}}{re.escape(name)}:(?:[ \t]+(.*))?$", line)
        if not match:
            continue
        inline = (match[1] or "").strip()
        if inline and inline not in ("|", "|-", ">", ">-"):
            return inline
        block = "\n".join(block_under(lines, number, column))
        return textwrap.dedent(block).strip("\n") + "\n"
    return None


def jobs(text):
    lines = text.splitlines()
    start = lines.index("jobs:")
    found = {}
    for number in range(start + 1, len(lines)):
        match = re.fullmatch(r"  ([\w-]+):", lines[number])
        if match:
            found[match[1]] = "\n".join(block_under(lines, number, 2))
    return found


def steps(job):
    """Each step of a job, with its leading `- ` turned into spaces so keys sit at column 8."""
    found = []
    inside = False
    for line in job.splitlines():
        if line == "    steps:":
            inside = True
            continue
        if not inside:
            continue
        if line.strip() and indent(line) <= 4:
            break
        if line.startswith("      - "):
            found.append(["        " + line[8:]])
        elif found and not line.lstrip().startswith("#"):
            found[-1].append(line)
    return ["\n".join(step) for step in found]


def mapping(block):
    return dict(re.findall(r"(?m)^([\w-]+):[ \t]*(.*?)[ \t]*$", block or ""))


def triggers(text):
    return set(mapping(value(text, "on", 0)))


def step_named(text, job_name, prefix):
    found = [step for step in steps(jobs(text)[job_name]) if value(step, "name", 8)]
    return next(step for step in found if value(step, "name", 8).startswith(prefix))


def flat(expression):
    return " ".join(expression.split())


def run_shell(script, cwd, env, shell_bash=False):
    path = Path(cwd) / "step.sh"
    path.write_text(script, encoding="utf-8", newline="\n")
    options = ["--noprofile", "--norc", "-eo", "pipefail"] if shell_bash else ["-e"]
    return subprocess.run(
        [BASH, *options, path.as_posix()],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def fake_bin(tmp_path, name, body):
    folder = tmp_path / "fakebin"
    folder.mkdir(exist_ok=True)
    tool = folder / name
    tool.write_text("#!/bin/sh\n" + body, encoding="utf-8", newline="\n")
    tool.chmod(0o755)
    return folder


def shell_env(tmp_path, fakes=None, **variables):
    path = os.environ.get("PATH", "")
    if fakes:
        path = f"{fakes}{os.pathsep}{path}"
    return {"PATH": path, "HOME": tmp_path.as_posix(), "LC_ALL": "C", **variables}


# The characters CommonMark lets a backslash escape, and the character references it decodes.
_RENDERED = re.compile(
    r"\\([!-/:-@\[-`{-~])|&(?:#[0-9]+;?|#[xX][0-9A-Fa-f]+;?|[A-Za-z][A-Za-z0-9]*;)"
)


def rendered(text):
    """Text as Markdown draws it: escapes and character references decoded in one pass."""
    return _RENDERED.sub(
        lambda match: match.group(1) if match.group(1) is not None else html.unescape(match[0]),
        text,
    )

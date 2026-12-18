"""Feature: the GitHub workflows outside the appsec-* reviews keep their trust boundaries.

The trusted-base scanner and fixer, the pull request chat, the desktop release, the marketing
FTPS deploy and the test matrix each protect something: which code runs, who can start it, what
is published and in which order. These scenarios read the workflow text (the test job installs
pytest only, so there is no YAML parser) and run the real shell of selected steps against fakes.
The shell scenarios are skipped on Windows (the steps target Linux runners), so a local Windows
run covers only the text scenarios; the Ubuntu and macOS CI jobs run all of them.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
ALL_WORKFLOWS = sorted(path.name for path in WORKFLOWS.glob("*.yml"))
BASH = shutil.which("bash")
POSIX_SHELL = pytest.mark.skipif(
    os.name == "nt" or not BASH,
    reason="Runs real workflow shell, which targets Linux runners and needs a POSIX bash",
)


def read(name):
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _block_under(lines, start, column):
    block = []
    for line in lines[start + 1 :]:
        if line.strip() and _indent(line) <= column:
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
        block = "\n".join(_block_under(lines, number, column))
        return textwrap.dedent(block).strip("\n") + "\n"
    return None


def jobs(text):
    lines = text.splitlines()
    start = lines.index("jobs:")
    found = {}
    for number in range(start + 1, len(lines)):
        match = re.fullmatch(r"  ([\w-]+):", lines[number])
        if match:
            found[match[1]] = "\n".join(_block_under(lines, number, 2))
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
        if line.strip() and _indent(line) <= 4:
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


@pytest.mark.parametrize("name", ALL_WORKFLOWS)
def test_given_a_workflow_when_read_then_it_declares_permissions_and_avoids_pull_request_target(
    name,
):
    text = read(name)

    assert value(text, "permissions", 0) is not None
    assert "pull_request_target" not in triggers(text)
    # Also catches an inline `on: [push, pull_request_target]`, which triggers() cannot parse.
    code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    assert not [line for line in code if re.search(r"\bpull_request_target\b", line)]
    assert not re.search(r"(?m)^\s*permissions:\s*write-all", text)


@pytest.mark.parametrize("name", ALL_WORKFLOWS)
def test_given_a_workflow_file_when_read_as_bytes_then_it_is_strict_utf8_with_lf_endings(name):
    data = (WORKFLOWS / name).read_bytes()

    data.decode("utf-8", errors="strict")
    assert b"\r" not in data


def test_given_the_repository_attributes_when_read_then_text_files_keep_lf():
    lines = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()

    assert "* text=auto eol=lf" in lines


SCANNER = "security-scanner.yml"
FIXER = "appsec-auto-fix.yml"


def _checkouts(job):
    return [step for step in steps(job) if "uses: actions/checkout@" in step]


def test_given_the_pr_scanner_when_read_then_trusted_code_and_target_data_are_split():
    text = read(SCANNER)
    job = jobs(text)["scan"]
    tool, target = _checkouts(job)

    assert triggers(text) == {"pull_request", "workflow_dispatch"}
    assert mapping(value(job, "permissions", 4)) == {
        "contents": "read",
        "pull-requests": "write",
    }
    expected = "${{ github.event.pull_request.base.sha || github.event.repository.default_branch }}"
    assert value(tool, "ref", 10) == expected
    assert value(tool, "path", 10) == "scanner-tool"
    assert value(target, "ref", 10) == "${{ github.event.pull_request.head.sha || github.sha }}"
    assert value(target, "path", 10) == "scanner-target"
    for checkout in (tool, target):
        assert value(checkout, "persist-credentials", 10) == "false"
    names = [value(step, "name", 8) for step in steps(job)]
    assert names.index("Require a deployed trusted scanner") < names.index(
        "Check out the exact target revision as data"
    )


def _python_steps(job):
    return [step for step in steps(job) if "python3" in (value(step, "run", 8) or "")]


@pytest.mark.parametrize("name,job_name", [(SCANNER, "scan"), (FIXER, "reviewed-fix")])
def test_given_a_trusted_tool_job_when_code_runs_then_it_comes_from_the_trusted_checkout(
    name, job_name
):
    text = read(name)
    job = jobs(text)[job_name]
    runs = _python_steps(job)

    assert runs
    for step in runs:
        env = mapping(value(step, "env", 8))
        assert env["PYTHONPATH"] == "${{ github.workspace }}/scanner-tool/src"
        tool = env.get("SCAN_TOOL", "${{ github.workspace }}/scanner-tool/")
        assert tool.startswith("${{ github.workspace }}/scanner-tool/")
        assert value(step, "working-directory", 8) == "${{ runner.temp }}"
        assert "${{" not in value(step, "run", 8)
    assert not re.search(r"pip install|npm (ci|install)|scanner-target/", text)


def test_given_the_scanner_when_it_posts_then_only_same_repository_pull_requests_get_a_comment():
    step = step_named(read(SCANNER), "scan", "Post compact review")

    assert flat(value(step, "if", 8)) == (
        "github.event_name == 'pull_request' && "
        "github.event.pull_request.head.repo.full_name == github.repository"
    )


def test_given_the_fixer_when_read_then_it_is_dispatch_only_and_runs_from_the_default_branch():
    text = read(FIXER)
    job = jobs(text)["reviewed-fix"]
    tool, target = _checkouts(job)

    assert triggers(text) == {"workflow_dispatch"}
    assert value(job, "environment", 4) == "security-fixes"
    assert value(tool, "ref", 10) == "${{ github.event.repository.default_branch }}"
    assert value(tool, "path", 10) == "scanner-tool"
    assert value(target, "ref", 10) == "${{ inputs.base_branch }}"
    assert value(target, "path", 10) == "scanner-target"
    for checkout in (tool, target):
        assert value(checkout, "persist-credentials", 10) == "false"


def _fixer_arguments(tmp_path, **inputs):
    step = step_named(read(FIXER), "reviewed-fix", "Validate the revision")
    script = value(step, "run", 8).replace("python3 ", '"$FIXTURE_PYTHON" "$FIXTURE_CAPTURE" ')
    capture = tmp_path / "capture.py"
    capture.write_text(
        "import json, os, sys\n"
        "json.dump(sys.argv[1:], open(os.environ['CAPTURE_FILE'], 'w', encoding='utf-8'))\n",
        encoding="utf-8",
    )
    captured = tmp_path / "arguments.json"
    defaults = {
        "SCAN_TOOL": "trusted/fix.py",
        "SCAN_TARGET": "target",
        "SCAN_OUTPUT": "evidence",
        "SCAN_REPOSITORY": "fixture/repo",
        "BASE_BRANCH": "main",
        "EXPECTED_SHA": "a" * 40,
        "FINDING_ID": "TL-1",
        "APPLY_REVIEWED": "false",
        "AUTO_DEBUG_POLICY": "false",
        "AUTO_RULE": "none",
    }
    env = shell_env(
        tmp_path,
        FIXTURE_PYTHON=Path(sys.executable).as_posix(),
        FIXTURE_CAPTURE=capture.as_posix(),
        CAPTURE_FILE=captured.as_posix(),
        **{**defaults, **inputs},
    )
    result = run_shell(script, tmp_path, env, shell_bash=True)
    assert result.returncode == 0, result.stderr
    return json.loads(captured.read_text(encoding="utf-8"))


@POSIX_SHELL
def test_given_default_fixer_inputs_when_the_step_runs_then_nothing_is_applied(tmp_path):
    arguments = _fixer_arguments(tmp_path)

    assert arguments[0] == "trusted/fix.py"
    assert "--apply" not in arguments
    assert "--auto-apply-debug" not in arguments
    assert "--auto-apply-rule" not in arguments


@POSIX_SHELL
def test_given_opted_in_fixer_inputs_when_the_step_runs_then_each_opt_in_is_one_flag(tmp_path):
    hostile = 'TL-1" --apply; touch pwned; $(touch pwned)'

    arguments = _fixer_arguments(
        tmp_path,
        FINDING_ID=hostile,
        APPLY_REVIEWED="true",
        AUTO_DEBUG_POLICY="true",
        AUTO_RULE="TL-PY-YAML",
    )

    assert arguments[arguments.index("--finding-id") + 1] == hostile
    assert arguments[-4:] == ["--apply", "--auto-apply-debug", "--auto-apply-rule", "TL-PY-YAML"]
    assert not (tmp_path / "pwned").exists()


CHAT = "threatlint-pr-chat.yml"


def test_given_the_pr_chat_when_its_trigger_condition_is_read_then_only_trusted_humans_start_it():
    text = read(CHAT)
    job = jobs(text)["reply"]

    assert triggers(text) == {"issue_comment", "pull_request_review_comment", "workflow_call"}
    assert flat(value(job, "if", 4)) == flat(
        """
        (github.event_name == 'pull_request_review_comment' || github.event.issue.pull_request) &&
        (startsWith(github.event.comment.body, '/threatlint') ||
        contains(github.event.comment.body, '@threatlint')) &&
        !contains(github.event.comment.body, '<!-- threatlint:chat -->') &&
        github.event.comment.user.type != 'Bot' &&
        contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'),
        github.event.comment.author_association)
        """
    )


def test_given_the_pr_chat_when_it_checks_out_code_then_it_never_takes_the_pull_request_head():
    job = jobs(read(CHAT))["reply"]
    (checkout,) = _checkouts(job)
    run = [step for step in steps(job) if value(step, "run", 8)]

    options = value(checkout, "with", 8)
    assert "head" not in options
    assert "pull_request" not in options
    assert value(checkout, "repository", 10) == (
        "${{ inputs.threatlint-repository || github.repository }}"
    )
    assert value(checkout, "ref", 10) == (
        "${{ inputs.threatlint-ref || github.event.repository.default_branch }}"
    )
    assert value(checkout, "sparse-checkout", 10) == ".github/scripts"
    assert value(checkout, "persist-credentials", 10) == "false"
    # The ref check runs first and only reads its two environment values
    # (tests/test_appsec_workflows.py runs it); the chat script is the one program started.
    assert [value(step, "name", 8) for step in run] == [
        "Check threatlint-ref",
        "Answer the question",
    ]
    assert not re.search(r"python|git |\.threatlint/", value(run[0], "run", 8))
    assert value(run[1], "run", 8) == (
        "python3 -E .threatlint/.github/scripts/threatlint_chat.py --platform github"
    )
    assert mapping(value(job, "permissions", 4)) == {
        "contents": "read",
        "pull-requests": "write",
        "issues": "write",
    }


RELEASE = "desktop-release.yml"
REQUIRED_INSTALLERS = [
    "Threatlint-mac-arm64.dmg",
    "Threatlint-mac-x64.dmg",
    "Threatlint-windows-x64-setup.exe",
    "Threatlint-windows-arm64-setup.exe",
    "Threatlint-linux-x64.AppImage",
    "Threatlint-linux-arm64.AppImage",
    "Threatlint-linux-x64.deb",
    "Threatlint-linux-arm64.deb",
    "Threatlint-mac-arm64.zip",
    "Threatlint-mac-x64.zip",
    "Threatlint-windows-x64.zip",
    "Threatlint-windows-arm64.zip",
]


def test_given_the_desktop_release_when_read_then_publish_waits_for_every_platform():
    text = read(RELEASE)
    build = jobs(text)["build"]
    publish = jobs(text)["publish"]

    assert re.search(r"(?m)^      fail-fast: false$", build)
    assert sorted(re.findall(r"(?m)^          - os: (\S+)$", build)) == [
        "macos-latest",
        "ubuntu-latest",
        "windows-latest",
    ]
    assert value(publish, "needs", 4) == "build"
    assert value(publish, "if", 4) is None
    assert mapping(value(text, "concurrency", 0))["cancel-in-progress"] == "false"


def _release_check(tmp_path, present, empty=()):
    downloads = tmp_path / "downloads" / "desktop-installers-fixture"
    downloads.mkdir(parents=True)
    for name in present:
        (downloads / name).write_bytes(b"" if name in empty else b"synthetic installer")
    step = step_named(read(RELEASE), "publish", "Check the files the site")
    env = shell_env(tmp_path, SHA="b" * 40)
    return run_shell(value(step, "run", 8), tmp_path, env)


@POSIX_SHELL
@pytest.mark.parametrize("missing", REQUIRED_INSTALLERS)
def test_given_one_installer_missing_when_the_release_is_checked_then_nothing_is_published(
    tmp_path, missing
):
    present = [name for name in REQUIRED_INSTALLERS if name != missing]

    result = _release_check(tmp_path, present)

    assert result.returncode == 1
    expected = f"::error::{missing} was not built; not publishing a partial release"
    assert expected in result.stdout
    assert not (tmp_path / "dist" / "SHA256SUMS.txt").exists()
    assert not (tmp_path / "dist" / "desktop-latest.json").exists()


@POSIX_SHELL
def test_given_an_empty_installer_when_the_release_is_checked_then_it_counts_as_missing(tmp_path):
    empty = "Threatlint-linux-arm64.deb"

    result = _release_check(tmp_path, REQUIRED_INSTALLERS, empty=(empty,))

    assert result.returncode == 1
    assert f"::error::{empty} was not built" in result.stdout
    assert not (tmp_path / "dist" / "desktop-latest.json").exists()


def _publish(tmp_path, release_exists=True):
    dist = tmp_path / "dist"
    dist.mkdir()
    for name in [*REQUIRED_INSTALLERS, "SHA256SUMS.txt", "desktop-latest.json"]:
        (dist / name).write_text("synthetic\n", encoding="utf-8")
    fakes = fake_bin(
        tmp_path,
        "gh",
        'printf "%s\\n" "$*" >> "$FAKE_GH_LOG"\n'
        'case "$*" in\n'
        '  *"--json assets"*) printf "%s\\n" Threatlint-old.zip Threatlint-mac-x64.dmg ;;\n'
        '  "release view desktop-latest --repo fixture/repo") exit "$FAKE_VIEW_STATUS" ;;\n'
        "esac\n",
    )
    step = step_named(read(RELEASE), "publish", "Publish desktop-latest")
    env = shell_env(
        tmp_path,
        fakes,
        FAKE_GH_LOG=(tmp_path / "gh.log").as_posix(),
        FAKE_VIEW_STATUS="0" if release_exists else "1",
        GH_TOKEN="synthetic-token",
        REPO="fixture/repo",
        SHA="c" * 40,
    )
    result = run_shell(value(step, "run", 8), tmp_path, env)
    assert result.returncode == 0, result.stderr
    return (tmp_path / "gh.log").read_text(encoding="utf-8").splitlines()


@POSIX_SHELL
def test_given_an_existing_release_when_published_then_the_manifest_is_uploaded_last(tmp_path):
    calls = _publish(tmp_path)

    uploads = [index for index, call in enumerate(calls) if call.startswith("release upload")]
    manifest = [index for index in uploads if "desktop-latest.json" in calls[index]]
    assert manifest == [uploads[-1]]
    assert calls[manifest[0]] == (
        "release upload desktop-latest dist/desktop-latest.json --repo fixture/repo --clobber"
    )
    installers = " ".join(calls[index] for index in uploads[:-1])
    for name in [*REQUIRED_INSTALLERS, "SHA256SUMS.txt"]:
        assert f"dist/{name}" in installers
    deletions = [call for call in calls if call.startswith("release delete-asset")]
    assert deletions == [
        "release delete-asset desktop-latest Threatlint-old.zip --repo fixture/repo --yes"
    ]
    assert calls.index(deletions[0]) > manifest[0]


@POSIX_SHELL
def test_given_no_release_when_published_then_one_create_call_carries_every_file(tmp_path):
    calls = _publish(tmp_path, release_exists=False)

    creates = [call for call in calls if call.startswith("release create")]
    assert len(creates) == 1
    assert creates[0].startswith("release create desktop-latest dist/")
    assert f"--repo fixture/repo --target {'c' * 40}" in creates[0]
    for name in [*REQUIRED_INSTALLERS, "SHA256SUMS.txt", "desktop-latest.json"]:
        assert f" dist/{name} " in creates[0]
    assert not [call for call in calls if call.startswith("release upload")]


MARKETING = "deploy-marketing-spaceship.yml"
SITE_FILES = [
    "index.html",
    "styles.css",
    "assets/mark.svg",
    "robots.txt",
    "sitemap.xml",
    ".htaccess",
    "blog/index.html",
    "blog/blog.css",
]


def _site(tmp_path, omit=()):
    for name in [*SITE_FILES, "_headers"]:
        if name in omit:
            continue
        path = tmp_path / "marketing" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"<!-- {name} -->\n", encoding="utf-8")


def test_given_the_marketing_deploy_when_read_then_it_requires_htaccess_and_skips_artifacts():
    text = read(MARKETING)
    validate = value(step_named(text, "validate", "Validate assets"), "run", 8)

    assert "for required in " + " ".join(SITE_FILES) + "; do" in validate
    # upload-artifact v4.6.2 drops dotfiles unless asked; the site needs its .htaccess.
    for step in steps("\n".join(jobs(text).values())):
        if "upload-artifact@" in step:
            assert value(step, "include-hidden-files", 10) == "true"
    assert "download-artifact@" not in text


@POSIX_SHELL
@pytest.mark.parametrize(
    "job_name,prefix",
    [("validate", "Validate assets"), ("deploy", "Validate and stage website")],
)
def test_given_a_site_with_dotfiles_when_staged_then_htaccess_ships_and_headers_do_not(
    tmp_path, job_name, prefix
):
    _site(tmp_path)
    script = value(step_named(read(MARKETING), job_name, prefix), "run", 8)
    script = script.replace("python3 -", '"$FIXTURE_PYTHON" -')
    env = shell_env(tmp_path, FIXTURE_PYTHON=Path(sys.executable).as_posix())

    result = run_shell(script, tmp_path, env, shell_bash=True)

    assert result.returncode == 0, result.stderr
    assert (tmp_path / "dist" / ".htaccess").read_text(encoding="utf-8") == "<!-- .htaccess -->\n"
    assert not (tmp_path / "dist" / "_headers").exists()


@POSIX_SHELL
def test_given_a_site_without_htaccess_when_validated_then_the_job_fails_before_staging(tmp_path):
    _site(tmp_path, omit=(".htaccess",))
    script = value(step_named(read(MARKETING), "validate", "Validate assets"), "run", 8)

    result = run_shell(script, tmp_path, shell_env(tmp_path), shell_bash=True)

    assert result.returncode == 1
    assert "::error::Missing marketing/.htaccess" in result.stdout
    assert not (tmp_path / "dist").exists()


def _connection_check(tmp_path, **settings):
    step = step_named(read(MARKETING), "deploy", "Validate Spaceship connection")
    values = {"FTP_HOST": "ftp.example.test", "FTP_USER": "deploy", "FTP_PASSWORD": "synthetic"}
    env = shell_env(tmp_path, **{**values, **settings})
    return run_shell(value(step, "run", 8), tmp_path, env, shell_bash=True)


@POSIX_SHELL
@pytest.mark.parametrize("path", ["", "/", "/public_html", "/sites/a-b_c.d/www"])
def test_given_a_safe_ftp_path_when_settings_are_checked_then_they_pass(tmp_path, path):
    result = _connection_check(tmp_path, FTP_PATH=path)

    assert result.returncode == 0, result.stdout


@POSIX_SHELL
@pytest.mark.parametrize(
    "settings,message",
    [
        ({"FTP_PATH": "public_html"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/../etc"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/www/.."}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/a b"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/a;rm -rf x"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/$(id)"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_HOST": "ftps://ftp.example.test"}, "SPACESHIP_FTP_HOST must be a hostname only"),
        ({"FTP_HOST": "ftp.example.test:2121"}, "SPACESHIP_FTP_HOST must be a hostname only"),
        ({"FTP_HOST": "ftp.example.test/x"}, "SPACESHIP_FTP_HOST must be a hostname only"),
        ({"FTP_HOST": ""}, "Missing required GitHub Actions secret: SPACESHIP_FTP_HOST"),
        ({"FTP_USER": ""}, "Missing required GitHub Actions secret: SPACESHIP_FTP_USER"),
        ({"FTP_PASSWORD": ""}, "Missing required GitHub Actions secret: SPACESHIP_FTP_PASSWORD"),
    ],
)
def test_given_unsafe_connection_settings_when_checked_then_the_deploy_stops(
    tmp_path, settings, message
):
    result = _connection_check(tmp_path, **settings)

    assert result.returncode == 1
    assert f"::error::{message}" in result.stdout


@POSIX_SHELL
def test_given_the_ftps_upload_when_run_then_tls_is_forced_verified_and_nothing_is_deleted(
    tmp_path,
):
    fakes = fake_bin(
        tmp_path,
        "lftp",
        'printf "%s\\n" "$@" > "$FAKE_LFTP_ARGS"\n'
        'cat > "$FAKE_LFTP_SCRIPT"\n'
        'if [ -n "$LFTP_PASSWORD" ]; then echo set > "$FAKE_LFTP_PASSWORD"; fi\n',
    )
    step = step_named(read(MARKETING), "deploy", "Upload static site over verified FTPS")
    env = shell_env(
        tmp_path,
        fakes,
        FTP_HOST="ftp.example.test",
        FTP_USER="deploy",
        LFTP_PASSWORD="synthetic-password",
        FTP_PATH="/public_html",
        FAKE_LFTP_ARGS=(tmp_path / "args").as_posix(),
        FAKE_LFTP_SCRIPT=(tmp_path / "script").as_posix(),
        FAKE_LFTP_PASSWORD=(tmp_path / "password").as_posix(),
    )

    result = run_shell(value(step, "run", 8), tmp_path, env, shell_bash=True)

    assert result.returncode == 0, result.stderr
    arguments = (tmp_path / "args").read_text(encoding="utf-8").splitlines()
    assert arguments == ["--user", "deploy", "--env-password", "ftp://ftp.example.test"]
    assert (tmp_path / "password").exists()
    assert (tmp_path / "script").read_text(encoding="utf-8").splitlines() == [
        "set cmd:fail-exit yes",
        "set ftp:ssl-allow yes",
        "set ftp:ssl-force yes",
        "set ftp:ssl-protect-data yes",
        "set ssl:verify-certificate yes",
        "set ftp:passive-mode yes",
        "set net:timeout 30",
        "set net:max-retries 2",
        'mirror --reverse --verbose --parallel=1 dist "/public_html"',
        "bye",
    ]


TLS_LFTP_SETTINGS = [
    "set cmd:fail-exit yes",
    "set ftp:ssl-allow yes",
    "set ftp:ssl-force yes",
    "set ftp:ssl-protect-data yes",
    "set ssl:verify-certificate yes",
    "set ftp:passive-mode yes",
    "set net:timeout 30",
    "set net:max-retries 2",
]


def _run_step(tmp_path, prefix, fakes, **settings):
    """Run a deploy step with a GITHUB_OUTPUT file and RUNNER_TEMP; return the result, outputs and temp folder."""
    output = tmp_path / "github_output"
    output.write_text("", encoding="utf-8")
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir(exist_ok=True)
    step = step_named(read(MARKETING), "deploy", prefix)
    env = shell_env(
        tmp_path,
        fakes,
        RUNNER_TEMP=runner_temp.as_posix(),
        GITHUB_OUTPUT=output.as_posix(),
        **settings,
    )
    result = run_shell(value(step, "run", 8), tmp_path, env, shell_bash=True)
    return result, output.read_text(encoding="utf-8"), runner_temp


def _read_views(tmp_path, lftp_exit):
    fakes = fake_bin(
        tmp_path,
        "lftp",
        f'printf "%s\\n" "$@" > "$FAKE_LFTP_ARGS"\ncat > "$FAKE_LFTP_SCRIPT"\nexit {lftp_exit}\n',
    )
    return _run_step(
        tmp_path,
        "Read blog page views",
        fakes,
        FTP_HOST="ftp.example.test",
        FTP_USER="deploy",
        LFTP_PASSWORD="synthetic-password",
        FTP_PATH="/public_html",
        FAKE_LFTP_ARGS=(tmp_path / "args").as_posix(),
        FAKE_LFTP_SCRIPT=(tmp_path / "script").as_posix(),
    )


@POSIX_SHELL
def test_given_the_page_views_read_when_run_then_it_only_downloads_over_verified_tls(tmp_path):
    result, outputs, runner_temp = _read_views(tmp_path, 0)

    assert result.returncode == 0, result.stderr
    views = (runner_temp / "blog-views.txt").as_posix()
    arguments = (tmp_path / "args").read_text(encoding="utf-8").splitlines()
    assert arguments == ["--user", "deploy", "--env-password", "ftp://ftp.example.test"]
    assert (tmp_path / "script").read_text(encoding="utf-8").splitlines() == [
        *TLS_LFTP_SETTINGS,
        f'get "/public_html/.blog-views/views.txt" -o "{views}"',
        "bye",
    ]
    assert outputs == f"file={views}\n"


@POSIX_SHELL
def test_given_no_page_views_on_the_host_when_read_then_the_deploy_goes_on_with_a_warning(
    tmp_path,
):
    result, outputs, _ = _read_views(tmp_path, 1)

    assert result.returncode == 0, result.stderr
    assert outputs == ""
    assert "::warning::Could not read the blog page views from the host" in result.stdout


def _feature(tmp_path, node_exit=0, **settings):
    fakes = fake_bin(
        tmp_path, "node", f'printf "%s\\n" "$@" > "$FAKE_NODE_ARGS"\nexit {node_exit}\n'
    )
    result, _, _ = _run_step(
        tmp_path,
        "Feature the most-viewed blog post",
        fakes,
        VIEWS="/runner/blog-views.txt",
        FAKE_NODE_ARGS=(tmp_path / "args").as_posix(),
        **settings,
    )
    return result, (tmp_path / "args").read_text(encoding="utf-8").splitlines()


@POSIX_SHELL
@pytest.mark.parametrize(
    "months,extra",
    [("", ["--months", "1"]), ("3", ["--months", "3"]), ("all", [])],
    ids=["latest-month-by-default", "latest-months", "all-time"],
)
def test_given_page_views_when_featuring_then_the_spotlight_script_gets_them(
    tmp_path, months, extra
):
    result, arguments = _feature(tmp_path, SPOTLIGHT_MONTHS=months)

    assert result.returncode == 0, result.stderr
    assert arguments == [
        "docs-site/scripts/blog-spotlight.cjs",
        "--views",
        "/runner/blog-views.txt",
        *extra,
    ]


@POSIX_SHELL
def test_given_unusable_page_views_when_featuring_then_the_committed_spotlight_ships(tmp_path):
    result, _ = _feature(tmp_path, node_exit=1)

    assert result.returncode == 0, result.stderr
    assert "::warning::The blog page views could not be used" in result.stdout


@POSIX_SHELL
@pytest.mark.parametrize("status,code", [("403", 0), ("404", 0), ("200", 1)])
def test_given_the_live_site_when_checked_then_served_page_views_fail_the_deploy(
    tmp_path, status, code
):
    fakes = fake_bin(tmp_path, "curl", f'printf "%s" "{status}"\n')

    result, _, _ = _run_step(tmp_path, "Check the blog page views are not public", fakes)

    assert result.returncode == code, result.stdout
    if code:
        assert "::error::https://threatlint.dev/.blog-views/views.txt is served" in result.stdout


def test_given_the_marketing_deploy_when_scheduled_then_it_runs_daily_where_deploys_are_on():
    text = read(MARKETING)
    validate_job = jobs(text)["validate"]
    names = [value(step, "name", 8) for step in steps(jobs(text)["deploy"])]

    assert "schedule" in triggers(text)
    assert re.search(r'^    - cron: "\d{1,2} \d{1,2} \* \* \*"$', text, re.MULTILINE)
    assert value(validate_job, "if", 4) == (
        "${{ github.event_name != 'schedule' || vars.SPACESHIP_DEPLOY_ENABLED == 'true' }}"
    )
    # The refreshed spotlight is what gets staged, uploaded and then verified against the live site.
    assert (
        names.index("Read blog page views")
        < names.index("Feature the most-viewed blog post")
        < names.index("Validate and stage website")
        < names.index("Upload static site over verified FTPS")
        < names.index("Verify public website matches deployed source")
    )
    assert any(
        value(step, "run", 8) == "node docs-site/scripts/blog-spotlight.cjs --check"
        for step in steps(validate_job)
    )


def test_given_the_marketing_deploy_when_read_then_production_is_opt_in_and_on_main_only():
    job = jobs(read(MARKETING))["deploy"]

    assert value(job, "needs", 4) == "validate"
    assert value(job, "if", 4) == (
        "${{ github.ref == 'refs/heads/main' && vars.SPACESHIP_DEPLOY_ENABLED == 'true' }}"
    )
    for checkout in _checkouts(job):
        assert value(checkout, "persist-credentials", 10) == "false"


@pytest.mark.parametrize(
    "name,job_name",
    [("tests.yml", "test"), ("desktop-build.yml", "build"), (RELEASE, "build")],
)
def test_given_a_cross_platform_job_when_read_then_all_three_systems_run_without_fail_fast(
    name, job_name
):
    job = jobs(read(name))[job_name]
    strategy = value(job, "strategy", 4)

    assert mapping(strategy)["fail-fast"] == "false"
    systems = re.findall(r"(ubuntu|macos|windows)-latest", strategy)
    assert sorted(systems) == ["macos", "ubuntu", "windows"]
    assert value(job, "runs-on", 4) == "${{ matrix.os }}"


def test_given_the_test_matrix_when_suites_run_then_each_reports_even_after_an_earlier_failure():
    job = jobs(read("tests.yml"))["test"]
    later = [step for step in steps(job) if value(step, "name", 8) != "Python tests"]
    named = [step for step in later if value(step, "name", 8)]

    assert [value(step, "name", 8) for step in named] == [
        "Install the Workbench",
        "Workbench tests",
        "Check MCP tool documentation",
        "Check agent mirrors",
        "VS Code extension tests",
    ]
    for step in named:
        assert value(step, "if", 8) == "${{ !cancelled() }}"


def test_given_the_test_matrix_when_the_mirror_step_runs_then_it_only_checks_and_writes_nothing():
    job = jobs(read("tests.yml"))["test"]
    mirror = next(step for step in steps(job) if value(step, "name", 8) == "Check agent mirrors")

    assert value(mirror, "run", 8) == "python scripts/agent_mirrors.py --check"

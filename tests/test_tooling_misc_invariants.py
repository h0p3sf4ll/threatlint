"""Feature: repository tooling keeps its privacy gate, deploy contract and hardening in place.

scripts/check-org-references.sh and the .githooks that call it keep organisation terms out of
tracked files, staged changes, commit messages and CI ranges. The post-* hooks rebuild the desktop
app only when asked to; their four copies stay identical, and they are run only in throwaway
folders with a fake node, never in a real checkout. scripts/update-app-server.sh, the nginx and systemd files and
.dockerignore carry the production deploy's safety checks. The organisation check runs the real
script with Git Bash or a POSIX bash against a throwaway Git repository with a synthetic
blocklist; the deploy files are only read, never run.
"""

import base64
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "check-org-references.sh"
HOOKS = ROOT / ".githooks"
UPDATE = ROOT / "scripts" / "update-app-server.sh"
NGINX = ROOT / "deploy" / "nginx"
SERVICE = ROOT / "deploy" / "threatlint-web.service"
TERM = "acme-widgets"
OTHER = "globex"
SYNC_HOOKS = ["post-checkout", "post-commit", "post-merge", "post-rewrite"]


def _bash():
    found = shutil.which("bash")
    if not found:
        return None
    # On Windows the System32 / WindowsApps bash is the WSL launcher, not a shell for this checkout.
    lowered = found.lower()
    if os.name == "nt" and ("system32" in lowered or "windowsapps" in lowered):
        return None
    return found


BASH = _bash()
GIT = shutil.which("git")
NEEDS_SHELL = pytest.mark.skipif(
    BASH is None or GIT is None,
    reason="needs bash (Git Bash on Windows) and git to run the hook and check scripts",
)


def _encoded(term):
    return base64.b64encode(term.encode()).decode()


def _env(tmp_path):
    config = tmp_path / "gitconfig"
    config.write_text(
        "[user]\n\tname = Tooling Test\n\temail = tooling@example.invalid\n"
        "[commit]\n\tgpgsign = false\n[core]\n\tautocrlf = false\n"
        "[init]\n\tdefaultBranch = main\n",
        encoding="utf-8",
    )
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": str(config),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for name in ("SYSTEMROOT", "TEMP", "TMP", "COMSPEC"):
        if name in os.environ:
            env[name] = os.environ[name]
    return env


def _git(repo, env, *args):
    return subprocess.run(
        [GIT, "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=True,
    ).stdout


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


@pytest.fixture
def repo(tmp_path):
    """A throwaway repository whose .org-blocklist names two synthetic terms, base64-encoded."""
    env = _env(tmp_path)
    work = tmp_path / "repo"
    work.mkdir()
    _git(work, env, "init", "-q")
    blocklist = f"# Base64 ERE per line\n{_encoded(TERM)}\n{_encoded(OTHER)}\n"
    _write(work / ".org-blocklist", blocklist)
    _write(work / "README.md", "clean text\n")
    _git(work, env, "add", "-A")
    _git(work, env, "commit", "-q", "-m", "initial")
    return work, env


def _check(repo_and_env, *args):
    work, env = repo_and_env
    return subprocess.run(
        [BASH, CHECK.as_posix(), *args],
        cwd=work,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )


@NEEDS_SHELL
@pytest.mark.parametrize("text", [TERM, TERM.upper(), f"see {OTHER} docs"])
def test_given_a_tracked_file_naming_a_blocked_term_when_tree_mode_runs_then_it_fails(repo, text):
    work, env = repo
    _write(work / "src" / "notes.txt", f"line one\n{text}\n")
    _git(work, env, "add", "-A")

    result = _check(repo, "tree")

    assert result.returncode == 1
    assert "Organization reference found (tracked files)" in result.stderr


@NEEDS_SHELL
def test_given_only_clean_tracked_files_when_tree_mode_runs_then_it_passes(repo):
    result = _check(repo, "tree")

    assert result.returncode == 0
    assert "Organization reference found" not in result.stderr


@NEEDS_SHELL
def test_given_a_staged_addition_naming_a_term_when_staged_mode_runs_then_it_fails(repo):
    work, env = repo
    _write(work / "config.py", f"ORG = '{TERM}'\n")
    _git(work, env, "add", "config.py")

    result = _check(repo, "staged")

    assert result.returncode == 1
    assert "Organization reference found (staged changes)" in result.stderr


@NEEDS_SHELL
def test_given_a_staged_removal_of_a_term_when_staged_mode_runs_then_it_passes(repo):
    work, env = repo
    _write(work / "old.txt", f"{TERM}\n")
    _git(work, env, "add", "old.txt")
    _git(work, env, "commit", "-q", "-m", "seed")
    (work / "old.txt").unlink()
    _git(work, env, "add", "-A")

    result = _check(repo, "staged")

    assert result.returncode == 0


@NEEDS_SHELL
def test_given_a_commit_message_naming_a_term_when_message_mode_runs_then_it_fails(repo, tmp_path):
    message = tmp_path / "COMMIT_EDITMSG"
    _write(message, f"Add the {TERM.title()} connector\n")

    result = _check(repo, "message", message.as_posix())

    assert result.returncode == 1
    assert "Organization reference found (commit message)" in result.stderr


@NEEDS_SHELL
def test_given_a_term_only_in_a_comment_line_when_message_mode_runs_then_it_passes(repo, tmp_path):
    message = tmp_path / "COMMIT_EDITMSG"
    _write(message, f"Add a connector\n# {TERM} appears only in git's comment block\n")

    result = _check(repo, "message", message.as_posix())

    assert result.returncode == 0


@NEEDS_SHELL
@pytest.mark.parametrize(
    ("message", "body", "where"),
    [
        (f"Support {TERM}", "clean\n", "message of"),
        ("Add a file", f"value = '{OTHER}'\n", "diff of"),
    ],
)
def test_given_a_range_with_a_term_when_range_mode_runs_then_it_names_the_commit(
    repo, message, body, where
):
    work, env = repo
    base = _git(work, env, "rev-parse", "HEAD").strip()
    _write(work / "added.txt", body)
    _git(work, env, "add", "added.txt")
    _git(work, env, "commit", "-q", "-m", message)
    head = _git(work, env, "rev-parse", "HEAD").strip()

    result = _check(repo, "range", f"{base}..{head}")

    assert result.returncode == 1
    assert f"Organization reference found ({where} {head})" in result.stderr


@NEEDS_SHELL
def test_given_a_clean_range_when_range_mode_runs_then_it_passes(repo):
    work, env = repo
    base = _git(work, env, "rev-parse", "HEAD").strip()
    _write(work / "added.txt", "clean\n")
    _git(work, env, "add", "added.txt")
    _git(work, env, "commit", "-q", "-m", "Clean change")

    result = _check(repo, "range", f"{base}..HEAD")

    assert result.returncode == 0


# Defect, pinned as it is today: a new file whose name carries a term passes the pre-commit
# (staged mode drops "+++" header lines) but fails CI range mode, which keeps them.
@NEEDS_SHELL
def test_given_a_term_only_in_a_new_file_name_when_checked_then_staged_passes_and_range_fails(
    repo,
):
    work, env = repo
    base = _git(work, env, "rev-parse", "HEAD").strip()
    _write(work / f"{TERM}.txt", "clean\n")
    _git(work, env, "add", "-A")

    staged = _check(repo, "staged")
    _git(work, env, "commit", "-q", "-m", "Add a file")
    ranged = _check(repo, "range", f"{base}..HEAD")

    assert staged.returncode == 0
    assert ranged.returncode == 1
    assert "diff of" in ranged.stderr


@NEEDS_SHELL
@pytest.mark.parametrize("args", [[], ["everything"]])
def test_given_an_unknown_mode_when_the_check_runs_then_it_prints_usage_and_exits_2(repo, args):
    result = _check(repo, *args)

    assert result.returncode == 2
    assert "usage:" in result.stderr


# A broken base64 tool, a mangled or emptied file, or one entry that no longer decodes must stop
# the gate with an error rather than switch it off or drop that term.
@NEEDS_SHELL
@pytest.mark.parametrize(
    "blocklist",
    [
        "# broken\n!!!!\n",
        f"# one bad entry\n{_encoded(OTHER)}\n!!!!\n",
        f"# partly valid\n{_encoded(TERM)}!!\n",
        "# only comments\n",
        "",
        None,
    ],
    ids=["all-bad", "one-bad", "trailing-garbage", "comments-only", "empty", "missing"],
)
def test_given_a_blocklist_that_does_not_decode_when_tree_mode_runs_then_it_fails_closed(
    repo, blocklist
):
    work, env = repo
    if blocklist is None:
        (work / ".org-blocklist").unlink()
    else:
        _write(work / ".org-blocklist", blocklist)
    _write(work / "leak.txt", f"{TERM}\n")
    _git(work, env, "add", "-A")

    result = _check(repo, "tree")

    assert result.returncode == 2
    assert "blocklist" in result.stderr
    assert TERM not in result.stderr


@NEEDS_SHELL
def test_given_the_pre_commit_hook_when_a_term_is_staged_then_the_commit_is_refused(repo):
    work, env = repo
    (work / "scripts").mkdir()
    shutil.copy2(CHECK, work / "scripts" / "check-org-references.sh")
    _write(work / "config.py", f"ORG = '{TERM}'\n")
    _git(work, env, "add", "config.py")

    result = subprocess.run(
        [BASH, (HOOKS / "pre-commit").as_posix()],
        cwd=work,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )

    assert result.returncode == 1
    assert "staged changes" in result.stderr


@NEEDS_SHELL
def test_given_the_commit_msg_hook_when_the_message_names_a_term_then_it_is_refused(repo, tmp_path):
    work, env = repo
    (work / "scripts").mkdir()
    shutil.copy2(CHECK, work / "scripts" / "check-org-references.sh")
    message = tmp_path / "MSG"
    _write(message, f"{OTHER} support\n")

    result = subprocess.run(
        [BASH, (HOOKS / "commit-msg").as_posix(), message.as_posix()],
        cwd=work,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )

    assert result.returncode == 1
    assert "commit message" in result.stderr


def test_given_the_real_blocklist_when_read_then_every_entry_is_strict_base64():
    lines = (ROOT / ".org-blocklist").read_text(encoding="utf-8").splitlines()
    entries = [line for line in lines if line and not line.startswith("#")]

    assert entries
    for entry in entries:
        assert base64.b64decode(entry, validate=True)


@NEEDS_SHELL
@pytest.mark.parametrize("hook", SYNC_HOOKS)
@pytest.mark.parametrize("skip", ["1", None])
def test_given_skip_or_no_node_modules_when_a_post_hook_runs_then_no_sync_starts(repo, hook, skip):
    work, env = repo
    if shutil.which("node", path=env.get("PATH")) is None:
        # Without node the hook exits at "command -v node", which would mask either guard.
        pytest.skip("needs node on PATH so that only the guard under test can stop the sync")
    if skip:
        env = {**env, "THREATLINT_SKIP_DESKTOP_SYNC": skip}
        (work / "web" / "node_modules").mkdir(parents=True)

    result = subprocess.run(
        [BASH, (HOOKS / hook).as_posix()],
        cwd=work,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )

    assert result.returncode == 0
    assert not (work / "web" / "release").exists()


def test_given_the_four_post_hooks_when_read_as_bytes_then_they_are_identical():
    # One file copied four times, with no shared script (owner decision, 2026-12-04).
    first, *others = [(HOOKS / hook).read_bytes() for hook in SYNC_HOOKS]

    assert first.startswith(b"#!/bin/sh\n")
    assert others == [first] * len(others), "change all four .githooks/post-* files together"


def _hook_env(tmp_path):
    """A hook environment with no inherited repository and no skip, and a fake node first on PATH.

    The fake node records its working folder and arguments, then exits at once. The real one must
    never run here: `node scripts/desktop-sync.cjs ensure` rebuilds the desktop app.
    """
    env = _env(tmp_path)
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "THREATLINT_SKIP_DESKTOP_SYNC"):
        env.pop(name, None)
    env["GIT_CEILING_DIRECTORIES"] = str(tmp_path)
    fakes = tmp_path / "fake-bin"
    fakes.mkdir()
    record = (tmp_path / "node-argv").as_posix()
    node = fakes / "node"
    node.write_text(
        f"#!/bin/sh\nprintf '%s|%s\\n' \"${{PWD##*/}}\" \"$*\" > '{record}.tmp'\n"
        f"mv '{record}.tmp' '{record}'\nexit 0\n",
        encoding="utf-8",
        newline="\n",
    )
    node.chmod(0o755)
    env["PATH"] = str(fakes) + os.pathsep + env["PATH"]
    return env


def _node_is_the_fake(env, cwd):
    found = subprocess.run(
        [BASH, "-c", "command -v node"],
        cwd=cwd,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    return found.returncode == 0 and found.stdout.strip().endswith("/fake-bin/node")


def _run_hook(hook, cwd, env):
    return subprocess.run(
        [BASH, hook.as_posix()],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


@NEEDS_SHELL
@pytest.mark.parametrize("hook", SYNC_HOOKS)
def test_given_node_modules_and_node_when_a_post_hook_runs_then_the_sync_starts_in_the_background(
    tmp_path, hook
):
    env = _hook_env(tmp_path)
    work = tmp_path / "repo"
    work.mkdir()
    _git(work, env, "init", "-q")
    (work / ".githooks").mkdir()
    shutil.copy2(HOOKS / hook, work / ".githooks" / hook)
    (work / "web" / "node_modules").mkdir(parents=True)
    _write(work / "web" / "scripts" / "desktop-sync.cjs", "// harmless fake for the hook test\n")
    if not _node_is_the_fake(env, work):
        pytest.skip(
            "bash does not resolve node to the fake first on PATH; the real node must not run"
        )

    result = _run_hook(work / ".githooks" / hook, work, env)

    assert result.returncode == 0, result.stderr
    record = tmp_path / "node-argv"
    log = work / "web" / "release" / "desktop-sync.log"
    deadline = time.monotonic() + 30
    while not (record.exists() and log.exists()) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert log.exists()
    assert record.read_text(encoding="utf-8") == "web|scripts/desktop-sync.cjs ensure\n"


@NEEDS_SHELL
@pytest.mark.parametrize("hook", SYNC_HOOKS)
def test_given_a_folder_outside_any_repository_when_a_post_hook_runs_then_it_exits_0(
    tmp_path, hook
):
    env = _hook_env(tmp_path)
    plain = tmp_path / "plain"
    (plain / "web" / "node_modules").mkdir(parents=True)
    copied = tmp_path / "hooks" / hook
    copied.parent.mkdir()
    shutil.copy2(HOOKS / hook, copied)

    result = _run_hook(copied, plain, env)

    # post-checkout's exit status becomes git checkout's, so a failed rev-parse must still exit 0.
    assert result.returncode == 0
    assert not (plain / "web" / "release").exists()
    assert not (tmp_path / "node-argv").exists()


@pytest.mark.skipif(GIT is None, reason="needs git to read the index modes")
def test_given_the_hooks_and_scripts_when_indexed_then_they_are_executable_with_lf_endings():
    names = [f".githooks/{hook}" for hook in ["commit-msg", "pre-commit", *SYNC_HOOKS]]
    names += ["scripts/check-org-references.sh", "scripts/update-app-server.sh"]
    listed = subprocess.run(
        [GIT, "-C", str(ROOT), "ls-files", "-s", "--", *names],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout
    modes = {line.split("\t")[1]: line.split()[0] for line in listed.splitlines()}

    assert modes == {name: "100755" for name in names}
    for name in names:
        data = (ROOT / name).read_bytes()
        assert data.startswith(b"#!")
        assert b"\r\n" not in data, name


def test_given_gitattributes_when_read_then_every_file_is_normalised_to_lf():
    lines = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()

    assert "* text=auto eol=lf" in lines


def _update_lines():
    return UPDATE.read_text(encoding="utf-8").splitlines()


def _index_of(lines, fragment):
    found = [number for number, line in enumerate(lines) if fragment in line]
    assert found, fragment
    return found[0]


def test_given_the_update_script_when_read_then_the_release_must_be_a_full_sha_on_main():
    lines = _update_lines()

    sha_check = _index_of(lines, '[[ "$RELEASE" =~ ^[0-9a-f]{40}$ ]] || die')
    ancestor = _index_of(lines, 'merge-base --is-ancestor "$RELEASE" origin/main || die')
    checkout = _index_of(lines, 'checkout --quiet --detach "$RELEASE"')

    assert lines[0] == "#!/usr/bin/env bash"
    assert "set -Eeuo pipefail" in lines
    assert sha_check < ancestor < checkout


def test_given_the_update_script_when_node_is_fetched_then_its_sha256_is_checked_before_unpack():
    lines = _update_lines()

    verify = _index_of(lines, 'sha256sum -c -) || die "Node.js checksum mismatch"')
    unpack = _index_of(lines, 'tar -xJf "$TMP/$TARBALL"')

    assert verify < unpack
    assert 'grep " $TARBALL\\$" SHASUMS256.txt' in lines[verify]


def test_given_the_update_script_when_dependencies_install_then_lifecycle_scripts_never_run():
    installs = [line for line in _update_lines() if "npm --prefix" in line and " ci " in line]

    assert len(installs) == 2
    for line in installs:
        assert "--ignore-scripts" in line
        assert "--omit=dev" in line


def test_given_the_update_script_when_the_release_fails_then_rollback_is_armed_first():
    lines = _update_lines()

    armed = _index_of(lines, "trap rollback ERR")
    deploy = lines.index("deploy")
    health = _index_of(lines, 'healthy || { echo "Health check failed for $RELEASE"; rollback; }')
    marker = _index_of(lines, 'has no *-Shell exposure entry"; rollback; }')
    disarmed = len(lines) - 1 - lines[::-1].index("trap - ERR")

    assert armed < deploy < health < marker < disarmed
    assert 'cp -p "$ENV_BACKUP" "$ENV_FILE"' in "\n".join(lines)


def _rollback_body(lines):
    start = lines.index("rollback() {")
    end = lines.index("}", start)
    return [line.strip() for line in lines[start + 1 : end]]


def test_given_a_failed_release_when_rollback_runs_then_commit_deps_and_env_are_restored():
    body = _rollback_body(_update_lines())

    stop = body.index('systemctl stop "$SERVICE"')
    env = body.index('cp -p "$ENV_BACKUP" "$ENV_FILE"')
    commit = body.index('git -C "$APP" checkout --quiet --detach "$PREVIOUS"')
    deps = body.index(
        'PATH=$SYS_PATH npm --prefix "$APP/web" ci --omit=dev --ignore-scripts --no-audit --no-fund'
    )
    containers = body.index("remove_profile_containers")
    start = body.index('systemctl start "$SERVICE"')

    assert body[:2] == ["set +e", "trap - ERR"]
    assert stop < env < commit < deps < containers < start
    assert body[-1] == "exit 1"


def test_given_the_update_script_when_deploying_then_web_env_is_backed_up_before_the_trap():
    lines = _update_lines()

    previous = lines.index('PREVIOUS="$(git -C "$APP" rev-parse HEAD)"')
    backup = lines.index('cp -p "$ENV_FILE" "$ENV_BACKUP"')
    armed = lines.index("trap rollback ERR")

    assert previous < backup < armed


def test_given_the_update_script_when_preflight_runs_then_root_and_clean_tree_come_first():
    lines = _update_lines()

    root = lines.index('[ "$(id -u)" -eq 0 ] || die "run as root (sudo -i)"')
    clean = _index_of(lines, '[ -z "$(git -C "$APP" status --porcelain --untracked-files=no)" ]')
    fetch = lines.index('git -C "$APP" fetch --quiet origin main')
    first_change = _index_of(lines, "git config --global --add safe.directory")

    assert "|| die" in lines[clean]
    assert root < first_change < clean < fetch


def test_given_the_update_script_when_it_checks_the_release_then_the_workbench_still_matches():
    text = UPDATE.read_text(encoding="utf-8")
    marker = re.search(r"grep \"\$NEW_IMAGE\" -c '([^']+)' (\S+)", text)
    health = re.search(r"^HEALTH_URL=http://127\.0\.0\.1:(\d+)(/\S+)$", text, re.M)
    server = (ROOT / "web" / "web-server.cjs").read_text(encoding="utf-8")

    assert marker.group(1) == 'data-view="twoshell"'
    assert marker.group(2) == "/app/web/public/index.html"
    index = (ROOT / "web" / "public" / "index.html").read_text(encoding="utf-8")
    assert marker.group(1) in index
    assert health.groups() == ("3000", "/healthz")
    assert "app.get('/healthz'," in server
    assert "Number(process.env.PORT || 3000)" in server
    assert "--header 'Host: app.threatlint.dev'" in text


def test_given_the_service_unit_when_it_starts_then_it_runs_the_web_server_the_update_checks():
    unit = SERVICE.read_text(encoding="utf-8")

    assert "ExecStart=/usr/bin/env node /opt/threatlint/current/web/web-server.cjs" in unit
    assert (ROOT / "web" / "web-server.cjs").is_file()
    assert "proxy_pass http://127.0.0.1:3000;" in (NGINX / "threatlint-web.conf").read_text(
        encoding="utf-8"
    )


def _service_settings():
    settings = {}
    section = None
    for line in SERVICE.read_text(encoding="utf-8").splitlines():
        if line.startswith("["):
            section = line.strip("[]")
        elif "=" in line and section == "Service":
            key, value = line.split("=", 1)
            settings.setdefault(key, []).append(value)
    return settings


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("NoNewPrivileges", "true"),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "true"),
        ("PrivateTmp", "true"),
        ("UMask", "0077"),
        ("StateDirectoryMode", "0700"),
        ("ReadWritePaths", "/var/lib/threatlint-web"),
        ("User", "threatlint-web"),
    ],
)
def test_given_the_systemd_unit_when_parsed_then_the_service_is_sandboxed(key, value):
    assert _service_settings()[key] == [value]


def _log_format(text):
    match = re.search(r"log_format threatlint_web ((?:'[^']*'\s*)+);", text)
    return "".join(re.findall(r"'([^']*)'", match.group(1)))


def test_given_the_nginx_access_log_when_formatted_then_query_strings_are_never_logged():
    text = (NGINX / "threatlint-web.conf").read_text(encoding="utf-8")
    fmt = _log_format(text)

    assert "$uri" in fmt
    for variable in ("$request ", '$request"', "$request_uri", "$args", "$query_string", "$arg_"):
        assert variable not in fmt, variable
    assert "access_log /var/log/nginx/threatlint-web.access.log threatlint_web;" in text


def test_given_the_nginx_proxy_when_it_forwards_then_the_proxy_header_is_cleared():
    text = (NGINX / "threatlint-web.conf").read_text(encoding="utf-8")
    tls_server = text[text.index("listen 443 ssl;") :]

    assert 'proxy_set_header Proxy "";' in tls_server
    assert "server_tokens off;" in tls_server
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in tls_server


def _nginx_directives(text):
    """Each directive of an nginx file as (name, arguments), comments dropped, blocks flattened."""
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    statements = re.split(r"[;{}]", "\n".join(lines))
    return [(words[0], words[1:]) for words in (s.split() for s in statements) if words]


def _tls_server(text):
    return text[text.index("listen 443 ssl;") :]


def _site_parts():
    """threatlint-web.conf split into what precedes the TLS server (map, log format, port 80) and it."""
    text = (NGINX / "threatlint-web.conf").read_text(encoding="utf-8")
    tls = _tls_server(text)
    return {"before-tls": text[: -len(tls)], "tls": tls}


# Only the TLS server serves the application. The HTTP-only file answers 503 to everything but the ACME
# challenge, the port-80 server only redirects, and the default server drops the connection.
@pytest.mark.parametrize(
    ("name", "part"),
    [
        ("threatlint-web.conf", "before-tls"),
        ("threatlint-web.http.conf", None),
        ("default-server.conf", None),
    ],
)
def test_given_a_server_that_does_not_serve_the_app_when_read_then_no_directive_compresses(
    name, part
):
    text = _site_parts()[part] if part else (NGINX / name).read_text(encoding="utf-8")
    directives = _nginx_directives(text)

    assert directives
    assert not [d for d, _ in directives if d.startswith("gzip")]


def _gzip_settings():
    found = {}
    for name, args in _nginx_directives(_site_parts()["tls"]):
        if name.startswith("gzip"):
            assert name not in found, f"{name} is set twice"
            found[name] = args
    return found


@pytest.mark.parametrize(
    ("directive", "value"),
    [
        ("gzip", ["on"]),
        ("gzip_comp_level", ["5"]),
        ("gzip_min_length", ["1024"]),
        ("gzip_vary", ["on"]),
        ("gzip_proxied", ["any"]),
        ("gzip_types", ["text/css", "text/javascript", "image/svg+xml"]),
    ],
)
def test_given_the_tls_server_when_read_then_each_gzip_directive_has_its_value(directive, value):
    assert _gzip_settings()[directive] == value


def test_given_the_tls_server_when_read_then_no_other_gzip_directive_is_set():
    assert sorted(_gzip_settings()) == sorted(
        ["gzip", "gzip_comp_level", "gzip_min_length", "gzip_vary", "gzip_proxied", "gzip_types"]
    )


# API answers carry tokens next to reflected input (BREACH), an event stream stalls when compressed,
# text/html is compressed by nginx whatever the list says, and the rest is already compressed.
@pytest.mark.parametrize(
    "media_type",
    [
        "application/json",
        "application/problem+json",
        "application/json-patch+json",
        "application/x-www-form-urlencoded",
        "text/event-stream",
        "text/plain",
        "text/csv",
        "text/markdown",
        "text/html",
        "*",
        "image/png",
        "image/jpeg",
        "video/mp4",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "font/woff2",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ],
)
def test_given_the_gzip_types_when_read_then_an_excluded_type_is_absent(media_type):
    assert media_type not in _gzip_settings()["gzip_types"]


def test_given_the_tls_server_when_read_then_the_comment_says_why_json_is_left_out():
    comments = " ".join(
        line.strip().lstrip("# ")
        for line in _site_parts()["tls"].splitlines()
        if line.strip().startswith("#")
    )

    for words in ("application/json", "BREACH", "text/html", "deploy-compression-pins.test.cjs"):
        assert words in comments, words


STATIC_TYPES = ROOT / "web" / "tests" / "fixtures" / "deploy" / "static-content-types.json"
# Static types the pages load that are compressed already; nginx must not spend time on them.
ALREADY_COMPRESSED = {"image/png"}


def test_given_the_pages_static_types_when_compared_then_every_text_type_is_in_gzip_types():
    """The fixture is checked against the live Workbench and gateway answers by
    web/tests/deploy-compression-pins.test.cjs, so a renamed or new static type fails here."""
    pages = json.loads(STATIC_TYPES.read_text(encoding="utf-8"))
    served = {
        content_type.split(";")[0].strip()
        for page in pages.values()
        for content_type in page.values()
    }
    gzip_types = _gzip_settings()["gzip_types"]

    assert "text/html" in served
    text_types = served - {"text/html"} - ALREADY_COMPRESSED
    assert sorted(text_types) == sorted(gzip_types)
    assert not ALREADY_COMPRESSED & set(gzip_types)


# The site file's directives in order with their arguments, compression aside: what precedes the TLS
# server (the WebSocket upgrade map, the log format, and the HTTP server with the ACME root and the
# redirect target), then the TLS server with the WebSocket upgrade and unbuffered proxying. "default"
# and "''" are the two entries of the map block. Arguments are joined with single spaces.
SITE_DIRECTIVES = [
    "map $http_upgrade $threatlint_connection",
    "default upgrade",
    "'' close",
    "log_format threatlint_web '$remote_addr [$time_local] \"$request_method $uri $server_protocol\" ' "
    "'$status $body_bytes_sent \"$http_user_agent\"'",
    "server",
    "listen 80",
    "listen [::]:80",
    "server_name app.threatlint.dev",
    "location ^~ /.well-known/acme-challenge/",
    "root /var/www/letsencrypt",
    "default_type text/plain",
    "try_files $uri =404",
    "location /",
    "return 301 https://app.threatlint.dev$request_uri",
    "server",
]
TLS_DIRECTIVES = [
    "listen 443 ssl",
    "listen [::]:443 ssl",
    "server_name app.threatlint.dev",
    "server_tokens off",
    "ssl_certificate /etc/letsencrypt/live/app.threatlint.dev/fullchain.pem",
    "ssl_certificate_key /etc/letsencrypt/live/app.threatlint.dev/privkey.pem",
    "ssl_protocols TLSv1.2 TLSv1.3",
    "access_log /var/log/nginx/threatlint-web.access.log threatlint_web",
    "client_max_body_size 40m",
    "location /",
    "proxy_pass http://127.0.0.1:3000",
    "proxy_http_version 1.1",
    "proxy_set_header Host $host",
    "proxy_set_header Upgrade $http_upgrade",
    "proxy_set_header Connection $threatlint_connection",
    'proxy_set_header Proxy ""',
    "proxy_read_timeout 3600s",
    "proxy_send_timeout 3600s",
    "proxy_buffering off",
]


def test_given_the_site_file_when_compression_is_set_aside_then_every_directive_keeps_its_order():
    text = (NGINX / "threatlint-web.conf").read_text(encoding="utf-8")
    kept = [(d, args) for d, args in _nginx_directives(text) if not d.startswith("gzip")]
    tls = [
        " ".join([d, *args])
        for d, args in _nginx_directives(_tls_server(text))
        if not d.startswith("gzip")
    ]

    assert [" ".join([d, *args]) for d, args in kept] == SITE_DIRECTIVES + TLS_DIRECTIVES
    assert tls == TLS_DIRECTIVES


def test_given_an_unknown_host_when_nginx_answers_then_it_drops_the_connection():
    lines = [
        line.strip()
        for line in (NGINX / "default-server.conf").read_text(encoding="utf-8").splitlines()
    ]

    listens = [line for line in lines if line.startswith("listen ")]
    assert len(listens) == 4
    assert all("default_server" in line for line in listens)
    assert "server_name _;" in lines
    assert "ssl_reject_handshake on;" in lines
    assert "return 444;" in lines


# An approximation of Docker's matcher for the plain and "**/" patterns used here; the literal
# patterns are asserted as well so the pin does not rest on the matcher alone.
def _docker_ignored(path, patterns):
    for pattern in patterns:
        escaped = re.escape(pattern).replace(r"\*\*/", "(?:.*/)?").replace(r"\*", "[^/]*")
        if re.fullmatch(f"{escaped}(?:/.*)?", path):
            return True
    return False


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        ".env.production",
        "web/.env",
        "web/.env.local",
        "deploy/tls/server.pem",
        "keys/signing.key",
        "web/auth.json",
        "a/b/credentials.json",
        ".git/config",
        "web/node_modules/x/index.js",
    ],
)
def test_given_a_secret_bearing_path_when_the_image_builds_then_it_is_outside_the_context(path):
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    patterns = [line.strip() for line in lines if line.strip() and not line.startswith("#")]

    assert not [line for line in patterns if line.startswith("!")]
    assert _docker_ignored(path, patterns)


def test_given_the_dockerignore_when_read_then_the_secret_patterns_are_listed_literally():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    patterns = {line.strip() for line in lines}
    expected = {".git", ".env", ".env.*", "**/.env", "**/.env.*", "**/*.pem", "**/*.key"}
    expected |= {"**/auth.json", "**/credentials.json", "**/node_modules"}

    assert expected <= patterns


def test_given_the_dockerignore_matcher_when_a_shipped_file_is_checked_then_it_is_kept():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    patterns = [line.strip() for line in lines if line.strip() and not line.startswith("#")]

    assert not _docker_ignored("web/web-server.cjs", patterns)
    assert not _docker_ignored("src/threatlint/cli.py", patterns)

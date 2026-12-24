"""Feature: Sidekick bulk operations, its Workbench protocol and its HTTP clients.

Characterization pins for threatlint.sidekick ahead of the refactoring programme. ServiceNow
and Azure DevOps are fakes; nothing leaves the machine.
"""

import base64
import contextlib
import http.client
import http.server
import io
import json
import re
import socket
import threading
import types
import urllib.request
import zipfile

import pytest

from threatlint import ado_login, cli
from threatlint import servicenow as sn
from threatlint.sidekick import cli as sk_cli
from threatlint.sidekick import clients, ops, reports, store, xlsx

TABLE_PATH = f"/api/now/table/{sn.AVIT_TABLE}"


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    monkeypatch.setenv("THREATLINT_ADO_ORGANIZATIONS", "contoso,fabrikam")
    monkeypatch.setattr(ado_login, "organizations", lambda: [])
    return tmp_path


@pytest.fixture
def no_sigint(monkeypatch):
    """Keep cmd_sidekick from replacing pytest's own SIGINT handler in the main thread."""
    installed = []
    fake_signal = types.SimpleNamespace(
        SIGINT=sk_cli.signal.SIGINT, signal=lambda *a: installed.append(a)
    )
    monkeypatch.setattr(sk_cli, "signal", fake_signal)
    return installed


class TableSnow(clients.ServiceNow):
    """A ServiceNow whose AVIT table is a list; the real search/batch_patch code runs on it."""

    def __init__(self, rows):
        self.instance = "https://example.service-now.com"
        self.limit = contextlib.nullcontext()
        self.rows = rows
        self.queries = []
        self.batches = []

    def request(self, path, *, query=None, body=None, method=None):
        if path == "/api/now/v1/batch":
            self.batches.append(body)
            served = [{"id": r["id"], "status_code": 200} for r in body["rest_requests"]]
            return {"serviced_requests": served}, {}
        assert path == TABLE_PATH
        self.queries.append(query["sysparm_query"])
        offset = int(query["sysparm_offset"])
        limit = int(query["sysparm_limit"])
        page = self.rows[offset : offset + limit]
        return {"result": page}, {"X-Total-Count": str(len(self.rows))}

    def patched(self):
        out = []
        for batch in self.batches:
            for item in batch["rest_requests"]:
                body = json.loads(base64.b64decode(item["body"]))
                out.append((item["url"].rsplit("/", 1)[1], body))
        return out


def use_snow(monkeypatch, snow):
    monkeypatch.setattr(clients.ServiceNow, "from_config", classmethod(lambda cls, p=None: snow))


class TTY(io.StringIO):
    def isatty(self):
        return True


def sidekick(argv):
    return cli.build_parser().parse_args(["sidekick", *argv])


NO_SCOPE = [
    {"conditions": None},
    {"conditions": []},
    {"conditions": {}},
    {"conditions": None, "records": None},
    {},
]


@pytest.mark.parametrize(
    "scope", NO_SCOPE, ids=["missing", "empty", "empty-object", "no-records", "nothing"]
)
def test_given_no_conditions_and_no_records_when_closing_then_nothing_is_queried_or_closed(
    monkeypatch, scope
):
    monkeypatch.setattr(clients.ServiceNow, "from_config", lambda *a: pytest.fail("no call"))
    with pytest.raises(ops.SidekickError, match="^Closure conditions or records are required$"):
        ops.close_avits(reason="cleanup", **scope)
    with contextlib.closing(store.connect()) as db:
        assert db.execute("SELECT COUNT(*) FROM action_runs").fetchone()[0] == 0


@pytest.mark.parametrize(
    "stdin", ["", "{}", '{"conditions": []}', '{"conditions": null, "records": null}']
)
def test_given_an_avit_close_with_no_scope_on_stdin_when_run_then_it_fails_before_any_call(
    monkeypatch, capsys, no_sigint, stdin
):
    monkeypatch.setattr(clients.ServiceNow, "from_config", lambda *a: pytest.fail("no call"))
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    assert sk_cli.cmd_sidekick(sidekick(["avit-close", "--reason", "r", "--yes"])) == 1
    output = capsys.readouterr()
    assert output.err.strip().splitlines()[-1] == (
        "ERROR: Closure conditions or records are required"
    )
    assert output.out == ""


# Defect, pinned as it is today: reversal reopens every closed target to state 1 and active,
# ignoring the prior_state and prior_active the closure journalled.
def test_given_a_record_that_was_already_closed_when_reversed_then_it_is_reopened_anyway(
    monkeypatch,
):
    was_closed, was_open = "c" * 32, "0" * 32
    records = [
        {"sys_id": was_closed, "state": "3", "active": "false"},
        {"sys_id": was_open, "state": "1", "active": "true"},
    ]
    use_snow(monkeypatch, TableSnow([]))
    closed = ops.close_avits(reason="cleanup", records=records)
    with contextlib.closing(store.connect()) as db:
        sql = "SELECT sys_id, prior_state, prior_active FROM action_targets WHERE run_id=?"
        priors = {row["sys_id"]: tuple(row)[1:] for row in db.execute(sql, (closed["actionId"],))}
    assert priors == {was_closed: ("3", 0), was_open: ("1", 1)}
    snow = TableSnow([])
    use_snow(monkeypatch, snow)
    ops.reverse_closure(closed["actionId"], "undo")
    reopened = dict(snow.patched())
    assert reopened[was_closed] == {"state": 1, "active": True, "work_notes": "undo"}
    assert reopened[was_open] == {"state": 1, "active": True, "work_notes": "undo"}


WRITES = [
    (["avit-close", "--reason", "r"], '{"records": [{"sys_id": "a"}]}'),
    (["avit-reverse", "action-1", "--reason", "r"], ""),
    (["triage", "--project", "p", "--mode", "sast", "--rule", "x", "--note", "n"], ""),
]


@pytest.mark.parametrize("argv, stdin", WRITES, ids=["avit-close", "avit-reverse", "triage"])
def test_given_a_sidekick_write_without_yes_and_no_terminal_when_run_then_it_fails_closed(
    monkeypatch, capsys, no_sigint, argv, stdin
):
    monkeypatch.setattr(clients.ServiceNow, "from_config", lambda *a: pytest.fail("no call"))
    monkeypatch.setattr(ops.sp, "resolve_token", lambda *a: pytest.fail("no call"))
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    assert sk_cli.cmd_sidekick(sidekick(argv)) == 1
    output = capsys.readouterr()
    assert output.err.strip().splitlines()[-1] == "ERROR: Confirmation required: rerun with --yes"
    assert output.out == ""


@pytest.mark.parametrize("argv, stdin", WRITES, ids=["avit-close", "avit-reverse", "triage"])
def test_given_a_sidekick_write_answered_no_at_a_terminal_when_run_then_it_is_cancelled(
    monkeypatch, capsys, no_sigint, argv, stdin
):
    monkeypatch.setattr(clients.ServiceNow, "from_config", lambda *a: pytest.fail("no call"))
    monkeypatch.setattr(ops.sp, "resolve_token", lambda *a: pytest.fail("no call"))
    monkeypatch.setattr("sys.stdin", TTY(stdin))
    monkeypatch.setattr("builtins.input", lambda _question: "no")
    assert sk_cli.cmd_sidekick(sidekick(argv)) == 1
    assert capsys.readouterr().err.strip().splitlines()[-1] == "ERROR: Cancelled"


def test_given_a_successful_command_when_run_then_stdout_is_exactly_one_json_document(
    monkeypatch, capsys, no_sigint
):
    monkeypatch.setattr("sys.stdin", io.StringIO("api, Platform\n"))
    assert sk_cli.cmd_sidekick(sidekick(["loadout-save", "Team A"])) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    document = json.loads(lines[0])
    assert (document["name"], document["entries"], document["added"]) == ("Team A", 1, 1)
    assert len(no_sigint) == 1


def test_given_a_failing_command_when_run_then_stderr_has_an_error_line_and_stdout_is_empty(
    capsys, no_sigint
):
    assert sk_cli.cmd_sidekick(sidekick(["report", "Nope"])) == 1
    output = capsys.readouterr()
    assert output.err.strip() == "ERROR: No loadout named Nope"
    assert output.out == ""


def test_given_a_long_command_when_it_reports_progress_then_progress_is_json_lines_on_stderr(
    monkeypatch, capsys, no_sigint
):
    class FakeAdo:
        def __init__(self, organization):
            self.organization = organization

        def repositories(self):
            return [{"name": "api", "project": "Platform"}]

    monkeypatch.setattr(ops, "Ado", FakeAdo)
    monkeypatch.setattr("sys.stdin", io.StringIO("api\nmissing\n"))
    assert sk_cli.cmd_sidekick(sidekick(["find"])) == 0
    output = capsys.readouterr()
    progress = [json.loads(line) for line in output.err.splitlines()]
    assert progress == [
        {"type": "progress", "current": 1, "total": 2},
        {"type": "progress", "current": 2, "total": 2},
    ]
    result = json.loads(output.out.splitlines()[-1])
    assert [row["status"] for row in result["results"]] == ["found", "missing"]


def test_given_an_unknown_subcommand_when_dispatched_then_the_exit_code_is_two(no_sigint):
    args = types.SimpleNamespace(aws_profile=None, sk_command="nope", cancel_file="")
    assert sk_cli.cmd_sidekick(args) == 2


def test_given_a_worker_thread_when_sidekick_runs_then_the_sigint_install_is_tolerated(capsys):
    outcome = []

    def body():
        try:
            outcome.append(sk_cli.cmd_sidekick(sidekick(["orgs"])))
        except Exception as exc:  # noqa: BLE001 - the scenario is that nothing escapes
            outcome.append(exc)

    worker = threading.Thread(target=body)
    worker.start()
    worker.join(10)
    assert outcome == [0]
    assert json.loads(capsys.readouterr().out)["organizations"] == ["contoso", "fabrikam"]


def test_given_the_cancel_file_exists_when_watched_then_the_cancel_event_is_set(tmp_path):
    cancel_file = tmp_path / "cancel"
    cancel_file.write_text("", encoding="utf-8")
    cancel = threading.Event()
    sk_cli._watch_cancel(str(cancel_file), cancel)
    assert cancel.wait(5)


LONG_JOBS = [
    ("report", ["report", "Team A"], "", reports, "generate"),
    ("avit-close", ["avit-close", "--reason", "r", "--yes"], '{"records": []}', ops, "close_avits"),
    (
        "triage",
        ["triage", "--project", "p", "--mode", "sast", "--rule", "x", "--note", "n", "--yes"],
        "",
        ops,
        "bulk_triage",
    ),
]


def _stub_long_job(monkeypatch, stdin, module, name, body):
    monkeypatch.setattr(store, "loadouts", lambda: {"Team A": [{"repo": "api", "project": "P"}]})
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))

    def job(*_args, **kwargs):
        return body(kwargs["cancel"])

    monkeypatch.setattr(module, name, job)


@pytest.mark.parametrize("_id, argv, stdin, module, name", LONG_JOBS, ids=[j[0] for j in LONG_JOBS])
def test_given_a_cancel_file_when_a_long_job_runs_then_the_job_sees_its_cancel_event_set(
    monkeypatch, capsys, tmp_path, no_sigint, _id, argv, stdin, module, name
):
    cancel_file = tmp_path / "cancel"
    cancel_file.write_text("", encoding="utf-8")

    def body(cancel):
        return {"cancelled": cancel.wait(10)}

    _stub_long_job(monkeypatch, stdin, module, name, body)
    argv = [*argv, "--cancel-file", str(cancel_file)]
    assert sk_cli.cmd_sidekick(sidekick(argv)) == 0
    assert json.loads(capsys.readouterr().out) == {"cancelled": True}


@pytest.mark.parametrize("_id, argv, stdin, module, name", LONG_JOBS, ids=[j[0] for j in LONG_JOBS])
def test_given_a_long_job_when_sigint_arrives_then_the_jobs_cancel_event_is_set(
    monkeypatch, capsys, no_sigint, _id, argv, stdin, module, name
):
    def body(cancel):
        before = cancel.is_set()
        signum, handler = no_sigint[0]
        handler(signum, None)
        return {"before": before, "after": cancel.is_set()}

    _stub_long_job(monkeypatch, stdin, module, name, body)
    assert sk_cli.cmd_sidekick(sidekick(argv)) == 0
    assert no_sigint[0][0] == sk_cli.signal.SIGINT
    assert json.loads(capsys.readouterr().out) == {"before": False, "after": True}


@pytest.mark.parametrize("sheet", [None, "<worksheet><row>", "<!DOCTYPE a><worksheet/>"])
def test_given_an_import_of_an_unreadable_workbook_when_run_then_the_error_says_so(
    tmp_path, capsys, no_sigint, sheet
):
    path = tmp_path / "book.xlsx"
    path.write_text("repository,project\n", encoding="utf-8")
    if sheet:
        with zipfile.ZipFile(path, "w") as book:
            book.writestr("xl/worksheets/sheet1.xml", sheet)
    assert sk_cli.cmd_sidekick(sidekick(["import", str(path), "--loadout", "Team A"])) == 1
    assert capsys.readouterr().err.startswith("ERROR: Not a readable XLSX report: ")


def test_given_a_reversed_closure_when_reversed_again_then_it_raises_and_rolls_back():
    original = store.journal("avit_close", reason="r", succeeded=1, targets=[{"sys_id": "a"}])
    first = store.journal("avit_reopen", reason="u", targets=[{"sys_id": "a"}], reverses=original)
    with pytest.raises(ValueError, match=f"Action {original} was already reversed"):
        store.journal("avit_reopen", reason="again", targets=[{"sys_id": "b"}], reverses=original)
    with contextlib.closing(store.connect()) as db:
        kinds = [row["kind"] for row in db.execute("SELECT kind FROM action_runs")]
        target_ids = [row["sys_id"] for row in db.execute("SELECT sys_id FROM action_targets")]
        marked = db.execute(
            "SELECT reversed_by FROM action_runs WHERE id=?", (original,)
        ).fetchone()
    assert sorted(kinds) == ["avit_close", "avit_reopen"]
    assert sorted(target_ids) == ["a", "a"]
    assert marked["reversed_by"] == first


def _client(monkeypatch, tokens):
    calls = []

    def access_token(instance, client_id, client_secret):
        calls.append(instance)
        return tokens[len(calls) - 1]

    monkeypatch.setattr(clients.sn, "access_token", access_token)
    return clients.ServiceNow("https://example.service-now.com", "id", "secret"), calls


def _every_slot_taken(snow):
    """The one place that knows how the client holds its concurrency slots."""
    return snow.limit.acquire(blocking=False) is False


def test_given_many_parallel_calls_when_requesting_then_at_most_four_reach_servicenow(monkeypatch):
    snow, _calls = _client(monkeypatch, ["tok"])
    inside = []
    arrived = threading.Condition()
    release = threading.Event()

    def http(url, *, headers, data=None, method=None):
        with arrived:
            inside.append(url)
            arrived.notify_all()
        release.wait(10)
        return 200, {}, b"{}"

    monkeypatch.setattr(clients, "_http", http)
    workers = [threading.Thread(target=snow.request, args=("/api/now/x",)) for _ in range(5)]
    for worker in workers:
        worker.start()
    try:
        with arrived:
            assert arrived.wait_for(lambda: len(inside) >= 4, timeout=10)
        assert _every_slot_taken(snow)
        assert len(inside) == 4
    finally:
        release.set()
        for worker in workers:
            worker.join(10)
    assert len(inside) == 5


def test_given_two_calls_rejected_with_the_same_token_when_retried_then_it_is_refreshed_once(
    monkeypatch,
):
    snow, calls = _client(monkeypatch, ["t1", "t2", "t3"])
    both_rejected = threading.Barrier(2, timeout=10)
    seen = []

    def http(url, *, headers, data=None, method=None):
        seen.append(headers["Authorization"])
        if headers["Authorization"] == "Bearer t1":
            both_rejected.wait()
            raise clients.SidekickError("HTTP 401 from example.service-now.com: expired")
        return 200, {}, b'{"result": "ok"}'

    monkeypatch.setattr(clients, "_http", http)
    results = []
    workers = [
        threading.Thread(target=lambda: results.append(snow.request("/api/now/x")[0]))
        for _ in range(2)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(10)
    assert results == [{"result": "ok"}, {"result": "ok"}]
    assert len(calls) == 2
    assert sorted(seen) == ["Bearer t1", "Bearer t1", "Bearer t2", "Bearer t2"]


def test_given_a_token_rejected_twice_when_requesting_then_the_401_is_raised(monkeypatch):
    snow, calls = _client(monkeypatch, ["t1", "t2"])
    seen = []

    def http(url, *, headers, data=None, method=None):
        seen.append(headers["Authorization"])
        raise clients.SidekickError("HTTP 401 from example.service-now.com: no")

    monkeypatch.setattr(clients, "_http", http)
    with pytest.raises(clients.SidekickError, match="HTTP 401"):
        snow.request("/api/now/x")
    assert seen == ["Bearer t1", "Bearer t2"]
    assert len(calls) == 2


def _ado_http(monkeypatch):
    monkeypatch.setattr(
        clients.ado_login, "load", lambda organization, *_: ("synthetic-pat", "env")
    )

    def http(url, *, headers, data=None, method=None):
        if "/contoso/" in url:
            return 200, {}, b"<html><title>Sign in to your account</title></html>"
        if "_apis/projects" in url:
            return 200, {}, b'{"value": [{"name": "Platform"}]}'
        return 200, {}, b'{"value": [{"name": "api", "project": {"name": "Platform"}}]}'

    monkeypatch.setattr(clients, "_http", http)


def test_given_ado_answers_with_a_sign_in_page_when_called_then_the_pat_is_named_as_refused(
    monkeypatch,
):
    _ado_http(monkeypatch)
    with pytest.raises(clients.SidekickError) as error:
        clients.Ado("contoso")._get("_apis/projects")
    assert str(error.value) == "Azure DevOps did not accept the PAT for contoso"
    assert "synthetic-pat" not in str(error.value)


def test_given_one_organization_refuses_the_pat_when_finding_projects_then_it_is_skipped(
    monkeypatch,
):
    _ado_http(monkeypatch)
    result = ops.find_projects(["api"], ["contoso", "fabrikam"])
    assert result["results"] == [
        {"repo": "api", "project": "Platform", "organization": "fabrikam", "status": "found"}
    ]
    assert result["skipped"] == [
        {"organization": "contoso", "error": "Azure DevOps did not accept the PAT for contoso"}
    ]
    with pytest.raises(clients.SidekickError, match="No Azure DevOps organization could be read"):
        ops.find_projects(["api"], ["contoso"])


class _SignInRedirect(http.server.BaseHTTPRequestHandler):
    """Azure DevOps refusing a PAT: a 302 to a sign-in page, then the page itself."""

    def do_GET(self):  # noqa: N802 - http.server naming
        if self.path.startswith("/contoso/"):
            self.send_response(302)
            self.send_header("Location", "https://dev.azure.com/_signin")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"<html><title>Sign in to your account</title></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


@pytest.fixture
def ado_over_loopback(monkeypatch):
    """Route every HTTPS connection to a local server, below urllib's redirect handling.

    The _http seam sits above redirects, so it cannot see a change in how they are followed;
    this seam can. Proxies are disabled and any non-loopback connection fails the test.
    """
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SignInRedirect)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    class Loopback(http.client.HTTPConnection):
        def __init__(self, _host, *, timeout=None, **_tls):
            super().__init__("127.0.0.1", port, timeout=timeout)

    real_connect = socket.create_connection

    def loopback_only(address, *args, **kwargs):
        assert address[0] == "127.0.0.1", f"network connection to {address[0]}"
        return real_connect(address, *args, **kwargs)

    monkeypatch.setattr(http.client, "HTTPSConnection", Loopback)
    monkeypatch.setattr(socket, "create_connection", loopback_only)
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    monkeypatch.setattr(
        clients.ado_login, "load", lambda organization, *_: ("synthetic-pat", "env")
    )
    try:
        yield
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)


def test_given_ado_redirects_to_a_sign_in_page_when_called_then_the_refusal_names_the_redirect_status(
    ado_over_loopback,
):
    with pytest.raises(clients.SidekickError) as error:
        clients.Ado("contoso")._get("_apis/projects")
    assert str(error.value) == (
        "Azure DevOps did not accept the PAT for contoso "
        "(it redirected the request, HTTP 302, and the PAT was not sent on)"
    )
    assert "synthetic-pat" not in str(error.value)


@pytest.mark.parametrize(
    "project, repository",
    [("P^active=false", "api"), ("P", "api^ORactive=true"), ("P", "api\nactive=false")],
    ids=["project-caret", "repository-caret", "repository-newline"],
)
def test_given_a_loadout_value_with_a_query_separator_when_reporting_then_no_count_is_sent(
    project, repository
):
    ado = types.SimpleNamespace(branch_stats=lambda project, repo: [])
    snow = types.SimpleNamespace(count=lambda query: pytest.fail(f"query sent: {query}"))
    target = {"repo": repository, "project": project, "organization": "contoso"}
    with pytest.raises(clients.SidekickError, match=r"must not contain \^ or a line break"):
        reports.repo_row(target, ado, snow, 90)


def test_given_an_email_with_a_query_separator_when_looking_up_a_user_then_nothing_is_sent():
    snow = TableSnow([])
    snow.request = lambda *a, **k: pytest.fail("no ServiceNow call")
    with pytest.raises(clients.SidekickError, match="email must not contain"):
        snow.user("lead@example.com^active=false")


# ── Record paths: the sys_ids that sidekick puts into a ServiceNow URL path ───────────────────────────

FIRST_ID, SECOND_ID = "0123456789abcdef" * 2, "f" * 32
TRAVERSAL_ID = "x/../../sys_user/y"
CLOSE_BODY = {"state": 3, "active": False, "work_notes": "r"}


def test_given_valid_sys_ids_when_batch_patched_then_the_batch_request_is_byte_for_byte_the_same():
    snow = TableSnow([])
    outcome = snow.batch_patch([FIRST_ID, SECOND_ID], CLOSE_BODY, "threatlint_close_avits")
    assert outcome == {FIRST_ID: None, SECOND_ID: None}
    encoded = base64.b64encode(json.dumps(CLOSE_BODY).encode()).decode()
    headers = [
        {"name": "Content-Type", "value": "application/json"},
        {"name": "Accept", "value": "application/json"},
    ]
    assert json.dumps(snow.batches) == json.dumps(
        [
            {
                "batch_request_id": "threatlint_close_avits",
                "rest_requests": [
                    {
                        "id": str(index),
                        "exclude_response_headers": True,
                        "method": "PATCH",
                        "url": f"{TABLE_PATH}/{sys_id}",
                        "headers": headers,
                        "body": encoded,
                    }
                    for index, sys_id in enumerate([FIRST_ID, SECOND_ID])
                ],
            }
        ]
    )


def test_given_a_valid_manager_sys_id_when_the_user_is_looked_up_then_the_request_is_the_same():
    snow = TableSnow([])
    sent = []

    def request(path, *, query=None, body=None, method=None):
        sent.append((path, query, body, method))
        return {"result": {"sys_id": FIRST_ID, "name": "Lead"}}, {}

    snow.request = request
    assert snow.user_by_id(FIRST_ID) == {"sys_id": FIRST_ID, "name": "Lead"}
    assert sent == [
        (
            f"/api/now/table/sys_user/{FIRST_ID}",
            {"sysparm_fields": "sys_id,name,user_name,title,email,manager"},
            None,
            None,
        )
    ]


def test_given_a_record_with_a_path_in_its_sys_id_on_stdin_when_closed_then_only_valid_ids_reach_the_batch(
    monkeypatch, capsys, no_sigint
):
    snow = TableSnow([])
    use_snow(monkeypatch, snow)
    records = {"records": [{"sys_id": TRAVERSAL_ID}, {"sys_id": FIRST_ID}]}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(records)))
    assert sk_cli.cmd_sidekick(sidekick(["avit-close", "--reason", "r", "--yes"])) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["closed"], result["failed"]) == (1, 1)
    requests = [item for batch in snow.batches for item in batch["rest_requests"]]
    assert [(item["id"], item["url"]) for item in requests] == [("0", f"{TABLE_PATH}/{FIRST_ID}")]
    with contextlib.closing(store.connect()) as db:
        sql = "SELECT sys_id, error FROM action_targets WHERE run_id=? ORDER BY sys_id"
        targets = [tuple(row) for row in db.execute(sql, (result["actionId"],))]
    assert targets == [(FIRST_ID, None), (TRAVERSAL_ID, clients.MALFORMED_SYS_ID)]


@pytest.mark.parametrize("sys_id", [TRAVERSAL_ID, "A" * 32, "a" * 31, "a" * 32 + "\n", ""])
def test_given_only_malformed_ids_when_batch_patched_then_each_has_its_error_and_nothing_is_sent(
    sys_id,
):
    snow = TableSnow([])
    snow.request = lambda *a, **k: pytest.fail("no ServiceNow call")
    outcome = snow.batch_patch([sys_id], CLOSE_BODY, "threatlint_close_avits")
    assert outcome == {sys_id: "not a ServiceNow sys_id; no request was sent"}


@pytest.mark.parametrize("sys_id", [TRAVERSAL_ID, "A" * 32, "a" * 33, None, ""])
def test_given_a_malformed_manager_id_when_the_user_is_looked_up_then_no_such_user_and_no_request(
    sys_id,
):
    snow = TableSnow([])
    snow.request = lambda *a, **k: pytest.fail("no ServiceNow call")
    assert snow.user_by_id(sys_id) is None


def test_given_a_manager_with_a_malformed_id_when_the_chain_is_walked_then_it_stops_at_that_user():
    lead = {"sys_id": FIRST_ID, "name": "Lead", "title": "Engineer", "user_name": "l1"}
    snow = TableSnow([])
    snow.user = lambda email: {**lead, "email": email, "manager": {"value": TRAVERSAL_ID}}
    snow.request = lambda *a, **k: pytest.fail("no ServiceNow call")
    result = reports.ownership(snow, "l@example.com")
    assert [person["name"] for person in result["chain"]] == ["Lead"]
    assert (result["repoManager"], result["director"]) == ("", "")


def test_given_a_condition_value_with_a_line_break_when_building_a_query_then_it_is_refused():
    condition = {"field": "u_repository", "operator": "=", "value": "api\nactive=false"}
    with pytest.raises(clients.SidekickError, match="line break"):
        clients.build_query([condition])


@pytest.mark.parametrize("value", ["=1+1", "+cmd", "-2+3", "@SUM(A1)", "\tlead"])
def test_given_a_csv_value_with_a_formula_prefix_when_exported_then_it_is_defused(value):
    assert ops.csv_field(value) == "'" + value


@pytest.mark.parametrize("value", ["+cmd|' /C calc'!A0", "-2+3", "@SUM(A1:A9)", "=1+1"])
def test_given_a_workbook_text_with_a_formula_prefix_when_written_then_it_stays_text(
    tmp_path, value
):
    path = tmp_path / "r.xlsx"
    xlsx.write_xlsx(str(path), ["repository", "count"], [[value, 7]])
    with zipfile.ZipFile(path) as book:
        sheet = book.read("xl/worksheets/sheet1.xml").decode()
    assert "<f>" not in sheet
    assert re.search(r'<c r="A2"[^>]* t="inlineStr"', sheet)
    assert xlsx.read_xlsx(str(path))[1] == [value, 7]

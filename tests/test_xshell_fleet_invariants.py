"""Feature: detect-xshell fleet characterization (HTTP pin, paging, credentials, collect mode).

Pins today's behaviour of src/threatlint/detect_xshell/fleet.py with in-memory fakes: no network,
no SCM, no scanner, no model. Tokens are synthetic.
"""

from __future__ import annotations

import argparse
import http.client
import io
import base64
import json
import re
import threading
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path

import pytest

from threatlint.detect_xshell import fleet

ROOT = Path(__file__).resolve().parents[1]
GH = "https://api.github.com"
ADO = "https://dev.azure.com/contoso"
BB = "https://api.bitbucket.org"
DC = "https://bitbucket.corp.example"
GL = "https://gitlab.corp.example"
COMMIT = "c" * 40
TRUNCATED_NOTE = "The SCM truncated the file tree; very large repositories may be partly covered."


class Reply(io.BytesIO):
    def __init__(self, body, headers=None, status=200):
        super().__init__(body if isinstance(body, bytes) else json.dumps(body).encode())
        self.headers = Message()
        self.status = status
        self.read_sizes = []
        for key, value in (headers or {}).items():
            self.headers[key] = value

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Opener:
    def __init__(self, route):
        self.route = route
        self.requests = []
        self.replies = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        value = self.route(request.full_url)
        if isinstance(value, int):
            raise urllib.error.HTTPError(request.full_url, value, "err", Message(), None)
        self.replies.append(value)
        return value


def no_sleep(_seconds):
    return None


def gh_env(token="ghs_synthetic_fleet"):
    item = {"id": "gh1", "provider": "github", "token": token}
    return {fleet.CREDENTIALS_ENV: json.dumps({"connections": [item]})}


def connection_for(provider):
    return {
        "github": fleet.Connection("gh1", "github", "tok-synthetic", "", GH),
        "azure-devops": fleet.Connection("ado", "azure-devops", "tok-synthetic", "contoso", ADO),
        "bitbucket": fleet.Connection("bb", "bitbucket", "tok-synthetic", "acme", BB),
        "bitbucket-server": fleet.Connection("dc", "bitbucket-server", "tok-synthetic", "", DC),
        "gitlab": fleet.Connection("gl", "gitlab", "tok-synthetic", "", GL),
    }[provider]


def repo_for(provider):
    return {
        "github": fleet.Repo("github", "acme", "", "acme/web", "acme/web", "main"),
        "azure-devops": fleet.Repo("azure-devops", "contoso", "Retail", "Retail/web", "r1", "main"),
        "bitbucket": fleet.Repo("bitbucket", "acme", "", "acme/web", "u1", "main"),
        "bitbucket-server": fleet.Repo("bitbucket-server", "host", "PAY", "PAY/web", "7", "main"),
        "gitlab": fleet.Repo("gitlab", "gitlab.corp.example", "", "acme/web", "5", "main"),
    }[provider]


def target_for(provider):
    return fleet.Target(connection_for(provider), repo_for(provider), "main", COMMIT)


def number(url, pattern, default):
    match = re.search(pattern, url)
    return int(match.group(1)) if match else default


def endless_pages(provider):
    """A listing whose every page names a further page, the way a hostile or broken SCM might."""

    def bitbucket(url):
        page = number(url, r"&page=(\d+)", 1)
        base = url.split("&page=")[0]
        return Reply({"values": [], "next": f"{base}&page={page + 1}"})

    def server(url):
        start = number(url, r"start=(\d+)", 0)
        return Reply({"values": [], "isLastPage": False, "nextPageStart": start + 1})

    def gitlab(url):
        page = number(url, r"[?&]page=(\d+)", 1)
        return Reply([], {"x-next-page": str(page + 1)})

    return {"bitbucket": bitbucket, "bitbucket-server": server, "gitlab": gitlab}[provider]


def listing_then_raw(provider):
    """One allow-listed file in the tree listing; every other URL is a raw download."""
    listings = {
        "github": ("/git/trees/", {"tree": [{"path": "package.json", "type": "blob", "size": 2}]}),
        "azure-devops": (
            "recursionLevel=Full",
            {"value": [{"path": "/package.json", "gitObjectType": "blob"}]},
        ),
        "bitbucket": (
            "max_depth=50",
            {"values": [{"type": "commit_file", "path": "package.json", "size": 2}]},
        ),
        "bitbucket-server": ("/files?", {"values": ["package.json"], "isLastPage": True}),
        "gitlab": ("/repository/tree", [{"type": "blob", "path": "package.json"}]),
    }
    marker, listing = listings[provider]

    def route(url):
        return Reply(listing) if marker in url else Reply(b"{}")

    return route


def github_route(tree):
    def route(url):
        if url.startswith(f"{GH}/installation/repositories"):
            repo = {"full_name": "acme/web", "owner": {"login": "acme"}, "default_branch": "main"}
            return Reply({"repositories": [repo]})
        if url.startswith(f"{GH}/repos/acme/web/commits/main"):
            return Reply(b"a" * 40)
        if url.startswith(f"{GH}/repos/acme/web/git/trees/"):
            return Reply({"tree": [{"path": p, "type": "blob", "size": 10} for p in tree]})
        if url.startswith(f"{GH}/repos/acme/web/contents/"):
            return Reply(b'{"name": "synthetic"}')
        return 404

    return route


def collect(tmp_path, route, targets=None, **kwargs):
    opener = Opener(route)
    env = gh_env()
    api = fleet.client(fleet.load_connections(env)[0], opener, sleep=no_sleep)
    index = fleet.collect_fleet(
        targets or {"connections": [{"connection": "gh1"}]},
        str(tmp_path / "inputs"),
        environ=env,
        clients={"gh1": api},
        **kwargs,
    )
    return index, opener


def credential(provider, api_base):
    item = {"id": "x", "provider": provider, "token": "tok-synthetic", "apiBase": api_base}
    if provider in ("azure-devops", "bitbucket"):
        item["organization"] = "acme"
    return {fleet.CREDENTIALS_ENV: json.dumps({"connections": [item]})}


@pytest.mark.parametrize("provider", ["github", "azure-devops", "bitbucket", "bitbucket-server"])
@pytest.mark.parametrize(
    "api_base",
    [
        "http://scm.example",
        "https://user:pw@scm.example",
        "https://user@scm.example",
        "https://scm.example/api?x=1",
        "https://scm.example/api#frag",
        "https://",
    ],
)
def test_given_an_api_base_with_credentials_query_or_fragment_when_loaded_then_it_is_refused(
    provider, api_base
):
    with pytest.raises(fleet.FleetError) as error:
        fleet.load_connections(credential(provider, api_base))
    assert str(error.value) == "API base must be an https:// URL without credentials or query"


@pytest.mark.parametrize("provider", ["github", "azure-devops", "bitbucket", "bitbucket-server"])
@pytest.mark.parametrize(
    "api_base",
    [
        "https://:pw-synthetic@scm.example",
        "https://:@scm.example",
        "https://@scm.example",
        "https://:pw-synthetic@scm.example:8443/rest",
        "https://scm.example?",
        "https://scm.example/api?",
        "https://scm.example#",
        "https://scm.example/api#",
        "https://scm.example/?#",
        "https://scm.example/api?/",
    ],
)
def test_given_an_api_base_with_an_empty_userinfo_query_or_fragment_when_loaded_then_it_is_refused(
    provider, api_base
):
    with pytest.raises(fleet.FleetError) as error:
        fleet.load_connections(credential(provider, api_base))
    assert str(error.value) == "API base must be an https:// URL without credentials or query"
    assert "pw-synthetic" not in str(error.value)


@pytest.mark.parametrize(
    "provider,default",
    [("github", GH), ("azure-devops", "https://dev.azure.com/acme"), ("bitbucket", BB)],
)
def test_given_a_credential_without_an_api_base_when_loaded_then_its_provider_default_is_used(
    provider, default
):
    [connection] = fleet.load_connections(credential(provider, ""))
    assert (connection.provider, connection.api_base) == (provider, default)


@pytest.mark.parametrize(
    ("token_type", "header"),
    [
        ("", "Basic " + base64.b64encode(b":tok-synthetic").decode()),
        ("bearer", "Bearer tok-synthetic"),
    ],
    ids=["pat", "entra"],
)
def test_given_an_azure_devops_credential_when_its_client_is_built_then_its_token_type_picks_the_header(
    token_type, header
):
    item = {"id": "x", "provider": "azure-devops", "organization": "acme", "token": "tok-synthetic"}
    env = {
        fleet.CREDENTIALS_ENV: json.dumps(
            {"connections": [{**item, **({"tokenType": token_type} if token_type else {})}]}
        )
    }
    api = fleet.client(fleet.load_connections(env)[0], Opener(lambda _url: 404), sleep=no_sleep)
    assert api.http.headers["Authorization"] == header


def test_given_a_data_center_credential_without_an_api_base_when_loaded_then_it_is_refused():
    with pytest.raises(fleet.FleetError, match="Bitbucket Data Center needs its https:// base URL"):
        fleet.load_connections(credential("bitbucket-server", ""))


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/x",
        "http://evil.example/x",
        "https://api.github.com.evil.example/x",
        "@evil.example/x",
    ],
)
def test_given_a_url_off_the_api_host_when_requested_then_no_request_carries_the_credential(url):
    opener = Opener(lambda _url: Reply({"ok": True}))
    http = fleet.Http(GH, {"Authorization": "Bearer tok-synthetic"}, opener, sleep=no_sleep)
    with pytest.raises(fleet.FleetError, match="Refusing to send credentials to a different host"):
        http.get(url)
    assert opener.requests == []


# The host pin compares hostname only, never the port: a shared client must keep at least this
# check; tightening it to host and port is a behaviour change of its own.
def test_given_the_same_host_on_another_port_when_requested_then_the_credential_is_sent():
    opener = Opener(lambda _url: Reply({"ok": True}))
    base = "https://scm.example:8443"
    http = fleet.Http(base, {"Authorization": "Bearer tok-synthetic"}, opener, sleep=no_sleep)
    assert http.get("https://SCM.example:9443/x")[0] == {"ok": True}
    [request] = opener.requests
    assert request.full_url == "https://SCM.example:9443/x"
    assert request.get_header("Authorization") == "Bearer tok-synthetic"
    handler = fleet._SameHostRedirect()
    original = urllib.request.Request(f"{base}/api/v4/projects")
    moved = handler.redirect_request(
        original, None, 301, "Moved", Message(), "https://scm.example:9443/api"
    )
    assert moved is not None
    assert moved.full_url == "https://scm.example:9443/api"


@pytest.mark.parametrize(
    "make_reply",
    [
        lambda: Reply({"ok": True}, status=203),
        lambda: Reply(b"<html><title>Sign in</title></html>"),
        lambda: Reply(b""),
    ],
    ids=["http-203", "html-page", "empty-body"],
)
def test_given_a_sign_in_page_when_a_listing_is_fetched_then_it_is_a_401_without_retry(
    make_reply,
):
    opener = Opener(lambda _url: make_reply())
    http = fleet.Http(GH, {}, opener, sleep=lambda _s: pytest.fail("a sign-in page was retried"))
    with pytest.raises(fleet.HttpError) as error:
        http.get("/user")
    assert error.value.status == 401
    assert str(error.value) == "The SCM returned a sign-in page; the credential was not accepted"
    assert len(opener.requests) == 1


# Defect, pinned as it is today: raw downloads return before the status check, so an HTTP 203
# sign-in page reached through a file download is handed back as the file's text.
def test_given_a_raw_download_answered_by_a_203_page_when_fetched_then_its_text_is_returned():
    opener = Opener(lambda _url: Reply(b"<html>Sign in</html>", status=203))
    text, meta = fleet.Http(GH, {}, opener, sleep=no_sleep).get("/file", raw=True)
    assert text == "<html>Sign in</html>"
    assert meta["status"] == 203


@pytest.mark.parametrize(
    "provider", ["github", "azure-devops", "bitbucket", "bitbucket-server", "gitlab"]
)
def test_given_any_provider_when_a_tree_and_a_file_are_read_then_each_body_is_capped(provider):
    opener = Opener(listing_then_raw(provider))
    api = fleet.client(connection_for(provider), opener, sleep=no_sleep)
    source = api.source(target_for(provider))
    assert source.paths() == ["package.json"]
    assert opener.replies[-1].read_sizes == [20_000_001]
    assert source.read("package.json") == "{}"
    assert opener.replies[-1].read_sizes == [fleet.MAX_FILE_BYTES + 1]


def test_given_a_connection_when_its_client_is_chosen_then_each_provider_maps_to_its_class_and_an_unknown_one_is_refused():
    expected = {
        "github": fleet.GitHub,
        "azure-devops": fleet.AzureDevOps,
        "bitbucket": fleet.BitbucketCloud,
        "bitbucket-server": fleet.BitbucketServer,
        "gitlab": fleet.GitLab,
    }

    def no_request(url):
        pytest.fail(f"no request may be made: {url}")

    for provider, kind in expected.items():
        assert (
            type(fleet.client(connection_for(provider), Opener(no_request), sleep=no_sleep)) is kind
        )
    # A provider without a client is refused before any request, never sent to another provider's client.
    # load_connections refuses such a provider first; this gate must stay a literal, never catalog data.
    for provider in ("perforce", "GitHub", "azure-devops ", ""):
        unknown = fleet.Connection("p4", provider, "tok-synthetic", "contoso", ADO)
        with pytest.raises(fleet.FleetError) as raised:
            fleet.client(unknown, Opener(no_request), sleep=no_sleep)
        assert str(raised.value) == f"Unsupported source provider: {provider!r}"
        assert "tok-synthetic" not in str(raised.value)
    long = fleet.Connection("p4", "x" * 200, "tok-synthetic", "contoso", ADO)
    with pytest.raises(fleet.FleetError, match="^Unsupported source provider: 'x{40}'$"):
        fleet.client(long, Opener(no_request), sleep=no_sleep)


@pytest.mark.parametrize(
    "provider,kind",
    [
        (["github"], "list"),
        ({"github": "x"}, "dict"),
        ({"gitlab"}, "set"),
        (None, "NoneType"),
        (("github",), "tuple"),
        ({"token": "ghp-synthetic-token-0123"}, "dict"),
    ],
    ids=repr,
)
def test_given_a_provider_that_is_not_a_string_when_its_client_is_chosen_then_the_message_names_only_its_type(
    provider, kind
):
    def no_request(url):
        pytest.fail(f"no request may be made: {url}")

    unknown = fleet.Connection("p4", provider, "tok-synthetic", "contoso", ADO)
    with pytest.raises(fleet.FleetError) as raised:
        fleet.client(unknown, Opener(no_request), sleep=no_sleep)
    # A container's repr could carry part of a credential, so only a string provider is shown.
    assert str(raised.value) == f"Unsupported source provider of type {kind}"
    assert "tok-synthetic" not in str(raised.value)
    assert "ghp-synthetic" not in str(raised.value) and "github" not in str(raised.value)


def test_given_the_fleet_providers_when_the_client_and_default_api_tables_are_read_then_each_names_them():
    # A provider added to PROVIDERS (the catalog test asks for it when xshellFleet is true) needs a client, and a
    # default API base unless it has its own loader: load_connections sends GitLab to _gitlab_connection, which
    # takes the instance URL, so GitLab alone has no _DEFAULT_API entry.
    assert set(fleet._CLIENTS) == set(fleet.PROVIDERS), "detect_xshell/fleet.py: _CLIENTS"
    assert set(fleet._DEFAULT_API) == set(fleet.PROVIDERS) - {"gitlab"}, (
        "detect_xshell/fleet.py: _DEFAULT_API"
    )


def test_given_more_than_ten_thousand_github_pages_when_listing_then_every_page_is_followed():
    total = 10_050

    def route(url):
        page = number(url, r"&p=(\d+)$", 1)
        repo = {"full_name": f"acme/r{page}", "owner": {"login": "acme"}, "default_branch": "main"}
        link = f'<{GH}/installation/repositories?per_page=100&p={page + 1}>; rel="next"'
        return Reply({"repositories": [repo]}, {"Link": link} if page < total else {})

    opener = Opener(route)
    api = fleet.client(connection_for("github"), opener, sleep=no_sleep)
    assert len(list(api.repositories())) == total
    assert len(opener.requests) == total


def test_given_more_than_ten_thousand_azure_devops_ref_pages_when_listing_then_all_are_read():
    total = 10_050

    def route(url):
        page = number(url, r"continuationToken=(\d+)", 0)
        refs = {"value": [{"name": f"refs/heads/b{page}", "objectId": "a" * 40}]}
        more = {"x-ms-continuationtoken": str(page + 1)} if page + 1 < total else {}
        return Reply(refs, more)

    opener = Opener(route)
    api = fleet.client(connection_for("azure-devops"), opener, sleep=no_sleep)
    assert len(list(api.branches(repo_for("azure-devops")))) == total
    assert len(opener.requests) == total


def test_given_more_than_ten_thousand_azure_devops_project_pages_when_listing_then_all_are_read():
    total = 10_050

    def route(url):
        if "/_apis/projects" in url:
            page = number(url, r"continuationToken=(\d+)", 0)
            last = page + 1 == total
            more = {} if last else {"x-ms-continuationtoken": str(page + 1)}
            return Reply({"value": [{"name": "Retail"}] if last else []}, more)
        if "/Retail/_apis/git/repositories" in url:
            return Reply({"value": [{"id": "r1", "name": "web", "project": {"name": "Retail"}}]})
        # The organization-wide listing is over the 20 MB cap, so the project walk takes over.
        return Reply(b" " * 20_000_001)

    opener = Opener(route)
    api = fleet.client(connection_for("azure-devops"), opener, sleep=no_sleep)
    repos = list(api.repositories())
    assert [r.name for r in repos] == ["Retail/web"]
    project_pages = [r for r in opener.requests if "/_apis/projects" in r.full_url]
    assert len(project_pages) == total


@pytest.mark.parametrize(
    "provider, message",
    [
        ("bitbucket", "The Bitbucket listing exceeded the page limit"),
        ("bitbucket-server", "The Bitbucket listing exceeded the page limit"),
        ("gitlab", "The GitLab listing exceeded the page limit"),
    ],
)
def test_given_an_endless_repository_listing_when_listed_then_it_stops_at_ten_thousand_pages(
    provider, message
):
    opener = Opener(endless_pages(provider))
    api = fleet.client(connection_for(provider), opener, sleep=no_sleep)
    with pytest.raises(fleet.FleetError) as error:
        list(api.repositories())
    assert str(error.value) == message
    assert len(opener.requests) == 10_000


@pytest.mark.parametrize("provider", ["bitbucket", "bitbucket-server", "gitlab"])
def test_given_a_tree_longer_than_the_page_cap_when_scanned_then_it_is_marked_truncated(
    provider, monkeypatch
):
    monkeypatch.setattr(fleet, "MAX_TREE_PAGES", 2)
    opener = Opener(endless_pages(provider))
    api = fleet.client(connection_for(provider), opener, sleep=no_sleep)
    result = fleet.scan_target(target_for(provider), api)
    assert result["status"] == "not-applicable"
    assert result["error"] == ""
    assert TRUNCATED_NOTE in result["coverage"]
    assert len(opener.requests) == 2


@pytest.mark.parametrize("provider", ["bitbucket", "bitbucket-server", "gitlab"])
def test_given_a_tree_longer_than_the_page_cap_when_collected_then_the_entry_notes_it(
    provider, monkeypatch, tmp_path
):
    monkeypatch.setattr(fleet, "MAX_TREE_PAGES", 2)
    api = fleet.client(connection_for(provider), Opener(endless_pages(provider)), sleep=no_sleep)
    budget = fleet._Budget(1_000_000)
    result = fleet.collect_target(target_for(provider), api, str(tmp_path), "folder", budget)
    assert result["status"] == "not-applicable"
    assert TRUNCATED_NOTE in result["notes"]


@pytest.mark.parametrize(
    "page",
    [
        {"values": [], "isLastPage": False, "nextPageStart": 0},
        {"values": [], "isLastPage": False, "nextPageStart": "100"},
        {"values": [], "isLastPage": False},
        {"values": [], "nextPageStart": 100},
        {"values": [], "isLastPage": False, "links": {"next": "https://evil.example/rest"}},
    ],
    ids=["not-advancing", "text-start", "no-start", "no-last-flag", "response-link"],
)
def test_given_a_data_center_page_without_a_rising_start_when_listed_then_paging_stops(page):
    opener = Opener(lambda _url: Reply(page))
    api = fleet.client(connection_for("bitbucket-server"), opener, sleep=no_sleep)
    assert list(api.repositories()) == []
    assert [r.full_url for r in opener.requests] == [f"{DC}/rest/api/1.0/repos?limit=100&start=0"]


# Pinned as it is today (a serial cost, not a leak): Data Center resolves every repository's
# default branch while listing, before plan() applies the repository selection.
def test_given_a_data_center_selection_of_one_repository_when_planned_then_all_are_looked_up():
    repos = [{"id": n, "slug": slug, "project": {"key": "PAY"}} for n, slug in enumerate("abc")]

    def route(url):
        if url.startswith(f"{DC}/rest/api/1.0/repos?"):
            return Reply({"values": repos, "isLastPage": True})
        if url.endswith("/default-branch"):
            return Reply({"id": "refs/heads/main", "displayId": "main"})
        return 404

    opener = Opener(route)
    connection = connection_for("bitbucket-server")
    api = fleet.client(connection, opener, sleep=no_sleep)
    selection = fleet.Selection("dc", ["PAY/b"], "default")
    targets = fleet.plan([selection], [connection], 500, 50, clients={"dc": api})
    assert [(t.repo.name, t.branch) for t in targets] == [("PAY/b", "main")]
    lookups = [r.full_url for r in opener.requests if r.full_url.endswith("/default-branch")]
    assert len(lookups) == 3


def test_given_a_github_installation_whose_second_page_is_denied_when_listed_then_user_repos_win():
    def route(url):
        if url == f"{GH}/installation/repositories?per_page=100":
            repo = {"full_name": "acme/first", "owner": {"login": "acme"}}
            link = f'<{GH}/installation/repositories?per_page=100&page=2>; rel="next"'
            return Reply({"repositories": [repo]}, {"Link": link})
        if url.startswith(f"{GH}/installation/repositories"):
            return 403
        if url.startswith(f"{GH}/user/repos"):
            return Reply([{"full_name": "me/site", "owner": {"login": "me"}}])
        return 404

    api = fleet.client(connection_for("github"), Opener(route), sleep=no_sleep)
    assert [r.name for r in api.repositories()] == ["me/site"]


def offline_cli(monkeypatch, capsys):
    """Run the fleet CLI with an opener that records every connection and never opens a socket."""
    from threatlint.cli import build_parser
    from threatlint.detect_xshell import cli as xcli

    built = []

    class NoConnect(http.client.HTTPSConnection):
        def __init__(self, *args, **kwargs):
            built.append(self)
            super().__init__(*args, **kwargs)

        def connect(self):
            raise AssertionError("a socket was opened")

    class NoNetwork(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(NoConnect, req)

    def offline_opener(*handlers):
        return urllib.request.build_opener(*handlers, NoNetwork())

    monkeypatch.setattr(fleet, "_opener", offline_opener)
    args = build_parser().parse_args(["detect-xshell", "fleet", "--all", "--format", "json"])
    code = xcli.cmd_detect_xshell(args)
    captured = capsys.readouterr()
    return code, captured, built


@pytest.mark.parametrize("provider", ["github", "gitlab", "azure-devops"])
@pytest.mark.parametrize(
    "token",
    [
        "tok-synthetic-newline\n",
        "tok-synthetic-newline\r\n",
        "tok-synthetic-newline\r",
        "\ntok-synthetic-newline",
        "tok-synthetic\nnewline",
        "tok-synthetic\x00newline",
        " tok-synthetic-newline",
        "tok-synthetic-newline ",
        "tok-synthetic-newline\t",
    ],
    ids=["lf", "crlf", "cr", "leading-lf", "inner-lf", "nul", "leading-space", "space", "tab"],
)
def test_given_a_token_that_is_not_one_clean_line_when_the_cli_runs_then_it_is_refused_unquoted(
    token, provider, monkeypatch, capsys
):
    item = {"id": "c1", "provider": provider, "token": token, "organization": "contoso"}
    monkeypatch.setenv(fleet.CREDENTIALS_ENV, json.dumps({"connections": [item]}))
    with pytest.raises(fleet.FleetError) as refused:
        fleet.load_connections()
    assert "tok-synthetic" not in str(refused.value)
    code, captured, built = offline_cli(monkeypatch, capsys)
    assert code == 1
    assert captured.out == ""
    error = json.loads(captured.err)["error"]
    assert error.startswith("Credential 1:")
    assert "tok-synthetic" not in captured.err
    assert "newline" not in captured.err
    assert built == []


@pytest.mark.parametrize("token", ["tok-synthetic-saved\n", "tok-synthetic\r\nX-Injected: 1"])
def test_given_a_saved_token_that_is_not_one_line_when_the_cli_runs_then_it_is_never_printed(
    token, monkeypatch, capsys
):
    stub_saved_logins(monkeypatch, github=lambda **_kwargs: (token, "s"), bitbucket=lambda: [])
    monkeypatch.delenv(fleet.CREDENTIALS_ENV, raising=False)
    monkeypatch.delenv(fleet.LEGACY_CREDENTIALS_ENV, raising=False)
    from threatlint import ado_login, gitlab_login

    monkeypatch.setattr(ado_login, "organizations", lambda: [])
    monkeypatch.setattr(gitlab_login, "instances", lambda: [])
    code, captured, built = offline_cli(monkeypatch, capsys)
    assert code == 1
    assert "tok-synthetic" not in captured.err + captured.out
    assert "X-Injected" not in captured.err + captured.out
    with pytest.raises(fleet.FleetError) as refused:
        fleet.Http(GH, {"Authorization": f"Bearer {token}"})
    assert "tok-synthetic" not in str(refused.value)


def broken(*_args, **_kwargs):
    raise RuntimeError("broken saved login")


def stub_saved_logins(monkeypatch, *, github, bitbucket):
    from threatlint import ado_login, bitbucket_login, github_app, gitlab_login

    monkeypatch.delenv("THREATLINT_ADO_ORG", raising=False)
    monkeypatch.delenv("AZURE_DEVOPS_ORG", raising=False)
    monkeypatch.setattr(github_app, "github_token", github)
    monkeypatch.setattr(ado_login, "organizations", lambda: ["contoso"])
    monkeypatch.setattr(ado_login, "load", lambda org="", profile=None: ("ado-synthetic", "s"))
    monkeypatch.setattr(bitbucket_login, "targets", bitbucket)
    monkeypatch.setattr(
        bitbucket_login,
        "load",
        lambda provider, workspace="", base_url="": ("bb-synthetic", "dev@example.test", "s"),
    )
    monkeypatch.setattr(gitlab_login, "instances", lambda: ["https://gitlab.com"])
    monkeypatch.setattr(gitlab_login, "load", lambda base_url="": ("gl-synthetic", "s"))


def test_given_broken_github_and_bitbucket_logins_when_loading_then_the_others_still_load(
    monkeypatch,
):
    stub_saved_logins(monkeypatch, github=broken, bitbucket=broken)
    found = [(c.id, c.provider) for c in fleet.load_connections({})]
    assert found == [
        ("azure-devops:contoso", "azure-devops"),
        ("gitlab:https://gitlab.com", "gitlab"),
    ]


def test_given_every_saved_login_when_loading_then_the_order_is_github_ado_bitbucket_gitlab(
    monkeypatch,
):
    stub_saved_logins(
        monkeypatch,
        github=lambda **_kwargs: ("ghs-synthetic", "env"),
        bitbucket=lambda: [{"provider": "bitbucket", "workspace": "Acme"}],
    )
    found = [c.id for c in fleet.load_connections({})]
    assert found == [
        "github",
        "azure-devops:contoso",
        "bitbucket:acme",
        "gitlab:https://gitlab.com",
    ]


ENV_BB_TOKEN = "bb-environment-synthetic"
DC_A = "https://bb-a.corp.example"
DC_B = "https://bb-b.corp.example"


def saved_bitbucket_logins(monkeypatch, tmp_path, *, env_url=""):
    """Only Bitbucket logins, from the real bitbucket_login and a private file store, plus the env token."""
    from threatlint import ado_login, bitbucket_login, github_app, gitlab_login

    for name in ("THREATLINT_ADO_ORG", "AZURE_DEVOPS_ORG", bitbucket_login.ENV_EMAIL):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(github_app, "github_token", lambda **_kwargs: ("", ""))
    monkeypatch.setattr(ado_login, "organizations", lambda: [])
    monkeypatch.setattr(gitlab_login, "instances", lambda: [])
    monkeypatch.setattr(bitbucket_login, "store_path", lambda: tmp_path / "bitbucket.json")
    monkeypatch.setenv("THREATLINT_NO_KEYRING", "1")
    monkeypatch.setenv(bitbucket_login.ENV_TOKEN, ENV_BB_TOKEN)
    if env_url:
        monkeypatch.setenv(bitbucket_login.ENV_URL, env_url)
    else:
        monkeypatch.delenv(bitbucket_login.ENV_URL, raising=False)
    return bitbucket_login


def tokens_by_id(connections):
    return {connection.id: connection.token for connection in connections}


def test_given_an_env_token_and_no_url_when_a_saved_data_center_login_loads_then_it_keeps_its_saved_token(
    monkeypatch, tmp_path
):
    bl = saved_bitbucket_logins(monkeypatch, tmp_path)
    bl.save("bitbucket-server", "saved-b-synthetic", base_url=DC_B)
    found = tokens_by_id(fleet.load_connections({}))
    assert found == {f"bitbucket-server:{DC_B}": "saved-b-synthetic"}
    assert ENV_BB_TOKEN not in found.values()


def test_given_an_env_url_for_server_a_when_saved_logins_load_then_only_server_a_carries_the_env_token(
    monkeypatch, tmp_path
):
    bl = saved_bitbucket_logins(monkeypatch, tmp_path, env_url=DC_A)
    bl.save("bitbucket-server", "saved-a-synthetic", base_url=DC_A)
    bl.save("bitbucket-server", "saved-b-synthetic", base_url=DC_B)
    bl.save("bitbucket", "saved-cloud-synthetic", workspace="acme")
    assert tokens_by_id(fleet.load_connections({})) == {
        f"bitbucket-server:{DC_A}": ENV_BB_TOKEN,
        f"bitbucket-server:{DC_B}": "saved-b-synthetic",
        "bitbucket:acme": "saved-cloud-synthetic",
    }


@pytest.mark.parametrize("flag", ["--token", "--credentials", "--password", "--pat"])
def test_given_a_credential_flag_on_the_command_line_when_parsed_then_argparse_rejects_it(flag):
    from threatlint.cli import build_parser

    with pytest.raises(SystemExit) as stop:
        build_parser().parse_args(["detect-xshell", "fleet", "--all", flag, "tok-synthetic"])
    assert stop.value.code == 2


def subcommand(parser, name):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction) and name in action.choices:
            return action.choices[name]
    raise AssertionError(f"no subcommand {name}")


@pytest.mark.parametrize("name", ["fleet", "scan"])
def test_given_the_detect_xshell_options_when_listed_then_none_takes_a_credential(name):
    from threatlint.cli import build_parser

    command = subcommand(subcommand(build_parser(), "detect-xshell"), name)
    options = [o for action in command._actions for o in action.option_strings]
    assert options
    credential = re.compile(r"token|cred|secret|passw|key|(^|-)pat($|-)")
    assert [o for o in options if credential.search(o)] == []


def test_given_the_provider_lists_when_compared_then_python_cli_help_and_workbench_agree(capsys):
    from threatlint.cli import build_parser

    source = (ROOT / "web" / "lib" / "two-shell-fleet.cjs").read_text(encoding="utf-8")
    # The list may be declared bare or frozen where it is declared (Object.freeze([...])).
    match = re.search(r"const SCAN_PROVIDERS = (?:Object\.freeze\()?\[([^\]]*)\]", source)
    assert match, "web/lib/two-shell-fleet.cjs no longer declares const SCAN_PROVIDERS as a list"
    declared = match.group(1)
    assert re.findall(r"'([^']+)'", declared) == list(fleet.PROVIDERS)
    with pytest.raises(SystemExit):
        build_parser().parse_args(["detect-xshell", "fleet", "--help"])
    help_text = " ".join(capsys.readouterr().out.split())
    assert f"({', '.join(fleet.PROVIDERS)})" in help_text


@pytest.mark.parametrize(
    "targets, message",
    [
        ({"maxTargets": 0}, "maxTargets must be 1-1000"),
        ({"maxTargets": 1001}, "maxTargets must be 1-1000"),
        ({"maxTargets": "many"}, "maxTargets must be an integer"),
        ({"maxTargets": 0, "connections": "all"}, "connections must be a list"),
    ],
)
def test_given_invalid_limits_when_collecting_then_nothing_else_happens_first(
    targets, message, monkeypatch, tmp_path
):
    monkeypatch.setattr(fleet, "_saved_connections", lambda: pytest.fail("credentials were read"))
    with pytest.raises(fleet.FleetError, match=message):
        fleet.collect_fleet(targets, str(tmp_path / "inputs"), environ={})
    assert not (tmp_path / "inputs").exists()


def test_given_no_credentials_when_collecting_then_the_folder_is_not_created(monkeypatch, tmp_path):
    monkeypatch.setattr(fleet, "_saved_connections", lambda: [])
    with pytest.raises(fleet.FleetError) as error:
        fleet.collect_fleet({}, str(tmp_path / "inputs"), environ={})
    assert (
        str(error.value)
        == "No SCM credentials are available. Connect a source in ThreatLint first."
    )
    assert not (tmp_path / "inputs").exists()


def test_given_a_non_empty_folder_when_collecting_then_no_request_is_made(tmp_path):
    folder = tmp_path / "inputs"
    folder.mkdir()
    (folder / "keep.txt").write_text("mine", encoding="utf-8")
    opener = Opener(github_route(["package.json"]))
    env = gh_env()
    api = fleet.client(fleet.load_connections(env)[0], opener, sleep=no_sleep)
    with pytest.raises(fleet.FleetError, match="The collection folder must be empty"):
        fleet.collect_fleet({}, str(folder), environ=env, clients={"gh1": api})
    assert opener.requests == []
    assert sorted(p.name for p in folder.iterdir()) == ["keep.txt"]


def test_given_a_collection_when_the_done_event_fires_then_index_json_is_already_written(tmp_path):
    seen = []

    def progress(event):
        if event["event"] == "done":
            seen.append((tmp_path / "inputs" / fleet.INDEX_FILE).is_file())

    collect(tmp_path, github_route(["package.json"]), progress=progress)
    assert seen == [True]


UNSAFE_PATHS = [
    "evil\\..\\x/package.json",
    "C:/package.json",
    "web/data:stream/package.json",
    "web\x00/package.json",
    "/etc/package.json",
    "web//package.json",
    "./package.json",
    "web/./pom.xml",
]


def test_given_windows_unsafe_tree_paths_when_collecting_then_none_is_downloaded_or_written(
    tmp_path,
):
    index, opener = collect(tmp_path, github_route(["package.json", *UNSAFE_PATHS]))
    [result] = index["results"]
    assert result["files"] == ["package.json"]
    assert {s["path"] for s in result["skipped"]} == set(UNSAFE_PATHS)
    assert {s["reason"] for s in result["skipped"]} == {"unsupported path"}
    downloads = [r.full_url for r in opener.requests if "/contents/" in r.full_url]
    assert downloads == [f"{GH}/repos/acme/web/contents/package.json?ref={'a' * 40}"]
    root = tmp_path / "inputs"
    written = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    folder = "github/acme/web/main"
    expected = ["index.json", f"{folder}/{fleet.TREE_FILE}", f"{folder}/package.json"]
    assert written == sorted(expected)


def test_given_a_collected_tree_when_listed_then_the_listing_uses_lf_newlines(tmp_path):
    collect(tmp_path, github_route(["package.json", "src/app.ts"]))
    listing = (tmp_path / "inputs" / "github/acme/web/main" / fleet.TREE_FILE).read_bytes()
    assert listing == b"package.json\nsrc/app.ts\n"


def test_given_a_file_that_cannot_be_written_when_collecting_then_it_becomes_a_skipped_entry(
    tmp_path,
):
    index, _opener = collect(tmp_path, github_route(["package.json", "package.json/pom.xml"]))
    [result] = index["results"]
    assert result["status"] == "collected"
    assert result["files"] == ["package.json"]
    assert result["skipped"] == [{"path": "package.json/pom.xml", "reason": "could not be written"}]


class EmptySource:
    truncated = False

    def paths(self):
        return []

    def size(self, _path):
        return None

    def read(self, _path):
        raise AssertionError("nothing should be read")


class FakeApi:
    """Four repositories; the first one's tree is held back until the last one has reported."""

    def __init__(self, names, gate, failing=()):
        self.names = names
        self.gate = gate
        self.failing = failing
        self.waited = None

    def repositories(self):
        for name in self.names:
            yield fleet.Repo("github", "acme", "", name, name, "main")

    def branches(self, _repo):
        return iter(())

    def commit(self, _repo, _branch):
        return "a" * 40

    def source(self, target):
        if target.repo.name in self.failing:
            raise RuntimeError("detail ghs_synthetic_detail")
        if target.repo.name == self.names[0]:
            self.waited = self.gate.wait(10)
        return EmptySource()


def run_mode(mode, tmp_path, api, progress):
    targets = {"connections": [{"connection": "gh1"}]}
    if mode == "scan":
        return fleet.run_fleet(
            targets, workers=4, progress=progress, environ=gh_env(), clients={"gh1": api}
        )
    return fleet.collect_fleet(
        targets,
        str(tmp_path / "inputs"),
        workers=4,
        progress=progress,
        environ=gh_env(),
        clients={"gh1": api},
    )


@pytest.mark.parametrize("mode", ["scan", "collect"])
def test_given_targets_finishing_out_of_order_when_run_then_results_keep_plan_order(mode, tmp_path):
    names = ["acme/r0", "acme/r1", "acme/r2", "acme/r3"]
    gate = threading.Event()
    events = []

    def progress(event):
        events.append(event)
        if event.get("repository") == names[-1]:
            gate.set()

    api = FakeApi(names, gate)
    doc = run_mode(mode, tmp_path, api, progress)
    assert api.waited is True
    assert [r["repository"] for r in doc["results"]] == names
    assert events[0] == {"event": "plan", "total": 4}
    assert events[-1] == {"event": "done"}
    reported = [e for e in events if e["event"] == "target"]
    assert [e["index"] for e in reported] == [1, 2, 3, 4]
    order = [e["repository"] for e in reported]
    assert order.index("acme/r3") < order.index("acme/r0")


@pytest.mark.parametrize("mode", ["scan", "collect"])
def test_given_an_unexpected_error_in_one_target_when_run_then_only_its_type_is_reported(
    mode, tmp_path
):
    names = ["acme/r0", "acme/r1"]
    gate = threading.Event()
    gate.set()
    api = FakeApi(names, gate, failing=("acme/r1",))
    doc = run_mode(mode, tmp_path, api, None)
    by_repo = {r["repository"]: r for r in doc["results"]}
    assert by_repo["acme/r1"]["status"] == "error"
    assert by_repo["acme/r1"]["error"] == "unexpected RuntimeError"
    assert by_repo["acme/r0"]["status"] == "not-applicable"
    assert "ghs_synthetic_detail" not in json.dumps(doc)


def _tree_then(provider, failure):
    """The first tree page names a further page; every later request meets the failure."""
    pages = endless_pages(provider)
    calls = []

    def route(url):
        calls.append(url)
        if len(calls) == 1:
            return pages(url)
        if isinstance(failure, int):
            return failure
        raise failure

    return route


@pytest.mark.parametrize("provider", ["bitbucket", "bitbucket-server", "gitlab"])
def test_given_an_http_error_mid_tree_when_scanned_then_it_is_an_error_not_truncation(provider):
    api = fleet.client(connection_for(provider), Opener(_tree_then(provider, 404)), sleep=no_sleep)
    with pytest.raises(fleet.HttpError) as error:
        api.source(target_for(provider))
    assert error.value.status == 404
    api = fleet.client(connection_for(provider), Opener(_tree_then(provider, 404)), sleep=no_sleep)
    result = fleet.scan_target(target_for(provider), api)
    assert result["status"] == "error"
    assert result["error"] == "not found or no access (HTTP 404)"
    assert TRUNCATED_NOTE not in json.dumps(result)


@pytest.mark.parametrize("provider", ["bitbucket", "bitbucket-server", "gitlab"])
def test_given_an_unreachable_host_whose_reason_says_page_limit_when_scanned_then_it_is_an_error(
    provider,
):
    failure = urllib.error.URLError("proxy page limit reached")
    api = fleet.client(
        connection_for(provider), Opener(_tree_then(provider, failure)), sleep=no_sleep
    )
    with pytest.raises(fleet.FleetError) as error:
        api.source(target_for(provider))
    assert not isinstance(error.value, fleet.PageLimitExceeded)
    assert str(error.value).endswith(": proxy page limit reached")


@pytest.mark.parametrize("provider", ["bitbucket", "bitbucket-server", "gitlab"])
def test_given_an_endless_listing_when_it_stops_then_the_error_is_a_page_limit_fleet_error(
    provider,
):
    api = fleet.client(connection_for(provider), Opener(endless_pages(provider)), sleep=no_sleep)
    with pytest.raises(fleet.PageLimitExceeded) as error:
        list(
            api._pages("/x?pagelen=1", limit=3)
            if provider == "bitbucket"
            else api._paged("/x", limit=3)
        )
    assert isinstance(error.value, fleet.FleetError)

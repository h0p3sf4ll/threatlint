"""Feature: the Workbench sandbox bridge removes every echoed credential from its result.

The Workbench sandbox (web/lib/runtime-sandbox.cjs) redacts the same credential keys again in
Node; these scenarios pin the Python side of that pair with a fake provider and no Docker.
"""

import base64
import json

import pytest

from threatlint import runtime_workbench as bridge

REDACTED = "<redacted credential>"


class EchoProvider:
    """Answers every probe with a body that echoes the configured text."""

    def __init__(self, echo):
        self.echo = echo

    def provision(self, state, plan):
        pass

    def deploy(self, state):
        pass

    def run_tests(self, state):
        return {"tests": {"status": "PASSED"}}

    def probe(self, state, requests):
        return [
            {"id": request["id"], "status": 200, "headers": [], "body": self.echo}
            for request in requests
        ]

    def teardown(self, state):
        state["teardown"] = {"remaining": []}


def scan_config(tmp_path, auth, roles=()):
    repo = tmp_path / "source"
    repo.mkdir()
    (repo / "package.json").write_text('{"scripts":{"start":"node app.js"}}', encoding="utf-8")
    return {
        "repoPath": str(repo),
        "paths": ["/"],
        "auth": auth,
        "roles": list(roles),
        "limits": {"maxRequests": 20, "timeoutMs": 1000},
    }


def bodies(result):
    return [response["body"] for response in result["responses"]]


@pytest.mark.parametrize(
    ("auth", "secret"),
    [
        ({"type": "bearer", "token": "token-synthetic"}, "token-synthetic"),
        (
            {"type": "basic", "username": "u", "password": 'pass"word-synthetic'},
            'pass"word-synthetic',
        ),
        ({"type": "cookie", "cookie": "sid=cookie-synthetic"}, "sid=cookie-synthetic"),
        (
            {"type": "api-key", "name": "X-Key", "value": "key-synthetic", "location": "header"},
            "key-synthetic",
        ),
        ({"type": "headers", "headers": {"X-Synthetic": "hdr\\synthetic"}}, "hdr\\synthetic"),
    ],
    ids=["token", "password", "cookie", "value", "header"],
)
def test_given_an_echoed_credential_when_the_bridge_runs_then_the_body_is_redacted(
    tmp_path, auth, secret
):
    result = bridge.run(scan_config(tmp_path, auth), provider=EchoProvider(f"echo {secret}"))
    assert bodies(result) == [f"echo {REDACTED}"]
    assert secret not in json.dumps(result)


def test_given_a_secret_that_prefixes_another_when_redacted_then_the_longer_goes_first(tmp_path):
    auth = {"type": "bearer", "token": "prefix-secret"}
    roles = [
        {
            "label": "reader",
            "auth": {"type": "basic", "username": "u", "password": "prefix-secret-tail"},
        }
    ]
    provider = EchoProvider("prefix-secret-tail and prefix-secret")
    result = bridge.run(scan_config(tmp_path, auth, roles), provider=provider)
    # Shortest-first would leave "<redacted credential>-tail" in the first body.
    assert bodies(result) == [f"{REDACTED} and {REDACTED}"] * 2


def test_given_a_basic_password_when_echoed_then_the_username_is_kept(tmp_path):
    auth = {"type": "basic", "username": "visible-user", "password": "hidden-password"}
    provider = EchoProvider("visible-user hidden-password")
    result = bridge.run(scan_config(tmp_path, auth), provider=provider)
    assert bodies(result) == [f"visible-user {REDACTED}"]


class ScriptedProvider(EchoProvider):
    """Answers the probe with fixed responses (the same list whatever was requested)."""

    def __init__(self, responses):
        super().__init__("")
        self.responses = responses

    def probe(self, state, requests):
        return json.loads(json.dumps(self.responses))


def test_given_a_one_character_credential_when_the_bridge_runs_then_numbers_and_ids_keep_their_shape(
    tmp_path,
):
    # Only string values are redacted: the credential '1' leaves the status 201 a number, and the response id "1",
    # the bridge's own request index, is never touched.
    responses = [
        {"id": "0", "status": 201, "headers": [], "body": "created 1"},
        {"id": "1", "status": 404, "elapsed_ms": 1, "body": "missing"},
    ]
    auth = {"type": "api-key", "name": "X-Key", "value": "1", "location": "header"}
    config = scan_config(tmp_path, auth)
    config["paths"] = ["/a", "/b"]  # the bridge issues ids "0" and "1"
    result = bridge.run(config, provider=ScriptedProvider(responses))
    assert result["responses"] == [
        {"id": "0", "status": 201, "headers": [], "body": f"created {REDACTED}"},
        {"id": "1", "status": 404, "elapsed_ms": 1, "body": "missing"},
    ]


def test_given_a_password_that_is_a_digit_when_the_bridge_runs_then_every_response_id_is_kept(
    tmp_path,
):
    # The bridge numbers its requests itself and the Workbench joins a response to its identity by the raw id, so a
    # credential that is a digit string never rewrites an id; it is still redacted inside the body.
    config = scan_config(tmp_path, {"type": "basic", "username": "dev", "password": "1"})
    config["paths"] = ["/a", "/b", "/c"]
    result = bridge.run(config, provider=EchoProvider("saw 1"))
    assert list(result["identities"]) == ["0", "1", "2"]
    assert [response["id"] for response in result["responses"]] == ["0", "1", "2"]
    assert bodies(result) == [f"saw {REDACTED}"] * 3


def test_given_an_id_nested_inside_a_response_when_the_bridge_runs_then_only_the_top_level_id_is_kept(
    tmp_path,
):
    # Only the response's own top-level id is the bridge's request index: an id inside a body is data.
    responses = [{"id": "1", "status": 200, "body": {"id": "1", "items": [{"id": "x1"}]}}]
    auth = {"type": "api-key", "name": "X-Key", "value": "1", "location": "header"}
    config = scan_config(tmp_path, auth)
    config["paths"] = ["/a", "/b"]  # the bridge issues ids "0" and "1"
    result = bridge.run(config, provider=ScriptedProvider(responses))
    assert result["responses"] == [
        {
            "id": "1",
            "status": 200,
            "body": {"id": REDACTED, "items": [{"id": f"x{REDACTED}"}]},
        }
    ]


@pytest.mark.parametrize("password", ["status", "body", "id", "error", "test"])
def test_given_a_credential_equal_to_a_response_key_when_the_bridge_runs_then_every_key_is_kept(
    tmp_path, password
):
    # A development password that equals a key never renames it; it is redacted only inside string values.
    responses = [
        {"id": "0", "status": 200, "headers": [["X-Note", password]], "body": f"{password} ok"},
        {"id": "1", "error": "TimeoutError: test", "ok": True, "reason": None},
    ]
    auth = {"type": "basic", "username": "dev", "password": password}
    result = bridge.run(scan_config(tmp_path, auth), provider=ScriptedProvider(responses))
    first, second = result["responses"]
    assert list(first) == ["id", "status", "headers", "body"]
    assert (first["status"], first["headers"], first["body"]) == (
        200,
        [["X-Note", REDACTED]],
        f"{REDACTED} ok",
    )
    assert list(second) == ["id", "error", "ok", "reason"]
    assert (second["ok"], second["reason"]) == (True, None)
    error = f"TimeoutError: {REDACTED}" if password == "test" else "TimeoutError: test"
    assert second["error"] == error


# Credentials that need JSON escaping: a double quote, a backslash, and a non-ASCII character built in code.
ESCAPED = [
    'quote"synthetic',
    "back" + chr(0x5C) + "slash-synthetic",
    "caf" + chr(0xE9) + "-synthetic",
]


@pytest.mark.parametrize("secret", ESCAPED, ids=["quote", "backslash", "non-ascii"])
def test_given_a_credential_that_needs_json_escaping_when_echoed_then_the_body_and_header_value_are_redacted(
    tmp_path, secret
):
    responses = [
        {
            "id": "0",
            "status": 200,
            "headers": [["X-Echo", f"saw {secret}"]],
            "body": f"echo {secret}",
        }
    ]
    auth = {"type": "api-key", "name": "X-Key", "value": secret, "location": "header"}
    result = bridge.run(scan_config(tmp_path, auth), provider=ScriptedProvider(responses))
    assert result["responses"] == [
        {
            "id": "0",
            "status": 200,
            "headers": [["X-Echo", f"saw {REDACTED}"]],
            "body": f"echo {REDACTED}",
        }
    ]
    assert secret not in json.dumps(result, ensure_ascii=False)


def test_given_a_foreign_response_id_that_contains_the_credential_when_the_bridge_runs_then_the_id_is_redacted(
    tmp_path,
):
    # Only an id the bridge issued itself is kept raw; any other id the provider returns is redacted like data.
    responses = [{"id": "id-token-synthetic-0", "status": 200, "headers": [], "body": "ok"}]
    auth = {"type": "bearer", "token": "token-synthetic"}
    result = bridge.run(scan_config(tmp_path, auth), provider=ScriptedProvider(responses))
    assert [response["id"] for response in result["responses"]] == [f"id-{REDACTED}-0"]
    assert "token-synthetic" not in json.dumps(result)


@pytest.mark.parametrize(
    ("foreign", "expected"),
    [
        (["token-synthetic"], [REDACTED]),
        ({"token": "token-synthetic"}, {"token": REDACTED}),
    ],
    ids=["list", "object"],
)
def test_given_a_non_string_response_id_that_holds_the_credential_when_the_bridge_runs_then_it_is_redacted(
    tmp_path, foreign, expected
):
    responses = [{"id": foreign, "status": 200, "headers": [], "body": "ok"}]
    auth = {"type": "bearer", "token": "token-synthetic"}
    result = bridge.run(scan_config(tmp_path, auth), provider=ScriptedProvider(responses))
    assert [response["id"] for response in result["responses"]] == [expected]
    assert "token-synthetic" not in json.dumps(result)


@pytest.mark.parametrize("where", ["primary", "role"])
def test_given_an_application_that_echoes_only_the_encoded_basic_pair_when_the_bridge_runs_then_it_is_redacted(
    tmp_path, where
):
    basic = {"type": "basic", "username": "dev-user", "password": "pair-password-synthetic"}
    pair = base64.b64encode(b"dev-user:pair-password-synthetic").decode()
    auth, roles = (
        (basic, [])
        if where == "primary"
        else ({"type": "bearer", "token": "token-synthetic"}, [{"label": "reader", "auth": basic}])
    )
    responses = [{"id": "0", "status": 200, "headers": [["X-Seen", pair]], "body": f"seen {pair}"}]
    result = bridge.run(scan_config(tmp_path, auth, roles), provider=ScriptedProvider(responses))
    for response in result["responses"]:
        assert response["headers"] == [["X-Seen", REDACTED]]
        assert response["body"] == f"seen {REDACTED}"
    assert pair not in json.dumps(result)
    # The whole header value is still one redaction, not 'Basic <redacted credential>'.
    (tmp_path / "header").mkdir()
    echoed = bridge.run(
        scan_config(tmp_path / "header", basic),
        provider=ScriptedProvider([{"id": "0", "status": 200, "body": f"Basic {pair}"}]),
    )
    assert bodies(echoed) == [REDACTED]


@pytest.mark.parametrize("where", ["primary", "role"])
def test_given_an_application_that_echoes_the_basic_pair_without_padding_when_the_bridge_runs_then_it_is_redacted(
    tmp_path, where
):
    basic = {"type": "basic", "username": "dev-user", "password": "pair-password-synthetic"}
    pair = base64.b64encode(b"dev-user:pair-password-synthetic").decode()
    unpadded = pair.rstrip("=")
    assert unpadded != pair  # the synthetic pair is padded, so the two forms differ
    auth, roles = (
        (basic, [])
        if where == "primary"
        else ({"type": "bearer", "token": "token-synthetic"}, [{"label": "reader", "auth": basic}])
    )
    responses = [
        {"id": "0", "status": 200, "headers": [["X-Seen", unpadded]], "body": f"seen {unpadded}."},
        {"id": "1", "status": 200, "headers": [], "body": f"padded {pair}"},
    ]
    result = bridge.run(scan_config(tmp_path, auth, roles), provider=ScriptedProvider(responses))
    first, second = result["responses"]
    assert first["headers"] == [["X-Seen", REDACTED]]
    assert first["body"] == f"seen {REDACTED}."
    # Longest first: the padded form is still one redaction, with no '=' left after the marker.
    assert second["body"] == f"padded {REDACTED}"
    assert unpadded not in json.dumps(result)


def test_given_a_headers_profile_with_its_own_basic_authorization_when_the_pair_is_echoed_then_it_is_redacted(
    tmp_path,
):
    pair = base64.b64encode(b"hdr-user:hdr-password-synthetic").decode()
    assert pair.endswith("=")
    auth = {"type": "headers", "headers": {"Authorization": f"Basic {pair}"}}
    responses = [
        {
            "id": "0",
            "status": 200,
            "headers": [["X-Seen", pair]],
            "body": f"seen {pair} and {pair.rstrip('=')}!",
        }
    ]
    result = bridge.run(scan_config(tmp_path, auth), provider=ScriptedProvider(responses))
    assert result["responses"][0]["headers"] == [["X-Seen", REDACTED]]
    assert result["responses"][0]["body"] == f"seen {REDACTED} and {REDACTED}!"
    assert pair.rstrip("=") not in json.dumps(result)


def test_given_a_short_secret_that_occurs_in_the_marker_when_redacted_then_the_marker_is_kept_whole():
    # One pass over the original text, inside string values only: a marker is never rewritten by another secret.
    value = {"id": "0", "body": "saw Basic synthetic-pair here"}
    redacted = bridge.redact(value, ["Basic synthetic-pair", "e"])
    assert redacted == {"id": "0", "body": f"saw {REDACTED} h{REDACTED}r{REDACTED}"}


def test_given_secrets_in_any_order_when_redacted_then_each_occurrence_is_one_marker():
    secrets = ["e", "token-synthetic", "token-synthetic-long", "d"]
    text = "token-synthetic-long, token-synthetic, red, end"
    expected = f"{REDACTED}, {REDACTED}, r{REDACTED}{REDACTED}, {REDACTED}n{REDACTED}"
    assert bridge.redact(text, secrets) == expected
    assert bridge.redact(text, list(reversed(secrets))) == expected
    assert bridge.redact(text, []) == text


@pytest.mark.parametrize(
    ("text", "secrets", "expected"),
    [
        ("xTOKEN-LONG-SECRET", ["TOKEN-LONG-SECRET", "xT"], REDACTED),
        ("12-secret-token-value-zz", ["12-secret-token-value", "value-zz"], REDACTED),
        ("say aaa!", ["aa"], f"say {REDACTED}!"),
        (
            "ab12-secret-token-value, ab12 and value",
            ["ab12", "12-secret-token-value"],
            f"{REDACTED}, {REDACTED} and value",
        ),
    ],
)
def test_given_overlapping_secrets_when_redacted_then_the_whole_overlapping_run_is_one_marker(
    text, secrets, expected
):
    # One pass, every overlapping occurrence replaced as one span, inside string values only: no secret keeps a
    # visible head or tail when another one (or another occurrence of itself) overlaps it.
    assert bridge.redact(text, secrets) == expected
    assert bridge.redact(text, list(reversed(secrets))) == expected


SPACED_PAIR = base64.b64encode(b"hdr-user:hdr-password-synthetic").decode()


@pytest.mark.parametrize(
    ("auth", "forms"),
    [
        (
            {"type": "basic", "username": "hdr-user", "password": "hdr-password-synthetic"},
            [SPACED_PAIR, SPACED_PAIR.rstrip("=")],
        ),
        (
            {"type": "headers", "headers": {"Authorization": f"  basic   {SPACED_PAIR}  "}},
            [SPACED_PAIR, SPACED_PAIR.rstrip("=")],
        ),
        (
            {"type": "headers", "headers": {"authorization": f"BASIC {SPACED_PAIR}"}},
            [SPACED_PAIR, SPACED_PAIR.rstrip("=")],
        ),
        ({"type": "headers", "headers": {"Authorization": "Basic"}}, []),
        ({"type": "headers", "headers": {"Authorization": "Bearer token-synthetic"}}, []),
        ({"type": "headers", "headers": {"X-Basic": f"Basic {SPACED_PAIR}"}}, []),
        ({"type": "bearer", "token": f"Basic {SPACED_PAIR}"}, []),
        ({"type": "none"}, []),
    ],
    ids=[
        "basic",
        "spaced",
        "upper-scheme",
        "no-pair",
        "bearer-scheme",
        "other-header",
        "bearer",
        "none",
    ],
)
def test_given_a_profile_when_its_encoded_pairs_are_listed_then_each_basic_form_is_listed_once(
    auth, forms
):
    # A pair without '+' or '/' has the same base64url form, so only the padded and unpadded forms are listed.
    assert bridge.encoded_pairs(auth) == forms


# A synthetic pair whose Base64 holds '/', so its base64url form ('_' for '/', no padding) differs from both others.
URL_USER, URL_PASSWORD = "dev-user", "url-password-0?>"
URL_PAIR = base64.b64encode(f"{URL_USER}:{URL_PASSWORD}".encode()).decode()
URL_FORM = URL_PAIR.rstrip("=").replace("+", "-").replace("/", "_")


def test_given_a_pair_whose_base64url_form_differs_when_its_encoded_pairs_are_listed_then_all_three_forms_are_listed():
    assert "/" in URL_PAIR and URL_PAIR.endswith("=")
    basic = {"type": "basic", "username": URL_USER, "password": URL_PASSWORD}
    headers = {"type": "headers", "headers": {"Authorization": f"Basic {URL_PAIR}"}}
    expected = [URL_PAIR, URL_PAIR.rstrip("="), URL_FORM]
    assert bridge.encoded_pairs(basic) == expected
    assert bridge.encoded_pairs(headers) == expected


@pytest.mark.parametrize("kind", ["basic", "headers"])
def test_given_an_application_that_echoes_the_base64url_pair_when_the_bridge_runs_then_it_is_redacted(
    tmp_path, kind
):
    auth = (
        {"type": "basic", "username": URL_USER, "password": URL_PASSWORD}
        if kind == "basic"
        else {"type": "headers", "headers": {"Authorization": f"Basic {URL_PAIR}"}}
    )
    responses = [
        {"id": "0", "status": 200, "headers": [["X-Seen", URL_FORM]], "body": f"seen {URL_FORM}."}
    ]
    result = bridge.run(scan_config(tmp_path, auth), provider=ScriptedProvider(responses))
    assert result["responses"] == [
        {"id": "0", "status": 200, "headers": [["X-Seen", REDACTED]], "body": f"seen {REDACTED}."}
    ]


def test_given_a_headers_profile_with_a_tab_after_basic_when_the_pair_is_echoed_then_it_is_redacted(
    tmp_path,
):
    auth = {"type": "headers", "headers": {"Authorization": f"Basic\t{SPACED_PAIR}"}}
    responses = [
        {"id": "0", "status": 200, "body": f"seen {SPACED_PAIR} and {SPACED_PAIR.rstrip('=')}!"}
    ]
    result = bridge.run(scan_config(tmp_path, auth), provider=ScriptedProvider(responses))
    assert bodies(result) == [f"seen {REDACTED} and {REDACTED}!"]


def test_given_two_authorization_names_in_different_letter_case_when_either_pair_is_echoed_then_both_are_redacted(
    tmp_path,
):
    first = base64.b64encode(b"first-user:first-password-synthetic").decode()
    second = base64.b64encode(b"second-user:second-password-synthetic").decode()
    auth = {
        "type": "headers",
        "headers": {"Authorization": f"Basic {first}", "authorization": f"basic {second}"},
    }
    assert bridge.encoded_pairs(auth) == [first, first.rstrip("="), second, second.rstrip("=")]
    responses = [
        {"id": "0", "status": 200, "body": f"{first.rstrip('=')} then {second.rstrip('=')}"}
    ]
    result = bridge.run(scan_config(tmp_path, auth), provider=ScriptedProvider(responses))
    assert bodies(result) == [f"{REDACTED} then {REDACTED}"]


DEV_PAIR = base64.b64encode(b"dev:s3cret").decode()


def headers_basic(pair):
    return {"type": "headers", "headers": {"Authorization": f"Basic {pair}"}}


# Bytes that are not valid UTF-8; the non-ASCII ones are built here, never typed into the file.
NOT_UTF8 = bytes([0xFF, 0xFE, 0x3A, 0x41])
# 'dev:p' + a-umlaut + 'ss' in ISO-8859-1, as a client may send it to a server such as Tomcat.
LATIN1_PAIR = b"dev:p" + bytes([0xE4]) + b"ss"
LATIN1_PASSWORD = "p" + chr(0xE4) + "ss"


@pytest.mark.parametrize(
    ("echo", "expected"),
    [("user dev:s3cret here", f"user {REDACTED} here"), ("only s3cret", f"only {REDACTED}")],
    ids=["decoded-pair", "password"],
)
def test_given_a_headers_profile_with_its_own_basic_authorization_when_the_decoded_credential_is_echoed_then_it_is_redacted(
    tmp_path, echo, expected
):
    # The same password in a basic profile is redacted, so a headers profile's decoded pair must not leak it.
    result = bridge.run(scan_config(tmp_path, headers_basic(DEV_PAIR)), provider=EchoProvider(echo))
    assert bodies(result) == [expected]
    assert "s3cret" not in json.dumps(result)


@pytest.mark.parametrize(
    ("auth", "secrets"),
    [
        (headers_basic(DEV_PAIR), ["dev:s3cret", "s3cret"]),
        (headers_basic(DEV_PAIR.rstrip("=")), ["dev:s3cret", "s3cret"]),
        # A lenient server (Node's Buffer, the basic-auth package) ignores padding past what is needed.
        (headers_basic("ZGV2OnMzY3JldA==="), ["dev:s3cret", "s3cret"]),
        (
            {"type": "headers", "headers": {"authorization": f"  BASIC {DEV_PAIR} "}},
            ["dev:s3cret", "s3cret"],
        ),
        (
            headers_basic(base64.b64encode(b"dev:pass:word").decode()),
            ["dev:pass:word", "pass:word"],
        ),
        (headers_basic(base64.b64encode(b"dev:").decode()), ["dev:"]),
        (headers_basic(base64.b64encode(b":s3cret").decode()), [":s3cret", "s3cret"]),
        # ':' alone would replace every colon in every response string.
        (headers_basic("Og=="), []),
        # 'B' leaves nonzero bits after the last byte; b64decode ignores them, as server decoders do.
        (headers_basic("ZGV2OnMzY3JldB"), ["dev:s3cret", "s3cret"]),
        (headers_basic("ZGV2Og==ZGV2"), []),
        (headers_basic(base64.b64encode(b"dev:s3cre").decode() + "A"), []),
        (headers_basic(base64.b64encode(b"dev:s3cre").decode() + "A==="), []),
        (headers_basic("not*base64!"), []),
        # An accepted gap, not the right outcome: a lenient server may decode the URL-safe alphabet; both sides skip it.
        (headers_basic(base64.urlsafe_b64encode(b"dev:s3cret??>").decode()), []),
        (headers_basic(base64.b64encode(b"no-colon-synthetic").decode()), []),
        # Bytes that are not valid UTF-8 are read as ISO-8859-1, which reads every byte.
        (
            headers_basic(base64.b64encode(NOT_UTF8).decode()),
            [NOT_UTF8.decode("latin-1"), "A"],
        ),
        (
            headers_basic(base64.b64encode(LATIN1_PAIR).decode()),
            [LATIN1_PAIR.decode("latin-1"), LATIN1_PASSWORD],
        ),
        ({"type": "basic", "username": "dev", "password": "s3cret"}, []),
        ({"type": "bearer", "token": f"Basic {DEV_PAIR}"}, []),
    ],
    ids=[
        "padded",
        "unpadded",
        "extra-padding",
        "any-case",
        "colon-in-password",
        "empty-password",
        "empty-user",
        "empty-user-and-password",
        "nonzero-trailing-bits",
        "padding-before-the-end",
        "one-past-a-quartet",
        "one-past-a-quartet-padded",
        "not-base64",
        "base64url-alphabet",
        "no-colon",
        "not-utf8",
        "iso-8859-1-password",
        "basic-profile",
        "bearer",
    ],
)
def test_given_a_profile_when_its_decoded_basic_credentials_are_listed_then_only_a_headers_pair_that_decodes_is_listed(
    auth, secrets
):
    assert bridge.decoded_pairs(auth) == secrets


def test_given_a_headers_profile_whose_basic_pair_decodes_to_a_lone_colon_when_a_body_has_colons_then_they_stay(
    tmp_path,
):
    result = bridge.run(
        scan_config(tmp_path, headers_basic("Og==")), provider=EchoProvider("at 12:30 status:ok")
    )
    assert bodies(result) == ["at 12:30 status:ok"]


def test_given_a_headers_profile_whose_basic_pair_is_iso_8859_1_when_its_password_is_echoed_then_it_is_redacted(
    tmp_path,
):
    auth = headers_basic(base64.b64encode(LATIN1_PAIR).decode())
    echo = f"welcome back, {LATIN1_PASSWORD}"
    result = bridge.run(scan_config(tmp_path, auth), provider=EchoProvider(echo))
    assert bodies(result) == [f"welcome back, {REDACTED}"]


@pytest.mark.parametrize(
    ("pair", "echoed_as"),
    [
        (b"dev:hunter2" + bytes([0xFF]), "replace"),
        (b"dev:p" + chr(0xE4).encode("utf-8") + b"ss", "latin-1"),
    ],
    ids=["not-utf8-echoed-with-replacement-characters", "utf8-echoed-in-its-iso-8859-1-reading"],
)
def test_given_a_headers_pair_when_a_server_echoes_a_reading_the_rule_does_not_list_then_it_stays(
    tmp_path, pair, echoed_as
):
    # Accepted gaps, not the right outcome: decoded_pairs lists one reading of the bytes, as the Workbench does.
    # A server that decodes UTF-8 with replacement characters, or reads valid UTF-8 bytes as ISO-8859-1, may echo
    # a reading neither side lists. The non-ASCII bytes are built here, never typed into the file.
    reading = (
        pair.decode("utf-8", errors="replace") if echoed_as == "replace" else pair.decode("latin-1")
    )
    echo = f"welcome back, {reading}"
    auth = headers_basic(base64.b64encode(pair).decode())
    result = bridge.run(scan_config(tmp_path, auth), provider=EchoProvider(echo))
    assert bodies(result) == [echo]


def test_given_a_headers_profile_whose_basic_value_is_not_base64_when_the_bridge_runs_then_nothing_changes(
    tmp_path,
):
    auth = headers_basic("not*base64!")
    result = bridge.run(scan_config(tmp_path, auth), provider=EchoProvider("saw not*base64! ok"))
    assert bodies(result) == [f"saw {REDACTED} ok"]

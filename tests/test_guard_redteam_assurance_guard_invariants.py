"""Feature: guard scanning boundaries, suppression parsing, redaction and output contracts.

Characterisation pins for threatlint.guard: what is and is not scanned, how suppressions
are parsed today, which outputs may carry a secret, and the order findings come out in.
"""

import json
import re
from pathlib import Path

import pytest

from threatlint import guard
from threatlint.guard import RULES, Rule, scan_text
from threatlint.guard import scanning

AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GH = "ghp_" + "b" * 36
PEM_BODY = "MIIEowIBAAKCAQEAsyntheticbodyvalue" + "A" * 30
GENERIC = "s3cr3tV4lu3XYZ123"
EVAL_LINE = "result = eval(user_input)"


def _ids(findings):
    return [finding.rule_id for finding in findings]


TWO_RULE_LINE = "eval(pickle.loads(b))"


def test_given_a_line_suppression_of_all_with_a_reason_when_scanned_then_all_rules_are_silenced():
    line = TWO_RULE_LINE + "  # threatlint-ignore: ALL generated fixture"
    unsuppressed = _ids(scan_text(TWO_RULE_LINE, language="python"))

    assert unsuppressed == ["TL-PY-EVAL", "TL-PY-PICKLE"]
    assert scan_text(line, language="python") == []


def test_given_a_file_suppression_naming_all_when_scanned_then_it_suppresses_nothing():
    text = "# threatlint-ignore-file: ALL generated fixture\n" + EVAL_LINE

    assert _ids(scan_text(text, language="python")) == ["TL-PY-EVAL"]


# Only the exact token ALL means every rule. A reason or word that merely starts with the letters
# ALL is not a rule list, so the line is not suppressed and both rules still fire.
@pytest.mark.parametrize(
    "comment",
    [
        "# threatlint-ignore: ALLOWLISTED by review",
        "# threatlint-ignore: ALL-RULES by review",
        "# threatlint-ignore: ALL_RULES by review",
        "# threatlint-ignore:ALLOW by review",
        "# threatlint-ignore: ALL: by review",
    ],
)
def test_given_a_reason_starting_with_all_letters_when_scanned_then_no_rule_is_suppressed(comment):
    line = TWO_RULE_LINE + "  " + comment
    unsuppressed = _ids(scan_text(TWO_RULE_LINE, language="python"))

    assert unsuppressed == ["TL-PY-EVAL", "TL-PY-PICKLE"]
    assert _ids(scan_text(line, language="python")) == unsuppressed


def test_given_the_all_token_followed_by_a_comma_when_scanned_then_all_rules_are_silenced():
    line = TWO_RULE_LINE + "  # threatlint-ignore: ALL, generated fixture"

    assert scan_text(line, language="python") == []


def test_given_a_named_rule_then_a_reason_starting_with_all_when_scanned_then_only_it_is_silenced():
    line = TWO_RULE_LINE + "  # threatlint-ignore: TL-PY-EVAL ALLOWLISTED by review"

    assert _ids(scan_text(line, language="python")) == ["TL-PY-PICKLE"]


# A bare token, a token with no rule id, the token inside a string or a longer word names no rule,
# so it hides nothing and code after it is still matched.
@pytest.mark.parametrize(
    "line",
    [
        "/* threatlint-ignore */ eval(userInput);",
        "/* threatlint-ignore-file */ eval(userInput);",
        "// threatlint-ignore: eval(userInput);",
        "const s = 'threatlint-ignore'; eval(userInput);",
        "/* threatlint-ignored */ eval(userInput);",
    ],
)
def test_given_code_after_a_bare_ignore_token_when_scanned_then_that_code_is_matched(line):
    assert _ids(scan_text("eval(userInput);", language="javascript")) == ["TL-JS-EVAL"]
    assert _ids(scan_text(line, language="javascript")) == ["TL-JS-EVAL"]


JS_EVAL = "eval(userInput);"


# A suppression hides code only from the rules it names (or ALL, with a reason). Every other rule
# scans the whole line, comment included: a reason for another rule, an id no rule has, the token
# inside a string, and a file suppression on any line are all still matched. A named rule stays
# silenced.
@pytest.mark.parametrize(
    ("language", "text", "expected"),
    [
        (
            "python",
            "x = 1  # threatlint-ignore: TL-PY-PICKLE reviewed eval(user_input)",
            ["TL-PY-EVAL"],
        ),
        ("javascript", "/* threatlint-ignore: TL-NONE */ " + JS_EVAL, ["TL-JS-EVAL"]),
        ("javascript", "/* threatlint-ignore: TL-JS-INNERHTML ok */ " + JS_EVAL, ["TL-JS-EVAL"]),
        ("javascript", 'const s = "threatlint-ignore: TL-X r"; ' + JS_EVAL, ["TL-JS-EVAL"]),
        ("javascript", "/* threatlint-ignore-file: TL-NONE r */ " + JS_EVAL, ["TL-JS-EVAL"]),
        (
            "javascript",
            "\n" * 12 + "/* threatlint-ignore-file: TL-NONE r */ " + JS_EVAL,
            ["TL-JS-EVAL"],
        ),
        ("javascript", "/* threatlint-ignore: TL-JS-EVAL reviewed */ " + JS_EVAL, []),
        ("javascript", JS_EVAL + " // threatlint-ignore: ALL generated fixture", []),
    ],
)
def test_given_a_suppression_for_other_rules_when_scanned_then_every_other_rule_scans_the_line(
    language, text, expected
):
    assert _ids(scan_text(JS_EVAL, language="javascript")) == ["TL-JS-EVAL"]
    assert _ids(scan_text(text, language=language)) == expected


def test_given_code_before_a_suppression_for_another_rule_when_scanned_then_the_code_is_matched():
    line = EVAL_LINE + "  # threatlint-ignore: TL-PY-PICKLE reviewed elsewhere"

    assert _ids(scan_text(line, language="python")) == ["TL-PY-EVAL"]


@pytest.mark.parametrize(
    ("length", "expected"),
    [(scanning.MAX_LINE_CHARS, ["TL-PY-EVAL"]), (scanning.MAX_LINE_CHARS + 1, [])],
)
def test_given_a_line_at_or_over_the_length_cap_when_scanned_then_only_the_capped_line_is_skipped(
    length, expected
):
    line = EVAL_LINE.ljust(length, " ")
    assert len(line) == length

    assert _ids(scan_text(line + "\n", language="python")) == expected


@pytest.mark.parametrize(
    ("size", "expected"),
    [(scanning.MAX_FILE_BYTES, ["TL-PY-EVAL"]), (scanning.MAX_FILE_BYTES + 1, [])],
)
def test_given_a_file_at_or_over_the_size_cap_when_scanned_then_only_the_oversized_file_is_skipped(
    tmp_path, size, expected
):
    head = (EVAL_LINE + "\n").encode("utf-8")
    target = tmp_path / "big.py"
    target.write_bytes(head + b"#" * (size - len(head)))
    assert target.stat().st_size == size

    assert _ids(guard.scan_paths([str(target)])) == expected


def test_given_an_explicit_file_under_a_skipped_directory_when_scanned_then_it_is_still_scanned(
    tmp_path,
):
    vendored = tmp_path / "node_modules" / "lib.js"
    vendored.parent.mkdir()
    vendored.write_text("eval(userInput);\n", encoding="utf-8")

    assert guard.scan_paths([str(tmp_path)]) == []
    assert _ids(guard.scan_paths([str(vendored)])) == ["TL-JS-EVAL"]


def test_given_a_directory_named_like_source_when_walked_then_only_regular_files_are_yielded(
    tmp_path,
):
    (tmp_path / "pkg.py").mkdir()
    (tmp_path / "pkg.py" / "inner.py").write_text(EVAL_LINE + "\n", encoding="utf-8")
    (tmp_path / ".env.local").write_text("API_KEY=x\n", encoding="utf-8")
    (tmp_path / "image.bin").write_text(EVAL_LINE + "\n", encoding="utf-8")

    found = [path.relative_to(tmp_path).as_posix() for path in guard.iter_files([str(tmp_path)])]

    assert sorted(found) == [".env.local", "pkg.py/inner.py"]


def test_given_an_explicit_unscannable_file_when_iterated_then_it_is_not_yielded(tmp_path):
    binary = tmp_path / "image.bin"
    binary.write_text(EVAL_LINE + "\n", encoding="utf-8")

    assert list(guard.iter_files([str(binary)])) == []


# The two SARIF URI tests only discriminate on Windows: on POSIX the OS path already uses "/".
def test_given_a_nested_finding_when_rendered_as_sarif_then_the_artifact_uri_uses_forward_slashes(
    tmp_path,
):
    source = tmp_path / "src" / "app.py"
    source.parent.mkdir()
    source.write_text("obj = pickle.loads(blob)\n", encoding="utf-8")

    sarif = json.loads(guard.to_sarif(guard.scan_paths([str(tmp_path)])))
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]

    assert uri == source.as_posix()
    assert "\\" not in uri


def test_given_a_relative_os_path_when_rendered_as_sarif_then_the_uri_is_posix_style():
    finding = scan_text("obj = pickle.loads(blob)", path=str(Path("pkg") / "mod.py"))[0]

    sarif = json.loads(guard.to_sarif([finding]))
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]

    assert location["artifactLocation"]["uri"] == "pkg/mod.py"


@pytest.mark.parametrize(
    ("rule_id", "line", "secret"),
    [
        ("TL-SECRET-AWS", f'key = "{AWS}"', AWS),
        ("TL-SECRET-GITHUB", f"token = '{GH}'", GH),
        ("TL-SECRET-GENERIC", f'api_key = "{GENERIC}"', GENERIC),
    ],
)
def test_given_a_secret_rule_match_when_rendered_then_no_output_format_carries_the_value(
    rule_id, line, secret
):
    findings = scan_text(line, language="python")
    assert _ids(findings) == [rule_id]

    assert findings[0].snippet.endswith(" [redacted]")
    for render in (guard.to_text, guard.to_json, guard.to_sarif):
        assert secret not in render(findings)


def test_given_a_private_key_header_when_scanned_then_the_snippet_keeps_only_the_text_before_it():
    line = "pem = '-----BEGIN RSA PRIVATE KEY-----" + PEM_BODY + "'"

    finding = scan_text(line, language="python")[0]

    assert finding.rule_id == "TL-SECRET-PRIVATE-KEY"
    assert finding.snippet == "pem = ' [redacted]"
    assert PEM_BODY not in guard.to_json([finding])


HEADER = "-----BEGIN " + "PRIVATE KEY-----"


@pytest.mark.parametrize(
    "text, line",
    [
        (f"{HEADER}\n{PEM_BODY}\n-----END PRIVATE KEY-----", 1),
        (f"const k = '{HEADER}\\n{PEM_BODY}';", 1),
        (f"k = (\n    '{HEADER}\\n'\n    '{PEM_BODY}'\n)", 2),
        (
            f"{HEADER.replace('PRIVATE', 'RSA PRIVATE')}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n{PEM_BODY}",
            1,
        ),
    ],
)
def test_given_a_header_with_a_key_body_when_scanned_then_the_header_line_is_reported(text, line):
    assert [(f.rule_id, f.line) for f in scan_text(text, language="javascript")] == [
        ("TL-SECRET-PRIVATE-KEY", line)
    ]


@pytest.mark.parametrize(
    "text",
    [
        f"placeholder: '{HEADER}',\nsecret: true,",
        f"key: '{HEADER}\\nx',",
        f"const key = ['{HEADER}', ...body, '-----END PRIVATE KEY-----'];",
        f"{HEADER}\n\n\n\n\n{PEM_BODY}",
    ],
    ids=["form-placeholder", "stub-body", "header-in-array", "body-beyond-context"],
)
def test_given_a_header_without_a_key_body_when_scanned_then_no_private_key_is_reported(text):
    assert "TL-SECRET-PRIVATE-KEY" not in _ids(scan_text(text, language="javascript"))


def test_given_a_rule_id_without_the_secret_prefix_when_it_matches_a_secret_then_the_line_is_kept(
    monkeypatch,
):
    token = "zz-" + "q" * 20
    prefixed = Rule("TL-SECRET-SYNTH", "critical", ("any",), r"zz-q{20}", "m", "f", "CWE-798")
    unprefixed = Rule("TL-TOKEN-SYNTH", "critical", ("any",), r"zz-q{20}", "m", "f", "CWE-798")
    rules = [(prefixed, prefixed.compiled()), (unprefixed, unprefixed.compiled())]
    monkeypatch.setattr(scanning, "_COMPILED_RULES", rules)

    by_id = {f.rule_id: f.snippet for f in scan_text(f"t = '{token}'", language="python")}

    assert by_id["TL-SECRET-SYNTH"] == "t = ' [redacted]"
    assert by_id["TL-TOKEN-SYNTH"] == "t = ' [redacted]"

    monkeypatch.setattr(scanning, "_COMPILED_RULES", rules[1:])
    alone = scan_text(f"t = '{token}'", language="python")

    assert [(f.rule_id, f.snippet) for f in alone] == [("TL-TOKEN-SYNTH", f"t = '{token}'")]


# A secret value reaches no snippet, whichever rule the snippet belongs to: another rule matching
# the same line, a second secret before the one a rule found, a private key body after its header,
# or a secret rule that is suppressed for the file or the line.
@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f'key = "{AWS}"; eval(x)', AWS),
        (f'eval(x); key = "{AWS}"', AWS),
        (f"t = '{GH}'; k = '{AWS}'; eval(x)", GH),
        (f"pem = '-----BEGIN RSA PRIVATE KEY-----{PEM_BODY}'; eval(x)", PEM_BODY),
        (f'api_key = "{GENERIC}"; eval(x)', GENERIC),
        (f'# threatlint-ignore-file: TL-SECRET-AWS fixture\nk = "{AWS}"; eval(x)', AWS),
        (f'k = "{AWS}"; eval(x)  # threatlint-ignore: TL-SECRET-AWS fixture', AWS),
    ],
)
def test_given_a_secret_and_another_finding_on_a_line_when_rendered_then_no_output_carries_it(
    text, secret
):
    findings = scan_text(text, language="python")

    assert "TL-PY-EVAL" in _ids(findings)
    for finding in findings:
        assert secret not in finding.snippet
        assert AWS not in finding.snippet
    for render in (guard.to_text, guard.to_json, guard.to_sarif):
        assert secret not in render(findings)


def test_given_a_secret_in_a_written_file_when_the_hook_blocks_then_stderr_omits_the_value(
    tmp_path, capsys
):
    target = tmp_path / "config.py"
    target.write_text(f'key = "{AWS}"\n', encoding="utf-8")

    code = guard.run_hook(json.dumps({"tool_input": {"file_path": str(target)}}))

    err = capsys.readouterr().err
    assert code == 2
    assert "TL-SECRET-AWS" in err
    assert AWS not in err


def test_given_findings_on_one_line_when_scanned_then_higher_severity_then_rule_table_order_wins():
    line = f'eval(pickle.loads(b)); k = "{AWS}"'

    ordered = _ids(scan_text(line, language="python"))

    assert ordered == ["TL-SECRET-AWS", "TL-PY-EVAL", "TL-PY-PICKLE"]
    table = [rule.id for rule in RULES]
    assert table.index("TL-PY-EVAL") < table.index("TL-PY-PICKLE")


def test_given_findings_on_several_lines_when_scanned_then_they_are_ordered_by_line():
    text = "obj = pickle.loads(blob)\n" + EVAL_LINE + "\n"

    findings = scan_text(text, language="python")

    assert [(f.rule_id, f.line) for f in findings] == [("TL-PY-PICKLE", 1), ("TL-PY-EVAL", 2)]


def test_given_files_in_a_directory_when_scanned_then_findings_follow_the_sorted_walk(tmp_path):
    for name in ("b", "a", "c"):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "mod.py").write_text(EVAL_LINE + "\n", encoding="utf-8")

    findings = guard.scan_paths([str(tmp_path)])

    parents = [Path(finding.path).parent.name for finding in findings]
    assert parents == ["a", "b", "c"]


def test_given_a_suppression_listing_rule_ids_when_parsed_then_ids_split_on_commas_and_spaces():
    match = scanning.SUPPRESS.search("# threatlint-ignore: TL-PY-EVAL,TL-PY-SHELL  reason here")

    assert scanning._rule_ids(match.group(1)) == {"TL-PY-EVAL", "TL-PY-SHELL"}
    assert re.fullmatch(r"reason here", match.group(2))

"""Feature: the contributor documents name paths, commands, links and anchors that exist.

CONTRIBUTING.md and docs/architecture.md are retired from the docs site or lie outside it, so the
site's broken-link check never reads them. These rules read both files as UTF-8 text and check the
names in them against the checkout: every backticked path in CONTRIBUTING.md, every path and npm
script in the commands it shows and in the architecture page's layers section, and every relative
link and anchor in both files and in docs/ci-templates.md, whose link to the CI system guide leaves
the docs site unchecked. A backticked token that names no file, such as a repository's
owner/name, is skipped only when the closed NOT_A_PATH list names it exactly. A path segment
is compared with os.listdir, so a wrongly cased path fails on Windows and macOS as it does on
Linux. The rules prove that names exist; they cannot prove that the prose is true or that a
checklist is complete. Nothing outside the repository is read and git is never called.
"""

import json
import os
import re
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
ARCHITECTURE = ROOT / "docs" / "architecture.md"
CI_TEMPLATES = ROOT / "docs" / "ci-templates.md"
CI_GUIDE_LINK = "../CONTRIBUTING.md#add-a-ci-system"
WEB_PACKAGE = ROOT / "web" / "package.json"

# Paths CONTRIBUTING.md names that only a build writes, so a fresh checkout lacks them. Closed and
# reviewed: an entry fails once the document stops naming it or .gitignore stops listing it.
NOT_IN_CHECKOUT = {
    "marketing/docs/": "the docs-site build output (docs-site/package.json, build)",
}

# Backticked tokens with a slash that name no file, such as a repository's owner/name. Closed and
# reviewed, exact tokens only, never a pattern; each entry says what it is. An entry fails once no
# checked document names it as a path token, or once it resolves to a file after all.
NOT_A_PATH: dict[str, str] = {
    # "Add a CI system" names the repository the usage notes send callers to.
    "Threatlint/threatlint": "the upstream repository, owner/name, as pyproject.toml names it",
}

# The documents the path rule reads.
PATH_CHECKED = (CONTRIBUTING,)

# The architecture section whose commands are checked: written by this phase, it names commands.
ARCHITECTURE_SECTION = "Layers, ports and registries"

FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
INLINE_CODE = re.compile(r"`([^`\n]+)`")
LINK_OR_SRC = re.compile(
    r"!?\[(?:[^\]\\]|\\.)*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)"
    r"|\bsrc=\"([^\"]+)\""
)
HEADING = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)(?:\s+#+)?\s*$")
CUSTOM_ID = re.compile(r"\s*\{#([^}\s]+)\}\s*$")
HTML_ID = re.compile(r"<a\s+(?:id|name)=\"([^\"]+)\"")
NPM_SCRIPT_SHORTHANDS = ("test", "start")
SHELL_FENCES = ("", "bash", "sh", "shell", "console")


def prose_lines(text: str) -> list[tuple[int, str]]:
    """The numbered lines outside fenced code blocks."""
    lines, fence = [], None
    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE.match(line)
        if fence is None and match:
            fence = match.group(1)
        elif fence is not None and match and match.group(1)[0] == fence[0]:
            if len(match.group(1)) >= len(fence) and not match.group(2).strip():
                fence = None
        elif fence is None:
            lines.append((number, line))
    return lines


def fenced_shell_lines(text: str) -> list[tuple[int, str]]:
    """The numbered lines inside fenced blocks whose info string names a shell, or none."""
    lines, fence, shell = [], None, False
    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE.match(line)
        if fence is None and match:
            fence, shell = match.group(1), match.group(2).strip() in SHELL_FENCES
        elif fence is not None and match and match.group(1)[0] == fence[0]:
            if len(match.group(1)) >= len(fence) and not match.group(2).strip():
                fence = None
        elif fence is not None and shell:
            lines.append((number, line))
    return lines


def inline_code(text: str) -> list[tuple[int, str]]:
    return [
        (number, token) for number, line in prose_lines(text) for token in INLINE_CODE.findall(line)
    ]


def path_like(token: str) -> bool:
    return (
        "/" in token
        and not any(mark in token for mark in ("<", "*", "://", "$"))
        and not token.startswith(("/", "~"))
    )


def path_tokens(text: str) -> list[tuple[int, str]]:
    """Backticked single-word paths; a token with whitespace is a command, read by the commands rule."""
    return [
        (number, token)
        for number, token in inline_code(text)
        if not any(space in token for space in " \t") and path_like(token)
    ]


def exact_path(base: Path, relative: str) -> Path | None:
    """The path under base, matching each segment's case exactly, or None."""
    root = base.resolve()
    current = root
    for part in relative.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            current = current.parent
            continue
        try:
            names = os.listdir(current)
        except OSError:
            return None
        if part not in names:
            return None
        current = current / part
    if current != root and root not in current.parents:
        return None
    return current


def resolve_repo_path(root: Path, token: str) -> Path | None:
    """A CONTRIBUTING path resolves from the repository root or from src/threatlint/."""
    for base in (root, root / "src" / "threatlint"):
        found = exact_path(base, token)
        if found is not None:
            return found
    return None


def missing_paths(root: Path, text: str, not_a_path=()) -> list[tuple[int, str]]:
    """Backticked paths that resolve nowhere; a token listed in not_a_path names no file."""
    return [
        (number, token)
        for number, token in path_tokens(text)
        if token not in not_a_path and resolve_repo_path(root, token) is None
    ]


def unneeded_not_a_path(root: Path, texts, not_a_path) -> list[str]:
    """Entries no checked text names as a path token, or that resolve to a file after all."""
    named = {token for text in texts for _, token in path_tokens(text)}
    return [
        token
        for token in not_a_path
        if token not in named or resolve_repo_path(root, token) is not None
    ]


def section(text: str, title: str) -> str:
    """The section under the heading titled title, up to the next heading of its level or higher."""
    lines = text.splitlines(keepends=True)
    prose = dict(prose_lines(text))
    start = level = None
    for number, line in enumerate(lines, 1):
        match = HEADING.match(prose.get(number, ""))
        if not match:
            continue
        if start is None and match.group(2) == title:
            start, level = number, len(match.group(1))
        elif start is not None and len(match.group(1)) <= level:
            return "".join(lines[start - 1 : number - 1])
    if start is None:
        raise ValueError(f"no heading {title!r}")
    return "".join(lines[start - 1 :])


def commands(text: str) -> list[tuple[int, str]]:
    """Backticked tokens with whitespace, and the lines of fenced shell blocks, without comments."""
    inline = [(number, token) for number, token in inline_code(text) if " " in token]
    fenced = [
        (number, re.split(r"(?:^|\s)#", line, maxsplit=1)[0])
        for number, line in fenced_shell_lines(text)
    ]
    return sorted(inline + fenced, key=lambda item: item[0])


def command_problems(root: Path, text: str, scripts: set[str]) -> list[tuple[int, str]]:
    """npm scripts the command names but web/package.json lacks, and path words that are missing.

    A command runs from the repository root, so its paths resolve from there only.
    """
    problems = []
    for number, command in commands(text):
        words = [word.strip("'\"") for word in command.split()]
        for index, word in enumerate(words):
            if words[index : index + 3] == ["npm", "--prefix", "web"] and index + 3 < len(words):
                following = words[index + 3 :]
                if following[0] == "run" and len(following) > 1:
                    name = following[1]
                elif following[0] in NPM_SCRIPT_SHORTHANDS:
                    name = following[0]
                else:
                    name = None
                if name is not None and name not in scripts:
                    problems.append((number, f"npm script {name}"))
            value = word.split("=", 1)[1] if "=" in word else word
            if path_like(value) and exact_path(root, value) is None:
                problems.append((number, value))
    return problems


def npm_scripts(package: Path) -> set[str]:
    return set(json.loads(package.read_text(encoding="utf-8"))["scripts"])


def heading_slug(heading: str) -> str:
    """GitHub's heading id: the rendered text, lowercased, punctuation dropped, spaces to hyphens."""
    text = CUSTOM_ID.sub("", heading)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "")
    text = re.sub(r"\\(.)", r"\1", text)
    text = re.sub(r"[^\w\- ]", "", text.lower())
    return text.replace(" ", "-")


def anchors(text: str) -> set[str]:
    """Heading ids with GitHub's -1, -2 suffix for repeats, {#id} ids and <a id> or <a name>."""
    found, counts = set(), {}
    for _, line in prose_lines(text):
        found.update(HTML_ID.findall(line))
        match = HEADING.match(line)
        if not match:
            continue
        custom = CUSTOM_ID.search(match.group(2))
        if custom:
            found.add(custom.group(1))
            continue
        slug = original = heading_slug(match.group(2))
        while slug in counts:
            counts[original] += 1
            slug = f"{original}-{counts[original]}"
        counts[slug] = 0
        found.add(slug)
    return found


def link_targets(text: str) -> list[tuple[int, str]]:
    """Markdown link and src= targets outside code, in the order they appear."""
    targets = []
    for number, line in prose_lines(text):
        line = INLINE_CODE.sub("code", line)
        for match in LINK_OR_SRC.finditer(line):
            targets.append((number, match.group(1) or match.group(2)))
    return targets


def link_problems(root: Path, document: Path) -> list[tuple[int, str]]:
    """Relative link targets whose file, or whose anchor in a Markdown file, does not exist."""
    text = document.read_text(encoding="utf-8")
    base = document.parent.resolve().relative_to(root.resolve()).as_posix()
    problems = []
    for number, target in link_targets(text):
        if "://" in target or target.startswith(("mailto:", "/")):
            continue
        path, _, fragment = target.partition("#")
        path = unquote(path)
        if path:
            found = exact_path(root, f"{base}/{path}")
            if found is None:
                problems.append((number, target))
                continue
        else:
            found = document
        if fragment and found.suffix == ".md":
            if unquote(fragment) not in anchors(found.read_text(encoding="utf-8")):
                problems.append((number, target))
    return problems


# Paths


def test_given_a_path_and_a_placeholder_path_when_paths_are_extracted_then_only_the_path_is_kept():
    text = "see `web/lib/scm.cjs` and `src/x/<id>.py`\n"
    assert path_tokens(text) == [(1, "web/lib/scm.cjs")]


def test_given_a_route_a_home_path_and_a_url_when_paths_are_extracted_then_none_is_kept():
    text = "`/api/models`, `~/.claude/scripts`, `https://x/y` and `py.*/x`\n"
    assert path_tokens(text) == []


def test_given_a_backticked_command_when_paths_are_extracted_then_it_is_not_read_as_one_path():
    text = "Run `python3 scripts/agent_mirrors.py --check` first.\n"
    assert path_tokens(text) == []


def test_given_a_fenced_block_when_paths_are_extracted_then_nothing_inside_it_is_read():
    text = "a `x/one.py`\n```bash\necho `scripts/agent_mirrors.py`\n```\nb `x/two.py`\n"
    assert path_tokens(text) == [(1, "x/one.py"), (5, "x/two.py")]


def test_given_a_package_relative_path_when_resolved_then_it_is_found_under_src_threatlint(
    tmp_path,
):
    (tmp_path / "src" / "threatlint" / "detect_xshell").mkdir(parents=True)
    (tmp_path / "src" / "threatlint" / "detect_xshell" / "fleet.py").write_text("")
    text = "`detect_xshell/fleet.py` and `nope/missing.py`\n"
    assert resolve_repo_path(tmp_path, "detect_xshell/fleet.py") is not None
    assert missing_paths(tmp_path, text) == [(1, "nope/missing.py")]


def test_given_a_wrongly_cased_path_when_resolved_then_it_is_missing_on_every_platform(tmp_path):
    (tmp_path / "web" / "lib").mkdir(parents=True)
    (tmp_path / "web" / "lib" / "scm.cjs").write_text("")
    assert resolve_repo_path(tmp_path, "web/lib/scm.cjs") is not None
    assert resolve_repo_path(tmp_path, "./web/lib/") is not None
    assert resolve_repo_path(tmp_path, "Web/lib/scm.cjs") is None
    assert resolve_repo_path(tmp_path, "web/lib/SCM.cjs") is None


def test_given_a_path_that_leaves_the_checkout_when_resolved_then_it_is_missing(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (tmp_path / "outside.md").write_text("")
    assert resolve_repo_path(root, "../outside.md") is None


# Commands


def test_given_an_unknown_npm_script_when_commands_are_checked_then_it_is_reported(tmp_path):
    (tmp_path / "web").mkdir()
    text = "`npm --prefix web run docs:nope` and `npm --prefix web run docs:mcp`\n"
    scripts = {"docs:mcp", "test"}
    assert command_problems(tmp_path, text, scripts) == [(1, "npm script docs:nope")]


def test_given_a_command_with_path_words_when_checked_then_each_word_is_checked(tmp_path):
    (tmp_path / "web" / "tests" / "helpers").mkdir(parents=True)
    (tmp_path / "web" / "tests" / "helpers" / "no-network.cjs").write_text("")
    text = (
        "`node --require ./web/tests/helpers/no-network.cjs --test web/tests/x.test.cjs`"
        " and `git grep -n id -- src/threatlint web`\n"
    )
    assert command_problems(tmp_path, text, set()) == [
        (1, "web/tests/x.test.cjs"),
        (1, "src/threatlint"),
    ]


def test_given_a_fenced_command_with_a_comment_when_checked_then_only_the_command_is_read(
    tmp_path,
):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "tool.py").write_text("")
    text = (
        "```bash\n"
        "python3 scripts/tool.py --check   # see a/b and web/x\n"
        "npm --prefix web test               # Workbench\n"
        "PYTHONPATH=src python3 scripts/gone.py <case>\n"
        "```\n"
    )
    assert command_problems(tmp_path, text, {"test"}) == [(4, "scripts/gone.py")]


def test_given_a_placeholder_or_url_word_when_commands_are_checked_then_it_is_skipped(tmp_path):
    text = (
        "`node --test web/tests/<name>.test.cjs` and"
        " `git clone https://example.test/a/b.git` and `x --base <commit>`\n"
    )
    assert command_problems(tmp_path, text, set()) == []


# Tokens that are not paths


def test_given_a_token_listed_as_not_a_path_when_paths_are_checked_then_only_real_paths_report(
    tmp_path,
):
    text = "Fork `owner/repo` and read `nope/missing.py`.\n"
    assert missing_paths(tmp_path, text, {"owner/repo": "a repository"}) == [(1, "nope/missing.py")]
    assert missing_paths(tmp_path, text) == [(1, "owner/repo"), (1, "nope/missing.py")]


def test_given_not_a_path_entries_when_reviewed_then_unused_and_resolving_entries_are_reported(
    tmp_path,
):
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "scm.cjs").write_text("")
    texts = ["Fork `owner/repo`, see `web/scm.cjs`.\n", "Run `git clone other/repo` here.\n"]
    entries = {
        "owner/repo": "a repository",
        "other/repo": "named in a command, not as a path",
        "web/scm.cjs": "a file that exists",
        "gone/repo": "named nowhere",
    }
    assert unneeded_not_a_path(tmp_path, texts, entries) == [
        "other/repo",
        "web/scm.cjs",
        "gone/repo",
    ]


# Sections


def test_given_a_page_when_a_section_is_read_then_it_ends_at_the_next_heading_of_its_level():
    text = (
        "# Page\n## One\n`a/x.py`\n### Inner\n`b/y.py`\n```bash\n## not a heading\n```\n"
        "`c/z.py`\n## Two\n`d/w.py`\n"
    )
    assert section(text, "One") == (
        "## One\n`a/x.py`\n### Inner\n`b/y.py`\n```bash\n## not a heading\n```\n`c/z.py`\n"
    )
    assert (
        section(text, "Inner") == "### Inner\n`b/y.py`\n```bash\n## not a heading\n```\n`c/z.py`\n"
    )


def test_given_a_page_without_the_heading_when_a_section_is_read_then_it_fails():
    with pytest.raises(ValueError, match="no heading"):
        section("# Page\n## One\n", "Two")


# Links and anchors


def test_given_a_heading_when_slugged_then_it_follows_the_github_rule():
    assert heading_slug("Layers and the architecture tests") == "layers-and-the-architecture-tests"
    assert heading_slug(r"\*-Shell Detector") == "-shell-detector"
    assert heading_slug("Evidence analysis (shared)") == "evidence-analysis-shared"
    assert heading_slug("Change how the review tools start `git`") == (
        "change-how-the-review-tools-start-git"
    )
    assert heading_slug("CI/CD Auditor") == "cicd-auditor"


def test_given_html_ids_custom_ids_and_repeated_headings_when_anchors_are_read_then_each_counts():
    text = (
        '## One {#custom-one}\n<a id="appsec-x"></a>text\n### Attack Tree\n### Attack tree\n'
        "### Attack tree\n```bash\n# Not a heading\n```\n"
    )
    assert anchors(text) == {
        "custom-one",
        "appsec-x",
        "attack-tree",
        "attack-tree-1",
        "attack-tree-2",
    }


def test_given_relative_links_when_checked_then_files_and_anchors_must_exist(tmp_path):
    (tmp_path / "src" / "threatlint").mkdir(parents=True)
    (tmp_path / "src" / "threatlint" / "cli.py").write_text("")
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "development.md").write_text("# Dev\n\n## Layers and the architecture tests\n")
    page = docs / "page.md"
    page.write_text(
        "## Here\n"
        "[a](../src/threatlint/cli.py) [ok](development.md#layers-and-the-architecture-tests)\n"
        "[b](development.md#no-such-heading) [c](#here) [d](#gone) [e](missing.md)\n"
        '<img src="media/none.svg"> [f](https://x.test/y) [g](mailto:a@x.test)\n'
    )
    assert link_problems(tmp_path, page) == [
        (3, "development.md#no-such-heading"),
        (3, "#gone"),
        (3, "missing.md"),
        (4, "media/none.svg"),
    ]


def test_given_links_in_code_when_links_are_read_then_only_real_links_count():
    text = "[`x/y.py`](x/y.py) and `[no](z.md)`\n```md\n[no](w.md)\n```\n"
    assert link_targets(text) == [(1, "x/y.py")]


# Today's documents


def test_given_contributing_when_its_backticked_paths_are_resolved_then_each_exists():
    text = CONTRIBUTING.read_text(encoding="utf-8")
    problems = [
        (line, token)
        for line, token in missing_paths(ROOT, text, NOT_A_PATH)
        if token not in NOT_IN_CHECKOUT
    ]
    assert problems == []


def test_given_the_reviewed_not_a_path_list_when_checked_then_each_entry_is_still_needed():
    texts = [document.read_text(encoding="utf-8") for document in PATH_CHECKED]
    assert unneeded_not_a_path(ROOT, texts, NOT_A_PATH) == []


def test_given_paths_that_only_a_build_writes_when_listed_then_each_is_named_and_ignored():
    names = {token for _, token in path_tokens(CONTRIBUTING.read_text(encoding="utf-8"))}
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert [token for token in NOT_IN_CHECKOUT if token not in names] == []
    assert [token for token in NOT_IN_CHECKOUT if token not in ignored] == []


def test_given_contributing_when_its_commands_are_checked_then_scripts_and_paths_exist():
    text = CONTRIBUTING.read_text(encoding="utf-8")
    assert command_problems(ROOT, text, npm_scripts(WEB_PACKAGE)) == []


def test_given_contributing_when_its_links_are_checked_then_each_file_and_anchor_exists():
    assert link_problems(ROOT, CONTRIBUTING) == []


def test_given_the_architecture_page_when_its_links_are_checked_then_each_file_and_anchor_exists():
    assert link_problems(ROOT, ARCHITECTURE) == []


def test_given_the_architecture_layers_section_when_its_commands_are_checked_then_each_exists():
    text = section(ARCHITECTURE.read_text(encoding="utf-8"), ARCHITECTURE_SECTION)
    assert commands(text)
    assert command_problems(ROOT, text, npm_scripts(WEB_PACKAGE)) == []


def test_given_the_ci_templates_page_when_its_links_are_checked_then_the_ci_guide_link_resolves():
    # The docs site rewrites a link that leaves docs/ to a GitHub URL and never checks its anchor,
    # so the link to the CI system guide is checked here, with every other link of the page.
    targets = [target for _, target in link_targets(CI_TEMPLATES.read_text(encoding="utf-8"))]
    assert CI_GUIDE_LINK in targets
    assert link_problems(ROOT, CI_TEMPLATES) == []


def _tokens_step() -> str:
    guide = section(CONTRIBUTING.read_text(encoding="utf-8"), "Add a CI system")
    (step,) = [line for line in guide.splitlines() if line.startswith("3. **Tokens.**")]
    return step


# GitLab puts CI_JOB_TOKEN into every job's environment (and into CI_REGISTRY_PASSWORD,
# CI_DEPENDENCY_PROXY_PASSWORD, CI_REPOSITORY_URL and the clone's origin URL, which the runner's
# `git fetch origin` uses), and the template does not unset it, so the agent step holds it. The
# guide must not tell a contributor or an owner that the agent holds no job token.
def test_given_the_ci_guide_tokens_step_when_read_then_it_names_the_gitlab_job_token_the_agent_holds():
    step = _tokens_step()

    assert "no comment, clone or job token" not in step
    assert "`CI_JOB_TOKEN`" in step
    assert "job token allowlist" in step


def test_given_the_gitlab_section_of_the_ci_templates_page_when_read_then_it_says_the_agent_holds_the_job_token():
    gitlab = section(CI_TEMPLATES.read_text(encoding="utf-8"), "GitLab CI/CD")

    assert "The runner and the agent still hold GitLab's own `CI_JOB_TOKEN`" in gitlab
    assert "job token allowlist" in gitlab

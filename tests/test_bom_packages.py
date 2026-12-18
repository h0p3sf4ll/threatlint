"""Feature: `threatlint bom` reads package components from lockfiles and manifests.

Every parser gets a small synthetic file and must return each package with the line it was read from. The
collection rules (a lockfile wins over its manifest; a declared range gives way to a resolved version) and the
package URLs are checked on whole synthetic checkouts. Nothing here runs a package manager or touches the
network.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from threatlint.bom import packages
from threatlint.bom.packages import Package, collect, format_for, merge, purl
from threatlint.bom.source import walk


def _named(found: list[Package]) -> dict[str, Package]:
    return {package.name: package for package in found}


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


# ─── npm, Yarn, pnpm, Bun ───────────────────────────────────────────────────

SHA512 = hashlib.sha512(b"tarball").digest()
INTEGRITY = "sha512-" + base64.b64encode(SHA512).decode()

NPM_LOCK_V3 = json.dumps(
    {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "app",
                "dependencies": {"react": "^19.0.0"},
                "devDependencies": {"jest": "^29"},
            },
            "node_modules/react": {"version": "19.0.1", "integrity": INTEGRITY, "license": "MIT"},
            "node_modules/jest": {"version": "29.7.0", "dev": True},
            "node_modules/jest/node_modules/chalk": {"version": "4.1.2", "dev": True},
            "node_modules/my-lib": {"resolved": "packages/my-lib", "link": True},
            "packages/my-lib": {"name": "my-lib", "version": "0.0.1"},
        },
    },
    indent=2,
)


def test_given_an_npm_v3_lockfile_when_parsed_then_each_installed_package_keeps_its_line_hash_and_role():
    found = _named(packages.parse_npm_lock(NPM_LOCK_V3, "package-lock.json"))
    assert set(found) == {
        "react",
        "jest",
        "chalk",
    }  # workspace links and local packages are not packages
    react = found["react"]
    assert (react.version, react.direct, react.development, react.licenses) == (
        "19.0.1",
        True,
        False,
        ("MIT",),
    )
    assert react.hashes == (("SHA-512", SHA512.hex()),)
    assert NPM_LOCK_V3.splitlines()[react.line - 1].strip().startswith('"node_modules/react"')
    assert found["chalk"].direct is False and found["chalk"].development is True


def test_given_an_npm_v1_lockfile_when_parsed_then_nested_dependencies_are_found_in_order():
    text = json.dumps(
        {
            "lockfileVersion": 1,
            "dependencies": {
                "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0", "dev": True}}},
                "c": {"version": "file:../c"},
            },
        },
        indent=2,
    )
    found = _named(packages.parse_npm_lock(text, "package-lock.json"))
    assert set(found) == {"a", "b"}
    assert found["b"].line > found["a"].line and found["b"].development


def test_given_a_classic_yarn_lock_when_parsed_then_each_spec_group_gives_one_resolved_package():
    text = f"""# yarn lockfile v1


"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.24.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.0.tgz"
  integrity {INTEGRITY}

lodash@^4.17.0:
  version "4.17.21"
"""
    found = _named(packages.parse_yarn_lock(text, "yarn.lock"))
    assert found["@babel/core"].version == "7.24.0" and found["@babel/core"].line == 4
    assert found["@babel/core"].hashes == (("SHA-512", SHA512.hex()),)
    assert found["lodash"].version == "4.17.21"


def test_given_a_berry_yarn_lock_when_parsed_then_workspaces_are_skipped():
    text = """__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local

"react@npm:^19.0.0":
  version: 19.0.1
  checksum: 10c0/abc
"""
    found = packages.parse_yarn_lock(text, "yarn.lock")
    assert [(p.name, p.version) for p in found] == [("react", "19.0.1")]


def test_given_pnpm_lockfiles_of_two_generations_when_parsed_then_names_versions_and_dev_flags_are_read():
    v6 = f"""lockfileVersion: '6.0'

packages:

  /react@19.0.1:
    resolution: {{integrity: {INTEGRITY}}}
    dev: false

  /@types/node@20.1.0:
    resolution: {{integrity: sha512-AAAA}}
    dev: true
"""
    v9 = """lockfileVersion: '9.0'

packages:

  '@scope/pkg@1.2.3':
    resolution: {integrity: sha512-AAAA}

snapshots:

  '@scope/pkg@1.2.3(react@19.0.1)':
    dependencies: {}
"""
    old = _named(packages.parse_pnpm_lock(v6, "pnpm-lock.yaml"))
    assert old["react"].version == "19.0.1" and old["react"].hashes == (("SHA-512", SHA512.hex()),)
    assert old["@types/node"].development is True and old["react"].development is False
    new = packages.parse_pnpm_lock(v9, "pnpm-lock.yaml")
    assert [(p.name, p.version, p.line) for p in new] == [("@scope/pkg", "1.2.3", 5)]


def test_given_a_bun_lock_when_parsed_then_registry_packages_are_read_and_workspaces_skipped():
    text = f'''{{
  "lockfileVersion": 1,
  "packages": {{
    "next": ["next@15.1.0", "", {{}}, "{INTEGRITY}"],
    "app": ["app@workspace:."],
  }}
}}
'''
    found = packages.parse_bun_lock(text, "bun.lock")
    assert [(p.name, p.version, p.line) for p in found] == [("next", "15.1.0", 4)]
    assert found[0].hashes == (("SHA-512", SHA512.hex()),)


def test_given_a_package_json_when_parsed_then_exact_versions_are_kept_and_ranges_become_declared_ranges():
    text = json.dumps(
        {
            "dependencies": {
                "react": "19.0.1",
                "next": "^15.0.0",
                "private": "git+https://user:s3cret@example.com/org/private.git",
                "local": "workspace:*",
                "alias": "npm:lodash@4.17.21",
            },
            "devDependencies": {"jest": "~29.7.0"},
        },
        indent=2,
    )
    found = _named(packages.parse_package_json(text, "package.json"))
    assert found["react"].version == "19.0.1" and found["react"].spec == ""
    assert found["next"].version == "" and found["next"].spec == "^15.0.0"
    assert found["jest"].spec == "~29.7.0" and found["jest"].development
    assert found["private"].spec == "<reference>"  # a URL can carry a credential
    assert "local" not in found
    assert found["lodash"].version == "4.17.21"


# ─── Python ─────────────────────────────────────────────────────────────────


def test_given_requirements_files_when_parsed_then_pins_ranges_hashes_and_references_are_told_apart():
    digest = "a" * 64
    text = f"""# comment
-r base.txt
requests==2.31.0 \\
    --hash=sha256:{digest}
Django>=4.2,<5  # web
numpy[extra] === 1.26.4 ; python_version >= "3.10"
private @ git+https://user:token@example.com/private.git
https://example.com/wheel.whl
"""
    found = _named(packages.parse_requirements(text, "requirements.txt"))
    assert (found["requests"].version, found["requests"].line) == ("2.31.0", 3)
    assert found["requests"].hashes == (("SHA-256", digest),)
    assert found["Django"].version == "" and found["Django"].spec == ">=4.2,<5"
    assert found["numpy"].version == "1.26.4"
    assert found["private"].spec == "<reference>"
    assert len(found) == 4
    assert packages.parse_requirements("pytest==8.0.0\n", "requirements-dev.txt")[0].development
    assert packages.parse_requirements("pytest==8.0.0\n", "requirements/test.txt")[0].development
    assert not packages.parse_requirements("x==1\n", "requirements/base.txt")[0].development


def test_given_python_lockfiles_when_parsed_then_local_projects_are_skipped_and_dev_groups_marked():
    poetry = """[[package]]
name = "requests"
version = "2.31.0"
groups = ["main"]

[[package]]
name = "pytest"
version = "8.0.0"
category = "dev"

[[package]]
name = "mylib"
version = "0.1.0"

[package.source]
type = "directory"
url = "../mylib"
"""
    uv = """version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "httpx"
version = "0.27.0"
source = { registry = "https://pypi.org/simple" }
"""
    pdm = """[[package]]
name = "ruff"
version = "0.5.0"
groups = ["lint"]
"""
    pipfile = json.dumps(
        {
            "_meta": {},
            "default": {"flask": {"version": "==3.0.0"}},
            "develop": {"black": {"version": "==24.1.0"}},
        },
        indent=2,
    )
    poetry_found = _named(packages.parse_poetry_lock(poetry, "poetry.lock"))
    assert set(poetry_found) == {"requests", "pytest"} and poetry_found["pytest"].development
    assert poetry_found["requests"].line == 2
    assert [(p.name, p.line) for p in packages.parse_uv_lock(uv, "uv.lock")] == [("httpx", 9)]
    assert packages.parse_pdm_lock(pdm, "pdm.lock")[0].development
    pip = _named(packages.parse_pipfile_lock(pipfile, "Pipfile.lock"))
    assert pip["flask"].version == "3.0.0" and pip["black"].development


def test_given_a_pyproject_when_parsed_then_pep621_poetry_and_dependency_groups_are_read():
    text = """[project]
name = "app"
dependencies = ["requests>=2", "click==8.1.7"]

[project.optional-dependencies]
cli = ["rich"]

[dependency-groups]
dev = ["pytest>=8"]

[tool.poetry.dependencies]
python = "^3.12"
pydantic = "2.7.1"
httpx = { version = "^0.27" }

[tool.poetry.group.test.dependencies]
hypothesis = "*"
"""
    found = _named(packages.parse_pyproject(text, "pyproject.toml"))
    assert set(found) == {"requests", "click", "rich", "pytest", "pydantic", "httpx", "hypothesis"}
    assert found["click"].version == "8.1.7" and found["pydantic"].version == "2.7.1"
    assert found["pytest"].development and found["hypothesis"].development
    assert found["httpx"].spec == "^0.27"
    assert text.splitlines()[found["click"].line - 1].startswith("dependencies")


# ─── Go, Rust, Java ─────────────────────────────────────────────────────────


def test_given_a_go_mod_when_parsed_then_requirements_and_indirect_markers_are_read():
    text = """module example.com/app

go 1.22

require github.com/single/dep v1.0.0

require (
\tgithub.com/Azure/azure-sdk-for-go v68.0.0+incompatible
\tgolang.org/x/net v0.20.0 // indirect
)

replace golang.org/x/net => ../net
"""
    found = _named(packages.parse_go_mod(text, "go.mod"))
    assert set(found) == {
        "github.com/single/dep",
        "github.com/Azure/azure-sdk-for-go",
        "golang.org/x/net",
    }
    assert found["golang.org/x/net"].direct is False and found["github.com/single/dep"].line == 5


def test_given_cargo_files_when_parsed_then_registry_crates_and_declared_ranges_are_read():
    lock = (
        '''version = 3

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "'''
        + "b" * 64
        + """"
"""
    )
    manifest = """[dependencies]
serde = "1.0"
tokio = { version = "=1.37.0", features = ["full"] }
local = { path = "../local" }

[dev-dependencies]
criterion = "0.5"
"""
    locked = packages.parse_cargo_lock(lock, "Cargo.lock")
    assert [(p.name, p.version, p.line) for p in locked] == [("serde", "1.0.200", 8)]
    assert locked[0].hashes == (("SHA-256", "b" * 64),)
    declared = _named(packages.parse_cargo_toml(manifest, "Cargo.toml"))
    assert set(declared) == {"serde", "tokio", "criterion"}
    assert declared["tokio"].version == "1.37.0" and declared["serde"].spec == "1.0"
    assert declared["criterion"].development


def test_given_a_pom_when_parsed_then_properties_resolve_and_managed_and_plugin_dependencies_are_left_out():
    text = """<?xml version="1.0"?>
<!DOCTYPE project [<!ENTITY boom "boom">]>
<project>
  <version>3.1.0</version>
  <properties><log4j.version>2.17.1</log4j.version></properties>
  <dependencyManagement>
    <dependencies>
      <dependency><groupId>managed</groupId><artifactId>only</artifactId><version>9</version></dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <!-- <dependency><groupId>commented</groupId><artifactId>out</artifactId><version>1</version></dependency> -->
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>org.example</groupId><artifactId>sibling</artifactId><version>${project.version}</version>
    </dependency>
    <dependency>
      <groupId>junit</groupId><artifactId>junit</artifactId><version>[4.0,5.0)</version><scope>test</scope>
    </dependency>
    <dependency><groupId>org.boot</groupId><artifactId>starter</artifactId></dependency>
  </dependencies>
  <build><plugins><plugin><dependencies><dependency>
    <groupId>plugin</groupId><artifactId>dep</artifactId><version>1</version>
  </dependency></dependencies></plugin></plugins></build>
</project>
"""
    found = _named(packages.parse_pom(text, "pom.xml"))
    assert set(found) == {
        "org.apache.logging.log4j:log4j-core",
        "org.example:sibling",
        "junit:junit",
        "org.boot:starter",
    }
    log4j = found["org.apache.logging.log4j:log4j-core"]
    assert (log4j.version, log4j.line) == ("2.17.1", 13)
    assert found["org.example:sibling"].version == "3.1.0"
    assert found["junit:junit"].development and found["junit:junit"].spec == "[4.0,5.0)"
    assert found["org.boot:starter"].spec == "<managed>"


def test_given_gradle_files_when_parsed_then_configurations_variables_and_locks_are_read():
    build = """def jacksonVersion = '2.17.0'
dependencies {
    implementation 'com.fasterxml.jackson.core:jackson-databind:$jacksonVersion'
    implementation(platform("org.springframework.boot:spring-boot-dependencies:3.2.5"))
    testImplementation group: 'org.junit', name: 'junit-bom', version: '5.10.0'
    // implementation 'commented:out:1.0'
    implementation 'org.slf4j:slf4j-api'
}
"""
    found = _named(packages.parse_gradle(build, "build.gradle"))
    assert found["com.fasterxml.jackson.core:jackson-databind"].version == "2.17.0"
    assert found["org.springframework.boot:spring-boot-dependencies"].version == "3.2.5"
    assert found["org.junit:junit-bom"].development
    assert found["org.slf4j:slf4j-api"].spec == "<managed>"
    assert "commented:out" not in found
    lock = "# lockfile\ncom.google.guava:guava:33.0.0-jre=compileClasspath,runtimeClasspath\njunit:junit:4.13.2=testCompileClasspath\n"
    locked = _named(packages.parse_gradle_lock(lock, "gradle.lockfile"))
    assert locked["com.google.guava:guava"].line == 2 and locked["junit:junit"].development


# ─── Ruby, PHP, .NET, Swift, Dart ───────────────────────────────────────────


def test_given_ruby_files_when_parsed_then_gem_specs_direct_markers_and_groups_are_read():
    lock = """GEM
  remote: https://rubygems.org/
  specs:
    rails (7.1.3)
      actionpack (= 7.1.3)
    actionpack (7.1.3)

PATH
  remote: engines/local
  specs:
    local (0.1.0)

DEPENDENCIES
  rails (~> 7.1)
"""
    found = _named(packages.parse_gemfile_lock(lock, "Gemfile.lock"))
    assert set(found) == {"rails", "actionpack"}
    assert found["rails"].direct is True and found["actionpack"].direct is False
    gemfile = """source "https://rubygems.org"
gem "rails", "7.1.3"
gem "puma", "~> 6.0"
group :development, :test do
  gem "rspec"
end
gem "rubocop", group: :development
"""
    declared = _named(packages.parse_gemfile(gemfile, "Gemfile"))
    assert declared["rails"].version == "7.1.3" and declared["puma"].spec == "~> 6.0"
    assert declared["rspec"].development and declared["rubocop"].development
    assert not declared["puma"].development


def test_given_composer_files_when_parsed_then_dev_sections_licenses_and_platform_requirements_are_handled():
    lock = json.dumps(
        {
            "packages": [
                {
                    "name": "monolog/monolog",
                    "version": "3.5.0",
                    "license": ["MIT"],
                    "dist": {"shasum": "c" * 40},
                }
            ],
            "packages-dev": [{"name": "phpunit/phpunit", "version": "10.5.0"}],
        },
        indent=2,
    )
    found = _named(packages.parse_composer_lock(lock, "composer.lock"))
    assert found["monolog/monolog"].hashes == (("SHA-1", "c" * 40),)
    assert found["monolog/monolog"].licenses == ("MIT",) and found["phpunit/phpunit"].development
    manifest = json.dumps(
        {"require": {"php": ">=8.1", "ext-json": "*", "guzzlehttp/guzzle": "^7.8"}}
    )
    assert [p.name for p in packages.parse_composer_json(manifest, "composer.json")] == [
        "guzzlehttp/guzzle"
    ]


def test_given_nuget_files_when_parsed_then_locks_project_references_and_packages_config_are_read():
    content = base64.b64encode(SHA512).decode()
    lock = json.dumps(
        {
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Newtonsoft.Json": {
                        "type": "Direct",
                        "requested": "[13.0.3, )",
                        "resolved": "13.0.3",
                        "contentHash": content,
                    },
                    "System.Memory": {"type": "Transitive", "resolved": "4.5.5"},
                    "MyProject": {"type": "Project"},
                }
            },
        },
        indent=2,
    )
    found = _named(packages.parse_nuget_lock(lock, "packages.lock.json"))
    assert set(found) == {"Newtonsoft.Json", "System.Memory"}
    assert found["Newtonsoft.Json"].direct and found["Newtonsoft.Json"].hashes == (
        ("SHA-512", SHA512.hex()),
    )
    project = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Serilog" Version="3.1.1" />
    <PackageReference Include="Polly">
      <Version>8.3.0</Version>
    </PackageReference>
    <PackageReference Include="Central.Managed" />
  </ItemGroup>
</Project>
"""
    declared = _named(packages.parse_msbuild_project(project, "App.csproj"))
    assert declared["Serilog"].version == "3.1.1" and declared["Polly"].version == "8.3.0"
    assert declared["Central.Managed"].spec == "<managed>"
    config = '<packages>\n  <package id="NUnit" version="3.14.0" developmentDependency="true" />\n</packages>\n'
    legacy = packages.parse_msbuild_project(config, "packages.config")
    assert [(p.name, p.version, p.line, p.development) for p in legacy] == [
        ("NUnit", "3.14.0", 2, True)
    ]


def test_given_a_swift_package_resolved_when_parsed_then_repository_paths_drop_credentials():
    text = json.dumps(
        {
            "pins": [
                {
                    "identity": "swift-nio",
                    "location": "https://user:token@github.com/apple/swift-nio.git",
                    "state": {"version": "2.65.0"},
                },
                {
                    "identity": "branchy",
                    "location": "git@github.com:org/branchy.git",
                    "state": {"branch": "main", "revision": "abc"},
                },
            ],
            "version": 2,
        },
        indent=2,
    )
    found = _named(packages.parse_package_resolved(text, "Package.resolved"))
    assert found["github.com/apple/swift-nio"].version == "2.65.0"
    assert found["github.com/org/branchy"].spec == "<revision>"
    assert "token" not in json.dumps([p.__dict__ for p in found.values()])


def test_given_a_pubspec_lock_when_parsed_then_sdk_and_path_packages_are_skipped():
    text = (
        '''packages:
  http:
    dependency: "direct main"
    description:
      name: http
      sha256: "'''
        + "d" * 64
        + """"
      url: "https://pub.dev"
    source: hosted
    version: "1.2.1"
  flutter:
    dependency: "direct main"
    description: flutter
    source: sdk
    version: "0.0.0"
  mocktail:
    dependency: "direct dev"
    description:
      name: mocktail
    source: hosted
    version: "1.0.3"
sdks:
  dart: ">=3.3.0 <4.0.0"
"""
    )
    found = _named(packages.parse_pubspec_lock(text, "pubspec.lock"))
    assert set(found) == {"http", "mocktail"}
    assert found["http"].hashes == (("SHA-256", "d" * 64),) and found["mocktail"].development


# ─── formats, package URLs, merging and collection ──────────────────────────


@pytest.mark.parametrize(
    "path,expected",
    [
        ("requirements.txt", "requirements.txt"),
        ("ci/requirements-dev.txt", "requirements.txt"),
        ("dev-requirements.txt", "requirements.txt"),
        ("requirements/base.txt", "requirements.txt"),
        ("src/App/App.csproj", "*.csproj"),
        ("notes.txt", None),
        ("web/package.json", "package.json"),
    ],
)
def test_given_a_file_name_when_its_format_is_looked_up_then_only_known_formats_match(
    path, expected
):
    found = format_for(path)
    assert (found.name if found else None) == expected


@pytest.mark.parametrize(
    "ecosystem,name,version,expected",
    [
        ("npm", "@babel/core", "7.24.0", "pkg:npm/%40babel/core@7.24.0"),
        ("npm", "lodash", "4.17.21", "pkg:npm/lodash@4.17.21"),
        ("pypi", "Django_REST.framework", "3.15.0", "pkg:pypi/django-rest-framework@3.15.0"),
        (
            "maven",
            "org.apache.logging.log4j:log4j-core",
            "2.17.1",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
        ),
        (
            "golang",
            "github.com/Azure/azure-sdk-for-go",
            "v68.0.0+incompatible",
            "pkg:golang/github.com/Azure/azure-sdk-for-go@v68.0.0%2Bincompatible",
        ),
        ("nuget", "Newtonsoft.Json", "13.0.3", "pkg:nuget/Newtonsoft.Json@13.0.3"),
        ("composer", "monolog/monolog", "3.5.0", "pkg:composer/monolog/monolog@3.5.0"),
        (
            "swift",
            "github.com/apple/swift-nio",
            "2.65.0",
            "pkg:swift/github.com/apple/swift-nio@2.65.0",
        ),
        ("cargo", "serde", "", "pkg:cargo/serde"),
    ],
)
def test_given_a_package_when_its_purl_is_built_then_it_follows_the_purl_type_rules(
    ecosystem, name, version, expected
):
    assert purl(ecosystem, name, version) == expected


def test_given_the_same_package_in_several_files_when_merged_then_evidence_joins_and_ranges_give_way():
    merged = merge(
        [
            Package("npm", "react", "19.0.1", "web/package-lock.json", 10, development=True),
            Package("npm", "react", "19.0.1", "app/package-lock.json", 20, development=False),
            Package("npm", "react", "", "docs/package.json", 5, direct=True, spec="^19.0.0"),
            Package("npm", "left-pad", "", "docs/package.json", 6, spec="^1.0.0"),
            Package("pypi", "Django", "4.2.0", "requirements.txt", 1),
            Package("pypi", "django", "4.2.0", "poetry.lock", 9),
        ]
    )
    by_name = {(c.ecosystem, c.name): c for c in merged}
    react = by_name[("npm", "react")]
    assert react.occurrences == [
        ("web/package-lock.json", 10),
        ("app/package-lock.json", 20),
        ("docs/package.json", 5),
    ]
    assert react.development is False  # a runtime dependency anywhere is a runtime dependency
    assert by_name[("npm", "left-pad")].specs == [
        "^1.0.0"
    ]  # nothing resolved it, so the range stays
    assert len([c for c in merged if c.ecosystem == "pypi"]) == 1  # PEP 503 names are one package


def test_given_a_checkout_when_collected_then_a_lockfile_wins_over_its_manifest_and_every_file_is_accounted_for(
    tmp_path,
):
    _write(
        tmp_path,
        {
            "package.json": json.dumps({"dependencies": {"react": "^19.0.0"}}),
            "package-lock.json": NPM_LOCK_V3,
            "tools/package.json": json.dumps({"dependencies": {"left-pad": "^1.0.0"}}),
            "broken/composer.lock": "{not json",
            "node_modules/ignored/package.json": json.dumps({"dependencies": {"nope": "1.0.0"}}),
        },
    )
    components, sources = collect(tmp_path, walk(tmp_path).files)
    names = {c.name for c in components}
    assert names == {"react", "jest", "chalk", "left-pad"}
    status = {s.file: s.status for s in sources}
    assert status == {
        "broken/composer.lock": "error",
        "package-lock.json": "read",
        "package.json": "skipped",
        "tools/package.json": "read",
    }

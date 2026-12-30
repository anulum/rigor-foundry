# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the check for advisories in the packages' repositories
"""``tools/check_upstream_advisories.py`` against a real HTTPS server on the loopback interface.

The server answers for the Python index, the npm registry and GitHub with documents of the form
that those servers send. The weekly workflow runs the same tool against the real ones.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

import pytest
from hang_guard import HANG_GUARD_SECONDS
from tls_origin import issue_certificate, serve_https

from tools._repository import ROOT
from tools.check_osv_locks import LOCKS
from tools.check_upstream_advisories import CONTROL_ADVISORY, REGISTER, main

SETTLED = "The register settles every advisory of the packages' repositories"
CONTROL: dict[str, Any] = {
    "ghsa_id": CONTROL_ADVISORY,
    "severity": "high",
    "published_at": "2026-11-19T18:48:35Z",
    "withdrawn_at": None,
    "summary": "A single path goes through the shell",
    "vulnerabilities": [
        {
            "package": {"ecosystem": "pip", "name": "anyio"},
            "vulnerable_version_range": ">= 4.5.0, <= 4.16.0",
            "patched_versions": None,
        }
    ],
}


def _advisory(name: str | None, affected: str | None, **changes: Any) -> dict[str, Any]:
    """Return a published advisory about one package."""
    part = {
        "package": {"ecosystem": "pip", "name": name},
        "vulnerable_version_range": affected,
        "patched_versions": "2.0.0",
    }
    return {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "severity": "low",
        "published_at": "2026-12-29T17:29:46Z",
        "withdrawn_at": None,
        "summary": "Slow on one text",
        "vulnerabilities": [part],
        **changes,
    }


@dataclass
class Origin:
    """What the server answers: the status, the body and the headers of each path."""

    routes: dict[str, tuple[int, bytes, dict[str, str]]] = field(default_factory=dict)
    dropped: list[str] = field(default_factory=list)
    busy: dict[str, int] = field(default_factory=dict)
    seen: list[tuple[str, str]] = field(default_factory=list)

    def add(self, path: str, document: object, status: int = 200, **headers: str) -> None:
        """Serve a JSON document at a path."""
        self.routes[path] = (status, json.dumps(document).encode("utf-8"), headers)

    def python(self, name: str, urls: Mapping[str, str] | None, home: str | None = None) -> None:
        """Serve the entry of a Python package."""
        self.add(f"/pypi/{name}/json", {"info": {"project_urls": urls, "home_page": home}})

    def advisories(self, repository: str, *entries: dict[str, Any]) -> None:
        """Serve the advisories of a repository."""
        self.add(_listing(repository), list(entries))

    def respond(self, request: BaseHTTPRequestHandler) -> None:
        """Answer one question, drop the connection, or say that the server is busy."""
        self.seen.append((request.path, request.headers.get("Authorization", "")))
        if request.path in self.dropped:
            self.dropped.remove(request.path)
            return
        status, body, headers = self.routes.get(request.path, (404, b"{}", {}))
        if self.busy.get(request.path, 0):
            self.busy[request.path] -= 1
            status = 503
        request.send_response(status)
        for name, value in {**headers, "Content-Length": str(len(body))}.items():
            request.send_header(name, value)
        request.end_headers()
        request.wfile.write(body)


def _listing(repository: str) -> str:
    """Return the path of a repository's advisories."""
    return f"/repos/{repository}/security-advisories?state=published&per_page=100"


@pytest.fixture
def origin() -> Origin:
    """Return a server that knows the control and one clean package of each kind."""
    served = Origin()
    served.python("anyio", {"Source code": "https://github.com/agronholm/anyio"})
    served.advisories("agronholm/anyio", CONTROL)
    served.python("quiet", {"Repository": "https://github.com/one/quiet.git"})
    served.advisories("one/quiet")
    served.add("/silent/latest", {"name": "silent"})
    return served


def _repository(root: Path, python: str = "", node: object = None, register: str = "") -> Path:
    """Write every enrolled lock and the register; the first lock and the npm lock take more."""
    for lock in LOCKS:
        path = root / lock
        path.parent.mkdir(parents=True, exist_ok=True)
        if lock.endswith(".txt"):
            path.write_text("quiet==1.0 \\\n    --hash=sha256:00\n", encoding="utf-8")
        elif lock.endswith(".toml"):
            path.write_text('[[packages]]\nname = "Quiet"\nversion = "1.0"\n', encoding="utf-8")
        else:
            packages = {"": {"name": "own"}, "node_modules/silent": {"version": "1.0.0"}}
            path.write_text(json.dumps({"packages": node or packages}), encoding="utf-8")
    with (root / LOCKS[0]).open("a", encoding="utf-8") as lock_file:
        lock_file.write(python)
    (root / REGISTER).parent.mkdir(exist_ok=True)
    (root / REGISTER).write_text(register or "reviewed = []\n", encoding="utf-8")
    return root


@contextmanager
def _addresses(origin: Origin, directory: Path) -> Iterator[list[str]]:
    """Serve the origin and yield the options that lead the tool to it."""
    certificate = issue_certificate(directory, ip_addresses=["127.0.0.1"])
    with serve_https(certificate, origin.respond) as port:
        place = f"https://127.0.0.1:{port}"
        for path, (status, body, headers) in origin.routes.items():
            own = {name: value.replace("{here}", place) for name, value in headers.items()}
            origin.routes[path] = (status, body, own)
        yield ["--pypi", place, "--npm", place, "--github", place, "--pause", "0"]


def _run(origin: Origin, root: Path) -> int:
    """Run the tool on a repository against the origin."""
    with _addresses(origin, root) as addresses:
        return main(["--root", str(root), *addresses])


def _entry(packages: str, settles: str, reason: str = "Read.") -> str:
    """Return one entry of the register."""
    return f"[[reviewed]]\npackages = {packages}\n{settles}\nreason = {json.dumps(reason)}\n"


def test_a_clean_run_names_what_nobody_could_ask(
    tmp_path: Path, origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """The control is asked for and not reported, and a package without a repository is named."""
    assert _run(origin, _repository(tmp_path)) == 0
    assert capsys.readouterr().out.splitlines() == [
        SETTLED,
        "2 packages, 2 repositories asked",
        "without a repository on GitHub: silent",
    ]
    assert {authorisation for _, authorisation in origin.seen} == {""}


@pytest.mark.parametrize(
    ("entry", "text"),
    [
        (
            _advisory("Quiet", "< 2.0.0"),
            "low, 2026-12-29, '< 2.0.0', repaired in '2.0.0': Slow on one text",
        ),
        (
            _advisory("quiet", "all"),
            "cannot be read, low, 2026-12-29, 'all', repaired in '2.0.0': Slow on one text",
        ),
        (
            _advisory("one/quiet", "< 2.0.0"),
            "names 'one/quiet', low, 2026-12-29, '< 2.0.0', repaired in '2.0.0': Slow on one text",
        ),
        (
            _advisory("another", "< 2.0.0"),
            "names 'another', low, 2026-12-29, '< 2.0.0', repaired in '2.0.0': Slow on one text",
        ),
        (
            _advisory(None, None),
            "names 'no package', low, 2026-12-29, '', repaired in '2.0.0': Slow on one text",
        ),
        (
            _advisory("quiet", "", vulnerabilities=[]),
            "names 'no package', low, 2026-12-29, '', repaired in '': Slow on one text",
        ),
    ],
)
def test_an_advisory_without_an_entry_fails(
    tmp_path: Path,
    origin: Origin,
    capsys: pytest.CaptureFixture[str],
    entry: dict[str, Any],
    text: str,
) -> None:
    """An affected version fails, and so does everything that a person has to read."""
    origin.advisories("one/quiet", entry)
    assert _run(origin, _repository(tmp_path)) == 1
    assert capsys.readouterr().out.splitlines()[0] == f"quiet 1.0: GHSA-aaaa-bbbb-cccc: {text}"


@pytest.mark.parametrize(
    "entry",
    [
        _advisory("quiet", "< 1.0"),
        _advisory("quiet", "< 2.0.0", withdrawn_at="2026-12-30T08:00:00Z"),
        _advisory("other", "< 1.0"),
    ],
)
def test_an_advisory_that_leaves_the_version_out_is_silent(
    tmp_path: Path, origin: Origin, capsys: pytest.CaptureFixture[str], entry: dict[str, Any]
) -> None:
    """So is one that its maintainer has withdrawn."""
    origin.advisories("one/quiet", entry)
    assert _run(origin, _repository(tmp_path)) == 0
    assert capsys.readouterr().out.startswith(SETTLED)


@pytest.mark.parametrize(
    ("named", "reported"),
    [
        ("loud", []),
        ("quiet", ["quiet 1.0"]),
        ("loud, quiet", ["loud 3.0", "quiet 1.0"]),
        ("another", []),
        ("one/quiet", ["loud 3.0", "quiet 1.0"]),
        ("https://github.com/one/quiet", ["loud 3.0", "quiet 1.0"]),
        ("pypi", ["loud 3.0", "quiet 1.0"]),
        ("", ["loud 3.0", "quiet 1.0"]),
    ],
)
def test_a_repository_of_several_packages_names_the_one_it_means(
    tmp_path: Path,
    origin: Origin,
    capsys: pytest.CaptureFixture[str],
    named: str,
    reported: list[str],
) -> None:
    """The name of a sister package or of a stranger is silent for ours; a vague one is not."""
    affected = "< 2.0.0" if named == "loud" else "< 4.0.0"
    origin.python("loud", {"Source": "https://github.com/One/Quiet"})
    origin.advisories("one/quiet", _advisory(named, affected))
    assert _run(origin, _repository(tmp_path, "loud==3.0\n")) == int(bool(reported))
    lines = capsys.readouterr().out.splitlines()
    assert [line.split(":")[0] for line in lines if "GHSA-aaaa" in line] == reported


def test_the_register_settles_advisories_and_foreign_names(
    tmp_path: Path, origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """An entry can be about one advisory, about a name, or about a closed repository."""
    origin.python("closed", {"Source": "https://github.com/one/closed"})
    origin.python("types", {"Source": "https://github.com/one/program"})
    origin.advisories("one/quiet", _advisory("quiet", "all"))
    origin.advisories("one/program", _advisory("program", "all", ghsa_id="GHSA-1"))
    register = (
        _entry('["quiet"]', 'advisories = ["GHSA-aaaa-bbbb-cccc"]')
        + _entry('["types"]', 'names = ["program"]')
        + _entry('["closed"]', 'advisories = ["one/closed"]')
    )
    root = _repository(tmp_path, "closed==1.0\ntypes[all]==1.0 ; extra\n", register=register)
    assert _run(origin, root) == 0, capsys.readouterr().out
    (root / REGISTER).write_text("reviewed = []\n", encoding="utf-8")
    assert _run(origin, root) == 1
    lines = capsys.readouterr().out.splitlines()
    assert "closed 1.0: one/closed: GitHub shows no such repository" in lines
    assert any(line.startswith("types 1.0: GHSA-1: names 'program', low") for line in lines)


@pytest.mark.parametrize(
    ("register", "error"),
    [
        (_entry("[]", 'names = ["a"]'), "entry 1 needs packages, a reason and what it settles"),
        (_entry('["quiet"]', ""), "entry 1 needs packages, a reason and what it settles"),
        (
            _entry('["quiet"]', 'names = ["a"]', reason=""),
            "entry 1 needs packages, a reason and what it settles",
        ),
        (
            _entry('["quiet", "gone"]', 'advisories = ["GHSA-aaaa-bbbb-cccc"]'),
            "entry 1: no finding needs 'gone'",
        ),
        (
            _entry('["quiet"]', 'advisories = ["GHSA-aaaa-bbbb-cccc", "GHSA-old"]'),
            "entry 1: no finding needs 'GHSA-old'",
        ),
        (
            _entry('["quiet"]', 'advisories = ["GHSA-aaaa-bbbb-cccc"]\nnames = ["quiet"]'),
            "entry 1: no finding needs 'quiet'",
        ),
    ],
)
def test_an_entry_that_is_not_whole_or_not_needed_fails(
    tmp_path: Path,
    origin: Origin,
    capsys: pytest.CaptureFixture[str],
    register: str,
    error: str,
) -> None:
    """The register holds no more than what a run finds."""
    origin.advisories("one/quiet", _advisory("quiet", "all"))
    assert _run(origin, _repository(tmp_path, register=register)) == 1
    assert f"{REGISTER.as_posix()}: {error}" in capsys.readouterr().out.splitlines()


def test_an_entry_settles_nothing_for_another_package(
    tmp_path: Path, origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """One advisory can name several packages, and each needs a reason of its own."""
    origin.python("loud", {"Source": "https://github.com/one/quiet"})
    origin.advisories("one/quiet", _advisory("loud, quiet", "< 4.0.0"))
    register = _entry('["quiet"]', 'advisories = ["GHSA-aaaa-bbbb-cccc"]')
    assert _run(origin, _repository(tmp_path, "loud==3.0\n", register=register)) == 1
    lines = capsys.readouterr().out.splitlines()
    assert [line.split(":")[0] for line in lines if "GHSA-aaaa" in line] == ["loud 3.0"]


def test_every_page_and_a_moved_repository_are_read(
    tmp_path: Path, origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """GitHub sends at most a hundred advisories at once, and a new address for an old name."""
    second = "/repositories/7/security-advisories?per_page=100&after=x"
    origin.add(_listing("one/quiet"), {}, 301, Location="/repositories/7/first")
    link = f'<{{here}}/before>; rel="prev", <{{here}}{second}>; rel="next"'
    origin.add("/repositories/7/first", [_advisory("quiet", "< 1.0")], Link=link)
    origin.add(second, [_advisory("quiet", "< 2.0.0", ghsa_id="GHSA-on-page-two")])
    assert _run(origin, _repository(tmp_path)) == 1
    assert capsys.readouterr().out.startswith("quiet 1.0: GHSA-on-page-two: low")


@pytest.mark.parametrize(
    "source",
    [
        "one/quiet",
        "github:one/quiet",
        {"type": "git", "url": "git+ssh://git@github.com/One/Quiet.git"},
    ],
)
def test_an_npm_package_names_its_repository_in_several_forms(
    tmp_path: Path, origin: Origin, capsys: pytest.CaptureFixture[str], source: object
) -> None:
    """A copy inside another package counts under its own name, a linked folder does not count."""
    origin.add("/@a%2Fscurry/latest", {"repository": source})
    origin.add("/real/latest", {"repository": source})
    origin.advisories("one/quiet", _advisory("@a/scurry", "< 2.0.0"))
    node = {
        "node_modules/glob/node_modules/@a/scurry": {"version": "1.0.0"},
        "node_modules/alias": {"name": "real", "version": "1.0.0"},
        "tools/part": {"version": "1.0.0", "link": True},
    }
    assert _run(origin, _repository(tmp_path, node=node)) == 1
    lines = capsys.readouterr().out.splitlines()
    assert [line.split(":")[0] for line in lines if "GHSA-aaaa" in line] == ["@a/scurry 1.0.0"]
    assert "without a repository on GitHub: none" in lines


@pytest.mark.parametrize(
    ("urls", "home", "asked"),
    [
        (
            {
                "Bug Tracker": "https://github.com/one/program/issues",
                "Homepage": "https://github.com/one/library",
            },
            None,
            "one/library",
        ),
        (
            {
                "Homepage": "https://example.org",
                "Source Code": "https://github.com/one/library/tree/main",
                "Issues": "https://github.com/one/program/issues",
            },
            None,
            "one/library",
        ),
        (
            {
                "Funding": "https://github.com/sponsors/one",
                "Changes": "https://github.com/one/library/releases",
            },
            "",
            "one/library",
        ),
        (
            {"Issues": "https://github.com/one/program/issues"},
            "https://github.com/one/library",
            "one/library",
        ),
        (None, None, ""),
    ],
)
def test_a_python_package_is_looked_up_where_it_calls_its_source(
    tmp_path: Path,
    origin: Origin,
    capsys: pytest.CaptureFixture[str],
    urls: dict[str, str] | None,
    home: str | None,
    asked: str,
) -> None:
    """The link to the issues can lead to another project, so it is taken last."""
    origin.python("library", urls, home)
    origin.advisories("one/library")
    assert _run(origin, _repository(tmp_path, "library==1.0\n")) == 0
    paths = {path for path, _ in origin.seen}
    assert _listing("one/program") not in paths
    assert (_listing("one/library") in paths) is (asked != "")
    assert ("library, silent" in capsys.readouterr().out) is (asked == "")


def test_a_package_that_the_index_does_not_know_is_named(
    tmp_path: Path, origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """Nobody can ask for its advisories, so the report says so."""
    assert _run(origin, _repository(tmp_path, "gone==1.0\n")) == 0
    assert "without a repository on GitHub: gone, silent" in capsys.readouterr().out


def test_a_busy_server_and_a_dropped_connection_are_asked_again(
    tmp_path: Path, origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """Three refusals in a row do not end the run, the fourth does."""
    root = _repository(tmp_path)
    origin.dropped = ["/pypi/quiet/json"]
    origin.busy = {_listing("one/quiet"): 3}
    assert _run(origin, root) == 0
    origin.busy = {_listing("one/quiet"): 4}
    capsys.readouterr()
    assert _run(origin, root) == 1
    line = capsys.readouterr().out
    assert line.startswith("there is no result: NoAnswerError: https://127.0.0.1:")
    assert line.endswith(f"{_listing('one/quiet')}: HTTP 503\n")


@pytest.mark.parametrize(
    ("path", "answer", "reason"),
    [
        ("/pypi/quiet/json", (403, b"{}", {}), "/pypi/quiet/json: HTTP 403"),
        ("/pypi/quiet/json", (200, b"<html>", {}), "/pypi/quiet/json is no JSON document"),
        (
            "/pypi/quiet/json",
            (302, b"", {"Location": "https://example.org/quiet"}),
            " sends the check to https://example.org/quiet",
        ),
        ("/pypi/quiet/json", (302, b"", {"Location": "json"}), "/pypi/quiet/json: HTTP 302"),
        ("/pypi/quiet/json", (200, b" " * ((64 << 20) + 1), {}), "with more than 67108864 bytes"),
        ("/silent/latest", (200, b"[]", {}), None),
        ("/silent/latest", (200, b'{"repository": {"type": "git"}}', {}), None),
        ("/silent/latest", (200, b'"text"', {}), "'str' object has no attribute 'get'"),
    ],
)
def test_an_answer_of_another_form_leaves_no_result(
    tmp_path: Path,
    origin: Origin,
    capsys: pytest.CaptureFixture[str],
    path: str,
    answer: tuple[int, bytes, dict[str, str]],
    reason: str | None,
) -> None:
    """An empty answer is none about the package; everything else ends the run."""
    origin.routes[path] = answer
    assert _run(origin, _repository(tmp_path)) == int(reason is not None)
    line = capsys.readouterr().out.splitlines()[0]
    if reason is not None:
        assert line.startswith("there is no result: ")
        assert line.endswith(reason)


def test_a_run_that_misses_the_control_proves_nothing(
    tmp_path: Path, origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """The server knows no advisory of the control."""
    origin.advisories("agronholm/anyio")
    assert _run(origin, _repository(tmp_path)) == 1
    line = f"the control {CONTROL_ADVISORY} was not found, so the answers prove nothing"
    assert capsys.readouterr().out.splitlines()[0] == line


@pytest.mark.parametrize(
    ("lock", "text", "reason"),
    [
        (LOCKS[0], None, "cannot be read: FileNotFoundError"),
        (LOCKS[1], "# nothing\n", "holds no package"),
        (LOCKS[-1], "{", "cannot be read: JSONDecodeError"),
        (LOCKS[-1], '{"packages": {"node_modules/x": null}}', "cannot be read: AttributeError"),
        (LOCKS[-2], "", "cannot be read: KeyError"),
    ],
)
def test_a_lock_that_cannot_be_read_leaves_no_result(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    lock: str,
    text: str | None,
    reason: str,
) -> None:
    """Nobody is asked, because the answers would leave packages out."""
    root = _repository(tmp_path)
    if text is None:
        (root / lock).unlink()
    else:
        (root / lock).write_text(text, encoding="utf-8")
    assert main(["--root", str(root), "--pypi", "https://127.0.0.1:9"]) == 1
    assert capsys.readouterr().out == f"there is no result: ValueError: {lock}: {reason}\n"


@pytest.mark.parametrize("address", ["http://127.0.0.1:9", "https://", "https://host/path"])
def test_only_the_address_of_a_protected_server_is_taken(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], address: str
) -> None:
    """The questions carry a token."""
    assert main(["--root", str(_repository(tmp_path)), "--github", address]) == 1
    text = f"there is no result: ValueError: {address!r} is not the https address of a server\n"
    assert capsys.readouterr().out == text


def test_the_command_gives_the_token_to_github_alone(tmp_path: Path, origin: Origin) -> None:
    """The registries need none."""
    root = _repository(tmp_path)
    with _addresses(origin, root) as addresses:
        completed = subprocess.run(
            [
                *(sys.executable, "-m", "tools.check_upstream_advisories"),
                *("--root", str(root), *addresses),
            ],
            cwd=ROOT,
            env={**os.environ, "GITHUB_TOKEN": "a-token"},
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=HANG_GUARD_SECONDS,
        )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout.startswith(SETTLED)
    assert {(path.startswith("/repos/"), token) for path, token in origin.seen} == {
        (True, "Bearer a-token"),
        (False, ""),
    }

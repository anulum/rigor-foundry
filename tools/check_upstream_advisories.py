# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — advisories that stand only in the repository of a package
"""Look for the locked packages in the advisories of their own repositories.

The audits of pip and npm and the scanner of OSV read global databases. A maintainer can publish
an advisory in the repository of the package alone, and then those checks stay silent. This one
asks the registry of each locked package for its repository, and GitHub for the advisories that
are published there.

Every finding has to stand in ``tools/upstream_advisories.toml`` with the reason why it does not
matter here. A new finding fails, and so does an entry that no finding needs any more. A text that
the program cannot read, an advisory under a name that leaves the package open and a repository
that does not answer are findings too.

The check needs the network, so it is no gate for a change. GitHub answers 60 questions an hour
without a token, which is not enough; the token is read from ``GITHUB_TOKEN``.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import time
import tomllib
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote, urljoin, urlsplit

from tools._repository import ROOT
from tools.advisory_ranges import affects
from tools.check_osv_locks import LOCKS

REGISTER: Final = Path("tools/upstream_advisories.toml")
PYPI: Final = "https://pypi.org"
NPM: Final = "https://registry.npmjs.org"
GITHUB: Final = "https://api.github.com"
_MOST_BYTES: Final = 64 << 20
_REDIRECTS: Final = frozenset({301, 302, 307, 308})
_BUSY: Final = frozenset({429, 500, 502, 503, 504})
_ATTEMPTS: Final = 4
_MOVES: Final = 3
_PIN: Final = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s;\\]+)", re.MULTILINE)
_NEXT_PAGE: Final = re.compile(r'<([^>]+)>;\s*rel="next"')
_ON_GITHUB: Final = re.compile(r"github(?:\.com[:/]|:)([\w.-]+/[\w.-]+)")
_VAGUE: Final = frozenset({"npm", "pip", "pypi"})
_LABELS: Final = ("source", "sourcecode", "repository", "github", "code", "homepage")
"""How Python packages call the link to their repository, the surest label first. The link to
the issues can lead to another project."""


class NoAnswerError(RuntimeError):
    """A server refused an answer, so the check has no result."""


@dataclass(frozen=True, order=True)
class Package:
    """One package of a lock.

    Parameters
    ----------
    ecosystem : str
        ``npm`` or ``pip``, as GitHub writes them.
    name : str
        Its name; a Python name in the normal form of the index.
    version : str
        The locked version.
    """

    ecosystem: str
    name: str
    version: str


CONTROL: Final = Package("pip", "anyio", "4.16.0")
"""A release with an advisory that every run has to find, or its answers prove nothing."""
CONTROL_ADVISORY: Final = "GHSA-g36m-r6gw-cj73"


@dataclass(frozen=True)
class Finding:
    """One advisory that names a locked package or leaves it open.

    Parameters
    ----------
    package : Package
        The locked package.
    advisory : str
        The identifier of the advisory, or the repository that does not answer.
    named : str
        The name under which the advisory stands when that leaves the package open, else empty.
    text : str
        What a reader needs to judge it.
    """

    package: Package
    advisory: str
    named: str
    text: str

    def __str__(self) -> str:
        """Return the finding as one line."""
        return f"{self.package.name} {self.package.version}: {self.advisory}: {self.text}"


@dataclass(frozen=True)
class Answers:
    """What the servers said.

    Parameters
    ----------
    repositories : Mapping[Package, str]
        The repository of each package, ``owner/name`` in small letters, or empty.
    advisories : Mapping[str, Sequence[Mapping[str, Any]] | None]
        The advisories of each repository, or None where GitHub knows no such repository.
    """

    repositories: Mapping[Package, str]
    advisories: Mapping[str, Sequence[Mapping[str, Any]] | None]


class Server:
    """One server that is asked over one connection.

    Parameters
    ----------
    address : str
        Its ``https`` address, without a path.
    token : str | None, default=None
        The token that it gets with each question.
    pause : float, default=10.0
        The seconds before a busy server is asked again.
    """

    def __init__(self, address: str, *, token: str | None = None, pause: float = 10.0) -> None:
        parts = urlsplit(address)
        if parts.scheme != "https" or not parts.hostname or parts.path.strip("/"):
            raise ValueError(f"{address!r} is not the https address of a server")
        self._address = f"https://{parts.netloc}"
        self._pause = pause
        self._headers = {"Accept": "application/json", "User-Agent": "dependency-advisory-check"}
        if token:
            self._headers["Authorization"] = f"Bearer {token}"
        self._connection = http.client.HTTPSConnection(parts.netloc, timeout=30)

    def _send(self, path: str) -> tuple[http.client.HTTPResponse, bytes]:
        """Ask once over the open connection."""
        self._connection.request("GET", path, headers=self._headers)
        response = self._connection.getresponse()
        body = response.read(_MOST_BYTES + 1)
        if len(body) > _MOST_BYTES:
            raise NoAnswerError(
                f"{self._address}{path} answers with more than {_MOST_BYTES} bytes"
            )
        return response, body

    def _ask(self, path: str) -> tuple[http.client.HTTPResponse, bytes]:
        """Ask until the server is no longer busy."""
        reason = ""
        for attempt in range(_ATTEMPTS):
            if attempt:
                time.sleep(self._pause)
            try:
                response, body = self._send(path)
            except (OSError, http.client.HTTPException) as error:
                self._connection.close()
                reason = f"{type(error).__name__}: {error}"
                continue
            if response.status not in _BUSY:
                return response, body
            reason = f"HTTP {response.status}"
        raise NoAnswerError(f"{self._address}{path}: {reason}")

    def _own(self, address: str) -> str:
        """Return the path of another address of this server; no other one is asked."""
        if not address.startswith(f"{self._address}/"):
            raise NoAnswerError(f"{self._address} sends the check to {address}")
        return address.removeprefix(self._address)

    def get(self, path: str) -> tuple[Any, str | None]:
        """Read one JSON document.

        Parameters
        ----------
        path : str
            The path of the document, with its query.

        Returns
        -------
        tuple[Any, str | None]
            The document, or None when there is none, and the path of the next page.
        """
        asked = path
        response, body = self._ask(asked)
        for _ in range(_MOVES):
            if response.status not in _REDIRECTS:
                break
            asked = self._own(urljoin(f"{self._address}{asked}", response.headers["Location"]))
            response, body = self._ask(asked)
        if response.status == 404:
            return None, None
        if response.status != 200:
            raise NoAnswerError(f"{self._address}{path}: HTTP {response.status}")
        try:
            document = json.loads(body)
        except ValueError as error:
            raise NoAnswerError(f"{self._address}{path} is no JSON document") from error
        following = _NEXT_PAGE.search(response.headers.get("Link", ""))
        return document, self._own(following[1]) if following else None


def _normal(name: str) -> str:
    """Write a package name the way a registry compares it."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _locked(path: Path) -> Iterator[Package]:
    """Yield the packages of one lock."""
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".txt":
        for name, version in _PIN.findall(text):
            yield Package("pip", _normal(name), version)
    elif path.suffix == ".toml":
        for entry in tomllib.loads(text)["packages"]:
            yield Package("pip", _normal(entry["name"]), entry["version"])
    else:
        for place, entry in json.loads(text)["packages"].items():
            if place and not entry.get("link"):
                name = entry.get("name") or place.rpartition("node_modules/")[2]
                yield Package("npm", name, entry["version"])


def _python_links(about: Mapping[str, Any]) -> list[str]:
    """Return the links of a Python package, those to its repository first."""
    places = dict.fromkeys(_LABELS, "")
    others: list[str] = []
    for label, link in (about.get("project_urls") or {}).items():
        plain = re.sub(r"[\W_]", "", label).lower()
        if plain in places:
            places[plain] = link
        else:
            others.append(link)
    return [*places.values(), about.get("home_page") or "", *others]


def _repository(package: Package, pypi: Server, npm: Server) -> str:
    """Return the repository on GitHub that a registry names for a package, or nothing."""
    if package.ecosystem == "npm":
        document, _ = npm.get(f"/{quote(package.name, safe='@')}/latest")
        source = (document or {}).get("repository") or ""
        links = [source.get("url") or "" if isinstance(source, dict) else source]
    else:
        document, _ = pypi.get(f"/pypi/{quote(package.name)}/json")
        links = _python_links((document or {}).get("info") or {})
    for link in links:
        found = _ON_GITHUB.search(link) or re.fullmatch(r"([\w.-]+/[\w.-]+)", link)
        if found and not found[1].startswith("sponsors/"):
            return found[1].removesuffix(".git").lower()
    return ""


def _advisories(repository: str, github: Server) -> list[dict[str, Any]] | None:
    """Return every advisory of a repository that is published and not withdrawn."""
    path: str | None = f"/repos/{repository}/security-advisories?state=published&per_page=100"
    found: list[dict[str, Any]] = []
    while path is not None:
        page, path = github.get(path)
        if page is None:
            return None
        found.extend(entry for entry in page if not entry["withdrawn_at"])
    return found


def ask(packages: Collection[Package], *, pypi: Server, npm: Server, github: Server) -> Answers:
    """Ask the registries for the repositories and GitHub for their advisories.

    Parameters
    ----------
    packages : Collection[Package]
        The packages in question.
    pypi : Server
        The index of the Python packages.
    npm : Server
        The registry of the npm packages.
    github : Server
        The interface of GitHub.

    Returns
    -------
    Answers
        What they said.
    """
    names = {(package.ecosystem, package.name): package for package in sorted(packages)}
    known = {name: _repository(package, pypi, npm) for name, package in names.items()}
    repositories = {package: known[package.ecosystem, package.name] for package in packages}
    wanted = sorted({repository for repository in known.values() if repository})
    return Answers(repositories, {name: _advisories(name, github) for name in wanted})


def _is_meant(named: str, package: Package, repository: str, siblings: set[str]) -> bool | None:
    """Say whether an advisory is about a package; None when its name leaves that open.

    Siblings are the locked packages of the same repository. A name that is empty, or that is the
    name of the repository, its address or a registry, says nothing. Any other foreign name leaves
    the package open only when it is the single one of its repository, because a project with
    several packages names them.
    """
    names = {_normal(word) for word in re.split(r"[,\s]+", named) if word}
    if _normal(package.name) in names:
        return True
    if names and names <= siblings:
        return False
    place = _normal(repository)
    vague = {place, _normal(repository.partition("/")[2]), *_VAGUE}
    if len(siblings) == 1 or not names or names & vague:
        return None
    return None if any(word.endswith(f"/{place}") for word in names) else False


def _judge(package: Package, repository: str, siblings: set[str], entry: Any) -> list[Finding]:
    """Return what one advisory holds against a package."""
    found: list[Finding] = []
    unnamed = {"package": None, "vulnerable_version_range": "", "patched_versions": ""}
    for part in entry["vulnerabilities"] or [unnamed]:
        named = ((part["package"] or {}).get("name") or "").strip()
        affected, patched = part["vulnerable_version_range"] or "", part["patched_versions"] or ""
        meant = _is_meant(named, package, repository, siblings)
        answer = meant is not False and affects(package.version, affected, patched)
        if answer is False:
            continue
        text = f"{entry['severity']}, {entry['published_at'][:10]}, {affected!r}"
        text += f", repaired in {patched!r}: {entry['summary']}"
        if meant is None:
            text = f"names {named or 'no package'!r}, {text}"
        elif answer is None:
            text = f"cannot be read, {text}"
        found.append(Finding(package, entry["ghsa_id"], named if meant is None else "", text))
    return found


def findings(answers: Answers) -> list[Finding]:
    """Return every advisory that names a locked package or leaves it open.

    Parameters
    ----------
    answers : Answers
        What the servers said.

    Returns
    -------
    list[Finding]
        The findings, one for each advisory and package, in the order of the packages.
    """
    siblings: dict[str, set[str]] = {}
    for package, repository in answers.repositories.items():
        siblings.setdefault(repository, set()).add(_normal(package.name))
    found: dict[tuple[Package, str], Finding] = {}
    for package, repository in sorted(answers.repositories.items()):
        if not repository:
            continue
        entries = answers.advisories[repository]
        if entries is None:
            text = "GitHub shows no such repository"
            found[package, repository] = Finding(package, repository, "", text)
            continue
        for entry in entries:
            for one in _judge(package, repository, siblings[repository], entry):
                found.setdefault((package, one.advisory), one)
    return list(found.values())


def _settled_by(entry: Mapping[str, Any], finding: Finding) -> str | None:
    """Return what an entry of the register settles a finding with: the advisory or a name."""
    if finding.package.name not in entry["packages"]:
        return None
    if finding.named and finding.named in entry.get("names", ()):
        return finding.named
    return finding.advisory if finding.advisory in entry.get("advisories", ()) else None


def register_errors(register: Mapping[str, Any], found: Collection[Finding]) -> list[str]:
    """Compare the findings with the register.

    Parameters
    ----------
    register : Mapping[str, Any]
        The list ``reviewed`` holds for each entry its ``packages``, a ``reason`` and the
        ``advisories`` or the foreign ``names`` that it settles for them.
    found : Collection[Finding]
        The findings of a run.

    Returns
    -------
    list[str]
        Each finding without an entry, and each entry that is not whole or that no finding needs.
    """
    errors: list[str] = []
    open_ones = set(found)
    for number, entry in enumerate(register["reviewed"], start=1):
        place = f"{REGISTER.as_posix()}: entry {number}"
        settling = [*entry.get("advisories", ()), *entry.get("names", ())]
        if not (entry.get("packages") and entry.get("reason") and settling):
            errors.append(f"{place} needs packages, a reason and what it settles")
            continue
        used = {one: value for one in found if (value := _settled_by(entry, one)) is not None}
        named = {one.package.name for one in used}
        idle = [name for name in entry["packages"] if name not in named]
        idle += [value for value in settling if value not in used.values()]
        errors += [f"{place}: no finding needs {value!r}" for value in idle]
        open_ones -= used.keys()
    return [*(str(one) for one in found if one in open_ones), *errors]


def locked_packages(root: Path) -> set[Package]:
    """Return the packages of every dependency lock.

    Parameters
    ----------
    root : Path
        The repository.

    Returns
    -------
    set[Package]
        The packages with their versions.

    Raises
    ------
    ValueError
        When a lock cannot be read or holds no package.
    """
    packages: set[Package] = set()
    for lock in LOCKS:
        try:
            own = set(_locked(root / lock))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"{lock}: cannot be read: {type(error).__name__}") from error
        if not own:
            raise ValueError(f"{lock}: holds no package")
        packages |= own
    return packages


def main(argv: Sequence[str] | None = None) -> int:
    """Print each finding that the register does not settle.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        ``[--root PATH] [--pypi URL] [--npm URL] [--github URL] [--pause SECONDS]``; None reads
        the arguments of the process.

    Returns
    -------
    int
        0 when the register settles every finding, 1 otherwise and when there is no answer.
    """
    parser = argparse.ArgumentParser(
        description="Look for the locked packages in the advisories of their own repositories."
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="the repository")
    parser.add_argument("--pypi", default=PYPI, help="address of the Python index")
    parser.add_argument("--npm", default=NPM, help="address of the npm registry")
    parser.add_argument("--github", default=GITHUB, help="address of the interface of GitHub")
    parser.add_argument("--pause", type=float, default=10.0, help="seconds before a busy server")
    options = parser.parse_args(argv)
    try:
        register = tomllib.loads((options.root / REGISTER).read_text(encoding="utf-8"))
        packages = locked_packages(options.root)
        answers = ask(
            {CONTROL, *packages},
            pypi=Server(options.pypi, pause=options.pause),
            npm=Server(options.npm, pause=options.pause),
            github=Server(
                options.github, token=os.environ.get("GITHUB_TOKEN"), pause=options.pause
            ),
        )
        found = findings(answers)
        errors = register_errors(register, [one for one in found if one.package in packages])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, NoAnswerError) as error:
        print(f"there is no result: {type(error).__name__}: {error}")
        return 1
    if not any(one.package == CONTROL and one.advisory == CONTROL_ADVISORY for one in found):
        errors.append(
            f"the control {CONTROL_ADVISORY} was not found, so the answers prove nothing"
        )
    silent = sorted({one.name for one, place in answers.repositories.items() if not place})
    print("\n".join(errors) or "The register settles every advisory of the packages' repositories")
    print(f"{len(packages)} packages, {len(answers.advisories)} repositories asked")
    print(f"without a repository on GitHub: {', '.join(silent) or 'none'}")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())

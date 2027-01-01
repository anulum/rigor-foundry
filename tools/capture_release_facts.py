# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — capture of a commit's GitHub settings, CI results and PyPI state
"""Write what GitHub and PyPI say about one commit to files that the audits read.

The package opens no network connection, so this program does it apart. It reads over
HTTPS from GitHub's API and from PyPI, changes nothing there, and writes two files to
a new directory:

- ``snapshot.json``, a ``rigor.tier0.snapshot.v3`` document with the repository's
  settings and its PyPI state,
- ``ci-jobs.json``, a ``rigor.github.jobs.v1`` document with every workflow run of the
  commit and the last result of each of its jobs.

An answer that cannot be read ends the capture without any file. It is never taken for
a setting that is switched off.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, TypeAlias
from urllib.parse import quote, urlparse

from rigor_foundry.safe_output import write_new_output
from rigor_foundry.settings_snapshot import TIER0_SNAPSHOT_V3_SCHEMA, parse_snapshot_source
from rigor_foundry.tier0_audit import parse_snapshot_facts
from tools.pinned_download import PinnedAsset, RefusedRequest, fetch

JOBS_SCHEMA: Final = "rigor.github.jobs.v1"
"""Schema of the captured workflow runs and jobs of one commit."""

_ANSWER_BYTES: Final = 64 * 1024 * 1024
_PAGE: Final = 100
_PROJECT: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z")
_TOKEN: Final = re.compile(r"[\x21-\x7e]+\Z")

Row: TypeAlias = dict[str, object]


@dataclass(frozen=True)
class Services:
    """The addresses the capture reads from.

    Attributes
    ----------
    github : str
        The origin of GitHub's REST API.
    pypi : str
        The origin of the package index.
    pause : float
        The seconds before a failed transfer is tried again for the first time.
    """

    github: str = "https://api.github.com"
    pypi: str = "https://pypi.org"
    pause: float = 2.0


PUBLIC_SERVICES: Final = Services()
"""GitHub's and PyPI's own addresses."""


class CaptureError(RuntimeError):
    """An answer is missing, refused or not what the capture has to read."""


def _answer(address: str, pause: float, headers: tuple[tuple[str, str], ...] = ()) -> object:
    """Return the JSON value behind an address."""
    parts = urlparse(address)
    asset = PinnedAsset(
        f"answer of {parts.hostname}{parts.path}",
        address,
        _ANSWER_BYTES,
        hosts=frozenset({str(parts.hostname)}),
        pause=pause,
        headers=headers,
    )
    try:
        return json.loads(fetch(asset))
    except ValueError as error:
        raise CaptureError(f"the {asset.name} is not JSON") from error


def _row(value: object, what: str) -> Row:
    """Return a JSON object, or say what is not one."""
    if not isinstance(value, dict):
        raise CaptureError(f"{what} is not an object")
    return value


def _optional(value: object, what: str) -> Row:
    """Return a JSON object, empty when GitHub leaves it out or gives null."""
    return {} if value is None else _row(value, what)


def _rows(value: object, what: str) -> list[Row]:
    """Return a list of JSON objects, or say what is not one."""
    if not isinstance(value, list):
        raise CaptureError(f"{what} is not a list")
    return [_row(item, f"an entry of {what}") for item in value]


def _text(row: Row, key: str, what: str) -> str:
    """Return a text field, or say which one is missing."""
    value = row.get(key)
    if not isinstance(value, str) or not value:
        raise CaptureError(f"{what} has no {key}")
    return value


class _GitHub:
    """Read one repository through GitHub's REST API.

    Parameters
    ----------
    services : Services
        The addresses to read from.
    token : str
        The token of an account that may read the repository's settings.
    repository : str
        The repository as ``owner/name``.
    """

    def __init__(self, services: Services, token: str, repository: str) -> None:
        self._root = f"{services.github}/repos/{repository}"
        self._pause = services.pause
        self._headers = (
            ("Accept", "application/vnd.github+json"),
            ("Authorization", f"Bearer {token}"),
            ("X-GitHub-Api-Version", "2022-11-28"),
        )

    def read(self, path: str, *, absent: tuple[int, str] | None = None) -> object:
        """Return one answer.

        Parameters
        ----------
        path : str
            The address below the repository, empty or with its leading slash.
        absent : tuple[int, str] | None
            The status and the start of the message with which GitHub says that the
            setting does not exist.

        Returns
        -------
        object
            The JSON value, or ``None`` for a setting that does not exist.

        Raises
        ------
        CaptureError
            GitHub refuses the request in any other way.
        """
        try:
            return _answer(self._root + path, self._pause, self._headers)
        except RefusedRequest as refusal:
            if absent is not None and refusal.status == absent[0]:
                try:
                    message = json.loads(refusal.body)["message"]
                except (ValueError, KeyError, TypeError):
                    message = None
                if isinstance(message, str) and message.startswith(absent[1]):
                    return None
            raise CaptureError(
                f"GitHub refused {path or 'the repository'} with status {refusal.status}"
            ) from refusal

    def pages(self, path: str, key: str | None = None) -> list[Row]:
        """Return the entries of every page of a list.

        Parameters
        ----------
        path : str
            The address below the repository.
        key : str | None
            The field that holds the list when the answer is an object with a count.

        Returns
        -------
        list[Row]
            The entries in GitHub's order.

        Raises
        ------
        CaptureError
            An answer has another form, or its count is not the number of entries.
        """
        entries: list[Row] = []
        mark = "&" if "?" in path else "?"
        page: list[Row] | None = None
        listed: Row = {}
        while page is None or len(page) == _PAGE:
            number = len(entries) // _PAGE + 1
            answer = self.read(f"{path}{mark}per_page={_PAGE}&page={number}")
            listed = {} if key is None else _row(answer, path)
            page = _rows(answer if key is None else listed.get(key), path)
            entries += page
        if key is not None and listed.get("total_count") != len(entries):
            raise CaptureError(f"GitHub did not list every entry of {path}")
        return entries


def _required_checks(protection: Row, rules: Sequence[Row]) -> list[str]:
    """Return the names of the checks the default branch requires, from both mechanisms."""
    names: set[str] = set()
    classic = _optional(protection.get("required_status_checks"), "required_status_checks")
    if classic:
        contexts = classic.get("contexts")
        if not isinstance(contexts, list):
            raise CaptureError("required_status_checks has no contexts")
        names.update(str(name) for name in contexts)
    for rule in rules:
        if rule.get("type") == "required_status_checks":
            parameters = _row(rule.get("parameters"), "a rule's parameters")
            checks = _rows(parameters.get("required_status_checks"), "a rule's checks")
            names.update(_text(check, "context", "a rule's check") for check in checks)
    return sorted(names)


def _demanded(protection: Row, rules: Sequence[Row], name: str) -> bool:
    """Return whether the branch protection or a rule demands one property of commits."""
    classic = _optional(protection.get(name), name).get("enabled") is True
    return classic or any(rule.get("type") == name for rule in rules)


def _reviewed_release(environments: Sequence[Row]) -> bool:
    """Return whether the environment ``pypi`` waits for a reviewer."""
    return any(
        rule.get("type") == "required_reviewers"
        for environment in environments
        if environment.get("name") == "pypi"
        for rule in _rows(environment.get("protection_rules"), "the environment's rules")
    )


def _tags_verified(github: _GitHub, revision: str) -> str:
    """Return whether GitHub verified the signature of every release tag of the commit."""
    names = [
        _text(tag, "name", "a tag")
        for tag in github.pages("/tags")
        if _row(tag.get("commit"), "a tag's commit").get("sha") == revision
    ]
    verified: list[bool] = []
    for name in (name for name in names if name.startswith("v")):
        reference = _row(github.read(f"/git/ref/tags/{quote(name)}"), "a tag's reference")
        target = _row(reference.get("object"), "a tag's object")
        if target.get("type") != "tag":
            verified.append(False)
            continue
        tag = _row(github.read(f"/git/tags/{_text(target, 'sha', 'a tag')}"), "an annotated tag")
        verified.append(_row(tag.get("verification"), "a verification").get("verified") is True)
    return str(all(verified)).lower() if verified else ""


def _release_files(github: _GitHub) -> list[str]:
    """Return the names of the files of the newest release, none when there is no release."""
    release = github.read("/releases/latest", absent=(404, "Not Found"))
    if release is None:
        return []
    number = _row(release, "the newest release").get("id")
    if not isinstance(number, int):
        raise CaptureError("the newest release has no id")
    files = github.pages(f"/releases/{number}/assets")
    return sorted(_text(file, "name", "a file of the release") for file in files)


def _settings(github: _GitHub, repository: str, revision: str) -> Row:
    """Return the settings of the repository that ``tier0-audit`` reads."""
    about = _row(github.read(""), "the repository")
    if about.get("full_name") != repository:
        raise CaptureError(f"GitHub names the repository {about.get('full_name')!r}")
    if _row(about.get("permissions"), "the token's permissions").get("admin") is not True:
        raise CaptureError("the token may not read the repository's settings")
    if _row(github.read(f"/git/commits/{revision}"), "the commit").get("sha") != revision:
        raise CaptureError("GitHub gave another commit")
    branch = quote(_text(about, "default_branch", "the repository"), safe="")
    # GitHub leaves the field out where the products are not available, as in a private
    # repository. An administrator's token rules out that it is only hidden.
    security = _optional(about.get("security_and_analysis"), "the security settings")
    products = {
        name: _optional(security.get(name), name).get("status") == "enabled"
        for name in ("secret_scanning", "secret_scanning_push_protection")
    }
    protection = _optional(
        github.read(f"/branches/{branch}/protection", absent=(404, "Branch not protected")),
        "the branch protection",
    )
    rules = github.pages(f"/rules/branches/{branch}")
    # Private reports exist for public repositories only; the address is missing elsewhere.
    reports = github.read(
        "/private-vulnerability-reporting",
        absent=None if about.get("visibility") == "public" else (404, ""),
    )
    scanning = github.read(
        "/code-scanning/default-setup", absent=(403, "Code scanning is not enabled")
    )
    return {
        "present": True,
        "visibility": about.get("visibility"),
        "has_pages": about.get("has_pages"),
        "homepage": "" if about.get("homepage") is None else about["homepage"],
        "discussions": about.get("has_discussions"),
        "secret_scanning": products["secret_scanning"],
        "push_protection": products["secret_scanning_push_protection"],
        "branches": sorted(_text(row, "name", "a branch") for row in github.pages("/branches")),
        "checks": _required_checks(protection, rules),
        "linear": _demanded(protection, rules, "required_linear_history"),
        "signatures": _demanded(protection, rules, "required_signatures"),
        "pypi_reviewer": _reviewed_release(github.pages("/environments", "environments")),
        "pvr": _optional(reports, "the private reports").get("enabled") is True,
        "codeql_default": _optional(scanning, "the default setup").get("state") == "configured",
        "tag_verified": _tags_verified(github, revision),
        "topics": about.get("topics"),
        "release_files": _release_files(github),
    }


def _runs(github: _GitHub, revision: str) -> list[Row]:
    """Return every workflow run of the commit with the last result of each job."""
    runs: dict[int, Row] = {}
    for run in github.pages(f"/actions/runs?head_sha={revision}", "workflow_runs"):
        number = run.get("id")
        if not isinstance(number, int) or run.get("head_sha") != revision:
            raise CaptureError("GitHub listed a run of another commit")
        jobs = github.pages(f"/actions/runs/{number}/jobs?filter=latest", "jobs")
        runs[number] = {
            "id": number,
            "workflow": _text(run, "path", "a run").partition("@")[0],
            "event": _text(run, "event", "a run"),
            "attempt": run.get("run_attempt"),
            "conclusion": run.get("conclusion"),
            "jobs": [
                {
                    "name": _text(job, "name", "a job"),
                    "conclusion": job.get("conclusion"),
                    "url": _text(job, "html_url", "a job"),
                }
                for job in jobs
            ],
        }
    return [run for _number, run in sorted(runs.items())]


def _published(services: Services, project: str) -> bool:
    """Return whether the package index knows a release of the project."""
    try:
        answer = _answer(f"{services.pypi}/pypi/{project}/json", services.pause)
    except RefusedRequest as refusal:
        if refusal.status == 404:
            return False
        raise CaptureError(f"PyPI refused the project with status {refusal.status}") from refusal
    about = _row(_row(answer, "the project").get("info"), "the project's data")
    return bool(_text(about, "version", "the project's data"))


def capture(
    repository: str, revision: str, project: str | None, token: str, services: Services
) -> tuple[Row, Row]:
    """Return the settings snapshot and the CI results of one commit.

    Parameters
    ----------
    repository : str
        The GitHub repository as ``owner/name``, in GitHub's own spelling.
    revision : str
        The full identifier of the commit.
    project : str | None
        The name of the project on PyPI, or ``None`` for a repository without a package. PyPI
        is not asked then: a foreign project can have the name of the repository.
    token : str
        A GitHub token of an account that administers the repository.
    services : Services
        The addresses to read from.

    Returns
    -------
    tuple[Row, Row]
        The ``rigor.tier0.snapshot.v3`` and the ``rigor.github.jobs.v1`` document.

    Raises
    ------
    ValueError
        The repository, the commit, the project or the token is malformed, or a
        setting has another type than the audit reads.
    """
    names: Row = {"repository": repository, "revision": revision}
    parse_snapshot_source({"schema_version": TIER0_SNAPSHOT_V3_SCHEMA, **names})
    if project is not None and _PROJECT.match(project) is None:
        raise ValueError("the PyPI project name is malformed")
    # The value itself must not reach a message.
    if _TOKEN.match(token) is None:
        raise ValueError("GITHUB_TOKEN holds no usable token")
    github = _GitHub(services, token, repository)
    snapshot: Row = {
        "schema_version": TIER0_SNAPSHOT_V3_SCHEMA,
        **names,
        "remote": _settings(github, repository, revision),
        "pypi_published": project is not None and _published(services, project),
    }
    parse_snapshot_facts(snapshot)
    return snapshot, {"schema_version": JOBS_SCHEMA, **names, "runs": _runs(github, revision)}


def main(argv: Sequence[str] | None = None, services: Services = PUBLIC_SERVICES) -> int:
    """Capture the facts of one commit into a new directory.

    Parameters
    ----------
    argv : Sequence[str] | None
        The command line without the program's name.
    services : Services
        The addresses to read from.

    Returns
    -------
    int
        Zero after both files are written, two after a refusal.
    """
    parser = argparse.ArgumentParser(
        description="Capture GitHub settings, CI results and the PyPI state of one commit.",
        epilog="GITHUB_TOKEN names a token of an account that administers the repository.",
    )
    parser.add_argument("--repository", required=True, metavar="OWNER/NAME")
    parser.add_argument("--revision", required=True, metavar="COMMIT")
    parser.add_argument(
        "--pypi-project", metavar="NAME", help="leave it out for a repository without a package"
    )
    parser.add_argument("--output", required=True, type=Path, metavar="NEW_DIR")
    args = parser.parse_args(argv)
    try:
        documents = capture(
            args.repository,
            args.revision,
            args.pypi_project,
            os.environ.get("GITHUB_TOKEN", ""),
            services,
        )
        args.output.mkdir(mode=0o700)
        for name, document in zip(("snapshot.json", "ci-jobs.json"), documents, strict=True):
            text = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True)
            write_new_output(args.output / name, text + "\n")
    except (RuntimeError, ValueError, OSError) as error:
        print(f"capture refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

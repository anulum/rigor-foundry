# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — capture of a commit's facts from a real HTTPS server
"""Capture a repository's facts from a local HTTPS server with GitHub's answers."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from tls_origin import issue_certificate, serve_https

from rigor_foundry.settings_snapshot import SnapshotSource, parse_snapshot_source
from rigor_foundry.tier0_audit import parse_snapshot_facts
from tools.capture_release_facts import PUBLIC_SERVICES, Services, capture, main

REPOSITORY = "anulum/demo"
REVISION = "a" * 40
ROOT = f"/repos/{REPOSITORY}"
TOKEN = "ghp_exampleOfNoAccount"
PROTECTION = f"{ROOT}/branches/main/protection"
RULES = f"{ROOT}/rules/branches/main"
REPORTS = f"{ROOT}/private-vulnerability-reporting"
SCANNING = f"{ROOT}/code-scanning/default-setup"
NEWEST = f"{ROOT}/releases/latest"
RUNS = f"{ROOT}/actions/runs"
JOBS = f"{RUNS}/12/jobs"
PROJECT = "/pypi/demo/json"


def _job(name: str, conclusion: str | None = "success") -> dict[str, object]:
    """Return one job as GitHub lists it."""
    url = f"https://github.com/{REPOSITORY}/actions/runs/12/job/34"
    return {"name": name, "conclusion": conclusion, "html_url": url, "status": "completed"}


def _run(number: int, path: str, event: str = "push") -> dict[str, object]:
    """Return one workflow run as GitHub lists it."""
    return {
        "id": number,
        "path": path,
        "event": event,
        "head_sha": REVISION,
        "run_attempt": 2,
        "conclusion": "success",
    }


def _answers() -> dict[str, Any]:
    """Return GitHub's and PyPI's answers for one public repository, by path."""
    return {
        ROOT: {
            "full_name": REPOSITORY,
            "permissions": {"admin": True},
            "visibility": "public",
            "has_pages": True,
            "homepage": "https://example.invalid",
            "has_discussions": True,
            "topics": ["assurance"],
            "default_branch": "main",
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            },
        },
        f"{ROOT}/git/commits/{REVISION}": {"sha": REVISION},
        f"{ROOT}/branches": [{"name": "main"}, {"name": "gh-pages"}],
        PROTECTION: {
            "required_status_checks": {"contexts": ["gate", "build"]},
            "required_linear_history": {"enabled": True},
            "required_signatures": {"enabled": False},
        },
        RULES: [],
        REPORTS: {"enabled": True},
        SCANNING: {"state": "not-configured"},
        f"{ROOT}/environments": {
            "total_count": 2,
            "environments": [
                {"name": "github-pages", "protection_rules": [{"type": "branch_policy"}]},
                {"name": "pypi", "protection_rules": [{"type": "required_reviewers"}]},
            ],
        },
        f"{ROOT}/tags": [
            {"name": "v1.0.0", "commit": {"sha": REVISION}},
            {"name": "snapshot", "commit": {"sha": REVISION}},
            {"name": "v0.9.0", "commit": {"sha": "b" * 40}},
        ],
        f"{ROOT}/git/ref/tags/v1.0.0": {"object": {"type": "tag", "sha": "c" * 40}},
        f"{ROOT}/git/tags/{'c' * 40}": {"verification": {"verified": True}},
        RUNS: {
            "total_count": 2,
            "workflow_runs": [
                _run(100, "dynamic/dependabot/update-graph", "dynamic"),
                _run(12, ".github/workflows/ci.yml@refs/heads/main"),
            ],
        },
        JOBS: {"total_count": 2, "jobs": [_job("quality"), _job("late", None)]},
        f"{RUNS}/100/jobs": {"total_count": 0, "jobs": []},
        NEWEST: {"id": 7},
        f"{ROOT}/releases/7/assets": [{"name": "demo.whl"}, {"name": "demo-crate.json"}],
        PROJECT: {"info": {"version": "1.0.0"}},
    }


@dataclass
class Origin:
    """A server that gives fixed answers, and the requests it got."""

    services: Services
    answers: dict[str, Any] = field(default_factory=_answers)
    requests: list[tuple[str, str | None]] = field(default_factory=list)

    def respond(self, handler: BaseHTTPRequestHandler) -> None:
        """Give the answer of the requested path, one page of it when it is a list.

        Parameters
        ----------
        handler : BaseHTTPRequestHandler
            The request's handler.
        """
        parts = urlsplit(handler.path)
        self.requests.append((handler.path, handler.headers.get("Authorization")))
        answer = self.answers.get(parts.path, Refusal(404, {"message": "Not Found"}))
        status = 200
        if isinstance(answer, Refusal):
            status, answer = answer.status, answer.body
        query = parse_qs(parts.query)
        if "page" in query:
            first = (int(query["page"][0]) - 1) * int(query["per_page"][0])
            last = first + int(query["per_page"][0])
            if isinstance(answer, list):
                answer = answer[first:last]
            elif isinstance(answer, dict):
                answer = {
                    key: value[first:last] if isinstance(value, list) else value
                    for key, value in answer.items()
                }
        body = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
        handler.send_response(status)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def facts(self) -> tuple[dict[str, Any], dict[str, Any]]:
        """Capture the repository from this server.

        Returns
        -------
        tuple[dict[str, Any], dict[str, Any]]
            The snapshot and the CI results.
        """
        return capture(REPOSITORY, REVISION, "demo", TOKEN, self.services)


@dataclass(frozen=True)
class Refusal:
    """An answer with an error status."""

    status: int
    body: object


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """Return a certificate and its key for ``localhost``.

    Parameters
    ----------
    tmp_path_factory : pytest.TempPathFactory
        Source of the owned directory.

    Returns
    -------
    tuple[Path, Path]
        The certificate and the key.
    """
    return issue_certificate(tmp_path_factory.mktemp("tls"), dns_names=("localhost",))


@pytest.fixture
def origin(certificate: tuple[Path, Path]) -> Iterator[Origin]:
    """Run a server that answers as GitHub and PyPI do for one public repository.

    Parameters
    ----------
    certificate : tuple[Path, Path]
        The server's certificate and key.

    Yields
    ------
    Origin
        The server's answers and requests.
    """
    state = Origin(PUBLIC_SERVICES)
    with serve_https(certificate, state.respond) as port:
        address = f"https://localhost:{port}"
        state.services = Services(github=address, pypi=address, pause=0.01)
        yield state


def test_a_public_repository_is_captured_as_its_answers_say(origin: Origin) -> None:
    """Every setting and every job of the commit is taken from its own answer."""
    snapshot, jobs = origin.facts()
    assert snapshot == {
        "schema_version": "rigor.tier0.snapshot.v3",
        "repository": REPOSITORY,
        "revision": REVISION,
        "pypi_published": True,
        "remote": {
            "present": True,
            "visibility": "public",
            "has_pages": True,
            "homepage": "https://example.invalid",
            "discussions": True,
            "secret_scanning": True,
            "push_protection": False,
            "branches": ["gh-pages", "main"],
            "checks": ["build", "gate"],
            "linear": True,
            "signatures": False,
            "pypi_reviewer": True,
            "pvr": True,
            "codeql_default": False,
            "tag_verified": "true",
            "topics": ["assurance"],
            "release_files": ["demo-crate.json", "demo.whl"],
        },
    }
    assert parse_snapshot_source(snapshot) == SnapshotSource(REPOSITORY, REVISION)
    assert parse_snapshot_facts(snapshot)[1] is True
    url = f"https://github.com/{REPOSITORY}/actions/runs/12/job/34"
    assert jobs == {
        "schema_version": "rigor.github.jobs.v1",
        "repository": REPOSITORY,
        "revision": REVISION,
        "runs": [
            {
                "id": 12,
                "workflow": ".github/workflows/ci.yml",
                "event": "push",
                "attempt": 2,
                "conclusion": "success",
                "jobs": [
                    {"name": "quality", "conclusion": "success", "url": url},
                    {"name": "late", "conclusion": None, "url": url},
                ],
            },
            {
                "id": 100,
                "workflow": "dynamic/dependabot/update-graph",
                "event": "dynamic",
                "attempt": 2,
                "conclusion": "success",
                "jobs": [],
            },
        ],
    }


def test_the_token_goes_to_github_alone_and_only_this_commit_is_asked_for(origin: Origin) -> None:
    """PyPI gets no token; runs are listed for the commit, jobs for their last attempt."""
    origin.facts()
    sent = dict(origin.requests)
    assert sent.pop(PROJECT) is None
    assert set(sent.values()) == {f"Bearer {TOKEN}"}
    assert f"{RUNS}?head_sha={REVISION}&per_page=100&page=1" in sent
    assert f"{JOBS}?filter=latest&per_page=100&page=1" in sent


def test_a_private_repository_has_the_settings_github_leaves_out_switched_off(
    origin: Origin,
) -> None:
    """An administrator's token reads what a private repository lacks as absent."""
    del origin.answers[ROOT]["security_and_analysis"]
    origin.answers[ROOT] |= {"visibility": "private", "homepage": None}
    origin.answers[PROTECTION] = Refusal(404, {"message": "Branch not protected"})
    del origin.answers[REPORTS], origin.answers[PROJECT]
    origin.answers[SCANNING] = Refusal(
        403, {"message": "Code scanning is not enabled for this repository. Please enable it."}
    )
    snapshot, _jobs = origin.facts()
    remote = snapshot["remote"]
    off = ("secret_scanning", "push_protection", "linear", "signatures", "pvr", "codeql_default")
    assert not any(remote[name] for name in off)
    assert (remote["visibility"], remote["homepage"], remote["checks"]) == ("private", "", [])
    assert snapshot["pypi_published"] is False


@pytest.mark.parametrize("body", [{"message": 4}, {}, b""])
def test_only_a_message_of_github_says_that_a_setting_does_not_exist(
    origin: Origin, body: object
) -> None:
    """Another server's 404 is no word about private reports, even without a fixed text."""
    origin.answers[ROOT]["visibility"] = "private"
    origin.answers[REPORTS] = Refusal(404, body)
    with pytest.raises(RuntimeError, match="reporting with status 404"):
        origin.facts()


def test_rules_count_beside_the_branch_protection(origin: Origin) -> None:
    """Checks and demands of both mechanisms are joined, each name once."""
    origin.answers[PROTECTION] = {"required_status_checks": None}
    origin.answers[RULES] = [
        {"type": "deletion"},
        {"type": "required_linear_history"},
        {"type": "required_signatures"},
        {
            "type": "required_status_checks",
            "parameters": {"required_status_checks": [{"context": "gate"}, {"context": "a"}]},
        },
        {
            "type": "required_status_checks",
            "parameters": {"required_status_checks": [{"context": "gate"}]},
        },
    ]
    origin.answers[SCANNING] = {"state": "configured"}
    remote = origin.facts()[0]["remote"]
    assert remote["checks"] == ["a", "gate"]
    assert remote["linear"] and remote["signatures"] and remote["codeql_default"]


@pytest.mark.parametrize(
    ("tags", "references", "expected"),
    [
        ([], {}, ""),
        (["other"], {}, ""),
        (["v1"], {"v1": {"type": "commit", "sha": REVISION}}, "false"),
        (["v1"], {"v1": {"type": "tag", "sha": "d" * 40}}, "false"),
        (
            ["v1", "v1.0"],
            {"v1": {"type": "tag", "sha": "c" * 40}, "v1.0": {"type": "tag", "sha": "d" * 40}},
            "false",
        ),
        (
            ["v1", "v1.0"],
            {"v1": {"type": "tag", "sha": "c" * 40}, "v1.0": {"type": "tag", "sha": "c" * 40}},
            "true",
        ),
    ],
)
def test_every_release_tag_of_the_commit_needs_a_verified_signature(
    origin: Origin, tags: list[str], references: dict[str, object], expected: str
) -> None:
    """A tag without an object of its own, or with an unverified one, is not verified."""
    origin.answers[f"{ROOT}/tags"] = [{"name": name, "commit": {"sha": REVISION}} for name in tags]
    for name, target in references.items():
        origin.answers[f"{ROOT}/git/ref/tags/{name}"] = {"object": target}
    origin.answers[f"{ROOT}/git/tags/{'d' * 40}"] = {"verification": {"verified": False}}
    assert origin.facts()[0]["remote"]["tag_verified"] == expected


def test_a_repository_without_a_release_has_no_files_of_one(origin: Origin) -> None:
    """GitHub's 404 is an answer here: the list is empty and not missing."""
    origin.answers[NEWEST] = Refusal(404, {"message": "Not Found"})
    assert origin.facts()[0]["remote"]["release_files"] == []


@pytest.mark.parametrize("rules", [[], [{"type": "wait_timer"}]])
def test_a_release_environment_without_a_reviewer_is_not_reviewed(
    origin: Origin, rules: list[object]
) -> None:
    """Only a required reviewer of the environment ``pypi`` counts."""
    origin.answers[f"{ROOT}/environments"] = {
        "total_count": 2,
        "environments": [
            {"name": "pypi", "protection_rules": rules},
            {"name": "container", "protection_rules": [{"type": "required_reviewers"}]},
        ],
    }
    assert origin.facts()[0]["remote"]["pypi_reviewer"] is False


@pytest.mark.parametrize("count", [99, 100, 101, 200])
def test_every_page_of_a_list_is_read(origin: Origin, count: int) -> None:
    """Lists of any length are whole, with and without a count beside them."""
    origin.answers[f"{ROOT}/branches"] = [{"name": f"b{number:03}"} for number in range(count)]
    origin.answers[JOBS] = {"total_count": count, "jobs": [_job(str(n)) for n in range(count)]}
    snapshot, jobs = origin.facts()
    assert snapshot["remote"]["branches"] == [f"b{number:03}" for number in range(count)]
    assert [job["name"] for job in jobs["runs"][0]["jobs"]] == [str(n) for n in range(count)]


@pytest.mark.parametrize(
    ("path", "answer", "message"),
    [
        (ROOT, Refusal(404, {"message": "Not Found"}), "refused the repository with status 404"),
        (ROOT, [], "the repository is not an object"),
        (ROOT, b"<html>", f"the answer of localhost{ROOT} is not JSON"),
        (ROOT, {"full_name": "anulum/renamed"}, "GitHub names the repository 'anulum/renamed'"),
        (f"{ROOT}/git/commits/{REVISION}", {"sha": "b" * 40}, "GitHub gave another commit"),
        (PROTECTION, Refusal(404, {"message": "Not Found"}), "protection with status 404"),
        (PROTECTION, Refusal(403, {"message": "Branch not protected"}), "with status 403"),
        (PROTECTION, Refusal(404, b"no JSON"), "protection with status 404"),
        (PROTECTION, Refusal(404, ["Branch not protected"]), "protection with status 404"),
        (PROTECTION, Refusal(404, {"message": 4}), "protection with status 404"),
        (PROTECTION, [], "the branch protection is not an object"),
        (PROTECTION, {"required_status_checks": {"strict": True}}, "has no contexts"),
        (PROTECTION, {"required_signatures": True}, "required_signatures is not an object"),
        (RULES, {"message": "none"}, "/rules/branches/main is not a list"),
        (RULES, ["deletion"], "an entry of /rules/branches/main is not an object"),
        (RULES, [{"type": "required_status_checks"}], "a rule's parameters is not an object"),
        (REPORTS, Refusal(404, {"message": "Not Found"}), "reporting with status 404"),
        (SCANNING, Refusal(403, {"message": "Resource not accessible"}), "with status 403"),
        (f"{ROOT}/branches", [{"name": ""}], "a branch has no name"),
        (f"{ROOT}/environments", {"environments": []}, "did not list every entry"),
        (NEWEST, Refusal(403, {"message": "Not Found"}), "releases/latest with status 403"),
        (NEWEST, {"id": "7"}, "the newest release has no id"),
        (f"{ROOT}/releases/7/assets", [{"name": None}], "a file of the release has no name"),
        (RUNS, {"total_count": 3, "workflow_runs": []}, "did not list every entry"),
        (
            RUNS,
            {"total_count": 1, "workflow_runs": [_run(1, "ci.yml") | {"head_sha": "b" * 40}]},
            "a run of another commit",
        ),
        (
            RUNS,
            {"total_count": 1, "workflow_runs": [_run(1, "ci.yml") | {"id": "1"}]},
            "a run of another commit",
        ),
        (PROJECT, Refusal(403, {}), "PyPI refused the project with status 403"),
        (PROJECT, {"info": {}}, "the project's data has no version"),
    ],
)
def test_an_answer_that_cannot_be_read_ends_the_capture(
    origin: Origin, path: str, answer: object, message: str
) -> None:
    """A refusal or another form is never taken for a setting that is switched off."""
    origin.answers[path] = answer
    with pytest.raises(RuntimeError) as refusal:
        origin.facts()
    assert message in str(refusal.value)


@pytest.mark.parametrize("permissions", [{"admin": False}, {}])
def test_a_token_without_the_rights_is_refused(
    origin: Origin, permissions: dict[str, bool]
) -> None:
    """GitHub hides settings from other accounts, so their answers prove nothing."""
    origin.answers[ROOT]["permissions"] = permissions
    with pytest.raises(RuntimeError, match="the token may not read the repository's settings"):
        origin.facts()


def test_a_setting_of_another_type_is_refused(origin: Origin) -> None:
    """The snapshot obeys its own contract before anything is written."""
    origin.answers[ROOT]["has_pages"] = None
    with pytest.raises(ValueError, match=r"remote\.has_pages must be true or false"):
        origin.facts()


def test_a_failed_transfer_is_tried_again(
    origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """A server error is a failure of the transport, and it is final after five attempts."""
    origin.answers[REPORTS] = Refusal(502, {})
    with pytest.raises(RuntimeError, match="cannot retrieve pinned answer of localhost"):
        origin.facts()
    assert [path for path, _header in origin.requests].count(REPORTS) == 5
    assert TOKEN not in capsys.readouterr().err


@pytest.mark.parametrize(
    ("repository", "revision", "project", "token", "message"),
    [
        ("demo", REVISION, "demo", TOKEN, "snapshot repository"),
        (f"{REPOSITORY}?x=1", REVISION, "demo", TOKEN, "snapshot repository"),
        (REPOSITORY, "main", "demo", TOKEN, "snapshot revision"),
        (REPOSITORY, REVISION, "../demo", TOKEN, "PyPI project name"),
        (REPOSITORY, REVISION, "demo-", TOKEN, "PyPI project name"),
        (REPOSITORY, REVISION, "demo\n", TOKEN, "PyPI project name"),
        (REPOSITORY, REVISION, "demo", "", "no usable token"),
        (REPOSITORY, REVISION, "demo", f"{TOKEN}\n", "no usable token"),
        (REPOSITORY, REVISION, "demo", f"Bearer {TOKEN}", "no usable token"),
    ],
)
def test_malformed_arguments_are_refused_before_any_request(
    origin: Origin, repository: str, revision: str, project: str, token: str, message: str
) -> None:
    """No request carries a malformed name, and no message carries the token."""
    with pytest.raises(ValueError, match=message) as refusal:
        capture(repository, revision, project, token, origin.services)
    assert TOKEN not in str(refusal.value)
    assert origin.requests == []


def test_without_a_package_nobody_asks_for_one(origin: Origin, tmp_path: Path) -> None:
    """A foreign project with the name of the repository is no release of it."""
    os.environ["GITHUB_TOKEN"] = TOKEN
    names = ["--repository", REPOSITORY, "--revision", REVISION]
    output = tmp_path / "facts"
    assert main([*names, "--output", str(output)], origin.services) == 0
    assert json.loads((output / "snapshot.json").read_text("utf-8"))["pypi_published"] is False
    asked = [path for path, _header in origin.requests]
    assert asked and PROJECT not in asked


def _arguments(output: Path) -> list[str]:
    """Return the command line for the served repository."""
    names = ["--repository", REPOSITORY, "--revision", REVISION, "--pypi-project", "demo"]
    return [*names, "--output", str(output)]


def test_the_command_writes_both_files_to_a_new_directory(origin: Origin, tmp_path: Path) -> None:
    """The files hold the captured documents, and only their owner may read them."""
    # The server's fixture puts the whole environment back.
    os.environ["GITHUB_TOKEN"] = TOKEN
    output = tmp_path / "facts"
    assert main(_arguments(output), origin.services) == 0
    written = [output / "snapshot.json", output / "ci-jobs.json"]
    assert sorted(output.iterdir()) == sorted(written)
    assert (
        tuple(json.loads(path.read_text(encoding="utf-8")) for path in written) == origin.facts()
    )
    assert all(path.read_bytes().endswith(b"}\n") for path in written)
    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) == 0o700


def test_the_command_refuses_with_one_line_and_writes_nothing(
    origin: Origin, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A missing token, an unread answer and an existing directory leave no new file."""
    os.environ.pop("GITHUB_TOKEN", None)
    output = tmp_path / "facts"
    assert main(_arguments(output), origin.services) == 2
    assert capsys.readouterr().err == "capture refused: GITHUB_TOKEN holds no usable token\n"
    os.environ["GITHUB_TOKEN"] = TOKEN
    output.mkdir()
    assert main(_arguments(output), origin.services) == 2
    assert capsys.readouterr().err.startswith("capture refused: ")
    assert list(output.iterdir()) == []
    origin.answers[JOBS] = Refusal(404, {"message": "Not Found"})
    assert main(_arguments(tmp_path / "other"), origin.services) == 2
    assert capsys.readouterr().err == (
        "capture refused: GitHub refused /actions/runs/12/jobs?filter=latest"
        "&per_page=100&page=1 with status 404\n"
    )
    assert not (tmp_path / "other").exists()


def test_the_program_reads_the_public_services_and_ends_with_its_status(tmp_path: Path) -> None:
    """The module runs as a program; a malformed name ends it before a connection."""
    assert (PUBLIC_SERVICES.github, PUBLIC_SERVICES.pypi) == (
        "https://api.github.com",
        "https://pypi.org",
    )
    arguments = [*_arguments(tmp_path / "facts"), "--repository", "demo"]
    ended = subprocess.run(
        [sys.executable, "-m", "tools.capture_release_facts", *arguments],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ended.returncode == 2
    assert ended.stderr == (
        "capture refused: snapshot repository must be a GitHub repository as owner/name\n"
    )

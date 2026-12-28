# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the hosted checks that a release needs
"""Judge answers of GitHub in their documented form, and hold the names to the workflows."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_commit_checks import REQUIRED_CHECKS, AnswerError, check_errors, main
from tools.ci_workflows import read_workflow

COMMIT = "ce587453ced02b1526dfb4cb910479d431683101"
_WORKFLOWS = ROOT / ".github/workflows"
_REPORTS = {"code-scanning.yml", "scorecard.yml"}
"""They run on every push to ``main`` too, but only hand a report to GitHub."""
_TRUE_ON_MAIN = {
    None,
    "${{ always() }}",
    "github.event.repository.private == false",
    "github.event_name != 'release'",
}
"""The conditions of a job that hold for every push to ``main`` of a public repository."""


def check_run(identifier: int, name: str, **changes: object) -> dict[str, object]:
    """Return one successful job as GitHub documents a check run, with some fields changed."""
    address = f"https://github.com/github/hello-world/actions/runs/7/job/{identifier}"
    return {
        "id": identifier,
        "head_sha": COMMIT,
        "node_id": "MDg6Q2hlY2tSdW40",
        "external_id": "",
        "url": f"https://api.github.com/repos/github/hello-world/check-runs/{identifier}",
        "html_url": address,
        "details_url": address,
        "status": "completed",
        "conclusion": "success",
        "started_at": "2026-05-04T01:14:52Z",
        "completed_at": "2026-05-04T01:24:52Z",
        "output": {
            "title": None,
            "summary": None,
            "text": None,
            "annotations_count": 0,
            "annotations_url": f"https://api.github.com/check-runs/{identifier}/annotations",
        },
        "name": name,
        "check_suite": {"id": 5},
        "app": {"id": 15368, "slug": "github-actions", "name": "GitHub Actions"},
        "pull_requests": [],
        **changes,
    }


def pages(*more: dict[str, object], without: str = "") -> list[dict[str, Any]]:
    """Return a whole answer in two pages: the required checks but one, and more runs."""
    names = [name for name in REQUIRED_CHECKS if name != without]
    runs = [*(check_run(number, name) for number, name in enumerate(names, 1)), *more]
    return [
        {"total_count": len(runs), "check_runs": part} for part in (runs[:3], runs[3:]) if part
    ]


def _judge(document: object) -> list[str]:
    """Return the messages about a document that went through JSON as the real one does."""
    return check_errors(json.loads(json.dumps(document)), COMMIT)


def _command(*arguments: str, options: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
    """Run the command as a process of its own, with options for the interpreter."""
    return subprocess.run(
        [sys.executable, *options, "-m", "tools.check_commit_checks", *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )


def test_a_release_begins_when_every_required_check_succeeded(tmp_path: Path) -> None:
    """The jobs of the release itself and every other check neither count nor stop it.

    The command runs without installed packages, as it does in the release.
    """
    answer = tmp_path / "check-runs.json"
    others = (
        check_run(50, "checks", status="in_progress", conclusion=None, completed_at=None),
        check_run(51, "files / build", conclusion="skipped"),
        check_run(52, "upload", conclusion="failure"),
        check_run(53, "coverage/report", app={"id": 254, "slug": "codecov"}, started_at=None),
    )
    answer.write_text(json.dumps(pages(*others)), encoding="utf-8")
    completed = _command("--commit", COMMIT, str(answer), options=("-S",))
    assert (completed.returncode, completed.stdout, completed.stderr) == (
        0,
        f"the hosted checks of {COMMIT} succeeded: {', '.join(REQUIRED_CHECKS)}\n",
        "",
    )


def test_every_required_check_is_asked_and_named_with_its_workflow(tmp_path: Path) -> None:
    """A commit without any check run, such as one that was never pushed to ``main``."""
    answer = tmp_path / "check-runs.json"
    answer.write_text('[{"total_count": 0, "check_runs": []}]', encoding="utf-8")
    completed = _command("--commit", COMMIT, str(answer))
    assert (completed.returncode, completed.stdout) == (1, "")
    assert completed.stderr.splitlines() == [
        f"hosted checks refused: {name} ({workflow}) has no run for this commit"
        for name, workflow in REQUIRED_CHECKS.items()
    ]


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"conclusion": "failure"}, "ended with 'failure' in its newest run"),
        ({"conclusion": "cancelled"}, "ended with 'cancelled' in its newest run"),
        ({"conclusion": "timed_out"}, "ended with 'timed_out' in its newest run"),
        ({"conclusion": "skipped"}, "ended with 'skipped' in its newest run"),
        ({"conclusion": "neutral"}, "ended with 'neutral' in its newest run"),
        ({"conclusion": "SUCCESS "}, "ended with 'SUCCESS ' in its newest run"),
        (
            {"status": "queued", "conclusion": None, "started_at": None},
            "has a run that has not ended; its status is 'queued'",
        ),
        (
            {"status": "in_progress", "conclusion": None},
            "has a run that has not ended; its status is 'in_progress'",
        ),
        (
            {"status": None, "conclusion": "success"},
            "has a run that has not ended; its status is None",
        ),
        ({"conclusion": None}, "has a completed run without a conclusion or a start"),
        ({"started_at": None}, "has a completed run without a conclusion or a start"),
        (
            {"app": {"id": 1, "slug": "octoapp"}},
            "has a run that is not a job of GitHub Actions",
        ),
        ({"app": None}, "has a run that is not a job of GitHub Actions"),
    ],
)
def test_only_a_job_that_succeeded_counts(changes: dict[str, object], problem: str) -> None:
    """Every other state of one required check stops the release and is named."""
    document = pages(check_run(90, "CI gate", **changes), without="CI gate")
    assert _judge(document) == [f"CI gate (ci.yml) {problem}"]


@pytest.mark.parametrize(
    ("changes", "problems"),
    [
        (
            {"started_at": "2026-05-04T01:14:53Z", "conclusion": "failure"},
            ["ended with 'failure'"],
        ),
        ({"started_at": "2026-05-04T01:14:51Z", "conclusion": "failure"}, []),
        ({"conclusion": "cancelled"}, ["ended with 'cancelled'"]),
        ({"started_at": "2026-05-04T01:14:53Z"}, []),
        ({"status": "queued", "conclusion": None, "started_at": None}, ["has not ended"]),
        ({"started_at": "2025-05-04T01:14:53Z", "app": {"slug": "octoapp"}}, ["is not a job"]),
    ],
)
def test_the_newest_run_of_a_repeated_check_decides(
    changes: dict[str, object], problems: list[str]
) -> None:
    """An older failure is over; a newer one, one of the same second and an open run are not."""
    errors = _judge(pages(check_run(90, "security-gate", **changes)))
    assert len(errors) == len(problems)
    for error, problem in zip(errors, problems, strict=True):
        assert error.startswith("security-gate (security.yml) ")
        assert problem in error


def test_an_answer_that_is_not_whole_is_refused() -> None:
    """The last page is missing, or one run was read twice in place of another."""
    document = pages()
    count = len(REQUIRED_CHECKS)
    with pytest.raises(AnswerError, match=f"counts {count} check runs, but 3 were read"):
        _judge(document[:1])
    document[1]["check_runs"][0] = document[0]["check_runs"][0]
    with pytest.raises(AnswerError, match=f"counts {count} check runs, but {count - 1} were read"):
        _judge(document)


def test_a_check_run_of_another_commit_is_refused() -> None:
    """Even a check that is not required shows that the answer is about something else."""
    with pytest.raises(AnswerError, match=f"check run 90 belongs to the commit '{'0' * 40}'"):
        _judge(pages(check_run(90, "lane", head_sha="0" * 40)))


@pytest.mark.parametrize(
    ("document", "message"),
    [
        (pages()[0], "the answer is not a list of pages"),
        ([[]], "a page has no list of check runs or does not count them"),
        ([{"check_runs": []}], "a page has no list of check runs or does not count them"),
        (
            [{"message": "Not Found", "status": "404"}],
            "a page has no list of check runs or does not count them",
        ),
        (
            [{"total_count": 1, "check_runs": [{"id": 1, "name": "CI gate"}]}],
            "a check run has no id, no name or no commit",
        ),
    ],
)
def test_an_answer_of_another_form_is_refused(document: object, message: str) -> None:
    """What cannot be read is no list of successful checks."""
    with pytest.raises(AnswerError, match=f"^{message}$"):
        _judge(document)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (None, "No such file or directory"),
        ("", "Expecting value"),
        ("\udcff", "can't decode byte 0xff"),
        (json.dumps(pages(check_run(90, "lean", started_at="yesterday"))), "'yesterday'"),
    ],
)
def test_the_command_refuses_what_it_cannot_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str | None, message: str
) -> None:
    """One line says why, without a traceback."""
    answer = tmp_path / "check-runs.json"
    if text is not None:
        answer.write_bytes(text.encode("utf-8", "surrogateescape"))
    assert main(["--commit", COMMIT, str(answer)]) == 1
    output, errors = capsys.readouterr()
    assert output == ""
    assert errors.startswith("hosted checks refused: ")
    assert errors.count("\n") == 1
    assert message in errors


def test_the_command_passes_a_whole_answer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The callable entry point ends as the process does."""
    answer = tmp_path / "check-runs.json"
    answer.write_text(json.dumps(pages()), encoding="utf-8")
    assert main(["--commit", COMMIT, str(answer)]) == 0
    assert capsys.readouterr().out.startswith(f"the hosted checks of {COMMIT} succeeded: ")


def _shown(workflow: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield the name under which GitHub shows each job of a workflow, and the job.

    A job that a called workflow runs has the name of its caller before its own.
    """
    for identifier, job in workflow["jobs"].items():
        name = str(job.get("name", identifier))
        variable = re.fullmatch(r"\$\{\{ matrix\.([\w-]+) \}\}", name)
        if "uses" in job:
            called = read_workflow(ROOT / job["uses"].removeprefix("./"))
            yield from ((f"{name} / {inner}", entry) for inner, entry in _shown(called))
        elif variable is not None:
            values = job["strategy"]["matrix"]["include"]
            yield from ((str(value[variable[1]]), job) for value in values)
        else:
            yield name, job


def _on_every_push_to_main(workflow: dict[str, Any]) -> bool:
    """Return whether a workflow runs for each push to ``main``, whatever it changes."""
    events = workflow["on"]
    if "push" not in events:
        return False
    return events["push"] in (None, {"branches": ["main"]}, {"branches": ["**"]})


def test_the_required_checks_speak_for_every_workflow_of_a_push_to_main() -> None:
    """A new workflow of this kind has to be required or named as a report."""
    every = {
        path.name
        for path in _WORKFLOWS.glob("*.y*ml")
        if _on_every_push_to_main(read_workflow(path))
    }
    assert every == {*REQUIRED_CHECKS.values(), *_REPORTS}
    assert len(set(REQUIRED_CHECKS.values())) == len(REQUIRED_CHECKS)


@pytest.mark.parametrize("file", REQUIRED_CHECKS.values())
def test_a_version_tag_starts_no_required_check_again(file: str) -> None:
    """A run for the tag belongs to the same commit and has not ended when the release asks.

    GitHub starts a ``push`` workflow for tags unless it names branches and no tags.
    """
    events = read_workflow(_WORKFLOWS / file)["on"]
    assert set(events["push"]) == {"branches"}
    assert "create" not in events


@pytest.mark.parametrize(("name", "file"), REQUIRED_CHECKS.items())
def test_a_required_check_is_one_job_that_always_runs(name: str, file: str) -> None:
    """Exactly one job of all workflows shows the name, and a push to ``main`` never skips it."""
    found = [
        (path.name, job)
        for path in sorted(_WORKFLOWS.glob("*.y*ml"))
        if (workflow := read_workflow(path))["on"] != {"workflow_call": None}
        for shown, job in _shown(workflow)
        if shown == name
    ]
    assert [workflow for workflow, _ in found] == [file]
    job = found[0][1]
    assert "strategy" not in job
    assert job.get("if") in _TRUE_ON_MAIN
    assert "needs" not in job or job["if"] == "${{ always() }}"


@pytest.mark.parametrize("name", ["CI gate", "security-gate"])
def test_a_gate_judges_every_other_job_of_its_workflow(name: str) -> None:
    """So the names of these jobs need not be required one by one."""
    jobs = read_workflow(_WORKFLOWS / REQUIRED_CHECKS[name])["jobs"]
    ((identifier, gate),) = (
        (identifier, job)
        for identifier, job in jobs.items()
        if job.get("name", identifier) == name
    )
    assert set(gate["needs"]) == set(jobs) - {identifier}
    results = gate.get("env") or gate["steps"][-1]["env"]
    assert set(results.values()) == {f"${{{{ needs.{need}.result }}}}" for need in gate["needs"]}

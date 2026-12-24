# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the hosted job lookup
"""Look committed jobs up in captured runs whose names GitHub made."""

from __future__ import annotations

import json
from typing import Any

import pytest

from rigor_foundry.hosted_jobs import HostedJobError, parse_hosted_runs, successful_job_url

REVISION = "a" * 40
CI = ".github/workflows/ci.yml"
WORKFLOW = """\
name: CI
on: [push]
jobs:
  lint:
    runs-on: ubuntu-24.04
  unit:
    name: Unit tests
    strategy:
      matrix:
        python: ["3.12", "3.13"]
  build:
    name: build (${{ matrix.system }}) for ${{ matrix.target }}
    strategy:
      matrix:
        system: [linux, darwin]
        include:
          - system: linux
            target: wheel
          - system: darwin
            target: sdist
  quality:
    name: Repository quality
    uses: ./.github/workflows/quality.yml
  required:
    name: ${{ matrix.context }}
    strategy:
      matrix:
        include:
          - context: gate a
          - context: gate b
"""


def _job(name: str, conclusion: str = "success", number: int = 1) -> dict[str, Any]:
    """Return one captured job."""
    return {"name": name, "conclusion": conclusion, "url": f"https://example.test/job/{number}"}


def _run(*jobs: dict[str, Any], **changes: Any) -> dict[str, Any]:
    """Return one captured push run of the workflow."""
    run = {"id": 7, "workflow": CI, "event": "push", "attempt": 1, "conclusion": "success"}
    return {**run, "jobs": list(jobs), **changes}


def _capture(*runs: dict[str, Any], **changes: Any) -> bytes:
    """Return a capture with the given runs."""
    document = {
        "schema_version": "rigor.github.jobs.v1",
        "repository": "anulum/example",
        "revision": REVISION,
        "runs": list(runs),
    }
    return json.dumps({**document, **changes}).encode()


def _url(job: str, *runs: dict[str, Any], text: str = WORKFLOW) -> str:
    """Return the address of a job of the workflow in the given runs."""
    return successful_job_url(parse_hosted_runs(_capture(*runs)), workflow=CI, text=text, job=job)


@pytest.mark.parametrize(
    ("job", "names"),
    [
        ("lint", ["lint"]),
        ("unit", ["Unit tests (3.12)", "Unit tests (3.13)"]),
        ("unit", ["Unit tests (3.12, a value that GitHub cut off..."]),
        ("build", ["build (darwin) for sdist", "build (linux) for wheel"]),
        ("quality", ["Repository quality / audit", "Repository quality / lint"]),
        ("required", ["gate a", "gate b"]),
    ],
)
def test_a_job_is_found_by_the_name_that_github_gives_it(job: str, names: list[str]) -> None:
    """The first job by name answers, whatever order the capture has."""
    other = _job("another job", "failure", 99)
    captured = [_job(name, number=number) for number, name in enumerate(names, 1)]
    assert _url(job, _run(other, *reversed(captured))) == "https://example.test/job/1"


@pytest.mark.parametrize("conclusion", ["failure", "skipped", "cancelled", "neutral", ""])
def test_every_instance_has_to_succeed(conclusion: str) -> None:
    """One open, skipped or failed instance of a matrix refuses the whole job."""
    run = _run(_job("Unit tests (3.12)"), _job("Unit tests (3.13)", conclusion))
    shown = conclusion or "open"
    with pytest.raises(HostedJobError, match=rf"^job unit of {CI} ended as '{shown}'"):
        _url("unit", run)


def test_only_the_newest_push_run_counts() -> None:
    """An older success and a later run of another event prove nothing."""
    old = _run(_job("lint", number=1), id=7)
    new = _run(_job("lint", "failure"), id=8)
    manual = _run(_job("lint"), id=9, event="workflow_dispatch")
    with pytest.raises(HostedJobError, match="ended as 'failure'"):
        _url("lint", new, manual, old)
    assert _url("lint", _run(_job("lint", number=2), id=8), old).endswith("/2")


@pytest.mark.parametrize(
    "run",
    [
        _run(_job("lint"), event="pull_request"),
        _run(_job("lint"), event="schedule"),
        _run(_job("lint"), workflow=".github/workflows/other.yml"),
    ],
)
def test_a_run_of_another_event_or_file_is_no_push_run(run: dict[str, Any]) -> None:
    """Only a push run of the named file can hold the job."""
    with pytest.raises(HostedJobError, match=f"^{CI} has no push run for the commit$"):
        _url("lint", run)


def test_a_missing_job_is_refused() -> None:
    """Neither a key that the file lacks nor a job that never ran is found."""
    with pytest.raises(HostedJobError, match=r"^job other of .* is not in the committed file$"):
        _url("other", _run(_job("other")))
    with pytest.raises(HostedJobError, match=r"^run 7 does not hold job lint"):
        _url("lint", _run(_job("lint too")))


@pytest.mark.parametrize(
    "name",
    [
        "${{ github.actor }}",
        "${{ matrix.unknown }}",
        "${{ matrix.computed }}",
        "${{ matrix.mixed }}",
        "${{ matrix.system }}",
    ],
)
def test_a_name_that_fits_two_jobs_is_refused(name: str) -> None:
    """A name whose value the file does not give fits every other job as well."""
    text = f"""\
jobs:
  lint:
    runs-on: ubuntu-24.04
  any:
    name: {name}
    strategy:
      matrix:
        computed: ${{{{ fromJSON(needs.plan.outputs.list) }}}}
        mixed: [lint, "${{{{ needs.plan.outputs.one }}}}"]
        system: [unit, lint]
"""
    with pytest.raises(HostedJobError, match=r"^'lint' can be job lint of .* or \['any'\]$"):
        _url("lint", _run(_job("lint")), text=text)


def test_a_matrix_value_is_text_and_no_pattern() -> None:
    """The dot of a version fits a dot only, so no other job is taken for an instance."""
    text = """\
jobs:
  one:
    name: tests on 301
  any:
    name: tests on ${{ matrix.python }}
    strategy:
      matrix:
        python: ["3.1"]
"""
    assert _url("one", _run(_job("tests on 301")), text=text).endswith("/1")
    with pytest.raises(HostedJobError, match=r"^run 7 does not hold job any"):
        _url("any", _run(_job("tests on 301")), text=text)


@pytest.mark.parametrize(
    "matrix", ["${{ fromJSON(needs.plan.outputs.all) }}", "{include: '${{ needs.plan.x }}'}"]
)
def test_a_matrix_that_the_file_does_not_list_can_become_anything(matrix: str) -> None:
    """A computed matrix leaves the name open, so a clash is refused and no value guessed."""
    text = f"""\
jobs:
  lint:
    runs-on: ubuntu-24.04
  any:
    name: ${{{{ matrix.system }}}}
    strategy:
      matrix: {matrix}
"""
    with pytest.raises(HostedJobError, match="can be job lint"):
        _url("lint", _run(_job("lint")), text=text)
    assert _url("any", _run(_job("linux")), text=text).endswith("/1")


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"[]", "the hosted jobs document is not an object"),
        (_capture(schema_version="rigor.github.jobs.v2"), "must be rigor.github.jobs.v1"),
        (_capture(repository=None), "has no text in repository"),
        (_capture(revision="main"), "hosted jobs revision"),
        (_capture(runs={}), "has no list in runs"),
        (_capture(_run(), _run()), "has a run twice"),
        (_capture(_run(id=0)), "a run has no positive id"),
        (_capture(_run(id=True)), "a run has no positive id"),
        (_capture(_run(event=None)), "run 7 has no text in event"),
        (_capture(_run(workflow=1)), "run 7 has no text in workflow"),
        (_capture(_run(jobs=None)), "run 7 has no list in jobs"),
        (_capture({**_run(), "jobs": ["lint"]}), "a job of run 7 is not an object"),
        (_capture(_run({"name": "lint", "url": "x"})), "run 7 has no text in conclusion"),
    ],
)
def test_a_malformed_capture_is_refused(data: bytes, message: str) -> None:
    """The reader names the field, and never reads a missing one as a result."""
    with pytest.raises(ValueError, match=message):
        parse_hosted_runs(data)

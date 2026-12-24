# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — hosted jobs of a commit
"""Find a committed workflow job in the captured runs of its commit.

A workflow names a job by its key, GitHub by a display name. The key is what a reviewer
reads in the commit, so a claim names the key, and this module finds the runs of it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, cast

from .jcs import load_json_document
from .model_primitives import require_git_object
from .workflow_yaml import WorkflowValue, parse_workflow_yaml

JOBS_SCHEMA: Final = "rigor.github.jobs.v1"
_RELEASE_EVENT: Final = "push"
_EXPRESSION: Final = re.compile(r"\$\{\{.*?\}\}")
_MATRIX_KEY: Final = re.compile(r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}")


class HostedJobError(ValueError):
    """The captured runs do not show the job, or show that it did not succeed."""


@dataclass(frozen=True)
class HostedJob:
    """One job of a run by its display name."""

    name: str
    conclusion: str
    url: str


@dataclass(frozen=True)
class HostedRun:
    """The latest attempt of one workflow run."""

    number: int
    workflow: str
    event: str
    jobs: tuple[HostedJob, ...]


@dataclass(frozen=True)
class HostedRuns:
    """Every captured run of one commit of a repository."""

    repository: str
    revision: str
    runs: tuple[HostedRun, ...]


def _object(value: object, label: str) -> Mapping[str, object]:
    """Return a JSON object, or refuse."""
    if not isinstance(value, dict):
        raise HostedJobError(f"{label} is not an object")
    return cast(Mapping[str, object], value)


def _text(row: Mapping[str, object], field: str, label: str) -> str:
    """Return a text field, which may be empty while a job has no result."""
    value = row.get(field)
    if not isinstance(value, str):
        raise HostedJobError(f"{label} has no text in {field}")
    return value


def _list(row: Mapping[str, object], field: str, label: str) -> list[object]:
    """Return a list field, or refuse."""
    value = row.get(field)
    if not isinstance(value, list):
        raise HostedJobError(f"{label} has no list in {field}")
    return cast(list[object], value)


def _run(value: object) -> HostedRun:
    """Return one captured run, or refuse a malformed one."""
    row = _object(value, "a run")
    number = row.get("id")
    if type(number) is not int or number < 1:
        raise HostedJobError("a run has no positive id")
    label = f"run {number}"
    jobs = [_object(item, f"a job of {label}") for item in _list(row, "jobs", label)]
    return HostedRun(
        number=number,
        workflow=_text(row, "workflow", label),
        event=_text(row, "event", label),
        jobs=tuple(
            HostedJob(
                name=_text(job, "name", label),
                conclusion=_text(job, "conclusion", label),
                url=_text(job, "url", label),
            )
            for job in jobs
        ),
    )


def parse_hosted_runs(data: bytes) -> HostedRuns:
    """Return the runs of a ``rigor.github.jobs.v1`` document.

    Parameters
    ----------
    data : bytes
        The document as ``tools/capture_release_facts.py`` wrote it.

    Returns
    -------
    HostedRuns
        The repository, the commit and its runs.

    Raises
    ------
    HostedJobError
        When the document has another schema, names no repository, or a run or a job is
        malformed or repeated.
    """
    document = _object(load_json_document(data, label="hosted jobs"), "the hosted jobs document")
    if document.get("schema_version") != JOBS_SCHEMA:
        raise HostedJobError(f"the hosted jobs document must be {JOBS_SCHEMA}")
    label = "the hosted jobs document"
    runs = tuple(_run(item) for item in _list(document, "runs", label))
    if len({run.number for run in runs}) != len(runs):
        raise HostedJobError(f"{label} has a run twice")
    return HostedRuns(
        repository=_text(document, "repository", label),
        revision=require_git_object(document.get("revision"), "hosted jobs revision"),
        runs=runs,
    )


def _matrix_values(matrix: WorkflowValue, key: str) -> list[WorkflowValue] | None:
    """Return every value the file gives a matrix key, or none when it gives no list."""
    if matrix.kind != "mapping":
        return None
    entries = matrix.mapping()
    listed, included = entries.get(key), entries.get("include")
    values = [] if listed is None else [listed]
    if listed is not None and listed.kind == "sequence":
        values = list(listed.items)
    if included is not None:
        if included.kind != "sequence":
            return None
        rows = [dict(row.pairs) for row in included.items]
        values += [row[key] for row in rows if key in row]
    return values or None


def _expression(match: re.Match[str], matrix: WorkflowValue | None) -> str:
    """Return what an expression in a name can become.

    The values of a matrix key are in the file. The value of any other expression is only
    known to GitHub, so it can be any text.
    """
    key = _MATRIX_KEY.fullmatch(match.group())
    values = _matrix_values(matrix, key.group(1)) if key and matrix else None
    if values is None or any(
        value.kind != "scalar" or _EXPRESSION.search(value.text) for value in values
    ):
        return ".+"
    return f"(?:{'|'.join(re.escape(value.text) for value in values)})"


def _display_name(key: str, job: Mapping[str, WorkflowValue]) -> re.Pattern[str]:
    """Return the display names that GitHub can give a job.

    GitHub adds the values of a matrix in brackets to a name that does not use them, and
    the called job after a slash for a reusable workflow. It ends a long name with dots.
    """
    name = job["name"].scalar() if "name" in job else key
    strategy = job["strategy"].mapping() if "strategy" in job else {}
    matrix = strategy.get("matrix")
    pattern, end = "", 0
    for match in _EXPRESSION.finditer(name):
        pattern += re.escape(name[end : match.start()]) + _expression(match, matrix)
        end = match.end()
    pattern += re.escape(name[end:])
    if matrix is not None:
        pattern += r"(?: \(.+(?:\)|\.\.\.))?"
    if "uses" in job:
        pattern += " / .+"
    return re.compile(pattern)


def successful_job_url(runs: HostedRuns, *, workflow: str, text: str, job: str) -> str:
    """Return the address of a job that succeeded on a push of the commit.

    Only the newest push run of the workflow counts. A pull request, a schedule or a
    manual start proves nothing about the push, and a skipped job did not succeed.

    Parameters
    ----------
    runs : HostedRuns
        The captured runs of the commit.
    workflow : str
        The path of the workflow file.
    text : str
        The committed text of that file.
    job : str
        The key of the job in the file.

    Returns
    -------
    str
        The address of the job; of the first one by name when a matrix has several.

    Raises
    ------
    HostedJobError
        When the file has no such job, no push run holds it, its display name fits
        another job of the file as well, or one of its instances did not succeed.
    """
    names = {
        key: _display_name(key, value.mapping())
        for key, value in parse_workflow_yaml(text).mapping()["jobs"].mapping().items()
    }
    label = f"job {job} of {workflow}"
    if job not in names:
        raise HostedJobError(f"{label} is not in the committed file")
    pushes = [run for run in runs.runs if (run.workflow, run.event) == (workflow, _RELEASE_EVENT)]
    if not pushes:
        raise HostedJobError(f"{workflow} has no push run for the commit")
    newest = max(pushes, key=lambda run: run.number)
    found = sorted(
        (item for item in newest.jobs if names[job].fullmatch(item.name)),
        key=lambda item: item.name,
    )
    if not found:
        raise HostedJobError(f"run {newest.number} does not hold {label}")
    for item in found:
        others = [key for key, name in names.items() if key != job and name.fullmatch(item.name)]
        if others:
            raise HostedJobError(f"{item.name!r} can be {label} or {others}")
        if item.conclusion != "success":
            raise HostedJobError(f"{label} ended as {item.conclusion or 'open'!r}, not as success")
    return found[0].url


__all__ = [
    "JOBS_SCHEMA",
    "HostedJob",
    "HostedJobError",
    "HostedRun",
    "HostedRuns",
    "parse_hosted_runs",
    "successful_job_url",
]

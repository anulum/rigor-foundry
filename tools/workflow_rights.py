# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — rights of the workflow jobs
"""Hold the rights of every workflow job to the recorded ones."""

from __future__ import annotations

import tomllib
from pathlib import Path

from tools._repository import ROOT
from tools.ci_workflows import read_workflow

RECORD = "tools/workflow_rights.toml"
"""Jobs that may do more than read the source, each with its rights and the reason."""

_READING: tuple[dict[str, str], ...] = ({}, {"contents": "read"})
_FIELDS = {"workflow", "job", "reason", "rights"}


def _recorded(root: Path) -> dict[tuple[str, str], object]:
    """Return the recorded rights of each job, by workflow file and job.

    Parameters
    ----------
    root : Path
        Repository whose record is read.

    Returns
    -------
    dict[tuple[str, str], object]
        The rights of each job.

    Raises
    ------
    OSError
        The record cannot be read.
    ValueError
        The record is no TOML, an entry lacks a field or a reason, or a job stands twice.
    """
    document = tomllib.loads((root / RECORD).read_text(encoding="utf-8"))
    recorded: dict[tuple[str, str], object] = {}
    for entry in document.get("entry", []):
        if set(entry) != _FIELDS or not str(entry["reason"]).strip():
            raise ValueError("an entry needs a workflow, a job, a reason and rights")
        place = (entry["workflow"], entry["job"])
        if place in recorded:
            raise ValueError("a job stands twice")
        recorded[place] = entry["rights"]
    return recorded


def _held(path: Path) -> dict[str, object]:
    """Return the rights that GitHub gives to each job of a workflow.

    Parameters
    ----------
    path : Path
        Workflow file.

    Returns
    -------
    dict[str, object]
        The rights that the job states, or those of the workflow when it states none.

    Raises
    ------
    OSError
        The workflow cannot be read.
    ValueError
        The workflow is no valid YAML or has no jobs.
    """
    document = read_workflow(path)
    jobs = document.get("jobs")
    if not isinstance(jobs, dict) or not all(isinstance(job, dict) for job in jobs.values()):
        raise ValueError("no jobs")
    stated = document.get("permissions")
    return {str(name): job.get("permissions", stated) for name, job in jobs.items()}


def rights_errors(root: Path = ROOT) -> list[str]:
    """Return each job whose rights differ from the recorded ones.

    Parameters
    ----------
    root : Path
        Repository whose workflows and record are compared.

    Returns
    -------
    list[str]
        One finding for each job that may do more than read the source and is not recorded
        with exactly its rights, for each entry that no such job needs, and for a file that
        cannot be read.
    """
    try:
        recorded = _recorded(root)
    except (OSError, ValueError):
        return [f"{RECORD}: the record cannot be read"]
    errors: list[str] = []
    for path in sorted((root / ".github/workflows").glob("*.y*ml")):
        relative = path.relative_to(root).as_posix()
        try:
            held = _held(path)
        except (OSError, ValueError):
            errors.append(f"{relative}: the rights of the jobs cannot be read")
            continue
        for job, rights in held.items():
            if rights in _READING:
                continue
            place = (path.name, job)
            if place not in recorded or recorded.pop(place) != rights:
                errors.append(f"{relative}: {RECORD} does not record the rights of job {job}")
    errors.extend(
        f"{RECORD}: {workflow} has no job {job} that needs an entry" for workflow, job in recorded
    )
    return errors

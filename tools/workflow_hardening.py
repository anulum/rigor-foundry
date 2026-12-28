# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — CI runner egress hardening guard
"""Require runner egress hardening as the first step of every workflow job.

Each job that runs steps starts with the StepSecurity Harden-Runner action in
audit mode, pinned by full commit SHA. The pinned release monitors GitHub-hosted
Ubuntu, Windows and macOS runners alike (its ``isPlatformSupported`` accepts
``linux``, ``win32`` and ``darwin``, and its setup installs an agent for each),
so the step is the same on every job, whatever its runner or matrix. The guard
reports and never edits a workflow.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tools._repository import ROOT

HARDEN_RUNNER_ACTION = "step-security/harden-runner@2729a7c62761011636927c1fdd6ae297c79cf96c"
"""Harden-Runner, pinned by the commit of a release tag. Each workflow names the tag beside it."""

HARDEN_RUNNER_STEP: dict[str, Any] = {
    "name": "Harden the runner (egress audit)",
    "uses": HARDEN_RUNNER_ACTION,
    "with": {"egress-policy": "audit"},
}
"""First step of every job that runs steps."""


def _job_errors(relative: str, name: str, job: dict[str, Any]) -> list[str]:
    """Return the hardening findings for one job that runs steps."""
    steps = job.get("steps")
    first = steps[0] if isinstance(steps, list) and steps else None
    if first != HARDEN_RUNNER_STEP:
        return [f"{relative}: job {name} must start by hardening the runner"]
    return []


def hardening_errors(root: Path = ROOT) -> list[str]:
    """Return fixed findings for workflow jobs that do not harden their runner first.

    Parameters
    ----------
    root : Path
        Repository whose committed ``.github/workflows`` files are read.

    Returns
    -------
    list[str]
        One finding per job that runs steps without the required first step.
        Jobs that call a reusable workflow run no steps of their own and are not
        checked here.
    """
    # Imported here because the workflow contracts import this module's steps.
    from tools.ci_workflows import read_workflow

    errors: list[str] = []
    for path in sorted((root / ".github/workflows").glob("*.y*ml")):
        relative = path.relative_to(root).as_posix()
        try:
            jobs = read_workflow(path).get("jobs")
        except (OSError, UnicodeError, ValueError):
            errors.append(f"{relative}: workflow cannot be read for hardening")
            continue
        if not isinstance(jobs, dict):
            errors.append(f"{relative}: workflow has no jobs mapping")
            continue
        for name, job in jobs.items():
            if isinstance(job, dict) and "steps" in job:
                errors.extend(_job_errors(relative, str(name), job))
    return errors

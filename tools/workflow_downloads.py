# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — retried downloads in workflow and action steps
"""Require every curl download of a workflow or composite action to be tried again.

One reset connection must not end a hosted run. curl's ``--retry`` alone repeats a
timeout and a few HTTP answers, but not a reset connection, so each call also names
``--retry-all-errors``. That option repeats a refused address as well, because curl
cannot tell the two apart. Time limits turn a stalled transfer into a failure that
is tried again. The guard reports and never edits a file.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from tools._repository import ROOT
from tools.ci_workflows import read_workflow

CURL_RETRY = "--retry 5 --retry-all-errors"
"""Options that repeat a failed transfer five times and wait 1, 2, 4, 8 and 16 seconds."""

OWN_RETRY = frozenset({".github/actions/install-editor-host/action.yml"})
"""Actions that repeat a download in their own loop and have their own tests for it."""

# `rigor source-capture --retriever-name curl` only names the program.
_CURL = re.compile(r"(?<!--retriever-name )\bcurl(?:\.exe)?(?=\s|$)")
_REQUIRED = (f"{CURL_RETRY} ", "--connect-timeout ", "--max-time ")


def _calls(script: str) -> Iterator[str]:
    """Yield the arguments of each curl call in a step's script, one space between words.

    Parameters
    ----------
    script : str
        The value of the step's ``run`` key.

    Yields
    ------
    str
        The text after ``curl``, up to the next call or the end of the line.
    """
    for line in script.replace("\\\n", " ").splitlines():
        words = " ".join(line.split())
        if not words.startswith("#"):
            yield from _CURL.split(words)[1:]


def _step_errors(relative: str, holder: object) -> Iterator[str]:
    """Yield a finding for each step of a job or an action whose curl call may end a run.

    Parameters
    ----------
    relative : str
        The file's path from the repository root.
    holder : object
        A job, or the ``runs`` mapping of an action.

    Yields
    ------
    str
        One finding per step.
    """
    steps = holder.get("steps") if isinstance(holder, dict) else None
    for step in steps if isinstance(steps, list) else []:
        script = step.get("run") if isinstance(step, dict) else None
        if isinstance(script, str) and any(
            option not in call for call in _calls(script) for option in _REQUIRED
        ):
            yield (
                f"{relative}: step {step.get('name', 'without a name')} must call curl with "
                f"{CURL_RETRY}, --connect-timeout and --max-time"
            )


def download_errors(root: Path = ROOT) -> list[str]:
    """Return a finding for every step that gives a curl download one attempt.

    Parameters
    ----------
    root : Path
        Repository whose workflows and composite actions are read.

    Returns
    -------
    list[str]
        One finding per step, and one per file that cannot be read.
    """
    errors: list[str] = []
    github = root / ".github"
    for path in sorted([*github.glob("workflows/*.y*ml"), *github.glob("actions/**/action.y*ml")]):
        relative = path.relative_to(root).as_posix()
        if relative in OWN_RETRY:
            continue
        try:
            document: dict[str, Any] = read_workflow(path)
        except (OSError, UnicodeError, ValueError):
            errors.append(f"{relative}: file cannot be read for its downloads")
            continue
        jobs = document.get("jobs")
        for holder in jobs.values() if isinstance(jobs, dict) else [document.get("runs")]:
            errors.extend(_step_errors(relative, holder))
    return errors

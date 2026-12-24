# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — hosted static checks for the local preflight
"""Take the static checks of the hosted quality job over into the local preflight.

The quality job is the list of what every push has to pass. Each of its commands either
runs before the push, as it stands in the workflow or without its base commit, or is named
below with the reason why it does not. A command in no group is an error, so a new hosted
check cannot be missed by the preflight.
"""

from __future__ import annotations

import shlex
from collections.abc import Iterator
from pathlib import Path
from typing import Final

from tools._repository import ROOT
from tools.ci_workflows import CI_WORKFLOWS, read_workflow

RUN_BEFORE_A_PUSH: Final = frozenset(
    {
        "bandit",
        "basedpyright",
        "deptry",
        "mypy",
        "reuse",
        "rigor_foundry residuals-check",
        "ruff",
        "tools.audit",
    }
)
"""The modules that run locally, beside every ``tools.check_*``."""

ACTIONS_NOT_RUN: Final = {
    "actions/checkout": "a push starts from a checkout",
    "actions/setup-python": "the preflight runs in the installed environment",
    "actions/upload-artifact": "a report of the hosted run, not a check",
    "step-security/harden-runner": "it guards the hosted runner",
}
STEPS_NOT_RUN: Final = {
    "Install native audit sandbox": "it installs a system package as root",
    "Install hash-locked quality environment": "`make install` does this once",
    "Install the pinned linters": ("a contributor installs the linters once"),
    "Security Insights schema (pinned CUE)": "it fetches the schema from the network",
}
STEPS_WITHOUT_THEIR_BASE: Final = {
    "Breaks of the Python API (Griffe)": ("tools.check_api_breaks",),
    "Complexity budget (Ruff C901)": ("tools.check_complexity_budget",),
    "Docstring consistency budget (pydoclint)": ("tools.check_docstring_budget",),
}
"""Steps that fetch a base commit first, and the command that runs here without it.

The command then compares with HEAD, and the commit hook has compared every commit with
its parent.
"""
MODULES_NOT_RUN: Final = {
    "pytest": "the affected tests run before a push by another command, all of them hosted",
    "rigor_foundry gate": "it needs the native audit sandbox",
    "rigor_foundry scan": "it writes the report of the hosted run",
    "tools.install_typos": "a contributor installs Typos once",
}


def hosted_checks(root: Path = ROOT) -> tuple[tuple[str, ...], ...]:
    """Return the commands of the hosted quality job that run before a push.

    Parameters
    ----------
    root : Path
        The repository, whose quality workflow is read.

    Returns
    -------
    tuple[tuple[str, ...], ...]
        What follows ``python -m`` in each command, in the order of the job. A file
        pattern is replaced by the files that it names.

    Raises
    ------
    ValueError
        When the job has a step or a command that is neither run nor excluded with a
        reason, a command that needs a shell, or a pattern that names no file.
    """
    steps = read_workflow(root / CI_WORKFLOWS["quality"])["jobs"]["quality"]["steps"]
    checks: list[tuple[str, ...]] = []
    for step in steps:
        action = str(step.get("uses", "")).partition("@")[0]
        name = str(step.get("name", action))
        if action in ACTIONS_NOT_RUN or name in STEPS_NOT_RUN:
            continue
        if name in STEPS_WITHOUT_THEIR_BASE:
            checks.append(STEPS_WITHOUT_THEIR_BASE[name])
            continue
        if "run" not in step or set(step) - {"name", "run", "shell"}:
            raise ValueError(f"{name}: no decision whether this step runs before a push")
        for arguments in _commands(name, step["run"]):
            module = " ".join(arguments[: 2 if arguments[0] == "rigor_foundry" else 1])
            if module in MODULES_NOT_RUN:
                continue
            if module not in RUN_BEFORE_A_PUSH and not module.startswith("tools.check_"):
                raise ValueError(f"{name}: no decision whether {module} runs before a push")
            checks.append(tuple(_expanded(name, arguments, root)))
    return tuple(checks)


def _commands(step: str, script: str) -> Iterator[list[str]]:
    """Yield what follows ``python -m`` in each line of a step that needs no shell."""
    for line in script.replace("\\\n", " ").splitlines():
        if line.strip() in {"", "set -euo pipefail"}:
            continue
        words = [] if set(line) & set("$`;|&<>()") else shlex.split(line)
        if words[:2] != ["python", "-m"] or len(words) < 3:
            raise ValueError(f"{step}: cannot run without a shell: {line.strip()[:80]}")
        yield words[2:]


def _expanded(step: str, arguments: list[str], root: Path) -> Iterator[str]:
    """Yield the arguments with the files that each pattern names, as a shell passes them."""
    for argument in arguments:
        if "*" not in argument:
            yield argument
            continue
        files = sorted(path.relative_to(root).as_posix() for path in root.glob(argument))
        if not files:
            raise ValueError(f"{step}: no file matches {argument}")
        yield from files

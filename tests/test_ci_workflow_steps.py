# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — required steps of the workflows
"""Take the required steps out of the real workflows, or weaken them, and run the guard."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from test_ci_workflows import copy_workflow_repository, write_workflow

from tools._repository import ROOT
from tools.check_ci_workflows import ci_workflow_errors
from tools.ci_workflows import CI_WORKFLOWS, LINTER_STEPS, read_workflow


@pytest.mark.parametrize("change", ["missing", "duplicate", "conditional", "coverage", "scope"])
def test_context_source_coverage_cannot_be_removed_or_weakened(
    tmp_path: Path, change: str
) -> None:
    """The actual quality workflow must retain the complete unconditional context gate.

    Parameters
    ----------
    tmp_path : Path
        Copied actual workflow repository.
    change : str
        Removal, duplication or weakening of the required owning-surface check.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS["quality"]
    document = read_workflow(path)
    steps = document["jobs"]["quality"]["steps"]
    step = next(
        step
        for step in steps
        if step.get("name") == "Context source ownership and lifetime coverage"
    )
    if change == "missing":
        steps.remove(step)
    elif change == "duplicate":
        steps.append(dict(step))
    elif change == "conditional":
        step["if"] = "${{ success() }}"
    elif change == "coverage":
        step["run"] = step["run"].replace("--cov-fail-under=100", "--cov-fail-under=99")
    else:
        step["run"] = step["run"].replace(" --cov=test_context_source_lease", "")
    write_workflow(path, document)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize("change", ["missing", "duplicate", "conditional", "allowed-failure"])
@pytest.mark.parametrize(
    ("workflow", "name"),
    [
        ("quality", "Docstring consistency budget (pydoclint)"),
        ("quality", "Complexity budget (Ruff C901)"),
        ("quality", "Breaks of the Python API (Griffe)"),
        ("quality", "Dependency locks against their inputs"),
        ("quality", "Exported lock against the locks (PEP 751)"),
        ("quality", "Declared dependencies (deptry)"),
        ("quality", "Contracts for imports (import-linter)"),
        ("quality", "Change fragments (towncrier)"),
        ("quality", "Reasons for unused code (Vulture)"),
        ("quality", "Second type checker (basedpyright)"),
        ("quality", "Security Insights schema (pinned CUE)"),
        ("test", "Fetch the pinned Security Insights schema"),
        (
            "quality",
            "Workflows, shell scripts and container definitions",
        ),
        ("quality", "YAML, Markdown and TOML formats"),
        ("quality", "Wording of the Markdown pages (Vale)"),
        ("quality", "Links of the Markdown pages (Lychee)"),
        ("quality", "Install the pinned linters"),
        ("test", "Install the pinned linters"),
    ],
)
def test_the_tier0_gate_steps_cannot_be_removed_or_weakened(
    tmp_path: Path, workflow: str, name: str, change: str
) -> None:
    """The steps for docstrings, shell, containers, formats and the schema stay, once each.

    Parameters
    ----------
    tmp_path : Path
        Copied actual workflow repository.
    workflow : str
        The workflow, and job of the same name, that holds the step.
    name : str
        The step's name.
    change : str
        Removal, duplication or weakening of the step.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS[workflow]
    document = read_workflow(path)
    steps = document["jobs"][workflow]["steps"]
    step = next(step for step in steps if step.get("name") == name)
    if change == "missing":
        steps.remove(step)
    elif change == "duplicate":
        steps.append(dict(step))
    elif change == "conditional":
        step["if"] = "${{ success() }}"
    else:
        step["continue-on-error"] = True
    write_workflow(path, document)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize("early", LINTER_STEPS, ids=lambda step: step["name"])
def test_the_linters_are_installed_before_they_run(tmp_path: Path, early: dict[str, str]) -> None:
    """No check that needs a pinned linter can stand before the installation.

    Parameters
    ----------
    tmp_path : Path
        Copied actual workflow repository.
    early : dict[str, str]
        The step that is moved to the front.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS["quality"]
    document = read_workflow(path)
    steps = document["jobs"]["quality"]["steps"]
    assert ci_workflow_errors(root) == []
    steps.remove(early)
    steps.insert(0, early)
    write_workflow(path, document)
    assert ci_workflow_errors(root)


def test_both_type_checkers_read_the_same_trees() -> None:
    """The second checker leaves out no tree of the first one, and one rule with a reason."""
    steps = read_workflow(ROOT / CI_WORKFLOWS["quality"])["jobs"]["quality"]["steps"]
    strict = next(step["run"] for step in steps if step.get("name") == "Strict typing")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    settings = project["tool"]["basedpyright"]
    assert sorted(settings["include"]) == sorted(strict.split("--strict ", 1)[1].split())
    assert settings["typeCheckingMode"] == "standard"
    rules = {name: value for name, value in settings.items() if name.startswith("report")}
    assert rules == {"reportMissingModuleSource": False}
    assert not {"exclude", "ignore", "strict", "baselineFile", "executionEnvironments"} & set(
        settings
    )

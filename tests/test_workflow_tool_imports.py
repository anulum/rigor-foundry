# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests that every workflow finds what its tools import
"""Hold each hosted command that runs a tool to the package that the tool imports.

The locks do not hold the package itself. A job that runs a tool which imports it has to
install it first or name ``src``, and a release or a deployment shows the fault too late.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tools._repository import ROOT
from tools.ci_workflows import read_workflow

_WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
_TOOL = re.compile(r"(?P<path>PYTHONPATH=src )?\bpython3? -m tools\.(?P<name>\w+)")
_INSTALLED = re.compile(r"pip install --no-build-isolation --no-deps \.(?:\s|$)")


def _imports(path: Path) -> Iterator[str]:
    """Yield the full name of everything that a module imports."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield from (f"{node.module}.{alias.name}" for alias in node.names)


def _needs_the_package(tool: str) -> bool:
    """Return whether a tool imports the package, itself or through another tool."""
    waiting, seen = [tool], set[str]()
    while waiting:
        name = waiting.pop()
        path = ROOT / "tools" / f"{name}.py"
        if name in seen or not path.is_file():
            continue
        seen.add(name)
        for imported in _imports(path):
            first, _, rest = imported.partition(".")
            if first == "rigor_foundry":
                return True
            if first == "tools":
                waiting.append(rest.partition(".")[0])
    return False


def _without_the_package(workflow: dict[str, Any]) -> list[str]:
    """Return ``job: tool`` for every command that cannot import the package."""
    found = []
    for job_name, job in workflow["jobs"].items():
        named = "PYTHONPATH" in job.get("env", {})
        for step in job.get("steps", []):
            run = str(step.get("run", ""))
            named = named or bool(_INSTALLED.search(run))
            if named or "PYTHONPATH" in step.get("env", {}):
                continue
            found += [
                f"{job_name}: {match['name']}"
                for match in _TOOL.finditer(run)
                if not match["path"] and _needs_the_package(match["name"])
            ]
    return found


@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda path: path.stem)
def test_every_tool_of_a_workflow_finds_the_package(path: Path) -> None:
    """No hosted command runs a tool that would end with ``ModuleNotFoundError``."""
    assert _without_the_package(read_workflow(path)) == []


@pytest.mark.parametrize(
    ("job", "found"),
    [
        ({"steps": [{"run": "python -m tools.check_changelog"}]}, ["build: check_changelog"]),
        ({"steps": [{"run": "python -m tools.check_release_tag v1.0.0"}]}, []),
        ({"steps": [{"run": "PYTHONPATH=src python -m tools.check_changelog"}]}, []),
        ({"env": {"PYTHONPATH": "src"}, "steps": [{"run": "python -m tools.check_links"}]}, []),
        ({"steps": [{"env": {"PYTHONPATH": "src"}, "run": "python -m tools.check_links"}]}, []),
        (
            {
                "steps": [
                    {"run": "python -m tools.check_links"},
                    {"run": "python -m pip install --no-build-isolation --no-deps ."},
                    {"run": "python -m tools.check_links"},
                ]
            },
            ["build: check_links"],
        ),
    ],
)
def test_a_command_without_the_package_is_found(job: dict[str, Any], found: list[str]) -> None:
    """Only a tool that needs the package counts, until the job installs or names it."""
    assert _without_the_package({"jobs": {"build": job}}) == found

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the environment that the type checkers read
"""Check the types with an environment that is neither ``./.venv`` nor on ``PATH``.

The development container keeps its environment outside the checkout, and whoever sets
``PYTHON`` names another one. The packages of that environment have to be found.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT

_FOLDERS = ("src", "tools", "tests", "fuzz", "benchmarks")
_SETTINGS = """[tool.basedpyright]
include = ["src", "fuzz"]
typeCheckingMode = "standard"
"""
_WORKFLOW = "jobs:\n  quality:\n    steps:\n      - run: python -m basedpyright --warnings\n"


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """Return a small project that imports a package of the environment only."""
    folder = tmp_path / "project"
    shutil.copytree(ROOT / "tools", folder / "tools", ignore=shutil.ignore_patterns("__pycache__"))
    for name in _FOLDERS:
        (folder / name).mkdir(exist_ok=True)
        sample = (
            f"import mypy.version\n\nVERSION_IN_{name.upper()}: str = mypy.version.__version__\n"
        )
        (folder / name / f"sample_{name}.py").write_text(sample, encoding="utf-8")
    (folder / "pyproject.toml").write_text(_SETTINGS, encoding="utf-8")
    shutil.copyfile(ROOT / "Makefile", folder / "Makefile")
    workflow = folder / ".github" / "workflows" / "ci-quality.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(_WORKFLOW, encoding="utf-8")
    git = ["git", "init", "-q", "--template=", str(folder)]
    subprocess.run(git, check=True, timeout=HANG_GUARD_SECONDS)
    return folder


def _run(project: Path, *command: str) -> subprocess.CompletedProcess[str]:
    """Run a command in the project with a ``PATH`` that offers no Python."""
    tools = project.parent / "path"
    tools.mkdir()
    for name in ("git", "make", "sh"):
        found = shutil.which(name)
        assert found
        (tools / name).symlink_to(found)
    return subprocess.run(
        command,
        cwd=project,
        env=os.environ | {"PATH": str(tools), "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )


def test_make_checks_the_types_with_the_environment_that_python_names(project: Path) -> None:
    """The target finds the packages of the interpreter that ``PYTHON`` names."""
    python = os.environ["RIGOR_DOCUMENTATION_PYTHON"]
    result = _run(project, "make", "typecheck", f"PYTHON={python}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "0 errors, 0 warnings, 0 notes" in result.stdout


def test_the_preflight_checks_the_types_with_its_own_environment(project: Path) -> None:
    """The hosted command finds the packages of the interpreter that runs the preflight."""
    python = os.environ["RIGOR_DOCUMENTATION_PYTHON"]
    result = _run(project, python, "-m", "tools.preflight", "--fast")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "0 errors, 0 warnings, 0 notes" in result.stdout

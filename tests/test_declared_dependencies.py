# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the check of the declared dependencies
"""Run the two deptry commands of the quality job on this repository and on faults."""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_ci_workflows import RECORD_STEPS

PACKAGE, OTHER_TREES = (
    shlex.split(line)[2:]
    for step in RECORD_STEPS
    if step["name"] == "Declared dependencies (deptry)"
    for line in step["run"].splitlines()
)
TREES = ("benchmarks", "fuzz", "tests", "tools")
DOCSTRING = '"""A module."""\n\n'


def _deptry(root: Path, arguments: list[str]) -> subprocess.CompletedProcess[str]:
    """Run one command of the quality job in a repository.

    Parameters
    ----------
    root : Path
        The repository.
    arguments : list[str]
        What follows ``python -m`` in the command.

    Returns
    -------
    subprocess.CompletedProcess[str]
        The finished command with its output.
    """
    return subprocess.run(
        [sys.executable, "-m", *arguments, "--no-ansi"],
        cwd=root,
        capture_output=True,
        encoding="utf-8",
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )


def _package(root: Path) -> Path:
    """Copy the settings and the package, and return the package's folder.

    Parameters
    ----------
    root : Path
        The folder that receives the copy.

    Returns
    -------
    Path
        The copied package.
    """
    shutil.copy(ROOT / "pyproject.toml", root)
    return Path(
        shutil.copytree(
            ROOT / "src/rigor_foundry",
            root / "src/rigor_foundry",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    )


@pytest.mark.parametrize(
    ("arguments", "trees"), [(PACKAGE, ("src",)), (OTHER_TREES, TREES)], ids=["package", "others"]
)
def test_every_file_is_read_and_uses_declared_packages(
    arguments: list[str], trees: tuple[str, ...]
) -> None:
    """The settings leave out no public Python file, and the repository has no finding.

    Parameters
    ----------
    arguments : list[str]
        The command.
    trees : tuple[str, ...]
        The folders that it reads.
    """
    result = _deptry(ROOT, arguments)
    files = sum(
        ".internal" not in path.parts for tree in trees for path in (ROOT / tree).rglob("*.py")
    )
    assert result.returncode == 0, result.stderr
    assert re.findall(r"Scanning (\d+) files", result.stderr) == [str(files)]


@pytest.mark.parametrize(
    ("module", "finding"),
    [
        ("undeclared_package", "DEP001 'undeclared_package' imported but missing"),
        ("cffi", "DEP003 'cffi' imported but it is a transitive dependency"),
        ("pytest", "DEP004 'pytest' imported but declared as a dev dependency"),
    ],
)
def test_the_package_imports_only_what_a_user_installs(
    tmp_path: Path, module: str, finding: str
) -> None:
    """An undeclared, an indirect and a development package are refused.

    Parameters
    ----------
    tmp_path : Path
        The folder of the copied package.
    module : str
        What a new module of the package imports.
    finding : str
        The expected finding.
    """
    (_package(tmp_path) / "planted.py").write_text(
        f"{DOCSTRING}import {module}\n", encoding="utf-8"
    )
    result = _deptry(tmp_path, PACKAGE)
    assert result.returncode == 1
    assert f"planted.py:3:8: {finding}" in result.stderr.replace("\\", "/")
    assert "Found 1 dependency issue." in result.stderr


def test_a_declared_package_without_an_import_is_a_finding(tmp_path: Path) -> None:
    """A package that nothing imports does not stay among the dependencies unnoticed.

    Parameters
    ----------
    tmp_path : Path
        The folder of the copied package.
    """
    _package(tmp_path)
    settings = tmp_path / "pyproject.toml"
    text = settings.read_text(encoding="utf-8")
    assert text.count("\ndependencies = [") == 1
    settings.write_text(
        text.replace("\ndependencies = [", '\ndependencies = ["idle-package>=1", '),
        encoding="utf-8",
    )
    result = _deptry(tmp_path, PACKAGE)
    assert result.returncode == 1
    assert "DEP002 'idle-package' defined as a dependency but not used" in result.stderr
    assert "Found 1 dependency issue." in result.stderr


@pytest.mark.parametrize("tree", TREES)
def test_the_other_trees_may_use_development_tools_but_no_undeclared_package(
    tmp_path: Path, tree: str
) -> None:
    """Each tree is read, and an undeclared import in it is refused.

    Parameters
    ----------
    tmp_path : Path
        The folder of the small repository.
    tree : str
        The folder with the import.
    """
    shutil.copy(ROOT / "pyproject.toml", tmp_path)
    for name in TREES:
        (tmp_path / name).mkdir()
        (tmp_path / name / "module.py").write_text(f"{DOCSTRING}import pytest\n", encoding="utf-8")
    assert _deptry(tmp_path, OTHER_TREES).returncode == 0
    (tmp_path / tree / "planted.py").write_text(
        f"{DOCSTRING}import undeclared_package\n", encoding="utf-8"
    )
    result = _deptry(tmp_path, OTHER_TREES)
    assert result.returncode == 1
    assert "DEP001 'undeclared_package' imported but missing" in result.stderr
    assert "Found 1 dependency issue." in result.stderr


def test_private_files_of_a_maintainer_are_not_read(tmp_path: Path) -> None:
    """What Git ignores below ``tools/.internal`` is no part of the repository.

    Parameters
    ----------
    tmp_path : Path
        The folder of the small repository.
    """
    shutil.copy(ROOT / "pyproject.toml", tmp_path)
    for name in TREES:
        (tmp_path / name).mkdir()
        (tmp_path / name / "module.py").write_text(f"{DOCSTRING}import pytest\n", encoding="utf-8")
    private = tmp_path / "tools" / ".internal" / "scripts"
    private.mkdir(parents=True)
    source = f"{DOCSTRING}import undeclared_package\n"
    (private / "local.py").write_text(source, encoding="utf-8")
    result = _deptry(tmp_path, OTHER_TREES)
    assert result.returncode == 0, result.stderr
    assert f"Scanning {len(TREES)} files" in result.stderr
    (tmp_path / "tools" / "internal.py").write_text(source, encoding="utf-8")
    result = _deptry(tmp_path, OTHER_TREES)
    assert result.returncode == 1
    assert "internal.py:3:8: DEP001 'undeclared_package'" in result.stderr
    assert "Found 1 dependency issue." in result.stderr

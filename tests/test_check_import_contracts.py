# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the contracts for the imports inside the package
"""Run import-linter with the contracts on the package and on copies with one more import."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_import_contracts import CONTRACTS, PACKAGE, main

SOURCE = ROOT / "src/rigor_foundry"
FLOW = "The main flow goes one way"
CIRCLES = "Modules do not import each other in a circle"
COMMANDS = "Only commands import a command"
PACKAGES = "Packages of others have named users"
PROCESSES = "Programs and system calls have named owners"
OBSERVATIONS = "Only observers share an observation"
TOML = "One module parses TOML"
NAMES = (FLOW, CIRCLES, COMMANDS, OBSERVATIONS, PACKAGES, PROCESSES, TOML)


def _contracts() -> dict[str, dict[str, list[str]]]:
    """Return the contracts by their names.

    Returns
    -------
    dict[str, dict[str, list[str]]]
        The settings of each contract.
    """
    document = tomllib.loads((ROOT / CONTRACTS).read_text(encoding="utf-8"))
    return {item["name"]: item for item in document["tool"]["importlinter"]["contracts"]}


def _copy(root: Path) -> Path:
    """Copy the contracts and the package, and return the package's folder.

    Parameters
    ----------
    root : Path
        The folder that receives the copy.

    Returns
    -------
    Path
        The copied package.
    """
    (root / "tools").mkdir()
    shutil.copy(ROOT / CONTRACTS, root / CONTRACTS)
    return Path(
        shutil.copytree(
            SOURCE, root / "src/rigor_foundry", ignore=shutil.ignore_patterns("__pycache__")
        )
    )


def _results(output: str) -> dict[str, str]:
    """Return what import-linter says about each contract.

    Parameters
    ----------
    output : str
        The printed report.

    Returns
    -------
    dict[str, str]
        ``KEPT`` or ``BROKEN`` for each name.
    """
    return dict(re.findall(r"^(.+) (KEPT|BROKEN)(?: \(\d+ ignored imports?\))?$", output, re.M))


def test_the_package_keeps_every_contract() -> None:
    """The command of the quality job passes, and its report names the seven contracts."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_import_contracts"],
        cwd=ROOT,
        capture_output=True,
        encoding="utf-8",
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout.startswith("---------\nContracts\n---------\n")
    assert _results(completed.stdout) == dict.fromkeys(NAMES, "KEPT")
    assert completed.stderr == ""


@pytest.mark.parametrize(
    ("module", "statement", "broken"),
    [
        ("models", "from .scanner import scan_repository", {FLOW, CIRCLES}),
        ("scanner", "from .enforcement import evaluate_enforcement", {FLOW}),
        ("rule_maturity", "from .enforcement import evaluate_enforcement", {FLOW, CIRCLES}),
        ("lockfile_json", "from .lockfile_manifest import compare_to_release", {CIRCLES}),
        ("trust", "from .condition_evaluation_cli import main", {COMMANDS}),
        ("safe_output", "from .observation_scope import observation_scope", {OBSERVATIONS}),
        ("trust", "import tree_sitter_go", {PACKAGES}),
        ("trust", "from yaml import safe_load", {PACKAGES}),
        ("trust", "import subprocess", {PROCESSES}),
        ("trust", "from ctypes import CDLL", {PROCESSES}),
        ("trust", "import tomllib", {TOML}),
    ],
)
def test_one_more_import_breaks_its_contract(
    tmp_path: Path,
    capfd: pytest.CaptureFixture[str],
    module: str,
    statement: str,
    broken: set[str],
) -> None:
    """An import inside a function of a copied module is found, and no file is left.

    Parameters
    ----------
    tmp_path : Path
        The folder of the copied repository.
    capfd : pytest.CaptureFixture[str]
        The captured output.
    module : str
        The module that receives the import.
    statement : str
        The import.
    broken : set[str]
        The contracts that forbid it.
    """
    path = _copy(tmp_path) / f"{module}.py"
    with path.open("a", encoding="utf-8") as file:
        file.write(f"\n\ndef planted() -> None:\n    {statement}\n")
    assert main(tmp_path) == 1
    results = _results(capfd.readouterr().out)
    assert set(results) == set(NAMES)
    assert {name for name, result in results.items() if result == "BROKEN"} == broken
    assert sorted(path.name for path in tmp_path.iterdir()) == ["src", "tools"]


def test_an_entry_whose_import_has_gone_is_refused(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """The lists of ignored imports only shrink with the code.

    Parameters
    ----------
    tmp_path : Path
        The folder of the copied repository.
    capfd : pytest.CaptureFixture[str]
        The captured output.
    """
    _copy(tmp_path)
    contracts = tmp_path / CONTRACTS
    text = contracts.read_text(encoding="utf-8")
    entry = '    "rigor_foundry.trust -> cryptography",\n'
    assert text.count(entry) == 1
    contracts.write_text(
        text.replace(entry, entry + entry.replace("trust", "review")), encoding="utf-8"
    )
    assert main(tmp_path) == 1
    assert "rigor_foundry.review -> cryptography" in " ".join(capfd.readouterr().out.split())


def test_a_failure_of_the_tool_is_shown_and_does_not_pass(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """A source file with the tool's name hides the tool, and Python's reason is printed.

    Parameters
    ----------
    tmp_path : Path
        The folder of the copied repository.
    capfd : pytest.CaptureFixture[str]
        The captured output.
    """
    (_copy(tmp_path).parent / "importlinter.py").write_text("", encoding="utf-8")
    assert main(tmp_path) == 1
    assert "'importlinter' is not a package" in capfd.readouterr().err


@pytest.mark.parametrize("missing", [CONTRACTS, PACKAGE])
def test_a_repository_without_the_package_is_not_replaced_by_an_installed_one(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], missing: str
) -> None:
    """Without the contracts or the package the check refuses to answer.

    Parameters
    ----------
    tmp_path : Path
        The folder of the small repository.
    capfd : pytest.CaptureFixture[str]
        The captured output.
    missing : str
        The file that is not there.
    """
    for name in {CONTRACTS, PACKAGE} - {missing}:
        (tmp_path / name).parent.mkdir(parents=True)
        shutil.copy(ROOT / name, tmp_path / name)
    assert main(tmp_path) == 2
    assert capfd.readouterr().err == f"import contracts: {missing} is missing\n"


def test_every_command_is_protected() -> None:
    """A new command joins the contract that keeps the package usable without it."""
    commands = sorted(f"rigor_foundry.{path.stem}" for path in SOURCE.glob("*_cli.py"))
    assert commands == _contracts()[COMMANDS]["protected_modules"]


def test_every_declared_package_has_named_users() -> None:
    """A new dependency of the package joins the contract about its users."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    extras = project["optional-dependencies"]
    declared = [*project["dependencies"], *extras["provenance"], *extras["native"]]
    names = {re.split(r"[^\w-]", text)[0].lower().replace("-", "_") for text in declared}
    modules = names - {"pyyaml"} | {"yaml"}
    assert sorted(modules) == _contracts()[PACKAGES]["forbidden_modules"]

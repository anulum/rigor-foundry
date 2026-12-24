# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the choice of tests for other dependency versions
"""Choose test files of small packages and of this one."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.dependent_tests import dependent_tests

_FILES = {
    "src/rigor_foundry/__init__.py": "from .plain import f\n",
    "src/rigor_foundry/plain.py": (
        "import json\nfrom rigor_foundry import other\nfrom . import x\n"
    ),
    "src/rigor_foundry/reader.py": "def f():\n    from yaml.nodes import Node\n    return Node\n",
    "src/rigor_foundry/deep/keys.py": "import cryptography.hazmat\n",
    "tests/helper.py": "from rigor_foundry.reader import f\n",
}


@pytest.mark.parametrize(
    ("text", "chosen"),
    [
        ("from rigor_foundry.reader import f\n", True),
        ("from rigor_foundry import reader\n", True),
        ("import rigor_foundry.reader as r\n", True),
        ("def test_f():\n    from rigor_foundry.reader import f\n", True),
        ("from rigor_foundry.deep.keys import k\n", True),
        ("from rigor_foundry.plain import f\n", False),
        ("import rigor_foundry\n", False),
        ("from other.reader import f\n", False),
        ("import yaml\n", False),
        ("text = 'from rigor_foundry.reader import f'\n", False),
    ],
)
def test_a_file_is_chosen_by_what_it_imports(tmp_path: Path, text: str, chosen: bool) -> None:
    """The import may be anywhere in the file and in any form.

    Parameters
    ----------
    tmp_path : Path
        The repository.
    text : str
        The test file.
    chosen : bool
        Whether it reaches a dependency through the package.
    """
    for path, content in {**_FILES, "tests/test_one.py": text}.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(content, encoding="utf-8")
    assert dependent_tests(tmp_path) == (["tests/test_one.py"] if chosen else [])


def test_the_command_prints_the_files_of_this_repository() -> None:
    """Every optional and every required dependency has a test in the list."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.dependent_tests"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    files = completed.stdout.splitlines()
    assert files == dependent_tests()
    for name in ("native_analysis", "provenance_attestation", "trust", "workflow_yaml"):
        assert f"tests/test_{name}.py" in files


def test_the_lanes_cover_both_ends_and_another_architecture() -> None:
    """The workflow gives the script the two resolutions and an ARM64 machine."""
    path = ROOT / ".github/workflows/compatibility.yml"
    job = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]["lane"]
    lanes = {lane["lane"]: lane for lane in job["strategy"]["matrix"]["include"]}
    assert lanes["lowest"]["resolution"] == "lowest-direct"
    assert lanes["canary"]["resolution"] == "highest"
    assert lanes["arm64"]["runner"].endswith("-arm")


@pytest.mark.parametrize(
    ("arguments", "message"),
    [([], "usage: run_compatibility_lane.sh"), (["highest"], "name a new output directory")],
)
def test_the_script_names_a_missing_argument(arguments: list[str], message: str) -> None:
    """It stops before it makes an environment.

    Parameters
    ----------
    arguments : list[str]
        What the caller gives.
    message : str
        What the script answers.
    """
    completed = subprocess.run(
        ["/usr/bin/env", "bash", str(ROOT / "tools/run_compatibility_lane.sh"), *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode != 0
    assert message in completed.stderr

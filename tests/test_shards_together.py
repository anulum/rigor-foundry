# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of several partitions beside each other on one machine
"""Run the launchers as a hosted machine does, over a small repository with real tests."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from test_run_test_shard import place_plan, shard_environment, shard_repository

from tools._repository import ROOT, visible_files
from tools.ci_workflows import SHARD_COUNT, SHARD_MACHINES, SHARDS_TOGETHER
from tools.shards_together import shards_of


def _machine(root: Path, module: str, *options: str) -> subprocess.CompletedProcess[str]:
    """Run two of four partitions as the second of two machines."""
    place_plan(root, 4)
    return subprocess.run(
        [sys.executable, "-m", module, "--index=1", "--count=2", "--together=2", *options],
        cwd=root,
        env=shard_environment(root),
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


def test_the_machines_share_every_partition_once() -> None:
    """Nothing runs twice and nothing is left out."""
    machines = range(SHARD_MACHINES)
    given = [shards_of(machine, SHARD_MACHINES, SHARDS_TOGETHER) for machine in machines]
    assert sorted(shard for shards in given for shard in shards) == list(range(SHARD_COUNT))
    assert given[3] == [3, 7, 11, 15]


@pytest.mark.parametrize(("machine", "machines", "together"), [(-1, 2, 2), (2, 2, 2), (0, 2, 0)])
def test_a_machine_outside_the_plan_is_refused(machine: int, machines: int, together: int) -> None:
    """A wrong number would leave partitions out.

    Parameters
    ----------
    machine : int
        Number of the machine.
    machines : int
        How many there are.
    together : int
        How many partitions each of them runs.
    """
    with pytest.raises(ValueError, match="incomplete test shard"):
        shards_of(machine, machines, together)


@pytest.mark.parametrize(
    ("module", "folder", "kept"),
    [
        ("tools.run_test_shard", ".rigor-test-shard", "receipt.json"),
        ("tools.run_typed_shard", ".rigor-typed-shard", "observations.json"),
    ],
)
def test_a_machine_runs_its_partitions_and_keeps_them_apart(
    tmp_path: Path, module: str, folder: str, kept: str
) -> None:
    """Each leaves its own evidence, and each line of output says whose it is.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    module : str
        The launcher.
    folder : str
        Where it leaves the evidence.
    kept : str
        A file that stands there after success.
    """
    root = shard_repository(tmp_path)
    ended = _machine(root, module)
    assert ended.returncode == 0, ended.stdout + ended.stderr
    assert sorted(path.name for path in (root / folder).iterdir()) == ["shard-1", "shard-3"]
    assert all((root / folder / name / kept).is_file() for name in ("shard-1", "shard-3"))
    for shard in ("1", "3"):
        assert re.search(rf"(?m)^\[{shard}\] \d+ passed", ended.stdout)
    assert all(re.match(r"\[[13]\] ", line) for line in ended.stdout.splitlines())
    # A partition that still runs may read every visible file of the checkout, and not this.
    subprocess.run(["git", "init", "--quiet"], cwd=root, check=True, timeout=HANG_GUARD_SECONDS)
    shutil.copyfile(ROOT / ".gitignore", root / ".gitignore")
    seen = {path.parts[0] for path in visible_files(root)}
    assert "tests" in seen
    assert not [name for name in seen if name.startswith(".rigor-")]


def test_one_failed_partition_fails_the_machine_and_ends_no_other(tmp_path: Path) -> None:
    """One run shows every failure of the machine.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    root = shard_repository(tmp_path)
    # The plan without a record gives the files to the partitions in the order of their names.
    (root / "tests/test_shard_one.py").write_text("def test_it():\n    assert False, 'broken'\n")
    ended = _machine(root, "tools.run_test_shard")
    assert ended.returncode == 1, ended.stdout + ended.stderr
    assert "[1] FAILED tests/test_shard_one.py::test_it - AssertionError: broken\n" in ended.stdout
    assert re.search(r"(?m)^\[3\] \d+ passed", ended.stdout)
    assert not (root / ".rigor-test-shard/shard-1/receipt.json").exists()
    assert (root / ".rigor-test-shard/shard-3/receipt.json").is_file()

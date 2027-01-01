# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Terminal test shard launcher
"""Publish a successful shard only after the actual pytest process terminates."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

from tools.ordinary_coverage import require_ordinary_coverage
from tools.shards_together import launch
from tools.test_shard_evidence import (
    read_record,
    require,
    source_identity,
    validate_artifacts,
    validate_observations,
)
from tools.test_shard_schedule import lane_plan_path, load_plan

SHARD_DIRECTORY = Path(".rigor-test-shard")


def shard_directory(index: int) -> Path:
    """Return where one partition leaves its evidence, apart from its neighbours."""
    return SHARD_DIRECTORY / f"shard-{index}"


def partition_command(index: int, count: int, seed: int | None, directory: Path) -> list[str]:
    """Construct the call that runs one planned partition and observes its tests.

    Parameters
    ----------
    index : int
        Zero-based partition index.
    count : int
        Complete partition count.
    seed : int | None
        The seed of pytest-randomly's order, or ``None`` for the order of the files.
    directory : Path
        Where the observations go.

    Returns
    -------
    list[str]
        The arguments that every run of a partition has in common.
    """
    # Every partition has to collect in one order, so an installed plugin never picks a seed.
    order = ["-p", "no:randomly"]
    if seed is not None:
        # Only the order changes: a test that wants numbers seeds its own generator.
        order = [f"--randomly-seed={seed}", "--randomly-dont-reset-seed"]
    return [
        sys.executable,
        "-m",
        "pytest",
        "tests",
        "-q",
        "-ra",
        "--tb=short",
        "-p",
        "tools.pytest_test_shards",
        *order,
        # A partition runs some modules, and Syrupy calls the snapshots of the others unused.
        "--snapshot-disable-unused",
        "--test-shard-index",
        str(index),
        "--test-shard-count",
        str(count),
        "--test-shard-plan",
        str(lane_plan_path(Path("."), platform.python_version())),
        "--test-shard-observations",
        str(directory / "observations.json"),
    ]


def pytest_command(index: int, count: int, seed: int | None = None) -> list[str]:
    """Construct the complete fixed invocation without inherited selection flags.

    Parameters
    ----------
    index : int
        Zero-based partition index.
    count : int
        Complete partition count.
    seed : int | None
        The seed of pytest-randomly's order, or ``None`` for the order of the files.

    Returns
    -------
    list[str]
        Exact subprocess arguments recorded by producer and union consumer.
    """
    directory = shard_directory(index)
    return [
        *partition_command(index, count, seed, directory),
        "--junitxml",
        str(directory / "junit.xml"),
        "--cov=src/rigor_foundry",
        "--cov-branch",
        "--cov-report=",
        "--cov-fail-under=0",
    ]


def run_shard(index: int, count: int, seed: int | None = None) -> int:
    """Run a full selected partition and finalise immutable successful evidence.

    Parameters
    ----------
    index : int
        Zero-based partition index.
    count : int
        Complete partition count.
    seed : int | None
        The seed of the random order, or ``None`` for the order of the files.

    Returns
    -------
    int
        Actual nonzero pytest status, or zero after all evidence is validated.
    """
    require(type(index) is int and type(count) is int and 0 <= index < count)
    root = Path.cwd()
    identity = source_identity(root, dict(os.environ))
    plan, plan_sha256 = load_plan(root, platform.python_version(), count)
    directory = shard_directory(index)
    directory.mkdir(parents=True)
    command = pytest_command(index, count, seed)
    environment = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("COVERAGE_", "COV_CORE_")) and name != "PYTEST_ADDOPTS"
    }
    environment["COVERAGE_FILE"] = str((root / directory / ".coverage").resolve())
    started = time.monotonic()
    result = subprocess.run(command, env=environment, check=False)
    wall_seconds = round(time.monotonic() - started, 3)
    if result.returncode != 0:
        return result.returncode
    require(source_identity(root, dict(os.environ)) == identity)
    observations = read_record(directory / "observations.json")
    validate_observations(observations, index, count, plan, plan_sha256)
    require_ordinary_coverage(directory / ".coverage")
    artifacts = validate_artifacts(directory, len(observations["selected"]))
    temporary = directory / "receipt.pending"
    temporary.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "identity": identity,
                "command": command,
                "artifacts": artifacts,
                "wall_seconds": wall_seconds,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    temporary.rename(directory / "receipt.json")
    return 0


def main() -> int:
    """Run the explicit partition launcher; errors remain failing process exits.

    Returns
    -------
    int
        Complete evidence success or actual pytest refusal.
    """
    return launch(__doc__, "tools.run_test_shard", run_shard)


if __name__ == "__main__":
    raise SystemExit(main())

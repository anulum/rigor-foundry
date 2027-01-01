# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one test shard with the declared types of the package checked at run time
"""Run a planned test shard while Typeguard checks what the package declares.

The type checkers read the code and trust what they cannot see, such as a value that a parser
or a cast returns. Typeguard changes the modules of the package while they are imported, so
that each argument, result and assigned value is compared with its annotation. A test that
reaches a wrong type then fails. The shard has the same tests as the one that measures the
coverage, and it is a run of its own because the changed modules would distort the coverage.
"""

from __future__ import annotations

import os
import platform
import subprocess
from pathlib import Path

from tools.run_test_shard import partition_command
from tools.shards_together import launch
from tools.test_shard_evidence import read_record, require, validate_observations
from tools.test_shard_schedule import load_plan

TYPED_DIRECTORY = Path(".rigor-typed-shard")
TYPE_CHECKS = (
    # This run writes no report, so its log names the tests that take the longest.
    "--durations=20",
    "--typeguard-packages=rigor_foundry",
    # Every item of a list or mapping, and not only the first one.
    "--typeguard-collection-check-strategy=ALL_ITEMS",
    # A module or an annotation that Typeguard cannot check fails too.
    "-W",
    "error::typeguard.InstrumentationWarning",
    "-W",
    "error::typeguard.TypeHintWarning",
)


def typed_command(index: int, count: int, seed: int | None = None) -> list[str]:
    """Construct the call of one partition with the checks at run time.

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
    list[str]
        The arguments of the process.
    """
    directory = TYPED_DIRECTORY / f"shard-{index}"
    return [*partition_command(index, count, seed, directory), *TYPE_CHECKS]


def run_typed_shard(index: int, count: int, seed: int | None = None) -> int:
    """Run one planned partition with the checks at run time.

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
        The status of pytest, or zero after every planned test was observed to pass.
    """
    require(0 <= index < count)
    plan, plan_sha256 = load_plan(Path.cwd(), platform.python_version(), count)
    directory = TYPED_DIRECTORY / f"shard-{index}"
    directory.mkdir(parents=True)
    environment = {name: value for name, value in os.environ.items() if name != "PYTEST_ADDOPTS"}
    result = subprocess.run(typed_command(index, count, seed), env=environment, check=False)
    if result.returncode != 0:
        return result.returncode
    observations = read_record(directory / "observations.json")
    validate_observations(observations, index, count, plan, plan_sha256)
    return 0


def main() -> int:
    """Run the partition that the arguments name.

    Returns
    -------
    int
        Zero when every test passed, otherwise the status of pytest.
    """
    return launch(__doc__, "tools.run_typed_shard", run_typed_shard)


if __name__ == "__main__":
    raise SystemExit(main())

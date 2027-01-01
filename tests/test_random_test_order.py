# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the partitions run their tests in the order of one seed

"""Run every partition in a random order with the real plugin and join the results.

The plugin comes from ``requirements/random-order.txt``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from test_run_native_tests import (
    NATIVE_OWNER,
    execute_native,
    native_environment,
    native_repository,
)
from test_run_test_shard import place_plan, shard_environment, shard_repository

COUNT = 4
SEED = 7


def _run(
    root: Path, tool: str, *arguments: str, count: int = COUNT
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", f"tools.{tool}", "--count", str(count), *arguments],
        cwd=root,
        env=shard_environment(root),
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )


@pytest.fixture(scope="module")
def shuffled(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Return a repository whose partitions ran in the order of one seed, two at a time."""
    root = shard_repository(tmp_path_factory.mktemp("random-order"))
    place_plan(root, COUNT)
    (root / "test-shards").mkdir()
    for machine in ("0", "1"):
        given = ("--index", machine, "--together", "2", "--random-order-seed", str(SEED))
        result = _run(root, "run_test_shard", *given, count=2)
        assert result.returncode == 0, result.stdout + result.stderr
    for index in range(COUNT):
        (root / f".rigor-test-shard/shard-{index}").rename(root / f"test-shards/shard-{index}")
    return root


def test_every_partition_collects_in_the_same_random_order(shuffled: Path) -> None:
    """The order differs from the one of the files, but not between the partitions."""
    orders = [
        json.loads((shuffled / f"test-shards/shard-{index}/observations.json").read_text())[
            "collected"
        ]
        for index in range(COUNT)
    ]
    assert all(order == orders[0] for order in orders)
    modules = [name.partition("::")[0] for name in orders[0]]
    assert modules != sorted(modules)


def test_the_union_asks_for_the_seed_of_the_partitions(shuffled: Path) -> None:
    """Partitions that ran in another order, or in no random one, are refused."""
    union = ("combine_test_shards", "--directory", "test-shards")
    for other in ((), ("--random-order-seed", str(SEED + 1))):
        refused = _run(shuffled, *union, *other)
        assert refused.returncode != 0
        assert "incomplete test shard" in refused.stderr
        assert not (shuffled / "coverage.xml").exists()
    accepted = _run(shuffled, *union, "--random-order-seed", str(SEED))
    assert accepted.returncode == 0, accepted.stdout + accepted.stderr
    assert (shuffled / "coverage.xml").is_file()


def test_a_native_run_keeps_the_order_of_the_file(tmp_path: Path) -> None:
    """The plugin is installed here too, but a native run does not use it."""
    root = native_repository(tmp_path / "repository")
    result = execute_native(root)
    assert result.returncode == 0, result.stdout + result.stderr
    observed = json.loads((root / ".rigor-native-coverage/observations.json").read_text())
    plain = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            NATIVE_OWNER,
            "--collect-only",
            "-q",
            "-p",
            "no:randomly",
        ],
        cwd=root,
        env=native_environment(root),
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=True,
    )
    assert len(observed["collected"]) == 6
    assert observed["collected"] == [line for line in plain.stdout.splitlines() if "::" in line]

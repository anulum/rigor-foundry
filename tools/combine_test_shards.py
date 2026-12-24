# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Complete interpreter coverage union
"""Combine only a complete same-attempt partition set with unchanged thresholds."""

from __future__ import annotations

import argparse
import os
import platform
import sys
import warnings
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import cast

import coverage

from tools.native_coverage import native_coverage_inputs
from tools.run_test_shard import pytest_command
from tools.test_shard_evidence import digest, require, source_identity, validate_receipt
from tools.test_shard_schedule import ShardPlan, load_plan, module_of


@contextmanager
def _reporting_coverage() -> Iterator[coverage.Coverage]:
    """Close each report's mapped in-memory data without reusing a closed report."""
    measured = coverage.Coverage(config_file="pyproject.toml", data_file=".coverage")
    try:
        measured.load()
        yield measured
    finally:
        measured.get_data().close(force=True)


def planned_without_items(plan: ShardPlan, collected: Sequence[str]) -> list[str]:
    """Return a notice for each planned module that collected no test item on this lane.

    A module-level ``importorskip`` can leave a planned module empty on one
    interpreter; the plan is advice there, so the union reports it, not refuses.

    Parameters
    ----------
    plan : ShardPlan
        The lane's plan.
    collected : Sequence[str]
        Every collected node id.

    Returns
    -------
    list[str]
        One workflow notice per such module, in path order.
    """
    present = {module_of(node) for node in collected}
    return [
        f"::notice::{name} is planned but collected no test item on this lane"
        for name in sorted(set(plan.modules) - present)
    ]


def combine_shards(
    directory: Path,
    count: int,
    native_directory: Path | None = None,
    seed: int | None = None,
) -> None:
    """Validate every partition before combining its real retained branch data.

    Parameters
    ----------
    directory : Path
        Downloaded artifact root containing exactly shard-0 through shard-N.
    count : int
        Required partition count shared by every producer.
    native_directory : Path or None
        Complete hosted Windows/Darwin platform inputs for the same interpreter
        and run attempt. CI requires these inputs; standalone Linux qualification
        retains the original scope when this argument is absent.
    seed : int or None
        The seed of the random order that every partition had to run in, or
        ``None`` for the order of the files.

    Raises
    ------
    ValueError
        Any partition, actual coverage input or original coverage threshold fails.
    """
    require(type(count) is int and count > 0 and not directory.is_symlink())
    require(not Path(".coverage").exists() and not Path("coverage.xml").exists())
    expected = {f"shard-{index}" for index in range(count)}
    require({path.name for path in directory.iterdir()} == expected)
    root = Path.cwd()
    identity = source_identity(root, dict(os.environ))
    plan, plan_sha256 = load_plan(root, platform.python_version(), count)
    collected: list[str] | None = None
    inputs: list[str] = []
    for index in range(count):
        shard = directory / f"shard-{index}"
        require(shard.is_dir() and not shard.is_symlink())
        actual = validate_receipt(
            shard, identity, index, count, pytest_command(index, count, seed), plan, plan_sha256
        )
        if collected is None:
            collected = actual
        require(actual == collected)
        inputs.append(str((shard / ".coverage").resolve()))
    sys.stdout.write(
        "".join(f"{notice}\n" for notice in planned_without_items(plan, collected or []))
    )
    native_inputs, packages, tests = native_coverage_inputs(root, native_directory, identity)
    inputs.extend(native_inputs)
    measured = coverage.Coverage(config_file="pyproject.toml", data_file=".coverage")
    # Coverage's paths section returns a mapping; scalar options share its getter type.
    paths = cast(dict[str, list[str]], measured.get_option("paths"))
    paths["rigor_foundry"] = [
        str(root / "src/rigor_foundry"),
        *paths.get("rigor_foundry", []),
        *packages,
    ]
    paths["native_tests"] = [str(root / "tests"), *tests]
    measured.set_option("paths", paths)
    hashes = [digest(Path(path)) for path in inputs]
    try:
        with warnings.catch_warnings(record=True) as emitted:
            warnings.simplefilter("always")
            measured.combine(data_paths=inputs, strict=True, keep=True)
        require(not emitted)
        require([digest(Path(path)) for path in inputs] == hashes)
        measured.save()
    finally:
        measured.get_data().close(force=True)
    with _reporting_coverage() as report:
        require(report.report(include=["*/rigor_foundry/*"]) >= 98)
    with _reporting_coverage() as report:
        require(report.report(include=["*/native_dispatch.py"]) == 100)
    with _reporting_coverage() as report:
        report.xml_report(include=["*/rigor_foundry/*"], outfile="coverage.xml")
    require(source_identity(Path.cwd(), dict(os.environ)) == identity)


def main(argv: list[str] | None = None) -> int:
    """Run the complete-union gate for the current interpreter and run attempt.

    Parameters
    ----------
    argv : list[str] | None
        The arguments, or ``None`` for the process's own.

    Returns
    -------
    int
        Zero only after complete validation and both original coverage gates.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--native-directory", type=Path)
    parser.add_argument("--random-order-seed", type=int)
    args = parser.parse_args(argv)
    combine_shards(args.directory, args.count, args.native_directory, args.random_order_seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

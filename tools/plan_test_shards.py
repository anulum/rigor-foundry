# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one shard plan per lane for the whole run
"""Write every lane's shard plan once per run, from the durations recorded on main.

The plan job discovers the test modules pytest will collect without importing
them, reads each lane's restored timing record, and writes one plan per lane
under ``.rigor-test-shard-plan/``. A lane whose record the cache evicted uses
the newest record of another lane, and says so; with no record at all, the
plan is an even split, announced. Before writing, it proves that the test job's
matrix runs exactly the planned lanes and shards. It warns when a lane's
slowest shard is projected past the target.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

from tools.ci_workflows import PYTHON_VERSIONS, SHARD_COUNT, SHARD_MACHINES, ci_jobs
from tools.native_test_profiles import PRIMARY_TEST_NAMES
from tools.test_shard_schedule import (
    EVEN_STRATEGY,
    PLAN_SCHEMA,
    TimingRecord,
    growth_advice,
    lane_plan_path,
    plan_digest,
    plan_modules,
    read_document,
    validate_plan,
    validate_record,
)

RECORD_DIRECTORY = Path(".rigor-test-timings")
# A partition that grows past this is worth a look long before its job meets the limit, which
# only ends a job that hangs.
TARGET_SECONDS = 12 * 60


def _collect_ignore(conftest: Path) -> set[str]:
    """Return the literal ``collect_ignore`` names of the tests directory's conftest."""
    names: set[str] = set()
    if not conftest.is_file():
        return names
    for node in ast.parse(conftest.read_bytes()).body:
        if isinstance(node, ast.Assign) and [ast.unparse(item) for item in node.targets] == [
            "collect_ignore"
        ]:
            value = ast.literal_eval(node.value)
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValueError("collect_ignore must be a literal list of names")
            names.update(value)
    return names


def discover_modules(root: Path) -> list[str]:
    """Return every test module pytest collects in ``tests``, without importing any.

    Parameters
    ----------
    root : Path
        The checked-out repository.

    Returns
    -------
    list[str]
        Module paths, sorted: every ``test_*.py`` under ``tests``, minus the
        separately required primary modules and the conftest's literal
        ``collect_ignore`` names, which are the rules collection applies here.
    """
    tests = root / "tests"
    ignored = {tests / name for name in _collect_ignore(tests / "conftest.py")}
    return sorted(
        path.relative_to(root).as_posix()
        for path in tests.rglob("test_*.py")
        if "__pycache__" not in path.parts
        and path.name not in PRIMARY_TEST_NAMES
        and path not in ignored
    )


def check_matrix(root: Path, lanes: list[str], count: int) -> None:
    """Prove that the test job's matrix runs exactly the planned lanes and shards.

    The matrix names machines, and each of them runs several shards at once.

    Parameters
    ----------
    root : Path
        The checked-out repository.
    lanes : list[str]
        The planned interpreter lanes.
    count : int
        The planned shard count.

    Raises
    ------
    ValueError
        When the lanes or count differ from the workflow's matrix or the shared
        constants that the shard and union steps use.
    """
    matrix = ci_jobs(root)["test"]["strategy"]["matrix"]
    expected = {"python-version": lanes, "shard": list(range(SHARD_MACHINES))}
    if matrix != expected or lanes != PYTHON_VERSIONS or count != SHARD_COUNT:
        raise ValueError("the test job's matrix does not run the planned lanes and shards")


def _cache_keys(pairs: list[str]) -> dict[str, str]:
    """Return each lane's restored cache key, empty after a cache miss."""
    keys: dict[str, str] = {}
    for pair in pairs:
        lane, separator, key = pair.partition("=")
        if not separator or lane in keys:
            raise ValueError("each --cache-key is one LANE=KEY, once per lane")
        keys[lane] = key
    return keys


def _record(directory: Path, lane: str, key: str) -> tuple[TimingRecord, str] | None:
    """Return a lane's restored record and its digest, checked against its cache key."""
    path = directory / f"{lane}.json"
    if not path.exists() and not path.is_symlink():
        return None
    record = validate_record(read_document(path), lane=lane)
    if key != f"rigor-test-timings-v2-{lane}-{record.run_id}-{record.run_attempt}":
        raise ValueError(f"the restored record of lane {lane} is not the one its cache key names")
    return record, plan_digest(path)


def plan_lanes(
    root: Path, lanes: list[str], count: int, directory: Path, keys: dict[str, str]
) -> dict[str, list[str]]:
    """Write one plan per lane and return each lane's notices and warnings.

    Parameters
    ----------
    root : Path
        The checked-out repository.
    lanes : list[str]
        The interpreter lanes to plan.
    count : int
        Shards per lane.
    directory : Path
        Where the cache restored each lane's record as ``<lane>.json``.
    keys : dict[str, str]
        Each lane's restored cache key, empty after a miss.

    Returns
    -------
    dict[str, list[str]]
        ``notice`` and ``warning`` messages, for the job log.

    Raises
    ------
    ValueError
        When a key is missing or names another record, a record is invalid, or
        a written plan does not validate.
    """
    if set(keys) != set(lanes):
        raise ValueError("every planned lane needs its --cache-key")
    modules = discover_modules(root)
    records = {
        lane: found
        for lane in lanes
        if (found := _record(directory, lane, keys[lane])) is not None
    }
    messages: dict[str, list[str]] = {"notice": [], "warning": []}
    for lane in lanes:
        source_lane = lane
        if lane not in records and records:
            source_lane = max(records, key=lambda name: (int(records[name][0].run_id), name))
            messages["notice"].append(f"lane {lane} has no record; it uses lane {source_lane}'s")
        found = records.get(source_lane)
        durations = found[0].durations if found else None
        strategy, owners = plan_modules(modules, count, durations)
        source = None
        if found and strategy != EVEN_STRATEGY:
            record, sha256 = found
            source = {
                "lane": record.lane,
                "run_id": record.run_id,
                "sha256": sha256,
                "cache_key": keys[source_lane],
            }
        else:
            messages["notice"].append(f"lane {lane}: no usable record; an even split by path")
        path = lane_plan_path(root, lane)
        path.parent.mkdir(parents=True, exist_ok=True)
        document = {
            "schema_version": PLAN_SCHEMA,
            "lane": lane,
            "count": count,
            "strategy": strategy,
            "record": source,
            "modules": owners,
        }
        path.write_text(json.dumps(document, sort_keys=True, indent=1) + "\n", encoding="utf-8")
        plan = validate_plan(read_document(path), lane=lane, count=count)
        if found and source is not None:
            messages["warning"] += growth_advice(plan, found[0].durations, TARGET_SECONDS)
    return messages


def main(argv: list[str] | None = None) -> int:
    """Plan every lane for this run; print notices and warnings as workflow commands.

    Parameters
    ----------
    argv : list[str] | None
        The arguments, or ``None`` for the process's own.

    Returns
    -------
    int
        Zero after every plan is written and checked; two on a refusal.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=SHARD_COUNT)
    parser.add_argument("--lane", action="append", required=True)
    parser.add_argument("--records", type=Path, default=RECORD_DIRECTORY)
    parser.add_argument("--cache-key", action="append", default=[])
    args = parser.parse_args(argv)
    try:
        check_matrix(Path.cwd(), args.lane, args.count)
        messages = plan_lanes(
            Path.cwd(), args.lane, args.count, args.records, _cache_keys(args.cache_key)
        )
    except ValueError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 2
    for kind in ("notice", "warning"):
        for message in messages[kind]:
            print(f"::{kind}::{message}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

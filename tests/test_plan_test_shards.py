# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one shard plan per lane for the whole run
"""Test the plan job against real files, real pytest collection and the real workflows."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.ci_workflows import PYTHON_VERSIONS, SHARD_COUNT
from tools.native_test_profiles import PRIMARY_TEST_NAMES
from tools.plan_test_shards import (
    _cache_keys,
    check_matrix,
    discover_modules,
    plan_lanes,
)
from tools.test_shard_schedule import (
    EVEN_STRATEGY,
    LPT_STRATEGY,
    RECORD_SCHEMA,
    lane_plan_path,
    plan_digest,
    read_document,
    validate_plan,
)

LANES = ["3.11.15", "3.12.13"]
MODULES = [f"tests/test_{name}.py" for name in ("a", "b", "c", "d")]


def suite(root: Path) -> Path:
    """Write a small suite with an ignored, a reserved, a nested and a cached module."""
    tests = root / "tests"
    (tests / "nested").mkdir(parents=True)
    (tests / "__pycache__").mkdir()
    for name in MODULES:
        (root / name).write_text("def test_one():\n    pass\n")
    (tests / "nested/test_inner.py").write_text("def test_inner():\n    pass\n")
    (tests / "test_ignored.py").write_text("raise AssertionError('collected')\n")
    (tests / "conftest.py").write_text('collect_ignore = ["test_ignored.py"]\n')
    (tests / "helper.py").write_text("VALUE = 1\n")
    (tests / "__pycache__/test_cached.py").write_text("")
    return root


def record_file(directory: Path, lane: str, durations: dict[str, float], run: str = "7") -> str:
    """Write a valid record for a lane, as the cache restores it, and return its key."""
    directory.mkdir(parents=True, exist_ok=True)
    document: dict[str, Any] = {
        "schema_version": RECORD_SCHEMA,
        "lane": lane,
        "run_id": run,
        "run_attempt": "1",
        "head": "b" * 40,
        "durations": durations,
        "shards": [{"index": 0, "wall_seconds": 2.0, "test_seconds": 1.0}],
    }
    (directory / f"{lane}.json").write_text(json.dumps(document))
    return f"rigor-test-timings-v2-{lane}-{run}-1"


def test_discovery_equals_real_pytest_collection(tmp_path: Path) -> None:
    """Discover exactly the modules a real pytest run collects, without importing them."""
    root = suite(tmp_path)
    collected = subprocess.run(
        [sys.executable, "-m", "pytest", "tests", "--collect-only", "-q", "-p", "no:randomly"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert collected.returncode == 0, collected.stdout + collected.stderr
    modules = {line.split("::", 1)[0] for line in collected.stdout.splitlines() if "::" in line}
    assert discover_modules(root) == sorted(modules)
    assert "tests/nested/test_inner.py" in modules


def test_discovery_leaves_out_reserved_primary_modules(tmp_path: Path) -> None:
    """Leave out the separately required primary modules, which shard collection ignores."""
    root = suite(tmp_path)
    for name in PRIMARY_TEST_NAMES:
        (root / "tests" / name).write_text("def test_primary():\n    pass\n")
    assert not {f"tests/{name}" for name in PRIMARY_TEST_NAMES} & set(discover_modules(root))


def test_discovery_needs_no_conftest_and_refuses_a_computed_ignore_list(tmp_path: Path) -> None:
    """Discover without a conftest, and refuse an ignore list that is not literal names."""
    root = suite(tmp_path)
    (root / "tests/conftest.py").unlink()
    assert "tests/test_ignored.py" in discover_modules(root)
    (root / "tests/conftest.py").write_text("collect_ignore = [1]\n")
    with pytest.raises(ValueError, match="literal list"):
        discover_modules(root)


def test_the_real_matrix_runs_exactly_the_planned_lanes_and_shards() -> None:
    """Prove the real test job's matrix, and refuse other lanes or counts."""
    check_matrix(ROOT, list(PYTHON_VERSIONS), SHARD_COUNT)
    for lanes, count in ((list(PYTHON_VERSIONS)[:1], SHARD_COUNT), (PYTHON_VERSIONS, 7)):
        with pytest.raises(ValueError, match="matrix"):
            check_matrix(ROOT, list(lanes), count)


def test_cache_keys_are_one_per_lane() -> None:
    """Read empty and restored keys, and refuse a pair without '=' or a repeated lane."""
    assert _cache_keys(["3.12.13=", "3.11.15=k"]) == {"3.12.13": "", "3.11.15": "k"}
    for pairs in (["3.12.13"], ["3.12.13=", "3.12.13=k"]):
        with pytest.raises(ValueError, match="once per lane"):
            _cache_keys(pairs)


def test_without_records_every_lane_is_an_announced_even_split(tmp_path: Path) -> None:
    """Write an even plan per lane and announce each one."""
    root = suite(tmp_path)
    messages = plan_lanes(root, LANES, 2, root / "records", dict.fromkeys(LANES, ""))
    assert messages == {
        "notice": [f"lane {lane}: no usable record; an even split by path" for lane in LANES],
        "warning": [],
    }
    for lane in LANES:
        plan = validate_plan(read_document(lane_plan_path(root, lane)), lane=lane, count=2)
        assert (plan.strategy, plan.record) == (EVEN_STRATEGY, None)
        assert set(plan.modules) == set(discover_modules(root))


def test_a_lane_plans_from_its_own_record_and_warns_on_growth(tmp_path: Path) -> None:
    """Plan longest first from the lane's record, bind its digest and key, and warn."""
    root = suite(tmp_path)
    records = root / "records"
    durations = {"tests/test_a.py": 2_000.0, "tests/test_b.py": 1.0}
    keys = {lane: record_file(records, lane, durations) for lane in LANES}
    messages = plan_lanes(root, LANES, 2, records, keys)
    assert messages["notice"] == []
    assert messages["warning"][1] == f"lane {LANES[0]}: tests/test_a.py alone takes 33.3 min"
    assert len(messages["warning"]) == 4
    plan = validate_plan(read_document(lane_plan_path(root, LANES[1])), lane=LANES[1], count=2)
    assert plan.strategy == LPT_STRATEGY
    assert plan.record == {
        "lane": LANES[1],
        "run_id": "7",
        "sha256": plan_digest(records / f"{LANES[1]}.json"),
        "cache_key": keys[LANES[1]],
    }
    assert plan.modules["tests/test_a.py"] != plan.modules["tests/test_b.py"]


def test_an_evicted_lane_uses_the_newest_other_record_and_says_so(tmp_path: Path) -> None:
    """Fall back to the newest record of another lane before an even split, naming it."""
    root = suite(tmp_path)
    records = root / "records"
    lanes = ["3.11.15", "3.12.13", "3.13.14"]
    keys = {
        "3.11.15": record_file(records, "3.11.15", {"tests/test_a.py": 5.0}, run="8"),
        "3.12.13": record_file(records, "3.12.13", {"tests/test_b.py": 5.0}, run="9"),
        "3.13.14": "",
    }
    messages = plan_lanes(root, lanes, 2, records, keys)
    assert messages["notice"] == ["lane 3.13.14 has no record; it uses lane 3.12.13's"]
    plan = validate_plan(read_document(lane_plan_path(root, "3.13.14")))
    assert plan.record is not None and plan.record["lane"] == "3.12.13"
    assert plan.record["cache_key"] == keys["3.12.13"]


def test_a_record_with_no_current_module_gives_an_announced_even_split(tmp_path: Path) -> None:
    """Plan evenly, with no record named, when every recorded module is gone."""
    root = suite(tmp_path)
    records = root / "records"
    keys = {LANES[0]: record_file(records, LANES[0], {"tests/test_gone.py": 5.0})}
    messages = plan_lanes(root, LANES[:1], 2, records, keys)
    assert messages["notice"] == [f"lane {LANES[0]}: no usable record; an even split by path"]
    plan = validate_plan(read_document(lane_plan_path(root, LANES[0])))
    assert (plan.strategy, plan.record) == (EVEN_STRATEGY, None)


@pytest.mark.parametrize("case", ["key", "missing-key", "linked", "lane"])
def test_a_record_that_is_not_the_restored_one_is_refused(tmp_path: Path, case: str) -> None:
    """Refuse a key naming another record, a missing key, a linked file and another lane."""
    root = suite(tmp_path)
    records = root / "records"
    key = record_file(records, LANES[0], {"tests/test_a.py": 5.0})
    keys = {LANES[0]: key}
    if case == "key":
        keys[LANES[0]] = key.replace("-7-", "-6-")
    elif case == "missing-key":
        keys = {}
    elif case == "linked":
        original = records / "original.json"
        (records / f"{LANES[0]}.json").rename(original)
        (records / f"{LANES[0]}.json").symlink_to(original)
    else:
        document = json.loads((records / f"{LANES[0]}.json").read_text())
        document["lane"] = "3.12.13"
        (records / f"{LANES[0]}.json").write_text(json.dumps(document))
    with pytest.raises(ValueError):
        plan_lanes(root, LANES[:1], 2, records, keys)


def _copy_for_cli(destination: Path) -> Path:
    """Copy the real workflows and tests, which the command reads, into a fresh tree."""
    shutil.copytree(ROOT / ".github", destination / ".github")
    shutil.copytree(
        ROOT / "tests", destination / "tests", ignore=shutil.ignore_patterns("__pycache__")
    )
    return destination


def test_the_command_plans_every_real_lane_and_announces_the_cold_start(tmp_path: Path) -> None:
    """Run the real command over the real workflows and suite, cold, in a copy."""
    root = _copy_for_cli(tmp_path / "copy")
    arguments = [sys.executable, "-m", "tools.plan_test_shards"]
    for lane in PYTHON_VERSIONS:
        arguments += ["--lane", lane, "--cache-key", f"{lane}="]
    completed = subprocess.run(
        arguments,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout.count("::notice::") == len(PYTHON_VERSIONS)
    for lane in PYTHON_VERSIONS:
        plan = validate_plan(read_document(lane_plan_path(root, lane)), count=SHARD_COUNT)
        assert set(plan.modules) == set(discover_modules(root))


def test_the_command_refuses_with_an_error_annotation(tmp_path: Path) -> None:
    """Exit 2 with an error annotation when a lane has no cache key."""
    root = _copy_for_cli(tmp_path / "copy")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.plan_test_shards",
            *(f"--lane={v}" for v in PYTHON_VERSIONS),
        ],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert completed.returncode == 2
    assert completed.stderr == "::error::every planned lane needs its --cache-key\n"
    assert not (root / ".rigor-test-shard-plan").exists()

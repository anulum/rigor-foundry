# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Complete collection timing schedules
"""Test timing records, shard plans and their selection over real files."""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path
from typing import Any

import pytest

from tools.test_shard_schedule import (
    EVEN_STRATEGY,
    LPT_STRATEGY,
    MAX_DOCUMENT_BYTES,
    PLAN_SCHEMA,
    RECORD_SCHEMA,
    ShardPlan,
    growth_advice,
    lane_plan_path,
    load_plan,
    module_of,
    plan_digest,
    plan_modules,
    plan_selection,
    projected_loads,
    read_document,
    validate_plan,
    validate_record,
    validate_seconds,
    validate_timings,
)

LANE = "3.12.13"
MODULES = [f"tests/test_{name}.py" for name in ("a", "b", "c", "d", "e")]


def record(**changes: Any) -> dict[str, Any]:
    """Return a valid two-shard timing record, with the given fields replaced."""
    document: dict[str, Any] = {
        "schema_version": RECORD_SCHEMA,
        "lane": LANE,
        "run_id": "123",
        "run_attempt": "1",
        "head": "a" * 40,
        "durations": {"tests/test_a.py": 30.0, "tests/test_b.py": 10.0},
        "shards": [
            {"index": 0, "wall_seconds": 40.0, "test_seconds": 30.0},
            {"index": 1, "wall_seconds": 15.0, "test_seconds": 10.0},
        ],
    }
    document.update(changes)
    return document


def plan_document(**changes: Any) -> dict[str, Any]:
    """Return a valid two-shard even plan, with the given fields replaced."""
    document: dict[str, Any] = {
        "schema_version": PLAN_SCHEMA,
        "lane": LANE,
        "count": 2,
        "strategy": EVEN_STRATEGY,
        "record": None,
        "modules": {"tests/test_a.py": 0, "tests/test_b.py": 1},
    }
    document.update(changes)
    return document


SOURCE = {
    "lane": LANE,
    "run_id": "123",
    "sha256": "f" * 64,
    "cache_key": f"rigor-test-timings-v2-{LANE}-123-1",
}


@pytest.mark.parametrize("value", [1, 0.5, 86_400])
def test_seconds_admit_a_finite_positive_day(value: float) -> None:
    """Admit whole and fractional seconds up to a day, as floats."""
    assert validate_seconds(value) == float(value)


@pytest.mark.parametrize("value", [0, -1, 86_401, math.nan, math.inf, True, "1", None])
def test_seconds_refuse_everything_else(value: object) -> None:
    """Refuse zero, negatives, more than a day, NaN, infinity, booleans and non-numbers."""
    with pytest.raises(ValueError, match="invalid test seconds"):
        validate_seconds(value)


@pytest.mark.parametrize(
    "value",
    [{}, [], {"tests/a.py": 1.0}, {"src/test_a.py": 1.0}, {"tests/test_a.py": 0}],
)
def test_timings_refuse_empty_maps_foreign_paths_and_bad_seconds(value: object) -> None:
    """Refuse an empty or non-mapping value, a path that is not a test module, or bad seconds."""
    with pytest.raises(ValueError):
        validate_timings(value)


def test_timings_admit_nested_test_modules() -> None:
    """Admit test modules in nested test packages."""
    assert validate_timings({"tests/unit/test_a.py": 2}) == {"tests/unit/test_a.py": 2.0}


def test_a_record_validates_on_save_and_restore() -> None:
    """Read every field of a valid record, for its own lane or any lane."""
    parsed = validate_record(record(), lane=LANE)
    assert parsed == validate_record(record())
    assert (parsed.lane, parsed.run_id, parsed.run_attempt, parsed.head) == (
        LANE,
        "123",
        "1",
        "a" * 40,
    )
    assert parsed.durations == {"tests/test_a.py": 30.0, "tests/test_b.py": 10.0}
    assert [shard.wall_seconds - shard.test_seconds for shard in parsed.shards] == [10.0, 5.0]


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"schema_version": "rigor.test-timings.v1"}, "schema"),
        ({"lane": "3.12"}, "invalid test lane"),
        ({"run_id": "0"}, "invalid run id"),
        ({"run_attempt": 1}, "invalid run attempt"),
        ({"head": "A" * 40}, "invalid head commit"),
        ({"durations": {}}, "invalid test timings"),
        ({"shards": []}, "invalid test timing shards"),
        ({"shards": {}}, "invalid test timing shards"),
        ({"shards": [{"index": 0, "wall_seconds": 1}]}, "invalid test timing shard fields"),
        (
            {"shards": [{"index": 1, "wall_seconds": 1, "test_seconds": 1}]},
            "0 to count - 1",
        ),
        (
            {"shards": [{"index": False, "wall_seconds": 1, "test_seconds": 1}]},
            "0 to count - 1",
        ),
        (
            {"shards": [{"index": 0, "wall_seconds": 1, "test_seconds": math.nan}]},
            "invalid test seconds",
        ),
    ],
)
def test_a_malformed_record_is_refused(changes: dict[str, Any], message: str) -> None:
    """Refuse each malformed field with its own reason."""
    with pytest.raises(ValueError, match=message):
        validate_record(record(**changes))


def test_a_record_must_have_exactly_its_fields_and_lane() -> None:
    """Refuse a missing or extra field, and a record for another lane."""
    missing = record()
    del missing["head"]
    with pytest.raises(ValueError, match="fields"):
        validate_record(missing)
    with pytest.raises(ValueError, match="fields"):
        validate_record({**record(), "extra": 1})
    with pytest.raises(ValueError, match="another lane"):
        validate_record(record(), lane="3.13.14")


def test_documents_are_bounded_unambiguous_regular_json_objects(tmp_path: Path) -> None:
    """Read a regular JSON object and refuse links, directories, size, repeats and lists."""
    path = tmp_path / "document.json"
    path.write_text('{"a": 1}')
    assert read_document(path) == {"a": 1}
    link = tmp_path / "link.json"
    link.symlink_to(path)
    oversize = tmp_path / "oversize.json"
    oversize.write_bytes(b" " * (MAX_DOCUMENT_BYTES + 1))
    repeated = tmp_path / "repeated.json"
    repeated.write_text('{"a": 1, "a": 2}')
    listed = tmp_path / "list.json"
    listed.write_text("[]")
    for refused in (link, tmp_path, oversize, tmp_path / "absent.json", listed):
        with pytest.raises(ValueError, match="invalid test shard document"):
            read_document(refused)
    with pytest.raises(ValueError, match="duplicate"):
        read_document(repeated)


def test_longest_modules_go_first_onto_the_least_loaded_shard() -> None:
    """Plan recorded modules longest first, ties by path, and unknown ones at the median."""
    durations = {
        "tests/test_a.py": 50.0,
        "tests/test_b.py": 30.0,
        "tests/test_c.py": 20.0,
        "tests/test_gone.py": 999.0,
    }
    strategy, owners = plan_modules(MODULES, 2, durations)
    assert strategy == LPT_STRATEGY
    # The median of the present records is 30. In order a(50), b, d, e (30, by path)
    # and c(20): a -> 0, b -> 1, d -> 1, e -> 0, c -> 1, ending at 80 and 80.
    assert owners == {
        "tests/test_a.py": 0,
        "tests/test_b.py": 1,
        "tests/test_d.py": 1,
        "tests/test_e.py": 0,
        "tests/test_c.py": 1,
    }
    assert "tests/test_gone.py" not in owners
    assert plan_modules(list(reversed(MODULES)), 2, durations) == (strategy, owners)


def test_without_a_current_record_the_plan_is_an_even_split_by_path() -> None:
    """Deal modules round-robin in path order without a record, or with only removed modules."""
    expected = {name: index % 2 for index, name in enumerate(MODULES)}
    assert plan_modules(MODULES, 2, None) == (EVEN_STRATEGY, expected)
    assert plan_modules(MODULES, 2, {"tests/test_gone.py": 5.0}) == (EVEN_STRATEGY, expected)


@pytest.mark.parametrize(
    ("modules", "count", "message"),
    [
        (MODULES, 0, "count"),
        (MODULES, True, "count"),
        (MODULES[:1], 2, "distinct module"),
        (["tests/test_a.py", "tests/test_a.py"], 1, "distinct module"),
        (["tests/a.py"], 1, "test module"),
    ],
)
def test_a_plan_needs_a_count_and_one_distinct_module_per_shard(
    modules: list[str], count: int, message: str
) -> None:
    """Refuse a bad count, too few or repeated modules, and a path that is not a test module."""
    with pytest.raises(ValueError, match=message):
        plan_modules(modules, count, None)


def test_a_plan_validates_for_its_lane_and_count() -> None:
    """Read every field of a valid plan, with and without its record."""
    plan = validate_plan(plan_document(), lane=LANE, count=2)
    assert plan == ShardPlan(LANE, 2, EVEN_STRATEGY, None, plan_document()["modules"])
    planned = validate_plan(plan_document(strategy=LPT_STRATEGY, record=SOURCE))
    assert planned.record == SOURCE


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"schema_version": "rigor.test-shard-plan.v0"}, "schema"),
        ({"lane": "x"}, "invalid test lane"),
        ({"count": 0}, "count"),
        ({"count": True}, "count"),
        ({"strategy": "module-lpt-v1"}, "another lane or strategy"),
        ({"strategy": LPT_STRATEGY}, "does not match its record"),
        ({"record": SOURCE}, "does not match its record"),
        ({"strategy": LPT_STRATEGY, "record": {**SOURCE, "extra": 1}}, "record fields"),
        ({"strategy": LPT_STRATEGY, "record": {**SOURCE, "run_id": "x"}}, "run id"),
        ({"strategy": LPT_STRATEGY, "record": {**SOURCE, "sha256": "f"}}, "record digest"),
        ({"strategy": LPT_STRATEGY, "record": {**SOURCE, "cache_key": "k"}}, "cache key"),
        ({"strategy": LPT_STRATEGY, "record": {**SOURCE, "lane": "x"}}, "invalid test lane"),
        ({"modules": {}}, "modules"),
        ({"modules": []}, "modules"),
        ({"modules": {"tests/a.py": 0, "tests/test_b.py": 1}}, "test module"),
        ({"modules": {"tests/test_a.py": 0, "tests/test_b.py": 2}}, "module shard"),
        ({"modules": {"tests/test_a.py": 0, "tests/test_b.py": True}}, "module shard"),
        ({"modules": {"tests/test_a.py": 0, "tests/test_b.py": 0}}, "needs a module"),
    ],
)
def test_a_malformed_plan_is_refused(changes: dict[str, Any], message: str) -> None:
    """Refuse each malformed field with its own reason."""
    with pytest.raises(ValueError, match=message):
        validate_plan(plan_document(**changes))


def test_a_plan_must_have_exactly_its_fields_lane_and_count() -> None:
    """Refuse an extra field, another lane and another count."""
    with pytest.raises(ValueError, match="fields"):
        validate_plan({**plan_document(), "extra": 1})
    with pytest.raises(ValueError, match="another lane"):
        validate_plan(plan_document(), lane="3.13.14")
    with pytest.raises(ValueError, match="count"):
        validate_plan(plan_document(), count=3)


def test_a_placed_plan_is_loaded_with_the_digest_of_its_bytes(tmp_path: Path) -> None:
    """Place a plan where shards read it and load it with its digest."""
    path = lane_plan_path(tmp_path, LANE)
    assert path == tmp_path / ".rigor-test-shard-plan" / f"{LANE}.json"
    path.parent.mkdir()
    path.write_text(json.dumps(plan_document()))
    plan, digest = load_plan(tmp_path, LANE, 2)
    assert plan.modules == plan_document()["modules"]
    assert digest == plan_digest(path) and len(digest) == 64
    with pytest.raises(ValueError, match="count"):
        load_plan(tmp_path, LANE, 3)
    with pytest.raises(ValueError, match="invalid test lane"):
        lane_plan_path(tmp_path, "../x")


def test_a_shard_runs_its_planned_modules_items_in_collection_order() -> None:
    """Select the items of the shard's modules and refuse an unplanned collected module."""
    plan = validate_plan(plan_document())
    collected = [
        "tests/test_b.py::test_one",
        "tests/test_a.py::TestX::test_two[1]",
        "tests/test_b.py::test_three",
    ]
    assert module_of(collected[1]) == "tests/test_a.py"
    assert plan_selection(plan, collected, 1) == [collected[0], collected[2]]
    assert plan_selection(plan, collected, 0) == [collected[1]]
    with pytest.raises(ValueError, match=r"\['tests/test_c.py'\]"):
        plan_selection(plan, [*collected, "tests/test_c.py::test_four"], 0)


def test_projections_count_unrecorded_modules_at_the_median() -> None:
    """Project each shard's seconds, unknown modules at the median of the plan's records."""
    plan = validate_plan(
        plan_document(
            count=2,
            modules={"tests/test_a.py": 0, "tests/test_b.py": 1, "tests/test_c.py": 1},
        )
    )
    loads = projected_loads(plan, {"tests/test_a.py": 30.0, "tests/test_b.py": 10.0})
    assert loads == [30.0, 20.0]
    assert projected_loads(plan, {"tests/test_gone.py": 5.0}) == [0.0, 0.0]


def test_growth_advice_names_the_count_that_fits_and_each_dominant_module() -> None:
    """Warn past the target with the projection, the count that fits and dominant modules."""
    plan = validate_plan(plan_document())
    durations = {"tests/test_a.py": 900.0, "tests/test_b.py": 600.0}
    assert growth_advice(plan, durations, 900.0) == []
    advice = growth_advice(plan, durations, 720.0)
    assert advice == [
        f"lane {LANE}: the slowest of 2 shards is projected at 15.0 min, over the 12 min "
        "target; about 3 shards would fit",
        f"lane {LANE}: tests/test_a.py alone takes 15.0 min",
    ]
    copied = copy.deepcopy(durations)
    copied["tests/test_gone.py"] = 9_000.0
    assert growth_advice(plan, copied, 720.0) == advice

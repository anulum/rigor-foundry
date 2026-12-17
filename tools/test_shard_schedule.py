# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Complete collection timing schedules
"""Plan every test shard of a run from the durations recorded on main.

A timing record (``rigor.test-timings.v2``) holds, for one interpreter lane, the
seconds each test module took in the last successful run on ``main``, with each
shard's wall time beside the sum of its test times. A shard plan
(``rigor.test-shard-plan.v1``) gives every discovered test module to exactly one
shard of one lane. It is made once per run, longest module first onto the least
loaded shard, and every shard of that lane reads it. The durations are
scheduling advice, never an allowlist: a module with no record counts at the
median, a recorded module that no longer exists drops out, and with no recorded
module left the plan is a deterministic even split.
"""

from __future__ import annotations

import hashlib
import json
import re
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

RECORD_SCHEMA: Final = "rigor.test-timings.v2"
PLAN_SCHEMA: Final = "rigor.test-shard-plan.v1"
LPT_STRATEGY: Final = "module-lpt-v2"
EVEN_STRATEGY: Final = "module-round-robin-v1"
MAX_DOCUMENT_BYTES: Final = 1_048_576
MAX_MODULES: Final = 10_000
MAX_SECONDS: Final = 86_400
PLAN_DIRECTORY: Final = Path(".rigor-test-shard-plan")
MODULE: Final = re.compile(r"tests/(?:[A-Za-z0-9_]+/)*test_[A-Za-z0-9_]+\.py")
LANE: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
RUN: Final = re.compile(r"[1-9][0-9]{0,19}")
COMMIT: Final = re.compile(r"[0-9a-f]{40}")
CACHE_KEY: Final = re.compile(
    r"rigor-test-timings-v2-[0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]*-[1-9][0-9]*"
)


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate fields before interpreting their values."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate test shard field")
        result[key] = value
    return result


def validate_seconds(value: object) -> float:
    """Return a finite positive number of seconds no longer than a day, or refuse it.

    Parameters
    ----------
    value : object
        The decoded number.

    Returns
    -------
    float
        The seconds.

    Raises
    ------
    ValueError
        When the value is not such a number; a boolean, NaN or infinity is not.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError("invalid test seconds")
    if not 0 < value <= MAX_SECONDS:
        raise ValueError("invalid test seconds")
    return float(value)


def _text(value: object, pattern: re.Pattern[str], what: str) -> str:
    """Return a string of the given form, or refuse it."""
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ValueError(f"invalid {what}")
    return value


def _fields(value: object, names: frozenset[str], what: str) -> dict[str, Any]:
    """Return an object with exactly the named fields, or refuse it."""
    if not isinstance(value, dict) or set(value) != names:
        raise ValueError(f"invalid {what} fields")
    return value


def read_document(path: Path) -> dict[str, Any]:
    """Read one bounded, unambiguous JSON object from a regular file.

    Parameters
    ----------
    path : Path
        A record or plan file.

    Returns
    -------
    dict[str, Any]
        The decoded object.

    Raises
    ------
    ValueError
        When the path is a link or not a regular file, is too large, repeats a
        field, or does not hold a JSON object.
    """
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_DOCUMENT_BYTES:
        raise ValueError("invalid test shard document")
    document = json.loads(path.read_bytes(), object_pairs_hook=_unique_fields)
    if not isinstance(document, dict):
        raise ValueError("invalid test shard document")
    return document


def validate_timings(value: object) -> dict[str, float]:
    """Validate module durations: each a test module path with finite positive seconds.

    Parameters
    ----------
    value : object
        Module path to seconds.

    Returns
    -------
    dict[str, float]
        The durations.

    Raises
    ------
    ValueError
        When the mapping is empty or too large, a path is not a test module,
        or a duration is not finite, positive and at most a day.
    """
    if not isinstance(value, dict) or not value or len(value) > MAX_MODULES:
        raise ValueError("invalid test timings")
    return {
        _text(name, MODULE, "test module"): validate_seconds(seconds)
        for name, seconds in value.items()
    }


@dataclass(frozen=True)
class ShardTime:
    """One shard's wall time and the sum of its test times, from one run."""

    index: int
    wall_seconds: float
    test_seconds: float


@dataclass(frozen=True)
class TimingRecord:
    """The durations one lane recorded in one successful run on main."""

    lane: str
    run_id: str
    run_attempt: str
    head: str
    durations: Mapping[str, float]
    shards: tuple[ShardTime, ...]


def validate_record(value: object, lane: str | None = None) -> TimingRecord:
    """Validate a timing record, on save and again on restore.

    Parameters
    ----------
    value : object
        The decoded record.
    lane : str | None
        The lane the record must belong to, or ``None`` for any lane.

    Returns
    -------
    TimingRecord
        The record.

    Raises
    ------
    ValueError
        When a field is missing, extra or malformed, the lane differs, or the
        shards are not exactly ``0`` to ``count - 1``.
    """
    names = frozenset(
        {"schema_version", "lane", "run_id", "run_attempt", "head", "durations", "shards"}
    )
    record = _fields(value, names, "test timing record")
    if record["schema_version"] != RECORD_SCHEMA:
        raise ValueError("invalid test timing record schema")
    recorded_lane = _text(record["lane"], LANE, "test lane")
    if lane is not None and recorded_lane != lane:
        raise ValueError("test timing record is for another lane")
    shards = record["shards"]
    if not isinstance(shards, list) or not shards:
        raise ValueError("invalid test timing shards")
    times: list[ShardTime] = []
    for position, item in enumerate(shards):
        shard = _fields(
            item, frozenset({"index", "wall_seconds", "test_seconds"}), "test timing shard"
        )
        if shard["index"] != position or isinstance(shard["index"], bool):
            raise ValueError("test timing shards must be 0 to count - 1 in order")
        times.append(
            ShardTime(
                position,
                validate_seconds(shard["wall_seconds"]),
                validate_seconds(shard["test_seconds"]),
            )
        )
    return TimingRecord(
        lane=recorded_lane,
        run_id=_text(record["run_id"], RUN, "run id"),
        run_attempt=_text(record["run_attempt"], RUN, "run attempt"),
        head=_text(record["head"], COMMIT, "head commit"),
        durations=validate_timings(record["durations"]),
        shards=tuple(times),
    )


def plan_modules(
    modules: Sequence[str], count: int, durations: Mapping[str, float] | None
) -> tuple[str, dict[str, int]]:
    """Give every module to one shard, longest first onto the least loaded shard.

    Parameters
    ----------
    modules : Sequence[str]
        Every discovered test module, each once.
    count : int
        The number of shards.
    durations : Mapping[str, float] | None
        The recorded durations, or ``None`` without a record.

    Returns
    -------
    tuple[str, dict[str, int]]
        The strategy and each module's shard. Recorded modules that no longer
        exist are dropped; a module with no record counts at the median of the
        rest. With no recorded module left, the modules are dealt round-robin in
        path order.

    Raises
    ------
    ValueError
        When the count is not positive, a module repeats or is not a test
        module, or some shard would get no module.
    """
    if type(count) is not int or count < 1:
        raise ValueError("invalid test shard count")
    if len(set(modules)) != len(modules) or len(modules) < count:
        raise ValueError("every shard needs a distinct module")
    present = sorted(_text(name, MODULE, "test module") for name in modules)
    known = {name: seconds for name, seconds in (durations or {}).items() if name in present}
    if not known:
        return EVEN_STRATEGY, {name: index % count for index, name in enumerate(present)}
    # Whole microseconds keep the assignment independent of float summation order.
    units = {name: max(1, round(seconds * 1_000_000)) for name, seconds in known.items()}
    median = statistics.median_low(units.values())
    loads = [0] * count
    owners: dict[str, int] = {}
    for name in sorted(present, key=lambda module: (-units.get(module, median), module)):
        index = min(range(count), key=lambda candidate: (loads[candidate], candidate))
        owners[name] = index
        loads[index] += units.get(name, median)
    return LPT_STRATEGY, owners


@dataclass(frozen=True)
class ShardPlan:
    """One lane's plan: every module's shard, and the record it was made from."""

    lane: str
    count: int
    strategy: str
    record: Mapping[str, str] | None
    modules: Mapping[str, int]


def validate_plan(value: object, lane: str | None = None, count: int | None = None) -> ShardPlan:
    """Validate a shard plan, as the plan job writes it and every shard reads it.

    Parameters
    ----------
    value : object
        The decoded plan.
    lane : str | None
        The lane the plan must belong to, or ``None`` for any lane.
    count : int | None
        The shard count the plan must have, or ``None`` for any count.

    Returns
    -------
    ShardPlan
        The plan.

    Raises
    ------
    ValueError
        When a field is missing, extra or malformed, the lane or count differs,
        a module is not a test module, or a shard has no module.
    """
    names = frozenset({"schema_version", "lane", "count", "strategy", "record", "modules"})
    plan = _fields(value, names, "test shard plan")
    if plan["schema_version"] != PLAN_SCHEMA:
        raise ValueError("invalid test shard plan schema")
    planned_lane = _text(plan["lane"], LANE, "test lane")
    planned = plan["count"]
    if type(planned) is not int or planned < 1 or (count is not None and planned != count):
        raise ValueError("invalid test shard plan count")
    if (lane is not None and planned_lane != lane) or plan["strategy"] not in (
        LPT_STRATEGY,
        EVEN_STRATEGY,
    ):
        raise ValueError("test shard plan is for another lane or strategy")
    source = plan["record"]
    if source is not None:
        source = _fields(
            source, frozenset({"lane", "run_id", "sha256", "cache_key"}), "test shard plan record"
        )
        _text(source["lane"], LANE, "test lane")
        _text(source["run_id"], RUN, "run id")
        _text(source["sha256"], re.compile(r"[0-9a-f]{64}"), "record digest")
        _text(source["cache_key"], CACHE_KEY, "cache key")
    if (source is None) != (plan["strategy"] == EVEN_STRATEGY):
        raise ValueError("test shard plan strategy does not match its record")
    modules = plan["modules"]
    if not isinstance(modules, dict) or not 0 < len(modules) <= MAX_MODULES:
        raise ValueError("invalid test shard plan modules")
    for name, index in modules.items():
        _text(name, MODULE, "test module")
        if type(index) is not int or not 0 <= index < planned:
            raise ValueError("invalid test shard plan module shard")
    if set(modules.values()) != set(range(planned)):
        raise ValueError("every test shard needs a module")
    return ShardPlan(planned_lane, planned, plan["strategy"], source, dict(modules))


def plan_digest(path: Path) -> str:
    """Return the SHA-256 of a plan file's bytes, as shards and the union bind it.

    Parameters
    ----------
    path : Path
        The plan file.

    Returns
    -------
    str
        The hexadecimal digest.
    """
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lane_plan_path(root: Path, lane: str) -> Path:
    """Return where a lane's shard plan is placed for its shards and its union.

    Parameters
    ----------
    root : Path
        The checked-out repository.
    lane : str
        The interpreter version, as ``platform.python_version()`` gives it.

    Returns
    -------
    Path
        ``.rigor-test-shard-plan/<lane>.json`` under ``root``.
    """
    return root / PLAN_DIRECTORY / f"{_text(lane, LANE, 'test lane')}.json"


def load_plan(root: Path, lane: str, count: int) -> tuple[ShardPlan, str]:
    """Read and validate a lane's placed plan, with the digest of its bytes.

    Parameters
    ----------
    root : Path
        The checked-out repository.
    lane : str
        The interpreter version.
    count : int
        The shard count the plan must have.

    Returns
    -------
    tuple[ShardPlan, str]
        The plan and its SHA-256.

    Raises
    ------
    ValueError
        When the plan is missing, malformed, or for another lane or count.
    """
    path = lane_plan_path(root, lane)
    return validate_plan(read_document(path), lane=lane, count=count), plan_digest(path)


def module_of(node: str) -> str:
    """Return the module path of a collected pytest node id.

    Parameters
    ----------
    node : str
        A node id such as ``tests/test_x.py::test_y[1]``.

    Returns
    -------
    str
        The module path before the first ``::``.
    """
    return node.split("::", 1)[0]


def plan_selection(plan: ShardPlan, collected: Sequence[str], index: int) -> list[str]:
    """Return the collected items a shard runs, refusing a module the plan does not name.

    Parameters
    ----------
    plan : ShardPlan
        The lane's plan.
    collected : Sequence[str]
        Every collected node id, in collection order.
    index : int
        The shard.

    Returns
    -------
    list[str]
        The items whose module the plan gives to the shard, in collection order.

    Raises
    ------
    ValueError
        When a collected module is not in the plan.
    """
    unplanned = sorted({module_of(node) for node in collected} - set(plan.modules))
    if unplanned:
        raise ValueError(f"collected test modules are not in the shard plan: {unplanned}")
    return [node for node in collected if plan.modules[module_of(node)] == index]


def projected_loads(plan: ShardPlan, durations: Mapping[str, float]) -> list[float]:
    """Return each shard's projected seconds, at the median for unrecorded modules.

    Parameters
    ----------
    plan : ShardPlan
        The plan.
    durations : Mapping[str, float]
        The recorded durations; must be non-empty.

    Returns
    -------
    list[float]
        Seconds per shard.
    """
    known = {name: durations[name] for name in plan.modules if name in durations}
    median = statistics.median_low(known.values()) if known else 0.0
    loads = [0.0] * plan.count
    for name, index in plan.modules.items():
        loads[index] += known.get(name, median)
    return loads


def growth_advice(
    plan: ShardPlan, durations: Mapping[str, float], target_seconds: float
) -> list[str]:
    """Return the warnings for a plan whose slowest shard passes the target.

    Parameters
    ----------
    plan : ShardPlan
        The plan.
    durations : Mapping[str, float]
        The recorded durations the plan was made from.
    target_seconds : float
        The longest a shard should take.

    Returns
    -------
    list[str]
        Nothing when every shard fits. Otherwise one warning with the slowest
        shard's projection and the smallest shard count whose ideal balance
        fits, and one per module that alone passes the target.
    """
    loads = projected_loads(plan, durations)
    if max(loads) <= target_seconds:
        return []
    fits = max(plan.count + 1, -(-int(sum(loads)) // int(target_seconds)))
    advice = [
        f"lane {plan.lane}: the slowest of {plan.count} shards is projected at "
        f"{max(loads) / 60:.1f} min, over the {target_seconds / 60:.0f} min target; "
        f"about {fits} shards would fit"
    ]
    advice += [
        f"lane {plan.lane}: {name} alone takes {seconds / 60:.1f} min"
        for name, seconds in sorted(durations.items())
        if name in plan.modules and seconds > target_seconds
    ]
    return advice


__all__ = [
    "EVEN_STRATEGY",
    "LPT_STRATEGY",
    "PLAN_DIRECTORY",
    "PLAN_SCHEMA",
    "RECORD_SCHEMA",
    "ShardPlan",
    "ShardTime",
    "TimingRecord",
    "growth_advice",
    "lane_plan_path",
    "load_plan",
    "module_of",
    "plan_digest",
    "plan_modules",
    "plan_selection",
    "projected_loads",
    "read_document",
    "validate_plan",
    "validate_record",
    "validate_seconds",
    "validate_timings",
]

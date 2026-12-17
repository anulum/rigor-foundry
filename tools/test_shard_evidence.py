# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Complete test shard evidence
"""Validate real terminal pytest observations and their retained raw artifacts."""

from __future__ import annotations

import hashlib
import json
import platform
from pathlib import Path
from typing import Any
from xml.parsers import expat

import coverage

from tools.ordinary_coverage import require_ordinary_coverage
from tools.test_shard_schedule import ShardPlan, plan_selection, validate_seconds

# A single explicit partition, such as a native file run, reads no plan.
UNPLANNED = "unplanned"

MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
IDENTITY_FIELDS = {
    "repository",
    "run_id",
    "run_attempt",
    "head",
    "python",
    "source",
    "config",
}
OBSERVATION_FIELDS = {
    "schema_version",
    "plan",
    "index",
    "count",
    "collected",
    "selected",
    "phases",
    "subtests",
    "exitstatus",
}
ARTIFACT_NAMES = ("observations.json", "junit.xml", ".coverage")


def require(condition: bool) -> None:
    """Refuse incomplete evidence with a source-free message.

    Parameters
    ----------
    condition : bool
        Actual contract predicate.

    Raises
    ------
    ValueError
        The complete evidence contract is not satisfied.
    """
    if not condition:
        raise ValueError("incomplete test shard evidence")


def artifact_bytes(path: Path) -> bytes:
    """Read one bounded regular artifact without accepting symbolic links.

    Parameters
    ----------
    path : Path
        Retained actual file.

    Returns
    -------
    bytes
        Complete file content.
    """
    require(not path.is_symlink() and path.is_file())
    require(path.stat().st_size <= MAX_ARTIFACT_BYTES)
    return path.read_bytes()


def digest(path: Path) -> str:
    """Hash the entire bounded artifact.

    Parameters
    ----------
    path : Path
        Regular artifact to bind.

    Returns
    -------
    str
        SHA-256 of complete bytes.
    """
    return hashlib.sha256(artifact_bytes(path)).hexdigest()


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject ambiguous JSON objects in receipts and observations."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def read_record(path: Path) -> dict[str, Any]:
    """Read an unambiguous bounded JSON object.

    Parameters
    ----------
    path : Path
        Receipt or provisional observations.

    Returns
    -------
    dict[str, Any]
        Actual object whose fields still require contract validation.
    """
    record: Any = json.loads(artifact_bytes(path), object_pairs_hook=_unique_fields)
    require(isinstance(record, dict))
    return dict(record)


def source_identity(root: Path, environment: dict[str, str]) -> dict[str, str]:
    """Bind full interpreter, run attempt, configuration and actual source bytes.

    Parameters
    ----------
    root : Path
        Actual checked-out repository.
    environment : dict[str, str]
        Explicit GitHub run identity, also supplied by real local qualification.

    Returns
    -------
    dict[str, str]
        Same-attempt identity with deterministic path/content source digest.
    """
    files = [root / "pyproject.toml"]
    files.extend(root.glob("conftest.py"))
    for directory in ("src", "tools", "tests"):
        files.extend((root / directory).rglob("*.py"))
    files.extend((root / ".github/workflows").glob("*.yml"))
    files.extend((root / "requirements").glob("*.txt"))
    source = hashlib.sha256()
    for path in sorted(files):
        source.update(path.relative_to(root).as_posix().encode() + b"\0")
        source.update(bytes.fromhex(digest(path)))
    for name in (
        "pytest_test_shards",
        "test_shard_evidence",
        "run_test_shard",
        "combine_test_shards",
        "test_shard_schedule",
    ):
        source.update(name.encode() + b"\0")
        source.update(bytes.fromhex(digest(Path(__file__).with_name(name + ".py"))))
    result = {
        "repository": environment.get("GITHUB_REPOSITORY", ""),
        "run_id": environment.get("GITHUB_RUN_ID", ""),
        "run_attempt": environment.get("GITHUB_RUN_ATTEMPT", ""),
        "head": environment.get("GITHUB_SHA", ""),
        "python": platform.python_version(),
        "source": source.hexdigest(),
        "config": digest(root / "pyproject.toml"),
    }
    require(all(result.values()))
    return result


def validate_observations(
    record: dict[str, Any], index: int, count: int, plan: ShardPlan | None, plan_sha256: str
) -> list[str]:
    """Require exact ordered collection, the planned selection and successful phases.

    Parameters
    ----------
    record : dict[str, Any]
        Real provisional pytest observations.
    index : int
        Required zero-based partition index.
    count : int
        Required number of partitions.
    plan : ShardPlan | None
        The lane's plan, which every partition of the run read, or ``None`` for
        one explicit partition that selects everything it collected.
    plan_sha256 : str
        The digest of the plan's bytes, which the observations must name, or
        ``UNPLANNED`` without a plan.

    Returns
    -------
    list[str]
        Complete ordered collection, identical across all partitions.
    """
    require(set(record) == OBSERVATION_FIELDS)
    require(type(record["schema_version"]) is int and record["schema_version"] == 4)
    require(record["plan"] == plan_sha256)
    require(plan.count == count if plan is not None else count == 1 and plan_sha256 == UNPLANNED)
    require(type(record["index"]) is int and record["index"] == index)
    require(type(record["count"]) is int and record["count"] == count)
    require(type(record["exitstatus"]) is int and record["exitstatus"] == 0)
    collected = record["collected"]
    require(isinstance(collected, list) and bool(collected))
    require(all(isinstance(item, str) and bool(item) for item in collected))
    require(len(set(collected)) == len(collected))
    try:
        selected = list(collected) if plan is None else plan_selection(plan, collected, index)
    except ValueError:
        selected = []
    require(bool(selected) and record["selected"] == selected)
    phases = record["phases"]
    require(isinstance(phases, dict) and set(phases) == set(selected))
    for item in selected:
        actual = phases[item]
        require(isinstance(actual, list))
        normal = [["setup", "passed"], ["call", "passed"], ["teardown", "passed"]]
        skipped_call = [["setup", "passed"], ["call", "skipped"], ["teardown", "passed"]]
        skipped_setup = [["setup", "skipped"], ["teardown", "passed"]]
        require(actual in (normal, skipped_call, skipped_setup))
    subtests = record["subtests"]
    require(isinstance(subtests, dict) and set(subtests).issubset(selected))
    for node, events in subtests.items():
        require(phases[node] in (normal, skipped_call))
        require(isinstance(events, list) and bool(events))
        require(all(event in (["call", "passed"], ["call", "skipped"]) for event in events))
    return list(collected)


def validate_junit(raw: bytes, selected_count: int, subtest_count: int = 0) -> None:
    """Count actual JUnit events without accepting document types or failures.

    Parameters
    ----------
    raw : bytes
        Complete bounded actual JUnit XML artifact.
    selected_count : int
        Expected number of completed selected cases.
    subtest_count : int
        Actual separately observed subtest calls. Pytest includes these in the
        suite total while retaining one XML testcase element for each parent.

    Raises
    ------
    ValueError
        The document does not describe one complete successful pytest suite.
    expat.ExpatError
        The artifact is not well-formed XML.
    """
    parser = expat.ParserCreate()
    depth = 0
    cases = 0
    suites: list[dict[str, str]] = []

    def _start(tag: str, attributes: dict[str, str]) -> None:
        """Count structural suite/case events and reject actual error elements."""
        nonlocal depth, cases
        if depth == 0:
            require(tag == "testsuites")
        elif depth == 1:
            require(tag == "testsuite" and not suites)
            suites.append(attributes)
        require(tag not in {"failure", "error"})
        cases += int(tag == "testcase")
        depth += 1

    def _end(_tag: str) -> None:
        """Track actual nesting; Expat itself enforces matching element names."""
        nonlocal depth
        depth -= 1

    def _doctype(_name: str, _system: str | None, _public: str | None, _internal: bool) -> None:
        """Refuse document types before any declared entity is processed."""
        raise ValueError("JUnit document types are not accepted")

    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    parser.StartDoctypeDeclHandler = _doctype
    parser.Parse(raw, True)
    require(len(suites) == 1)
    suite = suites[0]
    require(int(suite["tests"]) == selected_count + subtest_count and cases == selected_count)
    require(int(suite["errors"]) == 0 and int(suite["failures"]) == 0)


def validate_artifacts(directory: Path, selected_count: int) -> dict[str, str]:
    """Parse actual JUnit and usable branch data before binding their hashes.

    Parameters
    ----------
    directory : Path
        Isolated single-partition artifact directory.
    selected_count : int
        Number of actual completed cases.

    Returns
    -------
    dict[str, str]
        Exact three artifact hashes, including the complete raw database.
    """
    hashes = {name: digest(directory / name) for name in ARTIFACT_NAMES}
    observed = read_record(directory / "observations.json")
    subtests = observed.get("subtests")
    if not isinstance(subtests, dict):
        raise ValueError("incomplete test shard subtest evidence")
    require(all(isinstance(events, list) for events in subtests.values()))
    validate_junit(
        artifact_bytes(directory / "junit.xml"),
        selected_count,
        sum(len(events) for events in subtests.values()),
    )
    data = coverage.CoverageData(basename=str(directory / ".coverage"))
    try:
        data.read()
        require(data.has_arcs())
        require(
            any(
                data.arcs(name)
                for name in data.measured_files()
                if "/rigor_foundry/" in name.replace("\\", "/")
            )
        )
    finally:
        data.close(force=True)
    return hashes


def validate_receipt(
    directory: Path,
    identity: dict[str, str],
    index: int,
    count: int,
    command: list[str],
    plan: ShardPlan,
    plan_sha256: str,
) -> list[str]:
    """Validate a completed same-attempt receipt against every actual artifact.

    Parameters
    ----------
    directory : Path
        Exact indexed artifact directory.
    identity : dict[str, str]
        Current expected source/run/interpreter identity.
    index : int
        Expected unique index.
    count : int
        Expected complete partition count.
    command : list[str]
        Exact invocation shared by this partition and its consumer.
    plan : ShardPlan
        The lane's plan, which the union read.
    plan_sha256 : str
        The digest of that plan's bytes, which the observations must name.

    Returns
    -------
    list[str]
        Validated complete ordered collection.
    """
    require(set(identity) == IDENTITY_FIELDS and all(identity.values()))
    receipt = read_record(directory / "receipt.json")
    require(set(receipt) == {"schema_version", "identity", "command", "artifacts", "wall_seconds"})
    require(type(receipt["schema_version"]) is int and receipt["schema_version"] == 3)
    require(receipt["identity"] == identity and receipt["command"] == command)
    validate_seconds(receipt["wall_seconds"])
    observed = read_record(directory / "observations.json")
    collected = validate_observations(observed, index, count, plan, plan_sha256)
    require_ordinary_coverage(directory / ".coverage")
    require(receipt["artifacts"] == validate_artifacts(directory, len(observed["selected"])))
    return collected

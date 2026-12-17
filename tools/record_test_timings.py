# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the timing record of one lane, from one successful main run
"""Record one lane's module durations from the retained evidence of every shard.

After a successful run on ``main``, each shard's retained ``junit.xml`` gives
every test case's time and class, its ``observations.json`` the node ids it ran,
and its ``receipt.json`` its wall time. Each case is given to the one selected
module whose dotted path its class name starts with, so no module name is
guessed from a file attribute. The record names every module that ran, and no
other, with each shard's wall time beside the sum of its test times; the gap is
the import and collection time that test times miss, and it is reported.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path
from xml.parsers import expat

from tools.test_shard_evidence import artifact_bytes, read_record, require
from tools.test_shard_schedule import (
    RECORD_SCHEMA,
    module_of,
    read_document,
    validate_record,
    validate_seconds,
)

# Test times are measured to the millisecond; a module or shard that took less
# still took some time, and a record never holds zero.
FLOOR_SECONDS = 0.001


def junit_cases(raw: bytes) -> list[tuple[str, float]]:
    """Return every test case's class name and seconds from a JUnit document.

    Parameters
    ----------
    raw : bytes
        The ``junit.xml`` bytes.

    Returns
    -------
    list[tuple[str, float]]
        Class name and time of each ``testcase`` element, in order.

    Raises
    ------
    ValueError
        When the document declares a document type, or a case has no class
        name or a time that is not a finite number of seconds at least zero.
    expat.ExpatError
        When the document is not well-formed XML.
    """
    parser = expat.ParserCreate()
    cases: list[tuple[str, float]] = []

    def _start(tag: str, attributes: dict[str, str]) -> None:
        """Keep each test case's class and time."""
        if tag != "testcase":
            return
        classname = attributes.get("classname", "")
        seconds = float(attributes.get("time", "nan"))
        if not classname or not math.isfinite(seconds) or seconds < 0:
            raise ValueError("invalid JUnit test case")
        cases.append((classname, seconds))

    def _doctype(_name: str, _system: str | None, _public: str | None, _internal: bool) -> None:
        """Refuse document types before any declared entity is processed."""
        raise ValueError("JUnit document type refused")

    parser.StartElementHandler = _start
    parser.StartDoctypeDeclHandler = _doctype
    parser.Parse(raw, True)
    return cases


def owner(classname: str, modules: set[str]) -> str:
    """Return the one module whose dotted path a JUnit class name starts with.

    Parameters
    ----------
    classname : str
        A class name such as ``tests.test_x`` or ``tests.test_x.TestY``.
    modules : set[str]
        The module paths the shard ran.

    Returns
    -------
    str
        The module.

    Raises
    ------
    ValueError
        When no module, or more than one, owns the class name.
    """
    found = [
        name
        for name in modules
        if classname == name[:-3].replace("/", ".")
        or classname.startswith(name[:-3].replace("/", ".") + ".")
    ]
    if len(found) != 1:
        raise ValueError(f"JUnit class {classname} is not owned by exactly one module that ran")
    return found[0]


def record_lane(
    directory: Path, lane: str, count: int, environment: dict[str, str]
) -> dict[str, object]:
    """Return one lane's timing record from every shard's retained evidence.

    Parameters
    ----------
    directory : Path
        Holds ``shard-0`` to ``shard-<count - 1>``, each with ``junit.xml``,
        ``observations.json`` and ``receipt.json``.
    lane : str
        The interpreter version the shards ran.
    count : int
        The shard count.
    environment : dict[str, str]
        Provides ``GITHUB_RUN_ID``, ``GITHUB_RUN_ATTEMPT`` and ``GITHUB_SHA``.

    Returns
    -------
    dict[str, object]
        The record, as validated on save and on restore.

    Raises
    ------
    ValueError
        When a shard is missing, a case is owned by no module that ran or by
        two, or a module that ran has no case.
    """
    require({path.name for path in directory.iterdir()} == {f"shard-{i}" for i in range(count)})
    durations: dict[str, float] = {}
    shards: list[dict[str, object]] = []
    for index in range(count):
        shard = directory / f"shard-{index}"
        selected = read_record(shard / "observations.json")["selected"]
        require(isinstance(selected, list) and all(isinstance(node, str) for node in selected))
        modules = {module_of(node) for node in selected}
        sums = dict.fromkeys(modules, 0.0)
        for classname, seconds in junit_cases(artifact_bytes(shard / "junit.xml")):
            sums[owner(classname, modules)] += seconds
        require(not set(durations) & modules)
        durations.update(
            {name: round(max(total, FLOOR_SECONDS), 3) for name, total in sums.items()}
        )
        shards.append(
            {
                "index": index,
                "wall_seconds": validate_seconds(
                    read_record(shard / "receipt.json")["wall_seconds"]
                ),
                "test_seconds": round(max(sum(sums.values()), FLOOR_SECONDS), 3),
            }
        )
    document: dict[str, object] = {
        "schema_version": RECORD_SCHEMA,
        "lane": lane,
        "run_id": environment.get("GITHUB_RUN_ID", ""),
        "run_attempt": environment.get("GITHUB_RUN_ATTEMPT", ""),
        "head": environment.get("GITHUB_SHA", ""),
        "durations": dict(sorted(durations.items())),
        "shards": shards,
    }
    validate_record(document, lane=lane)
    return document


def main(argv: list[str] | None = None) -> int:
    """Write one lane's record, then read it back as a restore would, and report the gaps.

    Parameters
    ----------
    argv : list[str] | None
        The arguments, or ``None`` for the process's own.

    Returns
    -------
    int
        Zero after the record is written and validated; two on a refusal.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--lane", required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        document = record_lane(args.directory, args.lane, args.count, dict(os.environ))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
        record = validate_record(read_document(args.output), lane=args.lane)
    except (ValueError, expat.ExpatError) as error:
        print(f"::error::lane {args.lane}: {error}", file=sys.stderr)
        return 2
    for shard in record.shards:
        print(
            f"::notice::lane {record.lane} shard {shard.index}: wall {shard.wall_seconds:.1f} s, "
            f"tests {shard.test_seconds:.1f} s, "
            f"import and collection {shard.wall_seconds - shard.test_seconds:.1f} s"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

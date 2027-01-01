# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the timing record of one lane, from one successful main run
"""Record a lane's durations from the evidence that real shard processes retained."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from xml.parsers import expat

import pytest
from hang_guard import HANG_GUARD_SECONDS
from test_run_test_shard import execute_shard, shard_environment, shard_repository

from tools.record_test_timings import junit_cases, owner, record_lane
from tools.test_shard_schedule import read_document, validate_record

LANE = platform.python_version()
# A test class made at import time, as Hypothesis's stateful machines are: its
# JUnit class name still starts with the module that holds it.
GENERATED = """import unittest

TestGenerated = type(
    "TestGenerated", (unittest.TestCase,), {"test_generated": lambda self: None}
)
"""


@pytest.fixture(scope="module")
def shards(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Run all four real shards of the fixture and keep each one's retained evidence.

    Parameters
    ----------
    tmp_path_factory : pytest.TempPathFactory
        Module-scoped repository allocator.

    Returns
    -------
    Path
        The repository, with ``test-shards/shard-0`` to ``shard-3``.
    """
    root = shard_repository(tmp_path_factory.mktemp("timed-shards"))
    module = root / "tests/test_shard_one.py"
    module.write_text(module.read_text() + GENERATED)
    directory = root / "test-shards"
    directory.mkdir()
    for index in range(4):
        result = execute_shard(root, index)
        assert result.returncode == 0, result.stdout + result.stderr
        (root / f".rigor-test-shard/shard-{index}").rename(directory / f"shard-{index}")
    return root


def test_a_record_names_every_module_that_ran_and_each_shards_wall_time(shards: Path) -> None:
    """Record every module that ran, a generated test class included, and each wall time."""
    environment = shard_environment(shards)
    document = record_lane(shards / "test-shards", LANE, 4, environment)
    record = validate_record(document, lane=LANE)
    assert set(record.durations) == {
        "tests/test_dispatch.py",
        "tests/test_shard_one.py",
        "tests/test_shard_three.py",
        "tests/test_shard_two.py",
    }
    assert (record.run_id, record.run_attempt, record.head) == ("12345", "2", "a" * 40)
    assert [shard.index for shard in record.shards] == [0, 1, 2, 3]
    receipts = [
        json.loads((shards / f"test-shards/shard-{index}/receipt.json").read_text())
        for index in range(4)
    ]
    assert [shard.wall_seconds for shard in record.shards] == [
        receipt["wall_seconds"] for receipt in receipts
    ]
    assert all(shard.test_seconds <= shard.wall_seconds for shard in record.shards)


def test_the_command_writes_the_record_and_reports_each_gap(shards: Path, tmp_path: Path) -> None:
    """Write the record from the real command, read it back as a restore would, and see each gap.

    Parameters
    ----------
    shards : Path
        The retained evidence of four real shards.
    tmp_path : Path
        Holds the written record.
    """
    output = tmp_path / "records" / f"{LANE}.json"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.record_test_timings",
            "--directory",
            str(shards / "test-shards"),
            "--lane",
            LANE,
            "--count",
            "4",
            "--output",
            str(output),
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        env=shard_environment(shards),
    )
    assert completed.returncode == 0, completed.stderr
    assert validate_record(read_document(output), lane=LANE).run_id == "12345"
    notices = completed.stdout.splitlines()
    assert len(notices) == 4
    assert all(line.startswith(f"::notice::lane {LANE} shard ") for line in notices)
    assert all("import and collection" in line for line in notices)


def test_the_command_refuses_incomplete_evidence_visibly(shards: Path, tmp_path: Path) -> None:
    """Exit 2 from the real command with an error annotation, and write nothing.

    Parameters
    ----------
    shards : Path
        The retained evidence of four real shards.
    tmp_path : Path
        Holds a copy with one shard missing.
    """
    directory = shutil.copytree(shards / "test-shards", tmp_path / "test-shards")
    shutil.rmtree(directory / "shard-3")
    output = tmp_path / "record.json"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.record_test_timings",
            "--directory",
            str(directory),
            "--lane",
            LANE,
            "--count",
            "4",
            "--output",
            str(output),
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        env=shard_environment(shards),
    )
    assert completed.returncode == 2
    assert completed.stderr.startswith(f"::error::lane {LANE}: ")
    assert not output.exists()


@pytest.mark.parametrize("case", ["foreign-case", "repeated-module", "no-run-identity"])
def test_a_record_refuses_cases_and_modules_that_do_not_add_up(
    shards: Path, tmp_path: Path, case: str
) -> None:
    """Refuse a case no module that ran owns, a module run twice, and a missing run identity."""
    directory = shutil.copytree(shards / "test-shards", tmp_path / "test-shards")
    environment = shard_environment(shards)
    if case == "foreign-case":
        junit = directory / "shard-0/junit.xml"
        junit.write_text(
            junit.read_text().replace(
                "</testsuite>",
                '<testcase classname="tests.test_other" name="x" time="1"/></testsuite>',
            )
        )
    elif case == "repeated-module":
        shutil.rmtree(directory / "shard-1")
        shutil.copytree(directory / "shard-0", directory / "shard-1")
    else:
        environment = {}
    with pytest.raises(ValueError):
        record_lane(directory, LANE, 4, environment)


def test_junit_cases_read_class_and_time_and_refuse_the_rest() -> None:
    """Read each case's class and time; refuse document types, nameless or bad-time cases."""
    raw = (
        b'<testsuites><testsuite><testcase classname="tests.test_a" name="t" time="0.5"/>'
        b'<testcase classname="tests.test_a.TestX" name="u" time="0"/></testsuite></testsuites>'
    )
    assert junit_cases(raw) == [("tests.test_a", 0.5), ("tests.test_a.TestX", 0.0)]
    for bad in (
        b'<!DOCTYPE x [<!ENTITY e "x">]><testsuites/>',
        b'<testsuites><testcase name="t" time="1"/></testsuites>',
        b'<testsuites><testcase classname="c" name="t"/></testsuites>',
        b'<testsuites><testcase classname="c" name="t" time="-1"/></testsuites>',
        b'<testsuites><testcase classname="c" name="t" time="inf"/></testsuites>',
    ):
        with pytest.raises(ValueError):
            junit_cases(bad)
    with pytest.raises(expat.ExpatError):
        junit_cases(b"<testsuites>")


def test_a_class_belongs_to_exactly_one_module_that_ran() -> None:
    """Give a class to the module its dotted path starts with, and refuse none or two."""
    modules = {"tests/test_a.py", "tests/test_ab.py"}
    assert owner("tests.test_a", modules) == "tests/test_a.py"
    assert owner("tests.test_a.TestX", modules) == "tests/test_a.py"
    assert owner("tests.test_ab.TestY", modules) == "tests/test_ab.py"
    with pytest.raises(ValueError, match="exactly one module"):
        owner("tests.test_b", modules)
    nested = {"tests/test_a.py", "tests/test_a/test_b.py"}
    with pytest.raises(ValueError, match="exactly one module"):
        owner("tests.test_a.test_b.TestZ", nested)

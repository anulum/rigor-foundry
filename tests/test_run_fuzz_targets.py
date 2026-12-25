# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the run that holds each fuzz target to its floor
"""Run small programs in place of the targets, whose Atheris is in the fuzzing lock alone."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from seed_records import SEEDS

from tools._repository import ROOT
from tools.run_fuzz_targets import FLOORS, covered_points, fuzz_errors, source_targets

ENDED = "#253108\tDONE   cov: 358 ft: 1055 corp: 132/157Kb lim: 65536 exec/s: 4149 rss: 84Mb"


def _program(folder: Path, name: str, text: str, status: int = 0) -> None:
    """Write a program that prints a text to the error stream, like libFuzzer, and ends."""
    source = (
        f"import sys\nprint({text!r}, file=sys.stderr)\nprint(sys.argv[1:])\nsys.exit({status})\n"
    )
    (folder / f"{name}.py").write_text(source, encoding="utf-8")


def test_the_last_line_of_a_run_names_the_covered_points() -> None:
    """A line in the middle of a run or a run that was stopped does not count."""
    pulse = "#65536\tpulse  cov: 10 ft: 10 corp: 3/3b lim: 652 exec/s: 21845 rss: 568Mb"
    assert covered_points(f"{pulse}\n{ENDED}\nDone 253108 runs in 61 second(s)\n") == 358
    assert covered_points(pulse) is None


def test_every_target_has_a_floor() -> None:
    """A new target gets a floor and a seed record together with its file."""
    assert set(source_targets(ROOT / "fuzz")) == set(FLOORS) == set(SEEDS)


def test_a_target_has_to_end_well_and_to_reach_its_floor(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """Each way to fail is named, and the output of the run is shown."""
    _program(tmp_path, "fuzz_good", ENDED)
    _program(tmp_path, "fuzz_shallow", ENDED)
    _program(tmp_path, "fuzz_crash", ENDED, 77)
    _program(tmp_path, "fuzz_silent", "nothing")
    _program(tmp_path, "fuzz_new", ENDED)
    floors = {"fuzz_good": 358, "fuzz_shallow": 359, "fuzz_crash": 1, "fuzz_silent": 1, "gone": 1}
    assert fuzz_errors(source_targets(tmp_path), floors, 1) == [
        "fuzz_new: needs a target and a floor",
        "gone: needs a target and a floor",
        "fuzz_crash: ended with status 77",
        "fuzz_shallow: covered 358 points, at least 359 expected",
        "fuzz_silent: ended with status 0",
    ]
    shown = capfd.readouterr().out
    assert shown.count("::group::") == shown.count("::endgroup::") == 4
    assert shown.count(ENDED) == 3
    assert shown.count("['-max_total_time=1', '-timeout=25']") == 4


@pytest.mark.parametrize(("points", "status"), [(max(FLOORS.values()), 0), (1, 1)])
def test_the_command_ends_with_the_result(tmp_path: Path, points: int, status: int) -> None:
    """The workflow step fails when one target fails."""
    for name in FLOORS:
        _program(tmp_path, name, ENDED.replace("358", str(points)))
    ended = subprocess.run(
        (sys.executable, "-m", "tools.run_fuzz_targets", "--folder", tmp_path),
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert ended.returncode == status
    assert ended.stdout.count("-max_total_time=60") == len(FLOORS)
    assert ended.stderr.count("points, at least") == (0 if status == 0 else len(FLOORS))


def test_a_packaged_target_starts_from_its_seed_record(tmp_path: Path) -> None:
    """The command writes the archives, and half of a floor is enough for each program."""
    written = subprocess.run(
        (sys.executable, "fuzz/write_seed_corpora.py", tmp_path),
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert written.returncode == 0
    for name, record in SEEDS.items():
        with zipfile.ZipFile(tmp_path / f"{name}_seed_corpus.zip") as archive:
            assert [json.loads(archive.read(item)) for item in archive.namelist()] == [record()]
        points = FLOORS[name] // 2 - (name == "fuzz_candidate")
        program = tmp_path / name
        program.write_text(
            f"#!{sys.executable}\nimport pathlib, sys\n"
            "(seed,) = pathlib.Path(sys.argv[1]).iterdir()\n"
            f"print(seed.name, {ENDED.replace('358', str(points))!r}, sep='\\n')\n",
            encoding="utf-8",
        )
        program.chmod(0o755)
        (tmp_path / f"{name}.pkg").touch()
    ended = subprocess.run(
        (sys.executable, "-m", "tools.run_fuzz_targets", "--packaged", tmp_path, "--seconds", "1"),
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert ended.returncode == 1
    assert ended.stderr == "fuzz_candidate: covered 39 points, at least 40 expected\n"
    assert ended.stdout.count("record.json") == len(SEEDS)

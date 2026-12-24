# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the run that holds each fuzz target to its floor
"""Run small programs in place of the targets, whose Atheris is in the fuzzing lock alone."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.run_fuzz_targets import FLOORS, covered_points, fuzz_errors

ENDED = "#253108\tDONE   cov: 358 ft: 1055 corp: 132/157Kb lim: 65536 exec/s: 4149 rss: 84Mb"


def _program(folder: Path, name: str, text: str, status: int = 0) -> None:
    """Write a program that prints a text to the error stream, like libFuzzer, and ends."""
    source = f"import sys\nprint({text!r}, file=sys.stderr)\nsys.exit({status})\n"
    (folder / f"{name}.py").write_text(source, encoding="utf-8")


def test_the_last_line_of_a_run_names_the_covered_points() -> None:
    """A line in the middle of a run or a run that was stopped does not count."""
    pulse = "#65536\tpulse  cov: 10 ft: 10 corp: 3/3b lim: 652 exec/s: 21845 rss: 568Mb"
    assert covered_points(f"{pulse}\n{ENDED}\nDone 253108 runs in 61 second(s)\n") == 358
    assert covered_points(pulse) is None


def test_every_target_has_a_floor() -> None:
    """A new target gets a floor together with its file."""
    assert {path.stem for path in (ROOT / "fuzz").glob("fuzz_*.py")} == set(FLOORS)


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
    assert fuzz_errors(tmp_path, floors, 1) == [
        "fuzz_new: needs a target and a floor",
        "gone: needs a target and a floor",
        "fuzz_crash: ended with status 77",
        "fuzz_shallow: covered 358 points, at least 359 expected",
        "fuzz_silent: ended with status 0",
    ]
    shown = capfd.readouterr().out
    assert shown.count("::group::") == shown.count("::endgroup::") == 4
    assert shown.count(ENDED) == 3


@pytest.mark.parametrize(("points", "status"), [(max(FLOORS.values()), 0), (1, 1)])
def test_the_command_ends_with_the_result(tmp_path: Path, points: int, status: int) -> None:
    """The workflow step fails when one target fails."""
    for name in FLOORS:
        _program(tmp_path, name, ENDED.replace("358", str(points)))
    ended = subprocess.run(
        (sys.executable, "-m", "tools.run_fuzz_targets", "--folder", tmp_path, "--seconds", "1"),
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert ended.returncode == status
    assert ended.stderr.count("points, at least") == (0 if status == 0 else len(FLOORS))

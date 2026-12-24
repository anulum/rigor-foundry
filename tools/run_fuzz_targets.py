# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — run every fuzz target and hold it to the coverage it has to reach
"""Run the fuzz targets for a while and refuse one that does not reach its parser.

A target that never gets past the first check of its parser ends without a crash as well. So
each has a floor of covered points; libFuzzer prints how many it reached. A floor is about half
of what one minute reached when it was set, because every run takes another way.

Run ``python -m tools.run_fuzz_targets --seconds 60`` in the environment of
``requirements/fuzz.txt``. With ``--packaged FOLDER`` it runs the programs that the image of
``.clusterfuzzlite`` builds, each from its seed input, and asks for half of each floor: the
image has an older Python, which counts fewer points, and libFuzzer only changes bytes there.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from tools._repository import ROOT
from tools.command_limit import COMMAND_SECONDS

FLOORS: Final[Mapping[str, int]] = {
    "fuzz_audit_policy": 180,
    "fuzz_audit_report": 350,
    "fuzz_candidate": 80,
    "fuzz_review_record": 28,
}
INPUT_SECONDS: Final = 25
"""The longest that a target may take for one input."""
_COVERED: Final = re.compile(r"^#\d+\s+DONE\s+cov: (?P<points>\d+) ", re.MULTILINE)


def covered_points(log: str) -> int | None:
    """Return the covered points that libFuzzer reports at the end of a run.

    Parameters
    ----------
    log : str
        What the target printed.

    Returns
    -------
    int | None
        The points, or None for a run that did not end by itself.
    """
    found = _COVERED.search(log)
    return None if found is None else int(found["points"])


def source_targets(folder: Path) -> dict[str, tuple[str, ...]]:
    """Return the command of each target that is a Python file.

    Parameters
    ----------
    folder : Path
        The folder with the ``fuzz_*.py`` targets.

    Returns
    -------
    dict[str, tuple[str, ...]]
        The commands by the names of the targets.
    """
    return {path.stem: (sys.executable, str(path)) for path in sorted(folder.glob("fuzz_*.py"))}


def packaged_targets(folder: Path, seeds: Path) -> dict[str, tuple[str, ...]]:
    """Unpack the seed input of each packaged target and return the commands.

    Parameters
    ----------
    folder : Path
        The folder with the programs ``fuzz_*`` and their ``*_seed_corpus.zip``.
    seeds : Path
        An empty folder for the unpacked inputs.

    Returns
    -------
    dict[str, tuple[str, ...]]
        The commands by the names of the targets.
    """
    commands: dict[str, tuple[str, ...]] = {}
    for path in sorted(folder.glob("fuzz_*")):
        if path.suffix:
            continue
        with zipfile.ZipFile(folder / f"{path.name}_seed_corpus.zip") as archive:
            archive.extractall(seeds / path.name)
        commands[path.name] = (str(path), str(seeds / path.name))
    return commands


def fuzz_errors(
    targets: Mapping[str, Sequence[str]], floors: Mapping[str, int], seconds: int
) -> list[str]:
    """Run each target and name those that crash or stay below their floor.

    Parameters
    ----------
    targets : Mapping[str, Sequence[str]]
        The command of each target, by its name.
    floors : Mapping[str, int]
        The points that each target has to cover, by its name.
    seconds : int
        How long to fuzz each target.

    Returns
    -------
    list[str]
        One line for each target that fails; empty when all pass.
    """
    errors = [f"{name}: needs a target and a floor" for name in sorted(targets.keys() ^ floors)]
    for name, command in targets.items():
        if name not in floors:
            continue
        print(f"::group::{name}", flush=True)
        limits = (f"-max_total_time={seconds}", f"-timeout={INPUT_SECONDS}")
        with tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace") as output:
            ended = subprocess.run(
                (*command, *limits),
                stdout=output,
                stderr=subprocess.STDOUT,
                check=False,
                timeout=seconds + COMMAND_SECONDS,
            )
            output.seek(0)
            log = output.read()
        print(log, "::endgroup::", sep="\n", flush=True)
        points = covered_points(log)
        if ended.returncode or points is None:
            errors.append(f"{name}: ended with status {ended.returncode}")
        elif points < floors[name]:
            errors.append(f"{name}: covered {points} points, at least {floors[name]} expected")
    return errors


def main() -> int:
    """Run the fuzz targets of the repository; return 1 when one fails."""
    parser = argparse.ArgumentParser(description="Run every fuzz target for a while.")
    parser.add_argument("--seconds", type=int, default=60, help="time for each target")
    place = parser.add_mutually_exclusive_group()
    place.add_argument("--folder", type=Path, default=ROOT / "fuzz", help="where they are")
    place.add_argument("--packaged", type=Path, help="where the packaged ones are")
    options = parser.parse_args()
    if options.packaged is None:
        errors = fuzz_errors(source_targets(options.folder), FLOORS, options.seconds)
    else:
        floors = {name: points // 2 for name, points in FLOORS.items()}
        with tempfile.TemporaryDirectory(prefix="rigor-fuzz-seeds-") as seeds:
            targets = packaged_targets(options.packaged, Path(seeds))
            errors = fuzz_errors(targets, floors, options.seconds)
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())

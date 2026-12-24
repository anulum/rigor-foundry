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
``requirements/fuzz.txt``.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from collections.abc import Mapping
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


def fuzz_errors(folder: Path, floors: Mapping[str, int], seconds: int) -> list[str]:
    """Run each target of a folder and name those that crash or stay below their floor.

    Parameters
    ----------
    folder : Path
        The folder with the ``fuzz_*.py`` targets.
    floors : Mapping[str, int]
        The points that each target has to cover, by its name.
    seconds : int
        How long to fuzz each target.

    Returns
    -------
    list[str]
        One line for each target that fails; empty when all pass.
    """
    targets = {path.stem: path for path in sorted(folder.glob("fuzz_*.py"))}
    errors = [f"{name}: needs a target and a floor" for name in sorted(targets.keys() ^ floors)]
    for name, path in targets.items():
        if name not in floors:
            continue
        print(f"::group::{name}", flush=True)
        limits = (f"-max_total_time={seconds}", f"-timeout={INPUT_SECONDS}")
        with tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace") as output:
            ended = subprocess.run(
                (sys.executable, str(path), *limits),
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
    parser.add_argument("--folder", type=Path, default=ROOT / "fuzz", help="where they are")
    options = parser.parse_args()
    errors = fuzz_errors(options.folder, FLOORS, options.seconds)
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())

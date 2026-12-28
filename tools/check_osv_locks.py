# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — dependency locks against the OSV database
"""Refuse a locked package that OSV knows as malicious or vulnerable.

The audits of pip and npm ask for vulnerabilities. OSV also holds the reports of the OpenSSF
about malicious packages, whose identifiers begin with ``MAL-``. OSV-Scanner reads every
enrolled lock in one run.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from datetime import UTC, date, datetime
from os import devnull
from pathlib import Path
from typing import Any

from tools._repository import ROOT, run
from tools.check_dependency_audits import EXPORTED_LOCK, NODE_LOCK, PYTHON_LOCKS, SEMGREP_LOCK
from tools.check_dependency_waivers import WAIVER_PATH, waiver_errors

LOCKS = (*PYTHON_LOCKS, SEMGREP_LOCK, EXPORTED_LOCK, NODE_LOCK)
"""Every lock that the guard of the dependency audits enrols."""

_SCANNER = "osv-scanner"
_LOCAL_DATABASE = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"


def _command(root: Path, database: Path | None) -> list[str]:
    """Return the call of the scanner for every lock.

    A file ``osv-scanner.toml`` beside a lock could hide findings. An empty one replaces it.
    """
    program = [_SCANNER]
    offline: list[str] = []
    if database is not None:
        program = ["env", f"{_LOCAL_DATABASE}={database}", _SCANNER]
        offline = ["--offline"]
    command = [*program, "scan", "source", "--no-resolve", "--all-packages", *offline]
    command += ["--config", devnull, "--format", "json"]
    for lock in LOCKS:
        form = "requirements.txt:" if lock.endswith(".txt") else ""
        command += ["--lockfile", f"{form}{root / lock}"]
    return command


def _waived(root: Path, today: date) -> set[tuple[str, str, str, str]]:
    """Return lock, advisory, package and version of each waiver that holds today."""
    waivers = json.loads((root / WAIVER_PATH).read_text(encoding="utf-8"))["waivers"]
    return {
        (waiver["lock"], waiver["advisory"], waiver["package"], waiver["version"])
        for waiver in waivers
        if not waiver_errors([waiver], today)
    }


def _findings(report: Any, root: Path, waived: set[tuple[str, str, str, str]]) -> list[str]:
    """Return what the report of the scanner holds against the locks."""
    errors: list[str] = []
    read: set[str] = set()
    for result in report["results"]:
        lock = Path(result["source"]["path"]).relative_to(root).as_posix()
        for entry in result["packages"]:
            read.add(lock)
            name, version = entry["package"]["name"], entry["package"]["version"]
            for known in entry.get("vulnerabilities", ()):
                advisories = (known["id"], *known.get("aliases", ()))
                if not any((lock, one, name, version) in waived for one in advisories):
                    errors.append(f"{lock}: {name} {version} has {known['id']}")
    errors.extend(f"{lock}: the scanner read no package" for lock in LOCKS if lock not in read)
    return errors


def osv_lock_errors(
    root: Path = ROOT, *, database: Path | None = None, today: date | None = None
) -> list[str]:
    """Return each locked package that OSV has an entry against.

    Parameters
    ----------
    root : Path
        Repository with the locks and the register of waivers.
    database : Path | None, default=None
        Folder with a local copy of the database. Without it the scanner asks the service of
        OSV over the network.
    today : date | None, default=None
        UTC day on which a waiver has to hold; the current one when omitted.

    Returns
    -------
    list[str]
        One finding for each entry that no active waiver covers and for each lock without a
        package that the scanner read, or the reason why there is no answer.
    """
    root = root.resolve()
    try:
        waived = _waived(root, today or datetime.now(UTC).date())
    except (OSError, ValueError, KeyError, TypeError):
        return [f"{WAIVER_PATH.as_posix()}: the waivers cannot be read"]
    try:
        completed = run(*_command(root, database), cwd=root)
    except OSError:
        return [f"{_SCANNER} cannot be started"]
    # The scanner ends with 1 when it found something. Any other code is no answer.
    if completed.returncode not in (0, 1):
        return [f"{_SCANNER} ended with {completed.returncode} and gave no answer"]
    try:
        return _findings(json.loads(completed.stdout), root, waived)
    except (ValueError, KeyError, TypeError):
        return [f"{_SCANNER} gave an answer of another form"]


def main(argv: Sequence[str] | None = None) -> int:
    """Print each finding and return 1 when there is one."""
    parser = argparse.ArgumentParser(description="Compare the dependency locks with OSV.")
    parser.add_argument(
        "--database", type=Path, help="folder with a local copy of the database, for no network"
    )
    errors = osv_lock_errors(database=parser.parse_args(argv).database)
    print("\n".join(errors) or f"OSV has no entry against the packages of {len(LOCKS)} locks")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())

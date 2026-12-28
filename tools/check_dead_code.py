# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — recorded findings of the search for dead code
"""Hold every finding of Vulture to a recorded reason.

Vulture names code that no other code uses. It cannot see a call by a library, a field that
only a reader of the record needs, or a public name that waits for its user. A finding is
therefore no proof, and nothing is removed because of it. Each finding stands in
``tools/dead_code.toml`` under the reason why the code is there.

A finding without a reason fails, and so does a reason without its finding, so the record
never covers code that has gone. The settings of a project cannot hide a finding here,
because Vulture reads its settings from the record, which has none. It still obeys a
``noqa`` comment. The private files of a maintainer in ``tools/.internal``, which Git
ignores, are no part of the repository and are not read.
"""

from __future__ import annotations

import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

from tools._repository import ROOT, run

RECORD = "tools/dead_code.toml"
TREES = ("src", "tools", "tests", "fuzz", "benchmarks")
PRIVATE = "*/tools/.internal/*"
_FINDING = re.compile(r"(?P<path>.+?):\d+: (?P<text>.+) \(\d+% confidence(?:, \d+ lines?)?\)")

Finding = str
"""The path of a file and what Vulture says about it, without the line and the confidence."""


def read_record(text: str) -> dict[Finding, tuple[str, int]]:
    """Return the reason and the number of each recorded finding.

    Parameters
    ----------
    text : str
        The text of the record.

    Returns
    -------
    dict[Finding, tuple[str, int]]
        The reason of each finding and how often the file has it.

    Raises
    ------
    ValueError
        Unless the record holds only ``[[reason]]`` tables, each with a text and a sorted
        list of findings, and each finding has one reason.
    """
    document = tomllib.loads(text)
    reasons = document.get("reason")
    if set(document) != {"reason"} or not isinstance(reasons, list):
        raise ValueError(f"{RECORD} must hold [[reason]] tables and nothing else")
    recorded: dict[Finding, tuple[str, int]] = {}
    for reason in reasons:
        if not isinstance(reason, dict) or set(reason) != {"text", "findings"}:
            raise ValueError(f"{RECORD}: a reason needs a text and its findings")
        why, findings = reason["text"], reason["findings"]
        if not isinstance(why, str) or not why.strip():
            raise ValueError(f"{RECORD}: a reason needs a text")
        if not isinstance(findings, list) or not all(isinstance(item, str) for item in findings):
            raise ValueError(f"{RECORD}: {why} needs a list of findings")
        if not findings or findings != sorted(findings):
            raise ValueError(f"{RECORD}: {why} needs its findings in order")
        for finding, number in Counter(findings).items():
            if finding in recorded:
                raise ValueError(f"{RECORD}: {finding} has two reasons")
            recorded[finding] = (why, number)
    return recorded


def find(root: Path) -> Counter[Finding]:
    """Return what Vulture finds in the public Python files of the repository.

    Parameters
    ----------
    root : Path
        The repository root.

    Returns
    -------
    Counter[Finding]
        How often each finding occurs.

    Raises
    ------
    ValueError
        If Vulture fails, cannot parse a file or writes a line of another form.
    """
    trees = [tree for tree in TREES if (root / tree).is_dir()]
    command = (sys.executable, "-m", "vulture", "--config", RECORD, "--exclude", PRIVATE)
    completed = run(*command, *trees, cwd=root)
    if completed.returncode not in (0, 3) or completed.stderr:
        raise ValueError(f"Vulture failed: {(completed.stderr or completed.stdout).strip()}")
    found: Counter[Finding] = Counter()
    for line in completed.stdout.splitlines():
        finding = _FINDING.fullmatch(line)
        if finding is None:
            raise ValueError(f"Vulture wrote an unknown line: {line}")
        found[f"{Path(finding['path']).as_posix()}: {finding['text']}"] += 1
    return found


def record_errors(found: Counter[Finding], recorded: dict[Finding, tuple[str, int]]) -> list[str]:
    """Return every difference between the findings and the record.

    Parameters
    ----------
    found : Counter[Finding]
        How often Vulture reports each finding.
    recorded : dict[Finding, tuple[str, int]]
        The reason and the number of each recorded finding.

    Returns
    -------
    list[str]
        One message for each finding whose numbers differ, in order; empty when they agree.
    """
    errors: list[str] = []
    for finding in sorted(set(found) | set(recorded)):
        number, expected = found[finding], recorded.get(finding, ("", 0))[1]
        if number > expected:
            errors.append(
                f"{finding}: found {number}, recorded {expected}; finish what should use it, "
                "or record why it is there"
            )
        elif number < expected:
            errors.append(f"{finding}: found {number}, recorded {expected}; correct the record")
    return errors


def main(root: Path = ROOT) -> int:
    """Print every finding under its reason, and compare them with the record.

    Parameters
    ----------
    root : Path
        The repository root.

    Returns
    -------
    int
        0 when the findings and the record agree, 1 when they differ, and 2 when the
        record or the output of Vulture cannot be read.
    """
    try:
        recorded = read_record((root / RECORD).read_text(encoding="utf-8"))
        found = find(root)
    except (OSError, ValueError) as refusal:
        print(f"dead code: {refusal}", file=sys.stderr)
        return 2
    errors = record_errors(found, recorded)
    for error in errors:
        print(f"dead code: {error}", file=sys.stderr)
    if errors:
        return 1
    previous = ""
    for finding, (why, number) in recorded.items():
        if why != previous:
            print(why)
            previous = why
        print(f"  {finding}" + (f" ({number} times)" if number > 1 else ""))
    print(f"dead code: {found.total()} findings, each with a reason")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

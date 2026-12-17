# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — header years of a repository commit against its admitted base
"""Check the copyright years in a repository's headers against an admitted base.

The rule is the pinned Tier 0 profile's ``spdx_header_year_policy``: a file
created or modified since the base carries the current year, and an unchanged
file keeps a valid end year no older than 2026; nothing is rewritten in bulk.
The current year is the UTC year of the audit's own instant, read once when the
audit starts, so neither Git timestamp nor the auditing host's time zone moves
it.

A header carries two lines with one end year, ``© Concepts 1996–<year>`` and
``© Code 2020–<year>``; a ``.license`` sidecar carries
``SPDX-FileCopyrightText: 1996-<year> … (concepts)`` and
``SPDX-FileCopyrightText: 2020-<year> … (code)`` as well or instead. Lines are
read from the first :data:`HEADER_REGION` lines of every tracked file's
committed bytes, as text whatever its attributes say, so neither a worktree
nor a local attributes file can hide a header from the audit. A
changed file's sidecar is held to the current year as the file is, since it
carries the file's provenance. A single year, a start other than 1996 or 2020,
mixed end years, a future year, a missing line of the pair and a stale year are
each a finding with its own code. A changed file that carries no header lines,
nor a sidecar that does, is listed without a finding: whether it needs a
header is the repository's header policy, not this rule. The rule reads the
years only: the holder's name, the dash and the rest of the line are the
header form's concern, checked elsewhere.

Without an admitted base no file can be told changed, so nothing is checked and
the block is unassessed; an unpinned base only diagnoses. Only a pinned base
and no finding make the block complete.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from .standards_base import BaseAdmission
from .standards_surface_policy import named_path
from .tier0_repository import CommittedTree

HEADER_REGION: Final = 20
"""How many leading lines of a file are read for header lines."""
CONCEPTS_START: Final = 1996
CODE_START: Final = 2020
MINIMUM_EXISTING_END_YEAR: Final = 2026
"""``minimum_existing_end_year`` of the pinned profile's ``spdx_header_year_policy``."""
HEADER_PATTERN: Final = "©[[:space:]]*(Concepts|Code)[[:space:]]|SPDX-FileCopyrightText:"
"""The POSIX pattern that finds candidate header lines; each is then parsed exactly."""
_STARTS: Final = {"concepts": CONCEPTS_START, "code": CODE_START}
_SYMBOL_LINE: Final = re.compile(
    r"©\s*(?P<kind>Concepts|Code)\s+(?P<start>\d{4})(?:\s*[–-]\s*(?P<end>\d{4}))?(?!\d)"
)
_SPDX_LINE: Final = re.compile(
    r"SPDX-FileCopyrightText:\s*(?P<start>\d{4})(?:\s*[–-]\s*(?P<end>\d{4}))?(?!\d)"
    r".*\((?P<kind>concepts|code)\)\s*$"
)


@dataclass(frozen=True)
class YearLine:
    """One header line: whose years it states, its first and last year, and where it is."""

    kind: str
    start: int
    end: int | None
    line: int


def year_lines(lines: Iterable[tuple[int, str]]) -> tuple[YearLine, ...]:
    """Return the header year lines among numbered lines; any other line is skipped.

    Parameters
    ----------
    lines : Iterable[tuple[int, str]]
        Line numbers counted from one, with the lines' text.

    Returns
    -------
    tuple[YearLine, ...]
        Each ``© Concepts``, ``© Code`` or labelled ``SPDX-FileCopyrightText``
        line within :data:`HEADER_REGION`, in the order given.
    """
    found: list[YearLine] = []
    for number, text in lines:
        if number > HEADER_REGION:
            continue
        matched = _SYMBOL_LINE.search(text) or _SPDX_LINE.search(text)
        if matched is None:
            continue
        end = matched["end"]
        found.append(
            YearLine(
                kind=matched["kind"].lower(),
                start=int(matched["start"]),
                end=None if end is None else int(end),
                line=number,
            )
        )
    return tuple(found)


def check_years(lines: Sequence[YearLine], *, changed: bool, year: int) -> list[tuple[str, str]]:
    """Return every coded finding against one file's header lines.

    Parameters
    ----------
    lines : Sequence[YearLine]
        The file's header year lines; at least one.
    changed : bool
        Whether the file, or the file whose provenance it carries, changed since
        the base.
    year : int
        The current UTC year of the audit.

    Returns
    -------
    list[tuple[str, str]]
        Codes with their details, none when the header holds.
    """
    findings: list[tuple[str, str]] = []
    missing = sorted({"concepts", "code"} - {line.kind for line in lines})
    if missing:
        findings.append(("header-incomplete", f"no {' or '.join(missing)} line"))
    for line in lines:
        if line.end is None:
            findings.append(("header-single-year", f"line {line.line} states a single year"))
        if line.start != _STARTS[line.kind]:
            findings.append(
                (
                    "header-wrong-start",
                    f"line {line.line}'s {line.kind} years start in {line.start}, "
                    f"not {_STARTS[line.kind]}",
                )
            )
    ends = sorted({line.end for line in lines if line.end is not None})
    if len(ends) > 1:
        findings.append(("header-mixed-years", f"the lines end in {ends}"))
    for end in ends:
        if end > year:
            findings.append(("header-future-year", f"{end} is after the current year {year}"))
        elif changed and end != year:
            findings.append(("header-stale-year", f"a changed file must end in {year}, not {end}"))
        elif not changed and end < MINIMUM_EXISTING_END_YEAR:
            findings.append(
                (
                    "header-stale-year",
                    f"an unchanged file must end in {MINIMUM_EXISTING_END_YEAR} or later, "
                    f"not {end}",
                )
            )
    return findings


def _reason(code: str, detail: str) -> dict[str, str]:
    """Return one coded reason."""
    return {"code": code, "detail": detail}


def evaluate_headers(
    tree: CommittedTree,
    admission: BaseAdmission | None,
    *,
    pinned: bool,
    audited_at: datetime,
) -> dict[str, object]:
    """Return the ``headers`` block of a standards audit.

    Parameters
    ----------
    tree : CommittedTree
        The audited commit's committed tree.
    admission : BaseAdmission | None
        The admission of the supplied base record, or ``None`` without one.
    pinned : bool
        Whether the base record has its pinned digest.
    audited_at : datetime
        The audit's own timezone-aware instant.

    Returns
    -------
    dict[str, object]
        Whether the block is complete and assessed, the UTC year, the base, how
        many files changed and were checked, the changed files without header
        lines, every finding by path and the coded reasons.
    """
    year = audited_at.astimezone(UTC).year
    block: dict[str, object] = {
        "complete": False,
        "assessed": False,
        "year": year,
        "minimum_existing_end_year": MINIMUM_EXISTING_END_YEAR,
        "base": None,
        "changed_files": 0,
        "checked_files": 0,
        "without_header": [],
        "findings": [],
        "reasons": [],
    }
    if admission is None:
        block["reasons"] = [
            _reason(
                "base-missing",
                "no release or pull-request base record was supplied, so no file can be told "
                "changed",
            )
        ]
        return block
    block["base"] = admission.to_dict(pinned=pinned)
    if admission.base_commit is None:
        block["reasons"] = list(admission.reasons)
        return block
    changed = tree.changed_files(admission.base_commit)
    tracked = frozenset(tree.files)
    strict = set(changed) | ({f"{path}.license" for path in changed} & tracked)
    numbered: dict[str, list[tuple[int, str]]] = {}
    for path, number, text in tree.matching_lines(HEADER_PATTERN):
        numbered.setdefault(path, []).append((number, text))
    headers = {path: year_lines(lines) for path, lines in numbered.items()}
    headers = {path: lines for path, lines in headers.items() if lines}
    findings = [
        {**named_path(path), "code": code, "detail": detail}
        for path in sorted(headers)
        for code, detail in check_years(headers[path], changed=path in strict, year=year)
    ]
    reasons: list[dict[str, str]] = []
    if not pinned:
        reasons.append(
            _reason(
                "base-not-pinned", "the base record has no pinned digest, so it only diagnoses"
            )
        )
    if findings:
        reasons.append(
            _reason("header-years", f"{len(findings)} header year findings against {year}")
        )
    block |= {
        "complete": not reasons,
        "assessed": True,
        "changed_files": len(changed),
        "checked_files": len(headers),
        "without_header": [
            path for path in changed if path not in headers and f"{path}.license" not in headers
        ],
        "findings": findings,
        "reasons": reasons,
    }
    return block

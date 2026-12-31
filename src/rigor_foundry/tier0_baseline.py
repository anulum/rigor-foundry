# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tier0-audit result compared with an earlier one
"""Compare a ``tier0-audit`` result with a stored earlier one of the same repository.

A published repository may only move forward: a row that was met stays met, and the
number of open rows does not rise. A row counts as open when it is ``gap``, ``check``
or ``owner``. The number is taken over the rows that both runs measured, so a stage
that starts between them adds no lost row and no open one.

Rows are comparable only between results of the same repository, kind and profile. A
baseline that had a settings snapshot is not compared with a run that has none,
because the missing settings would read as lost rows. The same holds for a baseline
that had the repository's profile. Other audit rules do not stop the comparison; the
report then says that a changed rule can be the reason.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from .model_primitives import require_digest
from .tier0_profile import STATUSES
from .tier0_result import OPEN_STATUSES, TIER0_RESULT_SCHEMA, Tier0Result

TIER0_RESULT_V1_SCHEMA: Final = "rigor.tier0.v1"
"""Schema of the first results, which do not say which audit rules made them."""

TIER0_RESULT_V2_SCHEMA: Final = "rigor.tier0.v2"
"""Schema of earlier results, which do not say which languages a row leaves out."""

TIER0_RESULT_V3_SCHEMA: Final = "rigor.tier0.v3"
"""Schema of the results of release 1.1.0, which do not say of which languages a row is not asked."""

_READABLE: Final = (
    TIER0_RESULT_V1_SCHEMA,
    TIER0_RESULT_V2_SCHEMA,
    TIER0_RESULT_V3_SCHEMA,
    TIER0_RESULT_SCHEMA,
)

_COMMIT: Final = re.compile(r"(?:[0-9a-f]{40})?\Z")
_STAGES: Final[Mapping[str, str]] = MappingProxyType(
    {"C": "core", "P": "publication", "R": "release"}
)
"""The stages that can start between two runs, by the first letter of their rows."""


class BaselineError(ValueError):
    """Raised when a stored result is malformed or not comparable with the run."""


@dataclass(frozen=True)
class Tier0Baseline:
    """What the comparison needs from a stored result.

    Attributes
    ----------
    repository : str
        The repository's name.
    kind : str
        How the repository is held in the audit roster.
    commit_sha : str
        The audited commit, empty for a repository without one.
    profile_sha256 : str
        The digest of the profile.
    rules_sha256 : str | None
        The digest of the audit rules; none for the first schema.
    snapshot : bool
        Whether the run had a settings snapshot.
    cells : Mapping[str, str]
        Row id to status.
    repository_profile : bool, default=False
        Whether the run had the repository's profile.
    """

    repository: str
    kind: str
    commit_sha: str
    profile_sha256: str
    rules_sha256: str | None
    snapshot: bool
    cells: Mapping[str, str]
    repository_profile: bool = False


class ChangeKind(StrEnum):
    """What the change of a row's status means; the value is the wording of the report."""

    LOST = "lost"
    UNREACHED = "met before, not measured now"
    WITHDRAWN = "does not apply now, needs a written reason"
    OPENED = "open now, not open before"
    UNMEASURED = "not measured now"
    MET = "met now"
    OTHER = "another answer"


@dataclass(frozen=True)
class RowChange:
    """One row with a different status in the two results.

    Attributes
    ----------
    row_id : str
        The profile row.
    before : str
        The status in the stored result.
    now : str
        The status in this run.
    """

    row_id: str
    before: str
    now: str

    @property
    def kind(self) -> ChangeKind:
        """Return what the change means."""
        if self.now == "pending":
            return ChangeKind.UNREACHED if self.before == "y" else ChangeKind.UNMEASURED
        if self.now == "y":
            return ChangeKind.MET
        if self.now == "n/a":
            return ChangeKind.OTHER if self.before == "pending" else ChangeKind.WITHDRAWN
        if self.before == "y":
            return ChangeKind.LOST
        if self.now in OPEN_STATUSES and self.before not in OPEN_STATUSES:
            return ChangeKind.OPENED
        return ChangeKind.OTHER


@dataclass(frozen=True)
class Tier0Comparison:
    """A run beside the stored result it was compared with.

    Attributes
    ----------
    baseline : Tier0Baseline
        The stored result.
    result : Tier0Result
        The result of this run.
    """

    baseline: Tier0Baseline
    result: Tier0Result

    @property
    def changes(self) -> tuple[RowChange, ...]:
        """Return every row with another status, in the profile's order."""
        before = self.baseline.cells
        return tuple(
            RowChange(row_id, before[row_id], now)
            for row_id, now in self.result.cells
            if before[row_id] != now
        )

    @property
    def open_rows(self) -> tuple[int, int, int]:
        """Return how many rows both runs measured, and how many of them were and are open."""
        both = [
            (before, now)
            for row_id, now in self.result.cells
            if "pending" not in {before := self.baseline.cells[row_id], now}
        ]
        return (
            len(both),
            sum(before in OPEN_STATUSES for before, _now in both),
            sum(now in OPEN_STATUSES for _before, now in both),
        )

    @property
    def failures(self) -> tuple[str, ...]:
        """Return why the repository did not hold what it had, empty when it did."""
        kinds = {change.kind for change in self.changes}
        _measured, before, now = self.open_rows
        reasons = (
            (ChangeKind.LOST in kinds, "a met row is lost"),
            (ChangeKind.UNREACHED in kinds, "a met row was not measured"),
            (now > before, "the number of open rows rose"),
        )
        return tuple(reason for failed, reason in reasons if failed)

    def _started_stages(self) -> list[str]:
        """Return one line for each stage whose rows were all pending before and are not now."""
        lines = []
        for letter, name in _STAGES.items():
            rows = [(row_id, now) for row_id, now in self.result.cells if row_id[0] == letter]
            before = {self.baseline.cells[row_id] for row_id, _now in rows}
            if before != {"pending"} or {now for _row, now in rows} == {"pending"}:
                continue
            line = (
                f"the {name} stage started: its rows were pending before, so none of them is lost"
            )
            if letter == "C":
                stage = self.result.core_stage
                languages = ", ".join(stage.languages) or "none"
                line += f" (started by {stage.started_by}; languages: {languages})"
            lines.append(line)
        return lines

    def _met_rows(self) -> list[str]:
        """Return the number of met rows, and one line for each language that rows leave out."""
        rows: dict[str, list[str]] = {}
        for row_id, languages in self.result.unjudged_languages:
            for language in languages:
                rows.setdefault(language, []).append(f"{row_id} ({self.result.status(row_id)})")
        return [
            f"this run: {self.result.met_line()}",
            *(
                f"rows that say nothing about {language}: {', '.join(rows[language])}"
                for language in sorted(rows)
            ),
        ]

    def report(self) -> str:
        """Return the comparison as text, one line for each kind of change."""
        commit = self.baseline.commit_sha or "a repository without a commit"
        lines = [f"compared with {self.baseline.repository} at {commit}"]
        if not self.result.kind_stated:
            lines.append(f"nobody stated the kind; {self.result.kind} is the default of --kind")
        if self.baseline.rules_sha256 != self.result.rules_sha256:
            lines.append(
                "the baseline was not made with the audit rules of this run, so a changed rule can "
                "be the reason for a changed row; audit the baseline's commit again to tell them apart"
            )
        lines.extend(self._started_stages())
        decided = dict(self.result.decided_rows)
        for kind in ChangeKind:
            rows = [
                f"{change.row_id} ({change.before} to {change.now}"
                + (f" by decision {decided[change.row_id]})" if change.row_id in decided else ")")
                for change in self.changes
                if change.kind is kind
            ]
            if rows:
                lines.append(f"{kind}: {', '.join(rows)}")
        measured, before, now = self.open_rows
        lines.append(
            f"open among the {measured} rows measured in both runs: {before} before, {now} now"
        )
        lines.extend(self._met_rows())
        lines.extend(f"note on {row_id}: {note}" for row_id, note in self.result.row_notes)
        if self.result.unrelated_release_tags:
            names = ", ".join(self.result.unrelated_release_tags)
            lines.append(f"release tags of another history did not count: {names}")
        lines.append(
            f"baseline not held: {'; '.join(self.failures)}" if self.failures else "baseline held"
        )
        return "\n".join(lines) + "\n"


def _text(document: Mapping[str, object], name: str) -> str:
    """Return a text field of a stored result."""
    value = document.get(name)
    if not isinstance(value, str):
        raise BaselineError(f"baseline {name} must be a string")
    return value


def _object(document: Mapping[str, object], name: str) -> dict[str, object]:
    """Return an object field of a stored result."""
    value = document.get(name)
    if not isinstance(value, dict):
        raise BaselineError(f"baseline {name} must be an object")
    return value


def parse_tier0_baseline(document: object) -> Tier0Baseline:
    """Read a stored result of any schema from ``rigor.tier0.v1`` to ``rigor.tier0.v4``.

    Only the fields that the comparison uses are read and checked.

    Parameters
    ----------
    document : object
        The parsed JSON document.

    Returns
    -------
    Tier0Baseline
        The stored result.

    Raises
    ------
    BaselineError
        When the document has another schema, or one of these fields is absent or
        malformed.
    """
    if not isinstance(document, dict):
        raise BaselineError("the baseline must be a JSON object")
    schema = document.get("schema_version")
    if schema not in _READABLE:
        raise BaselineError(f"the baseline schema must be one of {', '.join(_READABLE)}")
    commit = _text(document, "commit_sha")
    if _COMMIT.match(commit) is None:
        raise BaselineError("baseline commit_sha must be a full commit id or empty")
    cells: dict[str, str] = {}
    for row_id, status in _object(document, "cells").items():
        if not isinstance(status, str) or status not in STATUSES:
            raise BaselineError(f"baseline row {row_id!r} has no status of the profile")
        cells[row_id] = status
    try:
        profile = require_digest(document.get("profile_sha256"), "baseline profile_sha256")
        rules = (
            require_digest(document.get("rules_sha256"), "baseline rules_sha256")
            if schema != TIER0_RESULT_V1_SCHEMA
            else None
        )
    except ValueError as error:
        raise BaselineError(str(error)) from error
    return Tier0Baseline(
        repository=_text(document, "repository"),
        kind=_text(document, "kind"),
        commit_sha=commit,
        profile_sha256=profile,
        rules_sha256=rules,
        snapshot="snapshot" in _object(document, "evidence_digests"),
        cells=MappingProxyType(cells),
        repository_profile="repository-profile" in _object(document, "evidence_digests"),
    )


def compare_with_baseline(baseline: Tier0Baseline, result: Tier0Result) -> Tier0Comparison:
    """Compare a run with a stored result.

    Parameters
    ----------
    baseline : Tier0Baseline
        The stored result.
    result : Tier0Result
        The result of the run.

    Returns
    -------
    Tier0Comparison
        The comparison; its ``failures`` say what the repository did not hold.

    Raises
    ------
    BaselineError
        When the two results are of different repositories, kinds or profiles,
        when their rows differ, or when only the baseline had a settings snapshot or
        the repository's profile.
    """
    if baseline.repository != result.repository:
        raise BaselineError(
            f"the baseline is of repository {baseline.repository!r}, "
            f"this run of {result.repository!r}; --name sets the name"
        )
    if baseline.kind != result.kind.value:
        raise BaselineError(
            f"the baseline is of kind {baseline.kind!r}, this run of {result.kind.value!r}"
        )
    if baseline.profile_sha256 != result.profile_sha256:
        raise BaselineError(
            "the baseline was measured against another profile; audit its commit again "
            "against this one"
        )
    if set(baseline.cells) != {row_id for row_id, _status in result.cells}:
        raise BaselineError("the baseline does not have the rows of the profile")
    if baseline.snapshot and "snapshot" not in dict(result.evidence_digests):
        raise BaselineError(
            "the baseline had a settings snapshot and this run has none; pass --snapshot"
        )
    if baseline.repository_profile and "repository-profile" not in dict(result.evidence_digests):
        raise BaselineError(
            "the baseline had a repository profile and this run has none; "
            "pass --repository-profile"
        )
    return Tier0Comparison(baseline, result)

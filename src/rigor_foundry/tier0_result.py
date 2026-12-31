# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — versioned Tier 0 v2 audit results and their tabular renderings
"""Hold one repository's Tier 0 v2 cells and render the audit outputs.

A result records every profile row's checker status for one repository at one
committed revision, together with the profile and the audit rules it was measured
with, what started the core stage, the languages of the source, the languages that a
core row leaves out or whose source it is not asked about, the rows that owner decisions
took out, and the digests of the evidence it read. The JSON form carries schema
``rigor.tier0.v4``; the third schema did not say of which languages a row is not asked, the
second did not name the languages that a row leaves out, and the first had neither the
rules nor the core stage nor the decided rows. The tabular forms keep the established parity contract:
``profile_check.tsv`` (one row per repository, one column per profile row),
``summary.tsv`` (status counts per row) and ``gaps.json`` (the ``gap``,
``check`` and ``owner`` rows of each repository).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from rigor_foundry.language_capabilities import LanguageName
from rigor_foundry.tier0_profile import STATUSES, Tier0Profile
from rigor_foundry.tier0_repository import RepoKind
from rigor_foundry.tier0_source import CoreStage

TIER0_RESULT_SCHEMA: Final = "rigor.tier0.v4"
"""Schema identifier of the JSON result."""

OPEN_STATUSES: Final = ("gap", "check", "owner")
"""The statuses of a row that is still open."""
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")


class ResultError(ValueError):
    """Raised when a result does not cover the profile exactly or is malformed."""


@dataclass(frozen=True)
class Tier0Result:
    """One repository's cells at one revision against one pinned profile."""

    profile_revision: str
    profile_sha256: str
    repository: str
    kind: RepoKind
    commit_sha: str
    cells: tuple[tuple[str, str], ...]
    core_stage: CoreStage
    rules_sha256: str
    decided_rows: tuple[tuple[str, str], ...] = ()
    evidence_digests: tuple[tuple[str, str], ...] = ()
    unjudged_languages: tuple[tuple[str, tuple[LanguageName, ...]], ...] = ()
    row_notes: tuple[tuple[str, str], ...] = ()
    kind_stated: bool = True
    out_of_scope_languages: tuple[tuple[str, tuple[tuple[LanguageName, str], ...]], ...] = ()
    unrelated_release_tags: tuple[str, ...] = ()

    @property
    def unborn_head(self) -> bool:
        """Return whether the result was measured on an unborn head."""
        return not self.commit_sha

    def status(self, row_id: str) -> str:
        """Return the status of ``row_id``."""
        return dict(self.cells)[row_id]

    def summary_counts(self) -> dict[str, int]:
        """Return the number of cells per status, in vocabulary order."""
        statuses = [status for _row, status in self.cells]
        return {status: statuses.count(status) for status in STATUSES}

    @property
    def met_with_unjudged_language(self) -> int:
        """Return how many met rows leave out a language of the source."""
        return sum(self.status(row_id) == "y" for row_id, _languages in self.unjudged_languages)

    def met_line(self) -> str:
        """Return the number of met rows, never without those that leave a language out."""
        met, partly = self.summary_counts()["y"], self.met_with_unjudged_language
        return f"{met} met" + (f", {partly} of them with an unjudged language" if partly else "")

    def to_dict(self) -> dict[str, object]:
        """Return the ``rigor.tier0.v4`` mapping."""
        return {
            "schema_version": TIER0_RESULT_SCHEMA,
            "profile_revision": self.profile_revision,
            "profile_sha256": self.profile_sha256,
            "rules_sha256": self.rules_sha256,
            "repository": self.repository,
            "kind": self.kind.value,
            "kind_stated": self.kind_stated,
            "commit_sha": self.commit_sha,
            "unborn_head": self.unborn_head,
            "core_stage": {
                "started_by": self.core_stage.started_by,
                "languages": list(self.core_stage.languages),
            },
            "cells": dict(self.cells),
            "unjudged_languages": {
                row_id: list(languages) for row_id, languages in self.unjudged_languages
            },
            "out_of_scope_languages": {
                row_id: dict(reasons) for row_id, reasons in self.out_of_scope_languages
            },
            "unrelated_release_tags": list(self.unrelated_release_tags),
            "not_applicable_by_decision": dict(self.decided_rows),
            "row_notes": dict(self.row_notes),
            "summary_counts": self.summary_counts(),
            "met_with_unjudged_language": self.met_with_unjudged_language,
            "evidence_digests": dict(self.evidence_digests),
        }

    def to_json(self) -> str:
        """Return the canonical JSON text of :meth:`to_dict`."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")) + "\n"


def _require_profile_rows(statuses: Mapping[str, str], row_ids: tuple[str, ...]) -> None:
    """Refuse cells that are not exactly the profile's rows, each with a status it knows."""
    if set(statuses) != set(row_ids):
        missing = sorted(set(row_ids) - set(statuses))
        unknown = sorted(set(statuses) - set(row_ids))
        raise ResultError(
            f"cells differ from the profile rows: missing {missing}, unknown {unknown}"
        )
    for row_id, status in statuses.items():
        if status not in STATUSES:
            raise ResultError(f"row {row_id} has status {status!r} outside the vocabulary")


def _require_languages(
    unjudged: Mapping[str, tuple[LanguageName, ...]],
    statuses: Mapping[str, str],
    source: tuple[LanguageName, ...],
) -> None:
    """Refuse a row that leaves out no language of the source, or that gives no answer."""
    for row_id, languages in unjudged.items():
        if statuses.get(row_id, "n/a") in {"n/a", "pending"}:
            raise ResultError(f"row {row_id} gives no answer and names unjudged languages")
        if not languages or not set(languages) <= set(source):
            raise ResultError(f"row {row_id} names unjudged languages that the source lacks")


def _require_reasons(
    outside: Mapping[str, Mapping[LanguageName, str]],
    unjudged: Mapping[str, tuple[LanguageName, ...]],
    statuses: Mapping[str, str],
    source: tuple[LanguageName, ...],
) -> None:
    """Refuse a language out of scope without a reason, or one that the row leaves out too."""
    _require_languages(
        {row_id: tuple(reasons) for row_id, reasons in outside.items()}, statuses, source
    )
    for row_id, reasons in outside.items():
        if not all(reason.strip() and reason.isprintable() for reason in reasons.values()):
            raise ResultError(f"row {row_id} is not asked of a language and does not say why")
        if set(reasons) & set(unjudged.get(row_id, ())):
            raise ResultError(f"row {row_id} leaves out a language that it is not asked of")


def _require_notes(notes: Mapping[str, str], statuses: Mapping[str, str]) -> None:
    """Refuse a note on a row that the profile lacks, and a note that says nothing."""
    for row_id, note in notes.items():
        if row_id not in statuses or not note.strip() or not note.isprintable():
            raise ResultError(f"the note on row {row_id} is not a line of text about a row")


def build_result(
    profile: Tier0Profile,
    repository: str,
    kind: RepoKind,
    commit_sha: str,
    statuses: Mapping[str, str],
    evidence_digests: Mapping[str, str] | None = None,
    *,
    core_stage: CoreStage,
    rules_sha256: str,
    unjudged_languages: Mapping[str, tuple[LanguageName, ...]] | None = None,
    decided_rows: Mapping[str, str] | None = None,
    row_notes: Mapping[str, str] | None = None,
    kind_stated: bool = True,
    out_of_scope_languages: Mapping[str, Mapping[LanguageName, str]] | None = None,
    unrelated_release_tags: tuple[str, ...] = (),
) -> Tier0Result:
    """Return a result after checking that it covers the profile exactly.

    ``unjudged_languages`` gives the languages of the source that a row's answer leaves
    out.
    ``out_of_scope_languages`` gives the languages of the source of which a row's practice
    is not asked, each with the reason.
    ``unrelated_release_tags`` gives the release tags that belong to another history and
    did not count.
    ``decided_rows`` gives the rows that owner decisions took out, with the digest of
    the decision record; each of them has to be ``n/a``.
    ``row_notes`` gives what a reader has to know about the answer of a row, on one line.
    ``kind_stated`` says whether somebody stated the kind or it is a default.

    Raises
    ------
    ResultError
        When the repository name is empty, the commit is neither a full commit id
        nor empty (unborn), a row is missing or unknown, a status is outside the
        vocabulary, the digest of an evidence file or of the audit rules is
        malformed, a row names unjudged languages or languages out of its scope without an
        answer or without one in the source, a language is both or has no reason, or a note
        is empty or about no row.
    """
    if not repository:
        raise ResultError("result lacks a repository name")
    if any(character in repository for character in "\t\n\r"):
        raise ResultError("repository name contains a tab or line break")
    if commit_sha and not _COMMIT.match(commit_sha):
        raise ResultError(f"commit {commit_sha!r} is not a full commit id")
    _require_profile_rows(statuses, profile.row_ids)
    digests = dict(evidence_digests or {})
    for name, digest in digests.items():
        if not name or not _DIGEST.match(digest):
            raise ResultError(f"evidence digest {name!r} is not a SHA-256 hex digest")
    if not _DIGEST.match(rules_sha256):
        raise ResultError("the digest of the audit rules is not a SHA-256 hex digest")
    unjudged = dict(unjudged_languages or {})
    _require_languages(unjudged, statuses, core_stage.languages)
    outside = dict(out_of_scope_languages or {})
    _require_reasons(outside, unjudged, statuses, core_stage.languages)
    decided = dict(decided_rows or {})
    for row_id, digest in decided.items():
        if statuses.get(row_id) != "n/a" or not _DIGEST.match(digest):
            raise ResultError(f"row {row_id} is not taken out by a decision record's digest")
    notes = dict(row_notes or {})
    _require_notes(notes, statuses)
    return Tier0Result(
        profile_revision=profile.revision,
        profile_sha256=profile.sha256,
        repository=repository,
        kind=kind,
        commit_sha=commit_sha,
        cells=tuple((row_id, statuses[row_id]) for row_id in profile.row_ids),
        core_stage=core_stage,
        rules_sha256=rules_sha256,
        unjudged_languages=tuple(
            (row_id, unjudged[row_id]) for row_id in profile.row_ids if row_id in unjudged
        ),
        decided_rows=tuple(sorted(decided.items())),
        evidence_digests=tuple(sorted(digests.items())),
        row_notes=tuple((row_id, notes[row_id]) for row_id in profile.row_ids if row_id in notes),
        kind_stated=kind_stated,
        out_of_scope_languages=tuple(
            (row_id, tuple(sorted(outside[row_id].items())))
            for row_id in profile.row_ids
            if row_id in outside
        ),
        unrelated_release_tags=unrelated_release_tags,
    )


def _check_same_rows(results: Sequence[Tier0Result], row_ids: tuple[str, ...]) -> None:
    """Refuse results whose rows are not ``row_ids`` in order, or that repeat a repository."""
    names = [result.repository for result in results]
    if len(set(names)) != len(names):
        raise ResultError("results repeat a repository")
    for result in results:
        if tuple(row for row, _status in result.cells) != row_ids:
            raise ResultError(
                f"result for {result.repository} does not follow the profile row order"
            )


def render_profile_check(results: Sequence[Tier0Result], row_ids: tuple[str, ...]) -> str:
    """Return ``profile_check.tsv``: one line per repository, one column per row."""
    _check_same_rows(results, row_ids)
    lines = ["repository\tkind\t" + "\t".join(row_ids)]
    lines.extend(
        result.repository
        + "\t"
        + result.kind.value
        + "\t"
        + "\t".join(status for _row, status in result.cells)
        for result in results
    )
    return "\n".join(lines) + "\n"


def render_gaps(results: Sequence[Tier0Result], row_ids: tuple[str, ...]) -> str:
    """Return ``gaps.json``: the ``gap``, ``check`` and ``owner`` rows of each repository."""
    _check_same_rows(results, row_ids)
    gaps = {
        result.repository: {
            status: [row for row, cell in result.cells if cell == status]
            for status in OPEN_STATUSES
        }
        for result in results
    }
    return json.dumps(gaps, indent=1) + "\n"


def render_summary(results: Sequence[Tier0Result], row_ids: tuple[str, ...]) -> str:
    """Return ``summary.tsv``: per row, the number of repositories in each status."""
    _check_same_rows(results, row_ids)
    lines = ["row\t" + "\t".join(STATUSES)]
    for index, row_id in enumerate(row_ids):
        column = [result.cells[index][1] for result in results]
        lines.append(row_id + "\t" + "\t".join(str(column.count(status)) for status in STATUSES))
    return "\n".join(lines) + "\n"

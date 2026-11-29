# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — changes in related audit evidence
"""Compare exact related anchors for retained candidates."""

from __future__ import annotations

from dataclasses import dataclass

from .candidate_anchor import RelatedAnchor


@dataclass(frozen=True, slots=True)
class CandidateRelatedChange:
    """Record the previous and current related evidence of one retained candidate."""

    candidate_id: str
    before: tuple[RelatedAnchor, ...]
    after: tuple[RelatedAnchor, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialise both canonical lists with their full anchor records."""
        return {
            "candidate_id": self.candidate_id,
            "before": [item.to_dict() for item in self.before],
            "after": [item.to_dict() for item in self.after],
        }


def _group_by_candidate(anchors: tuple[RelatedAnchor, ...]) -> dict[str, list[RelatedAnchor]]:
    """Group already verified anchors while preserving their canonical order."""
    groups: dict[str, list[RelatedAnchor]] = {}
    for item in anchors:
        groups.setdefault(item.candidate_id, []).append(item)
    return groups


def compare_related_anchors(
    before: tuple[RelatedAnchor, ...],
    after: tuple[RelatedAnchor, ...],
    retained: set[str],
) -> tuple[CandidateRelatedChange, ...]:
    """Return changed lists for retained candidates, ordered by candidate ID.

    Parameters
    ----------
    before, after : tuple[RelatedAnchor, ...]
        Verified, canonical related anchors from each parent.
    retained : set[str]
        Exact candidate IDs common to both parents.

    Returns
    -------
    tuple[CandidateRelatedChange, ...]
        Changes including additions to, and removals of, an empty list.
    """
    old = _group_by_candidate(before)
    new = _group_by_candidate(after)
    changes: list[CandidateRelatedChange] = []
    for candidate_id in sorted((old.keys() | new.keys()) & retained):
        previous = old.get(candidate_id, [])
        current = new.get(candidate_id, [])
        if previous != current:
            changes.append(CandidateRelatedChange(candidate_id, tuple(previous), tuple(current)))
    return tuple(changes)

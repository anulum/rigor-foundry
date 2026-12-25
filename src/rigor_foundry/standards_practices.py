# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the engineering practices of the standards registry in an audit
"""Report how the checker rows of a commit prove each engineering practice.

The ``practices`` block of ``rigor.standards.v1`` stands apart from ``controls``,
because a repository cannot claim a practice. In ``controls`` an applicable entry
without a claim blocks publication, and no profile could ever lift that block.

A practice names the checker rows that prove it. Their statuses come from the row
audit of the same commit. A practice without rows stays open until a signed
assessment of its control exists. As with every control, nothing passes yet.
"""

from __future__ import annotations

from collections.abc import Mapping

from .standard_pack import ControlDefinition
from .standards_applicability import RepositoryProfile, control_applicability
from .standards_evidence import Finding
from .standards_registry import RegistryPack
from .tier0_result import Tier0Result


def _row_reason(
    statuses: Mapping[str, str | None], unjudged: Mapping[str, list[str]]
) -> dict[str, str]:
    """Return what the practice's checker rows say about it, and what they leave out."""
    if not statuses:
        return {
            "code": "practice-without-rows",
            "detail": "no checker row proves this practice",
        }
    unmet = [row for row, status in statuses.items() if status != "y"]
    if unmet:
        return {"code": "practice-rows-open", "detail": f"not y: {unmet}"}
    detail = "every checker row of the practice is y"
    if unjudged:
        detail += f"; languages of the source that they leave out: {dict(unjudged)}"
    return {"code": "practice-rows-met", "detail": detail}


def evaluate_practices(
    registry: Mapping[str, RegistryPack],
    *,
    definitions: Mapping[str, ControlDefinition],
    profile: RepositoryProfile | None,
    tier0: Tier0Result,
    pack_reasons: Mapping[str, dict[str, str]],
    contracts: Mapping[str, tuple[Finding, dict[str, object]]],
    authority: dict[str, str],
) -> list[dict[str, object]]:
    """Return one entry for every practice of the registry.

    Parameters
    ----------
    registry : Mapping[str, RegistryPack]
        What each pack must contain, from the pinned registry.
    definitions : Mapping[str, ControlDefinition]
        The registry's controls by their identifier.
    profile : RepositoryProfile | None
        The repository's profile, or ``None`` when none was supplied.
    tier0 : Tier0Result
        The result of the row audit of the same commit.
    pack_reasons : Mapping[str, dict[str, str]]
        What the admission of each pack says about its controls.
    contracts : Mapping[str, tuple[Finding, dict[str, object]]]
        The outcome of every supplied assessment by the control it names.
    authority : dict[str, str]
        The reason that no control can pass.

    Returns
    -------
    list[dict[str, object]]
        The entries in the order of their control identifiers. ``checker_rows`` holds
        the status of each row, or ``None`` for a row that this result lacks, and
        ``unjudged_languages`` the languages of the source that a row leaves out.
    """
    cells = dict(tier0.cells)
    left_out: dict[str, list[str]] = {
        row: list(languages) for row, languages in tier0.unjudged_languages
    }
    entries: list[dict[str, object]] = []
    for pack_id, expected in sorted(registry.items()):
        for control_id, rows in expected.checker_rows:
            control = definitions[control_id]
            applicability, why = control_applicability(
                expected.scope(control_id), control, profile, tier0.kind.value
            )
            statuses = {row: cells.get(row) for row in rows}
            unjudged = {row: left_out[row] for row in rows if row in left_out}
            contract = contracts.get(control_id)
            reasons = [
                pack_reasons[pack_id],
                {"code": f"applicability-{applicability.value}", "detail": why},
                _row_reason(statuses, unjudged),
            ]
            if contract is not None:
                reasons.append(contract[0].to_dict())
            entries.append(
                {
                    "control_id": control_id,
                    "pack_id": pack_id,
                    "version": control.version,
                    "mode": control.mode,
                    "applicability": applicability.value,
                    "status": "check",
                    "checker_rows": statuses,
                    "unjudged_languages": unjudged,
                    "reasons": [*reasons, authority],
                    "evidence_contract": None if contract is None else contract[1],
                }
            )
    return entries


__all__ = ["evaluate_practices"]

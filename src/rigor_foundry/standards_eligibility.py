# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — final standards eligibility, recomputed after every gate
"""Recompute whether an audited commit is eligible, fail-closed, from every gate's block.

The ``eligibility`` block of ``rigor.standards.v1`` is ``eligible`` only when no
gate blocks it. Each condition blocks on its own, with its own gate and code, so
one blocker never hides another:

- a dry run;
- a Tier 0 practice row that is neither ``y`` nor ``n/a``;
- an incomplete publication, headers, release or surfaces block;
- an unknown release scope, or a historical release assessment;
- unknown surface coverage;
- a control whose applicability is unknown, an applicable control nobody
  claims, a control that is a gap, or one that has not passed;
- the absent pack-signing authority, without which no control can pass.

Nothing binds a pass to a control yet, so ``eligible`` is false by construction.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final, cast

from .tier0_result import Tier0Result

_SETTLED: Final = frozenset({"y", "n/a"})


def _codes(block: Mapping[str, object]) -> set[str]:
    """Return the codes of a block's reasons."""
    reasons = cast(Sequence[Mapping[str, object]], block.get("reasons", []))
    return {str(reason["code"]) for reason in reasons}


def _ids(controls: Sequence[Mapping[str, object]], test: str) -> list[str]:
    """Return the sorted ids of the controls for which ``test`` holds."""
    chosen: list[str] = []
    for control in controls:
        applicable = control["applicability"] == "applicable"
        codes = _codes(control)
        if {
            "unknown": control["applicability"] == "unknown",
            "unclaimed": applicable and "no-claim" in codes,
            "gap": control["status"] == "gap",
            "not-passed": applicable and control["status"] != "pass",
        }[test]:
            chosen.append(str(control["control_id"]))
    return sorted(chosen)


def evaluate_eligibility(
    *,
    dry_run: bool,
    tier0: Tier0Result,
    controls: Sequence[Mapping[str, object]],
    blocks: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    """Return the ``eligibility`` block, every blocker listed by its gate.

    Parameters
    ----------
    dry_run : bool
        Whether the audit admitted inputs other than the pinned ones.
    tier0 : Tier0Result
        The in-process Tier 0 result the audit joins.
    controls : Sequence[Mapping[str, object]]
        The result's control entries.
    blocks : Mapping[str, Mapping[str, object]]
        The result's ``publication``, ``headers``, ``release`` and ``surfaces``
        blocks.

    Returns
    -------
    dict[str, object]
        ``eligible`` and every blocker, each with its gate, code and detail.
    """
    blockers: list[dict[str, str]] = []

    def block(gate: str, code: str, detail: str) -> None:
        blockers.append({"gate": gate, "code": code, "detail": detail})

    if dry_run:
        block("audit", "eligibility-dry-run", "a dry run admits inputs other than the pinned ones")
    open_rows = sorted(row for row, status in tier0.cells if status not in _SETTLED)
    if open_rows:
        block("tier0", "eligibility-tier0-rows-open", f"neither y nor n/a: {open_rows}")
    for gate in ("publication", "headers", "release", "surfaces"):
        if blocks[gate].get("complete") is not True:
            block(gate, f"eligibility-{gate}-incomplete", f"the {gate} block is not complete")
    release = blocks["release"]
    if release.get("state") != "released":
        block("release", "eligibility-release-scope-unknown", "no scope shows the release")
    if "release-historical" in _codes(release):
        block("release", "eligibility-historical-assessment", "a historical assessment is past")
    if blocks["surfaces"].get("visibility") == "unknown":
        block("surfaces", "eligibility-coverage-unknown", "which surfaces are public is unknown")
    for test, code, why in (
        ("unknown", "eligibility-applicability-unknown", "applicability is unknown"),
        ("unclaimed", "eligibility-claim-missing", "applicable and claimed by nobody"),
        ("gap", "eligibility-control-gap", "the claim is contradicted"),
        ("not-passed", "eligibility-control-not-passed", "applicable and not passed"),
    ):
        chosen = _ids(controls, test)
        if chosen:
            block("controls", code, f"{why}: {chosen}")
    block(
        "signing",
        "eligibility-pack-signing-authority-absent",
        "no pack-signing authority binds a pass to a control, so no control can pass",
    )
    return {"eligible": not blockers, "blockers": blockers}


__all__ = ["evaluate_eligibility"]

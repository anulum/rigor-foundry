# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — offline witness policy transitions, disabled

"""Assess an offline witness policy transition without adopting it.

This is RIGOR's side of the D10/D14 offline witness policy rules. A policy profile
names four independent choices, each with an increasing order. RIGOR keeps a reviewed
list of the profile digests it will assess; the list is empty and its digest is pinned.
A transition between profiles is reported as one verdict. Any loss on any axis is a
reduction that needs a distinct owner approval of reduced assurance.

The module is disabled: nothing in RIGOR calls it, and no verdict adopts, persists or
authorises a policy. Transition and owner approvals are compared structurally with the
scope they must name. Their signatures are not verified here, and every result says
so in ``approvals``. Every result names the payload schema it assessed, so a verdict
on rehearsal payloads is never taken for one on anchors. The first boundary after a
genesis is assessed separately, by ``witness_policy_genesis``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .jcs import canonical_json_bytes
from .witness_policy_inputs import (
    AXES,
    DOWNGRADE_BLOCKED,
    NO_TRANSITION,
    OWNER_REDUCED_ASSURANCE,
    REDUCED_ASSURANCE,
    UNASSESSED,
    UNCHANGED,
    UPGRADE,
    WRONG_PRIOR,
    BoundaryPayload,
    WitnessTransition,
    collect,
    is_digest,
    load_witness_registry,
    parse_payload,
    side_profile,
)


@dataclass(frozen=True)
class WitnessTransitionInputs:
    """Everything one transition assessment reads, all from independent sources.

    Attributes
    ----------
    prior : bytes
        The canonical payload of the last accepted boundary, from retained state.
    offered : bytes
        The canonical payload offered at the next boundary.
    active_policy_sha256 : str | None
        The active policy digest from the last accepted boundary, or ``None`` when the
        host has none.
    old_profile : bytes
        The canonical profile the active policy digest names.
    new_profile : bytes
        The canonical profile the offered payload names.
    registry : bytes
        The reviewed list of profile digests, canonical, with at most one final newline.
    registry_sha256 : str
        The list's digest from the independently pinned release policy, never from the
        sender.
    transition : bytes | None, default=None
        The canonical transition approval, compared structurally with its scope.
    owner_approval : bytes | None, default=None
        The canonical owner approval of reduced assurance, compared structurally.
    """

    prior: bytes
    offered: bytes
    active_policy_sha256: str | None
    old_profile: bytes
    new_profile: bytes
    registry: bytes
    registry_sha256: str
    transition: bytes | None = None
    owner_approval: bytes | None = None


def _active(inputs: WitnessTransitionInputs, prior: BoundaryPayload | None) -> list[str]:
    """Return the reasons the host's active policy pin cannot anchor the prior.

    Parameters
    ----------
    inputs : WitnessTransitionInputs
        The inputs, for the active policy pin.
    prior : BoundaryPayload | None
        The parsed prior payload, when it parsed.

    Returns
    -------
    list[str]
        ``active-policy-missing``, ``active-policy-invalid`` or ``active-policy-stale``,
        or nothing.
    """
    active = inputs.active_policy_sha256
    if active is None:
        return ["active-policy-missing"]
    if not is_digest(active):
        return ["active-policy-invalid"]
    if prior is not None and prior.policy != active:
        return ["active-policy-stale"]
    return []


def assess_witness_transition(inputs: WitnessTransitionInputs) -> WitnessTransition:
    """Report the verdict for one offered witness policy boundary.

    Parameters
    ----------
    inputs : WitnessTransitionInputs
        The payloads, profiles, reviewed list, pins and approvals.

    Returns
    -------
    WitnessTransition
        UNASSESSED when any input is missing, stale, mismatched, unlisted or of mixed
        schemas; then WRONG_PRIOR, UNCHANGED, NO_TRANSITION, UPGRADE, DOWNGRADE_BLOCKED
        or REDUCED_ASSURANCE, in that order of precedence.
    """
    reasons: list[str] = []
    registry = collect(
        reasons, lambda: load_witness_registry(inputs.registry, inputs.registry_sha256)
    )
    prior = collect(reasons, lambda: parse_payload(inputs.prior, "prior"))
    offered = collect(reasons, lambda: parse_payload(inputs.offered, "offered"))
    old = collect(reasons, lambda: side_profile(inputs.old_profile, "old"))
    new = collect(reasons, lambda: side_profile(inputs.new_profile, "new"))
    reasons += _active(inputs, prior)
    schema = None
    if prior is not None and offered is not None:
        if prior.schema == offered.schema:
            schema = prior.schema
        else:
            reasons.append("schema-mixed")
    if prior is not None and old is not None and old[1] != prior.policy:
        reasons.append("old-profile-mismatch")
    if offered is not None and new is not None and new[1] != offered.policy:
        reasons.append("new-profile-mismatch")
    if registry is not None and prior is not None and prior.policy not in registry:
        reasons.append("old-policy-unlisted")
    if registry is not None and offered is not None and offered.policy not in registry:
        reasons.append("new-policy-unlisted")
    if reasons or prior is None or offered is None or old is None or new is None:
        return WitnessTransition(UNASSESSED, reasons=tuple(reasons), schema=schema)
    anchor = hashlib.sha256(inputs.prior).hexdigest()
    wrong = [
        code
        for code, differs in (
            ("prior-digest-mismatch", offered.previous != anchor),
            ("journal-changed", offered.journal != prior.journal),
            ("epoch-changed", offered.epoch != prior.epoch),
        )
        if differs
    ]
    if wrong:
        return WitnessTransition(WRONG_PRIOR, reasons=tuple(wrong), schema=schema)
    if prior.policy == offered.policy:
        return WitnessTransition(UNCHANGED, schema=schema)
    scope: dict[str, object] = {
        "journal": prior.journal,
        "epoch": prior.epoch,
        "prior": anchor,
        "old": prior.policy,
        "new": offered.policy,
        "registry": inputs.registry_sha256,
    }
    if inputs.transition != canonical_json_bytes(scope):
        missing = inputs.transition is None
        code = "transition-missing" if missing else "transition-not-scope"
        return WitnessTransition(NO_TRANSITION, reasons=(code,), schema=schema)
    losses = tuple(axis for axis in AXES if new[0].rank(axis) < old[0].rank(axis))
    if not losses:
        return WitnessTransition(UPGRADE, schema=schema)
    approval = {**scope, "kind": OWNER_REDUCED_ASSURANCE, "losses": list(losses)}
    if inputs.owner_approval != canonical_json_bytes(approval):
        missing = inputs.owner_approval is None
        code = "owner-approval-missing" if missing else "owner-approval-not-scope"
        return WitnessTransition(DOWNGRADE_BLOCKED, losses, (code,), schema)
    return WitnessTransition(REDUCED_ASSURANCE, losses=losses, schema=schema)

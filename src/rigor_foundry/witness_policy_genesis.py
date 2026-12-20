# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — offline witness first boundary, disabled

"""Assess the first anchor after a production genesis without opening the journal.

The genesis is a closed, policy-free object naming the journal, its epoch and the leaf.
An owner-held configuration binds the genesis digest to the initial policy and to the
reviewed list's digest. The first anchor must cite the genesis digest, keep its journal
and epoch, start at position 1 and carry exactly the configured policy; no transition
or reduced-assurance approval applies at this boundary. Only that exact case is reported
UNCHANGED, and only structurally. A transition prior that is a genesis is never routed
here, and a genesis is never routed through the transition verdict.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .witness_policy_inputs import (
    ANCHOR_SCHEMA,
    GENESIS_CONFIG_SCHEMA,
    GENESIS_DRAFT_SCHEMA,
    GENESIS_SCHEMA,
    LEAF,
    NO_TRANSITION,
    UNASSESSED,
    UNCHANGED,
    WRONG_PRIOR,
    BoundaryPayload,
    WitnessPolicyError,
    WitnessTransition,
    canonical_value,
    collect,
    is_digest,
    is_journal,
    is_position,
    load_witness_registry,
    parse_payload,
    side_profile,
)


@dataclass(frozen=True)
class WitnessGenesisInputs:
    """Everything one first-boundary assessment reads, all from independent sources.

    Attributes
    ----------
    genesis : bytes | None
        The independently retained canonical genesis, or ``None`` when it is missing.
    config : bytes | None
        The owner-held canonical genesis configuration, or ``None`` when it is missing.
    offered : bytes
        The canonical first anchor payload.
    profile : bytes
        The canonical profile of the configured initial policy.
    registry : bytes
        The reviewed list of profile digests, canonical, with at most one final newline.
    registry_sha256 : str
        The list's digest from the independently pinned release policy.
    transition : bytes | None, default=None
        Must be absent: no transition applies at the first boundary.
    owner_approval : bytes | None, default=None
        Must be absent: no reduced-assurance approval applies at the first boundary.
    """

    genesis: bytes | None
    config: bytes | None
    offered: bytes
    profile: bytes
    registry: bytes
    registry_sha256: str
    transition: bytes | None = None
    owner_approval: bytes | None = None


@dataclass(frozen=True)
class _Genesis:
    """The members of a production genesis."""

    journal: str
    epoch: int


@dataclass(frozen=True)
class _Config:
    """The digests an owner-held genesis configuration binds."""

    genesis: str
    policy: str
    registry: str


def _genesis(data: bytes | None) -> _Genesis:
    """Parse the closed production genesis.

    Parameters
    ----------
    data : bytes | None
        The canonical genesis bytes, or ``None``.

    Returns
    -------
    _Genesis
        The journal and epoch.

    Raises
    ------
    WitnessPolicyError
        With ``genesis-missing``, ``-unreadable``, ``-noncanonical``, ``-malformed`` or
        ``prior-genesis-draft``.
    """
    if data is None:
        raise WitnessPolicyError("genesis-missing")
    value = canonical_value(data, "genesis")
    if isinstance(value, dict) and value.get("schema") == GENESIS_DRAFT_SCHEMA:
        raise WitnessPolicyError("prior-genesis-draft")
    if not isinstance(value, dict) or set(value) != {
        "epoch",
        "journal_instance",
        "leaf",
        "schema",
    }:
        raise WitnessPolicyError("genesis-malformed")
    journal, epoch = value["journal_instance"], value["epoch"]
    if (
        value["schema"] == GENESIS_SCHEMA
        and value["leaf"] == LEAF
        and is_journal(journal)
        and is_position(epoch)
    ):
        return _Genesis(journal, epoch)
    raise WitnessPolicyError("genesis-malformed")


def _config(data: bytes | None) -> _Config:
    """Parse the closed owner-held genesis configuration.

    Parameters
    ----------
    data : bytes | None
        The canonical configuration bytes, or ``None``.

    Returns
    -------
    _Config
        The genesis, initial policy and list digests.

    Raises
    ------
    WitnessPolicyError
        With ``config-missing``, ``-unreadable``, ``-noncanonical`` or ``-malformed``.
    """
    if data is None:
        raise WitnessPolicyError("config-missing")
    value = canonical_value(data, "config")
    members = {"genesis_sha256", "policy_sha256", "registry_sha256", "schema"}
    if not isinstance(value, dict) or set(value) != members:
        raise WitnessPolicyError("config-malformed")
    genesis, policy, registry = (
        value["genesis_sha256"],
        value["policy_sha256"],
        value["registry_sha256"],
    )
    if (
        value["schema"] == GENESIS_CONFIG_SCHEMA
        and is_digest(genesis)
        and is_digest(policy)
        and is_digest(registry)
    ):
        return _Config(genesis, policy, registry)
    raise WitnessPolicyError("config-malformed")


def _cross(
    inputs: WitnessGenesisInputs,
    parsed: tuple[_Genesis | None, _Config | None],
    registry: frozenset[str] | None,
    profile: str | None,
) -> list[str]:
    """Return the disagreements between the configuration and the independent inputs.

    Parameters
    ----------
    inputs : WitnessGenesisInputs
        The inputs, for the genesis bytes and the independent list pin.
    parsed : tuple[_Genesis | None, _Config | None]
        The parsed genesis and configuration, each when it parsed.
    registry : frozenset[str] | None
        The loaded reviewed list, when it loaded.
    profile : str | None
        The digest of the supplied profile, when it parsed.

    Returns
    -------
    list[str]
        ``config-genesis-mismatch``, ``config-registry-mismatch``,
        ``genesis-policy-unlisted`` and ``new-profile-mismatch``, as they apply.
    """
    genesis, config = parsed
    if config is None:
        return []
    reasons = []
    digest = None if inputs.genesis is None else hashlib.sha256(inputs.genesis).hexdigest()
    if genesis is not None and digest != config.genesis:
        reasons.append("config-genesis-mismatch")
    if config.registry != inputs.registry_sha256:
        reasons.append("config-registry-mismatch")
    if registry is not None and config.policy not in registry:
        reasons.append("genesis-policy-unlisted")
    if profile is not None and profile != config.policy:
        reasons.append("new-profile-mismatch")
    return reasons


def _wrong(genesis: _Genesis, digest: str, offered: BoundaryPayload) -> tuple[str, ...]:
    """Return the ways the first anchor does not continue the genesis.

    Parameters
    ----------
    genesis : _Genesis
        The parsed genesis.
    digest : str
        The SHA-256 of the genesis bytes.
    offered : BoundaryPayload
        The parsed first anchor.

    Returns
    -------
    tuple[str, ...]
        ``prior-digest-mismatch``, ``journal-changed``, ``epoch-changed`` and
        ``first-not-one``, as they apply.
    """
    return tuple(
        code
        for code, differs in (
            ("prior-digest-mismatch", offered.previous != digest),
            ("journal-changed", offered.journal != genesis.journal),
            ("epoch-changed", offered.epoch != genesis.epoch),
            ("first-not-one", offered.first != 1),
        )
        if differs
    )


def assess_witness_genesis(inputs: WitnessGenesisInputs) -> WitnessTransition:
    """Report the structural verdict for the first anchor after a genesis.

    Parameters
    ----------
    inputs : WitnessGenesisInputs
        The genesis, configuration, first anchor, profile, reviewed list and pin.

    Returns
    -------
    WitnessTransition
        UNASSESSED for a missing, malformed, non-canonical, draft, disagreeing, unlisted
        or mismatched input or any supplied approval; then WRONG_PRIOR; then
        NO_TRANSITION ``genesis-policy-change``; otherwise UNCHANGED.
    """
    reasons: list[str] = []
    genesis = collect(reasons, lambda: _genesis(inputs.genesis))
    config = collect(reasons, lambda: _config(inputs.config))
    registry = collect(
        reasons, lambda: load_witness_registry(inputs.registry, inputs.registry_sha256)
    )
    offered = collect(reasons, lambda: parse_payload(inputs.offered, "offered"))
    profile = collect(reasons, lambda: side_profile(inputs.profile, "new"))
    if offered is not None and offered.schema != ANCHOR_SCHEMA:
        reasons.append("offered-schema")
    if inputs.transition is not None or inputs.owner_approval is not None:
        reasons.append("genesis-approval-supplied")
    reasons += _cross(inputs, (genesis, config), registry, None if profile is None else profile[1])
    schema = None if offered is None else offered.schema
    if reasons or genesis is None or config is None or offered is None or inputs.genesis is None:
        return WitnessTransition(UNASSESSED, reasons=tuple(reasons), schema=schema)
    wrong = _wrong(genesis, hashlib.sha256(inputs.genesis).hexdigest(), offered)
    if wrong:
        return WitnessTransition(WRONG_PRIOR, reasons=wrong, schema=schema)
    if offered.policy != config.policy:
        return WitnessTransition(NO_TRANSITION, reasons=("genesis-policy-change",), schema=schema)
    return WitnessTransition(UNCHANGED, schema=schema)

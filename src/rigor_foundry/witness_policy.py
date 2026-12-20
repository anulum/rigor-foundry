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
list of the profile digests it will assess; the list is empty and its digest is pinned
here. A transition between profiles is reported as one verdict. Any loss on any axis
is a reduction that needs a distinct owner approval of reduced assurance.

The module is disabled: nothing in RIGOR calls it, and no verdict adopts, persists or
authorises a policy. Transition and owner approvals are compared structurally with the
scope they must name. Their signatures are not verified here, and every result says
so in ``approvals``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from importlib import resources
from typing import Final, TypeVar

from .jcs import CanonicalJsonError, canonical_json_bytes, load_json_document

WITNESS_POLICIES_RESOURCE: Final = "witness_policies.v1.json"
WITNESS_POLICIES_SHA256: Final = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
APPROVALS_STRUCTURAL: Final = "structural-unverified"
OWNER_REDUCED_ASSURANCE: Final = "owner_reduced_assurance"
PAYLOAD_SCHEMA: Final = "uwg.witness.draft1"
GENESIS_SCHEMA: Final = "uwg.genesis.draft1"

UNASSESSED: Final = "UNASSESSED"
WRONG_PRIOR: Final = "WRONG_PRIOR"
UNCHANGED: Final = "UNCHANGED"
NO_TRANSITION: Final = "NO_TRANSITION"
UPGRADE: Final = "UPGRADE"
DOWNGRADE_BLOCKED: Final = "DOWNGRADE_BLOCKED"
REDUCED_ASSURANCE: Final = "REDUCED_ASSURANCE"

_ORDER: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    ("host_proof", ("local_only", "owner_enrolled", "attested")),
    ("placement", ("local", "separate")),
    ("service_key", ("software", "hardware")),
    ("witness_key", ("software", "hardware")),
)
AXES: Final = tuple(axis for axis, _ in _ORDER)
_DIGEST: Final = re.compile("[0-9a-f]{64}")
_Read = TypeVar("_Read")


class WitnessPolicyError(ValueError):
    """A witness policy input could not be assessed.

    Parameters
    ----------
    code : str
        The reason code reported for the input.
    """

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class WitnessProfile:
    """One offline witness policy profile.

    Attributes
    ----------
    host_proof : str
        ``local_only``, ``owner_enrolled`` or ``attested``.
    placement : str
        ``local`` or ``separate``.
    service_key : str
        ``software`` or ``hardware`` custody of the service key.
    witness_key : str
        ``software`` or ``hardware`` custody of the witness key.
    """

    host_proof: str
    placement: str
    service_key: str
    witness_key: str

    def rank(self, axis: str) -> int:
        """Return this profile's position on one axis, lowest assurance first.

        Parameters
        ----------
        axis : str
            One of ``AXES``.

        Returns
        -------
        int
            The index of the chosen value in the axis order.
        """
        chosen = {
            "host_proof": self.host_proof,
            "placement": self.placement,
            "service_key": self.service_key,
            "witness_key": self.witness_key,
        }[axis]
        return dict(_ORDER)[axis].index(chosen)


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
        The active policy digest from the last accepted boundary or the external genesis
        configuration, or ``None`` when the host has none.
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


@dataclass(frozen=True)
class WitnessTransition:
    """One reported verdict; never an adoption.

    Attributes
    ----------
    verdict : str
        One of the seven verdict names.
    losses : tuple[str, ...], default=()
        The sorted axes the new profile loses, for a reduction.
    reasons : tuple[str, ...], default=()
        The reason codes behind an UNASSESSED, WRONG_PRIOR, NO_TRANSITION or
        DOWNGRADE_BLOCKED verdict.
    """

    verdict: str
    losses: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()

    @property
    def approvals(self) -> str:
        """Return how approvals were checked: always only against their scope.

        Returns
        -------
        str
            ``structural-unverified``; no approval signature is verified here.
        """
        return APPROVALS_STRUCTURAL


@dataclass(frozen=True)
class _Payload:
    """The members of a boundary payload that the assessment reads."""

    journal: str
    epoch: int
    previous: str
    policy: str


def _is_digest(value: object) -> bool:
    """Return whether a value is a lowercase hex SHA-256 digest.

    Parameters
    ----------
    value : object
        The candidate.

    Returns
    -------
    bool
        ``True`` for a string of 64 lowercase hex digits.
    """
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _canonical(data: object, code: str) -> object:
    """Parse bytes that must be exactly the RFC 8785 form of their value.

    Parameters
    ----------
    data : object
        The offered bytes.
    code : str
        The prefix of the reason codes.

    Returns
    -------
    object
        The parsed value.

    Raises
    ------
    WitnessPolicyError
        With ``<code>-unreadable`` or ``<code>-noncanonical``.
    """
    if type(data) is not bytes:
        raise WitnessPolicyError(f"{code}-unreadable")
    try:
        value = load_json_document(data, label=code)
        canonical = canonical_json_bytes(value)
    except CanonicalJsonError as error:
        raise WitnessPolicyError(f"{code}-unreadable") from error
    if canonical != data:
        raise WitnessPolicyError(f"{code}-noncanonical")
    return value


def load_witness_registry(data: bytes, expected_sha256: str) -> frozenset[str]:
    """Load a reviewed list of witness profile digests held to an independent pin.

    Parameters
    ----------
    data : bytes
        The list: canonical RFC 8785 bytes, with at most one final newline.
    expected_sha256 : str
        The list's digest from the independently pinned release policy.

    Returns
    -------
    frozenset[str]
        The reviewed profile digests.

    Raises
    ------
    WitnessPolicyError
        With a ``registry-`` reason when the pin is malformed or unmatched, or the list
        is not a canonical sorted array of unique digests.
    """
    if not _is_digest(expected_sha256):
        raise WitnessPolicyError("registry-pin-invalid")
    body = data[:-1] if type(data) is bytes and data.endswith(b"\n") else data
    if type(body) is not bytes or hashlib.sha256(body).hexdigest() != expected_sha256:
        raise WitnessPolicyError("registry-pin-mismatch")
    digests = _canonical(body, "registry")
    if (
        not isinstance(digests, list)
        or not all(_is_digest(item) for item in digests)
        or digests != sorted(set(digests))
    ):
        raise WitnessPolicyError("registry-malformed")
    return frozenset(digests)


def packaged_witness_registry() -> frozenset[str]:
    """Return RIGOR's committed reviewed list, held to its pinned digest.

    Returns
    -------
    frozenset[str]
        The reviewed profile digests, none today.
    """
    data = resources.files("rigor_foundry").joinpath(WITNESS_POLICIES_RESOURCE).read_bytes()
    return load_witness_registry(data, WITNESS_POLICIES_SHA256)


def parse_witness_profile(data: bytes) -> WitnessProfile:
    """Parse one canonical witness policy profile.

    Parameters
    ----------
    data : bytes
        The profile's canonical RFC 8785 bytes, whose SHA-256 is the policy digest.

    Returns
    -------
    WitnessProfile
        The profile. ``separate`` with ``local_only`` parses; the evidence checks report
        it.

    Raises
    ------
    WitnessPolicyError
        With ``profile-unreadable``, ``profile-noncanonical`` or ``profile-malformed``.
    """
    value = _canonical(data, "profile")
    if not isinstance(value, dict) or set(value) != set(AXES):
        raise WitnessPolicyError("profile-malformed")
    for axis, allowed in _ORDER:
        if type(value[axis]) is not str or value[axis] not in allowed:
            raise WitnessPolicyError("profile-malformed")
    return WitnessProfile(
        host_proof=value["host_proof"],
        placement=value["placement"],
        service_key=value["service_key"],
        witness_key=value["witness_key"],
    )


def _payload(data: bytes, side: str) -> _Payload:
    """Parse the members of one canonical boundary payload that the assessment reads.

    Parameters
    ----------
    data : bytes
        The payload's canonical RFC 8785 bytes.
    side : str
        ``prior`` or ``offered``, the prefix of the reason codes.

    Returns
    -------
    _Payload
        The journal, epoch, preceding digest and policy digest.

    Raises
    ------
    WitnessPolicyError
        When the payload is unreadable, non-canonical, the genesis object, of another
        schema or missing a member of the right type.
    """
    value = _canonical(data, side)
    if not isinstance(value, dict):
        raise WitnessPolicyError(f"{side}-malformed")
    if value.get("schema") == GENESIS_SCHEMA:
        raise WitnessPolicyError(f"{side}-genesis-unsupported")
    if value.get("schema") != PAYLOAD_SCHEMA:
        raise WitnessPolicyError(f"{side}-schema")
    journal, epoch = value.get("journal_instance"), value.get("epoch")
    previous, policy = value.get("previous_sha256"), value.get("policy_sha256")
    if (
        type(journal) is not str
        or not journal
        or type(epoch) is not int
        or not _is_digest(previous)
        or not _is_digest(policy)
    ):
        raise WitnessPolicyError(f"{side}-malformed")
    return _Payload(journal, epoch, str(previous), str(policy))


def _profile(data: bytes, side: str) -> tuple[WitnessProfile, str]:
    """Parse one side's profile and return it with its policy digest.

    Parameters
    ----------
    data : bytes
        The profile's canonical bytes.
    side : str
        ``old`` or ``new``, the prefix of the reason codes.

    Returns
    -------
    tuple[WitnessProfile, str]
        The profile and the SHA-256 of its canonical bytes.

    Raises
    ------
    WitnessPolicyError
        With the profile reason prefixed by the side.
    """
    try:
        profile = parse_witness_profile(data)
    except WitnessPolicyError as error:
        raise WitnessPolicyError(f"{side}-{error.code}") from error
    return profile, hashlib.sha256(data).hexdigest()


def _read(reasons: list[str], read: Callable[[], _Read]) -> _Read | None:
    """Run one independent read, recording its reason code instead of raising.

    Parameters
    ----------
    reasons : list[str]
        The reason codes gathered so far, extended in place.
    read : Callable[[], _Read]
        The read.

    Returns
    -------
    _Read | None
        The value read, or ``None`` after recording the reason.
    """
    try:
        return read()
    except WitnessPolicyError as error:
        reasons.append(error.code)
        return None


def _active(inputs: WitnessTransitionInputs, prior: _Payload | None) -> list[str]:
    """Return the reasons the host's active policy pin cannot anchor the prior.

    Parameters
    ----------
    inputs : WitnessTransitionInputs
        The inputs, for the active policy pin.
    prior : _Payload | None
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
    if not _is_digest(active):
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
        UNASSESSED when any input is missing, stale, mismatched or unlisted; then
        WRONG_PRIOR, UNCHANGED, NO_TRANSITION, UPGRADE, DOWNGRADE_BLOCKED or
        REDUCED_ASSURANCE, in that order of precedence.
    """
    reasons: list[str] = []
    registry = _read(
        reasons, lambda: load_witness_registry(inputs.registry, inputs.registry_sha256)
    )
    prior = _read(reasons, lambda: _payload(inputs.prior, "prior"))
    offered = _read(reasons, lambda: _payload(inputs.offered, "offered"))
    old = _read(reasons, lambda: _profile(inputs.old_profile, "old"))
    new = _read(reasons, lambda: _profile(inputs.new_profile, "new"))
    reasons += _active(inputs, prior)
    if prior is not None and old is not None and old[1] != prior.policy:
        reasons.append("old-profile-mismatch")
    if offered is not None and new is not None and new[1] != offered.policy:
        reasons.append("new-profile-mismatch")
    if registry is not None and prior is not None and prior.policy not in registry:
        reasons.append("old-policy-unlisted")
    if registry is not None and offered is not None and offered.policy not in registry:
        reasons.append("new-policy-unlisted")
    if reasons or prior is None or offered is None or old is None or new is None:
        return WitnessTransition(UNASSESSED, reasons=tuple(reasons))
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
        return WitnessTransition(WRONG_PRIOR, reasons=tuple(wrong))
    if prior.policy == offered.policy:
        return WitnessTransition(UNCHANGED)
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
        return WitnessTransition(NO_TRANSITION, reasons=(code,))
    losses = tuple(axis for axis in AXES if new[0].rank(axis) < old[0].rank(axis))
    if not losses:
        return WitnessTransition(UPGRADE)
    approval = {**scope, "kind": OWNER_REDUCED_ASSURANCE, "losses": list(losses)}
    if inputs.owner_approval != canonical_json_bytes(approval):
        missing = inputs.owner_approval is None
        code = "owner-approval-missing" if missing else "owner-approval-not-scope"
        return WitnessTransition(DOWNGRADE_BLOCKED, losses=losses, reasons=(code,))
    return WitnessTransition(REDUCED_ASSURANCE, losses=losses)

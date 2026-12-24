# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — offline witness policy inputs, disabled

"""Parse the closed inputs of the offline witness policy verdicts.

The transition and first-boundary verdicts share these parsers: the reviewed list of
profile digests, held to an independent pin; the four-axis profiles; and the boundary
payloads of the rehearsal and anchor formats. Journal names are 1 to 128 bytes of
printable ASCII without spaces, epochs and positions are exact integers from 1 to
2**53 - 1, and the leaf is fixed. Nothing in RIGOR calls these verdicts.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from importlib import resources
from typing import Final, TypeGuard, TypeVar

from .jcs import MAX_SAFE_INTEGER, CanonicalJsonError, canonical_json_bytes, load_json_document

WITNESS_POLICIES_RESOURCE: Final = "witness_policies.v1.json"
WITNESS_POLICIES_SHA256: Final = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
APPROVALS_STRUCTURAL: Final = "structural-unverified"
OWNER_REDUCED_ASSURANCE: Final = "owner_reduced_assurance"
DRAFT_SCHEMA: Final = "uwg.witness.draft1"
ANCHOR_SCHEMA: Final = "uwg.anchor.v1"
GENESIS_DRAFT_SCHEMA: Final = "uwg.genesis.draft1"
GENESIS_SCHEMA: Final = "uwg.genesis.v1"
GENESIS_CONFIG_SCHEMA: Final = "uwg.genesis-config.v1"
LEAF: Final = "uwg.event.v1.jcs-sha256"

UNASSESSED: Final = "UNASSESSED"
WRONG_PRIOR: Final = "WRONG_PRIOR"
UNCHANGED: Final = "UNCHANGED"
NO_TRANSITION: Final = "NO_TRANSITION"
UPGRADE: Final = "UPGRADE"
DOWNGRADE_BLOCKED: Final = "DOWNGRADE_BLOCKED"
REDUCED_ASSURANCE: Final = "REDUCED_ASSURANCE"

ORDER: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    ("host_proof", ("local_only", "owner_enrolled", "attested")),
    ("placement", ("local", "separate")),
    ("service_key", ("software", "hardware")),
    ("witness_key", ("software", "hardware")),
)
AXES: Final = tuple(axis for axis, _ in ORDER)
_DIGEST: Final = re.compile("[0-9a-f]{64}")
_JOURNAL: Final = re.compile("[!-~]{1,128}")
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
        order: dict[str, tuple[str, ...]] = dict(ORDER)
        return order[axis].index(chosen)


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
    schema : str | None, default=None
        The payload schema assessed, so a rehearsal verdict is never taken for an
        anchor; ``None`` when the payloads did not parse to one schema.
    """

    verdict: str
    losses: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    schema: str | None = None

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
class BoundaryPayload:
    """The members of a boundary payload that the verdicts read.

    Attributes
    ----------
    schema : str
        The rehearsal or anchor payload schema.
    journal : str
        The journal instance.
    epoch : int
        The journal epoch.
    first : int
        The first position of the interval.
    seq : int
        The last position of the interval.
    previous : str
        The digest of the preceding payload or of the genesis.
    policy : str
        The policy digest the payload names.
    """

    schema: str
    journal: str
    epoch: int
    first: int
    seq: int
    previous: str
    policy: str


def is_digest(value: object) -> TypeGuard[str]:
    """Return whether a value is a lowercase hex SHA-256 digest.

    Parameters
    ----------
    value : object
        The candidate.

    Returns
    -------
    TypeGuard[str]
        ``True`` for a string of 64 lowercase hex digits.
    """
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def is_journal(value: object) -> TypeGuard[str]:
    """Return whether a value is an enrolled journal name: 1 to 128 bytes of 0x21-0x7E.

    Parameters
    ----------
    value : object
        The candidate.

    Returns
    -------
    TypeGuard[str]
        ``True`` for printable ASCII without spaces, 1 to 128 characters long.
    """
    return type(value) is str and _JOURNAL.fullmatch(value) is not None


def is_position(value: object) -> TypeGuard[int]:
    """Return whether a value is an exact integer from 1 to 2**53 - 1.

    Parameters
    ----------
    value : object
        The candidate epoch or position.

    Returns
    -------
    TypeGuard[int]
        ``True`` for an ``int`` in range; a boolean is not one.
    """
    return type(value) is int and 1 <= value <= MAX_SAFE_INTEGER


def canonical_value(data: object, code: str) -> object:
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
    if not is_digest(expected_sha256):
        raise WitnessPolicyError("registry-pin-invalid")
    body = data[:-1] if type(data) is bytes and data.endswith(b"\n") else data
    if type(body) is not bytes or hashlib.sha256(body).hexdigest() != expected_sha256:
        raise WitnessPolicyError("registry-pin-mismatch")
    digests = canonical_value(body, "registry")
    if (
        not isinstance(digests, list)
        or not all(is_digest(item) for item in digests)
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
    value = canonical_value(data, "profile")
    if not isinstance(value, dict) or set(value) != set(AXES):
        raise WitnessPolicyError("profile-malformed")
    for axis, allowed in ORDER:
        if type(value[axis]) is not str or value[axis] not in allowed:
            raise WitnessPolicyError("profile-malformed")
    return WitnessProfile(
        host_proof=value["host_proof"],
        placement=value["placement"],
        service_key=value["service_key"],
        witness_key=value["witness_key"],
    )


def side_profile(data: bytes, side: str) -> tuple[WitnessProfile, str]:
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


def parse_payload(data: bytes, side: str) -> BoundaryPayload:
    """Parse the members of one canonical boundary payload that the verdicts read.

    Parameters
    ----------
    data : bytes
        The payload's canonical RFC 8785 bytes.
    side : str
        ``prior`` or ``offered``, the prefix of the reason codes.

    Returns
    -------
    BoundaryPayload
        The schema, journal, epoch, interval, preceding digest and policy digest.

    Raises
    ------
    WitnessPolicyError
        When the payload is unreadable, non-canonical, a genesis object, of another
        schema, or has a member out of bounds or an empty interval.
    """
    value = canonical_value(data, side)
    if not isinstance(value, dict):
        raise WitnessPolicyError(f"{side}-malformed")
    schema = value.get("schema")
    if schema in (GENESIS_DRAFT_SCHEMA, GENESIS_SCHEMA):
        raise WitnessPolicyError(f"{side}-genesis-unsupported")
    if schema not in (DRAFT_SCHEMA, ANCHOR_SCHEMA):
        raise WitnessPolicyError(f"{side}-schema")
    name = DRAFT_SCHEMA if schema == DRAFT_SCHEMA else ANCHOR_SCHEMA
    journal, epoch = value.get("journal_instance"), value.get("epoch")
    first, seq = value.get("first"), value.get("seq")
    previous, policy = value.get("previous_sha256"), value.get("policy_sha256")
    if (
        is_journal(journal)
        and is_position(epoch)
        and value.get("leaf") == LEAF
        and is_position(first)
        and is_position(seq)
        and first <= seq
        and is_digest(previous)
        and is_digest(policy)
    ):
        return BoundaryPayload(name, journal, epoch, first, seq, previous, policy)
    raise WitnessPolicyError(f"{side}-malformed")


def collect(reasons: list[str], read: Callable[[], _Read]) -> _Read | None:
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

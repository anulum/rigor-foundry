# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the people who may review a standards assessment
"""Resolve reviewers and the makers of a commit to the people of a reviewer roster.

A ``rigor.standards.reviewer-roster.v1`` roster lists people. Each has an
identifier, the identities they appear under (reviewer identifiers, names, email
addresses, seats, the SSH fingerprints of their signing keys) and the key
identifiers of the review trust policy that sign their reviews. Identities are
compared case-folded. One identity and one key identifier belong to at most one
person; the trust policy holds one public key under one key identifier and must
not enrol a key to anyone else. A review can therefore be attributed to one
person only, and one person cannot count twice under two aliases.

The makers of the audited commit are excluded from reviewing it: every identity
the commit records and every signer of it. The names a commit records are its
author's own assertion, so only a signature attributes it: an unsigned commit,
or one with any signature that cannot be attributed, leaves no reviewer of it
independent. An SSH signer is found by its public key, in the trust policy or by
fingerprint among the identities; any other or unreadable signature cannot be
attributed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final, cast

from .jcs import load_json_document
from .verification_policy import OfflineTrustPolicy

REVIEWER_ROSTER_SCHEMA: Final = "rigor.standards.reviewer-roster.v1"
_SSH_ARMOUR: Final = ("-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----")
_SSH_ED25519: Final = b"ssh-ed25519"


@dataclass(frozen=True)
class Person:
    """One person of the roster: identifier, case-folded identities and review keys."""

    person_id: str
    identities: frozenset[str]
    key_ids: frozenset[str]


@dataclass(frozen=True)
class Makers:
    """The people a commit's makers resolve to, and why it cannot be attributed, if so.

    ``unattributed`` is ``""`` when every signature names a roster person, and
    otherwise says why the commit's makers are not known.
    """

    person_ids: frozenset[str]
    unattributed: str


def _strings(value: object, field: str, *, allow_empty: bool) -> tuple[str, ...]:
    """Return a list of distinct non-empty strings, or refuse."""
    if not isinstance(value, list):
        raise ValueError(f"{field} must be a list")
    items = cast(list[object], value)
    if not all(isinstance(item, str) and item.strip() for item in items):
        raise ValueError(f"{field} must hold non-empty strings")
    strings = tuple(cast(list[str], items))
    if len(set(strings)) != len(strings) or (not strings and not allow_empty):
        raise ValueError(f"{field} must hold distinct strings and at least one")
    return strings


def _ssh_string(data: bytes, offset: int) -> tuple[bytes, int]:
    """Return one SSH wire-format string and the offset after it."""
    if offset + 4 > len(data):
        raise ValueError("truncated SSH string")
    length = int.from_bytes(data[offset : offset + 4], "big")
    end = offset + 4 + length
    if end > len(data):
        raise ValueError("truncated SSH string")
    return data[offset + 4 : end], end


def ssh_signer_key(signature: str) -> bytes | None:
    """Return the public-key blob of an armoured SSH signature, or ``None``.

    Parameters
    ----------
    signature : str
        A commit's armoured signature, as Git stores it.

    Returns
    -------
    bytes | None
        The signer's SSH public-key blob; ``None`` for any other kind of
        signature or an unreadable one. The signature itself is not verified:
        the signer is only being identified, to exclude them.
    """
    lines = [line.strip() for line in signature.strip().splitlines()]
    if len(lines) < 3 or (lines[0], lines[-1]) != _SSH_ARMOUR:
        return None
    try:
        data = base64.b64decode("".join(lines[1:-1]), validate=True)
        if data[:6] != b"SSHSIG":
            return None
        blob, _end = _ssh_string(data, 10)
    except (binascii.Error, ValueError):
        return None
    return blob


def ssh_fingerprint(blob: bytes) -> str:
    """Return the ``SHA256:`` fingerprint OpenSSH prints for a public-key blob."""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


@dataclass(frozen=True)
class ReviewerRoster:
    """Every person of one roster, and the SHA-256 of its exact bytes."""

    people: tuple[Person, ...]
    sha256: str

    def person_for(self, identity: str) -> Person | None:
        """Return the person one identity names, or ``None``."""
        folded = identity.casefold()
        return next((person for person in self.people if folded in person.identities), None)

    def owner_of_key(self, key_id: str) -> Person | None:
        """Return the person a review key identifier belongs to, or ``None``."""
        return next((person for person in self.people if key_id in person.key_ids), None)

    def check_policy(self, policy: OfflineTrustPolicy) -> None:
        """Refuse a trust policy that enrols a key to someone other than its roster person.

        The policy itself refuses one public key under two key identifiers, and the
        roster gives each key identifier to one person, so one key's bytes always
        belong to one person.

        Raises
        ------
        ValueError
            When a key enrolled to an identity belongs to a person without it.
        """
        for item in policy.keys:
            person = self.owner_of_key(item.key.key_id)
            enrolled = item.enrolled_identity
            if (
                person is not None
                and enrolled is not None
                and enrolled.casefold() not in person.identities
            ):
                raise ValueError(
                    f"key {item.key.key_id} is enrolled to {enrolled}, not to {person.person_id}"
                )

    def makers(
        self, identities: Iterable[str], signatures: Sequence[str], policy: OfflineTrustPolicy
    ) -> Makers:
        """Return the people a commit's makers resolve to.

        Parameters
        ----------
        identities : Iterable[str]
            Every identity the commit records, and the assessor.
        signatures : Sequence[str]
            The commit's armoured signatures; none for an unsigned commit.
        policy : OfflineTrustPolicy
            The review trust policy, whose key bytes identify an SSH signer.

        Returns
        -------
        Makers
            The people any identity or signer resolves to, and, for an unsigned
            commit or a signer no person can be found for, why the makers are not
            known. An identity of no person names no reviewer, so it needs no
            exclusion.
        """
        excluded = set(identities)
        unattributed = "" if signatures else "the commit is unsigned"
        for signature in signatures:
            blob = ssh_signer_key(signature)
            signer = None if blob is None else self._signer(blob, policy)
            if signer is None:
                unattributed = "a signer of the commit is no person of the roster"
            else:
                excluded.add(signer)
        people = {person.person_id for item in excluded if (person := self.person_for(item))}
        return Makers(frozenset(people), unattributed)

    def _signer(self, blob: bytes, policy: OfflineTrustPolicy) -> str | None:
        """Return an identity naming the person whose SSH key made a signature."""
        try:
            name, offset = _ssh_string(blob, 0)
            raw = _ssh_string(blob, offset)[0] if name == _SSH_ED25519 else b""
        except ValueError:
            return None
        for item in policy.keys:
            person = self.owner_of_key(item.key.key_id)
            if raw and person is not None and item.key.public_key_hex == raw.hex():
                return person.person_id
        fingerprint = ssh_fingerprint(blob)
        return fingerprint if self.person_for(fingerprint) is not None else None


def _person(raw: object, index: int) -> Person:
    """Return one roster person, or refuse its shape."""
    field = f"people[{index}]"
    if not isinstance(raw, dict) or set(raw) != {"person_id", "identities", "key_ids"}:
        raise ValueError(f"{field} must have exactly person_id, identities and key_ids")
    entry = cast(dict[str, object], raw)
    person_id = entry["person_id"]
    if not isinstance(person_id, str) or not person_id.strip():
        raise ValueError(f"{field}.person_id must be a non-empty string")
    identities = _strings(entry["identities"], f"{field}.identities", allow_empty=True)
    key_ids = _strings(entry["key_ids"], f"{field}.key_ids", allow_empty=True)
    folded = {person_id.casefold(), *(identity.casefold() for identity in identities)}
    return Person(person_id, frozenset(folded), frozenset(key_ids))


def parse_reviewer_roster(data: bytes) -> ReviewerRoster:
    """Return the people of a reviewer roster.

    Parameters
    ----------
    data : bytes
        The roster exactly as read.

    Returns
    -------
    ReviewerRoster
        Its people and the SHA-256 of the bytes.

    Raises
    ------
    ValueError
        When the document is not a roster, a field is malformed, or one person
        identifier, identity or key identifier belongs to two people.
    """
    document = load_json_document(data, label="reviewer roster")
    if not isinstance(document, dict) or set(document) != {"schema_version", "people"}:
        raise ValueError("the reviewer roster must have exactly schema_version and people")
    if document["schema_version"] != REVIEWER_ROSTER_SCHEMA:
        raise ValueError(f"the reviewer roster's schema_version is not {REVIEWER_ROSTER_SCHEMA}")
    raw_people = document["people"]
    if not isinstance(raw_people, list):
        raise ValueError("the reviewer roster's people must be a list")
    people = tuple(_person(raw, index) for index, raw in enumerate(cast(list[object], raw_people)))
    seen_identities: dict[str, str] = {}
    seen_keys: dict[str, str] = {}
    for person in people:
        for identity in person.identities:
            owner = seen_identities.setdefault(identity, person.person_id)
            if owner != person.person_id:
                raise ValueError(
                    f"identity {identity!r} belongs to {owner} and {person.person_id}"
                )
        for key_id in person.key_ids:
            owner = seen_keys.setdefault(key_id, person.person_id)
            if owner != person.person_id:
                raise ValueError(f"key {key_id} belongs to {owner} and {person.person_id}")
    return ReviewerRoster(people, hashlib.sha256(data).hexdigest())

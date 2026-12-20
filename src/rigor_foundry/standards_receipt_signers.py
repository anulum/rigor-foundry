# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt signers

"""Authenticate the signature on an ORDINANTIA regeneration receipt, failing closed.

A receipt's payload is signed with Ed25519 under RIGOR's versioned, domain-separated
message (:func:`rigor_foundry.trust.ed25519_signature_message`) over the SHA-256 of the
payload's RFC 8785 canonical bytes, which RIGOR recomputes from the payload it receives.
The signer's authority has two independent sources, and a missing one refuses:

- the review trust policy (:class:`OfflineTrustPolicy`), whose key must be active when the
  receipt was captured and not revoked when the audit runs;
- the receipt signer roster committed in RIGOR, held to its pinned digest, which enrols a
  key for this role by identifier and key bytes, and shares no key with the reviewer
  roster, by identifier or by bytes.

The committed roster is empty, so no receipt is authorised yet.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from importlib import resources
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .jcs import jcs_sha256, load_json_document
from .model_primitives import require_identifier
from .standards_reviewer_roster import ReviewerRoster
from .trust import ED25519_PUBLIC_KEY_HEX_LENGTH, ed25519_signature_message, require_lower_hex
from .verification_policy import OfflineTrustPolicy

RECEIPT_SIGNATURE_DOMAIN: Final = "rigor-foundry.ordinantia-regeneration-receipt.v1"
SIGNER_ROSTER_SCHEMA: Final = "rigor.standards.ordinantia-receipt-signers.v1"
RECEIPT_SIGNERS_RESOURCE: Final = "ordinantia_receipt_signers.json"
RECEIPT_SIGNERS_SHA256: Final = "8d7436d8400ea55d5a61a0848b9694a84249a84af666c3739923764704ce04da"
SIGNATURE_FIELDS: Final = frozenset({"key_id", "public_key_hex", "signature_hex"})
_SIGNATURE_HEX_LENGTH: Final = 128


class ReceiptSignerRosterError(ValueError):
    """A receipt signer roster is malformed or is not the pinned one."""


@dataclass(frozen=True)
class ReceiptSigner:
    """One key enrolled to sign ORDINANTIA regeneration receipts.

    Attributes
    ----------
    key_id : str
        The key's identifier in the review trust policy.
    public_key_hex : str
        The Ed25519 public key, as 64 lowercase hexadecimal characters.
    """

    key_id: str
    public_key_hex: str


@dataclass(frozen=True)
class ReceiptSignerRoster:
    """The keys enrolled for the receipt signer role, sorted by identifier.

    Attributes
    ----------
    signers : tuple[ReceiptSigner, ...]
        The enrolled keys, unique by identifier and by key bytes.
    sha256 : str
        The SHA-256 of the roster's bytes.
    """

    signers: tuple[ReceiptSigner, ...]
    sha256: str


def parse_receipt_signer_roster(data: bytes, *, expected_sha256: str) -> ReceiptSignerRoster:
    """Parse a receipt signer roster whose bytes must have the pinned digest.

    Parameters
    ----------
    data : bytes
        The roster document.
    expected_sha256 : str
        The pinned SHA-256 of the document's bytes.

    Returns
    -------
    ReceiptSignerRoster
        The roster.

    Raises
    ------
    ReceiptSignerRosterError
        When the bytes are not the pinned ones, or the document is not a closed,
        sorted roster of unique Ed25519 keys.
    """
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise ReceiptSignerRosterError(
            f"the receipt signer roster has sha256 {digest}, not the pin"
        )
    try:
        document = load_json_document(data, label="the receipt signer roster")
    except ValueError as error:
        raise ReceiptSignerRosterError(str(error)) from error
    if not isinstance(document, dict) or set(document) != {"schema_version", "signers"}:
        raise ReceiptSignerRosterError(
            "the receipt signer roster must hold exactly its schema and signers"
        )
    if document["schema_version"] != SIGNER_ROSTER_SCHEMA:
        raise ReceiptSignerRosterError("the receipt signer roster has another schema")
    raw = document["signers"]
    if not isinstance(raw, list):
        raise ReceiptSignerRosterError("the receipt signers must be a list")
    signers: list[ReceiptSigner] = []
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"key_id", "public_key_hex"}:
            raise ReceiptSignerRosterError(
                "each receipt signer holds exactly a key id and its key"
            )
        try:
            signer = ReceiptSigner(
                key_id=require_identifier(entry["key_id"], "receipt signer key_id"),
                public_key_hex=require_lower_hex(
                    entry["public_key_hex"],
                    "receipt signer public_key_hex",
                    length=ED25519_PUBLIC_KEY_HEX_LENGTH,
                ),
            )
        except ValueError as error:
            raise ReceiptSignerRosterError(str(error)) from error
        signers.append(signer)
    if [signer.key_id for signer in signers] != sorted({signer.key_id for signer in signers}):
        raise ReceiptSignerRosterError("the receipt signers must be sorted and unique by key id")
    if len({signer.public_key_hex for signer in signers}) != len(signers):
        raise ReceiptSignerRosterError("a receipt signer key appears under two identifiers")
    return ReceiptSignerRoster(signers=tuple(signers), sha256=digest)


def packaged_receipt_signers() -> ReceiptSignerRoster:
    """Return the receipt signer roster committed in RIGOR, held to its pinned digest.

    Returns
    -------
    ReceiptSignerRoster
        The committed roster, which enrols no key today.
    """
    data = resources.files("rigor_foundry").joinpath(RECEIPT_SIGNERS_RESOURCE).read_bytes()
    return parse_receipt_signer_roster(data, expected_sha256=RECEIPT_SIGNERS_SHA256)


def _reviewer_keys(
    policy: OfflineTrustPolicy, reviewers: ReviewerRoster
) -> tuple[set[str], set[str]]:
    """Return the identifiers and key bytes the trust policy gives to roster reviewers.

    Parameters
    ----------
    policy : OfflineTrustPolicy
        The review trust policy.
    reviewers : ReviewerRoster
        The reviewer roster.

    Returns
    -------
    tuple[set[str], set[str]]
        Every reviewer key identifier, and the hexadecimal bytes of every reviewer key.
    """
    ids = {key_id for person in reviewers.people for key_id in person.key_ids}
    hexes = {item.key.public_key_hex for item in policy.keys if item.key.key_id in ids}
    return ids, hexes


def receipt_signature_problems(
    payload: Mapping[str, object],
    signature: object,
    *,
    policy: OfflineTrustPolicy | None,
    roster: ReceiptSignerRoster | None,
    reviewers: ReviewerRoster | None,
    captured_at: datetime,
    audited_at: datetime,
) -> list[str]:
    """Return why a receipt's signature does not authenticate its payload, if it does not.

    Parameters
    ----------
    payload : Mapping[str, object]
        The receipt's payload, whose canonical digest is recomputed here.
    signature : object
        The envelope's signature object.
    policy : OfflineTrustPolicy | None
        The pinned review trust policy, or None when the audit holds none.
    roster : ReceiptSignerRoster | None
        The pinned receipt signer roster, or None when the audit holds none.
    reviewers : ReviewerRoster | None
        The reviewer roster, or None when the audit holds none.
    captured_at : datetime
        The capture instant the payload states.
    audited_at : datetime
        The audit's instant.

    Returns
    -------
    list[str]
        The refusal codes, empty only when the signature authenticates the payload under
        an authorised key.
    """
    if policy is None or roster is None or reviewers is None:
        return ["receipt-authority-missing"]
    if not isinstance(signature, dict) or set(signature) != SIGNATURE_FIELDS:
        return ["receipt-signature-malformed"]
    key_id, public_key_hex, signature_hex = (
        signature["key_id"],
        signature["public_key_hex"],
        signature["signature_hex"],
    )
    try:
        require_identifier(key_id, "receipt signature key_id")
        require_lower_hex(
            public_key_hex, "receipt signature key", length=ED25519_PUBLIC_KEY_HEX_LENGTH
        )
        require_lower_hex(signature_hex, "receipt signature", length=_SIGNATURE_HEX_LENGTH)
    except ValueError:
        return ["receipt-signature-malformed"]
    if captured_at > audited_at:
        return ["receipt-captured-in-future"]
    reviewer_ids, reviewer_hexes = _reviewer_keys(policy, reviewers)
    if any(
        signer.key_id in reviewer_ids or signer.public_key_hex in reviewer_hexes
        for signer in roster.signers
    ):
        return ["receipt-signer-roster-overlaps-reviewers"]
    enrolled = ReceiptSigner(key_id=str(key_id), public_key_hex=str(public_key_hex))
    trusted = {item.key.key_id: item.key.public_key_hex for item in policy.keys}
    if (
        enrolled not in roster.signers
        or trusted.get(enrolled.key_id) != enrolled.public_key_hex
        or policy.key_status(enrolled.key_id, captured_at) != "active"
        or policy.key_status(enrolled.key_id, audited_at) == "revoked"
    ):
        return ["receipt-signer-unauthorised"]
    message = ed25519_signature_message(
        signature_domain=RECEIPT_SIGNATURE_DOMAIN, payload_digest=jcs_sha256(payload)
    )
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(enrolled.public_key_hex)).verify(
            bytes.fromhex(str(signature_hex)), message
        )
    except InvalidSignature:
        return ["receipt-signature-invalid"]
    return []

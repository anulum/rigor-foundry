# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt signers

"""Authenticate receipt signatures with real Ed25519 keys and real trust policies."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from signing_fixtures import private_key, public_key_hex, sign_message
from standards_contract_support import DAY, roster, timeline, trust_policy

from rigor_foundry.jcs import canonical_json_bytes, jcs_sha256
from rigor_foundry.standards_receipt_signers import (
    RECEIPT_SIGNATURE_DOMAIN,
    RECEIPT_SIGNERS_SHA256,
    SIGNER_ROSTER_SCHEMA,
    ReceiptSigner,
    ReceiptSignerRosterError,
    packaged_receipt_signers,
    parse_receipt_signer_roster,
    receipt_signature_problems,
)
from rigor_foundry.standards_reviewer_roster import parse_reviewer_roster
from rigor_foundry.trust import ED25519_SIGNATURE_MESSAGE_PREFIX, TrustedPublicKey
from rigor_foundry.verification_policy import OfflineTrustPolicy, VerificationKeyPolicy

TIMES = timeline()
SIGNER = "ordinantia-signer"
REVIEWER = "reviewer-key"
POLICY = trust_policy(TIMES, SIGNER, REVIEWER)
REVIEWERS = parse_reviewer_roster(roster(("alice", ["alice@example.org"], [REVIEWER])))
CAPTURED = TIMES.instant(0)
AUDITED = TIMES.instant(60)
PAYLOAD: dict[str, Any] = {
    "schema_version": "rigor.standards.ordinantia-regeneration.v1",
    "subject": {"repository": "example/demo", "audited_commit": "a" * 40},
    "captured_at": TIMES.at(0),
}
# The public vector of PLAN_2026-12-20T080902Z; its seed is published and never enrolled.
VECTOR_PAYLOAD: dict[str, Any] = {
    "captured_at": "2026-12-20T00:00:00Z",
    "schema_version": "rigor.standards.ordinantia-regeneration.v1",
    "subject": {
        "audited_commit": "a" * 40,
        "inventory_sha256": "c" * 64,
        "repository": "example/demo",
        "source_revision": "b" * 40,
    },
    "test_vector": True,
}
VECTOR_PUBLIC_KEY = "d5943007046107d6295ce00486d1ecb7df9e69c6b1c7be897e92939a40a4bb06"
VECTOR_DIGEST = "7fd76715cc5fd8da240efc6886a8323ef8a82a1648d86b7b5093248e4eb02368"
VECTOR_MESSAGE = (
    "5249474f522d464f554e4452592d454432353531390076310000307269676f722d666f756e647279"
    "2e6f7264696e616e7469612d726567656e65726174696f6e2d726563656970742e76317fd76715cc"
    "5fd8da240efc6886a8323ef8a82a1648d86b7b5093248e4eb02368"
)
VECTOR_SIGNATURE = (
    "e5b3de81a92e61da9fca0a01b5a663a08ce10b25d99cb89d2d192e6b139aa5a5"
    "b68573a1f74d83941c35d3a0d4c7008008c46b0010776bab1e6f4f22e0de850b"
)


def _roster_bytes(*signers: tuple[str, str]) -> bytes:
    """Return a signer roster document of ``(key_id, public_key_hex)`` entries.

    Parameters
    ----------
    *signers : tuple[str, str]
        The enrolled keys, in the order given.

    Returns
    -------
    bytes
        The document's bytes.
    """
    document = {
        "schema_version": SIGNER_ROSTER_SCHEMA,
        "signers": [{"key_id": key_id, "public_key_hex": key} for key_id, key in signers],
    }
    return json.dumps(document).encode()


def _roster(*signers: tuple[str, str]) -> Any:
    """Parse a signer roster held to its own digest.

    Parameters
    ----------
    *signers : tuple[str, str]
        The enrolled keys.

    Returns
    -------
    Any
        The parsed roster.
    """
    data = _roster_bytes(*signers)
    return parse_receipt_signer_roster(data, expected_sha256=hashlib.sha256(data).hexdigest())


ENROLLED = _roster((SIGNER, public_key_hex(SIGNER)))


def _signature(key_id: str = SIGNER, payload: dict[str, Any] | None = None) -> dict[str, str]:
    """Return a signature object made by a fixture key over a payload.

    Parameters
    ----------
    key_id : str
        The fixture key that signs.
    payload : dict[str, Any] | None
        The signed payload, :data:`PAYLOAD` when None.

    Returns
    -------
    dict[str, str]
        The envelope's signature object.
    """
    digest = jcs_sha256(PAYLOAD if payload is None else payload)
    return {
        "key_id": key_id,
        "public_key_hex": public_key_hex(key_id),
        "signature_hex": sign_message(key_id, RECEIPT_SIGNATURE_DOMAIN, digest),
    }


def _problems(signature: object, **changes: Any) -> list[str]:
    """Judge a signature over :data:`PAYLOAD`, with any authority input changed.

    Parameters
    ----------
    signature : object
        The signature object.
    **changes : Any
        Replacements for the payload, policy, roster, reviewers or instants.

    Returns
    -------
    list[str]
        The refusal codes.
    """
    arguments: dict[str, Any] = {
        "policy": POLICY,
        "roster": ENROLLED,
        "reviewers": REVIEWERS,
        "captured_at": CAPTURED,
        "audited_at": AUDITED,
    }
    arguments.update(changes)
    payload = arguments.pop("payload", PAYLOAD)
    return receipt_signature_problems(payload, signature, **arguments)


def _policy(
    valid_from: float, valid_until: float, revoked: float | None = None
) -> OfflineTrustPolicy:
    """Return a trust policy whose signer key has the given lifecycle, in minutes.

    Parameters
    ----------
    valid_from : float
        The start of the signer key's validity.
    valid_until : float
        The end of the signer key's validity.
    revoked : float | None
        The signer key's revocation instant, or None.

    Returns
    -------
    OfflineTrustPolicy
        A policy with the signer key and the reviewer key.
    """
    signer = VerificationKeyPolicy.build(
        key=TrustedPublicKey.build(key_id=SIGNER, public_key_hex=public_key_hex(SIGNER)),
        valid_from=TIMES.at(valid_from),
        valid_until=TIMES.at(valid_until),
        revoked_at="" if revoked is None else TIMES.at(revoked),
    )
    reviewer = next(item for item in POLICY.keys if item.key.key_id == REVIEWER)
    return OfflineTrustPolicy.build((signer, reviewer))


def test_the_public_vector_is_reproduced_byte_for_byte() -> None:
    """RIGOR's own encoders give the published digest, message and signature, which verify."""
    assert jcs_sha256(VECTOR_PAYLOAD) == VECTOR_DIGEST
    assert hashlib.sha256(canonical_json_bytes(VECTOR_PAYLOAD)).hexdigest() == VECTOR_DIGEST
    domain = RECEIPT_SIGNATURE_DOMAIN.encode("ascii")
    message = ED25519_SIGNATURE_MESSAGE_PREFIX + len(domain).to_bytes(2, "big") + domain
    message += bytes.fromhex(VECTOR_DIGEST)
    assert len(domain) == 48 and len(message) == 107
    assert message.hex() == VECTOR_MESSAGE
    seed = hashlib.sha256(b"rigor ordinantia receipt public test vector 1").digest()
    assert Ed25519PrivateKey.from_private_bytes(seed).sign(message).hex() == VECTOR_SIGNATURE
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(VECTOR_PUBLIC_KEY)).verify(
        bytes.fromhex(VECTOR_SIGNATURE), message
    )
    vector_policy = OfflineTrustPolicy.build(
        (
            VerificationKeyPolicy.build(
                key=TrustedPublicKey.build(
                    key_id="public-vector", public_key_hex=VECTOR_PUBLIC_KEY
                ),
                valid_from="2026-12-19T00:00:00Z",
                valid_until="2026-12-21T00:00:00Z",
            ),
        )
    )
    signature = {
        "key_id": "public-vector",
        "public_key_hex": VECTOR_PUBLIC_KEY,
        "signature_hex": VECTOR_SIGNATURE,
    }
    captured = datetime(2026, 12, 20, tzinfo=UTC)
    problems = receipt_signature_problems(
        VECTOR_PAYLOAD,
        signature,
        policy=vector_policy,
        roster=_roster(("public-vector", VECTOR_PUBLIC_KEY)),
        reviewers=parse_reviewer_roster(roster()),
        captured_at=captured,
        audited_at=captured + timedelta(hours=1),
    )
    assert problems == []


def test_an_enrolled_active_key_authenticates_its_payload() -> None:
    """A key in the roster and the policy, active at capture, verifies."""
    assert _problems(_signature()) == []


def test_a_signature_over_another_payload_is_invalid() -> None:
    """The digest is recomputed from the payload received, so other bytes do not verify."""
    other = dict(PAYLOAD, subject={"repository": "example/other", "audited_commit": "a" * 40})
    assert _problems(_signature(payload=other)) == ["receipt-signature-invalid"]


def test_another_domain_or_message_version_is_invalid() -> None:
    """A signature made under another domain, or another prefix version, does not verify."""
    wrong_domain = dict(
        _signature(),
        signature_hex=sign_message(SIGNER, "rigor-foundry.audit-report.v1", jcs_sha256(PAYLOAD)),
    )
    assert _problems(wrong_domain) == ["receipt-signature-invalid"]
    domain = RECEIPT_SIGNATURE_DOMAIN.encode("ascii")
    v2 = b"RIGOR-FOUNDRY-ED25519\x00v2\x00" + len(domain).to_bytes(2, "big") + domain
    v2 += bytes.fromhex(jcs_sha256(PAYLOAD))
    wrong_version = dict(_signature(), signature_hex=private_key(SIGNER).sign(v2).hex())
    assert _problems(wrong_version) == ["receipt-signature-invalid"]


def test_a_key_outside_the_roster_or_with_other_bytes_is_unauthorised() -> None:
    """The roster must enrol the key by identifier and by key bytes."""
    assert _problems(_signature(), roster=_roster()) == ["receipt-signer-unauthorised"]
    other_bytes = _roster((SIGNER, public_key_hex("someone-else")))
    assert _problems(_signature(), roster=other_bytes) == ["receipt-signer-unauthorised"]
    claimed = dict(_signature(), public_key_hex=public_key_hex("someone-else"))
    assert _problems(claimed, roster=_roster((SIGNER, public_key_hex("someone-else")))) == [
        "receipt-signer-unauthorised"
    ]


def test_the_key_must_be_active_at_capture_and_unrevoked_at_audit() -> None:
    """Capture-time authority and audit-time revocation are judged separately."""
    assert _problems(_signature(), policy=_policy(30, 90)) == ["receipt-signer-unauthorised"]
    assert _problems(_signature(), policy=_policy(-DAY, 90, revoked=30)) == [
        "receipt-signer-unauthorised"
    ]
    # Expiry after a capture inside the validity does not undo that capture's authority.
    assert _problems(_signature(), policy=_policy(-DAY, 30)) == []
    assert _problems(_signature(), policy=_policy(-DAY, 90, revoked=-30)) == [
        "receipt-signer-unauthorised"
    ]


def test_a_capture_after_the_audit_is_refused() -> None:
    """A payload that claims a capture later than the audit is refused before any key."""
    assert _problems(_signature(), captured_at=TIMES.instant(90)) == ["receipt-captured-in-future"]


def test_a_capture_at_the_audit_instant_is_accepted() -> None:
    """Only a capture strictly after the audit is in the future; the same instant is not."""
    assert _problems(_signature(), captured_at=AUDITED, audited_at=AUDITED) == []


@pytest.mark.parametrize(
    "signers",
    [
        ((REVIEWER, public_key_hex(REVIEWER)),),
        (("not-the-reviewer", public_key_hex(REVIEWER)),),
        ((REVIEWER, public_key_hex("unrelated-key")),),
    ],
)
def test_a_roster_that_shares_a_reviewer_key_is_refused(
    signers: tuple[tuple[str, str], ...],
) -> None:
    """A reviewer key never signs a receipt: not by its identifier, nor its bytes, nor either alone.

    Parameters
    ----------
    signers : tuple[tuple[str, str], ...]
        The roster entries that overlap the reviewer roster.
    """
    overlapping = _roster(*sorted({(SIGNER, public_key_hex(SIGNER)), *signers}))
    assert _problems(_signature(), roster=overlapping) == [
        "receipt-signer-roster-overlaps-reviewers"
    ]


@pytest.mark.parametrize("missing", ["policy", "roster", "reviewers"])
def test_missing_authority_fails_closed(missing: str) -> None:
    """Without the policy, the roster or the reviewer roster, nothing is authorised.

    Parameters
    ----------
    missing : str
        The authority input left out.
    """
    assert _problems(_signature(), **{missing: None}) == ["receipt-authority-missing"]


def test_the_committed_roster_is_the_pinned_empty_roster() -> None:
    """RIGOR enrols no receipt signer yet, so even a valid signature is unauthorised."""
    committed = packaged_receipt_signers()
    assert committed.signers == () and committed.sha256 == RECEIPT_SIGNERS_SHA256
    assert _problems(_signature(), roster=committed) == ["receipt-signer-unauthorised"]


@pytest.mark.parametrize(
    "signature",
    [
        "not an object",
        {"key_id": SIGNER, "public_key_hex": public_key_hex(SIGNER)},
        dict(_signature(), extra="x"),
        dict(_signature(), signature_hex="ZZ"),
        dict(_signature(), public_key_hex="ab"),
        dict(_signature(), key_id=" "),
    ],
)
def test_a_malformed_signature_object_is_refused(signature: object) -> None:
    """The signature object is closed and each field has its exact form.

    Parameters
    ----------
    signature : object
        A malformed signature object.
    """
    assert _problems(signature) == ["receipt-signature-malformed"]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"not json", "JSON"),
        (b"[]", "exactly its schema and signers"),
        (json.dumps({"schema_version": "x", "signers": []}).encode(), "another schema"),
        (json.dumps({"schema_version": SIGNER_ROSTER_SCHEMA, "signers": {}}).encode(), "a list"),
        (
            json.dumps(
                {"schema_version": SIGNER_ROSTER_SCHEMA, "signers": [{"key_id": "a"}]}
            ).encode(),
            "exactly a key id",
        ),
        (_roster_bytes(("a", "XY")), "public_key_hex"),
        (_roster_bytes(("b", public_key_hex("b")), ("a", public_key_hex("a"))), "sorted"),
        (_roster_bytes(("a", public_key_hex("a")), ("a", public_key_hex("b"))), "sorted"),
        (_roster_bytes(("a", public_key_hex("a")), ("b", public_key_hex("a"))), "two identifiers"),
    ],
)
def test_a_malformed_roster_is_refused(data: bytes, message: str) -> None:
    """Every malformed roster is refused with its reason.

    Parameters
    ----------
    data : bytes
        The roster document.
    message : str
        Text the refusal must contain.
    """
    with pytest.raises(ReceiptSignerRosterError, match=message):
        parse_receipt_signer_roster(data, expected_sha256=hashlib.sha256(data).hexdigest())


def test_a_roster_with_other_bytes_than_the_pin_is_refused() -> None:
    """A roster is read only when its bytes have the pinned digest."""
    with pytest.raises(ReceiptSignerRosterError, match="not the pin"):
        parse_receipt_signer_roster(_roster_bytes(), expected_sha256="0" * 64)


def test_a_signer_is_compared_by_identifier_and_bytes() -> None:
    """Two signers are the same only with the same identifier and the same key."""
    assert ReceiptSigner(SIGNER, public_key_hex(SIGNER)) in ENROLLED.signers
    assert ReceiptSigner(SIGNER, public_key_hex(REVIEWER)) not in ENROLLED.signers

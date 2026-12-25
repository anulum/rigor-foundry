# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — published vectors of the statement about an attempt
"""Hold the published statements to the judge, to the reader and to both signatures."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from rigor_foundry.attempt_judge import judge_attempt
from rigor_foundry.attempt_statement import (
    REFUSAL_REASONS,
    attempt_statement,
    correct_judgement,
    read_attempt_statement,
)
from rigor_foundry.hub_evidence_bundle import EvidenceBundle, read_evidence_bundle, read_hub_trust
from rigor_foundry.jcs import canonical_json_bytes

FIXTURES = Path(__file__).parent / "fixtures"
VECTORS: dict[str, Any] = json.loads((FIXTURES / "attempt-statement-1/vectors.json").read_bytes())
HUB: dict[str, Any] = json.loads(
    (FIXTURES / "hub-settlement/settlement_v2_vectors.json").read_bytes()
)
STATEMENTS: dict[str, dict[str, Any]] = {row["name"]: row for row in VECTORS["statements"]}
DOMAIN = b"gotm.hybrid-dsse.v1"


def signed_payload(envelope: str) -> bytes:
    """Return what both signatures hold for, from the published public keys alone."""
    document = json.loads(envelope)
    payload = base64.b64decode(document["payload"], validate=True)
    media = document["payloadType"].encode()
    stem = VECTORS["key_id"]
    pae = b"DSSEv1 %d %s %d %s" % (len(media), media, len(payload), payload)
    message = DOMAIN + b"\0" + stem.encode() + b"\0" + pae
    if [row["keyid"] for row in document["signatures"]] != [
        f"{stem}:ed25519",
        f"{stem}:ml-dsa-65",
    ]:
        raise InvalidSignature("not the two signatures of this key")
    ed25519, ml_dsa_65 = (base64.b64decode(row["sig"]) for row in document["signatures"])
    keys = {
        name: base64.b64decode(value) for name, value in VECTORS["key_bundle"]["pubkeys"].items()
    }
    Ed25519PublicKey.from_public_bytes(keys["ed25519"]).verify(ed25519, message)
    MLDSA65PublicKey.from_public_bytes(keys["ml-dsa-65"]).verify(
        ml_dsa_65, message, context=DOMAIN
    )
    return payload


def evidence(vector: dict[str, Any]) -> EvidenceBundle:
    """Return the evidence that a vector judges: its own, or a journal of a real hub."""
    if "hub_journal" in vector:
        (journal,) = (row for row in HUB["journals"] if row["name"] == vector["hub_journal"])
        trust, document = HUB["trust"], journal["bundle"]
    else:
        trust, document = VECTORS["hub_trust"], vector["bundle"]
    keys = read_hub_trust(json.dumps(trust).encode())
    return read_evidence_bundle(json.dumps(document).encode(), keys)


@pytest.mark.parametrize("vector", STATEMENTS.values(), ids=STATEMENTS)
def test_the_judge_still_says_what_a_published_statement_says(vector: dict[str, Any]) -> None:
    """The evidence is judged again, and every published byte but the signatures follows."""
    judged = judge_attempt(
        evidence(vector),
        operation_id=vector["predicate"]["operation_id"],
        attempt_id=vector["predicate"]["attempt_id"],
        issued_at_utc=vector["predicate"]["issued_at_utc"],
        rigor_foundry_version=vector["predicate"]["rigor_foundry_version"],
    )
    if "corrects" in vector:
        judged = correct_judgement(judged, STATEMENTS[vector["corrects"]]["envelope"].encode())
    envelope = vector["envelope"].encode()
    assert read_attempt_statement(envelope) == judged
    statement = attempt_statement(judged, attester_key_id=VECTORS["key_id"])
    assert signed_payload(vector["envelope"]) == canonical_json_bytes(statement)
    assert statement["predicate"] == vector["predicate"]
    assert hashlib.sha256(envelope).hexdigest() == vector["statement_sha256"]


def test_the_published_statements_reach_every_verdict() -> None:
    """Each reason has a statement, and so has a correction in either direction."""
    predicates = [row["predicate"] for row in STATEMENTS.values()]
    assert {row["reason"] for row in predicates} == {"", *REFUSAL_REASONS}
    corrections = [
        (row["verdict"], row["reason"]) for row in predicates if row["corrects_statement_sha256"]
    ]
    assert corrections == [
        ("refused", "observation_not_positive"),
        ("refused", "contradicted_after_admission"),
        ("admitted", ""),
    ]


@pytest.mark.parametrize("vector", VECTORS["contradicting"], ids=lambda row: str(row["name"]))
def test_a_flawless_statement_may_contradict_the_evidence(vector: dict[str, Any]) -> None:
    """Form and signatures hold; one value is not the one of the bundle that is named."""
    envelope = vector["envelope"].encode()
    stated = read_attempt_statement(envelope)
    signed_payload(vector["envelope"])
    assert hashlib.sha256(envelope).hexdigest() == vector["statement_sha256"]
    judged = judge_attempt(
        evidence(vector),
        operation_id=stated.operation_id,
        attempt_id=stated.attempt_id,
        issued_at_utc=stated.issued_at_utc,
        rigor_foundry_version=stated.rigor_foundry_version,
    )
    member = vector["member"]
    assert getattr(judged, member) == vector["evidence_says"] != getattr(stated, member)
    assert dataclasses.replace(stated, **{member: vector["evidence_says"]}) == judged


def test_each_bound_value_has_a_contradicting_statement() -> None:
    """The digest of the bundle is missing here: with another one the form is wrong."""
    assert [row["member"] for row in VECTORS["contradicting"]] == [
        "intent_sha256",
        "observation_seq",
        "parent_generation",
    ]


@pytest.mark.parametrize("vector", VECTORS["refused"], ids=lambda row: str(row["name"]))
def test_each_envelope_to_refuse_has_the_fault_that_it_names(vector: dict[str, Any]) -> None:
    """A fault of the form stands under good signatures, and the other way round."""
    envelope = vector["envelope"]
    if vector["layer"] == "signatures":
        read_attempt_statement(envelope.encode())
        with pytest.raises(InvalidSignature):
            signed_payload(envelope)
        return
    assert vector["layer"] == "form"
    signed_payload(envelope)
    with pytest.raises(ValueError, match=r"statement|reason"):
        read_attempt_statement(envelope.encode())

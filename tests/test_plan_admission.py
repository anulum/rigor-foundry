# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — plan admission attestation tests
"""Emit plan admission attestations with real keys and verify them from the specification.

The verification in these tests rebuilds the pre-authentication encoding, the signed
message, the key stem and the statement by hand, so that a defect shared by the
emitter's helpers cannot pass unnoticed.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable, Mapping, MutableMapping
from typing import Any, cast

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from rigor_foundry.jcs import canonical_json_bytes, jcs_sha256
from rigor_foundry.plan_admission import (
    MEDIA_TYPE,
    AdmissionClaim,
    GateKey,
    PlanAdmission,
    changeset_jcs_sha256,
    dsse_pae,
    emit_plan_admission,
    plan_admission_message,
    plan_admission_statement,
)

_PREFIX = b"RIGOR-FOUNDRY-ED25519\x00v1\x00\x00\x1frigor-foundry.plan-admission.v1"
_CONTEXT = b"gotm.hybrid-dsse.v1"

# The interoperability vector agreed with the plan service's verifier: an unsigned,
# expired statement over a change set whose namespaces are deliberately unsorted.
_VECTOR_CHANGESET: dict[str, object] = {
    "schema_version": "plan_changeset.v1",
    "changeset_id": "cs-019b0000-0000-7000-8000-000000000001",
    "template_id": "migration",
    "template_version": "1.0.0",
    "effective_profile_lock_sha256": "a" * 64,
    "namespaces": ["ZZ", "AA"],
    "base_definitions": {"AA-1": "b" * 64},
    "patches": [{"op": "replace", "path": "/items/AA-1/title", "value": "Example"}],
    "approvals": [],
    "pending_requests": ["ZZ", "AA"],
    "plan_admission_attestation_sha256": None,
}
_VECTOR_CHANGESET_SHA256 = "a2f89c47743057358bf4c795ff0e67ce999bf2c5fc85cb87f65b9ebf01625cce"
_VECTOR_PAYLOAD_SHA256 = "542df88afbb5309de5193bcf228c846d8accce6aaae27f83956ae6d5c7987104"
_VECTOR_MESSAGE = (
    "5249474f522d464f554e4452592d4544323535313900763100001f7269676f722d666f756e6472792e"
    "706c616e2d61646d697373696f6e2e7631bf182d77b4d575dc5642be2189c43fd7f97674cda17aeacf"
    "f2f9c342b64318e9"
)
_ERRATUM_PAE_SHA256 = "57dd565335c70baa2e9fc48a46e80907434e3c6ea2342ef806dad983891349cd"


def _claim(
    *,
    profile_lock_sha256: str = "a" * 64,
    standard_pack_sha256s: Mapping[str, str] | None = None,
    findings_jcs_sha256: str = jcs_sha256([]),
    rigor_foundry_version: str = "1.0.0",
    issued_at_utc: str = "2026-12-07T01:00:00Z",
    expires_at_utc: str = "2026-12-07T01:30:00Z",
) -> AdmissionClaim:
    """Return a valid claim for ``_changeset``, with the given fields replaced."""
    return AdmissionClaim(
        profile_lock_sha256=profile_lock_sha256,
        standard_pack_sha256s=(
            {"pack": "d" * 64} if standard_pack_sha256s is None else standard_pack_sha256s
        ),
        findings_jcs_sha256=findings_jcs_sha256,
        rigor_foundry_version=rigor_foundry_version,
        issued_at_utc=issued_at_utc,
        expires_at_utc=expires_at_utc,
    )


def _changeset(**changes: object) -> dict[str, object]:
    """Return a valid change set with unsorted namespaces, with ``changes`` applied."""
    changeset: dict[str, object] = {
        "approvals": [
            {
                "approved_at_utc": "2026-12-07T02:00:00Z",
                "approver_seat": "seat-mgr",
                "namespace": "AGENTIC",
            }
        ],
        "base_definitions": {"AGENTIC-1": "b" * 64},
        "changeset_id": "cs-019a2f00-1111-7222-8333-444455556666",
        "effective_profile_lock_sha256": "a" * 64,
        "namespaces": ["FOUNDRY", "AGENTIC"],
        "patches": [{"op": "replace", "path": "/items/AGENTIC-1", "value": {"id": "AGENTIC-1"}}],
        "pending_requests": ["FOUNDRY"],
        "plan_admission_attestation_sha256": "c" * 64,
        "schema_version": "plan_changeset.v1",
        "template_id": "feature_programme",
        "template_version": "1.0.0",
    }
    changeset.update(changes)
    return changeset


def _emit(
    gate: GateKey,
    *,
    claim: AdmissionClaim | None = None,
    findings: list[object] | None = None,
    prior: Mapping[str, object] | None = None,
    **changes: object,
) -> PlanAdmission:
    """Emit the admission of ``_changeset``, with the given parts of it replaced."""
    return emit_plan_admission(
        _changeset(**changes),
        _claim() if claim is None else claim,
        gate,
        findings=[] if findings is None else findings,
        prior_definitions={"AGENTIC-1": "b" * 64} if prior is None else prior,
    )


def _sorted_compact_sha256(value: object) -> str:
    """Hash ASCII-named, float-free JSON the way RFC 8785 serialises it."""
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


def _raw(key: Ed25519PrivateKey | MLDSA65PrivateKey) -> bytes:
    """Return the raw public key of one private key."""
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


@pytest.fixture
def gate() -> GateKey:
    """Return a fresh hybrid pair at epoch 3; nothing persists it or trusts it."""
    return GateKey(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate(), 3)


def test_the_shared_vector_reproduces_byte_for_byte() -> None:
    """The change set digest, the statement bytes and the signed message all match."""
    assert changeset_jcs_sha256(_VECTOR_CHANGESET) == _VECTOR_CHANGESET_SHA256
    claim = _claim(
        standard_pack_sha256s={"example": "c" * 64},
        rigor_foundry_version="0.0.0+fixture",
        issued_at_utc="2026-01-01T00:00:00Z",
        expires_at_utc="2026-01-01T00:30:00Z",
    )
    statement = plan_admission_statement(_VECTOR_CHANGESET, claim, attester_key_id="fixture-only")
    payload = canonical_json_bytes(statement)
    assert len(payload) == 1063
    assert hashlib.sha256(payload).hexdigest() == _VECTOR_PAYLOAD_SHA256
    assert plan_admission_message(payload).hex() == _VECTOR_MESSAGE


def test_the_pre_authentication_encoding_and_its_message() -> None:
    """DSSE v1 lengths are byte counts; the message is 90 bytes over the PAE digest."""
    assert dsse_pae(MEDIA_TYPE, b"{}") == b"DSSEv1 28 application/vnd.in-toto+json 2 {}"
    payload = b'{"_type":"https://in-toto.io/Statement/v1"}'
    digest = hashlib.sha256(dsse_pae(MEDIA_TYPE, payload)).digest()
    assert digest.hex() == _ERRATUM_PAE_SHA256
    assert plan_admission_message(payload) == _PREFIX + digest
    assert len(plan_admission_message(payload)) == 90


def test_an_emitted_attestation_verifies_from_the_specification(gate: GateKey) -> None:
    """Canonical envelope, full key stem, both signatures over one message, exact statement."""
    changeset = _changeset()
    admission = _emit(gate)

    envelope = json.loads(admission.envelope)
    assert (
        admission.envelope == json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    )
    assert admission.envelope_sha256 == hashlib.sha256(admission.envelope).hexdigest()
    assert sorted(envelope) == ["payload", "payloadType", "signatures"]
    assert envelope["payloadType"] == "application/vnd.in-toto+json"
    payload = base64.b64decode(envelope["payload"], validate=True)
    assert base64.b64encode(payload).decode() == envelope["payload"]

    ed25519, ml_dsa = _raw(gate.ed25519), _raw(gate.ml_dsa_65)
    assert admission.key_bundle == {
        "schema": "gotm-key-bundle.v1",
        "role": "rigor_gate",
        "epoch": 3,
        "algs": ["ed25519", "ml-dsa-65"],
        "pubkeys": {
            "ed25519": base64.b64encode(ed25519).decode(),
            "ml-dsa-65": base64.b64encode(ml_dsa).decode(),
        },
    }
    stem = "gotm:key:rigor_gate:e3:" + _sorted_compact_sha256(admission.key_bundle)
    assert admission.attester_key_id == stem == gate.stem()
    assert [row["keyid"] for row in envelope["signatures"]] == [
        f"{stem}:ed25519",
        f"{stem}:ml-dsa-65",
    ]

    pae = b"DSSEv1 28 application/vnd.in-toto+json %d %s" % (len(payload), payload)
    message = _PREFIX + hashlib.sha256(pae).digest()
    classical, post_quantum = (
        base64.b64decode(row["sig"], validate=True) for row in envelope["signatures"]
    )
    Ed25519PublicKey.from_public_bytes(ed25519).verify(classical, message)
    MLDSA65PublicKey.from_public_bytes(ml_dsa).verify(post_quantum, message, context=_CONTEXT)
    for wrong_message, context in ((message, b""), (pae, _CONTEXT), (message, b"other")):
        with pytest.raises(InvalidSignature):
            MLDSA65PublicKey.from_public_bytes(ml_dsa).verify(
                post_quantum, wrong_message, context=context
            )
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(ed25519).verify(classical, pae)

    digest = _sorted_compact_sha256({**changeset, "plan_admission_attestation_sha256": None})
    assert digest != _sorted_compact_sha256(
        {
            **changeset,
            "namespaces": ["AGENTIC", "FOUNDRY"],
            "plan_admission_attestation_sha256": None,
        }
    )
    statement = json.loads(payload)
    assert payload == json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    assert statement == {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://anulum.li/attestations/rigor-foundry.plan-admission.v1",
        "subject": [{"name": changeset["changeset_id"], "digest": {"sha256": digest}}],
        "predicate": {
            "schema_version": "plan_admission_predicate.v1",
            "changeset_jcs_sha256": digest,
            "changeset_id": changeset["changeset_id"],
            "namespaces": ["AGENTIC", "FOUNDRY"],
            "base_definitions": {"AGENTIC-1": "b" * 64},
            "effective_profile_lock_sha256": "a" * 64,
            "rigor_foundry_version": "1.0.0",
            "standard_pack_sha256s": {"pack": "d" * 64},
            "verdict": "ADMIT",
            "findings_jcs_sha256": jcs_sha256([]),
            "issued_at_utc": "2026-12-07T01:00:00Z",
            "expires_at_utc": "2026-12-07T01:30:00Z",
            "attester_key_id": stem,
        },
    }
    assert admission.changeset_id == changeset["changeset_id"]


def test_the_attestation_field_is_hashed_as_null() -> None:
    """A draft without the field, with null and with a digest bind the same change set."""
    without = _changeset()
    del without["plan_admission_attestation_sha256"]
    digests = {
        changeset_jcs_sha256(without),
        changeset_jcs_sha256(_changeset(plan_admission_attestation_sha256=None)),
        changeset_jcs_sha256(_changeset()),
    }
    assert len(digests) == 1
    assert changeset_jcs_sha256(_changeset(template_version="1.0.1")) not in digests


def test_the_claim_keeps_its_own_copy_of_the_packs() -> None:
    """Changing the caller's mapping later cannot change what is signed."""
    packs = {"pack": "d" * 64}
    claim = _claim(standard_pack_sha256s=packs)
    packs["late"] = "e" * 64
    assert dict(claim.standard_pack_sha256s) == {"pack": "d" * 64}
    predicate = plan_admission_statement(_changeset(), claim, attester_key_id="k")["predicate"]
    assert isinstance(predicate, dict)
    assert predicate["standard_pack_sha256s"] == {"pack": "d" * 64}
    with pytest.raises(TypeError):
        cast(MutableMapping[str, str], claim.standard_pack_sha256s)["late"] = "e" * 64


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"schema_version": "plan_changeset.v2"}, "schema_version must be plan_changeset.v1"),
        ({"changeset_id": "cs-019a2f00-1111-4222-8333-444455556666"}, "lowercase UUIDv7"),
        ({"changeset_id": 7}, "lowercase UUIDv7"),
        ({"namespaces": []}, "distinct namespace codes"),
        ({"namespaces": "AGENTIC"}, "distinct namespace codes"),
        ({"namespaces": ["AGENTIC", "AGENTIC"]}, "distinct namespace codes"),
        ({"namespaces": ["agentic"]}, "distinct namespace codes"),
        ({"namespaces": [1]}, "distinct namespace codes"),
        ({"base_definitions": []}, "base_definitions must be a JSON object"),
        ({"base_definitions": {"AGENTIC-1": "B" * 64}}, "lowercase SHA-256 digest"),
        ({"base_definitions": {1: "b" * 64}}, "keyed by item id strings"),
        ({"effective_profile_lock_sha256": "a" * 63}, "effective_profile_lock_sha256 must"),
        ({"plan_admission_attestation_sha256": "x"}, "plan_admission_attestation_sha256 must"),
        ({"unknown": 1}, r"fields differ from plan_changeset.v1: \['unknown'\]"),
    ],
)
def test_malformed_change_sets_are_refused(changes: dict[str, object], message: str) -> None:
    """Every bound field is checked before anything is hashed or signed."""
    with pytest.raises(ValueError, match=message):
        plan_admission_statement(_changeset(**changes), _claim(), attester_key_id="k")


def test_a_change_set_missing_a_field_is_refused() -> None:
    """A required field cannot be left out."""
    changeset = _changeset()
    del changeset["approvals"]
    with pytest.raises(ValueError, match=r"fields differ from plan_changeset.v1: \['approvals'\]"):
        changeset_jcs_sha256(changeset)


def test_a_change_set_for_another_profile_lock_is_refused(gate: GateKey) -> None:
    """The evaluation's active profile lock must be the one the change set names."""
    with pytest.raises(ValueError, match="another effective profile lock"):
        _emit(gate, claim=_claim(profile_lock_sha256="f" * 64))


def test_nothing_is_signed_before_the_evaluation_is_read(gate: GateKey) -> None:
    """The digest, the findings, the owners and the graph are compared before a signature."""
    finding: dict[str, object] = {
        "blocking": False,
        "code": "draft-incomplete",
        "message": "No acceptance test is named.",
        "subject": "AGENTIC-1",
    }
    claim = _claim(findings_jcs_sha256=jcs_sha256([finding]))
    assert _emit(gate, claim=claim, findings=[finding]).attester_key_id == gate.stem()
    with pytest.raises(ValueError, match="is not the digest of the findings"):
        _emit(gate, findings=[finding])
    blocking = {**finding, "blocking": True}
    with pytest.raises(ValueError, match=r"findings\[0\] is blocking: draft-incomplete"):
        _emit(gate, claim=_claim(findings_jcs_sha256=jcs_sha256([blocking])), findings=[blocking])
    with pytest.raises(ValueError, match=r"does not name the owner of: AGENTIC-1$"):
        _emit(gate, namespaces=["FOUNDRY"])
    with pytest.raises(ValueError, match="the graph has another definition of: AGENTIC-1"):
        _emit(gate, prior={"AGENTIC-1": "c" * 64})


@pytest.mark.parametrize(
    ("build", "message"),
    [
        (lambda: _claim(profile_lock_sha256="A" * 64), "claim.profile_lock_sha256 must be"),
        (lambda: _claim(findings_jcs_sha256="f"), "claim.findings_jcs_sha256 must be"),
        (lambda: _claim(rigor_foundry_version="1.0"), "must be a semantic version"),
        (lambda: _claim(standard_pack_sha256s={}), "at least one standard pack"),
        (lambda: _claim(standard_pack_sha256s={"bad pack": "c" * 64}), "portable identifier"),
        (lambda: _claim(standard_pack_sha256s={"pack": "c"}), "lowercase SHA-256 digest"),
        (lambda: _claim(issued_at_utc="2026-12-07T01:00:00+00:00"), "to the second, ending in Z"),
        (lambda: _claim(issued_at_utc="2026-02-30T00:00:00Z"), "valid calendar time"),
        (lambda: _claim(expires_at_utc="2026-12-07T01:00:00Z"), "must follow"),
        (lambda: _claim(expires_at_utc="2026-12-07T00:59:59Z"), "must follow"),
    ],
)
def test_malformed_claims_are_refused(build: Callable[[], AdmissionClaim], message: str) -> None:
    """Digests, version, packs and an empty or reversed window are refused at once."""
    with pytest.raises(ValueError, match=message):
        build()


@pytest.mark.parametrize("epoch", [0, -1, True, 1.0, 1.5, "2", 2**53])
def test_a_gate_key_needs_an_exact_integer_epoch_in_range(epoch: object) -> None:
    """A key bundle names epochs from 1 to 2**53 - 1; a boolean, float or text is none."""
    offered: Any = epoch
    with pytest.raises(ValueError, match=r"epoch must be an integer from 1 to 2\*\*53 - 1"):
        GateKey(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate(), offered)


def test_the_largest_gate_key_epoch_names_its_stem() -> None:
    """The largest I-JSON epoch is carried exactly by the bundle and its stem."""
    key = GateKey(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate(), 2**53 - 1)
    assert key.bundle()["epoch"] == 2**53 - 1
    assert key.stem().startswith(f"gotm:key:rigor_gate:e{2**53 - 1}:")

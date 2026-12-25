# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — signed statements about one attempt of an operation
"""Sign attempt statements with real keys and check them from the specification.

The checks rebuild the signed message, the key stem and the statement by hand, so a
defect shared by the emitter's helpers cannot pass unnoticed.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from dataclasses import FrozenInstanceError, replace
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from rigor_foundry.attempt_statement import (
    MAX_ENVELOPE_BYTES,
    REFUSAL_REASONS,
    AttemptJudgement,
    correct_judgement,
    emit_attempt_statement,
    read_attempt_statement,
)
from rigor_foundry.plan_admission import GateKey

_DOMAIN = b"gotm.hybrid-dsse.v1"
_ADMITTED = AttemptJudgement(
    operation_id="publish.main:2027-01-04",
    attempt_id="0123456789abcdef" * 2,
    intent_sha256="a" * 64,
    observation_seq=41,
    parent_generation=0,
    verdict="admitted",
    reason="",
    evidence_bundle_sha256="b" * 64,
    issued_at_utc="2026-12-24T21:00:00Z",
    rigor_foundry_version="1.1.0",
)
_REFUSED = replace(_ADMITTED, verdict="refused", reason="observation_not_positive")


def _compact(value: object) -> bytes:
    """Write ASCII-named, float-free JSON the way RFC 8785 serialises it."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


@pytest.fixture(scope="module")
def gate() -> GateKey:
    """Return a fresh hybrid pair at epoch 2; nothing persists it or trusts it."""
    return GateKey(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate(), 2)


@pytest.mark.parametrize("judgement", [_ADMITTED, _REFUSED], ids=["admitted", "refused"])
def test_a_stranger_verifies_the_statement_from_the_public_bundle(
    gate: GateKey, judgement: AttemptJudgement
) -> None:
    """The envelope, both signatures and every value follow from the specification alone."""
    signed = emit_attempt_statement(judgement, gate)
    envelope = json.loads(signed.envelope)
    assert signed.envelope == _compact(envelope)
    assert signed.envelope_sha256 == hashlib.sha256(signed.envelope).hexdigest()
    stem = f"gotm:key:rigor_gate:e2:{hashlib.sha256(_compact(signed.key_bundle)).hexdigest()}"
    assert signed.attester_key_id == stem

    payload = base64.b64decode(envelope["payload"], validate=True)
    media = b"application/vnd.in-toto+json"
    assert envelope["payloadType"].encode() == media
    encoding = b"DSSEv1 %d %s %d %s" % (len(media), media, len(payload), payload)
    message = _DOMAIN + b"\x00" + stem.encode() + b"\x00" + encoding
    keys: Any = signed.key_bundle["pubkeys"]
    first, second = envelope["signatures"]
    assert (first["keyid"], second["keyid"]) == (f"{stem}:ed25519", f"{stem}:ml-dsa-65")
    classical = Ed25519PublicKey.from_public_bytes(base64.b64decode(keys["ed25519"]))
    lattice = MLDSA65PublicKey.from_public_bytes(base64.b64decode(keys["ml-dsa-65"]))
    classical.verify(base64.b64decode(first["sig"]), message)
    lattice.verify(base64.b64decode(second["sig"]), message, context=_DOMAIN)
    with pytest.raises(InvalidSignature):
        classical.verify(base64.b64decode(first["sig"]), encoding)

    assert payload == _compact(json.loads(payload))
    assert json.loads(payload) == {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://anulum.li/attestations/rigor-foundry.attempt-judgement.v1",
        "subject": [
            {
                "name": "publish.main:2027-01-04:0123456789abcdef0123456789abcdef",
                "digest": {"sha256": "b" * 64},
            }
        ],
        "predicate": {
            "schema_version": "attempt_judgement_predicate.v1",
            "operation_id": "publish.main:2027-01-04",
            "attempt_id": "0123456789abcdef0123456789abcdef",
            "intent_sha256": "a" * 64,
            "observation_seq": 41,
            "parent_generation": 0,
            "verdict": judgement.verdict,
            "reason": judgement.reason,
            "evidence_bundle_sha256": "b" * 64,
            "issued_at_utc": "2026-12-24T21:00:00Z",
            "rigor_foundry_version": "1.1.0",
            "corrects_statement_sha256": None,
            "attester_key_id": stem,
        },
    }
    assert read_attempt_statement(signed.envelope) == judgement


def test_a_judgement_and_its_statement_are_values(gate: GateKey) -> None:
    """What was checked when it was made, or signed, cannot be changed afterwards."""
    changes: tuple[tuple[object, str], ...] = (
        (_ADMITTED, "verdict"),
        (emit_attempt_statement(_ADMITTED, gate), "envelope"),
    )
    for value, field in changes:
        with pytest.raises(FrozenInstanceError):
            setattr(value, field, "admitted")


@pytest.mark.parametrize("reason", sorted(REFUSAL_REASONS))
def test_every_published_reason_has_the_form_that_the_hub_accepts(
    gate: GateKey, reason: str
) -> None:
    """Each reason is a short lower-case word with an explanation, and it can be stated."""
    assert reason[0].isalpha()
    assert reason == reason.lower()
    assert reason.replace("_", "").isalnum()
    assert reason.isascii()
    assert len(reason) <= 64
    assert REFUSAL_REASONS[reason].endswith(".")
    signed = emit_attempt_statement(replace(_REFUSED, reason=reason), gate)
    assert read_attempt_statement(signed.envelope).reason == reason


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"operation_id": ""}, "operation_id must be 1 to 128"),
        ({"operation_id": "x" * 129}, "operation_id must be 1 to 128"),
        ({"operation_id": "a/b"}, "operation_id must be 1 to 128"),
        ({"operation_id": "op\n"}, "operation_id must be 1 to 128"),
        ({"operation_id": 7}, "are text"),
        ({"attempt_id": "A" * 32}, "attempt_id must be 32"),
        ({"attempt_id": "a" * 31}, "attempt_id must be 32"),
        ({"attempt_id": "a" * 32 + "\n"}, "attempt_id must be 32"),
        ({"attempt_id": None}, "are text"),
        ({"intent_sha256": "a" * 63}, "intent_sha256"),
        ({"observation_seq": 0}, "observation_seq must be an integer from 1"),
        ({"observation_seq": 2**53}, "observation_seq must be an integer from 1"),
        ({"observation_seq": True}, "observation_seq must be an integer from 1"),
        ({"observation_seq": "41"}, "observation_seq must be an integer from 1"),
        ({"parent_generation": -1}, "parent_generation must be an integer from 0"),
        ({"parent_generation": False}, "parent_generation must be an integer from 0"),
        ({"verdict": "ADMIT"}, "verdict must be admitted or refused"),
        ({"verdict": ["admitted"]}, "verdict must be admitted or refused"),
        ({"reason": "observation_not_positive"}, "an admission names no reason"),
        ({"reason": None}, "are text"),
        ({"verdict": "refused"}, "must name one of the published reasons"),
        ({"verdict": "refused", "reason": "other"}, "must name one of the published reasons"),
        ({"evidence_bundle_sha256": "B" * 64}, "evidence_bundle_sha256"),
        ({"issued_at_utc": "2026-12-24T21:00:00"}, "issued_at_utc must be a UTC timestamp"),
        ({"issued_at_utc": "2026-02-30T21:00:00Z"}, "issued_at_utc must be a valid calendar"),
        ({"issued_at_utc": 1}, "are text"),
        ({"rigor_foundry_version": "1.1"}, "rigor_foundry_version"),
        ({"corrects_statement_sha256": ""}, "corrects_statement_sha256"),
    ],
)
def test_a_value_that_the_hub_could_not_keep_is_refused(
    changes: dict[str, Any], message: str
) -> None:
    """No judgement holds a value of another form than the admission row."""
    with pytest.raises(ValueError, match=message):
        replace(_ADMITTED, **changes)


def test_the_bounds_of_every_number_and_name_are_accepted() -> None:
    """The largest and the smallest permitted values make a judgement."""
    widest = replace(
        _ADMITTED,
        operation_id="aZ0._:-" + "x" * 121,
        observation_seq=2**53 - 1,
        parent_generation=2**53 - 1,
    )
    assert widest.submission == f"{widest.operation_id}:{widest.attempt_id}"
    assert replace(_ADMITTED, operation_id="o", observation_seq=1).observation_seq == 1


def _altered(envelope: bytes, change: Callable[[dict[str, Any]], None]) -> bytes:
    """Return the envelope with a changed statement, written canonically again."""
    outer = json.loads(envelope)
    statement = json.loads(base64.b64decode(outer["payload"]))
    change(statement)
    outer["payload"] = base64.b64encode(_compact(statement)).decode()
    return _compact(outer)


def _outer(envelope: bytes, **changes: object) -> bytes:
    """Return the envelope with changed members of its own."""
    return _compact({**json.loads(envelope), **changes})


@pytest.mark.parametrize(
    ("alter", "message"),
    [
        (lambda e: e + b"\n", "not canonical JSON"),
        (lambda e: b"{" + e, "JSON"),
        (lambda e: e[:-1] + b',"payload":""}', "payload"),
        (lambda e: b"[]", "missing or unknown fields"),
        (lambda e: _outer(e, extra=1), "missing or unknown fields"),
        (lambda e: _outer(e, payloadType="text/plain"), "holds no in-toto statement"),
        (lambda e: _outer(e, payload=1), "holds no in-toto statement"),
        (lambda e: _outer(e, payload="*"), "holds no base64 payload"),
        (lambda e: _outer(e, payload="é"), "holds no base64 payload"),
        (lambda e: _outer(e, payload="e31="), "holds no canonical base64 payload"),
        (lambda e: _outer(e, payload="e30="), "missing or unknown fields"),
        (lambda e: _outer(e, payload="eyB9"), "missing or unknown fields"),
        (lambda e: e.ljust(MAX_ENVELOPE_BYTES + 1), "is larger than 65536 bytes"),
        (lambda e: e.ljust(MAX_ENVELOPE_BYTES), "not canonical JSON"),
        (lambda e: _altered(e, lambda s: s.update(predicate=[])), "has no predicate object"),
        (lambda e: _altered(e, lambda s: s.update(_type="x")), "does not bind the evidence"),
        (
            lambda e: _altered(e, lambda s: s.update(predicateType="x")),
            "does not bind the evidence",
        ),
        (
            lambda e: _altered(e, lambda s: s["subject"][0].update(name="other")),
            "does not bind the evidence",
        ),
        (
            lambda e: _altered(e, lambda s: s["subject"].append(s["subject"][0])),
            "does not bind the evidence",
        ),
        (
            lambda e: _altered(
                e, lambda s: s["predicate"].update(evidence_bundle_sha256="c" * 64)
            ),
            "does not bind the evidence",
        ),
        (
            lambda e: _altered(e, lambda s: s["predicate"].update(schema_version="other")),
            "is not attempt_judgement_predicate.v1",
        ),
        (
            lambda e: _altered(e, lambda s: s["predicate"].update(attester_key_id=None)),
            "is not attempt_judgement_predicate.v1",
        ),
        (
            lambda e: _altered(e, lambda s: s["predicate"].pop("reason")),
            "missing or unknown fields",
        ),
        (
            lambda e: _altered(e, lambda s: s["predicate"].update(admission_index=0)),
            "missing or unknown fields",
        ),
        (
            lambda e: _altered(e, lambda s: s["predicate"].update(verdict="refused")),
            "must name one of the published reasons",
        ),
    ],
)
def test_an_envelope_that_states_something_else_is_refused(
    gate: GateKey, alter: Callable[[bytes], bytes], message: str
) -> None:
    """Every change of the form, the statement or its binding is refused by name."""
    envelope = emit_attempt_statement(_ADMITTED, gate).envelope
    with pytest.raises(ValueError, match=message):
        read_attempt_statement(alter(envelope))


def test_a_correction_names_the_statement_that_it_corrects(gate: GateKey) -> None:
    """The new judgement names the digest of the whole earlier envelope and can be signed."""
    earlier = emit_attempt_statement(_ADMITTED, gate)
    later = replace(_REFUSED, issued_at_utc="2026-12-24T22:00:00Z", observation_seq=44)
    corrected = correct_judgement(later, earlier.envelope)
    assert corrected == replace(later, corrects_statement_sha256=earlier.envelope_sha256)
    again = emit_attempt_statement(corrected, gate)
    assert read_attempt_statement(again.envelope) == corrected
    assert correct_judgement(_REFUSED, earlier.envelope).issued_at_utc == _ADMITTED.issued_at_utc


@pytest.mark.parametrize(
    ("before", "after", "message"),
    [
        (_ADMITTED, replace(_REFUSED, operation_id="other"), "about another attempt"),
        (_ADMITTED, replace(_REFUSED, attempt_id="f" * 32), "about another attempt"),
        (_ADMITTED, replace(_REFUSED, intent_sha256="f" * 64), "about another attempt"),
        (_ADMITTED, _ADMITTED, "must change the verdict"),
        (_REFUSED, replace(_REFUSED, reason="rows_out_of_order"), "must change the verdict"),
        (
            _ADMITTED,
            replace(_REFUSED, issued_at_utc="2026-12-24T20:59:59Z"),
            "cannot be older",
        ),
        (
            replace(_ADMITTED, corrects_statement_sha256="d" * 64),
            _REFUSED,
            "cannot be corrected again",
        ),
    ],
)
def test_a_correction_that_the_hub_would_refuse_is_not_made(
    gate: GateKey, before: AttemptJudgement, after: AttemptJudgement, message: str
) -> None:
    """One correction for each attempt; it changes the verdict and follows the first."""
    earlier = emit_attempt_statement(before, gate).envelope
    with pytest.raises(ValueError, match=message):
        correct_judgement(after, earlier)

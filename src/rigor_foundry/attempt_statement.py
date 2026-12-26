# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — signed statements about one attempt of an operation
"""State, after an effect, whether the evidence of one attempt is admitted or refused.

The statement is an in-toto Statement v1. Its subject is the evidence bundle that was
judged, named ``<operation_id>:<attempt_id>``, with the digest that the bundle has in
``synapse.evidence-bundle.v1``. The predicate repeats the values that the hub keeps in
its admission row, so a program can compare the two. It says nothing about that row
itself, which is written later and names the digest of the signed statement. The form is
provisional: the fields of the predicate can change before RigorFoundry 1.1.0.

A refusal names one reason of ``REFUSAL_REASONS``: the first that applies, in the order in
which they stand there. A bundle that cannot be read, or
that lacks a row, gives no judgement and no statement.

The statement is signed as ``hybrid_envelope`` describes. A signature grants nothing:
who relies on the statement checks it offline against its own trust records.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from types import MappingProxyType
from typing import Final

from .hybrid_envelope import sign_hybrid_envelope
from .jcs import MAX_SAFE_INTEGER, canonical_json_bytes, load_json_document
from .model_primitives import require_digest, require_semantic_version
from .plan_admission import MEDIA_TYPE, STATEMENT_TYPE, GateKey, parse_utc_second

# Provisional until RigorFoundry 1.1.0.
PREDICATE_TYPE: Final = "https://anulum.li/attestations/rigor-foundry.attempt-judgement.v1"
PREDICATE_SCHEMA: Final = "attempt_judgement_predicate.v1"
MAX_ENVELOPE_BYTES: Final = 64 * 1024
ADMITTED: Final = "admitted"
REFUSED: Final = "refused"
REFUSAL_REASONS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "rows_out_of_order": (
            "Declaration, approval, opening, end and observation do not follow in this order."
        ),
        "intent_not_the_declared_one": (
            "The attempt was opened for an intent whose digest is not that of the declared one."
        ),
        "approval_for_another_intent": (
            "The approval that opened the attempt names the digest of another intent."
        ),
        "approval_replaced_before_opening": (
            "Another decision about the same intent stands between the approval and the opening."
        ),
        "approver_not_independent": (
            "The approver declared the operation or executed one of its attempts."
        ),
        "attempt_without_effect": (
            "The attempt ended in a seal, or its executor reported that it was not started "
            "or that it failed."
        ),
        "observer_not_independent": (
            "The observer declared the operation or executed one of its attempts."
        ),
        "observation_not_positive": (
            "The judged observation does not say that the effect was seen and verified."
        ),
        "closed_by_the_hub": (
            "The hub closed the attempt for good; it can say so when a contradiction found no "
            "place in the journal."
        ),
        "contradicted_after_admission": (
            "An observation contradicted the effect after an earlier admission of the attempt."
        ),
        "observed_effect_not_named": (
            "The judged observation carries no digest of the effect that was seen."
        ),
        "observed_effect_differs": (
            "The effect that was observed is not the effect that was declared."
        ),
    }
)
_OPERATION_ID: Final = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_ATTEMPT_ID: Final = re.compile(r"[0-9a-f]{32}")
_STATEMENT_FIELDS: Final = frozenset({"_type", "predicateType", "subject", "predicate"})
_ENVELOPE_FIELDS: Final = frozenset({"payloadType", "payload", "signatures"})


def _count(value: object, minimum: int, field_name: str) -> None:
    """Refuse a value that is no exact integer from ``minimum`` to 2**53 - 1."""
    if type(value) is not int or not minimum <= value <= MAX_SAFE_INTEGER:
        raise ValueError(f"{field_name} must be an integer from {minimum} to 2**53 - 1")


@dataclass(frozen=True)
class AttemptJudgement:
    """What RIGOR-FOUNDRY says about the evidence of one attempt.

    Attributes
    ----------
    operation_id : str
        The operation, as it was declared: 1 to 128 of ``A-Z a-z 0-9 . _ : -``.
    attempt_id : str
        The attempt, 32 lower-case hexadecimal digits.
    intent_sha256 : str
        The digest that was computed here from the declared intent. After a refusal for
        ``intent_not_the_declared_one`` the attempt itself names another one.
    observation_seq : int
        The place of the judged observation in the hub's journal, 1 or more.
    parent_generation : int
        The generation of the compiled rules that govern the hub; 0 when none does.
    verdict : str
        ``admitted`` or ``refused``.
    reason : str
        A name of ``REFUSAL_REASONS`` for a refusal, the empty text for an admission.
    evidence_bundle_sha256 : str
        The digest that the judged bundle has in its own contract.
    issued_at_utc : str
        The time of the judgement, UTC to the second.
    rigor_foundry_version : str
        The semantic version of RIGOR-FOUNDRY whose rules judged.
    corrects_statement_sha256 : str | None, default=None
        The digest of the envelope that this judgement corrects.
    """

    operation_id: str
    attempt_id: str
    intent_sha256: str
    observation_seq: int
    parent_generation: int
    verdict: str
    reason: str
    evidence_bundle_sha256: str
    issued_at_utc: str
    rigor_foundry_version: str
    corrects_statement_sha256: str | None = None

    def __post_init__(self) -> None:
        """Validate every field; a refusal and its reason belong together."""
        for value in (self.operation_id, self.attempt_id, self.reason, self.issued_at_utc):
            if not isinstance(value, str):
                raise ValueError("the identifiers, reason and time of a judgement are text")
        if _OPERATION_ID.fullmatch(self.operation_id) is None:
            raise ValueError("operation_id must be 1 to 128 of A-Z a-z 0-9 . _ : -")
        if _ATTEMPT_ID.fullmatch(self.attempt_id) is None:
            raise ValueError("attempt_id must be 32 lower-case hexadecimal digits")
        require_digest(self.intent_sha256, "intent_sha256")
        _count(self.observation_seq, 1, "observation_seq")
        _count(self.parent_generation, 0, "parent_generation")
        if self.verdict not in (ADMITTED, REFUSED):
            raise ValueError(f"verdict must be {ADMITTED} or {REFUSED}")
        if self.verdict == ADMITTED and self.reason != "":
            raise ValueError("an admission names no reason")
        if self.verdict == REFUSED and self.reason not in REFUSAL_REASONS:
            raise ValueError("a refusal must name one of the published reasons")
        require_digest(self.evidence_bundle_sha256, "evidence_bundle_sha256")
        parse_utc_second(self.issued_at_utc, "issued_at_utc")
        require_semantic_version(self.rigor_foundry_version, "rigor_foundry_version")
        if self.corrects_statement_sha256 is not None:
            require_digest(self.corrects_statement_sha256, "corrects_statement_sha256")

    @property
    def submission(self) -> str:
        """Return the name of the attempt in the statement, ``<operation_id>:<attempt_id>``."""
        return f"{self.operation_id}:{self.attempt_id}"


@dataclass(frozen=True)
class AttemptStatement:
    """One signed statement about an attempt.

    Attributes
    ----------
    envelope : bytes
        The DSSE envelope as RFC 8785 bytes, with no trailing newline.
    envelope_sha256 : str
        ``sha256(envelope)``, the ``statement_sha256`` of the hub's admission row.
    attester_key_id : str
        The full key stem of the signing pair.
    key_bundle : dict[str, object]
        The signing pair's public ``gotm-key-bundle.v1``.
    """

    envelope: bytes
    envelope_sha256: str
    attester_key_id: str
    key_bundle: dict[str, object]


def attempt_statement(judgement: AttemptJudgement, *, attester_key_id: str) -> dict[str, object]:
    """Return the in-toto Statement v1 of one judgement.

    Parameters
    ----------
    judgement : AttemptJudgement
        The judgement to state.
    attester_key_id : str
        The full key stem of the signing ``rigor_gate`` pair.

    Returns
    -------
    dict[str, object]
        The statement, with the judged bundle as its single subject.
    """
    predicate: dict[str, object] = {
        field.name: getattr(judgement, field.name) for field in fields(judgement)
    }
    return {
        "_type": STATEMENT_TYPE,
        "predicateType": PREDICATE_TYPE,
        "subject": [
            {"name": judgement.submission, "digest": {"sha256": judgement.evidence_bundle_sha256}}
        ],
        "predicate": {
            "schema_version": PREDICATE_SCHEMA,
            "attester_key_id": attester_key_id,
            **predicate,
        },
    }


def emit_attempt_statement(judgement: AttemptJudgement, key: GateKey) -> AttemptStatement:
    """Sign and return the statement of one judgement.

    Parameters
    ----------
    judgement : AttemptJudgement
        The judgement to state.
    key : GateKey
        The operator's ``rigor_gate`` hybrid pair.

    Returns
    -------
    AttemptStatement
        The canonical envelope, its digest, and the signer's public identity.
    """
    stem = key.stem()
    statement = attempt_statement(judgement, attester_key_id=stem)
    envelope = sign_hybrid_envelope(canonical_json_bytes(statement), key)
    return AttemptStatement(
        envelope=envelope,
        envelope_sha256=hashlib.sha256(envelope).hexdigest(),
        attester_key_id=stem,
        key_bundle=key.bundle(),
    )


def _canonical_object(data: bytes, names: frozenset[str], label: str) -> dict[str, object]:
    """Read one JSON object that is written canonically and has exactly these members."""
    document = load_json_document(data, label=label)
    if not isinstance(document, dict) or set(document) != names:
        raise ValueError(f"the {label} has missing or unknown fields")
    if canonical_json_bytes(document) != data:
        raise ValueError(f"the {label} is not canonical JSON")
    return document


def read_attempt_statement(envelope: bytes) -> AttemptJudgement:
    """Return the judgement that one envelope states, without checking its signatures.

    Parameters
    ----------
    envelope : bytes
        The exact envelope, as RFC 8785 bytes.

    Returns
    -------
    AttemptJudgement
        The judgement as it is written there. Whether its signer is trusted is a
        question for the reader's own trust records.

    Raises
    ------
    ValueError
        If the envelope is too large, is not canonical JSON, or does not hold one
        statement of this form.
    """
    if len(envelope) > MAX_ENVELOPE_BYTES:
        raise ValueError(f"the statement envelope is larger than {MAX_ENVELOPE_BYTES} bytes")
    outer = _canonical_object(envelope, _ENVELOPE_FIELDS, "statement envelope")
    if outer["payloadType"] != MEDIA_TYPE or not isinstance(outer["payload"], str):
        raise ValueError("the statement envelope holds no in-toto statement")
    try:
        payload = base64.b64decode(outer["payload"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("the statement envelope holds no base64 payload") from exc
    if base64.b64encode(payload).decode("ascii") != outer["payload"]:
        raise ValueError("the statement envelope holds no canonical base64 payload")
    statement = _canonical_object(payload, _STATEMENT_FIELDS, "attempt statement")
    predicate = statement["predicate"]
    if not isinstance(predicate, dict):
        raise ValueError("the attempt statement has no predicate object")
    values = dict(predicate)
    attester_key_id = values.pop("attester_key_id", None)
    schema_version = values.pop("schema_version", None)
    if schema_version != PREDICATE_SCHEMA or not isinstance(attester_key_id, str):
        raise ValueError(f"the attempt statement is not {PREDICATE_SCHEMA}")
    if set(values) != {field.name for field in fields(AttemptJudgement)}:
        raise ValueError("the attempt statement has missing or unknown fields")
    judgement = AttemptJudgement(**values)
    if attempt_statement(judgement, attester_key_id=attester_key_id) != statement:
        raise ValueError("the attempt statement does not bind the evidence that it judges")
    return judgement


def correct_judgement(judgement: AttemptJudgement, earlier: bytes) -> AttemptJudgement:
    """Return a judgement as the correction of an earlier statement.

    Parameters
    ----------
    judgement : AttemptJudgement
        The new judgement, which names no statement that it corrects.
    earlier : bytes
        The envelope of the statement to correct.

    Returns
    -------
    AttemptJudgement
        The judgement, naming the digest of the earlier envelope.

    Raises
    ------
    ValueError
        If the earlier statement is about another attempt, is a correction itself, has
        the same verdict, or was issued later. The hub keeps one correction for each
        attempt, and it must change the verdict.
    """
    before = read_attempt_statement(earlier)
    if (before.submission, before.intent_sha256) != (
        judgement.submission,
        judgement.intent_sha256,
    ):
        raise ValueError("the earlier statement is about another attempt")
    if before.corrects_statement_sha256 is not None:
        raise ValueError("a correction cannot be corrected again")
    if before.verdict == judgement.verdict:
        raise ValueError("a correction must change the verdict")
    if before.issued_at_utc > judgement.issued_at_utc:
        raise ValueError("a correction cannot be older than the statement that it corrects")
    return replace(judgement, corrects_statement_sha256=hashlib.sha256(earlier).hexdigest())

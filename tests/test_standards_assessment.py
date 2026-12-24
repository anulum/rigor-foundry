# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for signed control assessments and adapter locks
"""Read a signed control assessment and the adapter locks its evidence binds."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Any

import pytest
from standards_contract_support import (
    LOCK,
    OTHER_LOCK,
    Review,
    assessment,
    control,
    locks,
    subject_for,
    timeline,
)

from rigor_foundry.standards_assessment import (
    ADAPTER_LOCKS_SCHEMA,
    CONTROL_ASSESSMENT_SCHEMA,
    parse_adapter_locks,
    parse_control_assessment,
)

TIMES = timeline()
SUBJECT = subject_for("demo", "a" * 40, control())
DOCUMENT = assessment(SUBJECT, TIMES, reviews=[Review("grace", "grace-key")])


def _changed(**changes: Any) -> bytes:
    """Return the assessment document with top-level changes."""
    return json.dumps(json.loads(DOCUMENT) | changes).encode()


def test_an_assessment_is_read_with_its_subject_evidence_and_reviews() -> None:
    """Keep the subject, decision, effective-from instant, evidence, attestations and digest."""
    parsed = parse_control_assessment(DOCUMENT)
    assert parsed.subject == SUBJECT
    assert parsed.decision == "pass"
    assert parsed.effective_from == TIMES.instant(30)
    assert [item.evidence_id for item in parsed.evidence] == ["report-1"]
    assert [review.reviewer_id for review in parsed.reviews] == ["grace"]
    assert parsed.sha256 == hashlib.sha256(DOCUMENT).hexdigest()
    assert CONTROL_ASSESSMENT_SCHEMA == "rigor.standards.control-assessment.v1"


def test_the_signed_body_leaves_out_the_reviews_and_binds_the_subject() -> None:
    """Sign the same body with or without attestations, and another body for another subject."""
    parsed = parse_control_assessment(DOCUMENT)
    unsigned = parse_control_assessment(_changed(reviews=[]))
    assert parsed.body_digest(SUBJECT) == unsigned.body_digest(SUBJECT)
    assert parsed.reviews[0].assessment_body_digest == parsed.body_digest(SUBJECT)
    other = replace(SUBJECT, commit_sha="b" * 40)
    assert parsed.body_digest(other) != parsed.body_digest(SUBJECT)


@pytest.mark.parametrize(
    ("document", "message"),
    [
        (b"[]", "must have exactly"),
        (_changed(schema_version="other"), "schema_version is not"),
        (_changed(decision="approved"), "decision is unsupported"),
        (_changed(decision=["pass"]), "decision is unsupported"),
        (_changed(subject={"repository": "demo"}), "subject must have exactly"),
        (_changed(subject=SUBJECT.to_dict() | {"control_id": " "}), "subject.control_id"),
        (_changed(assessor=""), "assessor must be a non-empty string"),
        (_changed(assessed_at="yesterday"), "assessed_at"),
        (_changed(evidence={}), "evidence must be a list"),
        (_changed(reviews="none"), "reviews must be a list"),
    ],
)
def test_a_malformed_assessment_is_refused(document: bytes, message: str) -> None:
    """Refuse every shape and member the schema does not admit."""
    with pytest.raises(ValueError, match=message):
        parse_control_assessment(document)


def test_evidence_or_a_review_that_does_not_match_its_digest_is_refused() -> None:
    """Refuse an evidence reference or attestation whose content was changed after hashing."""
    document = json.loads(DOCUMENT)
    document["evidence"][0]["artifact_size"] += 1
    with pytest.raises(ValueError, match="evidence digest"):
        parse_control_assessment(json.dumps(document).encode())
    document = json.loads(DOCUMENT)
    document["reviews"][0]["decision"] = "fail"
    with pytest.raises(ValueError):
        parse_control_assessment(json.dumps(document).encode())


def test_adapter_locks_are_read_once_per_adapter() -> None:
    """Read every lock with its digest, and refuse an empty list or one adapter locked twice."""
    data = locks()
    parsed = parse_adapter_locks(data)
    assert parsed.locks == (LOCK,)
    assert parsed.sha256 == hashlib.sha256(data).hexdigest()
    assert ADAPTER_LOCKS_SCHEMA == "rigor.standards.adapter-locks.v1"
    with pytest.raises(ValueError, match="each once"):
        parse_adapter_locks(locks(LOCK, OTHER_LOCK))
    empty = json.dumps({"schema_version": ADAPTER_LOCKS_SCHEMA, "adapters": []}).encode()
    with pytest.raises(ValueError, match="at least one adapter"):
        parse_adapter_locks(empty)


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"adapters": []}, "exactly schema_version and adapters"),
        ({"schema_version": "other", "adapters": []}, "schema_version is not"),
        ({"schema_version": ADAPTER_LOCKS_SCHEMA, "adapters": {}}, "adapters must be a list"),
    ],
)
def test_a_malformed_adapter_lock_document_is_refused(
    document: dict[str, object], message: str
) -> None:
    """Refuse a lock document of another shape or schema."""
    with pytest.raises(ValueError, match=message):
        parse_adapter_locks(json.dumps(document).encode())

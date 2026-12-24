# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — signed assessments of one standards control
"""Read the signed assessment of one control and the adapter locks its evidence binds.

A ``rigor.standards.control-assessment.v1`` document names its subject (the
repository, the full commit, the control and the digests of the control and of
its evidence contract), the assessor, the instant the assessment takes effect
from, the decision, the evidence references and the reviewer attestations.

Reviewers sign the assessment's body: everything except the attestations,
with the subject the audit itself expects. An attestation therefore cannot be
moved to another commit, control or pack edition, and ``assessed_at`` is the
effective-from instant the reviewers signed, not a time anything proves.

A ``rigor.standards.adapter-locks.v1`` document lists the locked adapters the
evidence must bind, each under one identifier.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Final, cast

from .control_assessment import EvidenceReference
from .effective_profile import AdapterLock
from .jcs import load_json_document
from .model_primitives import parse_utc_timestamp, require_utc_timestamp
from .models import canonical_digest
from .review_attestation import ReviewDecision, ReviewerAttestation

CONTROL_ASSESSMENT_SCHEMA: Final = "rigor.standards.control-assessment.v1"
ADAPTER_LOCKS_SCHEMA: Final = "rigor.standards.adapter-locks.v1"
_DECISIONS: Final = frozenset(
    {"unassessed", "needs-evidence", "blocked", "fail", "pass", "accepted-risk"}
)
_ASSESSMENT_FIELDS: Final = frozenset(
    {"schema_version", "subject", "assessor", "assessed_at", "decision", "evidence", "reviews"}
)
_SUBJECT_FIELDS: Final = (
    "repository",
    "commit_sha",
    "control_id",
    "control_digest",
    "contract_digest",
)


@dataclass(frozen=True)
class AssessmentSubject:
    """The exact repository commit, control and contract one assessment is about."""

    repository: str
    commit_sha: str
    control_id: str
    control_digest: str
    contract_digest: str

    def to_dict(self) -> dict[str, str]:
        """Return the subject as it is signed."""
        return {
            "repository": self.repository,
            "commit_sha": self.commit_sha,
            "control_id": self.control_id,
            "control_digest": self.control_digest,
            "contract_digest": self.contract_digest,
        }


@dataclass(frozen=True)
class SignedAssessment:
    """One parsed control assessment, with the SHA-256 of its exact bytes."""

    subject: AssessmentSubject
    assessor: str
    assessed_at: str
    decision: ReviewDecision
    evidence: tuple[EvidenceReference, ...]
    reviews: tuple[ReviewerAttestation, ...]
    sha256: str

    @property
    def effective_from(self) -> datetime:
        """Return the effective-from instant the reviewers signed."""
        return parse_utc_timestamp(self.assessed_at, "assessment.assessed_at")

    def body_digest(self, subject: AssessmentSubject) -> str:
        """Return the digest reviewers sign, for the subject the audit expects.

        Parameters
        ----------
        subject : AssessmentSubject
            The subject the audit expects; for an assessment of that subject it
            equals the document's own.

        Returns
        -------
        str
            The canonical digest of the assessment without its attestations.
        """
        return canonical_digest(
            {
                "schema_version": CONTROL_ASSESSMENT_SCHEMA,
                "subject": subject.to_dict(),
                "assessor": self.assessor,
                "assessed_at": self.assessed_at,
                "decision": self.decision,
                "evidence": [item.to_dict() for item in self.evidence],
            }
        )


def _text(value: object, field: str) -> str:
    """Return a non-empty string, or refuse."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _list(value: object, field: str) -> list[object]:
    """Return a list, or refuse."""
    if not isinstance(value, list):
        raise ValueError(f"{field} must be a list")
    return cast(list[object], value)


def _subject(value: object) -> AssessmentSubject:
    """Return the subject of an assessment, or refuse its shape."""
    if not isinstance(value, dict) or set(value) != set(_SUBJECT_FIELDS):
        raise ValueError(f"the assessment subject must have exactly {', '.join(_SUBJECT_FIELDS)}")
    fields = cast(dict[str, object], value)
    return AssessmentSubject(*(_text(fields[name], f"subject.{name}") for name in _SUBJECT_FIELDS))


def parse_control_assessment(data: bytes) -> SignedAssessment:
    """Return one signed control assessment.

    Parameters
    ----------
    data : bytes
        The assessment exactly as read.

    Returns
    -------
    SignedAssessment
        The subject, assessor, effective-from instant, decision, evidence,
        attestations and the SHA-256 of the bytes.

    Raises
    ------
    ValueError
        When the document is not an assessment or a member is malformed,
        including an evidence reference or attestation whose digest does not
        match its content.
    """
    document = load_json_document(data, label="control assessment")
    if not isinstance(document, dict) or set(document) != _ASSESSMENT_FIELDS:
        raise ValueError(f"the control assessment must have exactly {sorted(_ASSESSMENT_FIELDS)}")
    fields = cast(dict[str, object], document)
    if fields["schema_version"] != CONTROL_ASSESSMENT_SCHEMA:
        raise ValueError(
            f"the control assessment's schema_version is not {CONTROL_ASSESSMENT_SCHEMA}"
        )
    decision = fields["decision"]
    if not isinstance(decision, str) or decision not in _DECISIONS:
        raise ValueError("the control assessment's decision is unsupported")
    return SignedAssessment(
        subject=_subject(fields["subject"]),
        assessor=_text(fields["assessor"], "assessor"),
        assessed_at=require_utc_timestamp(fields["assessed_at"], "assessed_at"),
        decision=cast(ReviewDecision, decision),
        evidence=tuple(
            EvidenceReference.from_dict(item) for item in _list(fields["evidence"], "evidence")
        ),
        reviews=tuple(
            ReviewerAttestation.from_dict(item) for item in _list(fields["reviews"], "reviews")
        ),
        sha256=hashlib.sha256(data).hexdigest(),
    )


@dataclass(frozen=True)
class AdapterLocks:
    """The locked adapters evidence may bind, with the SHA-256 of their document."""

    locks: tuple[AdapterLock, ...]
    sha256: str


def parse_adapter_locks(data: bytes) -> AdapterLocks:
    """Return the adapter locks of one document.

    Parameters
    ----------
    data : bytes
        The document exactly as read.

    Returns
    -------
    AdapterLocks
        Every lock and the SHA-256 of the bytes.

    Raises
    ------
    ValueError
        When the document is not an adapter-lock list, a lock does not match its
        digest, or one adapter identifier is locked twice.
    """
    document = load_json_document(data, label="adapter locks")
    if not isinstance(document, dict) or set(document) != {"schema_version", "adapters"}:
        raise ValueError("the adapter locks must have exactly schema_version and adapters")
    if document["schema_version"] != ADAPTER_LOCKS_SCHEMA:
        raise ValueError(f"the adapter locks' schema_version is not {ADAPTER_LOCKS_SCHEMA}")
    locks = tuple(AdapterLock.from_dict(item) for item in _list(document["adapters"], "adapters"))
    identifiers = [lock.adapter_id for lock in locks]
    if not locks or len(set(identifiers)) != len(identifiers):
        raise ValueError("the adapter locks must name at least one adapter, each once")
    return AdapterLocks(locks, hashlib.sha256(data).hexdigest())


def render_adapter_locks(locks: tuple[AdapterLock, ...]) -> str:
    """Return adapter locks as the document that :func:`parse_adapter_locks` reads.

    Parameters
    ----------
    locks : tuple[AdapterLock, ...]
        The locks, in any order.

    Returns
    -------
    str
        The document; the same locks always give the same bytes.
    """
    ordered = sorted(locks, key=lambda lock: lock.adapter_id)
    document = {
        "schema_version": ADAPTER_LOCKS_SCHEMA,
        "adapters": [lock.to_dict() for lock in ordered],
    }
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — real signed assessments for the standards contract tests
"""Build real signed control assessments over a real committed repository.

Keys are the deterministic Ed25519 fixture keys; every attestation is really
signed, every trust policy holds the real public keys, and commits are made by
Git at a chosen time, signed with SSH when a test asks for it.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from repository_audit_git_repository import GitRepository
from signing_fixtures import private_key, public_key_hex, sign_message
from standards_support import registry_bytes, registry_document, registry_sha256

from rigor_foundry.control_assessment import EvidenceReference
from rigor_foundry.effective_profile import AdapterLock
from rigor_foundry.review_attestation import ReviewDecision, ReviewerAttestation
from rigor_foundry.standard_pack import ControlDefinition
from rigor_foundry.standards_assessment import (
    ADAPTER_LOCKS_SCHEMA,
    CONTROL_ASSESSMENT_SCHEMA,
    AssessmentSubject,
    parse_control_assessment,
)
from rigor_foundry.standards_registry import parse_registry
from rigor_foundry.standards_reviewer_roster import REVIEWER_ROSTER_SCHEMA
from rigor_foundry.trust import REVIEW_ATTESTATION_SIGNATURE_DOMAIN, TrustedPublicKey
from rigor_foundry.verification_policy import OfflineTrustPolicy, VerificationKeyPolicy

REPORT = b'{"adapter": "rigor-scan", "findings": []}\n'
REPORT_PATH = "evidence/report.json"
DAY = 24 * 60.0
LOCK = AdapterLock.build(
    adapter_id="rigor-scan",
    version="1.0.0",
    executable_digest="1" * 64,
    config_digest="2" * 64,
    command_digest="3" * 64,
    environment_digest="4" * 64,
    domains=("application-security",),
)
OTHER_LOCK = AdapterLock.build(
    adapter_id="rigor-scan",
    version="1.0.0",
    executable_digest="5" * 64,
    config_digest="2" * 64,
    command_digest="3" * 64,
    environment_digest="4" * 64,
    domains=("application-security",),
)


def stamp(moment: datetime) -> str:
    """Return one UTC timestamp in RIGOR's form."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Timeline:
    """Instants counted in minutes from one base two hours before the test runs."""

    base: datetime

    def instant(self, minutes: float) -> datetime:
        """Return the instant ``minutes`` after the base."""
        return self.base + timedelta(minutes=minutes)

    def at(self, minutes: float) -> str:
        """Return the timestamp ``minutes`` after the base."""
        return stamp(self.instant(minutes))


def timeline() -> Timeline:
    """Return a timeline whose base lies two whole hours in the past."""
    return Timeline(datetime.now(UTC).replace(microsecond=0) - timedelta(hours=2))


def ssh_key_file(directory: Path, key_id: str) -> Path:
    """Write the fixture key ``key_id`` as an OpenSSH private key Git can sign with."""
    path = directory / f"{key_id}.ssh"
    path.write_bytes(
        private_key(key_id).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    return path


def commit_at(
    repository: GitRepository, when: datetime, message: str, *, signing_key: Path | None = None
) -> str:
    """Commit every path at ``when``, SSH-signed with ``signing_key`` when given."""
    repository.git_command("add", "--all")
    moment = when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    signing = (
        []
        if signing_key is None
        else ["-c", "gpg.format=ssh", "-c", f"user.signingkey={signing_key}"]
    )
    arguments = [repository.git, *signing, "commit", "-q", "-m", message]
    if signing_key is not None:
        arguments.append("-S")
    subprocess.run(  # nosec B603
        arguments,
        cwd=repository.root,
        env={**os.environ, "GIT_AUTHOR_DATE": moment, "GIT_COMMITTER_DATE": moment},
        check=True,
        capture_output=True,
    )
    return repository.git_command("rev-parse", "HEAD").stdout.strip()


def key_policy(
    key_id: str,
    times: Timeline,
    *,
    revoked: float | None = None,
    enrolled: str | None = None,
) -> VerificationKeyPolicy:
    """Return the lifecycle of one fixture key, valid from a day before the base for a month."""
    return VerificationKeyPolicy.build(
        key=TrustedPublicKey.build(key_id=key_id, public_key_hex=public_key_hex(key_id)),
        valid_from=times.at(-DAY),
        valid_until=times.at(30 * DAY),
        revoked_at="" if revoked is None else times.at(revoked),
        enrolled_identity=enrolled,
    )


def trust_policy(
    times: Timeline,
    *key_ids: str,
    revoked: Mapping[str, float] | None = None,
    enrolled: Mapping[str, str] | None = None,
) -> OfflineTrustPolicy:
    """Return a review trust policy over fixture keys."""
    return OfflineTrustPolicy.build(
        tuple(
            key_policy(
                key_id,
                times,
                revoked=(revoked or {}).get(key_id),
                enrolled=(enrolled or {}).get(key_id),
            )
            for key_id in key_ids
        )
    )


def roster(*people: tuple[str, Sequence[str], Sequence[str]]) -> bytes:
    """Return a reviewer roster of ``(person_id, identities, key_ids)`` people."""
    return json.dumps(
        {
            "schema_version": REVIEWER_ROSTER_SCHEMA,
            "people": [
                {"person_id": person, "identities": list(identities), "key_ids": list(keys)}
                for person, identities, keys in people
            ],
        }
    ).encode()


def locks(*adapters: AdapterLock) -> bytes:
    """Return an adapter-lock document, of :data:`LOCK` alone by default."""
    return json.dumps(
        {
            "schema_version": ADAPTER_LOCKS_SCHEMA,
            "adapters": [lock.to_dict() for lock in adapters or (LOCK,)],
        }
    ).encode()


def evidence(
    times: Timeline,
    *,
    reference: str = REPORT_PATH,
    data: bytes = REPORT,
    observed: float = 10.0,
    expires: float = DAY,
    lock: AdapterLock = LOCK,
    evidence_id: str = "report-1",
    evidence_type: str = "report",
) -> EvidenceReference:
    """Return one evidence reference to ``data`` at ``reference``."""
    return EvidenceReference.build(
        evidence_id=evidence_id,
        evidence_type=evidence_type,
        adapter_id=lock.adapter_id,
        adapter_digest=lock.adapter_digest,
        artifact_digest=hashlib.sha256(data).hexdigest(),
        artifact_size=len(data),
        classification="internal",
        reference=reference,
        observed_at=times.at(observed),
        expires_at=times.at(expires),
    )


@dataclass(frozen=True)
class Review:
    """One reviewer attestation to sign: who, with which key, and when."""

    reviewer_id: str
    key_id: str
    reviewed: float = 20.0
    expires: float = DAY
    decision: ReviewDecision | None = None
    signed_by: str | None = None


def _sign(
    review: Review, body: str, decision: ReviewDecision, times: Timeline
) -> ReviewerAttestation:
    """Sign one attestation over ``body``, with another fixture key when ``signed_by`` says so."""
    chosen = review.decision or decision
    payload = ReviewerAttestation.payload_digest(
        reviewer_id=review.reviewer_id,
        algorithm="ed25519",
        key_id=review.key_id,
        assessment_body_digest=body,
        decision=chosen,
        reviewed_at=times.at(review.reviewed),
        expires_at=times.at(review.expires),
    )
    return ReviewerAttestation.build(
        reviewer_id=review.reviewer_id,
        key_id=review.key_id,
        assessment_body_digest=body,
        decision=chosen,
        reviewed_at=times.at(review.reviewed),
        expires_at=times.at(review.expires),
        signature_hex=sign_message(
            review.signed_by or review.key_id, REVIEW_ATTESTATION_SIGNATURE_DOMAIN, payload
        ),
    )


def assessment(
    subject: AssessmentSubject,
    times: Timeline,
    *,
    reviews: Sequence[Review],
    items: Sequence[EvidenceReference] | None = None,
    assessed: float = 30.0,
    decision: ReviewDecision = "pass",
    assessor: str = "assessor@example.invalid",
) -> bytes:
    """Return one assessment document whose reviews sign its body."""
    document: dict[str, object] = {
        "schema_version": CONTROL_ASSESSMENT_SCHEMA,
        "subject": subject.to_dict(),
        "assessor": assessor,
        "assessed_at": times.at(assessed),
        "decision": decision,
        "evidence": [
            item.to_dict() for item in (items if items is not None else [evidence(times)])
        ],
        "reviews": [],
    }
    body = parse_control_assessment(json.dumps(document).encode()).body_digest(subject)
    document["reviews"] = [_sign(review, body, decision, times).to_dict() for review in reviews]
    return json.dumps(document).encode()


def control(standard_id: str = "demo-licensing", *, reviewers: int = 1) -> ControlDefinition:
    """Return one control of the test registry, read through the registry parser."""
    document = registry_document()
    for entry in document["standards"]:
        entry["evidence"]["minimum_independent_reviewers"] = reviewers
    registry = parse_registry(registry_bytes(document), expected_sha256=registry_sha256(document))
    for pack in registry.values():
        for raw in pack.controls:
            if str(raw["control_id"]).endswith(f"/{standard_id}"):
                return ControlDefinition.from_dict(raw)
    raise KeyError(standard_id)


def subject_for(repository: str, commit: str, definition: ControlDefinition) -> AssessmentSubject:
    """Return the subject an audit of ``commit`` expects for ``definition``."""
    return AssessmentSubject(
        repository,
        commit,
        definition.control_id,
        definition.control_digest,
        definition.evidence.contract_digest,
    )

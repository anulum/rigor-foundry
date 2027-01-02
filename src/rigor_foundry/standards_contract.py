# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the evidence contract of one standards control
"""Hold one control's signed assessment to the control's evidence contract.

The assessment is checked, in this order, stopping at the first step that
fails: its subject is the audited one; its decision is ``pass`` or ``fail``; it
takes effect no earlier than the audited commit; the roster, the review trust
policy and the adapter locks are supplied; its evidence binds the locked
adapters; the evidence is fresh and covers every required adapter and type at
the effective-from instant; enough independent reviewers signed it; the evidence is
still fresh and enough of those same reviews are still valid when the audit
runs; every evidence item is a regular file of the audited commit with its
digest and size; and the roster, the trust policy and the locks are each pinned.

The time, freshness and reviewer rules are RIGOR's existing ones
(:mod:`rigor_foundry.assessment_evidence_validation`). A review counts only when
it was signed after the latest observation it endorses and no later than the
effective-from instant, by a key of its reviewer's own roster person that is
active then and when the audit runs, and its reviewer did not make the commit;
an unsigned commit, or one whose signer no person can be found for, leaves no
reviewer independent. One review counts per person, chosen only among reviews
valid at both instants. ``assessed_at`` is the effective-from instant the
reviewers signed, not a time anything proves; the audit's own clock carries the
current-validity check.

Nothing here passes a control. A contract that holds stays ``check``, and a
verified ``fail`` is a contradiction only for a promoted claim.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from .assessment_evidence_validation import (
    validate_original_evidence_bindings,
    validate_original_pass_evidence,
    validate_original_reviewers,
)
from .model_primitives import parse_utc_timestamp
from .review_attestation import ReviewerAttestation
from .standard_pack import ControlDefinition
from .standards_assessment import AdapterLocks, AssessmentSubject, SignedAssessment
from .standards_evidence import Finding
from .standards_reviewer_roster import Makers, ReviewerRoster
from .tier0_commit_record import CommitRecord
from .tier0_repository import CommittedTree, RepositoryError
from .verification_policy import OfflineTrustPolicy

PINNED_REVIEWER_ROSTER_SHA256: Final[str | None] = None
"""SHA-256 of the reviewer roster with authority; none exists yet."""
PINNED_REVIEW_TRUST_POLICY_DIGEST: Final[str | None] = None
"""Digest of the review trust policy with authority; none exists yet."""
PINNED_ADAPTER_LOCKS_SHA256: Final[str | None] = None
"""SHA-256 of the adapter locks with authority; none exists yet."""
EFFECTIVE_FROM: Final = (
    "assessed_at is the effective-from instant the reviewers signed, not an authenticated time"
)


@dataclass(frozen=True)
class AssessmentAuthority:
    """The roster, review trust policy and adapter locks, and whether all three are pinned."""

    roster: ReviewerRoster | None
    policy: OfflineTrustPolicy | None
    locks: AdapterLocks | None
    pinned: bool


@dataclass(frozen=True)
class ContractContext:
    """What every control's assessment of one audit is held against."""

    repository: str
    commit_sha: str
    commit: CommitRecord
    audited_at: datetime
    tree: CommittedTree
    authority: AssessmentAuthority


@dataclass(frozen=True)
class _Ready:
    """The supplied authority of an assessment that reached the evidence steps."""

    roster: ReviewerRoster
    policy: OfflineTrustPolicy
    locks: AdapterLocks


def _counted(
    assessment: SignedAssessment,
    body: str,
    ready: _Ready,
    makers: Makers,
    instants: tuple[datetime, ...],
) -> list[tuple[str, ReviewerAttestation]]:
    """Return one verified, independent, in-order review per roster person.

    A review is kept only when it holds at every one of ``instants``: signed after
    the latest observation it endorses and no later than each instant, verified,
    unexpired, and by a key active when it was signed and at each instant. Every
    filter runs before one review is chosen per person, in digest order, so two
    reviews each valid at only one instant never make one count. The evidence
    is non-empty here: the evidence contract already held.
    """
    latest = max(
        parse_utc_timestamp(item.observed_at, "evidence.observed_at")
        for item in assessment.evidence
    )
    store = ready.policy.trust_store()
    counted: dict[str, ReviewerAttestation] = {}
    for review in sorted(assessment.reviews, key=lambda item: item.attestation_digest):
        person = ready.roster.person_for(review.reviewer_id)
        if person is None or review.key_id not in person.key_ids:
            continue
        reviewed = parse_utc_timestamp(review.reviewed_at, "review.reviewed_at")
        if (
            person.person_id in makers.person_ids
            or reviewed < latest
            or ready.policy.key_status(review.key_id, reviewed) != "active"
            or any(
                ready.policy.key_status(review.key_id, instant) != "active"
                or not review.verified_at(instant, assessment.decision, body, store)
                for instant in instants
            )
        ):
            continue
        counted.setdefault(person.person_id, review)
    return sorted(counted.items())


def _people(counted: list[tuple[str, ReviewerAttestation]]) -> list[dict[str, str]]:
    """Return the counted reviewers as the result records them."""
    return [
        {"person_id": person, "reviewer_id": review.reviewer_id, "key_id": review.key_id}
        for person, review in counted
    ]


def _reviewer_failure(
    control: ControlDefinition,
    assessment: SignedAssessment,
    body: str,
    counted: list[tuple[str, ReviewerAttestation]],
    instant: datetime,
    ready: _Ready,
) -> str | None:
    """Return why the counted reviews do not meet the contract at ``instant``, or ``None``."""
    try:
        validate_original_reviewers(
            contract=control.evidence,
            instant=instant,
            reviews=tuple(review for _person, review in counted),
            assessor=assessment.assessor,
            decision=assessment.decision,
            review_body_digest=body,
            review_trust_store=ready.policy.trust_store(),
        )
    except ValueError as error:
        return str(error)
    return None


def _evidence_failure(
    control: ControlDefinition, assessment: SignedAssessment, instant: datetime
) -> str | None:
    """Return why the evidence is not fresh and complete at ``instant``, or ``None``."""
    try:
        validate_original_pass_evidence(
            contract=control.evidence,
            missing_adapter_ids=(),
            instant=instant,
            evidence=assessment.evidence,
        )
    except ValueError as error:
        return str(error)
    return None


def _artifact_failure(assessment: SignedAssessment, tree: CommittedTree) -> str | None:
    """Return why an evidence item is not a regular file of the commit with its digest."""
    for item in assessment.evidence:
        try:
            blob = tree.blob(item.reference)
        except RepositoryError as error:
            return f"evidence {item.evidence_id}: {error}"
        if blob is None:
            return f"evidence {item.evidence_id}: {item.reference} is not in the audited commit"
        if (
            len(blob) != item.artifact_size
            or hashlib.sha256(blob).hexdigest() != item.artifact_digest
        ):
            return f"evidence {item.evidence_id}: {item.reference} has another digest or size"
    return None


def _ready(context: ContractContext) -> _Ready | str:
    """Return the supplied authority, or the names of the inputs that are missing."""
    authority = context.authority
    missing = [
        name
        for name, value in (
            ("reviewer roster", authority.roster),
            ("review trust policy", authority.policy),
            ("adapter locks", authority.locks),
        )
        if value is None
    ]
    if authority.roster is None or authority.policy is None or authority.locks is None:
        return "no " + ", no ".join(missing) + " was supplied"
    return _Ready(authority.roster, authority.policy, authority.locks)


def _evaluate(
    control: ControlDefinition,
    assessment: SignedAssessment,
    context: ContractContext,
    record: dict[str, object],
    *,
    promoted: bool,
) -> Finding:
    """Return the first contract step the assessment fails, or its decision's finding."""
    expected = AssessmentSubject(
        context.repository,
        context.commit_sha,
        control.control_id,
        control.control_digest,
        control.evidence.contract_digest,
    )
    if assessment.subject != expected:
        return Finding(
            "assessment-subject-mismatch", "the assessment is of another subject", False
        )
    if assessment.decision not in {"pass", "fail"}:
        return Finding("assessment-not-pass", f"the decision is {assessment.decision}", False)
    effective = assessment.effective_from
    if effective < context.commit.committed_at:
        return Finding("assessment-before-commit", "it takes effect before the commit", False)
    ready = _ready(context)
    if isinstance(ready, str):
        return Finding("assessment-authority-missing", ready, False)
    try:
        validate_original_evidence_bindings(
            domain=control.domain, adapters=ready.locks.locks, evidence=assessment.evidence
        )
    except ValueError as error:
        return Finding("evidence-adapter-unbound", str(error), False)
    failure = _evidence_failure(control, assessment, effective)
    if failure is not None:
        return Finding("evidence-contract-unmet", failure, False)
    body = assessment.body_digest(expected)
    makers = ready.roster.makers(
        (*context.commit.identities, assessment.assessor), context.commit.signatures, ready.policy
    )
    record["excluded_people"] = sorted(makers.person_ids)
    if makers.unattributed:
        detail = f"{makers.unattributed}, so no reviewer is independent of its makers"
        return Finding("reviewers-insufficient", detail, False)
    then = _counted(assessment, body, ready, makers, (effective,))
    record["reviewers_at_assessed_at"] = _people(then)
    failure = _reviewer_failure(control, assessment, body, then, effective, ready)
    if failure is not None:
        return Finding("reviewers-insufficient", failure, False)
    both = _counted(assessment, body, ready, makers, (effective, context.audited_at))
    record["counted_reviewers"] = _people(both)
    current = _evidence_failure(control, assessment, context.audited_at)
    if current is None:
        current = _reviewer_failure(control, assessment, body, both, context.audited_at, ready)
    if current is not None:
        return Finding("assessment-not-current", current, False)
    failure = _artifact_failure(assessment, context.tree)
    if failure is not None:
        return Finding("evidence-artifacts-unbound", failure, False)
    if not context.authority.pinned:
        detail = "the roster, review trust policy and adapter locks are not all pinned"
        return Finding("assessment-authority-not-pinned", detail, False)
    if assessment.decision == "pass":
        return Finding("evidence-contract-met", "the evidence contract holds", False)
    return Finding("assessment-failed", "independent reviewers verified a fail", promoted)


def evaluate_contract(
    control: ControlDefinition,
    assessment: SignedAssessment,
    context: ContractContext,
    *,
    promoted: bool,
) -> tuple[Finding, dict[str, object]]:
    """Return one control's contract finding and the data that re-evaluates it.

    Parameters
    ----------
    control : ControlDefinition
        The control of the pinned registry the assessment names.
    assessment : SignedAssessment
        The control's signed assessment.
    context : ContractContext
        The audited subject, commit record, audit instant, tree and authority.
    promoted : bool
        Whether the repository claims the control's standard at a promoted status;
        only then is a verified ``fail`` a contradiction.

    Returns
    -------
    tuple[Finding, dict[str, object]]
        The finding of the first step that fails, or of the decision, and the
        assessment's digest, body digest, effective-from instant, decision,
        route, excluded people, the reviewers counted at the effective-from
        instant, and those counted at it and at the audit instant alike.
    """
    record: dict[str, object] = {
        "assessment_sha256": assessment.sha256,
        "review_body_digest": None,
        "assessed_at": assessment.assessed_at,
        "assessed_at_meaning": EFFECTIVE_FROM,
        "decision": assessment.decision,
        "excluded_people": [],
        "reviewers_at_assessed_at": [],
        "counted_reviewers": [],
    }
    finding = _evaluate(control, assessment, context, record, promoted=promoted)
    if finding.code != "assessment-subject-mismatch":
        record["review_body_digest"] = assessment.body_digest(assessment.subject)
    record["route"] = finding.code
    return finding, record

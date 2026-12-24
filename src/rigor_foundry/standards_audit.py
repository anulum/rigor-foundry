# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the standards audit of one repository commit
"""Audit one repository commit against the StandardPacks of the pinned registry.

The result, ``rigor.standards.v1``, joins the ``rigor.tier0.v2`` result of the same
repository and full commit and names every input by its digest. It covers every
control of the pinned registry, whether or not its pack was supplied, so a
missing pack cannot shrink the audit. The registry's engineering practices, which
no repository claims, stand in a block of their own
(:mod:`rigor_foundry.standards_practices`).

The Tier 0 result is computed in the same run, on the same committed tree, so
the cells a claim cites are RIGOR's own. A standards profile, read from the
audited commit or supplied with the repository and commit it names, adds the
standards the repository claims; the evidence for each claim is checked.

A signed assessment of a control is held to the control's evidence contract
(:mod:`rigor_foundry.standards_contract`) against the audit's own clock; a
promoted claim without one stays unproven.

The ``headers`` block holds the header years against a base selected by a
pinned release or pull-request base record
(:mod:`rigor_foundry.standards_headers`); without one it is unassessed. The
``release`` block reports the R02 release gate
(:mod:`rigor_foundry.standards_release`), which never completes yet.

No control passes yet. Signing a StandardPack needs an explicit pack-signing
binding from the delegation authority, and none exists, so a control is at most
``check``. A control is ``gap`` when the repository's own claim is contradicted
at the commit and the profile is bound to it. Every reason carries a code.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final, cast

from .standard_pack import ControlDefinition
from .standards_admission import PackAdmission, admit_pack
from .standards_applicability import Applicability, RepositoryProfile, control_applicability
from .standards_assessment import SignedAssessment, parse_adapter_locks, parse_control_assessment
from .standards_base import (
    PINNED_PR_BASE_SHA256,
    PINNED_RELEASE_BASE_SHA256,
    admit_base,
    parse_pr_base,
    parse_release_base,
)
from .standards_claims import (
    PINNED_EVIDENCE_MAP_SHA256,
    PracticeMapping,
    parse_evidence_map,
    parse_standards_profile,
)
from .standards_contract import (
    PINNED_ADAPTER_LOCKS_SHA256,
    PINNED_REVIEW_TRUST_POLICY_DIGEST,
    PINNED_REVIEWER_ROSTER_SHA256,
    AssessmentAuthority,
    ContractContext,
    evaluate_contract,
)
from .standards_eligibility import evaluate_eligibility
from .standards_evidence import ClaimContext, Finding, evaluate_claim, repeated_evidence
from .standards_generation import GenerationInputs, generation_pins
from .standards_headers import evaluate_headers
from .standards_practices import evaluate_practices
from .standards_publication import (
    PINNED_PUBLICATION_DECISION_SHA256,
    PublicationFacts,
    evaluate_publication,
    parse_publication_decision,
    repository_profile_digest,
)
from .standards_receipt_report import ReceiptAuthority
from .standards_registry import PINNED_REGISTRY_SHA256, RegistryPack, parse_registry
from .standards_release import ReleaseInputs, evaluate_release, release_pins
from .standards_reviewer_roster import parse_reviewer_roster
from .standards_surface_policy import packaged_surface_policy
from .standards_surfaces import SurfaceClaim, evaluate_surfaces
from .tier0_profile import PINNED_PROFILE_SHA256
from .tier0_repository import CommittedTree, RemoteFacts
from .tier0_result import Tier0Result
from .trust import VerificationTrustStore
from .verification_policy import OfflineTrustPolicy

STANDARDS_RESULT_SCHEMA: Final = "rigor.standards.v1"
NO_SIGNER_BINDING: Final = (
    "no explicit pack-signing binding exists: the delegation authority has issued none, "
    "so no StandardPack signature carries authority"
)
CONTRADICTED: Final = "a standard the repository claims is contradicted at this commit"


class StandardsAuditError(ValueError):
    """Raised when the inputs cannot describe one repository commit."""


@dataclass(frozen=True)
class StandardsClaims:
    """A standards profile's bytes, whether they are bound to the audited commit, and mappings."""

    profile_data: bytes
    bound: bool
    mappings: Mapping[str, PracticeMapping]
    evidence_map_data: bytes | None = None
    evidence_map_sha256: str = PINNED_EVIDENCE_MAP_SHA256


@dataclass(frozen=True)
class StandardsAssessments:
    """Signed control assessments and the authority they are held against.

    Each pin defaults to RIGOR's own, which is ``None`` while no authority exists;
    another pin is admitted only in a dry run.
    """

    documents: Sequence[bytes]
    roster_data: bytes | None = None
    roster_sha256: str | None = PINNED_REVIEWER_ROSTER_SHA256
    trust_policy: OfflineTrustPolicy | None = None
    trust_policy_digest: str | None = PINNED_REVIEW_TRUST_POLICY_DIGEST
    adapter_locks_data: bytes | None = None
    adapter_locks_sha256: str | None = PINNED_ADAPTER_LOCKS_SHA256


@dataclass(frozen=True)
class StandardsPublication:
    """The owner's publication decision, and the pin that makes it the current one.

    The pin defaults to RIGOR's own, which is ``None`` while no authority exists;
    another pin is admitted only in a dry run.
    """

    data: bytes | None
    sha256: str | None = PINNED_PUBLICATION_DECISION_SHA256


@dataclass(frozen=True)
class StandardsBase:
    """A record selecting the base the header years are compared against, and its pin.

    ``pull_request`` says whether it is a pull-request base record rather than a
    release-base record. The pin defaults to RIGOR's own for that kind, which is
    ``None`` while no authority exists; another pin is admitted only in a dry run.
    """

    data: bytes
    pull_request: bool = False
    sha256: str | None = None


@dataclass(frozen=True)
class StandardsInputs:
    """Everything one standards audit reads, with the digests it is bound by.

    ``audited_at`` is the audit's own instant, taken once when the audit starts
    and outside every input; every time check of the audit uses it. ``remote``
    holds the caller's snapshot facts, which only say, unauthenticated, whether the
    repository is public.
    """

    tier0: Tier0Result
    tree: CommittedTree
    registry_data: bytes
    registry_sha256: str
    packs: Sequence[object]
    profile: RepositoryProfile | None
    profile_sha256: str | None
    trust_store: VerificationTrustStore | None
    decision_digests: frozenset[str]
    dry_run: bool
    audited_at: datetime
    claims: StandardsClaims | None = None
    assessments: StandardsAssessments | None = None
    publication: StandardsPublication | None = None
    bases: Sequence[StandardsBase] = ()
    release: ReleaseInputs | None = None
    remote: RemoteFacts = field(default_factory=RemoteFacts)
    generation: GenerationInputs | None = None


def _receipt_authority(inputs: StandardsInputs) -> ReceiptAuthority:
    """Return the trust policy, reviewer roster and instant a receipt's signer is held to."""
    assessed = inputs.assessments
    if assessed is None:
        return ReceiptAuthority(None, None, inputs.audited_at, inputs.decision_digests)
    roster = None if assessed.roster_data is None else parse_reviewer_roster(assessed.roster_data)
    return ReceiptAuthority(
        assessed.trust_policy, roster, inputs.audited_at, inputs.decision_digests
    )


_Claim = tuple[list[Finding], bool, bool, str]
_Contract = tuple[Finding, dict[str, object]]


def _reason(code: str, detail: str) -> dict[str, str]:
    """Return one coded reason."""
    return {"code": code, "detail": detail}


def _admissions(
    inputs: StandardsInputs, registry: Mapping[str, RegistryPack]
) -> dict[str, PackAdmission]:
    """Admit every supplied pack, refusing two packs with one identifier."""
    admissions: dict[str, PackAdmission] = {}
    for document in inputs.packs:
        admission = admit_pack(
            document,
            registry=registry,
            trust_store=inputs.trust_store,
            decision_digests=inputs.decision_digests,
            dry_run=inputs.dry_run,
        )
        if admission.pack_id in admissions:
            raise StandardsAuditError(f"pack {admission.pack_id} was supplied twice")
        admissions[admission.pack_id] = admission
    return admissions


def _pack_reason(pack_id: str, admission: PackAdmission | None) -> dict[str, str]:
    """Return what the state of a control's pack says about the control."""
    if admission is None:
        return _reason("pack-not-supplied", f"pack {pack_id} was not supplied")
    if not admission.admitted:
        return _reason("pack-refused", f"pack {pack_id} was refused")
    return _reason("pack-admitted", f"pack {pack_id} was admitted")


def _claim_reasons(findings: Sequence[Finding], bound: bool) -> tuple[str, list[dict[str, str]]]:
    """Return a claim's status and coded reasons; only a bound claim can be a gap."""
    reasons = [finding.to_dict() for finding in findings]
    contradicted = any(finding.contradiction for finding in findings)
    if not bound:
        reasons.append(_reason("profile-not-bound", "the claims are not bound to this commit"))
    return ("gap" if contradicted and bound else "check"), reasons


def _control_entry(
    control: ControlDefinition,
    expected: RegistryPack,
    admission: PackAdmission | None,
    inputs: StandardsInputs,
    claim: _Claim | None,
    contract: _Contract | None,
) -> dict[str, object]:
    """Return one control's applicability, status, coded reasons and evidence contract."""
    applicability, why = control_applicability(
        expected.scope(control.control_id), control, inputs.profile, inputs.tier0.kind.value
    )
    reasons = [
        _pack_reason(expected.pack_id, admission),
        _reason(f"applicability-{applicability.value}", why),
    ]
    status = "check"
    if claim is None:
        reasons.append(_reason("no-claim", "the repository claims nothing for this standard"))
        if contract is not None:
            reasons.append(contract[0].to_dict())
    else:
        findings, bound, promoted, _status = claim
        if contract is not None:
            findings = [*findings, contract[0]]
        elif promoted:
            missing = "no signed assessment of this control was supplied"
            findings = [*findings, Finding("assessment-missing", missing, False)]
        status, claim_reasons = _claim_reasons(findings, bound)
        reasons += claim_reasons
    reasons.append(_reason("no-signer-binding", NO_SIGNER_BINDING))
    return {
        "control_id": control.control_id,
        "pack_id": expected.pack_id,
        "version": control.version,
        "mode": control.mode,
        "applicability": applicability.value,
        "status": status,
        "reasons": reasons,
        "evidence_contract": None if contract is None else contract[1],
    }


def _claims(
    inputs: StandardsInputs, registry: Mapping[str, RegistryPack]
) -> tuple[dict[str, _Claim], str | None, str | None]:
    """Evaluate every claimed standard, with the profile's and the evidence map's digests."""
    if inputs.claims is None:
        return {}, None, None
    evidence_map = (
        None
        if inputs.claims.evidence_map_data is None
        else parse_evidence_map(
            inputs.claims.evidence_map_data, expected_sha256=inputs.claims.evidence_map_sha256
        )
    )
    known = frozenset(
        control_id.split("/", 1)[1]
        for pack in registry.values()
        for control_id in pack.standard_control_ids()
    )
    profile = parse_standards_profile(inputs.claims.profile_data, known)
    repository = inputs.tier0.repository
    if profile.repository is not None and profile.repository != repository:
        raise StandardsAuditError(f"the standards profile is for {profile.repository}")
    if profile.commit_sha is not None and profile.commit_sha != inputs.tier0.commit_sha:
        raise StandardsAuditError(f"the standards profile is for commit {profile.commit_sha}")
    context = ClaimContext(
        tier0=inputs.tier0,
        tree=inputs.tree,
        repository=repository,
        mappings=inputs.claims.mappings,
        repeated=repeated_evidence(profile.rows),
        evidence_map=evidence_map,
    )
    evaluated = {
        row.standard_id: (
            evaluate_claim(row, context),
            inputs.claims.bound,
            row.promoted,
            row.status,
        )
        for row in profile.rows
    }
    return evaluated, profile.sha256, None if evidence_map is None else evidence_map.sha256


def _foreign_pins(inputs: StandardsInputs) -> list[str]:
    """Return the inputs whose expected digest is not the independently pinned one."""
    pins: list[tuple[str, str | None, str | None]] = [
        ("the Tier 0 profile", inputs.tier0.profile_sha256, PINNED_PROFILE_SHA256),
        ("the standards registry", inputs.registry_sha256, PINNED_REGISTRY_SHA256),
    ]
    if inputs.claims is not None and inputs.claims.evidence_map_data is not None:
        pins.append(
            ("the evidence map", inputs.claims.evidence_map_sha256, PINNED_EVIDENCE_MAP_SHA256)
        )
    assessed = inputs.assessments
    if assessed is not None:
        pins += [
            ("the reviewer roster", assessed.roster_sha256, PINNED_REVIEWER_ROSTER_SHA256),
            (
                "the review trust policy",
                assessed.trust_policy_digest,
                PINNED_REVIEW_TRUST_POLICY_DIGEST,
            ),
            ("the adapter locks", assessed.adapter_locks_sha256, PINNED_ADAPTER_LOCKS_SHA256),
        ]
    if inputs.publication is not None:
        pins.append(
            (
                "the publication decision",
                inputs.publication.sha256,
                PINNED_PUBLICATION_DECISION_SHA256,
            )
        )
    for base in inputs.bases:
        pins.append(
            ("the pull-request base record", base.sha256, PINNED_PR_BASE_SHA256)
            if base.pull_request
            else ("the release base record", base.sha256, PINNED_RELEASE_BASE_SHA256)
        )
    pins += release_pins(inputs.release) + generation_pins(inputs.generation)
    foreign: list[str] = []
    for name, expected, pinned in pins:
        if expected != pinned:
            foreign.append(name)
    return foreign


def _pinned(name: str, actual: str | None, pin: str | None) -> bool:
    """Return whether a supplied input has its pin; refuse one with another digest."""
    if actual is None or pin is None:
        return False
    if actual != pin:
        raise StandardsAuditError(f"{name} does not have its pinned digest")
    return True


def _assessments(
    assessed: StandardsAssessments,
    controls: Mapping[str, ControlDefinition],
    audited_at: datetime,
) -> dict[str, SignedAssessment]:
    """Return every supplied assessment by the control its subject names."""
    assessments: dict[str, SignedAssessment] = {}
    for document in assessed.documents:
        assessment = parse_control_assessment(document)
        control_id = assessment.subject.control_id
        if control_id not in controls:
            raise StandardsAuditError(f"an assessment names {control_id}, no registry control")
        if control_id in assessments:
            raise StandardsAuditError(f"control {control_id} is assessed twice")
        if assessment.effective_from > audited_at:
            raise StandardsAuditError(
                f"the assessment of {control_id} takes effect after the audit"
            )
        assessments[control_id] = assessment
    return assessments


def _contracts(
    inputs: StandardsInputs,
    controls: Mapping[str, ControlDefinition],
    claims: Mapping[str, _Claim],
) -> tuple[dict[str, _Contract], dict[str, object]]:
    """Hold every supplied assessment to its control's contract; return the inputs it used."""
    assessed = inputs.assessments
    if assessed is None:
        return {}, {
            "control_assessment_sha256": [],
            "reviewer_roster_sha256": None,
            "review_trust_policy_digest": None,
            "adapter_locks_sha256": None,
        }
    roster = None if assessed.roster_data is None else parse_reviewer_roster(assessed.roster_data)
    policy = assessed.trust_policy
    locks = (
        None
        if assessed.adapter_locks_data is None
        else parse_adapter_locks(assessed.adapter_locks_data)
    )
    if roster is not None and policy is not None:
        roster.check_policy(policy)
    pinned = [
        _pinned(
            "the reviewer roster",
            None if roster is None else roster.sha256,
            assessed.roster_sha256,
        ),
        _pinned(
            "the review trust policy",
            None if policy is None else policy.policy_digest,
            assessed.trust_policy_digest,
        ),
        _pinned(
            "the adapter locks",
            None if locks is None else locks.sha256,
            assessed.adapter_locks_sha256,
        ),
    ]
    assessments = _assessments(assessed, controls, inputs.audited_at)
    used: dict[str, object] = {
        "control_assessment_sha256": sorted(item.sha256 for item in assessments.values()),
        "reviewer_roster_sha256": None if roster is None else roster.sha256,
        "review_trust_policy_digest": None if policy is None else policy.policy_digest,
        "adapter_locks_sha256": None if locks is None else locks.sha256,
    }
    if not assessments:
        return {}, used
    context = ContractContext(
        repository=inputs.tier0.repository,
        commit_sha=inputs.tier0.commit_sha,
        commit=inputs.tree.commit_record(),
        audited_at=inputs.audited_at,
        tree=inputs.tree,
        authority=AssessmentAuthority(roster, policy, locks, all(pinned)),
    )
    contracts = {
        control_id: evaluate_contract(
            controls[control_id],
            assessment,
            context,
            promoted=control_id.split("/", 1)[1] in claims
            and claims[control_id.split("/", 1)[1]][2],
        )
        for control_id, assessment in assessments.items()
    }
    return contracts, used


def _publication(
    inputs: StandardsInputs, controls: Sequence[Mapping[str, object]], claims: Mapping[str, _Claim]
) -> dict[str, object]:
    """Return the publication block, refusing a decision for another subject or from the future."""
    tier0 = inputs.tier0
    facts = PublicationFacts(
        row_statuses=dict(tier0.cells),
        applicable=frozenset(
            str(entry["control_id"]).split("/", 1)[1]
            for entry in controls
            if entry["applicability"] == Applicability.APPLICABLE.value
        ),
        unknown=frozenset(
            str(entry["control_id"]).split("/", 1)[1]
            for entry in controls
            if entry["applicability"] == Applicability.UNKNOWN.value
        ),
        claims={standard: claim[3] for standard, claim in claims.items()},
        contradicted=frozenset(
            str(entry["control_id"]).split("/", 1)[1]
            for entry in controls
            if entry["status"] == "gap"
        ),
        deployable=None if inputs.profile is None else inputs.profile.deployable_and_sellable,
    )
    supplied = inputs.publication
    if supplied is None or supplied.data is None:
        return evaluate_publication(facts, None, pinned=False)
    decision = parse_publication_decision(supplied.data)
    subject = (
        decision.repository,
        decision.commit_sha,
        decision.tier0_profile_sha256,
        decision.repository_profile_digest,
    )
    scope = repository_profile_digest(inputs.profile)
    if subject != (tier0.repository, tier0.commit_sha, tier0.profile_sha256, scope):
        raise StandardsAuditError("the publication decision is for another subject or profile")
    if decision.decided > inputs.audited_at:
        raise StandardsAuditError("the publication decision was made after the audit")
    pinned = _pinned("the publication decision", decision.sha256, supplied.sha256)
    return evaluate_publication(facts, decision, pinned=pinned)


def _headers(inputs: StandardsInputs) -> dict[str, object]:
    """Return the headers block, refusing more than one base record."""
    if len(inputs.bases) > 1:
        raise StandardsAuditError("supply one base record: a release base or a pull-request base")
    if not inputs.bases:
        return evaluate_headers(inputs.tree, None, pinned=False, audited_at=inputs.audited_at)
    supplied = inputs.bases[0]
    if supplied.pull_request:
        record, name = parse_pr_base(supplied.data), "the pull-request base record"
    else:
        record, name = parse_release_base(supplied.data), "the release base record"
    pinned = _pinned(name, record.sha256, supplied.sha256)
    admission = admit_base(record, inputs.tree, inputs.tier0.repository)
    return evaluate_headers(inputs.tree, admission, pinned=pinned, audited_at=inputs.audited_at)


def audit_standards(inputs: StandardsInputs) -> dict[str, object]:
    """Return the ``rigor.standards.v1`` result of one repository commit.

    Parameters
    ----------
    inputs : StandardsInputs
        The in-process Tier 0 result and its committed tree, the registry bytes and the
        pin they must have, the supplied packs, the repository profile, the trust store,
        owner decisions and claims, and their digests.

    Returns
    -------
    dict[str, object]
        The result document, with the Tier 0 result it joins.

    Raises
    ------
    StandardsAuditError
        When a Tier 0 profile, registry or evidence map other than the pinned one is
        used outside a dry run, the Tier 0 result has no commit or names another
        subject than the tree, a profile names another repository or commit, one
        pack identifier was supplied twice, more than one base record was supplied,
        or a supplied input does not have the digest it is pinned by.
    StandardsRegistryError
        When the registry bytes do not have the pin or are not well formed.
    ReleaseInputError
        When a release input does not have its pinned digest, or a release scope or
        assets record was captured after the audit.
    ValueError
        When a supplied document is malformed, including a publication decision, a
        base record or a release record.
    """
    tier0 = inputs.tier0
    if inputs.audited_at.utcoffset() is None:
        raise StandardsAuditError("the audit instant must be timezone-aware")
    foreign = _foreign_pins(inputs)
    if foreign and not inputs.dry_run:
        raise StandardsAuditError(
            f"{', '.join(foreign)} other than the pinned ones are admitted only in a dry run"
        )
    registry = parse_registry(inputs.registry_data, expected_sha256=inputs.registry_sha256)
    if tier0.unborn_head:
        raise StandardsAuditError("an unborn head has no standards audit")
    tree = inputs.tree
    if (tier0.repository, tier0.commit_sha, tier0.kind) != (tree.name, tree.revision, tree.kind):
        raise StandardsAuditError(
            "the Tier 0 result and the committed tree name different subjects"
        )
    if inputs.profile is not None and inputs.profile.repository != tier0.repository:
        raise StandardsAuditError(
            f"the repository profile is for {inputs.profile.repository}, not {tier0.repository}"
        )
    claims, profile_digest, map_digest = _claims(inputs, registry)
    definitions = {
        control.control_id: control
        for expected in registry.values()
        for control in (ControlDefinition.from_dict(raw) for raw in expected.controls)
    }
    contracts, assessment_inputs = _contracts(inputs, definitions, claims)
    admissions = _admissions(inputs, registry)
    packs = [admissions[pack_id].to_dict() for pack_id in sorted(admissions)]
    packs += [
        {
            "pack_id": pack_id,
            "supplied": False,
            "version": None,
            "source_digest": None,
            "pack_digest": None,
            "dry_run_pack": False,
            "signature_verified": False,
            "admitted": False,
            "refusals": ["not supplied"],
        }
        for pack_id in sorted(set(registry) - set(admissions))
    ]
    controls = [
        _control_entry(
            definitions[control_id],
            expected,
            admissions.get(pack_id),
            inputs,
            claims.get(control_id.split("/", 1)[1]),
            contracts.get(control_id),
        )
        for pack_id, expected in sorted(registry.items())
        for control_id in expected.standard_control_ids()
    ]
    practices = evaluate_practices(
        registry,
        definitions=definitions,
        profile=inputs.profile,
        tier0=tier0,
        pack_reasons={name: _pack_reason(name, admissions.get(name)) for name in registry},
        contracts=contracts,
        authority=_reason("no-signer-binding", NO_SIGNER_BINDING),
    )
    counts = {state.value: 0 for state in Applicability}
    for control_entry in controls:
        counts[str(control_entry["applicability"])] += 1
    contradicted = any(entry["status"] == "gap" for entry in controls)
    publication = _publication(inputs, controls, claims)
    headers = _headers(inputs)
    base = headers["base"]
    release = evaluate_release(
        inputs.tree,
        repository=tier0.repository,
        audited_at=inputs.audited_at,
        inputs=inputs.release or ReleaseInputs(),
    )
    surfaces = evaluate_surfaces(
        tree,
        remote=inputs.remote,
        repository=tier0.repository,
        claims=[
            SurfaceClaim(standard_id, status, promoted, tuple(item.code for item in found))
            for standard_id, (found, _bound, promoted, status) in sorted(claims.items())
        ],
        policy=packaged_surface_policy(),
        generation=inputs.generation,
        receipt_authority=_receipt_authority(inputs),
    )
    blocks = {"publication": publication, "headers": headers, "release": release}
    blocks["surfaces"] = surfaces
    claimed = inputs.claims
    return {
        "schema_version": STANDARDS_RESULT_SCHEMA,
        "repository": tier0.repository,
        "commit_sha": tier0.commit_sha,
        "kind": tier0.kind.value,
        "dry_run": inputs.dry_run,
        "verdict": "gap" if contradicted else "check",
        "verdict_reason": CONTRADICTED if contradicted else NO_SIGNER_BINDING,
        "inputs": {
            "tier0_result_sha256": hashlib.sha256(tier0.to_json().encode()).hexdigest(),
            "registry_sha256": inputs.registry_sha256,
            "repository_profile_sha256": inputs.profile_sha256,
            "trust_store_digest": (
                None if inputs.trust_store is None else inputs.trust_store.trust_store_digest
            ),
            "owner_decision_sha256": sorted(inputs.decision_digests),
            "standards_profile_sha256": profile_digest,
            "standards_profile_bound": None if claimed is None else claimed.bound,
            "practice_mapping_sha256": [] if claimed is None else sorted(claimed.mappings),
            "evidence_map_sha256": map_digest,
            **assessment_inputs,
            "publication_decision_sha256": publication["decision_sha256"],
            "base_record_sha256": None
            if base is None
            else cast(Mapping[str, object], base)["record_sha256"],
            "audited_at": inputs.audited_at.isoformat(),
        },
        "tier0": tier0.to_dict(),
        "packs": packs,
        "controls": controls,
        "practices": practices,
        "applicability_counts": counts,
        **blocks,
        "eligibility": evaluate_eligibility(
            dry_run=inputs.dry_run, tier0=tier0, controls=controls, blocks=blocks
        ),
    }

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the standards audit of one repository commit
"""Audit one repository commit against the StandardPacks of the pinned registry.

The result, ``rigor.standards.v1``, joins the ``rigor.tier0.v1`` result of the same
repository and full commit and names every input by its digest. It covers every
control of the pinned registry, whether or not its pack was supplied, so a
missing pack cannot shrink the audit.

The Tier 0 result is computed in the same run, on the same committed tree, so
the cells a claim cites are RIGOR's own. A standards profile, read from the
audited commit or supplied with the repository and commit it names, adds the
standards the repository claims; the evidence for each claim is checked.

No control passes yet. Signing a StandardPack needs an explicit pack-signing
binding from the delegation authority, and none exists, so a control is at most
``check``. A control is ``gap`` when the repository's own claim is contradicted
at the commit and the profile is bound to it. Every reason carries a code.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from .standard_pack import ControlDefinition
from .standards_admission import PackAdmission, admit_pack
from .standards_applicability import Applicability, RepositoryProfile, control_applicability
from .standards_claims import (
    PINNED_EVIDENCE_MAP_SHA256,
    PracticeMapping,
    parse_evidence_map,
    parse_standards_profile,
)
from .standards_evidence import ClaimContext, Finding, evaluate_claim, repeated_evidence
from .standards_registry import PINNED_REGISTRY_SHA256, RegistryPack, parse_registry
from .tier0_profile import PINNED_PROFILE_SHA256
from .tier0_repository import CommittedTree
from .tier0_result import Tier0Result
from .trust import VerificationTrustStore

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
class StandardsInputs:
    """Everything one standards audit reads, with the digests it is bound by."""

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
    claims: StandardsClaims | None = None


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


def _claim_reasons(findings: list[Finding], bound: bool) -> tuple[str, list[dict[str, str]]]:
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
    claim: tuple[list[Finding], bool] | None,
) -> dict[str, object]:
    """Return one control's applicability, status and coded reasons."""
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
    else:
        status, claim_reasons = _claim_reasons(*claim)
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
    }


def _claims(
    inputs: StandardsInputs, registry: Mapping[str, RegistryPack]
) -> tuple[dict[str, tuple[list[Finding], bool]], str | None, str | None]:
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
        for control_id in pack.control_ids()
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
        row.standard_id: (evaluate_claim(row, context), inputs.claims.bound)
        for row in profile.rows
    }
    return evaluated, profile.sha256, None if evidence_map is None else evidence_map.sha256


def _foreign_pins(inputs: StandardsInputs) -> list[str]:
    """Return the inputs whose expected digest is not the independently pinned one."""
    pins = [
        ("the Tier 0 profile", inputs.tier0.profile_sha256, PINNED_PROFILE_SHA256),
        ("the standards registry", inputs.registry_sha256, PINNED_REGISTRY_SHA256),
    ]
    if inputs.claims is not None and inputs.claims.evidence_map_data is not None:
        pins.append(
            ("the evidence map", inputs.claims.evidence_map_sha256, PINNED_EVIDENCE_MAP_SHA256)
        )
    foreign: list[str] = []
    for name, expected, pinned in pins:
        if expected != pinned:
            foreign.append(name)
    return foreign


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
        subject than the tree, a profile names another repository or commit, or one
        pack identifier was supplied twice.
    StandardsRegistryError
        When the registry bytes do not have the pin or are not well formed.
    """
    tier0 = inputs.tier0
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
            control,
            expected,
            admissions.get(pack_id),
            inputs,
            claims.get(control.control_id.split("/", 1)[1]),
        )
        for pack_id, expected in sorted(registry.items())
        for control in (ControlDefinition.from_dict(raw) for raw in expected.controls)
    ]
    counts = {state.value: 0 for state in Applicability}
    for control_entry in controls:
        counts[str(control_entry["applicability"])] += 1
    contradicted = any(entry["status"] == "gap" for entry in controls)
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
        },
        "tier0": tier0.to_dict(),
        "packs": packs,
        "controls": controls,
        "applicability_counts": counts,
    }

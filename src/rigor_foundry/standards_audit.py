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

No control passes yet. Signing a StandardPack needs an explicit pack-signing
binding from the delegation authority, and none exists, so every control is
``check`` and the result says why. Admission, applicability and their reasons
are computed in full, so the result already shows what blocks each control.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from .standard_pack import ControlDefinition
from .standards_admission import PackAdmission, admit_pack
from .standards_applicability import Applicability, RepositoryProfile, control_applicability
from .standards_registry import PINNED_REGISTRY_SHA256, RegistryPack, parse_registry
from .tier0_result import TIER0_RESULT_SCHEMA
from .trust import VerificationTrustStore

STANDARDS_RESULT_SCHEMA: Final = "rigor.standards.v1"
NO_SIGNER_BINDING: Final = (
    "no explicit pack-signing binding exists: the delegation authority has issued none, "
    "so no StandardPack signature carries authority"
)
_FULL_COMMIT: Final = re.compile(r"[0-9a-f]{40}")


class StandardsAuditError(ValueError):
    """Raised when the inputs cannot describe one repository commit."""


@dataclass(frozen=True)
class StandardsInputs:
    """Everything one standards audit reads, with the digests it is bound by."""

    tier0_result: Mapping[str, object]
    tier0_result_sha256: str
    registry_data: bytes
    registry_sha256: str
    packs: Sequence[object]
    profile: RepositoryProfile | None
    profile_sha256: str | None
    trust_store: VerificationTrustStore | None
    decision_digests: frozenset[str]
    dry_run: bool


def _subject(tier0: Mapping[str, object]) -> tuple[str, str, str]:
    """Return the repository, full commit and kind of a ``rigor.tier0.v1`` result."""
    if tier0.get("schema_version") != TIER0_RESULT_SCHEMA:
        raise StandardsAuditError(f"the Tier 0 result must be {TIER0_RESULT_SCHEMA}")
    repository, commit, kind = (tier0.get(key) for key in ("repository", "commit_sha", "kind"))
    if not isinstance(repository, str) or not repository:
        raise StandardsAuditError("the Tier 0 result names no repository")
    if not isinstance(commit, str) or _FULL_COMMIT.fullmatch(commit) is None:
        raise StandardsAuditError(
            "the Tier 0 result has no full commit; an unborn head has no audit"
        )
    if not isinstance(kind, str) or not kind:
        raise StandardsAuditError("the Tier 0 result names no repository kind")
    return repository, commit, kind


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


def _pack_reason(pack_id: str, admission: PackAdmission | None) -> str:
    """Return what the state of a control's pack says about the control."""
    if admission is None:
        return f"pack {pack_id} was not supplied"
    if not admission.admitted:
        return f"pack {pack_id} was refused"
    return f"pack {pack_id} was admitted"


def _control_entry(
    control: ControlDefinition,
    expected: RegistryPack,
    admission: PackAdmission | None,
    inputs: StandardsInputs,
    kind: str,
) -> dict[str, object]:
    """Return one control's applicability, status and reasons."""
    applicability, why = control_applicability(
        expected.scope(control.control_id), control, inputs.profile, kind
    )
    reasons = [_pack_reason(expected.pack_id, admission), why, NO_SIGNER_BINDING]
    return {
        "control_id": control.control_id,
        "pack_id": expected.pack_id,
        "version": control.version,
        "mode": control.mode,
        "applicability": applicability.value,
        "status": "check",
        "reasons": reasons,
    }


def audit_standards(inputs: StandardsInputs) -> dict[str, object]:
    """Return the ``rigor.standards.v1`` result of one repository commit.

    Parameters
    ----------
    inputs : StandardsInputs
        The joined Tier 0 result, the registry bytes and the pin they must have, the
        supplied packs, the repository profile, the trust store and owner decisions,
        and their digests.

    Returns
    -------
    dict[str, object]
        The result document.

    Raises
    ------
    StandardsAuditError
        When a registry pin other than the pinned registry is used outside a dry run,
        the Tier 0 result names no full commit, the profile is for another
        repository, or one pack identifier was supplied twice.
    StandardsRegistryError
        When the registry bytes do not have the pin or are not well formed.
    """
    if not inputs.dry_run and inputs.registry_sha256 != PINNED_REGISTRY_SHA256:
        raise StandardsAuditError(
            "a registry other than the pinned one is admitted only in a dry run"
        )
    registry = parse_registry(inputs.registry_data, expected_sha256=inputs.registry_sha256)
    repository, commit, kind = _subject(inputs.tier0_result)
    if inputs.profile is not None and inputs.profile.repository != repository:
        raise StandardsAuditError(
            f"the repository profile is for {inputs.profile.repository}, not {repository}"
        )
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
            ControlDefinition.from_dict(raw), expected, admissions.get(pack_id), inputs, kind
        )
        for pack_id, expected in sorted(registry.items())
        for raw in expected.controls
    ]
    counts = {state.value: 0 for state in Applicability}
    for control in controls:
        counts[str(control["applicability"])] += 1
    return {
        "schema_version": STANDARDS_RESULT_SCHEMA,
        "repository": repository,
        "commit_sha": commit,
        "kind": kind,
        "dry_run": inputs.dry_run,
        "verdict": "check",
        "verdict_reason": NO_SIGNER_BINDING,
        "inputs": {
            "tier0_result_sha256": inputs.tier0_result_sha256,
            "registry_sha256": inputs.registry_sha256,
            "repository_profile_sha256": inputs.profile_sha256,
            "trust_store_digest": (
                None if inputs.trust_store is None else inputs.trust_store.trust_store_digest
            ),
            "owner_decision_sha256": sorted(inputs.decision_digests),
        },
        "packs": packs,
        "controls": controls,
        "applicability_counts": counts,
    }

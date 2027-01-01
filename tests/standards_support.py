# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a small standards registry and real signed packs for the standards tests
"""Build a small standards registry and compile real, signed StandardPacks from it.

The packs are built through ``StandardPack.build`` and ``ControlDefinition.build``,
not through the code under test, and are signed with actual Ed25519 keys. Parity
with the packs ORDINANTIA compiles from the real registry is shown in the unit's
evidence, not here.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Mapping
from typing import Any

from signing_fixtures import pack_signature

from rigor_foundry.audit_primitives import canonical_digest
from rigor_foundry.condition_language import ConditionExpression
from rigor_foundry.language_capabilities import LanguageName
from rigor_foundry.standard_pack import (
    ControlDefinition,
    EvidenceContract,
    RemediationContract,
    StandardPack,
)
from rigor_foundry.standards_admission import BASELINE_LICENCE
from rigor_foundry.standards_applicability import RepositoryProfile, parse_repository_profile
from rigor_foundry.standards_registry import read_registry, scope_domains
from rigor_foundry.tier0_profile import STATUSES, parse_tier0_profile
from rigor_foundry.tier0_repository import RepoKind
from rigor_foundry.tier0_result import Tier0Result, build_result
from rigor_foundry.tier0_rules_c import C_ROWS
from rigor_foundry.tier0_rules_f import F_ROWS
from rigor_foundry.tier0_rules_p import P_ROWS, T_ROWS
from rigor_foundry.tier0_rules_r import R_ROWS
from rigor_foundry.tier0_source import CoreStage, CoreStart

DECISION_TEXT = b"Owner decision record for a decision-backed pack licence.\n"
DECISION_SHA256 = hashlib.sha256(DECISION_TEXT).hexdigest()
DRY_RUN_VERSION = "1.0.0-dry-run.pre-k2"


def _entry(
    standard_id: str,
    pack_id: str,
    standard_class: str,
    scope_domain: str,
    *,
    default_applicable: bool = True,
    condition: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return one registry entry in the registry's own schema."""
    return {
        "standard_id": standard_id,
        "pack_id": pack_id,
        "class": standard_class,
        "scope_domain": scope_domain,
        "audit_domain": "application-security",
        "target_level": "baseline",
        "severity": "P2",
        "semver": "1.0.0",
        "title": f"The {standard_id} standard",
        "body": f"What {standard_id} asks of a repository.",
        "mode": "require",
        "default_applicable": default_applicable,
        "condition": condition,
        "evidence": {
            "contract_id": f"{standard_id}-evidence",
            "required_adapters": ["rigor-scan"],
            "evidence_types": ["report"],
            "freshness_seconds": 86400,
            "minimum_independent_reviewers": 1,
        },
        "remediation": {
            "dependencies": [],
            "procedure_ids": [f"{standard_id}-fix"],
            "acceptance_gates": ["rigor-scan"],
            "reopen_triggers": ["regression"],
            "independent_verifier_required": True,
        },
        "upstream_source_verified": True,
        "version_confirmation_needed": False,
    }


def _condition(reference: str, value: str | bool) -> dict[str, Any]:
    """Return one equality condition in its canonical form."""
    return ConditionExpression.build("eq", reference=reference, value=value).to_dict()


def registry_document() -> dict[str, Any]:
    """Return a registry of two packs that covers every class, a condition and two kinds."""
    return {
        "schema_version": "1.0",
        "repository_kinds": {
            "tool": "The repository supplies software for other projects.",
            "website": "The repository delivers a website for publication.",
        },
        "standards": [
            _entry("sbom-core", "core", "NOW", "general"),
            _entry("signed-releases", "core", "ADOPT", "general"),
            _entry(
                "market-law",
                "core",
                "WHEN",
                "general",
                default_applicable=False,
                condition=_condition("repo.deployable_and_sellable", True),
            ),
            _entry(
                "site-access",
                "domain",
                "NOW",
                "web-publishing",
                default_applicable=False,
                condition=_condition("repo.kind", "website"),
            ),
            _entry("future-crypto", "domain", "WATCH", "general"),
            _entry("demo-licensing", "core", "NOW", "general"),
            _entry("demo-badged", "domain", "ADOPT", "general"),
            _entry(
                "audio-safety",
                "domain",
                "NOW",
                "software-engineering",
                condition=ConditionExpression.build(
                    "all",
                    children=(
                        ConditionExpression.build(
                            "eq", reference="repo.domain", value="audio-wellness"
                        ),
                        ConditionExpression.build("exists", reference="repo.domain"),
                    ),
                ).to_dict(),
            ),
        ],
    }


def practice_entry(practice_id: str, checker_rows: list[str], **changes: Any) -> dict[str, Any]:
    """Return one practice of the ``practices`` pack in the registry's own schema."""
    entry = _entry(practice_id, "practices", "NOW", "general")
    for field in ("standard_id", "class", "upstream_source_verified"):
        del entry[field]
    return {**entry, "practice_id": practice_id, "checker_rows": checker_rows, **changes}


def registry_with_practices(*practices: dict[str, Any]) -> dict[str, Any]:
    """Return the test registry with practices beside its standards, three unless given."""
    chosen = practices or (
        practice_entry("static-typing", ["F04"]),
        practice_entry("automated-tests", []),
        practice_entry("signed-work", ["F20", "R04"]),
    )
    return {**registry_document(), "practices": list(chosen)}


def _identifier(entry: Mapping[str, Any]) -> str:
    """Return the identifier of a standard or a practice."""
    return str(entry["practice_id"] if "practice_id" in entry else entry["standard_id"])


def registry_bytes(document: dict[str, Any] | None = None) -> bytes:
    """Return the registry document as the bytes a file would hold."""
    return json.dumps(document or registry_document(), sort_keys=True).encode()


def registry_sha256(document: dict[str, Any] | None = None) -> str:
    """Return the SHA-256 of the registry bytes."""
    return hashlib.sha256(registry_bytes(document)).hexdigest()


def _control(pack_id: str, entry: dict[str, Any]) -> ControlDefinition:
    """Build the control for one entry through the pack model itself."""
    evidence, remediation = entry["evidence"], entry["remediation"]
    raw_condition = entry["condition"]
    return ControlDefinition.build(
        control_id=f"{pack_id}/{_identifier(entry)}",
        version=entry["semver"],
        title=entry["title"],
        domain=entry["audit_domain"],
        severity=entry["severity"],
        target_level=entry["target_level"],
        mode=entry["mode"],
        default_applicable=entry["default_applicable"],
        condition=None if raw_condition is None else ConditionExpression.from_dict(raw_condition),
        evidence=EvidenceContract.build(
            contract_id=evidence["contract_id"],
            required_adapters=tuple(evidence["required_adapters"]),
            evidence_types=tuple(evidence["evidence_types"]),
            freshness_seconds=evidence["freshness_seconds"],
            minimum_independent_reviewers=evidence["minimum_independent_reviewers"],
        ),
        remediation=RemediationContract.build(
            dependencies=tuple(remediation["dependencies"]),
            procedure_ids=tuple(remediation["procedure_ids"]),
            acceptance_gates=tuple(remediation["acceptance_gates"]),
            reopen_triggers=tuple(remediation["reopen_triggers"]),
            independent_verifier_required=remediation["independent_verifier_required"],
        ),
    )


def compile_pack(
    pack_id: str,
    *,
    document: dict[str, Any] | None = None,
    version: str = "1.0.0",
    source_uri: str | None = None,
    licence: str = BASELINE_LICENCE,
    key_id: str = "trusted-key",
    source_entries: list[dict[str, Any]] | None = None,
    drop: str | None = None,
) -> dict[str, Any]:
    """Return one real, signed pack document compiled from the registry.

    ``source_entries`` replaces the entries the source digest covers, and ``drop``
    leaves one standard's control out, so a correctly signed pack can disagree
    with the registry.
    """
    registry = document or registry_document()
    entries = sorted(
        (
            entry
            for entry in [*registry["standards"], *registry.get("practices", [])]
            if entry["pack_id"] == pack_id
        ),
        key=_identifier,
    )
    controls = tuple(_control(pack_id, entry) for entry in entries if _identifier(entry) != drop)
    source_digest = canonical_digest(source_entries if source_entries is not None else entries)
    uri = source_uri or f"urn:anulum:ordinantia:standards:{pack_id}"
    payload_digest = StandardPack.payload_digest(
        pack_id=pack_id,
        version=version,
        source_uri=uri,
        source_digest=source_digest,
        licence=licence,
        controls=controls,
    )
    return StandardPack.build(
        pack_id=pack_id,
        version=version,
        source_uri=uri,
        source_digest=source_digest,
        licence=licence,
        signature=pack_signature(payload_digest, key_id),
        controls=controls,
    ).to_dict()


def changed_registry(**changes: Any) -> dict[str, Any]:
    """Return a copy of the registry whose first entry carries the given changes."""
    document = copy.deepcopy(registry_document())
    document["standards"][0].update(changes)
    return document


ROW_IDS = [row_id for rows in (F_ROWS, P_ROWS, C_ROWS, R_ROWS, T_ROWS) for row_id, _rule in rows]
TIER0_PROFILE_BYTES = json.dumps(
    {
        "revision": "test-133",
        "checker_statuses": list(STATUSES),
        "practice_row_count": len(ROW_IDS),
        "practice_rows": [
            {
                "id": row_id,
                "practice": f"practice {row_id}",
                "stage": row_id[0],
                "phase": "local_scaffold",
                "applicability": "all",
                "marker": "tracked files",
                "status": "decided",
            }
            for row_id in ROW_IDS
        ],
    }
).encode("utf-8")
TIER0_PROFILE_SHA256 = hashlib.sha256(TIER0_PROFILE_BYTES).hexdigest()


def tier0_result_for(
    commit: str,
    cells: Mapping[str, str] | None = None,
    repository: str = "demo",
    unjudged: Mapping[str, tuple[LanguageName, ...]] | None = None,
    languages: tuple[LanguageName, ...] = ("python", "rust"),
) -> Tier0Result:
    """Return a result for one commit of a repository with source in the given languages.

    Every row is y unless ``cells`` says otherwise, and judges every language unless
    ``unjudged`` names one.
    """
    profile = parse_tier0_profile(TIER0_PROFILE_BYTES, expected_sha256=TIER0_PROFILE_SHA256)
    statuses = dict.fromkeys(ROW_IDS, "y") | dict(cells or {})
    return build_result(
        profile,
        repository,
        RepoKind.FLAGSHIP,
        commit,
        statuses,
        core_stage=CoreStage(CoreStart.SOURCE, languages),
        unjudged_languages=unjudged,
        rules_sha256="d" * 64,
    )


def profile(**changes: Any) -> dict[str, Any]:
    """Return a complete repository profile for the demo repository."""
    return {
        "schema_version": "rigor.standards.repository-profile.v1",
        "repository": "demo",
        "scope_domains": ["software-engineering"],
        "deployable_and_sellable": True,
        "include_watch": True,
        "domain": "software-engineering",
        **changes,
    }


def profile_v2(**changes: Any) -> dict[str, Any]:
    """Return the same profile in the second version, which may state a kind."""
    return profile(**{"schema_version": "rigor.standards.repository-profile.v2", **changes})


def parsed_profile(
    document: object = None, registry: dict[str, Any] | None = None
) -> RepositoryProfile:
    """Return a profile, the complete one by default, read with the names of a registry."""
    read = read_registry(registry_bytes(registry), expected_sha256=registry_sha256(registry))
    return parse_repository_profile(
        profile() if document is None else document,
        kinds=read.kinds,
        domains=scope_domains(read.packs),
    )


EVIDENCE_MAP = {
    "schema_version": "rigor.standards-evidence-map.v1",
    "source": "a synthetic map for the standards tests",
    "checker_rows": {"demo-licensing": ["F38"], "demo-typing": ["C01", "F04"]},
    "framework_standard_ids": ["demo-badged", "demo-framework"],
    "badge_levels": {"demo-badged": ["bronze", "silver"]},
}
EVIDENCE_MAP_BYTES = json.dumps(EVIDENCE_MAP, sort_keys=True).encode()
EVIDENCE_MAP_SHA256 = hashlib.sha256(EVIDENCE_MAP_BYTES).hexdigest()

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one accepted record for each fuzz target
"""Give each fuzz target a record that its parser accepts, with every optional part in it."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Final

from rigor_foundry import (
    AuditPolicy,
    AuditReport,
    Candidate,
    GitExecutableProvenance,
    GitTrustPolicy,
    IgnoredInventoryDeclaration,
    IgnoredInventoryEvidence,
    ReviewRecord,
    TrackedBlobAnchor,
)
from rigor_foundry.candidate_anchor import RelatedAnchor
from rigor_foundry.cra_policy import CraPolicy
from rigor_foundry.lockfile_integrity import FINDING_RULE_IDS
from rigor_foundry.models import AUDIT_DOMAINS, AdapterSpec, AuditDomainSpec

STATE = IgnoredInventoryDeclaration("product-state", ".rigor/cra", "directory-sha256")


def _policy() -> AuditPolicy:
    """Return a policy with each kind of native audit and a declared ignored folder."""
    program = {
        "name": "unit tests",
        "command": ["python", "-m", "pytest"],
        "domains": ["test-authenticity"],
    }
    profile = {
        "name": "static checks",
        "profile": "semgrep-local-json-v1",
        "configuration_path": ".semgrep.yml",
        "target_paths": ["src"],
        "timeout_seconds": 60,
        "scope": "full",
        "working_directory": ".",
        "required": False,
    }
    return AuditPolicy(
        production_packages=("package",),
        module_size_registries=("docs/module-sizes.json",),
        enforcement_mode="ratchet",
        maturity_policy_digest="5" * 64,
        audit_domains=tuple(
            AuditDomainSpec(name, "not-applicable", "covered outside this record")
            for name in AUDIT_DOMAINS
        ),
        native_audits=(AdapterSpec.from_dict(program, 0), AdapterSpec.from_dict(profile, 1)),
        ignored_inventory=(STATE,),
        cra=CraPolicy.build(
            applicability="required",
            rationale="the product is sold in the Union",
            product_key="product",
            disclosure_policy_path="SECURITY.md",
            state_evidence_id=STATE.evidence_id,
        ),
    )


def _candidate() -> Candidate:
    """Return one candidate at a line of a tracked file."""
    return Candidate.build(
        category="supply-chain",
        rule_id=FINDING_RULE_IDS["missing-digest"],
        anchor=TrackedBlobAnchor("go.sum", 1, 1, "a" * 40, "b" * 64),
        symbol="lockfile-entry",
        evidence="example.test/module v1.0.0",
        confidence="high",
        rationale="an install fetches what no digest pins",
        verification="compare go.sum with go.mod",
    )


def policy_record() -> dict[str, object]:
    """Return an audit policy."""
    return _policy().to_dict()


def candidate_record() -> dict[str, object]:
    """Return an audit candidate."""
    return _candidate().to_dict()


def report_record() -> dict[str, object]:
    """Return an audit report with a candidate, its second place and ignored evidence."""
    candidate = _candidate()
    return AuditReport.build(
        repository_root="/workspace/repository",
        head="1" * 40,
        head_tree="2" * 40,
        git_object_format="sha1",
        branch="main",
        tracked_content_digest="3" * 64,
        dirty_paths=("README.md",),
        tracked_file_count=2,
        git_provenance=GitExecutableProvenance.build(
            resolved_path="/usr/bin/git",
            trusted_root="/usr/bin",
            version="2.43.0",
            executable_digest="4" * 64,
            trust_policy=GitTrustPolicy(trusted_roots=("/usr/bin",)),
        ),
        policy=_policy(),
        ignored_inventory_evidence=(
            IgnoredInventoryEvidence(
                evidence_id=STATE.evidence_id,
                path=STATE.path,
                capture=STATE.capture,
                status="observed",
                observed_kind="directory",
                byte_size=12,
                content_sha256="6" * 64,
                reason="observed",
            ),
        ),
        candidates=(candidate,),
        related_anchors=(
            RelatedAnchor(
                candidate.candidate_id,
                "requirement",
                TrackedBlobAnchor("go.mod", 6, 6, "a" * 40, "b" * 64),
            ),
        ),
    ).to_dict()


def review_record() -> dict[str, object]:
    """Return a review that accepts a candidate."""
    return ReviewRecord(
        report_digest="7" * 64,
        candidate_id="8" * 64,
        decision="valid",
        reviewer="reviewer",
        reviewed_at="2026-12-24T00:00:00Z",
        rationale="the lock names no digest",
        evidence=("go.sum:1",),
        severity="P2",
        owner="maintainers",
        dependencies=("go.mod",),
        acceptance_gates=("the audit reports nothing",),
        title="Pin the module",
        boundary_justification="",
        expires_at="",
        reopen_triggers=("the lock changes",),
    ).to_dict()


SEEDS: Final[Mapping[str, Callable[[], dict[str, object]]]] = {
    "fuzz_audit_policy": policy_record,
    "fuzz_audit_report": report_record,
    "fuzz_candidate": candidate_record,
    "fuzz_review_record": review_record,
}
"""The record of each target, by the name of the target."""

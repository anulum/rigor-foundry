# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests that a record holds no field that its schema does not know
"""Give every part of every durable record a field that nobody writes and nobody would read."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from copy import deepcopy
from pathlib import Path
from typing import NamedTuple

import pytest
import test_effective_profile as locks
import test_model_primitives as variables
import test_project_profile as profiles
from remediation_execution_support import (
    FINISHED_AT,
    STARTED_AT,
    approved_plan,
    authority,
    claim,
    lane_execution,
)
from signing_fixtures import trust_store
from test_compliance_maps import template
from test_control_assessment import evidence
from test_cross_repository_campaign import FROZEN_AT, available, edge
from test_models import report
from test_remediation_plan import assessments, locked_controls
from test_work_models import lifecycle

from rigor_foundry.adapter_catalogue import AdapterCatalogue, builtin_catalogue
from rigor_foundry.claim_isolation import ExecutionClaim
from rigor_foundry.compliance_maps import ComplianceMapTemplate
from rigor_foundry.control_assessment import ControlAssessment, EvidenceReference
from rigor_foundry.cross_repository_campaign import CrossRepositoryCampaign, InterRepositoryEdge
from rigor_foundry.effective_profile import EffectiveProfileLock, PackVerification
from rigor_foundry.git_provenance import GitExecutableProvenance, GitTrustPolicy
from rigor_foundry.model_primitives import SecretReference, VariableAssignment, WorkEvidence
from rigor_foundry.models import ReviewRecord, reviews_from_path, reviews_to_json
from rigor_foundry.policy_models import AdapterSpec, AuditDomainSpec
from rigor_foundry.polyglot_capability_matrix import PolyglotCapabilityMatrix, capability_matrix
from rigor_foundry.project_profile import ProjectProfile
from rigor_foundry.remediation_authority import ExecutionAuthority
from rigor_foundry.remediation_executor import ExecutionLedger
from rigor_foundry.standard_pack import StandardPack
from rigor_foundry.trust import VerificationTrustStore
from rigor_foundry.work_models import WorkEvent

UNKNOWN = "expires_at_the_latest"
"""A name that a hurried reader takes for a limit and that no schema has."""


class Durable(NamedTuple):
    """One valid record and the public function that reads it."""

    record: dict[str, object]
    read: Callable[[object], object]


KINDS = (
    "adapter catalogue",
    "assessment",
    "assignment",
    "audit command",
    "audit domain",
    "campaign",
    "claim",
    "compliance map",
    "effective profile",
    "evidence reference",
    "execution authority",
    "execution ledger",
    "git executable",
    "git trust policy",
    "language matrix",
    "pack verification",
    "project profile",
    "review",
    "standard pack",
    "trust store",
    "work event",
    "work evidence",
)


@pytest.fixture(scope="module")
def records() -> dict[str, Durable]:
    """Return one valid record of every kind whose reader once passed over unknown fields."""
    lock, controls = locked_controls()
    passed = assessments(lock, controls)[0]
    plan = approved_plan()
    grant = authority(plan)
    ledger = ExecutionLedger.admit(
        plan=plan,
        authority=grant,
        lane_executions=tuple(lane_execution(lane) for lane in plan.lanes),
        claims=tuple(claim(lane) for lane in plan.lanes),
        started_at=STARTED_AT,
        finished_at=FINISHED_AT,
    )
    campaign = CrossRepositoryCampaign.build(
        campaign_id="camp1",
        frozen_at=FROZEN_AT,
        snapshots=(available("repo-app"), available("repo-lib")),
        edges=(edge("repo-app", "repo-lib"),),
    )
    current = report()
    review = ReviewRecord.template(current.report_digest, current.candidates[0].candidate_id)
    verification = locks.components()[2]
    definition = variables.definition(secret=True)
    coordinate = SecretReference.build(
        provider="vault", reference="secret/data/rigor", version="42"
    )
    assignment = VariableAssignment.build(
        definition, value=None, secret_ref=coordinate, source="project-owner"
    )
    policy = GitTrustPolicy(trusted_roots=("/usr/bin",))
    git = GitExecutableProvenance.build(
        resolved_path="/usr/bin/git",
        trusted_root="/usr/bin",
        version="2.43.0",
        executable_digest="1" * 64,
        trust_policy=policy,
    )
    events = lifecycle()[1]
    command: dict[str, object] = {
        "name": "control",
        "command": ["{python}", "control.py"],
        "timeout_seconds": 1,
        "scope": "both",
        "working_directory": ".",
        "required": True,
        "domains": ["application-security"],
    }
    domain: dict[str, object] = {
        "name": "application-security",
        "applicability": "required",
        "rationale": "the product reads untrusted input",
    }
    return {
        "adapter catalogue": Durable(builtin_catalogue().to_dict(), AdapterCatalogue.from_dict),
        "assessment": Durable(
            passed.to_dict(), lambda value: ControlAssessment.from_dict(value, lock)
        ),
        "assignment": Durable(
            assignment.to_dict(definition.definition_digest),
            lambda value: VariableAssignment.from_dict(value, definition),
        ),
        "audit command": Durable(command, lambda value: AdapterSpec.from_dict(value, 0)),
        "audit domain": Durable(dict(domain), lambda value: AuditDomainSpec.from_dict(value, 0)),
        "campaign": Durable(campaign.to_dict(), CrossRepositoryCampaign.from_dict),
        "claim": Durable(claim(plan.lanes[0]).to_dict(), ExecutionClaim.from_dict),
        "compliance map": Durable(template().to_dict(), ComplianceMapTemplate.from_dict),
        "effective profile": Durable(locks.lock().to_dict(), EffectiveProfileLock.from_dict),
        "evidence reference": Durable(evidence().to_dict(), EvidenceReference.from_dict),
        "execution authority": Durable(grant.to_dict(), ExecutionAuthority.from_dict),
        "execution ledger": Durable(ledger.to_dict(), ExecutionLedger.from_dict),
        "git executable": Durable(git.to_dict(), GitExecutableProvenance.from_dict),
        "git trust policy": Durable(policy.to_dict(), GitTrustPolicy.from_dict),
        "language matrix": Durable(
            capability_matrix().to_dict(), PolyglotCapabilityMatrix.from_dict
        ),
        "pack verification": Durable(verification.to_dict(), PackVerification.from_dict),
        "project profile": Durable(profiles.profile().to_dict(), ProjectProfile.from_dict),
        "review": Durable(review.to_dict(), ReviewRecord.from_dict),
        "standard pack": Durable(locks.standard_pack().to_dict(), StandardPack.from_dict),
        "trust store": Durable(
            trust_store("release-key").to_dict(), VerificationTrustStore.from_dict
        ),
        "work event": Durable(events[-1].to_dict(), WorkEvent.from_dict),
        "work evidence": Durable(
            events[-1].evidence[0].to_dict(), lambda value: WorkEvidence.from_dict(value, 0)
        ),
    }


def _parts(value: object, place: str = "") -> Iterator[tuple[str, dict[str, object]]]:
    """Yield every JSON object inside a value with its place."""
    if isinstance(value, dict):
        yield place or "the record", value
        for name, member in value.items():
            yield from _parts(member, f"{place}.{name}" if place else name)
    elif isinstance(value, list):
        for index, member in enumerate(value):
            yield from _parts(member, f"{place}[{index}]")


@pytest.mark.parametrize("kind", KINDS)
def test_every_part_of_a_record_refuses_a_field_that_its_schema_does_not_know(
    records: dict[str, Durable], kind: str
) -> None:
    """The record alone is read; with one more field in any of its parts it is refused."""
    record, read = records[kind]
    read(deepcopy(record))
    for number, (place, _part) in enumerate(_parts(record)):
        changed = deepcopy(record)
        list(_parts(changed))[number][1][UNKNOWN] = "2026-12-31"
        with pytest.raises(ValueError, match="fields") as refusal:
            read(changed)
        assert UNKNOWN in str(refusal.value) or "do not match" in str(refusal.value), place


def test_the_table_holds_every_kind_once(records: dict[str, Durable]) -> None:
    """A record that is built here is also tried."""
    assert tuple(records) == KINDS


def test_a_document_of_reviews_refuses_a_field_beside_its_reviews(tmp_path: Path) -> None:
    """A note beside the reviews would seem to belong to them; no reader would see it."""
    review = ReviewRecord.template("a" * 64, "candidate")
    path = tmp_path / "reviews.json"
    path.write_text(reviews_to_json((review,)), encoding="utf-8")
    assert reviews_from_path(path) == (review,)
    document = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**document, "approved_by": "nobody"}), encoding="utf-8")
    with pytest.raises(ValueError, match=r"review document has fields .*: \['approved_by'\]"):
        reviews_from_path(path)


def test_a_misspelt_limit_is_refused_and_does_not_fall_back_to_the_default() -> None:
    """The command would otherwise run for as long as the default allows."""
    command: dict[str, object] = {
        "name": "control",
        "command": ["{python}", "control.py"],
        "timeout_second": 5,
        "scope": "both",
        "working_directory": ".",
        "required": True,
        "domains": ["application-security"],
    }
    with pytest.raises(ValueError, match=r"native_audits\[3\] has fields .*timeout_second"):
        AdapterSpec.from_dict(command, 3)


def test_an_edge_with_the_digest_of_another_edge_is_refused() -> None:
    """The recorded digest of an edge is compared with the edge that was read."""
    first, second = edge("repo-app", "repo-lib"), edge("repo-lib", "repo-base")
    assert InterRepositoryEdge.from_dict(first.to_dict()) == first
    for digest in (second.edge_digest, "", None):
        with pytest.raises(ValueError, match="edge digest does not match its content"):
            InterRepositoryEdge.from_dict({**first.to_dict(), "edge_digest": digest})

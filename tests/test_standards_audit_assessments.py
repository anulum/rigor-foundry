# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for signed assessments in the standards audit
"""Hold signed control assessments to their contracts inside the standards audit."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from signing_fixtures import trust_store
from standards_contract_support import (
    REPORT,
    REPORT_PATH,
    Review,
    assessment,
    commit_at,
    control,
    locks,
    roster,
    ssh_key_file,
    subject_for,
    timeline,
    trust_policy,
)
from standards_support import (
    EVIDENCE_MAP_BYTES,
    EVIDENCE_MAP_SHA256,
    TIER0_PROFILE_BYTES,
    TIER0_PROFILE_SHA256,
    compile_pack,
    profile,
    registry_bytes,
    registry_with_practices,
    tier0_result_for,
)

from rigor_foundry.cli import main
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.review_attestation import ReviewDecision
from rigor_foundry.standard_pack import ControlDefinition
from rigor_foundry.standards_applicability import parse_repository_profile
from rigor_foundry.standards_audit import (
    StandardsAssessments,
    StandardsAuditError,
    StandardsClaims,
    StandardsInputs,
    audit_standards,
)
from rigor_foundry.standards_registry import parse_registry
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

TIMES = timeline()
DATA = registry_bytes()
DIGEST = hashlib.sha256(DATA).hexdigest()
REUSE = b"version = 1\n"
KEYS = ("ada-key", "author-key", "grace-key")
PEOPLE = roster(
    ("grace", ["Grace Hopper"], ["grace-key"]),
    ("ada", ["Ada Lovelace"], ["ada-key"]),
    ("tester", ["Repository Audit Tests"], ["author-key"]),
)
POLICY = trust_policy(TIMES, *KEYS)
LOCKS = locks()
PINS = {
    "roster_sha256": hashlib.sha256(PEOPLE).hexdigest(),
    "trust_policy_digest": POLICY.policy_digest,
    "adapter_locks_sha256": hashlib.sha256(LOCKS).hexdigest(),
}
PINS_IN_RESULT = (
    "control_assessment_sha256",
    "reviewer_roster_sha256",
    "review_trust_policy_digest",
    "adapter_locks_sha256",
)


CLAIMS = {
    "standards": [
        {
            "standard_id": "demo-licensing",
            "status": "implements",
            "checker_rows": ["F38"],
            "evidence_artifacts": [
                {"path": "REUSE.toml", "sha256": hashlib.sha256(REUSE).hexdigest()}
            ],
            "evidence_sha256": hashlib.sha256(REUSE).hexdigest(),
        },
        {
            "standard_id": "demo-badged",
            "status": "implements",
            "evidence_sha256": hashlib.sha256(REUSE).hexdigest(),
            "achieved_badge_level": "silver",
        },
    ]
}


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@dataclass(frozen=True)
class Subject:
    """A real repository committed at the timeline's base, with evidence and claims."""

    root: Path
    tree: CommittedTree


@pytest.fixture
def subject(tmp_path: Path) -> Subject:
    """Commit REUSE evidence, the scanner report and the standards profile, signed by the author."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_bytes("REUSE.toml", REUSE)
    repository.write_bytes(REPORT_PATH, REPORT)
    repository.write_text("standards/profile.json", json.dumps(CLAIMS))
    commit_at(
        repository, TIMES.base, "feat: evidence", signing_key=ssh_key_file(tmp_path, "author-key")
    )
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    return Subject(tmp_path / "demo", tree)


def _document(subject: Subject, standard: str = "demo-licensing", **options: Any) -> bytes:
    """Return a signed assessment of one control at the subject's commit."""
    reviews = options.pop("reviews", [Review("grace", "grace-key")])
    target = subject_for("demo", subject.tree.revision, control(standard))
    return assessment(target, TIMES, reviews=reviews, **options)


def _assessments(documents: list[bytes], **changes: Any) -> StandardsAssessments:
    """Return complete assessment inputs, pinned for a dry run unless changed."""
    values: dict[str, Any] = {
        "documents": documents,
        "roster_data": PEOPLE,
        "trust_policy": POLICY,
        "adapter_locks_data": LOCKS,
        **PINS,
    }
    return StandardsAssessments(**(values | changes))


def _inputs(
    subject: Subject,
    assessments: StandardsAssessments | None,
    *,
    bound: bool = True,
    dry_run: bool = True,
    claims: dict[str, Any] | None = None,
    audited_at: datetime | None = None,
) -> StandardsInputs:
    """Return complete audit inputs over the test registry, with the claims and assessments."""
    return StandardsInputs(
        tier0=tier0_result_for(subject.tree.revision),
        tree=subject.tree,
        registry_data=DATA,
        registry_sha256=DIGEST,
        packs=[compile_pack("core"), compile_pack("domain")],
        profile=parse_repository_profile(profile()),
        profile_sha256="2" * 64,
        trust_store=trust_store("trusted-key"),
        decision_digests=frozenset(),
        dry_run=dry_run,
        audited_at=TIMES.instant(40) if audited_at is None else audited_at,
        claims=StandardsClaims(
            profile_data=json.dumps(claims or CLAIMS).encode(),
            bound=bound,
            mappings={},
            evidence_map_data=EVIDENCE_MAP_BYTES,
            evidence_map_sha256=EVIDENCE_MAP_SHA256,
        ),
        assessments=assessments,
    )


def _audit(inputs: StandardsInputs) -> dict[str, Any]:
    """Return the result after a JSON round trip, which it must survive unchanged."""
    result = audit_standards(inputs)
    assert json.loads(json.dumps(result)) == result
    decoded: dict[str, Any] = json.loads(json.dumps(result))
    return decoded


def _control(result: dict[str, Any], control_id: str) -> dict[str, Any]:
    """Return one control of the result."""
    found: dict[str, Any] = next(
        item for item in result["controls"] if item["control_id"] == control_id
    )
    return found


def _codes(entry: dict[str, Any]) -> list[str]:
    """Return the reason codes of one control."""
    return [reason["code"] for reason in entry["reasons"]]


def test_without_assessments_nothing_is_recorded_and_promoted_claims_stay_unproven(
    subject: Subject,
) -> None:
    """Record empty assessment inputs and say that a promoted claim has no assessment."""
    result = _audit(_inputs(subject, None))
    assert {key: result["inputs"][key] for key in PINS_IN_RESULT} == dict.fromkeys(
        PINS_IN_RESULT
    ) | {"control_assessment_sha256": []}
    assert datetime.fromisoformat(result["inputs"]["audited_at"]) == TIMES.instant(40)
    licensing = _control(result, "core/demo-licensing")
    assert "assessment-missing" in _codes(licensing)
    assert licensing["evidence_contract"] is None


def test_a_claim_short_of_promotion_needs_no_assessment(subject: Subject) -> None:
    """Ask no assessment of an aligned claim, which promises no conformance."""
    aligned = {"standards": [{"standard_id": "demo-licensing", "status": "aligned"}]}
    result = _audit(_inputs(subject, None, claims=aligned))
    assert "assessment-missing" not in _codes(_control(result, "core/demo-licensing"))


def test_a_met_contract_is_recorded_and_still_only_check(subject: Subject) -> None:
    """Keep a control whose pinned dry-run contract holds at check, with its record."""
    document = _document(subject)
    result = _audit(_inputs(subject, _assessments([document])))
    licensing = _control(result, "core/demo-licensing")
    assert licensing["status"] == "check"
    assert _codes(licensing)[2:] == [
        "association-unverified",
        "evidence-contract-met",
        "no-signer-binding",
    ]
    assert licensing["evidence_contract"]["route"] == "evidence-contract-met"
    assert result["inputs"]["control_assessment_sha256"] == [hashlib.sha256(document).hexdigest()]
    assert result["inputs"]["reviewer_roster_sha256"] == PINS["roster_sha256"]
    assert result["inputs"]["review_trust_policy_digest"] == POLICY.policy_digest
    assert result["inputs"]["adapter_locks_sha256"] == PINS["adapter_locks_sha256"]
    assert datetime.fromisoformat(result["inputs"]["audited_at"]) == TIMES.instant(40)


@pytest.mark.parametrize(("bound", "status"), [(True, "gap"), (False, "check")])
def test_a_verified_fail_of_a_promoted_claim_is_a_gap_only_when_bound(
    subject: Subject, bound: bool, status: str
) -> None:
    """Make a bound promoted claim with a verified, current, bound fail a gap."""
    document = _document(subject, decision="fail")
    result = _audit(_inputs(subject, _assessments([document]), bound=bound))
    licensing = _control(result, "core/demo-licensing")
    assert licensing["status"] == status
    assert "assessment-failed" in _codes(licensing)


@pytest.mark.parametrize("reverse", [False, True])
def test_reviews_valid_at_one_instant_each_make_no_gap(subject: Subject, reverse: bool) -> None:
    """Keep a bound promoted claim at check when no single review holds at both instants."""
    reviews = [
        Review("grace", "grace-key", reviewed=20.0, expires=40.0),
        Review("ada", "ada-key", reviewed=35.0),
    ]
    document = _document(subject, decision="fail", reviews=reviews[::-1] if reverse else reviews)
    result = _audit(_inputs(subject, _assessments([document])))
    licensing = _control(result, "core/demo-licensing")
    assert licensing["status"] == "check"
    assert licensing["evidence_contract"]["route"] == "assessment-not-current"
    assert licensing["evidence_contract"]["counted_reviewers"] == []


def test_an_unclaimed_control_reports_its_assessment_after_no_claim(subject: Subject) -> None:
    """Report the contract of a control the repository claims nothing for, without a gap."""
    document = _document(subject, "sbom-core", decision="fail")
    result = _audit(_inputs(subject, _assessments([document])))
    sbom = _control(result, "core/sbom-core")
    assert (sbom["status"], _codes(sbom)[2:]) == (
        "check",
        ["no-claim", "assessment-failed", "no-signer-binding"],
    )


@pytest.mark.parametrize(
    ("decision", "code"), [("pass", "evidence-contract-met"), ("fail", "assessment-failed")]
)
def test_an_assessed_practice_reports_its_contract_and_stays_at_check(
    subject: Subject, decision: ReviewDecision, code: str
) -> None:
    """Hold the assessment of a practice without rows to its contract, without a gap."""
    document = registry_with_practices()
    data = registry_bytes(document)
    digest = hashlib.sha256(data).hexdigest()
    pack = parse_registry(data, expected_sha256=digest)["practices"]
    raw = dict(zip(pack.control_ids(), pack.controls, strict=True))["practices/automated-tests"]
    target = subject_for("demo", subject.tree.revision, ControlDefinition.from_dict(raw))
    signed = assessment(target, TIMES, reviews=[Review("grace", "grace-key")], decision=decision)
    names = ("core", "domain", "practices")
    result = _audit(
        replace(
            _inputs(subject, _assessments([signed])),
            registry_data=data,
            registry_sha256=digest,
            packs=[compile_pack(name, document=document) for name in names],
        )
    )
    assessed, *others = result["practices"]
    assert (assessed["control_id"], assessed["status"]) == ("practices/automated-tests", "check")
    assert _codes(assessed)[2:] == ["practice-without-rows", code, "no-signer-binding"]
    assert assessed["evidence_contract"]["route"] == code
    assert [entry["evidence_contract"] for entry in others] == [None, None]


def test_a_diagnostic_assessment_keeps_another_contradiction(subject: Subject) -> None:
    """Keep the badge claim's own gap when its assessment is only diagnostic."""
    document = _document(subject, "demo-badged")
    unpinned = _assessments([document], roster_sha256=None)
    badged = _control(_audit(_inputs(subject, unpinned)), "domain/demo-badged")
    assert badged["status"] == "gap"
    assert "assessment-authority-not-pinned" in _codes(badged)


@pytest.mark.parametrize(
    ("changes", "route"),
    [
        ({"roster_sha256": None}, "assessment-authority-not-pinned"),
        ({"trust_policy_digest": None}, "assessment-authority-not-pinned"),
        ({"adapter_locks_sha256": None}, "assessment-authority-not-pinned"),
        ({"roster_data": None}, "assessment-authority-missing"),
        ({"trust_policy": None}, "assessment-authority-missing"),
        ({"adapter_locks_data": None}, "assessment-authority-missing"),
        ({"roster_data": None, "roster_sha256": None}, "assessment-authority-missing"),
        ({"trust_policy": None, "trust_policy_digest": None}, "assessment-authority-missing"),
        (
            {"adapter_locks_data": None, "adapter_locks_sha256": None},
            "assessment-authority-missing",
        ),
    ],
)
def test_each_pin_and_each_input_absent_alone_keeps_the_contract_open(
    subject: Subject, changes: dict[str, Any], route: str
) -> None:
    """Leave out one pin, one input, or both, and the contract cannot hold."""
    result = _audit(_inputs(subject, _assessments([_document(subject)], **changes)))
    assert _control(result, "core/demo-licensing")["evidence_contract"]["route"] == route


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"roster_sha256": "0" * 64}, "the reviewer roster does not have its pinned digest"),
        ({"trust_policy_digest": "0" * 64}, "the review trust policy does not have its pinned"),
        ({"adapter_locks_sha256": "0" * 64}, "the adapter locks does not have its pinned"),
    ],
)
def test_assessment_inputs_that_cannot_be_trusted_refuse_the_audit(
    subject: Subject, changes: dict[str, Any], message: str
) -> None:
    """Refuse a pin another input does not have."""
    with pytest.raises(StandardsAuditError, match=message):
        audit_standards(_inputs(subject, _assessments([_document(subject)], **changes)))


@pytest.mark.parametrize(
    ("audited_at", "message"),
    [
        (datetime(2026, 7, 1, 12), "must be timezone-aware"),
        (TIMES.instant(20), "takes effect after the audit"),
    ],
)
def test_a_naive_clock_or_an_assessment_from_the_future_refuses_the_audit(
    subject: Subject, audited_at: datetime, message: str
) -> None:
    """Refuse a naive audit instant, and an assessment that takes effect after it."""
    inputs = _inputs(subject, _assessments([_document(subject)]), audited_at=audited_at)
    with pytest.raises(StandardsAuditError, match=message):
        audit_standards(inputs)


@pytest.mark.parametrize("reverse", [False, True])
def test_two_assessments_of_one_control_refuse_the_audit_in_either_order(
    subject: Subject, reverse: bool
) -> None:
    """Refuse a second assessment of one control, whichever comes first."""
    first = _document(subject)
    second = _document(subject, assessed=35.0)
    documents = [second, first] if reverse else [first, second]
    with pytest.raises(StandardsAuditError, match="core/demo-licensing is assessed twice"):
        audit_standards(_inputs(subject, _assessments(documents)))


def test_an_assessment_of_no_registry_control_refuses_the_audit(subject: Subject) -> None:
    """Refuse an assessment that names a control the pinned registry does not have."""
    target = replace(
        subject_for("demo", subject.tree.revision, control()), control_id="core/unknown"
    )
    document = assessment(target, TIMES, reviews=[])
    with pytest.raises(StandardsAuditError, match="names core/unknown, no registry control"):
        audit_standards(_inputs(subject, _assessments([document])))


def test_a_trust_policy_that_enrols_a_key_elsewhere_refuses_the_audit(subject: Subject) -> None:
    """Refuse a trust policy that enrols a roster person's key to someone else."""
    policy = trust_policy(TIMES, *KEYS, enrolled={"grace-key": "RIGOR/ada"})
    inputs = _assessments([], trust_policy=policy, trust_policy_digest=policy.policy_digest)
    with pytest.raises(ValueError, match="enrolled to RIGOR/ada, not to grace"):
        audit_standards(_inputs(subject, inputs))


def test_authority_without_assessments_is_recorded_and_reads_no_commit(subject: Subject) -> None:
    """Record the authority's digests and the clock when no assessment was supplied."""
    result = _audit(_inputs(subject, _assessments([])))
    assert result["inputs"]["control_assessment_sha256"] == []
    assert result["inputs"]["reviewer_roster_sha256"] == PINS["roster_sha256"]
    assert {item["evidence_contract"] is None for item in result["controls"]} == {True}


@pytest.mark.parametrize(
    "name", ["the reviewer roster", "the review trust policy", "the adapter locks"]
)
def test_an_authority_pin_outside_a_dry_run_is_refused(subject: Subject, name: str) -> None:
    """Admit no self-chosen roster, trust policy or lock pin outside a dry run."""
    with pytest.raises(StandardsAuditError, match=name):
        audit_standards(_inputs(subject, _assessments([]), dry_run=False))


def _command(directory: Path, subject: Subject, *extra: str) -> list[str]:
    """Return a dry-run standards-audit command line over files in ``directory``."""
    files = {
        "standards.json": DATA,
        "tier0-profile.json": TIER0_PROFILE_BYTES,
        "core.json": json.dumps(compile_pack("core")).encode(),
        "domain.json": json.dumps(compile_pack("domain")).encode(),
        "profile.json": json.dumps(profile()).encode(),
        "trust.json": json.dumps(trust_store("trusted-key").to_dict()).encode(),
        "map.json": EVIDENCE_MAP_BYTES,
    }
    for name, data in files.items():
        (directory / name).write_bytes(data)
    return [
        "standards-audit",
        "--profile",
        str(directory / "tier0-profile.json"),
        "--profile-sha256",
        TIER0_PROFILE_SHA256,
        "--repository",
        str(subject.root),
        "--registry",
        str(directory / "standards.json"),
        "--registry-sha256",
        DIGEST,
        "--pack",
        str(directory / "core.json"),
        "--pack",
        str(directory / "domain.json"),
        "--repository-profile",
        str(directory / "profile.json"),
        "--trust-store",
        str(directory / "trust.json"),
        "--standards-profile-path",
        "standards/profile.json",
        "--evidence-map",
        str(directory / "map.json"),
        "--evidence-map-sha256",
        EVIDENCE_MAP_SHA256,
        "--dry-run",
        *extra,
    ]


def _authority(directory: Path) -> list[str]:
    """Write the roster, trust policy and locks and return their options with pins."""
    (directory / "roster.json").write_bytes(PEOPLE)
    (directory / "policy.json").write_text(json.dumps(POLICY.to_dict()))
    (directory / "locks.json").write_bytes(LOCKS)
    return [
        "--reviewer-roster",
        str(directory / "roster.json"),
        "--reviewer-roster-sha256",
        PINS["roster_sha256"],
        "--review-trust-policy",
        str(directory / "policy.json"),
        "--review-trust-policy-digest",
        POLICY.policy_digest,
        "--adapter-locks",
        str(directory / "locks.json"),
        "--adapter-locks-sha256",
        PINS["adapter_locks_sha256"],
    ]


def test_the_command_holds_an_assessment_to_its_contract_on_its_own_clock(
    tmp_path: Path, subject: Subject
) -> None:
    """Audit with a signed assessment, the pinned dry-run authority and the real clock."""
    (tmp_path / "assessment.json").write_bytes(_document(subject))
    out = tmp_path / "result.json"
    command = _command(
        tmp_path,
        subject,
        "--control-assessment",
        str(tmp_path / "assessment.json"),
        *_authority(tmp_path),
        "--out",
        str(out),
    )
    assert main(command) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    licensing = _control(result, "core/demo-licensing")
    assert licensing["evidence_contract"]["route"] == "evidence-contract-met"
    assert datetime.fromisoformat(result["inputs"]["audited_at"]) > TIMES.instant(60)


def test_the_command_without_authority_leaves_the_contract_open(
    tmp_path: Path, subject: Subject
) -> None:
    """Name the missing authority when only the assessment is supplied."""
    (tmp_path / "assessment.json").write_bytes(_document(subject))
    out = tmp_path / "result.json"
    command = _command(
        tmp_path, subject, "--control-assessment", str(tmp_path / "assessment.json")
    )
    assert main([*command, "--out", str(out)]) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    route = _control(result, "core/demo-licensing")["evidence_contract"]["route"]
    assert route == "assessment-authority-missing"


def test_the_command_refuses_an_authority_pin_outside_a_dry_run(
    tmp_path: Path, subject: Subject, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse a self-chosen roster pin when the audit is not a dry run."""
    command = _command(tmp_path, subject, "--reviewer-roster-sha256", "0" * 64)
    command.remove("--dry-run")
    assert main(command) == 2
    assert "the reviewer roster" in capsys.readouterr().err

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for one control's evidence contract
"""Hold real signed assessments of a real commit to a control's evidence contract."""

from __future__ import annotations

from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from standards_contract_support import (
    DAY,
    OTHER_LOCK,
    REPORT,
    REPORT_PATH,
    Review,
    assessment,
    commit_at,
    control,
    evidence,
    locks,
    roster,
    ssh_key_file,
    subject_for,
    timeline,
    trust_policy,
)

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standard_pack import ControlDefinition
from rigor_foundry.standards_assessment import parse_adapter_locks, parse_control_assessment
from rigor_foundry.standards_contract import (
    EFFECTIVE_FROM,
    PINNED_ADAPTER_LOCKS_SHA256,
    PINNED_REVIEW_TRUST_POLICY_DIGEST,
    PINNED_REVIEWER_ROSTER_SHA256,
    AssessmentAuthority,
    ContractContext,
    evaluate_contract,
)
from rigor_foundry.standards_evidence import Finding
from rigor_foundry.standards_reviewer_roster import parse_reviewer_roster
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree
from rigor_foundry.verification_policy import OfflineTrustPolicy

TIMES = timeline()
DEFINITION = control()
KEYS = ("ada-key", "alan-key", "alan-old-key", "author-key", "grace-key")
PEOPLE = roster(
    ("grace", ["Grace Hopper", "grace@example.invalid"], ["grace-key"]),
    ("ada", ["Ada Lovelace", "ada@example.invalid", "seat-ada"], ["ada-key"]),
    ("alan", ["Alan Turing", "alan@example.invalid"], ["alan-key", "alan-old-key"]),
    ("tester", ["Repository Audit Tests", "audit-tests@example.invalid"], ["author-key"]),
)
GRACE = Review("grace", "grace-key")


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _tree(
    directory: Path, message: str = "feat: evidence", *, signer: str | None = "author-key"
) -> CommittedTree:
    """Commit the evidence and a link to it at the timeline's base, signed by default.

    The default signer is the author's own key, which the roster gives to the
    person the commit's names resolve to, so the commit is attributed.
    """
    repository = GitRepository.create(directory / "demo")
    repository.write_bytes(REPORT_PATH, REPORT)
    repository.symlink("evidence/link.json", "report.json")
    signing = None if signer is None else ssh_key_file(directory, signer)
    commit_at(repository, TIMES.base, message, signing_key=signing)
    return read_committed_tree(_runner(), "demo", directory / "demo", RepoKind.FLAGSHIP)


def _context(
    tree: CommittedTree,
    *,
    policy: OfflineTrustPolicy | None = None,
    with_roster: bool = True,
    with_policy: bool = True,
    with_locks: bool = True,
    lock_data: bytes | None = None,
    pinned: bool = True,
    audited: float = 40.0,
) -> ContractContext:
    """Return a contract context over the tree's commit, with the chosen authority."""
    return ContractContext(
        repository="demo",
        commit_sha=tree.revision,
        commit=tree.commit_record(),
        audited_at=TIMES.instant(audited),
        tree=tree,
        authority=AssessmentAuthority(
            roster=parse_reviewer_roster(PEOPLE) if with_roster else None,
            policy=(policy or trust_policy(TIMES, *KEYS)) if with_policy else None,
            locks=parse_adapter_locks(lock_data or locks()) if with_locks else None,
            pinned=pinned,
        ),
    )


def _evaluate(
    tree: CommittedTree,
    *,
    reviews: list[Review] | None = None,
    definition: ControlDefinition = DEFINITION,
    promoted: bool = True,
    commit: str | None = None,
    context: ContractContext | None = None,
    **options: Any,
) -> tuple[Finding, dict[str, object]]:
    """Return the contract finding and record of one assessment of the tree's commit."""
    subject = subject_for("demo", commit or tree.revision, definition)
    document = assessment(
        subject, TIMES, reviews=reviews if reviews is not None else [GRACE], **options
    )
    return evaluate_contract(
        definition,
        parse_control_assessment(document),
        context or _context(tree),
        promoted=promoted,
    )


@pytest.fixture
def tree(tmp_path: Path) -> CommittedTree:
    """Return the committed tree of a commit the test identity made and signed."""
    return _tree(tmp_path)


def test_a_complete_pinned_pass_meets_the_contract_and_records_how(tree: CommittedTree) -> None:
    """Meet the contract and keep the digests, instant, people and route that re-evaluate it."""
    finding, record = _evaluate(tree)
    assert (finding.code, finding.contradiction) == ("evidence-contract-met", False)
    assert record["route"] == "evidence-contract-met"
    assert record["counted_reviewers"] == [
        {"person_id": "grace", "reviewer_id": "grace", "key_id": "grace-key"}
    ]
    assert record["excluded_people"] == ["tester"]
    assert record["assessed_at"] == TIMES.at(30)
    assert record["assessed_at_meaning"] == EFFECTIVE_FROM
    assert record["decision"] == "pass"
    assert isinstance(record["review_body_digest"], str)
    assert (PINNED_REVIEWER_ROSTER_SHA256, PINNED_REVIEW_TRUST_POLICY_DIGEST) == (None, None)
    assert PINNED_ADAPTER_LOCKS_SHA256 is None


def test_an_unpinned_authority_stays_diagnostic(tree: CommittedTree) -> None:
    """Evaluate every step, then stop at the pins: self-selected inputs move nothing."""
    finding, record = _evaluate(tree, context=_context(tree, pinned=False))
    assert finding.code == "assessment-authority-not-pinned"
    assert record["counted_reviewers"] != []


def test_a_self_selected_lock_and_reference_still_only_diagnose(tree: CommittedTree) -> None:
    """Bind a substituted lock and its own reference, which the unpinned authority cannot clear."""
    context = _context(tree, lock_data=locks(OTHER_LOCK), pinned=False)
    finding, _record = _evaluate(tree, context=context, items=[evidence(TIMES, lock=OTHER_LOCK)])
    assert finding.code == "assessment-authority-not-pinned"


@pytest.mark.parametrize(("promoted", "contradiction"), [(True, True), (False, False)])
def test_a_verified_fail_contradicts_only_a_promoted_claim(
    tree: CommittedTree, promoted: bool, contradiction: bool
) -> None:
    """Hold a fail to the whole contract; it contradicts only a promoted claim."""
    finding, record = _evaluate(tree, decision="fail", promoted=promoted)
    assert (finding.code, finding.contradiction) == ("assessment-failed", contradiction)
    assert record["decision"] == "fail"


def test_a_fail_on_stale_evidence_is_no_contradiction(tree: CommittedTree) -> None:
    """Refuse to let a cheap fail on stale evidence turn a control red."""
    stale = evidence(TIMES, observed=-2 * DAY)
    finding, _record = _evaluate(tree, decision="fail", items=[stale])
    assert (finding.code, finding.contradiction) == ("evidence-contract-unmet", False)


def test_an_assessment_of_another_subject_is_not_counted(tree: CommittedTree) -> None:
    """Refuse an approval moved from another commit, with no body digest recorded."""
    finding, record = _evaluate(tree, commit="f" * 40)
    assert finding.code == "assessment-subject-mismatch"
    assert record["review_body_digest"] is None


def test_a_decision_other_than_pass_or_fail_says_so(tree: CommittedTree) -> None:
    """Report a needs-evidence decision without holding it to the contract."""
    finding, _record = _evaluate(tree, decision="needs-evidence", reviews=[])
    assert (finding.code, finding.detail) == (
        "assessment-not-pass",
        "the decision is needs-evidence",
    )


def test_an_assessment_effective_before_the_commit_is_not_counted(tree: CommittedTree) -> None:
    """Refuse an assessment that takes effect before the commit it is about existed."""
    finding, _record = _evaluate(tree, assessed=-10.0)
    assert finding.code == "assessment-before-commit"


@pytest.mark.parametrize(
    ("present", "detail"),
    [
        ((False, True, True), "no reviewer roster was supplied"),
        ((True, False, True), "no review trust policy was supplied"),
        ((True, True, False), "no adapter locks was supplied"),
        (
            (False, False, False),
            "no reviewer roster, no review trust policy, no adapter locks was supplied",
        ),
    ],
)
def test_each_missing_authority_is_named(
    tree: CommittedTree, present: tuple[bool, bool, bool], detail: str
) -> None:
    """Name every absent roster, trust policy and lock document, each alone and together."""
    with_roster, with_policy, with_locks = present
    context = _context(
        tree, with_roster=with_roster, with_policy=with_policy, with_locks=with_locks
    )
    finding, _record = _evaluate(tree, context=context)
    assert (finding.code, finding.detail) == ("assessment-authority-missing", detail)


def test_evidence_that_binds_no_locked_adapter_is_unbound(tree: CommittedTree) -> None:
    """Refuse a reference to another lock than the supplied one."""
    finding, _record = _evaluate(tree, items=[evidence(TIMES, lock=OTHER_LOCK)])
    assert finding.code == "evidence-adapter-unbound"


@pytest.mark.parametrize(
    "items",
    [
        [],
        [evidence(TIMES, observed=-2 * DAY)],
        [evidence(TIMES, observed=35.0)],
        [evidence(TIMES, evidence_type="log")],
    ],
    ids=["empty", "stale", "future", "missing-type"],
)
def test_evidence_that_is_not_fresh_and_complete_breaks_the_contract(
    tree: CommittedTree, items: list[object]
) -> None:
    """Refuse empty, stale and future evidence and an uncovered evidence type."""
    finding, _record = _evaluate(tree, items=items)
    assert finding.code == "evidence-contract-unmet"


@pytest.mark.parametrize(
    "review",
    [
        Review("nobody", "grace-key"),
        Review("grace", "ada-key", signed_by="ada-key"),
        Review("grace", "grace-key", reviewed=5.0),
        Review("grace", "grace-key", signed_by="ada-key"),
        Review("grace", "grace-key", decision="fail"),
        Review("seat-ada", "ada-key"),
    ],
    ids=[
        "unknown-reviewer",
        "another-persons-key",
        "review-before-its-evidence",
        "forged-signature",
        "other-decision",
        "author-by-seat",
    ],
)
def test_a_review_that_cannot_count_leaves_too_few_reviewers(
    tmp_path: Path, review: Review
) -> None:
    """Count no review by an unknown or excluded person, a wrong key, signature or decision."""
    signed = _tree(tmp_path, "feat: evidence\n\nSeat: seat-ada\n")
    finding, record = _evaluate(signed, reviews=[review])
    assert finding.code == "reviewers-insufficient"
    assert record["counted_reviewers"] == []


@pytest.mark.parametrize(
    "message",
    [
        "feat: evidence\n\nCo-authored-by: Grace Hopper <grace@example.invalid>\n",
        "feat: evidence\n\nSigned-off-by: Someone <grace@example.invalid>\n",
        "feat: evidence\n\nAuthored by Grace Hopper (team@example.invalid)\n",
    ],
    ids=["co-authored-by", "signed-off-by", "authored-by"],
)
def test_every_authorship_source_excludes_its_person(tmp_path: Path, message: str) -> None:
    """Exclude a reviewer named by any authorship line of the commit, alias included."""
    finding, record = _evaluate(_tree(tmp_path, message))
    assert finding.code == "reviewers-insufficient"
    excluded = record["excluded_people"]
    assert isinstance(excluded, list) and "grace" in excluded


def test_the_assessor_is_excluded_under_any_alias(tree: CommittedTree) -> None:
    """Refuse a review by the assessor's own person under another identity."""
    finding, _record = _evaluate(tree, assessor="Grace Hopper")
    assert finding.code == "reviewers-insufficient"


def test_the_signer_of_the_commit_is_excluded_by_key(tmp_path: Path) -> None:
    """Exclude the person whose review key signed the commit."""
    finding, record = _evaluate(_tree(tmp_path, signer="grace-key"))
    assert finding.code == "reviewers-insufficient"
    assert record["excluded_people"] == ["grace", "tester"]


def test_a_signer_no_one_can_name_leaves_no_reviewer_independent(tmp_path: Path) -> None:
    """Refuse every review of a commit signed by a key the roster cannot attribute."""
    finding, _record = _evaluate(_tree(tmp_path, signer="stranger-git-key"))
    assert finding.code == "reviewers-insufficient"
    assert "signer" in finding.detail


def test_a_key_inactive_when_the_review_was_signed_does_not_count(tree: CommittedTree) -> None:
    """Refuse a review signed after its key was revoked."""
    context = _context(tree, policy=trust_policy(TIMES, *KEYS, revoked={"grace-key": 15.0}))
    finding, _record = _evaluate(tree, context=context)
    assert finding.code == "reviewers-insufficient"


def test_one_person_counts_once_under_two_aliases(tree: CommittedTree) -> None:
    """Count one person once, whatever aliases and keys their reviews use."""
    two = control(reviewers=2)
    aliases = [Review("Alan Turing", "alan-key"), Review("alan@example.invalid", "alan-old-key")]
    finding, record = _evaluate(tree, definition=two, reviews=aliases)
    assert finding.code == "reviewers-insufficient"
    met, record = _evaluate(tree, definition=two, reviews=[*aliases, GRACE])
    assert met.code == "evidence-contract-met"
    counted = record["counted_reviewers"]
    assert isinstance(counted, list)
    assert [item["person_id"] for item in counted] == ["alan", "grace"]


@pytest.mark.parametrize("late_first", [True, False])
def test_time_filters_run_before_one_review_is_chosen_per_person(
    tree: CommittedTree, late_first: bool
) -> None:
    """Choose a person's valid review although their other alias reviewed too early."""
    early = Review("Alan Turing", "alan-key", reviewed=5.0)
    valid = Review("alan@example.invalid", "alan-old-key")
    reviews = [early, valid] if late_first else [valid, early]
    finding, record = _evaluate(tree, reviews=reviews)
    assert finding.code == "evidence-contract-met"
    assert record["counted_reviewers"] == [
        {"person_id": "alan", "reviewer_id": "alan@example.invalid", "key_id": "alan-old-key"}
    ]


@pytest.mark.parametrize(
    ("options", "context_options"),
    [
        ({"items": [evidence(TIMES, expires=40.0)]}, {}),
        ({"reviews": [Review("grace", "grace-key", expires=40.0)]}, {}),
        ({}, {"policy": trust_policy(TIMES, *KEYS, revoked={"grace-key": 35.0})}),
        ({}, {"audited": 2 * DAY}),
    ],
    ids=["evidence-expires-at-audit", "review-expires-at-audit", "key-revoked-since", "stale-now"],
)
def test_an_assessment_valid_then_but_not_now_is_not_current(
    tree: CommittedTree, options: dict[str, Any], context_options: dict[str, Any]
) -> None:
    """Recheck evidence, reviews and keys at the audit's own instant."""
    finding, record = _evaluate(tree, context=_context(tree, **context_options), **options)
    assert finding.code == "assessment-not-current"
    assert record["reviewers_at_assessed_at"] != []


@pytest.mark.parametrize(
    ("reference", "data"),
    [
        ("evidence/absent.json", REPORT),
        ("evidence/link.json", REPORT),
        (REPORT_PATH, b"another report\n"),
        ("https://ci.example.invalid/run/1", REPORT),
    ],
    ids=["missing-blob", "symbolic-link", "other-digest", "not-a-repository-path"],
)
def test_evidence_that_is_not_the_commits_file_is_unbound(
    tree: CommittedTree, reference: str, data: bytes
) -> None:
    """Require each evidence item to be a regular file of the commit with its digest and size."""
    finding, _record = _evaluate(tree, items=[evidence(TIMES, reference=reference, data=data)])
    assert finding.code == "evidence-artifacts-unbound"
    assert "evidence report-1" in finding.detail


def test_an_unsigned_commit_leaves_no_reviewer_independent(tmp_path: Path) -> None:
    """Count nobody for a commit whose makers only name themselves."""
    finding, record = _evaluate(_tree(tmp_path, signer=None))
    assert finding.code == "reviewers-insufficient"
    assert "the commit is unsigned" in finding.detail
    assert record["counted_reviewers"] == []


TIME_SPLIT = [
    Review("grace", "grace-key", reviewed=20.0, expires=40.0),
    Review("ada", "ada-key", reviewed=35.0),
]


@pytest.mark.parametrize("decision", ["pass", "fail"])
@pytest.mark.parametrize("reverse", [False, True])
def test_reviews_each_valid_at_one_instant_never_add_up(
    tree: CommittedTree, decision: str, reverse: bool
) -> None:
    """Count no review valid only at the effective-from instant or only at the audit.

    One review expires at the audit and the other was signed after the
    assessment took effect; each alone falls short, and together, in either
    order, they still do.
    """
    reviews = TIME_SPLIT[::-1] if reverse else TIME_SPLIT
    finding, record = _evaluate(tree, reviews=reviews, decision=decision)
    assert (finding.code, finding.contradiction) == ("assessment-not-current", False)
    assert record["reviewers_at_assessed_at"] == [
        {"person_id": "grace", "reviewer_id": "grace", "key_id": "grace-key"}
    ]
    assert record["counted_reviewers"] == []


def test_one_persons_aliases_split_across_the_instants_never_add_up(tree: CommittedTree) -> None:
    """Count no person whose alias reviews are each valid at only one instant."""
    reviews = [
        Review("Alan Turing", "alan-key", reviewed=20.0, expires=40.0),
        Review("alan@example.invalid", "alan-old-key", reviewed=35.0),
    ]
    finding, record = _evaluate(tree, reviews=reviews)
    assert finding.code == "assessment-not-current"
    assert record["counted_reviewers"] == []


def test_a_key_revoked_before_the_audit_is_not_replaced_by_a_late_review(
    tree: CommittedTree,
) -> None:
    """Keep a review whose key was revoked since out, whatever later review joins it."""
    context = _context(tree, policy=trust_policy(TIMES, *KEYS, revoked={"grace-key": 35.0}))
    finding, record = _evaluate(
        tree, context=context, reviews=[GRACE, Review("ada", "ada-key", reviewed=35.0)]
    )
    assert finding.code == "assessment-not-current"
    assert record["counted_reviewers"] == []


@pytest.mark.parametrize("decision", ["pass", "fail"])
def test_a_review_valid_at_both_instants_is_the_one_that_counts(
    tree: CommittedTree, decision: str
) -> None:
    """Count the one review in the window that holds at both instants."""
    reviews = [*TIME_SPLIT, Review("Alan Turing", "alan-key", reviewed=25.0)]
    finding, record = _evaluate(tree, reviews=reviews, decision=decision)
    assert finding.code == ("evidence-contract-met" if decision == "pass" else "assessment-failed")
    assert record["counted_reviewers"] == [
        {"person_id": "alan", "reviewer_id": "Alan Turing", "key_id": "alan-key"}
    ]

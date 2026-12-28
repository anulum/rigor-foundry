# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for publication completeness
"""Decide publication completeness from RIGOR's own facts and the pinned owner decision."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Any

import pytest

from rigor_foundry.standards_publication import (
    PINNED_PUBLICATION_DECISION_SHA256,
    PRACTICE_ROWS,
    PUBLICATION_DECISION_SCHEMA,
    PublicationFacts,
    evaluate_publication,
    parse_publication_decision,
)

DETERMINATION = "Not a regulated product: research software sold without a medical purpose."
TARGETS = [f"T{number:02d}" for number in range(1, 8)]
ROWS = {
    **dict.fromkeys(sorted(PRACTICE_ROWS), "y"),
    "F05": "n/a",
    **dict.fromkeys(TARGETS, "target"),
}
FACTS = PublicationFacts(
    row_statuses=ROWS,
    applicable=frozenset({"sbom-core", "signed-releases"}),
    unknown=frozenset(),
    claims={"sbom-core": "implements", "signed-releases": "certified"},
    contradicted=frozenset(),
    deployable=True,
)


def decision_document(**changes: Any) -> dict[str, Any]:
    """Return a complete publication decision for the facts above."""
    return {
        "schema_version": PUBLICATION_DECISION_SCHEMA,
        "repository": "demo",
        "commit_sha": "a" * 40,
        "tier0_profile_sha256": "b" * 64,
        "repository_profile_digest": "2" * 64,
        "applicable_standards": ["sbom-core", "signed-releases"],
        "checker_rows": sorted(PRACTICE_ROWS),
        "applicability_signed_off": False,
        "signed_off_standards": [],
        "na_rows_signed_off": ["F05"],
        "regulatory_determination": {
            "text": DETERMINATION,
            "sha256": hashlib.sha256(DETERMINATION.encode()).hexdigest(),
        },
        "owner_decisions": [],
        "triage": [],
        "decided_at": "2026-07-01T09:00:00Z",
        "supersedes": None,
        **changes,
    }


def _decision(**changes: Any) -> Any:
    """Return a parsed decision with changes."""
    return parse_publication_decision(json.dumps(decision_document(**changes)).encode())


def _codes(block: dict[str, Any]) -> list[str]:
    """Return the reason codes of a publication block."""
    return [reason["code"] for reason in block["reasons"]]


def test_a_complete_pinned_decision_makes_publication_complete() -> None:
    """Publish when every requirement holds and the decision is pinned."""
    decision = _decision(supersedes="c" * 64)
    block = evaluate_publication(FACTS, decision, pinned=True)
    assert block == {
        "complete": True,
        "decision_sha256": decision.sha256,
        "decision_pinned": True,
        "decided_at": "2026-07-01T09:00:00Z",
        "supersedes": "c" * 64,
        "pending_signoff_count": 0,
        "pending_signoff": [],
        "reasons": [],
        "targets": {"open": TARGETS, "not_applicable_yet": []},
    }
    assert PINNED_PUBLICATION_DECISION_SHA256 is None


def test_an_unpinned_decision_only_diagnoses() -> None:
    """Never complete with a decision that is not the pinned current one."""
    block = evaluate_publication(FACTS, _decision(), pinned=False)
    assert (block["complete"], _codes(block)) == (False, ["decision-not-pinned"])


def test_without_a_decision_every_owner_matter_stays_open() -> None:
    """Without a decision, n/a rows, the determination and the decision itself are missing."""
    block = evaluate_publication(FACTS, None, pinned=False)
    assert _codes(block) == [
        "na-signoff-missing",
        "regulatory-determination-missing",
        "decision-missing",
    ]
    assert block["decision_sha256"] is None and block["decision_pinned"] is False


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"claims": {}}, "standards-empty"),
        ({"claims": {**FACTS.claims, "sbom-core": "aligned"}}, "applicability-pending"),
        ({"claims": {**FACTS.claims, "sbom-core": "planned"}}, "applicability-pending"),
        ({"unknown": frozenset({"site-access"})}, "applicability-unknown"),
        ({"contradicted": frozenset({"sbom-core"})}, "claim-contradicted"),
        ({"row_statuses": {**ROWS, "C01": "owner"}}, "owner-cell-unsettled"),
        ({"row_statuses": {**ROWS, "C02": "gap"}}, "row-incomplete"),
        ({"row_statuses": {**ROWS, "P08": "check"}}, "row-incomplete"),
        ({"row_statuses": {**ROWS, "R04": "pending"}}, "row-incomplete"),
        ({"row_statuses": {**ROWS, "C03": "target"}}, "row-incomplete"),
        ({"row_statuses": {**ROWS, "C04": "n/a"}}, "na-signoff-missing"),
        ({"row_statuses": {**ROWS, "F05": "y"}}, "na-signoff-stale"),
        (
            {"row_statuses": {key: ROWS[key] for key in sorted(ROWS)[1:]}},
            "checker-rows-incomplete",
        ),
        ({"row_statuses": {**ROWS, "X99": "y"}}, "checker-rows-incomplete"),
        ({"deployable": None}, "deployable-unknown"),
    ],
)
def test_each_fact_that_blocks_publication_is_named(changes: dict[str, Any], code: str) -> None:
    """Name every incomplete fact the audit established, whatever the decision says."""
    block = evaluate_publication(replace(FACTS, **changes), _decision(), pinned=True)
    assert code in _codes(block)
    assert block["complete"] is False


@pytest.mark.parametrize(
    "sign_off",
    [
        {"applicability_signed_off": True},
        {"signed_off_standards": ["market-law", "site-access"]},
    ],
)
def test_an_aligned_or_a_planned_standard_waits_only_for_the_owners_word(
    sign_off: dict[str, Any],
) -> None:
    """Without it the standard is pending; with it both are honest answers of the document."""
    applicable = frozenset({*FACTS.applicable, "market-law", "site-access"})
    claims = {**FACTS.claims, "market-law": "aligned", "site-access": "planned"}
    facts = replace(FACTS, applicable=applicable, claims=claims)
    unsigned = _decision(applicable_standards=sorted(applicable))
    block = evaluate_publication(facts, unsigned, pinned=True)
    assert block["pending_signoff"] == ["market-law", "site-access"]
    assert block["pending_signoff_count"] == 2
    assert _codes(block) == ["applicability-pending"]
    signed = _decision(applicable_standards=sorted(applicable), **sign_off)
    block = evaluate_publication(facts, signed, pinned=True)
    assert (block["complete"], block["pending_signoff_count"], _codes(block)) == (True, 0, [])


def test_an_applicable_standard_without_a_status_blocks() -> None:
    """The document lists every applicable standard, so a missing one stays a reason."""
    applicable = frozenset({*FACTS.applicable, "market-law"})
    facts = replace(FACTS, applicable=applicable)
    decision = _decision(applicable_standards=sorted(applicable), applicability_signed_off=True)
    assert _codes(evaluate_publication(facts, decision, pinned=True)) == ["standard-unclaimed"]


def test_a_status_of_a_standard_that_does_not_apply_blocks_nothing() -> None:
    """A repository may name a standard that it follows of its own accord."""
    facts = replace(FACTS, claims={**FACTS.claims, "market-law": "aligned"})
    assert evaluate_publication(facts, _decision(), pinned=True)["complete"] is True


@pytest.mark.parametrize(
    ("released", "deployable", "waiting"),
    [
        (True, True, []),
        (True, None, []),
        (False, True, ["T04"]),
        (True, False, ["T07"]),
        (False, False, ["T04", "T07"]),
    ],
)
def test_the_targets_are_named_and_block_nothing(
    released: bool, deployable: bool | None, waiting: list[str]
) -> None:
    """T04 waits for a release and T07 for the word that the software can be sold."""
    pending = {} if released else {row: "pending" for row in ROWS if row.startswith("R")}
    facts = replace(FACTS, row_statuses=ROWS | pending, deployable=deployable)
    block = evaluate_publication(facts, _decision(), pinned=True)
    assert block["targets"] == {
        "open": [row for row in TARGETS if row not in waiting],
        "not_applicable_yet": waiting,
    }
    assert not any(row in str(block["reasons"]) for row in TARGETS)


def test_a_target_that_the_result_lacks_is_not_listed() -> None:
    """The rows are incomplete then, and that is the reason that stands in the block."""
    rows = {row: status for row, status in ROWS.items() if row != "T02"}
    block = evaluate_publication(replace(FACTS, row_statuses=rows), None, pinned=False)
    remaining = [row for row in TARGETS if row != "T02"]
    assert block["targets"] == {"open": remaining, "not_applicable_yet": []}
    assert "checker-rows-incomplete" in _codes(block)


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"applicable_standards": ["sbom-core"]}, "decision-applicable-set-mismatch"),
        ({"checker_rows": sorted(PRACTICE_ROWS)[1:]}, "decision-checker-rows-mismatch"),
        ({"regulatory_determination": None}, "regulatory-determination-missing"),
        ({"na_rows_signed_off": []}, "na-signoff-missing"),
    ],
)
def test_a_decision_that_does_not_match_the_facts_blocks(
    changes: dict[str, Any], code: str
) -> None:
    """Refuse a decision for another applicable or row set, or one missing a decision."""
    block = evaluate_publication(FACTS, _decision(**changes), pinned=True)
    assert code in _codes(block)


def test_owner_and_triage_inventories_must_cover_every_blocker() -> None:
    """Know settlement only for covered blockers; covered open blockers still block."""
    facts = replace(
        FACTS,
        row_statuses={**ROWS, "C01": "owner", "C02": "gap"},
        contradicted=frozenset({"sbom-core"}),
    )
    empty = evaluate_publication(facts, _decision(), pinned=True)
    assert {"owner-inventory-incomplete", "triage-inventory-incomplete"} <= set(_codes(empty))
    covered = _decision(
        owner_decisions=[{"id": "owner-1", "subjects": ["C01"], "state": "open"}],
        triage=[{"id": "triage-1", "subjects": ["C02", "sbom-core"], "state": "open"}],
    )
    open_block = evaluate_publication(facts, covered, pinned=True)
    assert "owner-inventory-incomplete" not in _codes(open_block)
    assert "triage-inventory-incomplete" not in _codes(open_block)
    assert {"owner-cell-unsettled", "row-incomplete", "claim-contradicted"} <= set(
        _codes(open_block)
    )
    settled = _decision(
        owner_decisions=[{"id": "owner-1", "subjects": ["C01"], "state": "settled"}],
        triage=[{"id": "triage-1", "subjects": ["C02", "sbom-core"], "state": "resolved"}],
    )
    assert "owner-decision-contradicted" in _codes(
        evaluate_publication(facts, settled, pinned=True)
    )
    none_needed = evaluate_publication(FACTS, _decision(), pinned=True)
    assert none_needed["complete"] is True


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "must have exactly"),
        (decision_document(schema_version="other"), "schema_version is not"),
        (decision_document(repository=" "), "repository must be"),
        (decision_document(commit_sha="ABC"), "full lowercase commit id"),
        (decision_document(tier0_profile_sha256="b"), "lowercase SHA-256"),
        (decision_document(applicability_signed_off="yes"), "must be a boolean"),
        (decision_document(applicable_standards="all"), "must be a list"),
        (decision_document(signed_off_standards=[""]), "non-empty strings"),
        (decision_document(na_rows_signed_off=["F05", "F05"]), "must not repeat"),
        (decision_document(regulatory_determination={"text": "x"}), "exactly text and sha256"),
        (
            decision_document(regulatory_determination={"text": " ", "sha256": "0" * 64}),
            "text must be a non-empty string",
        ),
        (
            decision_document(regulatory_determination={"text": "x", "sha256": "0" * 64}),
            "not the digest of its text",
        ),
        (decision_document(owner_decisions={}), "must be a list"),
        (decision_document(owner_decisions=[{"id": "a"}]), "exactly id, subjects and state"),
        (
            decision_document(owner_decisions=[{"id": "", "subjects": [], "state": "open"}]),
            "id must be a non-empty string",
        ),
        (decision_document(repository_profile_digest="scope"), "lowercase SHA-256"),
        (
            decision_document(owner_decisions=[{"id": "o", "subjects": [], "state": []}]),
            "must be settled or open",
        ),
        (
            decision_document(triage=[{"id": "t", "subjects": [], "state": "settled"}]),
            "must be resolved or open",
        ),
        (
            decision_document(
                triage=[
                    {"id": "t", "subjects": [], "state": "open"},
                    {"id": "t", "subjects": [], "state": "resolved"},
                ]
            ),
            "must not repeat an id",
        ),
        (decision_document(decided_at="today"), "decided_at"),
        (decision_document(supersedes="previous"), "lowercase SHA-256"),
    ],
)
def test_a_malformed_decision_is_refused(document: object, message: str) -> None:
    """Refuse every shape the schema does not admit, and a determination that is not its digest."""
    with pytest.raises(ValueError, match=message):
        parse_publication_decision(json.dumps(document).encode())


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        (
            {"owner_decisions": [{"id": "owner-1", "subjects": ["F01"], "state": "open"}]},
            "owner-decision-open",
        ),
        (
            {"triage": [{"id": "triage-1", "subjects": ["sbom-core"], "state": "open"}]},
            "triage-open",
        ),
        (
            {"owner_decisions": [{"id": "owner-1", "subjects": [], "state": "open"}]},
            "owner-decision-open",
        ),
        (
            {
                "triage": [
                    {"id": "triage-1", "subjects": ["F01"], "state": "resolved"},
                    {"id": "triage-2", "subjects": [], "state": "open"},
                ]
            },
            "triage-open",
        ),
    ],
)
def test_every_open_inventory_item_blocks_on_its_own(changes: dict[str, Any], code: str) -> None:
    """Keep publication incomplete for one open item, even when every fact is green."""
    block = evaluate_publication(FACTS, _decision(**changes), pinned=True)
    assert (block["complete"], _codes(block)) == (False, [code])


def test_settled_items_alone_leave_a_green_decision_complete() -> None:
    """Complete publication with settled and resolved items only."""
    decision = _decision(
        owner_decisions=[{"id": "owner-1", "subjects": ["F01"], "state": "settled"}],
        triage=[{"id": "triage-1", "subjects": [], "state": "resolved"}],
    )
    assert evaluate_publication(FACTS, decision, pinned=True)["complete"] is True

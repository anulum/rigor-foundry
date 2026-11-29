# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — related anchors in report comparisons
"""Witness related-evidence changes in report-diff 1.1 and historical replay."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.audit_primitives import LEGACY_REPORT_SCHEMA_VERSION, canonical_digest
from rigor_foundry.cli import main
from rigor_foundry.models import AuditReport
from rigor_foundry.report_diff import ReportDiff, compare_reports
from rigor_foundry.scanner import scan_repository

_MODULE = (
    "module example.org/report-diff\n\n"
    "require (\n"
    "    github.com/pkg/errors v0.9.1\n"
    "    github.com/stretchr/objx v0.1.0\n"
    ")\n"
)
_GO_SUM = (
    "gopkg.in/check.v1 v0.0.0-20161208181325-20d25e280405/go.mod "
    "h1:Co6ibVJAznAaIkqp8huTwlJQCZ016jof/cbN4VW5Yz0=\n"
)


@pytest.fixture
def scan_pair(tmp_path: Path) -> tuple[AuditReport, AuditReport]:
    """Scan two exact commits with unchanged go.sum and changed go.mod bytes."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("go.sum", _GO_SUM)
    repository.write_text("go.mod", _MODULE)
    repository.commit()
    before = scan_repository(repository.root)
    repository.write_text("go.mod", _MODULE.replace("require (", "require ( // direct"))
    repository.commit()
    return before, scan_repository(repository.root)


def test_related_changes_from_real_scans(
    scan_pair: tuple[AuditReport, AuditReport], tmp_path: Path
) -> None:
    """The CLI reports new Go manifest anchors without changing candidate identity."""
    before, after = scan_pair
    assert len(before.related_anchors) == len(after.related_anchors) == 2
    before_path = tmp_path / "before.json"
    after_path = tmp_path / "after.json"
    output_path = tmp_path / "diff.json"
    before_path.write_text(before.to_json(), encoding="utf-8")
    after_path.write_text(after.to_json(), encoding="utf-8")
    assert (
        main(
            [
                "report-diff",
                "--before",
                str(before_path),
                "--after",
                str(after_path),
                "--output",
                str(output_path),
            ]
        )
        == 0
    )
    data = json.loads(output_path.read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.1"
    assert data["related_compared"] is True
    related_ids = {item.candidate_id for item in before.related_anchors}
    assert related_ids <= set(data["retained_candidate_ids"])
    assert all(
        item["before_candidate_id"] not in related_ids
        and item["after_candidate_id"] not in related_ids
        for item in data["anchor_changes"]
    )
    assert data["appeared_candidate_ids"] == []
    assert data["resolved_candidate_ids"] == []
    assert data["related_changes"] == [
        {"candidate_id": old.candidate_id, "before": [old.to_dict()], "after": [new.to_dict()]}
        for old, new in zip(before.related_anchors, after.related_anchors, strict=True)
    ]
    assert all(
        old != new for old, new in zip(before.related_anchors, after.related_anchors, strict=True)
    )
    assert ReportDiff.from_path(output_path, before_report=before, after_report=after) == (
        compare_reports(before, after)
    )


def test_moving_the_requirements_keeps_the_existing_candidate_partition(
    scan_pair: tuple[AuditReport, AuditReport],
) -> None:
    """A changed evidence line number still resolves and introduces candidate IDs."""
    _, before = scan_pair
    repository = GitRepository(Path(before.repository_root), before.git_provenance.resolved_path)
    repository.write_text("go.mod", "\n" + _MODULE)
    repository.commit()
    after = scan_repository(repository.root)
    diff = compare_reports(before, after)
    assert diff.related_compared
    assert diff.related_changes == ()
    assert set(diff.resolved_candidate_ids) == {
        anchor.candidate_id for anchor in before.related_anchors
    }
    assert set(diff.appeared_candidate_ids) == {
        anchor.candidate_id for anchor in after.related_anchors
    }


def test_related_evidence_can_appear_or_disappear_for_retained_candidates(
    scan_pair: tuple[AuditReport, AuditReport],
) -> None:
    """An exact pair with unchanged candidates can differ by the entire related list."""
    before, _ = scan_pair
    stripped = replace(before, related_anchors=())
    stripped = replace(stripped, report_digest=canonical_digest(stripped.body()))
    removed = compare_reports(before, stripped)
    added = compare_reports(stripped, before)
    assert removed.related_compared is added.related_compared is True
    assert removed.retained_candidate_ids == added.retained_candidate_ids
    assert [change.before for change in removed.related_changes] == [
        (item,) for item in before.related_anchors
    ]
    assert [change.after for change in added.related_changes] == [
        (item,) for item in before.related_anchors
    ]
    assert all(not item.after for item in removed.related_changes)
    assert all(not item.before for item in added.related_changes)


def test_historical_parents_distinguish_absent_comparison_from_no_changes(
    scan_pair: tuple[AuditReport, AuditReport],
) -> None:
    """Either legacy parent disables related comparison, including a legacy pair."""
    current, after = scan_pair
    historical = replace(current, schema_version=LEGACY_REPORT_SCHEMA_VERSION, related_anchors=())
    historical = replace(historical, report_digest=canonical_digest(historical.body()))
    for before, later in [(historical, after), (after, historical), (historical, historical)]:
        diff = compare_reports(before, later)
        assert diff.related_compared is False
        assert diff.related_changes == ()
        assert (
            ReportDiff.from_dict(diff.to_dict(), before_report=before, after_report=later) == diff
        )

    for report in (current, replace(current, related_anchors=())):
        report = replace(report, report_digest=canonical_digest(report.body()))
        same = compare_reports(report, report)
        assert same.related_compared is True
        assert same.related_changes == ()


def test_legacy_diffs_keep_their_original_fields_and_digest(
    scan_pair: tuple[AuditReport, AuditReport],
) -> None:
    """Replay the v1.0 body with the field set and digest used by its writer."""
    before, after = scan_pair
    historical = compare_reports(before, after).to_dict()
    historical["schema_version"] = "1.0"
    for field in ("diff_digest", "related_compared", "related_changes"):
        del historical[field]
    historical["diff_digest"] = canonical_digest(historical)
    restored = ReportDiff.from_dict(historical, before_report=before, after_report=after)
    assert restored.to_dict() == historical
    assert restored.schema_version == "1.0"
    for field, value in (("related_compared", False), ("related_changes", [])):
        with pytest.raises(ValueError, match="fields"):
            ReportDiff.from_dict(
                {**historical, field: value}, before_report=before, after_report=after
            )


@pytest.mark.parametrize("missing_digest_field", ["related_compared", "related_changes"])
def test_both_related_fields_contribute_to_the_diff_digest(
    scan_pair: tuple[AuditReport, AuditReport], missing_digest_field: str
) -> None:
    """A writer that omits either field from its digest produces an invalid record."""
    before, after = scan_pair
    record = compare_reports(before, after).to_dict()
    record["diff_digest"] = canonical_digest(
        {
            key: value
            for key, value in record.items()
            if key not in ("diff_digest", missing_digest_field)
        }
    )
    with pytest.raises(ValueError, match="does not replay"):
        ReportDiff.from_dict(record, before_report=before, after_report=after)


@pytest.mark.parametrize("change", ["flag-off", "flag-integer", "reverse", "replace"])
def test_related_changes_must_replay_from_both_parents(
    scan_pair: tuple[AuditReport, AuditReport], change: str
) -> None:
    """Replay rejects altered values and order even if the digest is recalculated."""
    before, after = scan_pair
    record = json.loads(compare_reports(before, after).to_json())
    if change == "flag-off":
        record["related_compared"] = False
    elif change == "flag-integer":
        # Keep the original digest to test type-strict equality even when 1 == True.
        record["related_compared"] = 1
    elif change == "reverse":
        record["related_changes"].reverse()
    else:
        record["related_changes"][0]["after"] = []
    if change != "flag-integer":
        del record["diff_digest"]
        record["diff_digest"] = canonical_digest(record)
    with pytest.raises(ValueError, match="does not replay"):
        ReportDiff.from_dict(record, before_report=before, after_report=after)

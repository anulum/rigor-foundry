# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — audit report 1.4 related anchors and the retained 1.3 reader
"""Witness audit report 1.4's ``related_anchors`` and the readers that keep 1.3 readable.

The frozen 1.3 reports in ``tests/fixtures/audit-report-1.3`` were written by the scanner before
1.4. The work task in ``tests/fixtures/work-record-1.0`` was written by that scanner too.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest
from repository_audit_git_repository import sample_git_provenance

from rigor_foundry.audit_primitives import (
    LEGACY_REPORT_SCHEMA_VERSION,
    SCHEMA_VERSION,
    canonical_digest,
)
from rigor_foundry.candidate_anchor import (
    Candidate,
    RelatedAnchor,
    RelatedRole,
    RepositoryTreeAnchor,
    TrackedBlobAnchor,
    canonical_related,
    related_object_format_errors,
)
from rigor_foundry.lockfile_integrity import FINDING_RULE_IDS
from rigor_foundry.models import AUDIT_DOMAINS, AuditDomainSpec, AuditPolicy, AuditReport
from rigor_foundry.report_diff import read_report_for_diff
from rigor_foundry.work_models import WorkTask

FIXTURES = Path(__file__).resolve().parent / "fixtures"
LEGACY = FIXTURES / "audit-report-1.3"
RULE = FINDING_RULE_IDS["missing-digest"]


def _blob(path: str = "go.mod", line: int = 6, oid: str = "a" * 40) -> TrackedBlobAnchor:
    """Return a well-formed tracked-blob anchor."""
    return TrackedBlobAnchor(path, line, line, oid, "b" * 64)


def _candidate(evidence: str) -> Candidate:
    """Return one supply-chain candidate at go.sum line 1."""
    return Candidate.build(
        category="supply-chain",
        rule_id=RULE,
        anchor=_blob("go.sum", 1),
        symbol="lockfile-entry",
        evidence=evidence,
        confidence="high",
        rationale="an install fetches what no digest pins",
        verification="compare go.sum with go.mod",
    )


FIRST = _candidate("first; required_at=go.mod:6")
SECOND = _candidate("second; required_at=go.mod:7")


def _report(
    related: tuple[RelatedAnchor, ...] = (),
    candidates: tuple[Candidate, ...] = (FIRST, SECOND),
    object_format: str = "sha1",
) -> AuditReport:
    """Build one report over the two candidates."""
    width = 40 if object_format == "sha1" else 64
    policy = AuditPolicy(
        audit_domains=tuple(
            AuditDomainSpec(name, "not-applicable", "covered outside this record")
            for name in AUDIT_DOMAINS
        )
    )
    return AuditReport.build(
        repository_root="/workspace/repository",
        head="1" * width,
        head_tree="2" * width,
        git_object_format=object_format,
        branch="main",
        tracked_content_digest="3" * 64,
        dirty_paths=(),
        tracked_file_count=2,
        git_provenance=sample_git_provenance(),
        policy=policy,
        candidates=candidates,
        related_anchors=related,
    )


SIX = RelatedAnchor(FIRST.candidate_id, "requirement", _blob(line=6))
SEVEN = RelatedAnchor(SECOND.candidate_id, "requirement", _blob(line=7))


def test_related_anchors_are_canonical_and_bound_by_the_report_digest() -> None:
    """Two orders give one report; the digest binds the anchors; candidate IDs do not move."""
    forward, backward = _report((SIX, SEVEN)), _report((SEVEN, SIX))
    assert forward == backward
    assert forward.related_anchors == canonical_related((SEVEN, SIX))
    # Canonical order is by candidate identifier first, whatever the line order says.
    assert [item.candidate_id for item in forward.related_anchors] == sorted(
        (FIRST.candidate_id, SECOND.candidate_id)
    )
    bare = _report()
    assert bare.report_digest != forward.report_digest
    assert [item.candidate_id for item in bare.candidates] == [
        item.candidate_id for item in forward.candidates
    ]
    assert forward.related_to(FIRST.candidate_id) == (SIX,)
    assert forward.related_to("f" * 64) == ()
    assert bare.to_dict()["related_anchors"] == []


@pytest.mark.parametrize(
    ("related", "candidates", "object_format", "message"),
    [
        (
            (SIX, SIX),
            (FIRST, SECOND),
            "sha1",
            "related anchors repeat one candidate, role, path and start line",
        ),
        ((SIX,), (SECOND,), "sha1", "related_anchors[0]: names no candidate of the report"),
        (
            (SIX,),
            (FIRST,),
            "sha256",
            "related_anchors[0]: anchor object id length contradicts object format",
        ),
    ],
)
def test_build_refuses_a_repeat_an_unknown_candidate_or_another_object_format(
    related: tuple[RelatedAnchor, ...],
    candidates: tuple[Candidate, ...],
    object_format: str,
    message: str,
) -> None:
    """Every related anchor belongs once to one candidate of the report, in its object format.

    Parameters
    ----------
    related : tuple[RelatedAnchor, ...]
        The related anchors given to the build.
    candidates : tuple[Candidate, ...]
        The report's candidates.
    object_format : str
        The report's Git object format.
    message : str
        The refusal.
    """
    if object_format == "sha256":
        candidates = tuple(
            Candidate.build(
                category=item.category,
                rule_id=item.rule_id,
                anchor=_blob("go.sum", 1, "c" * 64),
                symbol=item.symbol,
                evidence=item.evidence,
                confidence=item.confidence,
                rationale=item.rationale,
                verification=item.verification,
            )
            for item in candidates
        )
        related = tuple(replace(item, candidate_id=candidates[0].candidate_id) for item in related)
    with pytest.raises(ValueError) as refused:
        _report(related, candidates, object_format)
    assert str(refused.value) == message


def test_the_strict_reader_round_trips_a_report_with_related_anchors() -> None:
    """A 1.4 report reads back equal, with its anchors in the bytes the digest binds."""
    report = _report((SEVEN, SIX))
    assert AuditReport.from_dict(json.loads(report.to_json())) == report
    assert '"related_anchors": [' in report.to_json()


def _document() -> dict[str, Any]:
    """Return the JSON document of a report with both related anchors."""
    document: dict[str, Any] = json.loads(_report((SIX, SEVEN)).to_json())
    return document


def _unsorted(document: dict[str, Any]) -> None:
    """Swap the two related anchors."""
    document["related_anchors"].reverse()


def _repeated(document: dict[str, Any]) -> None:
    """List the first related anchor twice."""
    document["related_anchors"].append(copy.deepcopy(document["related_anchors"][0]))


def _unknown_role(document: dict[str, Any]) -> None:
    """Give the first related anchor a role outside the registry."""
    document["related_anchors"][0]["role"] = "neighbour"


def _unknown_candidate(document: dict[str, Any]) -> None:
    """Point the last related anchor at no candidate of the report."""
    document["related_anchors"][-1]["candidate_id"] = "f" * 64


def _tree_anchor(document: dict[str, Any]) -> None:
    """Make the first related anchor a repository-tree anchor."""
    document["related_anchors"][0]["anchor"] = RepositoryTreeAnchor(
        "go.mod", 1, 1, "2" * 40, "3" * 64
    ).to_dict()


def _missing_field(document: dict[str, Any]) -> None:
    """Drop the related anchors from a 1.4 report."""
    del document["related_anchors"]


def _legacy_version(document: dict[str, Any]) -> None:
    """Declare a 1.4 document as 1.3."""
    document["schema_version"] = "1.3"


def _not_array(document: dict[str, Any]) -> None:
    """Record the related anchors as an object instead of an array."""
    document["related_anchors"] = {}


def _extra_field(document: dict[str, Any]) -> None:
    """Add a field to the first related anchor."""
    document["related_anchors"][0]["note"] = "x"


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (_unsorted, "related anchors are not in canonical order"),
        (_repeated, "related anchors repeat one candidate, role, path and start line"),
        (_unknown_role, "related anchor role is unsupported"),
        (_unknown_candidate, "related_anchors[1]: names no candidate of the report"),
        (_tree_anchor, "a related anchor must be a tracked-blob anchor"),
        (_missing_field, "report fields do not match the schema"),
        (_legacy_version, "unsupported report schema version"),
        (_extra_field, "related anchor fields do not match the schema"),
        (_not_array, "report.related_anchors must be an array"),
    ],
)
def test_the_strict_reader_refuses_each_malformed_related_list(edit: Any, message: str) -> None:
    """An unsorted, repeated, unregistered, foreign or misshapen anchor list is refused.

    Parameters
    ----------
    edit : Any
        The recorded edit of a valid document.
    message : str
        The refusal.
    """
    document = _document()
    edit(document)
    with pytest.raises(ValueError) as refused:
        AuditReport.from_dict(document)
    assert str(refused.value) == message


def test_a_related_anchor_rejects_a_bad_identifier_role_or_anchor_kind() -> None:
    """Direct construction keeps the same rules as the reader."""
    tree = RepositoryTreeAnchor("go.mod", 1, 1, "2" * 40, "3" * 64)
    with pytest.raises(ValueError, match=re.escape("related.candidate_id")):
        RelatedAnchor("not-an-id", "requirement", _blob())
    with pytest.raises(ValueError, match="role is unsupported"):
        RelatedAnchor(FIRST.candidate_id, cast(RelatedRole, "neighbour"), _blob())
    with pytest.raises(ValueError, match="tracked-blob"):
        RelatedAnchor(FIRST.candidate_id, "requirement", cast(TrackedBlobAnchor, tree))
    assert related_object_format_errors("sha512", (SIX,)) == (
        "report object format is unsupported",
    )


def test_body_refuses_an_unknown_version_and_a_legacy_report_with_related_anchors() -> None:
    """A report writes only 1.4, or 1.3 without related anchors."""
    report = _report((SIX,))
    with pytest.raises(ValueError, match="unsupported report schema version"):
        replace(report, schema_version="1.2").body()
    with pytest.raises(ValueError, match=re.escape("a 1.3 report carries no related anchors")):
        replace(report, schema_version=LEGACY_REPORT_SCHEMA_VERSION).body()


@pytest.mark.parametrize("name", ["report-empty.json", "report-states.json"])
def test_a_historical_1_3_report_still_reads_and_changes_nothing_but_its_version(
    name: str,
) -> None:
    """report-diff reads the earlier scanner's 1.3 reports; written as 1.4 only two fields move.

    Parameters
    ----------
    name : str
        A frozen 1.3 report.
    """
    path = LEGACY / name
    recorded = json.loads(path.read_text(encoding="utf-8"))
    report = read_report_for_diff(path)
    assert (report.schema_version, report.related_anchors) == ("1.3", ())
    assert report.to_dict() == recorded
    current = replace(report, schema_version=SCHEMA_VERSION).body()
    legacy = report.body()
    assert current == {**legacy, "schema_version": "1.4", "related_anchors": []}
    with pytest.raises(ValueError, match="unsupported report schema version"):
        AuditReport.from_dict(recorded)


def test_a_1_3_shaped_report_carrying_related_anchors_is_refused(tmp_path: Path) -> None:
    """The 1.3 reader keeps its own field set: a related_anchors field is not 1.3."""
    recorded = json.loads((LEGACY / "report-states.json").read_text(encoding="utf-8"))
    recorded["related_anchors"] = []
    path = tmp_path / "report.json"
    path.write_text(json.dumps(recorded), encoding="utf-8")
    with pytest.raises(ValueError, match="historical audit-report fields do not match the schema"):
        read_report_for_diff(path)


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (_unsorted, "historical report: related anchors are not in canonical order"),
        (
            _repeated,
            "historical report: related anchors repeat one candidate, role, path and start line",
        ),
    ],
)
def test_report_diff_reads_a_1_4_report_and_verifies_its_related_anchors(
    tmp_path: Path, edit: Any, message: str
) -> None:
    """The versioned reader reads the current schema; a bad list is refused after the digest.

    Parameters
    ----------
    tmp_path : Path
        Owned file allocation.
    edit : Any
        The recorded edit of a valid document.
    message : str
        The refusal.
    """
    path = tmp_path / "report.json"
    path.write_text(_report((SIX, SEVEN)).to_json(), encoding="utf-8")
    assert read_report_for_diff(path).related_anchors == canonical_related((SIX, SEVEN))
    document = _document()
    edit(document)
    # The digest is recomputed over the edited list, so only the list itself is wrong.
    document["report_digest"] = canonical_digest(
        {key: value for key, value in document.items() if key != "report_digest"}
    )
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError) as refused:
        read_report_for_diff(path)
    assert str(refused.value) == message


def test_the_regenerated_report_fixture_differs_from_1_3_only_where_1_4_says() -> None:
    """Keep recorded scan results across the 1.4 schema and rule pack changes."""
    old = json.loads((LEGACY / "report-states.json").read_text(encoding="utf-8"))
    new = json.loads((FIXTURES / "sarif" / "report-states.json").read_text(encoding="utf-8"))
    changed = {key for key in old.keys() | new.keys() if old.get(key) != new.get(key)}
    # repository_root is the capture's temporary checkout, new on every capture.
    assert changed == {
        "schema_version",
        "related_anchors",
        "report_digest",
        "repository_root",
        "rule_pack_version",
        "rule_pack_digest",
    }
    assert new["related_anchors"] == []


def test_the_work_record_1_0_wire_is_byte_identical() -> None:
    """A work task written before 1.4 reads and writes back to the same bytes."""
    text = (FIXTURES / "work-record-1.0" / "task.json").read_text(encoding="utf-8")
    task = WorkTask.from_dict(json.loads(text))
    assert json.dumps(task.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n" == text

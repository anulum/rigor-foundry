# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Go workspaces through a real repository scan
"""Witness go.work.sum through a real repository: the workspace files it reads, and its refusals.

The workspace is the one Go 1.27.4 wrote (go-1.27.4-work/GENERATED_BY.txt), committed under ws/.
Every refused case is one recorded change to that commit, written out in the test using it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from lockfile_repository_support import fixture_text
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.lockfile_integrity import REFUSED_RULE_ID, assess_lockfiles
from rigor_foundry.lockfile_model import LockfileResult
from rigor_foundry.sarif import report_sarif
from rigor_foundry.scanner import scan_repository

WORK = Path(__file__).resolve().parent / "fixtures" / "lockfiles" / "go-1.27.4-work"
FILES = {
    "ws/go.work": "go.work",
    "ws/go.work.sum": "go.work.sum",
    "ws/a/go.mod": "a-go.mod",
    "ws/a/go.sum": "a-go.sum",
    "ws/b/go.mod": "b-go.mod",
    "ws/b/go.sum": "b-go.sum",
}
CHECK_MOD = (
    "gopkg.in/check.v1 v0.0.0-20161208181325-20d25e280405/go.mod "
    "h1:Co6ibVJAznAaIkqp8huTwlJQCZ016jof/cbN4VW5Yz0=\n"
)
OTHER_H1 = "h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4="


def _repository(
    root: Path, edits: dict[str, str | bytes | None] | None = None, untracked: tuple[str, ...] = ()
) -> GitRepository:
    """Commit the real workspace with recorded edits; ``None`` leaves a file out of the commit.

    Parameters
    ----------
    root : Path
        A path that does not exist yet.
    edits : dict[str, str | bytes | None] | None
        Replacement contents by repository path, or ``None`` to leave the file out.
    untracked : tuple[str, ...]
        Paths written to the worktree after the commit, so they are present but untracked.

    Returns
    -------
    GitRepository
        The committed repository.
    """
    repository = GitRepository.create(root)
    contents: dict[str, str | bytes | None] = {
        path: fixture_text(WORK / f"{name}.gz") for path, name in FILES.items()
    }
    contents.update(edits or {})
    for path, content in contents.items():
        if isinstance(content, bytes):
            repository.write_bytes(path, content)
        elif content is not None:
            repository.write_text(path, content)
    repository.commit()
    for path in untracked:
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(fixture_text(WORK / f"{FILES[path]}.gz"), encoding="utf-8")
    return repository


def _work_sum(repository: GitRepository) -> LockfileResult:
    """Return the go.work.sum result of a scan."""
    [result] = [
        item
        for item in assess_lockfiles(load_git_inventory(repository.root))
        if item.path == "ws/go.work.sum"
    ]
    return result


def test_the_real_workspace_reads_go_work_and_every_member_from_the_repository(
    tmp_path: Path,
) -> None:
    """go.work.sum is a go file of format go.work.sum, and its notes name repository paths."""
    repository = _repository(tmp_path / "repository")
    results = assess_lockfiles(load_git_inventory(repository.root))
    assert [(item.path, item.format_version, item.status) for item in results] == [
        ("ws/a/go.sum", "go.sum", "classified"),
        ("ws/b/go.sum", "go.sum", "classified"),
        ("ws/go.work.sum", "go.work.sum", "classified"),
    ]
    result = results[2]
    assert (result.kind, result.dropped_lines, result.refusal_detail) == ("go", 0, None)
    notes = {entry.key: dict(entry.notes) for entry in result.entries}
    assert notes["github.com/pkg/errors v0.8.1"] == {"required_at": "go.work:8"}
    assert notes["golang.org/x/tools v0.0.0-20180917221912-90fa682c2a6e"] == {
        "also_in": "ws/b/go.sum:9"
    }


@pytest.mark.parametrize(
    ("edits", "untracked", "reason"),
    [
        # Go writes go.work.sum only beside a go.work.
        ({"ws/go.work": None}, (), "unparseable"),
        ({"ws/go.work": "go 1.27.4\n\nmodule example.com/w\n"}, (), "unparseable"),
        # A go.work or member go.sum that is present but untracked, or not text.
        ({"ws/go.work": None}, ("ws/go.work",), "unreadable"),
        ({"ws/go.work": b"go 1.27.4\0\n"}, (), "unreadable"),
        ({"ws/b/go.sum": None}, ("ws/b/go.sum",), "unreadable"),
        ({"ws/b/go.sum": b"\0"}, (), "unreadable"),
        # A member outside the repository is not tracked content.
        ({"ws/go.work": "go 1.27.4\n\nuse (\n\t./a\n\t../../outside\n)\n"}, (), "unreadable"),
        ({"ws/go.work": "go 1.27.4\n\nuse /srv/module\n"}, (), "unreadable"),
        ({"ws/go.work": "go 1.27.4\n\nuse ../..\n"}, (), "unreadable"),
    ],
)
def test_a_workspace_that_cannot_be_read_with_certainty_is_refused(
    tmp_path: Path,
    edits: dict[str, str | bytes | None],
    untracked: tuple[str, ...],
    reason: str,
) -> None:
    """The union is the workspace's tracked files, so any uncertainty refuses the whole file.

    Parameters
    ----------
    tmp_path : Path
        Owned repository allocation.
    edits : dict[str, str | bytes | None]
        The recorded change to the committed workspace.
    untracked : tuple[str, ...]
        Files written after the commit.
    reason : str
        The refusal.
    """
    result = _work_sum(_repository(tmp_path / "repository", edits, untracked))
    assert (result.status, result.refusal_reason, result.refusal_detail) == (
        "refused",
        reason,
        None,
    )


def test_a_member_without_a_go_sum_reads_as_empty_as_go_reads_it(tmp_path: Path) -> None:
    """Member b's go.sum left out: x/tools has only go.work.sum's h1: line, and still pins."""
    result = _work_sum(_repository(tmp_path / "repository", {"ws/b/go.sum": None}))
    assert result.status == "classified"
    tools = [
        entry
        for entry in result.entries
        if entry.key == "golang.org/x/tools v0.0.0-20180917221912-90fa682c2a6e"
    ]
    assert [(entry.entry_class, dict(entry.notes)) for entry in tools] == [("artifact-pinned", {})]


def test_two_members_that_disagree_reach_sc003_text_json_and_sarif_with_both_files(
    tmp_path: Path,
) -> None:
    """The refusal's detail names both member files in the evidence, the report and SARIF."""
    b_sum = fixture_text(WORK / "b-go.sum.gz")
    assert b_sum.count(CHECK_MOD) == 1
    edited = b_sum.replace(CHECK_MOD, CHECK_MOD.replace(CHECK_MOD.split()[-1], OTHER_H1))
    repository = _repository(tmp_path / "repository", {"ws/b/go.sum": edited})
    result = _work_sum(repository)
    detail = "conflict_between=ws/a/go.sum,ws/b/go.sum"
    assert (result.refusal_reason, result.refusal_detail) == ("conflicting-entries", detail)
    assert result.to_dict()["refusal_detail"] == detail
    report = scan_repository(repository.root)
    [candidate] = [
        item
        for item in report.candidates
        if item.rule_id == REFUSED_RULE_ID and item.anchor.path == "ws/go.work.sum"
    ]
    assert candidate.evidence.endswith(f"; reason=conflicting-entries; detail={detail}")
    assert candidate.evidence in report.to_json()
    [sarif] = [
        item
        for item in json.loads(report_sarif(report))["runs"][0]["results"]
        if item["ruleId"] == REFUSED_RULE_ID
        and item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "ws/go.work.sum"
    ]
    assert sarif["properties"]["rigorFoundry/evidence"] == candidate.evidence


def test_a_replacement_go_work_names_is_the_related_anchor_of_its_missing_sum(
    tmp_path: Path,
) -> None:
    """Without its go.work.sum lines, the replaced version's candidate points at the replace line."""
    original = fixture_text(WORK / "go.work.sum.gz")
    kept = "".join(
        line
        for line in original.splitlines(keepends=True)
        if not line.startswith("github.com/pkg/errors v0.8.1")
    )
    assert kept != original
    report = scan_repository(_repository(tmp_path / "r", {"ws/go.work.sum": kept}).root)
    pairs = {
        (item.role, item.anchor.path, item.anchor.line_start)
        for item in report.related_anchors
        if any(
            candidate.candidate_id == item.candidate_id
            and "required_at=go.work:8" in candidate.evidence
            for candidate in report.candidates
        )
    }
    assert pairs == {("replacement", "ws/go.work", 8)}
    [result] = [
        item
        for item in json.loads(report_sarif(report))["runs"][0]["results"]
        if "relatedLocations" in item
    ]
    assert result["relatedLocations"][0]["message"]["text"] == "replacement at ws/go.work:8"

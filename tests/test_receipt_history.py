# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — completion receipts against the released history
"""Compare signed work with real Git histories through the public rehearsal command."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from release_export_support import (
    CLAIMS,
    Completion,
    Parts,
    Release,
    build_release,
    completion,
    registration,
    release_arguments,
    second_item,
)

from rigor_foundry.cli import main
from rigor_foundry.release_export import ReleaseFiles, export_release


@pytest.fixture(scope="module")
def release(tmp_path_factory: pytest.TempPathFactory) -> Release:
    """Build a real two-commit history with an audited release and a root."""
    return build_release(tmp_path_factory.mktemp("history") / "demo")


@pytest.fixture
def case(release: Release) -> Completion:
    """Give each test its own statement, work item and register for the released commit."""
    return completion(release.repository, release.tree.revision)


def test_profile_keeps_its_position_when_the_caller_supplies_receipt_evidence(
    release: Release,
) -> None:
    """A positional standards profile still reaches the same public export."""
    files = release.files
    assert files.standards_profile is not None
    supplied = ReleaseFiles(
        files.audit,
        files.lock,
        files.jobs,
        files.snapshot,
        files.profile,
        files.registry,
        files.receipts,
        files.standards_profile,
        definitions=files.definitions,
        service_key=files.service_key,
        repositories=files.repositories,
    )
    assert supplied == files
    result = export_release(release.tree, supplied, claims_path=CLAIMS)
    assert result == export_release(release.tree, files, claims_path=CLAIMS)
    assert "cannot authorise a release" in result.notice


def test_a_private_target_stays_out_of_the_export_and_the_console(
    release: Release, case: Completion, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Other histories stay unchecked and anonymous, even for a registered local project."""
    label = "private-aux"
    case.register["repositories"].append(registration(label, None))
    case.definition["repositories"].append(label)
    case.bind_review()
    work = case.statement["predicate"]["work"]
    work.append({**work[0], "repository": label, "commit": "1" * 40})
    files = replace(release.files, **case.inputs())
    arguments = release_arguments(replace(release, files=files), tmp_path / "in")
    output = tmp_path / "out"
    assert main([*arguments, "--output", str(output)]) == 0
    streams = capsys.readouterr()
    root = release.repository.git_command("rev-parse", "HEAD^").stdout.strip()
    assert streams.out.splitlines()[0:4] == [
        "Rehearsal only. The service key and repository register are named by the caller "
        "and are not trusted. This export cannot authorise a release.",
        "Other repositories whose history was not checked here: 1",
        "Commits without a receipt from all roots through the audited commit: 1",
        root,
    ]
    assert label not in streams.err + streams.out + output.read_text()


def test_rejection_leaves_no_production_document(
    release: Release, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Never turn a rehearsal with an unanchored service key into production evidence."""
    files = release.with_json("audit", dry_run=False)
    arguments = release_arguments(replace(release, files=files), tmp_path / "in")
    output = tmp_path / "out"
    assert main([*arguments, "--output", str(output)]) == 2
    streams = capsys.readouterr()
    assert "production export needs independent release evidence" in streams.err
    assert not streams.out
    assert not output.exists()


@pytest.mark.parametrize("field", ["base_tree", "canonical_base", "commit", "tree"])
def test_each_object_must_agree_with_the_audited_history(
    release: Release, case: Completion, field: str
) -> None:
    """Alter one object id without disturbing any signature."""
    case.statement["predicate"]["work"][0][field] = "1" * 40
    files = replace(release.files, **case.inputs())
    with pytest.raises(ValueError, match=r"receipt base|receipt commit and tree"):
        export_release(release.tree, files, claims_path=CLAIMS)


def test_work_from_another_checkout_binds_by_the_tree_of_its_base(
    release: Release, case: Completion
) -> None:
    """A working base outside this history counts only with the tree of the canonical base."""
    row = case.statement["predicate"]["work"][0]
    row["base"] = "7" * 40
    accepted = export_release(
        release.tree, replace(release.files, **case.inputs()), claims_path=CLAIMS
    )
    assert accepted.uncovered_commits == (row["canonical_base"],)
    for other in (row["tree"], None):
        row["base_tree"] = other
        files = replace(release.files, **case.inputs())
        with pytest.raises(ValueError, match="receipt base"):
            export_release(release.tree, files, claims_path=CLAIMS)


def test_a_working_base_inside_the_history_keeps_its_own_tree(
    release: Release, case: Completion
) -> None:
    """A known commit cannot pass as the base by naming another tree."""
    row = case.statement["predicate"]["work"][0]
    row["base"] = release.tree.revision
    with pytest.raises(ValueError, match="receipt base"):
        export_release(release.tree, replace(release.files, **case.inputs()), claims_path=CLAIMS)


def test_merge_checks_both_parents_but_never_infers_coverage(tmp_path: Path) -> None:
    """Check side ancestry and list uncovered commits even when their trees coincide."""
    release = build_release(tmp_path / "demo", Parts(with_merge=True))
    git = release.repository.git_command
    root, left, right, merge = git(
        "rev-parse", "HEAD^^^", "HEAD^^1", "HEAD^^2", "HEAD^"
    ).stdout.splitlines()
    assert len({root, left, right, merge}) == 4
    case = completion(release.repository, release.tree.revision)
    row = case.statement["predicate"]["work"][0]
    other = second_item(case)
    work = other.statement["predicate"]["work"][0]
    work.update(
        base=root,
        canonical_base=root,
        base_tree=git("rev-parse", f"{root}^{{tree}}").stdout.strip(),
        commit=left,
    )
    first, second = case.inputs(), other.inputs()
    files = replace(
        release.files,
        **{
            **first,
            "receipts": first["receipts"] + second["receipts"],
            "definitions": first["definitions"] + second["definitions"],
        },
    )
    result = export_release(release.tree, files, claims_path=CLAIMS)
    assert result.uncovered_commits == (root, right, merge)
    # Only the second parent of the merge leads from the work to this base.
    row.update(base=right, canonical_base=right, base_tree=work["base_tree"])
    files = replace(release.files, **case.inputs())
    result = export_release(release.tree, files, claims_path=CLAIMS)
    assert set(result.uncovered_commits) == {root, left, right, merge}
    # The sibling exists, with the correct tree, but is no ancestor of the first parent.
    row["commit"] = left
    with pytest.raises(ValueError, match="receipt base"):
        export_release(release.tree, replace(release.files, **case.inputs()), claims_path=CLAIMS)


@pytest.mark.parametrize("kind", ["tree", "tag"])
def test_only_a_commit_id_can_stand_in_the_three_inputs(release: Release, kind: str) -> None:
    """A tree has no history, and a tag would lend its own id to the history of a commit."""
    git = release.repository.git_command
    git("tag", "--force", "--annotate", "--message", "no release", "marker")
    other = git("rev-parse", "HEAD^{tree}" if kind == "tree" else "marker").stdout.strip()
    assert git("cat-file", "-t", other).stdout.strip() == kind
    files = replace(
        release.files,
        audit=release.with_json("audit", commit_sha=other).audit,
        jobs=release.with_json("jobs", revision=other).jobs,
        snapshot=release.with_json("snapshot", revision=other).snapshot,
    )
    with pytest.raises(ValueError, match="incomplete commit or tree inventory"):
        export_release(replace(release.tree, revision=other), files, claims_path=CLAIMS)


def test_a_merge_cannot_be_its_own_predecessor(tmp_path: Path) -> None:
    """Both parents reach the same root. Neither leads back to the merge."""
    release = build_release(tmp_path / "demo", Parts(with_merge=True))
    merge = release.repository.git_command("rev-parse", "HEAD^").stdout.strip()
    case = completion(release.repository, merge)
    row = case.statement["predicate"]["work"][0]
    row.update(base=merge, canonical_base=merge, base_tree=row["tree"])
    files = replace(release.files, **case.inputs())
    with pytest.raises(ValueError, match="receipt base"):
        export_release(release.tree, files, claims_path=CLAIMS)


@pytest.mark.parametrize("marker", ["shallow", "info/grafts"])
def test_partial_or_grafted_histories_give_no_gap_list(tmp_path: Path, marker: str) -> None:
    """A cut at the root must not be mistaken for evidence of complete history."""
    release = build_release(tmp_path / "demo")
    root = release.repository.git_command("rev-parse", "HEAD^").stdout.strip()
    release.repository.write_text(f".git/{marker}", root + "\n")
    with pytest.raises(ValueError, match="requires full history"):
        export_release(release.tree, release.files, claims_path=CLAIMS)


def test_a_graft_file_that_points_nowhere_stops_the_export(release: Release) -> None:
    """A link in the place of the grafts can lead somewhere else a moment later."""
    place = release.repository.root / ".git/info/grafts"
    place.symlink_to("absent")
    try:
        with pytest.raises(ValueError, match="requires full history"):
            export_release(release.tree, release.files, claims_path=CLAIMS)
    finally:
        place.unlink()

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — release and pull-request base records and their admission
"""Parse base records exactly and admit a base only for the audited commit."""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_base import (
    PINNED_PR_BASE_SHA256,
    PINNED_RELEASE_BASE_SHA256,
    PR_BASE_SCHEMA,
    RELEASE_BASE_SCHEMA,
    BaseRecord,
    admit_base,
    parse_pr_base,
    parse_release_base,
)
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def release_record(**changes: Any) -> bytes:
    """Return a release-base record's bytes with ``changes`` applied."""
    document = {
        "schema_version": RELEASE_BASE_SCHEMA,
        "repository": "demo",
        "release": "v1.0.0",
        "release_commit": "a" * 40,
        "tip_commit": "b" * 40,
    } | changes
    return json.dumps(document).encode()


def pr_record(**changes: Any) -> bytes:
    """Return a pull-request base record's bytes with ``changes`` applied."""
    document = {
        "schema_version": PR_BASE_SCHEMA,
        "repository": "demo",
        "pull_request": 7,
        "head_commit": "b" * 40,
        "base_commit": "a" * 40,
    } | changes
    return json.dumps(document).encode()


def test_no_base_record_has_authority_yet() -> None:
    """Pin neither kind of record until an owner decision moves a pin in its own commit."""
    assert PINNED_RELEASE_BASE_SHA256 is None
    assert PINNED_PR_BASE_SHA256 is None


def test_a_release_record_names_the_release_its_commit_and_the_tip() -> None:
    """Read every member and digest the exact bytes."""
    data = release_record()
    record = parse_release_base(data)
    assert record == BaseRecord(
        kind="release",
        repository="demo",
        selector="v1.0.0",
        base_commit="a" * 40,
        tip_commit="b" * 40,
        sha256=hashlib.sha256(data).hexdigest(),
    )


def test_a_pull_request_record_names_its_number_head_and_base() -> None:
    """Read the number as a selector and the head as the tip."""
    record = parse_pr_base(pr_record())
    assert (record.kind, record.selector, record.base_commit, record.tip_commit) == (
        "pull-request",
        "#7",
        "a" * 40,
        "b" * 40,
    )


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"[]", "must have exactly"),
        (release_record(extra=1), "must have exactly"),
        (release_record(schema_version=PR_BASE_SCHEMA), "schema_version is not"),
        (release_record(repository=" "), "repository must be a non-empty string"),
        (release_record(repository=3), "repository must be a non-empty string"),
        (release_record(release=""), "release must be a non-empty string"),
        (release_record(release=None), "release must be a non-empty string"),
        (release_record(release_commit="A" * 40), "release_commit must be a full"),
        (release_record(tip_commit="b" * 39), "tip_commit must be a full"),
        (release_record(tip_commit=None), "tip_commit must be a full"),
    ],
)
def test_a_malformed_release_record_is_refused(data: bytes, message: str) -> None:
    """Refuse other shapes, schemas, names and abbreviated or upper-case ids."""
    with pytest.raises(ValueError, match=message):
        parse_release_base(data)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (pr_record(release="v1"), "must have exactly"),
        (pr_record(schema_version=RELEASE_BASE_SCHEMA), "schema_version is not"),
        (pr_record(pull_request=True), "positive integer"),
        (pr_record(pull_request=0), "positive integer"),
        (pr_record(pull_request="7"), "positive integer"),
        (pr_record(head_commit="main"), "head_commit must be a full"),
        (pr_record(base_commit="a" * 41), "base_commit must be a full"),
    ],
)
def test_a_malformed_pull_request_record_is_refused(data: bytes, message: str) -> None:
    """Refuse a boolean, zero or text number and any id that is not a full one."""
    with pytest.raises(ValueError, match=message):
        parse_pr_base(data)


@pytest.fixture
def history(tmp_path: Path) -> tuple[GitRepository, dict[str, str]]:
    """Return a repository with a release, a later commit, a side branch and a tag object."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("a.py", "one\n")
    ids = {"release": repository.commit()}
    repository.git_command("tag", "-a", "v1.0.0", "-m", "release")
    ids["tag"] = repository.git_command("rev-parse", "v1.0.0").stdout.strip()
    repository.write_text("a.py", "two\n")
    ids["middle"] = repository.commit()
    repository.git_command("checkout", "-q", "-b", "side", ids["release"])
    repository.write_text("side.py", "side\n")
    ids["side"] = repository.commit()
    repository.git_command("checkout", "-q", "main")
    repository.write_text("b.py", "three\n")
    ids["tip"] = repository.commit()
    return repository, ids


def _tree(repository: GitRepository) -> CommittedTree:
    """Return the repository's committed tree at its head."""
    return read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)


def _codes(record: BaseRecord, tree: CommittedTree, repository: str = "demo") -> list[str]:
    """Return the reason codes of one admission."""
    return [reason["code"] for reason in admit_base(record, tree, repository).reasons]


def test_a_base_is_admitted_only_for_this_repository_and_commit(
    history: tuple[GitRepository, dict[str, str]],
) -> None:
    """Admit a held strict ancestor and say why each other record cannot select a base."""
    repository, ids = history
    tree = _tree(repository)
    release = parse_release_base(
        release_record(release_commit=ids["release"], tip_commit=ids["tip"])
    )
    admitted = admit_base(release, tree, "demo")
    assert (admitted.base_commit, admitted.reasons) == (ids["release"], ())
    assert admitted.to_dict(pinned=False) == {
        "kind": "release",
        "repository": "demo",
        "selector": "v1.0.0",
        "base_commit": ids["release"],
        "tip_commit": ids["tip"],
        "record_sha256": release.sha256,
        "admitted": True,
        "pinned": False,
    }
    pull = parse_pr_base(pr_record(base_commit=ids["middle"], head_commit=ids["tip"]))
    assert admit_base(pull, tree, "demo").base_commit == ids["middle"]
    assert _codes(release, tree, "other") == ["base-other-repository"]
    for record, code in (
        (release_record(release_commit=ids["release"], tip_commit=ids["middle"]), "tip-mismatch"),
        (release_record(release_commit="c" * 40, tip_commit=ids["tip"]), "not-held"),
        (release_record(release_commit=ids["tag"], tip_commit=ids["tip"]), "not-a-commit"),
        (release_record(release_commit=ids["tip"], tip_commit=ids["tip"]), "is-tip"),
        (release_record(release_commit=ids["side"], tip_commit=ids["tip"]), "not-ancestor"),
    ):
        refused = admit_base(parse_release_base(record), tree, "demo")
        assert refused.base_commit is None
        assert [reason["code"] for reason in refused.reasons] == [f"base-{code}"]
        assert refused.to_dict(pinned=True)["admitted"] is False


def test_ancestry_rewritten_by_local_grafts_is_unverifiable(
    history: tuple[GitRepository, dict[str, str]],
) -> None:
    """Refuse a base a graft would make an ancestor, instead of trusting the graft."""
    repository, ids = history
    repository.write_text(".git/info/grafts", f"{ids['tip']} {ids['side']}\n")
    record = parse_release_base(release_record(release_commit=ids["side"], tip_commit=ids["tip"]))
    admission = admit_base(record, _tree(repository), "demo")
    assert admission.base_commit is None
    assert [reason["code"] for reason in admission.reasons] == ["base-ancestry-unverifiable"]
    assert "local grafts" in admission.reasons[0]["detail"]


def test_a_pull_request_whose_head_moved_or_base_left_its_history_is_refused(
    history: tuple[GitRepository, dict[str, str]],
) -> None:
    """Refuse a record for another head and a base the head does not descend from."""
    repository, ids = history
    tree = _tree(repository)
    moved = parse_pr_base(pr_record(base_commit=ids["release"], head_commit=ids["middle"]))
    assert _codes(moved, tree) == ["base-tip-mismatch"]
    advanced = parse_pr_base(pr_record(base_commit=ids["side"], head_commit=ids["tip"]))
    assert _codes(advanced, tree) == ["base-not-ancestor"]

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for the publication block of the standards audit
"""Compute the publication block inside the standards audit and from the command line."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from signing_fixtures import trust_store
from standards_support import (
    TIER0_PROFILE_BYTES,
    TIER0_PROFILE_SHA256,
    compile_pack,
    profile,
    profile_v2,
    registry_bytes,
    tier0_result_for,
)
from test_standards_publication import decision_document

from rigor_foundry.cli import main
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_applicability import parse_repository_profile
from rigor_foundry.standards_audit import (
    StandardsAuditError,
    StandardsInputs,
    StandardsPublication,
    audit_standards,
)
from rigor_foundry.standards_publication import repository_profile_digest
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

DATA = registry_bytes()
DIGEST = hashlib.sha256(DATA).hexdigest()
NOW = datetime(2026, 7, 2, 12, tzinfo=UTC)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@pytest.fixture
def tree(tmp_path: Path) -> CommittedTree:
    """Commit a small repository and return its committed tree."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("README.md", "# Demo\n")
    repository.commit()
    return read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)


def _inputs(
    tree: CommittedTree,
    publication: StandardsPublication | None,
    *,
    dry_run: bool = True,
) -> StandardsInputs:
    """Return complete audit inputs over the test registry with a publication decision."""
    return StandardsInputs(
        tier0=tier0_result_for(tree.revision),
        tree=tree,
        registry_data=DATA,
        registry_sha256=DIGEST,
        packs=[compile_pack("core"), compile_pack("domain")],
        profile=parse_repository_profile(profile()),
        profile_sha256="2" * 64,
        trust_store=trust_store("trusted-key"),
        decision_digests=frozenset(),
        dry_run=dry_run,
        audited_at=NOW,
        publication=publication,
    )


def _audit(inputs: StandardsInputs) -> Any:
    """Return the audit result after a JSON round trip, which it must survive unchanged."""
    result = audit_standards(inputs)
    assert json.loads(json.dumps(result)) == result
    return json.loads(json.dumps(result))


def _decision_bytes(tree: CommittedTree, **changes: Any) -> bytes:
    """Return a decision for the tree's commit, the test profile and the audit's own sets."""
    computed = _audit(_inputs(tree, None))
    applicable = sorted(
        str(entry["control_id"]).split("/", 1)[1]
        for entry in computed["controls"]
        if entry["applicability"] == "applicable"
    )
    values: dict[str, Any] = {
        "repository": "demo",
        "commit_sha": tree.revision,
        "tier0_profile_sha256": TIER0_PROFILE_SHA256,
        "repository_profile_digest": repository_profile_digest(
            parse_repository_profile(profile())
        ),
        "applicable_standards": applicable,
        "na_rows_signed_off": [],
    }
    document = decision_document(**(values | changes))
    return json.dumps(document).encode()


def _codes(result: dict[str, Any]) -> list[str]:
    """Return the reason codes of the result's publication block."""
    return [reason["code"] for reason in result["publication"]["reasons"]]


def test_without_a_decision_the_block_says_so_and_the_clock_is_recorded(
    tree: CommittedTree,
) -> None:
    """Record the audit instant and an incomplete block when no decision was supplied."""
    result = _audit(_inputs(tree, None))
    assert result["publication"]["complete"] is False
    assert "decision-missing" in _codes(result)
    assert result["inputs"]["publication_decision_sha256"] is None
    assert result["inputs"]["audited_at"] == NOW.isoformat()


def test_a_pin_without_a_decision_is_still_a_missing_decision(tree: CommittedTree) -> None:
    """Treat a pin with no decision document as no decision."""
    result = _audit(_inputs(tree, StandardsPublication(None, "0" * 64)))
    assert "decision-missing" in _codes(result)


def test_a_dry_run_pin_makes_the_decision_current(tree: CommittedTree) -> None:
    """Pin the decision in a dry run and evaluate it against the audit's own sets."""
    data = _decision_bytes(tree)
    digest = hashlib.sha256(data).hexdigest()
    result = _audit(_inputs(tree, StandardsPublication(data, digest)))
    block = result["publication"]
    assert (block["decision_sha256"], block["decision_pinned"]) == (digest, True)
    assert "decision-not-pinned" not in _codes(result)
    assert "decision-applicable-set-mismatch" not in _codes(result)
    assert result["inputs"]["publication_decision_sha256"] == digest
    unpinned = _audit(_inputs(tree, StandardsPublication(data)))
    assert "decision-not-pinned" in _codes(unpinned)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"commit_sha": "f" * 40}, "another subject or profile"),
        ({"repository": "other"}, "another subject or profile"),
        ({"tier0_profile_sha256": "e" * 64}, "another subject or profile"),
        ({"repository_profile_digest": "3" * 64}, "another subject or profile"),
        ({"repository_profile_digest": None}, "another subject or profile"),
        (
            {"decided_at": (NOW + timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")},
            "made after the audit",
        ),
    ],
)
def test_a_decision_for_another_subject_or_from_the_future_refuses_the_audit(
    tree: CommittedTree, changes: dict[str, Any], message: str
) -> None:
    """Refuse a decision carried from another subject or profile, or made after the audit."""
    data = _decision_bytes(tree, **changes)
    with pytest.raises(StandardsAuditError, match=message):
        audit_standards(_inputs(tree, StandardsPublication(data)))


def test_a_decision_with_another_pin_or_a_pin_outside_a_dry_run_is_refused(
    tree: CommittedTree,
) -> None:
    """Refuse a pin the decision does not have, and any self-chosen pin outside a dry run."""
    data = _decision_bytes(tree)
    with pytest.raises(StandardsAuditError, match="does not have its pinned digest"):
        audit_standards(_inputs(tree, StandardsPublication(data, "0" * 64)))
    with pytest.raises(StandardsAuditError, match="the publication decision"):
        audit_standards(_inputs(tree, StandardsPublication(data, "0" * 64), dry_run=False))


def test_the_command_reads_the_decision_and_its_pin(tmp_path: Path, tree: CommittedTree) -> None:
    """Audit from the command line with a pinned dry-run decision and the clock read at entry."""
    profile_bytes = json.dumps(profile()).encode()
    data = _decision_bytes(tree)
    files = {
        "standards.json": DATA,
        "tier0-profile.json": TIER0_PROFILE_BYTES,
        "core.json": json.dumps(compile_pack("core")).encode(),
        "domain.json": json.dumps(compile_pack("domain")).encode(),
        "profile.json": profile_bytes,
        "decision.json": data,
    }
    for name, content in files.items():
        (tmp_path / name).write_bytes(content)
    out = tmp_path / "result.json"
    started = datetime.now(UTC)
    command = [
        "standards-audit",
        "--profile",
        str(tmp_path / "tier0-profile.json"),
        "--profile-sha256",
        TIER0_PROFILE_SHA256,
        "--repository",
        str(tree.path),
        "--registry",
        str(tmp_path / "standards.json"),
        "--registry-sha256",
        DIGEST,
        "--pack",
        str(tmp_path / "core.json"),
        "--pack",
        str(tmp_path / "domain.json"),
        "--repository-profile",
        str(tmp_path / "profile.json"),
        "--publication-decision",
        str(tmp_path / "decision.json"),
        "--publication-decision-sha256",
        hashlib.sha256(data).hexdigest(),
        "--dry-run",
        "--out",
        str(out),
    ]
    assert main(command) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["publication"]["decision_pinned"] is True
    assert datetime.fromisoformat(result["inputs"]["audited_at"]) >= started


def test_the_decision_binds_the_profile_the_audit_reads_not_a_reported_digest(
    tree: CommittedTree,
) -> None:
    """Refuse a changed scope under a stale reported digest, and a profile against a null binding."""
    data = _decision_bytes(tree)
    pinned = StandardsPublication(data, hashlib.sha256(data).hexdigest())
    widened = parse_repository_profile(profile(scope_domains=["software-engineering", "new"]))
    stale = replace(_inputs(tree, pinned), profile=widened)
    with pytest.raises(StandardsAuditError, match="another subject or profile"):
        audit_standards(stale)
    unbound = _decision_bytes(tree, repository_profile_digest=None)
    with pytest.raises(StandardsAuditError, match="another subject or profile"):
        audit_standards(replace(_inputs(tree, StandardsPublication(unbound)), profile_sha256=None))
    without = replace(_inputs(tree, StandardsPublication(unbound)), profile=None)
    assert "decision-not-pinned" in _codes(_audit(without))


def test_the_profile_digest_follows_every_fact_the_audit_reads() -> None:
    """Give one digest per profile content, and none without a profile."""
    base = parse_repository_profile(profile())
    assert repository_profile_digest(None) is None
    # The digest that the published version computes: a decision made with it stays valid.
    assert repository_profile_digest(base) == (
        "6b22e1a76a162916c85b04b206da8f6cd96eaee7acc12564a47c955e413cabbf"
    )
    assert repository_profile_digest(base) == repository_profile_digest(
        parse_repository_profile(profile())
    )
    for changed in (
        profile(scope_domains=["software-engineering", "new"]),
        profile(deployable_and_sellable=False),
        profile(include_watch=False),
        profile(domain="audio-wellness"),
        profile_v2(kind="website"),
    ):
        assert repository_profile_digest(
            parse_repository_profile(changed, kinds={"website"})
        ) != repository_profile_digest(base)
    assert repository_profile_digest(
        parse_repository_profile(profile_v2())
    ) == repository_profile_digest(base)

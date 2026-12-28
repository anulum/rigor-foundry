# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — engineering practices in the standards audit
"""Audit a real commit against a registry that holds practices beside standards."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from signing_fixtures import trust_store
from standards_support import (
    compile_pack,
    practice_entry,
    profile,
    profile_v2,
    registry_bytes,
    registry_with_practices,
    tier0_result_for,
)

from rigor_foundry.condition_language import ConditionExpression
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.language_capabilities import LanguageName
from rigor_foundry.standards_applicability import parse_repository_profile
from rigor_foundry.standards_audit import (
    NO_SIGNER_BINDING,
    StandardsClaims,
    StandardsInputs,
    audit_standards,
)
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@pytest.fixture
def tree(tmp_path: Path) -> CommittedTree:
    """Commit one file into a new repository."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("README.md", "# Demo\n")
    repository.commit()
    return read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)


def _audit(
    tree: CommittedTree,
    document: dict[str, Any],
    *,
    packs: tuple[str, ...] = ("core", "domain", "practices"),
    cells: dict[str, str] | None = None,
    unjudged: dict[str, tuple[LanguageName, ...]] | None = None,
    with_profile: bool = True,
    described: dict[str, Any] | None = None,
    claimed: str | None = None,
) -> dict[str, Any]:
    """Return the audit of the commit against a registry, as it reads after a JSON round trip.

    Parameters
    ----------
    tree : CommittedTree
        The audited commit.
    document : dict[str, Any]
        The registry.
    packs : tuple[str, ...]
        The packs that are supplied.
    cells : dict[str, str] | None
        The checker rows that are not ``y``.
    unjudged : dict[str, tuple[LanguageName, ...]] | None
        The languages that a checker row leaves out.
    with_profile : bool
        Whether the repository's profile is supplied.
    described : dict[str, Any] | None
        That profile, when it is another one than the demo repository's.
    claimed : str | None
        An identifier that the repository's standards profile claims.
    """
    data = registry_bytes(document)
    claims = {"standards": [{"standard_id": claimed, "status": "aligned"}]}
    result = audit_standards(
        StandardsInputs(
            tier0=tier0_result_for(tree.revision, cells, unjudged=unjudged),
            tree=tree,
            registry_data=data,
            registry_sha256=hashlib.sha256(data).hexdigest(),
            packs=[compile_pack(name, document=document) for name in packs],
            profile=parse_repository_profile(described or profile(), kinds={"website"})
            if with_profile
            else None,
            profile_sha256="2" * 64 if with_profile else None,
            trust_store=trust_store("trusted-key"),
            decision_digests=frozenset(),
            dry_run=True,
            audited_at=datetime.now(UTC),
            claims=None
            if claimed is None
            else StandardsClaims(json.dumps(claims).encode(), bound=True, mappings={}),
        )
    )
    decoded: dict[str, Any] = json.loads(json.dumps(result))
    assert decoded == result
    return decoded


def _codes(entry: dict[str, Any]) -> list[str]:
    """Return the reason codes of one entry."""
    return [reason["code"] for reason in entry["reasons"]]


def test_each_practice_reports_the_rows_of_its_own_commit(tree: CommittedTree) -> None:
    """Say for every practice whether its checker rows are y, and pass none."""
    result = _audit(tree, registry_with_practices(), cells={"R04": "gap"})
    tests, signed, typing = result["practices"]
    assert tests == {
        "control_id": "practices/automated-tests",
        "pack_id": "practices",
        "version": "1.0.0",
        "mode": "require",
        "applicability": "applicable",
        "status": "check",
        "checker_rows": {},
        "unjudged_languages": {},
        "reasons": [
            {"code": "pack-admitted", "detail": "pack practices was admitted"},
            tests["reasons"][1],
            {
                "code": "practice-without-rows",
                "detail": "no checker row proves this practice",
            },
            {"code": "no-signer-binding", "detail": NO_SIGNER_BINDING},
        ],
        "evidence_contract": None,
    }
    assert tests["reasons"][1]["code"] == "applicability-applicable"
    assert signed["checker_rows"] == {"F20": "y", "R04": "gap"}
    assert signed["reasons"][2] == {"code": "practice-rows-open", "detail": "not y: ['R04']"}
    assert typing["checker_rows"] == {"F04": "y"}
    assert _codes(typing)[2] == "practice-rows-met"
    assert {entry["status"] for entry in (tests, signed, typing)} == {"check"}


def test_a_practice_keeps_the_version_mode_and_condition_of_its_control(
    tree: CommittedTree,
) -> None:
    """Take all three from the registry's control, and the kind from the repository's profile."""
    condition = ConditionExpression.build("eq", reference="repo.kind", value="website").to_dict()
    document = registry_with_practices(
        practice_entry("page-weight", ["F04"], semver="2.1.0", mode="deny", condition=condition),
    )
    for described, expected in (
        (profile(), "unknown"),
        (profile_v2(kind="website"), "applicable"),
    ):
        (entry,) = _audit(tree, document, described=described)["practices"]
        assert (entry["version"], entry["mode"]) == ("2.1.0", "deny")
        assert entry["applicability"] == expected


def test_practices_of_several_packs_come_in_the_order_of_their_names(
    tree: CommittedTree,
) -> None:
    """List every pack's practices together, however the registry orders its entries."""
    document = registry_with_practices(
        practice_entry("typed-code", ["F04"]),
        practice_entry("z-last-of-the-first-pack", [], pack_id="agents"),
        practice_entry("signed-work", ["F20"], pack_id="domain"),
    )
    result = _audit(tree, document, packs=("core", "domain", "practices", "agents"))
    assert [entry["control_id"] for entry in result["practices"]] == [
        "agents/z-last-of-the-first-pack",
        "domain/signed-work",
        "practices/typed-code",
    ]


def test_a_practice_names_the_languages_that_its_rows_leave_out(tree: CommittedTree) -> None:
    """Met rows say what they do not judge; rows of other practices are not named."""
    document = registry_with_practices(practice_entry("agent-files", ["F04", "F20"]))
    unjudged: dict[str, tuple[LanguageName, ...]] = {"F20": ("rust",), "F38": ("python",)}
    (entry,) = _audit(tree, document, unjudged=unjudged)["practices"]
    assert entry["unjudged_languages"] == {"F20": ["rust"]}
    assert entry["reasons"][2] == {
        "code": "practice-rows-met",
        "detail": "every checker row of the practice is y; "
        "languages of the source that they leave out: {'F20': ['rust']}",
    }
    (judged,) = _audit(tree, document)["practices"]
    assert judged["unjudged_languages"] == {}
    assert judged["reasons"][2]["detail"] == "every checker row of the practice is y"


def test_a_row_the_checker_lacks_leaves_the_practice_open(tree: CommittedTree) -> None:
    """Never count a row as met that the row audit does not hold."""
    document = registry_with_practices(practice_entry("agent-files", ["F33", "F04"]))
    (entry,) = _audit(tree, document)["practices"]
    assert entry["checker_rows"] == {"F33": None, "F04": "y"}
    assert entry["reasons"][2]["detail"] == "not y: ['F33']"


def test_practices_block_nothing_that_only_a_claim_could_lift(tree: CommittedTree) -> None:
    """Leave the controls, their counts, the publication and its blockers as without practices."""
    with_them = _audit(tree, registry_with_practices())
    without = _audit(tree, registry_with_practices() | {"practices": []}, packs=("core", "domain"))
    for block in ("controls", "applicability_counts", "publication", "eligibility", "verdict"):
        assert with_them[block] == without[block], block
    assert without["practices"] == []
    assert [pack["pack_id"] for pack in with_them["packs"]] == ["core", "domain", "practices"]


def test_a_practice_cannot_be_claimed(tree: CommittedTree) -> None:
    """Refuse a standards profile that claims a practice as if it were a standard."""
    with pytest.raises(ValueError, match="static-typing"):
        _audit(tree, registry_with_practices(), claimed="static-typing")
    assert _audit(tree, registry_with_practices(), claimed="sbom-core")["verdict"] == "check"


def test_a_missing_pack_or_profile_hides_no_practice(tree: CommittedTree) -> None:
    """Report every practice of the registry, whatever was supplied."""
    result = _audit(tree, registry_with_practices(), packs=("core", "domain"), with_profile=False)
    assert [_codes(entry)[:2] for entry in result["practices"]] == [
        ["pack-not-supplied", "applicability-unknown"]
    ] * 3
    assert {entry["applicability"] for entry in result["practices"]} == {"unknown"}

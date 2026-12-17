# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — final eligibility, each blocker on its own
"""Recompute eligibility from a real audit's blocks, and show each blocker blocks alone.

The blocks start as a real audit gives them. A settled variant then holds every
condition except the absent pack-signing authority, which nothing can remove yet,
and each test changes one condition back.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime
from functools import cache
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from signing_fixtures import trust_store
from standards_support import compile_pack, profile, registry_bytes, tier0_result_for

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_applicability import parse_repository_profile
from rigor_foundry.standards_audit import StandardsInputs, audit_standards
from rigor_foundry.standards_eligibility import evaluate_eligibility
from rigor_foundry.tier0_repository import RemoteFacts, RepoKind, read_committed_tree
from rigor_foundry.tier0_result import Tier0Result

DATA = registry_bytes()
D10 = "eligibility-pack-signing-authority-absent"


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@pytest.fixture(scope="module")
def audited(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, Any], Tier0Result]:
    """Return one real dry-run audit result of a public repository, and its Tier 0 result."""
    repository = GitRepository.create(tmp_path_factory.mktemp("eligibility") / "demo")
    repository.write_text("README.md", "# Demo\n")
    repository.commit()
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    tier0 = tier0_result_for(tree.revision)
    inputs = StandardsInputs(
        tier0=tier0,
        tree=tree,
        registry_data=DATA,
        registry_sha256=hashlib.sha256(DATA).hexdigest(),
        packs=[compile_pack("core"), compile_pack("domain")],
        profile=parse_repository_profile(profile()),
        profile_sha256="2" * 64,
        trust_store=trust_store("trusted-key"),
        decision_digests=frozenset(),
        dry_run=True,
        audited_at=datetime(2026, 7, 2, 12, tzinfo=UTC),
        remote=RemoteFacts(present=True, visibility="public"),
    )
    return json.loads(json.dumps(audit_standards(inputs))), tier0


def _parts(result: dict[str, Any]) -> dict[str, Any]:
    """Return the eligibility inputs a result holds."""
    return {
        "controls": result["controls"],
        "blocks": {
            gate: result[gate] for gate in ("publication", "headers", "release", "surfaces")
        },
    }


def _codes(dry_run: bool, tier0: Tier0Result, parts: dict[str, Any]) -> list[str]:
    """Return the blocker codes of one evaluation."""
    block = json.loads(json.dumps(evaluate_eligibility(dry_run=dry_run, tier0=tier0, **parts)))
    assert block["eligible"] is False
    return [blocker["code"] for blocker in block["blockers"]]


def _settled(result: dict[str, Any]) -> dict[str, Any]:
    """Return the result's parts with every condition met but the signing authority."""
    parts = copy.deepcopy(_parts(result))
    for block in parts["blocks"].values():
        block["complete"] = True
        block["reasons"] = []
    parts["blocks"]["release"]["state"] = "released"
    for control in parts["controls"]:
        control["status"] = "pass"
        control["reasons"] = []
    return parts


def test_the_audit_recomputes_eligibility_from_its_own_blocks(
    audited: tuple[dict[str, Any], Tier0Result],
) -> None:
    """Give the audit's eligibility block exactly what the blocks it reports give."""
    result, tier0 = audited
    recomputed = json.loads(
        json.dumps(evaluate_eligibility(dry_run=True, tier0=tier0, **_parts(result)))
    )
    assert result["eligibility"] == recomputed
    codes = [blocker["code"] for blocker in recomputed["blockers"]]
    assert codes[0] == "eligibility-dry-run"
    assert {
        "eligibility-publication-incomplete",
        "eligibility-headers-incomplete",
        "eligibility-release-incomplete",
        "eligibility-surfaces-incomplete",
        "eligibility-release-scope-unknown",
        D10,
    } <= set(codes)
    gates = {blocker["gate"] for blocker in recomputed["blockers"]}
    assert gates >= {"audit", "publication", "headers", "release", "surfaces", "signing"}


def test_with_every_other_condition_met_only_the_signing_authority_blocks(
    audited: tuple[dict[str, Any], Tier0Result],
) -> None:
    """Leave the absent pack-signing authority as the one blocker that nothing removes."""
    result, tier0 = audited
    assert _codes(False, tier0, _settled(result)) == [D10]


def _set(path: tuple[Any, ...], value: Any) -> Callable[[dict[str, Any]], None]:
    """Return a change that sets one value of the parts."""

    def change(parts: dict[str, Any]) -> None:
        target = parts
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value

    return change


def _control(**fields: Any) -> Callable[[dict[str, Any]], None]:
    """Return a change that rewrites the first control."""

    def change(parts: dict[str, Any]) -> None:
        parts["controls"][0].update(fields)

    return change


@pytest.mark.parametrize(
    ("code", "change"),
    [
        ("eligibility-publication-incomplete", _set(("blocks", "publication", "complete"), False)),
        ("eligibility-headers-incomplete", _set(("blocks", "headers", "complete"), False)),
        ("eligibility-surfaces-incomplete", _set(("blocks", "surfaces", "complete"), False)),
        ("eligibility-release-incomplete", _set(("blocks", "release", "complete"), False)),
        ("eligibility-release-scope-unknown", _set(("blocks", "release", "state"), "unknown")),
        (
            "eligibility-historical-assessment",
            _set(("blocks", "release", "reasons"), [{"code": "release-historical"}]),
        ),
        ("eligibility-coverage-unknown", _set(("blocks", "surfaces", "visibility"), "unknown")),
        ("eligibility-applicability-unknown", _control(applicability="unknown")),
        (
            "eligibility-claim-missing",
            _control(applicability="applicable", reasons=[{"code": "no-claim"}]),
        ),
        ("eligibility-control-not-passed", _control(applicability="applicable", status="check")),
    ],
)
def test_each_blocker_blocks_alone(
    audited: tuple[dict[str, Any], Tier0Result],
    code: str,
    change: Callable[[dict[str, Any]], None],
) -> None:
    """Show one condition, changed back, as its own blocker beside the signing authority."""
    result, tier0 = audited
    parts = _settled(result)
    change(parts)
    assert _codes(False, tier0, parts) == [code, D10]


def test_a_gap_and_an_unpassed_control_both_block(
    audited: tuple[dict[str, Any], Tier0Result],
) -> None:
    """Report a contradicted applicable control as a gap and as not passed."""
    result, tier0 = audited
    parts = _settled(result)
    _control(applicability="applicable", status="gap")(parts)
    assert _codes(False, tier0, parts) == [
        "eligibility-control-gap",
        "eligibility-control-not-passed",
        D10,
    ]


def test_a_dry_run_and_an_open_tier0_row_each_block(
    audited: tuple[dict[str, Any], Tier0Result],
) -> None:
    """Block a dry run, and a Tier 0 row that is neither y nor n/a, but never n/a itself."""
    result, tier0 = audited
    parts = _settled(result)
    assert _codes(True, tier0, parts) == ["eligibility-dry-run", D10]
    row = tier0.cells[0][0]
    for status, expected in (("n/a", [D10]), ("gap", ["eligibility-tier0-rows-open", D10])):
        varied = tier0_result_for(tier0.commit_sha, {row: status})
        assert _codes(False, varied, parts) == expected

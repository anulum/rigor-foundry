# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the surfaces block of a standards audit
"""Report public surfaces, advertised claims not yet done and R41 over real committed trees."""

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
    TIER0_PROFILE_BYTES,
    TIER0_PROFILE_SHA256,
    compile_pack,
    profile,
    registry_bytes,
    tier0_result_for,
)

from rigor_foundry.cli import main
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.settings_snapshot import TIER0_SNAPSHOT_SCHEMA
from rigor_foundry.standards_applicability import parse_repository_profile
from rigor_foundry.standards_audit import StandardsInputs, audit_standards
from rigor_foundry.standards_surface_policy import (
    PUBLIC_SURFACE_POLICY_SHA256,
    packaged_surface_policy,
)
from rigor_foundry.standards_surfaces import SurfaceClaim, evaluate_surfaces
from rigor_foundry.tier0_repository import (
    CommittedTree,
    RemoteFacts,
    RepoKind,
    read_committed_tree,
)
from rigor_foundry.version import __version__

VENDOR = "Clau" + "de"
ROOT = Path(__file__).resolve().parents[1]
PUBLIC = RemoteFacts(present=True, visibility="public")
PRIVATE = RemoteFacts(present=True, visibility="private")
README = "\n".join(
    [
        "# Demo",
        "",
        "| Standard | Status |",
        "|---|---|",
        "| ALPHA | planned |",
        "  | BETA | aligned |",
        "| BETA-NEXT | aligned |",
        "| GAMMA | implements |",
        "| one | Meets ALPHA. |",
        "| two | Meets BETA.1 |",
        "",
        "ALPHA is planned, said in prose | with a pipe.",
        f"Written with {VENDOR}.",
        "",
        "Standard | Status",
        ":--- | ---:",
        "BETA | aligned",
        "# Heading after the table | ALPHA",
        "",
    ]
)
CLAIMS = (
    SurfaceClaim("ALPHA", "planned", False, ("not-promoted",)),
    SurfaceClaim("BETA", "aligned", False, ("not-promoted",)),
    SurfaceClaim("GAMMA", "implements", True, ("resolver-unavailable",)),
    SurfaceClaim("DELTA", "certified", True, ()),
)
DATA = registry_bytes()
DIGEST = hashlib.sha256(DATA).hexdigest()
NOW = datetime(2026, 7, 2, 12, tzinfo=UTC)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@pytest.fixture
def tree(tmp_path: Path) -> CommittedTree:
    """Return a committed repository whose only file is the README above."""
    repository = GitRepository.create(tmp_path / "demo")
    (repository.root / ".gitignore").unlink()
    repository.write_text("README.md", README)
    repository.commit()
    return read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)


def _block(
    tree: CommittedTree, remote: RemoteFacts, claims: Any = CLAIMS, repository: str = "demo"
) -> dict[str, Any]:
    """Return the surfaces block after a JSON round trip."""
    block = evaluate_surfaces(
        tree, remote=remote, repository=repository, claims=claims, policy=packaged_surface_policy()
    )
    loaded: dict[str, Any] = json.loads(json.dumps(block))
    return loaded


def _codes(block: dict[str, Any]) -> list[str]:
    """Return a block's reason codes."""
    return [reason["code"] for reason in block["reasons"]]


R41 = [
    {"standard_id": "DELTA", "status": "certified", "has_test_evidence": True, "reasons": []},
    {
        "standard_id": "GAMMA",
        "status": "implements",
        "has_test_evidence": False,
        "reasons": ["resolver-unavailable"],
    },
]


def test_a_public_repository_is_scanned_whole_and_never_complete(tree: CommittedTree) -> None:
    """Enumerate every tracked file, report refused lines, listed claims not done and R41."""
    block = _block(tree, PUBLIC)
    assert block["policy_sha256"] == PUBLIC_SURFACE_POLICY_SHA256
    assert block["rigor_version"] == __version__
    assert (block["visibility"], block["visibility_authenticated"]) == ("public", False)
    assert block["enumerated"] == len(tree.files) == 1
    assert block["findings"] == [
        {"rule": "vendor-or-model-identity", "path": "README.md", "line": 13}
    ]
    assert block["pending_exceptions"] == []
    assert block["planned_claims"] == [
        {"standard_id": "ALPHA", "status": "planned", "path": "README.md", "line": 5},
        {"standard_id": "ALPHA", "status": "planned", "path": "README.md", "line": 9},
        {"standard_id": "BETA", "status": "aligned", "path": "README.md", "line": 6},
        {"standard_id": "BETA", "status": "aligned", "path": "README.md", "line": 17},
    ]
    assert block["r41"] == R41
    assert block["complete"] is False
    assert _codes(block) == [
        "surfaces-visibility-unauthenticated",
        "surfaces-inventory-absent",
        "surfaces-policy-findings",
        "surfaces-planned-claims",
        "surfaces-r41-test-evidence-missing",
    ]


def test_a_private_repository_still_requires_test_evidence_and_scans_nothing(
    tree: CommittedTree,
) -> None:
    """Scan no tracked file of a private repository, and still require test evidence."""
    block = _block(tree, PRIVATE)
    assert (block["visibility"], block["enumerated"]) == ("private", 0)
    assert (block["findings"], block["planned_claims"]) == ([], [])
    assert block["r41"] == R41
    assert _codes(block) == [
        "surfaces-visibility-unauthenticated",
        "surfaces-inventory-absent",
        "surfaces-r41-test-evidence-missing",
    ]


@pytest.mark.parametrize(
    "remote",
    [
        RemoteFacts(),
        RemoteFacts(present=True, visibility="internal"),
        RemoteFacts(visibility="public"),
    ],
)
def test_without_a_known_visibility_the_coverage_is_unknown(
    tree: CommittedTree, remote: RemoteFacts
) -> None:
    """Treat a missing mirror, or a visibility other than public or private, as unknown."""
    block = _block(tree, remote, claims=[SurfaceClaim("DELTA", "certified", True, ())])
    assert (block["visibility"], block["enumerated"], block["findings"]) == ("unknown", 0, [])
    assert _codes(block) == ["surfaces-visibility-unknown", "surfaces-inventory-absent"]


def test_a_pending_exception_keeps_the_block_incomplete_and_visible() -> None:
    """Show the lines RIGOR's own pending exception admits, and why the block is incomplete."""
    tree = read_committed_tree(_runner(), "rigor-foundry", ROOT, RepoKind.FLAGSHIP)
    block = _block(tree, PUBLIC, claims=(), repository="rigor-foundry")
    pending = block["pending_exceptions"]
    assert pending
    assert {item["path"] for item in pending} == {"docs/assets/rigor_foundry_repo_header.png"}
    assert block["findings"] == []
    codes = [reason["code"] for reason in block["reasons"]]
    assert codes == [
        "surfaces-visibility-unauthenticated",
        "surfaces-inventory-absent",
        "surfaces-exceptions-pending",
    ]


def test_a_path_that_is_not_utf8_keeps_the_block_incomplete(tmp_path: Path) -> None:
    """Say that a tracked path cannot be named as text, though its bytes are scanned."""
    repository = GitRepository.create(tmp_path / "demo")
    (repository.root / ".gitignore").unlink()
    repository.write_bytes("a\udcff.md", b"plain\n")
    repository.commit()
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    public = _block(tree, PUBLIC, claims=())
    assert _codes(public) == [
        "surfaces-visibility-unauthenticated",
        "surfaces-inventory-absent",
        "surfaces-path-not-utf8",
    ]
    assert "surfaces-path-not-utf8" not in _codes(_block(tree, PRIVATE, claims=()))


def _inputs(tree: CommittedTree, remote: RemoteFacts) -> StandardsInputs:
    """Return dry-run audit inputs over the test registry, with the snapshot's remote facts."""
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
        dry_run=True,
        audited_at=NOW,
        remote=remote,
    )


def test_the_audit_reports_surfaces_and_never_eligibility(tree: CommittedTree) -> None:
    """Join the surfaces block and the eligibility block to a real audit result."""
    result = json.loads(json.dumps(audit_standards(_inputs(tree, PUBLIC))))
    surfaces = result["surfaces"]
    assert (surfaces["visibility"], surfaces["enumerated"]) == ("public", 1)
    assert surfaces["findings"] == [
        {"rule": "vendor-or-model-identity", "path": "README.md", "line": 13}
    ]
    assert result["eligibility"]["eligible"] is False
    codes = [blocker["code"] for blocker in result["eligibility"]["blockers"]]
    assert codes[0] == "eligibility-dry-run"
    assert codes[-1] == "eligibility-pack-signing-authority-absent"
    assert "eligibility-surfaces-incomplete" in codes
    unknown = json.loads(json.dumps(audit_standards(_inputs(tree, RemoteFacts()))))
    assert unknown["surfaces"]["visibility"] == "unknown"


def test_the_command_reads_the_visibility_from_the_snapshot(
    tmp_path: Path, tree: CommittedTree
) -> None:
    """Carry the snapshot's remote facts from the Tier 0 run into the surfaces block."""
    files = {
        "standards.json": DATA,
        "tier0-profile.json": TIER0_PROFILE_BYTES,
        "core.json": json.dumps(compile_pack("core")).encode(),
        "domain.json": json.dumps(compile_pack("domain")).encode(),
        "snapshot.json": json.dumps(
            {
                "schema_version": TIER0_SNAPSHOT_SCHEMA,
                "remote": {"present": True, "visibility": "public"},
            }
        ).encode(),
    }
    for name, content in files.items():
        (tmp_path / name).write_bytes(content)
    out = tmp_path / "result.json"
    command = [
        "standards-audit",
        "--profile",
        str(tmp_path / "tier0-profile.json"),
        "--profile-sha256",
        TIER0_PROFILE_SHA256,
        "--repository",
        str(tree.path),
        "--name",
        "demo",
        "--snapshot",
        str(tmp_path / "snapshot.json"),
        "--registry",
        str(tmp_path / "standards.json"),
        "--registry-sha256",
        DIGEST,
        "--pack",
        str(tmp_path / "core.json"),
        "--pack",
        str(tmp_path / "domain.json"),
        "--dry-run",
        "--out",
        str(out),
    ]
    assert main(command) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert (result["surfaces"]["visibility"], result["surfaces"]["enumerated"]) == ("public", 1)
    assert result["eligibility"]["eligible"] is False

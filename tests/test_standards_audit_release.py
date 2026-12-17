# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the standards audit's release block over a real release
"""Report the R02 release gate in the standards audit and through the command."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from signing_fixtures import trust_store
from standards_release_support import (
    assets,
    build_repository,
    bundle_line,
    digest,
    gh_record,
    packet,
    root,
    scope,
)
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
from rigor_foundry.standards_applicability import parse_repository_profile
from rigor_foundry.standards_audit import StandardsAuditError, StandardsInputs, audit_standards
from rigor_foundry.standards_release import PinnedInput, ReleaseInputs
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

DATA = registry_bytes()
DIGEST = hashlib.sha256(DATA).hexdigest()
NOW = datetime(2026, 12, 17, 6, tzinfo=UTC)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@pytest.fixture
def tree(tmp_path: Path) -> CommittedTree:
    """Return ``pypa/build`` at its real tag ``1.4.4``."""
    return read_committed_tree(
        _runner(), "build", build_repository(tmp_path / "build"), RepoKind.FLAGSHIP
    )


def _inputs(
    tree: CommittedTree, release: ReleaseInputs | None, *, dry_run: bool = True
) -> StandardsInputs:
    """Return complete audit inputs for the real release's commit."""
    return StandardsInputs(
        tier0=tier0_result_for(tree.revision, repository="build"),
        tree=tree,
        registry_data=DATA,
        registry_sha256=DIGEST,
        packs=[compile_pack("core"), compile_pack("domain")],
        profile=parse_repository_profile(profile(repository="build")),
        profile_sha256="2" * 64,
        trust_store=trust_store("trusted-key"),
        decision_digests=frozenset(),
        dry_run=dry_run,
        audited_at=NOW,
        release=release,
    )


def _pinned_release() -> ReleaseInputs:
    """Return every real release input, each pinned by its own digest."""
    return ReleaseInputs(
        scope=PinnedInput(scope(), digest(scope())),
        verification=PinnedInput(packet(), digest(packet())),
        assets=PinnedInput(assets(), digest(assets())),
        gh_record=PinnedInput(gh_record(), digest(gh_record())),
        root=PinnedInput(root(), digest(root())),
        bundles=(bundle_line(),),
    )


def _release(inputs: StandardsInputs) -> Any:
    """Return the audit's release block after a JSON round trip."""
    return json.loads(json.dumps(audit_standards(inputs)))["release"]


def test_without_release_inputs_the_gate_says_the_scope_is_missing(tree: CommittedTree) -> None:
    """Report the gate unassessed and incomplete when nothing is supplied."""
    block = _release(_inputs(tree, None))
    assert (block["complete"], block["assessed"]) == (False, False)
    assert [reason["code"] for reason in block["reasons"]] == [
        "release-scope-missing",
        "release-positive-path-unproven",
    ]


def test_a_dry_run_reads_the_real_release_through_the_gate(tree: CommittedTree) -> None:
    """Verify the real release in a dry run and still report it incomplete."""
    block = _release(_inputs(tree, _pinned_release()))
    assert (block["complete"], block["assessed"], block["classification"]) == (
        False,
        True,
        ["inline"],
    )


def test_a_release_pin_outside_a_dry_run_is_refused(tree: CommittedTree) -> None:
    """Refuse every release pin outside a dry run, since RIGOR pins none yet."""
    with pytest.raises(StandardsAuditError, match="the release scope record") as refused:
        audit_standards(_inputs(tree, _pinned_release(), dry_run=False))
    for name in ("the gh verification record", "the Sigstore root"):
        assert name in str(refused.value)


def _command(tmp_path: Path, tree: CommittedTree, *extra: str) -> list[str]:
    """Return a dry-run standards-audit command over the real release's commit."""
    files = {
        "standards.json": DATA,
        "tier0-profile.json": TIER0_PROFILE_BYTES,
        "core.json": json.dumps(compile_pack("core")).encode(),
        "domain.json": json.dumps(compile_pack("domain")).encode(),
        "scope.json": scope(),
        "packet.json": packet(),
        "assets.json": assets(),
        "gh.json": gh_record(),
        "root.json": root(),
        "bundle.jsonl": bundle_line(),
    }
    for name, content in files.items():
        (tmp_path / name).write_bytes(content)
    return [
        "standards-audit",
        "--profile",
        str(tmp_path / "tier0-profile.json"),
        "--profile-sha256",
        TIER0_PROFILE_SHA256,
        "--repository",
        str(tree.path),
        "--name",
        "build",
        "--registry",
        str(tmp_path / "standards.json"),
        "--registry-sha256",
        DIGEST,
        "--pack",
        str(tmp_path / "core.json"),
        "--pack",
        str(tmp_path / "domain.json"),
        "--dry-run",
        *extra,
    ]


def test_the_command_reads_every_release_input(tmp_path: Path, tree: CommittedTree) -> None:
    """Read the scope, packet, assets, gh record, root and bundle from files."""
    out = tmp_path / "result.json"
    command = _command(
        tmp_path,
        tree,
        "--release-scope",
        str(tmp_path / "scope.json"),
        "--release-verification",
        str(tmp_path / "packet.json"),
        "--release-assets",
        str(tmp_path / "assets.json"),
        "--gh-verification-record",
        str(tmp_path / "gh.json"),
        "--sigstore-root",
        str(tmp_path / "root.json"),
        "--sigstore-root-sha256",
        digest(root()),
        "--release-bundle",
        str(tmp_path / "bundle.jsonl"),
        "--out",
        str(out),
    )
    assert main(command) == 0
    block = json.loads(out.read_text(encoding="utf-8"))["release"]
    assert (block["assessed"], block["complete"]) == (True, False)
    assert block["inputs"]["sigstore_root"] == [digest(root()), True]
    assert block["inputs"]["release_scope"] == [digest(scope()), False]


def test_the_command_refuses_a_pin_without_its_input(
    tmp_path: Path, tree: CommittedTree, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse a release pin that names no input."""
    assert main(_command(tmp_path, tree, "--release-scope-sha256", "0" * 64)) == 2
    assert "--release-scope-sha256 names no --release-scope" in capsys.readouterr().err

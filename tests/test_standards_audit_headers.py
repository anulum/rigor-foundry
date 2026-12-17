# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the standards audit's header years over an admitted base
"""Compare header years only against a base a pinned record selects, never a tag."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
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
from test_standards_base import pr_record, release_record
from test_standards_headers import header

from rigor_foundry.cli import main
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_applicability import parse_repository_profile
from rigor_foundry.standards_audit import (
    StandardsAuditError,
    StandardsBase,
    StandardsInputs,
    audit_standards,
)
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

DATA = registry_bytes()
DIGEST = hashlib.sha256(DATA).hexdigest()
NOW = datetime(2026, 7, 2, 12, tzinfo=UTC)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@pytest.fixture
def history(tmp_path: Path) -> tuple[CommittedTree, dict[str, str]]:
    """Return a tip whose stale edit sits under a local lightweight tag, with its ids.

    ``v1.0.0`` is the annotated release. The next commit makes ``a.py`` stale and
    carries the lightweight tags ``v-local-only`` and ``v9.9.9``; the tip adds a
    current ``b.py``. A diff from either local tag would miss ``a.py``.
    """
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("a.py", header(2026))
    ids = {"release": repository.commit()}
    repository.git_command("tag", "-a", "v1.0.0", "-m", "release")
    ids["tag"] = repository.git_command("rev-parse", "v1.0.0").stdout.strip()
    repository.write_text("a.py", header(2025))
    ids["edit"] = repository.commit()
    repository.git_command("tag", "v-local-only")
    repository.git_command("tag", "v9.9.9")
    repository.write_text("b.py", header(2026))
    ids["tip"] = repository.commit()
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    return tree, ids


def _inputs(
    tree: CommittedTree, *bases: StandardsBase, dry_run: bool = True, at: datetime = NOW
) -> StandardsInputs:
    """Return complete audit inputs over the test registry with the given base records."""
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
        audited_at=at,
        bases=bases,
    )


def _pinned(data: bytes, *, pull_request: bool = False) -> StandardsBase:
    """Return a base record pinned by its own digest, as a dry run may pin it."""
    return StandardsBase(data, pull_request, hashlib.sha256(data).hexdigest())


def _headers(inputs: StandardsInputs) -> Any:
    """Return the audit's headers block after a JSON round trip, and check its input digest."""
    result = json.loads(json.dumps(audit_standards(inputs)))
    base = result["headers"]["base"]
    expected = None if base is None else base["record_sha256"]
    assert result["inputs"]["base_record_sha256"] == expected
    return result["headers"]


def _codes(block: Any) -> list[str]:
    """Return the block's reason codes."""
    return [reason["code"] for reason in block["reasons"]]


def test_without_a_base_record_the_header_years_are_unassessed(
    history: tuple[CommittedTree, dict[str, str]],
) -> None:
    """Report the missing base and check no file."""
    tree, _ids = history
    block = _headers(_inputs(tree))
    assert (block["assessed"], block["complete"], block["checked_files"]) == (False, False, 0)
    assert _codes(block) == ["base-missing"]


def test_local_tags_cannot_shrink_the_comparison(
    history: tuple[CommittedTree, dict[str, str]],
) -> None:
    """Compare against the recorded release, so the stale edit under the local tags is found."""
    tree, ids = history
    data = release_record(release_commit=ids["release"], tip_commit=ids["tip"])
    block = _headers(_inputs(tree, _pinned(data)))
    assert block["base"]["admitted"] is True
    assert block["base"]["pinned"] is True
    assert block["changed_files"] == 2
    assert [(item["path"], item["code"]) for item in block["findings"]] == [
        ("a.py", "header-stale-year")
    ]
    assert tree.changed_files(ids["edit"]) == ("b.py",)


def test_attributes_outside_the_commit_change_nothing(
    history: tuple[CommittedTree, dict[str, str]],
) -> None:
    """Find the same stale header when worktree or local attributes call the file binary."""
    tree, ids = history
    data = release_record(release_commit=ids["release"], tip_commit=ids["tip"])
    clean = _headers(_inputs(tree, _pinned(data)))
    (tree.path / ".gitattributes").write_text("a.py binary\n", encoding="utf-8")
    (tree.path / ".git" / "info").mkdir(exist_ok=True)
    (tree.path / ".git" / "info" / "attributes").write_text("a.py -diff\n", encoding="utf-8")
    dirty = _headers(_inputs(tree, _pinned(data)))
    assert dirty == clean
    assert [(item["path"], item["code"]) for item in dirty["findings"]] == [
        ("a.py", "header-stale-year")
    ]
    assert dirty["checked_files"] == 2


def test_a_tag_object_is_refused_where_its_commit_is_admitted(
    history: tuple[CommittedTree, dict[str, str]],
) -> None:
    """Refuse the annotated tag's own id as a base and admit the commit it peels to."""
    tree, ids = history
    tagged = release_record(release_commit=ids["tag"], tip_commit=ids["tip"])
    assert _codes(_headers(_inputs(tree, _pinned(tagged)))) == ["base-not-a-commit"]
    peeled = release_record(release_commit=ids["release"], tip_commit=ids["tip"])
    assert _headers(_inputs(tree, _pinned(peeled)))["assessed"] is True


@pytest.mark.parametrize(
    ("record", "code"),
    [
        ({"head_commit": "edit", "base_commit": "release"}, "base-tip-mismatch"),
        ({"head_commit": "tip", "base_commit": "tip"}, "base-is-tip"),
        (
            {"head_commit": "tip", "base_commit": "release", "repository": "x"},
            "base-other-repository",
        ),
    ],
)
def test_a_pull_request_record_for_another_head_or_base_is_unassessed(
    history: tuple[CommittedTree, dict[str, str]], record: dict[str, str], code: str
) -> None:
    """Leave the comparison unassessed for a moved head, the tip itself or another repository."""
    tree, ids = history
    values = {key: ids.get(value, value) for key, value in record.items()}
    data = pr_record(**values)
    block = _headers(_inputs(tree, _pinned(data, pull_request=True)))
    assert (block["assessed"], _codes(block)) == (False, [code])
    assert block["base"]["kind"] == "pull-request"


def test_one_base_record_only_and_each_with_its_own_pin(
    history: tuple[CommittedTree, dict[str, str]],
) -> None:
    """Refuse two records, an unpinned record outside a dry run and a record off its pin."""
    tree, ids = history
    release = release_record(release_commit=ids["release"], tip_commit=ids["tip"])
    pull = pr_record(base_commit=ids["release"], head_commit=ids["tip"])
    with pytest.raises(StandardsAuditError, match="supply one base record"):
        audit_standards(_inputs(tree, _pinned(release), _pinned(pull, pull_request=True)))
    with pytest.raises(StandardsAuditError, match="the release base record"):
        audit_standards(_inputs(tree, _pinned(release), dry_run=False))
    with pytest.raises(StandardsAuditError, match="the pull-request base record"):
        audit_standards(_inputs(tree, _pinned(pull, pull_request=True), dry_run=False))
    off_pin = StandardsBase(release, False, "0" * 64)
    with pytest.raises(StandardsAuditError, match="does not have its pinned digest"):
        audit_standards(_inputs(tree, off_pin))
    with pytest.raises(ValueError, match="release base record must have exactly"):
        audit_standards(_inputs(tree, StandardsBase(pull)))


def test_a_record_without_a_pin_only_diagnoses(
    history: tuple[CommittedTree, dict[str, str]],
) -> None:
    """Check the files against an unpinned base but never complete the block.

    RIGOR pins no record yet, so a record supplied without a pin matches RIGOR's
    own ``None`` and is not refused; it has no authority.
    """
    tree, ids = history
    data = release_record(release_commit=ids["release"], tip_commit=ids["tip"])
    block = _headers(_inputs(tree, StandardsBase(data)))
    assert block["assessed"] is True
    assert _codes(block) == ["base-not-pinned", "header-years"]


def test_the_header_year_turns_at_utc_midnight_without_any_assessment(
    history: tuple[CommittedTree, dict[str, str]],
) -> None:
    """Take 2027 from an instant that is still 2026 in its own offset, with no assessments."""
    tree, ids = history
    data = release_record(release_commit=ids["release"], tip_commit=ids["tip"])
    west = datetime(2026, 12, 31, 23, 30, tzinfo=timezone(timedelta(hours=-1)))
    inputs = _inputs(tree, _pinned(data), at=west)
    assert inputs.assessments is None
    block = _headers(inputs)
    assert block["year"] == 2027
    assert [(item["path"], item["code"]) for item in block["findings"]] == [
        ("a.py", "header-stale-year"),
        ("b.py", "header-stale-year"),
    ]
    assert _headers(replace(inputs, audited_at=NOW))["year"] == 2026


def _command(tmp_path: Path, tree: CommittedTree, *extra: str) -> list[str]:
    """Return a dry-run standards-audit command over the test inputs."""
    files = {
        "standards.json": DATA,
        "tier0-profile.json": TIER0_PROFILE_BYTES,
        "core.json": json.dumps(compile_pack("core")).encode(),
        "domain.json": json.dumps(compile_pack("domain")).encode(),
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


def test_the_command_reads_one_base_record_and_its_pin(
    tmp_path: Path, history: tuple[CommittedTree, dict[str, str]]
) -> None:
    """Compare against a pinned release record at the command's own instant."""
    tree, ids = history
    data = release_record(release_commit=ids["release"], tip_commit=ids["tip"])
    (tmp_path / "release.json").write_bytes(data)
    out = tmp_path / "result.json"
    command = _command(
        tmp_path,
        tree,
        "--release-base",
        str(tmp_path / "release.json"),
        "--release-base-sha256",
        hashlib.sha256(data).hexdigest(),
        "--out",
        str(out),
    )
    assert main(command) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    audited = datetime.fromisoformat(result["inputs"]["audited_at"])
    assert result["headers"]["year"] == audited.astimezone(UTC).year
    assert result["headers"]["base"]["pinned"] is True
    assert result["inputs"]["base_record_sha256"] == hashlib.sha256(data).hexdigest()


def test_the_command_refuses_two_records_and_a_pin_without_its_record(
    tmp_path: Path,
    history: tuple[CommittedTree, dict[str, str]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject both record options together, and a pin that names no record."""
    tree, ids = history
    (tmp_path / "pr.json").write_bytes(
        pr_record(base_commit=ids["release"], head_commit=ids["tip"])
    )
    both = _command(tmp_path, tree, "--release-base", "x.json", "--pr-base", "pr.json")
    with pytest.raises(SystemExit) as raised:
        main(both)
    assert raised.value.code == 2
    assert "not allowed with argument" in capsys.readouterr().err
    for option in ("--release-base-sha256", "--pr-base-sha256"):
        assert main(_command(tmp_path, tree, option, "0" * 64)) == 2
        assert f"{option} names no" in capsys.readouterr().err
    pr_only = _command(tmp_path, tree, "--pr-base", str(tmp_path / "pr.json"))
    assert main([*pr_only, "--out", str(tmp_path / "pr-result.json")]) == 0
    result = json.loads((tmp_path / "pr-result.json").read_text(encoding="utf-8"))
    assert result["headers"]["base"]["kind"] == "pull-request"
    assert result["headers"]["base"]["pinned"] is False

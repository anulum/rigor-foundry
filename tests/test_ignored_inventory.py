# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ignored-inventory production-contract tests
"""Verify bounded ignored evidence through real Git repositories and public APIs."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest
from hang_guard import HANG_GUARD_SECONDS
from mount_namespace import bind_over, in_mount_namespace
from repository_audit_git_repository import GitRepository
from syscall_stop import StopRule, run_inspected, run_stopped

import rigor_foundry
from rigor_foundry.audit_primitives import canonical_digest
from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.git_provenance import GitRunner, GitTrustPolicy
from rigor_foundry.ignored_inventory import (
    IGNORED_INVENTORY_SCHEMA_VERSION,
    IgnoredCapture,
    IgnoredInventoryDeclaration,
    IgnoredInventoryEvidence,
    ignored_inventory_digest,
    parse_ignored_evidence_array,
    parse_ignored_inventory,
)
from rigor_foundry.models import AuditPolicy, AuditReport

_SENTINEL = "private-token-do-not-serialize"


def _declaration(
    evidence_id: str,
    path: str,
    capture: str = "presence",
) -> dict[str, str]:
    """Return one policy declaration document."""
    return {"evidence_id": evidence_id, "path": path, "capture": capture}


def test_policy_declarations_are_exact_sorted_unique_and_versioned() -> None:
    """Policy schema 1.2 rejects ambiguous or duplicate ignored-path declarations."""
    assert IGNORED_INVENTORY_SCHEMA_VERSION == "1.0"
    declarations = parse_ignored_inventory(
        [
            _declaration("cache", ".rigor/cache"),
            _declaration("state", ".rigor/state", "directory-sha256"),
            _declaration("token", ".rigor/token.txt", "file-sha256"),
        ]
    )
    assert declarations == (
        IgnoredInventoryDeclaration("cache", ".rigor/cache", "presence"),
        IgnoredInventoryDeclaration("state", ".rigor/state", "directory-sha256"),
        IgnoredInventoryDeclaration("token", ".rigor/token.txt", "file-sha256"),
    )
    policy = AuditPolicy(ignored_inventory=declarations)
    assert AuditPolicy.from_dict(policy.to_dict()) == policy
    invalid_declarations: tuple[object, ...] = (
        {},
        [{}],
        [_declaration("bad identifier!", ".rigor/token")],
        [_declaration("token", ".rigor/token", "unsupported")],
        [_declaration("token", "/tmp/token")],
        [_declaration("token", "../token")],
        [_declaration("token", ".rigor/*.txt")],
        [_declaration("token", ".rigor/./token")],
        [_declaration("token", ".rigor/token\0suffix")],
        [_declaration("token", ".rigor/token\nsuffix")],
        [_declaration("token", ".rigor/other"), _declaration("token", ".rigor/token")],
        [_declaration("one", ".rigor/token"), _declaration("two", ".rigor/token")],
        [_declaration("z", ".rigor/z"), _declaration("a", ".rigor/a")],
    )
    for invalid in invalid_declarations:
        with pytest.raises(ValueError):
            parse_ignored_inventory(invalid)

    with pytest.raises(ValueError):
        IgnoredInventoryDeclaration("bad identifier!", ".rigor/state", "presence")
    with pytest.raises(ValueError):
        IgnoredInventoryDeclaration("state", "../state", "presence")
    with pytest.raises(ValueError):
        IgnoredInventoryDeclaration(
            "state",
            ".rigor/state",
            cast(IgnoredCapture, "unsupported"),
        )


def test_public_scan_collects_bounded_file_directory_missing_and_symlink_evidence(
    tmp_path: Path,
) -> None:
    """A real scan records only declared metadata and never ignored content or link targets."""
    repository = GitRepository.create(tmp_path / "repository")
    declarations = [
        _declaration("directory", ".rigor/evidence"),
        _declaration("directory-digest", ".rigor/tree", "directory-sha256"),
        _declaration("directory-fifo", ".rigor/fifo-directory", "directory-sha256"),
        _declaration("directory-regular", ".rigor/not-directory", "directory-sha256"),
        _declaration("directory-sha", ".rigor/evidence-sha", "file-sha256"),
        _declaration("fifo", ".rigor/fifo"),
        _declaration("fifo-sha", ".rigor/fifo-sha", "file-sha256"),
        _declaration("file", ".rigor/evidence/secret.txt", "file-sha256"),
        _declaration("missing", ".rigor/missing.txt"),
        _declaration("missing-parent", ".rigor/absent/child.txt"),
        _declaration("symlink", ".rigor/link"),
        _declaration("unsafe-parent", ".rigor/escape/secret.txt"),
    ]
    repository.write_policy(ignored_inventory=declarations)
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    repository.write_text(".rigor/evidence/secret.txt", _SENTINEL)
    repository.write_bytes(".rigor/tree/alpha.txt", b"alpha")
    repository.write_bytes(".rigor/tree/nested/beta.bin", b"\x00\xff")
    (repository.root / ".rigor/tree/empty").mkdir()
    repository.write_text(".rigor/not-directory", "regular")
    (repository.root / ".rigor/evidence-sha").mkdir()
    repository.symlink(".rigor/link", "/tmp/never-serialise-this-target")
    repository.symlink(".rigor/escape", "/tmp")
    os.mkfifo(repository.root / ".rigor/fifo")
    os.mkfifo(repository.root / ".rigor/fifo-directory")
    os.mkfifo(repository.root / ".rigor/fifo-sha")

    report = rigor_foundry.scan_repository(repository.root)
    evidence = {item.evidence_id: item for item in report.ignored_inventory_evidence}
    assert evidence["directory"].observed_kind == "directory"
    expected_manifest = {
        "schema_version": "1.0",
        "entries": [
            {
                "path_bytes_hex": b"alpha.txt".hex(),
                "kind": "regular-file",
                "byte_size": 5,
                "content_sha256": hashlib.sha256(b"alpha").hexdigest(),
            },
            {"path_bytes_hex": b"empty".hex(), "kind": "directory"},
            {"path_bytes_hex": b"nested".hex(), "kind": "directory"},
            {
                "path_bytes_hex": b"nested/beta.bin".hex(),
                "kind": "regular-file",
                "byte_size": 2,
                "content_sha256": hashlib.sha256(b"\x00\xff").hexdigest(),
            },
        ],
    }
    assert evidence["directory-digest"] == IgnoredInventoryEvidence(
        "directory-digest",
        ".rigor/tree",
        "directory-sha256",
        "observed",
        "directory",
        7,
        canonical_digest(expected_manifest),
        "observed",
    )
    assert evidence["directory-fifo"].reason == "not-regular-file"
    assert evidence["directory-regular"].reason == "not-regular-file"
    assert evidence["directory-sha"].reason == "not-regular-file"
    assert evidence["fifo"].observed_kind == "other"
    assert evidence["fifo-sha"].reason == "not-regular-file"
    assert evidence["file"] == IgnoredInventoryEvidence(
        "file",
        ".rigor/evidence/secret.txt",
        "file-sha256",
        "observed",
        "regular-file",
        len(_SENTINEL.encode()),
        hashlib.sha256(_SENTINEL.encode()).hexdigest(),
        "observed",
    )
    assert evidence["missing"].status == "missing"
    assert evidence["missing-parent"].reason == "missing-parent"
    assert evidence["symlink"].status == "unavailable"
    assert evidence["symlink"].reason == "symlink"
    assert evidence["unsafe-parent"].reason == "unsafe-parent"
    assert report.ignored_inventory_digest == ignored_inventory_digest(
        report.ignored_inventory_evidence
    )
    serialised = report.to_json()
    markdown = rigor_foundry.report_markdown(report)
    assert _SENTINEL not in serialised
    assert _SENTINEL not in markdown
    assert "never-serialise-this-target" not in serialised
    assert "never-serialise-this-target" not in markdown
    assert "Ignored inventory" in markdown
    assert AuditReport.from_dict(json.loads(serialised)) == report


def test_evidence_parser_rejects_contradictory_or_unbounded_records() -> None:
    """Public evidence parsing rejects every contradictory bounded-field relation."""
    base: dict[str, object] = {
        "schema_version": "1.0",
        "evidence_id": "state",
        "path": ".rigor/state",
        "capture": "presence",
        "status": "missing",
        "observed_kind": None,
        "byte_size": None,
        "content_sha256": None,
        "reason": "missing",
    }
    mutations: tuple[dict[str, object], ...] = (
        {"extra": "field"},
        {"schema_version": "0.9"},
        {"status": "unknown"},
        {"observed_kind": "symlink"},
        {"observed_kind": []},
        {"byte_size": True},
        {"content_sha256": "not-a-digest"},
        {"reason": []},
        {"reason": "arbitrary"},
        {"observed_kind": "directory"},
        {"status": "observed"},
        {"status": "observed", "observed_kind": "regular-file"},
        {
            "status": "observed",
            "observed_kind": "directory",
            "capture": "file-sha256",
        },
        {"content_sha256": "a" * 64},
        {
            "status": "observed",
            "observed_kind": "directory",
            "content_sha256": "a" * 64,
        },
        {
            "status": "observed",
            "observed_kind": "directory",
            "capture": "directory-sha256",
            "byte_size": 1,
            "reason": "observed",
        },
        {
            "status": "observed",
            "observed_kind": "regular-file",
            "capture": "directory-sha256",
            "byte_size": 1,
            "content_sha256": "a" * 64,
            "reason": "observed",
        },
        {
            "status": "unavailable",
            "reason": "inaccessible",
            "byte_size": 1,
        },
        {
            "status": "unavailable",
            "reason": "not-regular-file",
        },
        {
            "status": "observed",
            "observed_kind": "regular-file",
            "reason": "observed",
        },
        {
            "status": "observed",
            "observed_kind": "regular-file",
            "capture": "file-sha256",
            "byte_size": 1,
            "reason": "observed",
        },
        {
            "status": "observed",
            "observed_kind": "regular-file",
            "byte_size": 1,
            "content_sha256": "a" * 64,
            "reason": "observed",
        },
    )
    for mutation in mutations:
        value = {**base, **mutation}
        with pytest.raises(ValueError):
            IgnoredInventoryEvidence.from_dict(value, 0)
    with pytest.raises(ValueError):
        IgnoredInventoryEvidence(
            "state",
            ".rigor/state",
            "presence",
            "missing",
            None,
            None,
            None,
            "observed",
        )


def test_evidence_array_requires_canonical_order_and_unique_declarations() -> None:
    """Durable evidence arrays cannot reorder or duplicate declaration identities."""
    first = IgnoredInventoryEvidence(
        "first",
        ".rigor/first",
        "presence",
        "missing",
        None,
        None,
        None,
        "missing",
    ).to_dict()
    second = IgnoredInventoryEvidence(
        "second",
        ".rigor/second",
        "presence",
        "missing",
        None,
        None,
        None,
        "missing",
    ).to_dict()
    parsed = parse_ignored_evidence_array([first, second])
    assert tuple(item.evidence_id for item in parsed) == ("first", "second")
    with pytest.raises(ValueError, match="must be an array"):
        parse_ignored_evidence_array({})
    with pytest.raises(ValueError, match="must be sorted"):
        parse_ignored_evidence_array([second, first])
    with pytest.raises(ValueError, match="evidence_id values must be unique"):
        parse_ignored_evidence_array([first, {**first, "path": ".rigor/other"}])
    with pytest.raises(ValueError, match="paths must be unique"):
        parse_ignored_evidence_array([first, {**second, "path": ".rigor/first"}])
    with pytest.raises(ValueError):
        IgnoredInventoryEvidence(
            "state",
            ".rigor/state",
            "presence",
            "observed",
            "directory",
            1,
            None,
            "observed",
        )


def test_public_scan_rejects_tracked_and_nonignored_declarations(tmp_path: Path) -> None:
    """Declarations cannot smuggle tracked or ordinary unignored repository paths."""
    tracked = GitRepository.create(tmp_path / "tracked")
    tracked.write_policy(ignored_inventory=[_declaration("owner", "src/pkg/module.py")])
    tracked.write_text("src/pkg/module.py", "VALUE = 1\n")
    tracked.commit()
    with pytest.raises(ValueError, match="is tracked"):
        rigor_foundry.scan_repository(tracked.root)

    unignored = GitRepository.create(tmp_path / "unignored")
    unignored.write_policy(ignored_inventory=[_declaration("runtime", "runtime/state.json")])
    unignored.write_text("src/pkg/module.py", "VALUE = 1\n")
    unignored.commit()
    with pytest.raises(ValueError, match="is not ignored"):
        rigor_foundry.scan_repository(unignored.root)


def test_directory_digest_changes_for_exact_ignored_content_mutation(tmp_path: Path) -> None:
    """A real ignored-tree mutation changes both evidence and report identities."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state", "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    repository.write_text(".rigor/state/value.txt", "before\n")
    before = rigor_foundry.scan_repository(repository.root)
    repository.write_text(".rigor/state/value.txt", "after\n")
    after = rigor_foundry.scan_repository(repository.root)
    assert before.ignored_inventory_digest != after.ignored_inventory_digest
    assert before.report_digest != after.report_digest


@pytest.mark.parametrize(
    ("entry_kind", "expected_reason"),
    [
        ("symlink", "symlink"),
        ("fifo", "not-regular-file"),
        ("hardlink", "multiple-links"),
    ],
)
def test_directory_digest_rejects_unsafe_nested_entry_kinds(
    tmp_path: Path,
    entry_kind: str,
    expected_reason: str,
) -> None:
    """A declared tree never traverses links or reads special and multiply linked files."""
    repository = GitRepository.create(tmp_path / entry_kind)
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state", "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    state = repository.root / ".rigor/state"
    state.mkdir(parents=True)
    entry = state / "entry"
    if entry_kind == "symlink":
        entry.symlink_to(tmp_path / "outside")
    elif entry_kind == "fifo":
        os.mkfifo(entry)
    else:
        outside = tmp_path / "outside"
        outside.write_text("private", encoding="utf-8")
        os.link(outside, entry)
    evidence = rigor_foundry.scan_repository(repository.root).ignored_inventory_evidence[0]
    assert evidence.status == "unavailable"
    assert evidence.reason == expected_reason


def test_directory_digest_canonically_hashes_non_utf8_entry_names(tmp_path: Path) -> None:
    """Manifest paths preserve arbitrary filesystem bytes without exposing raw names."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state", "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    state = repository.root / ".rigor/state"
    state.mkdir(parents=True)
    raw_path = os.fsencode(state) + b"/\xff"
    descriptor = os.open(raw_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        assert os.write(descriptor, b"value") == 5
    finally:
        os.close(descriptor)
    evidence = rigor_foundry.scan_repository(repository.root).ignored_inventory_evidence[0]
    manifest = {
        "schema_version": "1.0",
        "entries": [
            {
                "path_bytes_hex": "ff",
                "kind": "regular-file",
                "byte_size": 5,
                "content_sha256": hashlib.sha256(b"value").hexdigest(),
            }
        ],
    }
    assert evidence.content_sha256 == canonical_digest(manifest)


# Scans the repository and reports its first ignored-inventory evidence.
_SCAN_FIRST_EVIDENCE = """
import sys
from pathlib import Path

import rigor_foundry

evidence = rigor_foundry.scan_repository(Path(sys.argv[1])).ignored_inventory_evidence[0]
print(f"{evidence.status}|{evidence.reason}")
"""


# Scans the repository and reports its first ignored-inventory evidence with its size.
_SCAN_FIRST_EVIDENCE_WITH_SIZE = """
import sys
from pathlib import Path

import rigor_foundry

evidence = rigor_foundry.scan_repository(Path(sys.argv[1])).ignored_inventory_evidence[0]
print(f"{evidence.status}|{evidence.reason}|{evidence.byte_size}")
"""


def test_directory_digest_rejects_nested_directory_replacement(tmp_path: Path) -> None:
    """Replacing a nested directory after its read produces unavailable evidence.

    The scan runs in a child under strace, held on leaving its fifth ``fstat`` of
    the nested directory, the snapshot after its entries were read and just before
    the final check of its name; the test moves the real directory aside and puts
    an empty one in its place.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state", "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    nested = repository.root / ".rigor/state/nested"
    repository.write_text(".rigor/state/nested/value", "content")
    displaced = nested.with_name("nested-displaced")

    def replace_nested() -> None:
        nested.rename(displaced)
        nested.mkdir()

    completed = run_stopped(
        [sys.executable, "-c", _SCAN_FIRST_EVIDENCE, str(repository.root)],
        StopRule("fstat", nested, occurrence=5),
        replace_nested,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "unavailable|changed-while-read"
    assert (displaced / "value").read_text(encoding="utf-8") == "content"


def test_directory_digest_rejects_entry_inserted_during_manifest_read(tmp_path: Path) -> None:
    """A directory entry inserted before final enumeration invalidates the manifest.

    The scan runs in a child under strace, held on leaving the second
    ``getdents64`` of the declared directory, which ends its first
    enumeration; the test inserts a real entry, and the final enumeration
    differs from the first.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state", "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    state = repository.root / ".rigor/state"
    state.mkdir(parents=True)

    def insert() -> None:
        (state / "inserted").write_text("new", encoding="utf-8")

    completed = run_stopped(
        [sys.executable, "-c", _SCAN_FIRST_EVIDENCE, str(repository.root)],
        StopRule("getdents64", state, occurrence=2),
        insert,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "unavailable|changed-while-read"
    assert (state / "inserted").read_text(encoding="utf-8") == "new"


@pytest.mark.parametrize("blocked_name", ["state", "nested"])
def test_directory_digest_reports_inaccessible_directory_open(
    tmp_path: Path,
    blocked_name: str,
) -> None:
    """An inaccessible declared or nested directory yields bounded unavailable evidence.

    The selected directory really grants no permissions while the scan runs, so
    the kernel refuses to open it.
    """
    repository = GitRepository.create(tmp_path / blocked_name)
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state", "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    (repository.root / ".rigor/state/nested").mkdir(parents=True)
    blocked = repository.root / (
        ".rigor/state" if blocked_name == "state" else ".rigor/state/nested"
    )
    blocked.chmod(0)
    try:
        evidence = rigor_foundry.scan_repository(repository.root).ignored_inventory_evidence[0]
    finally:
        blocked.chmod(0o700)
    assert evidence.status == "unavailable"
    assert evidence.reason == "inaccessible"


def test_presence_capture_reports_missing_platform_primitive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A platform without final-entry path descriptors yields unavailable evidence."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(ignored_inventory=[_declaration("state", ".rigor/state")])
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    state = repository.root / ".rigor/state"
    state.parent.mkdir()
    os.mkfifo(state)
    monkeypatch.delattr(os, "O_PATH")
    evidence = rigor_foundry.scan_repository(repository.root).ignored_inventory_evidence[0]
    assert evidence.status == "unavailable"
    assert evidence.reason == "platform-unavailable"


def test_directory_digest_rejects_stale_initial_directory_identity(tmp_path: Path) -> None:
    """A stale pre-open directory identity cannot authenticate another tree.

    The scan runs in a child under strace, held on leaving its first status check
    of the declared name, which then names a decoy directory; the test moves the
    decoy away and renames another real directory to that name before the open.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state", "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    state = repository.root / ".rigor/state"
    other = repository.root / ".rigor/other"
    state.mkdir(parents=True)
    other.mkdir()
    (other / "value").write_text("other tree", encoding="utf-8")
    decoy = repository.root / ".rigor/decoy"

    def swap_in_another_tree() -> None:
        state.rename(decoy)
        other.rename(state)

    completed = run_stopped(
        [sys.executable, "-c", _SCAN_FIRST_EVIDENCE, str(repository.root)],
        StopRule("newfstatat", Path("state")),
        swap_in_another_tree,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "unavailable|changed-while-read"
    assert decoy.is_dir() and (state / "value").is_file()


def _past_the_entry_limit(directory: Path) -> None:
    """Fill a directory with one entry more than the real entry limit."""
    for index in range(10_001):
        (directory / f"entry-{index:05d}").write_bytes(b"")


def _past_the_byte_limit(directory: Path) -> None:
    """Write one sparse file one byte larger than the real byte limit."""
    with (directory / "large").open("wb") as stream:
        stream.truncate(128 * 1024 * 1024 + 1)


def _past_the_depth_limit(directory: Path) -> None:
    """Nest directories one level deeper than the real depth limit."""
    deepest = directory
    for _ in range(65):
        deepest = deepest / "level"
    deepest.mkdir(parents=True)


@pytest.mark.parametrize(
    ("relative_path", "fill"),
    [
        (".rigor/entry-limit", _past_the_entry_limit),
        (".rigor/byte-limit", _past_the_byte_limit),
        (".rigor/depth-limit", _past_the_depth_limit),
    ],
)
def test_directory_digest_fails_closed_at_each_resource_limit(
    tmp_path: Path,
    relative_path: str,
    fill: Callable[[Path], None],
) -> None:
    """Directory capture reports bounded unavailable evidence at every finite limit.

    Each declared directory really holds one more entry, byte or level than the
    reader's limit of 10,000 entries, 128 MiB or 64 levels.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", relative_path, "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    directory = repository.root / relative_path
    directory.mkdir(parents=True)
    fill(directory)
    evidence = rigor_foundry.scan_repository(repository.root).ignored_inventory_evidence[0]
    assert evidence.status == "unavailable"
    assert evidence.reason == "limit-exceeded"
    assert evidence.byte_size is None
    assert evidence.content_sha256 is None


@pytest.mark.parametrize("capture", ["presence", "file-sha256"])
def test_public_scan_rejects_ignored_hardlink_metadata_oracle(
    tmp_path: Path,
    capture: str,
) -> None:
    """An ignored hard link cannot expose the size or digest of another path."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(ignored_inventory=[_declaration("state", ".rigor/state.bin", capture)])
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    outside = tmp_path / "outside-secret.bin"
    outside.write_bytes(b"outside-secret")
    inside = repository.root / ".rigor/state.bin"
    inside.parent.mkdir()
    os.link(outside, inside)
    evidence = rigor_foundry.scan_repository(repository.root).ignored_inventory_evidence[0]
    assert evidence.status == "unavailable"
    assert evidence.reason == "multiple-links"
    assert evidence.byte_size is None
    assert evidence.content_sha256 is None


def test_public_scan_rejects_raced_ignored_hardlink_metadata_oracle(tmp_path: Path) -> None:
    """A final-entry race to a hard link cannot expose aliased metadata.

    The scan runs in a child under strace, held on leaving its first status check
    of the declared file, which then has one link; the test gives the same file a
    second, real name outside the repository, so the entry the scan opens is an
    alias without any change of identity, and its metadata stays unreported.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state.bin", "presence")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    target = repository.root / ".rigor/state.bin"
    target.parent.mkdir()
    target.write_bytes(b"inside")
    outside = tmp_path / "outside-alias.bin"

    def alias_the_entry() -> None:
        os.link(target, outside)

    completed = run_stopped(
        [sys.executable, "-c", _SCAN_FIRST_EVIDENCE_WITH_SIZE, str(repository.root)],
        StopRule("newfstatat", Path(target.name)),
        alias_the_entry,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "unavailable|multiple-links|None"
    assert os.stat(target).st_nlink == 2


def test_public_scan_rejects_a_special_entry_raced_to_a_hard_link(tmp_path: Path) -> None:
    """A special entry replaced by a hard-linked file is refused without its metadata.

    The scan runs in a child under strace, held on leaving its first status check
    of the declared name, which then names a FIFO; the test replaces that name with
    a real hard link to a file outside the repository. The presence reader meets a
    multiply linked file, and the changed parent then voids the evidence.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state.bin", "presence")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    target = repository.root / ".rigor/state.bin"
    target.parent.mkdir()
    os.mkfifo(target)
    outside = tmp_path / "outside-secret.bin"
    outside.write_bytes(b"outside-secret")
    alias = repository.root / ".rigor/alias.bin"
    os.link(outside, alias)

    def race_to_the_hard_link() -> None:
        os.replace(alias, target)

    completed = run_stopped(
        [sys.executable, "-c", _SCAN_FIRST_EVIDENCE_WITH_SIZE, str(repository.root)],
        StopRule("newfstatat", Path(target.name)),
        race_to_the_hard_link,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "unavailable|changed-while-read|None"
    assert os.stat(target).st_nlink == 2


def _scan_in_mount_namespace(root: Path, rule: StopRule, source: Path, target: Path) -> str:
    """Scan in a child of its own mount namespace, bind ``source`` over ``target`` at ``rule``."""
    completed, _ = run_inspected(
        in_mount_namespace([sys.executable, "-c", _SCAN_FIRST_EVIDENCE_WITH_SIZE, str(root)]),
        rule,
        lambda pid: bind_over(pid, source, target),
    )
    assert completed.returncode == 0, completed.stderr
    return completed.stdout.splitlines()[-1]


def test_nested_directory_covered_by_a_mount_is_refused(tmp_path: Path) -> None:
    """A mount over a nested directory after its read changes only its own identity.

    The scan runs in its own mount namespace under strace, held on leaving the fifth
    fstat of the nested directory; the test binds another real directory over it.
    The parent's entries and times do not change, so only the nested directory's own
    recheck can refuse it.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state", "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    nested = repository.root / ".rigor/state/nested"
    repository.write_text(".rigor/state/nested/value", "content")
    other = tmp_path / "other"
    other.mkdir()
    line = _scan_in_mount_namespace(
        repository.root, StopRule("fstat", nested, occurrence=5), other, nested
    )
    assert line == "unavailable|changed-while-read|None"


def test_declared_directory_covered_by_a_mount_before_its_open_is_refused(
    tmp_path: Path,
) -> None:
    """A mount over the declared directory between its check and its open is refused.

    The scan runs in its own mount namespace under strace, held on leaving the first
    status check of the declared name; the test binds another real tree over it, so
    the open and the final check see that tree while the parent stays unchanged.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state", "directory-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    state = repository.root / ".rigor/state"
    state.mkdir(parents=True)
    other = tmp_path / "other"
    other.mkdir()
    (other / "value").write_text("other tree", encoding="utf-8")
    line = _scan_in_mount_namespace(
        repository.root, StopRule("newfstatat", Path(state.name)), other, state
    )
    assert line == "unavailable|changed-while-read|None"


def test_special_entry_covered_by_a_multiply_linked_file_is_refused(tmp_path: Path) -> None:
    """A multiply linked file mounted over a special entry is refused by its link count.

    The scan runs in its own mount namespace under strace, held on leaving the first
    status check of a FIFO; the test binds a real file with two names over it, so the
    presence reader opens a multiply linked regular file while the parent is unchanged.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state.bin", "presence")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    target = repository.root / ".rigor/state.bin"
    target.parent.mkdir()
    os.mkfifo(target)
    linked = tmp_path / "linked.bin"
    linked.write_bytes(b"linked")
    os.link(linked, tmp_path / "second-name.bin")
    line = _scan_in_mount_namespace(
        repository.root, StopRule("newfstatat", Path(target.name)), linked, target
    )
    assert line == "unavailable|multiple-links|None"


def test_public_scan_fails_closed_on_ignored_parent_replacement(tmp_path: Path) -> None:
    """A real parent replacement before revalidation invalidates its evidence.

    The scan runs in a child under strace, held on leaving its third status check
    of the file, after which only the parent's revalidation remains; the test
    moves the real parent aside and puts an empty directory in its place.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/runtime/state.bin", "file-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    target = repository.write_bytes(
        ".rigor/runtime/state.bin",
        b"authenticated-state",
    )
    parent = target.parent
    displaced = parent.with_name("runtime-displaced")

    def replace_parent() -> None:
        parent.rename(displaced)
        parent.mkdir()

    completed = run_stopped(
        [sys.executable, "-c", _SCAN_FIRST_EVIDENCE_WITH_SIZE, str(repository.root)],
        StopRule("newfstatat", Path(target.name), occurrence=3),
        replace_parent,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "unavailable|changed-while-read|None"
    assert displaced.joinpath(target.name).read_bytes() == b"authenticated-state"


# Scans the repository and reports the refusal, or that the scan completed.
_SCAN_REPORTING_REFUSAL = """
import sys
from pathlib import Path

import rigor_foundry

try:
    rigor_foundry.scan_repository(Path(sys.argv[1]))
    print("scanned")
except RuntimeError as exc:
    print(exc)
"""


def test_public_scan_fails_closed_on_repository_root_replacement(tmp_path: Path) -> None:
    """A real root replacement before post-collection binding aborts the scan.

    The scan runs in a child under strace. Each no-follow open of the root
    walks its components from ``/``, and the fifth walk is the root's
    revalidation after collection; the child is held on leaving that walk's
    open of the root's parent component, and the test moves the real root
    aside and puts an empty directory in its place.
    """
    holder = tmp_path / "holder"
    repository = GitRepository.create(holder / "repository")
    repository.write_policy(
        ignored_inventory=[_declaration("state", ".rigor/state.bin", "file-sha256")]
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    target = repository.write_bytes(".rigor/state.bin", b"authenticated-state")
    displaced = repository.root.with_name("repository-displaced")

    def replace_root() -> None:
        repository.root.rename(displaced)
        repository.root.mkdir()

    completed = run_stopped(
        [sys.executable, "-c", _SCAN_REPORTING_REFUSAL, str(repository.root)],
        StopRule("openat", Path(holder.name), occurrence=5),
        replace_root,
    )
    assert completed.returncode == 0, completed.stderr
    assert "repository root changed" in completed.stdout.splitlines()[-1]
    assert displaced.joinpath(target.relative_to(repository.root)).read_bytes() == (
        b"authenticated-state"
    )


def test_collection_rejects_symlinked_repository_root(tmp_path: Path) -> None:
    """Ignored inventory cannot bind evidence through a symlinked root alias."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy()
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    inventory = load_git_inventory(repository.root)
    alias = tmp_path / "repository-alias"
    alias.symlink_to(repository.root, target_is_directory=True)
    runner = GitRunner()
    with pytest.raises(RuntimeError, match="repository root"):
        rigor_foundry.collect_ignored_inventory(
            replace(inventory, root=alias),
            (IgnoredInventoryDeclaration("state", ".rigor/state", "presence"),),
            git_runner=runner,
        )


def test_empty_ignored_inventory_does_not_open_repository_root(tmp_path: Path) -> None:
    """An empty declaration tuple returns before any repository path traversal."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy()
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    inventory = load_git_inventory(repository.root)
    alias = tmp_path / "repository-alias"
    alias.symlink_to(repository.root, target_is_directory=True)
    assert (
        rigor_foundry.collect_ignored_inventory(
            replace(inventory, root=alias),
            (),
            git_runner=GitRunner(),
        )
        == ()
    )


def test_git_check_ignore_failure_is_not_reinterpreted_as_ancestor_success(
    tmp_path: Path,
) -> None:
    """A real failing Git executable remains a fatal provenance-bound error."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_policy(ignored_inventory=[_declaration("state", ".rigor/state.bin")])
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    tools = tmp_path / "tools"
    tools.mkdir()
    wrapper = tools / "git"
    wrapper.write_text(
        '#!/bin/sh\ncase " $* " in *" check-ignore "*) exit 2;; '
        '*) exec /usr/bin/git "$@";; esac\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    policy = GitTrustPolicy(executable=str(wrapper), trusted_roots=(str(tools),))
    with pytest.raises(RuntimeError, match="check-ignore"):
        rigor_foundry.scan_repository(repository.root, git_trust_policy=policy)


@pytest.mark.parametrize("attempt", range(5))
def test_public_scan_fails_closed_on_concurrent_ignored_file_mutation(
    tmp_path: Path,
    attempt: int,
) -> None:
    """A real inotify-synchronised mutation cannot produce mixed file evidence."""
    repository = GitRepository.create(tmp_path / f"repository-{attempt}")
    repository.write_policy(
        ignored_inventory=[_declaration("large-state", ".rigor/large-state.bin", "file-sha256")]
    )
    mutator = repository.write_text(
        "controls/mutate.py",
        """
import ctypes
import os
import pathlib
import sys

target, ready, changed, stop = map(pathlib.Path, sys.argv[1:])
libc = ctypes.CDLL(None, use_errno=True)
notify = libc.inotify_init1(os.O_CLOEXEC)
if notify < 0:
    raise OSError(ctypes.get_errno(), "inotify_init1")
if libc.inotify_add_watch(notify, os.fsencode(target), 0x20) < 0:
    raise OSError(ctypes.get_errno(), "inotify_add_watch")
temporary_ready = ready.with_suffix(".tmp")
temporary_ready.write_text("ready", encoding="utf-8")
os.replace(temporary_ready, ready)
os.read(notify, 4096)
descriptor = os.open(target, os.O_RDWR)
size = os.fstat(descriptor).st_size
os.ftruncate(descriptor, size + 1)
os.pwrite(descriptor, b"X", 0)
temporary = changed.with_suffix(".tmp")
temporary.write_text("mutated", encoding="utf-8")
os.replace(temporary, changed)
value = b"A"
while not stop.exists():
    os.pwrite(descriptor, value, 0)
    value = b"B" if value == b"A" else b"A"
os.close(descriptor)
os.close(notify)
""".lstrip(),
    )
    repository.write_text("src/pkg/module.py", "VALUE = 1\n")
    repository.commit()
    target = repository.write_bytes(".rigor/large-state.bin", b"0" * (32 * 1024 * 1024))
    ready = repository.root / ".rigor/ready"
    changed = repository.root / ".rigor/changed"
    stop = repository.root / ".rigor/stop"
    process = subprocess.Popen(  # nosec B603
        [
            sys.executable,
            str(mutator),
            str(target),
            str(ready),
            str(changed),
            str(stop),
        ],
        cwd=repository.root,
        shell=False,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while not ready.is_file() and time.monotonic() < deadline:
            time.sleep(0.005)
        assert ready.is_file()
        report = rigor_foundry.scan_repository(repository.root)
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while not changed.is_file() and time.monotonic() < deadline:
            time.sleep(0.005)
        assert changed.read_text(encoding="utf-8") == "mutated"
        evidence = report.ignored_inventory_evidence[0]
        assert evidence.status == "unavailable"
        assert evidence.reason == "changed-while-read"
        assert evidence.content_sha256 is None
    finally:
        stop.touch()
        try:
            process.wait(timeout=HANG_GUARD_SECONDS)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=HANG_GUARD_SECONDS)

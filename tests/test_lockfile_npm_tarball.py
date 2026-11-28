# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — npm local tarball verification
"""Qualify local integrity through npm writer evidence, Git and public reports."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
from pathlib import Path
from typing import Final

import pytest
from lockfile_repository_support import FIXTURES
from repository_audit_git_repository import GitRepository

from rigor_foundry.cli import main
from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.lockfile_report import lockfile_integrity_report
from rigor_foundry.scanner import scan_repository

_DATA: Final = FIXTURES / "npm-local-tarball"
_TARBALL: Final = "tarballs/local example.tgz"
_PIN: Final = "56bd9440eeadf9e1fb2389143d2f9334bdd3a6f6d4fe3eaaa9b3ff0799012493"
_REBUILT_PIN: Final = "786a31b0b9c6e74a3c34125043ed429d9e86be859dbe5f5927b87042e3d3baff"
_RULE: Final = "SC013-lockfile-digest-mismatch"
_KEY: Final = "node_modules/rigor-archive-example"
_LOCKS: Final = (
    ("legacy", "package-lock.v1.json.gz", "package-lock.json", 1),
    ("dual", "package-lock.v2.json.gz", "package-lock.json", 2),
    ("modern", "package-lock.v3.json.gz", "package-lock.json", 3),
    ("shrinkwrap", "npm-shrinkwrap.resolved-only.json.gz", "npm-shrinkwrap.json", 3),
)


def _sri(algorithm: str, content: bytes) -> str:
    """Compute the independent expected SRI for the exact supplied bytes."""
    return algorithm + "-" + base64.b64encode(hashlib.new(algorithm, content).digest()).decode()


def _fixture_text(name: str) -> str:
    """Read npm's exact UTF-8 JSON from a deterministic fixture gzip."""
    return gzip.decompress((_DATA / name).read_bytes()).decode("utf-8")


def _lock_with_integrity(integrity: str | int | None) -> str:
    """Make one recorded edit of the real v3 lock's integrity field."""
    document = json.loads(_fixture_text("package-lock.v3.json.gz"))
    entry = document["packages"][_KEY]
    if integrity is None:
        del entry["integrity"]
    else:
        entry["integrity"] = integrity
    return json.dumps(document, indent=2)


def test_real_npm_locks_verify_both_current_and_historical_archives(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each real writer form uses the same archive SRI through both scan entry points."""
    repo = GitRepository.create(tmp_path / "repo")
    original = (_DATA / "original.tgz").read_bytes()
    rebuilt = (_DATA / "rebuilt.tgz").read_bytes()
    assert hashlib.sha256(original).hexdigest() == _PIN
    assert hashlib.sha256(rebuilt).hexdigest() == _REBUILT_PIN
    assert _sri("sha512", original) != _sri("sha512", rebuilt)
    repo.write_bytes(_TARBALL, original)
    for folder, fixture, filename, version in _LOCKS:
        text = _fixture_text(fixture)
        lock = json.loads(text)
        assert lock["lockfileVersion"] == version
        if version in {1, 2}:
            record = lock["dependencies"]["rigor-archive-example"]
            assert record["version"] == f"file:../{_TARBALL}"
            assert record["integrity"] == _sri("sha512", original)
        if version in {2, 3}:
            record = lock["packages"][_KEY]
            assert record["resolved"] == f"file:../{_TARBALL}"
            assert record["integrity"] == _sri("sha512", original)
        repo.write_text(f"{folder}/{filename}", text)
        repo.write_text(f"{folder}/package.json", _fixture_text("package.json.gz"))

    original_head = repo.commit()
    matching = lockfile_integrity_report(load_git_inventory(repo.root))
    assert len(matching.files) == 4
    assert all(
        entry.entry_class == "local" and not entry.notes
        for file in matching.files
        for entry in file.entries
    )

    repo.write_bytes(_TARBALL, rebuilt)
    repo.commit()
    assert main(["lockfile-integrity", "--root", str(repo.root), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    expected_paths = {f"{folder}/{filename}" for folder, _, filename, _ in _LOCKS}
    assert {file["path"] for file in report["files"]} == expected_paths
    assert all(
        entry["class"] == "unpinned" and entry["findings"] == ["digest-mismatch"]
        for file in report["files"]
        for entry in file["entries"]
    )
    current = scan_repository(repo.root)
    candidates = [item for item in current.candidates if item.rule_id == _RULE]
    assert len(candidates) == 4
    assert {item.path for item in candidates} == expected_paths
    assert {(item.path, item.line) for item in candidates} == {
        (file["path"], entry["line"]) for file in report["files"] for entry in file["entries"]
    }
    historical = scan_repository(repo.root, revision=original_head)
    assert all(item.rule_id != _RULE for item in historical.candidates)


@pytest.mark.parametrize(
    ("case", "finding", "note"),
    [
        ("sha256", None, None),
        ("sha384", None, None),
        ("strongest-mismatch", "digest-mismatch", None),
        ("strongest-any-match", None, None),
        ("malformed", "malformed-digest", None),
        ("non-text", "malformed-digest", None),
        ("missing", None, "missing-digest"),
        ("weak", None, "weak-digest"),
    ],
)
def test_npm_sri_refuses_a_bad_member_and_never_falls_back(
    tmp_path: Path, case: str, finding: str | None, note: str | None
) -> None:
    """Select the highest valid algorithm and accept any matching member of that algorithm."""
    repo = GitRepository.create(tmp_path / "repo")
    original = (_DATA / "original.tgz").read_bytes()
    other = (_DATA / "rebuilt.tgz").read_bytes()
    good512 = _sri("sha512", original)
    bad512 = _sri("sha512", other)
    good256 = _sri("sha256", original)
    values: dict[str, str | int | None] = {
        "sha256": good256,
        "sha384": _sri("sha384", original),
        "strongest-mismatch": f"{good256} {bad512}",
        "strongest-any-match": f"{bad512} {good512}",
        "malformed": f"{good512} sha256-invalid",
        "non-text": 4,
        "missing": None,
        "weak": _sri("sha1", original),
    }
    repo.write_bytes(_TARBALL, original)
    repo.write_text("app/package-lock.json", _lock_with_integrity(values[case]))
    repo.commit()
    [file] = lockfile_integrity_report(load_git_inventory(repo.root)).files
    [entry] = file.entries
    assert entry.entry_class == ("local" if finding is None else "unpinned")
    assert entry.findings == (() if finding is None else (finding,))
    assert dict(entry.notes).get("digest_unverified") == note


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("same-length", "changed-while-read"),
        ("larger", "limit-exceeded"),
        ("smaller", "changed-while-read"),
        ("missing-parent", "inaccessible"),
    ],
)
def test_npm_reread_refuses_bytes_different_from_the_captured_inventory(
    tmp_path: Path, change: str, reason: str
) -> None:
    """Refuse a supplemental digest when the live read cannot match inventory identity."""
    repo = GitRepository.create(tmp_path / "repo")
    original = (_DATA / "original.tgz").read_bytes()
    repo.write_bytes(_TARBALL, original)
    repo.write_text("app/package-lock.json", _fixture_text("package-lock.v3.json.gz"))
    repo.commit()
    inventory = load_git_inventory(repo.root)
    if change == "missing-parent":
        (repo.root / _TARBALL).parent.rename(tmp_path / "removed-tarballs")
    else:
        replacement = {
            "same-length": original[:-1] + bytes([original[-1] ^ 1]),
            "larger": original + b"x",
            "smaller": original[:-1],
        }[change]
        assert replacement != original
        repo.write_bytes(_TARBALL, replacement)

    [report] = lockfile_integrity_report(inventory).files
    [entry] = report.entries
    assert entry.entry_class == "local"
    assert entry.findings == ()
    assert dict(entry.notes) == {"digest_unverified": reason}


def test_npm_effective_lfs_filter_refuses_comparison_in_an_npm_only_repository(
    tmp_path: Path,
) -> None:
    """A clean tracked archive with an effective LFS filter remains unverified."""
    repo = GitRepository.create(tmp_path / "repo")
    repo.write_bytes(_TARBALL, (_DATA / "original.tgz").read_bytes())
    repo.write_text("app/package-lock.json", _fixture_text("package-lock.v3.json.gz"))
    repo.commit()
    repo.write_text("tarballs/.gitattributes", "*.tgz filter=lfs\n")
    inventory = load_git_inventory(repo.root)
    assert inventory.lfs_filtered_paths == {_TARBALL}
    [report] = lockfile_integrity_report(inventory).files
    [entry] = report.entries
    assert entry.findings == ()
    assert dict(entry.notes) == {"digest_unverified": "lfs-pointer"}


@pytest.mark.parametrize("reason", ["dirty", "missing", "untracked"])
def test_npm_unavailable_inventory_never_gives_a_mismatch(tmp_path: Path, reason: str) -> None:
    """Preserve the shared unavailable classification without guessing a comparison."""
    repo = GitRepository.create(tmp_path / "repo")
    original = (_DATA / "original.tgz").read_bytes()
    repo.write_text("app/package-lock.json", _fixture_text("package-lock.v3.json.gz"))
    if reason != "untracked":
        repo.write_bytes(_TARBALL, original)
    repo.commit()
    if reason == "missing":
        (repo.root / _TARBALL).unlink()
    else:
        repo.write_bytes(_TARBALL, (_DATA / "rebuilt.tgz").read_bytes())

    [report] = lockfile_integrity_report(load_git_inventory(repo.root)).files
    [entry] = report.entries
    assert entry.entry_class == "local"
    assert entry.findings == ()
    assert dict(entry.notes) == {"digest_unverified": reason}


def test_npm_bundled_child_inherits_one_tarball_verdict_and_directory_links_stay_local(
    tmp_path: Path,
) -> None:
    """Project the mismatch only for the ancestor whose archive contains the child."""
    repo = GitRepository.create(tmp_path / "repo")
    repo.write_bytes(_TARBALL, (_DATA / "rebuilt.tgz").read_bytes())
    document = json.loads(_fixture_text("package-lock.v3.json.gz"))
    child = f"{_KEY}/node_modules/contained"
    link = "node_modules/local-dir"
    document["packages"][child] = {"version": "1.0.0", "inBundle": True}
    document["packages"][link] = {"resolved": "../local-dir", "link": True}
    repo.write_text("app/package-lock.json", json.dumps(document, indent=2))
    repo.write_text("local-dir/package.json", '{"name":"local-dir","version":"1.0.0"}')
    repo.commit()
    [report] = lockfile_integrity_report(load_git_inventory(repo.root)).files
    entries = {entry.key: entry for entry in report.entries}
    assert entries[_KEY].findings == ("digest-mismatch",)
    assert entries[child].inherited_from == _KEY
    assert entries[child].digest_scope == "parent-artifact"
    assert entries[link].entry_class == "local"
    assert entries[link].findings == ()
    assert entries[link].notes == ()
    [candidate] = [item for item in scan_repository(repo.root).candidates if item.rule_id == _RULE]
    assert candidate.line == entries[_KEY].line

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — local archive integrity acceptance
"""Exercise archive comparisons through the Git, scan and CLI surfaces."""

from __future__ import annotations

import hashlib
import json
import os
import tomllib
from pathlib import Path

import pytest
from lockfile_repository_support import FIXTURES, fixture_text
from repository_audit_git_repository import GitRepository

from rigor_foundry.cli import main
from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.lockfile_report import lockfile_integrity_report
from rigor_foundry.sarif import report_sarif
from rigor_foundry.scanner import scan_repository
from rigor_foundry.stable_reads import MAX_TEXT_BYTES

_ARCHIVES = FIXTURES / "local-archive-digests"
_IDNA = "idna-3.4.tar.gz"
_TOML = "toml-0.10.2-py2.py3-none-any.whl"
_RULE = "SC013-lockfile-digest-mismatch"
_WRITERS = ("pylock-pip-26.3-vcs", "pylock-pdm-2.29.7-vcs", "pylock-pipenv-2026.12.1-vcs")
_HEAD = 'lock-version = "1.0"\ncreated-by = "pip"\n\n[[packages]]\nname = "sample"\n'


def _writer_lock(writer: str) -> str:
    """Read the maintained lockfile captured from one writer."""
    return fixture_text(FIXTURES / writer / "pylock.toml.gz")


def _archive_digest(name: str) -> str:
    """Return the SHA-256 of the stored opaque archive."""
    return hashlib.sha256((_ARCHIVES / name).read_bytes()).hexdigest()


def _pipenv_file(hashes: list[str], path: str = "vendor/" + _IDNA) -> str:
    """Write a supported Pipenv local-file lock entry."""
    return json.dumps(
        {"_meta": {"pipfile-spec": 6}, "default": {"sample": {"file": path, "hashes": hashes}}},
        indent=2,
    )


def test_writer_hashes_bind_the_actual_tracked_distribution_files(tmp_path: Path) -> None:
    """Detect the distribution mismatch recorded by one real PEP 751 writer."""
    expected = {name: _archive_digest(name) for name in (_IDNA, _TOML)}
    repo = GitRepository.create(tmp_path / "repo")
    for writer in _WRITERS:
        lock = _writer_lock(writer)
        packages = tomllib.loads(lock)["packages"]
        declared = {
            name: next(
                item["archive"]["hashes"]["sha256"]
                for item in packages
                if item["name"] == name.split("-")[0]
            )
            for name in expected
        }
        if writer != _WRITERS[2]:
            assert declared == expected
        else:
            assert all(declared[name] != expected[name] for name in expected)
        repo.write_text(f"{writer}/pylock.toml", lock)
        for name in expected:
            repo.write_bytes(f"{writer}/vendor/{name}", (_ARCHIVES / name).read_bytes())
    repo.commit()

    report = lockfile_integrity_report(load_git_inventory(repo.root))
    by_writer = {Path(item.path).parent.name: item.entries for item in report.files}
    assert "digest-mismatch" not in {
        finding for entry in by_writer[_WRITERS[0]] for finding in entry.findings
    }
    assert all(entry.entry_class == "artifact-pinned" for entry in by_writer[_WRITERS[1]][1:])
    assert [entry.entry_class for entry in by_writer[_WRITERS[2]][1:]] == ["unpinned", "unpinned"]
    assert [entry.findings for entry in by_writer[_WRITERS[2]][1:]] == [
        ("digest-mismatch",),
        ("digest-mismatch",),
    ]
    audit = scan_repository(repo.root)
    findings = [item for item in audit.candidates if item.rule_id == _RULE]
    assert len(findings) == 2
    assert {item.path for item in findings} == {f"{_WRITERS[2]}/pylock.toml"}
    assert len({item.line for item in findings}) == 2
    [run] = json.loads(report_sarif(audit))["runs"]
    projected = [result for result in run["results"] if result["ruleId"] == _RULE]
    assert {
        result["locations"][0]["physicalLocation"]["region"]["startLine"] for result in projected
    } == {item.line for item in findings}
    for result in projected:
        assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == _RULE


def test_cli_checks_each_wheel_and_sdist_and_reports_other_algorithms(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Compare each declared path independently and sort unverified algorithms."""
    repo = GitRepository.create(tmp_path / "repo")
    sha256 = _archive_digest(_TOML)
    repo.write_bytes(f"vendor/{_IDNA}", (_ARCHIVES / _IDNA).read_bytes())
    repo.write_bytes(f"vendor/{_TOML}", (_ARCHIVES / _TOML).read_bytes())
    repo.write_text(
        "pylock.toml",
        _HEAD
        + f'\n[packages.sdist]\npath = "vendor/{_IDNA}"\n'
        + f'hashes = {{sha256 = "{sha256}"}}\n'
        + f'\n[[packages.wheels]]\npath = "vendor/{_TOML}"\n'
        + f'hashes = {{sha512 = "{"b" * 128}", sha384 = "{"c" * 96}"}}\n',
    )
    repo.commit()
    assert main(["lockfile-integrity", "--root", str(repo.root), "--json"]) == 0
    [result] = json.loads(capsys.readouterr().out)["files"]
    [entry] = result["entries"]
    assert entry["class"] == "unpinned"
    assert entry["findings"] == ["digest-mismatch"]
    assert entry["notes"]["digest_unverified"] == "sha384 sha512"


@pytest.mark.parametrize("valid_match", [False, True])
def test_pipenv_accepts_any_matching_sha256(tmp_path: Path, valid_match: bool) -> None:
    """Keep an entry pinned when a later SHA-256 identifies the archive."""
    repo = GitRepository.create(tmp_path / "repo")
    digest = _archive_digest(_IDNA)
    repo.write_bytes(f"vendor/{_IDNA}", (_ARCHIVES / _IDNA).read_bytes())
    hashes = [f"sha256:{'0' * 64}"]
    if valid_match:
        hashes.append(f"sha256:{digest}")
    repo.write_text("Pipfile.lock", _pipenv_file(hashes))
    repo.commit()

    [result] = lockfile_integrity_report(load_git_inventory(repo.root)).files
    [entry] = result.entries
    assert entry.entry_class == ("local" if valid_match else "unpinned")
    assert entry.findings == (() if valid_match else ("digest-mismatch",))


@pytest.mark.parametrize(
    "reason",
    [
        "dirty",
        "symlink",
        "untracked",
        "lfs-pointer",
        "lfs-attribute",
        "missing",
        "gitlink",
        "oversize",
    ],
)
def test_unavailable_archive_is_explicit(tmp_path: Path, reason: str) -> None:
    """Name the inventory reason, rather than claiming a SHA-256 comparison."""
    repo = GitRepository.create(tmp_path / "repo")
    name = f"vendor/{_IDNA}"
    archive = (_ARCHIVES / _IDNA).read_bytes()
    repo.write_text("Pipfile.lock", _pipenv_file([f"sha256:{'0' * 64}"]))
    repo.write_bytes("source-archive.bin", archive)
    if reason == "symlink" and os.name != "nt":
        repo.symlink(name, "../source-archive.bin")
    elif reason == "lfs-pointer":
        repo.write_text(
            name, f"version https://git-lfs.github.com/spec/v1\noid sha256:{'0' * 64}\nsize 1\n"
        )
    elif reason == "oversize":
        path = repo.write_bytes(name, b"")
        with path.open("r+b") as stream:
            stream.truncate(MAX_TEXT_BYTES + 1)
    elif reason not in {"untracked", "gitlink"}:
        repo.write_bytes(name, archive)
    repo.commit()
    if reason == "gitlink":
        child = GitRepository.create(tmp_path / "child")
        child.write_text("README.md", "Uninitialised submodule fixture\n")
        repo.git_command("update-index", "--add", "--cacheinfo", "160000", child.commit(), name)
        repo.git_command("commit", "-m", "test: record a gitlink at the archive path")
    if reason == "symlink" and os.name == "nt":
        path = repo.write_text(name, "../source-archive.bin")
        oid = repo.git_command("hash-object", "-w", str(path)).stdout.strip()
        repo.git_command("update-index", "--cacheinfo", f"120000,{oid},{name}")
        repo.git_command("commit", "-m", "test: record a tracked symbolic link")
    if reason == "dirty":
        repo.write_bytes(name, archive + b"x")
    elif reason == "missing":
        (repo.root / name).unlink()
    elif reason == "untracked":
        repo.write_bytes(name, archive)
    elif reason == "lfs-attribute":
        repo.write_text("vendor/.gitattributes", "*.tar.gz filter=lfs\n")

    inventory = load_git_inventory(repo.root)
    [result] = lockfile_integrity_report(inventory).files
    [entry] = result.entries
    assert entry.findings == ()
    expected = "lfs-pointer" if reason == "lfs-attribute" else reason
    assert dict(entry.notes)["digest_unverified"] == expected


def test_digest_comparison_uses_worktree_bytes_after_git_text_conversion(tmp_path: Path) -> None:
    """Bind the bytes the checkout supplies, with an independently different Git blob."""
    repo = GitRepository.create(tmp_path / "repo")
    name = "vendor/archive.tar.gz"
    working_bytes = b"first\r\nsecond\r\n"
    blob_bytes = b"first\nsecond\n"
    repo.write_text(".gitattributes", "*.tar.gz text eol=crlf\n")
    repo.write_bytes(name, working_bytes)
    repo.write_text(
        "Pipfile.lock",
        json.dumps(
            {
                "_meta": {"pipfile-spec": 6},
                "default": {
                    key: {"file": name, "hashes": [f"sha256:{hashlib.sha256(data).hexdigest()}"]}
                    for key, data in (("blob", blob_bytes), ("working", working_bytes))
                },
            },
            indent=2,
        ),
    )
    repo.commit()
    assert repo.git_command("show", f"HEAD:{name}").stdout.encode() == blob_bytes
    assert (repo.root / name).read_bytes() == working_bytes

    inventory = load_git_inventory(repo.root)
    assert not inventory.dirty_paths
    [result] = lockfile_integrity_report(inventory).files
    assert {entry.key: entry.findings for entry in result.entries} == {
        "default/blob": ("digest-mismatch",),
        "default/working": (),
    }


def test_pipenv_retains_path_escape_and_ignores_an_invalid_local_hash(tmp_path: Path) -> None:
    """Only well-formed digests can demand an archive comparison within the root."""
    repo = GitRepository.create(tmp_path / "repo")
    name = f"vendor/{_IDNA}"
    repo.write_bytes(name, (_ARCHIVES / _IDNA).read_bytes())
    repo.write_text(
        "Pipfile.lock",
        json.dumps(
            {
                "_meta": {"pipfile-spec": 6},
                "default": {
                    "escape": {"file": f"../{name}", "hashes": [f"sha256:{'0' * 64}"]},
                    "invalid": {"file": name, "hashes": ["sha256:invalid"]},
                },
            },
            indent=2,
        ),
    )
    repo.commit()

    [result] = lockfile_integrity_report(load_git_inventory(repo.root)).files
    escaped, invalid = result.entries
    assert escaped.findings == ("path-escape",)
    assert invalid.entry_class == "local"
    assert invalid.findings == ()
    assert dict(invalid.notes) == {"file_hash": "sha256:invalid"}


def test_lfs_attributes_cover_archives_across_git_argument_batches(tmp_path: Path) -> None:
    """Detect effective LFS filters across the inventory's bounded Git requests."""
    repo = GitRepository.create(tmp_path / "repo")
    early, late = f"assets/{_IDNA}", f"vendor/{_IDNA}"
    archive = (_ARCHIVES / _IDNA).read_bytes()
    for name in (early, late):
        repo.write_bytes(name, archive)
    for index in range(100):
        repo.write_text(f"support/metadata-{index:03d}-{'x' * 80}.txt", "Metadata\n")
    repo.write_text("Pipfile.lock", _pipenv_file([f"sha256:{'0' * 64}"], path=late))
    repo.commit()
    repo.write_text("assets/.gitattributes", "*.tar.gz filter=lfs\n")
    repo.write_text("vendor/.gitattributes", "*.tar.gz filter=lfs\n")

    inventory = load_git_inventory(repo.root)
    assert inventory.lfs_filtered_paths == {early, late}
    [result] = lockfile_integrity_report(inventory).files
    [entry] = result.entries
    assert entry.findings == ()
    assert dict(entry.notes)["digest_unverified"] == "lfs-pointer"


def test_a_repository_with_only_a_gitlink_lockfile_has_no_filter_candidates(
    tmp_path: Path,
) -> None:
    """A gitlink-only inventory leaves the lockfile unreadable without opening a submodule."""
    repo = GitRepository.create(tmp_path / "repo")
    child = GitRepository.create(tmp_path / "child")
    child.write_text("README.md", "Uninitialised submodule fixture\n")
    repo.git_command(
        "update-index", "--add", "--cacheinfo", "160000", child.commit(), "Pipfile.lock"
    )
    repo.git_command("commit", "-m", "test: record only a gitlink lockfile")

    inventory = load_git_inventory(repo.root)
    assert inventory.lfs_filtered_paths == frozenset()
    [result] = lockfile_integrity_report(inventory).files
    assert result.entries == ()
    assert result.refusal_reason == "unreadable"

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for who made a commit and when
"""Read a commit's committer time, every identity that made it, and its signature."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

import pytest
from processor_time_support import own_work
from repository_audit_git_repository import GitRepository
from standards_contract_support import commit_at, ssh_key_file

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_commit_record import AUTHORSHIP_TRAILERS
from rigor_foundry.tier0_repository import (
    RepoKind,
    RepositoryError,
    read_committed_tree,
)

WHEN = datetime(2026, 7, 1, 9, 30, tzinfo=UTC)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _record(root: Path) -> tuple[datetime, frozenset[str], tuple[str, ...]]:
    """Return the commit record of the repository's head as a plain tuple."""
    record = read_committed_tree(_runner(), "demo", root, RepoKind.FLAGSHIP).commit_record()
    return record.committed_at, record.identities, record.signatures


def _repository(root: Path) -> GitRepository:
    """Return a repository with one file to commit."""
    repository = GitRepository.create(root)
    repository.write_text("README.md", "# Demo\n")
    return repository


def test_every_identity_source_is_read_once_from_a_plain_commit(tmp_path: Path) -> None:
    """Read author, committer, each authorship trailer and the Authored by line."""
    repository = _repository(tmp_path / "demo")
    message = (
        "feat: one change\n\n"
        "Body text that names nobody.\n\n"
        "Seat: c0ffee01\n"
        "co-authored-by: Ada Lovelace <ada@example.invalid>\n"
        "Signed-off-by: Grace Hopper <grace@example.invalid>\n"
        "Authored by Anulum Fortis & Arcane Sapience, Second Name and Third (team@example.invalid)\n"
    )
    commit_at(repository, WHEN, message)
    committed_at, identities, signature = _record(tmp_path / "demo")
    assert committed_at == WHEN
    assert identities == {
        "Repository Audit Tests",
        "audit-tests@example.invalid",
        "c0ffee01",
        "Ada Lovelace",
        "ada@example.invalid",
        "Grace Hopper",
        "grace@example.invalid",
        "Anulum Fortis",
        "Arcane Sapience",
        "Second Name",
        "Third",
        "team@example.invalid",
    }
    assert signature == ()
    assert AUTHORSHIP_TRAILERS == ("Seat", "Co-authored-by", "Signed-off-by")


def test_an_authorship_line_counts_even_outside_a_trailer_block(tmp_path: Path) -> None:
    """Read a Seat line that Git would not parse as a trailer, and a bare trailer value."""
    repository = _repository(tmp_path / "demo")
    message = (
        "fix: two\n\nSeat: hidden-seat\nAuthored by Someone (someone@example.invalid)\nprose\n"
    )
    commit_at(repository, WHEN, message + "Co-authored-by: bare-value\n")
    _when, identities, _signature = _record(tmp_path / "demo")
    assert {"hidden-seat", "Someone", "someone@example.invalid", "bare-value"} <= identities


def test_a_hostile_message_cannot_stop_the_reading_of_its_makers(tmp_path: Path) -> None:
    """A long gap inside a name is read once and stays part of the name.

    Both messages have the same length and are read in this process, so the limit follows
    the machine, and its other work does not count.

    Parameters
    ----------
    tmp_path : Path
        Holds the two repositories.
    """
    spent: list[float] = []
    for gap in ("word " * 12_000, " " * 60_000):
        root = tmp_path / f"repository-{len(spent)}"
        name = f"Ada{gap}Lovelace"
        message = f"fix: two\n\nSigned-off-by: {name}\nAuthored by {name} (ada@example.invalid)\n"
        commit_at(_repository(root), WHEN, message)
        with own_work(spent):
            _when, identities, _signature = _record(root)
        assert {name, "ada@example.invalid"} <= identities
    assert spent[1] < 5 * spent[0]


def test_a_signed_commit_carries_its_armoured_signature(tmp_path: Path) -> None:
    """Return the SSH signature Git wrote into a signed commit, without verifying it."""
    repository = _repository(tmp_path / "demo")
    commit_at(repository, WHEN, "feat: signed", signing_key=ssh_key_file(tmp_path, "signer"))
    raw = repository.git_command("cat-file", "commit", "HEAD").stdout
    assert "\ngpgsig -----BEGIN SSH SIGNATURE-----" in raw
    _when, _identities, signatures = _record(tmp_path / "demo")
    assert len(signatures) == 1
    lines = signatures[0].splitlines()
    assert lines[0] == "-----BEGIN SSH SIGNATURE-----"
    assert lines[-1] == "-----END SSH SIGNATURE-----"


def _hand_written(repository: GitRepository, headers: str) -> None:
    """Point HEAD at a commit object written by hand with the given extra headers."""
    tree = repository.git_command("rev-parse", "HEAD^{tree}").stdout.strip()
    stamp = f"{int(WHEN.timestamp())} +0000"
    raw = (
        f"tree {tree}\n"
        f"author A <a@example.invalid> {stamp}\n"
        f"committer A <a@example.invalid> {stamp}\n"
        f"{headers}"
        "\n"
        "feat: hand-written\n"
    )
    written = subprocess.run(  # nosec B603
        [repository.git, "hash-object", "-t", "commit", "-w", "--literally", "--stdin"],
        cwd=repository.root,
        input=raw,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    repository.git_command("update-ref", "HEAD", written)


@pytest.mark.parametrize("header", ["gpgsig", "gpgsig-sha256"])
def test_a_signature_ends_where_the_next_header_begins(tmp_path: Path, header: str) -> None:
    """Stop the signature at the next header, in a commit object written by hand.

    ``gpgsig-sha256`` is the header Git writes for a SHA-256 signature; a commit
    can carry it whatever its repository's object format.
    """
    repository = _repository(tmp_path / "demo")
    commit_at(repository, WHEN, "feat: first")
    _hand_written(
        repository,
        f"{header} -----BEGIN SSH SIGNATURE-----\n"
        " U1NIU0lH\n"
        " -----END SSH SIGNATURE-----\n"
        "x-extra first\n"
        " continued\n",
    )
    _when, identities, signatures = _record(tmp_path / "demo")
    assert signatures == ("-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----",)
    assert identities == {"A", "a@example.invalid"}


def test_every_signature_of_a_commit_is_returned(tmp_path: Path) -> None:
    """Return both signatures of a commit that carries a SHA-1 and a SHA-256 one."""
    repository = _repository(tmp_path / "demo")
    commit_at(repository, WHEN, "feat: first")
    _hand_written(
        repository,
        "gpgsig -----BEGIN SSH SIGNATURE-----\n first\n -----END SSH SIGNATURE-----\n"
        "gpgsig-sha256 -----BEGIN SSH SIGNATURE-----\n second\n -----END SSH SIGNATURE-----\n",
    )
    _when, _identities, signatures = _record(tmp_path / "demo")
    assert [signature.splitlines()[1] for signature in signatures] == ["first", "second"]


def test_an_unborn_head_has_no_commit_record(tmp_path: Path) -> None:
    """Refuse to describe the commit of a head that has none."""
    GitRepository.create(tmp_path / "demo")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    with pytest.raises(RepositoryError, match="unborn head and no commit"):
        tree.commit_record()

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Cargo manifest paths through a real repository scan
"""Witness Cargo manifest paths and member lockfiles through a real repository.

The workspace is the one Cargo 1.83.0 and 1.100.0 locked (cargo-1.100.0-paths), committed with both
of its lockfiles. Cargo's ``locate-project --workspace`` from ``crates/b`` names the root manifest,
so ``crates/b/Cargo.lock`` is not the one in use. Every other case is one recorded change.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from lockfile_repository_support import fixture_text
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.lockfile_integrity import FINDING_RULE_IDS, assess_lockfiles
from rigor_foundry.lockfile_model import LockfileResult
from rigor_foundry.scanner import scan_repository

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "lockfiles"
PATHS = FIXTURES / "cargo-1.100.0-paths"
FILES = {
    "Cargo.lock": "Cargo.lock",
    "Cargo.toml": "Cargo.toml",
    "crates/a/Cargo.toml": "crates-a-Cargo.toml",
    "crates/b/Cargo.lock": "crates-b-Cargo.lock",
    "crates/b/Cargo.toml": "crates-b-Cargo.toml",
    "vendor/inrepo/Cargo.toml": "vendor-inrepo-Cargo.toml",
    "vendor/ryu/Cargo.toml": "vendor-ryu-Cargo.toml",
}


def _repository(
    root: Path,
    prefix: str = "",
    edits: dict[str, str | bytes | None] | None = None,
    untracked: dict[str, str] | None = None,
) -> GitRepository:
    """Commit the real workspace under ``prefix`` with recorded edits; ``None`` leaves a file out.

    Parameters
    ----------
    root : Path
        A path that does not exist yet.
    prefix : str
        The directory the workspace is committed under, ending in ``/``, or ``""``.
    edits : dict[str, str | bytes | None] | None
        Replacement contents by repository path, or ``None`` to leave a file out.
    untracked : dict[str, str] | None
        Files written after the commit, present but untracked.

    Returns
    -------
    GitRepository
        The committed repository.
    """
    repository = GitRepository.create(root)
    contents: dict[str, str | bytes | None] = {
        f"{prefix}{path}": fixture_text(PATHS / f"{name}.gz") for path, name in FILES.items()
    }
    contents.update(edits or {})
    for path, content in contents.items():
        if isinstance(content, bytes):
            repository.write_bytes(path, content)
        elif content is not None:
            repository.write_text(path, content)
    repository.commit()
    for path, text in (untracked or {}).items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8")
    return repository


def _results(repository: GitRepository) -> dict[str, LockfileResult]:
    """Return every lockfile result by path."""
    return {item.path: item for item in assess_lockfiles(load_git_inventory(repository.root))}


@pytest.mark.parametrize("prefix", ["", "ws/"])
def test_the_real_workspace_reads_its_manifests_and_names_the_member_lockfile(
    tmp_path: Path, prefix: str
) -> None:
    """The root lockfile's entries carry their paths; b's own lockfile names the root one (Q5).

    Parameters
    ----------
    tmp_path : Path
        Owned repository allocation.
    prefix : str
        Where the workspace is committed.
    """
    results = _results(_repository(tmp_path / "repository", prefix))
    root = results[f"{prefix}Cargo.lock"]
    notes = {entry.key: dict(entry.notes) for entry in root.entries}
    assert notes["a 0.1.0"] == {"member": "true", "path": f"{prefix}crates/a"}
    assert notes["ryu 1.0.99"] == {"path": f"{prefix}vendor/ryu"}
    # At the root the outside crate escapes; under ws/ it lands inside the repository, where its
    # manifest is not tracked, so the entries the walk cannot decide stay unverified (Q4).
    expected = {"path": "../outside-crate"} if not prefix else {"path_unverified": "manifest"}
    assert notes["outside 0.1.0"] == expected
    assert root.ignored_lockfile_of is None
    member = results[f"{prefix}crates/b/Cargo.lock"]
    assert member.ignored_lockfile_of == f"{prefix}Cargo.lock"
    assert member.to_dict()["ignored_lockfile_of"] == f"{prefix}Cargo.lock"
    assert {entry.key: dict(entry.notes) for entry in member.entries}["b 0.1.0"] == {
        "member": "true",
        "path": f"{prefix}crates/b",
    }


def test_a_stripped_entry_reaches_sc004_with_its_note(tmp_path: Path) -> None:
    """The stripped copy's itoa is a missing-digest candidate at its own line."""
    stripped = fixture_text(FIXTURES / "cargo-1.100.0-paths-stripped" / "Cargo.lock.gz")
    report = scan_repository(
        _repository(tmp_path / "repository", "", {"Cargo.lock": stripped}).root
    )
    [candidate] = [
        item
        for item in report.candidates
        if item.rule_id == FINDING_RULE_IDS["missing-digest"] and item.anchor.path == "Cargo.lock"
    ]
    # The entry stands at its [[package]] header, the line before its name.
    assert candidate.anchor.line_start == stripped.splitlines().index('name = "itoa"')


def test_a_member_reached_first_from_a_non_member_names_the_root_lockfile(tmp_path: Path) -> None:
    """b0f9's TU11-1 shape, committed: y's own lockfile is ignored in favour of ws/Cargo.lock."""
    repository = GitRepository.create(tmp_path / "repository")
    manifests = {
        "ws/Cargo.toml": '[workspace]\nmembers = ["m1", "m2"]\n',
        "ws/m1/Cargo.toml": '[package]\nname = "m1"\nversion = "0.1.0"\n\n'
        '[dependencies]\nx = { path = "../../shared/x" }\n',
        "ws/m2/Cargo.toml": '[package]\nname = "m2"\nversion = "0.1.0"\n\n[dependencies]\nz = { path = "../z" }\n',
        "shared/x/Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n\n'
        '[dependencies]\ny = { path = "../../ws/y" }\n',
        "ws/z/Cargo.toml": '[package]\nname = "z"\nversion = "0.1.0"\n\n[dependencies]\ny = { path = "../y" }\n',
        "ws/y/Cargo.toml": '[package]\nname = "y"\nversion = "0.1.0"\n',
    }
    lock = 'version = 4\n\n[[package]]\nname = "y"\nversion = "0.1.0"\n'
    for path, text in {**manifests, "ws/Cargo.lock": lock, "ws/y/Cargo.lock": lock}.items():
        repository.write_text(path, text)
    repository.commit()
    results = _results(repository)
    assert results["ws/y/Cargo.lock"].ignored_lockfile_of == "ws/Cargo.lock"
    [entry] = results["ws/Cargo.lock"].entries
    assert dict(entry.notes) == {"member": "true", "path": "ws/y"}


@pytest.mark.parametrize(
    ("edits", "untracked", "ignored"),
    [
        # Without a tracked root lockfile there is nothing Cargo uses instead.
        ({"Cargo.lock": None}, {}, None),
        # No [workspace] above the member: it is its own root.
        ({"Cargo.toml": None}, {}, None),
        # A member excluded from the workspace is not its member.
        (
            {"Cargo.toml": '[workspace]\nmembers = ["crates/a"]\nexclude = ["crates/b"]\n'},
            {},
            None,
        ),
        # A package that is its own workspace root keeps its lockfile.
        (
            {"crates/b/Cargo.toml": '[workspace]\n\n[package]\nname = "b"\nversion = "0.1.0"\n'},
            {},
            None,
        ),
        # package.workspace names the root explicitly; one outside the repository decides nothing.
        (
            {
                "crates/b/Cargo.toml": '[package]\nname = "b"\nversion = "0.1.0"\nworkspace = "../.."\n'
            },
            {},
            "Cargo.lock",
        ),
        (
            {
                "crates/b/Cargo.toml": '[package]\nname = "b"\nversion = "0.1.0"\nworkspace = "../../.."\n'
            },
            {},
            None,
        ),
        # An unreadable manifest on the way, or the member's own, decides nothing.
        ({"crates/Cargo.toml": b"\0"}, {}, None),
        ({"crates/Cargo.toml": "[workspace\n"}, {}, None),
        ({"crates/b/Cargo.toml": None}, {"crates/b/Cargo.toml": '[package]\nname = "b"\n'}, None),
        # A directory between with a package manifest but no [workspace] is passed over.
        ({"crates/Cargo.toml": '[package]\nname = "mid"\nversion = "0.1.0"\n'}, {}, "Cargo.lock"),
    ],
)
def test_a_member_lockfile_names_the_root_only_as_cargo_find_root_does(
    tmp_path: Path,
    edits: dict[str, str | bytes | None],
    untracked: dict[str, str],
    ignored: str | None,
) -> None:
    """Q5: the field appears only when Cargo would read the root lockfile instead.

    Parameters
    ----------
    tmp_path : Path
        Owned repository allocation.
    edits : dict[str, str | bytes | None]
        The recorded change to the committed workspace.
    untracked : dict[str, str]
        Files written after the commit.
    ignored : str | None
        The root lockfile named, or ``None``.
    """
    results = _results(_repository(tmp_path / "repository", "", edits, untracked))
    assert results["crates/b/Cargo.lock"].ignored_lockfile_of == ignored

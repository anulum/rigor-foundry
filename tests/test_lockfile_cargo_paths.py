# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Cargo lockfile entries matched to their manifest paths
"""Witness sourceless Cargo.lock entries classified by the path crates of their workspace.

The lockfiles and manifests are the ones Cargo 1.83.0 and 1.100.0 wrote (cargo-1.100.0-paths and
cargo-1.100.0-paths-stripped, with Cargo's own verdicts). Every other case is one recorded edit.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from lockfile_repository_support import fixture_text

from rigor_foundry.lockfile_cargo import CargoLockfile, classify_cargo_lockfile
from rigor_foundry.lockfile_cargo_manifest import cargo_paths
from rigor_foundry.lockfile_model import LockedEntry

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "lockfiles"
PATHS = FIXTURES / "cargo-1.100.0-paths"
STRIPPED = FIXTURES / "cargo-1.100.0-paths-stripped"
MANIFESTS = {
    "Cargo.toml": "Cargo.toml",
    "crates/a/Cargo.toml": "crates-a-Cargo.toml",
    "crates/b/Cargo.toml": "crates-b-Cargo.toml",
    "vendor/inrepo/Cargo.toml": "vendor-inrepo-Cargo.toml",
    "vendor/ryu/Cargo.toml": "vendor-ryu-Cargo.toml",
}
SERDE = '\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'
UNCERTAIN = "<uncertain>"


def _manifests() -> dict[str, str]:
    """Return the real workspace's manifests by repository path."""
    return {path: fixture_text(PATHS / f"{name}.gz") for path, name in MANIFESTS.items()}


def _classify(lock: str, files: dict[str, str]) -> CargoLockfile:
    """Classify a root lockfile with the path crates read from a map of tracked texts."""

    def read(path: str) -> tuple[bool, str | None]:
        text = files.get(path)
        return (text != UNCERTAIN, None if text == UNCERTAIN else text)

    return classify_cargo_lockfile(lock, cargo_paths("", read, frozenset(files)))


def _summary(entry: LockedEntry) -> tuple[str, str, tuple[str, ...], dict[str, str]]:
    """Return what a witness compares of one entry."""
    return entry.key, entry.entry_class, entry.findings, dict(entry.notes)


def _entry(result: CargoLockfile, key: str) -> LockedEntry:
    """Return the one entry with a key."""
    [entry] = [item for item in result.entries if item.key == key]
    return entry


def test_the_real_workspace_classifies_every_sourceless_entry_by_its_manifest() -> None:
    """Members, the implicit member, the patch, the escape, and the registry entry as before."""
    result = _classify(fixture_text(PATHS / "Cargo.lock.gz"), _manifests())
    assert [_summary(entry) for entry in result.entries] == [
        ("a 0.1.0", "local", (), {"member": "true", "path": "crates/a"}),
        ("b 0.1.0", "local", (), {"member": "true", "path": "crates/b"}),
        ("inrepo 0.1.0", "local", (), {"member": "true", "path": "vendor/inrepo"}),
        ("itoa 1.0.11", "artifact-pinned", (), {}),
        ("outside 0.1.0", "unpinned", ("path-escape",), {"path": "../outside-crate"}),
        ("ryu 1.0.99", "local", (), {"path": "vendor/ryu"}),
    ]
    assert _entry(result, "outside 0.1.0").form == "path"


def test_a_stripped_registry_entry_is_missing_its_digest_as_cargo_refuses_it() -> None:
    """Cargo --locked exits 101 on the stripped copy: no manifest path matches itoa (Q3)."""
    result = _classify(fixture_text(STRIPPED / "Cargo.lock.gz"), _manifests())
    itoa = _entry(result, "itoa 1.0.11")
    assert _summary(itoa) == (
        "itoa 1.0.11",
        "unpinned",
        ("missing-digest",),
        {"path_unmatched": "manifest"},
    )
    assert itoa.form == "artifact"
    verdict = (STRIPPED / "verdict-locked.txt").read_text(encoding="utf-8").splitlines()
    assert verdict[1] == "exit status: 101"


def test_a_tracked_cargo_config_patch_decides_a_sourceless_entry() -> None:
    """Q8 witness 1: with .cargo/config.toml patching serde to a path it is local; without, Q3."""
    lock = fixture_text(PATHS / "Cargo.lock.gz") + SERDE
    files = _manifests()
    files[".cargo/config.toml"] = '[patch.crates-io]\nserde = { path = "forks/serde" }\n'
    files["forks/serde/Cargo.toml"] = '[package]\nname = "serde"\nversion = "1.0.0"\n'
    assert _summary(_entry(_classify(lock, files), "serde 1.0.0")) == (
        "serde 1.0.0",
        "local",
        (),
        {"path": "forks/serde"},
    )
    del files[".cargo/config.toml"]
    assert _summary(_entry(_classify(lock, files), "serde 1.0.0")) == (
        "serde 1.0.0",
        "unpinned",
        ("missing-digest",),
        {"path_unmatched": "manifest"},
    )


@pytest.mark.parametrize(
    ("patch", "expected"),
    [
        (
            'b = { path = "vendor/b" }',
            (
                "b 0.1.0",
                "local",
                (),
                {"path_ambiguous": "crates/b,vendor/b", "path_unverified": "manifest"},
            ),
        ),
        (
            'b = { path = "../elsewhere/b" }',
            (
                "b 0.1.0",
                "unpinned",
                ("path-escape",),
                {"path": "../elsewhere/b", "path_ambiguous": "../elsewhere/b,crates/b"},
            ),
        ),
    ],
)
def test_two_crates_with_one_name_and_version_are_ambiguous_unless_one_escapes(
    patch: str, expected: tuple[str, str, tuple[str, ...], dict[str, str]]
) -> None:
    """Q8 witness 2: a member and a vendored copy give path_ambiguous; one outside gives the escape.

    Parameters
    ----------
    patch : str
        The recorded ``[patch.crates-io]`` line.
    expected : tuple[str, str, tuple[str, ...], dict[str, str]]
        The entry's key, class, findings and notes.
    """
    files = _manifests()
    files["Cargo.toml"] = files["Cargo.toml"].replace(
        "[patch.crates-io]", f"[patch.crates-io]\n{patch}"
    )
    files["vendor/b/Cargo.toml"] = '[package]\nname = "b"\nversion = "0.1.0"\n'
    result = _classify(fixture_text(PATHS / "Cargo.lock.gz"), files)
    assert _summary(_entry(result, "b 0.1.0")) == expected


@pytest.mark.parametrize(
    "change",
    [{"crates/b/Cargo.toml": UNCERTAIN}, {"vendor/inrepo/Cargo.toml": "[package\n"}],
)
def test_an_unreadable_manifest_leaves_unmatched_entries_unverified(
    change: dict[str, str],
) -> None:
    """Q4: the stripped itoa keeps path_unverified, with no finding, when a manifest is unreadable.

    Parameters
    ----------
    change : dict[str, str]
        The recorded change to the tracked manifests.
    """
    result = _classify(fixture_text(STRIPPED / "Cargo.lock.gz"), {**_manifests(), **change})
    assert _summary(_entry(result, "itoa 1.0.11")) == (
        "itoa 1.0.11",
        "local",
        (),
        {"path_unverified": "manifest"},
    )


def test_without_the_manifests_every_sourceless_entry_stays_unverified() -> None:
    """No path map: unit 5's reading, every package with no source local and unverified."""
    result = classify_cargo_lockfile(fixture_text(PATHS / "Cargo.lock.gz"))
    sourceless = [entry for entry in result.entries if entry.key != "itoa 1.0.11"]
    assert {dict(entry.notes)["path_unverified"] for entry in sourceless} == {"manifest"}
    assert {entry.entry_class for entry in sourceless} == {"local"}

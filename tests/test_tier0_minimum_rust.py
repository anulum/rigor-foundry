# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the run with the lowest Rust version
"""Tell a run with the declared Rust version from its installation and from another version."""

from __future__ import annotations

import time
from dataclasses import replace

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_core_evidence import runs_minimum_rust
from rigor_foundry.tier0_core_languages import evaluate_core_rows
from rigor_foundry.tier0_view import Tier0View

MANIFEST = '[package]\nname = "demo"\nversion = "1.0.0"\nrust-version = "1.85"\n'


@pytest.fixture(scope="module")
def crate(tmp_path_factory: pytest.TempPathFactory) -> Tier0View:
    """Return the view of a crate without a workflow that declares Rust 1.85.

    Parameters
    ----------
    tmp_path_factory : pytest.TempPathFactory
        Holds the repository.

    Returns
    -------
    Tier0View
        The view.
    """
    files = {"Cargo.toml": MANIFEST, "src/lib.rs": "pub fn demo() {}\n"}
    return release_view(tmp_path_factory.mktemp("crate") / "repository", files)


@pytest.mark.parametrize(
    ("workflow", "runs"),
    [
        ("- run: cargo +1.85.0 test --locked", True),
        ("- run: cargo +1.85 check", True),
        ("- run: rustc +1.85.1 --version", True),
        ("- run: rustup run 1.85 cargo test", True),
        ("- run: rustup default 1.85.0", True),
        ("- run: rustup override set 1.85.0", True),
        ('RUSTUP_TOOLCHAIN: "1.85.0"', True),
        ("- run: RUSTUP_TOOLCHAIN=1.85 cargo test", True),
        ("toolchain: 1.85.0", True),
        ("toolchain : 1.85.0", True),
        ('"toolchain": "1.85.0"', True),
        ("- uses: dtolnay/rust-toolchain@1.85.0", True),
        ("rust: [stable, 1.85, beta]", True),
        ("image: rust:1.85-slim", True),
        ("toolchain: 1.85.0-x86_64-unknown-linux-gnu", True),
        ("- name: Check the MSRV", True),
        ("rust-version: ${{ matrix.rust }}", True),
        ("- run: rustup toolchain install 1.85.0 --profile minimal", False),
        ("- run: rustup toolchain uninstall 1.85.0", False),
        ("- run: cargo install --locked demo@1.85.0", False),
        ("- name: The minimum is 1.85", False),
        ("- run: cargo +1.86.0 test", False),
        ("- run: cargo +1.8 test", False),
        ("- run: cargo +1.850 test", False),
        ("- run: cargo +11.85 test", False),
        ("- run: cargo +0.1.85 test", False),
        ("- run: cargo +1.85.0.1 test", False),
        ("- run: cargo +0.1.85.0 test", False),
        ("- run: cargo +0.0.11.85 test", False),
        ("- run: other-tool notcargo +1.85 test", False),
        ("- run: cargo +stable test\n- run: python3 demo.py 1.85", False),
        ("- run: cargo +stable test", False),
        ("trust:1.85", False),
        ("", False),
    ],
)
def test_the_declared_version_has_to_run(crate: Tier0View, workflow: str, runs: bool) -> None:
    """Each form that chooses the toolchain counts, one that only installs it does not.

    Parameters
    ----------
    crate : Tier0View
        The crate.
    workflow : str
        A line of a workflow.
    runs : bool
        Whether it runs Rust 1.85.
    """
    view = replace(crate, wf=workflow)
    assert runs_minimum_rust(view) is runs
    assert evaluate_core_rows(view)["C39"] == ("y" if runs else "gap")


@pytest.mark.parametrize(
    ("manifest", "runs"),
    [
        ('rust-version = "1.85.0"', True),
        ("rust-version='1.85'", True),
        ('rust-version = "1.84"\nrust-version = "1.85"', True),
        ('rust-version = "1.84"', False),
        ('lowest-rust-version = "1.85"', False),
        ("rust-version.workspace = true", False),
        ('edition = "2024"', False),
        ("", False),
    ],
)
def test_a_manifest_has_to_declare_the_version(
    crate: Tier0View, manifest: str, runs: bool
) -> None:
    """Any manifest of a workspace can declare it; without one no version is the lowest.

    Parameters
    ----------
    crate : Tier0View
        The crate.
    manifest : str
        The lines of the manifests.
    runs : bool
        Whether a run with Rust 1.85 is the run with the lowest version.
    """
    assert runs_minimum_rust(replace(crate, cfg=manifest, wf="cargo +1.85 test")) is runs


def test_the_words_alone_need_a_declared_version(crate: Tier0View) -> None:
    """A workflow that speaks of the lowest version checks none when no manifest has it.

    Parameters
    ----------
    crate : Tier0View
        The crate.
    """
    named = replace(crate, wf="- name: Check the MSRV")
    assert runs_minimum_rust(named)
    assert not runs_minimum_rust(replace(named, cfg='edition = "2024"'))


@pytest.mark.parametrize("part", ["cargo +", "1.", "1.8 ", "rust-version = '", "toolchain ", "\n"])
def test_a_hostile_text_is_searched_in_linear_time(crate: Tier0View, part: str) -> None:
    """Four times the text takes about four times as long, whatever it repeats.

    Parameters
    ----------
    crate : Tier0View
        The crate.
    part : str
        What the workflow and the manifest repeat.
    """
    spent: list[float] = []
    for size in (100_000, 400_000):
        text = part * (size // len(part))
        view = replace(crate, cfg=f"{MANIFEST}{text}", wf=text)
        started = time.process_time()
        runs_minimum_rust(view)
        spent.append(time.process_time() - started)
    assert spent[1] < 10 * spent[0] + 0.1

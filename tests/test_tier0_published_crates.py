# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of whose interface somebody outside can use
"""Ask the row on public interfaces about repositories that publish something and others."""

from __future__ import annotations

from pathlib import Path

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_core_languages import evaluate_core_rows, out_of_scope_languages
from rigor_foundry.tier0_published_crates import publishes_a_library

CRATE = '[package]\nname = "demo"\nversion = "1.0.0"\n'
LIBRARY = "pub fn demo() {}\n"
SHARED = CRATE + "publish.workspace = true\n"
TOOL = {"tools/gate.py": "print(1)\n", "pyproject.toml": "[tool.ruff]\nline-length = 99\n"}


@pytest.mark.parametrize(
    ("files", "published"),
    [
        ({"Cargo.toml": CRATE, "src/lib.rs": LIBRARY}, True),
        ({"Cargo.toml": CRATE + 'publish = ["ours"]\n', "src/lib.rs": LIBRARY}, True),
        ({"Cargo.toml": CRATE + "publish = false\n", "src/lib.rs": LIBRARY}, False),
        ({"Cargo.toml": CRATE + "publish = []\n", "src/lib.rs": LIBRARY}, False),
        ({"Cargo.toml": CRATE, "src/main.rs": "fn main() {}\n"}, False),
        ({"Cargo.toml": CRATE + '[lib]\npath = "core/a.rs"\n', "core/a.rs": LIBRARY}, True),
        ({"Cargo.toml": CRATE + '[lib]\npath = "../a.rs"\n', "src/lib.rs": LIBRARY}, False),
        ({"Cargo.toml": CRATE + "lib = 1\n", "src/lib.rs": LIBRARY}, True),
        ({"Cargo.toml": "[package\n", "src/lib.rs": LIBRARY}, True),
        ({"Cargo.toml": '[workspace]\nmembers = ["a"]\n', "src/lib.rs": LIBRARY}, False),
        ({"tests/crate/Cargo.toml": CRATE, "tests/crate/src/lib.rs": LIBRARY}, False),
        ({"vendor/crate/Cargo.toml": CRATE, "vendor/crate/src/lib.rs": LIBRARY}, False),
        ({"README.md": "# Demo\n"}, False),
    ],
)
def test_a_library_is_published_when_its_manifest_allows_it(
    tmp_path: Path, files: dict[str, str], published: bool
) -> None:
    """A crate that Cargo refuses to publish, one without a library and a test's crate are none.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    files : dict[str, str]
        What it tracks.
    published : bool
        Whether one of its crates is a library that Cargo may publish.
    """
    assert publishes_a_library(release_view(tmp_path / "crate", files).committed) is published


@pytest.mark.parametrize(
    ("workspace", "published"),
    [
        ("[workspace.package]\npublish = false\n", False),
        ("[workspace.package]\npublish = true\n", True),
        ('[workspace]\nmembers = ["crates/a"]\n', True),
    ],
)
def test_a_crate_takes_the_answer_of_its_workspace(
    tmp_path: Path, workspace: str, published: bool
) -> None:
    """``publish.workspace = true`` leaves the decision to the manifest above the crate."""
    files = {
        "Cargo.toml": workspace,
        "crates/a/Cargo.toml": SHARED,
        "crates/a/src/lib.rs": LIBRARY,
    }
    assert publishes_a_library(release_view(tmp_path / "crate", files).committed) is published


@pytest.mark.parametrize(
    ("files", "status", "not_asked"),
    [
        (TOOL, "n/a", set()),
        ({**TOOL, "Makefile": "griffe check demo\n"}, "n/a", set()),
        ({**TOOL, "src/demo.py": "A = 1\n"}, "check", {"python"}),
        ({"tools/gate.py": "print(1)\n"}, "n/a", set()),
        ({**TOOL, "Cargo.toml": CRATE, "src/lib.rs": LIBRARY}, "gap", {"python"}),
        (
            {
                **TOOL,
                "Cargo.toml": CRATE,
                "src/lib.rs": LIBRARY,
                "Makefile": "cargo semver-checks\n",
            },
            "y",
            {"python"},
        ),
        (
            {**TOOL, "Cargo.toml": CRATE + "publish = false\n", "src/lib.rs": LIBRARY},
            "n/a",
            set(),
        ),
        ({**TOOL, "web/rank.ts": "export const rank = 1;\n"}, "n/a", set()),
        (
            {**TOOL, "web/a.ts": "export const a = 1;\n", "package.json": "{}"},
            "check",
            {"python", "typescript"},
        ),
        ({"demo/a.py": "A = 1\n", "setup.py": "import setuptools\n"}, "gap", set()),
    ],
)
def test_nobody_is_asked_for_the_interface_of_a_tool(
    tmp_path: Path, files: dict[str, str], status: str, not_asked: set[str]
) -> None:
    """Python that no package holds needs no gate, and the result says why it is not asked.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    files : dict[str, str]
        What it tracks.
    status : str
        The status of the row.
    not_asked : set[str]
        The languages that it names with a reason.
    """
    view = release_view(tmp_path / "tools", files)
    rows = evaluate_core_rows(view)
    assert rows["C08"] == status
    assert out_of_scope_languages(view, rows).get("C08", {}).keys() == not_asked

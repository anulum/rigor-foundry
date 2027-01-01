# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the rows about a package where there is none
"""Ask the rows about a package of repositories that hold one, may hold one, or hold none.

Every repository here is committed with Git and read through the audit's own view.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_core_languages import evaluate_core_rows
from rigor_foundry.tier0_package_scope import NO_PACKAGE
from rigor_foundry.tier0_rules_c import package_notes

ABOUT_A_PACKAGE = ("C01", "C08", "C46", "C47")
TOOLS = {"pyproject.toml": "[tool.ruff]\nline-length = 99\n", "tools/gate.py": "print(1)\n"}
CRATE = '[package]\nname = "demo"\nversion = "1.0.0"\n'
PROJECT = '[project]\nname = "demo"\n'
CODE = "RANK = 1\n"


def _answers(root: Path, files: dict[str, str]) -> tuple[set[str], set[str]]:
    """Commit the files and return the answers of the four rows, and the rows with a reason."""
    view = release_view(root / "repository", files)
    rows = evaluate_core_rows(view)
    notes = package_notes(view, rows)
    assert set(notes.values()) <= {NO_PACKAGE}
    return {rows[row] for row in ABOUT_A_PACKAGE}, set(notes)


@pytest.mark.parametrize(
    "files",
    [
        {},
        {"benchmarks/run.py": CODE},
        {"tools/__init__.py": "", "scripts/demo/__init__.py": "", "scripts/demo/a.py": CODE},
        {"tests/__init__.py": "", "tests/helper.py": CODE},
        {"src/demo/__init__.py": '"""Nothing yet."""\n'},
        {"Cargo.toml": CRATE + "publish = false\n", "src/main.rs": "fn main() {}\n"},
        {"Cargo.toml": '[workspace]\nmembers = ["a"]\n'},
        {"web/package.json": '{"name": "demo", "private": true}\n'},
        {"Project.toml": '[deps]\nDemo = "b5a3"\n'},
        {
            "proofs/lakefile.toml": 'name = "demo"\n',
            "proofs/Demo.lean": "theorem a : 1 = 1 := rfl\n",
        },
        {"tests/demo/setup.py": "import setuptools\n", "vendor/demo/go.mod": "module demo\n"},
        {"tests/crate/Cargo.toml": CRATE, "tests/crate/src/lib.rs": "pub fn a() {}\n"},
        {".github/actions/demo/package.json": '{"name": "demo"}\n'},
    ],
)
def test_without_any_package_the_rows_do_not_apply(tmp_path: Path, files: dict[str, str]) -> None:
    """Tools, tests, proofs and private helpers are no package, and the result says why.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    files : dict[str, str]
        What it tracks beside its tools.
    """
    assert _answers(tmp_path, TOOLS | files) == ({"n/a"}, set(ABOUT_A_PACKAGE))


@pytest.mark.parametrize(
    "files",
    [
        {"src/demo/rank.py": CODE},
        {"src/rank.py": CODE},
        {"demo/__init__.py": "", "demo/rank.py": CODE},
        {"packages/demo/pyproject.toml": PROJECT},
        {"packages/demo/setup.cfg": "[metadata]\nname = demo\n"},
        {"packages/demo/pyproject.toml": "[project\n"},
        {"Cargo.toml": CRATE, "src/main.rs": "fn main() {}\n"},
        {"web/package.json": '{"name": "demo"}\n'},
        {"go.mod": "module example.invalid/demo\n"},
        {"Project.toml": 'name = "Demo"\nuuid = "b5a3"\n'},
        {"lakefile.toml": 'name = "demo"\n'},
    ],
)
def test_a_package_that_nobody_declared_asks_for_a_check(
    tmp_path: Path, files: dict[str, str]
) -> None:
    """Code in the place of a package, or a manifest of any language, leaves the rows open.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    files : dict[str, str]
        What it tracks beside its tools.
    """
    assert _answers(tmp_path, TOOLS | files) == ({"check"}, set())


def test_a_package_of_another_language_has_no_answer_for_python(tmp_path: Path) -> None:
    """Without a ``pyproject.toml`` three rows do not apply, and no reason is made up.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    module = {
        "go.mod": "module example.invalid/demo\n",
        "rank.go": "package demo\n\nconst A = 1\n",
    }
    assert _answers(tmp_path / "go", module) == ({"n/a", "check"}, set())
    assert _answers(tmp_path / "web", {"web/rank.ts": "export const rank = 1;\n"})[0] == {"n/a"}
    unreadable = TOOLS | {"Cargo.toml": "[package\n"}
    assert _answers(tmp_path / "crate", unreadable) == ({"gap", "check"}, set())
    assert _answers(tmp_path / "python", {"src/demo/rank.py": CODE}) == ({"check"}, set())
    assert _answers(tmp_path / "project", TOOLS | {"pyproject.toml": PROJECT}) == ({"gap"}, set())

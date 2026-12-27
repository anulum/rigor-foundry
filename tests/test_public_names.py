# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the package loads a public name when it is used
"""Hold the package to its public names, and an import to what it needs."""

from __future__ import annotations

import ast
import subprocess
import sys
from importlib import import_module
from importlib.metadata import version
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

import rigor_foundry
from rigor_foundry import public_names
from rigor_foundry.public_names import PUBLIC_NAMES


def _loaded_by(program: str) -> set[str]:
    """Return the modules of the package that a new interpreter holds after ``program``."""
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            f"{program}\nimport sys\n"
            "print(*(name for name in sys.modules if name.startswith('rigor_foundry.')))",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    return {name.removeprefix("rigor_foundry.") for name in completed.stdout.split()}


def test_type_checkers_and_the_interpreter_find_the_same_names() -> None:
    """The imports for type checkers, the table and ``__all__`` agree name by name."""
    source = Path(rigor_foundry.__file__).read_text(encoding="utf-8")
    (choice,) = (node for node in ast.parse(source).body if isinstance(node, ast.If))
    imported = {
        alias.asname or alias.name: node.module
        for node in choice.body
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    assert imported == dict(PUBLIC_NAMES)
    assert sorted([*PUBLIC_NAMES, "__version__"]) == sorted(rigor_foundry.__all__)


def test_each_public_name_is_the_object_of_its_module() -> None:
    """A name used twice, or imported from its module, is one object."""
    for name, module in PUBLIC_NAMES.items():
        defined = getattr(import_module(f"rigor_foundry.{module}"), name)
        assert getattr(rigor_foundry, name) is defined, name
        assert name not in vars(rigor_foundry), name
    assert rigor_foundry.__version__ == version("rigor-foundry")


def test_an_import_loads_only_what_it_needs() -> None:
    """The command line and the scanner stay out until something uses them."""
    assert _loaded_by("import rigor_foundry") == {"public_names", "version"}
    admission = _loaded_by("import rigor_foundry.plan_admission")
    assert "plan_admission" in admission
    assert admission.isdisjoint({"cli", "scanner", "campaign_store"})
    assert "models" in _loaded_by("from rigor_foundry import AuditPolicy")


def test_every_public_name_comes_with_a_star() -> None:
    """``from rigor_foundry import *`` asks for each name of ``__all__``."""
    held: dict[str, object] = {}
    exec("from rigor_foundry import *", held)
    assert held.keys() - {"__builtins__"} == set(rigor_foundry.__all__)


@pytest.mark.parametrize("module", ["rule_catalogue", "tier0_builtin"])
def test_a_module_is_found_through_the_package(module: str) -> None:
    """``import rigor_foundry`` was enough to reach each module before, and still is.

    Parameters
    ----------
    module : str
        A module, or a package within the package.
    """
    program = f"import rigor_foundry\nassert rigor_foundry.{module}.__name__"
    assert module in _loaded_by(program)
    assert public_names.__getattr__(module) is import_module(f"rigor_foundry.{module}")


@pytest.mark.parametrize(
    "name", ["typo", "typo.sub", "cli.main", "", "__main__", "__wrapped__", "_private", "py"]
)
def test_another_name_is_refused(name: str) -> None:
    """``rigor_foundry.__main__`` would otherwise run the command line.

    Parameters
    ----------
    name : str
        What neither the package nor a module of it is called.
    """
    with pytest.raises(
        AttributeError, match=r"^module 'rigor_foundry' has no attribute"
    ) as refused:
        getattr(rigor_foundry, name)
    assert refused.value.name == name


def test_the_names_are_listed_before_their_use() -> None:
    """An interactive user completes the names that are not loaded yet."""
    program = (
        "import rigor_foundry\n"
        "assert set(rigor_foundry.__all__) <= set(dir(rigor_foundry))\n"
        "assert dir(rigor_foundry) == sorted(set(dir(rigor_foundry)))"
    )
    assert _loaded_by(program) == {"public_names", "version"}

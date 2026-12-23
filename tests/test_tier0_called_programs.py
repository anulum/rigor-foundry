# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — programs that a repository calls or only installs
"""Tell a called program from an installed one, one form of a line at a time.

The view comes from a real repository; each case adds its line to the text that the audit
searches.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_core_evidence import runs_program
from rigor_foundry.tier0_view import Tier0View


@pytest.fixture(scope="module")
def quiet_view(tmp_path_factory: pytest.TempPathFactory) -> Tier0View:
    """Return the view of a repository that has none of the tools.

    Parameters
    ----------
    tmp_path_factory : pytest.TempPathFactory
        Holds the repository.

    Returns
    -------
    Tier0View
        The view.
    """
    return release_view(tmp_path_factory.mktemp("quiet") / "repository", {"Makefile": "all:\n"})


@pytest.mark.parametrize(
    ("text", "called"),
    [
        ("\tpyright", True),
        ("\t@pyright", True),
        ("  pyright", False),
        ("mypy\tpyright", False),
        ("\tpyright is the second checker", False),
        ("pip install \\\n\tpyright", False),
        ("pyright demo", True),
        ("pyright is the second checker", False),
        ("pyright - the second checker", False),
        ("pyright -p pyproject.toml", True),
        ("pyright --stats src", True),
        ("pyright $(FILES) more", True),
        ("pyright . more", True),
        ("pyright {posargs} more", True),
        ("pyright demo/api demo/cli", True),
        ("pyright src more", True),
        ("pyright tests more", True),
        ("pyright tools more", True),
        ("  - pyright demo", True),
        ("  - pyright", False),
        ("  @pyright demo", True),
        ("- run: pyright", True),
        ("- run:  pyright", True),
        ("mypy src && pyright", True),
        ("mypy src;pyright", True),
        ("mypy src || pyright", True),
        ('WORDS = r"mypy | pyright"', False),
        ("if pyright; then", True),
        ("then pyright; fi", True),
        ("found=$(pyright)", True),
        ("python -I -m pyright", True),
        ("npx pyright", True),
        ("npx --no-install pyright", True),
        ("npx pyright-langserver", False),
        ("uvx pyright", True),
        ("uv run --frozen -q pyright", True),
        ("poetry run pyright", True),
        ("pdm run pyright", True),
        ("hatch run pyright", True),
        ("uv add pyright", False),
        ("- run: npm ci --prefix .github/pyright", False),
        ("- name: Install Pyright", False),
        (".venv/bin/pyright", True),
        ("node_modules/.bin/pyright", True),
        ("node_modules/.bin/pyright-langserver", False),
        ('command="pyright demo",', True),
        ('command="pyright --warnings src"', True),
        ('"Pyright is the second checker"', False),
        ('"types": "pyright"', True),
        ('"name": "pyright"', False),
        ('"pyright": "1.1.414"', False),
        ('session.run("pyright")', True),
        ('session.run(\n    "pyright",', True),
        ('session.install("pyright", "mypy")', False),
        ('["pyright", "--warnings"]', True),
        ('[\n    "pyright",\n    "./demo",\n]', True),
        ('["pyright", "mypy"]', False),
        ("[tool.pyright]", True),
        ("[demo] # [tool.pyright]", False),
        ("- id: pyright", True),
        ("- uses: jakebailey/pyright-action@0", True),
        ("- uses: ./.github/actions/pyright", True),
        ("- uses: demo/copyright-years@0", False),
    ],
)
def test_a_program_counts_where_something_runs_or_configures_it(
    quiet_view: Tier0View, text: str, called: bool
) -> None:
    """A call or a setting is found; a dependency, a longer name and a sentence are not.

    Parameters
    ----------
    quiet_view : Tier0View
        A repository without the program.
    text : str
        The line or lines that name the program.
    called : bool
        Whether they use it.
    """
    view = replace(quiet_view, cfg=f"{quiet_view.cfg}\n{text}\nend\n")
    assert runs_program(view, "pyright") is called


@pytest.mark.parametrize(
    ("step", "called"),
    [
        ("run: |\n    mypy\n    pyright", True),
        ("run: pip install \\\n    pyright", False),
        ("description: >\n    pyright is the second checker", False),
    ],
)
def test_a_program_alone_on_a_line_counts_in_a_step(
    quiet_view: Tier0View, step: str, called: bool
) -> None:
    """Only a workflow shows that such a line is a call, unless it goes on from the one above.

    Parameters
    ----------
    quiet_view : Tier0View
        A repository without the program.
    step : str
        The step that names the program.
    called : bool
        Whether it runs it.
    """
    view = replace(quiet_view, cfg=f"{quiet_view.cfg}\n{step}\n", wf=f"{step}\n")
    assert runs_program(view, "pyright") is called

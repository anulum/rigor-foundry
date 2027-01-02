# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the TOML documents of a repository
"""Parse TOML, and audit a repository whose TOML is nested more deeply than Python follows."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository
from tier0_profile_of_all_rows import profile_of_all_rows

from rigor_foundry.cli import main
from rigor_foundry.toml_documents import parse_toml

DEEP = "[" * 3 * sys.getrecursionlimit() + "]" * 3 * sys.getrecursionlimit()
"""An array that is well-formed and nested more deeply than Python lets functions call each other."""


def test_a_document_is_parsed_and_a_fault_of_its_syntax_refused() -> None:
    """The values are those of the parser of Python, and so are the words of a refusal."""
    assert parse_toml('name = "x"\n[part]\nnumbers = [1, 2.5]\n') == {
        "name": "x",
        "part": {"numbers": [1, 2.5]},
    }
    with pytest.raises(ValueError, match="at line 1, column 5"):
        parse_toml("x = \n")


@pytest.mark.parametrize("text", [f"x = {DEEP}\n", "x = " + "{a = " * 3000 + "1" + "}" * 3000])
def test_a_document_that_is_nested_too_deeply_is_refused_like_a_malformed_one(text: str) -> None:
    """The caller needs one answer, whether the syntax or the depth is at fault.

    Parameters
    ----------
    text : str
        A document that is well-formed, apart from its depth.
    """
    with pytest.raises(ValueError, match=r"^the TOML document is nested too deeply$"):
        parse_toml(text)


@pytest.mark.parametrize(
    ("command", "result"),
    [
        ("scan --root", '"candidates"'),
        ("lockfile-integrity --root", "3 lockfiles, 0 classified, 3 refused"),
        ("tier0-audit --repository", '"cells"'),
    ],
)
def test_one_nested_file_does_not_end_the_audit_of_a_repository(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str, result: str
) -> None:
    """Every kind of TOML file is nested too deeply, and the command still gives its result.

    Parameters
    ----------
    tmp_path : Path
        Where the repository and its profile are.
    capsys : pytest.CaptureFixture[str]
        What the command prints.
    command : str
        The command, up to the folder of the repository.
    result : str
        A part of the result.
    """
    repository = GitRepository.create(tmp_path / "demo")
    package = '[package]\nname = "x"\nversion = "1.0.0"\n'
    for name, start in (
        ("pyproject.toml", '[project]\nname = "x"\nversion = "1.0.0"\nlicense = "MIT"\n'),
        ("Cargo.toml", package),
        ("Cargo.lock", f"version = 4\n[{package[:9]}]{package[9:]}"),
        ("poetry.lock", ""),
        ("pylock.toml", 'lock-version = "1.0"\n'),
        ("pixi.toml", '[tasks]\ntest = "pytest"\n'),
        ("REUSE.toml", "version = 1\n"),
        ("Project.toml", 'name = "x"\n'),
    ):
        repository.write_text(name, f"{start}[nested]\nvalues = {DEEP}\n")
    repository.commit()
    given = [*command.split(), str(repository.root)]
    if command.startswith("tier0"):
        profile = tmp_path / "profile.json"
        profile.write_text(json.dumps(profile_of_all_rows()), encoding="utf-8")
        given += ["--profile", str(profile)]
        given += ["--profile-sha256", hashlib.sha256(profile.read_bytes()).hexdigest()]
    status = main(given)
    printed = capsys.readouterr()
    assert (status, printed.err) == (0, "")
    assert result in printed.out

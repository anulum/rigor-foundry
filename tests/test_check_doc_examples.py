# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the check of the documented examples
"""Run and type-check the examples of small repositories."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools.check_doc_examples import VALUES, main, program_of

_MODULE = '''"""Give a number."""


def double(number: int) -> int:
    """Return twice the number.

    >>> double(2)
    4
    """
    return 2 * number
'''


def _repository(root: Path, values: str = "", module: str = _MODULE, **pages: str) -> Path:
    """Write a package, its pages and the declared values; return the repository."""
    texts = {f"docs/{name}.md": text for name, text in pages.items()}
    for name, text in {"src/numbers_/__init__.py": module, VALUES: values, **texts}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    (root / "src/numbers_/py.typed").touch()
    command = ["git", "init", "--quiet", str(root)]
    subprocess.run(command, check=True, timeout=HANG_GUARD_SECONDS)
    return root


def _page(*blocks: str) -> str:
    """Return a page with a title and one Python example per block."""
    return "# Page\n" + "".join(f"\n```python\n{block}\n```\n" for block in blocks)


def test_a_line_keeps_the_number_that_it_has_in_the_page() -> None:
    """Every Python fence is read, also an indented one, and no other text."""
    page = "# T\n\n```python\na = 1\n```\n\n```bash\nls\n```\n\n- b\n\n  ~~~py\n  b = a\n\n  c = b\n  ~~~\n"
    program = program_of(page)
    assert program.splitlines() == ["", "", "", "a = 1", *[""] * 9, "b = a", "", "c = b"]
    assert program_of("\n```py\na = 1\n```\n").splitlines() == ["", "", "a = 1"]
    assert program_of("# T\n\n```json\n{}\n```\n") == ""


def test_examples_that_hold_are_accepted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A page runs in a repository of its own; one with a host's value is checked by type.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    runs = _page(
        "from pathlib import Path\nfrom numbers_ import double\nfour = double(2)",
        (
            "assert four == 4\nassert Path('.git').is_dir()\nassert Path('src/example.py').is_file()"
        ),
    )
    typed = _page("from numbers_ import double\nfound = double(given)\nassert when.year")
    values = '["docs/typed.md"]\ngiven = "int"\nwhen = "datetime.datetime"\n'
    root = _repository(tmp_path, values, runs=runs, typed=typed, plain="# No example\n")
    assert main(["--root", str(root)]) == 0
    assert capsys.readouterr().out == "Every documented Python example holds\n"


def test_pages_that_need_no_value_of_the_host_are_only_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without a declared value nothing is left for the type check, and the runs decide.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    root = _repository(tmp_path, runs=_page("from numbers_ import double\nassert double(2) == 4"))
    assert main(["--root", str(root)]) == 0
    assert capsys.readouterr().out == "Every documented Python example holds\n"


def test_every_example_that_does_not_hold_is_named_with_its_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A failed run, a wrong type, a syntax error and a wrong docstring are all reported.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    values = '["docs/typed.md"]\ngiven = "int"\nspare = "int"\nmade = "int"\n\n["docs/gone.md"]\na = "int"\n'
    root = _repository(
        tmp_path,
        values,
        _MODULE.replace("    4\n", "    5\n"),
        runs=_page("x = 1", "print(y)"),
        typed=_page("from numbers_ import double\nmade = double(amount=given)"),
        wrong=_page("a = ="),
    )
    assert main(["--root", str(root)]) == 1
    reports = capsys.readouterr().err
    assert 'File "docs/runs.md", line 8, in <module>' in reports
    assert "NameError: name 'y' is not defined" in reports
    assert 'docs/typed.md:5: error: Unexpected keyword argument "amount" for "double"' in reports
    assert "docs/wrong.md:4: invalid syntax" in reports
    assert f"{VALUES}: docs/gone.md has no Python example" in reports
    assert f"{VALUES}: docs/typed.md does not need made" in reports
    assert f"{VALUES}: docs/typed.md does not need spare" in reports
    assert "does not need given" not in reports
    assert "Expected:\n    5\nGot:\n    4" in reports


def test_a_repository_without_an_example_does_not_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """No page and no docstring with an example is a finding, not a pass.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    root = _repository(tmp_path, module='"""Empty."""\n', plain="# No example\n")
    assert main(["--root", str(root)]) == 1
    reports = capsys.readouterr().err
    assert "no page has a Python example" in reports
    assert "no tests ran" in reports

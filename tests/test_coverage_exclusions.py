# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the reader of coverage comments
"""Read coverage comments at every place where the formatter or a person puts one."""

from __future__ import annotations

import ast

import pytest

from tools.coverage_exclusions import coverage_exclusions


def _read(source: str) -> list[tuple[int, str, str, str | None]]:
    """Return line, kind, symbol and the text of the statement for each comment."""
    return [
        (
            found.line,
            found.kind,
            found.symbol,
            ast.get_source_segment(source, found.statement) if found.statement else None,
        )
        for found in coverage_exclusions(source, ast.parse(source))
    ]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("a = 1\n", []),
        ("a = 1  # the pragma: no cover\n", []),
        ("a = 1  # Pragma: No Cover\n", []),
        ("a = 1  # why  # pragma: no cover\n", [(1, "cover", "", "a = 1")]),
        ("a = '# pragma: no cover'\n", [(1, "cover", "", "a = '# pragma: no cover'")]),
        ("a = 1  # pragma no coverage\n", [(1, "cover", "", "a = 1")]),
        ("a = 1  # pragma: no cover\n", [(1, "cover", "", "a = 1")]),
        ("a = 1  #PRAGMA NO COVER because\n", [(1, "cover", "", "a = 1")]),
        ("while a:  # pragma: no branch\n    b\n", [(1, "branch", "", "while a:\n    b")]),
        ("if a: b  # pragma: no cover\n", [(1, "cover", "", "if a: b")]),
        ("a = [\n    1,  # pragma: no cover\n]\n", [(2, "cover", "", "a = [\n    1,\n]")]),
        ("if (\n    a\n):  # pragma: no cover\n    b\n", [(3, "cover", "", "if (\n    a\n):")]),
        ("if a:\n    b  # pragma: no cover\n", [(2, "cover", "", "b")]),
        ("if a:\n    b\nelse:  # pragma: no cover\n    c\n", [(3, "cover", "", None)]),
        ("# pragma: no cover\na = 1\n", [(1, "cover", "", None)]),
        (
            "try:\n    a\nexcept E:  # pragma: no cover\n    b\n",
            [(3, "cover", "", "except E:")],
        ),
    ],
)
def test_a_comment_belongs_to_the_statement_whose_head_it_stands_at(
    source: str, expected: list[tuple[int, str, str, str | None]]
) -> None:
    """A long head has the comment on its last line, and an ``else`` is no statement.

    Parameters
    ----------
    source : str
        Text of a module.
    expected : list[tuple[int, str, str, str | None]]
        The comments; the text of a statement is given without its comments and its body.
    """
    found = _read(source)
    assert [row[:3] for row in found] == [row[:3] for row in expected]
    for (_, _, _, text), (_, _, _, wanted) in zip(found, expected, strict=True):
        if text is None or wanted is None:
            assert text is wanted
        else:
            without_comments = text.replace("  # pragma: no cover", "").replace(
                "  # pragma: no branch", ""
            )
            assert without_comments.startswith(wanted)


def test_the_symbol_is_the_function_that_the_register_names() -> None:
    """A nested function counts to the one around it, and a class names its method."""
    source = (
        "class A:\n"
        "    b = 1  # pragma: no cover\n"
        "    class C:\n"
        "        async def d(self):\n"
        "            def e():\n"
        "                f  # pragma: no cover\n"
        "def g(): h  # pragma: no cover\n"
    )
    assert [(row[0], row[2]) for row in _read(source)] == [(2, "A"), (6, "A.C.d"), (7, "g")]

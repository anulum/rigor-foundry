# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the changes that mutation testing makes
"""Read, compile and call the mutants of small modules."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from tools.module_mutants import module_mutants


def _changes(source: str) -> list[str]:
    """Return the changes made in ``source``."""
    return [mutant.change for mutant in module_mutants(source)]


@pytest.mark.parametrize(
    ("source", "changes"),
    [
        ("a == b", ["Eq -> NotEq"]),
        ("a != b", ["NotEq -> Eq"]),
        ("a < b <= c", ["Lt -> LtE", "LtE -> Lt"]),
        ("a > b >= c", ["Gt -> GtE", "GtE -> Gt"]),
        ("a in b", ["In -> NotIn"]),
        ("a not in b", ["NotIn -> In"]),
        ("a is b", ["Is -> IsNot"]),
        ("a is not b", ["IsNot -> Is"]),
        ("a and b", ["And -> Or"]),
        ("a or b", ["Or -> And"]),
        ("not a", ["Not -> removed"]),
        ("-a", []),
        ("a + b", ["Add -> Sub"]),
        ("a -= b", ["Sub -> Add"]),
        ("a * b", ["Mult -> Add"]),
        ("a // b", ["FloorDiv -> Mult"]),
        ("a << b", ["LShift -> RShift"]),
        ("a >> b", ["RShift -> LShift"]),
        ("a & b", ["BitAnd -> BitOr"]),
        ("a | b", ["BitOr -> BitAnd"]),
        ("a / b", []),
        ("True", ["True -> False"]),
        ("False", ["False -> True"]),
        ("3", ["3 -> 4"]),
        ("'text'", []),
        ("2.5", []),
    ],
)
def test_each_operator_and_constant_has_one_change(source: str, changes: list[str]) -> None:
    """A text, a fraction, a sign and a division have none.

    Parameters
    ----------
    source : str
        One expression or statement.
    changes : list[str]
        The names of its changes.
    """
    assert _changes(source) == changes


def test_a_mutant_carries_the_whole_module_with_one_change() -> None:
    """The other operators keep their meaning, and the line is that of the source."""
    source = "def check(a, b):\n    # a comment\n    return a == 1 and not b\n"
    mutants = module_mutants(source)
    assert [mutant.line for mutant in mutants] == [3, 3, 3, 3]
    results = {}
    for mutant in mutants:
        scope: dict[str, object] = {}
        exec(compile(mutant.source, "check.py", "exec"), scope)
        check = scope["check"]
        assert callable(check)
        results[mutant.change] = [bool(check(*pair)) for pair in ((1, False), (0, False), (1, 1))]
    assert results == {
        "And -> Or": [True, True, True],
        "Eq -> NotEq": [False, True, False],
        "1 -> 2": [False, False, False],
        "Not -> removed": [False, False, True],
    }


def test_a_chain_and_a_truth_value_change_in_one_place_only() -> None:
    """The comparisons before and after the changed one stay, and so does their order."""
    assert [mutant.source for mutant in module_mutants("a < b == c in d\n")] == [
        "a <= b == c in d\n",
        "a < b != c in d\n",
        "a < b == c not in d\n",
    ]
    assert [mutant.source for mutant in module_mutants("a = True\nb = False\n")] == [
        "a = False\nb = False\n",
        "a = True\nb = True\n",
    ]


def test_a_mutant_cannot_be_changed_afterwards() -> None:
    """The text that was tried is the text that the report names."""
    (mutant,) = module_mutants("a = 1\n")
    for field in ("line", "change", "source"):
        with pytest.raises(FrozenInstanceError):
            setattr(mutant, field, None)


def test_annotations_and_excluded_statements_are_not_changed() -> None:
    """No test can notice a change in either of them."""
    assert _changes("def f(a: Literal[1]) -> Literal[2]:\n    b: Literal[3] = 4\n") == ["4 -> 5"]
    assert _changes("if a == b:  # pragma: no cover\n    c = 1\nd = 2\n") == ["2 -> 3"]
    assert _changes("if (\n    a == b\n):  # pragma: no cover\n    c = 1\n") == []
    assert _changes("while a == 1:  # pragma: no branch\n    b\n") == ["Eq -> NotEq", "1 -> 2"]

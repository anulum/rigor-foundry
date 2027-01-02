# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for code that no rule can read
"""Verify that one file cannot end a scan, and that none is passed over in silence."""

from __future__ import annotations

from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.models import Candidate
from rigor_foundry.scanner import scan_repository

_BRANCHES = 1400  # Python 3.11 parses hardly more than this


def _found(path: Path, files: dict[str, str]) -> tuple[Candidate, ...]:
    """Return the candidates of one scan of a repository that holds these files."""
    repository = GitRepository.create(path / "repository")
    for name, text in files.items():
        repository.write_text(name, text)
    repository.write_policy()
    repository.commit()
    return scan_repository(repository.root).candidates


def _at(candidates: tuple[Candidate, ...], path: str) -> list[tuple[str, str, int]]:
    """Return the rule, the symbol and the line of each candidate of a file, without its licence."""
    return [
        (item.rule_id, item.symbol, item.anchor.line_start)
        for item in candidates
        if item.path == path and item.category != "documentation"
    ]


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ("VALUE = 1\nOTHER = = 2\nLAST = 3\n", 2),
        ("VALUE = 1\nclass Open:\n", 2),
        ("VALUE = " + "-" * 100_000 + "1\n", 1),
    ],
    ids=["refused", "without a body", "nested too deeply"],
)
def test_python_that_does_not_parse_is_reported_and_the_scan_goes_on(
    text: str, line: int, tmp_path: Path
) -> None:
    """No rule finds anything in such a file, which must not look like a clean one."""
    found = _found(
        tmp_path,
        {
            "src/pkg/later.py": text,
            "tests/test_later.py": text,
            "src/pkg/other.py": "def run(text: str) -> object:\n    return eval(text)\n",
        },
    )
    assert _at(found, "src/pkg/later.py") == [
        ("GV002-unscanned-tracked-code", "python-syntax", line)
    ]
    assert _at(found, "tests/test_later.py") == [("TA009-unparseable-python-test", "", line)]
    assert ("AS001-dynamic-code-execution", "eval", 2) in _at(found, "src/pkg/other.py")


def test_a_long_chain_or_many_branches_are_read_like_any_other_code(tmp_path: Path) -> None:
    """Python parses them, and each rule still says what it says about a short file."""
    chain = (
        "def chain(made, text):\n    made" + ".add(1)" * _BRANCHES + "\n    return eval(text)\n"
    )
    many = "    if value == 0:\n        return 0\n" + "".join(
        f"    elif value == {number}:\n        return {number}\n" for number in range(_BRANCHES)
    )
    clock = "import time\n\n\ndef test_clock(value):\n    if value == 0:\n        pass\n" + (
        "    elif value:\n        assert time.time() > 0\n" * _BRANCHES
    )
    found = _found(
        tmp_path,
        {
            "src/pkg/chain.py": chain,
            "src/pkg/one.py": f"def one(value):\n{many}    return None\n",
            "src/pkg/two.py": f"def two(value):\n{many}    return None\n",
            "src/pkg/three.py": f"def three(value):\n{many}    return 1\n",
            "tests/test_clock.py": clock,
        },
    )
    assert ("AS001-dynamic-code-execution", "eval", 3) in _at(found, "src/pkg/chain.py")
    (copied,) = (item for item in found if item.rule_id == "AR006-duplicate-python-implementation")
    assert copied.evidence.endswith("values=pkg.one.one, pkg.two.two")
    (timed,) = (item for item in found if item.rule_id.startswith("PR001"))
    assert f"occurrences={_BRANCHES}" in timed.evidence

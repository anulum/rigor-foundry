# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — every approved text belongs to a test
"""Find approved texts that no test compares any more.

Syrupy reports them itself, but not in the partitions of the hosted run: each partition runs
some of the modules, and the texts of the others would all count as unused.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

SNAPSHOTS = Path(__file__).parent / "__snapshots__"
_NAME = re.compile(r"^# name: (?P<test>\w+)", re.MULTILINE)


def _tests_with_snapshots(module: Path) -> set[str]:
    """Return the names of the functions of a module that take the fixture ``snapshot``."""
    return {
        node.name
        for node in ast.walk(ast.parse(module.read_text(encoding="utf-8")))
        if isinstance(node, ast.FunctionDef)
        and "snapshot" in {argument.arg for argument in node.args.args}
    }


@pytest.mark.parametrize("approved", sorted(SNAPSHOTS.iterdir()), ids=lambda path: path.stem)
def test_every_approved_text_belongs_to_a_test(approved: Path) -> None:
    """A test that goes or changes its name takes its text with it."""
    named = set(_NAME.findall(approved.read_text(encoding="utf-8")))
    assert approved.suffix == ".ambr"
    assert named == _tests_with_snapshots(approved.parent.parent / f"{approved.stem}.py")

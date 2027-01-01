# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the single pass of the rule families
"""Run several rule families over a real repository and read every file once."""

from __future__ import annotations

import warnings
from collections import Counter
from pathlib import Path

from repository_audit_git_repository import GitRepository

from rigor_foundry.api_compatibility import scan_api_compatibility
from rigor_foundry.application_security import scan_application_security
from rigor_foundry.architecture import scan_architecture
from rigor_foundry.data_privacy import data_privacy_candidates, scan_data_privacy
from rigor_foundry.file_rules import scan_file_rules
from rigor_foundry.git_inventory import GitInventory, load_git_inventory
from rigor_foundry.godfiles import scan_godfiles
from rigor_foundry.models import AuditPolicy, Candidate
from rigor_foundry.operations import scan_operations
from rigor_foundry.performance import scan_performance
from rigor_foundry.reliability import reliability_candidates, scan_reliability
from rigor_foundry.rule_families import FileFamily, scan_files
from rigor_foundry.scanner import scan_repository
from rigor_foundry.scientific import scan_scientific
from rigor_foundry.source_file import SourceFile
from rigor_foundry.test_authenticity import scan_test_authenticity

_ESCAPE = "ESCAPE = '" + "\\" + "q'\n"
# One finding at least for every family that judges files.
_MODULE = (
    _ESCAPE
    + """from os import *
import logging
__all__ = ["run"]
def run(password, items=[]):
    try:
        print(eval(password))
    except:
        logging.error(password)
"""
    + "api_"
    + "key = 'a-real-looking-value'\n"
    + "# filler\n" * AuditPolicy().source_line_threshold
)
_TEST = """import random
import time
from pkg import _hidden
def test_numbers():
    assert random.random() == 0.5
    assert time.time()
def test_nothing():
    _hidden()
"""
_FAMILIES = (
    scan_test_authenticity,
    scan_application_security,
    scan_reliability,
    scan_data_privacy,
    scan_scientific,
    scan_operations,
    scan_performance,
    scan_godfiles,
    scan_architecture,
    scan_api_compatibility,
)


def _inventory(root: Path) -> tuple[GitRepository, GitInventory]:
    """Commit a repository in which every family finds something."""
    repository = GitRepository.create(root / "repository")
    repository.write_text("src/pkg/__init__.py", "_hidden = print\n")
    repository.write_text("src/pkg/module.py", _MODULE)
    repository.write_text("tests/test_module.py", _TEST)
    repository.write_text("notes.md", "nothing\n")
    repository.write_policy()
    repository.commit()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return repository, load_git_inventory(repository.root)


def _identities(candidates: tuple[Candidate, ...]) -> Counter[str]:
    """Count the candidates by their identity."""
    return Counter(item.candidate_id for item in candidates)


def test_one_pass_finds_what_every_family_finds_alone(tmp_path: Path) -> None:
    """No family is missing in the common pass, and none sees another result there."""
    repository, inventory = _inventory(tmp_path)
    policy = AuditPolicy()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        alone = [family(inventory, policy) for family in _FAMILIES]
        together = scan_file_rules(inventory, policy)
        report = scan_repository(repository.root)
    assert [
        family.__name__ for family, found in zip(_FAMILIES, alone, strict=True) if not found
    ] == []
    expected = _identities(tuple(item for found in alone for item in found))
    assert _identities(together) == expected
    categories = {item.category for found in alone for item in found}
    reported = tuple(item for item in report.candidates if item.category in categories)
    assert _identities(reported) == expected


def test_a_whole_scan_parses_every_python_file_once(tmp_path: Path) -> None:
    """The parser warns about the one wrong escape once, not once for each family."""
    repository, _ = _inventory(tmp_path)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        scan_repository(repository.root)
    assert [(item.filename, item.lineno) for item in caught] == [("src/pkg/module.py", 1)]


def test_families_get_every_file_in_order_and_keep_their_own_results(tmp_path: Path) -> None:
    """Files of all languages are read, and the results stand family by family."""
    _, inventory = _inventory(tmp_path)
    policy = AuditPolicy()
    seen: list[tuple[str, str]] = []

    def watch(name: str) -> FileFamily:
        def judge(source: SourceFile) -> tuple[Candidate, ...]:
            seen.append((name, source.item.path))
            return ()

        return FileFamily(judge)

    assert scan_files(inventory, watch("first"), watch("second")) == ()
    paths = [item.path for item in inventory.files]
    assert seen == [(name, path) for path in paths for name in ("first", "second")]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        privacy = scan_data_privacy(inventory, policy)
        reliability = scan_reliability(inventory, policy)
        both = scan_files(
            inventory, FileFamily(data_privacy_candidates), FileFamily(reliability_candidates)
        )
    assert privacy
    assert reliability
    assert both == (*privacy, *reliability)

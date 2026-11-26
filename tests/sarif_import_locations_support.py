# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tracked-only SARIF import location tests on real repositories
# RigorFoundry — real repository fixtures for SARIF import location tests
"""Create and inspect real repository fixtures for SARIF import location tests."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.candidate_anchor import TrackedBlobAnchor
from rigor_foundry.git_inventory import GitInventory, load_git_inventory
from rigor_foundry.sarif import report_sarif
from rigor_foundry.sarif_import_document import parse_sarif_document
from rigor_foundry.sarif_import_locations import (
    LocationRoots,
    RunLocations,
    route_result,
)
from rigor_foundry.sarif_import_records import (
    ImportedCandidate,
    ImportObservation,
    ImportSkip,
)
from rigor_foundry.sarif_import_rules import RunRules
from rigor_foundry.scanner import scan_repository

ROOT_ID = "%SRCROOT%"


@dataclass(frozen=True)
class Scanned:
    """A real repository, its inventory, and the SARIF that RigorFoundry exported for it."""

    repository: GitRepository
    inventory: GitInventory
    sarif: str
    run: dict[str, Any]
    rules: RunRules


def scan_fixture(root: Path) -> Scanned:
    """Commit a small real repository, scan it, and export its SARIF."""
    repository = GitRepository.create(root)
    repository.write_text("src/pkg/core.py", "VALUE = 1\nOTHER = 2\n")
    repository.write_text(
        "src/pkg/über file.py",
        "import os  # noqa: F401\nVALUE = os.sep\nOTHER = 2  # type: ignore\n",
    )
    repository.write_text("tests/test_core.py", "from pkg.core import VALUE  # noqa: F401\n")
    repository.write_policy()
    repository.commit()
    report = scan_repository(repository.root, Path("rigor-foundry-policy.json"))
    sarif = report_sarif(report)
    (run,) = parse_sarif_document(sarif.encode()).runs
    rules = RunRules.build("semgrep", run)
    return Scanned(repository, load_git_inventory(repository.root), sarif, run, rules)


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> Scanned:
    """Return one shared real scanned repository.

    Parameters
    ----------
    tmp_path_factory : pytest.TempPathFactory
        Owned module-scoped directory allocation.

    Returns
    -------
    Scanned
        The repository, its inventory and its exported SARIF.
    """
    return scan_fixture(tmp_path_factory.mktemp("locations") / "repository")


def location_roots(scanned: Scanned, checkout: str | None = None) -> LocationRoots:
    """Declare the scanned checkout, or another producer-side path, as the root."""
    return LocationRoots(checkout or scanned.repository.root.as_posix(), frozenset({ROOT_ID}))


def route_fixture_result(
    scanned: Scanned,
    result: dict[str, Any],
    run: dict[str, Any] | None = None,
    roots: LocationRoots | None = None,
    inventory: GitInventory | None = None,
) -> ImportedCandidate | ImportObservation | ImportSkip:
    """Route one result of the real run, or of a variant of it."""
    locations = RunLocations.build(
        scanned.run if run is None else run,
        scanned.inventory if inventory is None else inventory,
        roots or location_roots(scanned),
    )
    return route_result("semgrep", result, scanned.rules, locations, run_index=0, result_index=0)


def at_fixture_location(
    scanned: Scanned, artifact: dict[str, Any], **region: Any
) -> dict[str, Any]:
    """Return the real exported result on ``src/pkg/core.py`` pointed at another location."""
    result: dict[str, Any] = copy.deepcopy(
        next(
            item
            for item in scanned.run["results"]
            if item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            == "src/pkg/core.py"
        )
    )
    physical = result["locations"][0]["physicalLocation"]
    physical["artifactLocation"] = artifact
    physical["region"] = region or {"startLine": 2}
    return result


def anchored_result(outcome: object) -> TrackedBlobAnchor:
    """Return the anchor of an imported candidate, or fail."""
    assert isinstance(outcome, ImportedCandidate), outcome
    return outcome.anchor


def skip_reason(outcome: object) -> str:
    """Return the reason of a skip, or fail."""
    assert isinstance(outcome, ImportSkip), outcome
    return outcome.reason

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — size and residual register check
"""Hold the size register and the residual register against the files as they are now.

Both registers name code as it was when someone last read it: the size register by line
counts, the residual register by digests of functions. A commit that changes such code
needs a new reading and a new entry. A size decision also names the number of lines above
which it has to be made again. A comment takes a guard that no input reaches out of the
coverage measurement, and the residual register holds its reason and its tests, so neither may
stand without the other. The commit hook runs this check, so a forgotten entry does not wait
for the test suite.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Final

from rigor_foundry.coverage_residuals import (
    DEFAULT_COVERAGE_RESIDUAL_MANIFEST,
    CoverageResidualManifest,
    coverage_residual_errors,
)
from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.godfiles import scan_godfiles
from rigor_foundry.policy_models import AuditPolicy
from tools._repository import ROOT
from tools.coverage_exclusions import coverage_exclusions

POLICY: Final = "rigor-foundry-policy.json"
LARGE: Final = "GF001-large-responsibility-owner"
_LINE_LIMIT: Final = re.compile(r"exceeds (\d+) lines")


def size_findings(root: Path = ROOT) -> list[str]:
    """Return every point in which the size decisions do not fit the files.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository.

    Returns
    -------
    list[str]
        A large file without a decision, a decision about a file that is no longer
        large, a file above the number of lines that its own decision names, and every
        fault that the size scanner finds in a register.
    """
    policy = AuditPolicy.from_path(root / POLICY)
    candidates = scan_godfiles(load_git_inventory(root), policy)
    large = {item.path: item.evidence for item in candidates if item.rule_id == LARGE}
    faults = [f"{item.path}: {item.evidence}" for item in candidates if item.rule_id != LARGE]
    if faults:
        return faults
    decided = {
        row["path"]: (row["lines"], _LINE_LIMIT.search(row["reassess_when"]))
        for register in policy.module_size_registries
        for row in json.loads((root / register).read_text(encoding="utf-8"))["files"]
    }
    return [
        *(f"{path}: {large[path]}, no decision" for path in sorted(set(large) - set(decided))),
        *(f"{path}: a decision, but no large file" for path in sorted(set(decided) - set(large))),
        *(
            f"{path}: {lines} lines, above the {limit[1]} of its decision; "
            "split it or decide again"
            for path, (lines, limit) in sorted(decided.items())
            if limit is not None and lines > int(limit[1])
        ),
    ]


def exclusion_findings(root: Path = ROOT) -> list[str]:
    """Return every point in which the residual register and the coverage comments differ.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository; its residual register has to be sound.

    Returns
    -------
    list[str]
        An excluded statement without its one entry of the class ``runtime-invariant``, and
        an entry of that class whose guard is still measured.
    """
    manifest = CoverageResidualManifest.from_path(root / DEFAULT_COVERAGE_RESIDUAL_MANIFEST)
    invariants = [
        residual
        for residual in manifest.residuals
        if residual.classification == "runtime-invariant"
    ]
    excluded: set[str] = set()
    findings: list[str] = []
    source_roots = AuditPolicy.from_path(root / POLICY).source_roots
    for item in load_git_inventory(root).text_files():
        if item.path.split("/", 1)[0] not in source_roots or not item.path.endswith(".py"):
            continue
        source = item.text or ""
        for exclusion in coverage_exclusions(source, ast.parse(source)):
            statement = exclusion.statement
            guard = ast.get_source_segment(source, statement) if statement else None
            entries = {
                residual.residual_id
                for residual in invariants
                if (residual.source_path, residual.symbol) == (item.path, exclusion.symbol)
                and residual.guard in (guard or "")
            }
            excluded |= entries
            if len(entries) != 1:
                findings.append(
                    f"{item.path}:{exclusion.line}: excluded from coverage with "
                    f"{len(entries)} entries in {DEFAULT_COVERAGE_RESIDUAL_MANIFEST}, needs one"
                )
    return findings + [
        f"{residual.residual_id}: no input reaches its guard, but coverage still measures it"
        for residual in invariants
        if residual.residual_id not in excluded
    ]


def register_findings(root: Path = ROOT) -> list[str]:
    """Return what does not fit in the size register and the residual register.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository.

    Returns
    -------
    list[str]
        One text for each finding; empty when both registers fit. The coverage comments are
        compared with a sound residual register alone.
    """
    residual = coverage_residual_errors(root)
    return [*size_findings(root), *(residual or exclusion_findings(root))]


def main(root: Path = ROOT) -> int:
    """Print every finding and return whether there is one.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository.

    Returns
    -------
    int
        One when a register does not fit, otherwise zero.
    """
    findings = register_findings(root)
    for finding in findings:
        print(f"register: {finding}")
    if not findings:
        print("The size and residual registers fit the files")
    return int(bool(findings))


if __name__ == "__main__":
    raise SystemExit(main())

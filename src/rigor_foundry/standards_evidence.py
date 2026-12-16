# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — checking the evidence behind a claimed standard
"""Check a claimed standard's evidence against the audited commit and its Tier 0 result.

A claim is ``gap`` only for a contradiction RIGOR can show against a profile bound
to the audited commit: a cited Tier 0 row that is a gap, a required row not cited,
an artefact missing or differing at the commit, an evidence digest that disagrees
with its artefacts, a repeated evidence signature, a mapping record for another
standard or repository, or an invalid badge level. Everything RIGOR cannot verify
yet stays ``check`` with a reason code: a test or tool report without a resolver,
a CI link, an unauthenticated mapping or badge, a cited row that is not ``y``, or a
profile not bound to the commit.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from .jcs import jcs_sha256
from .standards_claims import (
    FRAMEWORK_STANDARD_IDS,
    OPENSSF_BADGE_LEVELS,
    STANDARD_CHECKER_ROWS,
    ClaimedStandard,
    PracticeMapping,
)
from .tier0_repository import CommittedTree, RepositoryError
from .tier0_result import Tier0Result

TOOL_REPORT_LABEL: Final = "{standard_id} conformance tool report"


@dataclass(frozen=True)
class Finding:
    """One machine-readable reason, and whether it contradicts the claim."""

    code: str
    detail: str
    contradiction: bool

    def to_dict(self) -> dict[str, str]:
        """Return the finding as it appears in ``rigor.standards.v1``."""
        return {"code": self.code, "detail": self.detail}


@dataclass(frozen=True)
class ClaimContext:
    """What every claim of one audit is checked against."""

    tier0: Tier0Result
    tree: CommittedTree
    repository: str
    mappings: Mapping[str, PracticeMapping]
    repeated: frozenset[str]


def repeated_evidence(rows: Sequence[ClaimedStandard]) -> frozenset[str]:
    """Return the standards whose evidence digest repeats one another row already used.

    A digest may serve two promoted rows only when both name artefact paths and the
    pair of cited rows and artefact paths differs, as the publication gate admits.
    """
    seen: dict[str, list[tuple[frozenset[str], frozenset[str]]]] = {}
    offending: set[str] = set()
    for row in rows:
        if not row.promoted or row.evidence_sha256 is None:
            continue
        signature = (
            frozenset(row.checker_rows or ()),
            frozenset(artifact.path for artifact in row.artifacts),
        )
        uses = seen.setdefault(row.evidence_sha256, [])
        if uses and (not signature[1] or any(not paths for _, paths in uses) or signature in uses):
            offending.add(row.standard_id)
        uses.append(signature)
    return frozenset(offending)


def _checker_findings(row: ClaimedStandard, tier0: Tier0Result) -> list[Finding]:
    """Check the Tier 0 rows a claim cites against the in-process Tier 0 result."""
    cited = row.checker_rows or ()
    required = STANDARD_CHECKER_ROWS.get(row.standard_id, ())
    ratified = dict(tier0.cells)
    findings = [
        Finding("checker-row-unratified", f"{name} is not a ratified Tier 0 row", True)
        for name in sorted({name for name in cited if name not in ratified})
    ]
    findings += [
        Finding("checker-row-repeated", f"{name} is cited twice", True)
        for name in sorted({name for name in cited if cited.count(name) > 1})
    ]
    if not required:
        findings.append(
            Finding("checker-route-unmapped", "no Tier 0 rows are mapped to this standard", True)
        )
    findings += [
        Finding("checker-rows-incomplete", f"required row {name} is not cited", True)
        for name in required
        if name not in cited
    ]
    for name in sorted({name for name in cited if name in ratified}):
        status = ratified[name]
        if status == "gap":
            findings.append(Finding("checker-row-gap", f"{name} is a gap at this commit", True))
        elif status != "y":
            findings.append(
                Finding("checker-row-not-y", f"{name} is {status} at this commit", False)
            )
    return findings


def _artifact_findings(row: ClaimedStandard, tree: CommittedTree) -> list[Finding]:
    """Check each named artefact against the regular file at the audited commit."""
    findings: list[Finding] = []
    for artifact in row.artifacts:
        try:
            content = tree.blob(artifact.path)
        except RepositoryError as error:
            findings.append(Finding("artifact-not-regular", str(error), True))
            continue
        if content is None:
            findings.append(
                Finding("artifact-missing", f"{artifact.path} is not in the commit", True)
            )
        elif hashlib.sha256(content).hexdigest() != artifact.sha256:
            findings.append(
                Finding("artifact-digest-mismatch", f"{artifact.path} has another digest", True)
            )
    return findings


def _evidence_digest_findings(row: ClaimedStandard) -> list[Finding]:
    """Check that the row's evidence digest is the one its artefacts give."""
    if not row.artifacts or row.evidence_sha256 is None:
        return []
    expected = (
        row.artifacts[0].sha256
        if len(row.artifacts) == 1
        else jcs_sha256(
            {"artifacts": [{"path": item.path, "sha256": item.sha256} for item in row.artifacts]}
        )
    )
    if row.evidence_sha256 == expected:
        return []
    return [
        Finding("evidence-digest-mismatch", "evidence_sha256 is not its artefacts' digest", True)
    ]


def _route_findings(row: ClaimedStandard, context: ClaimContext) -> list[Finding]:
    """Check the evidence route a promoted claim takes."""
    tool_label = TOOL_REPORT_LABEL.format(standard_id=row.standard_id)
    if len(row.artifacts) == 1 and row.artifacts[0].path == tool_label:
        return [
            Finding("resolver-unavailable", "a tool report has no authenticated resolver", False)
        ]
    findings: list[Finding] = []
    if row.checker_rows is not None:
        findings += _checker_findings(row, context.tier0)
    findings += _artifact_findings(row, context.tree)
    findings += _evidence_digest_findings(row)
    if row.evidence_sha256 is None:
        if row.public_ci_run_url is None:
            findings.append(
                Finding("evidence-missing", "a promoted claim offers no evidence", True)
            )
        else:
            findings.append(
                Finding("not-authenticated", "a CI run link proves nothing offline", False)
            )
    elif row.checker_rows is None:
        detail = (
            "committed artefacts outside the checker route are not tied to the standard"
            if row.artifacts
            else "test evidence has no authenticated resolver"
        )
        findings.append(Finding("resolver-unavailable", detail, False))
    return findings


def _framework_findings(row: ClaimedStandard, context: ClaimContext) -> list[Finding]:
    """Check the practice mapping and badge a promoted framework claim needs."""
    findings: list[Finding] = []
    digest = row.practice_mapping_sha256
    mapping = None if digest is None else context.mappings.get(digest)
    if digest is None:
        findings.append(Finding("mapping-missing", "a framework claim names no mapping", True))
    elif mapping is None:
        findings.append(
            Finding("resolver-unavailable", "its mapping record was not supplied", False)
        )
    elif mapping.standard_id != row.standard_id or mapping.repository != context.repository:
        findings.append(
            Finding("mapping-mismatch", "the mapping record is for another subject", True)
        )
    else:
        findings.append(Finding("not-authenticated", "the mapping record is not approved", False))
    if row.standard_id == "openssf-best-practices":
        level = (row.achieved_badge_level or "").strip().lower()
        if level not in OPENSSF_BADGE_LEVELS:
            findings.append(Finding("badge-level-invalid", "no valid achieved badge level", True))
        else:
            findings.append(
                Finding("not-authenticated", "the badge level is self-reported", False)
            )
    return findings


def evaluate_claim(row: ClaimedStandard, context: ClaimContext) -> list[Finding]:
    """Return every finding on one claimed standard.

    Parameters
    ----------
    row : ClaimedStandard
        The claimed row.
    context : ClaimContext
        The in-process Tier 0 result, the committed tree, the subject repository, the
        supplied mapping records and the standards whose evidence repeats.

    Returns
    -------
    list[Finding]
        The findings; a contradiction among them makes a bound claim a gap.
    """
    if not row.promoted:
        return [Finding("not-promoted", f"the claim is {row.status}", False)]
    findings = _route_findings(row, context)
    if row.standard_id in context.repeated:
        findings.append(
            Finding("evidence-repeated", "its evidence digest repeats another claim's", True)
        )
    if row.standard_id in FRAMEWORK_STANDARD_IDS:
        findings += _framework_findings(row, context)
    return findings

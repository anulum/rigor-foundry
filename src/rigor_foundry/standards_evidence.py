# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — checking the evidence behind a claimed standard
"""Check a claimed standard's evidence against the audited commit and its Tier 0 result.

The route a claim takes is identified before anything is credited. A claim whose
evidence is a digest without artefacts (a test or report digest) stays open with
``resolver-unavailable`` whatever Tier 0 rows it also cites. A claim with committed
artefacts and cited rows is on the checker route; its artefacts are checked at the
commit, but RIGOR does not yet tie a row's evidence files to the standard, so it
stays open with ``association-unverified``. A tool report label, a CI link, an
unauthenticated mapping or badge, a cited row that is not ``y`` or a missing
evidence map also leave a claim open.

A finding contradicts the claim only where RIGOR shows it false: a cited Tier 0
row that is a gap, an unratified or repeated row, a required row not cited on the
checker route, an artefact missing, not a regular file or with another digest, an
evidence digest that disagrees with its artefacts, a repeated evidence signature, a
mapping record for another subject, or an invalid badge level.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from .jcs import jcs_sha256
from .standards_claims import ClaimedStandard, EvidenceMap, PracticeMapping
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
    evidence_map: EvidenceMap | None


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


def _cited_findings(row: ClaimedStandard, tier0: Tier0Result) -> list[Finding]:
    """Check each cited Tier 0 row against the in-process Tier 0 result."""
    cited = row.checker_rows or ()
    ratified = dict(tier0.cells)
    findings = [
        Finding("checker-row-unratified", f"{name} is not a ratified Tier 0 row", True)
        for name in sorted({name for name in cited if name not in ratified})
    ]
    findings += [
        Finding("checker-row-repeated", f"{name} is cited twice", True)
        for name in sorted({name for name in cited if cited.count(name) > 1})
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


def _coverage_findings(row: ClaimedStandard, evidence_map: EvidenceMap | None) -> list[Finding]:
    """Check that a checker-route claim cites every row its standard maps to."""
    if evidence_map is None:
        return []
    required = evidence_map.checker_rows.get(row.standard_id, ())
    cited = row.checker_rows or ()
    if not required:
        return [Finding("checker-route-unmapped", "no Tier 0 rows map to this standard", True)]
    return [
        Finding("checker-rows-incomplete", f"required row {name} is not cited", True)
        for name in required
        if name not in cited
    ]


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
    if row.evidence_sha256 is None:
        return [Finding("evidence-digest-missing", "artefacts are named without a digest", True)]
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
    """Identify the evidence route a promoted claim takes, then check what it offers."""
    tool_label = TOOL_REPORT_LABEL.format(standard_id=row.standard_id)
    if len(row.artifacts) == 1 and row.artifacts[0].path == tool_label:
        return [
            Finding("resolver-unavailable", "a tool report has no authenticated resolver", False)
        ]
    findings = _cited_findings(row, context.tier0) if row.checker_rows is not None else []
    if row.artifacts:
        findings += _artifact_findings(row, context.tree)
        findings += _evidence_digest_findings(row)
        if row.checker_rows is None:
            findings.append(
                Finding(
                    "resolver-unavailable",
                    "committed artefacts outside the checker route are not tied to the standard",
                    False,
                )
            )
        else:
            findings += _coverage_findings(row, context.evidence_map)
            findings.append(
                Finding(
                    "association-unverified",
                    "RIGOR does not yet tie a Tier 0 row's evidence files to the standard",
                    False,
                )
            )
    elif row.evidence_sha256 is not None:
        findings.append(
            Finding("resolver-unavailable", "a test or report digest has no resolver", False)
        )
    elif row.public_ci_run_url is not None:
        findings.append(
            Finding("not-authenticated", "a CI run link proves nothing offline", False)
        )
    else:
        findings.append(Finding("evidence-missing", "a promoted claim offers no evidence", True))
    return findings


def _framework_findings(row: ClaimedStandard, context: ClaimContext) -> list[Finding]:
    """Check the practice mapping and badge level a promoted claim's standard needs."""
    evidence_map = context.evidence_map
    findings: list[Finding] = []
    if evidence_map is None:
        return findings
    if row.standard_id in evidence_map.frameworks:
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
            findings.append(
                Finding("not-authenticated", "the mapping record is not approved", False)
            )
    levels = evidence_map.badge_levels.get(row.standard_id)
    if levels is not None:
        level = (row.achieved_badge_level or "").strip().lower()
        if level not in levels:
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
        supplied mapping records, the standards whose evidence repeats and the
        evidence map, if one was supplied.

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
    if context.evidence_map is None:
        findings.append(
            Finding("evidence-map-missing", "no pinned evidence map was supplied", False)
        )
    findings += _framework_findings(row, context)
    return findings

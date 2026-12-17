# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the public surfaces of an audited repository
"""Report which surfaces of an audited repository are public and what they must not say.

The ``surfaces`` block of ``rigor.standards.v1`` records:

- the visibility the snapshot gives, and that it is not authenticated host
  evidence;
- for a public repository, every tracked file at the audited commit as a public
  surface, their count, and every line RIGOR's committed policy refuses;
- a ``planned`` or ``aligned`` claim that a public README lists in a table row,
  as if it were done;
- for every promoted claim, on any surface and in a private repository too,
  whether it has test evidence: only when its evidence routes raised no reason
  at all, never on a caller's flag.

No pinned inventory of generated and externally published outputs exists yet,
so none is enumerated, checked or regenerated, and the block is never complete.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from .standards_surface_policy import SurfacePolicy, surface_findings
from .tier0_repository import CommittedTree, RemoteFacts
from .version import __version__

README_SURFACES: Final = ("README.md", "PROFILE_README.md")
_NOT_DONE: Final = frozenset({"planned", "aligned"})


@dataclass(frozen=True)
class SurfaceClaim:
    """A claimed standard as the surfaces block reads it."""

    standard_id: str
    status: str
    promoted: bool
    reasons: tuple[str, ...]


def _reason(code: str, detail: str) -> dict[str, str]:
    """Return one coded reason."""
    return {"code": code, "detail": detail}


def _visibility(remote: RemoteFacts) -> str:
    """Return ``public`` or ``private`` as the snapshot gives it, else ``unknown``."""
    known = remote.present and remote.visibility in ("public", "private")
    return remote.visibility if known else "unknown"


def _advertised(tree: CommittedTree, claims: Sequence[SurfaceClaim]) -> list[dict[str, object]]:
    """Return every table row of a public README that lists a claim not yet done."""
    found: list[dict[str, object]] = []
    for path in README_SURFACES:
        rows = [
            (number, line)
            for number, line in enumerate(tree.show(path).splitlines(), start=1)
            if line.lstrip().startswith("|")
        ]
        for claim in sorted(claims, key=lambda item: item.standard_id):
            if claim.status not in _NOT_DONE:
                continue
            token = re.compile(
                rf"(?<![A-Za-z0-9_.-]){re.escape(claim.standard_id)}(?![A-Za-z0-9_.-])"
            )
            found += [
                {
                    "standard_id": claim.standard_id,
                    "status": claim.status,
                    "path": path,
                    "line": number,
                }
                for number, line in rows
                if token.search(line)
            ]
    return found


def evaluate_surfaces(
    tree: CommittedTree,
    *,
    remote: RemoteFacts,
    repository: str,
    claims: Sequence[SurfaceClaim],
    policy: SurfacePolicy,
) -> dict[str, object]:
    """Return the ``surfaces`` block of one audited commit.

    Parameters
    ----------
    tree : CommittedTree
        The audited repository at its revision.
    remote : RemoteFacts
        The caller's snapshot facts, which say whether the repository is public.
    repository : str
        Its name, which selects the policy's exceptions scoped to it.
    claims : Sequence[SurfaceClaim]
        Every claimed standard, with its status and the codes of its findings.
    policy : SurfacePolicy
        The committed public-surface policy.

    Returns
    -------
    dict[str, object]
        The policy's digest and RIGOR's version, the visibility and whether it is
        authenticated, the count of public surfaces enumerated, the policy's
        findings, the advertised claims not yet done, each promoted claim's test
        evidence, ``complete`` and the reasons it is not.

    Raises
    ------
    RepositoryError
        When Git fails to search the committed tree.
    """
    visibility = _visibility(remote)
    public = visibility == "public"
    reasons: list[dict[str, str]] = []
    if visibility == "unknown":
        reasons.append(
            _reason(
                "surfaces-visibility-unknown",
                "the snapshot does not say whether the repository is public, so which of "
                "its surfaces are public is unknown",
            )
        )
    else:
        reasons.append(
            _reason(
                "surfaces-visibility-unauthenticated",
                "the visibility comes from the caller's snapshot, not authenticated host evidence",
            )
        )
    reasons.append(
        _reason(
            "surfaces-inventory-absent",
            "no pinned surface inventory enumerates generated or externally published "
            "outputs, so none of them is checked or regenerated",
        )
    )
    findings = surface_findings(policy, tree, repository) if public else ()
    if findings:
        reasons.append(
            _reason("surfaces-policy-findings", f"{len(findings)} public lines a rule refuses")
        )
    advertised = _advertised(tree, claims) if public else []
    if advertised:
        reasons.append(
            _reason(
                "surfaces-planned-claims",
                f"{len(advertised)} README table rows list a planned or aligned claim",
            )
        )
    evidence = [
        {
            "standard_id": claim.standard_id,
            "status": claim.status,
            "has_test_evidence": not claim.reasons,
            "reasons": list(claim.reasons),
        }
        for claim in sorted(claims, key=lambda item: item.standard_id)
        if claim.promoted
    ]
    if any(not entry["has_test_evidence"] for entry in evidence):
        reasons.append(
            _reason(
                "surfaces-r41-test-evidence-missing",
                "a promoted claim has no verified test, CI result or tool verification",
            )
        )
    return {
        "policy_sha256": policy.sha256,
        "rigor_version": __version__,
        "visibility": visibility,
        "visibility_authenticated": False,
        "enumerated": len(tree.files) if public else 0,
        "findings": [finding.to_dict() for finding in findings],
        "planned_claims": advertised,
        "r41": evidence,
        "complete": not reasons,
        "reasons": reasons,
    }


__all__ = ["README_SURFACES", "SurfaceClaim", "evaluate_surfaces"]

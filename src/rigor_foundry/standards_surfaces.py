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
  surface, their count, every line RIGOR's committed policy refuses, and every
  line only an exception still pending a decision admits;
- a ``planned`` or ``aligned`` claim that a public README lists in a row of a
  GitHub Markdown table, with or without outer pipes, as if it were done;
- for every promoted claim, on any surface and in a private repository too,
  whether it has test evidence: only when its evidence routes raised no reason
  at all, never on a caller's flag.

Generated outputs are checked against a supplied surface inventory and the
generation records that produced them (:mod:`rigor_foundry.standards_generation`).
Neither has a pinned digest yet and no audit input verifies a record's authority,
so the block is never complete. It also records the RIGOR commit it ran from, when
that is a clean Git checkout.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

from .git_provenance import GitRunner
from .standards_generation import GenerationInputs, evaluate_generated, resolve_generation
from .standards_receipt_report import ReceiptAuthority, evaluate_receipt
from .standards_surface_policy import SurfacePolicy, surface_findings
from .tier0_repository import CommittedTree, RemoteFacts
from .version import __version__

README_SURFACES: Final = ("README.md", "PROFILE_README.md")
_NOT_DONE: Final = frozenset({"planned", "aligned"})
_DELIMITER_CELL: Final = re.compile(r"\s*:?-+:?\s*")
_BLOCK_START: Final = re.compile(r"\s{0,3}(#|>|```|~~~)")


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


def _surrogate(path: str) -> bool:
    """Return whether a path holds bytes that are not UTF-8, escaped as ``os.fsdecode`` does."""
    try:
        path.encode()
    except UnicodeEncodeError:
        return True
    return False


def rigor_checkout_revision(root: Path, runner: GitRunner) -> tuple[str | None, str]:
    """Return the commit of a RIGOR checkout, or ``None`` and why it cannot be named.

    Parameters
    ----------
    root : Path
        The directory RIGOR's package was loaded from, two levels above it.
    runner : GitRunner
        The Git runner to read it with.

    Returns
    -------
    tuple[str | None, str]
        The checkout's ``HEAD`` and ``""``; or ``None`` with the reason when the
        package does not come from a Git checkout, or the checkout has uncommitted
        changes or files Git does not track or ignore.
    """
    if not (root / ".git").exists():
        return None, "RIGOR is not running from a Git checkout"
    safe = f"safe.directory={root}"
    head = runner.run(root, "-c", safe, "rev-parse", "--verify", "HEAD", check=False)
    status = runner.run(
        root, "-c", safe, "status", "--porcelain", "--untracked-files=normal", check=False
    )
    if head.returncode != 0 or status.returncode != 0 or status.stdout.strip():
        return None, "RIGOR's checkout has no commit or has uncommitted changes"
    return head.stdout.decode().strip(), ""


def _visibility(remote: RemoteFacts) -> str:
    """Return ``public`` or ``private`` as the snapshot gives it, else ``unknown``."""
    known = remote.present and remote.visibility in ("public", "private")
    return remote.visibility if known else "unknown"


def _delimiter(line: str) -> bool:
    """Return whether a line is a table's delimiter row, such as ``--- | :-:``."""
    cells = line.strip().removeprefix("|").removesuffix("|").split("|")
    return "|" in line and all(_DELIMITER_CELL.fullmatch(cell) for cell in cells)


def _table_rows(text: str) -> list[tuple[int, str]]:
    """Return every row of every GitHub Markdown table in a text, with its line number.

    A table is a header row holding a pipe, then a delimiter row. Its rows run
    until a blank line or the start of another block, so prose apart from a
    table is never a row.
    """
    lines = text.splitlines()
    rows: list[tuple[int, str]] = []
    index = 0
    while index + 1 < len(lines):
        if "|" not in lines[index] or not _delimiter(lines[index + 1]):
            index += 1
            continue
        rows.append((index + 1, lines[index]))
        index += 2
        while index < len(lines) and lines[index].strip() and not _BLOCK_START.match(lines[index]):
            rows.append((index + 1, lines[index]))
            index += 1
    return rows


def _advertised(tree: CommittedTree, claims: Sequence[SurfaceClaim]) -> list[dict[str, object]]:
    """Return every table row of a public README that lists a claim not yet done."""
    found: list[dict[str, object]] = []
    for path in README_SURFACES:
        rows = _table_rows(tree.show(path))
        for claim in sorted(claims, key=lambda item: item.standard_id):
            if claim.status not in _NOT_DONE:
                continue
            token = re.compile(
                rf"(?<![A-Za-z0-9_.-]){re.escape(claim.standard_id)}(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_])"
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
    generation: GenerationInputs | None = None,
    receipt_authority: ReceiptAuthority | None = None,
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
    generation : GenerationInputs | None
        The supplied surface inventory, generation records and ORDINANTIA receipt,
        with their pins.
    receipt_authority : ReceiptAuthority | None
        The audit's trust policy, reviewer roster and instant, which a supplied
        receipt needs.

    Returns
    -------
    dict[str, object]
        The policy's digest and RIGOR's version, the visibility and whether it is
        authenticated, the count of public surfaces enumerated, the policy's
        findings and the lines only a pending exception admits, the advertised
        claims not yet done, each promoted claim's test
        evidence, ``complete`` and the reasons it is not.

    Raises
    ------
    RepositoryError
        When Git fails to search the committed tree.
    GenerationRecordError
        When a supplied inventory, generation record or receipt does not have its
        given pin, a document is malformed, its pins cannot be paired one to one,
        or a receipt comes without an inventory or the audit's authority.
    ReceiptPayloadError
        When a supplied receipt is not in the frozen shape.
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
    inventory, records = resolve_generation(generation)
    generated, generated_reasons = evaluate_generated(
        tree, repository=repository, inventory=inventory, records=records
    )
    reasons += generated_reasons
    receipt = evaluate_receipt(
        generation, tree, repository=repository, inventory=inventory, authority=receipt_authority
    )
    if receipt.report is not None:
        generated["receipt"] = receipt.report
    if receipt.covered:
        coverage = cast(dict[str, list[dict[str, str]]], generated["coverage"])
        covered = set(receipt.covered)
        coverage["receipt_covered"] = [i for i in coverage["unassessed"] if i["path"] in covered]
        coverage["unassessed"] = [i for i in coverage["unassessed"] if i["path"] not in covered]
        remaining = len(coverage["unassessed"])
        reasons = [
            _reason(item["code"], f"{remaining} paths")
            if item["code"] == "surfaces-output-unassessed"
            else item
            for item in reasons
            if item["code"] != "surfaces-output-unassessed" or remaining
        ]
    reasons += receipt.reasons
    scanned = surface_findings(policy, tree, repository) if public else ()
    findings = [item for item in scanned if not item.pending]
    pending = [item for item in scanned if item.pending]
    if findings:
        reasons.append(
            _reason("surfaces-policy-findings", f"{len(findings)} public lines a rule refuses")
        )
    if pending:
        reasons.append(
            _reason(
                "surfaces-exceptions-pending",
                f"{len(pending)} public lines are admitted only by an exception pending a decision",
            )
        )
    undecodable = [path for path in tree.files if _surrogate(path)]
    if public and undecodable:
        reasons.append(
            _reason(
                "surfaces-path-not-utf8",
                f"{len(undecodable)} tracked paths are not UTF-8; they are scanned under their "
                "exact bytes but cannot be named in a report as text",
            )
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
    rigor_commit, rigor_commit_reason = rigor_checkout_revision(
        Path(__file__).resolve().parents[2], tree.runner
    )
    return {
        "policy_sha256": policy.sha256,
        "rigor_version": __version__,
        "rigor_commit": rigor_commit,
        "rigor_commit_reason": rigor_commit_reason,
        "generated": generated,
        "visibility": visibility,
        "visibility_authenticated": False,
        "enumerated": len(tree.files) if public else 0,
        "findings": [finding.to_dict() for finding in findings],
        "pending_exceptions": [item.to_dict() for item in pending],
        "planned_claims": advertised,
        "r41": evidence,
        "complete": not reasons,
        "reasons": reasons,
    }


__all__ = ["README_SURFACES", "SurfaceClaim", "evaluate_surfaces"]

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — lockfile integrity rules over a repository
# RigorFoundry — project lockfile findings into audit evidence
"""Build audit candidates and related anchors from assessed lockfiles."""

from __future__ import annotations

import hashlib
import posixpath
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from .candidate_anchor import RelatedAnchor, RelatedRole, RepositoryTreeAnchor, TrackedBlobAnchor
from .git_inventory import GitInventory, TrackedFile
from .lockfile_manifest import (
    ManifestCheck,
)
from .lockfile_model import EntryFinding, LockfileResult
from .models import Candidate, Confidence
from .rule_guidance import RuleGuidance

REFUSED_RULE_ID: Final = "SC003-lockfile-refused"
DRIFT_RULE_ID: Final = "SC011-lockfile-manifest-drift"
FINDING_RULE_IDS: Final[Mapping[EntryFinding, str]] = MappingProxyType(
    {
        "missing-digest": "SC004-lockfile-missing-digest",
        "weak-digest": "SC005-lockfile-weak-digest",
        "malformed-digest": "SC006-lockfile-malformed-digest",
        "digest-mismatch": "SC013-lockfile-digest-mismatch",
        "floating-ref": "SC007-lockfile-floating-ref",
        "origin-mismatch": "SC008-lockfile-origin-mismatch",
        "origin-unknown": "SC009-lockfile-origin-unknown",
        "path-escape": "SC010-lockfile-path-escape",
        "unknown-form": "SC012-lockfile-unknown-form",
    }
)
_MEDIUM_CONFIDENCE: Final[frozenset[EntryFinding]] = frozenset({"origin-unknown", "unknown-form"})


# Fixed rule guidance, the single source for the candidates below and the rule catalogue.
RULE_GUIDANCE: Final[Mapping[str, RuleGuidance]] = MappingProxyType(
    {
        REFUSED_RULE_ID: RuleGuidance(
            rationale=(
                "A tracked lockfile could not be classified, so none of its entries has an "
                "integrity verdict; an unread lockfile is never evidence that its "
                "dependencies are pinned."
            ),
            verification=(
                "Read the refusal reason in the candidate evidence. Regenerate the lockfile "
                "with a supported tool version, remove the conflicting or hostile content, or "
                "record why this lockfile kind is outside the review."
            ),
        ),
        "SC004-lockfile-missing-digest": RuleGuidance(
            rationale=(
                "The locked artifact records no integrity digest, so the installer cannot "
                "detect a substituted or tampered download."
            ),
            verification=(
                "Regenerate the lockfile so the entry records a SHA-256 or stronger digest, "
                "and confirm that the digest matches the artifact the registry serves."
            ),
        ),
        "SC005-lockfile-weak-digest": RuleGuidance(
            rationale=(
                "The locked artifact is protected only by SHA-1 or MD5, whose collision "
                "resistance no longer pins content against a capable adversary."
            ),
            verification=(
                "Regenerate the lockfile with a current tool so the entry records SHA-512, "
                "SHA-384 or SHA-256, and confirm the new digest against the registry."
            ),
        ),
        "SC006-lockfile-malformed-digest": RuleGuidance(
            rationale=(
                "A listed digest does not decode: its algorithm, encoding or length is wrong. "
                "A malformed digest beside a valid one is never ignored, because tools "
                "differ in which one they check."
            ),
            verification=(
                "Inspect the entry's digest text, find how it was produced, and regenerate "
                "the entry from the registry rather than editing the digest by hand."
            ),
        ),
        "SC007-lockfile-floating-ref": RuleGuidance(
            rationale=(
                "The VCS source names a branch, a tag or an abbreviated commit, so the code "
                "it installs can change without the lockfile changing."
            ),
            verification=(
                "Pin the dependency to a full commit id, or to a released version from the "
                "registry with an accepted digest, and regenerate the lockfile."
            ),
        ),
        "SC008-lockfile-origin-mismatch": RuleGuidance(
            rationale=(
                "The artifact resolves from a host that is not the registry the repository "
                "declares, which can mean dependency confusion or an unreviewed mirror."
            ),
            verification=(
                "Confirm that the host is an intended source, then declare it in the "
                "repository's registry configuration, or regenerate the entry from the "
                "declared registry."
            ),
        ),
        "SC009-lockfile-origin-unknown": RuleGuidance(
            rationale=(
                "The repository's registry declaration cannot be read with certainty, so the "
                "artifact's origin cannot be compared; an unknown origin is never a pass."
            ),
            verification=(
                "Track the registry configuration in the repository without environment "
                "interpolation or a replaced placeholder host, then rescan."
            ),
        ),
        "SC010-lockfile-path-escape": RuleGuidance(
            rationale=(
                "A local dependency path resolves outside the repository root, so its "
                "content is neither versioned nor reviewed with the repository."
            ),
            verification=(
                "Move the dependency inside the repository, or replace it with a pinned "
                "registry or VCS source."
            ),
        ),
        DRIFT_RULE_ID: RuleGuidance(
            rationale=(
                "The lockfile records a hash of the manifest it was made from, and that hash "
                "matches no form the tool that wrote it, or the current release, computes from "
                "the tracked manifest, so the locked set may not be what the manifest declares."
            ),
            verification=(
                "Regenerate the lockfile from the tracked manifest with the project's tool, or "
                "restore the manifest the lockfile was made from, and confirm that the tool's own "
                "freshness check passes."
            ),
        ),
        "SC012-lockfile-unknown-form": RuleGuidance(
            rationale=(
                "The entry uses a form these rules do not know, so it has no integrity "
                "verdict; an unknown form is reported rather than skipped."
            ),
            verification=(
                "Identify how the entry is resolved and fetched, and confirm its integrity by "
                "other means, or regenerate the lockfile with a supported tool."
            ),
        ),
        "SC013-lockfile-digest-mismatch": RuleGuidance(
            rationale=(
                "None of the applicable declared digests matches the tracked local "
                "archive bytes read by this scan."
            ),
            verification=(
                "Confirm the archive selected by the installer. Restore the intended "
                "archive or regenerate the lockfile from independently verified bytes."
            ),
        ),
    }
)


def _sha256(text: str) -> str:
    """Return the SHA-256 of a string, so evidence never copies repository text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _candidate(
    rule_id: str,
    anchor: TrackedBlobAnchor | RepositoryTreeAnchor,
    symbol: str,
    evidence: str,
    confidence: Confidence,
) -> Candidate:
    """Build one supply-chain candidate with its rule's fixed guidance."""
    guidance = RULE_GUIDANCE[rule_id]
    return Candidate.build(
        category="supply-chain",
        rule_id=rule_id,
        anchor=anchor,
        symbol=symbol,
        evidence=evidence,
        confidence=confidence,
        rationale=guidance.rationale,
        verification=guidance.verification,
    )


# A go.mod required_at names a require line; a go.work required_at names a replace directive.
_REQUIRED_AT_ROLES: Final[Mapping[str, RelatedRole]] = MappingProxyType(
    {"go.mod": "requirement", "go.work": "replacement"}
)


def _required_at_anchor(
    items: Mapping[str, TrackedFile], lock_path: str, required_at: str
) -> tuple[RelatedRole, TrackedBlobAnchor] | None:
    """Return the role and line of the ``go.mod`` or ``go.work`` line a ``required_at`` names.

    The note names a file beside the lockfile and a line, such as ``go.mod:7``. ``None`` when the
    file is not tracked with a scanned blob or the line lies outside it, so the evidence alone
    keeps the requirement.
    """
    name, _, line = required_at.rpartition(":")
    role = _REQUIRED_AT_ROLES.get(name)
    if role is None or not line.isdigit() or int(line) < 1:
        return None
    item = items.get(posixpath.join(posixpath.dirname(lock_path), name))
    if item is None or item.scanned_blob_id is None:
        return None
    try:
        return role, TrackedBlobAnchor.build(item, line_start=int(line))
    except ValueError:
        return None


def lockfile_candidates(
    inventory: GitInventory, results: tuple[LockfileResult, ...]
) -> tuple[Candidate, ...]:
    """Return the candidates of the lockfile results.

    Parameters
    ----------
    inventory : GitInventory
        The tracked repository content the results were read from.
    results : tuple[LockfileResult, ...]
        The results of ``assess_lockfiles``.

    Returns
    -------
    tuple[Candidate, ...]
        One candidate per refused file, one per finding of each entry the lockfile records
        itself, and one per lockfile whose manifest hash has drifted, in result and entry order.
    """
    return lockfile_findings(inventory, results)[0]


def lockfile_findings(
    inventory: GitInventory, results: tuple[LockfileResult, ...]
) -> tuple[tuple[Candidate, ...], tuple[RelatedAnchor, ...]]:
    """Return the candidates of the lockfile results and their related anchors.

    Parameters
    ----------
    inventory : GitInventory
        The tracked repository content the results were read from.
    results : tuple[LockfileResult, ...]
        The results of ``assess_lockfiles``.

    Returns
    -------
    tuple[tuple[Candidate, ...], tuple[RelatedAnchor, ...]]
        The candidates, as ``lockfile_candidates`` returns them, and one related anchor for each
        candidate whose entry names the line that requires it: a ``requirement`` in ``go.mod``,
        or a ``replacement`` in ``go.work``.
    """
    items = {item.path: item for item in inventory.files}
    candidates: list[Candidate] = []
    related: list[RelatedAnchor] = []
    for result in results:
        item = items[result.path]
        if result.refusal_reason is not None:
            anchor: TrackedBlobAnchor | RepositoryTreeAnchor = (
                TrackedBlobAnchor.build(item, line_start=1)
                if item.text
                else RepositoryTreeAnchor.build(inventory, path=item.path)
            )
            evidence = (
                f"file_sha256={result.file_sha256}; kind={result.kind or 'unknown'}; "
                f"reason={result.refusal_reason}"
            )
            if result.refusal_detail is not None:
                evidence += f"; detail={result.refusal_detail}"
            candidates.append(_candidate(REFUSED_RULE_ID, anchor, "lockfile", evidence, "high"))
            continue
        for entry in result.entries:
            if entry.inherited_from is not None:
                continue
            for finding in entry.findings:
                evidence = (
                    f"file_sha256={result.file_sha256}; key_sha256={_sha256(entry.key)}; "
                    f"class={entry.entry_class}; finding={finding}; origin={entry.origin or 'none'}"
                )
                required_at = dict(entry.notes).get("required_at")
                if required_at is not None:
                    evidence += f"; required_at={required_at}"
                confidence: Confidence = "medium" if finding in _MEDIUM_CONFIDENCE else "high"
                candidate = _candidate(
                    FINDING_RULE_IDS[finding],
                    TrackedBlobAnchor.build(item, line_start=entry.line),
                    "lockfile-entry",
                    evidence,
                    confidence,
                )
                candidates.append(candidate)
                requiring = (
                    None
                    if required_at is None
                    else _required_at_anchor(items, result.path, required_at)
                )
                if requiring is not None:
                    related.append(RelatedAnchor(candidate.candidate_id, *requiring))
        check = result.manifest_check
        if check is not None and check.state == "drift":
            candidates.append(_drift_candidate(item, result.file_sha256, check))
    return tuple(candidates), tuple(related)


def _drift_candidate(item: TrackedFile, file_sha256: str, check: ManifestCheck) -> Candidate:
    """Return the SC011 candidate of one lockfile whose manifest hash has drifted."""
    writer = check.writer or ("none" if check.accepted == ("plette", "canonical") else "unknown")
    evidence = (
        f"file_sha256={file_sha256}; manifest={check.manifest_path}; "
        f"manifest_sha256={check.manifest_sha256 or 'none'}; recorded={check.recorded or 'none'}; "
        f"writer={writer}; accepted={','.join(check.accepted)}"
    )
    anchor = TrackedBlobAnchor.build(item, line_start=check.hash_line)
    return _candidate(DRIFT_RULE_ID, anchor, "lockfile", evidence, "high")

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the input of the release tables, derived from files
"""Derive the input of ``rigor_foundry.addendum_g`` for one release.

The export reads files and the commit and opens no connection. Every file has
to name the same commit. No status is stated by hand: ``release_claims`` derives each one.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Final, cast

from .addendum_g import (
    collect_addendum_inputs,
    conformance_inputs,
    inspect_repository,
)
from .conformance import digest
from .effective_profile import EffectiveProfileLock
from .git_provenance import GitRunner
from .hosted_jobs import HostedRuns, parse_hosted_runs
from .jcs import jcs_sha256, load_json_document
from .language_capabilities import LanguageName
from .release_claims import ClaimFacts, DerivedClaim, derive_claim, parse_release_claims
from .release_identity import project_key
from .settings_snapshot import parse_snapshot_source
from .standards_applicability import parse_repository_profile
from .standards_assessment import render_adapter_locks
from .standards_audit import STANDARDS_RESULT_SCHEMA
from .standards_claims import ClaimedStandard, parse_standards_profile
from .standards_publication import named_targets
from .standards_registry import parse_registry, repository_kinds, scope_domains
from .tier0_audit import parse_snapshot_facts
from .tier0_core_languages import answerable_languages
from .tier0_repository import CommittedTree, RepoKind, read_committed_tree
from .tier0_result import TIER0_RESULT_SCHEMA

Document = Mapping[str, object]
_SOURCES: Final = ("openssf", "ssdf")
_SECTION: Final = re.compile(
    r"^## \[([^\]\n]+)\] - ([0-9]{4}-[0-9]{2}-[0-9]{2})[ \t\r]*$", re.MULTILINE
)
"""The heading of a released version in a changelog, with its name and its day."""


class ReleaseExportError(ValueError):
    """The files do not describe one release of one commit."""


@dataclass(frozen=True)
class ReleaseFiles:
    """The files an export reads besides the commit, each exactly as read.

    Attributes
    ----------
    audit : bytes
        The ``rigor.standards.v1`` result.
    lock : bytes
        The serialised effective profile lock.
    jobs : bytes
        The ``rigor.github.jobs.v1`` capture.
    snapshot : bytes
        The capture of the settings, which names its repository and commit.
    profile : bytes
        The repository profile of the audit.
    registry : bytes
        The standards registry of the audit.
    receipts : tuple[bytes, ...]
        The completion receipts.
    standards_profile : bytes | None, default=None
        The standards profile of the audit, when the repository has one.
    """

    audit: bytes
    lock: bytes
    jobs: bytes
    snapshot: bytes
    profile: bytes
    registry: bytes
    receipts: tuple[bytes, ...]
    standards_profile: bytes | None = None


@dataclass(frozen=True)
class ReleaseExport:
    """The adapter's input and the derived claims behind it."""

    document: dict[str, object]
    claims: tuple[DerivedClaim, ...]


def _object(data: bytes, label: str) -> Document:
    """Return a JSON object, or refuse."""
    document = load_json_document(data, label=label)
    if not isinstance(document, dict):
        raise ReleaseExportError(f"the {label} is not an object")
    return cast(Document, document)


def _audit(files: ReleaseFiles, tree: CommittedTree) -> Document:
    """Return the audit result of the commit, refusing other inputs than it was made from."""
    audit = _object(files.audit, "audit result")
    if audit.get("schema_version") != STANDARDS_RESULT_SCHEMA:
        raise ReleaseExportError(f"the audit result must be {STANDARDS_RESULT_SCHEMA}")
    if cast(Document, audit["tier0"]).get("schema_version") != TIER0_RESULT_SCHEMA:
        raise ReleaseExportError(f"the rows of the audit result must be {TIER0_RESULT_SCHEMA}")
    if (audit["repository"], audit["commit_sha"]) != (tree.name, tree.revision):
        raise ReleaseExportError("the audit result is for another repository or commit")
    used = cast(Document, audit["inputs"])
    claimed = files.standards_profile
    for label, field, actual in (
        ("registry", "registry_sha256", digest(files.registry)),
        ("repository profile", "repository_profile_sha256", digest(files.profile)),
        (
            "standards profile",
            "standards_profile_sha256",
            None if claimed is None else digest(claimed),
        ),
    ):
        if used[field] != actual:
            raise ReleaseExportError(f"the audit used another {label}")
    return audit


def _visibility(files: ReleaseFiles, runs: HostedRuns, tree: CommittedTree) -> str:
    """Return who can see the repository, refusing captures of another repository or commit."""
    snapshot = _object(files.snapshot, "settings snapshot")
    source = parse_snapshot_source(snapshot)
    if source is None:
        raise ReleaseExportError("the settings snapshot does not name its commit")
    if source.revision != tree.revision or runs.revision != tree.revision:
        raise ReleaseExportError("the settings snapshot and the hosted jobs need the same commit")
    if source.repository != runs.repository:
        raise ReleaseExportError("the settings snapshot and the hosted jobs differ in repository")
    if runs.repository.rsplit("/", 1)[-1].casefold() != tree.name.casefold():
        raise ReleaseExportError(f"the audit is for {tree.name}, the captures {runs.repository}")
    visibility = parse_snapshot_facts(snapshot)[0].visibility
    if visibility not in {"public", "private"}:
        raise ReleaseExportError(f"the visibility {visibility!r} is neither public nor private")
    return visibility


def _lock(files: ReleaseFiles, audit: Document) -> EffectiveProfileLock:
    """Return the lock, refusing one that rests on other packs or facts than the audit."""
    lock = EffectiveProfileLock.from_dict(_object(files.lock, "profile lock"))
    if lock.repository_facts is None:
        raise ReleaseExportError("the lock was resolved without the facts of the repository")
    used = {**cast(Document, audit["inputs"]), **audit}
    for name, value in lock.repository_facts.to_dict().items():
        if value != used[name]:
            raise ReleaseExportError(f"the lock was resolved for another {name} than the audit")
    admitted = {
        pack["pack_digest"] for pack in cast(list[Document], audit["packs"]) if pack["admitted"]
    }
    if not set(lock.pack_digests) <= admitted:
        raise ReleaseExportError("the lock rests on a pack that the audit did not admit")
    locks = digest(render_adapter_locks(lock.adapters).encode()) if lock.adapters else None
    if locks != used["adapter_locks_sha256"]:
        raise ReleaseExportError("the lock names other tools than the adapter locks of the audit")
    return lock


def _input_digests(files: ReleaseFiles, claims: bytes) -> dict[str, str | None]:
    """Return the SHA-256 of every file the export reads but the receipts, by its argument."""
    read: dict[str, bytes | None] = {
        "audit": files.audit,
        "claims": claims,
        "jobs": files.jobs,
        "lock": files.lock,
        "profile": files.profile,
        "registry": files.registry,
        "snapshot": files.snapshot,
        "standards_profile": files.standards_profile,
    }
    return {
        f"{name}_sha256": None if data is None else digest(data) for name, data in read.items()
    }


def _release_date(tree: CommittedTree, version: str) -> str:
    """Return the day that the changelog of the commit gives the release of a version."""
    name = f"v{version}"
    tagged = tree.release_tags().get(name)
    if tagged is not None and not tree.is_ancestor(tree.revision, tagged):
        raise ReleaseExportError(f"{name} is another release, its history lacks the commit")
    days = [day for named, day in _SECTION.findall(tree.show("CHANGELOG.md")) if named == version]
    if len(days) != 1:
        raise ReleaseExportError(f"CHANGELOG.md needs one section ## [{version}] - YYYY-MM-DD")
    return date.fromisoformat(days[0]).isoformat()


def _facts(
    files: ReleaseFiles, tree: CommittedTree, audit: Document, runs: HostedRuns
) -> ClaimFacts:
    """Return what the audit, the registry and the standards profile say by control."""
    registry = parse_registry(files.registry, expected_sha256=digest(files.registry))
    practices = cast(list[Document], _object(files.registry, "registry").get("practices", []))
    entries = [*cast(list[Document], audit["controls"]), *cast(list[Document], audit["practices"])]
    stage = cast(Mapping[str, list[LanguageName]], cast(Document, audit["tier0"])["core_stage"])
    standards: dict[str, ClaimedStandard] = {}
    if files.standards_profile is not None:
        known = frozenset(
            control.split("/", 1)[1]
            for pack in registry.values()
            for control in pack.standard_control_ids()
        )
        profile = parse_standards_profile(files.standards_profile, known)
        standards = {row.standard_id: row for row in profile.rows}
    return ClaimFacts(
        tree=tree,
        runs=runs,
        audited={cast(str, entry["control_id"]): entry for entry in entries},
        counterparts={
            f"{entry['pack_id']}/{entry['practice_id']}": {name: entry[name] for name in _SOURCES}
            for entry in practices
        },
        standards=standards,
        languages=answerable_languages(frozenset(stage["languages"])),
    )


def read_release_commit(root: Path, files: ReleaseFiles) -> CommittedTree:
    """Return the commit that the audit result names.

    Parameters
    ----------
    root : Path
        The checkout that holds the commit.
    files : ReleaseFiles
        The audit result, which names the repository, its kind and the commit.

    Returns
    -------
    CommittedTree
        The commit and its files.

    Notes
    -----
    An audit result that is not an object ends with ``ReleaseExportError``, one without the
    name of a repository, a kind or a commit with ``KeyError``, and a checkout that is not a
    repository or lacks the commit with ``RepositoryError``.
    """
    audit = _object(files.audit, "audit result")
    return read_committed_tree(
        GitRunner(),
        cast(str, audit["repository"]),
        root,
        RepoKind(cast(str, audit["kind"])),
        revision=cast(str, audit["commit_sha"]),
    )


def export_release(tree: CommittedTree, files: ReleaseFiles, *, claims_path: str) -> ReleaseExport:
    """Return the staging adapter's input for the release of a commit.

    Parameters
    ----------
    tree : CommittedTree
        The commit of the release.
    files : ReleaseFiles
        The audit result, the lock, the captures and the receipts.
    claims_path : str
        The path of the ``rigor.release.claims.v1`` file in the commit.

    Returns
    -------
    ReleaseExport
        The input, which the adapter has already accepted once, and the claims.

    Raises
    ------
    ReleaseExportError
        When the files name different commits, repositories or inputs, the lock was not
        resolved with the facts that the audit used, the changelog of the commit does not
        date its version, the tag of that version names a history without the commit, the
        lock leaves out a control that the audit applies or leaves open, or the claims do
        not cover the lock.

    Notes
    -----
    A malformed file, a refused claim and a result that the adapter refuses end with
    another ``ValueError``.
    """
    audit = _audit(files, tree)
    runs = parse_hosted_runs(files.jobs)
    visibility = _visibility(files, runs, tree)
    registry = parse_registry(files.registry, expected_sha256=digest(files.registry))
    sellable = parse_repository_profile(
        _object(files.profile, "repository profile"),
        kinds=repository_kinds(registry),
        domains=scope_domains(registry),
    ).deployable_and_sellable
    if sellable is None:
        raise ReleaseExportError("the repository profile leaves deployable_and_sellable open")
    lock = _lock(files, audit)
    targets = cast(Document, audit["publication"])["targets"]
    committed = tree.blob(claims_path)
    if committed is None:
        raise ReleaseExportError(f"the claims file {claims_path} is not committed")
    claims = parse_release_claims(committed)
    controls = {item.control.control_id: item for item in lock.controls if item.applicable}
    missing = sorted(set(controls) - set(claims))
    unknown = sorted(set(claims) - {item.control.control_id for item in lock.controls})
    if missing or unknown:
        raise ReleaseExportError(f"claims missing for {missing}, claims without control {unknown}")
    metadata = inspect_repository(tree.path, revision=tree.revision)
    facts = _facts(files, tree, audit, runs)
    left_out = sorted(
        name
        for name, entry in facts.audited.items()
        if entry["applicability"] != "not-applicable" and name not in controls
    )
    if left_out:
        raise ReleaseExportError(f"the lock leaves out {left_out}, the audit does not")
    derived = tuple(derive_claim(controls[name], claims[name], facts) for name in sorted(controls))
    document: dict[str, object] = {
        "repository": runs.repository,
        "visibility": visibility,
        "settings_snapshot": _object(files.snapshot, "settings snapshot"),
        "date": _release_date(tree, metadata["version"]),
        "deployable_and_sellable": sellable,
        "rehearsal": audit["dry_run"],
        "targets": named_targets(cast(Mapping[str, Sequence[str]], targets)),
        "inputs": _input_digests(files, committed),
        "receipts": [
            jcs_sha256(_object(receipt, "completion receipt")) for receipt in files.receipts
        ],
        "lock": lock.to_dict(),
        "scan": {
            "repository": runs.repository,
            "revision": tree.revision,
            "lock_digest": lock.lock_digest,
            "claims": [claim.row for claim in derived],
        },
        "ci": {str(claim.row["control"]): claim.ci for claim in derived if claim.ci is not None},
    }
    package = metadata["project"]
    if project_key(package) != project_key(runs.repository.rsplit("/", 1)[-1]):
        document["package"] = package
    conformance_inputs(collect_addendum_inputs(tree.path, document, revision=tree.revision))
    return ReleaseExport(document, derived)

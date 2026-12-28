# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a profile lock from files
"""Resolve the profile lock of a repository from files alone.

Packs are admitted by the rule of the standards audit, and the audit's rule decides
which controls apply. An audit and a lock of the same files cannot differ in either.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .effective_profile import PackVerification, ProfileResolution
from .jcs import load_json_document
from .profile_resolution import RepositoryFacts, resolve_effective_profile
from .project_profile import ProjectProfile
from .standard_pack import StandardPack
from .standards_admission import admit_pack
from .standards_assessment import parse_adapter_locks
from .standards_registry import parse_registry
from .trust import VerificationTrustStore


class ProfileLockError(ValueError):
    """The files cannot give a profile lock."""


@dataclass(frozen=True)
class LockFiles:
    """The files a lock is made from, each exactly as read.

    Attributes
    ----------
    project_profile : bytes
        The sealed project profile.
    repository_profile : bytes
        The repository profile, ``rigor.standards.repository-profile.v1`` or ``v2``.
    registry : bytes
        The standards registry.
    packs : tuple[bytes, ...]
        The signed standard packs that the project profile selects.
    trust_store : bytes
        The keys that may sign packs.
    toolchain : bytes
        The file that pins the project's tools, such as its dependency lock.
    adapters : bytes | None, default=None
        The ``rigor.standards.adapter-locks.v1`` document. Without it every adapter
        that a control needs is missing.
    decisions : tuple[bytes, ...], default=()
        Owner decision records that a pack licence cites.
    """

    project_profile: bytes
    repository_profile: bytes
    registry: bytes
    packs: tuple[bytes, ...]
    trust_store: bytes
    toolchain: bytes
    adapters: bytes | None = None
    decisions: tuple[bytes, ...] = ()


def lock_profile(
    files: LockFiles, *, kind: str, registry_sha256: str, dry_run: bool, resolved_at: str
) -> ProfileResolution:
    """Return the lock of a repository's profile, or what contradicts it.

    Parameters
    ----------
    files : LockFiles
        The files the lock is made from.
    kind : str
        The repository kind, as the standards audit names it.
    registry_sha256 : str
        The SHA-256 the registry must have. The caller decides which one it trusts.
    dry_run : bool
        Whether dry-run packs are admitted.
    resolved_at : str
        The UTC instant of the lock.

    Returns
    -------
    ProfileResolution
        A lock with the repository's facts, or the blocking contradictions.

    Raises
    ------
    ProfileLockError
        When a pack is refused; the message names every reason.

    Notes
    -----
    A malformed file ends with another ``ValueError``.
    """
    registry = parse_registry(files.registry, expected_sha256=registry_sha256)
    store = VerificationTrustStore.from_dict(
        load_json_document(files.trust_store, label="trust store")
    )
    decisions = frozenset(hashlib.sha256(item).hexdigest() for item in files.decisions)
    packs: list[StandardPack] = []
    refused: list[str] = []
    for data in files.packs:
        admission = admit_pack(
            load_json_document(data, label="standard pack"),
            registry=registry,
            trust_store=store,
            decision_digests=decisions,
            dry_run=dry_run,
        )
        refused += [f"{admission.pack_id}: {reason}" for reason in admission.refusals]
        if admission.pack is not None:
            packs.append(admission.pack)
    if refused:
        raise ProfileLockError("refused packs: " + "; ".join(refused))
    return resolve_effective_profile(
        ProjectProfile.from_dict(
            load_json_document(files.project_profile, label="project profile")
        ),
        packs=tuple(packs),
        verifications=tuple(
            PackVerification.build(pack=pack, trust_store=store, verified_at=resolved_at)
            for pack in packs
        ),
        adapters=() if files.adapters is None else parse_adapter_locks(files.adapters).locks,
        trust_store=store,
        allowed_licences=tuple(sorted({pack.licence for pack in packs})),
        toolchain_digest=hashlib.sha256(files.toolchain).hexdigest(),
        resolved_at=resolved_at,
        repository=RepositoryFacts.from_files(
            profile=files.repository_profile, registry=files.registry, kind=kind
        ),
    )

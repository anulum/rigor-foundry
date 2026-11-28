# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — local lockfile archive verification
"""Compare declared archive digests against the existing Git inventory."""

from __future__ import annotations

import posixpath
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from .git_inventory import GitInventory, TrackedFile, read_tracked_supplemental_digest
from .lockfile_digests import DIGEST_BYTES, read_hex_digest
from .lockfile_forms import path_escapes
from .stable_reads import StableReadError, SupplementalDigestAlgorithm

NpmArchiveAlgorithm = Literal["sha512", "sha384", "sha256"]

_LFS_VERSION_LINE = "version https://git-lfs.github.com/spec/v1"


@dataclass(frozen=True)
class ArchiveCheck:
    """One local archive comparison and any reason it could not be completed."""

    mismatch: bool = False
    unverified: tuple[str, ...] = ()


def unverified_archive_notes(reasons: Iterable[str]) -> tuple[tuple[str, str], ...]:
    """Return one deterministic note for all unavailable archive comparisons."""
    values = sorted(set(reasons))
    return (("digest_unverified", " ".join(values)),) if values else ()


class LocalArchiveDigests:
    """Compare declared local archive hashes with file identities bound to the scan."""

    def __init__(self, inventory: GitInventory) -> None:
        """Index the scan's tracked paths, dirty paths and effective filter attributes."""
        self._inventory = inventory
        self._supplemental: dict[tuple[str, SupplementalDigestAlgorithm], str | ArchiveCheck] = {}
        self._files: dict[str, TrackedFile] | None = None
        self._dirty = frozenset(inventory.dirty_paths)
        self._lfs = inventory.lfs_filtered_paths

    def check(self, lock_dir: str, path: str, hashes: Iterable[tuple[str, str]]) -> ArchiveCheck:
        """Check any valid declared SHA-256 against a comparable tracked archive.

        Parameters
        ----------
        lock_dir : str
            The lockfile's repository-relative POSIX directory.
        path : str
            The local archive path as declared in the lockfile.
        hashes : Iterable[tuple[str, str]]
            The declared algorithm and hexadecimal digest pairs.

        Returns
        -------
        ArchiveCheck
            A mismatch or a reason the comparison was unavailable. Escaping
            paths retain their existing path-escape finding in the caller.
        """
        if path_escapes(lock_dir, path):
            return ArchiveCheck()
        valid = [
            (name, digest)
            for name, digest in hashes
            if name in DIGEST_BYTES and read_hex_digest(name, digest).algorithms
        ]
        if not valid:
            return ArchiveCheck()
        item = self._archive(lock_dir, path)
        if isinstance(item, ArchiveCheck):
            return item
        expected = [digest for name, digest in valid if name == "sha256"]
        if not expected:
            return ArchiveCheck(unverified=tuple(sorted({name for name, _ in valid})))
        return ArchiveCheck(mismatch=item.content_digest not in expected)

    def check_npm(
        self,
        lock_dir: str,
        path: str,
        algorithm: NpmArchiveAlgorithm,
        expected: tuple[bytes, ...],
    ) -> ArchiveCheck:
        """Compare accepted SRI values for the selected algorithm of one local tarball.

        SHA-256 is already in the inventory. SHA-384 and SHA-512 obtain one
        bounded, identity-checked reread per tracked path and algorithm.
        """
        item = self._archive(lock_dir, path)
        if isinstance(item, ArchiveCheck):
            return item
        if algorithm == "sha256":
            digest = item.content_digest
        else:
            supplemental = self._read_supplemental(item, algorithm)
            if isinstance(supplemental, ArchiveCheck):
                return supplemental
            digest = supplemental
        return ArchiveCheck(mismatch=bytes.fromhex(digest) not in expected)

    def _read_supplemental(
        self, item: TrackedFile, algorithm: SupplementalDigestAlgorithm
    ) -> str | ArchiveCheck:
        """Reuse the assessment's one supplemental digest or its exact read refusal."""
        key = (item.path, algorithm)
        if key not in self._supplemental:
            try:
                self._supplemental[key] = read_tracked_supplemental_digest(
                    self._inventory, item, algorithm
                )
            except StableReadError as exc:
                self._supplemental[key] = ArchiveCheck(unverified=(exc.reason,))
        return self._supplemental[key]

    def _archive(self, lock_dir: str, path: str) -> TrackedFile | ArchiveCheck:
        """Locate a comparable archived file or identify why comparison is unavailable."""
        relative = posixpath.normpath(posixpath.join(lock_dir, path))
        if self._files is None:
            self._files = {item.path: item for item in self._inventory.files}
        item = self._files.get(relative)
        if item is None:
            return ArchiveCheck(unverified=("untracked",))
        if item.content_kind == "symlink" or item.git_mode == "120000":
            return ArchiveCheck(unverified=("symlink",))
        if relative in self._lfs or (
            item.text is not None
            and item.text.partition("\n")[0].removesuffix("\r") == _LFS_VERSION_LINE
        ):
            return ArchiveCheck(unverified=("lfs-pointer",))
        if item.content_kind in {"missing", "gitlink", "oversize"}:
            return ArchiveCheck(unverified=(item.content_kind,))
        if relative in self._dirty:
            return ArchiveCheck(unverified=("dirty",))
        return item

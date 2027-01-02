# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — descriptor-anchored stable file reads
"""Read regular files and open directories through stable no-follow descriptors."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, overload

StableReadFailure = Literal[
    "changed-while-read",
    "inaccessible",
    "limit-exceeded",
    "multiple-links",
    "not-regular-file",
    "platform-unavailable",
]
SupplementalDigestAlgorithm = Literal["sha384", "sha512"]
MAX_TEXT_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class StableRegularRead:
    """Content identities derived from one stable regular-file descriptor."""

    byte_size: int
    payload: bytes | None
    content_digest: str
    git_blob_id: str | None
    supplemental_digest: str | None = None


@dataclass(frozen=True)
class StableGitRead(StableRegularRead):
    """Content identities including a Git blob computed from the same read."""

    git_blob_id: str


class StableReadError(RuntimeError):
    """One finite stable-file read failure suitable for bounded evidence."""

    def __init__(self, reason: StableReadFailure, relative: str) -> None:
        messages = {
            "changed-while-read": "regular path changed while being read",
            "inaccessible": "cannot access regular path",
            "limit-exceeded": "regular path exceeds the read limit",
            "multiple-links": "regular path has multiple hard links",
            "not-regular-file": "path is not one regular file",
            "platform-unavailable": "platform lacks stable no-follow file reads",
        }
        super().__init__(f"{messages[reason]}: {relative}")
        self.reason = reason


def _file_snapshot(metadata: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    """Return descriptor fields that must remain stable during one read."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


# A docstring documents each overload without adding an executable stub body.
# Ruff D418 is waived only on these two declarations.
@overload
def read_stable_regular_file_at(  # noqa: D418
    parent_descriptor: int,
    name: str,
    relative: str,
    *,
    object_format: str,
    buffer_limit: int = MAX_TEXT_BYTES,
    maximum_bytes: int | None = None,
    supplemental_algorithm: SupplementalDigestAlgorithm | None = None,
    require_single_link: bool = False,
) -> StableGitRead:
    """Declare a stable read with a Git blob identity derived from the same pass."""


@overload
def read_stable_regular_file_at(  # noqa: D418
    parent_descriptor: int,
    name: str,
    relative: str,
    *,
    object_format: str | None = None,
    buffer_limit: int = MAX_TEXT_BYTES,
    maximum_bytes: int | None = None,
    supplemental_algorithm: SupplementalDigestAlgorithm | None = None,
    require_single_link: bool = False,
) -> StableRegularRead:
    """Declare a stable read whose Git blob identity depends on the requested format."""


def read_stable_regular_file_at(
    parent_descriptor: int,
    name: str,
    relative: str,
    *,
    object_format: str | None = None,
    buffer_limit: int = MAX_TEXT_BYTES,
    maximum_bytes: int | None = None,
    supplemental_algorithm: SupplementalDigestAlgorithm | None = None,
    require_single_link: bool = False,
) -> StableRegularRead:
    """Read one no-follow regular file once through a trusted parent descriptor.

    Parameters
    ----------
    supplemental_algorithm : SupplementalDigestAlgorithm or None
        An optional SHA-384 or SHA-512 digest computed from the same pass.

    Returns
    -------
    StableRegularRead
        Exact byte count, optional bounded payload, SHA-256, and optional Git
        blob identity, all derived from the same descriptor pass.

    Raises
    ------
    ValueError
        If a name, object format, or buffer limit is invalid.
    StableReadError
        If the path is inaccessible, is not one regular file, violates the
        requested link policy, or changes during the complete read.
    """
    if "/" in name or name in {"", ".", ".."}:
        raise ValueError("stable-read name must be one path component")
    if object_format is not None and object_format not in {"sha1", "sha256"}:
        raise ValueError("unsupported Git object format")
    if isinstance(buffer_limit, bool) or not isinstance(buffer_limit, int) or buffer_limit < 0:
        raise ValueError("buffer_limit must be an integer >= 0")
    if maximum_bytes is not None and (
        isinstance(maximum_bytes, bool) or not isinstance(maximum_bytes, int) or maximum_bytes < 0
    ):
        raise ValueError("maximum_bytes must be an integer >= 0 or None")
    if (
        not hasattr(os, "O_NOFOLLOW")
        or not hasattr(os, "O_NONBLOCK")
        or os.open not in os.supports_dir_fd
        or os.stat not in os.supports_dir_fd
        or os.stat not in os.supports_follow_symlinks
    ):
        raise StableReadError("platform-unavailable", relative)
    # A FIFO must not block before the descriptor's regular-file check.
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
    except OSError as exc:
        raise StableReadError("inaccessible", relative) from exc
    try:
        before = os.fstat(descriptor)
        path_before = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or not os.path.samestat(path_before, before):
            raise StableReadError("not-regular-file", relative)
        if require_single_link and before.st_nlink != 1:
            raise StableReadError("multiple-links", relative)
        if maximum_bytes is not None and before.st_size > maximum_bytes:
            raise StableReadError("limit-exceeded", relative)
        content_digest = hashlib.sha256()
        supplemental = hashlib.new(supplemental_algorithm) if supplemental_algorithm else None
        blob_digest = hashlib.new(object_format) if object_format is not None else None
        if blob_digest is not None:
            blob_digest.update(f"blob {before.st_size}\0".encode())
        buffered = bytearray() if before.st_size <= buffer_limit else None
        byte_count = 0
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            while True:
                read_size = 1024 * 1024
                if maximum_bytes is not None:
                    read_size = min(read_size, maximum_bytes - byte_count + 1)
                chunk = handle.read(read_size)
                if not chunk:
                    break
                byte_count += len(chunk)
                if maximum_bytes is not None and byte_count > maximum_bytes:
                    raise StableReadError("limit-exceeded", relative)
                content_digest.update(chunk)
                if supplemental is not None:
                    supplemental.update(chunk)
                if blob_digest is not None:
                    blob_digest.update(chunk)
                if buffered is not None:
                    buffered.extend(chunk)
        after = os.fstat(descriptor)
        path_after = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
    except OSError as exc:
        raise StableReadError("inaccessible", relative) from exc
    finally:
        os.close(descriptor)
    looks = {_file_snapshot(look) for look in (path_before, before, after, path_after)}
    if byte_count != before.st_size or len(looks) != 1:
        raise StableReadError("changed-while-read", relative)
    payload = None if buffered is None else bytes(buffered)
    digest = content_digest.hexdigest()
    secondary = None if supplemental is None else supplemental.hexdigest()
    if blob_digest is None:
        return StableRegularRead(byte_count, payload, digest, None, secondary)
    return StableGitRead(byte_count, payload, digest, blob_digest.hexdigest(), secondary)


def require_no_follow_descriptor_traversal(message: str) -> None:
    """Refuse a platform without no-follow, descriptor-relative directory traversal.

    Parameters
    ----------
    message : str
        Refusal text that names the caller's own unavailable operation.

    Raises
    ------
    RuntimeError
        If ``os`` lacks ``O_DIRECTORY`` or ``O_NOFOLLOW``, if ``os.open`` or
        ``os.stat`` cannot take a directory descriptor, or if ``os.stat`` cannot
        refuse to follow a symbolic link.
    """
    if (
        not hasattr(os, "O_DIRECTORY")
        or not hasattr(os, "O_NOFOLLOW")
        or os.open not in os.supports_dir_fd
        or os.stat not in os.supports_dir_fd
        or os.stat not in os.supports_follow_symlinks
    ):
        raise RuntimeError(message)


def open_directory_no_follow(path: Path) -> int:
    """Open an absolute directory only through no-follow path components."""
    if not path.is_absolute():
        raise ValueError("directory path must be absolute")
    if ".." in path.parts:
        raise ValueError("directory path must not contain parent traversal")
    require_no_follow_descriptor_traversal("platform lacks no-follow descriptor traversal")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0) | os.O_NOFOLLOW
    descriptor = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            next_descriptor = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
    except OSError:
        os.close(descriptor)
        raise
    return descriptor


def require_named_directory(descriptor: int, path: Path, *, refusal: str) -> tuple[int, int]:
    """Require that a path still names the directory that a descriptor holds.

    Parameters
    ----------
    descriptor : int
        Open directory. While it is open, no new directory can get its number.
    path : Path
        Absolute path that named it when it was opened.
    refusal : str
        Text of the error when the path names another directory.

    Returns
    -------
    tuple[int, int]
        Device and number of the directory, for a comparison with a later read.

    Raises
    ------
    ValueError
        If the path names another directory.
    """
    held = os.fstat(descriptor)
    current = open_directory_no_follow(path)
    try:
        named = os.fstat(current)
    finally:
        os.close(current)
    if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino):
        raise ValueError(refusal)
    return held.st_dev, held.st_ino

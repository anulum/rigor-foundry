# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — complete owner implementation observations
"""Observe complete package and interpreter inputs for a trusted host selection."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .audit_primitives import canonical_digest
from .model_primitives import require_digest
from .observation_scope import ObservationScope
from .policy_read_budget import PolicyReadBudget1
from .policy_source_reads import read_policy_sources
from .source_capture import hash_source_file
from .stable_reads import open_directory_no_follow

MAX_INTERPRETER_BYTES: Final = 256 * 1024 * 1024
"""The largest interpreter that is hashed; a static build of Python has 20 to 40 MB."""


def _identity(path: str | Path) -> list[int]:
    """Retain exact source-object and stability fields without access-time noise."""
    value = os.lstat(path)
    return [
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    ]


def _inventory(root: Path, limits: PolicyReadBudget1) -> tuple[dict[str, str], str]:
    """Enumerate every regular package input under explicit entry/file ceilings."""
    descriptor = open_directory_no_follow(root)
    os.close(descriptor)
    pending = [(str(root), "")]
    files: dict[str, str] = {}
    identities: dict[str, object] = {".": _identity(root)}
    entries = 0
    while pending:
        directory, prefix = pending.pop()
        with os.scandir(directory) as children:
            for item in children:
                entries += 1
                if entries > limits.max_references:
                    raise ValueError("implementation census exceeds the reference budget")
                path, relative = item.path, prefix + item.name
                if item.is_symlink():
                    raise ValueError("implementation inputs cannot be symlinks")
                if item.is_dir(follow_symlinks=False):
                    if item.name != "__pycache__":
                        pending.append((path, f"{relative}/"))
                        identities[relative] = _identity(path)
                elif item.is_file(follow_symlinks=False):
                    files[relative] = path
                    identities[relative] = _identity(path)
                    if len(files) + 1 > limits.max_sources:
                        raise ValueError("implementation census exceeds the source budget")
                else:
                    raise ValueError("implementation input is not a regular file or directory")
    if "__init__.py" not in files:
        raise ValueError("implementation directory is not a complete Python package")
    return dict(sorted(files.items())), canonical_digest(
        {"root": str(root), "objects": identities}
    )


@dataclass(frozen=True)
class OwnerImplementationSnapshot:
    """Host-side observation, with no wire loader or installation authority.

    The content identity covers all package files and the actual interpreter
    bytes. The lifetime identity additionally retains observed object metadata.
    Whole-consumer engine/toolchain qualification remains a separate obligation.
    """

    implementation_digest: str
    opening_identity: str
    closing_identity: str

    def __post_init__(self) -> None:
        """Refuse inconsistent observations and malformed directly supplied identities."""
        require_digest(self.implementation_digest, "owner implementation digest")
        opening = require_digest(self.opening_identity, "implementation opening identity")
        if opening != require_digest(self.closing_identity, "implementation closing identity"):
            raise ValueError("implementation changed while being observed")

    @property
    def snapshot_digest(self) -> str:
        """Bind the content identity to its complete consistent source-object observation."""
        self.__post_init__()
        return canonical_digest(
            {
                "implementation_digest": self.implementation_digest,
                "source_identity": self.opening_identity,
            }
        )


def observe_owner_implementation(
    package_root: Path, *, budget: PolicyReadBudget1
) -> OwnerImplementationSnapshot:
    """Read a complete package/interpreter selection without granting deployment trust.

    This observer accepts a host-selected package directory. Fixed owners always
    call it for their own installed package, rather than accepting a request's
    code root or partial manifest. Symlink and unsupported inputs refuse. Every
    package file is read through the existing bounded stable single-link source
    reader. The interpreter is hashed in pieces under ``MAX_INTERPRETER_BYTES``;
    it counts as one source and not towards the byte limits of the budget.
    """
    if type(budget) is not PolicyReadBudget1:
        raise ValueError("policy read budget is required")
    limits = PolicyReadBudget1.from_dict(budget.to_dict())
    root = package_root.absolute()
    interpreter = Path(sys.executable).resolve(strict=True)
    files, opening = _inventory(root, limits)
    interpreter_opening = _identity(interpreter)
    paths = {f"code-{index:06d}": Path(path) for index, path in enumerate(files.values())}
    interpreter_sha256 = hash_source_file(interpreter, maximum_bytes=MAX_INTERPRETER_BYTES)
    sources = [source.content_digest for _, source in read_policy_sources(paths, budget=limits)]
    _, closing = _inventory(root, limits)
    interpreter_closing = _identity(interpreter)
    content = canonical_digest(
        {
            "domain": "context-owner-package-and-interpreter",
            "runtime": {
                "version": sys.version,
                "implementation": sys.implementation.name,
                "cache_tag": sys.implementation.cache_tag,
            },
            "interpreter_sha256": interpreter_sha256,
            "files": [
                {"relative_path": name, "sha256": digest}
                for name, digest in zip(files, sources, strict=True)
            ],
        }
    )
    return OwnerImplementationSnapshot(
        content,
        canonical_digest({"package": opening, "interpreter": interpreter_opening}),
        canonical_digest({"package": closing, "interpreter": interpreter_closing}),
    )


def installed_owner_implementation(
    scope: ObservationScope | None, *, budget: PolicyReadBudget1
) -> OwnerImplementationSnapshot:
    """Observe the package that this module belongs to, once for a whole scope.

    Parameters
    ----------
    scope : ObservationScope | None
        Scope that repeats the complete observation at its closing. Without one the
        package is observed now, and nothing repeats it.
    budget : PolicyReadBudget1
        Explicit ceilings. Owners with different ceilings observe separately.

    Returns
    -------
    OwnerImplementationSnapshot
        The observation at the opening of the scope, or the one of now. The caller
        compares it with its selection.

    Notes
    -----
    A limit, a file or the package may refuse now and again when the scope closes.
    """
    package = Path(__file__).absolute().parent
    if scope is None:
        return observe_owner_implementation(package, budget=budget)
    return scope.read(
        ("owner implementation", package, budget),
        lambda: observe_owner_implementation(package, budget=budget),
        refusal="installed implementation changed during observation",
    )

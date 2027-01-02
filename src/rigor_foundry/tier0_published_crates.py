# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — whether a repository publishes a Rust library
"""Read from the Cargo manifests whether somebody outside can depend on a library.

``cargo semver-checks`` compares the public interface of a library with its last release. It
passes over a crate with ``publish = false`` and one without a library, so the row that asks
for it asks for the other crates only.
"""

from __future__ import annotations

import posixpath
from collections.abc import Mapping

from .tier0_repository import CommittedTree
from .tier0_source import path_exclusion, source_exclusion
from .toml_documents import parse_toml


def publishes_a_library(committed: CommittedTree) -> bool:
    """Return whether a crate of the repository is a library that Cargo may publish.

    Parameters
    ----------
    committed : CommittedTree
        The repository.

    Returns
    -------
    bool
        True when a manifest allows it and the source of its library is first-party. The
        manifest of a test or of a vendored crate does not count. One that is not well-formed
        may allow it, so it counts.
    """
    manifests = _manifests(committed)
    return manifests is None or any(
        _allows_publication(folder, manifests) and _has_library(committed, folder, manifest)
        for folder, manifest in manifests.items()
        if "package" in manifest
    )


def publishes_a_crate(committed: CommittedTree) -> bool:
    """Return whether Cargo may publish a crate of the repository, with or without a library.

    Parameters
    ----------
    committed : CommittedTree
        The repository.

    Returns
    -------
    bool
        True when a first-party manifest allows it, or when one is not well-formed.
    """
    manifests = _manifests(committed)
    return manifests is None or any(
        "package" in manifest
        and path_exclusion(posixpath.join(folder, "Cargo.toml")) is None
        and _allows_publication(folder, manifests)
        for folder, manifest in manifests.items()
    )


def _manifests(committed: CommittedTree) -> dict[str, dict[str, object]] | None:
    """Return the Cargo manifests by their folder, or nothing when one is not well-formed."""
    texts = {
        posixpath.dirname(path): committed.show(path)
        for path in committed.files
        if posixpath.basename(path) == "Cargo.toml"
    }
    try:
        return {folder: parse_toml(text) for folder, text in texts.items()}
    except ValueError:
        return None


def _table(manifest: Mapping[str, object], *names: str) -> Mapping[str, object]:
    """Return a table inside a manifest, empty when it is not there."""
    found: object = manifest
    for name in names:
        found = found.get(name) if isinstance(found, Mapping) else None
    return found if isinstance(found, Mapping) else {}


def _allows_publication(folder: str, manifests: Mapping[str, Mapping[str, object]]) -> bool:
    """Return whether Cargo may publish the crate of a folder.

    ``publish.workspace = true`` takes the answer of the workspace above the crate.
    """
    allowed = _table(manifests[folder], "package").get("publish", True)
    while isinstance(allowed, Mapping):
        shared = _table(manifests.get(folder, {}), "workspace", "package")
        if "publish" in shared or not folder:
            allowed = shared.get("publish", True)
        folder = posixpath.dirname(folder)
    return allowed not in (False, [])


def _has_library(committed: CommittedTree, folder: str, manifest: Mapping[str, object]) -> bool:
    """Return whether a crate has a library in first-party source."""
    source = _table(manifest, "lib").get("path", "src/lib.rs")
    path = posixpath.normpath(posixpath.join(folder, str(source)))
    return (
        path in committed.files
        and path.endswith(".rs")
        and source_exclusion(committed, path) is None
    )

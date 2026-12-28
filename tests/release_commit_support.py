# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a real commit with release documents for the tests
"""Commit a small repository and the documents that the generator makes for it."""

from __future__ import annotations

import hashlib
from pathlib import Path

from repository_audit_git_repository import GitRepository

from rigor_foundry.conformance import Claim, render

REPOSITORY = "example/atlas"
README = (
    "# Atlas\n\nWritten by hand.\n\n"
    "<!-- logo-block:start -->\n<p>logo</p>\n<!-- logo-block:end -->\n\nThe end.\n"
)


def audited_repository(root: Path) -> tuple[GitRepository, str]:
    """Return a repository with one commit, as an audit would read it."""
    repository = GitRepository.create(root)
    repository.write_bytes("README.md", README.encode())
    repository.write_bytes("src/atlas.py", b"VALUE = 1\n")
    return repository, repository.commit()


def release_documents(
    revision: str,
    *,
    readme: str = README,
    version: str = "1.0.0",
    rehearsal: bool = False,
    practices: tuple[Claim, ...] = (),
) -> dict[str, bytes]:
    """Return the six documents that the generator makes for a commit."""
    metadata = {
        "annotations": {"1": "Apache-2.0"},
        "date": "2026-12-28",
        "files": {"README.md": hashlib.sha256(readme.encode()).hexdigest()},
        "input_sha256": "e" * 64,
        "license": "Apache-2.0",
        "lock_digest": "b" * 64,
        "project": "atlas",
        "receipts": ["c" * 64],
        "regulatory": "Not yet applicable.",
        "rehearsal": rehearsal,
        "repository": REPOSITORY,
        "revision": revision,
        "targets": {"SLSA level 3": "open"},
        "version": version,
        "visibility": "public",
    }
    standards = (Claim("Keep a Changelog", "implements", "README.md", "changelog"),)
    return render(metadata, readme.encode(), standards, practices)


def commit_documents(repository: GitRepository, documents: dict[str, bytes]) -> str:
    """Commit documents on top of the present commit and return the new one."""
    for name, data in documents.items():
        repository.write_bytes(name, data)
    return repository.commit("docs(release): add the documents")

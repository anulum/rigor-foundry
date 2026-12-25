# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Description of the files of a release as an RO-Crate
"""Describe the files of a release as RO-Crate 1.3.

An RO-Crate is a set of files with one JSON-LD document that says what each file is,
where it comes from and how it may be used, so that a repository or a script can read it
without knowing this project. ``rigor-foundry-ro-crate-metadata.json`` names every file of
one release under its download address, with its size and its SHA-256 digest.

The build writes it when all other files are there and before ``SHA256SUMS``, which covers
it like every other file. The provenance is signed after both, so neither names it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import quote

DESCRIPTOR = "ro-crate-metadata.json"
DOCUMENT = f"rigor-foundry-{DESCRIPTOR}"
CONTEXT = "https://w3id.org/ro/crate/1.3/context"
SPECIFICATION = "https://w3id.org/ro/crate/1.3"

RELEASE_FILES: Mapping[str, tuple[str, str]] = {
    "*.whl": ("application/zip", "The package as a Python wheel."),
    "*.tar.gz": ("application/gzip", "The package as a source distribution."),
    "rigor-foundry.cdx.json": (
        "application/vnd.cyclonedx+json",
        "CycloneDX 1.6 bill of materials of the environment into which the wheel was installed.",
    ),
    "rigor-foundry-vex.cdx.json": (
        "application/vnd.cyclonedx+json",
        "CycloneDX 1.6 VEX document: how known vulnerabilities concern this release.",
    ),
    "rigor-foundry-cle.json": (
        "application/json",
        "ECMA-428 lifecycle document: the release and the end of support of earlier ones.",
    ),
    "SOURCE_COMMIT": ("text/plain", "The Git commit from which the files were built."),
}
"""The name, media type and meaning of each file that every release has exactly once."""
ADVISORIES = "rigor-foundry-ghsa-*.json"
_ADVISORY = ("application/json", "CSAF 2.0 security advisory for a fixed vulnerability.")
_VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
_REPOSITORY = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")

Entity = dict[str, object]

_CONTACT: Entity = {
    "@id": "mailto:protoscience@anulum.li",
    "@type": "ContactPoint",
    "name": "ANULUM support",
    "contactType": "technical support",
    "email": "protoscience@anulum.li",
}
_PUBLISHER: Entity = {
    "@id": "https://www.anulum.li",
    "@type": "Organization",
    "name": "ANULUM CH & LI",
    "url": "https://www.anulum.li",
    "contactPoint": {"@id": _CONTACT["@id"]},
}
_AUTHOR: Entity = {
    "@id": "https://orcid.org/0009-0009-3560-0851",
    "@type": "Person",
    "name": "Miroslav Šotek",
    "affiliation": {"@id": _PUBLISHER["@id"]},
}
_LICENCES: tuple[Entity, ...] = (
    {
        "@id": "https://spdx.org/licenses/Apache-2.0",
        "@type": "CreativeWork",
        "name": "Apache License 2.0",
        "description": "The licence of every file that names no other one.",
    },
    {
        "@id": "https://spdx.org/licenses/AGPL-3.0-or-later",
        "@type": "CreativeWork",
        "name": "GNU Affero General Public License v3.0 or later",
        "description": "The licence of the files that name it; REUSE.toml lists them by path.",
    },
)


class CrateError(ValueError):
    """The files of the release cannot be described."""


def _file(path: Path, address: str, media_type: str, description: str, published: str) -> Entity:
    """Return the entity of one file with its size and its digest."""
    data = path.read_bytes()
    return {
        "@id": address,
        "@type": "File",
        "name": path.name,
        "description": description,
        "encodingFormat": media_type,
        "contentSize": str(len(data)),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sdDatePublished": published,
    }


def _meanings(files: Sequence[Path]) -> dict[Path, tuple[str, str]]:
    """Return the media type and the meaning of every file, refusing a gap and a stranger."""
    known: dict[Path, tuple[str, str]] = {
        path: _ADVISORY for path in files if fnmatchcase(path.name, ADVISORIES)
    }
    for pattern, meaning in RELEASE_FILES.items():
        found = [path for path in files if fnmatchcase(path.name, pattern)]
        if len(found) != 1:
            raise CrateError(f"the release has {len(found)} files {pattern} instead of one")
        known[found[0]] = meaning
    if unknown := [path.name for path in files if path not in known]:
        raise CrateError(f"the release has a file without a description: {unknown[0]}")
    return known


def release_crate(
    directory: Path, version: str, repository: str, moment: datetime
) -> dict[str, object]:
    """Return the description of the files of one release under their download addresses.

    Parameters
    ----------
    directory : Path
        The folder that holds the files of the release and nothing else.
    version : str
        The released version, ``X.Y.Z``.
    repository : str
        The GitHub repository, ``owner/name``.
    moment : datetime
        The time of the release commit, with its time zone.

    Returns
    -------
    dict[str, object]
        The RO-Crate metadata document, detached because its files are on the web.

    Raises
    ------
    CrateError
        When the version, the repository or the time is malformed.

    Notes
    -----
    A file of :data:`RELEASE_FILES` that is missing or there twice, and a file that the
    tool does not know, raise :class:`CrateError` as well.
    """
    if _VERSION.fullmatch(version) is None:
        raise CrateError(f"version {version!r} is not X.Y.Z")
    if _REPOSITORY.fullmatch(repository) is None:
        raise CrateError(f"repository {repository!r} is not owner/name")
    if moment.tzinfo is None:
        raise CrateError("the release time has no time zone")
    published = moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    base = f"https://github.com/{repository}/releases"
    # The digests are written after this document, so they cannot be part of it.
    left_out = {"SHA256SUMS", DOCUMENT}
    known = _meanings(sorted(path for path in directory.iterdir() if path.name not in left_out))
    parts = [
        _file(path, f"{base}/download/v{version}/{quote(path.name)}", *known[path], published)
        for path in sorted(known)
    ]
    dataset: Entity = {
        "@id": f"{base}/tag/v{version}",
        "@type": "Dataset",
        "name": f"RigorFoundry v{version}",
        "description": (
            f"The files of release v{version}: the package, its bill of materials and what is "
            "known about its vulnerabilities and its support. SHA256SUMS covers them and this "
            "document, and the signed provenance covers SHA256SUMS."
        ),
        "datePublished": published,
        "version": version,
        "license": [{"@id": licence["@id"]} for licence in _LICENCES],
        "author": {"@id": _AUTHOR["@id"]},
        "publisher": {"@id": _PUBLISHER["@id"]},
        "hasPart": [{"@id": part["@id"]} for part in parts],
    }
    descriptor: Entity = {
        "@id": DESCRIPTOR,
        "@type": "CreativeWork",
        "conformsTo": {"@id": SPECIFICATION},
        "about": {"@id": dataset["@id"]},
    }
    shared = (*_LICENCES, _AUTHOR, _PUBLISHER, _CONTACT)
    return {"@context": CONTEXT, "@graph": [descriptor, dataset, *parts, *shared]}


def main(argv: Sequence[str] | None = None) -> int:
    """Write the description of a release beside the files that it describes.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        The command-line arguments, or ``None`` for ``sys.argv``.

    Returns
    -------
    int
        0 when the description was written, 1 when it was refused.
    """
    parser = argparse.ArgumentParser(description="Describe the files of a release as RO-Crate.")
    parser.add_argument("--directory", type=Path, required=True, help="the files of the release")
    parser.add_argument("--version", required=True, help="the released version, X.Y.Z")
    parser.add_argument("--repository", required=True, help="the GitHub repository, owner/name")
    parser.add_argument("--timestamp", required=True, help="the release commit's ISO 8601 time")
    arguments = parser.parse_args(argv)
    try:
        document = release_crate(
            arguments.directory,
            arguments.version,
            arguments.repository,
            datetime.fromisoformat(arguments.timestamp),
        )
        text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
        (arguments.directory / DOCUMENT).write_text(text, encoding="utf-8")
    except (OSError, ValueError) as fault:
        print(f"release description refused: {fault}", file=sys.stderr)
        return 1
    print(f"{arguments.directory / DOCUMENT}: RigorFoundry {arguments.version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

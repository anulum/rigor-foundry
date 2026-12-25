# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — complete the inventory of a release
"""Name the release and every component in the CycloneDX inventory by its package URL.

``cyclonedx-py environment`` lists what an installed wheel runs with. It gives the root,
the project itself, no package URL and the document no serial number. This tool

- refuses an inventory whose root is not the project at its version, that has no
  component, or that has a component without the package URL of its name and version;
- names the root ``pkg:pypi/<name>@<version>`` and its repository;
- gives the document the serial number that follows from that package URL. It is the same
  in every build of a release, so another document can refer to a component.

The result holds against the published CycloneDX 1.6 schema, or nothing is written.
``cyclonedx-python-lib`` from ``requirements/ci.txt`` checks it.
"""

from __future__ import annotations

import argparse
import importlib
import json
import re
import sys
import tomllib
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from tools._repository import ROOT
from tools.check_lock_inputs import package

_REPOSITORY = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")


class SbomError(ValueError):
    """The inventory does not describe the release, or does not hold against the schema."""


def serial_number(name: str) -> str:
    """Return the serial number that belongs to one name of a document.

    Parameters
    ----------
    name : str
        A name that no other document has, such as the package URL of the release.

    Returns
    -------
    str
        ``urn:uuid:`` and the UUID of version 5 that follows from the name.
    """
    return f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, name)}"


def finish_sbom(sbom: object, name: str, version: str, repository: str) -> dict[str, Any]:
    """Return the inventory with the names of the release, after a check of every component.

    Parameters
    ----------
    sbom : object
        The decoded document of ``cyclonedx-py``.
    name : str
        The name of the project.
    version : str
        The version of the release.
    repository : str
        The GitHub repository as ``owner/name``.

    Returns
    -------
    dict[str, Any]
        A new document; the one that was passed stays as it is.

    Raises
    ------
    SbomError
        The repository is not ``owner/name``, the document is not CycloneDX 1.6, the root is
        not the project at the version, there is no component, or one does not have the
        package URL of its name and version.
    """
    if _REPOSITORY.fullmatch(repository) is None:
        raise SbomError(f"repository {repository!r} is not owner/name")
    match sbom:
        case {
            "specVersion": "1.6",
            "metadata": {"component": {"name": str(root_name), "version": str(root_version)}},
            "components": [_, *_] as components,
        } if (package(root_name), root_version) == (package(name), version):
            document: dict[str, Any] = json.loads(json.dumps(sbom))
        case _:
            raise SbomError(f"no CycloneDX 1.6 inventory of {name} {version} with a component")
    for component in components:
        match component:
            case {"name": str(part), "version": str(release), "purl": str(purl)} if (
                purl == f"pkg:pypi/{package(part)}@{release}"
            ):
                continue
            case _:
                raise SbomError(f"a component has no package URL of its own: {component}")
    purl = f"pkg:pypi/{package(name)}@{version}"
    root = document["metadata"]["component"]
    others = [item for item in root.get("externalReferences", []) if item["type"] != "vcs"]
    source = {"type": "vcs", "url": f"https://github.com/{repository}"}
    root.update(purl=purl, externalReferences=[*others, source])
    document["serialNumber"] = serial_number(purl)
    return document


def check_cyclonedx(document: dict[str, Any]) -> None:
    """Hold a document against the published schema of CycloneDX 1.6.

    Parameters
    ----------
    document : dict[str, Any]
        The document.

    Raises
    ------
    SbomError
        The document does not hold against the schema.
    """
    validation: Any = importlib.import_module("cyclonedx.validation.json")
    schema: Any = importlib.import_module("cyclonedx.schema")
    validator = validation.JsonStrictValidator(schema.SchemaVersion.V1_6)
    if fault := validator.validate_str(json.dumps(document)):
        raise SbomError(f"the document does not hold against CycloneDX 1.6: {fault}")


def main(argv: Sequence[str] | None = None) -> int:
    """Complete one inventory in its place.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        The arguments, or ``None`` for those of the process.

    Returns
    -------
    int
        0 when the inventory was completed, 1 when it was refused and left as it was.
    """
    parser = argparse.ArgumentParser(description="Complete the inventory of a release.")
    parser.add_argument("sbom", type=Path, help="the CycloneDX JSON file, rewritten in place")
    parser.add_argument("--repository", required=True, help="the GitHub repository, owner/name")
    parser.add_argument("--root", type=Path, default=ROOT, help="the checkout of the release")
    arguments = parser.parse_args(argv)
    try:
        text = (arguments.root / "pyproject.toml").read_text(encoding="utf-8")
        project = tomllib.loads(text)["project"]
        document = finish_sbom(
            json.loads(arguments.sbom.read_text(encoding="utf-8")),
            project["name"],
            project["version"],
            arguments.repository,
        )
        check_cyclonedx(document)
        arguments.sbom.write_text(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    except (KeyError, OSError, ValueError) as fault:
        print(f"inventory refused: {fault}", file=sys.stderr)
        return 1
    print(f"{arguments.sbom}: {len(document['components'])} component(s) of {project['name']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

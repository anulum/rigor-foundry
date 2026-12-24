# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — check of the exported lock against the locks behind it
"""Compare ``pylock.toml`` with the hash locks that it is exported from.

The export is the whole development environment in the form of PEP 751, for installers that
read no requirement files. uv makes it with the versions of four locks. When one of them is
made again and the export is not, two contributors work with two environments. The
comparison needs neither the network nor a resolver.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path
from typing import Final

from packaging.markers import Marker

from tools._repository import ROOT
from tools.check_lock_inputs import FOLDER, PIN, package

EXPORT: Final = "pylock.toml"
SOURCES: Final = ("ci", "native", "provenance", "runtime")
"""The locks whose versions the export takes, and all of whose packages it holds."""

_HASH: Final = re.compile(r"--hash=sha256:([0-9a-f]{64})")
_LINUX: Final = {"os_name": "posix", "platform_system": "Linux", "sys_platform": "linux"}
"""The system that every lock is made on."""


def _locked(root: Path) -> tuple[dict[str, str], dict[str, set[str]]]:
    """Return the version and the digests of the files of each package in the four locks."""
    versions: dict[str, str] = {}
    digests: dict[str, set[str]] = {}
    for source in SOURCES:
        name = ""
        for line in (root / FOLDER / f"{source}.txt").read_text(encoding="utf-8").splitlines():
            pin = PIN.match(line)
            if pin is not None:
                name = package(pin["name"])
                versions[name] = pin["version"]
            digests.setdefault(name, set()).update(_HASH.findall(line))
    return versions, digests


def export_errors(root: Path = ROOT) -> list[str]:
    """Return every difference between the export and the locks.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository root.

    Returns
    -------
    list[str]
        One message per package that the export lacks, holds in another version, names no
        wheel or an unknown wheel of, or installs on Linux although no lock holds it.
    """
    versions, digests = _locked(root)
    exported = tomllib.loads((root / EXPORT).read_text(encoding="utf-8"))["packages"]
    errors = [
        f"it lacks {name}" for name in sorted(versions.keys() - {p["name"] for p in exported})
    ]
    for item in exported:
        name, version = item["name"], item["version"]
        wheels = {wheel["hashes"]["sha256"] for wheel in item.get("wheels", ())}
        if not wheels:
            errors.append(f"it names no wheel of {name}")
        elif name not in versions:
            # A lock made on Linux cannot hold what only another system installs.
            if "marker" not in item or Marker(item["marker"]).evaluate(_LINUX):
                errors.append(f"no lock holds {name}")
        elif version != versions[name]:
            errors.append(f"it has {name}=={version}, but the locks have {versions[name]}")
        elif not wheels <= digests[name]:
            errors.append(f"it names a wheel of {name} that no lock names")
    return errors


def main(root: Path = ROOT) -> int:
    """Check the export of the repository.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository root.

    Returns
    -------
    int
        0 when the export fits the locks, 1 when it departs, and 2 when a file cannot be
        read.
    """
    try:
        errors = export_errors(root)
    except (KeyError, OSError, ValueError) as exc:
        print(f"{EXPORT}: cannot be compared: {exc}", file=sys.stderr)
        return 2
    for error in errors:
        print(f"{EXPORT}: {error}; run make lock-export", file=sys.stderr)
    if errors:
        return 1
    print("The exported lock fits the locks behind it")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

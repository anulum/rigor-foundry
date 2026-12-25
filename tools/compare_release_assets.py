# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — built distributions against the assets of their release
"""Compare built distributions with the assets of their published GitHub release.

The publication builds the tag again before it uploads the files of the release, and the
release has to hold the same bytes. Each asset is fetched as the pinned tools are, with
their attempts and limits, and its size has to be that of the built file.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import quote

from tools.pinned_download import PinnedAsset, fetch


def compare_release_assets(repository: str, tag: str, files: Sequence[Path]) -> dict[str, str]:
    """Return the SHA-256 of every file, once its release asset has the same bytes.

    Parameters
    ----------
    repository : str
        The repository as ``owner/name``. Its releases have to be public.
    tag : str
        The tag of the published release.
    files : Sequence[Path]
        The built files, each named as its asset.

    Returns
    -------
    dict[str, str]
        The digest of each file by its name.

    Raises
    ------
    ValueError
        The asset of a file has the same size and other bytes.
    """
    release = f"https://github.com/{quote(repository)}/releases/download/{quote(tag, safe='')}"
    digests = {}
    for path in files:
        built = path.read_bytes()
        name = f"release asset {path.name}"
        asset = PinnedAsset(name, f"{release}/{quote(path.name)}", len(built), exact=True)
        if fetch(asset) != built:
            raise ValueError(f"{name} has other bytes than the built file")
        digests[path.name] = hashlib.sha256(built).hexdigest()
    return digests


def main(argv: Sequence[str] | None = None) -> int:
    """Compare the named files and print the digest of each.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        The arguments, or ``None`` for those of the process.

    Returns
    -------
    int
        0 when every asset has the bytes of its file, otherwise 1.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("files", nargs="+", type=Path)
    arguments = parser.parse_args(argv)
    try:
        digests = compare_release_assets(arguments.repository, arguments.tag, arguments.files)
    except (OSError, RuntimeError, ValueError) as error:
        print(f"release assets refused: {error}", file=sys.stderr)
        return 1
    for name, digest in digests.items():
        print(f"{digest}  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

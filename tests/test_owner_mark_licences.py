# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the owner brand marks keep their licence
"""Pin the licence of every owner-supplied brand mark, as REUSE itself resolves it.

``REUSE.toml`` gives the brand kit and the ANULUM, PROTOSCIENCE and Fortis Studio
logos ``LicenseRef-Owner-Supplied-Emblem`` with an override annotation. The
``docs/assets/*`` annotation covers every asset as well, so ``reuse lint`` still
passes when a path drops out of that override: the file silently falls back to
``Apache-2.0``. These tests read the licence REUSE computes for each mark, after
precedence, and fail on that fallback. They also check the kit against its
``SHA256SUMS``.

The exhaustive suite does not collect this module (see ``conftest.py``); the
quality job runs it with ``requirements/ci.txt``, which installs REUSE.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from reuse.project import Project

ROOT = Path(__file__).resolve().parents[1]
BRAND = ROOT / "docs" / "assets" / "brand"
OWNER_MARK_LICENCE = "LicenseRef-Owner-Supplied-Emblem"
LOGOS = (
    "docs/assets/protoscience_logo.png",
    "docs/assets/anulum_logo.png",
    "docs/assets/anulum_logo_company.jpg",
    "docs/assets/fortis_studio_logo.jpg",
)


def _kit_digests() -> dict[str, str]:
    """Return each kit file listed in ``SHA256SUMS``, relative to the root, with its digest."""
    digests: dict[str, str] = {}
    for line in (BRAND / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        path = (BRAND / name).resolve()
        digests[path.relative_to(ROOT).as_posix()] = digest
    return digests


def _licences(project: Project, relative_path: str) -> set[str]:
    """Return the licence expressions REUSE resolves for one file."""
    return {
        str(expression)
        for info in project.reuse_info_of(ROOT / relative_path)
        for expression in info.spdx_expressions
    }


@pytest.fixture(scope="module")
def project() -> Project:
    """Return the REUSE project of this repository."""
    return Project.from_directory(ROOT)


def test_the_kit_matches_its_checksums_and_has_no_unlisted_file() -> None:
    """Every kit file has its listed digest, and every file in the kit is listed."""
    digests = _kit_digests()
    assert digests, "SHA256SUMS lists no kit file"
    actual = {path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest() for path in digests}
    assert actual == digests
    present = {
        path.relative_to(ROOT).as_posix()
        for path in BRAND.rglob("*")
        if path.is_file() and path.name != "SHA256SUMS"
    }
    assert present == set(digests)


@pytest.mark.parametrize("relative_path", sorted(_kit_digests()) + list(LOGOS))
def test_each_owner_mark_resolves_to_the_owner_mark_licence_only(
    project: Project, relative_path: str
) -> None:
    """A kit file or logo resolves to exactly the owner-supplied licence."""
    assert _licences(project, relative_path) == {OWNER_MARK_LICENCE}

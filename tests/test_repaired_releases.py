# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — repaired releases that no dependency audit asks for
"""Hold locked packages at releases that repair advisories no audit reports.

Some maintainers publish an advisory only in the repository of their package. pip-audit,
the npm audit and OSV read global databases, so they accept a lock that holds the affected
version. Each row names the advisories and the first release that repairs all of them.
"""

from __future__ import annotations

import json
import re

import pytest
from packaging.version import Version

from tools._repository import ROOT


@pytest.mark.parametrize(
    ("name", "package", "repaired"),
    [
        # GHSA-pfj4-xpx6-c23w, GHSA-pcq3-h289-56q2
        ("ci", "mkdocs-material", "9.8.3"),
        # GHSA-g36m-r6gw-cj73, GHSA-rj4j-hmqp-rh3q
        ("semgrep", "anyio", "4.17.0"),
        # GHSA-pp9p-82pw-f8cj; wcmatch 13.0.3 needs bracex 3.4.
        ("semgrep", "bracex", "3.4"),
        # GHSA-qj86-fwff-p8c8, GHSA-v2qr-c7qm-5hwr, GHSA-2mhv-3mch-9wvq
        ("semgrep", "python-multipart", "0.0.36"),
        # GHSA-g2cf-gvmv-xqv6, GHSA-r9ph-x68w-rx5r, GHSA-c375-xmjr-3hg8, GHSA-x93w-7jmp-whwp
        ("semgrep", "starlette", "1.11.2"),
        # GHSA-59c9-8cvm-25mj, GHSA-h4vr-vm2g-mqw3
        ("semgrep", "wcmatch", "13.0.3"),
    ],
)
def test_the_python_lock_holds_the_repaired_release(
    name: str, package: str, repaired: str
) -> None:
    """The lock pins the package once, at the repaired release or a later one."""
    lock = (ROOT / "requirements" / f"{name}.txt").read_text(encoding="utf-8")
    pins = re.findall(rf"^{re.escape(package)}==(\S+) ", lock, re.MULTILINE)
    assert len(pins) == 1
    assert Version(pins[0]) >= Version(repaired)


@pytest.mark.parametrize(
    ("package", "repaired"),
    [
        # GHSA-wrmj-w8jm-xw4g, GHSA-c239-qjhw-c3qg, GHSA-w4g8-mp59-hhc3
        ("glob", "15.0.21"),
        # GHSA-5prq-qm3m-j776, GHSA-5r2g-5pfx-4x5m
        ("@isaacs/nonrecursive-glob-match", "1.1.13"),
        # GHSA-6jwq-xf8q-xcwh
        ("brace-expansion", "5.0.13"),
        # GHSA-362p-2g6x-jgj9, GHSA-rpvg-j7px-h4mj, GHSA-2pmx-fqfh-7m9p, GHSA-w3xw-5r53-33f3
        ("flatted", "3.6.1"),
        # GHSA-x9jh-v8j6-qjhm
        ("linkify-it", "5.0.4"),
        # GHSA-jhpg-x5vq-g93g, GHSA-j5w4-mvg7-mr9m, GHSA-fr4w-pm8g-6jv6, GHSA-jjvp-r8pp-c49x,
        # GHSA-h3w3-h3f6-6jhg
        ("markdown-it", "14.5.0"),
        # GHSA-j45f-28x4-x885, GHSA-58cg-cf7x-xrp8
        ("minimatch", "11.0.33"),
        # GHSA-86h8-372j-hxmj
        ("path-scurry", "3.0.2"),
    ],
)
def test_the_editor_lock_holds_the_repaired_release(package: str, repaired: str) -> None:
    """Every installed copy of a development package is the repaired release or a later one."""
    lock = json.loads((ROOT / "editors/vscode/package-lock.json").read_text(encoding="utf-8"))
    copies = [
        entry["version"]
        for path, entry in lock["packages"].items()
        if path.rpartition("node_modules/")[2] == package
    ]
    assert copies
    assert all(Version(version) >= Version(repaired) for version in copies)

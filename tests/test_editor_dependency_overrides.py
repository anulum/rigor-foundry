# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the editor tooling's npm overrides, pinned to their reviewed scope
"""Pin the VS Code extension's npm ``overrides`` so the one exception cannot widen.

The extension's development tools still declare minimatch 10 and glob 13. glob 14.0.7 fixes
GHSA-3g3m-2fjr-6pw4 and GHSA-qxr8-q827-836c, and minimatch 11.0.10 fixes GHSA-g3hv-75wg-m249,
GHSA-cf2h-pxjq-68xw and GHSA-c859-jr93-m5j4, so ``overrides`` installs both everywhere, except under
typedoc: typedoc 0.28.20 calls minimatch's ``matchOne``, which
minimatch 11 made private (TypeStrong/typedoc#3150). That one path keeps minimatch 10.2.6 and stays
in the npm audit. Only an expiring waiver in ``.github/dependency-waivers.json`` lets the CI gate
accept it, until a compatible upstream release exists.

These tests read the committed ``package.json`` and ``package-lock.json`` and resolve every
dependency as npm resolves it, by walking up the ``node_modules`` directories.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tools._repository import ROOT

EDITOR = ROOT / "editors" / "vscode"
OVERRIDES = {"glob": "14.0.7", "minimatch": "11.0.10", "typedoc": {"minimatch": "10.2.6"}}
EXCEPTED = "node_modules/typedoc"


def _packages() -> dict[str, dict[str, Any]]:
    """Return the lock's package entries, keyed by install path."""
    lock = json.loads((EDITOR / "package-lock.json").read_text(encoding="utf-8"))
    packages: dict[str, dict[str, Any]] = lock["packages"]
    return packages


def _resolve(packages: dict[str, dict[str, Any]], dependent: str, name: str) -> str | None:
    """Return the install path npm resolves ``name`` to from ``dependent``.

    Parameters
    ----------
    packages : dict[str, dict[str, Any]]
        The lock's package entries.
    dependent : str
        The requiring package's install path; ``""`` for the extension itself.
    name : str
        The required package.

    Returns
    -------
    str | None
        The nearest ``node_modules/<name>`` at or above the dependent, or ``None``.
    """
    base = dependent
    while True:
        candidate = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
        if candidate in packages:
            return candidate
        if not base:
            return None
        cut = base.rfind("node_modules/")
        base = base[:cut].rstrip("/") if cut > 0 else ""


def _dependents(packages: dict[str, dict[str, Any]], name: str) -> list[str]:
    """Return every install path whose entry requires ``name``."""
    fields = ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies")
    return sorted(
        path
        for path, entry in packages.items()
        if any(name in entry.get(field, {}) for field in fields)
    )


def test_the_overrides_are_exactly_the_reviewed_three() -> None:
    """Both packages are overridden everywhere, and minimatch is 10.2.6 under typedoc only."""
    package = json.loads((EDITOR / "package.json").read_text(encoding="utf-8"))
    assert package["overrides"] == OVERRIDES
    assert package["devDependencies"]["typedoc"] == "0.28.20"


@pytest.mark.parametrize(("name", "version"), [("minimatch", "11.0.10"), ("glob", "14.0.7")])
def test_every_requirer_resolves_the_patched_release_except_typedoc(
    name: str, version: str
) -> None:
    """Each package that requires the module gets the fix; only typedoc keeps minimatch 10.2.6.

    Parameters
    ----------
    name : str
        The overridden package.
    version : str
        Its first patched release.
    """
    packages = _packages()
    dependents = _dependents(packages, name)
    assert dependents, name
    resolved = {path: _resolve(packages, path, name) for path in dependents}
    excepted = {EXCEPTED} if name == "minimatch" else set()
    for path, node in resolved.items():
        assert node is not None, (path, name)
        expected = "10.2.6" if path in excepted else version
        assert packages[node]["version"] == expected, (path, node)
    nodes = {path for path in packages if path.rsplit("node_modules/", 1)[-1] == name}
    assert nodes == set(resolved.values()), "every installed copy is one a requirer resolves"


def test_the_excepted_path_is_typedoc_0_28_20_which_still_requires_minimatch_10() -> None:
    """The exception is removed once typedoc accepts minimatch 11; this pin makes that visible."""
    packages = _packages()
    typedoc = packages[EXCEPTED]
    assert typedoc["version"] == "0.28.20"
    assert typedoc["dependencies"]["minimatch"].startswith("^10.")
    unpatched = sorted(
        path
        for path, entry in packages.items()
        if path.rsplit("node_modules/", 1)[-1] == "minimatch" and entry["version"] != "11.0.10"
    )
    assert unpatched == [_resolve(packages, EXCEPTED, "minimatch")]


@pytest.mark.parametrize(
    ("dependent", "resolved"),
    [
        ("", "node_modules/a"),
        ("node_modules/b", "node_modules/b/node_modules/a"),
        ("node_modules/@scope/c", "node_modules/a"),
        ("node_modules/b/node_modules/d", "node_modules/b/node_modules/a"),
    ],
)
def test_the_resolver_walks_up_as_npm_does(dependent: str, resolved: str) -> None:
    """The nearest copy wins, a scoped name is one level, and the root falls back to the top.

    Parameters
    ----------
    dependent : str
        The requiring install path.
    resolved : str
        The copy npm loads.
    """
    packages: dict[str, dict[str, Any]] = {
        "node_modules/a": {},
        "node_modules/b/node_modules/a": {},
    }
    assert _resolve(packages, dependent, "a") == resolved
    assert _resolve(packages, dependent, "missing") is None

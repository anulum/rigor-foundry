# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the editor tooling's npm overrides, pinned to their reviewed scope
"""Pin the VS Code extension's npm ``overrides``, so no tool takes an affected copy.

The extension's development tools still declare minimatch 10 and glob 13. ``docs/security.md``
names the advisories that glob 15.0.20 and minimatch 11.0.33 repair, so ``overrides`` installs
these releases or later ones everywhere. The typedoc 0.28.20 command calls minimatch's ``matchOne``, which
minimatch 11 made private (TypeStrong/typedoc#3150), so ``scripts/build-api-docs.mjs`` of the
extension builds the documentation without that command.

These tests read the committed ``package.json`` and ``package-lock.json`` and resolve every
dependency as npm resolves it, by walking up the ``node_modules`` directories.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tools._repository import ROOT

EDITOR = ROOT / "editors" / "vscode"
OVERRIDES = {"glob": "15.0.20", "minimatch": "11.0.33"}
TYPEDOC = "node_modules/typedoc"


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


def test_the_overrides_are_exactly_the_reviewed_two() -> None:
    """Both packages are overridden for every tool, and none has an entry of its own."""
    package = json.loads((EDITOR / "package.json").read_text(encoding="utf-8"))
    assert package["overrides"] == OVERRIDES


@pytest.mark.parametrize(("name", "version"), OVERRIDES.items())
def test_every_requirer_resolves_the_patched_release(name: str, version: str) -> None:
    """Each package that requires the module gets the fix, and no other copy is installed.

    Parameters
    ----------
    name : str
        The overridden package.
    version : str
        The release that the overrides name.
    """
    packages = _packages()
    dependents = _dependents(packages, name)
    assert dependents, name
    resolved = {path: _resolve(packages, path, name) for path in dependents}
    for path, node in resolved.items():
        assert node is not None, (path, name)
        assert packages[node]["version"] == version, (path, node)
    nodes = {path for path in packages if path.rsplit("node_modules/", 1)[-1] == name}
    assert nodes == set(resolved.values()), "every installed copy is one a requirer resolves"


def test_the_documentation_is_built_without_the_typedoc_command() -> None:
    """The command fails with minimatch 11 while typedoc asks for release 10; then this pin ends."""
    package = json.loads((EDITOR / "package.json").read_text(encoding="utf-8"))
    typedoc = _packages()[TYPEDOC]
    assert typedoc["version"] == package["devDependencies"]["typedoc"]
    assert typedoc["dependencies"]["minimatch"].startswith("^10.")
    assert package["scripts"]["docs"] == "node scripts/build-api-docs.mjs"
    assert (EDITOR / "scripts" / "build-api-docs.mjs").is_file()
    assert not [name for name, line in package["scripts"].items() if "typedoc " in line]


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

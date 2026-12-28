# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the development container
"""Hold the development container to the versions that CI uses.

``tools/devcontainer_smoke.sh`` builds on these files in its own workflow; these tests need
no Docker.
"""

from __future__ import annotations

import json
import re

import yaml

from tools._repository import ROOT

_FOLDER = ROOT / ".devcontainer"
_WORKFLOWS = ROOT / ".github" / "workflows"
_IMAGE = re.compile(r"^FROM (?P<image>\S+?):(?P<tag>[^@\s]+)@sha256:[0-9a-f]{64}(?: AS \w+)?$")


def _images() -> dict[str, str]:
    """Return the tag of every image that the container is built from."""
    lines = (_FOLDER / "Dockerfile").read_text(encoding="utf-8").splitlines()
    found = [_IMAGE.match(line) for line in lines if line.startswith("FROM ")]
    return {match["image"]: match["tag"] for match in found if match}


def _pins(key: str) -> set[str]:
    """Return every version that a workflow sets up under ``key``."""
    pattern = re.compile(rf'^\s+{key}: "?(\d+\.\d+\.\d+)"?$', re.MULTILINE)
    texts = [path.read_text(encoding="utf-8") for path in _WORKFLOWS.glob("*.yml")]
    return {version for text in texts for version in pattern.findall(text)}


def test_the_images_are_pinned_and_hold_the_versions_of_the_workflows() -> None:
    """Node is the exact version of the workflows, and Python has their minor version."""
    images = _images()
    assert set(images) == {"node", "mcr.microsoft.com/devcontainers/python"}
    assert {images["node"].partition("-")[0]} == _pins("node-version")
    quality = (_WORKFLOWS / "ci-quality.yml").read_text(encoding="utf-8")
    minor = re.search(r"python-version: (\d+\.\d+)\.", quality)
    assert minor
    assert images["mcr.microsoft.com/devcontainers/python"].split("-")[1] == minor[1]


def test_an_editor_sets_the_container_up_as_the_guide_says() -> None:
    """The environment is outside the checkout, and ``make install`` fills it from the locks."""
    configuration = json.loads((_FOLDER / "devcontainer.json").read_text(encoding="utf-8"))
    assert configuration["build"] == {"dockerfile": "Dockerfile"}
    python = configuration["containerEnv"]["PYTHON"]
    folder = python.removesuffix("/bin/python")
    assert folder.startswith("/home/vscode/")
    assert configuration["postCreateCommand"] == f"python3 -m venv {folder} && make install"
    assert configuration["remoteEnv"]["PATH"] == f"{folder}/bin:${{containerEnv:PATH}}"


def test_the_images_are_refreshed_and_their_languages_are_not() -> None:
    """Dependabot renews the digests; Node and Python change with the workflows."""
    updates = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text("utf-8"))["updates"]
    (update,) = [item for item in updates if item["directory"] == "/.devcontainer"]
    assert update["package-ecosystem"] == "docker"
    rules = {rule["dependency-name"]: set(rule["update-types"]) for rule in update["ignore"]}
    larger = {"version-update:semver-major", "version-update:semver-minor"}
    assert rules == {
        "node": {*larger, "version-update:semver-patch"},
        "devcontainers/python": larger,
    }

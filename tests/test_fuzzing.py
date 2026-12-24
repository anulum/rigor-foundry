# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the fuzz targets' list and of the images they are built in
"""Hold the page, the targets, the image definitions and Dependabot to one another.

The targets themselves run in the workflows ``fuzz.yml`` and ``clusterfuzzlite.yml``.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

import yaml

from tools._repository import ROOT
from tools.check_shell_and_containers import container_definitions

_FROM = re.compile(r"^FROM (?P<image>\S+)(?: AS (?P<stage>\w+))?$", re.MULTILINE)


def test_the_page_names_every_target() -> None:
    """A new target needs its line in the table, and a line needs its target."""
    page = (ROOT / "docs/fuzzing.md").read_text(encoding="utf-8")
    named = re.findall(r"^\| `(fuzz/\w+\.py)` \|", page, re.MULTILINE)
    assert sorted(named) == sorted(
        path.relative_to(ROOT).as_posix() for path in (ROOT / "fuzz").glob("fuzz_*.py")
    )


def test_the_kept_inputs_are_reduced_on_a_schedule_of_their_own() -> None:
    """The mode of a run depends on its schedule, so a changed time must change both."""
    path = ROOT / ".github/workflows/clusterfuzzlite.yml"
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    times = [entry["cron"] for entry in workflow[True]["schedule"]]
    (mode,) = [
        step["with"]["mode"]
        for step in workflow["jobs"]["address"]["steps"]
        if "mode" in step.get("with", {})
    ]
    (reduced,) = re.findall(r"github\.event\.schedule == '([^']+)' && 'prune'", mode)
    assert reduced in times
    assert set(times) - {reduced}


def test_every_image_is_pinned_and_refreshed() -> None:
    """Each definition starts from a digest, and Dependabot looks at its folder."""
    updates = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text("utf-8"))["updates"]
    watched = {item["directory"] for item in updates if item["package-ecosystem"] == "docker"}
    definitions = container_definitions()
    assert {(PurePosixPath("/") / path).parent.as_posix() for path in definitions} == watched
    for path in definitions:
        found = list(_FROM.finditer((ROOT / path).read_text(encoding="utf-8")))
        stages = {match["stage"] for match in found}
        assert found, path
        for match in found:
            assert match["image"] in stages or re.search(
                r":[^@]+@sha256:[0-9a-f]{64}$", match["image"]
            ), (path, match["image"])

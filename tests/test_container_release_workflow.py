# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the container workflow after a release
"""Run the steps that decide whether a release gets an image and the tag ``latest``."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.ci_workflows import read_workflow

_WORKFLOW = ROOT / ".github/workflows/docker.yml"


def _container_step(job: str, name: str) -> dict[str, Any]:
    """Return one named step of the container workflow."""
    steps = read_workflow(_WORKFLOW)["jobs"][job]["steps"]
    (step,) = (step for step in steps if step.get("name") == name)
    return dict(step)


def _run_step(step: dict[str, Any], **variables: str) -> subprocess.CompletedProcess[str]:
    """Run the script of a step as a hosted runner does."""
    return subprocess.run(
        ["/bin/bash", "-e", "-c", step["run"]],
        env={"PATH": os.environ["PATH"], **variables},
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )


def test_a_release_without_an_image_fails_with_a_message() -> None:
    """The first job names exactly those releases for which the publication is skipped."""
    jobs = read_workflow(_WORKFLOW)["jobs"]
    step = _container_step("smoke", "Require a version tag from the owner for a release")
    assert jobs["smoke"]["steps"].index(step) == 1
    event, conditions = jobs["publish"]["if"].split(" && ", 1)
    assert step["if"] == f"${{{{ {event} && !({conditions}) }}}}"
    assert "smoke" in jobs["publish"]["needs"]
    completed = _run_step(
        step,
        GITHUB_ACTOR="somebody",
        GITHUB_REF="refs/tags/v9.9.9",
        GITHUB_REPOSITORY_OWNER="anulum",
    )
    assert completed.returncode == 1
    assert completed.stdout.startswith("::error::No image is published: somebody published ")


@pytest.mark.parametrize(
    ("tag", "releases", "latest"),
    [
        ("v1.1.0", "v1.1.0 true\nv1.0.0 false\n", "true"),
        ("v1.0.1", "v1.0.1 false\nv1.1.0 true\nv1.0.0 false\n", "false"),
        ("v1.10.0", "v1.10.0 true\nv1.9.0 false\n", "true"),
        ("v1.9.1", "v1.9.1 false\nv1.10.0 true\nv1.9.0 false\n", "false"),
        ("v1.1.0", "nightly false\nv2.0.0-rc.1 false\nv1.1.0 true\n", "true"),
        ("v1.1.0", "v1.1.0 false\nv1.0.0 true\n", "true"),
    ],
)
def test_the_tag_latest_stays_with_the_newest_version(
    tmp_path: Path, tag: str, releases: str, latest: str
) -> None:
    """Run the comparison as it is; versions are compared by their numbers.

    Parameters
    ----------
    tmp_path : Path
        Owned folder in place of the runner's.
    tag : str
        The release that has just been published.
    releases : str
        Every published release, and whether GitHub marks it as the latest.
    latest : str
        Whether the image becomes ``latest``.
    """
    (tmp_path / "releases.txt").write_text(releases, encoding="utf-8")
    output = tmp_path / "output"
    completed = _run_step(
        _container_step("publish", "Compare the version with every published release"),
        RUNNER_TEMP=str(tmp_path),
        GITHUB_REF_NAME=tag,
        GITHUB_OUTPUT=str(output),
    )
    assert (completed.returncode, completed.stdout, completed.stderr) == (0, "", "")
    assert output.read_text(encoding="utf-8") == f"latest={latest}\n"


@pytest.mark.parametrize(
    ("releases", "message"),
    [
        (
            "v1.0.1 true\nv1.1.0 false\n",
            "::error::GitHub marks v1.0.1 as the latest release instead of v1.1.0\n"
            "Run: gh release edit v1.1.0 --latest. Then run the failed jobs again.\n",
        ),
        ("v1.1.0 true\n", "::error::v1.0.1 is not among the published releases\n"),
        ("v1.0.10 false\n", "::error::v1.0.1 is not among the published releases\n"),
        ("", "::error::v1.0.1 is not among the published releases\n"),
    ],
)
def test_an_older_release_that_moved_the_mark_back_gets_no_image(
    tmp_path: Path, releases: str, message: str
) -> None:
    """The message names the repair, and a list without the release is no answer.

    Parameters
    ----------
    tmp_path : Path
        Owned folder in place of the runner's.
    releases : str
        The published releases as the step before writes them.
    message : str
        What the run shows.
    """
    (tmp_path / "releases.txt").write_text(releases, encoding="utf-8")
    output = tmp_path / "output"
    completed = _run_step(
        _container_step("publish", "Compare the version with every published release"),
        RUNNER_TEMP=str(tmp_path),
        GITHUB_REF_NAME="v1.0.1",
        GITHUB_OUTPUT=str(output),
    )
    assert (completed.returncode, completed.stdout) == (1, message)
    assert not output.exists()


def test_the_tags_of_the_image_wait_for_the_comparison() -> None:
    """The comparison reads every published release and alone decides about ``latest``."""
    steps = read_workflow(_WORKFLOW)["jobs"]["publish"]["steps"]
    names = [step.get("name", step.get("id")) for step in steps]
    read = names.index("Read the published releases")
    assert names[read + 1] == "Compare the version with every published release"
    assert steps[read + 1]["id"] == "newest"
    assert steps[read]["run"] == (
        'gh release list --repo "$GITHUB_REPOSITORY" --limit 1000 '
        "--exclude-drafts --exclude-pre-releases --json isLatest,tagName "
        '--jq \'.[] | "\\(.tagName) \\(.isLatest)"\' > "$RUNNER_TEMP/releases.txt"'
    )
    assert read + 1 < names.index("meta") < names.index("build")
    flavor = steps[names.index("meta")]["with"]["flavor"]
    assert flavor == "latest=${{ steps.newest.outputs.latest }}"


def test_an_image_needs_the_provenance_that_the_packages_need() -> None:
    """The container and PyPI ask GitHub for the same signer, commit, tag and runner."""
    steps = read_workflow(_WORKFLOW)["jobs"]["publish"]["steps"]
    step = _container_step("publish", "Require the provenance of the release")
    build = next(item for item in steps if item.get("id") == "build")
    assert steps.index(step) < steps.index(build)
    packages = read_workflow(ROOT / ".github/workflows/publish.yml")["jobs"]["pypi"]["steps"]
    (other,) = (item["run"] for item in packages if "gh attestation verify" in item.get("run", ""))

    def flags(script: str) -> list[str]:
        """Return the options of the verification, with one name for the tag."""
        command = script.replace("\\\n", " ").partition("gh attestation verify ")[2]
        return command.replace("$RELEASE_TAG", "$GITHUB_REF_NAME").splitlines()[0].split()

    ours, theirs = flags(step["run"]), flags(other)
    assert ours[0] == '"$RUNNER_TEMP/release/SHA256SUMS"'
    assert ours[ours.index("--signer-workflow") :] == theirs[theirs.index("--signer-workflow") :]
    signer = read_workflow(ROOT / ".github/workflows/build-release.yml")["jobs"]["sign"]
    (subject,) = (item for item in signer["steps"] if item.get("id") == "provenance")
    assert subject["with"]["subject-path"] == "release-files/*"


def test_an_image_has_no_tag_before_its_signature() -> None:
    """The build pushes a digest alone, and the last step of the signing job names it."""
    jobs = read_workflow(_WORKFLOW)["jobs"]
    (build,) = (step for step in jobs["publish"]["steps"] if step.get("id") == "build")
    assert not {"tags", "push", "load"} & build["with"].keys()
    assert "push-by-digest=true" in build["with"]["outputs"].split(",")
    assert jobs["publish"]["outputs"]["tags"] == "${{ steps.meta.outputs.tags }}"
    names = [step.get("name") for step in jobs["sign"]["steps"]]
    assert names[-2:] == ["Sign the image", "Give the signed image its tags"]


@pytest.mark.parametrize(
    ("name", "job"),
    [
        ("Give the signed image its tags", "sign"),
        ("Require that every tag names the signed image", "verify"),
    ],
)
def test_the_throwaway_image_proves_the_commands_for_the_tags(name: str, job: str) -> None:
    """Every push runs the same script against two registries of its own."""
    tried, published = _container_step("referrers", name), _container_step(job, name)
    assert tried["run"] == published["run"]
    assert published["env"] == {"TAGS": "${{ needs.publish.outputs.tags }}"}
    assert len(tried["env"]["TAGS"].splitlines()) == 2

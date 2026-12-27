# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Protected package publication workflow contracts
"""Verify the public PyPI publication workflow's protected entry points."""

from __future__ import annotations

import os
import shlex
import subprocess

from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.ci_release_workflows import BUILD_RELEASE_WORKFLOW, RELEASE_WORKFLOW
from tools.ci_workflows import read_workflow

PUBLISH_WORKFLOW = ROOT / ".github" / "workflows" / "publish.yml"
RELEASE_TAG_EXPRESSION = "${{ github.event.release.tag_name || inputs.release_tag }}"
QUALIFIED_TAG_EXPRESSION = f"refs/tags/{RELEASE_TAG_EXPRESSION}"


def _workflow_text() -> str:
    """Return the tracked publication workflow."""
    return PUBLISH_WORKFLOW.read_text(encoding="utf-8")


def test_publish_workflow_has_owner_confirmed_manual_recovery() -> None:
    """Recovery runs only from a release ref or the protected default branch."""
    workflow = _workflow_text()

    assert "workflow_dispatch:\n    inputs:\n      release_tag:" in workflow
    assert "confirm_public_pypi:" in workflow
    assert "github.actor == github.repository_owner" in workflow
    assert "github.event.repository.private == false" in workflow
    assert "github.event.action == 'published'" in workflow
    assert "github.ref_type == 'tag'" in workflow
    assert "github.ref_name == inputs.release_tag" in workflow
    assert "github.ref_type == 'branch'" in workflow
    assert "github.ref_name == github.event.repository.default_branch" in workflow
    assert "inputs.confirm_public_pypi == 'publish'" in workflow
    assert "github.event.release.author.login" not in workflow
    assert workflow.count(RELEASE_TAG_EXPRESSION) == 7


def test_a_refused_publication_fails_with_a_message() -> None:
    """As a condition of the job the same words would skip the whole run without one."""
    rebuild = read_workflow(PUBLISH_WORKFLOW)["jobs"]["rebuild"]
    assert "if" not in rebuild
    step = rebuild["steps"][1]
    assert " ".join(step["if"].split()) == (
        "${{ !(github.actor == github.repository_owner && "
        "github.event.repository.private == false && "
        "( (github.event_name == 'release' && github.event.action == 'published') || "
        "(github.event_name == 'workflow_dispatch' && inputs.confirm_public_pypi == 'publish' && "
        "( (github.ref_type == 'tag' && github.ref_name == inputs.release_tag) || "
        "(github.ref_type == 'branch' && "
        "github.ref_name == github.event.repository.default_branch) )) )) }}"
    )
    completed = subprocess.run(
        ["/bin/bash", "-e", "-c", step["run"]],
        env={
            "PATH": os.environ["PATH"],
            "GITHUB_ACTOR": "somebody",
            "GITHUB_REF": "refs/tags/v9.9.9",
            "GITHUB_REPOSITORY_OWNER": "anulum",
        },
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 1
    assert completed.stdout.startswith(
        "::error::Nothing is published to PyPI: somebody started this run at refs/tags/v9.9.9\n"
    )


def test_publish_workflow_requires_a_published_release_and_oidc() -> None:
    """Both event and recovery paths bind a published tag before OIDC upload."""
    workflow = _workflow_text()

    assert "name: Validate published release" in workflow
    assert "GH_TOKEN: ${{ github.token }}" in workflow
    assert 'gh release view "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY"' in workflow
    assert "--json isDraft,publishedAt,tagName" in workflow
    assert "select(.isDraft == false and .publishedAt != null)" in workflow
    assert 'test "$published_tag" = "$RELEASE_TAG"' in workflow
    assert "name: pypi" in workflow
    assert workflow.count(f"          ref: {QUALIFIED_TAG_EXPRESSION}") == 2
    assert f"          ref: {RELEASE_TAG_EXPRESSION}" not in workflow
    assert workflow.count("          persist-credentials: false") == 2
    assert "uses: ./.github/actions/pypi-publish" in workflow
    publisher = (ROOT / ".github/actions/pypi-publish/action.yml").read_text(encoding="utf-8")
    assert (
        "docker://ghcr.io/pypa/gh-action-pypi-publish@sha256:"
        "a20ee5e9a490ada64fce0c9176418a4fd5afad3b80e70fb4745803c1309dcdfc" in publisher
    )
    assert "password:" not in workflow


def test_the_job_with_the_publishing_identity_builds_nothing() -> None:
    """Rebuild in a job that can write nothing; publish in one that runs no build tool."""
    workflow = read_workflow(PUBLISH_WORKFLOW)
    assert workflow["permissions"] == {"contents": "read"}
    rebuild, publish = workflow["jobs"]["rebuild"], workflow["jobs"]["pypi"]
    assert list(workflow["jobs"]) == ["rebuild", "pypi"]
    assert "permissions" not in rebuild
    assert publish["needs"] == "rebuild"
    assert "if" not in publish
    assert publish["permissions"] == {"contents": "read", "id-token": "write"}
    assert publish["environment"]["name"] == "pypi"
    used = [step["uses"].split("@")[0] for step in publish["steps"] if "uses" in step]
    assert used == [
        "step-security/harden-runner",
        "actions/checkout",
        "./.github/actions/pypi-publish",
    ]
    text = _workflow_text()
    for signer in ("actions/attest", "gh-action-sigstore-python", "gh release upload"):
        assert signer not in text


def test_the_rebuilt_files_equal_the_release_before_anything_is_published() -> None:
    """Compare both exact released distributions with an independent build."""
    workflow = _workflow_text()
    build_step = workflow.index("name: Build and validate distributions")
    verify_step = workflow.index("name: Verify distributions match release assets")
    publish_job = workflow.index("\n  pypi:\n")

    assert build_step < verify_step < publish_job
    guard = workflow[verify_step:publish_job]
    assert f"RELEASE_TAG: {RELEASE_TAG_EXPRESSION}" in guard
    assert "set -euo pipefail" in guard
    assert 'python -m tools.compare_release_assets --repository "$GITHUB_REPOSITORY"' in guard
    assert '--tag "$RELEASE_TAG" dist/*.whl dist/*.tar.gz' in guard
    assert "cache" not in workflow


def test_only_files_with_the_provenance_of_this_release_are_published() -> None:
    """The provenance binds the signing workflow, the commit, the tag and a hosted runner."""
    steps = read_workflow(PUBLISH_WORKFLOW)["jobs"]["pypi"]["steps"]
    assert "gh release download" in steps[2]["run"]
    assert steps[3] == read_workflow(ROOT / RELEASE_WORKFLOW)["jobs"]["release"]["steps"][3]
    step = steps[4]
    script = step["run"].replace("\\\n", " ")
    assert step["env"]["RELEASE_TAG"] == RELEASE_TAG_EXPRESSION
    assert script.startswith("set -euo pipefail\n")
    verify = next(line for line in script.split("\n") if "gh attestation verify" in line)
    assert shlex.split(verify) == [
        "gh",
        "attestation",
        "verify",
        "$file",
        "--repo",
        "$GITHUB_REPOSITORY",
        "--bundle",
        "release-files/rigor-foundry-$RELEASE_TAG-provenance.sigstore.json",
        "--signer-workflow",
        f"$GITHUB_REPOSITORY/{BUILD_RELEASE_WORKFLOW}",
        "--signer-digest",
        "$commit",
        "--source-digest",
        "$commit",
        "--source-ref",
        "refs/tags/$RELEASE_TAG",
        "--deny-self-hosted-runners",
    ]
    before, after = script.split(verify)
    assert 'commit="$(git rev-parse HEAD)"\n' in before
    assert "for file in release-files/*.whl release-files/*.tar.gz; do\n" in before
    assert after.split("\n")[1:-1] == [
        '  mv -- "$file" dist/',
        "done",
        'test "$(find dist -maxdepth 1 -type f | wc -l)" -eq 2',
    ]

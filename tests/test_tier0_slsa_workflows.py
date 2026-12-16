# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 SLSA Build L3 signer workflows over real committed repositories
"""Find SLSA Build L3 signer workflows in real committed repositories.

The cases are ported from the test suite of the ecosystem's reviewed Tier 0 v2
checker: the reusable build-and-attest pattern, called locally or at a commit id,
the SLSA generator, and every non-L3 variant they must refuse. Each repository is
committed with Git, and a reusable workflow pinned to a commit is read at that
commit. The file stays AGPL-3.0-or-later with the rules it tests.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from tier0_release_support import (
    SHA_ATTEST,
    SHA_CHECKOUT,
    SHA_GENERATOR,
    SHA_REUSABLE,
    VALID_CALLER_WF,
    VALID_GENERATOR_WF,
    VALID_MULTIJOB_REUSABLE_WF,
    VALID_REUSABLE_WF,
    committed_repository,
    release_view,
)

from rigor_foundry.tier0_slsa_workflows import matching_l3_signer_workflows

RELEASE = ".github/workflows/release.yml"
REUSABLE = ".github/workflows/reusable-build.yml"
LOCAL_CALLER = VALID_CALLER_WF.replace(
    f"anulum/demo/.github/workflows/reusable-build.yml@{SHA_REUSABLE}",
    "./.github/workflows/build-release.yml",
)
REUSABLE_MATCH = [("reusable", "anulum/demo/.github/workflows/reusable-build.yml")]
GENERATOR_MATCH = [
    (
        "generator",
        "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml",
    )
]


def _matches(root: Path, files: dict[str, str]) -> list[tuple[str, str]]:
    """Return the signer workflows of a repository committed with ``files``."""
    return matching_l3_signer_workflows(release_view(root, files))


def test_the_reusable_pattern_matches_single_and_multi_job_workflows(tmp_path: Path) -> None:
    """Ported: a caller at a commit id of the repository's own build-and-attest workflow matches."""
    single = {RELEASE: VALID_CALLER_WF, REUSABLE: VALID_REUSABLE_WF}
    assert _matches(tmp_path / "demo", single) == REUSABLE_MATCH
    multi = {RELEASE: VALID_CALLER_WF, REUSABLE: VALID_MULTIJOB_REUSABLE_WF}
    assert _matches(tmp_path / "multi" / "demo", multi) == REUSABLE_MATCH


def test_the_generator_pattern_needs_a_full_commit_id(tmp_path: Path) -> None:
    """Ported: the SLSA generator at a commit id matches; at a tag it does not."""
    assert _matches(tmp_path / "demo", {RELEASE: VALID_GENERATOR_WF}) == GENERATOR_MATCH
    tagged = VALID_GENERATOR_WF.replace(f"@{SHA_GENERATOR}", "@v2.1.0")
    assert _matches(tmp_path / "tag" / "demo", {RELEASE: tagged}) == []


@pytest.mark.parametrize(
    "permissions",
    [
        "{id-token: write}",
        "{id-token: write, contents: write}",
        "{id-token: write, contents: read, packages: write}",
        "{id-token: write, contents: read, actions: write}",
        "{id-token: write, contents: read, attestations: admin}",
        "read-all",
    ],
)
def test_the_generator_call_holds_only_its_scopes(tmp_path: Path, permissions: str) -> None:
    """A generator call without ``id-token: write`` and ``contents: read``, or with more, does not match."""
    workflow = VALID_GENERATOR_WF.replace(
        "    permissions:\n      id-token: write\n      contents: read\n      actions: read\n",
        f"    permissions: {permissions}\n",
    )
    assert _matches(tmp_path / "demo", {RELEASE: workflow}) == []


def test_a_generator_call_may_read_or_write_attestations(tmp_path: Path) -> None:
    """``attestations`` may be write, read or none beside the two required scopes."""
    workflow = VALID_GENERATOR_WF.replace("      actions: read\n", "      attestations: write\n")
    assert _matches(tmp_path / "demo", {RELEASE: workflow}) == GENERATOR_MATCH


@pytest.mark.parametrize(
    ("caller", "reusable"),
    [
        (
            f"""name: Release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      attestations: write
      contents: read
    steps:
      - uses: actions/checkout@{SHA_CHECKOUT}
      - run: python -m build
      - uses: actions/attest-build-provenance@{SHA_ATTEST}
        with:
          subject-path: "dist/*"
""",
            VALID_REUSABLE_WF,
        ),
        (
            VALID_CALLER_WF.replace(
                f"anulum/demo/.github/workflows/reusable-build.yml@{SHA_REUSABLE}",
                "./.github/actions/reusable-build.yml",
            ),
            VALID_REUSABLE_WF,
        ),
        (VALID_CALLER_WF.replace(f"@{SHA_REUSABLE}", "@v1.0.0"), VALID_REUSABLE_WF),
        (VALID_CALLER_WF.replace(f"@{SHA_REUSABLE}", "@main"), VALID_REUSABLE_WF),
        (VALID_CALLER_WF.replace("anulum/demo/", "anulum/other-repo/"), VALID_REUSABLE_WF),
        (VALID_CALLER_WF.replace("anulum/demo/", "someone-else/demo/"), VALID_REUSABLE_WF),
        (VALID_CALLER_WF, VALID_REUSABLE_WF.replace(f"@{SHA_ATTEST}", "@v4.2.2")),
        (VALID_CALLER_WF, VALID_REUSABLE_WF.replace(f"@{SHA_CHECKOUT}", "@v4")),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace(
                "      contents: read\n    steps:", "      contents: write\n    steps:"
            ),
        ),
        (VALID_CALLER_WF, VALID_REUSABLE_WF.replace("      attestations: write\n", "")),
        (VALID_CALLER_WF, VALID_REUSABLE_WF.replace("      id-token: write\n", "")),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace("      contents: read\n    steps:", "    steps:"),
        ),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace(
                "    permissions:\n      id-token: write\n      attestations: write\n      contents: read\n",
                "",
            ),
        ),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace(
                "    permissions:\n      id-token: write\n      attestations: write\n      contents: read\n",
                "    permissions: *p\n",
            ),
        ),
        (
            VALID_CALLER_WF.replace("permissions:\n  contents: read", "permissions: write-all"),
            VALID_REUSABLE_WF,
        ),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace(
                "permissions:\n  contents: read",
                "permissions:\n  contents: read\n  attestations: write",
            ),
        ),
        (VALID_CALLER_WF, VALID_REUSABLE_WF.replace("workflow_call:", "push:")),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace("python -m build --no-isolation", "echo not-a-build"),
        ),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace('        with:\n          subject-path: "dist/*"\n', ""),
        ),
        (
            VALID_CALLER_WF.replace('on:\n  push:\n    tags: ["v*"]', "on:\n  workflow_call:"),
            VALID_REUSABLE_WF,
        ),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace(
                "  build-and-attest:\n",
                "  lint:\n    permissions: write-all\n  build-and-attest:\n",
            ),
        ),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace(
                "      - uses: actions/checkout",
                "      - uses: docker://alpine:3\n      - uses: actions/checkout",
            ),
        ),
        (
            VALID_CALLER_WF.replace(
                "    uses: anulum", "    uses: lint/check@main\n  other:\n    uses: anulum"
            ),
            VALID_REUSABLE_WF,
        ),
        (
            VALID_CALLER_WF,
            VALID_REUSABLE_WF.replace(
                "jobs:\n",
                "jobs:\n  shared:\n    uses: other/tools/.github/workflows/lint.yml@main\n",
                1,
            ),
        ),
    ],
    ids=[
        "inline-attestation-is-not-l3",
        "caller-local-path-outside-workflows",
        "caller-tag-pinned",
        "caller-branch-pinned",
        "caller-other-repository",
        "caller-foreign-owner",
        "attest-tag-pinned",
        "checkout-tag-pinned",
        "job-contents-write",
        "job-without-attestations-write",
        "job-without-id-token-write",
        "job-without-contents-read",
        "job-without-permissions",
        "job-permissions-alias",
        "caller-write-all",
        "reusable-top-level-write",
        "reusable-without-workflow-call",
        "reusable-without-build",
        "attestation-without-subject",
        "caller-only-workflow-call",
        "reusable-other-job-writes",
        "reusable-unpinned-docker-step",
        "caller-job-calls-another-workflow",
        "reusable-calls-unpinned-workflow",
    ],
)
def test_non_l3_patterns_do_not_match(tmp_path: Path, caller: str, reusable: str) -> None:
    """Ported and extended: every non-L3 variant of the caller or the reusable workflow is refused."""
    assert _matches(tmp_path / "demo", {RELEASE: caller, REUSABLE: reusable}) == []


def test_a_docker_step_pinned_by_digest_is_admitted(tmp_path: Path) -> None:
    """A ``docker://`` step pinned to an image digest counts as pinned."""
    pinned = VALID_REUSABLE_WF.replace(
        "      - uses: actions/checkout",
        f"      - uses: docker://alpine@sha256:{'a' * 64}\n      - uses: actions/checkout",
    )
    assert (
        _matches(tmp_path / "demo", {RELEASE: VALID_CALLER_WF, REUSABLE: pinned}) == REUSABLE_MATCH
    )


def test_a_local_reusable_workflow_matches_and_its_variants_are_refused(tmp_path: Path) -> None:
    """Ported: ``./.github/workflows/<file>`` calls of the repository's own workflow."""
    ok = {RELEASE: LOCAL_CALLER, ".github/workflows/build-release.yml": VALID_REUSABLE_WF}
    assert _matches(tmp_path / "ok" / "demo", ok) == [
        ("reusable", "anulum/demo/.github/workflows/build-release.yml")
    ]
    refused = [
        {
            RELEASE: LOCAL_CALLER.replace("build-release.yml", "ci.yml"),
            ".github/workflows/ci.yml": VALID_REUSABLE_WF.replace("workflow_call:", "push:"),
        },
        {RELEASE: LOCAL_CALLER.replace("build-release.yml", "missing.yml")},
        {
            RELEASE: LOCAL_CALLER.replace("      attestations: write\n", ""),
            ".github/workflows/build-release.yml": VALID_REUSABLE_WF,
        },
        {
            RELEASE: LOCAL_CALLER.replace("      contents: read\n", "      contents: write\n"),
            ".github/workflows/build-release.yml": VALID_REUSABLE_WF,
        },
        {
            RELEASE: VALID_CALLER_WF.replace(
                f"anulum/demo/.github/workflows/reusable-build.yml@{SHA_REUSABLE}",
                "anulum/demo/.github/workflows/build-release.yml@main",
            ),
            ".github/workflows/build-release.yml": VALID_REUSABLE_WF,
        },
    ]
    for index, files in enumerate(refused):
        assert _matches(tmp_path / f"refused-{index}" / "demo", files) == [], index


ATTEST_V4 = "1e69f48acb82d1966a394da916b4c1698aa569d6"
CORE_PUBLISH = """name: publish
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  build-release:
    uses: ./.github/workflows/build-release.yml
    permissions:
      actions: read
      artifact-metadata: write
      attestations: write
      contents: read
      id-token: write
"""
CORE_BUILD_RELEASE = f"""name: build-release
on:
  workflow_call:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@{SHA_CHECKOUT}
      - run: python tools/build_release_payload.py --out release-artifact
  attest:
    needs: [build]
    runs-on: ubuntu-latest
    permissions:
      actions: read
      artifact-metadata: write
      attestations: write
      contents: read
      id-token: write
    steps:
      - uses: actions/attest@{ATTEST_V4}
        with:
          subject-checksums: release-artifact/SHA256SUMS
"""


def test_the_five_scope_attestation_job_and_generic_attest_action_match(tmp_path: Path) -> None:
    """Ported: optional scopes and ``actions/attest`` without a custom predicate; the slug is lower case."""
    files = {
        ".github/workflows/publish.yml": CORE_PUBLISH,
        ".github/workflows/build-release.yml": CORE_BUILD_RELEASE,
    }
    assert _matches(tmp_path / "SYNAPSE-CHANNEL", files) == [
        ("reusable", "anulum/synapse-channel/.github/workflows/build-release.yml")
    ]


@pytest.mark.parametrize(
    ("publish", "build_release"),
    [
        (
            CORE_PUBLISH,
            CORE_BUILD_RELEASE + "          predicate-type: https://spdx.dev/Document\n",
        ),
        (CORE_PUBLISH, CORE_BUILD_RELEASE + "          predicate-path: sbom.json\n"),
        (CORE_PUBLISH, CORE_BUILD_RELEASE + "          predicate: '{}'\n"),
        (CORE_PUBLISH, CORE_BUILD_RELEASE.replace(f"@{ATTEST_V4}", "@v4.2.2")),
        (CORE_PUBLISH.replace("actions: read", "actions: write"), CORE_BUILD_RELEASE),
        (CORE_PUBLISH + "      packages: write\n", CORE_BUILD_RELEASE),
    ],
    ids=[
        "predicate-type",
        "predicate-path",
        "predicate",
        "attest-tag-pinned",
        "actions-write",
        "packages-write",
    ],
)
def test_custom_predicates_tags_and_extra_scopes_are_refused(
    tmp_path: Path, publish: str, build_release: str
) -> None:
    """Ported: a custom-predicate attestation, a tag pin or an extra write scope does not match."""
    files = {
        ".github/workflows/publish.yml": publish,
        ".github/workflows/build-release.yml": build_release,
    }
    assert _matches(tmp_path / "SYNAPSE-CHANNEL", files) == []


def test_a_reusable_workflow_is_read_at_its_pinned_commit(tmp_path: Path) -> None:
    """Ported: the workflow at the pinned commit decides, not the one at the audited revision."""
    root = tmp_path / "demo"
    repository = committed_repository(
        root, {REUSABLE: VALID_REUSABLE_WF.replace(f"@{SHA_ATTEST}", "@v4.2.2")}
    )
    broken = repository.git_command("rev-parse", "HEAD").stdout.strip()
    repository.write_text(REUSABLE, VALID_REUSABLE_WF)
    repository.write_text(RELEASE, VALID_CALLER_WF.replace(SHA_REUSABLE, broken))
    fixed = repository.commit("fix the reusable workflow at the head only")
    assert matching_l3_signer_workflows(release_view(root)) == []
    repository.write_text(RELEASE, VALID_CALLER_WF.replace(SHA_REUSABLE, fixed))
    repository.commit("pin the fixed commit")
    assert matching_l3_signer_workflows(release_view(root)) == REUSABLE_MATCH
    repository.write_text(
        RELEASE,
        VALID_CALLER_WF.replace(SHA_REUSABLE, broken).replace("reusable-build.yml", "gone.yml"),
    )
    repository.commit("pin a commit without that workflow")
    assert matching_l3_signer_workflows(release_view(root)) == []


def test_a_repository_without_a_name_has_no_own_workflow(tmp_path: Path) -> None:
    """A tree read without a name cannot own a reusable workflow, local or pinned."""
    root = tmp_path / "demo"
    committed_repository(
        root,
        {
            RELEASE: VALID_CALLER_WF,
            REUSABLE: VALID_REUSABLE_WF,
            ".github/workflows/local.yml": LOCAL_CALLER,
            ".github/workflows/build-release.yml": VALID_REUSABLE_WF,
        },
    )
    assert matching_l3_signer_workflows(release_view(root, name="")) == []


def test_workflows_from_action_documents_are_normalised(tmp_path: Path) -> None:
    """Action-only repositories yield documents that are read under ``.github/workflows/``."""
    files = {".github/actions/release/action.yml": VALID_GENERATOR_WF}
    assert _matches(tmp_path / "demo", files) == GENERATOR_MATCH
    assert _matches(tmp_path / "none" / "demo", {"README.md": "# x\n"}) == []

# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 SLSA Build L3 signer workflows over real committed repositories
"""Find SLSA Build L3 signer workflows in real committed repositories.

Most cases are ported from the test suite of the ecosystem's reviewed profile
checker: the reusable build-and-attest pattern, called locally or at a commit id,
the SLSA generator, and the variants they must refuse. The conditions on a local
build workflow are tested in ``test_same_repository_signer.py``. The file stays
AGPL-3.0-or-later with the rules it tests.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from release_workflow_support import BUILD_RELEASE, changed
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
    git_runner,
)

from rigor_foundry.tier0_repository import RepoKind, read_committed_tree
from rigor_foundry.tier0_slsa_workflows import (
    Release,
    matching_l3_signer_workflows,
    newest_release,
)

RELEASE = ".github/workflows/release.yml"
REUSABLE = ".github/workflows/reusable-build.yml"
LOCAL_CALLER = VALID_CALLER_WF.replace(
    f"anulum/demo/.github/workflows/reusable-build.yml@{SHA_REUSABLE}",
    "./.github/workflows/build-release.yml",
)
BY_COMMIT = [("by-commit", "anulum/demo/.github/workflows/reusable-build.yml")]
LOCAL = [("same-repository", "anulum/demo/.github/workflows/build-release.yml")]
GENERATOR_MATCH = [
    (
        "generator",
        "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml",
    )
]


def _signers(root: Path, name: str | None = None) -> list[tuple[str, str]]:
    """Return the signer workflows at the head of a repository, by default named as its folder."""
    named = root.name if name is None else name
    tree = read_committed_tree(git_runner(), named, root, RepoKind.FLAGSHIP)
    return matching_l3_signer_workflows(tree, "v1.0.0")


def _matches(root: Path, files: dict[str, str]) -> list[tuple[str, str]]:
    """Return the signer workflows of a repository committed with ``files``."""
    committed_repository(root, files)
    return _signers(root)


def _called(root: Path, caller: str, reusable: str) -> list[tuple[str, str]]:
    """Return the signer workflows of a caller that names the commit of the called file."""
    repository = committed_repository(root, {REUSABLE: reusable})
    first = repository.git_command("rev-parse", "HEAD").stdout.strip()
    repository.write_text(RELEASE, caller.replace(SHA_REUSABLE, first))
    repository.commit("call it")
    return _signers(root)


def test_a_call_at_a_commit_needs_a_review(tmp_path: Path) -> None:
    """Whether such a workflow builds what it signs is not read from its commands."""
    assert _called(tmp_path / "demo", VALID_CALLER_WF, VALID_REUSABLE_WF) == BY_COMMIT
    multi = _called(tmp_path / "multi" / "demo", VALID_CALLER_WF, VALID_MULTIJOB_REUSABLE_WF)
    assert multi == BY_COMMIT
    unbuilt = VALID_REUSABLE_WF.replace("python -m build --no-isolation", "echo not-a-build")
    assert _called(tmp_path / "unbuilt" / "demo", VALID_CALLER_WF, unbuilt) == BY_COMMIT
    other_case = VALID_CALLER_WF.replace("anulum/demo/", "Anulum/DEMO/")
    assert _called(tmp_path / "case" / "demo", other_case, VALID_REUSABLE_WF) == [
        ("by-commit", "Anulum/DEMO/.github/workflows/reusable-build.yml")
    ]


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


@pytest.mark.parametrize("permissions", ["write-all", "{contents: read, packages: write}"])
def test_a_workflow_that_may_write_calls_no_generator(tmp_path: Path, permissions: str) -> None:
    """Write scopes of the whole workflow count, although the calling job names its own."""
    workflow = VALID_GENERATOR_WF.replace(
        "permissions:\n  contents: read\n", f"permissions: {permissions}\n", 1
    )
    assert workflow != VALID_GENERATOR_WF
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
            VALID_REUSABLE_WF.replace('        with:\n          subject-path: "dist/*"\n', ""),
        ),
        (
            VALID_CALLER_WF.replace('on:\n  push:\n    tags: ["v*"]', "on:\n  workflow_call:"),
            VALID_REUSABLE_WF,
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
        "attestation-without-subject",
        "caller-only-workflow-call",
        "reusable-unpinned-docker-step",
        "caller-job-calls-another-workflow",
        "reusable-calls-unpinned-workflow",
    ],
)
def test_non_l3_patterns_do_not_match(tmp_path: Path, caller: str, reusable: str) -> None:
    """Ported and extended: every non-L3 variant of the caller or the reusable workflow is refused."""
    assert _called(tmp_path / "demo", caller, reusable) == []


def test_a_docker_step_pinned_by_digest_is_admitted(tmp_path: Path) -> None:
    """A ``docker://`` step pinned to an image digest counts as pinned."""
    pinned = VALID_REUSABLE_WF.replace(
        "      - uses: actions/checkout",
        f"      - uses: docker://alpine@sha256:{'a' * 64}\n      - uses: actions/checkout",
    )
    assert _called(tmp_path / "demo", VALID_CALLER_WF, pinned) == BY_COMMIT


def test_a_local_reusable_workflow_matches_and_its_variants_are_refused(tmp_path: Path) -> None:
    """Ported: ``./.github/workflows/<file>`` calls of the repository's own workflow."""
    ok = {RELEASE: LOCAL_CALLER, ".github/workflows/build-release.yml": BUILD_RELEASE}
    assert _matches(tmp_path / "ok" / "demo", ok) == LOCAL
    refused = [
        {
            RELEASE: LOCAL_CALLER,
            ".github/workflows/build-release.yml": changed(("needs: build", "needs: sign")),
        },
        {RELEASE: LOCAL_CALLER, ".github/workflows/build-release.yml": VALID_REUSABLE_WF},
        {
            RELEASE: LOCAL_CALLER.replace("build-release.yml", "ci.yml"),
            ".github/workflows/ci.yml": BUILD_RELEASE.replace("workflow_call:", "push:"),
        },
        {RELEASE: LOCAL_CALLER.replace("build-release.yml", "missing.yml")},
        {
            RELEASE: LOCAL_CALLER.replace("      attestations: write\n", ""),
            ".github/workflows/build-release.yml": BUILD_RELEASE,
        },
        {
            RELEASE: LOCAL_CALLER.replace("      contents: read\n", "      contents: write\n"),
            ".github/workflows/build-release.yml": BUILD_RELEASE,
        },
        {
            RELEASE: VALID_CALLER_WF.replace(
                f"anulum/demo/.github/workflows/reusable-build.yml@{SHA_REUSABLE}",
                "anulum/demo/.github/workflows/build-release.yml@main",
            ),
            ".github/workflows/build-release.yml": BUILD_RELEASE,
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
        ("same-repository", "anulum/synapse-channel/.github/workflows/build-release.yml")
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


def test_a_called_commit_decides_not_the_audited_one(tmp_path: Path) -> None:
    """The workflow is read at the commit that the call names, and only there."""
    root = tmp_path / "demo"
    repository = committed_repository(
        root, {REUSABLE: VALID_REUSABLE_WF.replace(f"@{SHA_ATTEST}", "@v4.2.2")}
    )
    broken = repository.git_command("rev-parse", "HEAD").stdout.strip()
    repository.write_text(REUSABLE, VALID_REUSABLE_WF)
    repository.write_text(RELEASE, VALID_CALLER_WF.replace(SHA_REUSABLE, broken))
    fixed = repository.commit("fix the reusable workflow at the head only")
    assert _signers(root) == []
    repository.write_text(RELEASE, VALID_CALLER_WF.replace(SHA_REUSABLE, fixed))
    repository.commit("pin the fixed commit")
    assert _signers(root) == BY_COMMIT
    repository.write_text(
        RELEASE,
        VALID_CALLER_WF.replace(SHA_REUSABLE, broken).replace("reusable-build.yml", "gone.yml"),
    )
    repository.commit("pin a commit without that workflow")
    assert _signers(root) == []
    repository.write_text(RELEASE, VALID_CALLER_WF)
    repository.commit("pin a commit that the repository does not hold")
    assert _signers(root) == []


def test_a_repository_without_a_name_has_no_own_workflow(tmp_path: Path) -> None:
    """A tree read without a name cannot own a workflow, but can call the generator."""
    root = tmp_path / "demo"
    committed_repository(
        root,
        {
            ".github/workflows/publish.yml": CORE_PUBLISH,
            ".github/workflows/build-release.yml": BUILD_RELEASE,
        },
    )
    assert _signers(root) == LOCAL
    assert _signers(root, "") == []


def test_only_files_that_github_reads_as_workflows_count(tmp_path: Path) -> None:
    """An action, a folder below the workflows and another ending start nothing."""
    for index, path in enumerate(
        (
            ".github/actions/release/action.yml",
            ".github/workflows/old/release.yml",
            ".github/workflows/release.yml.txt",
            "docs/.github/workflows/release.yml",
        )
    ):
        assert _matches(tmp_path / str(index) / "demo", {path: VALID_GENERATOR_WF}) == []
    named = {".github/workflows/release.yaml": VALID_GENERATOR_WF}
    assert _matches(tmp_path / "named" / "demo", named) == GENERATOR_MATCH


def _newest(root: Path) -> Release | None:
    """Return the newest release of a repository at its head."""
    return newest_release(read_committed_tree(git_runner(), "demo", root, RepoKind.FLAGSHIP))


def test_the_newest_release_has_the_highest_version_in_the_history(tmp_path: Path) -> None:
    """Names are compared as versions; other tags and other histories do not count."""
    root = tmp_path / "demo"
    repository = committed_repository(root, {"a": "1"})
    assert _newest(root) is None
    first = repository.git_command("rev-parse", "HEAD").stdout.strip()
    repository.git_command("tag", "v1.9.0")
    repository.git_command("tag", "-a", "-m", "release", "v1.10.0")
    repository.git_command("tag", "vendored")
    assert _newest(root) == Release("v1.10.0", first)
    repository.write_text("a", "2")
    second = repository.commit("later")
    assert _newest(root) == Release("v1.10.0", first)
    repository.git_command("tag", "-a", "-m", "release", "v1.11.0rc1")
    assert _newest(root) == Release("v1.11.0rc1", second)
    repository.git_command("tag", "v3.0.0", "HEAD:a")
    repository.git_command("checkout", "-q", "--detach", first)
    assert _newest(root) == Release("v1.10.0", first)


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("v1.9", "v1.10"),
        ("v1.2.3", "v1.2.3.1"),
        ("v9.9.9", "v20261225"),
        ("v1.0.0rc1", "v1.0.0"),
        ("v1.0.0-stable", "v1.0.0"),
        ("v1.0.0-rc.9", "v1.0.0-rc.10"),
        ("v1.0.0b9", "v1.0.0rc1"),
        ("v1.0.0-9", "v1.0.0-alpha"),
        ("v1.0.0.dev9", "v1.0.0a1"),
        ("v1.0.0rc9", "v1.0rc10"),
        ("v1.0.0RC1", "v1.0.0rc2"),
        ("v1.0.0rc1", "v1.0.0RC2"),
        ("v1.0.0", "v1.0.0.post1"),
        ("v1.0.0", "v1.0.0.POST1"),
        ("v1.0.0.post9", "v1.0.0-post10"),
        ("v1.0.0", "v1.0.0+build"),
        ("v1.0.0.post1", "v1.0.1.dev0"),
        ("v0.0.0", "v0.0.1a1"),
        ("vendored", "v0"),
        ("v9999999999999999999", "v0.1"),
        ("v1.9999999999999999999", "v0.1"),
        ("v٩.0", "v1.0"),
    ],
)
def test_two_tags_are_ordered_as_versions(tmp_path: Path, older: str, newer: str) -> None:
    """The order holds whichever tag comes first by its name or was made first."""
    root = tmp_path / "demo"
    repository = committed_repository(root, {"a": "1"})
    commit = repository.git_command("rev-parse", "HEAD").stdout.strip()
    repository.git_command("tag", newer)
    repository.git_command("tag", older)
    assert _newest(root) == Release(newer, commit)
    repository.git_command("tag", "-d", newer)
    known = older[1].isascii() and older[1].isdigit() and len(older) < 19
    assert _newest(root) == (Release(older, commit) if known else None)


def test_a_history_that_cannot_be_read_has_no_known_release(tmp_path: Path) -> None:
    """A shallow clone cannot rule out that a tagged commit is an ancestor."""
    root, clone = tmp_path / "demo", tmp_path / "clone"
    repository = committed_repository(root, {"a": "1"})
    repository.git_command("branch", "-q", "other")
    repository.write_text("a", "2")
    repository.commit("later")
    repository.git_command("checkout", "-q", "other")
    repository.write_text("a", "3")
    repository.commit("aside")
    repository.git_command("tag", "v1.0.0")
    repository.git_command("checkout", "-q", "-")
    repository.git_command("clone", "-q", "--depth", "1", root.as_uri(), str(clone))
    shallow = replace(repository, root=clone)
    shallow.git_command("fetch", "-q", "--depth", "1", "origin", "tag", "v1.0.0")
    assert _newest(root) is None
    assert _newest(clone) is None

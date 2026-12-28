# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 release rows over real committed repositories
"""Evaluate the 25 release rows over real committed repositories.

The cases for R02, R20, R23 and R25 are ported from the test suite of the
ecosystem's reviewed Tier 0 v2 checker; there they were written over hand-built
repository records, here every repository is committed with Git, and R02's
packets are sealed on disk and found by
:func:`rigor_foundry.tier0_slsa_packets.find_slsa_verification_packets`. The
mirror's settings and the PyPI state are the audit's captured input and are given
as data. The file stays AGPL-3.0-or-later with the rows it holds.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from release_workflow_support import changed
from tier0_release_support import (
    OWN_BUILD,
    SAMPLE_SLSA_PROVENANCE,
    VALID_GENERATOR_WF,
    committed_repository,
    git_runner,
    make_gh_bundle,
    release_view,
    seal_packet,
    valid_gh_transcript,
    valid_slsa_transcript,
)

from rigor_foundry.tier0_repository import (
    RemoteFacts,
    RepoKind,
    Tier0Snapshot,
    read_committed_tree,
)
from rigor_foundry.tier0_rules_r import R_ROWS, evaluate_release_rows
from rigor_foundry.tier0_view import build_view

RELEASE = ".github/workflows/release.yml"
BUILD = ".github/workflows/build-release.yml"
WORKFLOW = (
    "on: push\njobs:\n  release:\n    steps:\n"
    "      - run: pypa/gh-action-pypi-publish attest-build-provenance\n"
    "      - run: cibuildwheel; cosign sign-blob dist; diffoscope a b\n"
    "      - run: refs/heads/metrics pypistats\n"
    "      - run: trivy image; cosign sign x; docker/build-push-action push: true\n"
    "      - run: oras push; predicate-type: https://x/conformance/v1\n"
    "      - run: attestations: true\n"
    "      - run: cyclonedx sbom; csaf advisory; cle.json upload\n"
)
COMPLETE = {
    RELEASE: WORKFLOW,
    "Cargo.toml": '[package]\nname = "x"\n',
    "Dockerfile": "FROM scratch\n",
    "Makefile": "check:\n\ttwine check dist/*; mike deploy; openvex; auditwheel show\n",
    "README.md": "pypi.org/project/x pepy zenodo.org/badge conda-forge\n",
    "paper.md": "CRediT roles: Conceptualization, Methodology.\nAI tools were disclosed.\n",
    "ro-crate-metadata.json": "{}\n",
}
MIRROR = RemoteFacts(
    present=True,
    visibility="public",
    tag_verified="true",
    branches=frozenset({"main", "metrics"}),
    pypi_reviewer=True,
)


def test_a_complete_released_repository_reaches_every_release_row(tmp_path: Path) -> None:
    """Every marker present: plain rows are ``y``, R20 is ``check``, R02 is ``gap`` without a signer."""
    statuses = evaluate_release_rows(release_view(tmp_path / "complete", COMPLETE, remote=MIRROR))
    assert list(statuses) == [row_id for row_id, _rule in R_ROWS]
    assert list(statuses) == [f"R{index:02d}" for index in range(1, 26)]
    assert statuses["R02"] == "gap"
    assert statuses["R20"] == "check"
    assert {row for row, status in statuses.items() if status != "y"} == {"R02", "R20"}


def test_release_rows_wait_for_a_release(tmp_path: Path) -> None:
    """Unpublished and untagged, every release row is ``pending``."""
    statuses = evaluate_release_rows(release_view(tmp_path / "unreleased", COMPLETE, pypi=False))
    assert set(statuses.values()) == {"pending"}


def test_a_release_tag_releases_a_repository(tmp_path: Path) -> None:
    """A ``v*`` tag without PyPI reaches the rows; PyPI-only rows stay ``n/a`` or ``gap``."""
    statuses = evaluate_release_rows(
        release_view(tmp_path / "tagged", COMPLETE, pypi=False, remote=MIRROR, tags=("v1.0.0",))
    )
    assert statuses["R21"] == "n/a"
    assert statuses["R05"] == "gap"
    assert statuses["R24"] == "y"


def test_an_empty_released_repository_shows_gaps_owners_checks_and_inapplicable_rows(
    tmp_path: Path,
) -> None:
    """A bare released repository: gaps, owner rows, a check row and the rows that do not apply."""
    bare = RemoteFacts(
        present=True, branches=frozenset({"main"}), tag_verified="", pypi_reviewer=False
    )
    statuses = evaluate_release_rows(
        release_view(tmp_path / "bare", {"README.md": "# x\n"}, remote=bare)
    )
    assert {row for row, status in statuses.items() if status == "owner"} == {"R08", "R09"}
    assert {row for row, status in statuses.items() if status == "check"} == {"R19"}
    assert {row for row, status in statuses.items() if status == "n/a"} == {
        "R03",
        "R15",
        "R17",
        "R18",
        "R22",
        "R25",
    }
    assert {row for row, status in statuses.items() if status == "gap"} == set(statuses) - {
        "R08",
        "R09",
        "R19",
        "R03",
        "R15",
        "R17",
        "R18",
        "R22",
        "R25",
    }


FUZZER_IMAGE = {".clusterfuzzlite/Dockerfile": "FROM gcr.io/oss-fuzz-base/base-builder\n"}
PUSHES = {
    ".github/workflows/image.yml": "on: push\njobs: {image: {steps: [{with: {push: true}}]}}\n"
}


@pytest.mark.parametrize(
    ("files", "status"),
    [
        (FUZZER_IMAGE, "n/a"),
        ({**FUZZER_IMAGE, "Dockerfile": "FROM scratch\n"}, "gap"),
        ({**FUZZER_IMAGE, "deploy/Dockerfile.gpu": "FROM scratch\n"}, "gap"),
        ({".devcontainer/Dockerfile": "FROM scratch\n"}, "gap"),
        ({"tools/.clusterfuzzlite/Dockerfile": "FROM scratch\n"}, "gap"),
        ({**FUZZER_IMAGE, **PUSHES}, "gap"),
        (PUSHES, "gap"),
        ({"docs/MyDockerfile": "FROM scratch\n"}, "n/a"),
        ({**FUZZER_IMAGE, ".github/workflows/scan.yml": "run: trivy fs .\n"}, "n/a"),
        ({"Dockerfile": "FROM scratch\n", ".github/workflows/scan.yml": "run: trivy fs .\n"}, "y"),
    ],
)
def test_the_image_scan_applies_to_images_that_someone_runs_or_receives(
    tmp_path: Path, files: dict[str, str], status: str
) -> None:
    """The fuzzer's build image alone needs no scan; every other image does.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    files : dict[str, str]
        The committed files.
    status : str
        The expected status of the row.
    """
    view = release_view(tmp_path / "demo", {"README.md": "# x\n", **files})
    assert evaluate_release_rows(view)["R17"] == status


@pytest.mark.parametrize(
    ("in_tree", "release_files", "status"),
    [
        (True, None, "y"),
        (False, ("x.whl", "x-ro-crate-metadata.json"), "y"),
        (False, ("ro-crate-metadata.json",), "y"),
        (False, ("x-ro-crate-metadata.json.sha256",), "check"),
        (False, ("micro-crate-metadata.json",), "check"),
        (False, ("a/x-ro-crate-metadata.json",), "check"),
        (False, ("-ro-crate-metadata.json",), "check"),
        (False, (), "check"),
        (False, None, "check"),
    ],
)
def test_the_crate_may_be_in_the_tree_or_beside_the_release(
    tmp_path: Path, in_tree: bool, release_files: tuple[str, ...] | None, status: str
) -> None:
    """A crate that describes the files of a release cannot be in the commit it is made of."""
    files = {"README.md": "# x\n"} | ({"a/ro-crate-metadata.json": "{}\n"} if in_tree else {})
    remote = RemoteFacts(present=True, release_files=release_files)
    view = release_view(tmp_path / "crate", files, remote=remote)
    assert evaluate_release_rows(view)["R19"] == status


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("ro-crate-metadata.json", "y"),
        ("data/x-ro-crate-metadata.json", "y"),
        ("micro-crate-metadata.json", "check"),
        ("data/micro-crate-metadata.json", "check"),
        ("-ro-crate-metadata.json", "check"),
        ("ro-crate-metadata.json/note.txt", "check"),
    ],
)
def test_only_the_descriptors_own_name_counts_in_the_tree(
    tmp_path: Path, path: str, status: str
) -> None:
    """A longer word that ends like it is another file."""
    # The name before this one in Git cannot supply a missing prefix.
    files = {"!index.txt": "index\n", path: "{}\n"}
    view = release_view(tmp_path / "crate", files, remote=RemoteFacts(present=True))
    assert evaluate_release_rows(view)["R19"] == status


def test_slsa_provenance_is_pending_before_a_release(tmp_path: Path) -> None:
    """Ported: an unreleased repository with a signer workflow is ``pending``."""
    view = release_view(tmp_path / "demo", OWN_BUILD, pypi=False)
    assert evaluate_release_rows(view)["R02"] == "pending"


def test_slsa_provenance_needs_a_sealed_packet_for_the_release(tmp_path: Path) -> None:
    """The own workflow is ``check`` alone and ``y`` with a packet that names its commit."""
    root, evidence, empty = tmp_path / "demo", tmp_path / "evidence", tmp_path / "empty"
    repository = committed_repository(root, OWN_BUILD)
    repository.git_command("tag", "-a", "-m", "release", "v0.1.0")
    commit = repository.git_command("rev-parse", "HEAD").stdout.strip()
    (empty / "GROUP-A").mkdir(parents=True)
    assert evaluate_release_rows(release_view(root, evidence=empty))["R02"] == "check"
    transcript = valid_gh_transcript(reusable="build-release.yml", commit=commit)
    bundle = make_gh_bundle(workflow=".github/workflows/build-release.yml")
    seal_packet(
        evidence / "GROUP-A" / "DEMO" / "slsa_attest_20261207T100000Z",
        {"attestation-bundle.jsonl": bundle, "verify.txt": transcript},
    )
    view = release_view(root, evidence=evidence)
    assert evaluate_release_rows(view)["R02"] == "y"
    unnamed = release_view(root, evidence=evidence, name="")
    assert evaluate_release_rows(unnamed)["R02"] == "gap"
    repository.git_command("tag", "v0.2.0")
    assert evaluate_release_rows(release_view(root, evidence=evidence))["R02"] == "check"


def test_slsa_provenance_reads_the_workflows_of_the_newest_release(tmp_path: Path) -> None:
    """A repair after the release signs nothing, and a later change breaks no release."""
    broken = {**OWN_BUILD, BUILD: changed(("needs: build", "needs: sign"))}
    for name, first, later, status in (
        ("a", OWN_BUILD, broken, "check"),
        ("b", broken, OWN_BUILD, "gap"),
    ):
        root = tmp_path / name / "demo"
        repository = committed_repository(root, first)
        repository.git_command("tag", "v0.1.0")
        repository.write_text(BUILD, later[BUILD])
        repository.commit("later")
        assert evaluate_release_rows(release_view(root))["R02"] == status


def test_slsa_provenance_without_a_tag_reads_the_audited_commit(tmp_path: Path) -> None:
    """A package on PyPI without a tag has no commit that a packet could name."""
    evidence = tmp_path / "evidence"
    seal_packet(
        evidence / "GROUP-A" / "slsa_verify_demo",
        {"multiple.intoto.jsonl": SAMPLE_SLSA_PROVENANCE, "verify.txt": valid_slsa_transcript()},
    )
    root = tmp_path / "demo"
    repository = committed_repository(root, {RELEASE: VALID_GENERATOR_WF})
    assert evaluate_release_rows(release_view(root, evidence=evidence))["R02"] == "check"
    repository.git_command("tag", "v0.1.0")
    assert evaluate_release_rows(release_view(root, evidence=evidence))["R02"] == "y"
    owner = valid_slsa_transcript().replace("github.com/anulum/demo", "github.com/anulum/")
    seal_packet(
        evidence / "GROUP-A" / "slsa_verify_owner",
        {"multiple.intoto.jsonl": SAMPLE_SLSA_PROVENANCE, "verify.txt": owner},
    )
    unnamed = release_view(root, evidence=evidence, name="")
    assert evaluate_release_rows(unnamed)["R02"] == "check"


def test_slsa_provenance_reads_only_verified_packets_from_the_snapshot(tmp_path: Path) -> None:
    """A snapshot value that is not a verified packet is ignored."""
    root = tmp_path / "demo"
    committed_repository(root, {RELEASE: VALID_GENERATOR_WF}).git_command("tag", "v0.1.0")
    committed = read_committed_tree(git_runner(), "demo", root, RepoKind.FLAGSHIP)
    snapshot = Tier0Snapshot(pypi_published=True, slsa_verification_packets=("not a packet",))
    assert evaluate_release_rows(build_view(committed, snapshot))["R02"] == "check"


def test_conformance_predicate_waits_for_its_signature(tmp_path: Path) -> None:
    """Ported: a conformance predicate is ``check`` until signed; without one it is a ``gap``."""
    wf = {RELEASE: "run: predicate-type: https://anulum.li/attestations/conformance/v1\n"}
    assert evaluate_release_rows(release_view(tmp_path / "with", wf))["R20"] == "check"
    assert (
        evaluate_release_rows(release_view(tmp_path / "without", {"README.md": "# x\n"}))["R20"]
        == "gap"
    )


@pytest.mark.parametrize(
    ("paper", "status"),
    [
        (
            "# Study\n\n## Author contributions (CRediT)\n\nConceptualization, Methodology, Investigation.\n\n"
            "## AI disclosure\n\nAI tools were used for editing and are disclosed under COPE guidance.\n",
            "y",
        ),
        (
            "# Study\n\nMethodology and Investigation.\nWe declare that agentic tools assisted.\n",
            "y",
        ),
        ("# Software Paper\n\nThis Software models a main domain.\n", "gap"),
        ("# Study\n\nCRediT: Conceptualization, Methodology.\nMain domain analysis.\n", "gap"),
        (
            "# Software Paper\n\n## AI disclosure\n\nAI tools were disclosed under COPE policy.\n",
            "gap",
        ),
        ("", "gap"),
    ],
)
def test_paper_needs_credit_roles_and_an_ai_disclosure(
    tmp_path: Path, paper: str, status: str
) -> None:
    """Ported: CRediT or two of its roles, and AI named in a disclosure context."""
    assert (
        evaluate_release_rows(release_view(tmp_path / "paper", {"paper.md": paper}))["R25"]
        == status
    )


def test_lifecycle_document_accepts_ecma_428_and_refuses_generic_lifecycle_files(
    tmp_path: Path,
) -> None:
    """Ported: generic lifecycle files are no CLE document; a committed ``cle.json`` with CLE content is."""
    generic = {
        "docs/manual/api/claim-lifecycle.md": "# Claim lifecycle\n",
        "schemas/demo.claim-lifecycle.v1.schema.json": '{"type": "object"}\n',
    }
    assert evaluate_release_rows(release_view(tmp_path / "generic", generic))["R23"] == "gap"
    cle = {"cle.json": '{"definitions": {"support": []}, "events": [{"type": "eos"}]}\n'}
    assert evaluate_release_rows(release_view(tmp_path / "cle", cle))["R23"] == "y"
    empty_cle = {"cle.json": "{}\n"}
    assert evaluate_release_rows(release_view(tmp_path / "empty-cle", empty_cle))["R23"] == "gap"
    published = {RELEASE: "run: gh release upload v1 ecma-428.json\n"}
    assert evaluate_release_rows(release_view(tmp_path / "published", published))["R23"] == "y"

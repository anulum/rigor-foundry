# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the R02 release gate on a real release, diagnostics only
"""Run the release gate on the real ``build`` 1.4.4 release; it reports and never completes."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from standards_release_support import (
    SDIST,
    SOURCE,
    TAG_OBJECT,
    WHEEL,
    altered_bundle,
    assets,
    build_repository,
    bundle_line,
    digest,
    distributions,
    foreign_bundle,
    gh_record,
    packet,
    root,
    scope,
)

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_release import (
    PinnedInput,
    ReleaseInputError,
    ReleaseInputs,
    evaluate_release,
)
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

NOW = datetime(2026, 12, 17, 6, tzinfo=UTC)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@pytest.fixture
def tree(tmp_path: Path) -> CommittedTree:
    """Return ``pypa/build`` at its real tag ``1.4.4``."""
    return read_committed_tree(
        _runner(), "build", build_repository(tmp_path / "build"), RepoKind.FLAGSHIP
    )


def _inputs(**changes: Any) -> ReleaseInputs:
    """Return every release input for the real release, each pinned by its own digest."""

    def pinned(data: bytes) -> PinnedInput:
        return PinnedInput(data, digest(data))

    base = ReleaseInputs(
        scope=pinned(scope()),
        verification=pinned(packet()),
        assets=pinned(assets()),
        gh_record=pinned(gh_record()),
        root=pinned(root()),
        bundles=(bundle_line(),),
    )
    return replace(base, **changes)


def _block(tree: CommittedTree, inputs: ReleaseInputs) -> Any:
    """Return the release block after a JSON round trip, which it must survive unchanged."""
    block = evaluate_release(tree, repository="build", audited_at=NOW, inputs=inputs)
    assert json.loads(json.dumps(block)) == block
    return block


def _codes(block: Any) -> list[str]:
    """Return the block's reason codes."""
    return [reason["code"] for reason in block["reasons"]]


def test_the_real_release_is_verified_and_reported_inline_never_complete(
    tree: CommittedTree,
) -> None:
    """Authenticate the real bundles, bind the tag and the gh record, then refuse to complete."""
    block = _block(tree, _inputs())
    assert (block["complete"], block["assessed"]) == (False, True)
    assert (block["state"], block["tag_name"], block["assessment"]) == (
        "released",
        "1.4.4",
        "current",
    )
    assert block["classification"] == ["inline"]
    assert block["signer_matches_shape"] is False
    assert block["bundles"] == [
        {
            "bundle_sha256": digest(bundle_line()),
            "caller": ".github/workflows/cd.yml",
            "signer_uri": "https://github.com/pypa/build/.github/workflows/cd.yml@refs/tags/1.4.4",
            "signer_matches_shape": False,
            "classification": "inline",
        }
    ]
    assert block["shape"][".github/workflows/cd.yml"]["classification"] is None
    assert _codes(block) == [
        "release-inline-attestation",
        "release-call-ambiguous",
        "release-checker-closure-unbound",
        "release-diagnostics-only",
        "release-positive-path-unproven",
    ]
    assert block["inputs"]["release_scope"] == [digest(scope()), True]
    assert block["inputs"]["gh_verification_record"] == [digest(gh_record()), True]


def test_unpinned_inputs_are_read_but_not_pinned(tree: CommittedTree) -> None:
    """Report each input unpinned when no pin is supplied, and read a callee policy too."""
    policy = json.dumps(
        {
            "schema_version": "rigor.standards.callee-policy.v1",
            "callees": [
                {
                    "repository": "pypa/build",
                    "path": ".github/workflows/cd.yml",
                    "commit": SOURCE,
                    "workflow_sha256": "a" * 64,
                    "attest_action": "attest-build-provenance",
                    "permissions": "exact",
                    "review": "REVIEW_example",
                }
            ],
        }
    ).encode()
    block = _block(
        tree,
        _inputs(
            scope=PinnedInput(scope()),
            gh_record=None,
            root=PinnedInput(root()),
            callee_policy=PinnedInput(policy),
        ),
    )
    assert block["inputs"]["release_scope"] == [digest(scope()), False]
    assert block["inputs"]["callee_policy"] == [digest(policy), False]
    assert "release-gh-record-missing" in _codes(block)


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"scope": None}, "release-scope-missing"),
        (
            {
                "scope": PinnedInput(
                    scope(
                        repositories=[
                            json.loads(scope())["repositories"][0] | {"repository": "other"}
                        ]
                    )
                )
            },
            "release-scope-unknown",
        ),
        ({"verification": None}, "release-packet-missing"),
        (
            {"verification": PinnedInput(packet(repository="other"))},
            "release-packet-other-repository",
        ),
        ({"verification": PinnedInput(packet(tag_name="1.4.3"))}, "release-not-designated"),
        ({"assets": None}, "release-assets-missing"),
        ({"assets": PinnedInput(assets(tag_name="1.4.3"))}, "release-assets-mismatch"),
        (
            {"assets": PinnedInput(assets(captured_at="2026-01-01T00:00:00Z"))},
            "release-assets-stale",
        ),
        (
            {"assets": PinnedInput(assets(assets=distributions(WHEEL)))},
            "release-distributions-mismatch",
        ),
        ({"bundles": ()}, "release-bundles-mismatch"),
        ({"root": None}, "release-verifier-unavailable"),
        ({"root": PinnedInput(b"{}")}, "release-bundle-unverified"),
    ],
)
def test_each_missing_or_mismatched_input_stops_the_gate(
    tree: CommittedTree, changes: dict[str, Any], code: str
) -> None:
    """Stop at the first input that cannot hold, with its code, and never complete."""
    block = _block(tree, _inputs(**changes))
    assert _codes(block)[-2:] == [code, "release-positive-path-unproven"]
    assert block["complete"] is False


def _with_asset(name: str, data: bytes) -> PinnedInput:
    """Return the assets record of the real release with one more file."""
    held = json.loads(assets())["assets"]
    return PinnedInput(assets(assets=[*held, {"name": name, "sha256": digest(data)}]))


def test_a_release_may_carry_its_verified_bundle_and_the_result_says_so(
    tree: CommittedTree,
) -> None:
    """The bundle cannot sign itself; the block lists it apart from the signed files."""
    name = "build-1.4.4-provenance.sigstore.json"
    block = _block(tree, _inputs(assets=_with_asset(name, bundle_line())))
    assert block["assessed"] is True
    assert block["assets"] == {
        "signed": distributions(),
        "bundles": [{"name": name, "sha256": digest(bundle_line())}],
    }
    assert _block(tree, _inputs())["assets"] == {"signed": distributions(), "bundles": []}


@pytest.mark.parametrize(
    "data",
    [bundle_line() + b"\n", foreign_bundle(), b"an ordinary file"],
    ids=["altered bundle", "valid bundle of another project", "ordinary file"],
)
def test_no_other_file_passes_under_the_name_of_a_bundle(tree: CommittedTree, data: bytes) -> None:
    """Every other asset has to be signed, whatever it is called and whoever signed it."""
    block = _block(tree, _inputs(assets=_with_asset("provenance.sigstore.json", data)))
    assert _codes(block)[-2] == "release-distributions-mismatch"
    assert "assets" not in block


@pytest.mark.parametrize(
    "bundle", [altered_bundle(), foreign_bundle()], ids=["altered", "foreign"]
)
def test_a_bundle_that_does_not_verify_lets_nothing_through(
    tree: CommittedTree, bundle: bytes
) -> None:
    """Naming a bundle in the packet is not enough: it has to verify for this release."""
    inputs = _inputs(
        verification=PinnedInput(packet(bundles=[digest(bundle)])),
        assets=_with_asset("provenance.sigstore.json", bundle),
        bundles=(bundle,),
    )
    block = _block(tree, inputs)
    assert _codes(block)[-2] == "release-bundle-unverified"
    assert (block["assessed"], "assets" in block) == (False, False)


def test_a_subset_of_the_signed_distributions_is_refused(tree: CommittedTree) -> None:
    """Refuse a packet and assets that agree on the wheel alone: the bundle signs both."""
    inputs = _inputs(
        verification=PinnedInput(packet(distributions=distributions(WHEEL))),
        assets=PinnedInput(assets(assets=distributions(WHEEL))),
    )
    assert _codes(_block(tree, inputs))[-2] == "release-subjects-mismatch"


def test_a_historical_packet_is_reported_and_never_current(tree: CommittedTree) -> None:
    """Read a historical packet through, but say it never counts as current."""
    block = _block(tree, _inputs(verification=PinnedInput(packet(assessment="historical"))))
    assert block["assessment"] == "historical"
    assert _codes(block)[0] == "release-historical"


def test_the_tag_object_must_be_the_releases_annotated_tag(tree: CommittedTree) -> None:
    """Refuse a release whose named tag object is its commit, not its annotated tag."""
    inputs = _inputs(
        scope=PinnedInput(
            scope(
                repositories=[
                    json.loads(scope())["repositories"][0]
                    | {
                        "latest_applicable_release": json.loads(scope())["repositories"][0][
                            "latest_applicable_release"
                        ]
                        | {"tag_object": SOURCE}
                    }
                ]
            )
        ),
        verification=PinnedInput(packet(tag_object=SOURCE)),
        assets=PinnedInput(assets(tag_object=SOURCE)),
    )
    assert _codes(_block(tree, inputs))[-2] == "release-tag-mismatch"


def test_a_release_outside_the_audited_history_is_refused(tmp_path: Path) -> None:
    """Refuse a release a shallow clone cannot show to be in the audited commit's history."""
    repository = build_repository(tmp_path / "build")
    from standards_release_support import _git

    _git(repository, "checkout", "-q", "--orphan", "other")
    _git(repository, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "other")
    tree = read_committed_tree(_runner(), "build", repository, RepoKind.FLAGSHIP)
    assert _codes(_block(tree, _inputs()))[-2] == "release-source-not-in-history"


def _changed_command(index: int, position: int, value: str) -> dict[str, Any]:
    """Return the real gh record with one command argument replaced."""
    document: dict[str, Any] = json.loads(gh_record())
    document["verifications"][index]["command"][position] = value
    return document


def _changed(index: int, **fields: Any) -> dict[str, Any]:
    """Return the real gh record with fields of one verification replaced."""
    document: dict[str, Any] = json.loads(gh_record())
    document["verifications"][index] |= fields
    return document


def _changed_output(change: str) -> dict[str, Any]:
    """Return the real gh record with one detail of the first run's JSON output changed."""
    document: dict[str, Any] = json.loads(gh_record())
    results = json.loads(document["verifications"][0]["output"])
    result = results[0]["verificationResult"]
    certificate = result["signature"]["certificate"]
    subject = result["statement"]["subject"][0]
    if change == "digest-list":
        subject["digest"]["sha256"] = []
    if change == "ref":
        certificate["sourceRepositoryRef"] = "refs/tags/other"
    if change == "signer-digest":
        certificate["buildSignerDigest"] = "a" * 40
    if change == "subject-name":
        subject["name"] = "different.whl"
    if change == "bundle":
        results[0]["attestation"]["bundle"] = {}
    document["verifications"][0]["output"] = json.dumps(results)
    return document


def _gh_cases() -> list[dict[str, Any]]:
    """Return every changed gh record that must not bind the release."""
    record = json.loads(gh_record())
    command = record["verifications"][0]["command"]
    cases = [
        record | {"repository": "other"},
        record | {"verifications": record["verifications"][:1]},
        _changed(0, exit_status=1),
        _changed(0, output=""),
        _changed(0, output="[]"),
        _changed(0, output="[1]"),
        _changed(0, output=record["verifications"][0]["output"].replace("cd.yml", "other.yml")),
        _changed(0, bundle_sha256="0" * 64),
        _changed(0, command=["git", *command[1:]]),
        _changed(0, command=[*command, "--extra"]),
        _changed(0, command=[*command, "--deny-self-hosted-runners=false"]),
        _changed(0, command=[*command, "--deny-self-hosted-runners", "--extra"]),
        _changed(0, command=[*command, "--signer-digest", "a" * 40]),
        _changed(0, command=[*command, "--source-digest", "a" * 40]),
        _changed(0, command=[*command, "--source-ref", "refs/tags/other"]),
        _changed(0, command=[*command, "--unknown", "x"]),
        _changed(0, command=[*command, "--repo", "pypa/build"]),
        _changed_command(0, 3, "other.whl"),
        _changed_command(0, command.index("--repo") + 1, "pypa/other"),
        _changed_command(0, command.index("--format") + 1, "table"),
        _changed_command(0, command.index("--signer-workflow") + 1, "pypa/build/x.yml"),
        _changed_command(1, command.index("--bundle") + 1, "other.jsonl"),
        *(
            _changed_output(change)
            for change in ("digest-list", "ref", "signer-digest", "subject-name", "bundle")
        ),
    ]
    return cases


@pytest.mark.parametrize("document", _gh_cases())
def test_a_gh_record_that_does_not_bind_every_detail_is_reported(
    tree: CommittedTree, document: dict[str, Any]
) -> None:
    """Report a record off its repository, coverage, argv, bundle path, status or output."""
    data = json.dumps(document).encode()
    inputs = _inputs(
        verification=PinnedInput(packet(gh_verification_record_sha256=digest(data))),
        gh_record=PinnedInput(data),
    )
    assert "release-gh-record-mismatch" in _codes(_block(tree, inputs))


def test_the_real_gh_record_binds_and_a_foreign_one_is_reported(tree: CommittedTree) -> None:
    """Accept the real record, and report one the packet does not name."""
    assert "release-gh-record-mismatch" not in _codes(_block(tree, _inputs()))
    unnamed = _inputs(verification=PinnedInput(packet(gh_verification_record_sha256="0" * 64)))
    assert "release-gh-record-mismatch" in _codes(_block(tree, unnamed))


def test_a_gh_command_may_also_bind_the_commit_the_tag_and_the_runner(tree: CommittedTree) -> None:
    """The audit's release row asks for these options, so one record serves both."""
    record = json.loads(gh_record())
    bound = ["--signer-digest", SOURCE, "--source-digest", SOURCE]
    bound += ["--source-ref", "refs/tags/1.4.4", "--deny-self-hosted-runners"]
    for verification in record["verifications"]:
        verification["command"] += bound
    data = json.dumps(record).encode()
    inputs = _inputs(
        verification=PinnedInput(packet(gh_verification_record_sha256=digest(data))),
        gh_record=PinnedInput(data),
    )
    assert "release-gh-record-mismatch" not in _codes(_block(tree, inputs))


def test_a_historical_packet_has_no_publication_time_of_its_own(tree: CommittedTree) -> None:
    """Report that a historical release's own publication time is unknown."""
    inputs = _inputs(
        verification=PinnedInput(packet(assessment="historical")),
        assets=PinnedInput(assets(captured_at="2026-01-01T00:00:00Z")),
    )
    codes = _codes(_block(tree, inputs))
    assert codes[:2] == ["release-historical", "release-historical-publication-unknown"]


def test_a_pin_mismatch_or_a_future_capture_refuses_the_audit(tree: CommittedTree) -> None:
    """Refuse an input off its pin, and a scope or assets record captured after the audit."""
    with pytest.raises(ReleaseInputError, match="the release scope does not have"):
        evaluate_release(
            tree,
            repository="build",
            audited_at=NOW,
            inputs=_inputs(scope=PinnedInput(scope(), "0" * 64)),
        )
    later = "2026-12-18T00:00:00Z"
    with pytest.raises(ReleaseInputError, match="scope was captured after"):
        evaluate_release(
            tree,
            repository="build",
            audited_at=NOW,
            inputs=_inputs(scope=PinnedInput(scope(captured_at=later))),
        )
    with pytest.raises(ReleaseInputError, match="assets were captured after"):
        evaluate_release(
            tree,
            repository="build",
            audited_at=NOW,
            inputs=_inputs(assets=PinnedInput(assets(captured_at=later))),
        )


def test_the_real_objects_are_the_releases(tree: CommittedTree) -> None:
    """Hold the real annotated tag and its commit, and both real distributions."""
    assert tree.object_type(TAG_OBJECT) == "tag"
    assert tree.revision == SOURCE
    assert {item["name"] for item in distributions()} == {WHEEL, SDIST}

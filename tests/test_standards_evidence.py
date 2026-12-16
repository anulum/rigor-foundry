# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — checking the evidence behind claimed standards
"""Check claimed evidence against a real commit and its Tier 0 cells; prove gaps, keep the rest open."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from standards_support import tier0_result_for

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_claims import (
    ClaimedStandard,
    PracticeMapping,
    parse_standards_profile,
)
from rigor_foundry.standards_evidence import ClaimContext, evaluate_claim, repeated_evidence
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

KNOWN = frozenset(
    {
        "reuse-3.3-spdx",
        "pep-561-typed-packages",
        "openssf-best-practices",
        "nist-ssdf-sp-800-218",
        "sbom-core",
    }
)
REUSE = b"version = 1\n"
REUSE_SHA = hashlib.sha256(REUSE).hexdigest()
UBER_SHA = "4fd54e073ca3ec90e8c46cf7566fc62924cc05ed6ae35ae14cbaa54a2bdf27af"
PLAIN_SHA = "c790a231fe93e02e9efce62244761c198825cf78a89f33b9596b992953bec278"
# The JCS digests of the two artefacts below, in the given and reversed order, as
# ORDINANTIA 38a436ae's own jcs_sha256 computes them.
GIVEN_ORDER = "131e1026cf21db926c5d49a4a1470e34bd96d48b744a3b121363dd9b41b78ef3"
REVERSED_ORDER = "be11df1e681e79cb9a9e6aa5025f31351e47d6eff25bfd1e9cdbc787087364e8"
TWO_ARTIFACTS = [
    {"path": "docs/über-nachweis.md", "sha256": UBER_SHA},
    {"path": "evidence/plain.txt", "sha256": PLAIN_SHA},
]


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@pytest.fixture
def tree(tmp_path: Path) -> CommittedTree:
    """Commit the evidence files the claims name, and a symbolic link."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_bytes("REUSE.toml", REUSE)
    repository.write_bytes("docs/über-nachweis.md", "über evidence\n".encode())
    repository.write_bytes("evidence/plain.txt", b"plain evidence\n")
    repository.symlink("link.toml", "REUSE.toml")
    repository.commit()
    return read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)


def _claim(**fields: Any) -> ClaimedStandard:
    """Return one claimed row, read through the profile parser."""
    row = {"standard_id": "reuse-3.3-spdx", "status": "implements", **fields}
    return parse_standards_profile(json.dumps({"standards": [row]}).encode(), KNOWN).rows[0]


def _codes(
    claim: ClaimedStandard,
    tree: CommittedTree,
    *,
    cells: Mapping[str, str] | None = None,
    mappings: Mapping[str, PracticeMapping] | None = None,
) -> list[tuple[str, bool]]:
    """Return the codes of a claim's findings and whether each contradicts it."""
    context = ClaimContext(
        tier0=tier0_result_for(tree.revision, cells),
        tree=tree,
        repository="demo",
        mappings=mappings or {},
        repeated=frozenset(),
    )
    return [(finding.code, finding.contradiction) for finding in evaluate_claim(claim, context)]


def _checker(**fields: Any) -> ClaimedStandard:
    """Return a REUSE claim on the checker route with its committed artefact."""
    return _claim(
        checker_rows=["F38"],
        evidence_artifacts=[{"path": "REUSE.toml", "sha256": REUSE_SHA}],
        evidence_sha256=REUSE_SHA,
        **fields,
    )


def test_a_claim_whose_evidence_all_holds_has_no_finding(tree: CommittedTree) -> None:
    """Leave a fully supported checker-route claim without any finding."""
    assert _codes(_checker(), tree) == []


def test_a_claim_that_is_not_promoted_is_only_noted(tree: CommittedTree) -> None:
    """Note an aligned claim without checking evidence it does not need."""
    assert _codes(_claim(status="aligned"), tree) == [("not-promoted", False)]


@pytest.mark.parametrize(
    ("cells", "expected"),
    [
        ({"F38": "gap"}, [("checker-row-gap", True)]),
        ({"F38": "check"}, [("checker-row-not-y", False)]),
        ({"F38": "n/a"}, [("checker-row-not-y", False)]),
    ],
)
def test_the_cited_rows_are_read_from_the_tier0_result(
    tree: CommittedTree, cells: dict[str, str], expected: list[tuple[str, bool]]
) -> None:
    """Prove a gap only when a cited row is a gap; any other non-y row stays open."""
    assert _codes(_checker(), tree, cells=cells) == expected


def test_cited_rows_must_be_ratified_distinct_and_complete(tree: CommittedTree) -> None:
    """Refuse unratified or repeated rows, an incomplete set, and rows for an unmapped standard."""
    claim = _claim(checker_rows=["Z99", "F38", "F38"], evidence_sha256=REUSE_SHA)
    assert _codes(claim, tree) == [
        ("checker-row-unratified", True),
        ("checker-row-repeated", True),
    ]
    incomplete = _claim(
        standard_id="pep-561-typed-packages", checker_rows=["C01"], evidence_sha256=REUSE_SHA
    )
    assert _codes(incomplete, tree) == [("checker-rows-incomplete", True)]
    unmapped = _claim(standard_id="sbom-core", checker_rows=["F38"], evidence_sha256=REUSE_SHA)
    assert _codes(unmapped, tree) == [("checker-route-unmapped", True)]


@pytest.mark.parametrize(
    ("artifacts", "expected"),
    [
        ([{"path": "absent.toml", "sha256": REUSE_SHA}], ("artifact-missing", True)),
        ([{"path": "REUSE.toml", "sha256": "0" * 64}], ("artifact-digest-mismatch", True)),
        ([{"path": "link.toml", "sha256": REUSE_SHA}], ("artifact-not-regular", True)),
        ([{"path": "docs/../REUSE.toml", "sha256": REUSE_SHA}], ("artifact-not-regular", True)),
    ],
)
def test_each_artefact_is_checked_at_the_commit(
    tree: CommittedTree, artifacts: list[dict[str, str]], expected: tuple[str, bool]
) -> None:
    """Prove a gap for a declared artefact that is absent, different or not a regular file."""
    claim = _claim(evidence_artifacts=artifacts, evidence_sha256=artifacts[0]["sha256"])
    assert _codes(claim, tree)[0] == expected


def test_several_artefacts_are_bound_by_their_jcs_digest_in_the_given_order(
    tree: CommittedTree,
) -> None:
    """Accept the JCS digest of the artefacts in order, and prove a gap for any other."""
    assert _codes(_claim(evidence_artifacts=TWO_ARTIFACTS, evidence_sha256=GIVEN_ORDER), tree) == [
        ("resolver-unavailable", False)
    ]
    reversed_order = _claim(evidence_artifacts=TWO_ARTIFACTS, evidence_sha256=REVERSED_ORDER)
    assert ("evidence-digest-mismatch", True) in _codes(reversed_order, tree)
    single = _claim(
        evidence_artifacts=[{"path": "REUSE.toml", "sha256": REUSE_SHA}], evidence_sha256=UBER_SHA
    )
    assert ("evidence-digest-mismatch", True) in _codes(single, tree)


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        (
            {
                "status": "conformance-tested",
                "evidence_artifacts": [
                    {"path": "reuse-3.3-spdx conformance tool report", "sha256": REUSE_SHA}
                ],
                "evidence_sha256": REUSE_SHA,
            },
            [("resolver-unavailable", False)],
        ),
        ({"evidence_sha256": REUSE_SHA}, [("resolver-unavailable", False)]),
        ({"public_ci_run_url": "https://example.invalid/run/1"}, [("not-authenticated", False)]),
        ({}, [("evidence-missing", True)]),
    ],
)
def test_routes_without_a_resolver_stay_open_and_no_evidence_is_a_gap(
    tree: CommittedTree, fields: dict[str, Any], expected: list[tuple[str, bool]]
) -> None:
    """Keep tool reports, test digests and CI links open; prove a gap for a claim with no evidence."""
    assert _codes(_claim(**fields), tree) == expected


def test_a_repeated_evidence_digest_is_a_gap(tree: CommittedTree) -> None:
    """Refuse the second claim that reuses a digest without distinct artefacts."""
    rows = parse_standards_profile(
        json.dumps(
            {
                "standards": [
                    {
                        "standard_id": "reuse-3.3-spdx",
                        "status": "implements",
                        "evidence_sha256": REUSE_SHA,
                    },
                    {
                        "standard_id": "sbom-core",
                        "status": "implements",
                        "evidence_sha256": REUSE_SHA,
                    },
                    {
                        "standard_id": "pep-561-typed-packages",
                        "status": "aligned",
                        "evidence_sha256": REUSE_SHA,
                    },
                ]
            }
        ).encode(),
        KNOWN,
    ).rows
    repeated = repeated_evidence(rows)
    assert repeated == frozenset({"sbom-core"})
    context = ClaimContext(
        tier0=tier0_result_for(tree.revision),
        tree=tree,
        repository="demo",
        mappings={},
        repeated=repeated,
    )
    assert ("evidence-repeated", True) in [
        (finding.code, finding.contradiction) for finding in evaluate_claim(rows[1], context)
    ]


def _openssf(**fields: Any) -> ClaimedStandard:
    """Return a promoted OpenSSF claim on the test-evidence route."""
    return _claim(standard_id="openssf-best-practices", evidence_sha256=REUSE_SHA, **fields)


def test_a_framework_claim_needs_its_mapping_and_badge(tree: CommittedTree) -> None:
    """Prove gaps for a missing mapping or badge level; keep a self-reported level open."""
    assert _codes(_openssf(), tree)[1:] == [
        ("mapping-missing", True),
        ("badge-level-invalid", True),
    ]
    unsupplied = _openssf(practice_mapping_sha256=REUSE_SHA, achieved_badge_level=" Silver ")
    assert _codes(unsupplied, tree)[1:] == [
        ("resolver-unavailable", False),
        ("not-authenticated", False),
    ]


@pytest.mark.parametrize(
    ("mapping", "expected"),
    [
        (
            PracticeMapping("openssf-best-practices", "demo", REUSE_SHA),
            ("not-authenticated", False),
        ),
        (PracticeMapping("nist-ssdf-sp-800-218", "demo", REUSE_SHA), ("mapping-mismatch", True)),
        (
            PracticeMapping("openssf-best-practices", "other", REUSE_SHA),
            ("mapping-mismatch", True),
        ),
    ],
)
def test_a_supplied_mapping_must_name_the_standard_and_repository(
    tree: CommittedTree, mapping: PracticeMapping, expected: tuple[str, bool]
) -> None:
    """Prove a gap for a mapping of another subject; a matching one is still not approved."""
    claim = _openssf(practice_mapping_sha256=REUSE_SHA, achieved_badge_level="gold")
    assert _codes(claim, tree, mappings={REUSE_SHA: mapping})[1] == expected


def test_a_framework_claim_other_than_openssf_needs_no_badge(tree: CommittedTree) -> None:
    """Ask only the mapping of a framework that has no badge."""
    claim = _claim(
        standard_id="nist-ssdf-sp-800-218",
        evidence_sha256=REUSE_SHA,
        practice_mapping_sha256=REUSE_SHA,
    )
    mapping = PracticeMapping("nist-ssdf-sp-800-218", "demo", REUSE_SHA)
    assert _codes(claim, tree, mappings={REUSE_SHA: mapping}) == [
        ("resolver-unavailable", False),
        ("not-authenticated", False),
    ]

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the records a release verification is read from
"""Parse release scope, verification, assets, gh and callee records exactly."""

from __future__ import annotations

import json
from typing import Any

import pytest
from standards_release_support import (
    SOURCE,
    TAG_OBJECT,
    assets,
    digest,
    gh_record,
    packet,
    scope,
)

from rigor_foundry import standards_release_records as records


def _entry(**changes: Any) -> dict[str, Any]:
    """Return the scope's entry for ``build`` with ``changes``."""
    entry: dict[str, Any] = json.loads(scope())["repositories"][0]
    return entry | changes


def _designated(**changes: Any) -> dict[str, Any]:
    """Return the designated release with ``changes``."""
    designated: dict[str, Any] = _entry()["latest_applicable_release"]
    return designated | changes


def test_no_release_record_has_authority_yet() -> None:
    """Pin no record until an owner decision moves a pin in its own commit."""
    assert {
        records.PINNED_RELEASE_SCOPE_SHA256,
        records.PINNED_RELEASE_VERIFICATION_SHA256,
        records.PINNED_RELEASE_ASSETS_SHA256,
        records.PINNED_GH_VERIFICATION_RECORD_SHA256,
        records.PINNED_CALLEE_POLICY_SHA256,
    } == {None}


def test_every_record_reads_its_real_release() -> None:
    """Read the scope, packet, assets and gh record of the real release."""
    parsed = records.parse_release_scope(scope())
    designated = parsed.entries["build"].designated
    assert designated is not None
    assert (designated.tag_name, designated.display_name, designated.tag_object) == (
        "1.4.4",
        "1.4.4",
        TAG_OBJECT,
    )
    assert parsed.sha256 == digest(scope())
    verification = records.parse_release_verification(packet())
    assert (verification.tag_name, verification.source_commit) == ("1.4.4", SOURCE)
    assert [item.name for item in verification.distributions] == [
        "build-1.4.4-py3-none-any.whl",
        "build-1.4.4.tar.gz",
    ]
    assert records.parse_release_assets(assets()).peeled_commit == SOURCE
    record = records.parse_gh_verification_record(gh_record())
    assert (record.gh_version, len(record.verifications)) == ("2.107.0", 2)
    assert record.verifications[0].command[:3] == ("gh", "attestation", "verify")


def test_an_unknown_repository_designates_nothing() -> None:
    """Read an unknown repository without a designated release, and a null display name."""
    data = scope(
        repositories=[
            _entry(latest_applicable_release=_designated(display_name=None)),
            _entry(repository="other", state="unknown", latest_applicable_release=None),
        ]
    )
    parsed = records.parse_release_scope(data)
    assert parsed.entries["other"].designated is None
    designated = parsed.entries["build"].designated
    assert designated is not None and designated.display_name is None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"[]", "must have exactly"),
        (scope(extra=1), "must have exactly"),
        (scope(schema_version="x"), "schema_version is not"),
        (scope(repositories=[]), "non-empty list"),
        (scope(repositories=[1]), "each repository must have exactly"),
        (scope(repositories=[_entry(state="gone")]), "released or unknown"),
        (scope(repositories=[_entry(state=["released"])]), "released or unknown"),
        (scope(repositories=[_entry(latest_applicable_release=None)]), "only a released"),
        (scope(repositories=[_entry(state="unknown")]), "only a released"),
        (scope(repositories=[_entry(), _entry()]), "names build twice"),
        (scope(repositories=[_entry(github="build")]), "owner/name pair"),
        (scope(repositories=[_entry(repository=" ")]), "non-empty string"),
        (
            scope(captured_at="2026-01-01T00:00:00Z"),
            "published after the capture",
        ),
        (
            scope(
                repositories=[
                    _entry(latest_applicable_release=_designated(witness_url="http://x"))
                ]
            ),
            "https://github.com/",
        ),
        (
            scope(repositories=[_entry(latest_applicable_release=_designated(display_name=3))]),
            "string or null",
        ),
        (
            scope(repositories=[_entry(latest_applicable_release=_designated(tag_object="v1"))]),
            "full object id",
        ),
        (
            scope(repositories=[_entry(latest_applicable_release=_designated(extra=1))]),
            "latest_applicable_release must have exactly",
        ),
    ],
)
def test_a_malformed_scope_is_refused(data: bytes, message: str) -> None:
    """Refuse other shapes, states, designations, repeats and timelines."""
    with pytest.raises(ValueError, match=message):
        records.parse_release_scope(data)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (packet(assessment="recent"), "current or historical"),
        (packet(assessment=["current"]), "current or historical"),
        (packet(bundles=[]), "non-empty list"),
        (packet(bundles=["a" * 64, "a" * 64]), "one bundle twice"),
        (packet(bundles=["A" * 64]), "lowercase SHA-256"),
        (packet(distributions=[{"name": "a", "sha256": "a" * 64}] * 2), "names a twice"),
        (packet(distributions=[{"name": "a"}]), "must have exactly"),
        (packet(gh_verification_record_sha256="x"), "lowercase SHA-256"),
        (packet(source_commit="HEAD"), "full id"),
    ],
)
def test_a_malformed_packet_is_refused(data: bytes, message: str) -> None:
    """Refuse an unknown assessment and empty, repeated or malformed members."""
    with pytest.raises(ValueError, match=message):
        records.parse_release_verification(data)


def test_a_malformed_assets_record_is_refused() -> None:
    """Refuse an assets record with a malformed capture time."""
    with pytest.raises(ValueError, match="captured_at"):
        records.parse_release_assets(assets(captured_at="yesterday"))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"command": ["gh", ""]}, "non-empty strings"),
        ({"exit_status": True}, "exit_status must be an integer"),
        ({"output": None}, "output must be a string"),
        ({"artifact": ""}, "non-empty string"),
        ({"bundle_sha256": "b"}, "lowercase SHA-256"),
    ],
)
def test_a_malformed_gh_record_is_refused(change: dict[str, Any], message: str) -> None:
    """Refuse a verification with a bad command, status, output, artifact or digest."""
    document = json.loads(gh_record())
    document["verifications"][0] |= change
    with pytest.raises(ValueError, match=message):
        records.parse_gh_verification_record(json.dumps(document).encode())


def _policy(*callees: dict[str, Any]) -> bytes:
    """Return a callee policy listing ``callees``."""
    return json.dumps(
        {"schema_version": "rigor.standards.callee-policy.v1", "callees": list(callees)}
    ).encode()


CALLEE = {
    "repository": "anulum/builder",
    "path": ".github/workflows/build.yml",
    "commit": "a" * 40,
    "workflow_sha256": "b" * 64,
    "attest_action": "attest-build-provenance",
    "permissions": "exact",
    "review": "REVIEW_example",
}


def test_a_callee_policy_keys_each_reviewed_workflow() -> None:
    """Key each reviewed callee by repository, path and commit."""
    policy = records.parse_callee_policy(_policy(CALLEE))
    entry = policy.callees[("anulum/builder", ".github/workflows/build.yml", "a" * 40)]
    assert (entry.review, entry.attest_action, entry.permissions) == (
        "REVIEW_example",
        "attest-build-provenance",
        "exact",
    )


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (_policy(CALLEE, CALLEE), "twice"),
        (_policy(CALLEE | {"path": "build.yml"}), "workflow file path"),
        (_policy(CALLEE | {"repository": "builder"}), "owner/name pair"),
        (_policy(CALLEE | {"workflow_sha256": "c"}), "lowercase SHA-256"),
        (_policy(CALLEE | {"attest_action": "sign"}), "attest_action must be"),
        (_policy(CALLEE | {"attest_action": ["attest"]}), "attest_action must be"),
        (_policy(CALLEE | {"permissions": "all"}), "permissions must be"),
        (_policy(CALLEE | {"permissions": ["exact"]}), "permissions must be"),
    ],
)
def test_a_malformed_callee_policy_is_refused(data: bytes, message: str) -> None:
    """Refuse a repeated callee and malformed paths, repositories and digests."""
    with pytest.raises(ValueError, match=message):
        records.parse_callee_policy(data)

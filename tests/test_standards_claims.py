# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — reading standards profiles and practice-mapping records
"""Read claimed standards and practice mappings strictly, refusing malformed rows."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from rigor_foundry.standards_claims import (
    Artifact,
    parse_evidence_map,
    parse_practice_mapping,
    parse_standards_profile,
)

KNOWN = frozenset({"demo-licensing", "demo-badged"})
DIGEST = "a" * 64


def _profile(*rows: object, **fields: Any) -> bytes:
    """Return a standards profile holding ``rows``."""
    return json.dumps({"standards": list(rows), **fields}).encode()


def test_a_profile_is_read_with_every_claimed_field() -> None:
    """Read every field of a claimed row and the subject the profile names."""
    data = _profile(
        {
            "standard_id": "demo-licensing",
            "status": "implements",
            "checker_rows": ["F38"],
            "evidence_artifacts": [{"path": "REUSE.toml", "sha256": DIGEST}],
            "evidence_sha256": DIGEST,
            "title": "REUSE",
        },
        {
            "standard_id": "demo-badged",
            "status": "aligned",
            "public_ci_run_url": "https://example.invalid/run/1",
            "practice_mapping_sha256": DIGEST,
            "achieved_badge_level": "passing",
        },
        repository="demo",
        commit_sha="b" * 40,
    )
    profile = parse_standards_profile(data, KNOWN)
    first, second = profile.rows
    assert (profile.repository, profile.commit_sha) == ("demo", "b" * 40)
    assert profile.sha256 == hashlib.sha256(data).hexdigest()
    assert first.promoted and first.checker_rows == ("F38",)
    assert first.artifacts == (Artifact("REUSE.toml", DIGEST),)
    assert not second.promoted and second.checker_rows is None and second.artifacts == ()
    assert second.public_ci_run_url == "https://example.invalid/run/1"
    assert second.achieved_badge_level == "passing"


def _row(**changes: Any) -> dict[str, Any]:
    """Return a minimal claimed row with ``changes``."""
    return {"standard_id": "demo-licensing", "status": "implements", **changes}


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"[]", "no standards list"),
        (_profile(1), "is not an object"),
        (_profile(_row(standard_id="unknown")), "not in the pinned registry"),
        (_profile(_row(status="done")), "has the status"),
        (_profile(_row(), _row()), "more than once"),
        (_profile(_row(checker_rows="F38")), "checker_rows must be a list"),
        (_profile(_row(evidence_artifacts={})), "evidence_artifacts must be a list"),
        (_profile(_row(evidence_artifacts=[{"path": "a"}])), "exactly path and sha256"),
        (_profile(_row(evidence_artifacts=[{"path": " ", "sha256": DIGEST}])), "without a path"),
        (
            _profile(_row(evidence_artifacts=[{"path": "a", "sha256": DIGEST}] * 2)),
            "names artefact 'a' twice",
        ),
        (
            _profile(_row(evidence_artifacts=[{"path": "a", "sha256": "A" * 64}])),
            "artefact sha256",
        ),
        (_profile(_row(evidence_sha256="short")), "evidence_sha256 must be"),
        (_profile(_row(public_ci_run_url=" ")), "public_ci_run_url must be"),
        (_profile(_row(), repository=1), "repository must be a string"),
        (_profile(_row(), commit_sha=1), "commit_sha must be a string"),
    ],
)
def test_malformed_profiles_are_refused(data: bytes, message: str) -> None:
    """Refuse a malformed profile instead of dropping the rows it cannot read."""
    with pytest.raises(ValueError, match=message):
        parse_standards_profile(data, KNOWN)


def _mapping(**changes: Any) -> dict[str, Any]:
    """Return a complete practice-mapping record with ``changes``."""
    return {
        "schema_version": "rigor.practice-mapping.v1",
        "standard_id": "demo-badged",
        "edition_or_version": "2024",
        "repository": "demo",
        "practice_set_sha256": DIGEST,
        "practices": [
            {
                "practice_id": "basics",
                "outcome": "met",
                "evidence": [{"reference": "SECURITY.md", "sha256": DIGEST}],
            }
        ],
        **changes,
    }


def test_a_mapping_record_is_identified_by_its_exact_bytes() -> None:
    """Read the standard and repository a mapping names, and its file digest."""
    data = json.dumps(_mapping()).encode()
    mapping = parse_practice_mapping(data)
    assert (mapping.standard_id, mapping.repository) == ("demo-badged", "demo")
    assert mapping.sha256 == hashlib.sha256(data).hexdigest()


def _practice(**changes: Any) -> list[dict[str, Any]]:
    """Return one practice with ``changes``."""
    return [
        {
            "practice_id": "basics",
            "outcome": "met",
            "evidence": [{"reference": "x", "sha256": DIGEST}],
        }
        | changes
    ]


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "must hold exactly"),
        (_mapping(extra=1), "must hold exactly"),
        (_mapping(schema_version="other"), "must be rigor.practice-mapping.v1"),
        (_mapping(standard_id=""), "standard_id must be"),
        (_mapping(practice_set_sha256="x"), "practice_set_sha256 must be"),
        (_mapping(practices=[]), "at least one practice"),
        (_mapping(practices=[{"practice_id": "a"}]), "exactly practice_id, outcome and evidence"),
        (_mapping(practices=_practice() * 2), "distinct non-empty"),
        (_mapping(practices=_practice(outcome="")), "has no outcome"),
        (_mapping(practices=_practice(evidence=[])), "cites no evidence"),
        (
            _mapping(practices=_practice(evidence=[{"reference": "x"}])),
            "needs reference and sha256",
        ),
        (
            _mapping(practices=_practice(evidence=[{"reference": "", "sha256": DIGEST}])),
            "names no reference",
        ),
        (
            _mapping(practices=_practice(evidence=[{"reference": "x", "sha256": "y"}])),
            "evidence sha256",
        ),
    ],
)
def test_malformed_mappings_are_refused(document: object, message: str) -> None:
    """Refuse a mapping record that is not the provisional schema exactly."""
    with pytest.raises(ValueError, match=message):
        parse_practice_mapping(json.dumps(document).encode())


def _evidence_map(**changes: Any) -> bytes:
    """Return the bytes of an evidence map with ``changes``."""
    document = {
        "schema_version": "rigor.standards-evidence-map.v1",
        "source": "a synthetic map",
        "checker_rows": {"demo-licensing": ["F38"]},
        "framework_standard_ids": ["demo-badged"],
        "badge_levels": {"demo-badged": ["bronze", "silver"]},
        **changes,
    }
    return json.dumps(document).encode()


def test_an_evidence_map_is_read_when_it_has_the_expected_digest() -> None:
    """Read the rows, frameworks and badge levels of a map with the expected digest."""
    data = _evidence_map()
    evidence_map = parse_evidence_map(data, expected_sha256=hashlib.sha256(data).hexdigest())
    assert evidence_map.checker_rows == {"demo-licensing": ("F38",)}
    assert evidence_map.frameworks == frozenset({"demo-badged"})
    assert evidence_map.badge_levels == {"demo-badged": frozenset({"bronze", "silver"})}
    with pytest.raises(ValueError, match="has SHA-256"):
        parse_evidence_map(data, expected_sha256=DIGEST)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"[]", "must hold exactly"),
        (_evidence_map(extra=1), "must hold exactly"),
        (_evidence_map(schema_version="other"), "must be rigor.standards-evidence-map.v1"),
        (_evidence_map(source=""), "names no source"),
        (_evidence_map(checker_rows=[]), "checker_rows must be an object"),
        (_evidence_map(checker_rows={"demo-licensing": "F38"}), "must be a list of names"),
        (_evidence_map(framework_standard_ids=["a", "a"]), "repeats a name"),
        (_evidence_map(badge_levels={"demo-badged": [""]}), "must be a list of names"),
    ],
)
def test_malformed_evidence_maps_are_refused(data: bytes, message: str) -> None:
    """Refuse an evidence map that is not the schema exactly."""
    with pytest.raises(ValueError, match=message):
        parse_evidence_map(data, expected_sha256=hashlib.sha256(data).hexdigest())

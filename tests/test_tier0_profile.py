# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 profile loader tests
"""Verify that the profile is read only at its pinned digest and in exact form."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from rigor_foundry.tier0_profile import (
    PINNED_PROFILE_REVISION,
    PINNED_PROFILE_SHA256,
    STATUSES,
    ProfileError,
    load_tier0_profile,
    parse_tier0_profile,
)


def _row(row_id: str) -> dict[str, Any]:
    """Return one well-formed practice row."""
    return {
        "id": row_id,
        "practice": f"practice {row_id}",
        "stage": row_id[0],
        "phase": "local_scaffold",
        "applicability": "all",
        "marker": "tracked files",
        "status": "decided",
        "source": "r3",
        "amendments": [],
    }


def _document(**changes: Any) -> dict[str, Any]:
    """Return a well-formed two-row profile document with ``changes`` applied."""
    document: dict[str, Any] = {
        "revision": "test-v1",
        "checker_statuses": list(STATUSES),
        "practice_row_count": 2,
        "practice_rows": [_row("F01"), _row("C01")],
    }
    document.update(changes)
    return document


def _bytes(document: object) -> bytes:
    """Return the canonical bytes of ``document``."""
    return json.dumps(document).encode("utf-8")


def _parse(data: bytes) -> object:
    """Parse ``data`` against its own digest, so only the structure is under test."""
    return parse_tier0_profile(data, expected_sha256=hashlib.sha256(data).hexdigest())


def test_the_pinned_digest_is_a_sha256_hex_digest() -> None:
    """The pinned digest names exactly one profile revision's bytes."""
    assert len(PINNED_PROFILE_SHA256) == 64
    assert set(PINNED_PROFILE_SHA256) <= set("0123456789abcdef")


def test_a_well_formed_profile_is_read_in_profile_order() -> None:
    """Rows keep profile order and the profile records its revision and digest."""
    data = _bytes(_document())
    profile = parse_tier0_profile(data, expected_sha256=hashlib.sha256(data).hexdigest())
    assert profile.revision == "test-v1"
    assert profile.sha256 == hashlib.sha256(data).hexdigest()
    assert profile.row_ids == ("F01", "C01")
    assert profile.rows[0].practice == "practice F01"
    assert profile.rows[1].stage == "C"


def test_bytes_with_another_digest_are_refused() -> None:
    """Any byte change, even one that keeps the JSON valid, is refused.

    The message names the revision that belongs to the pinned digest, and only to that one.
    """
    data = _bytes(_document())
    with pytest.raises(ProfileError) as refused:
        parse_tier0_profile(data)
    digest = hashlib.sha256(data).hexdigest()
    assert str(refused.value) == (
        f"profile digest {digest} differs from the pinned {PINNED_PROFILE_SHA256} "
        f"of revision {PINNED_PROFILE_REVISION}"
    )
    with pytest.raises(ProfileError, match=f"^profile digest {digest} .* pinned {'0' * 64}$"):
        parse_tier0_profile(data, expected_sha256="0" * 64)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"\xff\xfe not utf-8", "not UTF-8 JSON"),
        (b"{not json", "not UTF-8 JSON"),
        (_bytes(["a", "list"]), "not a JSON object"),
        (_bytes(_document(revision="")), "lacks a revision"),
        (_bytes(_document(checker_statuses=["y", "gap"])), "checker statuses differ"),
        (_bytes(_document(practice_rows={"F01": {}})), "lacks a practice_rows list"),
        (_bytes(_document(practice_row_count=3)), "practice_row_count differs"),
        (_bytes(_document(practice_row_count=True)), "not a positive integer"),
        (_bytes(_document(practice_row_count=0, practice_rows=[])), "not a positive integer"),
        (_bytes(_document(practice_row_count="2")), "not a positive integer"),
        (_bytes(_document(practice_rows=["F01", _row("C01")])), "row 0 is not an object"),
        (
            _bytes(_document(practice_rows=[_row("F01"), {**_row("C01"), "marker": ""}])),
            "row 1 lacks a non-empty string 'marker'",
        ),
        (
            _bytes(_document(practice_rows=[_row("F01"), {**_row("C01"), "phase": 7}])),
            "row 1 lacks a non-empty string 'phase'",
        ),
        (_bytes(_document(practice_rows=[_row("F01"), _row("X01")])), "malformed id 'X01'"),
        (_bytes(_document(practice_rows=[_row("F01"), _row("F1")])), "malformed id 'F1'"),
        (_bytes(_document(practice_rows=[_row("F01"), _row("F01")])), "row ids repeat"),
    ],
)
def test_malformed_profiles_are_refused(data: bytes, message: str) -> None:
    """Each structural defect is one refusal naming the defect."""
    with pytest.raises(ProfileError, match=message):
        _parse(data)


def test_load_reads_the_named_path(tmp_path: Path) -> None:
    """The loader reads the caller's path and applies the same checks."""
    data = _bytes(_document())
    path = tmp_path / "profile.json"
    path.write_bytes(data)
    profile = load_tier0_profile(path, expected_sha256=hashlib.sha256(data).hexdigest())
    assert profile.row_ids == ("F01", "C01")
    with pytest.raises(ProfileError, match="differs from the pinned"):
        load_tier0_profile(path)


def test_an_unreadable_path_is_refused(tmp_path: Path) -> None:
    """A missing profile is a refusal, not an empty profile."""
    with pytest.raises(ProfileError, match="cannot be read"):
        load_tier0_profile(tmp_path / "absent.json")

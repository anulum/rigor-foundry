# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — generation documents and the RIGOR checkout, read on their own
"""Read surface inventories, pair generation records with pins and name RIGOR's checkout.

These tests need no rendered release: each one gives a document, a pin list or a real
Git checkout, and checks what RIGOR reads or refuses.
"""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_generation import (
    SURFACE_INVENTORY_SCHEMA,
    GenerationRecordError,
    pair_records,
    parse_surface_inventory,
)
from rigor_foundry.standards_surfaces import rigor_checkout_revision


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _digest(data: bytes) -> str:
    """Return the SHA-256 of bytes."""
    return hashlib.sha256(data).hexdigest()


def test_pins_pair_one_to_one_by_digest() -> None:
    """Pair each pin with exactly one record, and refuse orphans, repeats and identical records."""
    one, two = b'{"a":1}', b'{"a":2}'
    assert pair_records([one, two], [_digest(two)]) == ((one, False), (two, True))
    for records, pins, message in (
        ([one, one], [], "same bytes"),
        ([one], [_digest(one), _digest(one)], "given twice"),
        ([one], [_digest(two)], "name no supplied record"),
    ):
        with pytest.raises(GenerationRecordError, match=message):
            pair_records(records, pins)


def _inventory_with(change: dict[str, Any]) -> bytes:
    """Return an inventory document with one change."""
    document: dict[str, Any] = {
        "schema_version": SURFACE_INVENTORY_SCHEMA,
        "repository": "demo",
        "commit_sha": "a" * 40,
        "entries": [{"path": "a.md", "kind": "tracked-generated", "sha256": "0" * 64}],
    }
    document.update(change)
    return json.dumps(document).encode()


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"{", "surface inventory"),
        (b'{"a":1,"a":2}', "repeats"),
        (_inventory_with({"extra": 1}), "exactly"),
        (_inventory_with({"schema_version": "x"}), "schema must be"),
        (_inventory_with({"entries": []}), "non-empty list"),
        (_inventory_with({"entries": [{"path": "a"}]}), "a path, a kind and a sha256"),
        (
            _inventory_with(
                {
                    "entries": [
                        {
                            "path": "a",
                            "path_bytes": "61",
                            "kind": "tracked-generated",
                            "sha256": "0" * 64,
                        }
                    ]
                }
            ),
            "exactly one of path",
        ),
        (
            _inventory_with({"entries": [{"path": "a", "kind": "other", "sha256": "0" * 64}]}),
            "is not one of",
        ),
        (
            _inventory_with(
                {"entries": [{"path_bytes": "6", "kind": "tracked-generated", "sha256": "0" * 64}]}
            ),
            "path_bytes is malformed",
        ),
        (
            _inventory_with(
                {"entries": [{"path": "a", "kind": "tracked-generated", "sha256": "z"}]}
            ),
            "sha256 is malformed",
        ),
        (
            _inventory_with(
                {"entries": [{"path": "a", "kind": "external-page", "sha256": "0" * 64}] * 2}
            ),
            "one path twice",
        ),
        (_inventory_with({"commit_sha": "x"}), "commit is malformed"),
    ],
)
def test_a_malformed_inventory_is_refused(data: bytes, message: str) -> None:
    """Refuse every malformed inventory."""
    with pytest.raises(GenerationRecordError, match=message):
        parse_surface_inventory(data)


def test_an_inventory_path_given_as_bytes_names_the_exact_path() -> None:
    """Read a path that is not UTF-8 from the hexadecimal of its bytes."""
    data = _inventory_with(
        {"entries": [{"path_bytes": "61ff", "kind": "tracked-generated", "sha256": "0" * 64}]}
    )
    assert parse_surface_inventory(data).entries[0].path == "a\udcff"


def test_the_rigor_checkout_is_named_only_when_clean(tmp_path: Path) -> None:
    """Name the commit of a clean checkout, and refuse a dirty one, an empty one and no checkout."""
    repository = GitRepository.create(tmp_path / "rigor")
    assert rigor_checkout_revision(repository.root, _runner())[0] is None
    repository.write_bytes("a.py", b"x = 1\n")
    head = repository.commit()
    assert rigor_checkout_revision(repository.root, _runner()) == (head, "")
    repository.write_bytes("b.py", b"y = 1\n")
    assert rigor_checkout_revision(repository.root, _runner())[0] is None
    (repository.root / "b.py").unlink()
    repository.write_bytes("a.py", b"x = 2\n")
    commit, reason = rigor_checkout_revision(repository.root, _runner())
    assert (commit, reason) == (None, "RIGOR's checkout has no commit or has uncommitted changes")
    assert rigor_checkout_revision(tmp_path, _runner()) == (
        None,
        "RIGOR is not running from a Git checkout",
    )

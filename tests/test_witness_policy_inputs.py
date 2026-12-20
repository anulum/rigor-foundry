# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — offline witness policy input bound tests

"""Hold boundary payloads to the journal, position, leaf and schema bounds."""

from __future__ import annotations

import pytest

from rigor_foundry import witness_policy_inputs as inputs
from rigor_foundry.jcs import canonical_json_bytes

DIGEST = "ab" * 32


def payload(**change: object) -> bytes:
    """Return a canonical anchor payload with optional member changes."""
    value: dict[str, object] = {
        "destinations_sha256": "2" * 64,
        "epoch": 1,
        "first": 1,
        "interval_root": "3" * 64,
        "journal_instance": "EXAMPLE-ONLY",
        "leaf": "uwg.event.v1.jcs-sha256",
        "namespaces": ["ABC"],
        "policy_sha256": DIGEST,
        "previous_sha256": DIGEST,
        "root": "3" * 64,
        "schema": "uwg.anchor.v1",
        "seq": 3,
    }
    value.update(change)
    return canonical_json_bytes(value)


@pytest.mark.parametrize("journal", ["A", "A" * 128, "!~", "EXAMPLE-ONLY"])
def test_journal_names_within_bounds_parse(journal: str) -> None:
    """Accept 1 to 128 bytes of printable ASCII without spaces, compared exactly."""
    assert inputs.parse_payload(payload(journal_instance=journal), "offered").journal == journal


@pytest.mark.parametrize("journal", ["", "A" * 129, "a b", "a\tb", "café", 7, None])
def test_journal_names_out_of_bounds_are_malformed(journal: object) -> None:
    """Refuse an empty, overlong, spaced, tabbed, non-ASCII or non-text journal name."""
    with pytest.raises(inputs.WitnessPolicyError, match="offered-malformed"):
        inputs.parse_payload(payload(journal_instance=journal), "offered")


@pytest.mark.parametrize("epoch", [1, 2**53 - 1])
def test_epochs_within_bounds_parse(epoch: int) -> None:
    """Accept an exact integer epoch from 1 to 2**53 - 1."""
    assert inputs.parse_payload(payload(epoch=epoch), "prior").epoch == epoch


@pytest.mark.parametrize(
    "change",
    [
        {"epoch": 0},
        {"epoch": True},
        {"epoch": 1.5},
        {"first": 0},
        {"seq": 0},
        {"seq": True},
        {"first": True, "seq": 1},
        {"first": 4, "seq": 3},
        {"leaf": "uwg.event.v2.jcs-sha256"},
        {"previous_sha256": DIGEST.upper()},
    ],
)
def test_out_of_bound_members_are_malformed(change: dict[str, object]) -> None:
    """Refuse a zero, boolean or fractional epoch, a bad position, an empty interval, a leaf."""
    with pytest.raises(inputs.WitnessPolicyError, match="prior-malformed"):
        inputs.parse_payload(payload(**change), "prior")


def test_an_epoch_beyond_i_json_cannot_be_canonical() -> None:
    """Refuse an epoch of 2**53 already as unreadable canonical input."""
    data = payload().replace(b'"epoch":1', b'"epoch":9007199254740992')
    with pytest.raises(inputs.WitnessPolicyError, match="offered-unreadable"):
        inputs.parse_payload(data, "offered")


def test_schemas() -> None:
    """Parse both payload schemas, refuse genesis objects and any other schema."""
    assert inputs.parse_payload(payload(), "offered").schema == "uwg.anchor.v1"
    draft = payload(schema="uwg.witness.draft1")
    assert inputs.parse_payload(draft, "offered").schema == "uwg.witness.draft1"
    for genesis in ("uwg.genesis.v1", "uwg.genesis.draft1"):
        with pytest.raises(inputs.WitnessPolicyError, match="prior-genesis-unsupported"):
            inputs.parse_payload(payload(schema=genesis), "prior")
    with pytest.raises(inputs.WitnessPolicyError, match="prior-schema"):
        inputs.parse_payload(payload(schema="uwg.anchor.v2"), "prior")


def test_predicates() -> None:
    """Keep the digest, journal and position predicates exact on their types."""
    assert inputs.is_digest(DIGEST) and not inputs.is_digest(DIGEST + "1")
    assert inputs.is_journal("A") and not inputs.is_journal(b"A")
    assert inputs.is_position(1) and not inputs.is_position(True)
    assert not inputs.is_position(2**53)

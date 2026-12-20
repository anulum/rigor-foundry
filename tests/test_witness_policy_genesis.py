# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — offline witness first boundary tests

"""Exercise the first-boundary verdict on the synthetic genesis vector."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import replace

import pytest

from rigor_foundry import witness_policy_genesis as genesis
from rigor_foundry.jcs import canonical_json_bytes
from rigor_foundry.witness_policy_inputs import canonical_value

# The synthetic genesis vector of the first-anchor proposal: example bytes, never a real journal.
GENESIS = (
    b'{"epoch":1,"journal_instance":"EXAMPLE-ONLY",'
    b'"leaf":"uwg.event.v1.jcs-sha256","schema":"uwg.genesis.v1"}'
)
GENESIS_SHA256 = "ba9934af313c06d13fb65b469d6f4fb81cc7044f73b3aac06a0c4571ca2803cb"
PROFILE = {
    "host_proof": "local_only",
    "placement": "local",
    "service_key": "software",
    "witness_key": "software",
}
POLICY = "14a3a33532dbf9cd217f357f3b9553aa1e59d8a465433594ab6b08000dff3a96"
OTHER = {**PROFILE, "witness_key": "hardware"}
OTHER_POLICY = hashlib.sha256(canonical_json_bytes(OTHER)).hexdigest()
REGISTRY = canonical_json_bytes([POLICY])
REGISTRY_SHA256 = "f21b0667fa3d2fd039c62deb46c3330c0aa1a5d3cc9fa26705cc588f96299b60"
ZERO = "0" * 64


def config(**change: object) -> bytes:
    """Return a canonical synthetic genesis configuration."""
    value: dict[str, object] = {
        "genesis_sha256": GENESIS_SHA256,
        "policy_sha256": POLICY,
        "registry_sha256": REGISTRY_SHA256,
        "schema": "uwg.genesis-config.v1",
    }
    value.update(change)
    return canonical_json_bytes(value)


def anchor(**change: object) -> bytes:
    """Return a canonical first anchor payload continuing the synthetic genesis."""
    value: dict[str, object] = {
        "destinations_sha256": "2" * 64,
        "epoch": 1,
        "first": 1,
        "interval_root": "3" * 64,
        "journal_instance": "EXAMPLE-ONLY",
        "leaf": "uwg.event.v1.jcs-sha256",
        "namespaces": ["ABC"],
        "policy_sha256": POLICY,
        "previous_sha256": GENESIS_SHA256,
        "root": "3" * 64,
        "schema": "uwg.anchor.v1",
        "seq": 3,
    }
    value.update(change)
    return canonical_json_bytes(value)


def genesis_bytes(**change: object) -> bytes:
    """Return a canonical genesis with optional member changes."""
    value: dict[str, object] = {
        "epoch": 1,
        "journal_instance": "EXAMPLE-ONLY",
        "leaf": "uwg.event.v1.jcs-sha256",
        "schema": "uwg.genesis.v1",
    }
    value.update(change)
    return canonical_json_bytes(value)


BASE = genesis.WitnessGenesisInputs(
    genesis=GENESIS,
    config=config(),
    offered=anchor(),
    profile=canonical_json_bytes(PROFILE),
    registry=REGISTRY,
    registry_sha256=REGISTRY_SHA256,
)


def verdict(inputs: genesis.WitnessGenesisInputs) -> tuple[str, tuple[str, ...]]:
    """Assess and return the verdict with its reasons, checking the approvals label."""
    result = genesis.assess_witness_genesis(inputs)
    assert result.approvals == "structural-unverified"
    return result.verdict, result.reasons


def test_the_synthetic_vector_reproduces() -> None:
    """Reproduce the genesis, profile and list digests of the proposal."""
    assert canonical_json_bytes(canonical_value(GENESIS, "genesis")) == GENESIS
    assert hashlib.sha256(GENESIS).hexdigest() == GENESIS_SHA256
    assert hashlib.sha256(canonical_json_bytes(PROFILE)).hexdigest() == POLICY
    assert hashlib.sha256(REGISTRY).hexdigest() == REGISTRY_SHA256


def test_only_the_exact_first_anchor_is_unchanged() -> None:
    """Report structural UNCHANGED for the exact case, labelled as an anchor."""
    result = genesis.assess_witness_genesis(BASE)
    assert (result.verdict, result.reasons, result.schema) == ("UNCHANGED", (), "uwg.anchor.v1")


Change = Callable[[genesis.WitnessGenesisInputs], genesis.WitnessGenesisInputs]


@pytest.mark.parametrize(
    ("change", "reasons"),
    [
        (lambda b: replace(b, genesis=None, config=None), ("genesis-missing", "config-missing")),
        (lambda b: replace(b, genesis=None), ("genesis-missing",)),
        (lambda b: replace(b, genesis=b"{"), ("genesis-unreadable",)),
        (lambda b: replace(b, genesis=GENESIS.replace(b",", b", ", 1)), ("genesis-noncanonical",)),
        (
            lambda b: replace(b, genesis=genesis_bytes(schema="uwg.genesis.draft1")),
            ("prior-genesis-draft",),
        ),
        (lambda b: replace(b, genesis=b"[]"), ("genesis-malformed",)),
        (lambda b: replace(b, config=b"{"), ("config-unreadable",)),
        (lambda b: replace(b, config=config().replace(b",", b", ", 1)), ("config-noncanonical",)),
        (lambda b: replace(b, config=config(note="x")), ("config-malformed",)),
        (lambda b: replace(b, config=config(policy_sha256=POLICY.upper())), ("config-malformed",)),
        (lambda b: replace(b, config=config(genesis_sha256="x")), ("config-malformed",)),
        (lambda b: replace(b, config=config(registry_sha256="x")), ("config-malformed",)),
        (
            lambda b: replace(b, config=config(schema="uwg.genesis-config.v2")),
            ("config-malformed",),
        ),
        (lambda b: replace(b, config=config(genesis_sha256=ZERO)), ("config-genesis-mismatch",)),
        (lambda b: replace(b, config=config(registry_sha256=ZERO)), ("config-registry-mismatch",)),
        (
            lambda b: replace(b, registry_sha256=ZERO),
            ("registry-pin-mismatch", "config-registry-mismatch"),
        ),
        (
            lambda b: replace(
                b, config=config(policy_sha256=OTHER_POLICY), profile=canonical_json_bytes(OTHER)
            ),
            ("genesis-policy-unlisted",),
        ),
        (lambda b: replace(b, profile=canonical_json_bytes(OTHER)), ("new-profile-mismatch",)),
        (lambda b: replace(b, profile=b"[]"), ("new-profile-malformed",)),
        (lambda b: replace(b, offered=anchor(schema="uwg.witness.draft1")), ("offered-schema",)),
        (lambda b: replace(b, offered=anchor(first=4)), ("offered-malformed",)),
        (lambda b: replace(b, transition=b"{}"), ("genesis-approval-supplied",)),
        (lambda b: replace(b, owner_approval=b"{}"), ("genesis-approval-supplied",)),
    ],
)
def test_unassessed_reasons(change: Change, reasons: tuple[str, ...]) -> None:
    """Report every missing, malformed, draft, disagreeing or supplied input."""
    assert verdict(change(BASE)) == ("UNASSESSED", reasons)


@pytest.mark.parametrize(
    "change",
    [
        {"schema": "uwg.genesis.v2"},
        {"leaf": "uwg.event.v2.jcs-sha256"},
        {"note": "x"},
        {"journal_instance": ""},
        {"journal_instance": "A" * 129},
        {"journal_instance": "a b"},
        {"journal_instance": "café"},
        {"epoch": 0},
        {"epoch": True},
    ],
)
def test_the_genesis_itself_is_bounded(change: dict[str, object]) -> None:
    """Hold the genesis to its closed members, leaf, journal and epoch bounds."""
    assert verdict(replace(BASE, genesis=genesis_bytes(**change))) == (
        "UNASSESSED",
        ("genesis-malformed",),
    )


def test_wrong_prior_on_any_break_of_continuity() -> None:
    """Refuse a first anchor citing another prior, journal, epoch or first position."""
    for change, code in (
        ({"previous_sha256": ZERO}, "prior-digest-mismatch"),
        ({"journal_instance": "EXAMPLE-TWO"}, "journal-changed"),
        ({"epoch": 2}, "epoch-changed"),
        ({"first": 2}, "first-not-one"),
    ):
        assert verdict(replace(BASE, offered=anchor(**change))) == ("WRONG_PRIOR", (code,))
    both = anchor(previous_sha256=ZERO, first=2)
    assert verdict(replace(BASE, offered=both)) == (
        "WRONG_PRIOR",
        ("prior-digest-mismatch", "first-not-one"),
    )


def test_a_first_boundary_policy_change_is_never_cured() -> None:
    """Refuse another offered policy, and refuse any approval offered to cure it."""
    changed = replace(BASE, offered=anchor(policy_sha256=OTHER_POLICY))
    assert verdict(changed) == ("NO_TRANSITION", ("genesis-policy-change",))
    cured = replace(changed, transition=b"{}", owner_approval=b"{}")
    assert verdict(cured) == ("UNASSESSED", ("genesis-approval-supplied",))


def test_unassessed_takes_precedence_over_wrong_prior() -> None:
    """Report an unassessable input before any break of continuity."""
    broken = replace(BASE, offered=anchor(first=2), registry_sha256=ZERO)
    assert verdict(broken)[0] == "UNASSESSED"

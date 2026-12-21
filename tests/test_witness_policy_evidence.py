# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — offline witness independence and custody evidence tests

"""Exercise the evidence verdict with real Ed25519 and ML-DSA-65 public keys."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import replace
from functools import cache
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from rigor_foundry import witness_policy_evidence as evidence
from rigor_foundry.jcs import canonical_json_bytes

HOST_A = "a" * 64
HOST_B = "b" * 64
DIGEST = "c" * 64


def digest(text: str) -> str:
    """Return a distinct digest for a label."""
    return hashlib.sha256(text.encode()).hexdigest()


def profile(**change: str) -> bytes:
    """Return a canonical profile, the single-host software one by default."""
    value = {
        "host_proof": "local_only",
        "placement": "local",
        "service_key": "software",
        "witness_key": "software",
    }
    value.update(change)
    return canonical_json_bytes(value)


def anchor(policy: bytes, **change: object) -> bytes:
    """Return a canonical anchor payload naming the policy of ``policy``."""
    value: dict[str, object] = {
        "destinations_sha256": "2" * 64,
        "epoch": 1,
        "first": 1,
        "interval_root": "3" * 64,
        "journal_instance": "EXAMPLE-ONLY",
        "leaf": "uwg.event.v1.jcs-sha256",
        "namespaces": ["ABC"],
        "policy_sha256": hashlib.sha256(policy).hexdigest(),
        "previous_sha256": "4" * 64,
        "root": "3" * 64,
        "schema": "uwg.anchor.v1",
        "seq": 3,
    }
    value.update(change)
    return canonical_json_bytes(value)


@cache
def components(label: str) -> tuple[bytes, bytes]:
    """Return a fresh, cached pair of raw public components for a label."""
    ed = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ml = MLDSA65PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return ed, ml


def keys(role: str) -> evidence.RoleKeys:
    """Return well-formed verified keys of one role."""
    ed, ml = components(role)
    return evidence.RoleKeys(
        role=role,
        stem=f"gotm:key:{role}:e1:{digest(role)}",
        ed25519=ed,
        ml_dsa_65=ml,
        epoch=1,
        certificates=(digest(role + "-certificate"),),
        scopes=("ABC/one", "DEF/two"),
        envelope_sha256=digest(role + "-envelope"),
    )


def computation(uid: int, pid: int, host: str = HOST_A) -> evidence.Computation:
    """Return a well-formed computation on one host."""
    return evidence.Computation(
        host_sha256=host,
        uid=uid,
        boot_id="0123456789abcdef0123456789abcdef",
        pid=pid,
        start_ticks=5000,
        implementation_sha256=DIGEST,
        build_sha256=DIGEST,
    )


def inputs(policy: bytes | None = None) -> evidence.WitnessEvidenceInputs:
    """Return complete evidence for one host with separate accounts and software keys."""
    chosen = profile() if policy is None else policy
    return evidence.WitnessEvidenceInputs(
        anchor=anchor(chosen),
        profile=chosen,
        service=computation(1001, 100),
        witness=computation(1002, 200),
        service_keys=keys("uwg_service"),
        witness_keys=keys("uwg_witness"),
        snapshots=tuple(sorted((digest("roots"), digest("revocations")))),
    )


def verdict(value: evidence.WitnessEvidenceInputs) -> tuple[str, tuple[str, ...]]:
    """Assess and return the verdict with its reasons, checking the identities label."""
    result = evidence.assess_witness_evidence(value)
    assert result.identities == "verifier-supplied"
    return result.verdict, result.reasons


def separate(kind: str = "owner_enrolled") -> evidence.WitnessEvidenceInputs:
    """Return complete evidence for two proven hosts."""
    base = inputs(profile(placement="separate", host_proof=kind))
    proofs = ((HOST_A, digest("proof-a")), (HOST_B, digest("proof-b")))
    return replace(
        base,
        witness=computation(1002, 200, HOST_B),
        host_proof=evidence.HostProof(kind, proofs),
    )


def hardware(role: str) -> tuple[evidence.Hardware, ...]:
    """Return hardware records bound to both components of one role."""
    role_keys = keys(role)
    return tuple(
        evidence.Hardware(
            role, name, hashlib.sha256(role_keys.component(name)).hexdigest(), DIGEST
        )
        for name in evidence.ALGORITHMS
    )


def test_one_host_with_separate_accounts_and_software_keys_is_consistent() -> None:
    """Accept the default profile when principals, processes and keys differ."""
    result = evidence.assess_witness_evidence(inputs())
    assert (result.verdict, result.reasons) == ("EVIDENCE_CONSISTENT", ())
    assert result.anchor_id == hashlib.sha256(inputs().anchor).hexdigest()


Change = Callable[[evidence.WitnessEvidenceInputs], evidence.WitnessEvidenceInputs]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda b: replace(b, service=None), "service-missing"),
        (lambda b: replace(b, witness=None), "witness-missing"),
        (lambda b: replace(b, service_keys=None), "service-keys-missing"),
        (lambda b: replace(b, witness_keys=None), "witness-keys-missing"),
        (lambda b: replace(b, service=replace(computation(1, 1), uid=-1)), "service-malformed"),
        (lambda b: replace(b, service=replace(computation(1, 1), uid=2**32)), "service-malformed"),
        (
            lambda b: replace(b, witness=replace(computation(1, 1), boot_id="0" * 31)),
            "witness-malformed",
        ),
        (
            lambda b: replace(b, witness=replace(computation(1, 1), boot_id="A" * 32)),
            "witness-malformed",
        ),
        (lambda b: replace(b, witness=replace(computation(1, 1), pid=0)), "witness-malformed"),
        (lambda b: replace(b, witness=replace(computation(1, 1), pid=2**31)), "witness-malformed"),
        (
            lambda b: replace(b, witness=replace(computation(1, 1), start_ticks=-1)),
            "witness-malformed",
        ),
        (
            lambda b: replace(b, witness=replace(computation(1, 1), host_sha256="x")),
            "witness-malformed",
        ),
        (
            lambda b: replace(b, witness=replace(computation(1, 1), build_sha256="x")),
            "witness-malformed",
        ),
        (
            lambda b: replace(b, witness=replace(computation(1, 1), implementation_sha256="x")),
            "witness-malformed",
        ),
        (lambda b: replace(b, service_keys=keys("uwg_witness")), "service-keys-malformed"),
        (
            lambda b: replace(b, service_keys=replace(keys("uwg_service"), epoch=2)),
            "service-keys-malformed",
        ),
        (
            lambda b: replace(
                b,
                service_keys=replace(
                    keys("uwg_service"), epoch=0, stem="gotm:key:uwg_service:e0:" + DIGEST
                ),
            ),
            "service-keys-malformed",
        ),
        (
            lambda b: replace(
                b, service_keys=replace(keys("uwg_service"), stem="gotm:key:uwg_service:e1:x")
            ),
            "service-keys-malformed",
        ),
        (
            lambda b: replace(b, service_keys=replace(keys("uwg_service"), ed25519=b"\0" * 31)),
            "service-keys-malformed",
        ),
        (
            lambda b: replace(b, witness_keys=replace(keys("uwg_witness"), ml_dsa_65=b"\0" * 32)),
            "witness-keys-malformed",
        ),
        (
            lambda b: replace(b, witness_keys=replace(keys("uwg_witness"), certificates=())),
            "witness-keys-malformed",
        ),
        (
            lambda b: replace(
                b, witness_keys=replace(keys("uwg_witness"), certificates=(DIGEST, "a" * 64))
            ),
            "witness-keys-malformed",
        ),
        (
            lambda b: replace(b, witness_keys=replace(keys("uwg_witness"), scopes=("ABC one",))),
            "witness-keys-malformed",
        ),
        (
            lambda b: replace(b, witness_keys=replace(keys("uwg_witness"), scopes=("B", "A"))),
            "witness-keys-malformed",
        ),
        (
            lambda b: replace(b, witness_keys=replace(keys("uwg_witness"), envelope_sha256="x")),
            "witness-keys-malformed",
        ),
        (
            lambda b: replace(b, hardware=(evidence.Hardware("root", "ed25519", DIGEST, DIGEST),)),
            "hardware-malformed",
        ),
        (
            lambda b: replace(
                b, hardware=(evidence.Hardware("uwg_service", "rsa", DIGEST, DIGEST),)
            ),
            "hardware-malformed",
        ),
        (
            lambda b: replace(
                b, hardware=(evidence.Hardware("uwg_service", "ed25519", "x", DIGEST),)
            ),
            "hardware-malformed",
        ),
        (
            lambda b: replace(
                b, hardware=(evidence.Hardware("uwg_service", "ed25519", DIGEST, "x"),)
            ),
            "hardware-malformed",
        ),
        (lambda b: replace(b, hardware=hardware("uwg_service")[:1] * 2), "hardware-malformed"),
        (
            lambda b: replace(b, host_proof=evidence.HostProof("rumoured", ((HOST_A, DIGEST),))),
            "host-proof-malformed",
        ),
        (
            lambda b: replace(b, host_proof=evidence.HostProof("attested", ())),
            "host-proof-malformed",
        ),
        (
            lambda b: replace(
                b, host_proof=evidence.HostProof("attested", ((HOST_B, DIGEST), (HOST_A, DIGEST)))
            ),
            "host-proof-malformed",
        ),
        (
            lambda b: replace(
                b,
                host_proof=evidence.HostProof("attested", ((HOST_A, DIGEST), (HOST_A, "d" * 64))),
            ),
            "host-proof-malformed",
        ),
        (
            lambda b: replace(b, host_proof=evidence.HostProof("attested", ((HOST_A, "x"),))),
            "host-proof-malformed",
        ),
        (lambda b: replace(b, snapshots=()), "snapshots-malformed"),
        (lambda b: replace(b, snapshots=(DIGEST, DIGEST)), "snapshots-malformed"),
        (lambda b: replace(b, witness=replace(computation(1, 1), pid=True)), "witness-malformed"),
        (
            lambda b: replace(b, service_keys=replace(keys("uwg_service"), role="uwg_witness")),
            "service-keys-malformed",
        ),
        (
            lambda b: replace(b, service_keys=replace(keys("uwg_service"), stem=DIGEST)),
            "service-keys-malformed",
        ),
        (lambda b: replace(b, snapshots=(DIGEST, "a" * 64)), "snapshots-malformed"),
        (lambda b: replace(b, snapshots=("x",)), "snapshots-malformed"),
        (
            lambda b: replace(b, anchor=anchor(b.profile, schema="uwg.witness.draft1")),
            "anchor-schema",
        ),
        (
            lambda b: replace(b, profile=profile(witness_key="hardware")),
            "profile-not-anchor-policy",
        ),
        (lambda b: replace(b, profile=b"[]"), "new-profile-malformed"),
        (
            lambda b: replace(b, witness_keys=replace(keys("uwg_witness"), scopes=("ABC/one",))),
            "scope-sets-differ",
        ),
        (
            lambda b: replace(b, witness=computation(1002, 200, HOST_B)),
            "host-placement-inconsistent",
        ),
    ],
)
def test_unassessed_reasons(change: Change, reason: str) -> None:
    """Report missing, malformed and inconsistent evidence before any other verdict."""
    result = verdict(change(inputs()))
    assert result == ("UNASSESSED", (reason,))


def test_an_unreadable_anchor_has_no_identifier() -> None:
    """Report an unreadable anchor and name no anchor identifier."""
    result = evidence.assess_witness_evidence(replace(inputs(), anchor=b"{"))
    assert (result.verdict, result.reasons, result.anchor_id) == (
        "UNASSESSED",
        ("anchor-unreadable",),
        None,
    )


def test_a_malformed_host_pair_is_refused() -> None:
    """Refuse a host proof whose pair is not two digests."""
    pair: Any = (HOST_A,)
    malformed = replace(inputs(), host_proof=evidence.HostProof("attested", (pair,)))
    assert verdict(malformed) == ("UNASSESSED", ("host-proof-malformed",))


@pytest.mark.parametrize(
    ("change", "reasons"),
    [
        (lambda b: replace(b, witness=replace(computation(1001, 200))), ("same-principal",)),
        (lambda b: replace(b, witness=replace(computation(1002, 100))), ("same-process",)),
        (
            lambda b: replace(
                b, witness_keys=replace(keys("uwg_witness"), ed25519=keys("uwg_service").ed25519)
            ),
            ("shared-key-component",),
        ),
        (
            lambda b: replace(
                b,
                witness_keys=replace(keys("uwg_witness"), ml_dsa_65=keys("uwg_service").ml_dsa_65),
            ),
            ("shared-key-component",),
        ),
        (
            lambda b: replace(
                b,
                witness_keys=replace(
                    keys("uwg_witness"), envelope_sha256=keys("uwg_service").envelope_sha256
                ),
            ),
            ("same-envelope",),
        ),
        (
            lambda b: replace(b, witness=computation(1001, 100)),
            ("same-principal", "same-process"),
        ),
    ],
)
def test_one_principal_process_or_key_serving_both_roles(
    change: Change, reasons: tuple[str, ...]
) -> None:
    """Refuse shared principals, process instances, key components and envelopes."""
    assert verdict(change(inputs())) == ("VERIFIER_NOT_INDEPENDENT", reasons)


def test_equal_users_on_two_hosts_are_different_principals() -> None:
    """Treat the same user identifier on two proven hosts as two principals."""
    proven = separate()
    assert verdict(replace(proven, witness=computation(1001, 200, HOST_B))) == (
        "EVIDENCE_CONSISTENT",
        (),
    )


def test_host_proof_claims_need_their_evidence() -> None:
    """Refuse a separate placement on one host and any unproven host claim."""
    proven = separate()
    assert verdict(proven) == ("EVIDENCE_CONSISTENT", ())
    one_host = replace(proven, witness=computation(1002, 200))
    assert verdict(one_host) == (
        "HOST_PROOF_MISSING",
        ("separate-same-host", "host-proof-uncovered"),
    )
    assert verdict(replace(proven, host_proof=None)) == (
        "HOST_PROOF_MISSING",
        ("host-proof-absent",),
    )
    wrong_kind = replace(
        proven,
        host_proof=evidence.HostProof(
            "attested", proven.host_proof.proofs if proven.host_proof else ()
        ),
    )
    assert verdict(wrong_kind) == ("HOST_PROOF_MISSING", ("host-proof-absent",))
    partial = replace(proven, host_proof=evidence.HostProof("owner_enrolled", ((HOST_A, DIGEST),)))
    assert verdict(partial) == ("HOST_PROOF_MISSING", ("host-proof-uncovered",))
    attested_local = replace(
        inputs(profile(host_proof="attested")),
        host_proof=evidence.HostProof("attested", ((HOST_A, DIGEST),)),
    )
    assert verdict(attested_local) == ("EVIDENCE_CONSISTENT", ())


def test_a_separate_placement_without_host_proof_is_refused() -> None:
    """Refuse separate placement with local-only host proof, as the delta names it."""
    claimed = replace(separate(), profile=profile(placement="separate"))
    claimed = replace(claimed, anchor=anchor(claimed.profile), host_proof=None)
    assert verdict(claimed) == ("HOST_PROOF_MISSING", ("separate-local-only",))


def test_hardware_custody_needs_records_bound_to_the_exact_keys() -> None:
    """Refuse claimed hardware without bound records, and stray records for software keys."""
    claimed = inputs(profile(service_key="hardware"))
    assert verdict(claimed) == (
        "HARDWARE_UNPROVEN",
        ("uwg_service-ed25519-unproven", "uwg_service-ml-dsa-65-unproven"),
    )
    assert verdict(replace(claimed, hardware=hardware("uwg_service"))) == (
        "EVIDENCE_CONSISTENT",
        (),
    )
    other = tuple(replace(item, key_sha256=DIGEST) for item in hardware("uwg_service"))
    assert verdict(replace(claimed, hardware=other))[0] == "HARDWARE_UNPROVEN"
    stray = replace(inputs(), hardware=hardware("uwg_witness"))
    assert verdict(stray) == ("HARDWARE_UNPROVEN", ("hardware-unbound",))
    both = inputs(profile(service_key="hardware", witness_key="hardware"))
    complete = replace(both, hardware=hardware("uwg_service") + hardware("uwg_witness"))
    assert verdict(complete) == ("EVIDENCE_CONSISTENT", ())


def test_verdict_precedence() -> None:
    """Report unassessable evidence first, then dependence, then hosts, then hardware."""
    claimed = inputs(profile(placement="separate", service_key="hardware"))
    shared = replace(claimed, witness=computation(1001, 200, HOST_B))
    assert verdict(replace(shared, snapshots=()))[0] == "UNASSESSED"
    dependent = replace(claimed, witness=computation(1001, 100, HOST_A))
    assert verdict(dependent)[0] == "VERIFIER_NOT_INDEPENDENT"
    assert verdict(shared)[0] == "HOST_PROOF_MISSING"
    proven = replace(
        separate(),
        profile=profile(placement="separate", host_proof="owner_enrolled", service_key="hardware"),
    )
    proven = replace(proven, anchor=anchor(proven.profile))
    assert verdict(proven)[0] == "HARDWARE_UNPROVEN"


def test_a_reused_pid_is_a_different_process() -> None:
    """Treat a pid reused at another start time or after another boot as another process."""
    later = replace(computation(1002, 100), start_ticks=9999)
    assert verdict(replace(inputs(), witness=later)) == ("EVIDENCE_CONSISTENT", ())
    rebooted = replace(computation(1002, 100), boot_id="f" * 32)
    assert verdict(replace(inputs(), witness=rebooted)) == ("EVIDENCE_CONSISTENT", ())

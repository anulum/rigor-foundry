# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — offline witness policy transition tests

"""Exercise the disabled offline witness policy verifier on real canonical inputs."""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import replace
from importlib import resources
from itertools import product
from pathlib import Path
from typing import Any

import pytest
from invalid_arguments import invalid_arguments

from rigor_foundry import witness_policy as policy
from rigor_foundry import witness_policy_inputs as inputs
from rigor_foundry.jcs import canonical_json_bytes, jcs_sha256

PROFILES = [
    {"placement": p, "host_proof": h, "service_key": s, "witness_key": w}
    for p, h, s, w in product(
        ("local", "separate"),
        ("local_only", "owner_enrolled", "attested"),
        ("software", "hardware"),
        ("software", "hardware"),
    )
    if p != "separate" or h != "local_only"
]
# The profile digests of ORDINANTIA's 0737 witness vectors, in their order.
VECTOR_DIGESTS = (
    "14a3a33532dbf9cd217f357f3b9553aa1e59d8a465433594ab6b08000dff3a96",
    "7c4984f5cf478c8b44aaee8b67cfacc8edb04b613a7aaf590e0283838b2ab790",
    "7cbf83fb6ca32f129aa3e36aa11d58608faeec050c668640fab942b419416fc5",
    "933eaa817c7c67bed87efdcb07acb4cd5072e57fa65a6e3708d898d348d22de4",
    "48cd53f7922f5b4327b421753770037ea4bcfc30fffed86a3217d17339f035ac",
    "85d7127e07a65c5b3310b29dcba5cb143331e71645635a09957f374730fbfeb5",
    "b20a50a5ea71d8f6af676e590eb63ab59220569f605ba2fe437127a966122946",
    "ba9eb2a2a3bf9b3d6a7167772f5875ed6bceb89f2ed1b07150faf0c1c1a85b0e",
    "3be7f7cb71b1fd2b7e67e8b3e5ed4ce192a027b6b8ec858b9ecfbe97c2a715e4",
    "a5099647ddbfe51146afe9c3e1ef45a764fcff247592a4acf15005e024c78560",
    "ad2b13794f2b9b2c153f7bc649074bb2140218bfd67ebce11585e6dfe91bfadd",
    "37b47734c346b0cc7616b357eee5d4fa7f5d2f8a6b9c213ae8a10f9218d91209",
    "147381f5b5250a08cc0605496981f09e43b26a423902a14912d3454f812dc7cd",
    "5453f84aaa79292b639d87f1030075a06efcc0ddb0bb523e8400d6561ae95433",
    "0bc390ff9cb2ef437aabf32382bfb83be14e81576bdd31472e0aa6c8c694b817",
    "98cd0f5b45c8701b90f32998828affb03a0867bc23f3194b12011dde92666bbd",
    "84ec942ab152c8b8c0dec3f58020ce20eafe77bd92994ed33f1c95d090bd9196",
    "436e652a9cd1411c29024b4b9fb9b9ee67bf79975f4693ddffb6a60ce63aa63a",
    "4f5115186172a94ef010a42f656cb1cc6079b92c00215d881a8950c30b5d132b",
    "92838a7964676ace7e314b58aec4a688fed96aa4dfcfb0184b961b2fef81c9a4",
)
DIGESTS = [jcs_sha256(profile) for profile in PROFILES]
REGISTRY = canonical_json_bytes(sorted(DIGESTS))
PIN = hashlib.sha256(REGISTRY).hexdigest()
ZERO = "0" * 64
OWN = {
    "witness_policy.py",
    "witness_policy_inputs.py",
    "witness_policy_genesis.py",
    "witness_policy_evidence.py",
}
ANCHOR = "uwg.anchor.v1"


def payload(policy_digest: str, previous_digest: str, **change: object) -> bytes:
    """Return a canonical boundary payload naming one policy."""
    value: dict[str, object] = {
        "epoch": 1,
        "first": 2,
        "interval_root": "1" * 64,
        "journal_instance": "uwg-fixture-01",
        "leaf": "uwg.event.v1.jcs-sha256",
        "namespaces": ["ABC"],
        "policy_sha256": policy_digest,
        "previous_sha256": previous_digest,
        "root": "2" * 64,
        "schema": "uwg.witness.draft1",
        "seq": 2,
        "signature_status": "unsigned_pre_k2_dry_run",
    }
    value.update(change)
    return canonical_json_bytes(value)


def oracle(old: int, new: int) -> list[str]:
    """Return the sorted loss axes by the independent conditions of the 0802 check."""
    before, after = PROFILES[old], PROFILES[new]
    return sorted(
        axis
        for axis in before
        if before[axis] != after[axis]
        and (
            before[axis] in ("hardware", "separate", "attested")
            or (before[axis] == "owner_enrolled" and after[axis] == "local_only")
        )
    )


def scope(old: int, new: int, prior: bytes) -> dict[str, object]:
    """Return the transition scope for a pair of profile indices."""
    return {
        "journal": "uwg-fixture-01",
        "epoch": 1,
        "prior": hashlib.sha256(prior).hexdigest(),
        "old": DIGESTS[old],
        "new": DIGESTS[new],
        "registry": PIN,
    }


def owner(old: int, new: int, prior: bytes) -> dict[str, object]:
    """Return the owner approval of reduced assurance for a pair."""
    return {
        **scope(old, new, prior),
        "kind": "owner_reduced_assurance",
        "losses": oracle(old, new),
    }


def case(old: int, new: int) -> policy.WitnessTransitionInputs:
    """Return complete inputs for one ordered profile pair, approvals included."""
    prior = payload(DIGESTS[old], "3" * 64)
    approval = canonical_json_bytes(owner(old, new, prior)) if oracle(old, new) else None
    return policy.WitnessTransitionInputs(
        prior=prior,
        offered=payload(DIGESTS[new], hashlib.sha256(prior).hexdigest()),
        active_policy_sha256=DIGESTS[old],
        old_profile=canonical_json_bytes(PROFILES[old]),
        new_profile=canonical_json_bytes(PROFILES[new]),
        registry=REGISTRY,
        registry_sha256=PIN,
        transition=canonical_json_bytes(scope(old, new, prior)),
        owner_approval=approval,
    )


def verdict(inputs: policy.WitnessTransitionInputs) -> tuple[str, tuple[str, ...]]:
    """Assess and return the verdict with its reasons, checking the approvals label."""
    result = policy.assess_witness_transition(inputs)
    assert result.approvals == "structural-unverified"
    return result.verdict, result.reasons


def test_profiles_match_the_vectors() -> None:
    """Rebuild the 20 profiles independently and match the 0737 vector digests."""
    assert tuple(DIGESTS) == VECTOR_DIGESTS
    assert len(set(DIGESTS)) == 20
    for profile in PROFILES:
        parsed = inputs.parse_witness_profile(canonical_json_bytes(profile))
        assert {axis: getattr(parsed, axis) for axis in inputs.AXES} == profile


def test_matrix_reproduces_the_0802_split() -> None:
    """Assess all 400 ordered pairs, every wrong approval and every refusal of the check."""
    counts: Counter[str] = Counter()
    truncated = canonical_json_bytes(sorted(DIGESTS)[:-1])
    for old, new in product(range(20), repeat=2):
        full = case(old, new)
        assert verdict(replace(full, registry=b"[]", registry_sha256=jcs_sha256([])))[0] == (
            "UNASSESSED"
        )
        assert verdict(replace(full, registry_sha256="f" * 64))[0] == "UNASSESSED"
        short = replace(full, registry=truncated)
        assert verdict(short) == ("UNASSESSED", ("registry-pin-mismatch",))
        wrong = replace(full, offered=payload(DIGESTS[new], ZERO))
        assert verdict(wrong) == ("WRONG_PRIOR", ("prior-digest-mismatch",))
        result = policy.assess_witness_transition(full)
        if old != new:
            assert verdict(replace(full, transition=None))[0] == "NO_TRANSITION"
        if oracle(old, new):
            assert result.losses == tuple(oracle(old, new))
            approval = owner(old, new, full.prior)
            blocked = [
                scope(old, new, full.prior),
                {**approval, "prior": ZERO},
                {**approval, "losses": []},
                {**approval, "epoch": 2},
            ]
            for bad in [None, *(canonical_json_bytes(item) for item in blocked)]:
                assert verdict(replace(full, owner_approval=bad))[0] == "DOWNGRADE_BLOCKED"
            assert result.verdict == "REDUCED_ASSURANCE"
        else:
            assert result.verdict == ("UNCHANGED" if old == new else "UPGRADE")
        counts[result.verdict] += 1
    assert counts == {"UNCHANGED": 20, "UPGRADE": 106, "REDUCED_ASSURANCE": 274}


def test_packaged_registry_is_empty_and_pinned() -> None:
    """Hold the committed list to its canonical bytes and pinned digest."""
    data = resources.files("rigor_foundry").joinpath(inputs.WITNESS_POLICIES_RESOURCE).read_bytes()
    assert data == canonical_json_bytes([]) + b"\n"
    assert hashlib.sha256(data[:-1]).hexdigest() == inputs.WITNESS_POLICIES_SHA256
    assert inputs.packaged_witness_registry() == frozenset()


@pytest.mark.parametrize(
    ("data", "pin", "code"),
    [
        (REGISTRY, PIN.upper(), "registry-pin-invalid"),
        (REGISTRY, PIN[:-1], "registry-pin-invalid"),
        (REGISTRY, PIN + "0", "registry-pin-invalid"),
        (REGISTRY, ZERO, "registry-pin-mismatch"),
        (REGISTRY + b"\n\n", PIN, "registry-pin-mismatch"),
        (b"[ ]", hashlib.sha256(b"[ ]").hexdigest(), "registry-noncanonical"),
        (b"[", hashlib.sha256(b"[").hexdigest(), "registry-unreadable"),
        (b"{}", hashlib.sha256(b"{}").hexdigest(), "registry-malformed"),
        (b'["A"]', hashlib.sha256(b'["A"]').hexdigest(), "registry-malformed"),
        (b"[1]", hashlib.sha256(b"[1]").hexdigest(), "registry-malformed"),
    ],
)
def test_registry_refusals(data: bytes, pin: str, code: str) -> None:
    """Refuse a malformed or unmatched pin and any list that is not canonical digests."""
    with pytest.raises(inputs.WitnessPolicyError) as raised:
        inputs.load_witness_registry(data, pin)
    assert raised.value.code == code


def test_registry_order_and_newline() -> None:
    """Accept one final newline, refuse unsorted or repeated digests."""
    assert inputs.load_witness_registry(REGISTRY + b"\n", PIN) == frozenset(DIGESTS)
    for items in (sorted(DIGESTS, reverse=True), [DIGESTS[0], DIGESTS[0]]):
        data = canonical_json_bytes(items)
        with pytest.raises(inputs.WitnessPolicyError, match="registry-malformed"):
            inputs.load_witness_registry(data, hashlib.sha256(data).hexdigest())


@pytest.mark.parametrize(
    ("data", "code"),
    [
        ("{}", "profile-unreadable"),
        (b'{"host_proof":"attested","host_proof":"attested"}', "profile-unreadable"),
        (b'{ "host_proof":"attested"}', "profile-noncanonical"),
        (b"[]", "profile-malformed"),
        (canonical_json_bytes({**PROFILES[0], "extra": "x"}), "profile-malformed"),
        (canonical_json_bytes({**PROFILES[0], "placement": "remote"}), "profile-malformed"),
        (canonical_json_bytes({**PROFILES[0], "witness_key": True}), "profile-malformed"),
    ],
)
def test_profile_refusals(pytestconfig: pytest.Config, data: object, code: str) -> None:
    """Refuse non-bytes, repeated names, other spellings, members and values."""
    offered: Any = data
    wrong = [] if isinstance(data, bytes) else ["data"]
    with (
        pytest.raises(inputs.WitnessPolicyError) as raised,
        invalid_arguments(pytestconfig, "witness_policy_inputs", *wrong),
    ):
        inputs.parse_witness_profile(offered)
    assert raised.value.code == code


def test_separate_local_only_parses_for_the_evidence_checks() -> None:
    """Leave the separate placement without host proof to the evidence checks."""
    data = canonical_json_bytes({**PROFILES[0], "placement": "separate"})
    assert inputs.parse_witness_profile(data).placement == "separate"


@pytest.mark.parametrize(
    ("side", "change", "code"),
    [
        ("prior", {"schema": "uwg.genesis.draft1"}, "prior-genesis-unsupported"),
        ("prior", {"schema": "uwg.witness.draft0"}, "prior-schema"),
        ("offered", {"journal_instance": ""}, "offered-malformed"),
        ("offered", {"journal_instance": 7}, "offered-malformed"),
        ("offered", {"epoch": True}, "offered-malformed"),
        ("offered", {"epoch": "1"}, "offered-malformed"),
        ("offered", {"policy_sha256": DIGESTS[1].upper()}, "offered-malformed"),
        ("prior", {"previous_sha256": "3" * 63}, "prior-malformed"),
    ],
)
def test_payload_refusals(side: str, change: dict[str, object], code: str) -> None:
    """Report a genesis prior, another schema and badly typed members as unassessed."""
    base = case(0, 1)
    prior = payload(DIGESTS[0], "3" * 64, **change) if side == "prior" else base.prior
    offered = payload(DIGESTS[1], ZERO, **change) if side == "offered" else base.offered
    result = verdict(replace(base, prior=prior, offered=offered))
    assert result[0] == "UNASSESSED"
    assert code in result[1]


def test_noncanonical_and_unreadable_payloads() -> None:
    """Refuse payload bytes that are not exactly canonical, or not an object."""
    base = case(0, 1)
    spaced = base.offered.replace(b",", b", ", 1)
    assert verdict(replace(base, offered=spaced)) == ("UNASSESSED", ("offered-noncanonical",))
    assert verdict(replace(base, prior=base.prior + b"\n"))[1][0] == "prior-noncanonical"
    assert verdict(replace(base, prior=b"[]"))[1][0] == "prior-malformed"
    assert verdict(replace(base, offered=b"\xff"))[1] == ("offered-unreadable",)


def test_active_policy_pin() -> None:
    """Report a missing, malformed or stale active policy pin as unassessed."""
    base = case(0, 1)
    for active, code in ((None, "missing"), ("x", "invalid"), (DIGESTS[2], "stale")):
        result = verdict(replace(base, active_policy_sha256=active))
        assert result == ("UNASSESSED", (f"active-policy-{code}",))


def test_profiles_bound_to_their_digests() -> None:
    """Refuse an upgrade profile supplied for an offered downgrade, and a wrong old one."""
    down = case(19, 0)
    upgrade = canonical_json_bytes(PROFILES[19])
    assert verdict(replace(down, new_profile=upgrade)) == ("UNASSESSED", ("new-profile-mismatch",))
    other = canonical_json_bytes(PROFILES[5])
    assert verdict(replace(down, old_profile=other)) == ("UNASSESSED", ("old-profile-mismatch",))
    bad = verdict(replace(down, old_profile=b"{}", new_profile=b"[]"))
    assert bad == ("UNASSESSED", ("old-profile-malformed", "new-profile-malformed"))


def test_unlisted_policies_and_combined_reasons() -> None:
    """Report each unlisted digest, and every independent reason at once."""
    listed = canonical_json_bytes(sorted(DIGESTS[2:]))
    pin = hashlib.sha256(listed).hexdigest()
    result = verdict(replace(case(0, 1), registry=listed, registry_sha256=pin))
    assert result == ("UNASSESSED", ("old-policy-unlisted", "new-policy-unlisted"))
    both = verdict(replace(case(0, 1), registry_sha256=ZERO, active_policy_sha256=None))
    assert both == ("UNASSESSED", ("registry-pin-mismatch", "active-policy-missing"))


def test_wrong_prior_on_journal_or_epoch_change() -> None:
    """Hold the offered boundary to the prior's journal and epoch, even with a policy change."""
    base = case(0, 1)
    anchor = hashlib.sha256(base.prior).hexdigest()
    for change, code in (
        ({"journal_instance": "uwg-fixture-02"}, "journal"),
        ({"epoch": 2}, "epoch"),
    ):
        offered = payload(DIGESTS[1], anchor, **change)
        assert verdict(replace(base, offered=offered)) == ("WRONG_PRIOR", (f"{code}-changed",))
    same = replace(case(3, 3), offered=payload(DIGESTS[3], anchor, epoch=2))
    assert verdict(same) == ("WRONG_PRIOR", ("prior-digest-mismatch", "epoch-changed"))


def test_transition_must_be_the_exact_scope() -> None:
    """Refuse a missing, respelled, extended or differently pinned transition approval."""
    base = case(0, 1)
    exact = scope(0, 1, base.prior)
    for bad in (
        canonical_json_bytes(exact).replace(b",", b", ", 1),
        canonical_json_bytes({**exact, "note": "x"}),
        canonical_json_bytes({**exact, "registry": ZERO}),
    ):
        result = verdict(replace(base, transition=bad))
        assert result == ("NO_TRANSITION", ("transition-not-scope",))
    assert verdict(replace(base, transition=None)) == ("NO_TRANSITION", ("transition-missing",))


def test_owner_approval_must_name_the_exact_losses() -> None:
    """Report the losses of a blocked reduction and refuse a respelled or extended approval."""
    base = case(19, 0)
    approval = owner(19, 0, base.prior)
    for bad in (
        canonical_json_bytes(approval).replace(b",", b", ", 1),
        canonical_json_bytes({**approval, "note": "x"}),
    ):
        result = policy.assess_witness_transition(replace(base, owner_approval=bad))
        assert (result.verdict, result.reasons) == (
            "DOWNGRADE_BLOCKED",
            ("owner-approval-not-scope",),
        )
        assert result.losses == ("host_proof", "placement", "service_key", "witness_key")
    missing = verdict(replace(base, owner_approval=None))
    assert missing == ("DOWNGRADE_BLOCKED", ("owner-approval-missing",))


def test_nothing_in_rigor_calls_the_verifier() -> None:
    """Keep the verifiers disabled: no source module beyond their own three imports them."""
    package = Path(policy.__file__).parent
    users = [
        path.name
        for path in sorted(package.rglob("*.py"))
        if path.name not in OWN and "witness_policy" in path.read_text(encoding="utf-8")
    ]
    assert users == []


def anchor_case(old: int, new: int) -> policy.WitnessTransitionInputs:
    """Return complete inputs for one ordered pair of anchor payloads."""
    prior = payload(DIGESTS[old], "3" * 64, schema=ANCHOR)
    approval = canonical_json_bytes(owner(old, new, prior)) if oracle(old, new) else None
    return replace(
        case(old, new),
        prior=prior,
        offered=payload(DIGESTS[new], hashlib.sha256(prior).hexdigest(), schema=ANCHOR),
        transition=canonical_json_bytes(scope(old, new, prior)),
        owner_approval=approval,
    )


def test_anchor_pairs_reproduce_the_split_with_their_label() -> None:
    """Assess all 400 anchor pairs and label every verdict with the anchor schema."""
    counts: Counter[str] = Counter()
    for old, new in product(range(20), repeat=2):
        result = policy.assess_witness_transition(anchor_case(old, new))
        assert result.schema == ANCHOR
        counts[result.verdict] += 1
    assert counts == {"UNCHANGED": 20, "UPGRADE": 106, "REDUCED_ASSURANCE": 274}


def test_rehearsal_label_on_every_verdict_path() -> None:
    """Label each verdict on rehearsal payloads as rehearsal, never as an anchor."""
    down = case(19, 0)
    paths = {
        "UNCHANGED": case(3, 3),
        "UPGRADE": case(0, 19),
        "REDUCED_ASSURANCE": down,
        "DOWNGRADE_BLOCKED": replace(down, owner_approval=None),
        "NO_TRANSITION": replace(down, transition=None),
        "WRONG_PRIOR": replace(down, offered=payload(DIGESTS[0], ZERO)),
        "UNASSESSED": replace(down, active_policy_sha256=None),
    }
    for expected, offered in paths.items():
        result = policy.assess_witness_transition(offered)
        assert (result.verdict, result.schema) == (expected, "uwg.witness.draft1")


def test_label_is_absent_without_one_parsed_schema() -> None:
    """Report no schema for mixed schemas or a payload that did not parse."""
    base = case(0, 1)
    anchor = payload(DIGESTS[1], hashlib.sha256(base.prior).hexdigest(), schema=ANCHOR)
    mixed = policy.assess_witness_transition(replace(base, offered=anchor))
    assert (mixed.verdict, mixed.reasons, mixed.schema) == ("UNASSESSED", ("schema-mixed",), None)
    broken = policy.assess_witness_transition(replace(base, prior=b"{}"))
    assert (broken.verdict, broken.schema) == ("UNASSESSED", None)

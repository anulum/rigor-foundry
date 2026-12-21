# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — offline witness independence and custody evidence, disabled

"""Assess whether the evidence behind one anchor shows independent computations.

The service and the witness each sign an anchor. This verdict compares the evidence a
trusted verifier supplies about the two computations: who ran them, which process
instance, which build, which keys, which hosts, and which hardware holds the keys.
It refuses evidence that one principal, process or key served both roles, that a
claimed host separation or host proof is missing, and that a claimed hardware
custody is unproven. One host with separate accounts and software keys is a valid
profile; different accounts never imply different hosts.

The module is disabled: nothing in RIGOR calls it. The identities are supplied by the
verifier that checked the envelopes; this module cannot tell them from fabricated
ones, so every result says ``verifier-supplied`` and grants nothing by itself.
Equal scope sets of the two roles are a cross-check only: the required set is the
verifier's.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Final

from .jcs import MAX_SAFE_INTEGER
from .witness_policy_inputs import (
    ANCHOR_SCHEMA,
    WitnessProfile,
    collect,
    is_digest,
    parse_payload,
    side_profile,
)

IDENTITIES_SUPPLIED: Final = "verifier-supplied"
SERVICE_ROLE: Final = "uwg_service"
WITNESS_ROLE: Final = "uwg_witness"
ALGORITHMS: Final = ("ed25519", "ml-dsa-65")
_KEY_LENGTHS: Final = {"ed25519": 32, "ml-dsa-65": 1952}
_HOST_PROOFS: Final = ("owner_enrolled", "attested")
_BOOT_ID: Final = re.compile("[0-9a-f]{32}")
_SCOPE: Final = re.compile("[!-~]{1,256}")

UNASSESSED: Final = "UNASSESSED"
VERIFIER_NOT_INDEPENDENT: Final = "VERIFIER_NOT_INDEPENDENT"
HOST_PROOF_MISSING: Final = "HOST_PROOF_MISSING"
HARDWARE_UNPROVEN: Final = "HARDWARE_UNPROVEN"
EVIDENCE_CONSISTENT: Final = "EVIDENCE_CONSISTENT"


@dataclass(frozen=True)
class Computation:
    """One authenticated computation: its principal, process instance and build.

    Attributes
    ----------
    host_sha256 : str
        The digest of the independently enrolled host binding the computation ran on.
    uid : int
        The kernel-derived user identifier, from 0 to 2**32 - 1.
    boot_id : str
        The host's boot identifier, 32 lowercase hex digits.
    pid : int
        The process identifier, from 1 to 2**31 - 1.
    start_ticks : int
        The process start time in clock ticks since boot, from 0 to 2**53 - 1.
    implementation_sha256 : str
        The pinned implementation identity.
    build_sha256 : str
        The pinned build identity.
    """

    host_sha256: str
    uid: int
    boot_id: str
    pid: int
    start_ticks: int
    implementation_sha256: str
    build_sha256: str

    def principal(self) -> tuple[str, int]:
        """Return the principal: the user on its host.

        Returns
        -------
        tuple[str, int]
            The host digest and the user identifier.
        """
        return self.host_sha256, self.uid

    def process(self) -> tuple[str, int, int]:
        """Return the process instance, which a pid alone cannot name.

        Returns
        -------
        tuple[str, int, int]
            The boot identifier, the pid and the start time.
        """
        return self.boot_id, self.pid, self.start_ticks


@dataclass(frozen=True)
class RoleKeys:
    """The verified keys and delegation facts of one signing role.

    Attributes
    ----------
    role : str
        ``uwg_service`` or ``uwg_witness``.
    stem : str
        The verified leaf stem, ``gotm:key:<role>:e<epoch>:<digest>``.
    ed25519 : bytes
        The raw Ed25519 public component, 32 bytes.
    ml_dsa_65 : bytes
        The raw ML-DSA-65 public component, 1952 bytes.
    epoch : int
        The key epoch, from 1 to 2**53 - 1.
    certificates : tuple[str, ...]
        The sorted, unique digests of the delegation certificates.
    scopes : tuple[str, ...]
        The sorted, unique exact scopes the role covers.
    envelope_sha256 : str
        The digest of the role's original signed envelope.
    """

    role: str
    stem: str
    ed25519: bytes
    ml_dsa_65: bytes
    epoch: int
    certificates: tuple[str, ...]
    scopes: tuple[str, ...]
    envelope_sha256: str

    def component(self, algorithm: str) -> bytes:
        """Return the raw public component of one algorithm.

        Parameters
        ----------
        algorithm : str
            ``ed25519`` or ``ml-dsa-65``.

        Returns
        -------
        bytes
            The component's raw bytes.
        """
        return self.ed25519 if algorithm == "ed25519" else self.ml_dsa_65


@dataclass(frozen=True)
class Hardware:
    """Evidence that hardware holds one role's key component.

    Attributes
    ----------
    role : str
        The role whose component the hardware holds.
    algorithm : str
        ``ed25519`` or ``ml-dsa-65``.
    key_sha256 : str
        The SHA-256 of that role's exact component bytes.
    attestation_sha256 : str
        The digest of the retained attestation evidence.
    """

    role: str
    algorithm: str
    key_sha256: str
    attestation_sha256: str


@dataclass(frozen=True)
class HostProof:
    """Independent enrollment or attestation evidence for the hosts used.

    Attributes
    ----------
    kind : str
        ``owner_enrolled`` or ``attested``.
    proofs : tuple[tuple[str, str], ...]
        Sorted, unique ``(host_sha256, proof_sha256)`` pairs, one per host.
    """

    kind: str
    proofs: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class WitnessEvidenceInputs:
    """Everything one evidence assessment reads, as the trusted verifier supplies it.

    Attributes
    ----------
    anchor : bytes
        The canonical anchor payload the evidence is bound to.
    profile : bytes
        The canonical profile of the policy the anchor names.
    service : Computation | None
        The service's computation, or ``None`` when missing.
    witness : Computation | None
        The witness's computation, or ``None`` when missing.
    service_keys : RoleKeys | None
        The service role's verified keys, or ``None`` when missing.
    witness_keys : RoleKeys | None
        The witness role's verified keys, or ``None`` when missing.
    hardware : tuple[Hardware, ...], default=()
        The hardware custody evidence.
    host_proof : HostProof | None, default=None
        The host enrollment or attestation evidence.
    snapshots : tuple[str, ...], default=()
        The sorted, unique digests of the trust snapshots the verifier used.
    """

    anchor: bytes
    profile: bytes
    service: Computation | None
    witness: Computation | None
    service_keys: RoleKeys | None
    witness_keys: RoleKeys | None
    hardware: tuple[Hardware, ...] = ()
    host_proof: HostProof | None = None
    snapshots: tuple[str, ...] = ()


@dataclass(frozen=True)
class WitnessEvidence:
    """One reported evidence verdict; never an authorisation.

    Attributes
    ----------
    verdict : str
        One of the five verdict names.
    reasons : tuple[str, ...], default=()
        The reason codes behind any verdict but EVIDENCE_CONSISTENT.
    anchor_id : str | None, default=None
        The SHA-256 of the anchor payload, when it parsed.
    """

    verdict: str
    reasons: tuple[str, ...] = ()
    anchor_id: str | None = None

    @property
    def identities(self) -> str:
        """Return where the identities came from: always the verifier, unverified here.

        Returns
        -------
        str
            ``verifier-supplied``.
        """
        return IDENTITIES_SUPPLIED


def _int_in(value: object, low: int, high: int) -> bool:
    """Return whether a value is an exact integer within inclusive bounds.

    Parameters
    ----------
    value : object
        The candidate.
    low : int
        The lowest accepted value.
    high : int
        The highest accepted value.

    Returns
    -------
    bool
        ``True`` for an ``int`` (not a boolean) from ``low`` to ``high``.
    """
    return type(value) is int and low <= value <= high


def _sorted_unique(items: object, accept: re.Pattern[str] | None) -> bool:
    """Return whether items are a non-empty, sorted, unique tuple of accepted strings.

    Parameters
    ----------
    items : object
        The candidate tuple.
    accept : re.Pattern[str] | None
        The pattern every item must match, or ``None`` for digests.

    Returns
    -------
    bool
        ``True`` when every item is accepted and the tuple is sorted and unique.
    """
    if type(items) is not tuple or not items:
        return False
    for item in items:
        if accept is None and not is_digest(item):
            return False
        if accept is not None and (type(item) is not str or not accept.fullmatch(item)):
            return False
    return list(items) == sorted(set(items))


def _computation_ok(value: Computation) -> bool:
    """Return whether a computation's members are within their bounds.

    Parameters
    ----------
    value : Computation
        The computation.

    Returns
    -------
    bool
        ``True`` when every identifier and digest is well formed.
    """
    return (
        is_digest(value.host_sha256)
        and _int_in(value.uid, 0, 2**32 - 1)
        and type(value.boot_id) is str
        and _BOOT_ID.fullmatch(value.boot_id) is not None
        and _int_in(value.pid, 1, 2**31 - 1)
        and _int_in(value.start_ticks, 0, MAX_SAFE_INTEGER)
        and is_digest(value.implementation_sha256)
        and is_digest(value.build_sha256)
    )


def _keys_ok(value: RoleKeys, role: str) -> bool:
    """Return whether one role's keys are well formed and in their slot.

    Parameters
    ----------
    value : RoleKeys
        The role's keys.
    role : str
        The role the slot expects.

    Returns
    -------
    bool
        ``True`` when the role, stem, components, epoch, certificates, scopes and
        envelope digest are all well formed.
    """
    prefix = f"gotm:key:{role}:e{value.epoch}:"
    return (
        value.role == role
        and _int_in(value.epoch, 1, MAX_SAFE_INTEGER)
        and type(value.stem) is str
        and value.stem.startswith(prefix)
        and is_digest(value.stem.removeprefix(prefix))
        and all(
            type(value.component(name)) is bytes
            and len(value.component(name)) == _KEY_LENGTHS[name]
            for name in ALGORITHMS
        )
        and _sorted_unique(value.certificates, None)
        and _sorted_unique(value.scopes, _SCOPE)
        and is_digest(value.envelope_sha256)
    )


def _hardware_ok(records: tuple[Hardware, ...]) -> bool:
    """Return whether hardware records are well formed and name each component once.

    Parameters
    ----------
    records : tuple[Hardware, ...]
        The records.

    Returns
    -------
    bool
        ``True`` when every record names a known role and algorithm with digests, and
        no component is named twice.
    """
    named = [(item.role, item.algorithm) for item in records]
    return len(named) == len(set(named)) and all(
        item.role in (SERVICE_ROLE, WITNESS_ROLE)
        and item.algorithm in ALGORITHMS
        and is_digest(item.key_sha256)
        and is_digest(item.attestation_sha256)
        for item in records
    )


def _host_proof_ok(value: HostProof) -> bool:
    """Return whether host proof evidence is well formed.

    Parameters
    ----------
    value : HostProof
        The evidence.

    Returns
    -------
    bool
        ``True`` for a known kind with sorted, unique pairs of digests, one per host.
    """
    if value.kind not in _HOST_PROOFS or type(value.proofs) is not tuple or not value.proofs:
        return False
    if not all(
        type(pair) is tuple and len(pair) == 2 and is_digest(pair[0]) and is_digest(pair[1])
        for pair in value.proofs
    ):
        return False
    hosts = [host for host, _ in value.proofs]
    return list(value.proofs) == sorted(set(value.proofs)) and len(hosts) == len(set(hosts))


def _anchor(
    inputs: WitnessEvidenceInputs, reasons: list[str]
) -> tuple[WitnessProfile | None, str | None]:
    """Parse the anchor and the profile and bind the profile to the anchor's policy.

    Parameters
    ----------
    inputs : WitnessEvidenceInputs
        The inputs.
    reasons : list[str]
        The reason codes gathered so far, extended in place.

    Returns
    -------
    tuple[WitnessProfile | None, str | None]
        The profile, when it parsed, and the anchor identifier, when the anchor parsed.
    """
    anchor = collect(reasons, lambda: parse_payload(inputs.anchor, "anchor"))
    profile = collect(reasons, lambda: side_profile(inputs.profile, "new"))
    if anchor is not None and anchor.schema != ANCHOR_SCHEMA:
        reasons.append("anchor-schema")
    if anchor is not None and profile is not None and profile[1] != anchor.policy:
        reasons.append("profile-not-anchor-policy")
    anchor_id = None if anchor is None else hashlib.sha256(inputs.anchor).hexdigest()
    return (None if profile is None else profile[0]), anchor_id


def _shape(inputs: WitnessEvidenceInputs) -> list[str]:
    """Return the reasons the supplied evidence is missing or malformed.

    Parameters
    ----------
    inputs : WitnessEvidenceInputs
        The inputs.

    Returns
    -------
    list[str]
        The missing, malformed and inconsistent-scope reasons, in slot order.
    """
    reasons = []
    for slot, value in (("service", inputs.service), ("witness", inputs.witness)):
        if value is None:
            reasons.append(f"{slot}-missing")
        elif not _computation_ok(value):
            reasons.append(f"{slot}-malformed")
    for slot, keys, role in (
        ("service", inputs.service_keys, SERVICE_ROLE),
        ("witness", inputs.witness_keys, WITNESS_ROLE),
    ):
        if keys is None:
            reasons.append(f"{slot}-keys-missing")
        elif not _keys_ok(keys, role):
            reasons.append(f"{slot}-keys-malformed")
    if not _hardware_ok(inputs.hardware):
        reasons.append("hardware-malformed")
    if inputs.host_proof is not None and not _host_proof_ok(inputs.host_proof):
        reasons.append("host-proof-malformed")
    if not _sorted_unique(inputs.snapshots, None):
        reasons.append("snapshots-malformed")
    return reasons


def _independence(
    service: Computation, witness: Computation, keys: tuple[RoleKeys, RoleKeys]
) -> tuple[str, ...]:
    """Return the ways one principal, process or key served both roles.

    Parameters
    ----------
    service : Computation
        The service's computation.
    witness : Computation
        The witness's computation.
    keys : tuple[RoleKeys, RoleKeys]
        The service's and the witness's keys.

    Returns
    -------
    tuple[str, ...]
        ``same-principal``, ``same-process``, ``shared-key-component`` and
        ``same-envelope``, as they apply. Stems carry their role, so two valid stems
        never coincide.
    """
    first, second = keys
    components = {first.component(name) for name in ALGORITHMS}
    return tuple(
        code
        for code, shared in (
            ("same-principal", service.principal() == witness.principal()),
            ("same-process", service.process() == witness.process()),
            (
                "shared-key-component",
                any(second.component(name) in components for name in ALGORITHMS),
            ),
            ("same-envelope", first.envelope_sha256 == second.envelope_sha256),
        )
        if shared
    )


def _hosts(
    profile: WitnessProfile, hosts: tuple[str, str], proof: HostProof | None
) -> tuple[str, ...]:
    """Return the ways the host evidence falls short of the profile's claim.

    Parameters
    ----------
    profile : WitnessProfile
        The adopted profile.
    hosts : tuple[str, str]
        The service's and the witness's host digests.
    proof : HostProof | None
        The host proof evidence.

    Returns
    -------
    tuple[str, ...]
        ``separate-local-only``, ``separate-same-host``, ``host-proof-absent`` and
        ``host-proof-uncovered``, as they apply. A proof must name exactly the hosts
        the two computations used: a missing or an extra host leaves it uncovered.
    """
    separate = profile.placement == "separate"
    proven = profile.host_proof in _HOST_PROOFS
    matching = proof is not None and proof.kind == profile.host_proof
    covered = proof is not None and {host for host, _ in proof.proofs} == set(hosts)
    return tuple(
        code
        for code, missing in (
            ("separate-local-only", separate and profile.host_proof == "local_only"),
            ("separate-same-host", separate and hosts[0] == hosts[1]),
            ("host-proof-absent", proven and not matching),
            ("host-proof-uncovered", proven and matching and not covered),
        )
        if missing
    )


def _custody(
    profile: WitnessProfile, keys: tuple[RoleKeys, RoleKeys], records: tuple[Hardware, ...]
) -> tuple[str, ...]:
    """Return the hardware custody claims the records do not prove, and stray records.

    Parameters
    ----------
    profile : WitnessProfile
        The adopted profile.
    keys : tuple[RoleKeys, RoleKeys]
        The service's and the witness's keys.
    records : tuple[Hardware, ...]
        The hardware custody evidence.

    Returns
    -------
    tuple[str, ...]
        ``<role>-<algorithm>-unproven`` for each component in claimed hardware custody
        without a record bound to its exact bytes (a record bound to another key leaves
        the component unproven), and ``hardware-unbound`` for a record of a role in
        software custody.
    """
    custody = {SERVICE_ROLE: profile.service_key, WITNESS_ROLE: profile.witness_key}
    bound = {(item.role, item.algorithm): item.key_sha256 for item in records}
    reasons = []
    for role_keys in keys:
        for name in ALGORITHMS:
            digest = hashlib.sha256(role_keys.component(name)).hexdigest()
            recorded = bound.get((role_keys.role, name))
            if custody[role_keys.role] == "hardware" and recorded != digest:
                reasons.append(f"{role_keys.role}-{name}-unproven")
            elif custody[role_keys.role] == "software" and recorded is not None:
                reasons.append("hardware-unbound")
    return tuple(dict.fromkeys(reasons))


def assess_witness_evidence(inputs: WitnessEvidenceInputs) -> WitnessEvidence:
    """Report whether the supplied evidence shows two independent computations.

    Parameters
    ----------
    inputs : WitnessEvidenceInputs
        The anchor, profile and verifier-supplied evidence.

    Returns
    -------
    WitnessEvidence
        UNASSESSED for missing, malformed or inconsistent evidence; then
        VERIFIER_NOT_INDEPENDENT, HOST_PROOF_MISSING and HARDWARE_UNPROVEN, in that
        order; otherwise EVIDENCE_CONSISTENT, which grants nothing by itself.
    """
    reasons: list[str] = []
    profile, anchor_id = _anchor(inputs, reasons)
    reasons += _shape(inputs)
    service, witness = inputs.service, inputs.witness
    keys = inputs.service_keys, inputs.witness_keys
    if (
        not reasons
        and keys[0] is not None
        and keys[1] is not None
        and keys[0].scopes != keys[1].scopes
    ):
        reasons.append("scope-sets-differ")
    if (
        not reasons
        and profile is not None
        and service is not None
        and witness is not None
        and profile.placement == "local"
        and service.host_sha256 != witness.host_sha256
    ):
        reasons.append("host-placement-inconsistent")
    if (
        reasons
        or profile is None
        or service is None
        or witness is None
        or keys[0] is None
        or keys[1] is None
    ):
        return WitnessEvidence(UNASSESSED, tuple(reasons), anchor_id)
    pair = (keys[0], keys[1])
    for verdict, found in (
        (VERIFIER_NOT_INDEPENDENT, _independence(service, witness, pair)),
        (
            HOST_PROOF_MISSING,
            _hosts(profile, (service.host_sha256, witness.host_sha256), inputs.host_proof),
        ),
        (HARDWARE_UNPROVEN, _custody(profile, pair, inputs.hardware)),
    ):
        if found:
            return WitnessEvidence(verdict, found, anchor_id)
    return WitnessEvidence(EVIDENCE_CONSISTENT, (), anchor_id)

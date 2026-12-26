# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — plan admission attestations
"""Emit hybrid-signed plan admission attestations for plan change sets.

An attestation is a DSSE envelope over an in-toto Statement v1 whose predicate is
``plan_admission_predicate.v1``. The statement binds one ``plan_changeset.v1`` by
the SHA-256 of its RFC 8785 bytes, taken with ``plan_admission_attestation_sha256``
set to ``null`` and every array in its original order. The predicate lists the
change set's namespaces sorted, its base definitions, the active profile lock, the
standard packs and the findings of the evaluation.

Both signatures of the hybrid pair sign the same 90-byte message: RIGOR-FOUNDRY's
domain-separated signing message, under ``rigor-foundry.plan-admission.v1``, over
the SHA-256 of the DSSE pre-authentication encoding. The ML-DSA-65 signature
carries the context ``gotm.hybrid-dsse.v1``. The Ed25519 signature comes first.
Each key identifier is the full stem of the signer's ``gotm-key-bundle.v1``,
``gotm:key:rigor_gate:e<epoch>:<sha256 of the bundle's RFC 8785 bytes>``, followed
by the algorithm.

:func:`emit_plan_admission` signs nothing before :mod:`rigor_foundry.plan_evaluation`
has read the findings and compared the namespaces and the base definitions. Emission
grants nothing. The verifier resolves the signer's bundle from its own trust records,
checks namespace approvals separately and refuses any key it does not trust. The keys
stay with the operator: this module never generates, stores or retains them.
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Final, cast

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .jcs import MAX_SAFE_INTEGER, canonical_json_bytes, jcs_sha256
from .model_primitives import require_digest, require_identifier, require_semantic_version
from .plan_evaluation import (
    require_known_bases,
    require_named_owners,
    require_passing_findings,
)
from .trust import ed25519_signature_message

MEDIA_TYPE: Final = "application/vnd.in-toto+json"
STATEMENT_TYPE: Final = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE: Final = "https://anulum.li/attestations/rigor-foundry.plan-admission.v1"
PREDICATE_SCHEMA: Final = "plan_admission_predicate.v1"
CHANGESET_SCHEMA: Final = "plan_changeset.v1"
SIGNATURE_DOMAIN: Final = "rigor-foundry.plan-admission.v1"
ML_DSA_CONTEXT: Final = b"gotm.hybrid-dsse.v1"
KEY_BUNDLE_SCHEMA: Final = "gotm-key-bundle.v1"
GATE_ROLE: Final = "rigor_gate"
ATTESTATION_FIELD: Final = "plan_admission_attestation_sha256"
_CHANGESET_FIELDS: Final = frozenset(
    {
        "schema_version",
        "changeset_id",
        "template_id",
        "template_version",
        "effective_profile_lock_sha256",
        "namespaces",
        "base_definitions",
        "patches",
        "approvals",
        "pending_requests",
    }
)
_CHANGESET_ID: Final = re.compile(
    r"cs-[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)
_NAMESPACE: Final = re.compile(r"[A-Z]{2,8}\Z")
_UTC_SECOND: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def _base64(data: bytes) -> str:
    """Return canonical padded standard base64 text."""
    return base64.b64encode(data).decode("ascii")


def parse_utc_second(value: str, field_name: str) -> datetime:
    """Parse one UTC timestamp written to the second, ``YYYY-MM-DDTHH:MM:SSZ``.

    Parameters
    ----------
    value : str
        The timestamp.
    field_name : str
        The name of the field, for the refusal.

    Returns
    -------
    datetime
        The instant, without a time zone.

    Raises
    ------
    ValueError
        If the text has another form or names no calendar time.
    """
    if _UTC_SECOND.fullmatch(value) is None:
        raise ValueError(f"{field_name} must be a UTC timestamp to the second, ending in Z")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a valid calendar time") from exc


@dataclass(frozen=True)
class GateKey:
    """The operator's ``rigor_gate`` hybrid signing pair at one key epoch.

    Attributes
    ----------
    ed25519 : Ed25519PrivateKey
        The classical half of the pair.
    ml_dsa_65 : MLDSA65PrivateKey
        The post-quantum half of the pair.
    epoch : int
        The key epoch the bundle and its stem name: an exact integer from 1 to
        2**53 - 1, the range Core and ORDINANTIA decode.
    """

    ed25519: Ed25519PrivateKey
    ml_dsa_65: MLDSA65PrivateKey
    epoch: int

    def __post_init__(self) -> None:
        """Refuse an epoch that a key bundle cannot carry."""
        if type(self.epoch) is not int or not 1 <= self.epoch <= MAX_SAFE_INTEGER:
            raise ValueError("gate key epoch must be an integer from 1 to 2**53 - 1")

    def bundle(self) -> dict[str, object]:
        """Return the public ``gotm-key-bundle.v1`` of this pair."""
        ed25519 = self.ed25519.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ml_dsa = self.ml_dsa_65.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return {
            "schema": KEY_BUNDLE_SCHEMA,
            "role": GATE_ROLE,
            "epoch": self.epoch,
            "algs": ["ed25519", "ml-dsa-65"],
            "pubkeys": {"ed25519": _base64(ed25519), "ml-dsa-65": _base64(ml_dsa)},
        }

    def stem(self) -> str:
        """Return the full logical key stem that names this pair."""
        return f"gotm:key:{GATE_ROLE}:e{self.epoch}:{jcs_sha256(self.bundle())}"


@dataclass(frozen=True)
class AdmissionClaim:
    """What RIGOR-FOUNDRY asserts about one change set, beyond the change set itself.

    Attributes
    ----------
    profile_lock_sha256 : str
        The active effective profile lock the evaluation used. The change set must
        name the same lock.
    standard_pack_sha256s : Mapping[str, str]
        The digest of each standard pack the evaluation applied, at least one.
    findings_jcs_sha256 : str
        The SHA-256 of the RFC 8785 bytes of the evaluation's findings.
    rigor_foundry_version : str
        The semantic version of the evaluating RIGOR-FOUNDRY.
    issued_at_utc, expires_at_utc : str
        The validity window, UTC to the second; it must not be empty.
    """

    profile_lock_sha256: str
    standard_pack_sha256s: Mapping[str, str]
    findings_jcs_sha256: str
    rigor_foundry_version: str
    issued_at_utc: str
    expires_at_utc: str

    def __post_init__(self) -> None:
        """Validate every field and freeze a copy of the pack digests."""
        require_digest(self.profile_lock_sha256, "claim.profile_lock_sha256")
        require_digest(self.findings_jcs_sha256, "claim.findings_jcs_sha256")
        require_semantic_version(self.rigor_foundry_version, "claim.rigor_foundry_version")
        if not self.standard_pack_sha256s:
            raise ValueError("claim.standard_pack_sha256s must name at least one standard pack")
        packs = {
            require_identifier(pack, "claim.standard_pack_sha256s key"): require_digest(
                digest, f"claim.standard_pack_sha256s[{pack!r}]"
            )
            for pack, digest in self.standard_pack_sha256s.items()
        }
        issued = parse_utc_second(self.issued_at_utc, "claim.issued_at_utc")
        expires = parse_utc_second(self.expires_at_utc, "claim.expires_at_utc")
        if expires <= issued:
            raise ValueError("claim.expires_at_utc must follow claim.issued_at_utc")
        object.__setattr__(self, "standard_pack_sha256s", MappingProxyType(packs))


def _changeset_bindings(changeset: Mapping[str, object]) -> tuple[str, list[str], dict[str, str]]:
    """Validate the fields the statement binds and return its id, namespaces and bases."""
    names = set(changeset)
    missing = sorted(_CHANGESET_FIELDS - names)
    unknown = sorted(names - _CHANGESET_FIELDS - {ATTESTATION_FIELD})
    if missing or unknown:
        raise ValueError(f"changeset fields differ from {CHANGESET_SCHEMA}: {missing + unknown}")
    if changeset["schema_version"] != CHANGESET_SCHEMA:
        raise ValueError(f"changeset.schema_version must be {CHANGESET_SCHEMA}")
    changeset_id = changeset["changeset_id"]
    if not isinstance(changeset_id, str) or _CHANGESET_ID.fullmatch(changeset_id) is None:
        raise ValueError("changeset.changeset_id must be cs- followed by a lowercase UUIDv7")
    namespaces = changeset["namespaces"]
    if (
        not isinstance(namespaces, list)
        or not namespaces
        or not all(isinstance(item, str) and _NAMESPACE.fullmatch(item) for item in namespaces)
        or len(set(namespaces)) != len(namespaces)
    ):
        raise ValueError("changeset.namespaces must list distinct namespace codes")
    bases = changeset["base_definitions"]
    if not isinstance(bases, Mapping):
        raise ValueError("changeset.base_definitions must be a JSON object")
    base_definitions: dict[str, str] = {}
    for item, digest in cast(Mapping[object, object], bases).items():
        if not isinstance(item, str):
            raise ValueError("changeset.base_definitions must be keyed by item id strings")
        base_definitions[item] = require_digest(digest, f"changeset.base_definitions[{item!r}]")
    require_digest(
        changeset["effective_profile_lock_sha256"], "changeset.effective_profile_lock_sha256"
    )
    attestation = changeset.get(ATTESTATION_FIELD)
    if attestation is not None:
        require_digest(attestation, f"changeset.{ATTESTATION_FIELD}")
    return changeset_id, sorted(cast(list[str], namespaces)), base_definitions


def changeset_jcs_sha256(changeset: Mapping[str, object]) -> str:
    """Return the digest that binds a change set, with its attestation digest ``null``.

    Parameters
    ----------
    changeset : Mapping[str, object]
        One ``plan_changeset.v1`` document.

    Returns
    -------
    str
        The SHA-256 of the RFC 8785 bytes, arrays kept in their original order.

    Raises
    ------
    ValueError
        If a bound field is missing or malformed, or the document is not I-JSON.
    """
    _changeset_bindings(changeset)
    return jcs_sha256({**changeset, ATTESTATION_FIELD: None})


def plan_admission_statement(
    changeset: Mapping[str, object],
    claim: AdmissionClaim,
    *,
    attester_key_id: str,
) -> dict[str, object]:
    """Return the in-toto Statement v1 that admits one change set.

    Parameters
    ----------
    changeset : Mapping[str, object]
        One ``plan_changeset.v1`` document naming the claim's profile lock.
    claim : AdmissionClaim
        The evaluation's profile lock, packs, findings, version and window.
    attester_key_id : str
        The full key stem of the signing ``rigor_gate`` pair.

    Returns
    -------
    dict[str, object]
        The statement, with a single subject: the change set id and its digest.

    Raises
    ------
    ValueError
        If the change set is malformed or names another profile lock.
    """
    changeset_id, namespaces, base_definitions = _changeset_bindings(changeset)
    if changeset["effective_profile_lock_sha256"] != claim.profile_lock_sha256:
        raise ValueError("changeset names another effective profile lock than the evaluation")
    digest = jcs_sha256({**changeset, ATTESTATION_FIELD: None})
    return {
        "_type": STATEMENT_TYPE,
        "predicateType": PREDICATE_TYPE,
        "subject": [{"name": changeset_id, "digest": {"sha256": digest}}],
        "predicate": {
            "schema_version": PREDICATE_SCHEMA,
            "changeset_jcs_sha256": digest,
            "changeset_id": changeset_id,
            "namespaces": namespaces,
            "base_definitions": base_definitions,
            "effective_profile_lock_sha256": claim.profile_lock_sha256,
            "rigor_foundry_version": claim.rigor_foundry_version,
            "standard_pack_sha256s": dict(claim.standard_pack_sha256s),
            "verdict": "ADMIT",
            "findings_jcs_sha256": claim.findings_jcs_sha256,
            "issued_at_utc": claim.issued_at_utc,
            "expires_at_utc": claim.expires_at_utc,
            "attester_key_id": attester_key_id,
        },
    }


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Return the DSSE v1 pre-authentication encoding of one payload."""
    media = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(media), media, len(payload), payload)


def plan_admission_message(payload: bytes) -> bytes:
    """Return the 90-byte message both signatures of the hybrid pair sign."""
    return ed25519_signature_message(
        signature_domain=SIGNATURE_DOMAIN,
        payload_digest=hashlib.sha256(dsse_pae(MEDIA_TYPE, payload)).hexdigest(),
    )


@dataclass(frozen=True)
class PlanAdmission:
    """One emitted attestation.

    Attributes
    ----------
    envelope : bytes
        The DSSE envelope as RFC 8785 bytes, with no trailing newline.
    envelope_sha256 : str
        ``sha256(envelope)``, the value of the change set's attestation field.
    changeset_id : str
        The admitted change set.
    attester_key_id : str
        The full key stem of the signing pair.
    key_bundle : dict[str, object]
        The signing pair's public ``gotm-key-bundle.v1``.
    """

    envelope: bytes
    envelope_sha256: str
    changeset_id: str
    attester_key_id: str
    key_bundle: dict[str, object]


def emit_plan_admission(
    changeset: Mapping[str, object],
    claim: AdmissionClaim,
    key: GateKey,
    *,
    findings: Sequence[object],
    prior_definitions: Mapping[str, object],
) -> PlanAdmission:
    """Sign and return the plan admission attestation of one change set.

    Parameters
    ----------
    changeset : Mapping[str, object]
        One ``plan_changeset.v1`` document.
    claim : AdmissionClaim
        The evaluation's profile lock, packs, findings, version and window.
    key : GateKey
        The operator's ``rigor_gate`` hybrid pair.
    findings : Sequence[object]
        The findings whose digest the claim names; none may be blocking.
    prior_definitions : Mapping[str, object]
        The definition digest of each item in the graph from before the change.

    Returns
    -------
    PlanAdmission
        The canonical envelope, its digest, and the signer's public identity.

    Raises
    ------
    ValueError
        If the change set, the claim, the findings, the namespaces or the base definitions
        are refused.
    """
    require_passing_findings(findings)
    if jcs_sha256(list(findings)) != claim.findings_jcs_sha256:
        raise ValueError("claim.findings_jcs_sha256 is not the digest of the findings")
    _changeset_id, namespaces, base_definitions = _changeset_bindings(changeset)
    require_named_owners(changeset["patches"], namespaces)
    require_known_bases(changeset["patches"], base_definitions, prior_definitions)
    stem = key.stem()
    statement = plan_admission_statement(changeset, claim, attester_key_id=stem)
    payload = canonical_json_bytes(statement)
    message = plan_admission_message(payload)
    envelope = canonical_json_bytes(
        {
            "payloadType": MEDIA_TYPE,
            "payload": _base64(payload),
            "signatures": [
                {"keyid": f"{stem}:ed25519", "sig": _base64(key.ed25519.sign(message))},
                {
                    "keyid": f"{stem}:ml-dsa-65",
                    "sig": _base64(key.ml_dsa_65.sign(message, context=ML_DSA_CONTEXT)),
                },
            ],
        }
    )
    predicate = cast(dict[str, object], statement["predicate"])
    return PlanAdmission(
        envelope=envelope,
        envelope_sha256=hashlib.sha256(envelope).hexdigest(),
        changeset_id=cast(str, predicate["changeset_id"]),
        attester_key_id=stem,
        key_bundle=key.bundle(),
    )

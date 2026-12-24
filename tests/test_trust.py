# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — cryptographic trust-store tests
"""Prove real Ed25519 verification and fail-closed trust-store parsing."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import FrozenInstanceError, replace

import pytest
from signing_fixtures import public_key_hex, sign_message, trust_store

from rigor_foundry.trust import (
    STANDARD_PACK_SIGNATURE_DOMAIN,
    TrustedPublicKey,
    VerificationTrustStore,
)


def test_trust_store_round_trip_and_real_signature_verification() -> None:
    """Only the trusted key's real signature verifies for exact digest bytes."""
    store = trust_store("release-key")
    payload = "a" * 64
    signature = sign_message("release-key", STANDARD_PACK_SIGNATURE_DOMAIN, payload)
    assert store.verify(
        key_id="release-key",
        algorithm="ed25519",
        signature_domain=STANDARD_PACK_SIGNATURE_DOMAIN,
        payload_digest=payload,
        signature_hex=signature,
    )
    assert VerificationTrustStore.from_dict(store.to_dict()) == store
    assert TrustedPublicKey.from_dict(store.keys[0].to_dict()) == store.keys[0]


@pytest.mark.parametrize(
    ("key_id", "algorithm", "payload", "signature"),
    [
        (
            "unknown-key",
            "ed25519",
            "a" * 64,
            sign_message("release-key", STANDARD_PACK_SIGNATURE_DOMAIN, "a" * 64),
        ),
        (
            "release-key",
            "rsa",
            "a" * 64,
            sign_message("release-key", STANDARD_PACK_SIGNATURE_DOMAIN, "a" * 64),
        ),
        (
            "release-key",
            "ed25519",
            "b" * 64,
            sign_message("release-key", STANDARD_PACK_SIGNATURE_DOMAIN, "a" * 64),
        ),
        ("release-key", "ed25519", "a" * 64, "0" * 128),
        ("release-key", "ed25519", "not-a-digest", "0" * 128),
    ],
)
def test_unknown_key_tampering_and_fabricated_signature_never_verify(
    key_id: str,
    algorithm: str,
    payload: str,
    signature: str,
) -> None:
    """Names, labels, malformed data, and invented bytes cannot establish trust."""
    assert not trust_store("release-key").verify(
        key_id=key_id,
        algorithm=algorithm,
        signature_domain=STANDARD_PACK_SIGNATURE_DOMAIN,
        payload_digest=payload,
        signature_hex=signature,
    )


def test_trust_store_rejects_duplicate_ids_tampering_and_unsupported_keys() -> None:
    """The trust boundary rejects duplicate identities and key-material aliases."""
    key = TrustedPublicKey.build(
        key_id="release-key",
        public_key_hex=public_key_hex("release-key"),
    )
    alias = TrustedPublicKey.build(
        key_id="release-key-alias",
        public_key_hex=key.public_key_hex,
    )
    with pytest.raises(ValueError, match="at least one"):
        VerificationTrustStore.build(())
    with pytest.raises(ValueError, match="unique"):
        VerificationTrustStore.build((key, key))
    with pytest.raises(ValueError, match="public keys must be unique"):
        VerificationTrustStore.build((key, alias))
    alias_payload = {
        "schema_version": "1.0",
        "keys": [key.to_dict(), alias.to_dict()],
        "trust_store_digest": "0" * 64,
    }
    with pytest.raises(ValueError, match="public keys must be unique"):
        VerificationTrustStore.from_dict(alias_payload)
    with pytest.raises(ValueError, match="ed25519"):
        TrustedPublicKey.build(
            key_id="release-key",
            algorithm="rsa",
            public_key_hex=public_key_hex("release-key"),
        )
    tampered = deepcopy(trust_store("release-key").to_dict())
    tampered["trust_store_digest"] = "0" * 64
    with pytest.raises(ValueError, match="trust-store digest"):
        VerificationTrustStore.from_dict(tampered)
    forged_store = replace(trust_store("release-key"), trust_store_digest="0" * 64)
    assert not forged_store.verify(
        key_id="release-key",
        algorithm="ed25519",
        signature_domain=STANDARD_PACK_SIGNATURE_DOMAIN,
        payload_digest="a" * 64,
        signature_hex=sign_message(
            "release-key",
            STANDARD_PACK_SIGNATURE_DOMAIN,
            "a" * 64,
        ),
    )


def test_trust_store_rejects_malformed_key_and_store_protocol_records() -> None:
    """Malformed key bytes, integrity fields, and store envelopes fail closed."""
    key = TrustedPublicKey.build(
        key_id="release-key",
        public_key_hex=public_key_hex("release-key"),
    )
    for invalid_hex in ("A" * 64, "a" * 62):
        with pytest.raises(ValueError, match="lowercase hexadecimal"):
            TrustedPublicKey.build(
                key_id="release-key",
                public_key_hex=invalid_hex,
            )

    tampered_key = key.to_dict()
    tampered_key["key_digest"] = "0" * 64
    with pytest.raises(ValueError, match="trusted-key digest"):
        TrustedPublicKey.from_dict(tampered_key)

    inconsistent_key = replace(key, key_digest="0" * 64)
    with pytest.raises(ValueError, match="inconsistent public-key record"):
        VerificationTrustStore.build((inconsistent_key,))

    store = trust_store("release-key")
    unsupported_key = replace(key, algorithm="rsa")
    malformed_store = replace(store, keys=(unsupported_key,))
    assert not malformed_store.verify(
        key_id="release-key",
        algorithm="ed25519",
        signature_domain=STANDARD_PACK_SIGNATURE_DOMAIN,
        payload_digest="a" * 64,
        signature_hex=sign_message(
            "release-key",
            STANDARD_PACK_SIGNATURE_DOMAIN,
            "a" * 64,
        ),
    )

    unsupported_schema = store.to_dict()
    unsupported_schema["schema_version"] = "2.0"
    with pytest.raises(ValueError, match="unsupported trust-store schema"):
        VerificationTrustStore.from_dict(unsupported_schema)

    non_array_keys = store.to_dict()
    non_array_keys["keys"] = {}
    with pytest.raises(ValueError, match="keys must be an array"):
        VerificationTrustStore.from_dict(non_array_keys)


def test_a_trusted_key_and_its_store_cannot_be_changed() -> None:
    """What was checked against its digest stays as it was."""
    store = trust_store("release-key")
    for record, field in ((store.keys[0], "public_key_hex"), (store, "keys")):
        with pytest.raises(FrozenInstanceError):
            setattr(record, field, None)

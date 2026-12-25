# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a journal and its signed bundle for tests
"""Build the journal of one attempt and sign bundles of it with a throwaway key.

The hash tree is built recursively, as RFC 6962 defines it, and shares nothing with the
reader. The rows have the form of the two journals in ``fixtures/hub-settlement``,
which a real hub wrote.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SUITE = "ed25519+ml-dsa-65/v1"
OPERATION = "op-1"
ATTEMPT = "0123456789abcdef" * 2
EFFECT_SHA256 = "e" * 64
TASK = "T1"
Row = tuple[str, Any]


def compact(value: object) -> bytes:
    """Write float-free JSON the way RFC 8785 serialises it."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def base64url(data: bytes) -> str:
    """Return URL-safe base64 with its padding."""
    return base64.urlsafe_b64encode(data).decode("ascii")


class HubSigner:
    """A hub's hybrid key pair, which exists in memory alone."""

    def __init__(self) -> None:
        """Make a fresh pair."""
        self.ed25519 = Ed25519PrivateKey.generate()
        self.ml_dsa_65 = MLDSA65PrivateKey.generate()
        self.public_key = self.ed25519.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        ) + self.ml_dsa_65.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = hashlib.sha256(self.public_key).hexdigest()[:16]

    def trusted(self) -> dict[str, str]:
        """Return the entry of this key in a trust file."""
        return {
            "key_id": self.key_id,
            "public_key": base64url(self.public_key),
            "suite": SUITE,
        }

    def trust(self) -> bytes:
        """Return a trust file that names this key alone."""
        return json.dumps(
            {"format": "synapse-signature-trust-v1", "keys": [self.trusted()]}
        ).encode()

    def signature(self, message: bytes, domain: bytes = b"synapse.evidence-bundle.v1") -> bytes:
        """Return both signatures over one message, Ed25519 first."""
        preimage = b"SYNAPSE-COMPOSITE-SIG-v1\x00" + SUITE.encode() + b"\x00" + domain
        preimage += b"\x00" + message
        return self.ed25519.sign(preimage) + self.ml_dsa_65.sign(preimage, context=domain)

    def signed(self, document: Mapping[str, Any]) -> dict[str, Any]:
        """Return the document with a signature over its present content."""
        content = {
            name: value
            for name, value in document.items()
            if name not in ("signature", "anchor_refs")
        }
        value = base64url(self.signature(compact(content)))
        return {**document, "signature": {"suite": SUITE, "key_id": self.key_id, "value": value}}


def tree_root(leaves: Sequence[bytes]) -> bytes:
    """Return the RFC 6962 root of at least one leaf hash."""
    if len(leaves) == 1:
        return leaves[0]
    split = largest_power_below(len(leaves))
    pair = tree_root(leaves[:split]) + tree_root(leaves[split:])
    return hashlib.sha256(b"\x01" + pair).digest()


def tree_path(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """Return the sibling hashes of one leaf, from the leaf up to the root."""
    if len(leaves) == 1:
        return []
    split = largest_power_below(len(leaves))
    if index < split:
        return [*tree_path(leaves[:split], index), tree_root(leaves[split:])]
    return [*tree_path(leaves[split:], index - split), tree_root(leaves[:split])]


def largest_power_below(size: int) -> int:
    """Return the largest power of two that is smaller than ``size``."""
    power = 1
    while power * 2 < size:
        power *= 2
    return power


def bundle(
    rows: Sequence[Row], signer: HubSigner, *, first: int = 1, scope: str | None = None
) -> dict[str, Any]:
    """Return a signed bundle of a journal, from the place ``first`` to its end."""
    texts = [
        json.dumps(
            {"kind": kind, "payload": payload, "seq": seq, "ts": 1798146506.5 + seq},
            sort_keys=True,
            separators=(",", ":"),
        )
        for seq, (kind, payload) in enumerate(rows, start=1)
    ]
    leaves = [hashlib.sha256(b"\x00" + text.encode()).digest() for text in texts]
    entries = [
        {
            "seq": index + 1,
            "ts_ms": 1798146506500 + 1000 * (index + 1),
            "kind": rows[index][0],
            "stub": False,
            "leaf_hash": leaves[index].hex(),
            "proof": {
                "index": index,
                "tree_size": len(leaves),
                "path": [node.hex() for node in tree_path(leaves, index)],
            },
            "event_json": texts[index],
        }
        for index in range(first - 1, len(rows))
    ]
    return signer.signed(
        {
            "contract": "synapse.evidence-bundle.v1",
            "profile": "forensic",
            "scope": f"attempt:{OPERATION}:{ATTEMPT}" if scope is None else scope,
            "level": "full",
            "cell_id": "unassigned",
            "from_seq": first,
            "to_seq": len(rows),
            "tree_size": len(rows),
            "merkle_root": tree_root(leaves).hex(),
            "entries": entries,
        }
    )


def intent(**changes: Any) -> dict[str, Any]:
    """Return the declared intent of the attempt."""
    return {
        "schema": "synapse.authorisation-intent.v0",
        "actor": "P/worker",
        "operation_id": OPERATION,
        "task_id": TASK,
        "effect": "file",
        "effect_target": {"path": "out/result.txt", "sha256": EFFECT_SHA256},
        "rule_generation": "prose-rules:2026-11-12T06:16:35Z",
        "deadline": 1798147106,
        **changes,
    }


def declared(**changes: Any) -> Row:
    """Return the declaration of an intent, with some of its members changed."""
    content = intent(**changes)
    return "operation_declared", {
        "sender": "P/worker",
        "operation_id": OPERATION,
        "task_id": TASK,
        "effect": content["effect"],
        "intent": content,
        "intent_sha256": digest(content),
    }


def digest(content: object) -> str:
    """Return the SHA-256 of the canonical form of an intent."""
    return hashlib.sha256(compact(content)).hexdigest()


def decision(state: str = "approved", *, subject: str | None = None, **changes: Any) -> Row:
    """Return a decision note about the intent."""
    subject = f"sha256:{digest(intent())}" if subject is None else subject
    return "ledger_progress", {
        "author": "P/approver",
        "kind": "approval",
        "task_id": TASK,
        "text": f"approval subject={subject} state={state}",
        **changes,
    }


def opened(approval_seq: object = 2, **changes: Any) -> Row:
    """Return the row that opens the attempt."""
    return "operation_attempt_answered", {
        "answer": "approved_fresh",
        "approval_seq": approval_seq,
        **about_the_attempt("P/worker"),
        "intent_sha256": digest(intent()),
        **changes,
    }


def about_the_attempt(sender: str) -> dict[str, Any]:
    """Return the members that every row about the attempt has."""
    return {
        "sender": sender,
        "operation_id": OPERATION,
        "attempt_id": ATTEMPT,
        "task_id": TASK,
    }


def ended(state: str = "confirmed_done", **changes: Any) -> Row:
    """Return the outcome that the executor reports."""
    return "operation_outcome", {**about_the_attempt("P/worker"), "state": state, **changes}


def observed(
    effect: str = "observed",
    result: str = "verified",
    *,
    evidence: Mapping[str, str] | None = None,
    **changes: Any,
) -> Row:
    """Return an observation of the effect by somebody who took no part."""
    return "operation_verified", {
        **about_the_attempt("Q/checker"),
        "schema": "synapse.result-verification.v2",
        "effect": effect,
        "result": result,
        "evidence": {"observed_sha256": EFFECT_SHA256} if evidence is None else dict(evidence),
        **changes,
    }


def admission(verdict: str) -> Row:
    """Return an admission row of the attempt."""
    return "operation_admission", {**about_the_attempt("ADM/reviewer"), "verdict": verdict}


def journal() -> list[Row]:
    """Return the five rows of an attempt whose evidence suffices."""
    return [declared(), decision(), opened(), ended(), observed()]

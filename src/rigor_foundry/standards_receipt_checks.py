# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt checks

"""Hold a parsed ORDINANTIA regeneration receipt against the audited repository.

The checks are those of PLAN_2026-12-20T133620Z for U3e-2b-3b: the generator must be
an entry of RIGOR's reviewed generator list, pinned by digest and empty today; the
capture must not precede the audited commit; the subject must be the audited commit,
a held ancestor and the supplied inventory; the outputs must be exactly the
inventory's ``ordinantia-export`` entries; every output's bytes at the audited commit
must have the stated digest; and every output must carry the generation header of its
kind. RIGOR never renders ORDINANTIA's output. A capture after the audit is refused
with the signature (U3e-2b-3a), and the inputs are held against evidence in 2b-3c.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from importlib import resources
from typing import Final

from .jcs import load_json_document
from .model_primitives import require_digest, require_git_object
from .standards_generation import SurfaceInventory
from .standards_receipt_model import ReceiptInvocation, ReceiptPayload
from .tier0_repository import CommittedTree, RepositoryError

GENERATOR_LIST_SCHEMA: Final = "rigor.standards.ordinantia-generators.v1"
RECEIPT_GENERATORS_RESOURCE: Final = "ordinantia_receipt_generators.json"
RECEIPT_GENERATORS_SHA256: Final = (
    "2ed876aad3a00f37bfd12c66f5b6ddf65e3d18376c320b262cbbb0541bb4865d"
)
REPOSITORY_DOCUMENTS: Final = frozenset(
    {
        "generate_compliance_md",
        "generate_practices_md",
        "render_readme_standards_section",
        "generate_public_agents_md",
    }
)
_HEADER: Final = re.compile(rb"<!--\s*uwg-generated:\s*([^\s=]+)=sha256:([0-9a-f]{64})\s*-->")
_MENTION: Final = re.compile(rb"<!--\s*uwg-generated:")


class ReceiptGeneratorListError(ValueError):
    """A reviewed generator list is malformed or is not the pinned one."""


@dataclass(frozen=True)
class ReceiptAssessment:
    """What the audit may conclude from a parsed receipt.

    Attributes
    ----------
    reasons : tuple[dict[str, str], ...]
        Each refusal, as a code and a detail, in check order; none when the receipt
        holds.
    generator : str
        ``assessed`` when the generator is an entry of the reviewed list, else
        ``unassessed``.
    owner : str
        ``owner-unverified``: the audit knows the repository's name only, so the
        stated owner is not verified (E revision 3, section 5).
    """

    reasons: tuple[dict[str, str], ...]
    generator: str
    owner: str


def parse_receipt_generators(data: bytes, *, expected_sha256: str) -> frozenset[tuple[str, str]]:
    """Parse a reviewed generator list whose bytes must have the pinned digest.

    Parameters
    ----------
    data : bytes
        The list document.
    expected_sha256 : str
        The pinned SHA-256 of the document's bytes.

    Returns
    -------
    frozenset[tuple[str, str]]
        The reviewed ``(revision, closure_sha256)`` pairs.

    Raises
    ------
    ReceiptGeneratorListError
        When the bytes are not the pinned ones, or the document is not a closed list
        of entries sorted and unique by revision and closure digest.
    """
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise ReceiptGeneratorListError(f"the generator list has sha256 {digest}, not the pin")
    try:
        document = load_json_document(data, label="the reviewed generator list")
    except ValueError as error:
        raise ReceiptGeneratorListError(str(error)) from error
    if not isinstance(document, dict) or set(document) != {"schema_version", "generators"}:
        raise ReceiptGeneratorListError(
            "the generator list must hold exactly its schema and entries"
        )
    if document["schema_version"] != GENERATOR_LIST_SCHEMA:
        raise ReceiptGeneratorListError("the generator list has another schema")
    raw = document["generators"]
    if not isinstance(raw, list):
        raise ReceiptGeneratorListError("the reviewed generators must be a list")
    pairs: list[tuple[str, str]] = []
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"revision", "closure_sha256"}:
            raise ReceiptGeneratorListError(
                "each reviewed generator holds a revision and a closure"
            )
        try:
            revision = require_git_object(entry["revision"], "reviewed generator revision")
            closure = require_digest(entry["closure_sha256"], "reviewed generator closure")
        except ValueError as error:
            raise ReceiptGeneratorListError(str(error)) from error
        pairs.append((revision, closure))
    if pairs != sorted(set(pairs)):
        raise ReceiptGeneratorListError("the reviewed generators must be sorted and unique")
    return frozenset(pairs)


def packaged_receipt_generators() -> frozenset[tuple[str, str]]:
    """Return the reviewed generator list committed in RIGOR, held to its pinned digest.

    Returns
    -------
    frozenset[tuple[str, str]]
        The reviewed pairs, none today.
    """
    data = resources.files("rigor_foundry").joinpath(RECEIPT_GENERATORS_RESOURCE).read_bytes()
    return parse_receipt_generators(data, expected_sha256=RECEIPT_GENERATORS_SHA256)


def _reason(code: str, detail: str) -> dict[str, str]:
    """Return one coded refusal.

    Parameters
    ----------
    code : str
        The refusal code.
    detail : str
        What was found.

    Returns
    -------
    dict[str, str]
        The reason.
    """
    return {"code": code, "detail": detail}


def _expected_headers(invocation: ReceiptInvocation) -> dict[str, str | None]:
    """Return the generation headers an output of this entry point must carry.

    Parameters
    ----------
    invocation : ReceiptInvocation
        The parsed invocation.

    Returns
    -------
    dict[str, str | None]
        Each required header's name, with the digest it must state, or ``None`` when
        2b-3b checks only its presence (the P12 aggregate, bound to evidence in 2b-3c).
    """
    if invocation.entry_point not in REPOSITORY_DOCUMENTS:
        return {"ecosystem_aggregate": None}
    expected: dict[str, str | None] = {
        "effective_profile_lock": str(invocation.inputs["effective_profile_lock_sha256"])
    }
    aggregate = invocation.inputs["ecosystem_aggregate_sha256"]
    if aggregate is not None:
        expected["ecosystem_aggregate"] = str(aggregate)
    return expected


def _header_reasons(invocation: ReceiptInvocation, data: bytes) -> list[dict[str, str]]:
    """Return why an output does not carry exactly the headers of its kind.

    Parameters
    ----------
    invocation : ReceiptInvocation
        The parsed invocation.
    data : bytes
        The output's bytes at the audited commit.

    Returns
    -------
    list[dict[str, str]]
        One reason per missing, mismatched or unexpected header.
    """
    found = [
        (name.decode("ascii", "replace"), digest.decode())
        for name, digest in _HEADER.findall(data)
    ]
    path = invocation.path
    if len(_MENTION.findall(data)) != len(found):
        return [_reason("receipt-header-unexpected", f"{path} has a malformed generation header")]
    reasons: list[dict[str, str]] = []
    expected = _expected_headers(invocation)
    names = [name for name, _digest in found]
    for name in sorted(set(names) - set(expected)):
        reasons.append(_reason("receipt-header-unexpected", f"{path} carries {name}"))
    for name, digest in expected.items():
        stated = [value for header, value in found if header == name]
        if not stated:
            reasons.append(_reason("receipt-header-missing", f"{path} lacks {name}"))
        elif len(stated) > 1:
            reasons.append(_reason("receipt-header-unexpected", f"{path} repeats {name}"))
        elif digest is not None and stated[0] != digest:
            reasons.append(_reason("receipt-header-mismatch", f"{path} states another {name}"))
    return reasons


def _output_reasons(tree: CommittedTree, invocation: ReceiptInvocation) -> list[dict[str, str]]:
    """Return why an output's bytes at the audited commit do not hold.

    Parameters
    ----------
    tree : CommittedTree
        The audited repository at the audited commit.
    invocation : ReceiptInvocation
        The parsed invocation.

    Returns
    -------
    list[dict[str, str]]
        Why the output is absent, not a regular file, or has other bytes; else why
        its headers do not hold.
    """
    path = invocation.path
    try:
        data = tree.blob(path)
    except RepositoryError as error:
        return [_reason("receipt-output-not-regular", f"{path}: {error}")]
    if data is None:
        return [_reason("receipt-output-absent", f"{path} is not at the audited commit")]
    if hashlib.sha256(data).hexdigest() != invocation.sha256:
        return [_reason("receipt-output-bytes-mismatch", f"{path} has other bytes")]
    return _header_reasons(invocation, data)


def assess_receipt_payload(
    payload: ReceiptPayload,
    tree: CommittedTree,
    *,
    repository: str,
    inventory: SurfaceInventory,
    generators: frozenset[tuple[str, str]],
) -> ReceiptAssessment:
    """Hold a parsed receipt against the audited repository, failing closed.

    Parameters
    ----------
    payload : ReceiptPayload
        The parsed receipt payload.
    tree : CommittedTree
        The audited repository at the audited commit.
    repository : str
        The audited repository's name, the only part of it the audit knows.
    inventory : SurfaceInventory
        The supplied surface inventory.
    generators : frozenset[tuple[str, str]]
        The reviewed ``(revision, closure_sha256)`` pairs.

    Returns
    -------
    ReceiptAssessment
        Every refusal, the generator's assessment and the owner's status.
    """
    subject = payload.subject
    reasons: list[dict[str, str]] = []
    if subject.audited_commit != tree.revision:
        reasons.append(
            _reason("receipt-subject-commit-mismatch", "the receipt names another commit")
        )
    elif payload.captured_at < tree.commit_record().committed_at:
        reasons.append(_reason("receipt-capture-stale", "the capture precedes the audited commit"))
    source = subject.source_revision
    if not tree.contains_commit(source) or not tree.is_ancestor(source, tree.revision):
        reasons.append(_reason("receipt-source-not-held", "the source is not a held ancestor"))
    if subject.repository.rsplit("/", 1)[-1].casefold() != repository.casefold():
        reasons.append(
            _reason("receipt-repository-mismatch", "the receipt names another repository")
        )
    if (
        inventory.repository.casefold() != repository.casefold()
        or inventory.commit_sha != tree.revision
    ):
        reasons.append(
            _reason("receipt-inventory-other-subject", "the inventory is for another subject")
        )
    if subject.inventory_sha256 != inventory.sha256:
        reasons.append(
            _reason("receipt-inventory-mismatch", "the receipt covers another inventory")
        )
    listed = {
        entry.path: entry.sha256
        for entry in inventory.entries
        if entry.kind == "ordinantia-export"
    }
    stated = {invocation.path: invocation for invocation in payload.invocations}
    for path in sorted(set(listed) - set(stated)):
        reasons.append(_reason("receipt-output-missing", f"{path} is listed but not covered"))
    for path in sorted(set(stated) - set(listed)):
        reasons.append(_reason("receipt-output-unlisted", f"{path} is covered but not listed"))
    for path in sorted(set(listed) & set(stated)):
        invocation = stated[path]
        if invocation.sha256 != listed[path]:
            reasons.append(
                _reason("receipt-output-digest-mismatch", f"{path} differs from the inventory")
            )
            continue
        reasons.extend(_output_reasons(tree, invocation))
    reviewed = (payload.generator.revision, payload.generator.closure_sha256) in generators
    return ReceiptAssessment(
        reasons=tuple(reasons),
        generator="assessed" if reviewed else "unassessed",
        owner="owner-unverified",
    )

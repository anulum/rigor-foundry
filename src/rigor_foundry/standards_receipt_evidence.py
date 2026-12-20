# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt evidence

"""Hold each input of a parsed ORDINANTIA receipt against evidence the audit holds.

Every input is ``verified``, ``mismatch`` or ``unverified``. Source blobs are read at
the receipt's source revision in the audited repository; owner decisions must be
among the audit's verified ones; the repository profile lock is the RFC 8785
digest of a supplied ORDINANTIA repository profile, which must name the audited
repository and state its K2 release attestation as exactly ``false``; the P12
public inventory is a supplied document in its canonical form. ORDINANTIA's other
P12 inputs, the per-repository profile locks, the ecosystem aggregate and the
standards URL, have no independent evidence yet and stay unverified.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, cast

from .jcs import canonical_json_bytes, jcs_sha256, load_json_document
from .standards_receipt_checks import REPOSITORY_DOCUMENTS
from .standards_receipt_model import ReceiptInvocation, ReceiptPayload
from .standards_record_fields import GenerationRecordError, regular_blob_id, tree_entry
from .tier0_repository import CommittedTree

_NAME: Final = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}")


@dataclass(frozen=True)
class OrdinantiaProfile:
    """A supplied ORDINANTIA repository profile, reduced to what RIGOR reads from it.

    Attributes
    ----------
    lock : str
        The RFC 8785 SHA-256 of the whole document, ORDINANTIA's profile lock.
    problem : str | None
        Why the profile cannot vouch for the audited repository, or ``None``.
    """

    lock: str
    problem: str | None


def parse_ordinantia_profile(
    data: bytes, pin: str | None, *, repository: str, subject_repository: str
) -> OrdinantiaProfile:
    """Return a supplied profile's lock and whether it vouches for the audited repository.

    Parameters
    ----------
    data : bytes
        The profile document.
    pin : str | None
        The pin given for it.
    repository : str
        The audited repository's name.
    subject_repository : str
        The ``owner/name`` the receipt's subject states.

    Returns
    -------
    OrdinantiaProfile
        The lock, and the problem when the profile names another repository, gives
        a spelling that differs from the receipt's subject, or does not state its K2
        release attestation as exactly ``false``.

    Raises
    ------
    GenerationRecordError
        When the pin differs, or the document is not strict I-JSON or not an object.
    """
    if pin is not None and pin != hashlib.sha256(data).hexdigest():
        raise GenerationRecordError("the ORDINANTIA profile does not have its given pin")
    try:
        document = load_json_document(data, label="the ORDINANTIA profile")
        lock = jcs_sha256(document)
    except ValueError as error:
        raise GenerationRecordError(str(error)) from error
    if not isinstance(document, dict):
        raise GenerationRecordError("the ORDINANTIA profile must be an object")
    name = document.get("repository")
    problem = None
    if not isinstance(name, str) or not name:
        problem = "the profile names no repository"
    elif "/" in name and name.casefold() != subject_repository.casefold():
        problem = "the profile's owner/name is not the receipt's repository"
    elif name.rpartition("/")[2].casefold() != repository.casefold():
        problem = "the profile names another repository"
    elif document.get("production_k2_release_attested") is not False:
        problem = "the profile does not state its K2 release attestation as exactly false"
    return OrdinantiaProfile(lock=lock, problem=problem)


def check_public_inventory(data: bytes, pin: str | None) -> bytes:
    """Return a supplied public inventory after its pin is checked.

    Parameters
    ----------
    data : bytes
        The inventory's bytes.
    pin : str | None
        The pin given for it.

    Returns
    -------
    bytes
        The same bytes.

    Raises
    ------
    GenerationRecordError
        When a pin is given and differs from the bytes' SHA-256.
    """
    if pin is not None and pin != hashlib.sha256(data).hexdigest():
        raise GenerationRecordError("the public inventory does not have its given pin")
    return data


def _verdict(path: str, member: str, verdict: str, detail: str) -> dict[str, str]:
    """Return one input's verdict.

    Parameters
    ----------
    path : str
        The output the input belongs to.
    member : str
        The input's member name.
    verdict : str
        ``verified``, ``mismatch`` or ``unverified``.
    detail : str
        What was found.

    Returns
    -------
    dict[str, str]
        The verdict.
    """
    return {"path": path, "member": member, "verdict": verdict, "detail": detail}


def _blob(tree: CommittedTree, source: str, path: str, member: str, value: object) -> str:
    """Return the verdict word for a ``{path, blob_id}`` reference at the source revision.

    Parameters
    ----------
    tree : CommittedTree
        The audited repository.
    source : str
        The held source revision.
    path : str
        The invocation's output path, which the reference must name.
    member : str
        The input's member name, for the detail.
    value : object
        The reference, or ``None`` for an output that did not exist at the source.

    Returns
    -------
    str
        An empty string when verified, otherwise the mismatch detail.
    """
    if value is None:
        return "" if tree_entry(tree, source, path) is None else f"{path} exists at the source"
    reference = cast(Mapping[str, object], value)
    if reference.get("path") != path:
        return f"{member} names another path than the output"
    if regular_blob_id(tree, source, path) != reference.get("blob_id"):
        return f"{member} is not the regular blob at the source"
    return ""


def _source_inputs(
    tree: CommittedTree, source: str, invocation: ReceiptInvocation, decisions: frozenset[str]
) -> list[tuple[str, str]]:
    """Return ``(member, mismatch detail)`` for every source and decision input.

    Parameters
    ----------
    tree : CommittedTree
        The audited repository.
    source : str
        The held source revision.
    invocation : ReceiptInvocation
        The parsed invocation.
    decisions : frozenset[str]
        The SHA-256 digests of the owner decision documents given to the audit run.

    Returns
    -------
    list[tuple[str, str]]
        Each checked member with an empty detail when verified.
    """
    inputs, path = invocation.inputs, invocation.path
    checked: list[tuple[str, str]] = []
    if "existing_text" in inputs:
        checked.append(
            ("existing_text", _blob(tree, source, path, "existing_text", inputs["existing_text"]))
        )
        reuse = inputs["reuse_toml_blob_id"]
        actual = regular_blob_id(tree, source, "REUSE.toml")
        present = tree_entry(tree, source, "REUSE.toml") is not None
        same = actual == reuse if reuse is not None else not present
        checked.append(("reuse_toml_blob_id", "" if same else "REUSE.toml differs at the source"))
    if "readme" in inputs:
        checked.append(("readme", _blob(tree, source, path, "readme", inputs["readme"])))
    if "readme_path" in inputs:
        reference = {"path": inputs["readme_path"], "blob_id": inputs["readme_blob_id"]}
        detail = _blob(tree, source, path, "readme_path", reference)
        raw = tree.blob_at(source, path)
        if not detail and (
            raw is None or hashlib.sha256(raw).hexdigest() != inputs["readme_text_sha256"]
        ):
            detail = "readme_text_sha256 is not the digest of the README at the source"
        checked.append(("readme_path", detail))
    if "decision_digests" in inputs:
        stated = cast(list[str], inputs["decision_digests"])
        unknown = [digest for digest in stated if digest not in decisions]
        checked.append(
            (
                "decision_digests",
                f"{len(unknown)} decisions are not the audit's" if unknown else "",
            )
        )
    return checked


def _public_inventory(stated: Mapping[str, object], data: bytes | None) -> tuple[str, str]:
    """Return the verdict word and detail for a P12 public inventory input.

    Parameters
    ----------
    stated : Mapping[str, object]
        The invocation's inputs.
    data : bytes | None
        The supplied public inventory.

    Returns
    -------
    tuple[str, str]
        ``verified``, ``mismatch`` or ``unverified``, and the detail.
    """
    if data is None:
        return "unverified", "no public inventory is supplied"
    if hashlib.sha256(data).hexdigest() != stated["public_inventory_sha256"]:
        return "mismatch", "the supplied public inventory is not the receipt's"
    try:
        names = load_json_document(data, label="the public inventory")
    except ValueError:
        return "mismatch", "the public inventory is not strict JSON"
    if (
        not isinstance(names, list)
        or not all(isinstance(name, str) and _NAME.fullmatch(name) for name in names)
        or names != sorted(set(names))
        or canonical_json_bytes(names) != data
    ):
        return "mismatch", "the public inventory is not a canonical sorted array of unique names"
    if len(names) != stated["total_public_repositories"]:
        return "mismatch", "total_public_repositories is not the inventory's count"
    return "verified", f"{len(names)} public repositories"


def input_verdicts(
    payload: ReceiptPayload,
    tree: CommittedTree,
    *,
    profile: OrdinantiaProfile | None,
    public_inventory: bytes | None,
    decisions: frozenset[str],
) -> list[dict[str, str]]:
    """Return a verdict for every input of every invocation, in invocation order.

    Parameters
    ----------
    payload : ReceiptPayload
        The parsed receipt payload.
    tree : CommittedTree
        The audited repository.
    profile : OrdinantiaProfile | None
        The supplied ORDINANTIA repository profile, parsed.
    public_inventory : bytes | None
        The supplied P12 public inventory.
    decisions : frozenset[str]
        The SHA-256 digests of the owner decision documents given to the audit run.

    Returns
    -------
    list[dict[str, str]]
        Each input's output path, member, verdict and detail.
    """
    source = payload.subject.source_revision
    held = tree.contains_commit(source) and tree.is_ancestor(source, tree.revision)
    verdicts: list[dict[str, str]] = []
    for invocation in payload.invocations:
        path, inputs = invocation.path, invocation.inputs
        if invocation.entry_point in REPOSITORY_DOCUMENTS:
            if profile is None:
                verdicts.append(
                    _verdict(
                        path,
                        "effective_profile_lock_sha256",
                        "unverified",
                        "no ORDINANTIA profile is supplied",
                    )
                )
            elif profile.lock != inputs["effective_profile_lock_sha256"]:
                verdicts.append(
                    _verdict(
                        path,
                        "effective_profile_lock_sha256",
                        "mismatch",
                        "the profile's digest is another lock",
                    )
                )
            elif profile.problem is not None:
                verdicts.append(
                    _verdict(path, "effective_profile_lock_sha256", "mismatch", profile.problem)
                )
            else:
                verdicts.append(
                    _verdict(
                        path,
                        "effective_profile_lock_sha256",
                        "verified",
                        "the supplied profile's digest",
                    )
                )
            aggregate = inputs["ecosystem_aggregate_sha256"]
            if aggregate is None:
                verdicts.append(
                    _verdict(
                        path, "ecosystem_aggregate_sha256", "verified", "no aggregate is stated"
                    )
                )
            else:
                verdicts.append(
                    _verdict(
                        path,
                        "ecosystem_aggregate_sha256",
                        "unverified",
                        "no ecosystem aggregate evidence exists",
                    )
                )
        else:
            verdicts.append(
                _verdict(
                    path,
                    "profile_inputs",
                    "unverified",
                    "no independently bound per-repository profiles exist",
                )
            )
            verdict, detail = _public_inventory(inputs, public_inventory)
            verdicts.append(_verdict(path, "public_inventory_sha256", verdict, detail))
            verdicts.append(
                _verdict(
                    path,
                    "standards_url",
                    "unverified",
                    "no ecosystem standards URL is committed in RIGOR",
                )
            )
        for member, detail in _source_inputs(tree, source, invocation, decisions) if held else []:
            verdicts.append(
                _verdict(
                    path,
                    member,
                    "mismatch" if detail else "verified",
                    detail or "matches the audit's evidence",
                )
            )
        if not held:
            verdicts.append(
                _verdict(
                    path, "source", "unverified", "the source revision is not a held ancestor"
                )
            )
    return verdicts

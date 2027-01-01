# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — completion receipts for one release rehearsal
"""Bind a signed statement to an item and the work to a repository key.

This reader has no file or network access. The caller supplies the service public
key and the repository register. Neither is a trust anchor. The export checks
the resulting work against Git before it uses any of the receipt digests.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Final, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from .audit_primitives import require_integer, require_string
from .hybrid_envelope import hybrid_dsse_message
from .jcs import canonical_json_bytes, jcs_sha256, load_json_document
from .model_primitives import require_digest, require_git_object
from .plan_admission import KEY_BUNDLE_SCHEMA, MEDIA_TYPE, ML_DSA_CONTEXT, STATEMENT_TYPE

Document = Mapping[str, object]
_RECEIPT_SCHEMA: Final = "completion_receipt.v1"
_REPOSITORIES_SCHEMA: Final = "1.0"
_WORK_ITEM_SCHEMA: Final = "work_item.v1"
_PREDICATE: Final = "https://anulum.li/schemas/ordinantia/completion_receipt/v1"
_ALGORITHMS: Final = ("ed25519", "ml-dsa-65")
_ITEM: Final = re.compile(r"[A-Z]{2,8}-[1-9][0-9]*(?:/[A-Za-z0-9._-]+)?")
_KEY: Final = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
_ORIGIN: Final = re.compile(
    r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
    r"([A-Za-z0-9-]+/[A-Za-z0-9_.-]+)"
)
_TIME: Final = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?"
_EXACT: Final = "verified_exact"
_QUALIFIED: Final = "verified_qualified"


@dataclass(frozen=True)
class ReceiptWork:
    """A commit and its bases in the one repository whose history can be read."""

    commit: str
    tree: str
    base: str
    canonical_base: str
    base_tree: str | None


@dataclass(frozen=True)
class ReceiptCheck:
    """Canonical digests, work to compare with Git and count of other repositories."""

    digests: tuple[str, ...]
    work: tuple[ReceiptWork, ...]
    unchecked_repositories: int


@dataclass(frozen=True)
class _Service:
    """Both public keys supplied for this rehearsal, under one logical name."""

    stem: str
    ed: Ed25519PublicKey
    ml: MLDSA65PublicKey


def _document(value: object) -> Document:
    """Require an object even where the format leaves its members open."""
    if not isinstance(value, dict):
        raise ValueError("expected an object in the completion evidence")
    return cast(Document, value)


def _read(data: bytes, label: str) -> Document:
    """Reject repeated members without echoing names from private inputs."""
    try:
        value = load_json_document(data, label=label)
    except ValueError as exc:
        raise ValueError(f"invalid JSON or repeated member in the {label}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"the {label} is not an object")
    return cast(Document, value)


def _record(value: object, required: str, optional: str = "") -> Document:
    """Check the complete set of names at a closed boundary."""
    row = _document(value)
    names = set(required.split())
    if not names <= row.keys() <= names.union(optional.split()):
        raise ValueError("missing or unexpected field in the completion evidence")
    return row


def _array(value: object, *, nonempty: bool = False) -> list[object]:
    """Require an array, including where its elements are opaque."""
    if not isinstance(value, list) or (nonempty and not value):
        raise ValueError("expected an array of the required length in the completion evidence")
    return value


def _text(value: object, field: str, minimum: int = 1) -> str:
    """Read a required name or identifier of at least the specified length."""
    text = require_string(value, field)
    if len(text) < minimum:
        raise ValueError(f"short {field} in the completion evidence")
    return text


def _choice(value: object, choices: str) -> None:
    """Refuse a value outside the named enumeration."""
    if value not in choices.split():
        raise ValueError("unknown value in the completion evidence")


def _instant(value: object, *, utc: bool = True) -> None:
    """Check the spelling, calendar day and offset of a recorded instant."""
    text = require_string(value, "timestamp")
    zone = "Z" if utc else r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
    if not re.fullmatch(_TIME + zone, text):
        raise ValueError("invalid timestamp in the completion evidence")
    datetime.fromisoformat(text)


def _optional_times(row: Document, fields: str) -> None:
    """Read the instants that were supplied and are not null."""
    for field in fields.split():
        if row.get(field) is not None:
            _instant(row[field], utc=False)


def _binary(value: object) -> bytes:
    """Require the padded base64 spelling, including the unused bits."""
    text = require_string(value, "base64")
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode("ascii") != text:
        raise ValueError("non-canonical base64 in the completion evidence")
    return raw


def _service(data: bytes) -> _Service:
    """Read one public service pair and derive its full identifier."""
    key = _record(_read(data, "service key"), "schema role epoch algs pubkeys")
    if (
        key["schema"] != KEY_BUNDLE_SCHEMA
        or key["role"] != "uwg_service"
        or key["algs"] != list(_ALGORITHMS)
    ):
        raise ValueError("expected an Ed25519 and ML-DSA-65 public bundle for uwg_service")
    epoch = require_integer(key["epoch"], "epoch", minimum=1)
    keys = _record(key["pubkeys"], "ed25519 ml-dsa-65")
    return _Service(
        f"gotm:key:uwg_service:e{epoch}:{jcs_sha256(key)}",
        Ed25519PublicKey.from_public_bytes(_binary(keys["ed25519"])),
        MLDSA65PublicKey.from_public_bytes(_binary(keys["ml-dsa-65"])),
    )


def _signatures(envelope: Document, stem: str) -> dict[str, bytes]:
    """Bind each signature to the same service, epoch, bundle and algorithm."""
    signatures: dict[str, bytes] = {}
    for value in _array(envelope["signatures"]):
        row = _record(value, "algorithm keyid sig")
        name = require_string(row["algorithm"], "algorithm")
        if name not in _ALGORITHMS or row["keyid"] != f"{stem}:{name}" or name in signatures:
            raise ValueError("unexpected or repeated service signature identifier")
        signatures[name] = _binary(row["sig"])
    if len(signatures) != 2:
        raise ValueError("both service signatures are required")
    return signatures


def _statement(receipt: Document, key: _Service) -> Document:
    """Check both signatures over the exact canonical statement."""
    _record(receipt, "schema_version statement dsse_envelope")
    statement = _record(receipt["statement"], "_type predicateType subject predicate")
    envelope = _record(receipt["dsse_envelope"], "payloadType payload signatures")
    if (
        receipt["schema_version"] != _RECEIPT_SCHEMA
        or statement["_type"] != STATEMENT_TYPE
        or statement["predicateType"] != _PREDICATE
        or envelope["payloadType"] != MEDIA_TYPE
    ):
        raise ValueError(f"expected a {_RECEIPT_SCHEMA} statement and envelope")
    payload = canonical_json_bytes(statement)
    if payload != _binary(envelope["payload"]):
        raise ValueError("payload differs from the canonical statement")
    signatures = _signatures(envelope, key.stem)
    message = hybrid_dsse_message(key.stem, MEDIA_TYPE, payload)
    try:
        key.ed.verify(signatures["ed25519"], message)
        key.ml.verify(signatures["ml-dsa-65"], message, context=ML_DSA_CONTEXT)
    except InvalidSignature as exc:
        raise ValueError("invalid completion receipt signature") from exc
    return statement


def _transcripts(entries: object) -> None:
    """Check every transcript reference of a segment, review or landing."""
    for entry in _array(entries, nonempty=True):
        row = _record(entry, "provider session_id model_id", "transcript_sha256")
        _text(row["provider"], "provider", 2)
        _text(row["session_id"], "session_id", 4)
        _text(row["model_id"], "model_id", 2)
        if row.get("transcript_sha256") is not None:
            require_digest(row["transcript_sha256"], "transcript_sha256")


def _execution(predicate: Document) -> None:
    """Read the required segments and the circumstances of landing."""
    require_digest(predicate["event_chain_head"], "event_chain_head")
    for entry in _array(predicate["segments"], nonempty=True):
        row = _record(
            entry,
            "seat vendor ended_by transcripts started_at_utc ended_at_utc host",
            "measured_resources",
        )
        _text(row["seat"], "seat", 4)
        _text(row["vendor"], "vendor", 2)
        _text(row["host"], "host")
        _choice(
            row["ended_by"], "submitted checkpoint quota_yield preempted host_reaped lease_expired"
        )
        _instant(row["started_at_utc"])
        _instant(row["ended_at_utc"])
        _transcripts(row["transcripts"])
        if "measured_resources" in row:
            _document(row["measured_resources"])
    landing = _record(
        predicate["landing"],
        "lander_seat landed_at_utc remote_sync_status scratch_reaped_bytes_remaining",
        "transcripts landing_permission_record",
    )
    _text(landing["lander_seat"], "lander_seat", 4)
    _instant(landing["landed_at_utc"])
    _choice(landing["remote_sync_status"], "local_only mirrored_green clean_desk_pending")
    require_integer(landing["scratch_reaped_bytes_remaining"], "remaining bytes")
    if "transcripts" in landing:
        _transcripts(landing["transcripts"])
    if landing.get("landing_permission_record") is not None:
        require_string(landing["landing_permission_record"], "permission", allow_empty=True)


def _outputs(predicate: Document) -> None:
    """Check the form of recorded outputs without inferring publication rights."""
    for item in _array(predicate["artifacts"]):
        _document(item)
    for entry in _array(predicate["publications"]):
        row = _record(
            entry,
            "kind identifier version files independent_build_record verified_by_seat verified_at_utc",
            "attestation tag_object",
        )
        _choice(row["kind"], "github_release registry_package archive_doi release_asset")
        for field in ("identifier", "version", "independent_build_record"):
            _text(row[field], field)
        for field in ("attestation", "tag_object"):
            if row.get(field) is not None:
                require_string(row[field], field, allow_empty=True)
        _instant(row["verified_at_utc"])
        _text(row["verified_by_seat"], "verified_by_seat", 4)
        for item in _array(row["files"]):
            _document(item)
    for entry in _array(predicate.get("conformance_evidence", [])):
        row = _record(entry, "tool version executable_sha256 report_sha256")
        _text(row["tool"], "tool")
        _text(row["version"], "version")
        require_digest(row["executable_sha256"], "executable_sha256")
        require_digest(row["report_sha256"], "report_sha256")
    if predicate["delivery"] is not None:
        times = "accepted_at_utc acknowledged_at_utc delivered_at_utc"
        row = _record(predicate["delivery"], "status", f"{times} partner_profile")
        _choice(row["status"], "not_applicable delivered acknowledged accepted rejected")
        _optional_times(row, times)
        if row.get("partner_profile") is not None:
            require_string(row["partner_profile"], "partner_profile", allow_empty=True)


def _review(entries: object) -> Document:
    """Require one final review with a qualification exactly when called for."""
    rows = _array(entries)
    if len(rows) != 1:
        raise ValueError("expected one final review")
    times = "blind_committed_at_utc revealed_at_utc verified_at_utc"
    review = _record(
        rows[0],
        "seat vendor disposition review_record_sha256 transcripts",
        f"blind_commit_sha256 diversity_status qualification {times}",
    )
    _text(review["seat"], "seat", 4)
    _text(review["vendor"], "vendor", 2)
    _transcripts(review["transcripts"])
    _optional_times(review, times)
    if "diversity_status" in review:
        _choice(review["diversity_status"], "cross_vendor single_vendor_degraded_quota")
    if review.get("blind_commit_sha256") is not None:
        require_digest(review["blind_commit_sha256"], "blind_commit_sha256")
    if review["disposition"] == _QUALIFIED:
        require_string(review.get("qualification"), "qualification")
    elif review["disposition"] != _EXACT or review.get("qualification") is not None:
        raise ValueError("expected a final review with the corresponding qualification")
    return review


def _gates(entries: object, *, recorded: bool) -> dict[str, Document]:
    """Index a nonempty set of distinct required gates or recorded passes.

    The format of the receipt leaves a recorded gate open for further members.
    """
    gates: dict[str, Document] = {}
    for entry in _array(entries, nonempty=True):
        row = _document(entry)
        name = require_string(row.get("gate_id"), "gate_id")
        if name in gates or (recorded and row.get("status") != "pass"):
            raise ValueError("repeated or unsuccessful acceptance gate")
        gates[name] = row
    return gates


def _acceptance(predicate: Document, definition: Document, candidate: str) -> None:
    """Reconstruct the reviewed record including the definition and the candidate."""
    review = _review(predicate["reviews"])
    required = _gates(definition.get("acceptance"), recorded=False)
    if not required.keys() <= _gates(predicate["gates"], recorded=True).keys():
        raise ValueError("missing acceptance gate")
    allowed = (_QUALIFIED, review["disposition"])
    if any(
        row.get("required_verification", _QUALIFIED) not in allowed for row in required.values()
    ):
        raise ValueError("the review does not meet the required verification")
    pin = jcs_sha256({k: v for k, v in definition.items() if k != "definition_sha256"})
    if definition.get("definition_sha256", pin) != pin:
        raise ValueError("stale definition digest")
    record = {
        "definition_sha256": pin,
        "candidate_bundle_sha256": candidate,
        "disposition": review["disposition"],
        "qualification": review.get("qualification"),
        "transcripts": review["transcripts"],
    }
    if review["review_record_sha256"] != jcs_sha256(record):
        raise ValueError("the review does not bind this definition and candidate")


def _identity(statement: Document, predicate: Document) -> tuple[str, str]:
    """Bind the sole subject to the item and read its candidate digest."""
    item = require_string(predicate["item_id"], "item_id")
    subjects = _array(statement["subject"])
    if not _ITEM.fullmatch(item) or len(subjects) != 1:
        raise ValueError("expected one subject for the completed item")
    subject = _record(subjects[0], "name digest")
    if subject["name"] != item:
        raise ValueError("the subject differs from the completed item")
    digest = _record(subject["digest"], "sha256")
    return item, require_digest(digest["sha256"], "candidate digest")


def _origin(value: object) -> str:
    """Read the owner and repository without folding case or consulting Git."""
    match = _ORIGIN.fullmatch(require_string(value, "remote"))
    if not match:
        raise ValueError("expected a GitHub remote in the repository register")
    target = match[1].removesuffix(".git")
    if target.split("/")[1] in {"", ".", ".."}:
        raise ValueError("invalid repository name")
    return target


def _repositories(data: bytes, repository: str) -> tuple[str, set[str]]:
    """Resolve exactly one key for the capture and retain only Git repository keys."""
    doc = _read(data, "repository register")
    if doc.get("registry") != "repositories" or doc.get("schema_version") != _REPOSITORIES_SCHEMA:
        raise ValueError("expected the repositories register version 1.0")
    seen: set[str] = set()
    origins: set[str] = set()
    available: set[str] = set()
    selected = None
    for entry in _array(doc.get("repositories")):
        row = _document(entry)
        key = require_string(row.get("repo_key"), "repo_key")
        if not _KEY.fullmatch(key) or key in seen:
            raise ValueError("invalid or repeated repository key")
        seen.add(key)
        if type(row.get("has_git")) is not bool or "remote" not in row:
            raise ValueError(
                "each repository must say whether it has Git and name its remote or null"
            )
        if row["has_git"]:
            available.add(key)
        if row["remote"] is not None:
            target = _origin(row["remote"])
            if not row["has_git"] or target.casefold() in origins:
                raise ValueError("ambiguous or inapplicable repository remote")
            origins.add(target.casefold())
            if target == repository:
                selected = key
    if selected is None:
        raise ValueError("no exact repository remote matches the hosted capture")
    return selected, available


def _work(entry: object) -> tuple[str, ReceiptWork]:
    """Read full object names without interpreting other repositories as local paths."""
    row = _record(
        entry, "repository commit tree base trailers", "base_tree canonical_base commit_signature"
    )
    key = require_string(row["repository"], "repository")
    for trailer in _array(row["trailers"]):
        require_string(trailer, "trailer", allow_empty=True)
    if row.get("commit_signature") is not None:
        _document(row["commit_signature"])
    base = require_git_object(row["base"], "base")
    canonical = row.get("canonical_base")
    base_tree = row.get("base_tree")
    work = ReceiptWork(
        require_git_object(row["commit"], "commit"),
        require_git_object(row["tree"], "tree"),
        base,
        base if canonical is None else require_git_object(canonical, "canonical_base"),
        None if base_tree is None else require_git_object(base_tree, "base_tree"),
    )
    if (
        len(
            {
                len(oid)
                for oid in (
                    work.base,
                    work.commit,
                    work.tree,
                    work.canonical_base,
                    work.base_tree or work.tree,
                )
            }
        )
        != 1
    ):
        raise ValueError("mixed Git object formats within one work record")
    return key, work


def _targets(
    definition: Document, predicate: Document, available: set[str]
) -> dict[str, ReceiptWork]:
    """Admit only repositories of this definition with distinct, registered keys."""
    allowed = {require_string(k, "repository") for k in _array(definition.get("repositories"))}
    records: dict[str, ReceiptWork] = {}
    for entry in _array(predicate["work"]):
        key, work = _work(entry)
        if key not in available or key not in allowed or key in records:
            raise ValueError("unknown, unrelated or repeated work repository")
        records[key] = work
    return records


def _definitions(files: tuple[bytes, ...]) -> dict[str, Document]:
    """Index the supplied work items by exact identity, once each."""
    result: dict[str, Document] = {}
    for data in files:
        definition = _read(data, "work item")
        item = require_string(definition.get("id"), "work item id")
        if definition.get("schema_version") != _WORK_ITEM_SCHEMA or item in result:
            raise ValueError(f"expected a distinct {_WORK_ITEM_SCHEMA} for each receipt")
        result[item] = definition
    return result


def check_completion_receipts(
    *,
    receipts: tuple[bytes, ...],
    definitions: tuple[bytes, ...],
    service_key: bytes,
    repositories: bytes,
    repository: str,
) -> ReceiptCheck:
    """Check the completion evidence of a rehearsal against caller-supplied inputs.

    Parameters
    ----------
    receipts : tuple[bytes, ...]
        Signed completion receipts, one per item.
    definitions : tuple[bytes, ...]
        Work items in any order. The signed review binds each to its candidate.
    service_key : bytes
        Public key bundle of the service that signed the receipts.
    repositories : bytes
        Repository register. A row with no remote can never match the hosted capture.
    repository : str
        Exact owner and repository of the hosted capture.

    Returns
    -------
    ReceiptCheck
        The digests in receipt order, work of this repository and the number of
        distinct other repositories whose histories still need checking.

    Raises
    ------
    ValueError
        If the evidence is malformed, incomplete, inconsistent or repeated.

    Notes
    -----
    These checks grant no authority to the supplied key or register. The caller
    must also compare the work to the actual history of the named commit.
    """
    if not receipts:
        raise ValueError("missing completion receipts")
    key = _service(service_key)
    local, available = _repositories(repositories, repository)
    items = _definitions(definitions)
    seen: set[str] = set()
    others: set[str] = set()
    work: list[ReceiptWork] = []
    digests: list[str] = []
    for data in receipts:
        receipt = _read(data, "completion receipt")
        statement = _statement(receipt, key)
        predicate = _record(
            statement["predicate"],
            "item_id work artifacts publications segments reviews delivery event_chain_head gates landing",
            "conformance_evidence",
        )
        item, candidate = _identity(statement, predicate)
        if item in seen or item not in items:
            raise ValueError("repeated completion or missing work item")
        seen.add(item)
        _execution(predicate)
        _outputs(predicate)
        _acceptance(predicate, items[item], candidate)
        records = _targets(items[item], predicate, available)
        if local not in records:
            raise ValueError("the receipt has no work for this repository")
        work.append(records.pop(local))
        others.update(records)
        digests.append(jcs_sha256(receipt))
    if seen != items.keys():
        raise ValueError("a supplied work item has no receipt")
    return ReceiptCheck(tuple(digests), tuple(work), len(others))

# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt payload

"""Parse the closed payload of an ORDINANTIA regeneration receipt, refusing any other shape.

The shape is ``rigor.standards.ordinantia-regeneration.v1`` as frozen by
PLAN_2026-12-20T133620Z. Every object is closed, every member is present, and a
nullable member is present with an explicit null, so each receipt has one canonical
form. Lists are sorted and unique where the plan says so, and ``closure_sha256`` is
recomputed rather than trusted. The whole payload must be I-JSON (RFC 7493), so its
RFC 8785 form is defined: integers are JSON integers within the safe range, and
strings hold Unicode scalar values only (f636's conditions on PLAN_2026-12-20T133620Z).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable
from datetime import datetime
from typing import Final
from urllib.parse import urlsplit

from .jcs import (
    CanonicalJsonError,
    canonical_json_bytes,
    jcs_sha256,
    load_json_document,
)
from .model_primitives import parse_utc_timestamp, require_digest, require_git_object
from .standards_receipt_model import (
    PAYLOAD_SCHEMA,
    SELECTOR,
    ReceiptGenerator,
    ReceiptInvocation,
    ReceiptPayload,
    ReceiptPayloadError,
    ReceiptSubject,
)

LOCALES: Final = ("en", "de", "sk", "zh", "ja")
_CAPTURED: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_NAME: Final = r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}"
_REPOSITORY: Final = re.compile(rf"[A-Za-z0-9_-]{{1,100}}/{_NAME}")
_PROFILE_REPOSITORY: Final = re.compile(_NAME)
_MODULE: Final = re.compile(r"ordinantia(\.[a-z_][a-z0-9_]*)*")
_MAX_PATH: Final = 4096

Check = Callable[[object, str], object]


def _closed(value: object, members: tuple[str, ...], field: str) -> dict[str, object]:
    """Return an object that holds exactly the given members.

    Parameters
    ----------
    value : object
        The candidate object.
    members : tuple[str, ...]
        The members it must hold, all present.
    field : str
        Its name in messages.

    Returns
    -------
    dict[str, object]
        The object.

    Raises
    ------
    ReceiptPayloadError
        When it is not an object with exactly those members.
    """
    if not isinstance(value, dict) or set(value) != set(members):
        raise ReceiptPayloadError(f"{field} must hold exactly {sorted(members)}")
    return value


def _checked(check: Check, value: object, field: str) -> object:
    """Apply a shared validator, turning its refusal into a payload refusal.

    Parameters
    ----------
    check : Check
        The validator.
    value : object
        The value.
    field : str
        Its name in messages.

    Returns
    -------
    object
        The validated value.

    Raises
    ------
    ReceiptPayloadError
        When the validator refuses the value; a refusal that is already a
        ``ReceiptPayloadError`` keeps its code.
    """
    try:
        return check(value, field)
    except ReceiptPayloadError:
        raise
    except ValueError as error:
        raise ReceiptPayloadError(str(error)) from error


def _path(value: object, field: str) -> str:
    """Return a relative POSIX repository path.

    Parameters
    ----------
    value : object
        The candidate path.
    field : str
        Its name in messages.

    Returns
    -------
    str
        The path.

    Raises
    ------
    ReceiptPayloadError
        When it is not a bounded relative path without empty, ``.`` or ``..`` parts;
        the empty path is refused as an empty part.
    """
    if (
        not isinstance(value, str)
        or len(value) > _MAX_PATH
        or "\\" in value
        or any(part in {"", ".", ".."} for part in value.split("/"))
    ):
        raise ReceiptPayloadError(f"{field} must be a relative repository path")
    return value


def _pattern(pattern: re.Pattern[str], what: str) -> Check:
    """Return a validator that requires a whole-string match.

    Parameters
    ----------
    pattern : re.Pattern[str]
        The pattern.
    what : str
        What the value must be, for messages.

    Returns
    -------
    Check
        The validator.
    """

    def check(value: object, field: str) -> str:
        if not isinstance(value, str) or pattern.fullmatch(value) is None:
            raise ReceiptPayloadError(f"{field} must be {what}")
        return value

    return check


def _nullable(check: Check) -> Check:
    """Return a validator that also accepts an explicit null.

    Parameters
    ----------
    check : Check
        The validator for a present value.

    Returns
    -------
    Check
        The nullable validator.
    """

    def nullable(value: object, field: str) -> object:
        return None if value is None else _checked(check, value, field)

    return nullable


def _blob_reference(value: object, field: str) -> dict[str, object]:
    """Return a ``{path, blob_id}`` reference.

    Parameters
    ----------
    value : object
        The candidate reference.
    field : str
        Its name in messages.

    Returns
    -------
    dict[str, object]
        The reference.
    """
    reference = _closed(value, ("path", "blob_id"), field)
    _path(reference["path"], f"{field}.path")
    _checked(require_git_object, reference["blob_id"], f"{field}.blob_id")
    return reference


def _digest_set(value: object, field: str) -> list[str]:
    """Return a sorted, unique list of digests.

    Parameters
    ----------
    value : object
        The candidate list.
    field : str
        Its name in messages.

    Returns
    -------
    list[str]
        The digests.

    Raises
    ------
    ReceiptPayloadError
        When it is not a list of digests, or not sorted and unique.
    """
    if not isinstance(value, list):
        raise ReceiptPayloadError(f"{field} must be a list")
    digests = [str(_checked(require_digest, item, f"{field}[]")) for item in value]
    if digests != sorted(set(digests)):
        raise ReceiptPayloadError(f"{field} must be sorted and unique")
    return digests


def _profile_inputs(value: object, field: str) -> list[dict[str, object]]:
    """Return the profile inputs of a P12 export, sorted and unique by repository.

    Parameters
    ----------
    value : object
        The candidate list.
    field : str
        Its name in messages.

    Returns
    -------
    list[dict[str, object]]
        The ``{repository, effective_profile_lock_sha256}`` entries, where
        ``repository`` is the bare name the profile and the public inventory use.

    Raises
    ------
    ReceiptPayloadError
        When an entry is malformed, or the entries are not sorted and unique by
        repository.
    """
    if not isinstance(value, list):
        raise ReceiptPayloadError(f"{field} must be a list")
    entries = [
        _closed(item, ("repository", "effective_profile_lock_sha256"), f"{field}[]")
        for item in value
    ]
    for entry in entries:
        _pattern(_PROFILE_REPOSITORY, "a repository name")(
            entry["repository"], f"{field}[].repository"
        )
        _checked(require_digest, entry["effective_profile_lock_sha256"], f"{field}[].lock")
    repositories = [str(entry["repository"]) for entry in entries]
    if repositories != sorted(set(repositories)):
        raise ReceiptPayloadError(f"{field} must be sorted and unique by repository")
    return entries


def _count(value: object, field: str) -> int:
    """Return a non-negative JSON integer; the whole-payload I-JSON check bounds it above.

    Parameters
    ----------
    value : object
        The candidate count.
    field : str
        Its name in messages.

    Returns
    -------
    int
        The count.

    Raises
    ------
    ReceiptPayloadError
        When it is a boolean, not an integer, or negative.
    """
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ReceiptPayloadError(f"{field} must be a non-negative integer")
    return value


def _https(value: object, field: str) -> str:
    """Return an absolute ``https`` URL with a host and nothing it must not carry.

    Parameters
    ----------
    value : object
        The candidate URL.
    field : str
        Its name in messages.

    Returns
    -------
    str
        The URL.

    Raises
    ------
    ReceiptPayloadError
        When it is longer than 2048 characters, holds whitespace or a control
        character, does not start with the lowercase ``https://``, has no host, or
        carries user information, a query, a fragment, an empty port or port 0.
        A port outside 0 to 65535 makes ``urlsplit`` raise ``ValueError``, which
        ``_checked`` turns into the same refusal.
    """
    if (
        not isinstance(value, str)
        or len(value) > 2048
        or any(
            character.isspace() or unicodedata.category(character) == "Cc" for character in value
        )
        or "?" in value
        or "#" in value
    ):
        raise ReceiptPayloadError(f"{field} must be an https URL without a query or fragment")
    parts = urlsplit(value)
    if (
        not value.startswith("https://")
        or not parts.hostname
        or "@" in parts.netloc
        or parts.netloc.endswith(":")
        or parts.port == 0
    ):
        raise ReceiptPayloadError(
            f"{field} must be an https URL with a host and no user information"
        )
    return value


def _locale(value: object, field: str) -> str:
    """Return one of the five P12 locales.

    Parameters
    ----------
    value : object
        The candidate locale.
    field : str
        Its name in messages.

    Returns
    -------
    str
        The locale.

    Raises
    ------
    ReceiptPayloadError
        With ``receipt-selector-unsupported`` when it is not one of the five.
    """
    if value not in LOCALES:
        raise ReceiptPayloadError(f"{field} is not one of {list(LOCALES)}", SELECTOR)
    return str(value)


def _selected(expected: str) -> Check:
    """Return a validator that requires the entry point's own selected output.

    Parameters
    ----------
    expected : str
        The selected output that belongs to the entry point.

    Returns
    -------
    Check
        The validator; a crossed or unknown selection is ``receipt-selector-unsupported``.
    """

    def selected(value: object, field: str) -> str:
        if value != expected:
            raise ReceiptPayloadError(f"{field} must be {expected!r}", SELECTOR)
        return expected

    return selected


_LOCK: Final[dict[str, Check]] = {
    "effective_profile_lock_sha256": require_digest,
    "ecosystem_aggregate_sha256": _nullable(require_digest),
}
_P12: Final[dict[str, Check]] = {
    "locale": _locale,
    "profile_inputs": _profile_inputs,
    "public_inventory_sha256": require_digest,
    "total_public_repositories": _count,
    "standards_url": _https,
    "decision_digests": _digest_set,
}
ENTRY_POINTS: Final[dict[str, dict[str, Check]]] = {
    "generate_compliance_md": {
        **_LOCK,
        "existing_text": _nullable(_blob_reference),
        "reuse_toml_blob_id": _nullable(require_git_object),
        "decision_digests": _digest_set,
    },
    "generate_practices_md": dict(_LOCK),
    "render_readme_standards_section": {**_LOCK, "readme": _blob_reference},
    "generate_public_agents_md": dict(_LOCK),
    "generate_p12_profile_aggregate": {"selected_output": _selected("p12-aggregate"), **_P12},
    "render_p12_profile_readme_section": {
        "selected_output": _selected("p12-readme-section"),
        **_P12,
        "readme_path": _path,
        "readme_blob_id": require_git_object,
        "readme_text_sha256": require_digest,
    },
}


def _invocation(value: object, index: int) -> ReceiptInvocation:
    """Return one validated invocation.

    Parameters
    ----------
    value : object
        The candidate invocation.
    index : int
        Its position, for messages.

    Returns
    -------
    ReceiptInvocation
        The invocation.

    Raises
    ------
    ReceiptPayloadError
        When its entry point, mode, output or inputs are not in the frozen shape.
    """
    field = f"invocations[{index}]"
    item = _closed(value, ("entry_point", "mode", "output", "inputs"), field)
    entry_point = item["entry_point"]
    if not isinstance(entry_point, str) or entry_point not in ENTRY_POINTS:
        raise ReceiptPayloadError(f"{field}.entry_point is not one of {sorted(ENTRY_POINTS)}")
    if item["mode"] != "public":
        raise ReceiptPayloadError(f"{field}.mode must be public")
    output = _closed(item["output"], ("path", "kind", "sha256"), f"{field}.output")
    if output["kind"] != "ordinantia-export":
        raise ReceiptPayloadError(f"{field}.output.kind must be ordinantia-export")
    path = _path(output["path"], f"{field}.output.path")
    sha256 = str(_checked(require_digest, output["sha256"], f"{field}.output.sha256"))
    spec = ENTRY_POINTS[entry_point]
    inputs = _closed(item["inputs"], tuple(spec), f"{field}.inputs")
    for name, check in spec.items():
        _checked(check, inputs[name], f"{field}.inputs.{name}")
    return ReceiptInvocation(entry_point=entry_point, path=path, sha256=sha256, inputs=inputs)


def _generator(value: object) -> ReceiptGenerator:
    """Return the validated generator with its recomputed closure digest.

    Parameters
    ----------
    value : object
        The candidate generator object.

    Returns
    -------
    ReceiptGenerator
        The generator.

    Raises
    ------
    ReceiptPayloadError
        When a member is malformed, a list is not sorted and unique, or the stated
        closure digest differs from the recomputed one.
    """
    members = ("name", "version", "revision", "closure", "assets", "closure_sha256")
    generator = _closed(value, members, "generator")
    if generator["name"] != "ordinantia":
        raise ReceiptPayloadError("generator.name must be ordinantia")
    version = generator["version"]
    if not isinstance(version, str) or not 0 < len(version) <= 128:
        raise ReceiptPayloadError("generator.version must be a non-empty string")
    revision = str(_checked(require_git_object, generator["revision"], "generator.revision"))
    keyed = {
        "closure": ("module", _pattern(_MODULE, "an ordinantia module")),
        "assets": ("path", _path),
    }
    for name, (key, check) in keyed.items():
        entries = generator[name]
        if not isinstance(entries, list):
            raise ReceiptPayloadError(f"generator.{name} must be a list")
        keys = []
        for entry in entries:
            closed = _closed(entry, (key, "sha256"), f"generator.{name}[]")
            keys.append(str(check(closed[key], f"generator.{name}[].{key}")))
            _checked(require_digest, closed["sha256"], f"generator.{name}[].sha256")
        if keys != sorted(set(keys)):
            raise ReceiptPayloadError(f"generator.{name} must be sorted and unique")
    recomputed = jcs_sha256({"assets": generator["assets"], "closure": generator["closure"]})
    if generator["closure_sha256"] != recomputed:
        raise ReceiptPayloadError("generator.closure_sha256 is not the closure's digest")
    return ReceiptGenerator(version=version, revision=revision, closure_sha256=recomputed)


def _utc(value: str) -> datetime:
    """Return the capture instant of a well-formed ``captured_at``.

    Parameters
    ----------
    value : str
        A string already in the ``YYYY-MM-DDTHH:MM:SSZ`` form.

    Returns
    -------
    datetime
        The instant, in UTC.

    Raises
    ------
    ReceiptPayloadError
        When the form holds no real date or time, such as month 13.
    """
    try:
        return parse_utc_timestamp(value, "payload.captured_at")
    except ValueError as error:
        raise ReceiptPayloadError(str(error)) from error


def parse_receipt_payload(value: object) -> ReceiptPayload:
    """Return a payload in the frozen shape, or refuse it.

    Parameters
    ----------
    value : object
        The envelope's ``payload`` member.

    Returns
    -------
    ReceiptPayload
        The parsed payload.

    Raises
    ------
    ReceiptPayloadError
        When the payload is not I-JSON, or any member at any depth is missing, extra
        or malformed.
    """
    try:
        canonical_json_bytes(value)
    except CanonicalJsonError as error:
        raise ReceiptPayloadError(f"payload is not I-JSON: {error}") from error
    members = ("schema_version", "subject", "generator", "invocations", "captured_at")
    payload = _closed(value, members, "payload")
    if payload["schema_version"] != PAYLOAD_SCHEMA:
        raise ReceiptPayloadError("payload.schema_version is not the receipt schema")
    names = ("repository", "audited_commit", "source_revision", "inventory_sha256")
    raw = _closed(payload["subject"], names, "subject")
    subject = ReceiptSubject(
        repository=str(
            _pattern(_REPOSITORY, "an owner/name")(raw["repository"], "subject.repository")
        ),
        audited_commit=str(
            _checked(require_git_object, raw["audited_commit"], "subject.audited_commit")
        ),
        source_revision=str(
            _checked(require_git_object, raw["source_revision"], "subject.source_revision")
        ),
        inventory_sha256=str(
            _checked(require_digest, raw["inventory_sha256"], "subject.inventory_sha256")
        ),
    )
    calls = payload["invocations"]
    if not isinstance(calls, list) or not calls:
        raise ReceiptPayloadError("payload.invocations must be a non-empty list")
    invocations = tuple(_invocation(item, index) for index, item in enumerate(calls))
    paths = [invocation.path for invocation in invocations]
    if paths != sorted(set(paths)):
        raise ReceiptPayloadError("payload.invocations must be sorted and unique by output path")
    captured = payload["captured_at"]
    if not isinstance(captured, str) or _CAPTURED.fullmatch(captured) is None:
        raise ReceiptPayloadError("payload.captured_at must be YYYY-MM-DDTHH:MM:SSZ")
    return ReceiptPayload(
        subject=subject,
        generator=_generator(payload["generator"]),
        invocations=invocations,
        captured_at=_utc(captured),
    )


def parse_receipt_envelope(data: bytes) -> tuple[dict[str, object], object]:
    """Split a receipt file into its payload object and its signature object.

    Parameters
    ----------
    data : bytes
        The envelope file, whose duplicate members are refused.

    Returns
    -------
    tuple[dict[str, object], object]
        The payload object, not yet parsed, and the signature object.

    Raises
    ------
    ReceiptPayloadError
        When the file is not JSON or the envelope holds anything but the two members.
    """
    try:
        document = load_json_document(data, label="the regeneration receipt")
    except ValueError as error:
        raise ReceiptPayloadError(str(error)) from error
    envelope = _closed(document, ("payload", "signature"), "receipt")
    payload = envelope["payload"]
    if not isinstance(payload, dict):
        raise ReceiptPayloadError("receipt.payload must be an object")
    return payload, envelope["signature"]

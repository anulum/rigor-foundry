# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — repository-audit protocol primitives
"""Provide canonical values and strict validators for audit records."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Collection, Mapping
from dataclasses import fields
from typing import Any, Literal, cast

# Report 1.4 adds related_anchors; 1.3 stays readable for historical reports (report diff).
REPORT_SCHEMA_VERSION = "1.4"
LEGACY_REPORT_SCHEMA_VERSION = "1.3"
REVIEW_SCHEMA_VERSION = "1.0"
SCHEMA_VERSION = REPORT_SCHEMA_VERSION
POLICY_SCHEMA_VERSION = "1.4"
LEGACY_POLICY_SCHEMA_VERSION = "1.3"
SCANNER_VERSION = "0.3.0"
DEFAULT_COMMAND_TIMEOUT_SECONDS = 300
"""The seconds a called program may take where neither policy nor caller names a limit."""
REVIEW_DOCUMENT_FIELDS = frozenset({"schema_version", "reviews"})
POLICY_FIELDS = frozenset(
    {
        "schema_version",
        "source_line_threshold",
        "test_line_threshold",
        "source_roots",
        "test_roots",
        "production_packages",
        "module_size_registries",
        "canonical_todo",
        "review_ledger",
        "enforcement_mode",
        "maturity_policy_digest",
        "audit_domains",
        "native_audits",
        "ignored_inventory",
        "cra",
    }
)
LEGACY_POLICY_FIELDS = POLICY_FIELDS.difference({"cra"})

Category = Literal[
    "test-authenticity",
    "architecture",
    "godfile",
    "governance",
    "application-security",
    "reliability",
    "supply-chain",
    "container",
    "data-privacy",
    "documentation",
    "scientific",
    "operations",
    "performance",
    "api-compatibility",
    "regulatory-readiness",
    "github-actions",
]
Confidence = Literal["low", "medium", "high"]
Decision = Literal["valid", "invalid", "accepted-boundary", "needs-evidence"]
Severity = Literal["P0", "P1", "P2", "P3", "P4"]
EnforcementMode = Literal["observe", "ratchet", "zero"]
AdapterScope = Literal["staged", "full", "both"]
DomainApplicability = Literal["required", "not-applicable"]

AUDIT_DOMAINS: tuple[str, ...] = (
    "test-authenticity",
    "architecture-and-wiring",
    "godfile-responsibility",
    "application-security",
    "supply-chain",
    "api-abi-schema-compatibility",
    "scientific-numerical-correctness",
    "reliability-and-concurrency",
    "performance-and-reproducibility",
    "data-and-privacy",
    "operations-and-observability",
    "packaging-deployment-iac",
    "documentation-claims-ip",
    "ownership-and-maintenance",
)


# json.loads turns an escape such as "\ud800" into a character that no UTF-8 file can hold.
_SURROGATE = re.compile("[\ud800-\udfff]")


_CANONICAL = json.JSONEncoder(
    allow_nan=False, ensure_ascii=False, sort_keys=True, separators=(",", ":")
)
"""One encoder for every record; ``json.dumps`` makes a new one for each value."""


def _canonical_json(value: object) -> str:
    """Return deterministic compact JSON for identifiers and digests."""
    return _CANONICAL.encode(value)


def _sha256(value: object) -> str:
    """Return the SHA-256 digest of one canonical JSON value."""
    try:
        data = _canonical_json(value).encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("a record must not contain an unpaired surrogate") from None
    return hashlib.sha256(data).hexdigest()


def _encodable(text: str, field: str) -> str:
    """Return a text that UTF-8 can hold, which JSON escapes do not promise."""
    if _SURROGATE.search(text):
        raise ValueError(f"{field} must not contain an unpaired surrogate")
    return text


def _mapping(value: object, field: str) -> dict[str, object]:
    """Return ``value`` as a string-keyed mapping or reject it."""
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError(f"{field} must be an object with string keys")
    for key in value:
        _encodable(key, f"{field} keys")
    return cast(dict[str, object], value)


def _string(value: object, field: str, *, allow_empty: bool = False) -> str:
    """Return one validated string field."""
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise ValueError(f"{field} must be a non-empty string")
    return _encodable(value, field)


def _integer(value: object, field: str, *, minimum: int = 0) -> int:
    """Return one validated integer field."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{field} must be an integer >= {minimum}")
    return value


def _string_tuple(value: object, field: str) -> tuple[str, ...]:
    """Return one validated string-array field."""
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"{field} must be a string array")
    return tuple(_encodable(item, f"{field} items") for item in cast(list[str], value))


def canonical_digest(value: object) -> str:
    """Return the canonical SHA-256 used by audit protocol records."""
    return _sha256(value)


def require_mapping(value: object, field: str) -> dict[str, object]:
    """Expose strict mapping validation to sibling protocol modules."""
    return _mapping(value, field)


def refuse_unknown_fields(value: Mapping[str, object], known: Collection[str], field: str) -> None:
    """Refuse a record that holds a field which its schema does not have.

    No digest covers such a field and no reader looks at it. It is a misspelt name, whose
    default then holds without a word, or a text that the record only seems to vouch for.

    Parameters
    ----------
    value : Mapping[str, object]
        The decoded record.
    known : Collection[str]
        The names of the fields that its schema has.
    field : str
        The name of the record, for the message.

    Raises
    ------
    ValueError
        When the record holds another field; the message names it.
    """
    if unknown := sorted(set(value).difference(known)):
        raise ValueError(f"{field} has fields that its schema does not know: {unknown}")


def require_record(
    value: object, record: type[Any], field: str, *others: str
) -> dict[str, object]:
    """Return a mapping that holds no other field than a dataclass writes.

    Parameters
    ----------
    value : object
        The decoded JSON value.
    record : type[Any]
        The dataclass that the mapping describes. The names of its fields are those of the
        mapping.
    field : str
        The name of the record, for messages.
    *others : str
        The names that the record writes beside its fields, such as ``schema_version``.

    Returns
    -------
    dict[str, object]
        The same mapping. A field may be missing; its reader says whether that is a fault.

    Notes
    -----
    A value that is no mapping and a mapping with an unknown field raise :class:`ValueError`.
    """
    data = _mapping(value, field)
    refuse_unknown_fields(data, {*others, *(item.name for item in fields(record))}, field)
    return data


def require_string(value: object, field: str, *, allow_empty: bool = False) -> str:
    """Expose strict string validation to sibling protocol modules."""
    return _string(value, field, allow_empty=allow_empty)


def require_integer(value: object, field: str, *, minimum: int = 0) -> int:
    """Expose strict integer validation to sibling protocol modules."""
    return _integer(value, field, minimum=minimum)


def require_string_tuple(value: object, field: str) -> tuple[str, ...]:
    """Expose strict string-array validation to sibling protocol modules."""
    return _string_tuple(value, field)


def require_exact_fields(
    value: dict[str, object],
    expected: frozenset[str],
    field: str,
) -> None:
    """Reject missing or unknown fields in one versioned protocol object."""
    if frozenset(value) != expected:
        raise ValueError(f"{field} fields do not match the schema")

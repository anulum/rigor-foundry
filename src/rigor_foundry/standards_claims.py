# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the standards a repository claims, and the practice mappings behind them
"""Read the standards a repository's profile claims, and its practice-mapping records.

A standards profile is the document the publication generator takes: its
``standards`` list holds one row per claimed standard, with the status claimed and
the evidence offered for it. A practice-mapping record (provisional schema
``rigor.practice-mapping.v1``) states, for one framework standard, which practices
the repository covers and with what evidence. An evidence map
(``rigor.standards-evidence-map.v1``) names, for the registry's standards, the Tier 0
rows checker evidence must cite, the framework standards that need a practice
mapping, and the badge levels a standard admits; it is maintained outside RIGOR
and supplied with its pinned digest. All are read strictly: a malformed row is
refused, not dropped.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, cast

from .jcs import load_json_document

STATUSES: Final = ("certified", "conformance-tested", "implements", "aligned", "planned")
PROMOTED_STATUSES: Final = frozenset({"certified", "conformance-tested", "implements"})
EVIDENCE_MAP_SCHEMA: Final = "rigor.standards-evidence-map.v1"
PINNED_EVIDENCE_MAP_SHA256: Final = (
    "492f178d174cb7f5b4cd689a8c0ba097f064b05afe389ed5c755d8df2ec59259"
)
"""SHA-256 of the evidence map taken from ORDINANTIA ``38a436ae``; the map itself is supplied."""

PRACTICE_MAPPING_SCHEMA: Final = "rigor.practice-mapping.v1"
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
_MAPPING_FIELDS: Final = frozenset(
    {
        "schema_version",
        "standard_id",
        "edition_or_version",
        "repository",
        "practice_set_sha256",
        "practices",
    }
)


def _digest(value: object, field: str) -> str:
    """Return a lowercase 64-hex digest, or refuse."""
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError(f"{field} must be a lowercase SHA-256 hex digest")
    return value


def _optional_text(row: Mapping[str, object], field: str, standard_id: str) -> str | None:
    """Return an optional non-empty string field of a claimed row."""
    value = row.get(field)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"standard {standard_id!r} {field} must be a non-empty string")
    return value


@dataclass(frozen=True)
class Artifact:
    """One evidence artefact a row names: a path, or a report label, with its digest."""

    path: str
    sha256: str


@dataclass(frozen=True)
class ClaimedStandard:
    """One row of a standards profile."""

    standard_id: str
    status: str
    checker_rows: tuple[str, ...] | None
    artifacts: tuple[Artifact, ...]
    evidence_sha256: str | None
    public_ci_run_url: str | None
    practice_mapping_sha256: str | None
    achieved_badge_level: str | None

    @property
    def promoted(self) -> bool:
        """Return whether the row claims an implemented, tested or certified standard."""
        return self.status in PROMOTED_STATUSES


@dataclass(frozen=True)
class StandardsProfile:
    """The claimed rows of one standards profile and the subject it names."""

    rows: tuple[ClaimedStandard, ...]
    repository: str | None
    commit_sha: str | None
    sha256: str


def _artifacts(value: object, standard_id: str) -> tuple[Artifact, ...]:
    """Return a row's evidence artefacts, refusing repeated or malformed entries."""
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ValueError(f"standard {standard_id!r} evidence_artifacts must be a list")
    artifacts: list[Artifact] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"path", "sha256"}:
            raise ValueError(f"standard {standard_id!r} artefacts need exactly path and sha256")
        path = item["path"]
        if not isinstance(path, str) or not path.strip():
            raise ValueError(f"standard {standard_id!r} has an artefact without a path")
        if any(artifact.path == path for artifact in artifacts):
            raise ValueError(f"standard {standard_id!r} names artefact {path!r} twice")
        artifacts.append(Artifact(path, _digest(item["sha256"], "artefact sha256")))
    return tuple(artifacts)


def _checker_rows(value: object, standard_id: str) -> tuple[str, ...] | None:
    """Return the Tier 0 rows a row cites, as given; ``None`` when it cites none."""
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"standard {standard_id!r} checker_rows must be a list of row ids")
    return tuple(cast(list[str], value))


def _row(raw: object, known: frozenset[str]) -> ClaimedStandard:
    """Return one claimed row, refusing an unknown standard or a malformed field."""
    if not isinstance(raw, dict):
        raise ValueError("a standards row is not an object")
    row = cast(Mapping[str, object], raw)
    standard_id = row.get("standard_id")
    if not isinstance(standard_id, str) or standard_id not in known:
        raise ValueError(f"standard {standard_id!r} is not in the pinned registry")
    status = row.get("status")
    if status not in STATUSES:
        raise ValueError(f"standard {standard_id!r} has the status {status!r}")
    evidence = row.get("evidence_sha256")
    return ClaimedStandard(
        standard_id=standard_id,
        status=status,
        checker_rows=_checker_rows(row.get("checker_rows"), standard_id),
        artifacts=_artifacts(row.get("evidence_artifacts"), standard_id),
        evidence_sha256=None if evidence is None else _digest(evidence, "evidence_sha256"),
        public_ci_run_url=_optional_text(row, "public_ci_run_url", standard_id),
        practice_mapping_sha256=_optional_text(row, "practice_mapping_sha256", standard_id),
        achieved_badge_level=_optional_text(row, "achieved_badge_level", standard_id),
    )


def parse_standards_profile(data: bytes, known: frozenset[str]) -> StandardsProfile:
    """Return the claimed rows of a standards profile.

    Parameters
    ----------
    data : bytes
        The profile exactly as read.
    known : frozenset[str]
        The standard identifiers of the pinned registry.

    Returns
    -------
    StandardsProfile
        Its rows, the repository and commit it names, and its SHA-256.

    Raises
    ------
    ValueError
        When the profile is not an object with a ``standards`` list, a row names an
        unknown or repeated standard or an unknown status, or a field is malformed.
    """
    document = load_json_document(data, label="standards profile")
    if not isinstance(document, dict) or not isinstance(document.get("standards"), list):
        raise ValueError("the standards profile has no standards list")
    rows = tuple(_row(raw, known) for raw in cast(list[object], document["standards"]))
    identifiers = [row.standard_id for row in rows]
    repeated = sorted({name for name in identifiers if identifiers.count(name) > 1})
    if repeated:
        raise ValueError(f"the standards profile claims {repeated} more than once")
    repository, commit = document.get("repository"), document.get("commit_sha")
    if repository is not None and not isinstance(repository, str):
        raise ValueError("the standards profile's repository must be a string")
    if commit is not None and not isinstance(commit, str):
        raise ValueError("the standards profile's commit_sha must be a string")
    return StandardsProfile(rows, repository, commit, hashlib.sha256(data).hexdigest())


@dataclass(frozen=True)
class PracticeMapping:
    """One provisional practice-mapping record, identified by its exact bytes."""

    standard_id: str
    repository: str
    sha256: str


def parse_practice_mapping(data: bytes) -> PracticeMapping:
    """Return a ``rigor.practice-mapping.v1`` record.

    Parameters
    ----------
    data : bytes
        The record exactly as read; its SHA-256 is what a row's
        ``practice_mapping_sha256`` must name.

    Returns
    -------
    PracticeMapping
        The standard and repository it names, and its SHA-256.

    Raises
    ------
    ValueError
        When the record is not that schema, has a field missing or unknown, or its
        practices are empty, repeated or malformed.
    """
    document = load_json_document(data, label="practice mapping")
    if not isinstance(document, dict) or set(document) != _MAPPING_FIELDS:
        raise ValueError(f"a practice mapping must hold exactly {sorted(_MAPPING_FIELDS)}")
    if document["schema_version"] != PRACTICE_MAPPING_SCHEMA:
        raise ValueError(f"a practice mapping must be {PRACTICE_MAPPING_SCHEMA}")
    for field in ("standard_id", "edition_or_version", "repository"):
        if not isinstance(document[field], str) or not document[field]:
            raise ValueError(f"the practice mapping's {field} must be a non-empty string")
    _digest(document["practice_set_sha256"], "practice_set_sha256")
    practices = document["practices"]
    if not isinstance(practices, list) or not practices:
        raise ValueError("a practice mapping needs at least one practice")
    seen: set[str] = set()
    for practice in practices:
        if not isinstance(practice, dict) or set(practice) != {
            "practice_id",
            "outcome",
            "evidence",
        }:
            raise ValueError("a practice needs exactly practice_id, outcome and evidence")
        practice_id, outcome, evidence = (
            practice["practice_id"],
            practice["outcome"],
            practice["evidence"],
        )
        if not isinstance(practice_id, str) or not practice_id or practice_id in seen:
            raise ValueError("practice identifiers must be distinct non-empty strings")
        seen.add(practice_id)
        if not isinstance(outcome, str) or not outcome:
            raise ValueError(f"practice {practice_id} has no outcome")
        if not isinstance(evidence, list) or not evidence:
            raise ValueError(f"practice {practice_id} cites no evidence")
        for reference in evidence:
            if not isinstance(reference, dict) or set(reference) != {"reference", "sha256"}:
                raise ValueError(f"practice {practice_id} evidence needs reference and sha256")
            if not isinstance(reference["reference"], str) or not reference["reference"]:
                raise ValueError(f"practice {practice_id} evidence names no reference")
            _digest(reference["sha256"], "practice evidence sha256")
    return PracticeMapping(
        standard_id=cast(str, document["standard_id"]),
        repository=cast(str, document["repository"]),
        sha256=hashlib.sha256(data).hexdigest(),
    )


@dataclass(frozen=True)
class EvidenceMap:
    """Which Tier 0 rows, mappings and badge levels each standard's evidence needs."""

    checker_rows: Mapping[str, tuple[str, ...]]
    frameworks: frozenset[str]
    badge_levels: Mapping[str, frozenset[str]]
    sha256: str


def _names(value: object, field: str) -> tuple[str, ...]:
    """Return a list of distinct non-empty names, or refuse."""
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"the evidence map's {field} must be a list of names")
    names = cast(list[str], value)
    if len(set(names)) != len(names):
        raise ValueError(f"the evidence map's {field} repeats a name")
    return tuple(names)


def _named_lists(value: object, field: str) -> dict[str, tuple[str, ...]]:
    """Return a mapping of standard identifiers to lists of names, or refuse."""
    if not isinstance(value, dict):
        raise ValueError(f"the evidence map's {field} must be an object")
    return {
        str(name): _names(items, f"{field}.{name}")
        for name, items in cast(dict[str, object], value).items()
    }


def parse_evidence_map(data: bytes, *, expected_sha256: str) -> EvidenceMap:
    """Return the evidence map, refusing bytes other than the expected ones.

    Parameters
    ----------
    data : bytes
        The map exactly as read.
    expected_sha256 : str
        The SHA-256 the bytes must have.

    Returns
    -------
    EvidenceMap
        The checker rows, framework standards and badge levels it names.

    Raises
    ------
    ValueError
        When the bytes have another digest, or the map is not the schema exactly.
    """
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise ValueError(f"the evidence map has SHA-256 {actual}, not {expected_sha256}")
    document = load_json_document(data, label="evidence map")
    fields = {"schema_version", "source", "checker_rows", "framework_standard_ids", "badge_levels"}
    if not isinstance(document, dict) or set(document) != fields:
        raise ValueError(f"an evidence map must hold exactly {sorted(fields)}")
    if document["schema_version"] != EVIDENCE_MAP_SCHEMA:
        raise ValueError(f"an evidence map must be {EVIDENCE_MAP_SCHEMA}")
    if not isinstance(document["source"], str) or not document["source"]:
        raise ValueError("the evidence map names no source")
    return EvidenceMap(
        checker_rows=_named_lists(document["checker_rows"], "checker_rows"),
        frameworks=frozenset(_names(document["framework_standard_ids"], "framework_standard_ids")),
        badge_levels={
            name: frozenset(levels)
            for name, levels in _named_lists(document["badge_levels"], "badge_levels").items()
        },
        sha256=actual,
    )

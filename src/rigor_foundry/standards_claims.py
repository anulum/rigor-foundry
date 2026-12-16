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
the repository covers and with what evidence. Both are read strictly: a malformed
row is refused, not dropped.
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
STANDARD_CHECKER_ROWS: Final[Mapping[str, tuple[str, ...]]] = {
    "reuse-3.3-spdx": ("F38",),
    "conventional-commits-1.0": ("F19",),
    "pep-561-typed-packages": ("C01", "F04"),
    "editorconfig": ("F34",),
    "llms-txt": ("F21",),
    "codemeta-citation-cff": ("F02", "F03"),
    "iso-26324-doi": ("F02",),
    "cope-allea-credit": ("R25",),
    "safetensors-signed-models": ("C48",),
    "openssf-best-practices": ("F01", "P03"),
    "nist-ssdf-sp-800-218": ("F07", "F17", "F18"),
    "cyclonedx-1.6-purl-cle": ("F07",),
    "osv-schema": ("F09",),
    "security-insights-2.0": ("F28",),
    "slsa-v1.0": ("R02",),
    "rfc-8032-ed25519": ("F20",),
    "iso-29110-9001-33001": ("F15", "C29"),
    "owasp-asvs-masvs-agentic": ("F05", "F27"),
}
"""The Tier 0 rows each standard's checker evidence must cite, as ORDINANTIA ``38a436ae`` maps them."""

FRAMEWORK_STANDARD_IDS: Final = frozenset(
    {
        "iso-29110-9001-33001",
        "nist-ssdf-sp-800-218",
        "openssf-best-practices",
        "owasp-asvs-masvs-agentic",
    }
)
OPENSSF_BADGE_LEVELS: Final = frozenset({"passing", "silver", "gold"})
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

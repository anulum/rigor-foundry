# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — release claims derived from the facts of a commit
"""Derive the status of every release claim from the audit and the hosted jobs.

A committed ``rigor.release.claims.v1`` file says for each control how the release tables
name it, which file proves it and which job enforces it. It cannot state a status. The
status comes from the audit of the commit, from the committed standards profile and from
the captured jobs. Where they prove nothing, the claim is planned.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, cast

from .addendum_g import CLAIM_NAME, CLAIM_STAGE, CLAIM_TOPIC
from .conformance import digest
from .effective_profile import EffectiveControl
from .hosted_jobs import HostedRuns, successful_job_url
from .jcs import load_json_document
from .language_capabilities import LanguageName
from .standards_claims import ClaimedStandard
from .tier0_repository import CommittedTree

CLAIMS_SCHEMA: Final = "rigor.release.claims.v1"
_FORMS: Final = {"name": CLAIM_NAME, "topic": CLAIM_TOPIC, "stage": CLAIM_STAGE}
_REQUIRED: Final = frozenset(_FORMS)
_OPTIONAL: Final = frozenset({"path", "workflow", "job", "value"})


class ReleaseClaimError(ValueError):
    """The claims file is malformed, or a fact contradicts what it names."""


@dataclass(frozen=True)
class ReleaseClaim:
    """What the repository says about one control, without a status.

    ``path`` is the committed proof, or ``None`` while there is none.
    """

    name: str
    topic: str
    stage: str
    path: str | None = None
    workflow: str | None = None
    job: str | None = None
    value: str | None = None


@dataclass(frozen=True)
class ClaimFacts:
    """What is known about the commit, by control identifier where it concerns one.

    Attributes
    ----------
    tree : CommittedTree
        The commit.
    runs : HostedRuns
        The captured runs of the commit.
    audited : Mapping[str, Mapping[str, object]]
        The entry of every standard and practice in the audit result.
    counterparts : Mapping[str, Mapping[str, object]]
        The ``openssf`` and ``ssdf`` fields of every practice in the registry.
    standards : Mapping[str, ClaimedStandard]
        The rows of the committed standards profile.
    languages : frozenset[LanguageName]
        The languages of the source that the checker rows have to answer for.
    """

    tree: CommittedTree
    runs: HostedRuns
    audited: Mapping[str, Mapping[str, object]]
    counterparts: Mapping[str, Mapping[str, object]]
    standards: Mapping[str, ClaimedStandard]
    languages: frozenset[LanguageName]


@dataclass(frozen=True)
class DerivedClaim:
    """One row for the staging adapter, its job when it needs one, and the reason."""

    row: dict[str, object]
    ci: dict[str, object] | None
    reason: str


def _claim(control: str, value: object) -> ReleaseClaim:
    """Return one entry of the claims file, or refuse."""
    if (
        not isinstance(value, dict)
        or not _REQUIRED <= set(value) <= _REQUIRED | _OPTIONAL
        or not all(isinstance(item, str) and item for item in value.values())
    ):
        raise ReleaseClaimError(
            f"the claim for {control} needs the texts {sorted(_REQUIRED)} "
            f"and may have {sorted(_OPTIONAL)}"
        )
    for field, form in _FORMS.items():
        if re.fullmatch(form, value[field]) is None:
            raise ReleaseClaimError(f"the claim for {control} has an unsupported {field}")
    if ("workflow" in value) is not ("job" in value):
        raise ReleaseClaimError(f"the claim for {control} needs a workflow and its job together")
    return ReleaseClaim(**cast(dict[str, str], value))


def parse_release_claims(data: bytes) -> dict[str, ReleaseClaim]:
    """Return the claims of a ``rigor.release.claims.v1`` file by control identifier.

    Parameters
    ----------
    data : bytes
        The committed file.

    Returns
    -------
    dict[str, ReleaseClaim]
        One claim for each control the file names.

    Raises
    ------
    ReleaseClaimError
        When the document has another schema or other fields, or a claim lacks a text,
        has an unknown one such as a status or one the release tables refuse, or names a
        workflow without a job.
    """
    document = load_json_document(data, label="release claims")
    if (
        not isinstance(document, dict)
        or set(document) != {"schema_version", "claims"}
        or document["schema_version"] != CLAIMS_SCHEMA
        or not isinstance(document["claims"], dict)
    ):
        raise ReleaseClaimError(f"the claims file must be {CLAIMS_SCHEMA} with an object claims")
    return {control: _claim(control, value) for control, value in document["claims"].items()}


def _open_control(control: EffectiveControl) -> str | None:
    """Return why the lock leaves a control open, or ``None`` when it does not."""
    if control.missing_adapter_ids:
        return f"the lock misses the adapters {list(control.missing_adapter_ids)}"
    if control.active_waiver_ids or control.risk_acceptance_waiver_ids:
        return "the lock has a waiver for the control"
    return None


def _unjudged(entry: Mapping[str, object]) -> list[str]:
    """Return the languages that at least one checker row of a practice leaves out."""
    unjudged = cast(Mapping[str, list[str]], entry["unjudged_languages"])
    return sorted({name for names in unjudged.values() for name in names})


def _practice_status(
    claim: ReleaseClaim, entry: Mapping[str, object], languages: frozenset[LanguageName]
) -> tuple[str, str]:
    """Return the status of a practice and the reason for it."""
    rows = cast(Mapping[str, str | None], entry["checker_rows"])
    if not rows:
        return "planned", "no checker row proves the practice"
    unmet = [row for row, status in rows.items() if status != "y"]
    if unmet:
        return "planned", f"checker rows that are not y: {unmet}"
    unjudged = _unjudged(entry)
    if unjudged and languages <= set(unjudged):
        return "planned", "no language of the source is judged by every checker row"
    limits = f"; not every row judges {unjudged}" if unjudged else ""
    if claim.path is None:
        return "planned", "the claim names no proof"
    if claim.value is not None:
        reason = f"checker rows {list(rows)} are y and the report holds the value"
        return "measured", reason + limits
    if claim.job is None:
        return "planned", "the claim names no job that enforces the practice"
    reason = f"checker rows {list(rows)} are y and the job succeeded"
    return "enforced in CI", reason + limits


def _standard_status(
    control: str, claim: ReleaseClaim, row: ClaimedStandard | None, proof: str | None
) -> tuple[str, str]:
    """Return the status of a standard and the reason for it, or refuse other evidence."""
    if row is None or row.status == "planned":
        return "planned", "the standards profile claims nothing for the standard"
    if claim.path is None:
        raise ReleaseClaimError(
            f"{control} is {row.status} in the profile, the claim has no proof"
        )
    if row.promoted and (claim.path, proof) not in {
        (artifact.path, artifact.sha256) for artifact in row.artifacts
    }:
        raise ReleaseClaimError(
            f"the standards profile does not name {claim.path} with its present bytes "
            f"as evidence of {control}"
        )
    if row.status == "conformance-tested" and claim.job is None:
        raise ReleaseClaimError(f"the claim for {control} names no job that tests conformance")
    return row.status, "the status of the committed standards profile"


def derive_claim(
    control: EffectiveControl, claim: ReleaseClaim, facts: ClaimFacts
) -> DerivedClaim:
    """Return the row of one applicable control with the status that the facts prove.

    Parameters
    ----------
    control : EffectiveControl
        The control as the lock resolved it.
    claim : ReleaseClaim
        What the repository says about it.
    facts : ClaimFacts
        The audit, the registry, the standards profile and the jobs of the commit.

    Returns
    -------
    DerivedClaim
        The row, the job behind it when the status rests on one, and the reason.

    Raises
    ------
    ReleaseClaimError
        When the audit does not hold the control, sees it as not applicable or
        contradicted, the proof is not a committed file, or the standards profile has
        evidence and the claim names other or none.

    Notes
    -----
    A claim that names a job which did not succeed on a push of the commit is refused with
    ``HostedJobError``, even if the status does not rest on the job.
    """
    name = control.control.control_id
    entry = facts.audited.get(name)
    if entry is None or entry["applicability"] != "applicable":
        raise ReleaseClaimError(f"the lock applies {name}, the audit does not")
    if entry["status"] == "gap":
        raise ReleaseClaimError(f"the audit contradicts the claim for {name}")
    proof = None
    if claim.path is not None:
        data = facts.tree.blob(claim.path)
        if data is None:
            raise ReleaseClaimError(f"{claim.path}, the proof of {name}, is not committed")
        proof = digest(data)
    job = _job(claim, facts)
    practice = facts.counterparts.get(name)
    if practice is None:
        row = facts.standards.get(name.split("/", 1)[1])
        status, reason = _standard_status(name, claim, row, proof)
    else:
        status, reason = _practice_status(claim, entry, facts.languages)
    gap = _open_control(control)
    if gap is not None:
        status, reason = "planned", gap
    fields: dict[str, object] = {
        "control": name,
        "category": "standard" if practice is None else "practice",
        "name": claim.name,
        "topic": claim.topic,
        "status": status,
        **(practice or {}),
    }
    if status == "planned":
        fields["stage"] = claim.stage
    else:
        fields.update(path=claim.path, sha256=proof)
        if practice is not None and (unjudged := _unjudged(entry)):
            fields["languages"] = sorted(facts.languages.difference(unjudged))
    if status == "measured":
        fields["value"] = claim.value
    on_job = status in {"enforced in CI", "conformance-tested"}
    return DerivedClaim(fields, job if on_job else None, reason)


def _job(claim: ReleaseClaim, facts: ClaimFacts) -> dict[str, object] | None:
    """Return the successful job that a claim names, or ``None`` when it names none."""
    if claim.workflow is None or claim.job is None:
        return None
    workflow = facts.tree.blob(claim.workflow)
    if workflow is None:
        raise ReleaseClaimError(f"the workflow {claim.workflow} is not committed")
    return {
        "repository": facts.runs.repository,
        "revision": facts.runs.revision,
        "workflow": claim.workflow,
        "workflow_sha256": digest(workflow),
        "job": claim.job,
        "conclusion": "success",
        "url": successful_job_url(
            facts.runs, workflow=claim.workflow, text=workflow.decode(), job=claim.job
        ),
    }


__all__ = [
    "CLAIMS_SCHEMA",
    "ClaimFacts",
    "DerivedClaim",
    "ReleaseClaim",
    "ReleaseClaimError",
    "derive_claim",
    "parse_release_claims",
]

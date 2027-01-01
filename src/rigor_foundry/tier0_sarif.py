# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 results as SARIF
"""Render one ``rigor.tier0.v4`` result as SARIF 2.1.0.

A ``gap`` becomes an error, a ``check`` a warning and an ``owner`` row a note;
the other statuses are not findings. Each profile row is a rule ``tier0/<row>``.

The profile is a separately licensed document. By default a rule carries only
the row id, a generic title and a link to RigorFoundry's documentation, so no
profile text is redistributed. Its practice and marker text is included only on
request, with the profile's own licence named beside it.

A result is anchored where code scanning can show it: on the row's own line in
the profile, when the audited repository commits that exact profile. A result
without an anchor stays in the full SARIF artefact and is left out of the
code-scanning document; no anchor is invented for it.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from .line_numbers import text_lines
from .render_output import json_document
from .sarif import SARIF_SCHEMA_URI, SARIF_VERSION
from .tier0_profile import Tier0Profile, Tier0Row
from .tier0_result import TIER0_RESULT_SCHEMA, Tier0Result
from .version import __version__

TIER0_HELP_URI: Final = (
    "https://github.com/anulum/RIGOR-FOUNDRY/blob/main/docs/cli.md"
    "#tier-0-v2-repository-audit-provisional"
)
"""Where a reader of an alert learns what the Tier 0 statuses mean."""

LEVELS: Final[Mapping[str, str]] = {"gap": "error", "check": "warning", "owner": "note"}
"""SARIF level of each status that is a finding."""

_ROW_ID_LINE: Final = re.compile(r'"id"\s*:\s*"([FCRPT][0-9]{2})"')


@dataclass(frozen=True)
class ProfileAnchor:
    """The audited repository's committed copy of the profile and each row's line in it."""

    path: str
    lines: Mapping[str, int]


def profile_anchor(path: str, text: str) -> ProfileAnchor:
    """Return the line of each row id in a committed profile.

    Parameters
    ----------
    path : str
        The profile's path in the audited repository, relative to its root.
    text : str
        The profile's committed text.

    Returns
    -------
    ProfileAnchor
        The first line that names each row's id.
    """
    lines: dict[str, int] = {}
    for number, line in enumerate(text_lines(text), start=1):
        for match in _ROW_ID_LINE.finditer(line):
            lines.setdefault(match.group(1), number)
    return ProfileAnchor(path=path, lines=lines)


def _rule(row: Tier0Row, profile_text_licence: str | None) -> dict[str, object]:
    """Return the rule of one profile row."""
    rule: dict[str, object] = {
        "id": f"tier0/{row.row_id}",
        "shortDescription": {"text": f"Tier 0 v2 practice row {row.row_id}"},
        "helpUri": TIER0_HELP_URI,
        "properties": {"stage": row.stage},
    }
    if profile_text_licence is not None:
        rule["fullDescription"] = {"text": row.practice}
        rule["help"] = {"text": f"Marker: {row.marker}"}
        rule["properties"] = {
            "stage": row.stage,
            "phase": row.phase,
            "applicability": row.applicability,
            "profile_text_licence": profile_text_licence,
        }
    return rule


def _fingerprint(row_id: str, path: str) -> str:
    """Return a line hash that depends only on the rule and the anchor's path."""
    return hashlib.sha256(f"tier0/{row_id}|{path}".encode()).hexdigest()[:16] + ":1"


def _result(
    result: Tier0Result, row_id: str, status: str, anchor: ProfileAnchor | None
) -> dict[str, object]:
    """Return the SARIF result of one finding, anchored when the profile is committed."""
    at = f"commit {result.commit_sha}" if result.commit_sha else "an unborn head"
    properties: dict[str, object] = {"status": status}
    unjudged = dict(result.unjudged_languages).get(row_id)
    if unjudged is not None:
        at += f", with no answer for {', '.join(unjudged)}"
        properties["unjudged_languages"] = list(unjudged)
    note = dict(result.row_notes).get(row_id)
    if note is not None:
        at += f". {note.removesuffix('.')}"
    finding: dict[str, object] = {
        "ruleId": f"tier0/{row_id}",
        "level": LEVELS[status],
        "message": {
            "text": f"Tier 0 v2 row {row_id} is {status} for {result.repository} at {at}."
        },
        "properties": properties,
    }
    line = anchor.lines.get(row_id) if anchor is not None else None
    if anchor is not None and line is not None:
        finding["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": anchor.path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": line},
                }
            }
        ]
        finding["partialFingerprints"] = {
            "primaryLocationLineHash": _fingerprint(row_id, anchor.path)
        }
    return finding


def tier0_sarif(
    result: Tier0Result,
    profile: Tier0Profile,
    *,
    anchor: ProfileAnchor | None = None,
    profile_text_licence: str | None = None,
    anchored_only: bool = False,
) -> dict[str, object]:
    """Return the SARIF 2.1.0 document of one Tier 0 result.

    Parameters
    ----------
    result : Tier0Result
        The audited repository's result.
    profile : Tier0Profile
        The profile the result was measured against; its rows are the rules.
    anchor : ProfileAnchor | None
        The repository's committed copy of the profile, when it has one.
    profile_text_licence : str | None
        The profile's own licence. When given, the rules carry the profile's
        practice and marker text and name this licence beside it.
    anchored_only : bool
        Whether to keep only the findings that have a location, as code scanning
        needs.

    Returns
    -------
    dict[str, object]
        The SARIF log, with one run.
    """
    findings: list[dict[str, object]] = []
    for row_id, status in result.cells:
        if status not in LEVELS:
            continue
        finding = _result(result, row_id, status, anchor)
        if anchored_only and "locations" not in finding:
            continue
        findings.append(finding)
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "RigorFoundry",
                        "semanticVersion": __version__,
                        "informationUri": TIER0_HELP_URI,
                        "rules": [_rule(row, profile_text_licence) for row in profile.rows],
                    }
                },
                "results": findings,
                "properties": {
                    "schema": TIER0_RESULT_SCHEMA,
                    "profile_revision": result.profile_revision,
                    "profile_sha256": result.profile_sha256,
                    "repository": result.repository,
                    "kind": result.kind.value,
                    "kind_stated": result.kind_stated,
                    "commit_sha": result.commit_sha,
                    "summary_counts": result.summary_counts(),
                    "met_with_unjudged_language": result.met_with_unjudged_language,
                    "unjudged_languages": {
                        row_id: list(languages) for row_id, languages in result.unjudged_languages
                    },
                    "out_of_scope_languages": {
                        row_id: dict(reasons) for row_id, reasons in result.out_of_scope_languages
                    },
                    "unrelated_release_tags": list(result.unrelated_release_tags),
                    "evidence_digests": dict(result.evidence_digests),
                },
            }
        ],
    }


def render_tier0_sarif(document: Mapping[str, object]) -> str:
    """Return the SARIF document as deterministic JSON text ending in a newline."""
    return json_document(dict(document), allow_nan=False, indent=2, sort_keys=True) + "\n"

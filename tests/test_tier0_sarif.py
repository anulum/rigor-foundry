# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 SARIF tests
"""Render Tier 0 results as SARIF: levels, rules without profile text, anchors and fingerprints."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from rigor_foundry.sarif import SARIF_SCHEMA_URI, SARIF_VERSION
from rigor_foundry.tier0_profile import STATUSES, Tier0Profile, parse_tier0_profile
from rigor_foundry.tier0_repository import RepoKind
from rigor_foundry.tier0_result import Tier0Result, build_result
from rigor_foundry.tier0_sarif import (
    TIER0_HELP_URI,
    profile_anchor,
    render_tier0_sarif,
    tier0_sarif,
)
from rigor_foundry.tier0_source import CoreStage, CoreStart

ROWS = ("F01", "C01", "P01", "R01", "T01", "F02", "C02")
STATUS_OF = {
    "F01": "gap",
    "C01": "check",
    "P01": "owner",
    "R01": "pending",
    "T01": "target",
    "F02": "y",
    "C02": "n/a",
}


def _profile_text() -> str:
    """Return a pretty-printed profile in which each row names its id on its own line."""
    rows = [
        {
            "id": row_id,
            "practice": f"Profile practice {row_id}",
            "stage": row_id[0],
            "phase": "local_scaffold",
            "applicability": "all",
            "marker": f"marker {row_id}",
            "status": "decided",
        }
        for row_id in ROWS
    ]
    document = {
        "revision": "sarif-test",
        "checker_statuses": list(STATUSES),
        "practice_row_count": len(rows),
        "practice_rows": rows,
    }
    return json.dumps(document, indent=2) + "\n"


TEXT = _profile_text()


def _profile() -> Tier0Profile:
    """Parse the test profile against its own digest."""
    data = TEXT.encode("utf-8")
    return parse_tier0_profile(data, expected_sha256=hashlib.sha256(data).hexdigest())


def _result(commit: str = "a" * 40, notes: dict[str, str] | None = None) -> Tier0Result:
    """Return a result with one row of every status."""
    return build_result(
        _profile(),
        "demo",
        RepoKind.FLAGSHIP,
        commit,
        STATUS_OF,
        {"snapshot": "b" * 64},
        core_stage=CoreStage(CoreStart.SOURCE, ("go", "python", "rust")),
        rules_sha256="d" * 64,
        unjudged_languages={"F02": ("rust",), "C01": ("go", "rust")},
        row_notes=notes,
    )


def _run(document: dict[str, object]) -> dict[str, Any]:
    """Return the single run of a SARIF document, through its rendered JSON."""
    parsed = json.loads(render_tier0_sarif(document))
    assert parsed["$schema"] == SARIF_SCHEMA_URI and parsed["version"] == SARIF_VERSION
    (run,) = parsed["runs"]
    assert isinstance(run, dict)
    return run


def test_only_gaps_checks_and_owner_rows_are_findings() -> None:
    """``gap`` is an error, ``check`` a warning, ``owner`` a note; nothing else is reported."""
    run = _run(tier0_sarif(_result(), _profile()))
    levels = {finding["ruleId"]: finding["level"] for finding in run["results"]}
    assert levels == {"tier0/F01": "error", "tier0/C01": "warning", "tier0/P01": "note"}
    assert all("locations" not in finding for finding in run["results"])
    assert (
        run["results"][0]["message"]["text"]
        == f"Tier 0 v2 row F01 is gap for demo at commit {'a' * 40}."
    )
    assert run["properties"]["profile_revision"] == "sarif-test"
    assert run["properties"]["evidence_digests"] == {"snapshot": "b" * 64}
    assert run["properties"]["summary_counts"]["gap"] == 1


def test_a_finding_and_the_run_name_the_languages_that_a_row_leaves_out() -> None:
    """The run counts the met rows that leave one out, because no finding names a met row."""
    run = _run(tier0_sarif(_result(), _profile()))
    gap, check, _owner = run["results"]
    assert gap["properties"] == {"status": "gap"}
    assert check["properties"] == {"status": "check", "unjudged_languages": ["go", "rust"]}
    text = check["message"]["text"]
    assert text.endswith(
        f"C01 is check for demo at commit {'a' * 40}, with no answer for go, rust."
    )
    assert run["properties"]["unjudged_languages"] == {"F02": ["rust"], "C01": ["go", "rust"]}
    assert run["properties"]["met_with_unjudged_language"] == 1
    assert run["properties"]["schema"] == "rigor.tier0.v4"
    assert run["properties"]["out_of_scope_languages"] == {}
    assert run["properties"]["kind_stated"] is True


def test_rules_carry_no_profile_text_unless_asked() -> None:
    """By default a rule is the row id, a generic title and the help link; text only on request."""
    rules = _run(tier0_sarif(_result(), _profile()))["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == [f"tier0/{row}" for row in ROWS]
    assert rules[0] == {
        "id": "tier0/F01",
        "shortDescription": {"text": "Tier 0 v2 practice row F01"},
        "helpUri": TIER0_HELP_URI,
        "properties": {"stage": "F"},
    }
    assert "Profile practice" not in render_tier0_sarif(tier0_sarif(_result(), _profile()))
    with_text = _run(
        tier0_sarif(_result(), _profile(), profile_text_licence="LicenseRef-Profile")
    )["tool"]["driver"]["rules"]
    assert with_text[0]["fullDescription"] == {"text": "Profile practice F01"}
    assert with_text[0]["help"] == {"text": "Marker: marker F01"}
    assert with_text[0]["properties"]["profile_text_licence"] == "LicenseRef-Profile"


def test_a_committed_profile_anchors_each_finding_on_its_row() -> None:
    """Each finding points at its row's line, with a fingerprint from the rule and the path only."""
    anchor = profile_anchor("configs/tier0.json", TEXT)
    lines = TEXT.splitlines()
    assert all(f'"id": "{row}"' in lines[anchor.lines[row] - 1] for row in ROWS)
    run = _run(tier0_sarif(_result(), _profile(), anchor=anchor))
    first = run["results"][0]
    location = first["locations"][0]["physicalLocation"]
    assert location["artifactLocation"] == {"uri": "configs/tier0.json", "uriBaseId": "%SRCROOT%"}
    assert location["region"] == {"startLine": anchor.lines["F01"]}
    expected = hashlib.sha256(b"tier0/F01|configs/tier0.json").hexdigest()[:16] + ":1"
    assert first["partialFingerprints"] == {"primaryLocationLineHash": expected}
    later = _run(tier0_sarif(_result("c" * 40), _profile(), anchor=anchor))["results"][0]
    assert later["partialFingerprints"] == first["partialFingerprints"]


def test_code_scanning_keeps_only_anchored_findings() -> None:
    """Without an anchor the code-scanning document is empty; rows missing from the anchor are left out."""
    assert _run(tier0_sarif(_result(), _profile(), anchored_only=True))["results"] == []
    partial = profile_anchor("p.json", '{"id": "C01"}\n')
    kept = _run(tier0_sarif(_result(), _profile(), anchor=partial, anchored_only=True))["results"]
    assert [finding["ruleId"] for finding in kept] == ["tier0/C01"]
    full = _run(tier0_sarif(_result(), _profile(), anchor=partial))["results"]
    assert [("locations" in finding) for finding in full] == [False, True, False]


def test_a_note_on_an_open_row_ends_its_message() -> None:
    """The other messages stay as they are, and a row that is no finding shows no note."""
    plain = _run(tier0_sarif(_result(), _profile()))["results"]
    noted = {"F01": "State it in the profile.", "F02": "Nobody sees this."}
    first, *others = _run(tier0_sarif(_result(notes=noted), _profile()))["results"]
    assert first["message"]["text"] == f"{plain[0]['message']['text']} State it in the profile."
    assert others == plain[1:]


def test_an_unborn_head_is_named_in_the_message() -> None:
    """A result measured on an unborn head says so."""
    finding = _run(tier0_sarif(_result(""), _profile()))["results"][0]
    assert finding["message"]["text"] == "Tier 0 v2 row F01 is gap for demo at an unborn head."


def test_a_separator_in_a_profile_moves_no_row() -> None:
    """JSON allows U+2028 in a string, and a row keeps the line that an editor shows."""
    first, rest = TEXT.split("\n", 1)
    moved = profile_anchor("configs/tier0.json", f'{first}\n"note": "a\u2028b",\n{rest}')
    plain = profile_anchor("configs/tier0.json", TEXT)
    assert moved.lines == {row: line + 1 for row, line in plain.lines.items()}

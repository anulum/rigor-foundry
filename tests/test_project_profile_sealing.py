# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of project profile sealing
"""Seal drafts without digests, and compare them with profiles built in Python."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from test_project_profile import profile as open_profile

from rigor_foundry.cli import main
from rigor_foundry.model_primitives import (
    SecretReference,
    VariableAssignment,
    VariableConstraints,
    VariableDefinition,
)
from rigor_foundry.project_profile import REQUIRED_INTENT_CATEGORIES, ProjectProfile
from rigor_foundry.project_profile_sealing import seal_project_profile
from tools._repository import ROOT

COMPUTED = {
    "assignment_digest",
    "decision_digest",
    "definition_digest",
    "intent_digest",
    "overlay_digest",
    "profile_digest",
    "reference_digest",
    "selection_digest",
    "waiver_digest",
}


def _profile() -> ProjectProfile:
    """Return a profile with every kind of record, secret references among them."""
    known = open_profile()
    vault = SecretReference.build(provider="vault", reference="release/token", version="3")
    secrets = tuple(
        VariableDefinition.build(
            variable_id=name,
            value_type="string",
            scope="environment",
            sensitivity="secret",
            required=True,
            constraints=VariableConstraints.build(),
            default_value=None,
            default_secret_ref=default,
            source="release",
        )
        for name, default in (("token.default", vault), ("token.assigned", None))
    )
    return ProjectProfile.build(
        profile_id=known.profile_id,
        intent=known.intent,
        packs=known.packs,
        variables=(*known.variables, *secrets),
        assignments=(
            *known.assignments,
            VariableAssignment.build(secrets[1], value=None, secret_ref=vault, source="release"),
        ),
        applicability=known.applicability,
        overlays=known.overlays,
        waivers=known.waivers,
        created_by=known.created_by,
        created_at=known.created_at,
    )


def _without_digests(value: Any) -> Any:
    """Return a document without the digests that the command computes."""
    if isinstance(value, dict):
        return {
            name: _without_digests(item) for name, item in value.items() if name not in COMPUTED
        }
    return [_without_digests(item) for item in value] if isinstance(value, list) else value


def test_a_draft_becomes_the_profile_built_in_python() -> None:
    """The draft holds none of the computed digests, and the result all of them."""
    expected = _profile()
    text = json.dumps(expected.to_dict())
    draft = _without_digests(expected.to_dict())
    assert all(name in text and name not in json.dumps(draft) for name in COMPUTED)
    assert seal_project_profile(draft) == expected


def test_a_sealed_profile_stays_as_it_is() -> None:
    """Right digests are kept."""
    expected = _profile()
    assert seal_project_profile(expected.to_dict()) == expected


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d["packs"][0].update(selection_digest="a" * 64), "pack-selection digest"),
        (lambda d: d["packs"][0].update(note="more"), "pack_selection has fields that its"),
        (lambda d: d["packs"][0].pop("pack_digest"), "pack_selection.pack_digest"),
        (lambda d: d["intent"]["requirements"].pop(), "intent is missing categories"),
        (lambda d: d.update(intent=[]), "intent must be"),
        (lambda d: d.update(waiver=[]), "project-profile fields do not match the schema"),
        (lambda d: d.pop("waivers"), "waivers must be an array"),
        (lambda d: d.update(variables={}), "variables must be an array"),
        (lambda d: d.update(overlays=["x"]), r"overlays\[\] must be"),
        (lambda d: d["assignments"][0].update(variable_id="x"), "references an unknown variable"),
        (lambda d: d["assignments"][0].update(definition_digest="a" * 64), "definition digest"),
        (lambda d: d["assignments"][1].update(secret_ref="x"), "secret_ref must be"),
        (lambda d: d["variables"][1].update(default_value="x"), "cannot carry raw default"),
    ],
)
def test_a_draft_that_is_wrong_is_refused(
    change: Callable[[dict[str, Any]], object], message: str
) -> None:
    """Every check of a sealed profile applies to the draft."""
    draft = _without_digests(_profile().to_dict())
    change(draft)
    with pytest.raises(ValueError, match=message):
        seal_project_profile(draft)


def test_the_command_writes_the_profile_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The file is a sealed profile, and an existing one is not replaced."""
    expected = _profile()
    draft, out = tmp_path / "draft.json", tmp_path / "profile.json"
    draft.write_text(json.dumps(_without_digests(expected.to_dict())), encoding="utf-8")
    argv = ["project-profile-seal", "--draft", str(draft), "--out", str(out)]
    assert main(argv) == 0
    assert ProjectProfile.from_dict(json.loads(out.read_bytes())) == expected
    assert json.loads(capsys.readouterr().out) == {
        "profile": str(out),
        "profile_id": "rigor-foundry",
        "profile_digest": expected.profile_digest,
    }
    before = out.read_bytes()
    assert main(argv) == 2
    assert out.read_bytes() == before


def test_the_command_refuses_a_draft_without_writing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A draft that is no profile leaves no file."""
    draft, out = tmp_path / "draft.json", tmp_path / "profile.json"
    draft.write_text("[]", encoding="utf-8")
    assert main(["project-profile-seal", "--draft", str(draft), "--out", str(out)]) == 2
    assert "project profile draft must be" in capsys.readouterr().err
    assert not out.exists()


def test_the_draft_in_the_documentation_can_be_sealed() -> None:
    """The example is complete: a reader can start from it."""
    text = (ROOT / "docs" / "cli.md").read_text(encoding="utf-8")
    section = text.partition("\n## Project profile (provisional)\n")[2].partition("\n## ")[0]
    draft = section.partition("```json\n")[2].partition("```")[0]
    sealed = seal_project_profile(json.loads(draft))
    assert sealed.profile_id == "example"
    assert {item.category for item in sealed.intent.requirements} == REQUIRED_INTENT_CATEGORIES

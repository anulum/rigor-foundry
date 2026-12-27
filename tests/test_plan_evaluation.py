# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the checks before a plan change set is admitted
"""Give the checks one evaluation that passes, and each way in which one does not."""

from __future__ import annotations

import re

import pytest

from rigor_foundry.plan_evaluation import (
    replaced_items,
    require_known_bases,
    require_named_owners,
    require_passing_findings,
)

FINDING: dict[str, object] = {
    "blocking": False,
    "code": "draft-incomplete",
    "message": "No acceptance test is named.",
    "subject": "AGENTIC-7",
}
SEVEN: dict[str, object] = {
    "op": "replace",
    "path": "/items/AGENTIC-7",
    "value": {"id": "AGENTIC-7"},
}
EIGHTY: dict[str, object] = {
    "op": "replace",
    "path": "/items/AGENTIC-80",
    "value": {"id": "AGENTIC-80"},
}
BASES = {"AGENTIC-7": "a" * 64, "AGENTIC-80": "b" * 64}


def _without(record: dict[str, object], name: str) -> dict[str, object]:
    """Return a record without one of its members."""
    return {key: value for key, value in record.items() if key != name}


def test_findings_that_block_nothing_pass() -> None:
    """No finding at all passes, and so do findings that are only information."""
    require_passing_findings([])
    require_passing_findings([FINDING, {**FINDING, "subject": None}])


@pytest.mark.parametrize(("namespace", "number"), [("AB", 1), ("ABCDEFGH", 10)])
def test_a_namespace_has_two_to_eight_letters(namespace: str, number: int) -> None:
    """The shortest and the longest prefix pass."""
    require_passing_findings([{**FINDING, "subject": f"{namespace}-{number}"}])


@pytest.mark.parametrize(
    ("finding", "refusal"),
    [
        ({**FINDING, "blocking": True}, "is blocking: draft-incomplete"),
        ({**FINDING, "blocking": 1}, ".blocking must be true or false"),
        ({**FINDING, "blocking": None}, ".blocking must be true or false"),
        ({**FINDING, "subject": "agentic-7"}, ".subject must be an item id or null"),
        ({**FINDING, "subject": "AGENTIC-07"}, ".subject must be an item id or null"),
        ({**FINDING, "subject": "A-7"}, ".subject must be an item id or null"),
        ({**FINDING, "subject": "ABCDEFGHI-7"}, ".subject must be an item id or null"),
        ({**FINDING, "subject": "AGENTIC-7/ob-01"}, ".subject must be an item id or null"),
        ({**FINDING, "subject": 7}, ".subject must be a non-empty string"),
        ({**FINDING, "code": "two words"}, ".code must be a portable identifier"),
        ({**FINDING, "message": ""}, ".message must be a non-empty string"),
        ({**FINDING, "severity": "high"}, " must have exactly blocking, code, message, subject"),
        *(
            (_without(FINDING, name), " must have exactly blocking, code, message, subject")
            for name in FINDING
        ),
        ("draft-incomplete", " must have exactly blocking, code, message, subject"),
    ],
)
def test_a_blocking_finding_or_another_form_is_refused(finding: object, refusal: str) -> None:
    """The refusal names the place of the finding, here the second one."""
    with pytest.raises(ValueError, match="^" + re.escape("findings[1]")) as refused:
        require_passing_findings([FINDING, finding])
    assert str(refused.value).endswith(refusal)


def test_the_replaced_items_are_read_from_the_patches() -> None:
    """Each patch names its item twice, in its path and in its value."""
    assert replaced_items([SEVEN, EIGHTY]) == {"AGENTIC-7", "AGENTIC-80"}


@pytest.mark.parametrize(
    ("patch", "refusal"),
    [
        ({**EIGHTY, "op": "add"}, " must replace one whole item"),
        ({**EIGHTY, "op": "test"}, " must replace one whole item"),
        ({**EIGHTY, "path": "/items/AGENTIC-80/title"}, " must replace one whole item"),
        ({**EIGHTY, "path": "/plan/items/AGENTIC-80"}, " must replace one whole item"),
        ({**EIGHTY, "path": ["/items/AGENTIC-80"]}, ".path must be a non-empty string"),
        ({**EIGHTY, "value": {"id": "AGENTIC-8"}}, ".value must be the item AGENTIC-80"),
        ({**EIGHTY, "value": {}}, ".value must be the item AGENTIC-80"),
        ({**EIGHTY, "value": "AGENTIC-80"}, ".value must be the item AGENTIC-80"),
        (SEVEN, " replaces AGENTIC-7 a second time"),
        ({**EIGHTY, "from": "/items/AGENTIC-7"}, " must have exactly op, path, value"),
        *((_without(EIGHTY, name), " must have exactly op, path, value") for name in EIGHTY),
        ("replace", " must have exactly op, path, value"),
    ],
)
def test_a_patch_that_replaces_no_whole_item_is_refused(patch: object, refusal: str) -> None:
    """The refusal names the place of the patch, here the second one."""
    with pytest.raises(ValueError, match="^" + re.escape("changeset.patches[1]")) as refused:
        replaced_items([SEVEN, patch])
    assert str(refused.value).endswith(refusal)


@pytest.mark.parametrize("patches", [[], {}, None, (SEVEN,)])
def test_a_change_set_without_a_patch_is_refused(patches: object) -> None:
    """An admission of nothing would only be a signature to misuse."""
    with pytest.raises(ValueError, match="must list at least one replacement"):
        replaced_items(patches)


def test_the_owner_of_each_replaced_item_is_named() -> None:
    """A namespace without a replaced item is accepted, an unnamed owner is not."""
    item = "-".join(("FOUNDRY", "3"))
    foreign: dict[str, object] = {"op": "replace", "path": f"/items/{item}", "value": {"id": item}}
    require_named_owners([SEVEN, foreign], ["FOUNDRY", "AGENTIC", "ZZ"])
    with pytest.raises(ValueError, match=r"does not name the owner of: AGENTIC-7, AGENTIC-80$"):
        require_named_owners([EIGHTY, foreign, SEVEN], ["FOUNDRY"])
    with pytest.raises(ValueError, match=f"does not name the owner of: {item}$"):
        require_named_owners([SEVEN, foreign], ["AGENTIC", "FOUND"])


def test_the_bases_of_the_replaced_items_pass() -> None:
    """The graph may hold items that the change set does not touch."""
    require_known_bases([SEVEN, EIGHTY], BASES, {**BASES, "AGENTIC-9": "c" * 64})


@pytest.mark.parametrize(
    ("bases", "prior", "refusal"),
    [
        ({}, BASES, "and its patches differ in: AGENTIC-7, AGENTIC-80"),
        ({"AGENTIC-7": "a" * 64}, BASES, "and its patches differ in: AGENTIC-80"),
        ({**BASES, "AGENTIC-9": "c" * 64}, BASES, "and its patches differ in: AGENTIC-9"),
        (BASES, {}, "has another definition of: AGENTIC-7, AGENTIC-80"),
        (BASES, {**BASES, "AGENTIC-80": "c" * 64}, "has another definition of: AGENTIC-80"),
    ],
)
def test_other_items_or_another_state_are_refused(
    bases: dict[str, str], prior: dict[str, object], refusal: str
) -> None:
    """The refusal names every item in question, in the order of their ids."""
    with pytest.raises(ValueError, match=re.escape(refusal) + "$"):
        require_known_bases([SEVEN, EIGHTY], bases, prior)
